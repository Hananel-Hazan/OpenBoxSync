use super::checkpoint::{
    classify_backup_resume_dir, cmp_rel_path_components, maybe_shrink_remaining_dir_files,
    should_emit_upload_heartbeat, take_remaining_windowed_dir_files, BackupResumeDirAction,
    BackupScanCheckpoint, MAX_BACKUP_FLAT_DIR_WINDOW_ENTRIES, MAX_COALESCED_SMALL_BATCH_BYTES,
    MAX_COALESCED_SMALL_BATCH_ENTRIES, MAX_COALESCED_SMALL_PREFIXES,
};
use super::context::{
    BackupPassContext, BackupSliceRequest, BackupStreamCtx, PipelineEnqueueSlice,
    SmallSubtreeCoalesceBatch, StreamingUnitProgressState, WindowedDirFilesRequest,
};
use super::pipeline::BackupHeavyTransferPipeline;
use crate::reconciler::executor::{DeferredHeavySliceSink, FolderMapScope, RejectedScope};
use crate::reconciler::planner::parent_rel_of;
use crate::reconciler::scanner::{
    ignore_for_rel_prefix, probe_or_scan_small_subtree_with_parent_ignore,
    scan_local_direct_children_with_parent_ignore_and_policy, LocalScanPolicy, SubtreeProbeResult,
    SubtreeProbeSpec,
};
use crate::reconciler::*;

pub(super) struct LargeUnitStreamRequest<'a> {
    pub(super) pass: BackupPassContext<'a>,
    pub(super) top_dir: &'a str,
    pub(super) top_dir_remote_name: Option<String>,
    pub(super) checkpoint: &'a mut BackupScanCheckpoint,
    pub(super) ckpt_key: Option<&'a str>,
    pub(super) remaining_delete_budget: &'a mut StreamingDeleteBudget,
    /// Optional pass-wide heavy pipeline shared across consecutive top-level units so giant
    /// files draining at the tail of one unit never stall fast-lane small files in the next unit.
    pub(super) shared_pipeline: Option<&'a mut BackupHeavyTransferPipeline>,
}

enum CoalesceSubtreeStep {
    Coalesced,
    NeedsSplit,
    EarlyReturn(SyncRunReport),
}

enum SplitDirStep {
    Continue(Vec<(String, Option<String>)>, Arc<IgnoreFilter>),
    Skipped,
    EarlyReturn(SyncRunReport),
}

impl SyncEngine {
    async fn yield_streaming_unit_checkpoint(
        &self,
        ctx: &mut BackupStreamCtx<'_>,
        log_msg: &str,
    ) -> Result<SyncRunReport, ReconcileError> {
        ctx.pipeline
            .yield_and_drain_in_flight(self, ctx.ckpt_key, ctx.pass.cancel)
            .await?;
        ctx.pipeline.take_totals_into(
            &mut ctx.stream_state.totals,
            &mut ctx.stream_state.root_may_have_rejected,
        );
        if let Some(p) = ctx.pass.yield_probe {
            p.mark_yielded();
        }
        tracing::info!(
            root = %ctx.pass.root.name,
            unit = %ctx.top_dir,
            dir_cursor = ?ctx.pipeline.durable_ckpt().active_unit_dir_cursor,
            "{log_msg}"
        );
        Ok(std::mem::take(&mut ctx.stream_state.totals).into_report())
    }

    async fn handle_missing_streaming_dir(
        &self,
        ctx: &mut BackupStreamCtx<'_>,
        dir_rel: String,
        resume_action: BackupResumeDirAction,
    ) -> Result<Option<SyncRunReport>, ReconcileError> {
        if let Some(breaker) = self.flush_coalesced_small_subtrees(ctx, true).await? {
            return Ok(Some(breaker));
        }
        ctx.pipeline
            .drain_all(self, ctx.ckpt_key, ctx.pass.cancel, ctx.pass.progress)
            .await?;
        ctx.pipeline.take_totals_into(
            &mut ctx.stream_state.totals,
            &mut ctx.stream_state.root_may_have_rejected,
        );
        if ctx
            .pass
            .yield_probe
            .is_some_and(BackupYieldProbe::did_yield)
        {
            return Ok(Some(
                std::mem::take(&mut ctx.stream_state.totals).into_report(),
            ));
        }
        // Directory vanished concurrently (or was removed between crash and resume).
        if resume_action == BackupResumeDirAction::ProcessNormally {
            let rep = self
                .reconcile_missing_backup_folder(ctx.pass, &dir_rel, ctx.remaining_delete_budget)
                .await?;
            if let Some(breaker) = ctx.stream_state.totals.add_completed(rep) {
                return Ok(Some(breaker));
            }
            if ctx
                .pass
                .yield_probe
                .is_some_and(BackupYieldProbe::did_yield)
            {
                return Ok(Some(
                    std::mem::take(&mut ctx.stream_state.totals).into_report(),
                ));
            }
            ctx.planned_ckpt.active_unit_dir_cursor = Some(dir_rel);
            ctx.planned_ckpt.active_unit_cursor_children_pending = false;
            ctx.planned_ckpt.active_flat_dir = None;
            ctx.planned_ckpt.active_flat_file_cursor = None;
            ctx.pipeline
                .enqueue_slice(
                    self,
                    ctx.ckpt_key,
                    PipelineEnqueueSlice {
                        tasks: Vec::new(),
                        cursor_after: Some(ctx.planned_ckpt.clone()),
                        fast_actions_in_slice: 0,
                        fast_uploads_in_slice: 0,
                        force_save: true,
                    },
                    ctx.pass.cancel,
                    ctx.pass.progress,
                )
                .await?;
        }
        Ok(None)
    }

    async fn try_coalesce_small_streaming_subtree(
        &self,
        ctx: &mut BackupStreamCtx<'_>,
        dir_rel: &str,
        dir_remote_name: Option<&str>,
        parent_ignore: &Arc<IgnoreFilter>,
        cached_mapped_rel_names: Option<&Arc<HashMap<String, String>>>,
    ) -> Result<CoalesceSubtreeStep, ReconcileError> {
        let small_subtree_cap = ctx.window_limit.clamp(1, MAX_COALESCED_SMALL_BATCH_ENTRIES);
        let loaded_baseline = match self.store.list_tracked_items_by_prefix_capped(
            ctx.pass.root.id,
            dir_rel,
            small_subtree_cap,
        ) {
            Ok(Some(rows)) => rows,
            Ok(None) => return Ok(CoalesceSubtreeStep::NeedsSplit),
            Err(err) => {
                ctx.pipeline
                    .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await;
                return Err(err.into());
            }
        };
        let db_count = loaded_baseline.len();
        let probe_res = {
            let store_for_lookup = Arc::clone(&self.store);
            let mapped_rel_names = cached_mapped_rel_names.map(Arc::clone);
            let root_id_for_lookup = ctx.pass.root.id;
            let probe_root = ctx.pass.root_dir.to_path_buf();
            let probe_dir = dir_rel.to_string();
            let probe_dir_rn = dir_remote_name.map(str::to_string);
            let probe_ignore = Arc::clone(parent_ignore);
            let probe_cancel = ctx.pass.cancel.cloned();
            let name_cfg = ctx.name_cfg;
            let trust_inodes = ctx.pass.trust_inodes;
            let probe_missing_disks: Vec<String> = ctx.pass.missing_disks.to_vec();
            match tokio::task::spawn_blocking(move || {
                let is_tracked = |rel: &str| {
                    store_for_lookup
                        .get_tracked_item_by_rel_path(root_id_for_lookup, rel)
                        .ok()
                        .flatten()
                        .is_some()
                };
                let existing_remote =
                    |rel: &str| mapped_rel_names.as_ref().and_then(|m| m.get(rel).cloned());
                probe_or_scan_small_subtree_with_parent_ignore(
                    &probe_root,
                    SubtreeProbeSpec {
                        norm_start: &probe_dir,
                        start_remote_name: probe_dir_rn,
                        start_ignore: probe_ignore,
                        limit: small_subtree_cap,
                    },
                    LocalScanPolicy {
                        is_tracked: &is_tracked,
                        existing_remote_name: &existing_remote,
                        name_cfg,
                        trust_posix_inodes: trust_inodes,
                        missing_disks: &probe_missing_disks,
                    },
                    probe_cancel.as_ref(),
                )
            })
            .await
            {
                Ok(Ok(res)) => res,
                Ok(Err(ReconcileError::Io(ref io_err)))
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    tracing::info!(
                        root = %ctx.pass.root.name,
                        dir_rel = %dir_rel,
                        "streaming backup subtree vanished during probe; skipping transient churn"
                    );
                    SubtreeProbeResult::Small(LocalScanOutput::default())
                }
                Ok(Err(err)) => {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                        .await;
                    return Err(err);
                }
                Err(e) => {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                        .await;
                    return Err(ReconcileError::Io(io::Error::other(e.to_string())));
                }
            }
        };

        let SubtreeProbeResult::Small(scan_out) = probe_res else {
            return Ok(CoalesceSubtreeStep::NeedsSplit);
        };

        let subtree_cost = scan_out.entries.len().max(db_count);
        let subtree_bytes: u64 = scan_out.entries.iter().map(|e| e.size).sum();
        let entry_cap = small_subtree_cap;
        if !ctx.stream_state.pending_small.prefixes.is_empty()
            && (ctx
                .stream_state
                .pending_small
                .total_cost
                .saturating_add(subtree_cost)
                > entry_cap
                || ctx
                    .stream_state
                    .pending_small
                    .total_bytes
                    .saturating_add(subtree_bytes)
                    > MAX_COALESCED_SMALL_BATCH_BYTES
                || ctx.stream_state.pending_small.prefixes.len() >= MAX_COALESCED_SMALL_PREFIXES)
        {
            if let Some(breaker) = self.flush_coalesced_small_subtrees(ctx, false).await? {
                return Ok(CoalesceSubtreeStep::EarlyReturn(breaker));
            }
            if ctx
                .pass
                .yield_probe
                .is_some_and(|p| p.did_yield() || p.should_yield())
            {
                let report = self
                    .yield_streaming_unit_checkpoint(
                        ctx,
                        "yielding backup time-slice at streaming subtree checkpoint so queued sibling roots can sync",
                    )
                    .await?;
                return Ok(CoalesceSubtreeStep::EarlyReturn(report));
            }
        }

        let (kept_baseline, untrack_rep) = match self
            .untrack_ignored_in_loaded_baseline_async(
                ctx.pass.root.id,
                ctx.pass.root_dir,
                dir_rel,
                Arc::clone(parent_ignore),
                loaded_baseline,
                ctx.stream_state.root_may_have_rejected,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                ctx.pipeline
                    .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await;
                return Err(err);
            }
        };
        let pre_untracked = untrack_rep.untracked_files + untrack_rep.untracked_folders;
        if !kept_baseline.is_empty() {
            ctx.stream_state
                .pending_small
                .baseline
                .extend(kept_baseline);
        }
        ctx.stream_state
            .pending_small
            .prefixes
            .push(dir_rel.to_string());
        ctx.stream_state
            .pending_small
            .entries
            .extend(scan_out.entries);
        ctx.stream_state
            .pending_small
            .case_collisions
            .extend(scan_out.case_collisions);
        ctx.stream_state
            .pending_small
            .invalid_names
            .extend(scan_out.invalid_names);
        ctx.stream_state
            .pending_small
            .unreadable_prefixes
            .extend(scan_out.unreadable_prefixes);
        ctx.stream_state.pending_small.total_cost = ctx
            .stream_state
            .pending_small
            .total_cost
            .saturating_add(subtree_cost);
        ctx.stream_state.pending_small.total_bytes = ctx
            .stream_state
            .pending_small
            .total_bytes
            .saturating_add(subtree_bytes);
        ctx.stream_state.pending_small.pre_untracked += pre_untracked;
        ctx.stream_state.pending_small.last_dir_rel = Some(dir_rel.to_string());
        Ok(CoalesceSubtreeStep::Coalesced)
    }

    async fn process_split_streaming_dir(
        &self,
        ctx: &mut BackupStreamCtx<'_>,
        dir_rel: String,
        dir_remote_name: Option<String>,
        parent_ignore: Arc<IgnoreFilter>,
        resume_action: BackupResumeDirAction,
        cached_mapped_rel_names: Option<&Arc<HashMap<String, String>>>,
    ) -> Result<SplitDirStep, ReconcileError> {
        let root = ctx.pass.root;
        let root_dir = ctx.pass.root_dir;

        // Split directory `dir_rel`: scan ONLY its immediate children (zero-extra-syscall
        // `.boxignore` detection reusing `parent_ignore` + lazy SQLite case-collision lookup).
        let store_for_lookup = Arc::clone(&self.store);
        let mapped_rel_names = cached_mapped_rel_names.map(Arc::clone);
        let root_id_for_lookup = root.id;
        let scan_root_dir = root_dir.to_path_buf();
        let scan_dir_rel = dir_rel.clone();
        let scan_parent_ignore = Arc::clone(&parent_ignore);
        let name_cfg = ctx.name_cfg;
        let trust_inodes = ctx.pass.trust_inodes;
        let scan_missing_disks: Vec<String> = ctx.pass.missing_disks.to_vec();
        let (dir_ignore, direct_scan) = match tokio::task::spawn_blocking(move || {
            let is_tracked = |rel: &str| {
                store_for_lookup
                    .get_tracked_item_by_rel_path(root_id_for_lookup, rel)
                    .ok()
                    .flatten()
                    .is_some()
            };
            let existing_remote =
                |rel: &str| mapped_rel_names.as_ref().and_then(|m| m.get(rel).cloned());
            scan_local_direct_children_with_parent_ignore_and_policy(
                &scan_root_dir,
                &scan_dir_rel,
                scan_parent_ignore,
                LocalScanPolicy {
                    is_tracked: &is_tracked,
                    existing_remote_name: &existing_remote,
                    name_cfg,
                    trust_posix_inodes: trust_inodes,
                    missing_disks: &scan_missing_disks,
                },
            )
        })
        .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(ReconcileError::Io(ref io_err)))
                if matches!(
                    io_err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                tracing::info!(
                    root = %root.name,
                    dir_rel = %dir_rel,
                    "streaming backup directory vanished during direct-child scan; skipping transient churn"
                );
                (Arc::clone(&parent_ignore), LocalScanOutput::default())
            }
            Ok(Err(err)) => {
                ctx.pipeline
                    .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await;
                return Err(err);
            }
            Err(e) => {
                ctx.pipeline
                    .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await;
                return Err(ReconcileError::Io(io::Error::other(e.to_string())));
            }
        };
        if let Err(err) = check_cancelled(ctx.pass.cancel) {
            ctx.pipeline
                .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                .await;
            return Err(err);
        }

        if !direct_scan.unreadable_prefixes.is_empty() {
            log_unreadable_scan_prefixes(&self.store, root.id, &direct_scan.unreadable_prefixes);
            if direct_scan
                .unreadable_prefixes
                .iter()
                .any(|p| p == &dir_rel)
            {
                // Directory itself is unreadable: preserve tracked items inside it and move on.
                ctx.planned_ckpt.active_unit_dir_cursor = Some(dir_rel);
                ctx.planned_ckpt.active_unit_cursor_children_pending = false;
                ctx.planned_ckpt.active_flat_dir = None;
                ctx.planned_ckpt.active_flat_file_cursor = None;
                ctx.pipeline
                    .enqueue_slice(
                        self,
                        ctx.ckpt_key,
                        PipelineEnqueueSlice {
                            tasks: Vec::new(),
                            cursor_after: Some(ctx.planned_ckpt.clone()),
                            fast_actions_in_slice: 0,
                            fast_uploads_in_slice: 0,
                            force_save: true,
                        },
                        ctx.pass.cancel,
                        ctx.pass.progress,
                    )
                    .await?;
                return Ok(SplitDirStep::Skipped);
            }
        }

        let mut dir_files: Vec<LocalSnapshotEntry> = Vec::new();
        let mut local_subdirs: Vec<(String, Option<String>)> = Vec::new();
        for entry in direct_scan.entries {
            match entry.item_type {
                ItemType::File => dir_files.push(entry),
                ItemType::Folder => local_subdirs.push((entry.rel_path, entry.remote_name)),
            }
        }
        dir_files.sort_by(|a, b| a.name.cmp(&b.name));
        local_subdirs.sort_by(|a, b| cmp_rel_path_components(&a.0, &b.0));

        if resume_action == BackupResumeDirAction::ProcessNormally {
            // If `dir_rel` was previously tracked as a File (File -> Folder swap), drain
            // in-flight heavy uploads first before replacing the remote file with a folder.
            if let Ok(Some(existing_item)) =
                self.store.get_tracked_item_by_rel_path(root.id, &dir_rel)
            {
                if existing_item.item_type == ItemType::File {
                    ctx.pipeline
                        .drain_all(self, ctx.ckpt_key, ctx.pass.cancel, ctx.pass.progress)
                        .await?;
                    if ctx
                        .pass
                        .yield_probe
                        .is_some_and(BackupYieldProbe::did_yield)
                    {
                        ctx.pipeline.take_totals_into(
                            &mut ctx.stream_state.totals,
                            &mut ctx.stream_state.root_may_have_rejected,
                        );
                        return Ok(SplitDirStep::EarlyReturn(
                            std::mem::take(&mut ctx.stream_state.totals).into_report(),
                        ));
                    }
                }
            }
            // 1. Ensure `dir_rel` itself exists on Box & in SQLite before uploading children.
            let (dir_box_id_opt, ensure_rep) = match self
                .ensure_backup_split_dir_tracked(
                    ctx.pass,
                    &dir_rel,
                    dir_remote_name.as_deref(),
                    ctx.remaining_delete_budget,
                )
                .await
            {
                Ok(res) => res,
                Err(err) => {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                        .await;
                    return Err(err);
                }
            };
            if let Some(breaker) = ctx.stream_state.totals.add_completed(ensure_rep) {
                ctx.pipeline
                    .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await;
                return Ok(SplitDirStep::EarlyReturn(breaker));
            }
            let Some(dir_box_id) = dir_box_id_opt else {
                // Folder creation rejected (e.g. 403 read-only parent) or folder vanished:
                // do not descend into its files or child subdirectories.
                ctx.stream_state.root_may_have_rejected = true;
                ctx.planned_ckpt.active_unit_dir_cursor = Some(dir_rel);
                ctx.planned_ckpt.active_unit_cursor_children_pending = false;
                ctx.planned_ckpt.active_flat_dir = None;
                ctx.planned_ckpt.active_flat_file_cursor = None;
                ctx.pipeline
                    .enqueue_slice(
                        self,
                        ctx.ckpt_key,
                        PipelineEnqueueSlice {
                            tasks: Vec::new(),
                            cursor_after: Some(ctx.planned_ckpt.clone()),
                            fast_actions_in_slice: 0,
                            fast_uploads_in_slice: 0,
                            force_save: true,
                        },
                        ctx.pass.cancel,
                        ctx.pass.progress,
                    )
                    .await?;
                return Ok(SplitDirStep::Skipped);
            };

            // 2. Sync direct-child scan warnings for `dir_rel` (skipping SQLite range query
            //    completely when the root has zero rejected rows and zero new scan warnings).
            let dir_case_collisions = if ctx.stream_state.root_may_have_rejected
                || !direct_scan.case_collisions.is_empty()
                || !direct_scan.invalid_names.is_empty()
            {
                let had_rejected_before = ctx.stream_state.root_may_have_rejected;
                if !direct_scan.case_collisions.is_empty() || !direct_scan.invalid_names.is_empty()
                {
                    ctx.stream_state.root_may_have_rejected = true;
                }
                let existing_dir_rejected: Vec<RejectedUpload> = if had_rejected_before {
                    self.store
                        .list_rejected_uploads_by_prefix(root.id, &dir_rel)?
                        .into_iter()
                        .filter(|r| parent_rel_of(&r.rel_path) == dir_rel.as_str())
                        .collect()
                } else {
                    Vec::new()
                };
                self.sync_scan_warnings(
                    root.id,
                    &existing_dir_rejected,
                    &direct_scan.case_collisions,
                    &direct_scan.invalid_names,
                )?
            } else {
                0
            };

            // 3. Reconcile ignored or missing direct tracked subfolders BEFORE direct files
            //    so Folder -> File type-swaps clear the remote Box folder before upload.
            let local_subdir_set: HashSet<&str> =
                local_subdirs.iter().map(|(p, _)| p.as_str()).collect();
            let direct_tracked_subfolders = if dir_box_id.is_empty() {
                self.store
                    .list_direct_tracked_subfolders(root.id, &dir_rel)?
            } else {
                self.store.list_direct_tracked_subfolders_by_parent(
                    root.id,
                    &dir_box_id,
                    &dir_rel,
                )?
            };
            for sub in direct_tracked_subfolders {
                if let Err(err) = check_cancelled(ctx.pass.cancel) {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                        .await;
                    return Err(err);
                }
                if dir_ignore.is_box_id_excluded(&sub.box_id)
                    || dir_ignore.should_ignore_local_dir_on_disk(
                        &sub.rel_path,
                        &rel_path_to_local_path(root_dir, &sub.rel_path),
                    )
                {
                    let rep = match self
                        .untrack_ignored_async(root.id, root_dir, Some(&sub.rel_path), &[])
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => {
                            ctx.pipeline
                                .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                                .await;
                            return Err(err);
                        }
                    };
                    ctx.stream_state.totals.actions_executed +=
                        rep.untracked_files + rep.untracked_folders;
                } else if !local_subdir_set.contains(sub.rel_path.as_str())
                    && !direct_scan.unreadable_prefixes.contains(&sub.rel_path)
                {
                    ctx.pipeline
                        .drain_all(self, ctx.ckpt_key, ctx.pass.cancel, ctx.pass.progress)
                        .await?;
                    if ctx
                        .pass
                        .yield_probe
                        .is_some_and(BackupYieldProbe::did_yield)
                    {
                        ctx.pipeline.take_totals_into(
                            &mut ctx.stream_state.totals,
                            &mut ctx.stream_state.root_may_have_rejected,
                        );
                        return Ok(SplitDirStep::EarlyReturn(
                            std::mem::take(&mut ctx.stream_state.totals).into_report(),
                        ));
                    }
                    let rep = match self
                        .reconcile_missing_backup_folder(
                            ctx.pass,
                            &sub.rel_path,
                            ctx.remaining_delete_budget,
                        )
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => {
                            ctx.pipeline
                                .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                                .await;
                            return Err(err);
                        }
                    };
                    if let Some(breaker) = ctx.stream_state.totals.add_completed(rep) {
                        return Ok(SplitDirStep::EarlyReturn(breaker));
                    }
                    if ctx
                        .pass
                        .yield_probe
                        .is_some_and(BackupYieldProbe::did_yield)
                    {
                        return Ok(SplitDirStep::EarlyReturn(
                            std::mem::take(&mut ctx.stream_state.totals).into_report(),
                        ));
                    }
                }
            }

            // 4. Stream direct files of `dir_rel` in rolling `O(window_size)` windows,
            //    attaching Step 5's post-directory-files checkpoint cursor directly to the
            //    final window so heavy uploads continue in the background while child subdirs
            //    scan and upload small files concurrently.
            let mut post_dir_files_ckpt = ctx.planned_ckpt.clone();
            post_dir_files_ckpt.active_unit_dir_cursor = Some(dir_rel);
            post_dir_files_ckpt.active_unit_cursor_children_pending = !local_subdirs.is_empty();
            post_dir_files_ckpt.active_flat_dir = None;
            post_dir_files_ckpt.active_flat_file_cursor = None;

            let files_rep = match self
                .reconcile_backup_dir_files_windowed(WindowedDirFilesRequest {
                    pass: ctx.pass,
                    dir_rel: post_dir_files_ckpt
                        .active_unit_dir_cursor
                        .as_deref()
                        .unwrap_or(""),
                    dir_box_id: &dir_box_id,
                    dir_ignore: &dir_ignore,
                    dir_files,
                    unreadable_prefixes: &direct_scan.unreadable_prefixes,
                    initial_case_collisions: dir_case_collisions,
                    planned_ckpt: &mut ctx.planned_ckpt,
                    ckpt_key: ctx.ckpt_key,
                    pipeline: ctx.pipeline,
                    final_dir_cursor: Some(post_dir_files_ckpt.clone()),
                    remaining_delete_budget: ctx.remaining_delete_budget,
                })
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                        .await;
                    return Err(err);
                }
            };
            ctx.pipeline.take_totals_into(
                &mut ctx.stream_state.totals,
                &mut ctx.stream_state.root_may_have_rejected,
            );
            if matches!(
                &files_rep,
                SyncRunReport::Completed {
                    uploads_rejected,
                    ..
                } if *uploads_rejected > 0
            ) {
                ctx.stream_state.root_may_have_rejected = true;
            }
            if let Some(breaker) = ctx.stream_state.totals.add_completed(files_rep) {
                ctx.pipeline
                    .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await;
                return Ok(SplitDirStep::EarlyReturn(breaker));
            }
            if ctx
                .pass
                .yield_probe
                .is_some_and(BackupYieldProbe::did_yield)
            {
                return Ok(SplitDirStep::EarlyReturn(
                    std::mem::take(&mut ctx.stream_state.totals).into_report(),
                ));
            }

            ctx.planned_ckpt = post_dir_files_ckpt;
            ctx.planned_ckpt.active_unit_uploads = ctx.stream_state.cumulative_unit_uploads();
            let _ = maybe_periodic_active_memory_trim(&self.store);

            if ctx
                .pass
                .yield_probe
                .is_some_and(|p| p.did_yield() || p.should_yield())
            {
                let report = self
                    .yield_streaming_unit_checkpoint(
                        ctx,
                        "yielding backup time-slice after split-directory files checkpoint so queued sibling roots can sync",
                    )
                    .await?;
                return Ok(SplitDirStep::EarlyReturn(report));
            }
        } else {
            drop(dir_files);
        }

        Ok(SplitDirStep::Continue(local_subdirs, dir_ignore))
    }

    /// Streams a huge (`> backup_streaming_window_size`) top-level `BackupUploadOnly` directory
    /// using an iterative component-ordered DFS stack:
    /// - Small child subdirectories (`<= window_size` on disk AND in SQLite) run in one atomic slice.
    /// - Huge or flat subdirectories split into direct-file rolling windows (`O(window_size)` RAM)
    ///   with durable mid-directory and per-directory cursor checkpointing.
    pub(super) async fn reconcile_backup_large_unit_streaming(
        &self,
        req: LargeUnitStreamRequest<'_>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
            let LargeUnitStreamRequest {
                pass,
                top_dir,
                top_dir_remote_name,
                checkpoint,
                ckpt_key,
                remaining_delete_budget,
                shared_pipeline,
            } = req;
            let root = pass.root;
            let root_dir = pass.root_dir;
            check_cancelled(pass.cancel)?;
            let window_limit = self.backup_streaming_window_size.max(1);
            let name_cfg = self.backup_scan_name_config(root);
            let resolved_top_dir_remote_name =
                if top_dir_remote_name.is_some() || name_cfg.is_zero_overhead_skip() {
                    top_dir_remote_name
                } else {
                    let parent_rel = parent_rel_of(top_dir);
                    self.scan_backup_direct_children_async(pass, parent_rel, name_cfg)
                    .await
                    .ok()
                    .and_then(|(_, scan)| {
                        scan.entries
                            .into_iter()
                            .find(|e| e.rel_path == top_dir && e.item_type == ItemType::Folder)
                            .and_then(|e| e.remote_name)
                    })
                };
            let is_shared_pipeline = shared_pipeline.is_some();
            let mut local_pipeline = (!is_shared_pipeline)
                .then(|| BackupHeavyTransferPipeline::new(self, pass, checkpoint.clone()));
            let pipeline = match shared_pipeline {
                Some(p) => p,
                None => local_pipeline
                    .as_mut()
                    .expect("local pipeline initialized when shared_pipeline is None"),
            };
            if checkpoint.active_unit.as_deref() != Some(top_dir) {
                checkpoint.active_unit = Some(top_dir.to_string());
                checkpoint.active_unit_dir_cursor = None;
                checkpoint.active_unit_cursor_children_pending = false;
                checkpoint.active_flat_dir = None;
                checkpoint.active_flat_file_cursor = None;
                checkpoint.active_unit_uploads = 0;
                if !pipeline.has_pending_work() {
                    self.save_backup_checkpoint(ckpt_key, checkpoint)?;
                }
            }

            tracing::info!(
                root = %root.name,
                unit = %top_dir,
                window_size = window_limit,
                resume_dir_cursor = ?checkpoint.active_unit_dir_cursor,
                resume_flat_dir = ?checkpoint.active_flat_dir,
                resume_unit_uploads = checkpoint.active_unit_uploads,
                "streaming large backup unit with pipelined lanes & recursive subtree splitting"
            );

            let mut ctx = BackupStreamCtx {
                pass,
                top_dir,
                name_cfg,
                window_limit,
                ckpt_key,
                planned_ckpt: checkpoint.clone(),
                stream_state: StreamingUnitProgressState {
                    totals: SyncRunTotals::default(),
                    unit_uploads_base: checkpoint.active_unit_uploads,
                    root_may_have_rejected: self.store.has_rejected_uploads_for_root(root.id)?,
                    pending_small: SmallSubtreeCoalesceBatch::default(),
                    last_unit_heartbeat: std::time::Instant::now(),
                    uploads_at_last_unit_hb: 0,
                    upload_bytes_at_last_unit_hb: self.client.upload_bytes_total(),
                },
                pipeline,
                remaining_delete_budget,
            };
            let cached_mapped_rel_names: Option<Arc<HashMap<String, String>>> =
                if name_cfg.is_zero_overhead_skip() || !name_cfg.preserve_tracked_invalid_names {
                    None
                } else if let Some(preloaded) = pass.mapped_rel_names {
                    if preloaded.is_empty() {
                        None
                    } else {
                        Some(Arc::clone(preloaded))
                    }
                } else {
                    let map = self.store.list_mapped_rel_paths_for_root(root.id)?;
                    if map.is_empty() {
                        None
                    } else {
                        Some(Arc::new(map))
                    }
                };
            let top_parent_ignore =
                Arc::new(ignore_for_rel_prefix(root_dir, top_dir, pass.base_ignore));
            let mut dir_stack: Vec<(String, Option<String>, Arc<IgnoreFilter>)> = vec![(
                top_dir.to_string(),
                resolved_top_dir_remote_name,
                top_parent_ignore,
            )];

            while let Some((dir_rel, dir_remote_name, parent_ignore)) = dir_stack.pop() {
                if let Err(err) = check_cancelled(pass.cancel) {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ckpt_key, pass.cancel)
                        .await;
                    *checkpoint = ctx.pipeline.durable_ckpt().clone();
                    return Err(err);
                }
                let resume_action = classify_backup_resume_dir(
                    &dir_rel,
                    ctx.planned_ckpt.active_unit_dir_cursor.as_deref(),
                    ctx.planned_ckpt.active_unit_cursor_children_pending,
                );
                if resume_action == BackupResumeDirAction::SkipAll {
                    continue;
                }

                if !to_os_fs_path(&rel_path_to_local_path(root_dir, &dir_rel)).is_dir() {
                    match self
                        .handle_missing_streaming_dir(&mut ctx, dir_rel, resume_action)
                        .await
                    {
                        Ok(Some(early_report)) => {
                            *checkpoint = ctx.pipeline.durable_ckpt().clone();
                            return Ok(early_report);
                        }
                        Ok(None) => continue,
                        Err(err) => {
                            ctx.pipeline
                                .abort_and_flush_best_effort(self, ckpt_key, pass.cancel)
                                .await;
                            *checkpoint = ctx.pipeline.durable_ckpt().clone();
                            return Err(err);
                        }
                    }
                }

                // When not mid-flat-dir and not descending through an ancestor of a deeper cursor,
                // single-pass probe+scan nested directories that fit inside `small_subtree_cap`
                // (`<= 1,024` entries), coalescing consecutive small sibling subtrees into byte- and
                // entry-bounded slices while larger nested subfolders split recursively.
                let resuming_flat_here =
                    ctx.planned_ckpt.active_flat_dir.as_deref() == Some(dir_rel.as_str());
                if resume_action == BackupResumeDirAction::ProcessNormally && !resuming_flat_here {
                    match self
                        .try_coalesce_small_streaming_subtree(
                            &mut ctx,
                            &dir_rel,
                            dir_remote_name.as_deref(),
                            &parent_ignore,
                            cached_mapped_rel_names.as_ref(),
                        )
                        .await
                    {
                        Ok(CoalesceSubtreeStep::Coalesced) => continue,
                        Ok(CoalesceSubtreeStep::NeedsSplit) => {}
                        Ok(CoalesceSubtreeStep::EarlyReturn(report)) => {
                            *checkpoint = ctx.pipeline.durable_ckpt().clone();
                            return Ok(report);
                        }
                        Err(err) => {
                            ctx.pipeline
                                .abort_and_flush_best_effort(self, ckpt_key, pass.cancel)
                                .await;
                            *checkpoint = ctx.pipeline.durable_ckpt().clone();
                            return Err(err);
                        }
                    }
                }

                // Flush any coalesced small subtrees before splitting a large directory or descending.
                match self.flush_coalesced_small_subtrees(&mut ctx, true).await {
                    Ok(Some(breaker)) => {
                        *checkpoint = ctx.pipeline.durable_ckpt().clone();
                        return Ok(breaker);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        *checkpoint = ctx.pipeline.durable_ckpt().clone();
                        return Err(err);
                    }
                }
                if pass
                    .yield_probe
                    .is_some_and(|p| p.did_yield() || p.should_yield())
                {
                    let res = self
                        .yield_streaming_unit_checkpoint(
                            &mut ctx,
                            "yielding backup time-slice at streaming directory boundary so queued sibling roots can sync",
                        )
                        .await;
                    *checkpoint = ctx.pipeline.durable_ckpt().clone();
                    return res;
                }

                match self
                    .process_split_streaming_dir(
                        &mut ctx,
                        dir_rel,
                        dir_remote_name,
                        parent_ignore,
                        resume_action,
                        cached_mapped_rel_names.as_ref(),
                    )
                    .await
                {
                    Ok(SplitDirStep::Continue(local_subdirs, dir_ignore)) => {
                        // Push child subdirectories in reverse sorted order so `pop()` visits them in
                        // strictly ascending component order, sharing `Arc<IgnoreFilter>` at O(1) cost.
                        for (sub_rel, sub_rn) in local_subdirs.into_iter().rev() {
                            dir_stack.push((sub_rel, sub_rn, Arc::clone(&dir_ignore)));
                        }
                    }
                    Ok(SplitDirStep::Skipped) => {}
                    Ok(SplitDirStep::EarlyReturn(report)) => {
                        *checkpoint = ctx.pipeline.durable_ckpt().clone();
                        return Ok(report);
                    }
                    Err(err) => {
                        *checkpoint = ctx.pipeline.durable_ckpt().clone();
                        return Err(err);
                    }
                }
            }

            let final_flush_res = self
                .flush_coalesced_small_subtrees(&mut ctx, !is_shared_pipeline)
                .await;
            match final_flush_res {
                Ok(Some(breaker)) => {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ckpt_key, pass.cancel)
                        .await;
                    *checkpoint = ctx.pipeline.durable_ckpt().clone();
                    return Ok(breaker);
                }
                Ok(None) => {}
                Err(err) => {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ckpt_key, pass.cancel)
                        .await;
                    *checkpoint = ctx.pipeline.durable_ckpt().clone();
                    return Err(err);
                }
            }
            if is_shared_pipeline {
                // Keep any tail heavy uploads running in the shared pass-wide pipeline so the
                // next top-level folder's small files flow immediately; `dispatch.rs` enqueues
                // this unit's completion boundary behind those heavy uploads in strict FIFO order.
                ctx.pipeline.take_totals_into(
                    &mut ctx.stream_state.totals,
                    &mut ctx.stream_state.root_may_have_rejected,
                );
                *checkpoint = ctx.planned_ckpt;
                Ok(ctx.stream_state.totals.into_report())
            } else {
                if let Err(err) = ctx
                    .pipeline
                    .drain_all(self, ckpt_key, pass.cancel, pass.progress)
                    .await
                {
                    *checkpoint = ctx.pipeline.durable_ckpt().clone();
                    return Err(err);
                }
                ctx.pipeline.take_totals_into(
                    &mut ctx.stream_state.totals,
                    &mut ctx.stream_state.root_may_have_rejected,
                );
                *checkpoint = ctx.pipeline.durable_ckpt().clone();
                Ok(ctx.stream_state.totals.into_report())
            }
        })
        .await
    }

    pub(super) async fn flush_coalesced_small_subtrees(
        &self,
        ctx: &mut BackupStreamCtx<'_>,
        force_save: bool,
    ) -> Result<Option<SyncRunReport>, ReconcileError> {
        Box::pin(async move {
            let root = ctx.pass.root;
            if ctx.stream_state.pending_small.prefixes.is_empty() {
                if force_save {
                    ctx.pipeline
                        .advance_contiguous_cursor(self, ctx.ckpt_key, true, ctx.pass.cancel)
                        .await?;
                }
                return Ok(None);
            }

            let batch = std::mem::take(&mut ctx.stream_state.pending_small);
            if !batch.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(&self.store, root.id, &batch.unreadable_prefixes);
            }
            let batch_case_collisions = if ctx.stream_state.root_may_have_rejected
                || !batch.case_collisions.is_empty()
                || !batch.invalid_names.is_empty()
            {
                let had_rejected_before = ctx.stream_state.root_may_have_rejected;
                if !batch.case_collisions.is_empty() || !batch.invalid_names.is_empty() {
                    ctx.stream_state.root_may_have_rejected = true;
                }
                let mut existing_rejected = Vec::new();
                if had_rejected_before {
                    for pfx in &batch.prefixes {
                        match self.store.list_rejected_uploads_by_prefix(root.id, pfx) {
                            Ok(rows) => existing_rejected.extend(rows),
                            Err(err) => {
                                ctx.pipeline
                                    .abort_and_flush_best_effort(
                                        self,
                                        ctx.ckpt_key,
                                        ctx.pass.cancel,
                                    )
                                    .await;
                                return Err(err.into());
                            }
                        }
                    }
                }
                match self.sync_scan_warnings(
                    root.id,
                    &existing_rejected,
                    &batch.case_collisions,
                    &batch.invalid_names,
                ) {
                    Ok(n) => n,
                    Err(err) => {
                        ctx.pipeline
                            .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                            .await;
                        return Err(err);
                    }
                }
            } else {
                0
            };

            let flush_yield_probe = ctx.pipeline.yield_probe.clone();
            let mut heavy_sink = DeferredHeavySliceSink::default();
            let slice_pass = BackupPassContext {
                yield_probe: flush_yield_probe.as_ref(),
                ..ctx.pass
            };
            let rep = match self
                .reconcile_backup_unit_slice(BackupSliceRequest {
                    pass: slice_pass,
                    known_dir_ignore: None,
                    unit_baseline: batch.baseline,
                    unit_local: batch.entries,
                    unreadable_prefixes: &batch.unreadable_prefixes,
                    folder_scope: FolderMapScope::MultiplePrefixes(&batch.prefixes),
                    rejected_scope: RejectedScope::MultiplePrefixes(&batch.prefixes),
                    case_collisions_skipped: batch_case_collisions,
                    remaining_delete_budget: ctx.remaining_delete_budget,
                    deferred_heavy_sink: Some(&mut heavy_sink),
                })
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    ctx.pipeline
                        .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                        .await;
                    return Err(err);
                }
            };

            let (batch_actions, batch_uploads) = match &rep {
                SyncRunReport::Completed {
                    actions_executed,
                    uploads,
                    uploads_rejected,
                    case_collisions_skipped,
                    ..
                } => {
                    if *uploads_rejected > 0 || *case_collisions_skipped > 0 {
                        ctx.stream_state.root_may_have_rejected = true;
                    }
                    (*actions_executed + batch.pre_untracked, *uploads)
                }
                SyncRunReport::CircuitBreakerTripped { .. } => (0, 0),
            };
            ctx.stream_state.totals.actions_executed += batch.pre_untracked;
            if let Some(breaker) = ctx.stream_state.totals.add_completed(rep) {
                ctx.pipeline
                    .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await;
                return Ok(Some(breaker));
            }

            if flush_yield_probe
                .as_ref()
                .is_some_and(BackupYieldProbe::did_yield)
            {
                ctx.pipeline
                    .yield_and_drain_in_flight(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await?;
                ctx.pipeline.take_totals_into(
                    &mut ctx.stream_state.totals,
                    &mut ctx.stream_state.root_may_have_rejected,
                );
                return Ok(None);
            }

            ctx.planned_ckpt.active_unit_dir_cursor = batch.last_dir_rel;
            ctx.planned_ckpt.active_unit_cursor_children_pending = false;
            ctx.planned_ckpt.active_flat_dir = None;
            ctx.planned_ckpt.active_flat_file_cursor = None;
            ctx.planned_ckpt.active_unit_uploads = ctx.stream_state.cumulative_unit_uploads();

            if let Err(err) = ctx
                .pipeline
                .enqueue_slice(
                    self,
                    ctx.ckpt_key,
                    PipelineEnqueueSlice {
                        tasks: heavy_sink.tasks,
                        cursor_after: Some(ctx.planned_ckpt.clone()),
                        fast_actions_in_slice: batch_actions,
                        fast_uploads_in_slice: batch_uploads,
                        force_save,
                    },
                    ctx.pass.cancel,
                    ctx.pass.progress,
                )
                .await
            {
                ctx.pipeline
                    .abort_and_flush_best_effort(self, ctx.ckpt_key, ctx.pass.cancel)
                    .await;
                return Err(err);
            }
            ctx.pipeline.take_totals_into(
                &mut ctx.stream_state.totals,
                &mut ctx.stream_state.root_may_have_rejected,
            );
            ctx.planned_ckpt.active_unit_uploads = ctx.stream_state.cumulative_unit_uploads();
            if batch_actions > 0 && force_save {
                trim_allocator_heap_with_store(Some(&self.store));
            }

            let unit_uploads_since_hb = ctx
                .stream_state
                .totals
                .uploads
                .saturating_sub(ctx.stream_state.uploads_at_last_unit_hb);
            let unit_hb_elapsed = ctx.stream_state.last_unit_heartbeat.elapsed();
            if should_emit_upload_heartbeat(unit_uploads_since_hb, unit_hb_elapsed) {
                let elapsed_secs = unit_hb_elapsed.as_secs_f64().max(0.001);
                let rate = unit_uploads_since_hb as f64 / elapsed_secs;
                let now_upload_bytes = self.client.telemetry_snapshot().upload_bytes_total;
                let bytes_since_hb =
                    now_upload_bytes.saturating_sub(ctx.stream_state.upload_bytes_at_last_unit_hb);
                let mib_rate = (bytes_since_hb as f64 / (1024.0 * 1024.0)) / elapsed_secs;
                tracing::info!(
                    root = %root.name,
                    unit = %ctx.top_dir,
                    unit_uploads = ctx.stream_state.cumulative_unit_uploads(),
                    files_per_sec = format_args!("{rate:.2}"),
                    mib_per_sec = format_args!("{mib_rate:.2}"),
                    "streaming backup unit progress heartbeat"
                );
                ctx.stream_state.last_unit_heartbeat = std::time::Instant::now();
                ctx.stream_state.uploads_at_last_unit_hb = ctx.stream_state.totals.uploads;
                ctx.stream_state.upload_bytes_at_last_unit_hb = now_upload_bytes;
            }

            Ok(None)
        })
        .await
    }

    /// Streams direct files of a single directory (`dir_rel == ""` for root files, or a nested
    /// split directory) in rolling windows of at most `backup_streaming_window_size` items,
    /// querying SQLite ONLY for each window's keyset `(prev_name, upper_name]` slice and
    /// checkpointing mid-directory cursor progress after every multi-window slice.
    pub(super) async fn reconcile_backup_dir_files_windowed(
        &self,
        req: WindowedDirFilesRequest<'_>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
            let WindowedDirFilesRequest {
                pass,
                dir_rel,
                dir_box_id,
                dir_ignore,
                dir_files,
                unreadable_prefixes,
                initial_case_collisions,
                planned_ckpt,
                ckpt_key,
                pipeline,
                final_dir_cursor,
                remaining_delete_budget,
            } = req;
            let root = pass.root;
            check_cancelled(pass.cancel)?;
            let window_size = self
                .backup_streaming_window_size
                .clamp(1, MAX_BACKUP_FLAT_DIR_WINDOW_ENTRIES);

            let resuming_here = planned_ckpt.active_flat_dir.as_deref() == Some(dir_rel);
            let mut prev_name_bound: Option<String> = if resuming_here {
                planned_ckpt.active_flat_file_cursor.clone()
            } else {
                None
            };

            let (mut remaining_files, resumed_skipped) =
                take_remaining_windowed_dir_files(dir_files, prev_name_bound.as_deref());
            if resumed_skipped > 0 {
                trim_allocator_heap_with_store(Some(&self.store));
            }

            let folder_scope = if dir_rel.is_empty() {
                FolderMapScope::None
            } else {
                FolderMapScope::AncestorsOnly(dir_rel)
            };

            let mut totals = SyncRunTotals::default();
            let mut first_window = true;
            let mut flat_last_hb = std::time::Instant::now();
            let mut flat_uploads_at_hb: usize = 0;
            let mut flat_upload_bytes_at_hb: u64 = self.client.upload_bytes_total();
            loop {
                check_cancelled(pass.cancel)?;
                let local_end = window_size.min(remaining_files.len());
                let has_more_local = local_end < remaining_files.len();
                let tentative_upper: Option<&str> = if has_more_local {
                    Some(remaining_files[local_end - 1].name.as_str())
                } else {
                    None
                };

                let mut window_baseline = self.store.list_direct_tracked_files_in_name_range(
                    root.id,
                    dir_box_id,
                    dir_rel,
                    prev_name_bound.as_deref(),
                    tentative_upper,
                    Some(window_size + 1),
                )?;
                let baseline_truncated = window_baseline.len() > window_size;
                if baseline_truncated {
                    window_baseline.truncate(window_size);
                }

                let (actual_upper, actual_local_count, is_final_window) = if baseline_truncated {
                    let cap_name = window_baseline.last().unwrap().name.clone();
                    let mut count = 0;
                    while count < local_end
                        && remaining_files[count].name.as_str() <= cap_name.as_str()
                    {
                        count += 1;
                    }
                    (Some(cap_name), count, false)
                } else {
                    (
                        tentative_upper.map(str::to_string),
                        local_end,
                        !has_more_local,
                    )
                };

                // Move this window out of `remaining_files` (zero cloning) so processed entries and
                // their `String` paths are freed immediately once each slice finishes uploading.
                let window_local: Vec<LocalSnapshotEntry> =
                    remaining_files.drain(..actual_local_count).collect();

                let window_case_collisions = if first_window {
                    initial_case_collisions
                } else {
                    0
                };

                let mut heavy_sink = DeferredHeavySliceSink::default();
                let mut fast_actions = 0usize;
                let mut fast_uploads = 0usize;
                if !window_local.is_empty()
                    || !window_baseline.is_empty()
                    || window_case_collisions > 0
                {
                    let rep = self
                        .reconcile_backup_unit_slice(BackupSliceRequest {
                            pass,
                            known_dir_ignore: Some(dir_ignore),
                            unit_baseline: window_baseline,
                            unit_local: window_local,
                            unreadable_prefixes,
                            folder_scope,
                            rejected_scope: RejectedScope::FilesInWindow {
                                dir_rel,
                                after: prev_name_bound.as_deref(),
                                up_to: actual_upper.as_deref(),
                            },
                            case_collisions_skipped: window_case_collisions,
                            remaining_delete_budget,
                            deferred_heavy_sink: Some(&mut heavy_sink),
                        })
                        .await?;
                    if let SyncRunReport::Completed {
                        actions_executed,
                        uploads,
                        ..
                    } = &rep
                    {
                        fast_actions = *actions_executed;
                        fast_uploads = *uploads;
                        if planned_ckpt.active_unit.is_some() {
                            planned_ckpt.active_unit_uploads =
                                planned_ckpt.active_unit_uploads.saturating_add(*uploads);
                        }
                    }
                    if let Some(breaker) = totals.add_completed(rep) {
                        return Ok(breaker);
                    }
                    if pass.yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                        pipeline
                            .yield_and_drain_in_flight(self, ckpt_key, pass.cancel)
                            .await?;
                        return Ok(totals.into_report());
                    }
                }

                if is_final_window {
                    drop(remaining_files);
                    if planned_ckpt.active_flat_dir.as_deref() == Some(dir_rel) {
                        planned_ckpt.active_flat_dir = None;
                        planned_ckpt.active_flat_file_cursor = None;
                    }
                    let final_cursor_with_uploads = final_dir_cursor.clone().map(|mut c| {
                        c.active_unit_uploads = planned_ckpt.active_unit_uploads;
                        c
                    });
                    pipeline
                        .enqueue_slice(
                            self,
                            ckpt_key,
                            PipelineEnqueueSlice {
                                tasks: heavy_sink.tasks,
                                cursor_after: final_cursor_with_uploads,
                                fast_actions_in_slice: fast_actions,
                                fast_uploads_in_slice: fast_uploads,
                                force_save: final_dir_cursor.is_some(),
                            },
                            pass.cancel,
                            pass.progress,
                        )
                        .await?;
                    if pass.yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                        pipeline
                            .yield_and_drain_in_flight(self, ckpt_key, pass.cancel)
                            .await?;
                        return Ok(totals.into_report());
                    }
                    break;
                }

                prev_name_bound = actual_upper;
                planned_ckpt.active_flat_dir = Some(dir_rel.to_string());
                planned_ckpt.active_flat_file_cursor = prev_name_bound.clone();
                pipeline
                    .enqueue_slice(
                        self,
                        ckpt_key,
                        PipelineEnqueueSlice {
                            tasks: heavy_sink.tasks,
                            cursor_after: Some(planned_ckpt.clone()),
                            fast_actions_in_slice: fast_actions,
                            fast_uploads_in_slice: fast_uploads,
                            force_save: true,
                        },
                        pass.cancel,
                        pass.progress,
                    )
                    .await?;
                maybe_shrink_remaining_dir_files(&mut remaining_files);
                trim_allocator_heap_with_store(Some(&self.store));
                first_window = false;

                let uploads_since_hb = totals.uploads.saturating_sub(flat_uploads_at_hb);
                let hb_elapsed = flat_last_hb.elapsed();
                if should_emit_upload_heartbeat(uploads_since_hb, hb_elapsed) {
                    let elapsed_secs = hb_elapsed.as_secs_f64().max(0.001);
                    let rate = uploads_since_hb as f64 / elapsed_secs;
                    let now_upload_bytes = self.client.upload_bytes_total();
                    let bytes_since_hb =
                        now_upload_bytes.saturating_sub(flat_upload_bytes_at_hb);
                    let mib_rate = (bytes_since_hb as f64 / (1024.0 * 1024.0)) / elapsed_secs;
                    tracing::info!(
                        root = %root.name,
                        flat_dir = if dir_rel.is_empty() { "<root>" } else { dir_rel },
                        dir_uploads = totals.uploads,
                        remaining_local_files = remaining_files.len(),
                        unit_uploads = planned_ckpt.active_unit_uploads,
                        files_per_sec = format_args!("{rate:.2}"),
                        mib_per_sec = format_args!("{mib_rate:.2}"),
                        "streaming flat-directory backup progress heartbeat"
                    );
                    flat_last_hb = std::time::Instant::now();
                    flat_uploads_at_hb = totals.uploads;
                    flat_upload_bytes_at_hb = now_upload_bytes;
                }

                if pass
                    .yield_probe
                    .is_some_and(|p| p.did_yield() || p.should_yield())
                {
                    pipeline
                        .yield_and_drain_in_flight(self, ckpt_key, pass.cancel)
                        .await?;
                    if let Some(p) = pass.yield_probe {
                        p.mark_yielded();
                    }
                    tracing::info!(
                        root = %root.name,
                        flat_dir = %dir_rel,
                        flat_cursor = ?pipeline.durable_ckpt().active_flat_file_cursor,
                        "yielding backup time-slice at mid-directory window checkpoint so queued sibling roots can sync"
                    );
                    return Ok(totals.into_report());
                }
            }

            Ok(totals.into_report())
        })
        .await
    }
}
