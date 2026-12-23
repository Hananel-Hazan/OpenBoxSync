use super::checkpoint::{
    BackupScanCheckpoint, BACKUP_CHECKPOINT_SAVE_ACTION_THRESHOLD, BACKUP_CHECKPOINT_SAVE_INTERVAL,
    LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL, MAX_QUEUED_HEAVY_TRANSFERS,
};
use super::context::{BackupPassContext, PipelineEnqueueSlice};
use crate::reconciler::executor::{
    execute_single_transfer_action, DeferredHeavyUploadTask, DirtyNameMapTracker,
    TransferActionContext, TransferOutcomeKind, UPLOAD_DB_BATCH_FLUSH_INTERVAL,
    UPLOAD_DB_BATCH_MAX_ITEMS,
};
use crate::reconciler::*;
use crate::safe_namemap::IncompatibleNamePolicy;
use crate::split_backup::OversizedFilePolicy;
use std::collections::VecDeque;
use tokio::task::JoinSet;

pub(super) struct PendingCheckpointSlice {
    pub(super) slice_id: u64,
    pub(super) cursor_after: BackupScanCheckpoint,
    pub(super) remaining_heavy: usize,
}

/// Cross-slice heavy-lane (`>= 20 MiB`) upload pipeline for streaming `BackupUploadOnly` runs.
///
/// Decouples multi-gigabyte chunked uploads from fast-lane (`< 20 MiB`) batches and directory scans
/// so all 4 fast-lane workers and 4 heavy-lane workers stay saturated concurrently, while advancing
/// the persisted SQLite `BackupScanCheckpoint` strictly in contiguous FIFO slice completion order.
pub(super) struct BackupHeavyTransferPipeline {
    root_id: i64,
    root_name: String,
    root_sync_mode: SyncMode,
    oversized_policy: OversizedFilePolicy,
    name_policy: IncompatibleNamePolicy,
    guard_reserved_namemap: bool,
    pub(super) yield_probe: Option<BackupYieldProbe>,
    root_box_folder_id: Arc<str>,
    root_dir: Arc<Path>,
    trust_inodes: bool,
    next_slice_id: u64,
    durable_ckpt: BackupScanCheckpoint,
    pub(super) pending_slices: VecDeque<PendingCheckpointSlice>,
    queued_heavy: VecDeque<(u64, DeferredHeavyUploadTask)>,
    pub(super) in_flight: JoinSet<(u64, Result<TransferOutcomeKind, ReconcileError>)>,
    pipeline_cancel: CancelSignal,
    _cancel_forwarder: Option<AbortHandleOnDrop>,
    max_heavy_spawned: usize,
    heavy_enqueued: Arc<AtomicUsize>,
    heavy_completed: Arc<AtomicUsize>,
    had_active_heavy_since_pool_trim: bool,
    pub(super) pending_upload_items: Vec<TrackedItem>,
    pending_upload_activities: Vec<NewActivityEntry>,
    pending_clear_rejected: Vec<String>,
    dirty_namemap_parents: DirtyNameMapTracker,
    last_upload_flush: std::time::Instant,
    last_ckpt_save: std::time::Instant,
    ckpt_dirty: bool,
    actions_since_ckpt: usize,
    total_actions_observed: usize,
    actions_at_last_sync_refresh: usize,
    last_sync_meta_refresh: Option<std::time::Instant>,
    consecutive_outage_errors: usize,
    saw_external_cancel: bool,
    db_flush_failed: bool,
    first_fatal_err: Option<ReconcileError>,
    completed_totals: SyncRunTotals,
    saw_rejected: bool,
}

impl BackupHeavyTransferPipeline {
    pub(super) fn new(
        engine: &SyncEngine,
        pass: BackupPassContext<'_>,
        initial_ckpt: BackupScanCheckpoint,
    ) -> Self {
        let root = pass.root;
        let oversized_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            engine
                .store
                .get_root_oversized_file_policy(root.id)
                .unwrap_or_default()
        } else {
            OversizedFilePolicy::Skip
        };
        let name_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            engine
                .store
                .get_root_incompatible_name_policy(root.id)
                .unwrap_or_default()
        } else {
            IncompatibleNamePolicy::Skip
        };
        let guard_reserved_namemap = root.sync_mode == SyncMode::BackupUploadOnly
            && (name_policy.is_safe_map()
                || engine
                    .store
                    .has_mapped_names_for_root(root.id)
                    .unwrap_or(false));
        let pipeline_cancel = CancelSignal::new();
        let cancel_forwarder = pass.cancel.map(|ext| {
            if ext.is_cancelled() {
                pipeline_cancel.cancel();
                AbortHandleOnDrop(None)
            } else {
                let ext_c = ext.clone();
                let pc_c = pipeline_cancel.clone();
                AbortHandleOnDrop(Some(tokio::spawn(async move {
                    ext_c.cancelled().await;
                    pc_c.cancel();
                })))
            }
        });
        let now = std::time::Instant::now();
        let max_heavy_spawned = engine
            .executor
            .config()
            .heavy_lane_workers
            .max(1)
            .saturating_mul(2);
        Self {
            root_id: root.id,
            root_name: root.name.clone(),
            root_sync_mode: root.sync_mode,
            oversized_policy,
            name_policy,
            guard_reserved_namemap,
            yield_probe: pass.yield_probe.cloned(),
            root_box_folder_id: Arc::from(root.box_folder_id.as_str()),
            root_dir: Arc::from(pass.root_dir),
            trust_inodes: pass.trust_inodes,
            next_slice_id: 1,
            durable_ckpt: initial_ckpt,
            pending_slices: VecDeque::new(),
            queued_heavy: VecDeque::new(),
            in_flight: JoinSet::new(),
            pipeline_cancel,
            _cancel_forwarder: cancel_forwarder,
            max_heavy_spawned,
            heavy_enqueued: Arc::new(AtomicUsize::new(0)),
            heavy_completed: Arc::new(AtomicUsize::new(0)),
            had_active_heavy_since_pool_trim: false,
            pending_upload_items: Vec::with_capacity(UPLOAD_DB_BATCH_MAX_ITEMS),
            pending_upload_activities: Vec::with_capacity(UPLOAD_DB_BATCH_MAX_ITEMS),
            pending_clear_rejected: Vec::new(),
            dirty_namemap_parents: DirtyNameMapTracker::new(root.id),
            last_upload_flush: now,
            last_ckpt_save: now,
            ckpt_dirty: false,
            actions_since_ckpt: 0,
            total_actions_observed: 0,
            actions_at_last_sync_refresh: 0,
            last_sync_meta_refresh: None,
            consecutive_outage_errors: 0,
            saw_external_cancel: false,
            db_flush_failed: false,
            first_fatal_err: None,
            completed_totals: SyncRunTotals::default(),
            saw_rejected: false,
        }
    }

    pub(super) fn durable_ckpt(&self) -> &BackupScanCheckpoint {
        &self.durable_ckpt
    }

    pub(super) fn take_totals_into(
        &mut self,
        dst: &mut SyncRunTotals,
        root_may_have_rejected: &mut bool,
    ) {
        let taken = std::mem::take(&mut self.completed_totals);
        dst.actions_executed += taken.actions_executed;
        dst.uploads += taken.uploads;
        dst.downloads += taken.downloads;
        dst.remote_moves += taken.remote_moves;
        dst.local_moves += taken.local_moves;
        dst.remote_deletes += taken.remote_deletes;
        dst.local_deletes += taken.local_deletes;
        dst.small_conflicts_resolved += taken.small_conflicts_resolved;
        dst.large_conflicts_flagged += taken.large_conflicts_flagged;
        dst.read_only_preserved += taken.read_only_preserved;
        dst.read_only_restored += taken.read_only_restored;
        dst.uploads_rejected += taken.uploads_rejected;
        dst.case_collisions_skipped += taken.case_collisions_skipped;
        if self.saw_rejected {
            *root_may_have_rejected = true;
        }
    }

    fn clear_unstarted_queued_heavy(&mut self) {
        let dropped = self.queued_heavy.len();
        if dropped > 0 {
            self.queued_heavy.clear();
            self.heavy_enqueued.fetch_sub(dropped, Ordering::Relaxed);
        }
    }

    fn did_yield(&self) -> bool {
        self.yield_probe
            .as_ref()
            .is_some_and(BackupYieldProbe::did_yield)
    }

    fn pump_spawns(&mut self, engine: &SyncEngine, progress: Option<&SyncProgressCallback>) {
        if self.pipeline_cancel.is_cancelled()
            || self.first_fatal_err.is_some()
            || self.saw_external_cancel
            || self.did_yield()
        {
            return;
        }
        while self.in_flight.len() < self.max_heavy_spawned {
            let Some((slice_id, task)) = self.queued_heavy.pop_front() else {
                break;
            };
            self.had_active_heavy_since_pool_trim = true;
            let action_label = match &task.action {
                SyncAction::UploadNewFile { local }
                | SyncAction::UploadFileVersion { local, .. } => {
                    format!("Uploading {}", local.rel_path)
                }
                _ => "Uploading large file".to_string(),
            };
            let exec = engine.executor.clone();
            let client = engine.client.clone();
            let store = Arc::clone(&engine.store);
            let transfer_cfg = engine.transfer_config.clone();
            let policy = engine.policy.clone();
            let root_id = self.root_id;
            let root_sync_mode = self.root_sync_mode;
            let oversized_policy = self.oversized_policy;
            let name_policy = self.name_policy;
            let guard_reserved_namemap = self.guard_reserved_namemap;
            let yield_probe_c = self.yield_probe.clone();
            let root_box_folder_id = Arc::clone(&self.root_box_folder_id);
            let root_dir = Arc::clone(&self.root_dir);
            let trust_inodes = self.trust_inodes;
            let local_write_hook = engine.local_write_hook.clone();
            let cancel_c = self.pipeline_cancel.clone();
            let progress_c = progress.cloned();
            let heavy_enq_c = Arc::clone(&self.heavy_enqueued);
            let heavy_done_c = Arc::clone(&self.heavy_completed);

            self.in_flight.spawn(async move {
                let cancel_for_lane = cancel_c.clone();
                let res = exec
                    .run_in_lane_cancellable(
                        TransferLane::Heavy,
                        Some(&cancel_for_lane),
                        || ReconcileError::Cancelled,
                        async move {
                            if cancel_c.is_cancelled() {
                                return Err(ReconcileError::Cancelled);
                            }
                            if yield_probe_c
                                .as_ref()
                                .is_some_and(BackupYieldProbe::did_yield)
                            {
                                return Ok(TransferOutcomeKind::YieldedSplitBackup);
                            }
                            let done_start = heavy_done_c.load(Ordering::Relaxed);
                            let tot_start = heavy_enq_c.load(Ordering::Relaxed).max(done_start + 1);
                            emit_progress(
                                progress_c.as_ref(),
                                action_label.clone(),
                                Some(done_start),
                                Some(tot_start),
                            );
                            let transfer_ctx = TransferActionContext {
                                client: &client,
                                store: &store,
                                transfer_config: &transfer_cfg,
                                policy: &policy,
                                root_id,
                                root_sync_mode,
                                root_box_folder_id: &root_box_folder_id,
                                root_dir: &root_dir,
                                folder_id_map: &task.folder_map,
                                existing_rejected_file_rels: &task.rejected_file_rels,
                                trust_inodes,
                                local_write_hook: local_write_hook.as_ref(),
                                oversized_policy,
                                name_policy,
                                guard_reserved_namemap,
                                cancel: Some(&cancel_c),
                                yield_probe: yield_probe_c.as_ref(),
                            };
                            let out =
                                execute_single_transfer_action(&transfer_ctx, task.action).await;
                            let done_after = heavy_done_c.fetch_add(1, Ordering::Relaxed) + 1;
                            let tot_after = heavy_enq_c.load(Ordering::Relaxed).max(done_after);
                            emit_progress(
                                progress_c.as_ref(),
                                action_label,
                                Some(done_after),
                                Some(tot_after),
                            );
                            out
                        },
                    )
                    .await;
                (slice_id, res)
            });
        }
    }

    fn flush_pending_db(&mut self, engine: &SyncEngine) -> Result<(), DbError> {
        if !self.pending_upload_items.is_empty() || !self.pending_upload_activities.is_empty() {
            let should_refresh_last_sync = self
                .last_sync_meta_refresh
                .is_none_or(|t| t.elapsed() >= LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL);
            let refresh_ts = should_refresh_last_sync
                .then(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            match engine.store.bulk_record_uploaded_items_with_last_sync(
                &self.pending_upload_items,
                &self.pending_upload_activities,
                refresh_ts.as_deref(),
            ) {
                Ok(()) => {
                    if should_refresh_last_sync {
                        self.actions_at_last_sync_refresh = self.total_actions_observed;
                        self.last_sync_meta_refresh = Some(std::time::Instant::now());
                    }
                    self.pending_upload_items.clear();
                    self.pending_upload_activities.clear();
                    self.last_upload_flush = std::time::Instant::now();
                }
                Err(db_err) => {
                    // Never clear `pending_upload_items` on DB failure, and prevent any
                    // subsequent checkpoint advance or persistence past unflushed rows.
                    self.db_flush_failed = true;
                    self.pipeline_cancel.cancel();
                    return Err(db_err);
                }
            }
        }
        if !self.pending_clear_rejected.is_empty() {
            let _ = engine
                .store
                .bulk_delete_rejected_uploads(self.root_id, &self.pending_clear_rejected);
            self.pending_clear_rejected.clear();
        }
        Ok(())
    }

    fn handle_join_error(&mut self, join_err: tokio::task::JoinError) {
        let err = if join_err.is_panic() {
            tracing::error!(
                root = %self.root_name,
                error = %join_err,
                "heavy backup transfer worker task panicked; aborting pipeline"
            );
            ReconcileError::Io(io::Error::other(format!(
                "heavy backup transfer worker task panicked: {join_err}"
            )))
        } else {
            tracing::warn!(
                root = %self.root_name,
                error = %join_err,
                "heavy backup transfer worker task aborted unexpectedly; cancelling pipeline"
            );
            ReconcileError::Io(io::Error::other(format!(
                "heavy backup transfer worker task aborted: {join_err}"
            )))
        };
        if self.first_fatal_err.is_none() {
            self.first_fatal_err = Some(err);
        }
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
    }

    /// Releases recycled `8 MiB` chunk upload buffers and triggers cross-thread mimalloc purging
    /// the moment a heavy-lane burst finishes draining to zero active/queued tasks — preventing
    /// pooled buffers from remaining pinned in RSS during subsequent hours of small-file syncing.
    fn release_pools_if_heavy_drained_idle(&mut self) {
        if self.had_active_heavy_since_pool_trim
            && self.in_flight.is_empty()
            && self.queued_heavy.is_empty()
        {
            self.had_active_heavy_since_pool_trim = false;
            release_idle_transfer_pools_and_trim_heap();
        }
    }

    pub(super) fn handle_joined_result(
        &mut self,
        engine: &SyncEngine,
        slice_id: u64,
        res: Result<TransferOutcomeKind, ReconcileError>,
        ext_cancel: Option<&CancelSignal>,
    ) {
        match res {
            Err(err) if is_api_cancelled_error(&err) => {
                if !matches!(err, ReconcileError::Cancelled)
                    || ext_cancel.is_some_and(CancelSignal::is_cancelled)
                {
                    self.saw_external_cancel = true;
                    self.pipeline_cancel.cancel();
                }
            }
            Err(err) => {
                if is_immediate_batch_abort_error(&err) {
                    tracing::warn!(
                        root = %self.root_name,
                        error = %err,
                        "aborting heavy backup pipeline after non-recoverable auth/database/safety error"
                    );
                    self.pipeline_cancel.cancel();
                } else if is_outage_streak_error(&err) {
                    self.consecutive_outage_errors += 1;
                    if self.consecutive_outage_errors >= CONSECUTIVE_OUTAGE_ERRORS_ABORT_THRESHOLD {
                        tracing::warn!(
                            root = %self.root_name,
                            consecutive_errors = self.consecutive_outage_errors,
                            error = %err,
                            "aborting heavy backup pipeline after consecutive network/server failures"
                        );
                        self.pipeline_cancel.cancel();
                    }
                }
                if self.first_fatal_err.is_none() {
                    self.first_fatal_err = Some(err);
                }
            }
            Ok(kind) => {
                self.consecutive_outage_errors = 0;
                if !matches!(kind, TransferOutcomeKind::YieldedSplitBackup) {
                    if let Ok(idx) = self
                        .pending_slices
                        .binary_search_by_key(&slice_id, |s| s.slice_id)
                    {
                        self.pending_slices[idx].remaining_heavy =
                            self.pending_slices[idx].remaining_heavy.saturating_sub(1);
                    }
                }
                match kind {
                    TransferOutcomeKind::Uploaded {
                        namemap_dirty_parent,
                    } => {
                        self.completed_totals.uploads += 1;
                        self.completed_totals.actions_executed += 1;
                        self.actions_since_ckpt += 1;
                        self.total_actions_observed += 1;
                        if let Some((pid, prel)) = namemap_dirty_parent {
                            self.dirty_namemap_parents.mark(&engine.store, pid, prel);
                        }
                    }
                    TransferOutcomeKind::UploadedBatched {
                        tracked,
                        activity,
                        clear_rejected_rel,
                        namemap_dirty_parent,
                    } => {
                        self.completed_totals.uploads += 1;
                        self.completed_totals.actions_executed += 1;
                        self.actions_since_ckpt += 1;
                        self.total_actions_observed += 1;
                        if let Some((pid, prel)) = namemap_dirty_parent {
                            self.dirty_namemap_parents.mark(&engine.store, pid, prel);
                        }
                        self.pending_upload_items.push(*tracked);
                        self.pending_upload_activities.push(*activity);
                        if let Some(rej_rel) = clear_rejected_rel {
                            self.pending_clear_rejected.push(rej_rel);
                        }
                        if self.pending_upload_items.len() >= UPLOAD_DB_BATCH_MAX_ITEMS
                            || self.last_upload_flush.elapsed() >= UPLOAD_DB_BATCH_FLUSH_INTERVAL
                        {
                            if let Err(db_err) = self.flush_pending_db(engine) {
                                if self.first_fatal_err.is_none() {
                                    self.first_fatal_err = Some(ReconcileError::Db(db_err));
                                }
                            }
                        }
                    }
                    TransferOutcomeKind::UploadRejected => {
                        self.completed_totals.uploads_rejected += 1;
                        self.saw_rejected = true;
                    }
                    TransferOutcomeKind::AdoptedExisting {
                        namemap_dirty_parent,
                    } => {
                        self.completed_totals.actions_executed += 1;
                        self.actions_since_ckpt += 1;
                        self.total_actions_observed += 1;
                        if let Some((pid, prel)) = namemap_dirty_parent {
                            self.dirty_namemap_parents.mark(&engine.store, pid, prel);
                        }
                    }
                    TransferOutcomeKind::SkippedTransientLocal => {}
                    TransferOutcomeKind::YieldedSplitBackup => {
                        self.clear_unstarted_queued_heavy();
                        if let Some(ref p) = self.yield_probe {
                            p.mark_yielded();
                        }
                    }
                    TransferOutcomeKind::Downloaded
                    | TransferOutcomeKind::SmallConflictResolved { .. }
                    | TransferOutcomeKind::LargeConflictFlagged
                    | TransferOutcomeKind::ReadOnlyPreserved => {
                        self.completed_totals.actions_executed += 1;
                        self.total_actions_observed += 1;
                    }
                }
            }
        }
    }

    fn persist_dirty_namemap_parents_best_effort(&mut self, engine: &SyncEngine) {
        self.dirty_namemap_parents
            .persist_all_best_effort(&engine.store);
    }

    async fn flush_dirty_namemap_parents_now(
        &mut self,
        engine: &SyncEngine,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        if self.dirty_namemap_parents.is_empty() {
            return Ok(());
        }
        if self.pipeline_cancel.is_cancelled()
            || self.saw_external_cancel
            || ext_cancel.is_some_and(CancelSignal::is_cancelled)
        {
            self.persist_dirty_namemap_parents_best_effort(engine);
            return Ok(());
        }
        let dirty = self.dirty_namemap_parents.take_all();
        let rej = engine
            .flush_dirty_namemap_parents(self.root_id, &self.root_dir, dirty, ext_cancel)
            .await?;
        if rej > 0 {
            self.completed_totals.uploads_rejected += rej;
            self.saw_rejected = true;
        }
        Ok(())
    }

    pub(super) async fn advance_contiguous_cursor(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        force_save: bool,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        if self.db_flush_failed {
            return Ok(());
        }
        let has_ready_slices = self
            .pending_slices
            .front()
            .is_some_and(|front| front.remaining_heavy == 0);
        let save_due = (self.ckpt_dirty || has_ready_slices)
            && (force_save
                || self.actions_since_ckpt >= BACKUP_CHECKPOINT_SAVE_ACTION_THRESHOLD
                || self.last_ckpt_save.elapsed() >= BACKUP_CHECKPOINT_SAVE_INTERVAL);

        // Flush pending `tracked_items` rows BEFORE advancing `durable_ckpt` or persisting any
        // checkpoint so SQLite and the durable scan cursor can never drift on DB flush failure.
        if force_save || save_due || (has_ready_slices && !self.pending_upload_items.is_empty()) {
            if let Err(db_err) = self.flush_pending_db(engine) {
                if self.first_fatal_err.is_none() {
                    self.first_fatal_err = Some(ReconcileError::Db(db_err));
                }
                return Ok(());
            }
        }

        let mut advanced = false;
        while self
            .pending_slices
            .front()
            .is_some_and(|front| front.remaining_heavy == 0)
        {
            if let Some(done) = self.pending_slices.pop_front() {
                self.durable_ckpt = done.cursor_after;
                advanced = true;
            }
        }
        if advanced {
            self.ckpt_dirty = true;
        }
        if self.ckpt_dirty
            && (force_save
                || self.actions_since_ckpt >= BACKUP_CHECKPOINT_SAVE_ACTION_THRESHOLD
                || self.last_ckpt_save.elapsed() >= BACKUP_CHECKPOINT_SAVE_INTERVAL)
        {
            self.flush_dirty_namemap_parents_now(engine, ext_cancel)
                .await?;
            engine.save_backup_checkpoint(ckpt_key, &self.durable_ckpt)?;
            self.maybe_refresh_persisted_last_sync(engine, force_save);
            self.ckpt_dirty = false;
            self.actions_since_ckpt = 0;
            self.last_ckpt_save = std::time::Instant::now();
        } else if force_save {
            self.flush_dirty_namemap_parents_now(engine, ext_cancel)
                .await?;
            self.maybe_refresh_persisted_last_sync(engine, true);
        }
        Ok(())
    }

    fn maybe_refresh_persisted_last_sync(&mut self, engine: &SyncEngine, force: bool) {
        if self.total_actions_observed > self.actions_at_last_sync_refresh
            && (force
                || self
                    .last_sync_meta_refresh
                    .is_none_or(|t| t.elapsed() >= LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL))
        {
            let now_ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let _ = engine.store.set_persisted_last_sync_at(&now_ts);
            self.actions_at_last_sync_refresh = self.total_actions_observed;
            self.last_sync_meta_refresh = Some(std::time::Instant::now());
        }
    }

    async fn poll_completed_nonblocking(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        while let Some(joined) = self.in_flight.try_join_next() {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        self.advance_contiguous_cursor(engine, ckpt_key, false, ext_cancel)
            .await?;
        self.release_pools_if_heavy_drained_idle();
        Ok(())
    }

    async fn check_error_and_unwind_if_needed(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        if !self.saw_external_cancel
            && self.first_fatal_err.is_none()
            && !ext_cancel.is_some_and(CancelSignal::is_cancelled)
        {
            return Ok(());
        }
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
        while let Some(joined) = self.in_flight.join_next().await {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(engine) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        self.persist_dirty_namemap_parents_best_effort(engine);
        if !self.db_flush_failed {
            let _ = self
                .advance_contiguous_cursor(engine, ckpt_key, true, ext_cancel)
                .await;
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel || ext_cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    pub(super) async fn enqueue_slice(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        slice: PipelineEnqueueSlice,
        ext_cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(), ReconcileError> {
        let PipelineEnqueueSlice {
            tasks,
            cursor_after,
            fast_actions_in_slice,
            force_save,
        } = slice;
        self.actions_since_ckpt += fast_actions_in_slice;
        self.total_actions_observed += fast_actions_in_slice;
        self.poll_completed_nonblocking(engine, ckpt_key, ext_cancel)
            .await?;
        self.check_error_and_unwind_if_needed(engine, ckpt_key, ext_cancel)
            .await?;

        let slice_id = self.next_slice_id;
        self.next_slice_id += 1;
        let heavy_count = tasks.len();
        if heavy_count > 0 {
            self.heavy_enqueued
                .fetch_add(heavy_count, Ordering::Relaxed);
        }
        for task in tasks {
            self.queued_heavy.push_back((slice_id, task));
        }
        if let Some(cursor) = cursor_after {
            self.pending_slices.push_back(PendingCheckpointSlice {
                slice_id,
                cursor_after: cursor,
                remaining_heavy: heavy_count,
            });
            self.advance_contiguous_cursor(engine, ckpt_key, force_save, ext_cancel)
                .await?;
        }
        self.pump_spawns(engine, progress);

        while self.queued_heavy.len() >= MAX_QUEUED_HEAVY_TRANSFERS
            && self.first_fatal_err.is_none()
            && !self.saw_external_cancel
            && !ext_cancel.is_some_and(CancelSignal::is_cancelled)
            && !self.did_yield()
        {
            let Some(joined) = self.in_flight.join_next().await else {
                break;
            };
            match joined {
                Ok((done_slice_id, res)) => {
                    self.handle_joined_result(engine, done_slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
            self.advance_contiguous_cursor(engine, ckpt_key, false, ext_cancel)
                .await?;
            self.pump_spawns(engine, progress);
        }

        self.check_error_and_unwind_if_needed(engine, ckpt_key, ext_cancel)
            .await
    }

    pub(super) async fn drain_all(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(), ReconcileError> {
        loop {
            if ext_cancel.is_some_and(CancelSignal::is_cancelled) {
                self.saw_external_cancel = true;
                self.pipeline_cancel.cancel();
            }
            if !self.pipeline_cancel.is_cancelled()
                && self.first_fatal_err.is_none()
                && !self.saw_external_cancel
                && !self.did_yield()
            {
                self.pump_spawns(engine, progress);
            } else {
                self.clear_unstarted_queued_heavy();
            }
            let Some(joined) = self.in_flight.join_next().await else {
                break;
            };
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
            self.advance_contiguous_cursor(engine, ckpt_key, false, ext_cancel)
                .await?;
        }
        if let Err(db_err) = self.flush_pending_db(engine) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        if !self.db_flush_failed {
            self.advance_contiguous_cursor(engine, ckpt_key, true, ext_cancel)
                .await?;
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel || ext_cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    /// Drops unstarted queued heavy uploads, finishes ONLY the `<= max_heavy_spawned` currently
    /// spawned uploads so zero uploaded bytes are wasted, flushes `tracked_items`, and persists
    /// the highest contiguous `BackupScanCheckpoint` for cooperative root rotation.
    pub(super) async fn yield_and_drain_in_flight(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        self.clear_unstarted_queued_heavy();
        let mut drained_heavy_uploads = 0usize;
        while let Some(joined) = self.in_flight.join_next().await {
            if ext_cancel.is_some_and(CancelSignal::is_cancelled) {
                self.saw_external_cancel = true;
                self.pipeline_cancel.cancel();
            }
            match joined {
                Ok((slice_id, res)) => {
                    let prev_uploads = self.completed_totals.uploads;
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                    drained_heavy_uploads +=
                        self.completed_totals.uploads.saturating_sub(prev_uploads);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(engine) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        if !self.db_flush_failed {
            self.advance_contiguous_cursor(engine, ckpt_key, true, ext_cancel)
                .await?;
            if !self.db_flush_failed {
                if drained_heavy_uploads > 0 {
                    self.durable_ckpt.active_unit_uploads = self
                        .durable_ckpt
                        .active_unit_uploads
                        .saturating_add(drained_heavy_uploads);
                }
                engine.save_backup_checkpoint(ckpt_key, &self.durable_ckpt)?;
                self.ckpt_dirty = false;
            }
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel || ext_cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    pub(super) async fn abort_and_flush_best_effort(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) {
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
        while let Some(joined) = self.in_flight.join_next().await {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(engine) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        self.persist_dirty_namemap_parents_best_effort(engine);
        if !self.db_flush_failed {
            let _ = self
                .advance_contiguous_cursor(engine, ckpt_key, true, ext_cancel)
                .await;
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
    }
}
