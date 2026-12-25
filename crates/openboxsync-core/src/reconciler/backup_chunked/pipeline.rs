use super::checkpoint::{
    save_backup_checkpoint_with_store, BackupScanCheckpoint,
    BACKUP_CHECKPOINT_SAVE_ACTION_THRESHOLD, BACKUP_CHECKPOINT_SAVE_INTERVAL,
    LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL, MAX_QUEUED_HEAVY_TRANSFERS,
};
use super::context::{BackupPassContext, PipelineEnqueueSlice};
use crate::reconciler::executor::{
    execute_single_transfer_action, flush_dirty_namemap_parents_with_handles,
    DeferredHeavyUploadTask, DirtyNameMapTracker, TransferActionContext, TransferOutcomeKind,
    UPLOAD_DB_BATCH_FLUSH_INTERVAL, UPLOAD_DB_BATCH_MAX_ITEMS,
};
use crate::reconciler::*;
use crate::safe_namemap::IncompatibleNamePolicy;
use crate::split_backup::OversizedFilePolicy;
use std::collections::VecDeque;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

const PIPELINE_BACKGROUND_FLUSH_TICK: Duration = Duration::from_secs(5);

pub(super) struct PendingCheckpointSlice {
    pub(super) slice_id: u64,
    pub(super) cursor_after: BackupScanCheckpoint,
    pub(super) remaining_heavy: usize,
    pub(super) fast_uploads: usize,
}

#[derive(Clone)]
struct HeavyPipelineEngineHandle {
    executor: TwoLaneExecutor,
    client: BoxApiClient,
    store: Arc<StateStore>,
    transfer_config: TransferConfig,
    policy: ReconcilePolicy,
    local_write_hook: Option<LocalWriteHook>,
}

impl HeavyPipelineEngineHandle {
    fn from_engine(engine: &SyncEngine) -> Self {
        Self {
            executor: engine.executor.clone(),
            client: engine.client.clone(),
            store: Arc::clone(&engine.store),
            transfer_config: engine.transfer_config.clone(),
            policy: engine.policy.clone(),
            local_write_hook: engine.local_write_hook.clone(),
        }
    }
}

pub(super) struct PipelineWorkerState {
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
    initial_active_unit_uploads: usize,
    committed_fast_uploads: usize,
    committed_heavy_uploads: usize,
    durable_ckpt: BackupScanCheckpoint,
    pub(super) pending_slices: VecDeque<PendingCheckpointSlice>,
    queued_heavy: VecDeque<(u64, DeferredHeavyUploadTask)>,
    pub(super) in_flight: JoinSet<(u64, Result<TransferOutcomeKind, ReconcileError>)>,
    pipeline_cancel: CancelSignal,
    _cancel_forwarder: Option<AbortHandleOnDrop>,
    ext_cancel: Option<CancelSignal>,
    progress: Option<SyncProgressCallback>,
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
    saw_skipped_transient_local: bool,
}

struct DriverDeltaReply {
    totals: SyncRunTotals,
    saw_rejected: bool,
    durable_ckpt: BackupScanCheckpoint,
    result: Result<(), ReconcileError>,
}

enum PipelineDriverCmd {
    EnqueueSlice {
        slice: Box<PipelineEnqueueSlice>,
        ckpt_key: Option<String>,
        progress: Option<SyncProgressCallback>,
        reply: oneshot::Sender<DriverDeltaReply>,
    },
    AdvanceCursor {
        ckpt_key: Option<String>,
        force_save: bool,
        reply: oneshot::Sender<DriverDeltaReply>,
    },
    DrainAll {
        ckpt_key: Option<String>,
        progress: Option<SyncProgressCallback>,
        reply: oneshot::Sender<Result<(), ReconcileError>>,
    },
    YieldAndDrain {
        ckpt_key: Option<String>,
        reply: oneshot::Sender<Result<(), ReconcileError>>,
    },
    AbortAndFlush {
        ckpt_key: Option<String>,
        reply: oneshot::Sender<()>,
    },
}

struct BackgroundPipelineHandle {
    cmd_tx: mpsc::UnboundedSender<PipelineDriverCmd>,
    driver: Option<JoinHandle<Box<PipelineWorkerState>>>,
    pipeline_cancel: CancelSignal,
    last_durable_ckpt: BackupScanCheckpoint,
}

impl Drop for BackgroundPipelineHandle {
    fn drop(&mut self) {
        if let Some(handle) = self.driver.take() {
            self.pipeline_cancel.cancel();
            handle.abort();
        }
    }
}

enum PipelineBackend {
    /// Zero-overhead synchronous mode used while no heavy (`>= 20 MiB`) upload has been queued yet
    /// (e.g., millions of small files), and restored once the background driver finishes draining.
    Inline(Box<PipelineWorkerState>),
    /// Active background Tokio driver that continuously pumps `queued_heavy` -> `in_flight` and
    /// flushes `tracked_items` + `BackupScanCheckpoint` in real time while the fast lane uploads
    /// multi-minute small-file windows.
    Background(BackgroundPipelineHandle),
}

/// Cross-slice heavy-lane (`>= 20 MiB`) upload pipeline for streaming `BackupUploadOnly` runs.
///
/// Decouples multi-gigabyte chunked uploads from fast-lane (`< 20 MiB`) batches and directory scans
/// so fast-lane workers and heavy-lane workers stay saturated concurrently even across multi-minute
/// small-file flat directories, while advancing the persisted SQLite `BackupScanCheckpoint`
/// strictly in contiguous FIFO slice completion order.
pub(super) struct BackupHeavyTransferPipeline {
    pub(super) yield_probe: Option<BackupYieldProbe>,
    backend: PipelineBackend,
    cached_totals: SyncRunTotals,
    cached_saw_rejected: bool,
}

impl BackupHeavyTransferPipeline {
    pub(super) fn new(
        engine: &SyncEngine,
        pass: BackupPassContext<'_>,
        initial_ckpt: BackupScanCheckpoint,
    ) -> Self {
        let state = Box::new(PipelineWorkerState::new(engine, pass, initial_ckpt));
        Self {
            yield_probe: pass.yield_probe.cloned(),
            backend: PipelineBackend::Inline(state),
            cached_totals: SyncRunTotals::default(),
            cached_saw_rejected: false,
        }
    }

    pub(super) fn durable_ckpt(&self) -> &BackupScanCheckpoint {
        match &self.backend {
            PipelineBackend::Inline(state) => &state.durable_ckpt,
            PipelineBackend::Background(bg) => &bg.last_durable_ckpt,
        }
    }

    pub(super) fn take_totals_into(
        &mut self,
        dst: &mut SyncRunTotals,
        root_may_have_rejected: &mut bool,
    ) {
        if let PipelineBackend::Inline(state) = &mut self.backend {
            merge_totals(
                &mut self.cached_totals,
                std::mem::take(&mut state.completed_totals),
            );
            if state.saw_rejected {
                self.cached_saw_rejected = true;
            }
        }
        merge_totals(dst, std::mem::take(&mut self.cached_totals));
        if self.cached_saw_rejected {
            *root_may_have_rejected = true;
        }
    }

    fn ensure_background_driver(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
    ) -> &mut BackgroundPipelineHandle {
        if matches!(self.backend, PipelineBackend::Inline(_)) {
            let placeholder = PipelineBackend::Background(BackgroundPipelineHandle {
                cmd_tx: mpsc::unbounded_channel().0,
                driver: None,
                pipeline_cancel: CancelSignal::new(),
                last_durable_ckpt: BackupScanCheckpoint::default(),
            });
            let prev = std::mem::replace(&mut self.backend, placeholder);
            let PipelineBackend::Inline(state) = prev else {
                unreachable!()
            };
            let pipeline_cancel = state.pipeline_cancel.clone();
            let last_durable_ckpt = state.durable_ckpt.clone();
            let handles = HeavyPipelineEngineHandle::from_engine(engine);
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let driver = tokio::spawn(run_background_pipeline_driver(
                state,
                handles,
                ckpt_key.map(str::to_string),
                cmd_rx,
            ));
            self.backend = PipelineBackend::Background(BackgroundPipelineHandle {
                cmd_tx,
                driver: Some(driver),
                pipeline_cancel,
                last_durable_ckpt,
            });
        }
        match &mut self.backend {
            PipelineBackend::Background(bg) => bg,
            PipelineBackend::Inline(_) => unreachable!(),
        }
    }

    fn apply_driver_delta(&mut self, delta: DriverDeltaReply) -> Result<(), ReconcileError> {
        merge_totals(&mut self.cached_totals, delta.totals);
        if delta.saw_rejected {
            self.cached_saw_rejected = true;
        }
        if let PipelineBackend::Background(bg) = &mut self.backend {
            bg.last_durable_ckpt = delta.durable_ckpt;
        }
        delta.result
    }

    async fn reclaim_driver_to_inline(
        &mut self,
        mut bg: BackgroundPipelineHandle,
        fallback_state_err: Option<ReconcileError>,
    ) -> Result<(), ReconcileError> {
        let joined = match bg.driver.take() {
            Some(handle) => handle.await,
            None => {
                return fallback_state_err.map_or(Ok(()), Err);
            }
        };
        match joined {
            Ok(mut state) => {
                merge_totals(
                    &mut self.cached_totals,
                    std::mem::take(&mut state.completed_totals),
                );
                if state.saw_rejected {
                    self.cached_saw_rejected = true;
                }
                self.backend = PipelineBackend::Inline(state);
                fallback_state_err.map_or(Ok(()), Err)
            }
            Err(join_err) => Err(fallback_state_err.unwrap_or_else(|| {
                ReconcileError::Io(io::Error::other(format!(
                    "heavy backup pipeline driver task failed: {join_err}"
                )))
            })),
        }
    }

    pub(super) async fn advance_contiguous_cursor(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        force_save: bool,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        match &mut self.backend {
            PipelineBackend::Inline(state) => {
                if let Some(ext) = ext_cancel {
                    state.ext_cancel = Some(ext.clone());
                }
                let handles = HeavyPipelineEngineHandle::from_engine(engine);
                if let Err(err) = state
                    .advance_contiguous_cursor(&handles, ckpt_key, force_save)
                    .await
                {
                    state.record_fatal_and_cancel(err);
                }
                state
                    .check_error_and_unwind_if_needed(&handles, ckpt_key)
                    .await
            }
            PipelineBackend::Background(bg) => {
                let (tx, rx) = oneshot::channel();
                if bg
                    .cmd_tx
                    .send(PipelineDriverCmd::AdvanceCursor {
                        ckpt_key: ckpt_key.map(str::to_string),
                        force_save,
                        reply: tx,
                    })
                    .is_err()
                {
                    return Err(ReconcileError::Io(io::Error::other(
                        "heavy backup pipeline driver exited unexpectedly",
                    )));
                }
                let delta = rx.await.map_err(|_| {
                    ReconcileError::Io(io::Error::other(
                        "heavy backup pipeline driver closed before advancing checkpoint",
                    ))
                })?;
                self.apply_driver_delta(delta)
            }
        }
    }

    pub(super) async fn enqueue_slice(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        slice: PipelineEnqueueSlice,
        ext_cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(), ReconcileError> {
        if let PipelineBackend::Inline(state) = &mut self.backend {
            if let Some(ext) = ext_cancel {
                state.ext_cancel = Some(ext.clone());
            }
            if let Some(prog) = progress {
                state.progress = Some(prog.clone());
            }
            if slice.tasks.is_empty() && state.queued_heavy.is_empty() && state.in_flight.is_empty()
            {
                let handles = HeavyPipelineEngineHandle::from_engine(engine);
                return state.enqueue_slice(&handles, ckpt_key, slice).await;
            }
        }

        let bg = self.ensure_background_driver(engine, ckpt_key);
        let (tx, rx) = oneshot::channel();
        if bg
            .cmd_tx
            .send(PipelineDriverCmd::EnqueueSlice {
                slice: Box::new(slice),
                ckpt_key: ckpt_key.map(str::to_string),
                progress: progress.cloned(),
                reply: tx,
            })
            .is_err()
        {
            return Err(ReconcileError::Io(io::Error::other(
                "heavy backup pipeline driver exited unexpectedly",
            )));
        }
        let delta = rx.await.map_err(|_| {
            ReconcileError::Io(io::Error::other(
                "heavy backup pipeline driver closed before acknowledging slice",
            ))
        })?;
        self.apply_driver_delta(delta)
    }

    pub(super) async fn drain_all(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(), ReconcileError> {
        if matches!(self.backend, PipelineBackend::Inline(_)) {
            let PipelineBackend::Inline(state) = &mut self.backend else {
                unreachable!()
            };
            if let Some(ext) = ext_cancel {
                state.ext_cancel = Some(ext.clone());
            }
            if let Some(prog) = progress {
                state.progress = Some(prog.clone());
            }
            let handles = HeavyPipelineEngineHandle::from_engine(engine);
            return state.drain_all(&handles, ckpt_key).await;
        }
        let placeholder = PipelineBackend::Background(BackgroundPipelineHandle {
            cmd_tx: mpsc::unbounded_channel().0,
            driver: None,
            pipeline_cancel: CancelSignal::new(),
            last_durable_ckpt: self.durable_ckpt().clone(),
        });
        let prev = std::mem::replace(&mut self.backend, placeholder);
        let PipelineBackend::Background(bg) = prev else {
            unreachable!()
        };
        let (tx, rx) = oneshot::channel();
        let send_ok = bg
            .cmd_tx
            .send(PipelineDriverCmd::DrainAll {
                ckpt_key: ckpt_key.map(str::to_string),
                progress: progress.cloned(),
                reply: tx,
            })
            .is_ok();
        let cmd_res = if send_ok {
            rx.await.unwrap_or_else(|_| {
                Err(ReconcileError::Io(io::Error::other(
                    "heavy backup pipeline driver closed during drain",
                )))
            })
        } else {
            Err(ReconcileError::Io(io::Error::other(
                "heavy backup pipeline driver exited before drain",
            )))
        };
        self.reclaim_driver_to_inline(bg, cmd_res.err()).await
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
        if matches!(self.backend, PipelineBackend::Inline(_)) {
            let PipelineBackend::Inline(state) = &mut self.backend else {
                unreachable!()
            };
            if let Some(ext) = ext_cancel {
                state.ext_cancel = Some(ext.clone());
            }
            let handles = HeavyPipelineEngineHandle::from_engine(engine);
            return state.yield_and_drain_in_flight(&handles, ckpt_key).await;
        }
        let placeholder = PipelineBackend::Background(BackgroundPipelineHandle {
            cmd_tx: mpsc::unbounded_channel().0,
            driver: None,
            pipeline_cancel: CancelSignal::new(),
            last_durable_ckpt: self.durable_ckpt().clone(),
        });
        let prev = std::mem::replace(&mut self.backend, placeholder);
        let PipelineBackend::Background(bg) = prev else {
            unreachable!()
        };
        let (tx, rx) = oneshot::channel();
        let send_ok = bg
            .cmd_tx
            .send(PipelineDriverCmd::YieldAndDrain {
                ckpt_key: ckpt_key.map(str::to_string),
                reply: tx,
            })
            .is_ok();
        let cmd_res = if send_ok {
            rx.await.unwrap_or_else(|_| {
                Err(ReconcileError::Io(io::Error::other(
                    "heavy backup pipeline driver closed during yield drain",
                )))
            })
        } else {
            Err(ReconcileError::Io(io::Error::other(
                "heavy backup pipeline driver exited before yield drain",
            )))
        };
        self.reclaim_driver_to_inline(bg, cmd_res.err()).await
    }

    pub(super) async fn abort_and_flush_best_effort(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) {
        if matches!(self.backend, PipelineBackend::Inline(_)) {
            let PipelineBackend::Inline(state) = &mut self.backend else {
                unreachable!()
            };
            if let Some(ext) = ext_cancel {
                state.ext_cancel = Some(ext.clone());
            }
            let handles = HeavyPipelineEngineHandle::from_engine(engine);
            state.abort_and_flush_best_effort(&handles, ckpt_key).await;
            return;
        }
        let placeholder = PipelineBackend::Background(BackgroundPipelineHandle {
            cmd_tx: mpsc::unbounded_channel().0,
            driver: None,
            pipeline_cancel: CancelSignal::new(),
            last_durable_ckpt: self.durable_ckpt().clone(),
        });
        let prev = std::mem::replace(&mut self.backend, placeholder);
        let PipelineBackend::Background(bg) = prev else {
            unreachable!()
        };
        let (tx, rx) = oneshot::channel();
        // Signal immediate cancellation so any in-flight Box HTTP namemap flush or heavy upload
        // unwinds right away instead of blocking `AbortAndFlush` until network retries finish.
        bg.pipeline_cancel.cancel();
        if bg
            .cmd_tx
            .send(PipelineDriverCmd::AbortAndFlush {
                ckpt_key: ckpt_key.map(str::to_string),
                reply: tx,
            })
            .is_ok()
        {
            let _ = rx.await;
        }
        let _ = self.reclaim_driver_to_inline(bg, None).await;
    }

    #[cfg(test)]
    pub(super) fn inline_state_mut(&mut self) -> &mut PipelineWorkerState {
        match &mut self.backend {
            PipelineBackend::Inline(state) => state,
            PipelineBackend::Background(_) => {
                panic!("inline_state_mut called while background driver is active")
            }
        }
    }

    #[cfg(test)]
    pub(super) fn is_background_active(&self) -> bool {
        matches!(self.backend, PipelineBackend::Background(_))
    }

    #[cfg(test)]
    pub(super) fn handle_joined_result_for_test(
        &mut self,
        engine: &SyncEngine,
        slice_id: u64,
        res: Result<TransferOutcomeKind, ReconcileError>,
        ext_cancel: Option<&CancelSignal>,
    ) {
        let handles = HeavyPipelineEngineHandle::from_engine(engine);
        let state = self.inline_state_mut();
        if let Some(ext) = ext_cancel {
            state.ext_cancel = Some(ext.clone());
        }
        state.handle_joined_result(&handles, slice_id, res);
    }
}

fn merge_totals(dst: &mut SyncRunTotals, taken: SyncRunTotals) {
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
}

async fn run_background_pipeline_driver(
    mut state: Box<PipelineWorkerState>,
    handles: HeavyPipelineEngineHandle,
    mut active_ckpt_key: Option<String>,
    mut cmd_rx: mpsc::UnboundedReceiver<PipelineDriverCmd>,
) -> Box<PipelineWorkerState> {
    let mut flush_tick = tokio::time::interval(PIPELINE_BACKGROUND_FLUSH_TICK);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so the timer fires 5s from startup.
    flush_tick.tick().await;

    loop {
        if state
            .ext_cancel
            .as_ref()
            .is_some_and(CancelSignal::is_cancelled)
        {
            state.saw_external_cancel = true;
            state.pipeline_cancel.cancel();
            state.clear_unstarted_queued_heavy();
        }
        let has_pending_flush = (!state.pending_upload_items.is_empty() || state.ckpt_dirty)
            && !state.db_flush_failed
            && state.first_fatal_err.is_none();

        tokio::select! {
            biased;
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    None => {
                        state
                            .abort_and_flush_best_effort(&handles, active_ckpt_key.as_deref())
                            .await;
                        break;
                    }
                    Some(PipelineDriverCmd::EnqueueSlice {
                        slice,
                        ckpt_key,
                        progress,
                        reply,
                    }) => {
                        if ckpt_key.is_some() {
                            active_ckpt_key = ckpt_key;
                        }
                        if progress.is_some() {
                            state.progress = progress;
                        }
                        let result = state
                            .enqueue_slice(&handles, active_ckpt_key.as_deref(), *slice)
                            .await;
                        let delta = DriverDeltaReply {
                            totals: std::mem::take(&mut state.completed_totals),
                            saw_rejected: state.saw_rejected,
                            durable_ckpt: state.durable_ckpt.clone(),
                            result,
                        };
                        let _ = reply.send(delta);
                    }
                    Some(PipelineDriverCmd::AdvanceCursor {
                        ckpt_key,
                        force_save,
                        reply,
                    }) => {
                        if ckpt_key.is_some() {
                            active_ckpt_key = ckpt_key;
                        }
                        if let Err(err) = state
                            .poll_completed_nonblocking(&handles, active_ckpt_key.as_deref())
                            .await
                        {
                            state.record_fatal_and_cancel(err);
                        }
                        if state.first_fatal_err.is_none() && !state.saw_external_cancel {
                            if let Err(err) = state
                                .advance_contiguous_cursor(
                                    &handles,
                                    active_ckpt_key.as_deref(),
                                    force_save,
                                )
                                .await
                            {
                                state.record_fatal_and_cancel(err);
                            }
                        }
                        let result = state
                            .check_error_and_unwind_if_needed(&handles, active_ckpt_key.as_deref())
                            .await;
                        let delta = DriverDeltaReply {
                            totals: std::mem::take(&mut state.completed_totals),
                            saw_rejected: state.saw_rejected,
                            durable_ckpt: state.durable_ckpt.clone(),
                            result,
                        };
                        let _ = reply.send(delta);
                    }
                    Some(PipelineDriverCmd::DrainAll {
                        ckpt_key,
                        progress,
                        reply,
                    }) => {
                        if ckpt_key.is_some() {
                            active_ckpt_key = ckpt_key;
                        }
                        if progress.is_some() {
                            state.progress = progress;
                        }
                        let result = state
                            .drain_all(&handles, active_ckpt_key.as_deref())
                            .await;
                        let _ = reply.send(result);
                        break;
                    }
                    Some(PipelineDriverCmd::YieldAndDrain { ckpt_key, reply }) => {
                        if ckpt_key.is_some() {
                            active_ckpt_key = ckpt_key;
                        }
                        let result = state
                            .yield_and_drain_in_flight(&handles, active_ckpt_key.as_deref())
                            .await;
                        let _ = reply.send(result);
                        break;
                    }
                    Some(PipelineDriverCmd::AbortAndFlush { ckpt_key, reply }) => {
                        if ckpt_key.is_some() {
                            active_ckpt_key = ckpt_key;
                        }
                        state
                            .abort_and_flush_best_effort(&handles, active_ckpt_key.as_deref())
                            .await;
                        let _ = reply.send(());
                        break;
                    }
                }
            }
            Some(joined) = state.in_flight.join_next(), if !state.in_flight.is_empty() => {
                match joined {
                    Ok((slice_id, res)) => {
                        state.handle_joined_result(&handles, slice_id, res);
                    }
                    Err(join_err) => {
                        state.handle_join_error(join_err);
                    }
                }
                if !state.pipeline_cancel.is_cancelled()
                    && state.first_fatal_err.is_none()
                    && !state.saw_external_cancel
                    && !state.did_yield()
                {
                    state.pump_spawns(&handles);
                } else {
                    state.clear_unstarted_queued_heavy();
                }
                if let Err(err) = state
                    .advance_contiguous_cursor(&handles, active_ckpt_key.as_deref(), false)
                    .await
                {
                    state.record_fatal_and_cancel(err);
                }
                state.release_pools_if_heavy_drained_idle();
            }
            _ = flush_tick.tick(), if has_pending_flush => {
                if !state.pending_upload_items.is_empty()
                    && state.last_upload_flush.elapsed() >= UPLOAD_DB_BATCH_FLUSH_INTERVAL
                {
                    if let Err(db_err) = state.flush_pending_db(&handles) {
                        state.record_fatal_and_cancel(ReconcileError::Db(db_err));
                        continue;
                    }
                }
                if let Err(err) = state
                    .advance_contiguous_cursor(&handles, active_ckpt_key.as_deref(), false)
                    .await
                {
                    state.record_fatal_and_cancel(err);
                }
            }
        }
    }

    state
}

impl PipelineWorkerState {
    fn new(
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
        let initial_active_unit_uploads = initial_ckpt.active_unit_uploads;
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
            initial_active_unit_uploads,
            committed_fast_uploads: 0,
            committed_heavy_uploads: 0,
            durable_ckpt: initial_ckpt,
            pending_slices: VecDeque::new(),
            queued_heavy: VecDeque::new(),
            in_flight: JoinSet::new(),
            pipeline_cancel,
            _cancel_forwarder: cancel_forwarder,
            ext_cancel: pass.cancel.cloned(),
            progress: pass.progress.cloned(),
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
            saw_skipped_transient_local: false,
        }
    }

    #[inline]
    fn exact_committed_unit_uploads(&self) -> usize {
        self.initial_active_unit_uploads
            .saturating_add(self.committed_fast_uploads)
            .saturating_add(self.committed_heavy_uploads)
    }

    #[inline]
    fn sync_durable_ckpt_uploads(&mut self) {
        if self.durable_ckpt.active_unit.is_some() {
            let exact = self.exact_committed_unit_uploads();
            if exact > self.durable_ckpt.active_unit_uploads {
                self.durable_ckpt.active_unit_uploads = exact;
            }
        }
    }

    fn clear_unstarted_queued_heavy(&mut self) {
        let dropped = self.queued_heavy.len();
        if dropped > 0 {
            self.queued_heavy.clear();
            self.heavy_enqueued.fetch_sub(dropped, Ordering::Relaxed);
        }
    }

    fn record_fatal_and_cancel(&mut self, err: ReconcileError) {
        if self.first_fatal_err.is_none() {
            self.first_fatal_err = Some(err);
        }
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
    }

    fn did_yield(&self) -> bool {
        self.yield_probe
            .as_ref()
            .is_some_and(BackupYieldProbe::did_yield)
    }

    fn pump_spawns(&mut self, handles: &HeavyPipelineEngineHandle) {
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
            let exec = handles.executor.clone();
            let client = handles.client.clone();
            let store = Arc::clone(&handles.store);
            let transfer_cfg = handles.transfer_config.clone();
            let policy = handles.policy.clone();
            let root_id = self.root_id;
            let root_sync_mode = self.root_sync_mode;
            let oversized_policy = self.oversized_policy;
            let name_policy = self.name_policy;
            let guard_reserved_namemap = self.guard_reserved_namemap;
            let yield_probe_c = self.yield_probe.clone();
            let root_box_folder_id = Arc::clone(&self.root_box_folder_id);
            let root_dir = Arc::clone(&self.root_dir);
            let trust_inodes = self.trust_inodes;
            let local_write_hook = handles.local_write_hook.clone();
            let cancel_c = self.pipeline_cancel.clone();
            let progress_c = self.progress.clone();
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

    fn flush_pending_db(&mut self, handles: &HeavyPipelineEngineHandle) -> Result<(), DbError> {
        if !self.pending_upload_items.is_empty() || !self.pending_upload_activities.is_empty() {
            let should_refresh_last_sync = self
                .last_sync_meta_refresh
                .is_none_or(|t| t.elapsed() >= LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL);
            let refresh_ts = should_refresh_last_sync
                .then(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            match handles.store.bulk_record_uploaded_items_with_last_sync(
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
            let _ = handles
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

    fn handle_joined_result(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        slice_id: u64,
        res: Result<TransferOutcomeKind, ReconcileError>,
    ) {
        match res {
            Err(err) if is_api_cancelled_error(&err) => {
                if !matches!(err, ReconcileError::Cancelled)
                    || self
                        .ext_cancel
                        .as_ref()
                        .is_some_and(CancelSignal::is_cancelled)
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
                } else if err.is_box_unreachable() {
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
                        self.committed_heavy_uploads += 1;
                        self.completed_totals.actions_executed += 1;
                        self.actions_since_ckpt += 1;
                        self.total_actions_observed += 1;
                        if self.durable_ckpt.active_unit.is_some() {
                            self.ckpt_dirty = true;
                        }
                        if let Some((pid, prel)) = namemap_dirty_parent {
                            self.dirty_namemap_parents.mark(&handles.store, pid, prel);
                        }
                    }
                    TransferOutcomeKind::UploadedBatched {
                        tracked,
                        activity,
                        clear_rejected_rel,
                        namemap_dirty_parent,
                    } => {
                        self.completed_totals.uploads += 1;
                        self.committed_heavy_uploads += 1;
                        self.completed_totals.actions_executed += 1;
                        self.actions_since_ckpt += 1;
                        self.total_actions_observed += 1;
                        if self.durable_ckpt.active_unit.is_some() {
                            self.ckpt_dirty = true;
                        }
                        if let Some((pid, prel)) = namemap_dirty_parent {
                            self.dirty_namemap_parents.mark(&handles.store, pid, prel);
                        }
                        self.pending_upload_items.push(*tracked);
                        self.pending_upload_activities.push(*activity);
                        if let Some(rej_rel) = clear_rejected_rel {
                            self.pending_clear_rejected.push(rej_rel);
                        }
                        if self.pending_upload_items.len() >= UPLOAD_DB_BATCH_MAX_ITEMS
                            || self.last_upload_flush.elapsed() >= UPLOAD_DB_BATCH_FLUSH_INTERVAL
                        {
                            if let Err(db_err) = self.flush_pending_db(handles) {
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
                            self.dirty_namemap_parents.mark(&handles.store, pid, prel);
                        }
                    }
                    TransferOutcomeKind::SkippedTransientLocal => {
                        self.saw_skipped_transient_local = true;
                    }
                    TransferOutcomeKind::SetAside => {}
                    TransferOutcomeKind::YieldedSplitBackup => {
                        self.clear_unstarted_queued_heavy();
                        if let Some(ref p) = self.yield_probe {
                            p.mark_yielded();
                        }
                    }
                    TransferOutcomeKind::Downloaded
                    | TransferOutcomeKind::DownloadedBatched { .. }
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

    fn persist_dirty_namemap_parents_best_effort(&mut self, handles: &HeavyPipelineEngineHandle) {
        self.dirty_namemap_parents
            .persist_all_best_effort(&handles.store);
    }

    async fn flush_dirty_namemap_parents_now(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
    ) -> Result<(), ReconcileError> {
        if self.dirty_namemap_parents.is_empty() {
            return Ok(());
        }
        if self.pipeline_cancel.is_cancelled()
            || self.saw_external_cancel
            || self.first_fatal_err.is_some()
            || self
                .ext_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
        {
            self.persist_dirty_namemap_parents_best_effort(handles);
            return Ok(());
        }
        let dirty = self.dirty_namemap_parents.take_all();
        let rej = flush_dirty_namemap_parents_with_handles(
            &handles.store,
            &handles.client,
            self.root_id,
            &self.root_dir,
            dirty,
            Some(&self.pipeline_cancel),
        )
        .await?;
        if rej > 0 {
            self.completed_totals.uploads_rejected += rej;
            self.saw_rejected = true;
        }
        Ok(())
    }

    async fn advance_contiguous_cursor(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        ckpt_key: Option<&str>,
        force_save: bool,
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
            if let Err(db_err) = self.flush_pending_db(handles) {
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
                self.committed_fast_uploads = self
                    .committed_fast_uploads
                    .saturating_add(done.fast_uploads);
                self.durable_ckpt = done.cursor_after;
                self.sync_durable_ckpt_uploads();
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
            self.sync_durable_ckpt_uploads();
            self.flush_dirty_namemap_parents_now(handles).await?;
            save_backup_checkpoint_with_store(&handles.store, ckpt_key, &self.durable_ckpt)?;
            self.maybe_refresh_persisted_last_sync(handles, force_save);
            self.ckpt_dirty = false;
            self.actions_since_ckpt = 0;
            self.last_ckpt_save = std::time::Instant::now();
        } else if force_save {
            self.flush_dirty_namemap_parents_now(handles).await?;
            self.maybe_refresh_persisted_last_sync(handles, true);
        }
        Ok(())
    }

    fn maybe_refresh_persisted_last_sync(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        force: bool,
    ) {
        if self.total_actions_observed > self.actions_at_last_sync_refresh
            && (force
                || self
                    .last_sync_meta_refresh
                    .is_none_or(|t| t.elapsed() >= LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL))
        {
            let now_ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let _ = handles.store.set_persisted_last_sync_at(&now_ts);
            self.actions_at_last_sync_refresh = self.total_actions_observed;
            self.last_sync_meta_refresh = Some(std::time::Instant::now());
        }
    }

    async fn poll_completed_nonblocking(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        ckpt_key: Option<&str>,
    ) -> Result<(), ReconcileError> {
        while let Some(joined) = self.in_flight.try_join_next() {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(handles, slice_id, res);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        self.advance_contiguous_cursor(handles, ckpt_key, false)
            .await?;
        self.release_pools_if_heavy_drained_idle();
        Ok(())
    }

    async fn check_error_and_unwind_if_needed(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        ckpt_key: Option<&str>,
    ) -> Result<(), ReconcileError> {
        if !self.saw_external_cancel
            && self.first_fatal_err.is_none()
            && !self
                .ext_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
        {
            return Ok(());
        }
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
        while let Some(joined) = self.in_flight.join_next().await {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(handles, slice_id, res);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(handles) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        self.persist_dirty_namemap_parents_best_effort(handles);
        if !self.db_flush_failed {
            let _ = self
                .advance_contiguous_cursor(handles, ckpt_key, true)
                .await;
        }
        if self.saw_skipped_transient_local {
            self.saw_skipped_transient_local = false;
            let _ = handles
                .store
                .refresh_skipped_paths_alerts(self.root_id, Utc::now());
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel
            || self
                .ext_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
        {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    async fn enqueue_slice(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        ckpt_key: Option<&str>,
        slice: PipelineEnqueueSlice,
    ) -> Result<(), ReconcileError> {
        let PipelineEnqueueSlice {
            tasks,
            cursor_after,
            fast_actions_in_slice,
            fast_uploads_in_slice,
            force_save,
        } = slice;
        self.actions_since_ckpt += fast_actions_in_slice;
        self.total_actions_observed += fast_actions_in_slice;
        if let Err(err) = self.poll_completed_nonblocking(handles, ckpt_key).await {
            self.record_fatal_and_cancel(err);
        }
        self.check_error_and_unwind_if_needed(handles, ckpt_key)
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
            // Coalesce consecutive 0-heavy checkpoint slices so fast-lane progress queued behind
            // a long-running heavy upload stays O(in_flight_heavy) instead of growing unboundedly.
            let coalesced = if heavy_count == 0 {
                if let Some(back) = self.pending_slices.back_mut() {
                    if back.remaining_heavy == 0 {
                        back.slice_id = slice_id;
                        back.cursor_after = cursor.clone();
                        back.fast_uploads = back.fast_uploads.saturating_add(fast_uploads_in_slice);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if !coalesced {
                self.pending_slices.push_back(PendingCheckpointSlice {
                    slice_id,
                    cursor_after: cursor,
                    remaining_heavy: heavy_count,
                    fast_uploads: fast_uploads_in_slice,
                });
            }
            if let Err(err) = self
                .advance_contiguous_cursor(handles, ckpt_key, force_save)
                .await
            {
                self.record_fatal_and_cancel(err);
                return self
                    .check_error_and_unwind_if_needed(handles, ckpt_key)
                    .await;
            }
        }
        self.pump_spawns(handles);

        while self.queued_heavy.len() >= MAX_QUEUED_HEAVY_TRANSFERS
            && self.first_fatal_err.is_none()
            && !self.saw_external_cancel
            && !self
                .ext_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
            && !self.did_yield()
        {
            let Some(joined) = self.in_flight.join_next().await else {
                break;
            };
            match joined {
                Ok((done_slice_id, res)) => {
                    self.handle_joined_result(handles, done_slice_id, res);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
            if let Err(err) = self
                .advance_contiguous_cursor(handles, ckpt_key, false)
                .await
            {
                self.record_fatal_and_cancel(err);
                break;
            }
            self.pump_spawns(handles);
        }

        self.check_error_and_unwind_if_needed(handles, ckpt_key)
            .await
    }

    async fn drain_all(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        ckpt_key: Option<&str>,
    ) -> Result<(), ReconcileError> {
        loop {
            if self
                .ext_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
            {
                self.saw_external_cancel = true;
                self.pipeline_cancel.cancel();
            }
            if !self.pipeline_cancel.is_cancelled()
                && self.first_fatal_err.is_none()
                && !self.saw_external_cancel
                && !self.did_yield()
            {
                self.pump_spawns(handles);
            } else {
                self.clear_unstarted_queued_heavy();
            }
            let Some(joined) = self.in_flight.join_next().await else {
                break;
            };
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(handles, slice_id, res);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
            if let Err(err) = self
                .advance_contiguous_cursor(handles, ckpt_key, false)
                .await
            {
                self.record_fatal_and_cancel(err);
            }
        }
        if let Err(db_err) = self.flush_pending_db(handles) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        if !self.db_flush_failed {
            if let Err(err) = self
                .advance_contiguous_cursor(handles, ckpt_key, true)
                .await
            {
                self.record_fatal_and_cancel(err);
            }
        }
        if self.saw_skipped_transient_local {
            self.saw_skipped_transient_local = false;
            let _ = handles
                .store
                .refresh_skipped_paths_alerts(self.root_id, Utc::now());
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel
            || self
                .ext_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
        {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    async fn yield_and_drain_in_flight(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        ckpt_key: Option<&str>,
    ) -> Result<(), ReconcileError> {
        self.clear_unstarted_queued_heavy();
        while let Some(joined) = self.in_flight.join_next().await {
            if self
                .ext_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
            {
                self.saw_external_cancel = true;
                self.pipeline_cancel.cancel();
            }
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(handles, slice_id, res);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(handles) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        if !self.db_flush_failed {
            let will_save_during_advance = self.ckpt_dirty
                || self
                    .pending_slices
                    .front()
                    .is_some_and(|front| front.remaining_heavy == 0);
            if let Err(err) = self
                .advance_contiguous_cursor(handles, ckpt_key, true)
                .await
            {
                self.record_fatal_and_cancel(err);
            } else if !self.db_flush_failed && !will_save_during_advance {
                self.sync_durable_ckpt_uploads();
                if let Err(err) =
                    save_backup_checkpoint_with_store(&handles.store, ckpt_key, &self.durable_ckpt)
                {
                    self.record_fatal_and_cancel(err);
                } else {
                    self.ckpt_dirty = false;
                }
            }
        }
        if self.saw_skipped_transient_local {
            self.saw_skipped_transient_local = false;
            let _ = handles
                .store
                .refresh_skipped_paths_alerts(self.root_id, Utc::now());
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel
            || self
                .ext_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
        {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    async fn abort_and_flush_best_effort(
        &mut self,
        handles: &HeavyPipelineEngineHandle,
        ckpt_key: Option<&str>,
    ) {
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
        while let Some(joined) = self.in_flight.join_next().await {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(handles, slice_id, res);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(handles) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        self.persist_dirty_namemap_parents_best_effort(handles);
        if !self.db_flush_failed {
            let _ = self
                .advance_contiguous_cursor(handles, ckpt_key, true)
                .await;
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
    }
}
