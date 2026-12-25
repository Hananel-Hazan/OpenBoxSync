use super::blocked_changes::{blocked_remote_item, problem_of_one_item, set_change_aside};
use super::context::{
    DeferredHeavySliceSink, DeferredHeavyUploadTask, FolderMapScope, ParentBoxResolution,
    ReconcileExecCtx, TransferActionContext, TransferOutcomeKind, UploadDbFlushBatch,
    UPLOAD_DB_BATCH_FLUSH_INTERVAL, UPLOAD_DB_BATCH_MAX_ITEMS, UPLOAD_HEARTBEAT_LOG_INTERVAL,
    UPLOAD_HEARTBEAT_LOG_ITEMS, UPLOAD_LAST_SYNC_REFRESH_INTERVAL,
};
use super::error_policy::{is_equal_or_under_any_prefix_ci, record_upload_rejection};
use super::gone_folders::SendingInto;
use super::namemap_ops::reserved_namemap_conflict_message;
use super::own_upload::{flag_large_conflict, keep_both_versions, settle_own_earlier_upload};
use super::transfer_download::{execute_download_file, resolve_small_conflict_transfer};
use super::transfer_upload::{execute_upload_file_version, execute_upload_new_file};
use crate::reconciler::planner::{
    is_equal_or_under_any_prefix, is_strict_descendant_of, parent_rel_of,
};
use crate::reconciler::scanner::check_windows_incompatible_remote_path;
use crate::reconciler::*;
use crate::safe_namemap::is_reserved_namemap_filename;

pub(in crate::reconciler) fn snapshot_from_upload_outcome(
    up: &UploadOutcome,
    fallback: &LocalSnapshotEntry,
    trust_inodes: bool,
) -> LocalSnapshotEntry {
    LocalSnapshotEntry {
        rel_path: fallback.rel_path.clone(),
        name: fallback.name.clone(),
        item_type: ItemType::File,
        size: up.source_size,
        mtime_ns: up.source_mtime_ns.unwrap_or(fallback.mtime_ns),
        dev: if trust_inodes { up.source_dev } else { None },
        ino: if trust_inodes { up.source_ino } else { None },
        sha1: Some(up.file_sha1_hex.clone()),
        remote_name: fallback.remote_name.clone(),
    }
}

pub(in crate::reconciler) fn notify_local_write_hook(
    hook: Option<&LocalWriteHook>,
    root_id: i64,
    rel_path: &str,
    duration: Duration,
) {
    if let Some(cb) = hook {
        cb(root_id, Some(rel_path), duration);
    }
}

pub(super) async fn has_local_sibling_ci_async(parent_dir: &Path, target_name: &str) -> bool {
    let dir_os = to_os_fs_path(parent_dir);
    let target_owned = target_name.to_string();
    tokio::task::spawn_blocking(move || {
        let Ok(entries) = fs::read_dir(&dir_os) else {
            return false;
        };
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(&target_owned))
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

pub(super) fn local_mtime_rfc3339(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    let mtime_ns = metadata_mtime_ns(&meta)?;
    format_mtime_ns_rfc3339(mtime_ns)
}

pub(in crate::reconciler) async fn execute_single_transfer_action(
    ctx: &TransferActionContext<'_>,
    action: SyncAction,
) -> Result<TransferOutcomeKind, ReconcileError> {
    match action {
        SyncAction::UploadNewFile { local } => {
            let rel_path = local.rel_path.clone();
            let result = execute_upload_new_file(ctx, *local).await;
            heal_missing_parent(ctx, &rel_path, result).await
        }
        SyncAction::UploadFileVersion {
            box_id,
            etag,
            local,
        } => {
            let rel_path = local.rel_path.clone();
            let result = execute_upload_file_version(ctx, box_id, etag, *local).await;
            heal_missing_parent(ctx, &rel_path, result).await
        }
        SyncAction::DownloadFile { remote } => {
            let result = execute_download_file(ctx, &remote).await;
            set_aside_if_only_this_file_failed(ctx, &remote, result)
        }
        SyncAction::ResolveSmallConflict {
            rel_path,
            conflict_rel_path,
            remote,
            ..
        } => {
            if let Some(outcome) = settle_own_earlier_upload(ctx, &rel_path, &remote).await? {
                return Ok(outcome);
            }
            let result =
                resolve_small_conflict_transfer(ctx, &rel_path, &conflict_rel_path, &remote).await;
            set_aside_if_only_this_file_failed(ctx, &remote, result)
        }
        SyncAction::SettleOwnUpload {
            rel_path,
            remote,
            local_size,
            ..
        } => {
            if let Some(outcome) = settle_own_earlier_upload(ctx, &rel_path, &remote).await? {
                return Ok(outcome);
            }
            // Could not settle as our own earlier upload (e.g., another collaborator uploaded a
            // newer version or the local file changed/vanished). Flag as a large conflict instead
            // of ever silently downloading/duplicating a `>= 500 MB` file.
            let local_path = rel_path_to_local_path(ctx.root_dir, &rel_path);
            let current_local_size = tokio::fs::symlink_metadata(to_os_fs_path(&local_path))
                .await
                .map_or(local_size, |meta| meta.len());
            let effective_local_size = current_local_size.max(local_size);
            if effective_local_size.max(remote.size) >= ctx.policy.large_conflict_threshold_bytes {
                flag_large_conflict(
                    ctx.store,
                    ctx.root_id,
                    &rel_path,
                    &remote,
                    current_local_size,
                )?;
                return Ok(TransferOutcomeKind::LargeConflictFlagged);
            }
            let result = keep_both_versions(ctx, &rel_path, &remote).await;
            set_aside_if_only_this_file_failed(ctx, &remote, result)
        }
        _ => unreachable!("non-transfer action dispatched to transfer lane"),
    }
}

async fn heal_missing_parent(
    ctx: &TransferActionContext<'_>,
    rel_path: &str,
    result: Result<TransferOutcomeKind, ReconcileError>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let Err(err) = result else {
        return result;
    };
    let sending = SendingInto {
        client: ctx.client,
        store: ctx.store,
        root_id: ctx.root_id,
        sync_mode: ctx.root_sync_mode,
        rel_path,
    };
    Err(sending.heal(err).await)
}

/// One file that Box does not hand out or that this disk does not take must not fail the batch.
fn set_aside_if_only_this_file_failed(
    ctx: &TransferActionContext<'_>,
    remote: &RemoteSnapshotEntry,
    result: Result<TransferOutcomeKind, ReconcileError>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let Err(err) = result else {
        return result;
    };
    if matches!(
        err,
        ReconcileError::Transfer(TransferError::Api(BoxApiError::NotFound(_)))
    ) {
        // It was just deleted on Box, which Box is about to report.
        tracing::info!(rel_path = %remote.rel_path, "file left Box before it was downloaded");
        return Ok(TransferOutcomeKind::SkippedTransientLocal);
    }
    let Some(reason) = problem_of_one_item(&err) else {
        return Err(err);
    };
    let change = blocked_remote_item(
        ctx.root_id,
        ctx.root_box_folder_id,
        remote,
        &remote.rel_path,
        reason,
    );
    set_change_aside(ctx.store, &change)?;
    Ok(TransferOutcomeKind::SetAside)
}

fn spawn_upload_db_writer(
    store: Arc<StateStore>,
    root_id: i64,
    batch_cancel: CancelSignal,
    schedule_cancel: CancelSignal,
) -> (
    tokio::sync::mpsc::Sender<UploadDbFlushBatch>,
    tokio::task::JoinHandle<Option<DbError>>,
) {
    let (db_flush_tx, mut db_flush_rx) = tokio::sync::mpsc::channel::<UploadDbFlushBatch>(2);
    let db_writer = tokio::spawn(async move {
        let mut first_db_err: Option<DbError> = None;
        while let Some(batch) = db_flush_rx.recv().await {
            if first_db_err.is_some() {
                continue;
            }
            let st = Arc::clone(&store);
            let commit_res = tokio::task::spawn_blocking(move || {
                st.bulk_record_uploaded_items_with_last_sync(
                    &batch.items,
                    &batch.activities,
                    batch.last_sync_at_utc.as_deref(),
                )?;
                if !batch.clear_rejected.is_empty() {
                    let _ = st.bulk_delete_rejected_uploads(root_id, &batch.clear_rejected);
                }
                Ok::<(), DbError>(())
            })
            .await;
            match commit_res {
                Ok(Ok(())) => {}
                Ok(Err(db_err)) => {
                    first_db_err = Some(db_err);
                    batch_cancel.cancel();
                    schedule_cancel.cancel();
                }
                Err(join_err) => {
                    first_db_err = Some(DbError::Io(io::Error::other(join_err.to_string())));
                    batch_cancel.cancel();
                    schedule_cancel.cancel();
                }
            }
        }
        first_db_err
    });
    (db_flush_tx, db_writer)
}

impl SyncEngine {
    async fn prepare_upload_transfer_action(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        local: &mut LocalSnapshotEntry,
        skip_verb: &str,
        skipped_transfer_rejections: &mut Vec<NewRejectedUpload>,
    ) -> Result<bool, ReconcileError> {
        if ctx.guard_reserved_namemap && is_reserved_namemap_filename(&local.name) {
            let warn_msg = reserved_namemap_conflict_message(&local.rel_path);
            record_upload_rejection(
                &self.store,
                ctx.root.id,
                &local.rel_path,
                ItemType::File,
                local.size,
                local.mtime_ns,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &warn_msg,
            )?;
            ctx.uploads_rejected += 1;
            return Ok(false);
        }
        if is_equal_or_under_any_prefix(&local.rel_path, &ctx.skipped_vanished_folder_prefixes)
            || is_equal_or_under_any_prefix_ci(
                &local.rel_path,
                &ctx.blocked_replacement_paths_lower,
            )
        {
            return Ok(false);
        }
        if let Some((from_pfx, to_pfx)) = ctx
            .reverted_403_folder_prefixes
            .iter()
            .find(|(_, to_pfx)| is_strict_descendant_of(&local.rel_path, to_pfx))
        {
            if let Some(tail) = local
                .rel_path
                .strip_prefix(to_pfx)
                .and_then(|s| s.strip_prefix('/'))
            {
                local.rel_path = format!("{from_pfx}/{tail}");
            }
        }
        if let Some((anc_pfx, anc_reason, _)) = ctx
            .rejected_folder_prefixes
            .iter()
            .find(|(pfx, _, _)| is_strict_descendant_of(&local.rel_path, pfx))
        {
            let msg = format!(
                "Skipped {skip_verb} '{}' because parent folder '{anc_pfx}' was rejected ({})",
                local.rel_path,
                anc_reason.short_label()
            );
            skipped_transfer_rejections.push(NewRejectedUpload {
                sync_root_id: ctx.root.id,
                rel_path: local.rel_path.clone(),
                item_type: ItemType::File,
                size: local.size,
                mtime_ns: local.mtime_ns,
                reason: *anc_reason,
                message: msg,
            });
            ctx.uploads_rejected += 1;
            return Ok(false);
        }
        match self
            .resolve_or_heal_parent_box_id(ctx, &local.rel_path)
            .await?
        {
            ParentBoxResolution::Found(_) => Ok(true),
            ParentBoxResolution::VanishedLocal => Ok(false),
            ParentBoxResolution::RejectedParent {
                ancestor_prefix,
                reason,
            } => {
                let msg = format!(
                    "Skipped {skip_verb} '{}' because parent folder '{ancestor_prefix}' was rejected ({})",
                    local.rel_path,
                    reason.short_label()
                );
                skipped_transfer_rejections.push(NewRejectedUpload {
                    sync_root_id: ctx.root.id,
                    rel_path: local.rel_path.clone(),
                    item_type: ItemType::File,
                    size: local.size,
                    mtime_ns: local.mtime_ns,
                    reason,
                    message: msg,
                });
                ctx.uploads_rejected += 1;
                Ok(false)
            }
        }
    }

    /// Reconciles queued file transfers with any 403 folder-move reverts, rejected parent folders,
    /// or vanished/untracked local parents (healing existing parents lazily before spawning workers).
    pub(super) async fn prepare_runnable_transfers(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        transfers: Vec<SyncAction>,
        moved_on_box: &HashSet<String>,
    ) -> Result<Vec<SyncAction>, ReconcileError> {
        let mut runnable_transfers = Vec::with_capacity(transfers.len());
        let mut skipped_transfer_rejections: Vec<NewRejectedUpload> = Vec::new();
        for mut action in transfers {
            let keep = match &mut action {
                SyncAction::UploadFileVersion { box_id, local, .. } => {
                    if ctx.recovered_403_box_ids.contains(box_id) {
                        false
                    } else {
                        self.prepare_upload_transfer_action(
                            ctx,
                            local,
                            "uploading new version of",
                            &mut skipped_transfer_rejections,
                        )
                        .await?
                    }
                }
                SyncAction::UploadNewFile { local } => {
                    self.prepare_upload_transfer_action(
                        ctx,
                        local,
                        "uploading",
                        &mut skipped_transfer_rejections,
                    )
                    .await?
                }
                SyncAction::DownloadFile { ref remote }
                | SyncAction::ResolveSmallConflict { ref remote, .. }
                | SyncAction::SettleOwnUpload { ref remote, .. } => {
                    // Box refused the new name, so its content does not belong there either.
                    let is_name_refused = moved_on_box.contains(&remote.box_id)
                        && self
                            .store
                            .get_tracked_item_by_box_id(&remote.box_id)?
                            .is_none_or(|item| item.rel_path != remote.rel_path);
                    !is_name_refused
                        && !is_equal_or_under_any_prefix(
                            &remote.rel_path,
                            &ctx.missing_local_folders,
                        )
                        && !check_windows_incompatible_remote_path(
                            &self.store,
                            ctx.root.id,
                            &remote.box_id,
                            &remote.rel_path,
                            self.enforce_windows_filename_rules,
                        )
                }
                _ => true,
            };
            if keep {
                runnable_transfers.push(action);
            }
        }
        if !skipped_transfer_rejections.is_empty() {
            self.store
                .bulk_upsert_rejected_uploads(&skipped_transfer_rejections)?;
        }
        Ok(runnable_transfers)
    }

    fn load_existing_rejected_file_rels(
        &self,
        ctx: &ReconcileExecCtx<'_>,
    ) -> Result<HashSet<String>, ReconcileError> {
        if !self.store.has_rejected_uploads_for_root(ctx.root.id)? {
            return Ok(HashSet::new());
        }
        let set = match ctx.folder_map_scope {
            FolderMapScope::None => self
                .store
                .list_rejected_uploads_for_root(ctx.root.id)?
                .into_iter()
                .filter(|r| r.item_type == ItemType::File && parent_rel_of(&r.rel_path).is_empty())
                .map(|r| r.rel_path)
                .collect(),
            FolderMapScope::AncestorsOnly(dir_rel) => self
                .store
                .list_rejected_uploads_by_prefix(ctx.root.id, dir_rel)?
                .into_iter()
                .filter(|r| r.item_type == ItemType::File && parent_rel_of(&r.rel_path) == dir_rel)
                .map(|r| r.rel_path)
                .collect(),
            FolderMapScope::PrefixAndAncestors(prefix) => self
                .store
                .list_rejected_uploads_by_prefix(ctx.root.id, prefix)?
                .into_iter()
                .filter(|r| r.item_type == ItemType::File)
                .map(|r| r.rel_path)
                .collect(),
            FolderMapScope::MultiplePrefixes(prefixes) => {
                let mut out = HashSet::new();
                for prefix in prefixes {
                    for r in self
                        .store
                        .list_rejected_uploads_by_prefix(ctx.root.id, prefix)?
                    {
                        if r.item_type == ItemType::File {
                            out.insert(r.rel_path);
                        }
                    }
                }
                out
            }
            FolderMapScope::AllForRoot => self
                .store
                .list_rejected_uploads_for_root(ctx.root.id)?
                .into_iter()
                .filter(|r| r.item_type == ItemType::File)
                .map(|r| r.rel_path)
                .collect(),
        };
        Ok(set)
    }

    /// Executes file transfers via Two-Lane Executor using lazy on-demand future construction
    /// and streaming result tallying so multi-million-file syncs keep at most O(workers)
    /// futures in RAM. Returns `(saw_split_yield, shared_folder_map)`.
    pub(super) async fn execute_transfer_batch(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        runnable_transfers: Vec<SyncAction>,
        deferred_heavy_sink: Option<&mut DeferredHeavySliceSink>,
        can_defer_heavy: bool,
    ) -> Result<(bool, Arc<HashMap<String, String>>), ReconcileError> {
        let shared_folder_map = Arc::new(std::mem::take(&mut ctx.folder_id_map));
        let shared_root_box_folder_id: Arc<str> = Arc::from(ctx.root.box_folder_id.as_str());
        let shared_root_dir: Arc<Path> = Arc::from(ctx.root_dir);
        let shared_transfer_cfg = Arc::new(self.transfer_config.clone());
        let shared_policy = Arc::new(self.policy.clone());
        let root_id = ctx.root.id;
        let root_sync_mode = ctx.root.sync_mode;
        let root_name = ctx.root.name.clone();
        let trust_inodes = ctx.trust_inodes;
        let oversized_policy = ctx.oversized_policy;
        let name_policy = ctx.name_policy;
        let guard_reserved_namemap = ctx.guard_reserved_namemap;

        let existing_rejected_file_rels = Arc::new(self.load_existing_rejected_file_rels(ctx)?);

        let cached_max_upload_size =
            if root_sync_mode == SyncMode::BackupUploadOnly && oversized_policy.is_split() {
                self.client.cached_max_upload_size_bytes()
            } else {
                None
            };
        let upload_lane_for_size = |size: u64| -> TransferLane {
            if oversized_policy.is_split() && cached_max_upload_size.is_some_and(|c| size > c) {
                TransferLane::Heavy
            } else {
                self.executor.lane_for_size(size)
            }
        };

        let mut lane_items: Vec<(TransferLane, SyncAction)> =
            Vec::with_capacity(runnable_transfers.len());
        match deferred_heavy_sink {
            Some(sink) if can_defer_heavy => {
                for action in runnable_transfers {
                    let lane = match &action {
                        SyncAction::UploadNewFile { local, .. }
                        | SyncAction::UploadFileVersion { local, .. } => {
                            upload_lane_for_size(local.size)
                        }
                        SyncAction::DownloadFile { remote } => {
                            self.executor.lane_for_size(remote.size)
                        }
                        SyncAction::ResolveSmallConflict { remote, .. }
                        | SyncAction::SettleOwnUpload { remote, .. } => {
                            self.executor.lane_for_size(remote.size)
                        }
                        _ => TransferLane::Fast,
                    };
                    if lane == TransferLane::Heavy
                        && matches!(
                            action,
                            SyncAction::UploadNewFile { .. } | SyncAction::UploadFileVersion { .. }
                        )
                    {
                        sink.tasks.push(DeferredHeavyUploadTask {
                            action,
                            folder_map: Arc::clone(&shared_folder_map),
                            rejected_file_rels: Arc::clone(&existing_rejected_file_rels),
                        });
                    } else {
                        lane_items.push((lane, action));
                    }
                }
            }
            _ => {
                for action in runnable_transfers {
                    let lane = match &action {
                        SyncAction::UploadNewFile { local, .. }
                        | SyncAction::UploadFileVersion { local, .. } => {
                            upload_lane_for_size(local.size)
                        }
                        SyncAction::DownloadFile { remote } => {
                            self.executor.lane_for_size(remote.size)
                        }
                        SyncAction::ResolveSmallConflict { remote, .. }
                        | SyncAction::SettleOwnUpload { remote, .. } => {
                            self.executor.lane_for_size(remote.size)
                        }
                        _ => TransferLane::Fast,
                    };
                    lane_items.push((lane, action));
                }
            }
        }

        let total_transfers = lane_items.len();
        let completed_transfers = Arc::new(AtomicUsize::new(0));

        let batch_cancel = CancelSignal::new();
        let schedule_cancel = CancelSignal::new();
        let _cancel_forwarder = ctx.cancel.map(|ext| {
            if ext.is_cancelled() {
                batch_cancel.cancel();
                schedule_cancel.cancel();
                AbortHandleOnDrop(None)
            } else {
                let ext_c = ext.clone();
                let bc_c = batch_cancel.clone();
                let sc_c = schedule_cancel.clone();
                AbortHandleOnDrop(Some(tokio::spawn(async move {
                    ext_c.cancelled().await;
                    bc_c.cancel();
                    sc_c.cancel();
                })))
            }
        });

        let mut saw_external_cancel = false;
        let mut saw_split_yield = false;
        let mut saw_skipped_transient_local = false;
        let mut first_fatal_err: Option<ReconcileError> = None;
        let mut consecutive_outage_errors = 0usize;
        let mut streamed_results = 0usize;
        let mut pending_upload_items: Vec<TrackedItem> =
            Vec::with_capacity(UPLOAD_DB_BATCH_MAX_ITEMS);
        let mut pending_upload_activities: Vec<NewActivityEntry> =
            Vec::with_capacity(UPLOAD_DB_BATCH_MAX_ITEMS);
        let mut pending_clear_rejected: Vec<String> = Vec::new();
        let batch_started_at = std::time::Instant::now();
        let mut last_upload_flush = batch_started_at;
        let mut last_sync_meta_refresh: Option<std::time::Instant> = None;
        let mut last_heartbeat_log = batch_started_at;
        let mut uploads_at_last_heartbeat = 0usize;
        let mut upload_bytes_at_last_heartbeat =
            self.client.telemetry_snapshot().upload_bytes_total;
        let immediate_flush_mode = total_transfers <= 4;

        let (db_flush_tx, db_writer) = spawn_upload_db_writer(
            Arc::clone(&self.store),
            root_id,
            batch_cancel.clone(),
            schedule_cancel.clone(),
        );

        let batch_cancel_panic = batch_cancel.clone();
        let schedule_cancel_panic = schedule_cancel.clone();
        let root_name_panic = root_name.clone();
        let ext_cancel = ctx.cancel;
        let yield_probe = ctx.yield_probe;
        let progress = ctx.progress;

        self.executor
            .execute_all_lazy_streaming_cancellable_with_panic(
                lane_items,
                |action| {
                    let action_label = match &action {
                        SyncAction::UploadNewFile { local }
                        | SyncAction::UploadFileVersion { local, .. } => {
                            format!("Uploading {}", local.rel_path)
                        }
                        SyncAction::DownloadFile { remote } => {
                            format!("Downloading {}", remote.rel_path)
                        }
                        SyncAction::ResolveSmallConflict { rel_path, .. }
                        | SyncAction::SettleOwnUpload { rel_path, .. } => {
                            format!("Resolving {rel_path}")
                        }
                        _ => "Syncing file".to_string(),
                    };

                    let client = self.client.clone();
                    let store = Arc::clone(&self.store);
                    let transfer_cfg = Arc::clone(&shared_transfer_cfg);
                    let policy = Arc::clone(&shared_policy);
                    let root_box_folder_id = Arc::clone(&shared_root_box_folder_id);
                    let root_dir_c = Arc::clone(&shared_root_dir);
                    let folder_map_snapshot = Arc::clone(&shared_folder_map);
                    let rejected_file_rels = Arc::clone(&existing_rejected_file_rels);
                    let cancel_c = batch_cancel.clone();
                    let yield_probe_c = yield_probe.cloned();
                    let progress_c = progress.cloned();
                    let done_ctr = Arc::clone(&completed_transfers);
                    let local_write_hook = self.local_write_hook.clone();

                    async move {
                        if cancel_c.is_cancelled() {
                            return Err(ReconcileError::Cancelled);
                        }
                        if yield_probe_c.as_ref().is_some_and(BackupYieldProbe::did_yield) {
                            return Ok(TransferOutcomeKind::YieldedSplitBackup);
                        }
                        let transfer_ctx = TransferActionContext {
                            client: &client,
                            store: &store,
                            transfer_config: &transfer_cfg,
                            policy: &policy,
                            root_id,
                            root_sync_mode,
                            root_box_folder_id: &root_box_folder_id,
                            root_dir: &root_dir_c,
                            folder_id_map: &folder_map_snapshot,
                            existing_rejected_file_rels: &rejected_file_rels,
                            trust_inodes,
                            local_write_hook: local_write_hook.as_ref(),
                            oversized_policy,
                            name_policy,
                            guard_reserved_namemap,
                            cancel: Some(&cancel_c),
                            yield_probe: yield_probe_c.as_ref(),
                        };
                        let out = execute_single_transfer_action(&transfer_ctx, action).await;
                        let done_now = done_ctr.fetch_add(1, Ordering::Relaxed) + 1;
                        emit_progress(
                            progress_c.as_ref(),
                            format!("{action_label} ({done_now}/{total_transfers})"),
                            Some(done_now),
                            Some(total_transfers),
                        );
                        out
                    }
                },
                Some(&schedule_cancel),
                || ReconcileError::Cancelled,
                move |panic_msg| {
                    tracing::error!(
                        root = %root_name_panic,
                        error = %panic_msg,
                        "transfer worker task panicked; aborting transfer batch"
                    );
                    batch_cancel_panic.cancel();
                    schedule_cancel_panic.cancel();
                    ReconcileError::Io(io::Error::other(format!(
                        "transfer worker task panicked: {panic_msg}"
                    )))
                },
                |res| {
                    streamed_results += 1;
                    if streamed_results.is_multiple_of(8_192) {
                        trim_allocator_heap();
                    }
                    match res {
                        Err(err) if is_api_cancelled_error(&err) => {
                            if !matches!(err, ReconcileError::Cancelled)
                                || ext_cancel.is_some_and(CancelSignal::is_cancelled)
                            {
                                saw_external_cancel = true;
                                batch_cancel.cancel();
                                schedule_cancel.cancel();
                            }
                        }
                        Err(err) => {
                            if is_immediate_batch_abort_error(&err) {
                                tracing::warn!(
                                    root = %root_name,
                                    error = %err,
                                    "aborting remaining transfer batch early after non-recoverable auth/database/safety error"
                                );
                                batch_cancel.cancel();
                                schedule_cancel.cancel();
                            } else if err.is_box_unreachable() {
                                consecutive_outage_errors += 1;
                                if consecutive_outage_errors
                                    >= CONSECUTIVE_OUTAGE_ERRORS_ABORT_THRESHOLD
                                {
                                    tracing::warn!(
                                        root = %root_name,
                                        consecutive_errors = consecutive_outage_errors,
                                        error = %err,
                                        "aborting remaining transfer batch early after consecutive network/server failures"
                                    );
                                    batch_cancel.cancel();
                                    schedule_cancel.cancel();
                                }
                            }
                            if first_fatal_err.is_none() {
                                first_fatal_err = Some(err);
                            }
                        }
                        Ok(kind) => {
                            consecutive_outage_errors = 0;
                            match kind {
                                TransferOutcomeKind::Uploaded {
                                    namemap_dirty_parent,
                                } => {
                                    ctx.uploads += 1;
                                    ctx.actions_executed += 1;
                                    if let Some((pid, prel)) = namemap_dirty_parent {
                                        ctx.dirty_namemap_parents.mark(&self.store, pid, prel);
                                    }
                                }
                                TransferOutcomeKind::UploadedBatched {
                                    tracked,
                                    activity,
                                    clear_rejected_rel,
                                    namemap_dirty_parent,
                                } => {
                                    ctx.uploads += 1;
                                    ctx.actions_executed += 1;
                                    if let Some((pid, prel)) = namemap_dirty_parent {
                                        ctx.dirty_namemap_parents.mark(&self.store, pid, prel);
                                    }
                                    pending_upload_items.push(*tracked);
                                    pending_upload_activities.push(*activity);
                                    if let Some(rej_rel) = clear_rejected_rel {
                                        pending_clear_rejected.push(rej_rel);
                                    }
                                    if immediate_flush_mode
                                        || pending_upload_items.len() >= UPLOAD_DB_BATCH_MAX_ITEMS
                                        || last_upload_flush.elapsed()
                                            >= UPLOAD_DB_BATCH_FLUSH_INTERVAL
                                    {
                                        let should_refresh_last_sync =
                                            last_sync_meta_refresh.is_none_or(|t| {
                                                t.elapsed() >= UPLOAD_LAST_SYNC_REFRESH_INTERVAL
                                            });
                                        let refresh_ts = should_refresh_last_sync.then(|| {
                                            Utc::now()
                                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                                        });
                                        let flush_batch = UploadDbFlushBatch {
                                            items: std::mem::take(&mut pending_upload_items),
                                            activities: std::mem::take(
                                                &mut pending_upload_activities,
                                            ),
                                            clear_rejected: std::mem::take(
                                                &mut pending_clear_rejected,
                                            ),
                                            last_sync_at_utc: refresh_ts,
                                        };
                                        match db_flush_tx.try_send(flush_batch) {
                                            Ok(()) => {
                                                let now_flush = std::time::Instant::now();
                                                last_upload_flush = now_flush;
                                                if should_refresh_last_sync {
                                                    last_sync_meta_refresh = Some(now_flush);
                                                }
                                            }
                                            Err(tokio::sync::mpsc::error::TrySendError::Full(
                                                returned,
                                            )) => {
                                                // Background SQLite writer is still busy; retain
                                                // and coalesce into the next flush instead of
                                                // blocking HTTP upload workers.
                                                pending_upload_items = returned.items;
                                                pending_upload_activities = returned.activities;
                                                pending_clear_rejected = returned.clear_rejected;
                                            }
                                            Err(tokio::sync::mpsc::error::TrySendError::Closed(
                                                returned,
                                            )) => {
                                                pending_upload_items = returned.items;
                                                pending_upload_activities = returned.activities;
                                                pending_clear_rejected = returned.clear_rejected;
                                                batch_cancel.cancel();
                                                schedule_cancel.cancel();
                                            }
                                        }
                                    }
                                    let uploads_since_hb =
                                        ctx.uploads.saturating_sub(uploads_at_last_heartbeat);
                                    if uploads_since_hb >= UPLOAD_HEARTBEAT_LOG_ITEMS
                                        || (uploads_since_hb > 0
                                            && last_heartbeat_log.elapsed()
                                                >= UPLOAD_HEARTBEAT_LOG_INTERVAL)
                                    {
                                        let elapsed_secs =
                                            last_heartbeat_log.elapsed().as_secs_f64().max(0.001);
                                        let rate = uploads_since_hb as f64 / elapsed_secs;
                                        let now_upload_bytes =
                                            self.client.telemetry_snapshot().upload_bytes_total;
                                        let bytes_since_hb = now_upload_bytes
                                            .saturating_sub(upload_bytes_at_last_heartbeat);
                                        let mib_rate = (bytes_since_hb as f64 / (1024.0 * 1024.0))
                                            / elapsed_secs;
                                        tracing::info!(
                                            root = %root_name,
                                            batch_uploads = ctx.uploads,
                                            batch_total = total_transfers,
                                            files_per_sec = format_args!("{rate:.2}"),
                                            mib_per_sec = format_args!("{mib_rate:.2}"),
                                            "sync upload progress heartbeat"
                                        );
                                        last_heartbeat_log = std::time::Instant::now();
                                        uploads_at_last_heartbeat = ctx.uploads;
                                        upload_bytes_at_last_heartbeat = now_upload_bytes;
                                    }
                                }
                                TransferOutcomeKind::Downloaded => {
                                    ctx.downloads += 1;
                                    ctx.actions_executed += 1;
                                }
                                TransferOutcomeKind::DownloadedBatched { tracked, activity } => {
                                    ctx.downloads += 1;
                                    ctx.actions_executed += 1;
                                    pending_upload_items.push(*tracked);
                                    pending_upload_activities.push(*activity);
                                    if immediate_flush_mode
                                        || pending_upload_items.len() >= UPLOAD_DB_BATCH_MAX_ITEMS
                                        || last_upload_flush.elapsed()
                                            >= UPLOAD_DB_BATCH_FLUSH_INTERVAL
                                    {
                                        let should_refresh_last_sync =
                                            last_sync_meta_refresh.is_none_or(|t| {
                                                t.elapsed() >= UPLOAD_LAST_SYNC_REFRESH_INTERVAL
                                            });
                                        let refresh_ts = should_refresh_last_sync.then(|| {
                                            Utc::now()
                                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                                        });
                                        let flush_batch = UploadDbFlushBatch {
                                            items: std::mem::take(&mut pending_upload_items),
                                            activities: std::mem::take(
                                                &mut pending_upload_activities,
                                            ),
                                            clear_rejected: std::mem::take(
                                                &mut pending_clear_rejected,
                                            ),
                                            last_sync_at_utc: refresh_ts,
                                        };
                                        match db_flush_tx.try_send(flush_batch) {
                                            Ok(()) => {
                                                let now_flush = std::time::Instant::now();
                                                last_upload_flush = now_flush;
                                                if should_refresh_last_sync {
                                                    last_sync_meta_refresh = Some(now_flush);
                                                }
                                            }
                                            Err(tokio::sync::mpsc::error::TrySendError::Full(
                                                returned,
                                            )) => {
                                                pending_upload_items = returned.items;
                                                pending_upload_activities = returned.activities;
                                                pending_clear_rejected = returned.clear_rejected;
                                            }
                                            Err(tokio::sync::mpsc::error::TrySendError::Closed(
                                                returned,
                                            )) => {
                                                pending_upload_items = returned.items;
                                                pending_upload_activities = returned.activities;
                                                pending_clear_rejected = returned.clear_rejected;
                                                batch_cancel.cancel();
                                                schedule_cancel.cancel();
                                            }
                                        }
                                    }
                                }
                                TransferOutcomeKind::SmallConflictResolved { uploaded_copy } => {
                                    ctx.small_conflicts_resolved += 1;
                                    ctx.downloads += 1;
                                    if uploaded_copy {
                                        ctx.uploads += 1;
                                    } else {
                                        ctx.uploads_rejected += 1;
                                    }
                                    ctx.actions_executed += 1;
                                }
                                TransferOutcomeKind::LargeConflictFlagged => {
                                    ctx.large_conflicts_flagged += 1;
                                    ctx.actions_executed += 1;
                                }
                                TransferOutcomeKind::ReadOnlyPreserved => {
                                    ctx.read_only_preserved += 1;
                                    ctx.downloads += 1;
                                    ctx.actions_executed += 1;
                                }
                                TransferOutcomeKind::UploadRejected => {
                                    ctx.uploads_rejected += 1;
                                }
                                TransferOutcomeKind::AdoptedExisting {
                                    namemap_dirty_parent,
                                } => {
                                    ctx.actions_executed += 1;
                                    if let Some((pid, prel)) = namemap_dirty_parent {
                                        ctx.dirty_namemap_parents.mark(&self.store, pid, prel);
                                    }
                                }
                                TransferOutcomeKind::SkippedTransientLocal => {
                                    saw_skipped_transient_local = true;
                                }
                                TransferOutcomeKind::SetAside => ctx.changes_set_aside += 1,
                                TransferOutcomeKind::YieldedSplitBackup => {
                                    saw_split_yield = true;
                                    if let Some(p) = yield_probe {
                                        p.mark_yielded();
                                    }
                                    schedule_cancel.cancel();
                                }
                            }
                        }
                    }
                },
            )
            .await;
        drop(_cancel_forwarder);

        // Unconditionally flush any remaining buffered completed uploads to SQLite even when
        // cancelled or aborted so every finished Box upload is durably tracked immediately.
        if !pending_upload_items.is_empty()
            || !pending_upload_activities.is_empty()
            || !pending_clear_rejected.is_empty()
        {
            let refresh_ts = (ctx.uploads > 0
                && last_sync_meta_refresh.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)))
            .then(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            let final_batch = UploadDbFlushBatch {
                items: std::mem::take(&mut pending_upload_items),
                activities: std::mem::take(&mut pending_upload_activities),
                clear_rejected: std::mem::take(&mut pending_clear_rejected),
                last_sync_at_utc: refresh_ts,
            };
            let _ = db_flush_tx.send(final_batch).await;
        }
        drop(db_flush_tx);
        match db_writer.await {
            Ok(Some(db_err)) => {
                if first_fatal_err.is_none() {
                    first_fatal_err = Some(ReconcileError::Db(db_err));
                }
            }
            Ok(None) => {}
            Err(join_err) => {
                if first_fatal_err.is_none() {
                    first_fatal_err =
                        Some(ReconcileError::Io(io::Error::other(join_err.to_string())));
                }
            }
        }
        if saw_skipped_transient_local {
            let _ = self.store.refresh_skipped_paths_alerts(root_id, Utc::now());
        }
        if saw_external_cancel || ext_cancel.is_some_and(CancelSignal::is_cancelled) {
            ctx.dirty_namemap_parents
                .persist_all_best_effort(&self.store);
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = first_fatal_err {
            ctx.dirty_namemap_parents
                .persist_all_best_effort(&self.store);
            return Err(err);
        }
        Ok((saw_split_yield, shared_folder_map))
    }
}
