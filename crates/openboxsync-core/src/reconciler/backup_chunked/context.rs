use super::checkpoint::BackupScanCheckpoint;
use super::pipeline::BackupHeavyTransferPipeline;
use crate::reconciler::executor::{
    DeferredHeavySliceSink, DeferredHeavyUploadTask, FolderMapScope, RejectedScope,
};
use crate::reconciler::scanner::{
    scan_local_direct_children_checked_with_policy_lookup, LocalScanNameConfig, LocalScanPolicy,
};
use crate::reconciler::*;

pub(in crate::reconciler) struct BackupChunkedRunRequest<'a> {
    pub(in crate::reconciler) root: &'a SyncRoot,
    pub(in crate::reconciler) root_dir: &'a Path,
    pub(in crate::reconciler) trust_inodes: bool,
    pub(in crate::reconciler) pre_untracked_actions: usize,
    pub(in crate::reconciler) base_ignore: &'a IgnoreFilter,
    pub(in crate::reconciler) existing_ckpt: Option<BackupScanCheckpoint>,
    pub(in crate::reconciler) yield_probe: Option<&'a BackupYieldProbe>,
    pub(in crate::reconciler) cancel: Option<&'a CancelSignal>,
    pub(in crate::reconciler) progress: Option<&'a SyncProgressCallback>,
}

/// Shared read-only context passed across `BackupUploadOnly` streaming, dispatch, and slice ops.
#[derive(Clone, Copy)]
pub(super) struct BackupPassContext<'a> {
    pub(super) root: &'a SyncRoot,
    pub(super) root_dir: &'a Path,
    pub(super) trust_inodes: bool,
    pub(super) base_ignore: &'a IgnoreFilter,
    pub(super) missing_disks: &'a [String],
    pub(super) mapped_rel_names: Option<&'a Arc<HashMap<String, String>>>,
    pub(super) yield_probe: Option<&'a BackupYieldProbe>,
    pub(super) cancel: Option<&'a CancelSignal>,
    pub(super) progress: Option<&'a SyncProgressCallback>,
}

impl<'a> BackupPassContext<'a> {
    pub(super) fn without_yield(self) -> Self {
        Self {
            yield_probe: None,
            ..self
        }
    }
}

#[derive(Default)]
pub(super) struct SmallSubtreeCoalesceBatch {
    pub(super) prefixes: Vec<String>,
    pub(super) baseline: Vec<TrackedItem>,
    pub(super) entries: Vec<LocalSnapshotEntry>,
    pub(super) case_collisions: Vec<CaseCollisionWarning>,
    pub(super) invalid_names: Vec<InvalidNameWarning>,
    pub(super) unreadable_prefixes: Vec<String>,
    pub(super) total_cost: usize,
    pub(super) total_bytes: u64,
    pub(super) pre_untracked: usize,
    pub(super) last_dir_rel: Option<String>,
}

pub(super) struct StreamingUnitProgressState {
    pub(super) totals: SyncRunTotals,
    pub(super) unit_uploads_base: usize,
    pub(super) root_may_have_rejected: bool,
    pub(super) pending_small: SmallSubtreeCoalesceBatch,
    pub(super) last_unit_heartbeat: std::time::Instant,
    pub(super) uploads_at_last_unit_hb: usize,
    pub(super) upload_bytes_at_last_unit_hb: u64,
}

impl StreamingUnitProgressState {
    pub(super) fn cumulative_unit_uploads(&self) -> usize {
        self.unit_uploads_base.saturating_add(self.totals.uploads)
    }
}

/// Mutable state owned by a single `reconcile_backup_large_unit_streaming` invocation.
pub(super) struct BackupStreamCtx<'a> {
    pub(super) pass: BackupPassContext<'a>,
    pub(super) top_dir: &'a str,
    pub(super) name_cfg: LocalScanNameConfig,
    pub(super) window_limit: usize,
    pub(super) ckpt_key: Option<&'a str>,
    pub(super) planned_ckpt: BackupScanCheckpoint,
    pub(super) stream_state: StreamingUnitProgressState,
    pub(super) pipeline: &'a mut BackupHeavyTransferPipeline,
    pub(super) remaining_delete_budget: &'a mut StreamingDeleteBudget,
}

pub(super) struct PipelineEnqueueSlice {
    pub(super) tasks: Vec<DeferredHeavyUploadTask>,
    pub(super) cursor_after: Option<BackupScanCheckpoint>,
    pub(super) fast_actions_in_slice: usize,
    pub(super) fast_uploads_in_slice: usize,
    pub(super) force_save: bool,
}

pub(super) struct WindowedDirFilesRequest<'a> {
    pub(super) pass: BackupPassContext<'a>,
    pub(super) dir_rel: &'a str,
    pub(super) dir_box_id: &'a str,
    pub(super) dir_ignore: &'a IgnoreFilter,
    pub(super) dir_files: Vec<LocalSnapshotEntry>,
    pub(super) unreadable_prefixes: &'a [String],
    pub(super) initial_case_collisions: usize,
    pub(super) planned_ckpt: &'a mut BackupScanCheckpoint,
    pub(super) ckpt_key: Option<&'a str>,
    pub(super) pipeline: &'a mut BackupHeavyTransferPipeline,
    pub(super) final_dir_cursor: Option<BackupScanCheckpoint>,
    pub(super) remaining_delete_budget: &'a mut StreamingDeleteBudget,
}

pub(super) struct BackupSliceRequest<'a> {
    pub(super) pass: BackupPassContext<'a>,
    pub(super) known_dir_ignore: Option<&'a IgnoreFilter>,
    pub(super) unit_baseline: Vec<TrackedItem>,
    pub(super) unit_local: Vec<LocalSnapshotEntry>,
    pub(super) unreadable_prefixes: &'a [String],
    pub(super) folder_scope: FolderMapScope<'a>,
    pub(super) rejected_scope: RejectedScope<'a>,
    pub(super) case_collisions_skipped: usize,
    pub(super) remaining_delete_budget: &'a mut StreamingDeleteBudget,
    pub(super) deferred_heavy_sink: Option<&'a mut DeferredHeavySliceSink>,
}

impl SyncEngine {
    pub(super) async fn scan_backup_direct_children_async(
        &self,
        pass: BackupPassContext<'_>,
        dir_rel: &str,
        name_cfg: LocalScanNameConfig,
    ) -> Result<(Arc<IgnoreFilter>, LocalScanOutput), ReconcileError> {
        let root_id = pass.root.id;
        let trust_inodes = pass.trust_inodes;
        let store_for_lookup = Arc::clone(&self.store);
        let mapped_rel_names: Arc<HashMap<String, String>> = match pass.mapped_rel_names {
            Some(map) => Arc::clone(map),
            None => Arc::new(self.store.list_mapped_rel_paths_for_root(root_id)?),
        };
        let root_dir_owned = pass.root_dir.to_path_buf();
        let dir_rel_owned = dir_rel.to_string();
        let base_ignore_owned = pass.base_ignore.clone();
        let missing_disks_owned: Vec<String> = pass.missing_disks.to_vec();
        tokio::task::spawn_blocking(move || {
            let is_tracked = |rel: &str| {
                store_for_lookup
                    .get_tracked_item_by_rel_path(root_id, rel)
                    .ok()
                    .flatten()
                    .is_some()
            };
            let existing_remote = |rel: &str| mapped_rel_names.get(rel).cloned();
            scan_local_direct_children_checked_with_policy_lookup(
                &root_dir_owned,
                &dir_rel_owned,
                &base_ignore_owned,
                LocalScanPolicy {
                    is_tracked: &is_tracked,
                    existing_remote_name: &existing_remote,
                    name_cfg,
                    trust_posix_inodes: trust_inodes,
                    missing_disks: &missing_disks_owned,
                },
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?
    }
}
