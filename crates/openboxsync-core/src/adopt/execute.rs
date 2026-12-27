use crate::box_api::{BoxApiClient, BoxApiError};
use crate::db::{
    ActivityLevel, ExclusionRuleType, ItemType, NewActivityEntry, NewRejectedUpload, NewSyncRoot,
    StateStore, SyncMode, SyncRoot, UploadRejectionReason,
};
use crate::paths::AppPaths;
use crate::platform::{remove_file_with_lock_retry, to_os_fs_path};
use crate::queue::{TransferLane, TwoLaneExecutor};
use crate::reconciler::{
    ensure_remote_parents_exist, path_depth, record_upload_rejection, resolve_parent_box_id,
    verify_root_marker, ReconcileError, ReconcilePolicy,
};
use crate::startup::{
    capture_mount_and_device, effective_sync_root_path, ensure_path_outside_custom_cache_dir,
    ensure_path_outside_state_root, normalize_lexical_path, read_root_marker,
    sync_root_paths_conflict, write_root_marker, MountTable, RootMarker,
};
use crate::transfers::TransferConfig;
use chrono::Utc;
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::Hash;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use super::execute_transfers::{
    execute_adopt_transfer_job, AdoptTransferContext, AdoptTransferResult, QueuedAdoptTransfer,
};
use super::helpers::{
    collect_ancestor_prefixes, is_strict_descendant, leaf_name, remap_rel_after_folder_renames,
    rename_rel_leaf_two_step, under_any,
};
use super::recommend::compute_subfolder_disk_summaries;
use super::types::{
    AdoptionAction, AdoptionError, AdoptionExecuteRequest, AdoptionItem, AdoptionJobPhase,
    AdoptionJobProgress, AdoptionMatchKind, AdoptionPreview, AdoptionRemoteMeta, AdoptionReport,
};

/// Batch size for bulk SQLite `tracked_items` upserts when linking exact-match files.
pub(super) const EXACT_MATCH_UPSERT_BATCH_SIZE: usize = 500;

/// Returns `true` when any slash-delimited strict ancestor prefix of `rel_path` is in `prefixes`
/// (`O(depth)` instead of scanning `prefixes` linearly). Semantically identical to
/// `prefixes.iter().any(|pfx| is_strict_descendant(rel_path, pfx))`.
fn has_strict_ancestor_in_set<S: Borrow<str> + Eq + Hash>(
    rel_path: &str,
    prefixes: &HashSet<S>,
) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    for (idx, byte) in rel_path.bytes().enumerate() {
        if byte == b'/' && prefixes.contains(&rel_path[..idx]) {
            return true;
        }
    }
    false
}

/// Returns `true` when `rel_path` itself or any slash-delimited strict ancestor prefix is in
/// `prefixes` (`O(depth)` instead of scanning `prefixes` linearly). Semantically identical to
/// `under_any(rel_path, ...)`.
fn has_self_or_ancestor_in_set<S: Borrow<str> + Eq + Hash>(
    rel_path: &str,
    prefixes: &HashSet<S>,
) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    prefixes.contains(rel_path) || has_strict_ancestor_in_set(rel_path, prefixes)
}

pub(super) struct AdoptionHierarchyFilters {
    pub(super) leave_alone_local_folders: Vec<String>,
    pub(super) leave_alone_remote_folders: Vec<String>,
    pub(super) delete_local_folders: Vec<String>,
    pub(super) exclude_cloud_folders: Vec<String>,
    pub(super) delete_remote_folders: Vec<String>,
    pub(super) needed_local_folder_prefixes: HashSet<String>,
    pub(super) needed_cloud_folder_prefixes: HashSet<String>,
}

pub(super) struct AdoptionExecState<'a> {
    pub(super) root: SyncRoot,
    pub(super) effective_dir: &'a Path,
    pub(super) trust_inodes: bool,
    pub(super) folder_id_map: HashMap<String, String>,
    pub(super) folder_renames: Vec<(String, String)>,
    pub(super) remote_folder_renames: Vec<(String, String)>,
    pub(super) rejected_remote_folder_prefixes: Vec<(String, UploadRejectionReason)>,
    pub(super) created_local_only_folders: HashSet<String>,
    pub(super) transfer_jobs: Vec<QueuedAdoptTransfer>,
    pub(super) local_delete_files: Vec<String>,
    pub(super) local_delete_dirs: Vec<String>,
    pub(super) remote_delete_folders: Vec<AdoptionRemoteMeta>,
    pub(super) remote_delete_files: Vec<AdoptionRemoteMeta>,
    pub(super) filters: AdoptionHierarchyFilters,
    pub(super) report: AdoptionReport,
    /// Some files were busy; the first sync compares the whole folder with Box.
    pub(super) has_files_left: bool,
}

pub(super) struct EnsureParentTarget<'a> {
    pub(super) cur_rel: &'a str,
    pub(super) item_type: ItemType,
    pub(super) size: u64,
    pub(super) mtime_ns: i64,
}

pub(super) struct AdoptionExecProgress<F> {
    pub(super) started_at: Instant,
    pub(super) on_progress: Arc<F>,
    pub(super) items_to_apply: usize,
    pub(super) items_applied: Arc<AtomicUsize>,
}

impl<F> AdoptionExecProgress<F>
where
    F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
{
    pub(super) fn emit(&self, message: String, current_path: Option<String>) {
        let done = self
            .items_applied
            .load(Ordering::Relaxed)
            .min(self.items_to_apply);
        (self.on_progress)(AdoptionJobProgress {
            phase: AdoptionJobPhase::Executing,
            message,
            elapsed_secs: self.started_at.elapsed().as_secs(),
            items_applied: done,
            items_to_apply: self.items_to_apply,
            current_path,
            ..AdoptionJobProgress::default()
        });
    }
}

/// Deterministic executor applying a pre-flight `AdoptionPreview` + user `AdoptionPlan`.
pub struct AdoptionExecutor {
    pub client: BoxApiClient,
    pub store: Arc<StateStore>,
    pub app_paths: AppPaths,
    pub executor: TwoLaneExecutor,
    pub transfer_config: TransferConfig,
    pub policy: ReconcilePolicy,
    pub mount_table: MountTable,
}

impl AdoptionExecutor {
    pub fn new(
        client: BoxApiClient,
        store: Arc<StateStore>,
        app_paths: AppPaths,
        executor: TwoLaneExecutor,
        transfer_config: TransferConfig,
        policy: ReconcilePolicy,
        mount_table: MountTable,
    ) -> Self {
        Self {
            client,
            store,
            app_paths,
            executor,
            transfer_config,
            policy,
            mount_table,
        }
    }

    pub async fn execute(
        &self,
        preview: &AdoptionPreview,
        req: &AdoptionExecuteRequest,
    ) -> Result<AdoptionReport, AdoptionError> {
        self.execute_with_progress(preview, req, |_| {}).await
    }

    pub async fn execute_with_progress<F>(
        &self,
        preview: &AdoptionPreview,
        req: &AdoptionExecuteRequest,
        on_progress: F,
    ) -> Result<AdoptionReport, AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        let progress = AdoptionExecProgress {
            started_at: Instant::now(),
            on_progress: Arc::new(on_progress),
            items_to_apply: preview.items.len(),
            items_applied: Arc::new(AtomicUsize::new(0)),
        };
        progress.emit("Validating adoption plan...".to_string(), None);

        // 1. Strict pre-flight validation BEFORE mutating disk, SQLite, or Box!
        let effective_dir = self.validate_execute_preflight(preview, req)?;

        // Validate every item's resolved action upfront (including parent-folder inclusion cascade)
        // and enforce the `>50` mass remote delete confirmation guard before any side effects.
        let resolved: Vec<(&AdoptionItem, AdoptionAction, bool)> =
            req.plan.resolve_all_with_cascade(&preview.items)?;
        let filters = self.build_hierarchy_filters_and_check_delete_guard(&resolved, req)?;

        // Capture initial Box event stream cursor BEFORE mutating Box on a fresh database so the
        // first post-adoption event poll does not trigger an unnecessary full 500K re-crawl.
        let initial_event_cursor = if self.store.event_stream_position()?.is_none() {
            self.client.get_current_stream_position().await.ok()
        } else {
            None
        };

        // 2. Initialize or update the `SyncRoot` (kept disabled until exclusions & transfers succeed!)
        //    plus `.openboxsync-root` marker on disk.
        let root = self.ensure_adopted_sync_root(req, effective_dir)?;
        let trust_inodes = self
            .mount_table
            .supports_reliable_posix_inodes(effective_dir);

        // Record any sibling case-only filename collisions detected during the dry-run scan.
        for col in &preview.case_collisions {
            let msg = format!(
                "Skipped '{}' because sibling '{}' differs only in letter case (Box folders are case-insensitive)",
                col.skipped_rel_path, col.kept_rel_path
            );
            self.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: col.skipped_rel_path.clone(),
                item_type: col.item_type,
                size: col.size,
                mtime_ns: col.mtime_ns,
                reason: UploadRejectionReason::CaseCollision,
                message: msg,
            })?;
        }

        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        for existing_folder in self.store.list_tracked_folders_for_root(root.id)? {
            folder_id_map.insert(existing_folder.rel_path, existing_folder.box_id);
        }
        let report = AdoptionReport {
            sync_root: root.clone(),
            adopted_matched: 0,
            case_renames_applied: 0,
            local_moves_applied: 0,
            remote_moves_applied: 0,
            uploads: 0,
            downloads: 0,
            conflicts_kept_both: 0,
            left_alone_excluded: 0,
            cloud_excluded: 0,
            absent_top_folders_excluded: 0,
            local_deletes: 0,
            remote_deletes: 0,
            read_only_preserved: 0,
            uploads_rejected: 0,
            deferred_to_first_sync: 0,
            subfolder_summaries: Vec::new(),
        };

        let mut state = AdoptionExecState {
            root,
            effective_dir,
            trust_inodes,
            folder_id_map,
            folder_renames: Vec::new(),
            remote_folder_renames: Vec::new(),
            rejected_remote_folder_prefixes: Vec::new(),
            created_local_only_folders: HashSet::new(),
            transfer_jobs: Vec::new(),
            local_delete_files: Vec::new(),
            local_delete_dirs: Vec::new(),
            remote_delete_folders: Vec::new(),
            remote_delete_files: Vec::new(),
            filters,
            report,
            has_files_left: false,
        };

        // Stages 1–3: folder alignment, remote folder creation, zero-transfer file linking.
        self.run_stage1_align_folders(preview, &resolved, &mut state)
            .await?;
        self.run_stage2_create_local_only_folders(&resolved, &mut state)
            .await?;
        self.run_stage3_link_zero_transfer_files(&resolved, &mut state, &progress)
            .await?;

        // Stage 4: prepare & dispatch file transfers + collect exclusions & deletions.
        self.run_stage4_prepare_transfers_and_deletions(&resolved, &mut state, &progress)
            .await?;
        self.run_stage4_dispatch_transfers(&mut state, &progress)
            .await?;

        // Stage 5: execute explicit local & remote deletions safely.
        self.run_stage5_deletions(&mut state).await?;

        // Finalize cursor, enable sync root, log activity, and compute post-adoption summaries.
        self.finalize_adopted_root(req, initial_event_cursor.as_deref(), state, &progress)
            .await
    }

    fn validate_execute_preflight<'a>(
        &self,
        preview: &AdoptionPreview,
        req: &'a AdoptionExecuteRequest,
    ) -> Result<&'a Path, AdoptionError> {
        if matches!(
            req.sync_mode,
            SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
        ) {
            return Err(AdoptionError::UnsupportedSyncMode(req.sync_mode));
        }

        let effective_dir = req
            .local_override_path
            .as_deref()
            .unwrap_or(req.local_path.as_path());
        if req.local_path.to_str().is_none()
            || req
                .local_override_path
                .as_ref()
                .is_some_and(|p| p.to_str().is_none())
        {
            return Err(AdoptionError::InvalidDirectory(
                "adoption directory path must be valid UTF-8".to_string(),
            ));
        }
        if normalize_lexical_path(effective_dir) != normalize_lexical_path(&preview.local_dir) {
            return Err(AdoptionError::InvalidDirectory(format!(
                "execution path {} does not match scanned preview directory {}",
                effective_dir.display(),
                preview.local_dir.display()
            )));
        }
        if req.box_folder_id != preview.box_folder_id {
            return Err(AdoptionError::InvalidDirectory(format!(
                "execution box_folder_id `{}` does not match scanned preview `{}`",
                req.box_folder_id, preview.box_folder_id
            )));
        }
        let dir_meta = fs::symlink_metadata(effective_dir).map_err(|e| {
            AdoptionError::InvalidDirectory(format!(
                "target adoption directory {} cannot be inspected: {e}",
                effective_dir.display()
            ))
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(AdoptionError::InvalidDirectory(format!(
                "target adoption directory {} must be an existing non-symlink directory",
                effective_dir.display()
            )));
        }

        ensure_path_outside_state_root(effective_dir, &self.app_paths)?;
        ensure_path_outside_custom_cache_dir(effective_dir, &self.store)?;

        let existing_roots = self.store.list_sync_roots()?;
        if let Some(existing_same) = existing_roots
            .iter()
            .find(|r| r.box_folder_id == req.box_folder_id)
        {
            if existing_same.sync_mode == SyncMode::OnlineOnly {
                return Err(AdoptionError::InvalidDirectory(format!(
                    "Box folder '{}' ({}) is already registered in Online-Only mode at {}; switch or deselect it before adopting a local folder",
                    existing_same.name,
                    existing_same.box_folder_id,
                    effective_sync_root_path(existing_same).display()
                )));
            }
            if normalize_lexical_path(effective_sync_root_path(existing_same))
                != normalize_lexical_path(effective_dir)
                && !self
                    .store
                    .list_tracked_items_for_root(existing_same.id)?
                    .is_empty()
            {
                return Err(AdoptionError::InvalidDirectory(format!(
                    "Box folder '{}' ({}) is already actively synced at {}; deselect or move it before adopting {}",
                    existing_same.name,
                    existing_same.box_folder_id,
                    effective_sync_root_path(existing_same).display(),
                    effective_dir.display()
                )));
            }
        }
        if let Some(other) = existing_roots.iter().find(|other| {
            other.box_folder_id != req.box_folder_id
                && sync_root_paths_conflict(
                    req.sync_mode,
                    effective_dir,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err(AdoptionError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "adoption path {} overlaps existing sync root '{}' ({})",
                    effective_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            )));
        }

        Ok(effective_dir)
    }

    fn build_hierarchy_filters_and_check_delete_guard(
        &self,
        resolved: &[(&AdoptionItem, AdoptionAction, bool)],
        req: &AdoptionExecuteRequest,
    ) -> Result<AdoptionHierarchyFilters, AdoptionError> {
        // Compute hierarchical folder dependencies upfront so both safety guards and every stage
        // enforce identical ancestor-folder precedence.
        let leave_alone_local_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, is_exp)| {
                let is_folder_side = it.item_type == ItemType::Folder
                    || it
                        .local
                        .as_ref()
                        .is_some_and(|l| l.item_type == ItemType::Folder);
                if is_folder_side && *is_exp && *act == AdoptionAction::LeaveAlone {
                    it.local.as_ref().map(|l| l.rel_path.clone())
                } else {
                    None
                }
            })
            .collect();

        let leave_alone_remote_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, is_exp)| {
                let is_folder_side = it.item_type == ItemType::Folder
                    || it
                        .remote
                        .as_ref()
                        .is_some_and(|r| r.item_type == ItemType::Folder);
                if is_folder_side && *is_exp && *act == AdoptionAction::LeaveAlone {
                    it.remote.as_ref().map(|r| r.rel_path.clone())
                } else {
                    None
                }
            })
            .collect();

        let leave_alone_local_set: HashSet<&str> = leave_alone_local_folders
            .iter()
            .map(String::as_str)
            .collect();
        let leave_alone_remote_set: HashSet<&str> = leave_alone_remote_folders
            .iter()
            .map(String::as_str)
            .collect();

        let delete_local_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, _)| {
                if it.match_kind == AdoptionMatchKind::LocalOnly
                    && it.item_type == ItemType::Folder
                    && *act == AdoptionAction::DeleteLocal
                {
                    let l = it.local.as_ref()?;
                    if has_strict_ancestor_in_set(&l.rel_path, &leave_alone_local_set) {
                        None
                    } else {
                        Some(l.rel_path.clone())
                    }
                } else {
                    None
                }
            })
            .collect();

        let exclude_cloud_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, is_exp)| {
                if it.match_kind == AdoptionMatchKind::CloudOnly
                    && it.item_type == ItemType::Folder
                    && *is_exp
                    && *act == AdoptionAction::Exclude
                {
                    it.remote.as_ref().map(|r| r.rel_path.clone())
                } else {
                    None
                }
            })
            .collect();
        let exclude_cloud_set: HashSet<&str> =
            exclude_cloud_folders.iter().map(String::as_str).collect();

        // Enforce `>50` remote file deletion confirmation guard BEFORE any side effects
        // (counting both `CloudOnly` files and `MovedMatch` files whose remote ancestor is deleted).
        let delete_remote_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, _)| {
                if it.match_kind == AdoptionMatchKind::CloudOnly
                    && it.item_type == ItemType::Folder
                    && *act == AdoptionAction::DeleteFromBox
                {
                    let r = it.remote.as_ref()?;
                    if has_strict_ancestor_in_set(&r.rel_path, &exclude_cloud_set)
                        || has_self_or_ancestor_in_set(&r.rel_path, &leave_alone_remote_set)
                    {
                        None
                    } else {
                        Some(r.rel_path.clone())
                    }
                } else {
                    None
                }
            })
            .collect();
        let delete_local_set: HashSet<&str> =
            delete_local_folders.iter().map(String::as_str).collect();
        let delete_remote_set: HashSet<&str> =
            delete_remote_folders.iter().map(String::as_str).collect();

        let delete_remote_file_paths: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, _)| {
                if it.item_type != ItemType::File {
                    return None;
                }
                let r = it.remote.as_ref()?;
                if has_strict_ancestor_in_set(&r.rel_path, &exclude_cloud_set)
                    || has_self_or_ancestor_in_set(&r.rel_path, &leave_alone_remote_set)
                {
                    return None;
                }
                let under_deleted_folder =
                    has_strict_ancestor_in_set(&r.rel_path, &delete_remote_set);
                if (it.match_kind == AdoptionMatchKind::CloudOnly
                    && *act == AdoptionAction::DeleteFromBox)
                    || under_deleted_folder
                {
                    Some(r.rel_path.clone())
                } else {
                    None
                }
            })
            .collect();

        if delete_remote_file_paths.len() > self.policy.max_local_deletes_per_batch
            && !req.plan.confirm_mass_remote_delete
        {
            let sample_paths = delete_remote_file_paths.iter().take(10).cloned().collect();
            return Err(AdoptionError::MassRemoteDeleteConfirmationRequired {
                detected_file_deletes: delete_remote_file_paths.len(),
                limit: self.policy.max_local_deletes_per_batch,
                sample_paths,
            });
        }

        // Determine which `LocalOnly` / `CloudOnly` folders have at least one synced descendant
        // (e.g. when preset is `CloudAuthoritative` -> `LeaveAlone` on folders, or `exclude_all_cloud_only`
        // is active, and the user explicitly overrides one file inside to upload/download).
        let mut needed_local_folder_prefixes: HashSet<String> = HashSet::new();
        let mut needed_cloud_folder_prefixes: HashSet<String> = HashSet::new();

        for &(it, act, _) in resolved {
            match (it.match_kind, act) {
                (AdoptionMatchKind::LocalOnly, AdoptionAction::UploadToBox) => {
                    if let Some(ref l) = it.local {
                        if !has_self_or_ancestor_in_set(&l.rel_path, &leave_alone_local_set)
                            && !has_self_or_ancestor_in_set(&l.rel_path, &delete_local_set)
                        {
                            collect_ancestor_prefixes(
                                &l.rel_path,
                                &mut needed_local_folder_prefixes,
                            );
                        }
                    }
                }
                (
                    AdoptionMatchKind::MovedMatch,
                    AdoptionAction::UseLocal | AdoptionAction::KeepBoth,
                ) => {
                    let local_blocked = it.local.as_ref().is_some_and(|l| {
                        has_self_or_ancestor_in_set(&l.rel_path, &leave_alone_local_set)
                            || has_self_or_ancestor_in_set(&l.rel_path, &delete_local_set)
                    });
                    let remote_blocked = it.remote.as_ref().is_some_and(|r| {
                        has_self_or_ancestor_in_set(&r.rel_path, &delete_remote_set)
                            || has_self_or_ancestor_in_set(&r.rel_path, &exclude_cloud_set)
                            || has_self_or_ancestor_in_set(&r.rel_path, &leave_alone_remote_set)
                    });
                    if !local_blocked {
                        if let Some(ref l) = it.local {
                            collect_ancestor_prefixes(
                                &l.rel_path,
                                &mut needed_local_folder_prefixes,
                            );
                        }
                    }
                    if act == AdoptionAction::KeepBoth && !remote_blocked {
                        if let Some(ref r) = it.remote {
                            collect_ancestor_prefixes(
                                &r.rel_path,
                                &mut needed_cloud_folder_prefixes,
                            );
                        }
                    }
                }
                (
                    AdoptionMatchKind::MovedMatch,
                    AdoptionAction::AdoptMatched | AdoptionAction::UseCloud,
                ) => {
                    if let Some(ref r) = it.remote {
                        let local_blocked = it.local.as_ref().is_some_and(|l| {
                            has_self_or_ancestor_in_set(&l.rel_path, &leave_alone_local_set)
                        });
                        if !local_blocked
                            && !has_self_or_ancestor_in_set(&r.rel_path, &exclude_cloud_set)
                            && !has_self_or_ancestor_in_set(&r.rel_path, &delete_remote_set)
                            && !has_self_or_ancestor_in_set(&r.rel_path, &leave_alone_remote_set)
                        {
                            collect_ancestor_prefixes(
                                &r.rel_path,
                                &mut needed_cloud_folder_prefixes,
                            );
                        }
                    }
                }
                (AdoptionMatchKind::CloudOnly, AdoptionAction::DownloadFromBox) => {
                    if let Some(ref r) = it.remote {
                        if !has_self_or_ancestor_in_set(&r.rel_path, &exclude_cloud_set)
                            && !has_self_or_ancestor_in_set(&r.rel_path, &delete_remote_set)
                            && !has_self_or_ancestor_in_set(&r.rel_path, &leave_alone_remote_set)
                        {
                            collect_ancestor_prefixes(
                                &r.rel_path,
                                &mut needed_cloud_folder_prefixes,
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        drop(leave_alone_local_set);
        drop(leave_alone_remote_set);
        drop(delete_local_set);
        drop(exclude_cloud_set);
        drop(delete_remote_set);

        Ok(AdoptionHierarchyFilters {
            leave_alone_local_folders,
            leave_alone_remote_folders,
            delete_local_folders,
            exclude_cloud_folders,
            delete_remote_folders,
            needed_local_folder_prefixes,
            needed_cloud_folder_prefixes,
        })
    }

    /// Stage 4A — Prepare transfers for `Modified`, `LocalOnly`, and `CloudOnly` items plus
    /// collect exclusions and deletions.
    async fn run_stage4_prepare_transfers_and_deletions<F>(
        &self,
        resolved: &[(&AdoptionItem, AdoptionAction, bool)],
        state: &mut AdoptionExecState<'_>,
        progress: &AdoptionExecProgress<F>,
    ) -> Result<(), AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        progress.emit(
            format!(
                "Preparing file transfers & exclusions... ({} / {})",
                progress
                    .items_applied
                    .load(Ordering::Relaxed)
                    .min(progress.items_to_apply),
                progress.items_to_apply
            ),
            None,
        );

        // Precompute `O(1)`-lookup sets of uncreated `LocalOnly/LeaveAlone` folders and excluded
        // `CloudOnly/Exclude` folders once before iterating `resolved` so ancestor-coverage checks
        // run in `O(N * depth)` instead of `O(N^2)`.
        let uncreated_leave_alone_local_folders: HashSet<&str> = resolved
            .iter()
            .filter_map(|&(other, o_act, _)| {
                if other.match_kind == AdoptionMatchKind::LocalOnly
                    && other.item_type == ItemType::Folder
                    && o_act == AdoptionAction::LeaveAlone
                {
                    other
                        .local
                        .as_ref()
                        .filter(|ol| !state.created_local_only_folders.contains(&ol.rel_path))
                        .map(|ol| ol.rel_path.as_str())
                } else {
                    None
                }
            })
            .collect();
        let excluded_cloud_only_folders: HashSet<&str> = resolved
            .iter()
            .filter_map(|&(other, o_act, _)| {
                if other.match_kind == AdoptionMatchKind::CloudOnly
                    && other.item_type == ItemType::Folder
                    && o_act == AdoptionAction::Exclude
                {
                    other
                        .remote
                        .as_ref()
                        .filter(|or_meta| {
                            !state
                                .filters
                                .needed_cloud_folder_prefixes
                                .contains(&or_meta.rel_path)
                        })
                        .map(|or_meta| or_meta.rel_path.as_str())
                } else {
                    None
                }
            })
            .collect();

        for &(item, act, is_explicit) in resolved {
            match item.match_kind {
                AdoptionMatchKind::ExactMatch
                | AdoptionMatchKind::CaseRenameMatch
                | AdoptionMatchKind::MovedMatch => {}

                AdoptionMatchKind::Modified => {
                    let (Some(ref l), Some(ref r)) = (&item.local, &item.remote) else {
                        continue;
                    };
                    // Rare file-vs-folder type mismatches were already handled in Stage 1.
                    if l.item_type != ItemType::File || r.item_type != ItemType::File {
                        continue;
                    }
                    if under_any(&l.rel_path, &state.filters.leave_alone_local_folders)
                        || under_any(&r.rel_path, &state.filters.leave_alone_remote_folders)
                    {
                        continue;
                    }
                    let cur_local =
                        remap_rel_after_folder_renames(&l.rel_path, &state.folder_renames);
                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &state.remote_folder_renames);
                    let mut r_snap = r.to_snapshot();
                    r_snap.rel_path = eff_remote_rel.clone();
                    r_snap.name = leaf_name(&eff_remote_rel).to_string();

                    match act {
                        AdoptionAction::LeaveAlone => {
                            self.store.add_exclusion_rule(
                                state.root.id,
                                ExclusionRuleType::RelPath,
                                &cur_local,
                            )?;
                            if cur_local != eff_remote_rel {
                                self.store.add_exclusion_rule(
                                    state.root.id,
                                    ExclusionRuleType::RelPath,
                                    &eff_remote_rel,
                                )?;
                            }
                            self.store.add_exclusion_rule(
                                state.root.id,
                                ExclusionRuleType::BoxItemId,
                                &r.box_id,
                            )?;
                            state.report.left_alone_excluded += 1;
                        }
                        AdoptionAction::UseCloud => {
                            state
                                .transfer_jobs
                                .push(QueuedAdoptTransfer::ModifiedUseCloud {
                                    cur_local_rel: cur_local,
                                    remote: r_snap,
                                });
                        }
                        AdoptionAction::UseLocal => {
                            if cur_local != eff_remote_rel {
                                let renamed = rename_rel_leaf_two_step(
                                    state.effective_dir,
                                    &cur_local,
                                    &eff_remote_rel,
                                )?;
                                if renamed {
                                    state.report.case_renames_applied += 1;
                                }
                            }
                            let parent_id = r
                                .parent_box_id
                                .clone()
                                .or_else(|| {
                                    resolve_parent_box_id(
                                        &eff_remote_rel,
                                        &state.root.box_folder_id,
                                        &state.folder_id_map,
                                    )
                                    .ok()
                                })
                                .unwrap_or_else(|| state.root.box_folder_id.clone());
                            let mut local_snap = l.to_snapshot();
                            local_snap.rel_path = eff_remote_rel.clone();
                            local_snap.name = leaf_name(&eff_remote_rel).to_string();
                            state
                                .transfer_jobs
                                .push(QueuedAdoptTransfer::ModifiedUseLocal {
                                    parent_id,
                                    local: local_snap,
                                    remote: r_snap,
                                });
                        }
                        AdoptionAction::KeepBoth => {
                            let parent_id = r
                                .parent_box_id
                                .clone()
                                .or_else(|| {
                                    resolve_parent_box_id(
                                        &eff_remote_rel,
                                        &state.root.box_folder_id,
                                        &state.folder_id_map,
                                    )
                                    .ok()
                                })
                                .unwrap_or_else(|| state.root.box_folder_id.clone());
                            state
                                .transfer_jobs
                                .push(QueuedAdoptTransfer::ModifiedKeepBoth {
                                    cur_local_rel: cur_local,
                                    parent_id,
                                    remote: r_snap,
                                });
                        }
                        _ => {}
                    }
                }

                AdoptionMatchKind::LocalOnly => {
                    let Some(ref l) = item.local else {
                        continue;
                    };
                    let cur_local =
                        remap_rel_after_folder_renames(&l.rel_path, &state.folder_renames);

                    if state
                        .filters
                        .leave_alone_local_folders
                        .iter()
                        .any(|pfx| is_strict_descendant(&l.rel_path, pfx))
                    {
                        continue;
                    }

                    // For descendants of an explicit `DeleteLocal` folder, record each explicitly
                    // scanned `LocalOnly` file/subfolder individually so Stage 5 unlinks ONLY
                    // previewed items (never calling `fs::remove_dir_all` over unshown `.boxignore`d
                    // files, symlinks, non-UTF-8 files, or `MovedMatch` kept files).
                    if state
                        .filters
                        .delete_local_folders
                        .iter()
                        .any(|pfx| is_strict_descendant(&l.rel_path, pfx))
                    {
                        if l.item_type == ItemType::Folder {
                            state.local_delete_dirs.push(cur_local);
                        } else {
                            state.local_delete_files.push(cur_local);
                        }
                        continue;
                    }

                    match act {
                        AdoptionAction::LeaveAlone => {
                            if l.item_type == ItemType::Folder
                                && state.created_local_only_folders.contains(&l.rel_path)
                            {
                                // Folder was materialized on Box because a child was explicitly set to UploadToBox;
                                // do NOT add a folder-wide RelPath exclusion that would hide the synced child!
                                continue;
                            }
                            let covered_by_uncreated_ancestor = has_strict_ancestor_in_set(
                                &l.rel_path,
                                &uncreated_leave_alone_local_folders,
                            );
                            if !covered_by_uncreated_ancestor || is_explicit {
                                self.store.add_exclusion_rule(
                                    state.root.id,
                                    ExclusionRuleType::RelPath,
                                    &cur_local,
                                )?;
                            }
                            state.report.left_alone_excluded += 1;
                        }
                        AdoptionAction::DeleteLocal => {
                            if l.item_type == ItemType::Folder {
                                state.local_delete_dirs.push(cur_local);
                            } else {
                                state.local_delete_files.push(cur_local);
                            }
                        }
                        AdoptionAction::UploadToBox if l.item_type == ItemType::File => {
                            if let Some(parent_id) = self
                                .ensure_remote_parents_or_reject(
                                    state,
                                    &EnsureParentTarget {
                                        cur_rel: &cur_local,
                                        item_type: ItemType::File,
                                        size: l.size,
                                        mtime_ns: l.mtime_ns,
                                    },
                                )
                                .await?
                            {
                                let mut local_snap = l.to_snapshot();
                                local_snap.rel_path = cur_local.clone();
                                local_snap.name = leaf_name(&cur_local).to_string();
                                state.transfer_jobs.push(QueuedAdoptTransfer::UploadNew {
                                    rel_path: cur_local,
                                    parent_id,
                                    local: local_snap,
                                });
                            }
                        }
                        _ => {}
                    }
                }

                AdoptionMatchKind::CloudOnly => {
                    let Some(ref r) = item.remote else {
                        continue;
                    };

                    if under_any(&r.rel_path, &state.filters.leave_alone_remote_folders) {
                        continue;
                    }
                    if state
                        .filters
                        .delete_remote_folders
                        .iter()
                        .any(|pfx| is_strict_descendant(&r.rel_path, pfx))
                    {
                        continue;
                    }
                    if state
                        .filters
                        .exclude_cloud_folders
                        .iter()
                        .any(|pfx| is_strict_descendant(&r.rel_path, pfx))
                    {
                        continue;
                    }

                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &state.remote_folder_renames);
                    let mut r_meta = r.clone();
                    r_meta.rel_path = eff_remote_rel.clone();
                    r_meta.name = leaf_name(&eff_remote_rel).to_string();

                    match act {
                        AdoptionAction::Exclude => {
                            if r.item_type == ItemType::Folder
                                && state
                                    .filters
                                    .needed_cloud_folder_prefixes
                                    .contains(&r.rel_path)
                            {
                                continue;
                            }
                            let covered_by_excluded_ancestor = has_strict_ancestor_in_set(
                                &r.rel_path,
                                &excluded_cloud_only_folders,
                            );
                            if !covered_by_excluded_ancestor || is_explicit {
                                self.store.add_exclusion_rule(
                                    state.root.id,
                                    ExclusionRuleType::BoxItemId,
                                    &r.box_id,
                                )?;
                                self.store.add_exclusion_rule(
                                    state.root.id,
                                    ExclusionRuleType::RelPath,
                                    &eff_remote_rel,
                                )?;
                            }
                            state.report.cloud_excluded += 1;
                        }
                        AdoptionAction::DeleteFromBox => {
                            if r.item_type == ItemType::Folder {
                                state.remote_delete_folders.push(r_meta);
                            } else {
                                state.remote_delete_files.push(r_meta);
                            }
                        }
                        AdoptionAction::DownloadFromBox if r.item_type == ItemType::File => {
                            state
                                .transfer_jobs
                                .push(QueuedAdoptTransfer::DownloadCloud {
                                    remote: r_meta.to_snapshot(),
                                });
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// Stage 4B — Execute queued file transfers concurrently across the Two-Lane Priority Executor.
    async fn run_stage4_dispatch_transfers<F>(
        &self,
        state: &mut AdoptionExecState<'_>,
        progress: &AdoptionExecProgress<F>,
    ) -> Result<(), AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        let transfer_jobs = std::mem::take(&mut state.transfer_jobs);
        let total_transfers = transfer_jobs.len();
        let completed_transfers = Arc::new(AtomicUsize::new(0));
        if total_transfers > 0 {
            progress.emit(
                format!("Transferring files (0 / {total_transfers})..."),
                None,
            );
        }
        let mut tasks = Vec::with_capacity(transfer_jobs.len());
        let trust_inodes = state.trust_inodes;
        let root_id = state.root.id;
        let started_at = progress.started_at;
        let items_to_apply = progress.items_to_apply;

        for job in transfer_jobs {
            let lane: TransferLane = match &job {
                QueuedAdoptTransfer::UploadNew { local, .. }
                | QueuedAdoptTransfer::ModifiedUseLocal { local, .. } => {
                    self.executor.lane_for_size(local.size)
                }
                QueuedAdoptTransfer::DownloadCloud { remote }
                | QueuedAdoptTransfer::ModifiedUseCloud { remote, .. }
                | QueuedAdoptTransfer::ModifiedKeepBoth { remote, .. } => {
                    self.executor.lane_for_size(remote.size)
                }
            };
            let job_rel_path = job.rel_path().to_string();
            let client = self.client.clone();
            let store = Arc::clone(&self.store);
            let transfer_cfg = self.transfer_config.clone();
            let policy = self.policy.clone();
            let root_dir = state.effective_dir.to_path_buf();
            let on_prog = Arc::clone(&progress.on_progress);
            let applied_ctr = Arc::clone(&progress.items_applied);
            let done_transfers_ctr = Arc::clone(&completed_transfers);

            tasks.push((lane, async move {
                let ctx = AdoptTransferContext {
                    client: &client,
                    store: &store,
                    transfer_cfg: &transfer_cfg,
                    policy: &policy,
                    root_id,
                    root_dir: &root_dir,
                    trust_inodes,
                };
                let res = execute_adopt_transfer_job(&ctx, job).await;
                let done_t = done_transfers_ctr.fetch_add(1, Ordering::Relaxed) + 1;
                let done_all =
                    (applied_ctr.fetch_add(1, Ordering::Relaxed) + 1).min(items_to_apply);
                on_prog(AdoptionJobProgress {
                    phase: AdoptionJobPhase::Executing,
                    message: format!("Transferring files ({done_t} / {total_transfers})..."),
                    elapsed_secs: started_at.elapsed().as_secs(),
                    items_applied: done_all,
                    items_to_apply,
                    current_path: Some(job_rel_path),
                    ..AdoptionJobProgress::default()
                });
                res
            }));
        }

        let transfer_outcomes = self.executor.execute_all(tasks).await;
        for out in transfer_outcomes {
            match out? {
                AdoptTransferResult::Uploaded => state.report.uploads += 1,
                AdoptTransferResult::Downloaded => state.report.downloads += 1,
                AdoptTransferResult::KeptBoth { uploaded_copy } => {
                    state.report.conflicts_kept_both += 1;
                    state.report.downloads += 1;
                    if uploaded_copy {
                        state.report.uploads += 1;
                    } else {
                        state.report.uploads_rejected += 1;
                    }
                }
                AdoptTransferResult::ReadOnlyPreserved => {
                    state.report.read_only_preserved += 1;
                    state.report.downloads += 1;
                }
                AdoptTransferResult::UploadRejected => {
                    state.report.uploads_rejected += 1;
                }
                AdoptTransferResult::AdoptedIdenticalRace => {
                    state.report.adopted_matched += 1;
                }
                AdoptTransferResult::LeftForFirstSync => {
                    state.has_files_left = true;
                    state.report.deferred_to_first_sync += 1;
                }
            }
        }
        Ok(())
    }

    /// Stage 5 — Execute explicit local & remote deletions safely.
    async fn run_stage5_deletions(
        &self,
        state: &mut AdoptionExecState<'_>,
    ) -> Result<(), AdoptionError> {
        // Local deletes: remove explicitly previewed files directly (`fs::remove_file`, NEVER Trash),
        // then remove explicitly previewed directories deepest-first using non-recursive `fs::remove_dir`
        // so unshown `.boxignore`d files, symlinks, non-UTF-8 files, case collisions, or kept files
        // inside a folder are never silently wiped!
        let mut local_delete_files = std::mem::take(&mut state.local_delete_files);
        local_delete_files.sort();
        local_delete_files.dedup();
        for rel in local_delete_files {
            let full = to_os_fs_path(&state.effective_dir.join(&rel));
            match fs::symlink_metadata(&full) {
                Ok(meta) if !meta.is_dir() || meta.file_type().is_symlink() => {
                    remove_file_with_lock_retry(&full)?;
                    state.report.local_deletes += 1;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(AdoptionError::Io(e)),
            }
        }

        let mut local_delete_dirs = std::mem::take(&mut state.local_delete_dirs);
        local_delete_dirs.sort_by(|a, b| path_depth(b).cmp(&path_depth(a)).then_with(|| b.cmp(a)));
        local_delete_dirs.dedup();
        for rel in local_delete_dirs {
            let full = state.effective_dir.join(&rel);
            match fs::remove_dir(&full) {
                Ok(()) => {
                    state.report.local_deletes += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {
                    // Preserves unshown `.boxignore`d/symlink/case-collision/kept files safely.
                    tracing::debug!(
                        rel_path = %rel,
                        "kept non-empty directory during adoption DeleteLocal to preserve unshown local files"
                    );
                }
                Err(e) => return Err(AdoptionError::Io(e)),
            }
        }

        // Remote deletes: re-verify `.openboxsync-root` UUID marker immediately before issuing any Box `DELETE`!
        let mut remote_delete_folders = std::mem::take(&mut state.remote_delete_folders);
        let remote_delete_files = std::mem::take(&mut state.remote_delete_files);
        if !remote_delete_folders.is_empty() || !remote_delete_files.is_empty() {
            verify_root_marker(state.effective_dir, &state.root.root_marker_uuid)?;

            // Delete folders shallowest-first with `recursive = true` and track deleted folder prefixes
            // so nested items are not deleted twice.
            remote_delete_folders.sort_by_key(|a| path_depth(&a.rel_path));
            let mut deleted_folder_prefixes: HashSet<String> = HashSet::new();
            for rf in remote_delete_folders {
                if has_strict_ancestor_in_set(&rf.rel_path, &deleted_folder_prefixes) {
                    continue;
                }
                match self
                    .client
                    .delete_folder(&rf.box_id, true, rf.etag.as_deref())
                    .await
                {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {
                        let _ = self.store.delete_tracked_item(&rf.box_id);
                        deleted_folder_prefixes.insert(rf.rel_path);
                        state.report.remote_deletes += 1;
                    }
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        // Non-destructive 403 handling: exclude instead of failing adoption.
                        self.store.add_exclusion_rule(
                            state.root.id,
                            ExclusionRuleType::BoxItemId,
                            &rf.box_id,
                        )?;
                        self.store.add_exclusion_rule(
                            state.root.id,
                            ExclusionRuleType::RelPath,
                            &rf.rel_path,
                        )?;
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "read_only_restored".to_string(),
                            sync_root_id: Some(state.root.id),
                            box_id: Some(rf.box_id),
                            rel_path: Some(rf.rel_path.clone()),
                            message: format!(
                                "Cannot delete read-only Box folder '{}' during adoption (HTTP 403: {message}); excluded locally instead",
                                rf.rel_path
                            ),
                            details_json: None,
                        });
                        state.report.cloud_excluded += 1;
                    }
                    Err(err) => return Err(AdoptionError::Api(err)),
                }
            }

            for rfile in remote_delete_files {
                if has_strict_ancestor_in_set(&rfile.rel_path, &deleted_folder_prefixes) {
                    continue;
                }
                match self
                    .client
                    .delete_file(&rfile.box_id, rfile.etag.as_deref())
                    .await
                {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {
                        let _ = self.store.delete_tracked_item(&rfile.box_id);
                        state.report.remote_deletes += 1;
                    }
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        self.store.add_exclusion_rule(
                            state.root.id,
                            ExclusionRuleType::BoxItemId,
                            &rfile.box_id,
                        )?;
                        self.store.add_exclusion_rule(
                            state.root.id,
                            ExclusionRuleType::RelPath,
                            &rfile.rel_path,
                        )?;
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "read_only_restored".to_string(),
                            sync_root_id: Some(state.root.id),
                            box_id: Some(rfile.box_id),
                            rel_path: Some(rfile.rel_path.clone()),
                            message: format!(
                                "Cannot delete read-only Box file '{}' during adoption (HTTP 403: {message}); excluded locally instead",
                                rfile.rel_path
                            ),
                            details_json: None,
                        });
                        state.report.cloud_excluded += 1;
                    }
                    Err(err) => return Err(AdoptionError::Api(err)),
                }
            }
        }
        Ok(())
    }

    async fn finalize_adopted_root<F>(
        &self,
        req: &AdoptionExecuteRequest,
        initial_event_cursor: Option<&str>,
        state: AdoptionExecState<'_>,
        progress: &AdoptionExecProgress<F>,
    ) -> Result<AdoptionReport, AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        let mut report = state.report;
        let root = state.root;

        // Persist initial event stream cursor (if fresh DB), activate the adopted sync root
        // now that all exclusions & transfers succeeded, update `last_full_scan_at`, log activity,
        // and compute post-adoption subfolder summaries.
        if let Some(cursor) = initial_event_cursor {
            if self.store.event_stream_position()?.is_none() {
                let _ = self.store.set_event_stream_position(cursor);
            }
        }
        self.store.set_sync_root_enabled(root.id, true)?;
        if state.has_files_left {
            self.store.request_full_comparison(root.id)?;
        } else {
            self.store
                .update_sync_root_last_full_scan(root.id, Utc::now())?;
        }
        let updated_root = self.store.get_sync_root(root.id)?.unwrap_or(root);

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "folder_adopted".to_string(),
            sync_root_id: Some(updated_root.id),
            box_id: Some(updated_root.box_folder_id.clone()),
            rel_path: None,
            message: format!(
                "Adopted '{}' ({}) with policy '{}': {} matched (0 B), {} uploaded, {} downloaded, {} ignored",
                updated_root.name,
                state.effective_dir.display(),
                req.plan.preset.label(),
                report.adopted_matched,
                report.uploads,
                report.downloads,
                report.left_alone_excluded
            ),
            details_json: None,
        });

        progress.emit(
            "Computing post-adoption subfolder disk usage...".to_string(),
            None,
        );
        let store_for_summary = Arc::clone(&self.store);
        let root_for_summary = updated_root.clone();
        report.subfolder_summaries = tokio::task::spawn_blocking(move || {
            compute_subfolder_disk_summaries(&store_for_summary, &root_for_summary)
        })
        .await
        .map_err(|e| {
            AdoptionError::Io(io::Error::other(format!(
                "subfolder summary task failed: {e}"
            )))
        })??;
        report.sync_root = updated_root;
        Ok(report)
    }

    pub(super) async fn ensure_remote_parents_or_reject(
        &self,
        state: &mut AdoptionExecState<'_>,
        target: &EnsureParentTarget<'_>,
    ) -> Result<Option<String>, AdoptionError> {
        let cur_rel = target.cur_rel;
        if let Some((anc_pfx, anc_reason)) = state
            .rejected_remote_folder_prefixes
            .iter()
            .find(|(pfx, _)| is_strict_descendant(cur_rel, pfx))
        {
            let msg = format!(
                "Skipped '{}' because parent folder '{}' was rejected ({})",
                cur_rel,
                anc_pfx,
                anc_reason.short_label()
            );
            self.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: state.root.id,
                rel_path: cur_rel.to_string(),
                item_type: target.item_type,
                size: target.size,
                mtime_ns: target.mtime_ns,
                reason: *anc_reason,
                message: msg,
            })?;
            state.report.uploads_rejected += 1;
            return Ok(None);
        }

        match ensure_remote_parents_exist(
            &self.client,
            &self.store,
            state.root.id,
            &state.root.box_folder_id,
            state.effective_dir,
            cur_rel,
            state.trust_inodes,
            &mut state.folder_id_map,
        )
        .await
        {
            Ok(pid) => Ok(Some(pid)),
            Err(ReconcileError::Api(BoxApiError::Forbidden { message, .. })) => {
                let parent_rel = cur_rel
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| cur_rel.to_string());
                let warn_msg = format!(
                    "Cannot create parent folder for '{cur_rel}': Box folder is read-only (HTTP 403: {message})"
                );
                record_upload_rejection(
                    &self.store,
                    state.root.id,
                    cur_rel,
                    target.item_type,
                    target.size,
                    target.mtime_ns,
                    UploadRejectionReason::Forbidden,
                    "upload_rejected",
                    &warn_msg,
                )?;
                state
                    .rejected_remote_folder_prefixes
                    .push((parent_rel, UploadRejectionReason::Forbidden));
                state.report.uploads_rejected += 1;
                Ok(None)
            }
            Err(ReconcileError::Api(ref err @ BoxApiError::Conflict { ref message, .. }))
                if err.is_item_name_in_use() =>
            {
                let parent_rel = cur_rel
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| cur_rel.to_string());
                let warn_msg = format!(
                    "Cannot create parent folder for '{cur_rel}': name conflicts on Box (HTTP 409: {message})"
                );
                record_upload_rejection(
                    &self.store,
                    state.root.id,
                    cur_rel,
                    target.item_type,
                    target.size,
                    target.mtime_ns,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    &warn_msg,
                )?;
                state
                    .rejected_remote_folder_prefixes
                    .push((parent_rel, UploadRejectionReason::NameConflict));
                state.report.uploads_rejected += 1;
                Ok(None)
            }
            Err(ReconcileError::Api(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            })) => {
                let parent_rel = cur_rel
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| cur_rel.to_string());
                let warn_msg = format!(
                    "Cannot create parent folder for '{cur_rel}': Box storage quota full (HTTP {status}: {message})"
                );
                record_upload_rejection(
                    &self.store,
                    state.root.id,
                    cur_rel,
                    target.item_type,
                    target.size,
                    target.mtime_ns,
                    UploadRejectionReason::StorageQuotaExceeded,
                    "upload_rejected",
                    &warn_msg,
                )?;
                state
                    .rejected_remote_folder_prefixes
                    .push((parent_rel, UploadRejectionReason::StorageQuotaExceeded));
                state.report.uploads_rejected += 1;
                Ok(None)
            }
            Err(err) => Err(AdoptionError::Reconcile(err)),
        }
    }

    fn ensure_adopted_sync_root(
        &self,
        req: &AdoptionExecuteRequest,
        effective_dir: &Path,
    ) -> Result<SyncRoot, AdoptionError> {
        fs::create_dir_all(effective_dir)?;

        let marker_uuid = match read_root_marker(effective_dir) {
            Ok(existing) if existing.box_folder_id == req.box_folder_id => existing.uuid,
            _ => {
                let marker = RootMarker::new(&req.box_folder_id);
                write_root_marker(effective_dir, &marker)?;
                marker.uuid
            }
        };

        let (expected_mount_point, expected_device_id) =
            capture_mount_and_device(&self.mount_table, effective_dir)?;
        let local_path_str = req.local_path.to_string_lossy().into_owned();
        let override_str = req
            .local_override_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());

        if let Some(existing) = self
            .store
            .get_sync_root_by_box_folder_id(&req.box_folder_id)?
        {
            if existing.name != req.root_name {
                self.store
                    .update_sync_root_name(existing.id, &req.root_name)?;
            }
            if existing.sync_mode != req.sync_mode {
                self.store
                    .update_sync_root_mode(existing.id, req.sync_mode)?;
            }
            self.store.update_sync_root_paths(
                existing.id,
                &local_path_str,
                override_str.as_deref(),
                expected_mount_point.as_deref(),
                expected_device_id,
            )?;
            let updated = self.store.update_sync_root_marker(
                existing.id,
                &marker_uuid,
                expected_mount_point.as_deref(),
                expected_device_id,
            )?;
            // Keep disabled until all adoption exclusions & transfers complete.
            self.store.set_sync_root_enabled(updated.id, false)?;
            return Ok(self.store.get_sync_root(updated.id)?.unwrap_or(updated));
        }

        let created = self.store.insert_sync_root(&NewSyncRoot {
            box_folder_id: req.box_folder_id.clone(),
            name: req.root_name.clone(),
            sync_mode: req.sync_mode,
            local_path: local_path_str,
            local_override_path: override_str,
            root_marker_uuid: marker_uuid,
            expected_mount_point,
            expected_device_id,
            enabled: false,
        })?;
        Ok(created)
    }
}

#[cfg(test)]
mod hierarchy_prefix_tests {
    use super::*;

    #[test]
    fn test_ancestor_prefix_set_helpers_preserve_exact_boundaries_and_case() {
        let prefixes: HashSet<&str> = ["alpha", "nested/dir", "CaseDir"].into_iter().collect();

        // Strict descendants match; exact matches and sibling prefixes do not.
        assert!(has_strict_ancestor_in_set("alpha/file.txt", &prefixes));
        assert!(has_strict_ancestor_in_set(
            "nested/dir/sub/f.bin",
            &prefixes
        ));
        assert!(!has_strict_ancestor_in_set("alpha", &prefixes));
        assert!(!has_strict_ancestor_in_set("alphabet/file.txt", &prefixes));
        assert!(!has_strict_ancestor_in_set("casedir/file.txt", &prefixes));
        assert!(has_strict_ancestor_in_set("CaseDir/file.txt", &prefixes));

        // Self-or-ancestor matches exact path and strict descendants, but never sibling prefixes.
        assert!(has_self_or_ancestor_in_set("alpha", &prefixes));
        assert!(has_self_or_ancestor_in_set("alpha/file.txt", &prefixes));
        assert!(!has_self_or_ancestor_in_set("alphabet", &prefixes));
        assert!(!has_self_or_ancestor_in_set("alphabet/file.txt", &prefixes));
        assert!(!has_self_or_ancestor_in_set("casedir", &prefixes));
        assert!(!has_self_or_ancestor_in_set(
            "alpha/x",
            &HashSet::<&str>::new()
        ));
    }
}
