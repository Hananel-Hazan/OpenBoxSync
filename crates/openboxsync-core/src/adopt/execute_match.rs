use crate::box_api::BoxApiError;
use crate::db::{
    ExclusionRuleType, ItemType, NewRejectedUpload, TrackedItem, UploadRejectionReason,
};
use crate::platform::rename_with_lock_retry;
use crate::reconciler::{
    path_depth, problem_of_one_path, record_upload_rejection, resolve_parent_box_id,
    snapshot_single_local_with_inodes, tracked_from_box_entry, tracked_from_remote_and_local,
    tracked_from_remote_and_path, unique_conflict_rel_path,
};
use std::fs;
use std::io;
use std::sync::atomic::Ordering;

use super::execute::{
    AdoptionExecProgress, AdoptionExecState, AdoptionExecutor, EnsureParentTarget,
    EXACT_MATCH_UPSERT_BATCH_SIZE,
};
use super::execute_transfers::QueuedAdoptTransfer;
use super::helpers::{
    apply_remote_mtime_best_effort, is_strict_descendant, leaf_name, preserve_verified_mtime,
    record_folder_rename, remap_rel_after_folder_renames, rename_rel_leaf_two_step,
    strict_under_any, under_any,
};
use super::types::{
    AdoptionAction, AdoptionError, AdoptionItem, AdoptionMatchKind, AdoptionPreview,
};

impl AdoptionExecutor {
    /// Stage 1 — Align matched folders (`ExactMatch` & `CaseRenameMatch`), resolve rare
    /// file-vs-folder type mismatches before Stage 3, materialize needed `CloudOnly` folders
    /// locally in ascending path depth, and persist exclusions for absent remote folders.
    pub(super) async fn run_stage1_align_folders(
        &self,
        preview: &AdoptionPreview,
        resolved: &[(&AdoptionItem, AdoptionAction, bool)],
        state: &mut AdoptionExecState<'_>,
    ) -> Result<(), AdoptionError> {
        let mut folder_phase1: Vec<(&AdoptionItem, AdoptionAction, bool)> = resolved
            .iter()
            .copied()
            .filter(|(it, _, _)| {
                (it.item_type == ItemType::Folder
                    && matches!(
                        it.match_kind,
                        AdoptionMatchKind::ExactMatch
                            | AdoptionMatchKind::CaseRenameMatch
                            | AdoptionMatchKind::CloudOnly
                    ))
                    || (it.match_kind == AdoptionMatchKind::Modified
                        && it
                            .local
                            .as_ref()
                            .zip(it.remote.as_ref())
                            .is_some_and(|(l, r)| l.item_type != r.item_type))
            })
            .collect();
        folder_phase1.sort_by_key(|(it, _, _)| path_depth(&it.item_key));

        for (item, act, _is_explicit) in folder_phase1 {
            match item.match_kind {
                AdoptionMatchKind::ExactMatch => {
                    let (Some(l), Some(r)) = (&item.local, &item.remote) else {
                        continue;
                    };
                    if strict_under_any(&l.rel_path, &state.filters.leave_alone_local_folders)
                        || strict_under_any(&r.rel_path, &state.filters.leave_alone_remote_folders)
                    {
                        continue;
                    }
                    let cur_local =
                        remap_rel_after_folder_renames(&l.rel_path, &state.folder_renames);
                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &state.remote_folder_renames);
                    if act == AdoptionAction::LeaveAlone {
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
                        continue;
                    }
                    let dir_path = state.effective_dir.join(&eff_remote_rel);
                    fs::create_dir_all(&dir_path)?;
                    let mut r_snap = r.to_snapshot();
                    r_snap.rel_path = eff_remote_rel.clone();
                    r_snap.name = leaf_name(&eff_remote_rel).to_string();
                    let tracked = tracked_from_remote_and_path(
                        &r_snap,
                        state.root.id,
                        &dir_path,
                        state.trust_inodes,
                    )?;
                    self.store.upsert_tracked_item(&tracked)?;
                    state.folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                    state.report.adopted_matched += 1;
                }
                AdoptionMatchKind::CaseRenameMatch => {
                    self.apply_stage1_case_rename_folder(item, act, state)
                        .await?;
                }
                AdoptionMatchKind::Modified => {
                    self.apply_stage1_type_mismatch(item, act, state)?;
                }
                AdoptionMatchKind::CloudOnly => {
                    let Some(ref r) = item.remote else {
                        continue;
                    };
                    if under_any(&r.rel_path, &state.filters.delete_remote_folders)
                        || under_any(&r.rel_path, &state.filters.leave_alone_remote_folders)
                        || (act == AdoptionAction::DeleteFromBox)
                    {
                        continue;
                    }
                    if act == AdoptionAction::Exclude
                        && !state
                            .filters
                            .needed_cloud_folder_prefixes
                            .contains(&r.rel_path)
                    {
                        continue;
                    }
                    if under_any(&r.rel_path, &state.filters.exclude_cloud_folders)
                        && !state
                            .filters
                            .needed_cloud_folder_prefixes
                            .contains(&r.rel_path)
                    {
                        continue;
                    }

                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &state.remote_folder_renames);
                    let dir_path = state.effective_dir.join(&eff_remote_rel);
                    if let Err(err) = fs::create_dir_all(&dir_path) {
                        if problem_of_one_path(&err).is_none() {
                            return Err(err.into());
                        }
                        state.has_files_left = true;
                        state.report.deferred_to_first_sync += 1;
                        continue;
                    }
                    let mut r_snap = r.to_snapshot();
                    r_snap.rel_path = eff_remote_rel.clone();
                    r_snap.name = leaf_name(&eff_remote_rel).to_string();
                    let tracked = tracked_from_remote_and_path(
                        &r_snap,
                        state.root.id,
                        &dir_path,
                        state.trust_inodes,
                    )?;
                    self.store.upsert_tracked_item(&tracked)?;
                    state.folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                }
                _ => {}
            }
        }

        // Persist selective-sync exclusions for absent remote Box folders (at top-level OR nested
        // depths) AFTER Stage 1 so any remote case-rename on an enclosing folder remaps `RelPath`
        // cleanly and folders strictly under an explicitly left-alone parent are not duplicated.
        for folder in &preview.excluded_absent_top_folders {
            if under_any(&folder.rel_path, &state.filters.leave_alone_remote_folders)
                || under_any(&folder.rel_path, &state.filters.delete_remote_folders)
            {
                continue;
            }
            let eff_rel =
                remap_rel_after_folder_renames(&folder.rel_path, &state.remote_folder_renames);
            self.store.add_exclusion_rule(
                state.root.id,
                ExclusionRuleType::BoxItemId,
                &folder.box_id,
            )?;
            self.store
                .add_exclusion_rule(state.root.id, ExclusionRuleType::RelPath, &eff_rel)?;
            state.report.absent_top_folders_excluded += 1;
        }
        Ok(())
    }

    async fn apply_stage1_case_rename_folder(
        &self,
        item: &AdoptionItem,
        act: AdoptionAction,
        state: &mut AdoptionExecState<'_>,
    ) -> Result<(), AdoptionError> {
        let (Some(l), Some(r)) = (&item.local, &item.remote) else {
            return Ok(());
        };
        if strict_under_any(&l.rel_path, &state.filters.leave_alone_local_folders)
            || strict_under_any(&r.rel_path, &state.filters.leave_alone_remote_folders)
        {
            return Ok(());
        }
        let cur_local = remap_rel_after_folder_renames(&l.rel_path, &state.folder_renames);
        let eff_remote_rel =
            remap_rel_after_folder_renames(&r.rel_path, &state.remote_folder_renames);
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
            AdoptionAction::AdoptMatched | AdoptionAction::UseCloud => {
                let renamed =
                    rename_rel_leaf_two_step(state.effective_dir, &cur_local, &eff_remote_rel)?;
                if renamed {
                    state.report.case_renames_applied += 1;
                }
                if cur_local != eff_remote_rel {
                    record_folder_rename(&mut state.folder_renames, &l.rel_path, &eff_remote_rel);
                }
                let dst_path = state.effective_dir.join(&eff_remote_rel);
                let mut r_snap = r.to_snapshot();
                r_snap.rel_path = eff_remote_rel.clone();
                r_snap.name = leaf_name(&eff_remote_rel).to_string();
                let tracked = tracked_from_remote_and_path(
                    &r_snap,
                    state.root.id,
                    &dst_path,
                    state.trust_inodes,
                )?;
                self.store.upsert_tracked_item(&tracked)?;
                state.folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                state.report.adopted_matched += 1;
            }
            AdoptionAction::UseLocal => {
                let local_leaf = leaf_name(&cur_local);
                let remote_leaf = leaf_name(&eff_remote_rel);
                let res = if local_leaf != remote_leaf {
                    self.client
                        .move_or_rename_folder(&r.box_id, None, Some(local_leaf), r.etag.as_deref())
                        .await
                } else {
                    self.client.get_folder_info(&r.box_id).await
                };
                match res {
                    Ok(updated_entry) => {
                        if local_leaf != remote_leaf {
                            state.report.remote_moves_applied += 1;
                        }
                        if cur_local != eff_remote_rel {
                            record_folder_rename(
                                &mut state.remote_folder_renames,
                                &r.rel_path,
                                &cur_local,
                            );
                        }
                        let local_path = state.effective_dir.join(&cur_local);
                        let l_snap = snapshot_single_local_with_inodes(
                            &local_path,
                            &cur_local,
                            state.trust_inodes,
                        )
                        .ok();
                        let parent_id = resolve_parent_box_id(
                            &cur_local,
                            &state.root.box_folder_id,
                            &state.folder_id_map,
                        )
                        .ok();
                        self.store.upsert_tracked_item(&tracked_from_box_entry(
                            state.root.id,
                            &updated_entry,
                            &cur_local,
                            l_snap.as_ref(),
                            None,
                            parent_id.as_deref(),
                        ))?;
                        state.folder_id_map.insert(cur_local, r.box_id.clone());
                        state.report.adopted_matched += 1;
                    }
                    Err(BoxApiError::Forbidden { .. }) => {
                        // Read-only fallback: align local folder casing to Box cleanly.
                        let renamed = rename_rel_leaf_two_step(
                            state.effective_dir,
                            &cur_local,
                            &eff_remote_rel,
                        )?;
                        if renamed {
                            state.report.case_renames_applied += 1;
                        }
                        if cur_local != eff_remote_rel {
                            record_folder_rename(
                                &mut state.folder_renames,
                                &l.rel_path,
                                &eff_remote_rel,
                            );
                        }
                        let dst_path = state.effective_dir.join(&eff_remote_rel);
                        let mut r_snap = r.to_snapshot();
                        r_snap.rel_path = eff_remote_rel.clone();
                        r_snap.name = leaf_name(&eff_remote_rel).to_string();
                        let tracked = tracked_from_remote_and_path(
                            &r_snap,
                            state.root.id,
                            &dst_path,
                            state.trust_inodes,
                        )?;
                        self.store.upsert_tracked_item(&tracked)?;
                        state.folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                        state.report.adopted_matched += 1;
                    }
                    Err(err) => return Err(AdoptionError::Api(err)),
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_stage1_type_mismatch(
        &self,
        item: &AdoptionItem,
        act: AdoptionAction,
        state: &mut AdoptionExecState<'_>,
    ) -> Result<(), AdoptionError> {
        let (Some(l), Some(r)) = (&item.local, &item.remote) else {
            return Ok(());
        };
        if strict_under_any(&l.rel_path, &state.filters.leave_alone_local_folders)
            || strict_under_any(&r.rel_path, &state.filters.leave_alone_remote_folders)
        {
            return Ok(());
        }
        let cur_local = remap_rel_after_folder_renames(&l.rel_path, &state.folder_renames);
        let eff_remote_rel =
            remap_rel_after_folder_renames(&r.rel_path, &state.remote_folder_renames);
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
                if l.item_type == ItemType::Folder {
                    state
                        .filters
                        .leave_alone_local_folders
                        .push(l.rel_path.clone());
                }
                if r.item_type == ItemType::Folder {
                    state
                        .filters
                        .leave_alone_remote_folders
                        .push(r.rel_path.clone());
                }
                state.report.left_alone_excluded += 1;
            }
            _ => {
                if l.item_type == ItemType::File && r.item_type == ItemType::Folder {
                    let conflict_rel = unique_conflict_rel_path(
                        state.effective_dir,
                        &self.store,
                        state.root.id,
                        &cur_local,
                        self.policy.effective_date(),
                        &self.policy.hostname,
                    );
                    rename_with_lock_retry(
                        &state.effective_dir.join(&cur_local),
                        &state.effective_dir.join(&conflict_rel),
                    )?;
                    let dir_path = state.effective_dir.join(&eff_remote_rel);
                    fs::create_dir_all(&dir_path)?;
                    let mut r_snap = r.to_snapshot();
                    r_snap.rel_path = eff_remote_rel.clone();
                    r_snap.name = leaf_name(&eff_remote_rel).to_string();
                    let tracked = tracked_from_remote_and_path(
                        &r_snap,
                        state.root.id,
                        &dir_path,
                        state.trust_inodes,
                    )?;
                    self.store.upsert_tracked_item(&tracked)?;
                    state.folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                    state.report.conflicts_kept_both += 1;
                } else if l.item_type == ItemType::Folder && r.item_type == ItemType::File {
                    // Preserve local folder under a unique conflicted directory name,
                    // remap local descendants, and download Box's file cleanly.
                    let conflict_dir_rel = unique_conflict_rel_path(
                        state.effective_dir,
                        &self.store,
                        state.root.id,
                        &cur_local,
                        self.policy.effective_date(),
                        &self.policy.hostname,
                    );
                    rename_with_lock_retry(
                        &state.effective_dir.join(&cur_local),
                        &state.effective_dir.join(&conflict_dir_rel),
                    )?;
                    record_folder_rename(&mut state.folder_renames, &l.rel_path, &conflict_dir_rel);
                    let mut r_snap = r.to_snapshot();
                    r_snap.rel_path = eff_remote_rel.clone();
                    r_snap.name = leaf_name(&eff_remote_rel).to_string();
                    state
                        .transfer_jobs
                        .push(QueuedAdoptTransfer::DownloadCloud { remote: r_snap });
                    state.report.conflicts_kept_both += 1;
                }
            }
        }
        Ok(())
    }

    /// Stage 2 — Create `LocalOnly` folders on Box (ascending depth) when `UploadToBox`
    /// or required as an ancestor of an explicitly uploaded child.
    pub(super) async fn run_stage2_create_local_only_folders(
        &self,
        resolved: &[(&AdoptionItem, AdoptionAction, bool)],
        state: &mut AdoptionExecState<'_>,
    ) -> Result<(), AdoptionError> {
        let mut local_only_folders: Vec<(&AdoptionItem, AdoptionAction, bool)> = resolved
            .iter()
            .copied()
            .filter(|(it, _, _)| {
                it.item_type == ItemType::Folder && it.match_kind == AdoptionMatchKind::LocalOnly
            })
            .collect();
        local_only_folders.sort_by_key(|(it, _, _)| path_depth(&it.item_key));

        for (item, act, is_explicit) in local_only_folders {
            let Some(ref l) = item.local else {
                continue;
            };
            if under_any(&l.rel_path, &state.filters.delete_local_folders)
                || act == AdoptionAction::DeleteLocal
            {
                continue;
            }
            if is_explicit && act == AdoptionAction::LeaveAlone {
                continue;
            }
            if under_any(&l.rel_path, &state.filters.leave_alone_local_folders) {
                continue;
            }
            let should_create_on_box = act == AdoptionAction::UploadToBox
                || state
                    .filters
                    .needed_local_folder_prefixes
                    .contains(&l.rel_path);
            if !should_create_on_box {
                continue;
            }

            let cur_rel = remap_rel_after_folder_renames(&l.rel_path, &state.folder_renames);
            if let Some((anc_pfx, anc_reason)) = state
                .rejected_remote_folder_prefixes
                .iter()
                .find(|(pfx, _)| is_strict_descendant(&cur_rel, pfx))
            {
                let msg = format!(
                    "Skipped creating folder '{cur_rel}' because parent folder '{anc_pfx}' was rejected ({})",
                    anc_reason.short_label()
                );
                self.store.upsert_rejected_upload(&NewRejectedUpload {
                    sync_root_id: state.root.id,
                    rel_path: cur_rel,
                    item_type: ItemType::Folder,
                    size: 0,
                    mtime_ns: l.mtime_ns,
                    reason: *anc_reason,
                    message: msg,
                })?;
                state.report.uploads_rejected += 1;
                continue;
            }

            let folder_name = leaf_name(&cur_rel).to_string();
            let Some(parent_id) = self
                .ensure_remote_parents_or_reject(
                    state,
                    &EnsureParentTarget {
                        cur_rel: &cur_rel,
                        item_type: ItemType::Folder,
                        size: 0,
                        mtime_ns: l.mtime_ns,
                    },
                )
                .await?
            else {
                continue;
            };

            match self.client.create_folder(&parent_id, &folder_name).await {
                Ok(entry) => {
                    let _ = self.store.delete_rejected_upload(state.root.id, &cur_rel);
                    let l_snap = snapshot_single_local_with_inodes(
                        &state.effective_dir.join(&cur_rel),
                        &cur_rel,
                        state.trust_inodes,
                    )
                    .ok();
                    self.store.upsert_tracked_item(&tracked_from_box_entry(
                        state.root.id,
                        &entry,
                        &cur_rel,
                        l_snap.as_ref(),
                        None,
                        Some(&parent_id),
                    ))?;
                    state.folder_id_map.insert(cur_rel, entry.id);
                    state.created_local_only_folders.insert(l.rel_path.clone());
                }
                Err(BoxApiError::Conflict {
                    conflicts, message, ..
                }) => {
                    if let Some(exact_folder) = conflicts.iter().find(|c| {
                        c.item_type == "folder"
                            && !c.id.is_empty()
                            && c.name.as_deref() == Some(folder_name.as_str())
                    }) {
                        let existing_entry = self.client.get_folder_info(&exact_folder.id).await?;
                        let l_snap = snapshot_single_local_with_inodes(
                            &state.effective_dir.join(&cur_rel),
                            &cur_rel,
                            state.trust_inodes,
                        )
                        .ok();
                        self.store.upsert_tracked_item(&tracked_from_box_entry(
                            state.root.id,
                            &existing_entry,
                            &cur_rel,
                            l_snap.as_ref(),
                            None,
                            Some(&parent_id),
                        ))?;
                        state.folder_id_map.insert(cur_rel, existing_entry.id);
                        state.created_local_only_folders.insert(l.rel_path.clone());
                    } else {
                        let warn_msg = format!(
                            "Cannot create folder '{cur_rel}': name conflicts on Box (HTTP 409: {message})"
                        );
                        record_upload_rejection(
                            &self.store,
                            state.root.id,
                            &cur_rel,
                            ItemType::Folder,
                            0,
                            l.mtime_ns,
                            UploadRejectionReason::NameConflict,
                            "name_conflict",
                            &warn_msg,
                        )?;
                        state
                            .rejected_remote_folder_prefixes
                            .push((cur_rel, UploadRejectionReason::NameConflict));
                        state.report.uploads_rejected += 1;
                    }
                }
                Err(BoxApiError::Forbidden { message, .. }) => {
                    let warn_msg = format!(
                        "Cannot create folder '{cur_rel}': Box parent folder is read-only (HTTP 403: {message})"
                    );
                    record_upload_rejection(
                        &self.store,
                        state.root.id,
                        &cur_rel,
                        ItemType::Folder,
                        0,
                        l.mtime_ns,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    state
                        .rejected_remote_folder_prefixes
                        .push((cur_rel, UploadRejectionReason::Forbidden));
                    state.report.uploads_rejected += 1;
                }
                Err(BoxApiError::StorageQuotaExceeded {
                    status, message, ..
                }) => {
                    let warn_msg = format!(
                        "Cannot create folder '{cur_rel}': Box storage quota full (HTTP {status}: {message})"
                    );
                    record_upload_rejection(
                        &self.store,
                        state.root.id,
                        &cur_rel,
                        ItemType::Folder,
                        0,
                        l.mtime_ns,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    state
                        .rejected_remote_folder_prefixes
                        .push((cur_rel, UploadRejectionReason::StorageQuotaExceeded));
                    state.report.uploads_rejected += 1;
                }
                Err(err) => return Err(AdoptionError::Api(err)),
            }
        }
        Ok(())
    }

    /// Stage 3 — Link zero-transfer matched files (`ExactMatch`, `CaseRenameMatch`, `MovedMatch`).
    pub(super) async fn run_stage3_link_zero_transfer_files<F>(
        &self,
        resolved: &[(&AdoptionItem, AdoptionAction, bool)],
        state: &mut AdoptionExecState<'_>,
        progress: &AdoptionExecProgress<F>,
    ) -> Result<(), AdoptionError>
    where
        F: Fn(super::types::AdoptionJobProgress) + Send + Sync + 'static,
    {
        progress.emit(
            format!(
                "Linking zero-transfer matched files ({} items total)...",
                progress.items_to_apply
            ),
            None,
        );
        let mut exact_match_batch: Vec<TrackedItem> =
            Vec::with_capacity(EXACT_MATCH_UPSERT_BATCH_SIZE);
        for &(item, act, _) in resolved {
            if item.item_type != ItemType::File || !item.match_kind.is_zero_transfer_match() {
                continue;
            }
            let (Some(ref l), Some(ref r)) = (&item.local, &item.remote) else {
                continue;
            };
            if under_any(&l.rel_path, &state.filters.leave_alone_local_folders)
                || under_any(&r.rel_path, &state.filters.leave_alone_remote_folders)
            {
                continue;
            }
            let cur_local = remap_rel_after_folder_renames(&l.rel_path, &state.folder_renames);
            let eff_remote_rel =
                remap_rel_after_folder_renames(&r.rel_path, &state.remote_folder_renames);
            let mut r_snap = r.to_snapshot();
            r_snap.rel_path = eff_remote_rel.clone();
            r_snap.name = leaf_name(&eff_remote_rel).to_string();

            if item.match_kind == AdoptionMatchKind::MovedMatch {
                if under_any(&r.rel_path, &state.filters.delete_remote_folders) {
                    continue;
                }
                if matches!(act, AdoptionAction::AdoptMatched | AdoptionAction::UseCloud)
                    && under_any(&r.rel_path, &state.filters.exclude_cloud_folders)
                {
                    continue;
                }
                if matches!(act, AdoptionAction::UseLocal | AdoptionAction::KeepBoth)
                    && under_any(&l.rel_path, &state.filters.delete_local_folders)
                {
                    continue;
                }
            }

            match (item.match_kind, act) {
                (_, AdoptionAction::LeaveAlone) => {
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
                    progress.items_applied.fetch_add(1, Ordering::Relaxed);
                }
                (AdoptionMatchKind::ExactMatch, AdoptionAction::AdoptMatched) => {
                    let full_path = state.effective_dir.join(&eff_remote_rel);
                    let mut fresh_snap = snapshot_single_local_with_inodes(
                        &full_path,
                        &eff_remote_rel,
                        state.trust_inodes,
                    )
                    .unwrap_or_else(|_| l.to_snapshot());
                    preserve_verified_mtime(&mut fresh_snap, l);
                    exact_match_batch.push(tracked_from_remote_and_local(
                        state.root.id,
                        &r_snap,
                        &fresh_snap,
                    ));
                    state.report.adopted_matched += 1;
                    let done = progress.items_applied.fetch_add(1, Ordering::Relaxed) + 1;
                    if exact_match_batch.len() >= EXACT_MATCH_UPSERT_BATCH_SIZE {
                        self.store.bulk_upsert_tracked_items(&exact_match_batch)?;
                        exact_match_batch.clear();
                        progress.emit(
                            format!(
                                "Linking matched files... ({done} / {})",
                                progress.items_to_apply
                            ),
                            Some(eff_remote_rel.clone()),
                        );
                        tokio::task::yield_now().await;
                    }
                }
                (
                    AdoptionMatchKind::CaseRenameMatch,
                    AdoptionAction::AdoptMatched | AdoptionAction::UseCloud,
                ) => {
                    let renamed =
                        rename_rel_leaf_two_step(state.effective_dir, &cur_local, &eff_remote_rel)?;
                    if renamed {
                        state.report.case_renames_applied += 1;
                    }
                    let dst_path = state.effective_dir.join(&eff_remote_rel);
                    let mut fresh_snap = snapshot_single_local_with_inodes(
                        &dst_path,
                        &eff_remote_rel,
                        state.trust_inodes,
                    )?;
                    preserve_verified_mtime(&mut fresh_snap, l);
                    fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_local(
                            state.root.id,
                            &r_snap,
                            &fresh_snap,
                        ))?;
                    state.report.adopted_matched += 1;
                }
                (AdoptionMatchKind::CaseRenameMatch, AdoptionAction::UseLocal) => {
                    self.apply_stage3_case_rename_use_local(
                        l,
                        r,
                        &r_snap,
                        &cur_local,
                        &eff_remote_rel,
                        state,
                    )
                    .await?;
                }
                (
                    AdoptionMatchKind::MovedMatch,
                    AdoptionAction::AdoptMatched | AdoptionAction::UseCloud,
                ) => {
                    let src = state.effective_dir.join(&cur_local);
                    let dst = state.effective_dir.join(&eff_remote_rel);
                    if cur_local != eff_remote_rel {
                        if fs::symlink_metadata(&dst).is_ok() {
                            return Err(AdoptionError::Io(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!(
                                    "refusing to move '{}' -> '{}' because destination already exists on disk",
                                    cur_local, eff_remote_rel
                                ),
                            )));
                        }
                        if let Some(parent) = dst.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        rename_with_lock_retry(&src, &dst)?;
                        state.report.local_moves_applied += 1;
                    }
                    let mut fresh_snap = snapshot_single_local_with_inodes(
                        &dst,
                        &eff_remote_rel,
                        state.trust_inodes,
                    )?;
                    preserve_verified_mtime(&mut fresh_snap, l);
                    fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_local(
                            state.root.id,
                            &r_snap,
                            &fresh_snap,
                        ))?;
                    state.report.adopted_matched += 1;
                }
                (AdoptionMatchKind::MovedMatch, AdoptionAction::UseLocal) => {
                    self.apply_stage3_moved_use_local(
                        l,
                        r,
                        &r_snap,
                        &cur_local,
                        &eff_remote_rel,
                        state,
                    )
                    .await?;
                }
                (AdoptionMatchKind::MovedMatch, AdoptionAction::KeepBoth) => {
                    // Materialize Box's copy directly from verified local bytes (`0 B` download)
                    // and queue upload of `cur_local` as a separate new file!
                    let src = state.effective_dir.join(&cur_local);
                    let dst = state.effective_dir.join(&eff_remote_rel);
                    if cur_local != eff_remote_rel && fs::symlink_metadata(&dst).is_err() {
                        if let Some(parent) = dst.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::copy(&src, &dst)?;
                        apply_remote_mtime_best_effort(&dst, r);
                    }
                    let mut dst_snap = snapshot_single_local_with_inodes(
                        &dst,
                        &eff_remote_rel,
                        state.trust_inodes,
                    )?;
                    dst_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_local(
                            state.root.id,
                            &r_snap,
                            &dst_snap,
                        ))?;
                    state.report.adopted_matched += 1;
                    state.report.conflicts_kept_both += 1;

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
        if !exact_match_batch.is_empty() {
            self.store.bulk_upsert_tracked_items(&exact_match_batch)?;
            exact_match_batch.clear();
        }
        Ok(())
    }

    async fn apply_stage3_case_rename_use_local(
        &self,
        l: &super::types::AdoptionLocalMeta,
        r: &super::types::AdoptionRemoteMeta,
        r_snap: &crate::reconciler::RemoteSnapshotEntry,
        cur_local: &str,
        eff_remote_rel: &str,
        state: &mut AdoptionExecState<'_>,
    ) -> Result<(), AdoptionError> {
        let local_leaf = leaf_name(cur_local);
        let remote_leaf = leaf_name(eff_remote_rel);
        let res = if local_leaf != remote_leaf {
            self.client
                .move_or_rename_file(&r.box_id, None, Some(local_leaf), r.etag.as_deref())
                .await
        } else {
            self.client.get_file_info(&r.box_id).await
        };
        match res {
            Ok(updated_entry) => {
                if local_leaf != remote_leaf {
                    state.report.remote_moves_applied += 1;
                }
                let full_path = state.effective_dir.join(cur_local);
                let mut fresh_snap =
                    snapshot_single_local_with_inodes(&full_path, cur_local, state.trust_inodes)?;
                preserve_verified_mtime(&mut fresh_snap, l);
                fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                let parent_id = resolve_parent_box_id(
                    cur_local,
                    &state.root.box_folder_id,
                    &state.folder_id_map,
                )
                .ok();
                self.store.upsert_tracked_item(&tracked_from_box_entry(
                    state.root.id,
                    &updated_entry,
                    cur_local,
                    Some(&fresh_snap),
                    fresh_snap.sha1.clone(),
                    parent_id.as_deref(),
                ))?;
                state.report.adopted_matched += 1;
            }
            Err(BoxApiError::Forbidden { .. }) => {
                // Read-only fallback: 2-step rename local file to match Box casing.
                let renamed =
                    rename_rel_leaf_two_step(state.effective_dir, cur_local, eff_remote_rel)?;
                if renamed {
                    state.report.case_renames_applied += 1;
                }
                let dst_path = state.effective_dir.join(eff_remote_rel);
                let mut fresh_snap = snapshot_single_local_with_inodes(
                    &dst_path,
                    eff_remote_rel,
                    state.trust_inodes,
                )?;
                preserve_verified_mtime(&mut fresh_snap, l);
                fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                self.store
                    .upsert_tracked_item(&tracked_from_remote_and_local(
                        state.root.id,
                        r_snap,
                        &fresh_snap,
                    ))?;
                state.report.adopted_matched += 1;
            }
            Err(err) => return Err(AdoptionError::Api(err)),
        }
        Ok(())
    }

    async fn apply_stage3_moved_use_local(
        &self,
        l: &super::types::AdoptionLocalMeta,
        r: &super::types::AdoptionRemoteMeta,
        r_snap: &crate::reconciler::RemoteSnapshotEntry,
        cur_local: &str,
        eff_remote_rel: &str,
        state: &mut AdoptionExecState<'_>,
    ) -> Result<(), AdoptionError> {
        let parent_opt = self
            .ensure_remote_parents_or_reject(
                state,
                &EnsureParentTarget {
                    cur_rel: cur_local,
                    item_type: ItemType::File,
                    size: l.size,
                    mtime_ns: l.mtime_ns,
                },
            )
            .await?;
        let Some(new_parent_id) = parent_opt else {
            // Parent creation was rejected (e.g. 403/409/507): materialize Box's copy
            // from verified local bytes while keeping local copy untouched.
            let src = state.effective_dir.join(cur_local);
            let dst = state.effective_dir.join(eff_remote_rel);
            if cur_local != eff_remote_rel && fs::symlink_metadata(&dst).is_err() {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&src, &dst)?;
                apply_remote_mtime_best_effort(&dst, r);
            }
            if let Ok(mut dst_snap) =
                snapshot_single_local_with_inodes(&dst, eff_remote_rel, state.trust_inodes)
            {
                dst_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                self.store
                    .upsert_tracked_item(&tracked_from_remote_and_local(
                        state.root.id,
                        r_snap,
                        &dst_snap,
                    ))?;
                state.report.adopted_matched += 1;
            }
            return Ok(());
        };
        let local_leaf = leaf_name(cur_local);
        match self
            .client
            .move_or_rename_file(
                &r.box_id,
                Some(&new_parent_id),
                Some(local_leaf),
                r.etag.as_deref(),
            )
            .await
        {
            Ok(updated_entry) => {
                let full_path = state.effective_dir.join(cur_local);
                let mut fresh_snap =
                    snapshot_single_local_with_inodes(&full_path, cur_local, state.trust_inodes)?;
                preserve_verified_mtime(&mut fresh_snap, l);
                fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                self.store.upsert_tracked_item(&tracked_from_box_entry(
                    state.root.id,
                    &updated_entry,
                    cur_local,
                    Some(&fresh_snap),
                    fresh_snap.sha1.clone(),
                    Some(&new_parent_id),
                ))?;
                state.report.remote_moves_applied += 1;
                state.report.adopted_matched += 1;
            }
            Err(BoxApiError::Forbidden { message, .. }) => {
                // Read-only fallback: preserve local moved copy (suppressing upload loop)
                // and materialize Box's path from the already-verified local bytes (`0 B` download!).
                let src = state.effective_dir.join(cur_local);
                let dst = state.effective_dir.join(eff_remote_rel);
                if cur_local != eff_remote_rel && fs::symlink_metadata(&dst).is_err() {
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::copy(&src, &dst)?;
                    apply_remote_mtime_best_effort(&dst, r);
                }

                if let Ok(local_copy_snap) =
                    snapshot_single_local_with_inodes(&src, cur_local, state.trust_inodes)
                {
                    record_upload_rejection(
                        &self.store,
                        state.root.id,
                        cur_local,
                        ItemType::File,
                        local_copy_snap.size,
                        local_copy_snap.mtime_ns,
                        UploadRejectionReason::Forbidden,
                        "read_only_preserved",
                        &format!(
                            "Cannot move Box file '{}' -> '{cur_local}' in read-only folder (HTTP 403: {message}); kept '{cur_local}' locally and linked Box copy at '{}'",
                            eff_remote_rel, eff_remote_rel
                        ),
                    )?;
                }

                let mut dst_snap =
                    snapshot_single_local_with_inodes(&dst, eff_remote_rel, state.trust_inodes)?;
                dst_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                self.store
                    .upsert_tracked_item(&tracked_from_remote_and_local(
                        state.root.id,
                        r_snap,
                        &dst_snap,
                    ))?;
                state.report.read_only_preserved += 1;
                state.report.adopted_matched += 1;
            }
            Err(BoxApiError::PreconditionFailed { .. } | BoxApiError::Conflict { .. }) => {
                // Concurrent remote move/conflict: materialize Box's copy locally and upload local copy safely.
                let src = state.effective_dir.join(cur_local);
                let dst = state.effective_dir.join(eff_remote_rel);
                if cur_local != eff_remote_rel && fs::symlink_metadata(&dst).is_err() {
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::copy(&src, &dst)?;
                    apply_remote_mtime_best_effort(&dst, r);
                }
                let mut dst_snap =
                    snapshot_single_local_with_inodes(&dst, eff_remote_rel, state.trust_inodes)?;
                dst_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                self.store
                    .upsert_tracked_item(&tracked_from_remote_and_local(
                        state.root.id,
                        r_snap,
                        &dst_snap,
                    ))?;
                state.report.adopted_matched += 1;
                state.report.conflicts_kept_both += 1;

                let mut local_snap = l.to_snapshot();
                local_snap.rel_path = cur_local.to_string();
                local_snap.name = leaf_name(cur_local).to_string();
                state.transfer_jobs.push(QueuedAdoptTransfer::UploadNew {
                    rel_path: cur_local.to_string(),
                    parent_id: new_parent_id,
                    local: local_snap,
                });
            }
            Err(err) => return Err(AdoptionError::Api(err)),
        }
        Ok(())
    }
}
