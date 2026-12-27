use super::namemap_ops::{DirtyNameMapTracker, SiblingNameCache};
use crate::reconciler::planner::{remote_changed, remote_snapshot_from_tracked};
use crate::reconciler::*;
use crate::safe_namemap::IncompatibleNamePolicy;
use crate::split_backup::OversizedFilePolicy;

#[derive(Debug, Clone, Copy)]
pub(in crate::reconciler) enum FolderMapScope<'a> {
    AllForRoot,
    None,
    PrefixAndAncestors(&'a str),
    MultiplePrefixes(&'a [String]),
    AncestorsOnly(&'a str),
}

#[derive(Debug, Clone, Copy)]
pub(in crate::reconciler) enum RejectedScope<'a> {
    Prefix(&'a str),
    MultiplePrefixes(&'a [String]),
    /// The files directly in `dir_rel` whose names come after `after`, up to and including `up_to`.
    FilesInWindow {
        dir_rel: &'a str,
        after: Option<&'a str>,
        up_to: Option<&'a str>,
    },
}

pub(in crate::reconciler) const UPLOAD_DB_BATCH_MAX_ITEMS: usize = 128;
pub(in crate::reconciler) const UPLOAD_DB_BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(10);
pub(in crate::reconciler) const UPLOAD_LAST_SYNC_REFRESH_INTERVAL: Duration =
    Duration::from_secs(30);
pub(in crate::reconciler) const UPLOAD_HEARTBEAT_LOG_INTERVAL: Duration = Duration::from_secs(300);
pub(in crate::reconciler) const UPLOAD_HEARTBEAT_LOG_ITEMS: usize = 2_000;

pub(in crate::reconciler) struct UploadDbFlushBatch {
    pub(in crate::reconciler) items: Vec<TrackedItem>,
    pub(in crate::reconciler) activities: Vec<NewActivityEntry>,
    pub(in crate::reconciler) clear_rejected: Vec<String>,
    pub(in crate::reconciler) last_sync_at_utc: Option<String>,
}

/// Shared outcome counters and batched SQLite flush accumulator used by both `transfer_ops.rs`
/// and `backup_chunked/pipeline.rs` so upload/download/conflict/rejection accounting lives in one
/// place instead of two diverging match blocks.
#[derive(Default)]
pub(in crate::reconciler) struct TransferOutcomeAggregator {
    pub(in crate::reconciler) totals: SyncRunTotals,
    pub(in crate::reconciler) changes_set_aside: usize,
    pub(in crate::reconciler) pending_items: Vec<TrackedItem>,
    pub(in crate::reconciler) pending_activities: Vec<NewActivityEntry>,
    pub(in crate::reconciler) pending_clear_rejected: Vec<String>,
    pub(in crate::reconciler) saw_rejected: bool,
    pub(in crate::reconciler) saw_skipped_transient_local: bool,
    pub(in crate::reconciler) saw_split_yield: bool,
}

pub(in crate::reconciler) struct OutcomeRecordFlags {
    pub(in crate::reconciler) uploaded: bool,
    pub(in crate::reconciler) buffered_db_row: bool,
    pub(in crate::reconciler) observed_action: bool,
    pub(in crate::reconciler) yielded_split: bool,
}

impl TransferOutcomeAggregator {
    pub(in crate::reconciler) fn record(
        &mut self,
        store: &StateStore,
        dirty_namemap: &mut DirtyNameMapTracker,
        kind: TransferOutcomeKind,
    ) -> OutcomeRecordFlags {
        let mut flags = OutcomeRecordFlags {
            uploaded: false,
            buffered_db_row: false,
            observed_action: false,
            yielded_split: false,
        };
        match kind {
            TransferOutcomeKind::Uploaded {
                namemap_dirty_parent,
            } => {
                self.totals.uploads += 1;
                self.totals.actions_executed += 1;
                flags.uploaded = true;
                flags.observed_action = true;
                if let Some((pid, prel)) = namemap_dirty_parent {
                    dirty_namemap.mark(store, pid, prel);
                }
            }
            TransferOutcomeKind::UploadedBatched {
                tracked,
                activity,
                clear_rejected_rel,
                namemap_dirty_parent,
            } => {
                self.totals.uploads += 1;
                self.totals.actions_executed += 1;
                flags.uploaded = true;
                flags.buffered_db_row = true;
                flags.observed_action = true;
                if let Some((pid, prel)) = namemap_dirty_parent {
                    dirty_namemap.mark(store, pid, prel);
                }
                self.pending_items.push(*tracked);
                self.pending_activities.push(*activity);
                if let Some(rej_rel) = clear_rejected_rel {
                    self.pending_clear_rejected.push(rej_rel);
                }
            }
            TransferOutcomeKind::Downloaded => {
                self.totals.downloads += 1;
                self.totals.actions_executed += 1;
                flags.observed_action = true;
            }
            TransferOutcomeKind::DownloadedBatched { tracked, activity } => {
                self.totals.downloads += 1;
                self.totals.actions_executed += 1;
                flags.buffered_db_row = true;
                flags.observed_action = true;
                self.pending_items.push(*tracked);
                self.pending_activities.push(*activity);
            }
            TransferOutcomeKind::SmallConflictResolved { uploaded_copy } => {
                self.totals.small_conflicts_resolved += 1;
                self.totals.downloads += 1;
                if uploaded_copy {
                    self.totals.uploads += 1;
                } else {
                    self.totals.uploads_rejected += 1;
                    self.saw_rejected = true;
                }
                self.totals.actions_executed += 1;
                flags.observed_action = true;
            }
            TransferOutcomeKind::LargeConflictFlagged => {
                self.totals.large_conflicts_flagged += 1;
                self.totals.actions_executed += 1;
                flags.observed_action = true;
            }
            TransferOutcomeKind::ReadOnlyPreserved => {
                self.totals.read_only_preserved += 1;
                self.totals.downloads += 1;
                self.totals.actions_executed += 1;
                flags.observed_action = true;
            }
            TransferOutcomeKind::UploadRejected => {
                self.totals.uploads_rejected += 1;
                self.saw_rejected = true;
            }
            TransferOutcomeKind::AdoptedExisting {
                namemap_dirty_parent,
            } => {
                self.totals.actions_executed += 1;
                flags.observed_action = true;
                if let Some((pid, prel)) = namemap_dirty_parent {
                    dirty_namemap.mark(store, pid, prel);
                }
            }
            TransferOutcomeKind::SkippedTransientLocal => {
                self.saw_skipped_transient_local = true;
            }
            TransferOutcomeKind::SetAside => {
                self.changes_set_aside += 1;
            }
            TransferOutcomeKind::YieldedSplitBackup => {
                self.saw_split_yield = true;
                flags.yielded_split = true;
            }
        }
        flags
    }

    #[inline]
    pub(in crate::reconciler) fn has_pending_db_rows(&self) -> bool {
        !self.pending_items.is_empty()
            || !self.pending_activities.is_empty()
            || !self.pending_clear_rejected.is_empty()
    }

    #[inline]
    pub(in crate::reconciler) fn should_flush_db(
        &self,
        immediate: bool,
        last_flush: std::time::Instant,
    ) -> bool {
        immediate
            || self.pending_items.len() >= UPLOAD_DB_BATCH_MAX_ITEMS
            || last_flush.elapsed() >= UPLOAD_DB_BATCH_FLUSH_INTERVAL
    }

    pub(in crate::reconciler) fn take_flush_batch(
        &mut self,
        last_sync_at_utc: Option<String>,
    ) -> UploadDbFlushBatch {
        UploadDbFlushBatch {
            items: std::mem::take(&mut self.pending_items),
            activities: std::mem::take(&mut self.pending_activities),
            clear_rejected: std::mem::take(&mut self.pending_clear_rejected),
            last_sync_at_utc,
        }
    }

    pub(in crate::reconciler) fn restore_flush_batch(&mut self, returned: UploadDbFlushBatch) {
        self.pending_items = returned.items;
        self.pending_activities = returned.activities;
        self.pending_clear_rejected = returned.clear_rejected;
    }
}

/// Self-contained heavy-lane (`>= 20 MiB`) upload descriptor deferred from a streaming backup slice
/// so fast-lane (`< 20 MiB`) files and directory scans advance across slices without stalling at a
/// per-slice barrier while heavy workers stream multi-gigabyte uploads concurrently.
pub(in crate::reconciler) struct DeferredHeavyUploadTask {
    pub(in crate::reconciler) action: SyncAction,
    pub(in crate::reconciler) folder_map: Arc<HashMap<String, String>>,
    pub(in crate::reconciler) rejected_file_rels: Arc<HashSet<String>>,
}

#[derive(Default)]
pub(in crate::reconciler) struct DeferredHeavySliceSink {
    pub(in crate::reconciler) tasks: Vec<DeferredHeavyUploadTask>,
}

pub(super) enum ParentBoxResolution {
    Found(String),
    VanishedLocal,
    RejectedParent {
        ancestor_prefix: String,
        reason: UploadRejectionReason,
    },
}

pub(in crate::reconciler) enum TransferOutcomeKind {
    Uploaded {
        namemap_dirty_parent: Option<(String, String)>,
    },
    UploadedBatched {
        tracked: Box<TrackedItem>,
        activity: Box<NewActivityEntry>,
        clear_rejected_rel: Option<String>,
        namemap_dirty_parent: Option<(String, String)>,
    },
    Downloaded,
    DownloadedBatched {
        tracked: Box<TrackedItem>,
        activity: Box<NewActivityEntry>,
    },
    SmallConflictResolved {
        uploaded_copy: bool,
    },
    LargeConflictFlagged,
    ReadOnlyPreserved,
    UploadRejected,
    AdoptedExisting {
        namemap_dirty_parent: Option<(String, String)>,
    },
    SkippedTransientLocal,
    /// Set aside, see `blocked_changes`.
    SetAside,
    YieldedSplitBackup,
}

#[derive(Debug, Default)]
pub(in crate::reconciler) struct ProtectedDeleteRules {
    pub(in crate::reconciler) rel_prefixes: Vec<String>,
    pub(in crate::reconciler) box_item_ids: HashSet<String>,
    /// Literal root-relative path prefixes extracted from anchored non-negated
    /// `ExclusionRuleType::Glob` rules (e.g. `/git_repo/LRLM/runs/` -> `git_repo/LRLM/runs`).
    /// Only folders overlapping one of these prefixes need per-item protection; disjoint
    /// folders can safely use a single recursive folder delete.
    pub(in crate::reconciler) glob_prefixes: Vec<String>,
    /// True when at least one non-negated `ExclusionRuleType::Glob` rule is unanchored or
    /// starts with a wildcard (e.g. `*.tmp`, `**/cache/`) and could match inside any folder.
    pub(in crate::reconciler) has_unanchored_glob_exclusions: bool,
}

fn rel_paths_overlap(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'/' {
        return true;
    }
    b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'/'
}

impl ProtectedDeleteRules {
    /// Returns `true` when `folder_rel` matches, sits inside, or encloses a protected `RelPath` /
    /// nested `OnlineOnly` prefix, OR when `folder_box_id` itself is excluded by `BoxItemId`.
    pub(in crate::reconciler) fn encloses_or_matches(
        &self,
        folder_rel: &str,
        folder_box_id: &str,
    ) -> bool {
        if self.box_item_ids.contains(folder_box_id) {
            return true;
        }
        self.rel_prefixes
            .iter()
            .any(|p| rel_paths_overlap(folder_rel, p))
    }

    /// Returns `true` when a single recursive `DELETE /2.0/folders/{id}?recursive=true` is unsafe
    /// because exclusions (`RelPath`, `BoxItemId`, `Glob`) or nested `OnlineOnly` mounts could be
    /// trashed inside `folder_rel`.
    pub(in crate::reconciler) fn blocks_recursive_delete_for(
        &self,
        folder_rel: &str,
        folder_box_id: &str,
    ) -> bool {
        self.encloses_or_matches(folder_rel, folder_box_id)
            || !self.box_item_ids.is_empty()
            || self.has_unanchored_glob_exclusions
            || self
                .glob_prefixes
                .iter()
                .any(|p| rel_paths_overlap(folder_rel, p))
    }
}

/// Typed request for executing a planned sync action batch on a sync root.
pub(in crate::reconciler) struct ExecutePlanRequest<'a> {
    pub(in crate::reconciler) root: &'a SyncRoot,
    pub(in crate::reconciler) root_dir: &'a Path,
    pub(in crate::reconciler) trust_inodes: bool,
    pub(in crate::reconciler) case_collisions_skipped: usize,
    pub(in crate::reconciler) actions: Vec<SyncAction>,
    pub(in crate::reconciler) folder_map_scope: FolderMapScope<'a>,
    pub(in crate::reconciler) deferred_heavy_sink: Option<&'a mut DeferredHeavySliceSink>,
    pub(in crate::reconciler) yield_probe: Option<&'a BackupYieldProbe>,
    pub(in crate::reconciler) cancel: Option<&'a CancelSignal>,
    pub(in crate::reconciler) progress: Option<&'a SyncProgressCallback>,
}

/// Shared execution state carried across all phases of `execute_plan_inner`.
pub(super) struct ReconcileExecCtx<'a> {
    pub(super) root: &'a SyncRoot,
    pub(super) root_dir: &'a Path,
    pub(super) trust_inodes: bool,
    pub(super) case_collisions_skipped: usize,
    pub(super) folder_map_scope: FolderMapScope<'a>,
    pub(super) oversized_policy: OversizedFilePolicy,
    pub(super) name_policy: IncompatibleNamePolicy,
    pub(super) guard_reserved_namemap: bool,
    pub(super) yield_probe: Option<&'a BackupYieldProbe>,
    pub(super) cancel: Option<&'a CancelSignal>,
    pub(super) progress: Option<&'a SyncProgressCallback>,

    pub(super) folder_id_map: HashMap<String, String>,
    pub(super) rejected_folder_prefixes: Vec<(String, UploadRejectionReason, String)>,
    pub(super) skipped_vanished_folder_prefixes: Vec<String>,
    pub(super) blocked_replacement_paths_lower: HashSet<String>,
    pub(super) existing_rejected_folder_rels: HashSet<String>,
    pub(super) moved_folder_prefixes: Vec<(String, String)>,
    pub(super) batch_relocated_prefixes: Vec<(String, String)>,
    pub(super) reverted_403_folder_prefixes: Vec<(String, String)>,
    pub(super) recovered_403_box_ids: HashSet<String>,
    pub(super) dirty_namemap_parents: DirtyNameMapTracker,
    pub(super) sibling_name_cache: SiblingNameCache,
    pub(super) deleted_folder_box_ids: HashSet<String>,
    pub(super) protected_delete_rules: ProtectedDeleteRules,
    /// Files that follow a new name on Box and also have new content there.
    pub(super) downloads_after_moves: Vec<RemoteSnapshotEntry>,
    /// Folders on Box that could not be created or renamed here, so nothing in them can follow.
    pub(super) missing_local_folders: Vec<String>,
    pub(super) changes_set_aside: usize,

    pub(super) actions_executed: usize,
    pub(super) uploads: usize,
    pub(super) downloads: usize,
    pub(super) remote_move_count: usize,
    pub(super) local_move_count: usize,
    pub(super) remote_delete_count: usize,
    pub(super) local_delete_count: usize,
    pub(super) small_conflicts_resolved: usize,
    pub(super) large_conflicts_flagged: usize,
    pub(super) read_only_preserved: usize,
    pub(super) read_only_restored: usize,
    pub(super) uploads_rejected: usize,
    pub(super) completed_create_remote: usize,
    pub(super) total_create_remote: usize,
    pub(super) completed_remote_moves: usize,
    pub(super) total_remote_moves: usize,
}

impl ReconcileExecCtx<'_> {
    pub(super) fn into_report(self) -> SyncRunReport {
        SyncRunReport::Completed {
            actions_executed: self.actions_executed,
            uploads: self.uploads,
            downloads: self.downloads,
            remote_moves: self.remote_move_count,
            local_moves: self.local_move_count,
            remote_deletes: self.remote_delete_count,
            local_deletes: self.local_delete_count,
            small_conflicts_resolved: self.small_conflicts_resolved,
            large_conflicts_flagged: self.large_conflicts_flagged,
            read_only_preserved: self.read_only_preserved,
            read_only_restored: self.read_only_restored,
            uploads_rejected: self.uploads_rejected,
            case_collisions_skipped: self.case_collisions_skipped,
        }
    }
}

/// Shared read-only transfer worker context passed to `execute_single_transfer_action` and its
/// upload/download/conflict/split helpers.
pub(in crate::reconciler) struct TransferActionContext<'a> {
    pub(in crate::reconciler) client: &'a BoxApiClient,
    pub(in crate::reconciler) store: &'a Arc<StateStore>,
    pub(in crate::reconciler) transfer_config: &'a TransferConfig,
    pub(in crate::reconciler) policy: &'a ReconcilePolicy,
    pub(in crate::reconciler) root_id: i64,
    pub(in crate::reconciler) root_sync_mode: SyncMode,
    pub(in crate::reconciler) root_box_folder_id: &'a str,
    pub(in crate::reconciler) root_dir: &'a Path,
    pub(in crate::reconciler) folder_id_map: &'a HashMap<String, String>,
    pub(in crate::reconciler) existing_rejected_file_rels: &'a HashSet<String>,
    pub(in crate::reconciler) trust_inodes: bool,
    pub(in crate::reconciler) local_write_hook: Option<&'a LocalWriteHook>,
    pub(in crate::reconciler) oversized_policy: OversizedFilePolicy,
    pub(in crate::reconciler) name_policy: IncompatibleNamePolicy,
    pub(in crate::reconciler) guard_reserved_namemap: bool,
    pub(in crate::reconciler) cancel: Option<&'a CancelSignal>,
    pub(in crate::reconciler) yield_probe: Option<&'a BackupYieldProbe>,
}

pub(super) struct PartitionedPlanActions {
    pub(super) untracks: Vec<String>,
    pub(super) create_local_folders: Vec<RemoteSnapshotEntry>,
    pub(super) local_moves: Vec<SyncAction>,
    pub(super) create_remote_folders: Vec<SyncAction>,
    pub(super) remote_moves: Vec<SyncAction>,
    pub(super) adopts: Vec<SyncAction>,
    pub(super) large_conflicts: Vec<SyncAction>,
    pub(super) transfers: Vec<SyncAction>,
    pub(super) delete_locals: Vec<SyncAction>,
    pub(super) delete_remotes: Vec<SyncAction>,
    pub(super) non_delete_rel_paths: Vec<String>,
}

pub(super) fn partition_plan_actions(actions: Vec<SyncAction>) -> PartitionedPlanActions {
    let mut untracks = Vec::new();
    let mut create_local_folders = Vec::new();
    let mut local_moves = Vec::new();
    let mut create_remote_folders = Vec::new();
    let mut remote_moves = Vec::new();
    let mut adopts = Vec::new();
    let mut large_conflicts = Vec::new();
    let mut transfers = Vec::new();
    let mut delete_locals = Vec::new();
    let mut delete_remotes = Vec::new();

    for action in actions {
        match action {
            SyncAction::UntrackItem { box_id } => untracks.push(box_id),
            SyncAction::CreateLocalFolder { remote } => create_local_folders.push(*remote),
            a @ SyncAction::LocalMoveRename { .. } => local_moves.push(a),
            a @ SyncAction::CreateRemoteFolder { .. } => create_remote_folders.push(a),
            a @ SyncAction::RemoteMoveRename { .. } => remote_moves.push(a),
            a @ SyncAction::AdoptExisting { .. } => adopts.push(a),
            a @ SyncAction::FlagLargeConflict { .. } => large_conflicts.push(a),
            a @ (SyncAction::UploadNewFile { .. }
            | SyncAction::UploadFileVersion { .. }
            | SyncAction::DownloadFile { .. }
            | SyncAction::ResolveSmallConflict { .. }
            | SyncAction::SettleOwnUpload { .. }) => transfers.push(a),
            a @ SyncAction::DeleteLocal { .. } => delete_locals.push(a),
            a @ SyncAction::DeleteRemote { .. } => delete_remotes.push(a),
        }
    }

    // Only allocate `non_delete_rel_paths` when `delete_remotes` actually contains folder
    // delete candidates (saves hundreds of thousands of cloned path Strings during large
    // initial syncs and all `BackupUploadOnly` passes where `delete_remotes` is empty).
    let mut non_delete_rel_paths: Vec<String> = Vec::new();
    if delete_remotes.iter().any(|a| {
        matches!(
            a,
            SyncAction::DeleteRemote {
                item_type: ItemType::Folder,
                ..
            }
        )
    }) {
        for remote in &create_local_folders {
            non_delete_rel_paths.push(remote.rel_path.clone());
        }
        for a in &local_moves {
            if let SyncAction::LocalMoveRename {
                from_rel_path,
                to_rel_path,
                ..
            } = a
            {
                non_delete_rel_paths.push(from_rel_path.clone());
                non_delete_rel_paths.push(to_rel_path.clone());
            }
        }
        for a in &create_remote_folders {
            if let SyncAction::CreateRemoteFolder { local } = a {
                non_delete_rel_paths.push(local.rel_path.clone());
            }
        }
        for a in &remote_moves {
            if let SyncAction::RemoteMoveRename {
                from_rel_path,
                to_rel_path,
                ..
            } = a
            {
                non_delete_rel_paths.push(from_rel_path.clone());
                non_delete_rel_paths.push(to_rel_path.clone());
            }
        }
        for a in &adopts {
            if let SyncAction::AdoptExisting { local, .. } = a {
                non_delete_rel_paths.push(local.rel_path.clone());
            }
        }
        for a in &large_conflicts {
            if let SyncAction::FlagLargeConflict { rel_path, .. } = a {
                non_delete_rel_paths.push(rel_path.clone());
            }
        }
        for a in &transfers {
            match a {
                SyncAction::UploadNewFile { local }
                | SyncAction::UploadFileVersion { local, .. } => {
                    non_delete_rel_paths.push(local.rel_path.clone());
                }
                SyncAction::ResolveSmallConflict { rel_path, .. }
                | SyncAction::SettleOwnUpload { rel_path, .. } => {
                    non_delete_rel_paths.push(rel_path.clone());
                }
                SyncAction::DownloadFile { remote } => {
                    non_delete_rel_paths.push(remote.rel_path.clone());
                }
                _ => {}
            }
        }
        for a in &delete_locals {
            if let SyncAction::DeleteLocal { rel_path, .. } = a {
                non_delete_rel_paths.push(rel_path.clone());
            }
        }
    }

    PartitionedPlanActions {
        untracks,
        create_local_folders,
        local_moves,
        create_remote_folders,
        remote_moves,
        adopts,
        large_conflicts,
        transfers,
        delete_locals,
        delete_remotes,
        non_delete_rel_paths,
    }
}

pub(crate) fn remote_snapshot_from_entry(
    entry: &BoxEntry,
    rel_path: &str,
    fallback_size: u64,
    fallback_sha1: Option<String>,
) -> RemoteSnapshotEntry {
    RemoteSnapshotEntry {
        box_id: entry.id.clone(),
        parent_box_id: entry.parent.as_ref().map(|p| p.id.clone()),
        rel_path: rel_path.to_string(),
        name: entry.name.clone(),
        item_type: ItemType::File,
        size: entry.size.unwrap_or(fallback_size),
        sha1: entry.sha1.clone().or(fallback_sha1),
        etag: entry.etag.clone(),
        modified_at: entry.modified_at.clone(),
        content_modified_at: entry.content_modified_at.clone(),
    }
}

pub(crate) fn tracked_from_remote_and_path(
    remote: &RemoteSnapshotEntry,
    sync_root_id: i64,
    local_path: &Path,
    trust_inodes: bool,
) -> io::Result<TrackedItem> {
    let snap = snapshot_single_local_with_inodes(local_path, &remote.rel_path, trust_inodes).ok();
    Ok(TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: remote.item_type,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone(),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: snap.as_ref().map(|s| s.mtime_ns),
        local_dev: snap.as_ref().and_then(|s| s.dev),
        local_ino: snap.as_ref().and_then(|s| s.ino),
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
        remote_name: None,
    })
}

/// The record of a file that only changed its place. `placed` is the new place with what Box says
/// now; the record goes on saying which content was synced last, so an edit made on either side
/// meanwhile is still noticed. The flag tells whether Box has another content.
pub(super) fn relocated_file_record(
    last_synced: &TrackedItem,
    mut placed: TrackedItem,
) -> (TrackedItem, bool) {
    let on_box = remote_snapshot_from_tracked(&placed);
    let is_changed_on_box = remote_changed(
        &TrackedItem {
            etag: None,
            ..last_synced.clone()
        },
        &on_box,
    );
    placed.size = last_synced.size;
    placed.sha1 = last_synced.sha1.clone();
    placed.local_mtime_ns = last_synced.local_mtime_ns;
    placed.last_synced_at = last_synced.last_synced_at.clone();
    if is_changed_on_box {
        placed.etag = last_synced.etag.clone();
        placed.remote_modified_at = last_synced.remote_modified_at.clone();
    }
    (placed, is_changed_on_box)
}

pub(crate) fn tracked_from_remote_and_local(
    sync_root_id: i64,
    remote: &RemoteSnapshotEntry,
    local: &LocalSnapshotEntry,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: remote.item_type,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone().or_else(|| local.sha1.clone()),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: Some(local.mtime_ns),
        local_dev: local.dev,
        local_ino: local.ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
        remote_name: None,
    }
}

pub(crate) fn tracked_from_download(
    sync_root_id: i64,
    remote: &RemoteSnapshotEntry,
    dl: &crate::transfers::DownloadOutcome,
    trust_inodes: bool,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    let (local_dev, local_ino) = match (trust_inodes, dl.local_dev, dl.local_ino) {
        (true, Some(d), Some(i)) if i > 0 => (Some(d), Some(i)),
        _ => (None, None),
    };
    TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: ItemType::File,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: dl.size as i64,
        sha1: Some(dl.sha1_hex.clone()),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: dl.local_mtime_ns,
        local_dev,
        local_ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
        remote_name: None,
    }
}

pub(crate) fn tracked_from_box_entry(
    sync_root_id: i64,
    entry: &BoxEntry,
    rel_path: &str,
    local: Option<&LocalSnapshotEntry>,
    computed_sha1: Option<String>,
    fallback_parent_box_id: Option<&str>,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    let item_type = if entry.item_type == "folder" {
        ItemType::Folder
    } else {
        ItemType::File
    };
    let (item_name, remote_name) = match local.and_then(|l| l.remote_name.as_deref()) {
        Some(rn) => {
            let local_name = local.map(|l| l.name.as_str()).unwrap_or(&entry.name);
            if rn != local_name {
                (local_name.to_string(), Some(rn.to_string()))
            } else {
                (entry.name.clone(), None)
            }
        }
        None => (entry.name.clone(), None),
    };
    TrackedItem {
        box_id: entry.id.clone(),
        sync_root_id,
        parent_box_id: entry
            .parent
            .as_ref()
            .map(|p| p.id.clone())
            .filter(|id| !id.is_empty())
            .or_else(|| fallback_parent_box_id.map(str::to_string)),
        item_type,
        rel_path: rel_path.to_string(),
        name: item_name,
        size: entry.size.or_else(|| local.map(|l| l.size)).unwrap_or(0) as i64,
        sha1: entry
            .sha1
            .clone()
            .or(computed_sha1)
            .or_else(|| local.and_then(|l| l.sha1.clone())),
        etag: entry.etag.clone(),
        remote_modified_at: entry.effective_modified_at().map(str::to_string),
        local_mtime_ns: local.map(|l| l.mtime_ns),
        local_dev: local.and_then(|l| l.dev),
        local_ino: local.and_then(|l| l.ino),
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
        remote_name,
    }
}
