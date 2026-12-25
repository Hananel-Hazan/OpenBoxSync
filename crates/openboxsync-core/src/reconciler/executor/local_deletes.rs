//! Deletions that arrive from Box. They remove only what Box had: a file edited here, an ignored
//! file or another drive below the folder stays.

use super::blocked_changes::{problem_of_one_item, set_change_aside};
use super::context::ReconcileExecCtx;
use super::delete_ops::unlink_local_path;
use super::folder_ops::path_depth;
use super::local_moves::remove_empty_dir_if_possible;
use crate::db::blocked_changes::BlockedChange;
use crate::ignore::is_worthless_leftover_name;
use crate::platform::sync_dir;
use crate::reconciler::planner::{coalesce_rel_prefixes, is_strict_descendant_of, parent_rel_of};
use crate::reconciler::*;
use crate::transfers::{LocalTarget, SyncedVersions};

/// How many removed items share one round of folder syncs before their records are dropped.
const UNLINKED_ITEMS_PER_SYNC: usize = 64;

/// An item removed from the local disk whose tracking record still has to be dropped.
struct UnlinkedItem {
    box_id: String,
    rel_path: String,
    target: PathBuf,
}

/// Which content may go together with each file that has no Box item of its own any more. Taken
/// before anything moves, because later the records are about other places.
pub(super) type ReplaceableLeftovers = HashMap<String, SyncedVersions>;

pub(super) fn leftovers_to_delete(
    store: &StateStore,
    sync_root_id: i64,
    delete_locals: &[SyncAction],
) -> Result<ReplaceableLeftovers, ReconcileError> {
    let mut leftovers = ReplaceableLeftovers::new();
    for action in delete_locals {
        if let SyncAction::DeleteLocal {
            box_id,
            rel_path,
            item_type: ItemType::File,
        } = action
        {
            if box_id.is_empty() {
                let known = SyncedVersions::load(store, sync_root_id, rel_path, "")?;
                leftovers.insert(rel_path.clone(), known);
            }
        }
    }
    Ok(leftovers)
}

/// Completes the plan for folders that were deleted on Box: everything Box had in them goes, and a
/// folder that receives an upload is created again for it.
pub(super) fn settle_folders_deleted_on_box(
    store: &StateStore,
    root_id: i64,
    root_dir: &Path,
    trust_inodes: bool,
    actions: Vec<SyncAction>,
) -> Result<Vec<SyncAction>, ReconcileError> {
    let missing_disks = store.missing_disks(root_id)?;
    let actions = wait_for_disks(store, root_id, &missing_disks, actions)?;
    let deleted: Vec<String> = actions
        .iter()
        .filter_map(|action| match action {
            SyncAction::DeleteLocal {
                box_id,
                rel_path,
                item_type: ItemType::Folder,
            } if !box_id.is_empty() => Some(rel_path.clone()),
            _ => None,
        })
        .collect();
    if deleted.is_empty() {
        return Ok(actions);
    }

    let mut needed: HashSet<&str> = HashSet::new();
    let mut uploaded: HashSet<&str> = HashSet::new();
    let mut planned_ids: HashSet<&str> = HashSet::new();
    for action in &actions {
        let target = match action {
            SyncAction::UploadNewFile { local } | SyncAction::CreateRemoteFolder { local } => {
                Some(local.rel_path.as_str())
            }
            SyncAction::UploadFileVersion { box_id, local, .. } => {
                planned_ids.insert(box_id);
                Some(local.rel_path.as_str())
            }
            SyncAction::RemoteMoveRename {
                box_id,
                to_rel_path,
                ..
            }
            | SyncAction::LocalMoveRename {
                box_id,
                to_rel_path,
                ..
            } => {
                planned_ids.insert(box_id);
                Some(to_rel_path.as_str())
            }
            SyncAction::ResolveSmallConflict {
                box_id, rel_path, ..
            }
            | SyncAction::SettleOwnUpload {
                box_id, rel_path, ..
            }
            | SyncAction::FlagLargeConflict {
                box_id, rel_path, ..
            } => {
                planned_ids.insert(box_id);
                Some(rel_path.as_str())
            }
            SyncAction::DownloadFile { remote }
            | SyncAction::CreateLocalFolder { remote }
            | SyncAction::AdoptExisting { remote, .. } => {
                planned_ids.insert(&remote.box_id);
                Some(remote.rel_path.as_str())
            }
            SyncAction::DeleteLocal { box_id, .. } | SyncAction::DeleteRemote { box_id, .. } => {
                planned_ids.insert(box_id);
                None
            }
            SyncAction::UntrackItem { .. } => None,
        };
        let Some(target) = target else { continue };
        uploaded.insert(target);
        let mut parent = parent_rel_of(target);
        while !parent.is_empty() && needed.insert(parent) {
            parent = parent_rel_of(parent);
        }
    }

    // A comparison of only a part of the tree may not mention what lies deeper.
    let mut deeper: Vec<SyncAction> = Vec::new();
    for prefix in coalesce_rel_prefixes(&deleted).unwrap_or_default() {
        for item in store.list_tracked_items_by_prefix(root_id, &prefix)? {
            if !planned_ids.contains(item.box_id.as_str())
                && !uploaded.contains(item.rel_path.as_str())
                && missing_disks_at(&missing_disks, &item.rel_path)
                    .next()
                    .is_none()
            {
                deeper.push(SyncAction::DeleteLocal {
                    box_id: item.box_id,
                    rel_path: item.rel_path,
                    item_type: item.item_type,
                });
            }
        }
    }
    let deeper_ids: HashSet<&str> = deeper
        .iter()
        .filter_map(|action| match action {
            SyncAction::DeleteLocal { box_id, .. } => Some(box_id.as_str()),
            _ => None,
        })
        .collect();
    let mut created_again: HashMap<String, LocalSnapshotEntry> = HashMap::new();
    for rel_path in deleted.iter().filter(|rel| needed.contains(rel.as_str())) {
        let path = rel_path_to_local_path(root_dir, rel_path);
        if let Ok(snap) = snapshot_single_local_with_inodes(&path, rel_path, trust_inodes) {
            created_again.insert(rel_path.clone(), snap);
        }
    }
    let is_superseded = |action: &SyncAction| matches!(action, SyncAction::UntrackItem { box_id } if deeper_ids.contains(box_id.as_str()));
    let superseded: Vec<bool> = actions.iter().map(is_superseded).collect();

    let mut settled = Vec::with_capacity(actions.len() + deeper.len());
    for (action, superseded) in actions.into_iter().zip(superseded) {
        match action {
            _ if superseded => {}
            SyncAction::DeleteLocal {
                box_id,
                rel_path,
                item_type,
            } => match created_again.remove(&rel_path) {
                Some(snap) if item_type == ItemType::Folder => {
                    settled.push(SyncAction::UntrackItem { box_id });
                    settled.push(SyncAction::CreateRemoteFolder {
                        local: Box::new(snap),
                    });
                }
                _ => settled.push(SyncAction::DeleteLocal {
                    box_id,
                    rel_path,
                    item_type,
                }),
            },
            other => settled.push(other),
        }
    }
    settled.extend(deeper);
    Ok(settled)
}

/// Sets the deletion of folders aside in which the disk that belongs there is not mounted now.
fn wait_for_disks(
    store: &StateStore,
    root_id: i64,
    missing_disks: &[String],
    mut actions: Vec<SyncAction>,
) -> Result<Vec<SyncAction>, ReconcileError> {
    if missing_disks.is_empty() {
        return Ok(actions);
    }
    let mut waiting: Vec<(String, String)> = Vec::new();
    actions.retain(|action| match action {
        SyncAction::DeleteLocal {
            box_id, rel_path, ..
        } if missing_disks_at(missing_disks, rel_path).next().is_some() => {
            waiting.push((box_id.clone(), rel_path.clone()));
            false
        }
        _ => true,
    });
    for (box_id, rel_path) in waiting {
        let Some(item) = store.get_tracked_item_by_box_id(&box_id)? else {
            continue;
        };
        let change = BlockedChange {
            sync_root_id: root_id,
            box_id,
            parent_box_id: item.parent_box_id.unwrap_or_default(),
            item_type: item.item_type,
            rel_path,
            is_deletion: true,
            reason: "a disk that belongs there is not connected".to_string(),
        };
        set_change_aside(store, &change)?;
    }
    Ok(actions)
}

/// Leaves out folders that stay on this computer only, until there is something to upload in them.
pub(super) fn leave_out_kept_folders(
    store: &StateStore,
    root_id: i64,
    root_dir: &Path,
    create_remote_folders: Vec<SyncAction>,
    transfers: &[SyncAction],
    remote_moves: &[SyncAction],
) -> Result<Vec<SyncAction>, ReconcileError> {
    if create_remote_folders.is_empty() {
        return Ok(create_remote_folders);
    }
    let mut kept: HashSet<String> = HashSet::new();
    for rel_path in store.list_kept_folders(root_id)? {
        let is_folder =
            fs::symlink_metadata(to_os_fs_path(&rel_path_to_local_path(root_dir, &rel_path)))
                .is_ok_and(|meta| meta.is_dir());
        let is_on_box = store
            .get_tracked_item_by_rel_path(root_id, &rel_path)?
            .is_some();
        if is_folder && !is_on_box {
            kept.insert(rel_path);
        } else {
            store.forget_kept_folder(root_id, &rel_path)?;
        }
    }
    if kept.is_empty() {
        return Ok(create_remote_folders);
    }

    let new_folders = create_remote_folders
        .iter()
        .filter_map(|action| match action {
            SyncAction::CreateRemoteFolder { local } if !kept.contains(&local.rel_path) => {
                Some(local.rel_path.as_str())
            }
            _ => None,
        });
    let uploads = transfers.iter().filter_map(|action| match action {
        SyncAction::UploadNewFile { local } | SyncAction::UploadFileVersion { local, .. } => {
            Some(local.rel_path.as_str())
        }
        _ => None,
    });
    let moves = remote_moves.iter().filter_map(|action| match action {
        SyncAction::RemoteMoveRename { to_rel_path, .. } => Some(to_rel_path.as_str()),
        _ => None,
    });
    let mut wanted: HashSet<String> = HashSet::new();
    for target in new_folders.chain(uploads).chain(moves) {
        let mut parent = parent_rel_of(target);
        while !parent.is_empty() && wanted.insert(parent.to_string()) {
            parent = parent_rel_of(parent);
        }
    }
    let mut out = Vec::with_capacity(create_remote_folders.len());
    for action in create_remote_folders {
        if let SyncAction::CreateRemoteFolder { local } = &action {
            if kept.contains(&local.rel_path) && !wanted.contains(&local.rel_path) {
                continue;
            }
        }
        out.push(action);
    }
    Ok(out)
}

/// Removes a folder that has no synced content left. `false` means that it holds something else and
/// stays as it is.
fn remove_folder_without_own_content(dir: &Path) -> io::Result<bool> {
    let os_dir = to_os_fs_path(dir);
    let entries = match fs::read_dir(&os_dir) {
        Ok(entries) => entries,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(err.kind() == io::ErrorKind::NotFound);
        }
        Err(err) => return Err(err),
    };
    let mut leftovers = Vec::new();
    for entry in entries {
        let entry = entry?;
        let is_leftover = entry.file_type()?.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(is_worthless_leftover_name);
        if !is_leftover {
            return Ok(false);
        }
        leftovers.push(entry.path());
    }
    for path in leftovers {
        unlink_local_path(&path)?;
    }
    match crate::platform::retry_on_lock_io(|| fs::remove_dir(&os_dir)) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(false),
        Err(err) => Err(err),
    }
}

/// Deletes a file only if Box had its content. `false` means that it stays.
fn unlink_if_synced(target: &Path, known: &SyncedVersions) -> io::Result<bool> {
    match known.inspect(target)? {
        LocalTarget::Missing => Ok(true),
        LocalTarget::Synced => unlink_local_path(target).map(|()| true),
        LocalTarget::Edited | LocalTarget::Folder => Ok(false),
    }
}

impl SyncEngine {
    /// Executes local deletions deepest paths first so child deletions precede parent folder deletions.
    pub(super) async fn execute_local_deletes(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mut delete_locals: Vec<SyncAction>,
        mut leftovers: ReplaceableLeftovers,
    ) -> Result<(), ReconcileError> {
        delete_locals.sort_by(|a, b| match (a, b) {
            (
                SyncAction::DeleteLocal { rel_path: pa, .. },
                SyncAction::DeleteLocal { rel_path: pb, .. },
            ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
            _ => std::cmp::Ordering::Equal,
        });
        let total_local_deletes = delete_locals.len();
        let mut unlinked: Vec<UnlinkedItem> = Vec::new();
        let mut undeletable: Vec<String> = Vec::new();
        for (idx, action) in delete_locals.into_iter().enumerate() {
            if let Err(err) = check_cancelled(ctx.cancel) {
                self.forget_unlinked_items(&mut unlinked).await?;
                return Err(err);
            }
            let SyncAction::DeleteLocal {
                box_id,
                rel_path,
                item_type,
            } = action
            else {
                continue;
            };
            // It goes together with the last of its files, so record the parent folder as blocked
            // too rather than silently skipping it (otherwise the folder is orphaned after the
            // child deletion later succeeds).
            if undeletable
                .iter()
                .any(|path| is_strict_descendant_of(path, &rel_path))
            {
                if !box_id.is_empty() {
                    self.set_deletion_aside(
                        ctx,
                        box_id,
                        &rel_path,
                        item_type,
                        "a file inside this folder could not be removed yet".to_string(),
                    )?;
                }
                undeletable.push(rel_path);
                continue;
            }
            if total_local_deletes > 1 {
                emit_progress(
                    ctx.progress,
                    format!(
                        "Removing local item ({}/{total_local_deletes}): {rel_path}",
                        idx + 1
                    ),
                    Some(idx + 1),
                    Some(total_local_deletes),
                );
            }
            self.notify_local_write_path(ctx.root.id, &rel_path, Duration::from_millis(800));
            let target = rel_path_to_local_path(ctx.root_dir, &rel_path);
            let known = match (item_type, leftovers.remove(&rel_path)) {
                (ItemType::Folder, _) => None,
                (ItemType::File, Some(known)) => Some(known),
                (ItemType::File, None) => Some(SyncedVersions::load(
                    &self.store,
                    ctx.root.id,
                    &rel_path,
                    &box_id,
                )?),
            };
            let is_leftover_folder = box_id.is_empty();
            let path = target.clone();
            let removed = tokio::task::spawn_blocking(move || match known {
                Some(known) => unlink_if_synced(&path, &known),
                None if is_leftover_folder => remove_empty_dir_if_possible(&path).map(|()| true),
                None => remove_folder_without_own_content(&path),
            })
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
            let is_removed = match removed {
                Ok(is_removed) => is_removed,
                Err(err) => {
                    let err = ReconcileError::Io(err);
                    if let Some(reason) = problem_of_one_item(&err).filter(|_| !box_id.is_empty()) {
                        self.set_deletion_aside(ctx, box_id, &rel_path, item_type, reason)?;
                        undeletable.push(rel_path);
                        continue;
                    }
                    self.forget_unlinked_items(&mut unlinked).await?;
                    return Err(err);
                }
            };
            if !is_removed {
                self.keep_what_box_never_had(ctx, &rel_path, item_type)?;
            }
            if !box_id.is_empty() {
                unlinked.push(UnlinkedItem {
                    box_id,
                    rel_path,
                    target,
                });
                if unlinked.len() >= UNLINKED_ITEMS_PER_SYNC {
                    self.forget_unlinked_items(&mut unlinked).await?;
                }
            }
            if is_removed {
                ctx.local_delete_count += 1;
            }
            ctx.actions_executed += 1;
        }
        self.forget_unlinked_items(&mut unlinked).await
    }

    fn set_deletion_aside(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        box_id: String,
        rel_path: &str,
        item_type: ItemType,
        reason: String,
    ) -> Result<(), ReconcileError> {
        let tracked = self.store.get_tracked_item_by_box_id(&box_id)?;
        let change = BlockedChange {
            sync_root_id: ctx.root.id,
            box_id,
            parent_box_id: tracked
                .and_then(|item| item.parent_box_id)
                .unwrap_or_else(|| ctx.root.box_folder_id.clone()),
            item_type,
            rel_path: rel_path.to_string(),
            is_deletion: true,
            reason,
        };
        set_change_aside(&self.store, &change)?;
        ctx.changes_set_aside += 1;
        Ok(())
    }

    fn keep_what_box_never_had(
        &self,
        ctx: &ReconcileExecCtx<'_>,
        rel_path: &str,
        item_type: ItemType,
    ) -> Result<(), ReconcileError> {
        let message = match item_type {
            ItemType::Folder => {
                self.store.note_kept_folder(ctx.root.id, rel_path)?;
                format!(
                    "'{rel_path}' was deleted on Box. The folder stays on this computer, because it holds files that are not on Box"
                )
            }
            ItemType::File => format!(
                "'{rel_path}' was deleted on Box. The file stays on this computer, because it was changed here"
            ),
        };
        tracing::info!(root = %ctx.root.name, rel_path, "{message}");
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "kept_after_box_delete".to_string(),
            sync_root_id: Some(ctx.root.id),
            box_id: None,
            rel_path: Some(rel_path.to_string()),
            message,
            details_json: None,
        });
        Ok(())
    }

    /// Stops tracking items already removed from the local disk, after making their removal
    /// survive a power cut. In the other order, a file could come back untracked and be uploaded
    /// again as new, undoing the deletion on Box.
    async fn forget_unlinked_items(
        &self,
        unlinked: &mut Vec<UnlinkedItem>,
    ) -> Result<(), ReconcileError> {
        if unlinked.is_empty() {
            return Ok(());
        }
        let parents: HashSet<PathBuf> = unlinked
            .iter()
            .filter_map(|item| item.target.parent().map(to_os_fs_path))
            .collect();
        tokio::task::spawn_blocking(move || parents.iter().for_each(|dir| sync_dir(dir)))
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        for item in unlinked.drain(..) {
            if let Some(existing) = self.store.get_tracked_item_by_box_id(&item.box_id)? {
                if existing.rel_path == item.rel_path {
                    self.store.delete_tracked_item(&item.box_id)?;
                }
            }
        }
        Ok(())
    }
}
