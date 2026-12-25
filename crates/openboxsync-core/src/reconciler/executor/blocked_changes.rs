//! Some changes on Box cannot be followed on this computer, and only a person can solve that: a
//! file that may be seen but not downloaded, a name too long for the disk, a folder without write
//! permission. They must not stop everything else, so they are set aside and tried again later.

use super::context::ReconcileExecCtx;
use crate::box_api::BoxMiniRef;
use crate::db::blocked_changes::BlockedChange;
use crate::reconciler::planner::{is_equal_or_under_any_prefix, parent_rel_of};
use crate::reconciler::*;

/// What stands in the way if `err` concerns nothing but the one item that was being changed.
pub(super) fn problem_of_one_item(err: &ReconcileError) -> Option<String> {
    match err {
        ReconcileError::Api(err) => refusal_of_one_item(err),
        ReconcileError::Io(err) => problem_of_one_path(err),
        ReconcileError::Transfer(err) => problem_of_one_transfer(err),
        _ => None,
    }
}

pub(crate) fn problem_of_one_transfer(err: &TransferError) -> Option<String> {
    match err {
        TransferError::Api(err) => refusal_of_one_item(err),
        TransferError::Io(err) => problem_of_one_path(err),
        TransferError::ChecksumMismatch { .. } | TransferError::SizeMismatch { .. } => {
            Some(format!("Box sent something else than announced: {err}"))
        }
        _ => None,
    }
}

fn refusal_of_one_item(err: &BoxApiError) -> Option<String> {
    match err {
        BoxApiError::Forbidden { .. } => Some("Box does not allow you to download it".to_string()),
        BoxApiError::Api {
            status: status @ 400..=499,
            message,
            ..
        } if !matches!(status, 401 | 408 | 429) => {
            Some(format!("Box refuses it (HTTP {status}: {message})"))
        }
        _ => None,
    }
}

pub(crate) fn problem_of_one_path(err: &io::Error) -> Option<String> {
    let reason = match err.kind() {
        _ if is_transient_lock_error(err) => "another program is using it",
        _ if is_disk_fault(err) => "the disk reports a fault there",
        io::ErrorKind::PermissionDenied => "this computer does not allow changes there",
        io::ErrorKind::InvalidFilename => "its name is too long for this disk",
        io::ErrorKind::InvalidInput => "this disk does not allow its name",
        io::ErrorKind::FileTooLarge => "it is too large for this disk",
        io::ErrorKind::IsADirectory
        | io::ErrorKind::NotADirectory
        | io::ErrorKind::AlreadyExists => "something else has its name here",
        io::ErrorKind::ResourceBusy | io::ErrorKind::ExecutableFileBusy => {
            "another program is using it"
        }
        _ => return None,
    };
    Some(reason.to_string())
}

/// Sets a change aside. The user hears of it once.
pub(super) fn set_change_aside(
    store: &StateStore,
    change: &BlockedChange,
) -> Result<(), ReconcileError> {
    let BlockedChange {
        rel_path, reason, ..
    } = change;
    tracing::warn!(
        root_id = change.sync_root_id,
        rel_path,
        reason,
        "change on Box set aside"
    );
    if store.note_blocked_change(change)? {
        let what = if change.is_deletion {
            "was deleted on Box, but could not be deleted here"
        } else {
            "is on Box, but could not be brought here"
        };
        let _ = store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Warn,
            category: "box_change_blocked".to_string(),
            sync_root_id: Some(change.sync_root_id),
            box_id: Some(change.box_id.clone()),
            rel_path: Some(rel_path.clone()),
            message: format!("'{rel_path}' {what}: {reason}. It is tried again every hour"),
            details_json: None,
        });
    }
    Ok(())
}

pub(super) fn blocked_remote_item(
    root_id: i64,
    root_box_folder_id: &str,
    remote: &RemoteSnapshotEntry,
    rel_path: &str,
    reason: String,
) -> BlockedChange {
    BlockedChange {
        sync_root_id: root_id,
        box_id: remote.box_id.clone(),
        parent_box_id: remote
            .parent_box_id
            .clone()
            .unwrap_or_else(|| root_box_folder_id.to_string()),
        item_type: remote.item_type,
        rel_path: rel_path.to_string(),
        is_deletion: false,
        reason,
    }
}

/// Takes everything below `unreadable` out of a comparison, because nobody knows what is there now.
/// What changed there on Box is set aside.
pub(in crate::reconciler) fn leave_out_unreadable(
    store: &StateStore,
    root_id: i64,
    baseline: &mut Vec<TrackedItem>,
    remote: &mut Vec<RemoteSnapshotEntry>,
    unreadable: &[String],
) -> Result<(), ReconcileError> {
    if unreadable.is_empty() {
        return Ok(());
    }
    let missing_disks = store.missing_disks(root_id)?;
    let why_not = |rel_path: &str, otherwise: &str| {
        if is_equal_or_under_any_prefix(rel_path, &missing_disks) {
            "the disk that belongs there is not connected".to_string()
        } else {
            otherwise.to_string()
        }
    };
    let is_readable = |rel_path: &str| !is_equal_or_under_any_prefix(rel_path, unreadable);
    let (mut known, mut on_box) = (HashMap::new(), HashSet::new());
    baseline.retain(|item| {
        let keep = is_readable(&item.rel_path);
        if !keep {
            known.insert(item.box_id.clone(), item.clone());
        }
        keep
    });
    let mut changes: Vec<BlockedChange> = Vec::new();
    remote.retain(|item| {
        on_box.insert(item.box_id.clone());
        // An item that Box moved out of there still has its files there.
        let keep = is_readable(&item.rel_path) && !known.contains_key(&item.box_id);
        let is_up_to_date = known.get(&item.box_id).is_some_and(|known| {
            known.rel_path == item.rel_path
                && (item.item_type == ItemType::Folder
                    || known.etag == item.etag
                    || (known.sha1.is_some() && known.sha1 == item.sha1))
        });
        if !keep && !is_up_to_date {
            let reason = why_not(
                known
                    .get(&item.box_id)
                    .map_or(&item.rel_path, |known| &known.rel_path),
                "this computer does not allow to look at it",
            );
            changes.push(blocked_remote_item(
                root_id,
                "",
                item,
                &item.rel_path,
                reason,
            ));
        }
        keep
    });
    changes.extend(
        known
            .into_values()
            .filter(|item| !on_box.contains(&item.box_id))
            .map(|item| BlockedChange {
                sync_root_id: root_id,
                parent_box_id: item.parent_box_id.unwrap_or_default(),
                box_id: item.box_id,
                item_type: item.item_type,
                is_deletion: true,
                reason: why_not(&item.rel_path, "this computer does not allow changes there"),
                rel_path: item.rel_path,
            }),
    );
    // What is in a folder goes together with the folder.
    let folders: HashSet<String> = changes
        .iter()
        .filter(|change| change.item_type == ItemType::Folder)
        .map(|change| change.rel_path.clone())
        .collect();
    changes.retain(|change| !folders.contains(parent_rel_of(&change.rel_path)));
    if changes.is_empty() {
        return Ok(());
    }
    let root_box_folder_id = store
        .get_sync_root(root_id)?
        .map(|root| root.box_folder_id)
        .unwrap_or_default();
    for change in &mut changes {
        if change.parent_box_id.is_empty() {
            change.parent_box_id = root_box_folder_id.clone();
        }
    }
    let is_new_flags = store.note_blocked_changes_batch(&changes)?;
    for (change, is_new) in changes.iter().zip(is_new_flags) {
        tracing::warn!(
            root_id = change.sync_root_id,
            rel_path = %change.rel_path,
            reason = %change.reason,
            "change on Box set aside"
        );
        if is_new {
            let what = if change.is_deletion {
                "was deleted on Box, but could not be deleted here"
            } else {
                "is on Box, but could not be brought here"
            };
            let _ = store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Warn,
                category: "box_change_blocked".to_string(),
                sync_root_id: Some(change.sync_root_id),
                box_id: Some(change.box_id.clone()),
                rel_path: Some(change.rel_path.clone()),
                message: format!(
                    "'{}' {what}: {}. It is tried again every hour",
                    change.rel_path, change.reason
                ),
                details_json: None,
            });
        }
    }
    store.update_blocked_changes_alert(root_id)?;
    Ok(())
}

impl SyncEngine {
    /// Sets aside a file or folder that could not be put at `rel_path`.
    pub(super) fn set_remote_item_aside(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        remote: &RemoteSnapshotEntry,
        rel_path: &str,
        reason: String,
    ) -> Result<(), ReconcileError> {
        let root = ctx.root;
        let change = blocked_remote_item(root.id, &root.box_folder_id, remote, rel_path, reason);
        set_change_aside(&self.store, &change)?;
        if remote.item_type == ItemType::Folder {
            ctx.missing_local_folders.push(rel_path.to_string());
        }
        ctx.changes_set_aside += 1;
        Ok(())
    }

    /// Adds the changes to try again now to the `news`, in the form in which Box once reported
    /// them, so that they take the same way through the program.
    pub(in crate::reconciler) fn add_blocked_changes_to_retry(
        &self,
        news: &mut Vec<BoxEvent>,
    ) -> Result<(), ReconcileError> {
        let in_the_news: HashSet<&str> = news
            .iter()
            .filter_map(|event| event.source.as_ref())
            .map(|item| item.id.as_str())
            .collect();
        let to_retry = self.store.take_blocked_changes_to_retry(&in_the_news)?;
        news.extend(to_retry.into_iter().map(as_news));
        Ok(())
    }
}

fn as_news(change: BlockedChange) -> BoxEvent {
    let name = change.rel_path.rsplit('/').next().unwrap_or_default();
    BoxEvent {
        event_id: String::new(),
        event_type: if change.is_deletion {
            "ITEM_TRASH"
        } else {
            "ITEM_MOVE"
        }
        .to_string(),
        created_at: None,
        source: Some(BoxEntry {
            name: name.to_string(),
            item_type: change.item_type.as_str().to_string(),
            parent: Some(BoxMiniRef {
                id: change.parent_box_id,
                item_type: "folder".to_string(),
                name: None,
            }),
            id: change.box_id,
            size: None,
            sha1: None,
            etag: None,
            modified_at: None,
            content_modified_at: None,
            path_collection: None,
            item_status: None,
        }),
    }
}
