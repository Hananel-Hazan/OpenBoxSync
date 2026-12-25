//! Records renames and moves that took effect while the program did not live to record them.

use super::unfinished_transfers::{file_name_of, unless_absent, MAY_STILL_ARRIVE};
use super::*;
use crate::db::{FolderSubtreeRelocation, TransferDirection, UnconfirmedMove};
use crate::platform::{file_identity_for_path, to_os_fs_path};

impl SyncEngine {
    pub(super) async fn settle_unfinished_moves(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        for mv in self.store.list_unconfirmed_moves(root.id)? {
            check_cancelled(cancel)?;
            let is_recorded = match self.store.get_tracked_item_by_box_id(&mv.box_id)? {
                Some(item) if item.sync_root_id == root.id => {
                    self.record_finished_move(&mv, item, root_dir, trust_inodes, cancel)
                        .await?
                }
                _ => true,
            };
            let may_still_arrive = mv.direction == TransferDirection::Upload
                && Utc::now() - mv.noted_at < MAY_STILL_ARRIVE;
            if is_recorded || !may_still_arrive {
                self.store.forget_unconfirmed_move(root.id, &mv.box_id)?;
            }
        }
        Ok(())
    }

    /// Returns `false` when the move has not taken effect.
    async fn record_finished_move(
        &self,
        mv: &UnconfirmedMove,
        mut item: TrackedItem,
        root_dir: &Path,
        trust_inodes: bool,
        cancel: Option<&CancelSignal>,
    ) -> Result<bool, ReconcileError> {
        if item.rel_path != mv.from_rel_path {
            return Ok(true);
        }
        let is_folder = mv.item_type == ItemType::Folder;
        if mv.direction == TransferDirection::Download {
            let source = rel_path_to_local_path(root_dir, &mv.from_rel_path);
            if is_still_there(&source, &item, trust_inodes) {
                return Ok(false);
            }
            // Note: do NOT reject when `to_rel_path` is absent — the user may have intentionally
            // deleted or renamed `to_rel_path` after the unrecorded local move completed. Only
            // reject if `to_rel_path` exists with an incompatible type (e.g. symlink or file/dir
            // mismatch). Failed renames are forgotten immediately in `local_moves.rs`.
            let dest = rel_path_to_local_path(root_dir, &mv.to_rel_path);
            if let Ok(dest_meta) = fs::symlink_metadata(to_os_fs_path(&dest)) {
                if dest_meta.file_type().is_symlink() || dest_meta.is_dir() != is_folder {
                    return Ok(false);
                }
            }
        }
        let request = async {
            if is_folder {
                self.client.get_folder_info(&mv.box_id).await
            } else {
                self.client.get_file_info(&mv.box_id).await
            }
        };
        let Some(entry) = unless_absent(await_cancellable_api(cancel, request).await)? else {
            return Ok(true);
        };
        let new_name = file_name_of(&mv.to_rel_path);
        let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
        let is_in_place = is_active
            && entry.name == new_name
            && entry
                .parent
                .as_ref()
                .is_some_and(|parent| parent.id == mv.parent_box_id);
        if !is_in_place {
            return Ok(false);
        }
        let is_taken = self
            .store
            .get_tracked_item_by_rel_path(mv.sync_root_id, &mv.to_rel_path)?
            .is_some_and(|other| other.box_id != mv.box_id);
        if is_taken {
            // The pass itself sorts that out.
            return Ok(true);
        }
        tracing::info!(
            from = %mv.from_rel_path,
            to = %mv.to_rel_path,
            direction = mv.direction.as_str(),
            "recorded a rename that was cut off after it had been made"
        );
        if is_folder {
            self.store
                .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                    sync_root_id: mv.sync_root_id,
                    folder_box_id: &mv.box_id,
                    from_rel_path: &mv.from_rel_path,
                    to_rel_path: &mv.to_rel_path,
                    new_name,
                    new_parent_box_id: &mv.parent_box_id,
                    etag: entry.etag.as_deref(),
                    remote_modified_at: entry.effective_modified_at(),
                    local_mtime_ns: item.local_mtime_ns,
                    local_dev: item.local_dev,
                    local_ino: item.local_ino,
                    new_remote_name: item.remote_name.as_deref(),
                })?;
            return Ok(true);
        }
        item.rel_path = mv.to_rel_path.clone();
        item.name = new_name.to_string();
        item.parent_box_id = Some(mv.parent_box_id.clone());
        // A newer version on Box is still to be downloaded, so it must not look known.
        let same_content = match (&entry.sha1, &item.sha1) {
            (Some(on_box), Some(known)) => on_box.eq_ignore_ascii_case(known),
            _ => false,
        };
        if same_content {
            item.etag = entry.etag.clone();
            item.remote_modified_at = entry.effective_modified_at().map(str::to_string);
        }
        item.updated_at = format_utc(Utc::now());
        self.store.upsert_tracked_item(&item)?;
        Ok(true)
    }
}

/// Whether `path` is still the tracked item, and not something the user has put there since.
fn is_still_there(path: &Path, item: &TrackedItem, trust_inodes: bool) -> bool {
    let os_path = to_os_fs_path(path);
    let Ok(meta) = fs::symlink_metadata(&os_path) else {
        return false;
    };
    match (item.local_dev, item.local_ino) {
        (Some(dev), Some(ino)) if trust_inodes => file_identity_for_path(&os_path, Some(&meta))
            .is_none_or(|now| now.dev == dev && now.ino == ino),
        (None, Some(ino)) if trust_inodes => {
            file_identity_for_path(&os_path, Some(&meta)).is_none_or(|now| now.ino == ino)
        }
        _ => true,
    }
}
