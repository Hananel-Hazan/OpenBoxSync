//! Records transfers that took effect while the program did not live to record them.
//!
//! Every pass starts here, before anything is compared, so that this computer's own work is not
//! mistaken for a change made on Box or by the user.

use super::*;
use crate::db::{TransferDirection, UnconfirmedTransfer};
use crate::platform::{file_identity_for_path, to_os_fs_path};
use crate::transfers::boxpart_path_for;

/// Box may finish a request after the program is gone, so "not done yet" is not final for this long.
pub(crate) const MAY_STILL_ARRIVE: chrono::Duration = chrono::Duration::minutes(10);

impl SyncEngine {
    /// The caller keeps other passes over the same folder out, so nothing listed is still running.
    pub(super) async fn settle_unfinished_work(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        self.forget_items_gone_since_the_copy(root, root_dir)
            .await?;
        if matches!(
            root.sync_mode,
            SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
        ) {
            return Ok(());
        }
        self.settle_unfinished_moves(root, root_dir, trust_inodes, cancel)
            .await?;
        let mut parent_listings: HashMap<String, Vec<BoxEntry>> = HashMap::new();
        for transfer in self.store.list_unconfirmed_transfers(root.id)? {
            check_cancelled(cancel)?;
            let finished = match transfer.direction {
                TransferDirection::Upload => {
                    self.find_finished_upload(&transfer, &mut parent_listings, cancel)
                        .await?
                }
                TransferDirection::Download => {
                    self.find_finished_download(root, root_dir, trust_inodes, &transfer)
                        .await?
                }
            };
            let may_still_arrive = transfer.direction == TransferDirection::Upload
                && Utc::now() - transfer.noted_at < MAY_STILL_ARRIVE;
            let settled = finished.is_some();
            if let Some(mut item) = finished {
                if !trust_inodes {
                    item.local_dev = None;
                    item.local_ino = None;
                }
                tracing::info!(
                    root = %root.name,
                    rel_path = %item.rel_path,
                    direction = transfer.direction.as_str(),
                    "recorded a transfer that was cut off after it had finished"
                );
                self.store.upsert_tracked_item(&item)?;
            }
            if settled || !may_still_arrive {
                self.store.forget_unconfirmed_transfer(&transfer)?;
            }
        }
        Ok(())
    }

    /// The tracked item as it should have been recorded, if Box holds what was sent.
    async fn find_finished_upload(
        &self,
        upload: &UnconfirmedTransfer,
        parent_listings: &mut HashMap<String, Vec<BoxEntry>>,
        cancel: Option<&CancelSignal>,
    ) -> Result<Option<TrackedItem>, ReconcileError> {
        let entry = if let Some(box_id) = &upload.box_id {
            unless_absent(await_cancellable_api(cancel, self.client.get_file_info(box_id)).await)?
        } else if let Some(parent_box_id) = &upload.parent_box_id {
            if !parent_listings.contains_key(parent_box_id) {
                let listing =
                    await_cancellable_api(cancel, self.client.list_all_folder_items(parent_box_id))
                        .await;
                parent_listings.insert(
                    parent_box_id.clone(),
                    unless_absent(listing)?.unwrap_or_default(),
                );
            }
            let name = file_name_of(&upload.rel_path);
            parent_listings[parent_box_id]
                .iter()
                .find(|entry| entry.item_type == "file" && entry.name == name)
                .cloned()
        } else {
            None
        };
        let Some(entry) = entry.filter(|entry| {
            entry
                .sha1
                .as_deref()
                .is_some_and(|sha1| sha1.eq_ignore_ascii_case(&upload.sha1))
        }) else {
            return Ok(None);
        };
        let parent_box_id = entry
            .parent
            .as_ref()
            .map(|parent| parent.id.clone())
            .or_else(|| upload.parent_box_id.clone());
        self.tracked_item_after(upload, &entry.id, parent_box_id, |item| {
            item.etag = entry.etag.clone();
            item.remote_modified_at = entry.effective_modified_at().map(str::to_string);
        })
    }

    /// The tracked item as it should have been recorded, if the download was put in place.
    async fn find_finished_download(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        download: &UnconfirmedTransfer,
    ) -> Result<Option<TrackedItem>, ReconcileError> {
        let Some(box_id) = download.box_id.clone() else {
            return Ok(None);
        };
        let target = rel_path_to_local_path(root_dir, &download.rel_path);
        let expected = download.clone();
        let in_place = tokio::task::spawn_blocking(move || {
            is_download_in_place(&target, &expected, trust_inodes)
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
        if !in_place {
            return Ok(None);
        }
        let parent_box_id = match download.rel_path.rsplit_once('/') {
            None => Some(root.box_folder_id.clone()),
            Some((parent_rel, _)) => self
                .store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|parent| parent.box_id),
        };
        self.tracked_item_after(download, &box_id, parent_box_id, |item| {
            item.etag = download.etag.clone();
            item.remote_modified_at = download.remote_modified_at.clone();
        })
    }

    /// Applies a finished transfer to the item tracked under `box_id`, or builds a new item.
    fn tracked_item_after(
        &self,
        transfer: &UnconfirmedTransfer,
        box_id: &str,
        parent_box_id: Option<String>,
        set_remote_version: impl FnOnce(&mut TrackedItem),
    ) -> Result<Option<TrackedItem>, ReconcileError> {
        let known = self
            .store
            .get_tracked_item_by_box_id(box_id)?
            .filter(|item| item.sync_root_id == transfer.sync_root_id);
        let now = format_utc(Utc::now());
        let mut item = match known {
            Some(item) => item,
            None if self
                .store
                .get_tracked_item_by_rel_path(transfer.sync_root_id, &transfer.rel_path)?
                .is_some() =>
            {
                // Another Box file is tracked at this path. The pass itself sorts that out.
                return Ok(None);
            }
            None => TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: transfer.sync_root_id,
                parent_box_id,
                item_type: ItemType::File,
                rel_path: transfer.rel_path.clone(),
                name: file_name_of(&transfer.rel_path).to_string(),
                size: 0,
                sha1: None,
                etag: None,
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: now.clone(),
                remote_name: None,
            },
        };
        item.size = transfer.size as i64;
        item.sha1 = Some(transfer.sha1.clone());
        item.local_mtime_ns = transfer.local_mtime_ns;
        item.local_dev = transfer.local_dev;
        item.local_ino = transfer.local_ino;
        item.sync_state = SyncState::Synced;
        item.last_synced_at = Some(now.clone());
        item.updated_at = now;
        set_remote_version(&mut item);
        Ok(Some(item))
    }
}

/// `None` when Box says that the item does not exist or cannot be seen. An outage stays an error:
/// comparing without an answer would undo the very work that is in question.
pub(super) fn unless_absent<T>(
    result: Result<T, ReconcileError>,
) -> Result<Option<T>, ReconcileError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err)
            if is_api_cancelled_error(&err)
                || err.is_box_unreachable()
                || is_immediate_batch_abort_error(&err) =>
        {
            Err(err)
        }
        Err(_) => Ok(None),
    }
}

pub(super) fn file_name_of(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

/// Whether the downloaded file reached its place, even if the user has changed it or renamed it
/// within its folder since.
fn is_download_in_place(target: &Path, download: &UnconfirmedTransfer, trust_inodes: bool) -> bool {
    let target_os = to_os_fs_path(target);
    if !trust_inodes {
        let same_metadata = fs::symlink_metadata(&target_os).is_ok_and(|meta| {
            meta.is_file()
                && meta.len() == download.size
                && metadata_mtime_ns(&meta) == download.local_mtime_ns
        });
        return same_metadata
            && compute_sha1_hex_sync(&target_os)
                .is_ok_and(|sha1| sha1.eq_ignore_ascii_case(&download.sha1));
    }
    let Some(expected_ino) = download.local_ino else {
        return false;
    };
    let is_downloaded_file = |path: &Path| {
        let os_path = to_os_fs_path(path);
        file_identity_for_path(&os_path, None).is_some_and(|identity| {
            identity.ino == expected_ino && download.local_dev.is_none_or(|dev| identity.dev == dev)
        })
    };
    if is_downloaded_file(&target_os) {
        return true;
    }
    let still_waiting = boxpart_path_for(target);
    let Some(entries) = target
        .parent()
        .and_then(|dir| fs::read_dir(to_os_fs_path(dir)).ok())
    else {
        return false;
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .any(|path| path.file_name() != still_waiting.file_name() && is_downloaded_file(&path))
}
