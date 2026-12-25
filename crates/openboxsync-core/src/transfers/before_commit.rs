//! What has to be safe on disk before Box can accept a file.

use super::{SourceFileSnapshot, TransferError};
use crate::db::{StateStore, TransferDirection, UnconfirmedTransfer};
use crate::platform::sync_if_recently_changed;
use chrono::Utc;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) struct UploadAboutToCommit<'a> {
    pub(super) sync_root_id: i64,
    pub(super) rel_path: &'a str,
    pub(super) parent_folder_id: &'a str,
    pub(super) existing_file_id: Option<&'a str>,
    pub(super) local_path: &'a Path,
    pub(super) source: SourceFileSnapshot,
    pub(super) sha1_hex: &'a str,
}

/// Must finish before the request that lets Box accept the content is sent.
///
/// Syncs a file that was saved moments ago. Otherwise a power cut could leave Box with the new
/// content and the disk with an older, empty or missing file, which would then look like a newer
/// change made by the user. Also notes the upload ([`StateStore::note_unconfirmed_transfer`]).
pub(super) async fn secure_upload_before_commit(
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    upload: UploadAboutToCommit<'_>,
) -> Result<(), TransferError> {
    let local_path = upload.local_path.to_path_buf();
    let note = UnconfirmedTransfer {
        direction: TransferDirection::Upload,
        sync_root_id: upload.sync_root_id,
        rel_path: upload.rel_path.to_string(),
        sha1: upload.sha1_hex.to_string(),
        box_id: upload.existing_file_id.map(str::to_string),
        parent_box_id: Some(upload.parent_folder_id.to_string()),
        etag: None,
        remote_modified_at: None,
        size: upload.source.size,
        local_mtime_ns: upload.source.mtime_ns,
        local_dev: upload.source.dev,
        local_ino: upload.source.ino,
        noted_at: Utc::now(),
    };
    let secure = |store: &StateStore, local_path: PathBuf, note: UnconfirmedTransfer| {
        sync_if_recently_changed(&local_path);
        store.note_unconfirmed_transfer(&note)
    };
    match store_arc.map(Arc::clone) {
        Some(store) => tokio::task::spawn_blocking(move || secure(&store, local_path, note))
            .await
            .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??,
        None => secure(store, local_path, note)?,
    }
    Ok(())
}
