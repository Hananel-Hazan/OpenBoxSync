//! Folders deleted on Box that are still here. Nothing can be sent into them, and a backup never
//! hears of the deletion.

use crate::box_api::{BoxApiClient, BoxApiError};
use crate::db::{DbError, ItemType, StateStore, SyncMode};
use crate::reconciler::planner::parent_rel_of;
use crate::reconciler::{invalidate_backup_checkpoint_for_prefixes, ReconcileError};
use crate::transfers::TransferError;

pub(super) struct SendingInto<'a> {
    pub(super) client: &'a BoxApiClient,
    pub(super) store: &'a StateStore,
    pub(super) root_id: i64,
    pub(super) sync_mode: SyncMode,
    /// What was being sent to Box.
    pub(super) rel_path: &'a str,
}

impl SendingInto<'_> {
    /// If `err` came from a folder that is no longer on Box, makes the next pass create it again
    /// with everything in it.
    pub(super) async fn heal(&self, err: ReconcileError) -> ReconcileError {
        if !matches!(
            err,
            ReconcileError::Api(BoxApiError::NotFound(_))
                | ReconcileError::Transfer(TransferError::Api(BoxApiError::NotFound(_)))
        ) {
            return err;
        }
        let Some(gone) = self.topmost_gone_folder().await else {
            return err;
        };
        tracing::info!(
            root_id = self.root_id,
            folder = %gone,
            "folder was deleted on Box but is still here"
        );
        match self.plan_again(&gone) {
            Ok(()) => ReconcileError::MissingParentFolder(gone),
            Err(err) => err.into(),
        }
    }

    async fn topmost_gone_folder(&self) -> Option<String> {
        let parent = parent_rel_of(self.rel_path);
        let ends = parent.match_indices('/').map(|(at, _)| at);
        for end in ends.chain((!parent.is_empty()).then_some(parent.len())) {
            let folder = &parent[..end];
            let tracked = self
                .store
                .get_tracked_item_by_rel_path(self.root_id, folder)
                .ok()??;
            if tracked.item_type != ItemType::Folder {
                return None;
            }
            match self.client.get_folder_info(&tracked.box_id).await {
                Ok(entry) if entry.item_status.as_deref().is_none_or(|s| s == "active") => {}
                Ok(_) | Err(BoxApiError::NotFound(_)) => return Some(folder.to_string()),
                Err(_) => return None,
            }
        }
        None
    }

    fn plan_again(&self, gone: &str) -> Result<(), DbError> {
        if self.sync_mode == SyncMode::BackupUploadOnly {
            self.store
                .delete_tracked_items_by_prefix(self.root_id, gone)?;
            invalidate_backup_checkpoint_for_prefixes(
                self.store,
                self.root_id,
                &[gone.to_string()],
            );
            return Ok(());
        }
        // Whether to delete the folder here too depends on what was changed in it.
        self.store.request_full_comparison(self.root_id)
    }
}
