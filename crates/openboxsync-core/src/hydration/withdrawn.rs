//! Takes a new file off Box again that the user renamed or deleted here while it was being sent.

use super::cache::normalize_rel;
use super::{HydrationCacheManager, HydrationError};
use crate::box_api::{BoxApiError, BoxEntry};
use crate::reconciler::MAY_STILL_ARRIVE;
use chrono::Utc;

impl HydrationCacheManager {
    /// Finishes what an earlier run, or a failed request, has left. Returns how many files are to
    /// be looked for again later.
    pub async fn remove_withdrawn_uploads(
        &self,
        sync_root_id: i64,
    ) -> Result<usize, HydrationError> {
        let mut left = 0;
        for upload in self.store.list_withdrawn_uploads(sync_root_id)? {
            let folder = self.client.list_all_folder_items(&upload.parent_box_id);
            let entries = match folder.await {
                Ok(entries) => entries,
                Err(BoxApiError::NotFound(_)) => Vec::new(),
                Err(err) => return Err(err.into()),
            };
            let was_sent = |entry: &&BoxEntry| {
                entry.item_type == "file"
                    && entry.name == upload.name
                    && entry.sha1.as_ref().is_some_and(|sha1| {
                        upload.sha1s.iter().any(|s| s.eq_ignore_ascii_case(sha1))
                    })
            };
            let is_settled = match entries.iter().find(was_sent) {
                Some(entry) => {
                    self.take_off_box(sync_root_id, &upload.parent_box_id, entry)
                        .await?
                }
                None => {
                    !self.has_active_uploads()
                        && Utc::now() - upload.last_active_at > MAY_STILL_ARRIVE
                }
            };
            if is_settled {
                self.store.forget_withdrawn_upload(
                    sync_root_id,
                    &upload.parent_box_id,
                    &upload.name,
                )?;
            } else {
                left += 1;
            }
        }
        Ok(left)
    }

    /// For an upload that has just finished and that no staged file belongs to any more. What
    /// fails here is repeated by [`Self::remove_withdrawn_uploads`].
    pub(super) async fn withdraw_finished_upload(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        parent_box_id: &str,
        entry: &BoxEntry,
    ) {
        let rel_path = normalize_rel(rel_path);
        let name = rel_path.rsplit('/').next().unwrap_or(&rel_path);
        let taken_off = self.take_off_box(sync_root_id, parent_box_id, entry).await;
        let settled = taken_off.and_then(|is_settled| {
            if is_settled {
                self.store
                    .forget_withdrawn_upload(sync_root_id, parent_box_id, name)?;
            }
            Ok(())
        });
        if let Err(err) = settled {
            tracing::warn!(
                rel_path,
                error = %err,
                "could not take a file off Box that was renamed or deleted while it was being sent; will retry"
            );
        }
    }

    /// Returns `false` when someone here is using `entry` in the meantime.
    async fn take_off_box(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        entry: &BoxEntry,
    ) -> Result<bool, HydrationError> {
        // Check before hiding so an already-recreated or edited live file is never stripped from
        // the mount metadata table or listings in flight.
        let edited = self
            .store
            .get_dirty_staging_by_box_id(sync_root_id, &entry.id)?;
        let is_withdrawn =
            self.store
                .is_withdrawn_upload(sync_root_id, parent_box_id, &entry.name)?;
        if edited.is_some() || !is_withdrawn {
            return Ok(false);
        }
        // Hidden next, so that nobody opens it now and saves into a file that is about to go.
        if let Some(observer) = self.upload_observer(sync_root_id) {
            if !observer.hide_withdrawn(entry).await {
                return Ok(false);
            }
        }
        let edited = self
            .store
            .get_dirty_staging_by_box_id(sync_root_id, &entry.id)?;
        // The user may have made the file once more since it was looked for on Box.
        let is_withdrawn =
            self.store
                .is_withdrawn_upload(sync_root_id, parent_box_id, &entry.name)?;
        if edited.is_some() || !is_withdrawn {
            return Ok(false);
        }
        match self
            .client
            .delete_file(&entry.id, entry.etag.as_deref())
            .await
        {
            Ok(()) => {
                tracing::info!(
                    box_id = %entry.id,
                    name = %entry.name,
                    "took a file off Box that was renamed or deleted while it was being sent"
                );
                Ok(true)
            }
            // Gone already, or changed by someone else and so not ours to remove.
            Err(BoxApiError::NotFound(_) | BoxApiError::PreconditionFailed { .. }) => Ok(true),
            Err(err) => Err(err.into()),
        }
    }
}
