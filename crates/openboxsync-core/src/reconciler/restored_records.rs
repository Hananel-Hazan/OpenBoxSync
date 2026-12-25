//! The first pass after an older copy took the place of damaged records.

use super::*;
use crate::db::disks_below::is_same_or_below;
use crate::db::safe_copy::meta_records_are_older;
use crate::platform::means_nothing_is_there;

impl SyncEngine {
    /// Forgets the items that are recorded but no longer here. The copy does not tell whether they
    /// were deleted since, or only taken off this computer, so they must not be deleted on Box.
    pub(super) async fn forget_items_gone_since_the_copy(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<(), ReconcileError> {
        let note = meta_records_are_older(root.id);
        if self.store.get_meta(&note)?.is_none() {
            return Ok(());
        }
        let missing_disks = self.missing_disks_now(root, root_dir)?;
        let store = Arc::clone(&self.store);
        let (root_id, root_dir) = (root.id, root_dir.to_path_buf());
        let forgotten = tokio::task::spawn_blocking(move || {
            let gone = store.tracked_box_ids_where(root_id, |item| {
                let on = |disk: &String| is_same_or_below(&item.rel_path, disk);
                missing_disks.iter().any(on)
                    || fs::symlink_metadata(rel_path_to_local_path(&root_dir, &item.rel_path))
                        .is_err_and(|err| means_nothing_is_there(&err))
            })?;
            store.bulk_delete_tracked_items(&gone)?;
            store.delete_meta(&note)?;
            Ok::<_, ReconcileError>(gone.len())
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        tracing::info!(root = %root.name, forgotten, "compared the restored records with the disk");
        Ok(())
    }
}
