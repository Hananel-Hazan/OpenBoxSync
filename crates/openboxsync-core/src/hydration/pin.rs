use crate::db::{ItemType, NewPinnedItem, PinnedItem};
use crate::startup::is_path_inside;
use crate::transfers::{compute_file_sha1, DEFAULT_HASH_BUFFER_BYTES};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use super::cache::{
    ensure_cache_subdirs, move_file_with_fallback, normalize_rel, pinned_subdir, sanitize_id,
};
use super::fetch::{download_remote_to_local_verified, VerifiedRemoteDownloadRequest};
use super::types::{HydrationError, RemoteFileSpec, TempFileCleanupGuard};
use super::HydrationCacheManager;

impl HydrationCacheManager {
    /// Materializes `spec` offline inside `<cache_dir>/pinned/` (verifying size and SHA-1) and
    /// records a `PinnedOffline` override in SQLite. Never evicted by LRU or idle sweepers.
    pub async fn pin_file_offline(
        &self,
        spec: &RemoteFileSpec,
    ) -> Result<PinnedItem, HydrationError> {
        let need_download: Option<(PathBuf, bool)> = {
            let _mig_guard = self.migration_lock.read().await;
            let settings = self.settings.read().await.clone();
            let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
            ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;

            let pin_dir = pinned_subdir(&settings.cache_dir);
            let pin_path = pin_dir.join(format!(
                "{}_{}.pin",
                spec.sync_root_id,
                sanitize_id(&spec.box_file_id)
            ));

            // Reuse existing pinned file if already verified for the same size & sha1/etag.
            let already_valid = if pin_path.is_file() {
                if let Ok((sha1_hex, _, actual_size)) =
                    compute_file_sha1(&pin_path, DEFAULT_HASH_BUFFER_BYTES).await
                {
                    actual_size == spec.size
                        && spec
                            .sha1
                            .as_deref()
                            .is_none_or(|exp| exp.eq_ignore_ascii_case(&sha1_hex))
                } else {
                    false
                }
            } else {
                false
            };

            let materialized = if already_valid {
                true
            } else {
                // Evict any cached `.pin` read FDs before and after replacing `pin_path` so
                // readers never observe stale unlinked bytes.
                self.evict_read_handles_for_file(&spec.box_file_id);
                self.evict_read_handle_for_path(&pin_path);
                let ok = self
                    .try_materialize_from_cached_blocks(spec, &pin_dir, &pin_path, strict_perms)
                    .await?;
                if ok {
                    self.evict_read_handles_for_file(&spec.box_file_id);
                    self.evict_read_handle_for_path(&pin_path);
                }
                ok
            };

            if materialized {
                // Drop any duplicate read-pool blocks for this file now that it is fully pinned offline.
                self.invalidate_file_blocks_except_etag(&spec.box_file_id, None);
                self.evict_read_handles_for_file(&spec.box_file_id);
                self.evict_read_handle_for_path(&pin_path);

                let pinned = self.store.upsert_pinned_item(&NewPinnedItem {
                    sync_root_id: spec.sync_root_id,
                    box_id: spec.box_file_id.clone(),
                    item_type: ItemType::File,
                    rel_path: normalize_rel(&spec.rel_path),
                    pinned_path: Some(pin_path.to_string_lossy().into_owned()),
                    expected_size: Some(spec.size),
                    expected_sha1: spec.sha1.clone(),
                    expected_etag: spec.etag.clone(),
                    hydrated: true,
                })?;
                return Ok(pinned);
            }

            Some((pin_dir, strict_perms))
        };

        // Perform network download strictly outside `migration_lock` so large pins never block
        // concurrent `move_cache_dir` operations (matching `open_writable_existing`).
        let Some((dl_dir, dl_strict_perms)) = need_download else {
            unreachable!("materialized path always returns")
        };
        let dl_tmp = dl_dir.join(format!(".{}_{}.dl.pin", spec.sync_root_id, Uuid::new_v4()));
        let mut dl_guard = TempFileCleanupGuard::new(dl_tmp.clone());
        download_remote_to_local_verified(
            &self.client,
            &VerifiedRemoteDownloadRequest {
                box_file_id: &spec.box_file_id,
                rel_path: &spec.rel_path,
                expected_size: spec.size,
                expected_sha1: spec.sha1.as_deref(),
                expected_etag: spec.etag.as_deref(),
                content_modified_at: spec.content_modified_at.as_deref(),
                dir: &dl_dir,
                target_path: &dl_tmp,
                strict_perms: dl_strict_perms,
            },
        )
        .await?;

        let _mig_guard = self.migration_lock.read().await;
        let settings = self.settings.read().await.clone();
        let live_strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        ensure_cache_subdirs(&settings.cache_dir, live_strict_perms)?;
        let live_pin_dir = pinned_subdir(&settings.cache_dir);
        let live_pin_path = live_pin_dir.join(format!(
            "{}_{}.pin",
            spec.sync_root_id,
            sanitize_id(&spec.box_file_id)
        ));
        if let Some(dl_path) = dl_guard.take() {
            // Evict any cached read FDs before and after atomically replacing `live_pin_path` so
            // `read_cached_pin_slice` never serves stale bytes from an unlinked inode.
            self.evict_read_handles_for_file(&spec.box_file_id);
            self.evict_read_handle_for_path(&live_pin_path);
            let dst_c = live_pin_path.clone();
            let mv_res = tokio::task::spawn_blocking(move || {
                move_file_with_fallback(&dl_path, &dst_c, live_strict_perms)
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?;
            if let Err(err) = mv_res {
                let _ = fs::remove_file(&dl_tmp);
                return Err(HydrationError::Io(err));
            }
            self.evict_read_handles_for_file(&spec.box_file_id);
            self.evict_read_handle_for_path(&live_pin_path);
        }

        // Drop any duplicate read-pool blocks for this file now that it is fully pinned offline.
        self.invalidate_file_blocks_except_etag(&spec.box_file_id, None);
        self.evict_read_handles_for_file(&spec.box_file_id);
        self.evict_read_handle_for_path(&live_pin_path);

        let pinned = self.store.upsert_pinned_item(&NewPinnedItem {
            sync_root_id: spec.sync_root_id,
            box_id: spec.box_file_id.clone(),
            item_type: ItemType::File,
            rel_path: normalize_rel(&spec.rel_path),
            pinned_path: Some(live_pin_path.to_string_lossy().into_owned()),
            expected_size: Some(spec.size),
            expected_sha1: spec.sha1.clone(),
            expected_etag: spec.etag.clone(),
            hydrated: true,
        })?;
        Ok(pinned)
    }

    /// Marks an entire subfolder (`PinnedOffline` subtree override) as pinned in SQLite.
    pub fn pin_folder_offline(
        &self,
        sync_root_id: i64,
        box_folder_id: &str,
        rel_path: &str,
    ) -> Result<PinnedItem, HydrationError> {
        let pinned = self.store.upsert_pinned_item(&NewPinnedItem {
            sync_root_id,
            box_id: box_folder_id.to_string(),
            item_type: ItemType::Folder,
            rel_path: normalize_rel(rel_path),
            pinned_path: None,
            expected_size: None,
            expected_sha1: None,
            expected_etag: None,
            hydrated: true,
        })?;
        Ok(pinned)
    }

    /// Removes a `PinnedOffline` (*Make Online-Only*) override and deletes its clean pinned copy
    /// (plus any clean read-cache blocks) from disk so disk usage returns to `0 bytes`, while
    /// leaving any uncommitted dirty staging untouched.
    pub async fn unpin_item(
        &self,
        sync_root_id: i64,
        box_id: &str,
    ) -> Result<bool, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let existing = self.store.get_pinned_item_by_box_id(sync_root_id, box_id)?;
        let removed = self
            .store
            .delete_pinned_item_by_box_id(sync_root_id, box_id)?;
        let mut ancestor_removed = 0usize;
        self.evict_read_handles_for_file(box_id);
        if let Some(pin) = existing {
            if let Some(ref p_str) = pin.pinned_path {
                let p_path = Path::new(p_str);
                self.evict_read_handle_for_path(p_path);
                if p_path.exists() {
                    let _ = fs::remove_file(p_path);
                }
                self.evict_read_handle_for_path(p_path);
            }
            ancestor_removed = self
                .store
                .delete_ancestor_folder_pins(sync_root_id, &pin.rel_path)?;
        }
        self.evict_read_handles_for_file(box_id);
        self.invalidate_file_blocks_except_etag(box_id, None);
        if removed || ancestor_removed > 0 {
            let _ = self.store.reclaim_space();
        }
        Ok(removed || ancestor_removed > 0)
    }

    /// Removes all `PinnedOffline` overrides at or beneath `rel_path_prefix` (plus any enclosing
    /// ancestor folder pin rows), deletes clean `.pin` files and clean read-cache blocks from disk,
    /// and reclaims SQLite space — leaving uncommitted `dirty_staging_files` untouched.
    pub async fn unpin_subtree(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<usize, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let norm_pfx = normalize_rel(rel_path_prefix);
        let pins = self
            .store
            .list_pinned_items_by_prefix(sync_root_id, &norm_pfx)?;
        let deleted = self
            .store
            .delete_pinned_items_by_prefix(sync_root_id, &norm_pfx)?;
        let anc_deleted = self
            .store
            .delete_ancestor_folder_pins(sync_root_id, &norm_pfx)?;
        for pin in &pins {
            self.evict_read_handles_for_file(&pin.box_id);
            if let Some(ref p_str) = pin.pinned_path {
                let p_path = Path::new(p_str);
                self.evict_read_handle_for_path(p_path);
                if p_path.exists() {
                    let _ = fs::remove_file(p_path);
                }
                self.evict_read_handle_for_path(p_path);
            }
            self.evict_read_handles_for_file(&pin.box_id);
            self.invalidate_file_blocks_except_etag(&pin.box_id, None);
        }
        if deleted > 0 || anc_deleted > 0 {
            let _ = self.store.reclaim_space();
        }
        Ok(deleted + anc_deleted)
    }

    /// Drops the offline copies of items that are no longer on Box. Unlike unpinning, which is a
    /// wish of the user, it leaves the folders above them kept offline.
    pub async fn forget_kept_items(&self, gone: &[PinnedItem]) -> Result<(), HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        for pin in gone {
            self.store
                .delete_pinned_item_by_box_id(pin.sync_root_id, &pin.box_id)?;
            self.evict_read_handles_for_file(&pin.box_id);
            if let Some(path) = &pin.pinned_path {
                let p_path = Path::new(path);
                self.evict_read_handle_for_path(p_path);
                let _ = fs::remove_file(p_path);
                self.evict_read_handle_for_path(p_path);
            }
            self.evict_read_handles_for_file(&pin.box_id);
            self.invalidate_file_blocks_except_etag(&pin.box_id, None);
        }
        Ok(())
    }
}
