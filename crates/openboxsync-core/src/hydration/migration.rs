use crate::db::HydrationSettings;
use crate::startup::{is_path_inside, paths_overlap, validate_cache_path_not_in_sync_roots};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::cache::{
    blocks_subdir, duplicate_file_durable, ensure_cache_subdirs, move_file_with_fallback,
    paths_equal_lex_or_canon, pinned_subdir, sanitize_id, scratch_subdir, staging_subdir,
};
use super::types::{BlockKey, HydrationError};
use super::HydrationCacheManager;

impl HydrationCacheManager {
    /// Relocates the hydration cache directory live (moving any locked dirty staging files,
    /// pinned offline files, and warm read blocks, with cross-device copy+verify+unlink fallback),
    /// rejecting any path that overlaps a sync root or reserved state directory.
    pub async fn move_cache_dir(
        &self,
        new_cache_dir: &Path,
    ) -> Result<HydrationSettings, HydrationError> {
        let roots = self.store.list_sync_roots()?;
        validate_cache_path_not_in_sync_roots(new_cache_dir, &self.app_paths, &roots)
            .map_err(|e| HydrationError::InvalidCachePath(e.to_string()))?;

        let _mig_guard = self.migration_lock.write().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let current_settings = self.settings.read().await.clone();
        let old_cache_dir = current_settings.cache_dir.clone();
        if paths_equal_lex_or_canon(&old_cache_dir, new_cache_dir) {
            let strict_perms = is_path_inside(new_cache_dir, self.app_paths.root());
            ensure_cache_subdirs(new_cache_dir, strict_perms)?;
            return Ok(current_settings);
        }

        if paths_overlap(&old_cache_dir, new_cache_dir) {
            return Err(HydrationError::InvalidCachePath(format!(
                "new hydration cache path {} cannot be nested inside or enclose current cache directory {}",
                new_cache_dir.display(),
                old_cache_dir.display()
            )));
        }

        if self.total_open_writers() > 0 || self.has_active_uploads() {
            return Err(HydrationError::Io(io::Error::new(
                io::ErrorKind::WouldBlock,
                "cannot move hydration cache while files are actively open for writing or uploading",
            )));
        }

        if new_cache_dir.exists() {
            if !new_cache_dir.is_dir() {
                return Err(HydrationError::InvalidCachePath(format!(
                    "destination path {} is not a directory",
                    new_cache_dir.display()
                )));
            }
            if fs::read_dir(new_cache_dir)?.next().is_some() {
                return Err(HydrationError::InvalidCachePath(format!(
                    "destination directory {} already exists and is not empty",
                    new_cache_dir.display()
                )));
            }
        }

        let strict_new = is_path_inside(new_cache_dir, self.app_paths.root());
        ensure_cache_subdirs(new_cache_dir, strict_new)?;

        // 1. Move locked dirty staging files and update SQLite paths first (zero data loss).
        let dirty_rows = self.store.list_all_dirty_staging_files()?;
        for row in dirty_rows {
            let old_stg = PathBuf::from(&row.staging_path);
            let file_name = old_stg
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}_{}.stg", row.sync_root_id, row.id));
            let new_stg = staging_subdir(new_cache_dir).join(file_name);
            let old_c = old_stg.clone();
            let new_c = new_stg.clone();
            tokio::task::spawn_blocking(move || -> io::Result<()> {
                if old_c.exists() {
                    duplicate_file_durable(&old_c, &new_c, strict_new)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
            self.store
                .update_dirty_staging_path(row.id, &new_stg.to_string_lossy())?;
            let _ = fs::remove_file(&old_stg);
        }

        // 2. Move hydrated pinned files and update SQLite paths.
        let pinned_rows = self.store.list_all_pinned_items()?;
        for pin in pinned_rows {
            let Some(ref old_pin_str) = pin.pinned_path else {
                continue;
            };
            let old_pin = PathBuf::from(old_pin_str);
            let file_name = old_pin
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!("{}_{}.pin", pin.sync_root_id, sanitize_id(&pin.box_id))
                });
            let new_pin = pinned_subdir(new_cache_dir).join(file_name);
            let old_c = old_pin.clone();
            let new_c = new_pin.clone();
            let pin_hydrated = pin.hydrated;
            let hydrated = tokio::task::spawn_blocking(move || -> io::Result<bool> {
                if old_c.exists() {
                    move_file_with_fallback(&old_c, &new_c, strict_new)?;
                    Ok(pin_hydrated)
                } else {
                    Ok(false)
                }
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
            self.store.update_pinned_item_hydration(
                pin.sync_root_id,
                &pin.box_id,
                Some(&new_pin.to_string_lossy()),
                pin.expected_size.map(|v| v.max(0) as u64),
                pin.expected_sha1.as_deref(),
                pin.expected_etag.as_deref(),
                hydrated,
            )?;
        }

        // 3. Move clean unreferenced blocks off the async executor (dropping any block that fails).
        let block_moves: Vec<(BlockKey, PathBuf, PathBuf)> = {
            let pool = self.lock_pool();
            pool.blocks
                .iter()
                .filter_map(|(key, entry)| {
                    entry.path.file_name().map(|fname| {
                        (
                            key.clone(),
                            entry.path.clone(),
                            blocks_subdir(new_cache_dir).join(fname),
                        )
                    })
                })
                .collect()
        };
        let (moved_blocks, failed_keys) = tokio::task::spawn_blocking(move || {
            let mut moved = Vec::with_capacity(block_moves.len());
            let mut failed = Vec::new();
            for (key, src, dst) in block_moves {
                if src.exists() {
                    if move_file_with_fallback(&src, &dst, strict_new).is_ok() {
                        moved.push((key, dst));
                    } else {
                        let _ = fs::remove_file(&src);
                        failed.push(key);
                    }
                } else {
                    failed.push(key);
                }
            }
            (moved, failed)
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?;
        {
            let mut pool = self.lock_pool();
            for (k, dst) in moved_blocks {
                if let Some(entry) = pool.blocks.get_mut(&k) {
                    entry.path = dst;
                }
            }
            for k in failed_keys {
                let _ = pool.remove_block(&k);
            }
        }

        // 3b. Move any local scratch files preserving their `<root>_<uuid>.scr` basenames.
        let old_scr_dir = scratch_subdir(&old_cache_dir);
        let new_scr_dir = scratch_subdir(new_cache_dir);
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            if old_scr_dir.is_dir() {
                for entry in fs::read_dir(&old_scr_dir)? {
                    let entry = entry?;
                    let src_p = entry.path();
                    if src_p.is_file() {
                        let dst_p = new_scr_dir.join(entry.file_name());
                        let _ = move_file_with_fallback(&src_p, &dst_p, strict_new);
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;

        // 4. Persist updated settings in SQLite and memory.
        let mut next_settings = current_settings;
        next_settings.cache_dir = new_cache_dir.to_path_buf();
        self.store
            .save_hydration_settings(&self.app_paths, &next_settings)?;
        *self.settings.write().await = next_settings.clone();

        // 5. Remove empty subdirectories from old_cache_dir (and old_cache_dir itself if empty).
        let old_dir_cleanup = old_cache_dir;
        let _ = tokio::task::spawn_blocking(move || {
            for sub in [
                blocks_subdir(&old_dir_cleanup),
                pinned_subdir(&old_dir_cleanup),
                staging_subdir(&old_dir_cleanup),
                scratch_subdir(&old_dir_cleanup),
            ] {
                let _ = fs::remove_dir(&sub);
            }
            let _ = fs::remove_dir(&old_dir_cleanup);
        })
        .await;

        Ok(next_settings)
    }
}
