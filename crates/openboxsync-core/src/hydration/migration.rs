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

const META_CACHE_MIGRATION_TARGET: &str = "hydration_cache_migration_target";

fn dir_has_only_cache_subdirs(dir: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let is_known_subdir = matches!(
            name.to_str(),
            Some("blocks" | "pinned" | "staging" | "scratch")
        );
        if !is_known_subdir || !entry.file_type()?.is_dir() {
            return Ok(false);
        }
    }
    Ok(true)
}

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
        let pending_target = self
            .store
            .get_meta(META_CACHE_MIGRATION_TARGET)?
            .map(PathBuf::from);
        let is_same_as_old = paths_equal_lex_or_canon(&old_cache_dir, new_cache_dir);
        let has_pending_other_target = pending_target
            .as_deref()
            .is_some_and(|p| !paths_equal_lex_or_canon(p, &old_cache_dir));

        if is_same_as_old && !has_pending_other_target {
            let strict_perms = is_path_inside(new_cache_dir, self.app_paths.root());
            ensure_cache_subdirs(new_cache_dir, strict_perms)?;
            let _ = self.store.delete_meta(META_CACHE_MIGRATION_TARGET);
            return Ok(current_settings);
        }

        if !is_same_as_old && paths_overlap(&old_cache_dir, new_cache_dir) {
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

        let is_resuming_same_target = pending_target
            .as_deref()
            .is_some_and(|p| paths_equal_lex_or_canon(p, new_cache_dir));

        if !is_same_as_old && new_cache_dir.exists() {
            if !new_cache_dir.is_dir() {
                return Err(HydrationError::InvalidCachePath(format!(
                    "destination path {} is not a directory",
                    new_cache_dir.display()
                )));
            }
            if fs::read_dir(new_cache_dir)?.next().is_some()
                && !(is_resuming_same_target && dir_has_only_cache_subdirs(new_cache_dir)?)
            {
                return Err(HydrationError::InvalidCachePath(format!(
                    "destination directory {} already exists and is not empty",
                    new_cache_dir.display()
                )));
            }
        }

        // Persist the target destination before creating subdirs or moving files so a retry after
        // any partial failure or crash resumes cleanly instead of failing the non-empty check.
        // When reverting back to `old_cache_dir`, keep `pending_target` intact until Step 4
        // completes so even an interrupted revert stays resumable.
        if !is_same_as_old {
            self.store.set_meta(
                META_CACHE_MIGRATION_TARGET,
                &new_cache_dir.to_string_lossy(),
            )?;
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
            if paths_equal_lex_or_canon(&old_stg, &new_stg) {
                continue;
            }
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

        // 2. Copy hydrated pinned files durably, commit SQLite paths, and only then unlink
        //    old copies (matching Step 1 so a crash or SQLite error before commit never strands
        //    `.pin` files on revert), evicting cached read FDs around every unlink.
        let pinned_rows = self.store.list_all_pinned_items()?;
        for pin in pinned_rows {
            let Some(ref old_pin_str) = pin.pinned_path else {
                continue;
            };
            let old_pin = PathBuf::from(old_pin_str);
            self.evict_read_handles_for_file(&pin.box_id);
            self.evict_read_handle_for_path(&old_pin);
            let file_name = old_pin
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!("{}_{}.pin", pin.sync_root_id, sanitize_id(&pin.box_id))
                });
            let new_pin = pinned_subdir(new_cache_dir).join(file_name);
            if paths_equal_lex_or_canon(&old_pin, &new_pin) {
                continue;
            }
            let old_c = old_pin.clone();
            let new_c = new_pin.clone();
            let pin_hydrated = pin.hydrated;
            let (hydrated, duplicated_from_old) =
                tokio::task::spawn_blocking(move || -> io::Result<(bool, bool)> {
                    if old_c.exists() {
                        duplicate_file_durable(&old_c, &new_c, strict_new)?;
                        Ok((pin_hydrated, true))
                    } else if new_c.is_file() {
                        Ok((pin_hydrated, false))
                    } else {
                        Ok((false, false))
                    }
                })
                .await
                .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
            if let Err(err) = self.store.update_pinned_item_hydration(
                pin.sync_root_id,
                &pin.box_id,
                Some(&new_pin.to_string_lossy()),
                pin.expected_size.map(|v| v.max(0) as u64),
                pin.expected_sha1.as_deref(),
                pin.expected_etag.as_deref(),
                hydrated,
            ) {
                if duplicated_from_old {
                    let _ = fs::remove_file(&new_pin);
                }
                return Err(err.into());
            }
            self.evict_read_handles_for_file(&pin.box_id);
            self.evict_read_handle_for_path(&old_pin);
            if duplicated_from_old {
                let _ = fs::remove_file(&old_pin);
            }
            self.evict_read_handle_for_path(&old_pin);
            self.evict_read_handles_for_file(&pin.box_id);
        }

        // 3. Evict cached read FDs and move clean unreferenced blocks off the async executor
        //    (dropping any block that fails) so `old_cache_dir` never retains open FDs.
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
        let old_block_paths: Vec<PathBuf> =
            block_moves.iter().map(|(_, src, _)| src.clone()).collect();
        self.evict_read_handles_for_paths(&old_block_paths);
        let (moved_blocks, failed_keys) = tokio::task::spawn_blocking(move || {
            let mut moved = Vec::with_capacity(block_moves.len());
            let mut failed = Vec::new();
            for (key, src, dst) in block_moves {
                if paths_equal_lex_or_canon(&src, &dst) {
                    if dst.is_file() {
                        moved.push((key, dst));
                    } else {
                        failed.push(key);
                    }
                } else if src.exists() {
                    if move_file_with_fallback(&src, &dst, strict_new).is_ok() {
                        moved.push((key, dst));
                    } else {
                        let _ = fs::remove_file(&src);
                        failed.push(key);
                    }
                } else if dst.is_file() {
                    moved.push((key, dst));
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
        self.evict_read_handles_for_paths(&old_block_paths);
        self.prune_stale_block_read_handles();

        // 3b. Move any local scratch files preserving their `<root>_<uuid>.scr` basenames from
        //     both `old_cache_dir` and any prior interrupted `pending_target`.
        let mut scratch_src_dirs: Vec<PathBuf> = Vec::new();
        if !is_same_as_old {
            scratch_src_dirs.push(scratch_subdir(&old_cache_dir));
        }
        if let Some(ref pt) = pending_target {
            if !paths_equal_lex_or_canon(pt, new_cache_dir)
                && !paths_equal_lex_or_canon(pt, &old_cache_dir)
            {
                scratch_src_dirs.push(scratch_subdir(pt));
            }
        }
        let new_scr_dir = scratch_subdir(new_cache_dir);
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            for src_dir in scratch_src_dirs {
                if !src_dir.is_dir() {
                    continue;
                }
                for entry in fs::read_dir(&src_dir)? {
                    let entry = entry?;
                    let src_p = entry.path();
                    if src_p.is_file() {
                        let dst_p = new_scr_dir.join(entry.file_name());
                        if !paths_equal_lex_or_canon(&src_p, &dst_p) {
                            let _ = move_file_with_fallback(&src_p, &dst_p, strict_new);
                        }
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
        if let Err(err) = self.store.delete_meta(META_CACHE_MIGRATION_TARGET) {
            tracing::warn!(
                error = %err,
                "failed to clear pending hydration cache migration target after saving settings"
            );
        }
        *self.settings.write().await = next_settings.clone();

        // 5. Remove empty subdirectories from `old_cache_dir` (when moving elsewhere) and any
        //    abandoned partial migration target (on revert or destination switch).
        let dirs_to_cleanup: Vec<PathBuf> = [
            (!is_same_as_old).then_some(old_cache_dir),
            pending_target.filter(|p| !paths_equal_lex_or_canon(p, new_cache_dir)),
        ]
        .into_iter()
        .flatten()
        .collect();
        let _ = tokio::task::spawn_blocking(move || {
            for dir in dirs_to_cleanup {
                for sub in [
                    blocks_subdir(&dir),
                    pinned_subdir(&dir),
                    staging_subdir(&dir),
                    scratch_subdir(&dir),
                ] {
                    let _ = fs::remove_dir(&sub);
                }
                let _ = fs::remove_dir(&dir);
            }
        })
        .await;

        Ok(next_settings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::{BoxApiClient, BoxApiConfig};
    use crate::db::{StateStore, SyncMode};
    use crate::hydration::{HydrationConfig, RemoteFileSpec};
    use crate::paths::AppPaths;
    use crate::startup::{initialize_sync_root, MountTable};
    use async_trait::async_trait;
    use sha1::{Digest as _, Sha1};
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct DummyAuth;

    #[async_trait]
    impl AuthProvider for DummyAuth {
        fn provider_name(&self) -> &'static str {
            "TestBearer"
        }

        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }

        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }

        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn test_move_cache_dir_retries_cleanly_after_partial_failure_and_rejects_foreign_dirs() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
        let mount_dir = tmp.path().join("BoxMount");
        let mounts = MountTable::from_mount_points(["/"]);
        let root = initialize_sync_root(
            &store,
            &mounts,
            "1000",
            "CloudBox",
            SyncMode::OnlineOnly,
            &mount_dir,
            None,
        )
        .unwrap();

        let server = MockServer::start().await;
        let pin_bytes = b"pinned offline bytes surviving interrupted move".to_vec();
        let mut h = Sha1::new();
        h.update(&pin_bytes);
        let pin_sha1 = hex::encode(h.finalize());
        Mock::given(method("GET"))
            .and(path("/2.0/files/f-pin/content"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"etag-pin-1\"")
                    .set_body_bytes(pin_bytes.clone()),
            )
            .mount(&server)
            .await;

        let client = Arc::new(
            BoxApiClient::new(
                Arc::new(DummyAuth),
                BoxApiConfig {
                    api_base_url: server.uri(),
                    upload_base_url: server.uri(),
                    max_retries: 0,
                    base_retry_delay: Duration::from_millis(1),
                    request_timeout: Duration::from_secs(10),
                },
            )
            .unwrap(),
        );
        let mgr = HydrationCacheManager::open(
            app_paths.clone(),
            Arc::clone(&store),
            client,
            HydrationConfig::default(),
        )
        .unwrap();

        let pin_spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "f-pin".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: "docs/pinned.txt".to_string(),
            size: pin_bytes.len() as u64,
            sha1: Some(pin_sha1),
            etag: Some("etag-pin-1".to_string()),
            content_modified_at: None,
        };
        mgr.pin_file_offline(&pin_spec).await.unwrap();

        let dirty_bytes = b"unsynced edit that must survive partial move retry";
        let dh = mgr
            .open_writable_new(root.id, &root.box_folder_id, "docs/dirty.txt", true)
            .await
            .unwrap();
        dh.write_at(0, dirty_bytes).unwrap();
        dh.sync_and_close().unwrap();

        // 1. A non-empty unrelated user directory must still be rejected.
        let foreign_dir = tmp.path().join("UserFolder");
        fs::create_dir_all(&foreign_dir).unwrap();
        fs::write(foreign_dir.join("keep.txt"), b"user data").unwrap();
        assert!(matches!(
            mgr.move_cache_dir(&foreign_dir).await,
            Err(HydrationError::InvalidCachePath(_))
        ));

        // 2. Simulate a partial migration failure during Step 2 (AFTER dirty staging has already
        //    moved and committed its new SQLite path, and AFTER the pinned file has already moved
        //    on disk to `new_cache/pinned/`, right before `pinned_items` updates).
        let new_cache_dir = tmp.path().join("TargetCache");
        let aux_conn = rusqlite::Connection::open(app_paths.db_path()).unwrap();
        aux_conn
            .execute_batch(
                "CREATE TRIGGER fail_pin_mig BEFORE UPDATE ON pinned_items
                 BEGIN SELECT RAISE(ABORT, 'simulated mid-migration failure'); END;",
            )
            .unwrap();
        assert!(
            mgr.move_cache_dir(&new_cache_dir).await.is_err(),
            "first move attempt must fail on simulated DB error"
        );
        assert_eq!(
            mgr.settings().await.cache_dir,
            app_paths.default_hydration_cache_dir()
        );
        assert!(new_cache_dir.is_dir());

        // Drop the trigger and simulate a second failure at Step 4 (`save_hydration_settings`)
        // to verify retrying after settings persistence fails also preserves all files cleanly.
        aux_conn
            .execute_batch(
                "DROP TRIGGER fail_pin_mig;
                 CREATE TRIGGER fail_settings_mig BEFORE INSERT ON meta
                 WHEN NEW.key = 'hydration_cache_dir'
                 BEGIN SELECT RAISE(ABORT, 'simulated settings failure'); END;",
            )
            .unwrap();
        assert!(
            mgr.move_cache_dir(&new_cache_dir).await.is_err(),
            "second attempt should resume past Step 2 and fail at Step 4"
        );

        // Clear the Step 4 fault and retry -> must complete cleanly!
        aux_conn
            .execute_batch("DROP TRIGGER fail_settings_mig;")
            .unwrap();
        drop(aux_conn);

        let moved = mgr.move_cache_dir(&new_cache_dir).await.unwrap();
        assert_eq!(moved.cache_dir, new_cache_dir);
        assert_eq!(store.get_meta(META_CACHE_MIGRATION_TARGET).unwrap(), None);

        // Both dirty edits and pinned offline file must remain 100% intact and local (server reset).
        server.reset().await;
        let mut got_dirty = vec![0u8; dirty_bytes.len()];
        assert_eq!(
            mgr.read_local_or_dirty_at(root.id, "docs/dirty.txt", 0, &mut got_dirty)
                .unwrap(),
            Some(dirty_bytes.len())
        );
        assert_eq!(&got_dirty[..], dirty_bytes);

        let pin_row = store
            .get_pinned_item_by_box_id(root.id, "f-pin")
            .unwrap()
            .unwrap();
        assert!(
            pin_row.hydrated,
            "pinned item must stay hydrated across retry"
        );
        let mut got_pin = vec![0u8; pin_bytes.len()];
        assert_eq!(
            mgr.read_at(&pin_spec, 0, &mut got_pin).await.unwrap(),
            pin_bytes.len()
        );
        assert_eq!(got_pin, pin_bytes);
    }

    #[tokio::test]
    async fn test_move_cache_dir_revert_and_switch_target_recover_scratch_and_moved_files() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
        let mount_dir = tmp.path().join("BoxMount");
        let mounts = MountTable::from_mount_points(["/"]);
        let root = initialize_sync_root(
            &store,
            &mounts,
            "1000",
            "CloudBox",
            SyncMode::OnlineOnly,
            &mount_dir,
            None,
        )
        .unwrap();

        let server = MockServer::start().await;
        let pin_bytes = b"pinned bytes for revert and target switch".to_vec();
        let mut h = Sha1::new();
        h.update(&pin_bytes);
        let pin_sha1 = hex::encode(h.finalize());
        Mock::given(method("GET"))
            .and(path("/2.0/files/f-rev/content"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"etag-rev-1\"")
                    .set_body_bytes(pin_bytes.clone()),
            )
            .mount(&server)
            .await;

        let client = Arc::new(
            BoxApiClient::new(
                Arc::new(DummyAuth),
                BoxApiConfig {
                    api_base_url: server.uri(),
                    upload_base_url: server.uri(),
                    max_retries: 0,
                    base_retry_delay: Duration::from_millis(1),
                    request_timeout: Duration::from_secs(10),
                },
            )
            .unwrap(),
        );
        let mgr = HydrationCacheManager::open(
            app_paths.clone(),
            Arc::clone(&store),
            client,
            HydrationConfig::default(),
        )
        .unwrap();

        let pin_spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "f-rev".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: "pinned.bin".to_string(),
            size: pin_bytes.len() as u64,
            sha1: Some(pin_sha1),
            etag: Some("etag-rev-1".to_string()),
            content_modified_at: None,
        };
        mgr.pin_file_offline(&pin_spec).await.unwrap();

        let dirty_bytes = b"dirty bytes for revert and switch";
        let dh = mgr
            .open_writable_new(root.id, &root.box_folder_id, "dirty.bin", true)
            .await
            .unwrap();
        dh.write_at(0, dirty_bytes).unwrap();
        dh.sync_and_close().unwrap();

        let dir_a = app_paths.default_hydration_cache_dir();
        let scratch_name = format!("{}_pending.scr", root.id);
        let scratch_bytes = b"scratch editor payload";
        fs::write(scratch_subdir(&dir_a).join(&scratch_name), scratch_bytes).unwrap();

        // 1. Fail A -> B at Step 4 after dirty, pinned, and scratch have all moved to B.
        let dir_b = tmp.path().join("CacheB");
        let aux_conn = rusqlite::Connection::open(app_paths.db_path()).unwrap();
        aux_conn
            .execute_batch(
                "CREATE TRIGGER fail_settings_step4 BEFORE INSERT ON meta
                 WHEN NEW.key = 'hydration_cache_dir'
                 BEGIN SELECT RAISE(ABORT, 'simulated step4 failure'); END;",
            )
            .unwrap();
        assert!(mgr.move_cache_dir(&dir_b).await.is_err());
        assert!(scratch_subdir(&dir_b).join(&scratch_name).is_file());
        aux_conn
            .execute_batch("DROP TRIGGER fail_settings_step4;")
            .unwrap();

        // 2. Revert back to A: must NOT early-return no-op; must pull dirty, pinned, and scratch
        //    back from B into A and clean up B!
        let reverted = mgr.move_cache_dir(&dir_a).await.unwrap();
        assert_eq!(reverted.cache_dir, dir_a);
        assert_eq!(store.get_meta(META_CACHE_MIGRATION_TARGET).unwrap(), None);
        assert!(
            !dir_b.exists(),
            "abandoned partial target B should be cleaned"
        );
        assert_eq!(
            fs::read(scratch_subdir(&dir_a).join(&scratch_name)).unwrap(),
            scratch_bytes
        );
        let dirty_row_a = store
            .get_dirty_staging_by_rel_path(root.id, "dirty.bin")
            .unwrap()
            .unwrap();
        assert!(Path::new(&dirty_row_a.staging_path).starts_with(staging_subdir(&dir_a)));
        assert_eq!(fs::read(&dirty_row_a.staging_path).unwrap(), dirty_bytes);
        let pin_row_a = store
            .get_pinned_item_by_box_id(root.id, "f-rev")
            .unwrap()
            .unwrap();
        assert!(pin_row_a.hydrated);
        assert!(
            Path::new(pin_row_a.pinned_path.as_deref().unwrap()).starts_with(pinned_subdir(&dir_a))
        );

        // 3. Fail A -> B2 at Step 4, then switch target to C: dirty, pinned, and scratch from B2
        //    must all migrate cleanly to C, and both A and B2 must be cleaned up.
        let dir_b2 = tmp.path().join("CacheB2");
        let dir_c = tmp.path().join("CacheC");
        aux_conn
            .execute_batch(
                "CREATE TRIGGER fail_settings_step4 BEFORE INSERT ON meta
                 WHEN NEW.key = 'hydration_cache_dir'
                 BEGIN SELECT RAISE(ABORT, 'simulated step4 failure'); END;",
            )
            .unwrap();
        assert!(mgr.move_cache_dir(&dir_b2).await.is_err());
        assert!(scratch_subdir(&dir_b2).join(&scratch_name).is_file());
        aux_conn
            .execute_batch("DROP TRIGGER fail_settings_step4;")
            .unwrap();
        drop(aux_conn);

        let switched = mgr.move_cache_dir(&dir_c).await.unwrap();
        assert_eq!(switched.cache_dir, dir_c);
        assert_eq!(store.get_meta(META_CACHE_MIGRATION_TARGET).unwrap(), None);
        assert!(!dir_a.exists());
        assert!(!dir_b2.exists());
        assert_eq!(
            fs::read(scratch_subdir(&dir_c).join(&scratch_name)).unwrap(),
            scratch_bytes
        );
        server.reset().await;
        let mut got_pin = vec![0u8; pin_bytes.len()];
        assert_eq!(
            mgr.read_at(&pin_spec, 0, &mut got_pin).await.unwrap(),
            pin_bytes.len()
        );
        assert_eq!(got_pin, pin_bytes);
        let mut got_dirty = vec![0u8; dirty_bytes.len()];
        assert_eq!(
            mgr.read_local_or_dirty_at(root.id, "dirty.bin", 0, &mut got_dirty)
                .unwrap(),
            Some(dirty_bytes.len())
        );
        assert_eq!(&got_dirty[..], dirty_bytes);
    }

    #[tokio::test]
    async fn test_move_cache_dir_step2_pin_db_failure_preserves_old_pin_on_revert() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
        let mount_dir = tmp.path().join("BoxMount");
        let root = initialize_sync_root(
            &store,
            &MountTable::default(),
            "0",
            "Box",
            SyncMode::OnlineOnly,
            &mount_dir,
            None,
        )
        .unwrap();

        let pin_bytes = b"pinned bytes preserved across step2 failure".to_vec();
        let pin_sha1 = format!("{:x}", Sha1::digest(&pin_bytes));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/files/f-step2/content"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"etag-step2\"")
                    .set_body_bytes(pin_bytes.clone()),
            )
            .mount(&server)
            .await;

        let client = Arc::new(
            BoxApiClient::new(
                Arc::new(DummyAuth),
                BoxApiConfig {
                    api_base_url: server.uri(),
                    upload_base_url: server.uri(),
                    max_retries: 0,
                    base_retry_delay: Duration::from_millis(1),
                    request_timeout: Duration::from_secs(10),
                },
            )
            .unwrap(),
        );
        let mgr = HydrationCacheManager::open(
            app_paths.clone(),
            Arc::clone(&store),
            client,
            HydrationConfig::default(),
        )
        .unwrap();

        let pin_spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "f-step2".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: "pinned.bin".to_string(),
            size: pin_bytes.len() as u64,
            sha1: Some(pin_sha1),
            etag: Some("etag-step2".to_string()),
            content_modified_at: None,
        };
        let pinned = mgr.pin_file_offline(&pin_spec).await.unwrap();
        let old_pin_path = PathBuf::from(pinned.pinned_path.as_deref().unwrap());
        assert!(old_pin_path.is_file());

        // Warm read handle cache on the old `.pin` file before attempting migration.
        let mut warm = vec![0u8; pin_bytes.len()];
        assert_eq!(
            mgr.read_at(&pin_spec, 0, &mut warm).await.unwrap(),
            pin_bytes.len()
        );
        #[cfg(unix)]
        assert!(mgr.cached_read_handle_count() >= 1);

        // Fail Step 2's SQLite `update_pinned_item_hydration` after `duplicate_file_durable`.
        let dir_a = app_paths.default_hydration_cache_dir();
        let dir_b = tmp.path().join("CacheStep2Fail");
        let aux_conn = rusqlite::Connection::open(app_paths.db_path()).unwrap();
        aux_conn
            .execute_batch(
                "CREATE TRIGGER fail_pin_step2 BEFORE UPDATE ON pinned_items
                 BEGIN SELECT RAISE(ABORT, 'simulated step2 pin DB failure'); END;",
            )
            .unwrap();
        assert!(mgr.move_cache_dir(&dir_b).await.is_err());
        aux_conn
            .execute_batch("DROP TRIGGER fail_pin_step2;")
            .unwrap();
        drop(aux_conn);

        // Old `.pin` MUST still sit intact in `dir_a` and the staged copy in `dir_b` must be
        // rolled back cleanly.
        assert!(
            old_pin_path.is_file(),
            "Step 2 failure before SQLite commit must keep old `.pin` intact on disk"
        );
        assert_eq!(fs::read(&old_pin_path).unwrap(), pin_bytes);
        assert!(
            !pinned_subdir(&dir_b)
                .join(old_pin_path.file_name().unwrap())
                .exists(),
            "Step 2 SQLite failure should remove the uncommitted duplicate `.pin`"
        );

        // Reverting back to `dir_a` keeps the pin hydrated and readable offline, and cleans `dir_b`.
        let reverted = mgr.move_cache_dir(&dir_a).await.unwrap();
        assert_eq!(reverted.cache_dir, dir_a);
        assert!(!dir_b.exists());
        let row = store
            .get_pinned_item_by_box_id(root.id, "f-step2")
            .unwrap()
            .unwrap();
        assert!(row.hydrated);
        assert_eq!(
            Path::new(row.pinned_path.as_deref().unwrap()),
            old_pin_path.as_path()
        );
        server.reset().await;
        let mut read_back = vec![0u8; pin_bytes.len()];
        assert_eq!(
            mgr.read_at(&pin_spec, 0, &mut read_back).await.unwrap(),
            pin_bytes.len()
        );
        assert_eq!(read_back, pin_bytes);
    }
}
