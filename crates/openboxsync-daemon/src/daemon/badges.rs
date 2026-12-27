use super::*;
use openboxsync_core::ignore::GlobalIgnoreConfig;
use std::sync::OnceLock;
use std::time::SystemTime;

const BADGE_IGNORE_CACHE_MAX_ENTRIES: usize = 256;
const BOXIGNORE_RACY_MTIME_WINDOW: Duration = Duration::from_secs(2);
const BOXIGNORE_MAX_FRESH_FINGERPRINT_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum BoxignoreFingerprint {
    NotApplicable,
    Missing,
    Stat {
        len: u64,
        mtime_ns: i64,
    },
    FreshContent {
        len: u64,
        mtime_ns: i64,
        bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BadgeIgnoreFingerprint {
    root_dir: Option<PathBuf>,
    global: GlobalIgnoreConfig,
    exclusions: Vec<(ExclusionRuleType, String)>,
    boxignore: BoxignoreFingerprint,
}

#[derive(Default)]
pub(super) struct BadgeIgnoreFilterCache {
    entries: HashMap<(PathBuf, i64, bool), (BadgeIgnoreFingerprint, Arc<IgnoreFilter>)>,
    #[cfg(test)]
    compile_count: usize,
}

fn probe_boxignore_fingerprint(root_dir: &Path) -> BoxignoreFingerprint {
    let path = root_dir.join(BOXIGNORE_FILENAME);
    let Ok(meta) = std::fs::metadata(&path) else {
        return BoxignoreFingerprint::Missing;
    };
    let len = meta.len();
    let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
    // Avoid false cache hits when `.boxignore` was edited within the coarse filesystem mtime
    // granularity window by fingerprinting the raw bytes while the file is fresh.
    let is_fresh = meta
        .modified()
        .ok()
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .is_none_or(|age| age < BOXIGNORE_RACY_MTIME_WINDOW);
    if is_fresh && len <= BOXIGNORE_MAX_FRESH_FINGERPRINT_BYTES {
        if let Ok(bytes) = std::fs::read(&path) {
            return BoxignoreFingerprint::FreshContent {
                len,
                mtime_ns,
                bytes,
            };
        }
    }
    BoxignoreFingerprint::Stat { len, mtime_ns }
}

impl BadgeIgnoreFilterCache {
    pub(super) fn get_or_compile(
        &mut self,
        db_key: &Path,
        root_id: i64,
        root_dir: Option<&Path>,
        global: &GlobalIgnoreConfig,
        exclusion_rules: &[ExclusionRule],
    ) -> Arc<IgnoreFilter> {
        let is_online = root_dir.is_none();
        let cache_key = (db_key.to_path_buf(), root_id, is_online);
        let exclusions_sig: Vec<(ExclusionRuleType, String)> = exclusion_rules
            .iter()
            .map(|r| (r.rule_type, r.pattern.clone()))
            .collect();
        let boxignore_fp = match root_dir {
            None => BoxignoreFingerprint::NotApplicable,
            Some(dir) => probe_boxignore_fingerprint(dir),
        };

        if let Some((existing_fp, filter)) = self.entries.get(&cache_key) {
            if existing_fp.root_dir.as_deref() == root_dir
                && existing_fp.global == *global
                && existing_fp.exclusions == exclusions_sig
                && existing_fp.boxignore == boxignore_fp
            {
                return Arc::clone(filter);
            }
        }

        let filter = match root_dir {
            None => IgnoreFilter::from_global_and_exclusion_rules(global, exclusion_rules),
            Some(dir) => match &boxignore_fp {
                BoxignoreFingerprint::FreshContent { bytes, .. } => {
                    let mut f = IgnoreFilter::from_global_and_exclusion_rules_for_root(
                        Some(dir),
                        global,
                        exclusion_rules,
                    );
                    let content = String::from_utf8_lossy(bytes);
                    f.add_boxignore_file("", &content);
                    f
                }
                BoxignoreFingerprint::Missing | BoxignoreFingerprint::NotApplicable => {
                    IgnoreFilter::from_global_and_exclusion_rules_for_root(
                        Some(dir),
                        global,
                        exclusion_rules,
                    )
                }
                BoxignoreFingerprint::Stat { .. } => {
                    IgnoreFilter::load_from_root_with_global(dir, global, exclusion_rules)
                }
            },
        };
        #[cfg(test)]
        {
            self.compile_count += 1;
        }
        let filter_arc = Arc::new(filter);
        if self.entries.len() >= BADGE_IGNORE_CACHE_MAX_ENTRIES
            && !self.entries.contains_key(&cache_key)
        {
            self.entries.clear();
        }
        self.entries.insert(
            cache_key,
            (
                BadgeIgnoreFingerprint {
                    root_dir: root_dir.map(Path::to_path_buf),
                    global: global.clone(),
                    exclusions: exclusions_sig,
                    boxignore: boxignore_fp,
                },
                Arc::clone(&filter_arc),
            ),
        );
        filter_arc
    }
}

fn shared_badge_ignore_cache() -> &'static StdMutex<BadgeIgnoreFilterCache> {
    static CACHE: OnceLock<StdMutex<BadgeIgnoreFilterCache>> = OnceLock::new();
    CACHE.get_or_init(|| StdMutex::new(BadgeIgnoreFilterCache::default()))
}

fn resolve_cached_badge_ignore_filter(
    db_key: &Path,
    root_id: i64,
    root_dir: Option<&Path>,
    global: &GlobalIgnoreConfig,
    exclusion_rules: &[ExclusionRule],
) -> Arc<IgnoreFilter> {
    shared_badge_ignore_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_compile(db_key, root_id, root_dir, global, exclusion_rules)
}

impl DaemonController {
    fn load_cached_badge_ignore_filter(&self, root: &SyncRoot) -> Arc<IgnoreFilter> {
        let global = self.store.load_global_ignore_config().unwrap_or_default();
        let exclusions = self.store.list_exclusion_rules(root.id).unwrap_or_default();
        let root_dir = if root.sync_mode == SyncMode::OnlineOnly {
            None
        } else {
            Some(effective_sync_root_path(root))
        };
        resolve_cached_badge_ignore_filter(
            &self.paths.db_path(),
            root.id,
            root_dir,
            &global,
            &exclusions,
        )
    }
    pub(super) fn get_badges_status(&self) -> BadgesStatusDto {
        query_file_manager_badges_status(Some(&self.store), &self.paths, &self.env.real_user_home)
    }

    pub(super) fn notify_badge_epoch_for_paths(&self, changed_paths: &[PathBuf]) {
        bump_file_manager_badge_epoch(
            &self.env.real_user_home,
            Some(self.paths.root()),
            changed_paths,
        );
    }

    pub(super) async fn set_file_manager_badges(
        &self,
        enabled: bool,
    ) -> Result<BadgesStatusDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        let paths = self.paths.clone();
        let real_home = self.env.real_user_home.clone();
        let exec_opt = self.env.current_exec.clone();

        // Offload file-manager badge installation / optional 5-30s host KF6 CMake `.so` compile
        // off Tokio async worker threads so IPC and sync loops remain completely responsive.
        let dto = tokio::task::spawn_blocking(
            move || -> Result<BadgesStatusDto, (&'static str, String)> {
                if enabled {
                    let Some(exec_path) = exec_opt.as_deref() else {
                        return Err((
                            "no_exec_path",
                            "Cannot install file manager badges without executable path"
                                .to_string(),
                        ));
                    };
                    install_file_manager_badges(
                        Some(&store),
                        &paths,
                        &real_home,
                        exec_path,
                        &BadgesInstallOptions {
                            refresh_desktop_caches: true,
                            dolphin_plugin_so_override: None,
                            install_all_targets: false,
                        },
                    )
                    .map_err(|e| ("badges_install_failed", e.to_string()))
                    .map(|r| r.status)
                } else {
                    uninstall_file_manager_badges(Some(&store), &paths, &real_home, true)
                        .map_err(|e| ("badges_uninstall_failed", e.to_string()))
                        .map(|r| r.status)
                }
            },
        )
        .await
        .map_err(|e| ("badges_install_failed", e.to_string()))??;
        self.refresh_tray().await;
        Ok(dto)
    }

    pub(super) async fn set_path_pinned(
        &self,
        raw_path: &str,
        pinned: bool,
    ) -> Result<(PathBadgeEntry, String), (&'static str, String)> {
        if raw_path.trim().is_empty() {
            return Err(("invalid_path", "Target path cannot be empty".to_string()));
        }
        // Preserve valid trailing spaces in Linux filenames (`raw_path`, NOT `raw_path.trim()`).
        let target_path = Path::new(raw_path);
        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some((root, rel_path)) = match_path_to_sync_root(target_path, &roots) else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Path '{}' is not inside any configured OpenBoxSync folder",
                    target_path.display()
                ),
            ));
        };

        if root.sync_mode != SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Folder '{}' uses {:?} mode (all selected files are already kept offline). Switch the folder to Online-Only mode to pin/unpin individual items.",
                    root.name, root.sync_mode
                ),
            ));
        }

        // Fast path: delegate to active `OnlineOnly` FUSE mount if mounted.
        if let Some(mount_res) = self
            .mount_manager
            .set_rel_path_pinned(root.id, &rel_path, pinned)
            .await
        {
            return match mount_res {
                Ok((status, now_pinned, is_dir)) => {
                    let action_lbl = if pinned {
                        "Pinned offline"
                    } else {
                        "Set to Online-Only"
                    };
                    let entry = PathBadgeEntry {
                        path: raw_path.to_string(),
                        status,
                        pinned: now_pinned,
                        sync_mode: Some(root.sync_mode),
                        sync_root_id: Some(root.id),
                        is_dir,
                        detail: None,
                    };
                    self.notify_badge_epoch_for_paths(&[target_path.to_path_buf()]);
                    #[cfg(target_os = "linux")]
                    self.note_kept_offline_pin_changed();
                    Ok((entry, format!("{action_lbl}: {}", target_path.display())))
                }
                Err(errno) => Err((
                    "pin_failed",
                    format!(
                        "Failed updating pin state on '{}' (errno {errno})",
                        target_path.display()
                    ),
                )),
            };
        }

        // Headless / unmounted fallback via `BoxApiClient` + `HydrationCacheManager`.
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required to pin or unpin Online-Only items".to_string(),
        ))?;
        let hyd = self.current_hydration().await.ok_or((
            "auth_missing",
            "Hydration cache is not initialized yet".to_string(),
        ))?;

        let is_dir = self
            .set_online_only_pinned_headless(&root, &rel_path, pinned, &engine.client, &hyd)
            .await?;
        let entry = self
            .query_single_path_badge(raw_path, &roots, engine.as_ref(), hyd.as_ref())
            .await;
        let final_entry = PathBadgeEntry { is_dir, ..entry };
        self.notify_badge_epoch_for_paths(&[target_path.to_path_buf()]);
        #[cfg(target_os = "linux")]
        self.note_kept_offline_pin_changed();
        let action_lbl = if pinned {
            "Pinned offline"
        } else {
            "Set to Online-Only"
        };
        Ok((
            final_entry,
            format!("{action_lbl}: {}", target_path.display()),
        ))
    }

    pub(super) async fn set_online_only_pinned_headless(
        &self,
        root: &SyncRoot,
        rel_path: &str,
        pinned: bool,
        client: &BoxApiClient,
        hyd: &HydrationCacheManager,
    ) -> Result<bool, (&'static str, String)> {
        let norm_rel = rel_path.trim_matches('/');
        let ignore = self.load_cached_badge_ignore_filter(root);

        if norm_rel.is_empty() {
            if pinned {
                self.pin_remote_folder_recursive_headless(
                    root.id,
                    &root.box_folder_id,
                    "",
                    &ignore,
                    client,
                    hyd,
                )
                .await?;
            } else {
                hyd.unpin_subtree(root.id, "")
                    .await
                    .map_err(|e| ("pin_failed", e.to_string()))?;
            }
            return Ok(true);
        }

        let (entry, parent_box_id) =
            resolve_remote_entry_by_rel_path(client, &root.box_folder_id, norm_rel)
                .await
                .map_err(|e| ("pin_failed", e))?;

        if entry.item_type == "folder" {
            if pinned {
                self.pin_remote_folder_recursive_headless(
                    root.id, &entry.id, norm_rel, &ignore, client, hyd,
                )
                .await?;
            } else {
                hyd.unpin_subtree(root.id, norm_rel)
                    .await
                    .map_err(|e| ("pin_failed", e.to_string()))?;
            }
            Ok(true)
        } else {
            if pinned {
                let spec = RemoteFileSpec::from_box_entry(root.id, norm_rel, parent_box_id, &entry);
                hyd.pin_file_offline(&spec)
                    .await
                    .map_err(|e| ("pin_failed", e.to_string()))?;
            } else {
                hyd.unpin_item(root.id, &entry.id)
                    .await
                    .map_err(|e| ("pin_failed", e.to_string()))?;
            }
            Ok(false)
        }
    }

    pub(super) async fn pin_remote_folder_recursive_headless(
        &self,
        root_id: i64,
        folder_box_id: &str,
        folder_rel: &str,
        ignore: &IgnoreFilter,
        client: &BoxApiClient,
        hyd: &HydrationCacheManager,
    ) -> Result<(), (&'static str, String)> {
        let mut stack = vec![(folder_box_id.to_string(), folder_rel.to_string())];
        while let Some((cur_fid, cur_rel)) = stack.pop() {
            hyd.pin_folder_offline(root_id, &cur_fid, &cur_rel)
                .map_err(|e| ("pin_failed", e.to_string()))?;
            let items = client
                .list_all_folder_items(&cur_fid)
                .await
                .map_err(|e| ("box_api_error", e.to_string()))?;
            for item in items {
                let child_rel = if cur_rel.is_empty() {
                    item.name.clone()
                } else {
                    format!("{cur_rel}/{}", item.name)
                };
                if ignore.should_ignore_remote(&item.id, &item.item_type, &child_rel, &item.name) {
                    continue;
                }
                if item.item_type == "folder" {
                    stack.push((item.id, child_rel));
                } else if item.item_type == "file" {
                    let spec = RemoteFileSpec::from_box_entry(root_id, &child_rel, &cur_fid, &item);
                    hyd.pin_file_offline(&spec)
                        .await
                        .map_err(|e| ("pin_failed", e.to_string()))?;
                }
            }
        }
        Ok(())
    }

    pub(super) async fn query_path_badges(
        &self,
        paths: &[String],
    ) -> Result<Vec<PathBadgeEntry>, (&'static str, String)> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        if paths.len() > MAX_BADGE_QUERY_PATHS {
            return Err((
                "batch_too_large",
                format!(
                    "QueryPathBadges supports at most {MAX_BADGE_QUERY_PATHS} paths per request"
                ),
            ));
        }

        let permit = tokio::time::timeout(
            BADGE_QUERY_ACQUIRE_TIMEOUT,
            Arc::clone(&self.badge_query_sem).acquire_owned(),
        )
        .await
        .map_err(|_| {
            (
                "daemon_busy",
                "Badge query queue is busy; retry shortly".to_string(),
            )
        })?
        .map_err(|_| ("daemon_busy", "Badge query semaphore closed".to_string()))?;

        let engine = self.current_engine().await;
        let hyd = self.current_hydration().await;
        let mounted_online_root_ids: std::collections::HashSet<i64> = self
            .mount_manager
            .mounted_root_ids()
            .await
            .into_iter()
            .collect();

        enum BatchSlot {
            Resolved(PathBadgeEntry),
            PendingUnmatched,
            PendingOnlineOnly { root: SyncRoot, rel_path: String },
            PendingDisk,
        }

        // Execute ALL blocking SQLite + watcher-lock + disk badge probes inside ONE single
        // `spawn_blocking` pass (zero blocking calls on Tokio async workers, one SQLite batch
        // query per disk root, and cached mount/parent-canonicalization across the batch).
        let store_for_blocking = Arc::clone(&self.store);
        let db_path_for_blocking = self.paths.db_path();
        let watcher_for_blocking = Arc::clone(&self.watcher);
        let ops_for_blocking = Arc::clone(&self.ops);
        let paths_owned: Vec<String> = paths.to_vec();

        struct CancelBlockingOnDrop {
            flag: Arc<std::sync::atomic::AtomicBool>,
            armed: bool,
        }
        impl Drop for CancelBlockingOnDrop {
            fn drop(&mut self) {
                if self.armed {
                    self.flag.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        let blocking_cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut cancel_guard = CancelBlockingOnDrop {
            flag: Arc::clone(&blocking_cancelled),
            armed: true,
        };
        let blocking_cancel_check = Arc::clone(&blocking_cancelled);

        struct BadgeBlockingOutput {
            _permit: tokio::sync::OwnedSemaphorePermit,
            roots: Vec<SyncRoot>,
            slots: Vec<BatchSlot>,
            online_ignore_cache: HashMap<i64, Arc<IgnoreFilter>>,
            outside_results: Vec<(usize, PathBadgeEntry)>,
            symlink_online_tasks: Vec<(usize, SyncRoot, String)>,
            disk_results: Vec<(usize, DiskSlotResult)>,
        }

        let BadgeBlockingOutput {
            _permit,
            roots,
            mut slots,
            online_ignore_cache,
            outside_results,
            symlink_online_tasks,
            disk_results,
        } = tokio::task::spawn_blocking(
            move || -> Result<BadgeBlockingOutput, (&'static str, String)> {
                let _held_permit = permit;
                let roots_for_blocking = store_for_blocking
                    .list_sync_roots()
                    .map_err(|e| ("db_error", e.to_string()))?;

                let (watched_root_ids, mut watcher_dirty_by_root) = {
                    let guard = watcher_for_blocking
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let ids: std::collections::HashSet<i64> =
                        guard.watched_root_ids().into_iter().collect();
                    (ids, guard.pending_dirty_snapshot())
                };
                for (rid, summary) in ops_for_blocking.active_or_queued_dirty_by_root() {
                    watcher_dirty_by_root
                        .entry(rid)
                        .or_default()
                        .merge_from(&summary);
                }

                let prepared_roots = build_prepared_badge_roots(&roots_for_blocking);
                let mut slots: Vec<BatchSlot> = Vec::with_capacity(paths_owned.len());
                let mut online_ids_for_ignore: std::collections::HashSet<i64> =
                    std::collections::HashSet::new();
                let mut disk_ids_for_blocking: std::collections::HashSet<i64> =
                    std::collections::HashSet::new();
                let mut unmatched_tasks: Vec<(usize, PathBuf)> = Vec::new();
                let mut disk_tasks: Vec<(usize, SyncRoot, String)> = Vec::new();

                for (idx, raw) in paths_owned.iter().enumerate() {
                    // Preserve valid trailing spaces in Linux filenames (`raw`, NOT `raw.trim()`).
                    let target_path = Path::new(raw);
                    let Some((root, rel_path)) =
                        match_path_to_prepared_roots_lexical(target_path, &prepared_roots)
                    else {
                        unmatched_tasks.push((idx, target_path.to_path_buf()));
                        slots.push(BatchSlot::PendingUnmatched);
                        continue;
                    };

                    if !rel_path.is_empty()
                        && matches!(
                            rel_path.as_str(),
                            ROOT_MARKER_FILENAME | LEGACY_ROOT_MARKER_FILENAME | ".noindex"
                        )
                    {
                        slots.push(BatchSlot::Resolved(PathBadgeEntry {
                            path: raw.clone(),
                            status: PathBadgeStatus::Ignored,
                            pinned: false,
                            sync_mode: Some(root.sync_mode),
                            sync_root_id: Some(root.id),
                            is_dir: false,
                            detail: None,
                        }));
                        continue;
                    }

                    if root.sync_mode == SyncMode::OnlineOnly {
                        if !mounted_online_root_ids.contains(&root.id)
                            && !rel_path.trim_matches('/').is_empty()
                        {
                            online_ids_for_ignore.insert(root.id);
                        }
                        slots.push(BatchSlot::PendingOnlineOnly { root, rel_path });
                    } else {
                        disk_ids_for_blocking.insert(root.id);
                        let norm_rel = rel_path.trim_matches('/').to_string();
                        disk_tasks.push((idx, root, norm_rel));
                        slots.push(BatchSlot::PendingDisk);
                    }
                }

                let mut outside_out: Vec<(usize, PathBadgeEntry)> = Vec::new();
                let mut symlink_online_out: Vec<(usize, SyncRoot, String)> = Vec::new();

                if !unmatched_tasks.is_empty() {
                    if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                        return Ok(BadgeBlockingOutput {
                            _permit: _held_permit,
                            roots: roots_for_blocking,
                            slots,
                            online_ignore_cache: HashMap::new(),
                            outside_results: outside_out,
                            symlink_online_tasks: symlink_online_out,
                            disk_results: Vec::new(),
                        });
                    }
                    let fuse_mounts = openboxsync_core::startup::active_openboxsync_fuse_mounts();
                    let resolved_roots: Vec<(SyncRoot, PathBuf, usize)> = prepared_roots
                        .iter()
                        .map(|pr| {
                            let eff = effective_sync_root_path(&pr.root);
                            let res =
                                openboxsync_core::startup::resolve_existing_prefix_with_fuse_mounts(
                                    eff,
                                    &fuse_mounts,
                                );
                            (pr.root.clone(), res, pr.eff_depth)
                        })
                        .collect();
                    let mut parent_canon_cache: HashMap<PathBuf, PathBuf> = HashMap::new();

                    for (idx, path_buf) in unmatched_tasks {
                        if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                            return Ok(BadgeBlockingOutput {
                                _permit: _held_permit,
                                roots: roots_for_blocking,
                                slots,
                                online_ignore_cache: HashMap::new(),
                                outside_results: outside_out,
                                symlink_online_tasks: symlink_online_out,
                                disk_results: Vec::new(),
                            });
                        }
                        let (res_target, target_is_dir) = resolve_target_with_parent_cache(
                            &path_buf,
                            &fuse_mounts,
                            &mut parent_canon_cache,
                        );
                        if let Some((root, rel_path)) =
                            match_resolved_path_to_roots(&res_target, &resolved_roots)
                        {
                            if !rel_path.is_empty()
                                && matches!(
                                    rel_path.as_str(),
                                    ROOT_MARKER_FILENAME | LEGACY_ROOT_MARKER_FILENAME | ".noindex"
                                )
                            {
                                outside_out.push((
                                    idx,
                                    PathBadgeEntry {
                                        path: paths_owned[idx].clone(),
                                        status: PathBadgeStatus::Ignored,
                                        pinned: false,
                                        sync_mode: Some(root.sync_mode),
                                        sync_root_id: Some(root.id),
                                        is_dir: false,
                                        detail: None,
                                    },
                                ));
                            } else if root.sync_mode == SyncMode::OnlineOnly {
                                if !mounted_online_root_ids.contains(&root.id)
                                    && !rel_path.trim_matches('/').is_empty()
                                {
                                    online_ids_for_ignore.insert(root.id);
                                }
                                symlink_online_out.push((idx, root, rel_path));
                            } else {
                                disk_ids_for_blocking.insert(root.id);
                                disk_tasks.push((
                                    idx,
                                    root,
                                    rel_path.trim_matches('/').to_string(),
                                ));
                            }
                        } else {
                            outside_out.push((
                                idx,
                                PathBadgeEntry {
                                    path: paths_owned[idx].clone(),
                                    status: PathBadgeStatus::Untracked,
                                    pinned: false,
                                    sync_mode: None,
                                    sync_root_id: None,
                                    is_dir: target_is_dir,
                                    detail: None,
                                },
                            ));
                        }
                    }
                }

                let global_ignore_cfg =
                    if !online_ids_for_ignore.is_empty() || !disk_ids_for_blocking.is_empty() {
                        store_for_blocking
                            .load_global_ignore_config()
                            .unwrap_or_default()
                    } else {
                        GlobalIgnoreConfig::default()
                    };

                let mut online_ignores: HashMap<i64, Arc<IgnoreFilter>> =
                    HashMap::with_capacity(online_ids_for_ignore.len());
                for r in &roots_for_blocking {
                    if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                        return Ok(BadgeBlockingOutput {
                            _permit: _held_permit,
                            roots: roots_for_blocking,
                            slots,
                            online_ignore_cache: online_ignores,
                            outside_results: outside_out,
                            symlink_online_tasks: symlink_online_out,
                            disk_results: Vec::new(),
                        });
                    }
                    if online_ids_for_ignore.contains(&r.id) {
                        let exclusions = store_for_blocking
                            .list_exclusion_rules(r.id)
                            .unwrap_or_default();
                        online_ignores.insert(
                            r.id,
                            resolve_cached_badge_ignore_filter(
                                &db_path_for_blocking,
                                r.id,
                                None,
                                &global_ignore_cfg,
                                &exclusions,
                            ),
                        );
                    }
                }

                if disk_tasks.is_empty() {
                    return Ok(BadgeBlockingOutput {
                        _permit: _held_permit,
                        roots: roots_for_blocking,
                        slots,
                        online_ignore_cache: online_ignores,
                        outside_results: outside_out,
                        symlink_online_tasks: symlink_online_out,
                        disk_results: Vec::new(),
                    });
                }

                let now = Utc::now();
                const SMALL_SUBTREE_BADGE_LIMIT: usize = 256;

                let mut disk_ignores: HashMap<i64, Arc<IgnoreFilter>> =
                    HashMap::with_capacity(disk_ids_for_blocking.len());
                let mut nested_online_by_disk: HashMap<i64, Vec<(i64, String)>> =
                    HashMap::with_capacity(disk_ids_for_blocking.len());
                let mut root_batches: HashMap<
                    i64,
                    openboxsync_core::db::DiskRootBadgeBatchSnapshot,
                > = HashMap::with_capacity(disk_ids_for_blocking.len());

                for r in &roots_for_blocking {
                    if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                        return Ok(BadgeBlockingOutput {
                            _permit: _held_permit,
                            roots: roots_for_blocking,
                            slots,
                            online_ignore_cache: online_ignores,
                            outside_results: outside_out,
                            symlink_online_tasks: symlink_online_out,
                            disk_results: Vec::new(),
                        });
                    }
                    if !disk_ids_for_blocking.contains(&r.id) {
                        continue;
                    }
                    let root_dir = effective_sync_root_path(r);
                    let lex_root_dir = openboxsync_core::startup::normalize_lexical_path(root_dir);
                    let exclusions = store_for_blocking
                        .list_exclusion_rules(r.id)
                        .unwrap_or_default();
                    disk_ignores.insert(
                        r.id,
                        resolve_cached_badge_ignore_filter(
                            &db_path_for_blocking,
                            r.id,
                            Some(root_dir),
                            &global_ignore_cfg,
                            &exclusions,
                        ),
                    );

                    let nested_children: Vec<(i64, String)> = prepared_roots
                        .iter()
                        .filter_map(|pr| {
                            if pr.root.id == r.id || pr.root.sync_mode != SyncMode::OnlineOnly {
                                return None;
                            }
                            if pr.lex_eff == lex_root_dir {
                                return None;
                            }
                            let stripped = pr.lex_eff.strip_prefix(&lex_root_dir).ok()?;
                            let rel = stripped_components_to_rel_path(stripped);
                            if rel.is_empty() {
                                None
                            } else {
                                Some((pr.root.id, rel))
                            }
                        })
                        .collect();

                    let is_watched = watched_root_ids.contains(&r.id);
                    let mut exact_rels: Vec<String> = Vec::new();
                    let mut has_file_pfxs: Vec<String> = Vec::new();
                    let mut small_subtree_pfxs: Vec<String> = Vec::new();

                    for (_, task_root, norm_rel) in &disk_tasks {
                        if task_root.id != r.id {
                            continue;
                        }
                        if !norm_rel.is_empty() {
                            exact_rels.push(norm_rel.clone());
                        }
                        let encloses_online = nested_children.iter().any(|(_, child_rel)| {
                            norm_rel.is_empty()
                                || (child_rel != norm_rel
                                    && rel_matches_or_under_badge_prefix(child_rel, norm_rel))
                        });
                        if encloses_online {
                            has_file_pfxs.push(norm_rel.clone());
                        }
                        if !is_watched {
                            small_subtree_pfxs.push(norm_rel.clone());
                        }
                    }

                    nested_online_by_disk.insert(r.id, nested_children);

                    if let Ok(snap) = store_for_blocking.load_disk_root_badge_batch(
                        r.id,
                        &exact_rels,
                        &has_file_pfxs,
                        &small_subtree_pfxs,
                        SMALL_SUBTREE_BADGE_LIMIT,
                        now,
                    ) {
                        root_batches.insert(r.id, snap);
                    }
                }

                let empty_nested: Vec<(i64, String)> = Vec::new();
                let mut disk_out: Vec<(usize, DiskSlotResult)> =
                    Vec::with_capacity(disk_tasks.len());
                for (idx, root_owned, norm_rel_owned) in disk_tasks {
                    if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                        return Ok(BadgeBlockingOutput {
                            _permit: _held_permit,
                            roots: roots_for_blocking,
                            slots,
                            online_ignore_cache: online_ignores,
                            outside_results: outside_out,
                            symlink_online_tasks: symlink_online_out,
                            disk_results: Vec::new(),
                        });
                    }
                    let raw_owned = paths_owned[idx].clone();
                    let Some(ignore_ref) = disk_ignores.get(&root_owned.id) else {
                        disk_out.push((
                            idx,
                            DiskSlotResult::Final(PathBadgeEntry {
                                path: raw_owned,
                                status: PathBadgeStatus::Offline,
                                pinned: true,
                                sync_mode: Some(root_owned.sync_mode),
                                sync_root_id: Some(root_owned.id),
                                is_dir: true,
                                detail: None,
                            }),
                        ));
                        continue;
                    };
                    let empty_snap = openboxsync_core::db::DiskRootBadgeBatchSnapshot::default();
                    let snap = root_batches.get(&root_owned.id).unwrap_or(&empty_snap);
                    let nested_children = nested_online_by_disk
                        .get(&root_owned.id)
                        .unwrap_or(&empty_nested);
                    let is_watched = watched_root_ids.contains(&root_owned.id);
                    let watcher_summary = watcher_dirty_by_root.get(&root_owned.id);

                    let res = evaluate_disk_badge_slot_sync(
                        raw_owned,
                        &root_owned,
                        &norm_rel_owned,
                        ignore_ref,
                        nested_children,
                        is_watched,
                        watcher_summary,
                        snap,
                        &blocking_cancel_check,
                    );
                    disk_out.push((idx, res));
                }

                Ok(BadgeBlockingOutput {
                    _permit: _held_permit,
                    roots: roots_for_blocking,
                    slots,
                    online_ignore_cache: online_ignores,
                    outside_results: outside_out,
                    symlink_online_tasks: symlink_online_out,
                    disk_results: disk_out,
                })
            },
        )
        .await
        .map_err(|e| ("badge_worker_failed", e.to_string()))??;
        cancel_guard.armed = false;

        for (idx, root, rel_path) in symlink_online_tasks {
            slots[idx] = BatchSlot::PendingOnlineOnly { root, rel_path };
        }

        let mut final_entries: Vec<Option<PathBadgeEntry>> = vec![None; paths.len()];
        for (idx, entry) in outside_results {
            final_entries[idx] = Some(entry);
        }

        let mut nested_online_cache: HashMap<i64, (PathBadgeStatus, Option<String>)> =
            HashMap::new();
        for (idx, disk_res) in disk_results {
            let entry = match disk_res {
                DiskSlotResult::Final(e) => e,
                DiskSlotResult::ContinueAfterNested {
                    raw_path,
                    root,
                    has_local_error,
                    first_rej_message,
                    has_untracked_direct_child,
                    has_local_offline_files,
                    nested_online_ids,
                } => {
                    self.finish_disk_badge_with_nested_online(
                        &raw_path,
                        &root,
                        has_local_error,
                        first_rej_message,
                        has_untracked_direct_child,
                        has_local_offline_files,
                        nested_online_ids,
                        &roots,
                        engine.as_deref(),
                        hyd.as_deref(),
                        &mut nested_online_cache,
                    )
                    .await
                }
            };
            final_entries[idx] = Some(entry);
        }

        #[cfg(target_os = "linux")]
        {
            // Group `OnlineOnly` slots by `root.id` so each mounted FUSE root computes
            // `resident_map` and `DirRollupIndex` once per batch instead of once per path.
            let mut online_by_root: HashMap<i64, Vec<(usize, SyncRoot, String)>> = HashMap::new();
            let mut fallback_online: Vec<(usize, SyncRoot, String)> = Vec::new();
            for (idx, slot) in slots.into_iter().enumerate() {
                match slot {
                    BatchSlot::Resolved(e) => final_entries[idx] = Some(e),
                    BatchSlot::PendingOnlineOnly { root, rel_path } => {
                        online_by_root
                            .entry(root.id)
                            .or_default()
                            .push((idx, root, rel_path));
                    }
                    BatchSlot::PendingUnmatched | BatchSlot::PendingDisk => {}
                }
            }

            for (root_id, items) in online_by_root {
                let rel_refs: Vec<&str> = items.iter().map(|(_, _, rel)| rel.as_str()).collect();
                if let Some(batch_res) = self
                    .mount_manager
                    .query_rel_path_badges(root_id, &rel_refs)
                    .await
                {
                    for ((idx, root, _), mount_res) in items.into_iter().zip(batch_res) {
                        let raw = &paths[idx];
                        let entry = match mount_res {
                            Ok((status, pinned, is_dir, detail)) => PathBadgeEntry {
                                path: raw.clone(),
                                status,
                                pinned,
                                sync_mode: Some(root.sync_mode),
                                sync_root_id: Some(root.id),
                                is_dir,
                                detail,
                            },
                            Err(_) => PathBadgeEntry {
                                path: raw.clone(),
                                status: PathBadgeStatus::Untracked,
                                pinned: false,
                                sync_mode: Some(root.sync_mode),
                                sync_root_id: Some(root.id),
                                is_dir: false,
                                detail: None,
                            },
                        };
                        final_entries[idx] = Some(entry);
                    }
                } else {
                    fallback_online.extend(items);
                }
            }

            for (idx, root, rel_path) in fallback_online {
                let raw = &paths[idx];
                let entry = self
                    .resolve_unmounted_online_only_badge(
                        raw,
                        &root,
                        &rel_path,
                        &online_ignore_cache,
                        engine.as_deref(),
                        hyd.as_deref(),
                    )
                    .await;
                final_entries[idx] = Some(entry);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            for (idx, slot) in slots.into_iter().enumerate() {
                match slot {
                    BatchSlot::Resolved(e) => final_entries[idx] = Some(e),
                    BatchSlot::PendingOnlineOnly { root, rel_path } => {
                        let raw = &paths[idx];
                        let entry = if let Some(mount_res) = self
                            .mount_manager
                            .query_rel_path_badge(root.id, &rel_path)
                            .await
                        {
                            match mount_res {
                                Ok((status, pinned, is_dir, detail)) => PathBadgeEntry {
                                    path: raw.clone(),
                                    status,
                                    pinned,
                                    sync_mode: Some(root.sync_mode),
                                    sync_root_id: Some(root.id),
                                    is_dir,
                                    detail,
                                },
                                Err(_) => PathBadgeEntry {
                                    path: raw.clone(),
                                    status: PathBadgeStatus::Untracked,
                                    pinned: false,
                                    sync_mode: Some(root.sync_mode),
                                    sync_root_id: Some(root.id),
                                    is_dir: false,
                                    detail: None,
                                },
                            }
                        } else {
                            self.resolve_unmounted_online_only_badge(
                                raw,
                                &root,
                                &rel_path,
                                &online_ignore_cache,
                                engine.as_deref(),
                                hyd.as_deref(),
                            )
                            .await
                        };
                        final_entries[idx] = Some(entry);
                    }
                    BatchSlot::PendingUnmatched | BatchSlot::PendingDisk => {}
                }
            }
        }

        let out = final_entries
            .into_iter()
            .enumerate()
            .map(|(idx, opt)| {
                opt.unwrap_or_else(|| PathBadgeEntry {
                    path: paths[idx].clone(),
                    status: PathBadgeStatus::Untracked,
                    pinned: false,
                    sync_mode: None,
                    sync_root_id: None,
                    is_dir: false,
                    detail: None,
                })
            })
            .collect();
        drop(_permit);
        Ok(out)
    }

    async fn resolve_unmounted_online_only_badge(
        &self,
        raw: &str,
        root: &SyncRoot,
        rel_path: &str,
        online_ignore_cache: &HashMap<i64, Arc<IgnoreFilter>>,
        engine: Option<&SyncEngine>,
        hyd: Option<&HydrationCacheManager>,
    ) -> PathBadgeEntry {
        let empty_ignore;
        let loaded_ignore;
        let ignore: &IgnoreFilter = if rel_path.trim_matches('/').is_empty() {
            empty_ignore = IgnoreFilter::empty();
            &empty_ignore
        } else if let Some(cached) = online_ignore_cache.get(&root.id) {
            cached.as_ref()
        } else {
            loaded_ignore = self.load_cached_badge_ignore_filter(root);
            loaded_ignore.as_ref()
        };
        if root.enabled && !self.mount_manager.is_initial_mounts_ready() && probe_fuse_available() {
            self.query_online_only_badge_fast_mounting(raw, root, rel_path, ignore)
        } else {
            self.query_online_only_badge_headless(raw, root, rel_path, ignore, engine, hyd)
                .await
        }
    }

    pub(super) async fn query_single_path_badge(
        &self,
        raw_path: &str,
        roots: &[SyncRoot],
        engine: &SyncEngine,
        hyd: &HydrationCacheManager,
    ) -> PathBadgeEntry {
        let target_path = Path::new(raw_path);
        if let Some((root, rel_path)) = match_path_to_sync_root(target_path, roots) {
            if root.sync_mode == SyncMode::OnlineOnly {
                if let Some(mount_res) = self
                    .mount_manager
                    .query_rel_path_badge(root.id, &rel_path)
                    .await
                {
                    return match mount_res {
                        Ok((status, pinned, is_dir, detail)) => PathBadgeEntry {
                            path: raw_path.to_string(),
                            status,
                            pinned,
                            sync_mode: Some(root.sync_mode),
                            sync_root_id: Some(root.id),
                            is_dir,
                            detail,
                        },
                        Err(_) => PathBadgeEntry {
                            path: raw_path.to_string(),
                            status: PathBadgeStatus::Untracked,
                            pinned: false,
                            sync_mode: Some(root.sync_mode),
                            sync_root_id: Some(root.id),
                            is_dir: false,
                            detail: None,
                        },
                    };
                }
                let empty_ignore;
                let cached_ignore;
                let ignore: &IgnoreFilter = if rel_path.trim_matches('/').is_empty() {
                    empty_ignore = IgnoreFilter::empty();
                    &empty_ignore
                } else {
                    cached_ignore = self.load_cached_badge_ignore_filter(&root);
                    cached_ignore.as_ref()
                };
                return self
                    .query_online_only_badge_headless(
                        raw_path,
                        &root,
                        &rel_path,
                        ignore,
                        Some(engine),
                        Some(hyd),
                    )
                    .await;
            }
        }
        self.query_path_badges(&[raw_path.to_string()])
            .await
            .ok()
            .and_then(|mut v| v.pop())
            .unwrap_or(PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Untracked,
                pinned: false,
                sync_mode: None,
                sync_root_id: None,
                is_dir: false,
                detail: None,
            })
    }

    pub(super) fn query_online_only_badge_fast_mounting(
        &self,
        raw_path: &str,
        root: &SyncRoot,
        rel_path: &str,
        ignore: &IgnoreFilter,
    ) -> PathBadgeEntry {
        let norm_rel = rel_path.trim_matches('/');
        if norm_rel.is_empty() {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::OnlineOnly,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }
        if ignore.should_ignore_local(norm_rel, false) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Ignored,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        }
        if let Ok(Some(dirty)) = self.store.get_dirty_staging_by_rel_path(root.id, norm_rel) {
            let pinned = self
                .store
                .is_item_pinned(root.id, dirty.box_file_id.as_deref(), norm_rel)
                .unwrap_or(false);
            let (status, detail) = match dirty.dirty_state {
                DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                    (PathBadgeStatus::Syncing, None)
                }
                DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                    (PathBadgeStatus::Error, dirty.last_error)
                }
            };
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail,
            };
        }
        if let Ok(Some(pin)) = self.store.get_pinned_item_by_rel_path(root.id, norm_rel) {
            let status = if pin.hydrated || pin.expected_size == Some(0) {
                PathBadgeStatus::Offline
            } else {
                PathBadgeStatus::OnlineOnly
            };
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: pin.item_type == ItemType::Folder,
                detail: None,
            };
        }
        PathBadgeEntry {
            path: raw_path.to_string(),
            status: PathBadgeStatus::OnlineOnly,
            pinned: false,
            sync_mode: Some(root.sync_mode),
            sync_root_id: Some(root.id),
            is_dir: false,
            detail: None,
        }
    }

    pub(super) async fn query_online_only_badge_headless(
        &self,
        raw_path: &str,
        root: &SyncRoot,
        rel_path: &str,
        ignore: &IgnoreFilter,
        engine: Option<&SyncEngine>,
        hyd: Option<&HydrationCacheManager>,
    ) -> PathBadgeEntry {
        let norm_rel = rel_path.trim_matches('/');

        if !norm_rel.is_empty() && ignore.should_ignore_local(norm_rel, false) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Ignored,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        }

        // Check if `norm_rel` is an uncommitted dirty file first.
        if !norm_rel.is_empty() {
            if let Ok(Some(dirty)) = self.store.get_dirty_staging_by_rel_path(root.id, norm_rel) {
                let pinned = self
                    .store
                    .is_item_pinned(root.id, dirty.box_file_id.as_deref(), norm_rel)
                    .unwrap_or(false);
                let (status, detail) = match dirty.dirty_state {
                    DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                        (PathBadgeStatus::Syncing, None)
                    }
                    DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                        (PathBadgeStatus::Error, dirty.last_error)
                    }
                };
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status,
                    pinned,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail,
                };
            }
        }

        let resolved_remote = if norm_rel.is_empty() {
            Some((root.box_folder_id.clone(), ItemType::Folder, 0u64))
        } else if let Some(eng) = engine {
            resolve_remote_entry_by_rel_path(&eng.client, &root.box_folder_id, norm_rel)
                .await
                .ok()
                .map(|(e, _)| {
                    let itype = if e.item_type == "folder" {
                        ItemType::Folder
                    } else {
                        ItemType::File
                    };
                    (e.id, itype, e.size.unwrap_or(0))
                })
        } else {
            self.store
                .get_pinned_item_by_rel_path(root.id, norm_rel)
                .ok()
                .flatten()
                .map(|p| {
                    (
                        p.box_id,
                        p.item_type,
                        p.expected_size.unwrap_or(0).max(0) as u64,
                    )
                })
        };

        let Some((box_id, item_type, remote_size)) = resolved_remote else {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Untracked,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        };

        let pinned = self
            .store
            .is_item_pinned(root.id, Some(&box_id), norm_rel)
            .unwrap_or(false);

        if item_type == ItemType::File {
            if hyd.is_some_and(|h| h.writer_count_for_path(root.id, norm_rel) > 0)
                || self
                    .store
                    .has_active_transfer_sessions_by_prefix(root.id, norm_rel, Utc::now())
                    .unwrap_or(false)
            {
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status: PathBadgeStatus::Syncing,
                    pinned,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail: None,
                };
            }
            if let Ok(Some(rej)) = self.store.get_rejected_upload(root.id, norm_rel) {
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status: PathBadgeStatus::Error,
                    pinned,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail: Some(rej.message),
                };
            }
            let resident = hyd
                .and_then(|h| h.item_resident_bytes(root.id, Some(&box_id), norm_rel).ok())
                .unwrap_or(0);
            let pin_hydrated = self
                .store
                .get_pinned_item_by_box_id(root.id, &box_id)
                .ok()
                .flatten()
                .is_some_and(|p| p.hydrated);
            let status = if (pinned && (pin_hydrated || remote_size == 0))
                || (remote_size > 0 && resident >= remote_size)
            {
                PathBadgeStatus::Offline
            } else if resident > 0 && resident < remote_size {
                PathBadgeStatus::PartialOffline
            } else {
                PathBadgeStatus::OnlineOnly
            };
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        }

        // Folder recursive roll-up (headless):
        if hyd.is_some_and(|h| h.has_open_writers_under_prefix(root.id, norm_rel))
            || self
                .store
                .has_active_transfer_sessions_by_prefix(root.id, norm_rel, Utc::now())
                .unwrap_or(false)
        {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Syncing,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        let dirty_rows = self
            .store
            .list_dirty_staging_by_prefix(root.id, norm_rel)
            .unwrap_or_default();
        if dirty_rows.iter().any(|d| {
            matches!(
                d.dirty_state,
                DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
            )
        }) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Syncing,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }
        if let Some(err_dirty) = dirty_rows.iter().find(|d| {
            matches!(
                d.dirty_state,
                DirtyStagingState::Rejected | DirtyStagingState::Conflict
            )
        }) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: err_dirty.last_error.clone(),
            };
        }
        if let Some(first_rej) = self
            .store
            .list_rejected_uploads_by_prefix(root.id, norm_rel)
            .unwrap_or_default()
            .into_iter()
            .next()
        {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: Some(first_rej.message),
            };
        }

        let pinned_rows = self
            .store
            .list_pinned_items_by_prefix(root.id, norm_rel)
            .unwrap_or_default();
        if pinned {
            let any_unhydrated = pinned_rows
                .iter()
                .any(|p| p.item_type == ItemType::File && !p.hydrated);
            let status = if any_unhydrated {
                PathBadgeStatus::PartialOffline
            } else {
                PathBadgeStatus::Offline
            };
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        let resident_map = hyd
            .map(|h| h.resident_clean_bytes_by_file_id())
            .unwrap_or_default();
        if pinned_rows.is_empty() && resident_map.is_empty() {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::OnlineOnly,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        let status = if let Some(eng) = engine {
            eval_remote_folder_rollup_headless(
                &eng.client,
                &box_id,
                norm_rel,
                ignore,
                &pinned_rows,
                &resident_map,
            )
            .await
        } else if !pinned_rows.is_empty() {
            PathBadgeStatus::PartialOffline
        } else {
            PathBadgeStatus::OnlineOnly
        };

        PathBadgeEntry {
            path: raw_path.to_string(),
            status,
            pinned: false,
            sync_mode: Some(root.sync_mode),
            sync_root_id: Some(root.id),
            is_dir: true,
            detail: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn finish_disk_badge_with_nested_online(
        &self,
        raw_path: &str,
        root: &SyncRoot,
        has_local_error: bool,
        first_rej_message: Option<String>,
        has_untracked_direct_child: bool,
        has_local_offline_files: bool,
        nested_online_ids: Vec<i64>,
        all_roots: &[SyncRoot],
        engine: Option<&SyncEngine>,
        hyd: Option<&HydrationCacheManager>,
        nested_online_cache: &mut HashMap<i64, (PathBadgeStatus, Option<String>)>,
    ) -> PathBadgeEntry {
        let mut nested_statuses: Vec<(PathBadgeStatus, Option<String>)> =
            Vec::with_capacity(nested_online_ids.len());
        for child_id in nested_online_ids {
            let (child_status, child_detail) =
                if let Some(cached) = nested_online_cache.get(&child_id) {
                    cached.clone()
                } else {
                    let res = if let Some(Ok((st, _, _, det))) =
                        self.mount_manager.query_rel_path_badge(child_id, "").await
                    {
                        (st, det)
                    } else if let Some(child) = all_roots.iter().find(|r| r.id == child_id) {
                        let child_ignore = self.load_cached_badge_ignore_filter(child);
                        let child_path_str = effective_sync_root_path(child).to_string_lossy();
                        let headless = self
                            .query_online_only_badge_headless(
                                &child_path_str,
                                child,
                                "",
                                &child_ignore,
                                engine,
                                hyd,
                            )
                            .await;
                        (headless.status, headless.detail)
                    } else {
                        (PathBadgeStatus::OnlineOnly, None)
                    };
                    nested_online_cache.insert(child_id, res.clone());
                    res
                };
            if child_status == PathBadgeStatus::Syncing {
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status: PathBadgeStatus::Syncing,
                    pinned: false,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: true,
                    detail: None,
                };
            }
            nested_statuses.push((child_status, child_detail));
        }

        if has_local_error {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        if let Some(rej_msg) = first_rej_message {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: Some(rej_msg),
            };
        }

        if let Some((_, err_det)) = nested_statuses
            .iter()
            .find(|(st, _)| *st == PathBadgeStatus::Error)
        {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: err_det.clone(),
            };
        }

        if has_untracked_direct_child {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Syncing,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        if !nested_statuses.is_empty() {
            let mut statuses = Vec::with_capacity(nested_statuses.len() + 1);
            if has_local_offline_files {
                statuses.push(PathBadgeStatus::Offline);
            }
            for (st, _) in nested_statuses {
                statuses.push(st);
            }
            let combined = PathBadgeStatus::combine_children(statuses, false);
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: combined,
                pinned: combined == PathBadgeStatus::Offline,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        PathBadgeEntry {
            path: raw_path.to_string(),
            status: PathBadgeStatus::Offline,
            pinned: true,
            sync_mode: Some(root.sync_mode),
            sync_root_id: Some(root.id),
            is_dir: true,
            detail: None,
        }
    }
}

pub(super) enum DiskSlotResult {
    Final(PathBadgeEntry),
    ContinueAfterNested {
        raw_path: String,
        root: Box<SyncRoot>,
        has_local_error: bool,
        first_rej_message: Option<String>,
        has_untracked_direct_child: bool,
        has_local_offline_files: bool,
        nested_online_ids: Vec<i64>,
    },
}

pub(super) fn rel_matches_or_under_badge_prefix(candidate: &str, prefix: &str) -> bool {
    let p = prefix.trim_matches('/');
    if p.is_empty() {
        return true;
    }
    let c = candidate.trim_matches('/');
    c == p || c.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_disk_badge_slot_sync(
    raw_owned: String,
    root_owned: &SyncRoot,
    norm_rel: &str,
    ignore_owned: &IgnoreFilter,
    nested_online_children: &[(i64, String)],
    is_watched_by_inotify: bool,
    watcher_summary: Option<&crate::watcher::PendingWatchSummary>,
    snap: &openboxsync_core::db::DiskRootBadgeBatchSnapshot,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> DiskSlotResult {
    let watcher_dirty = watcher_summary.is_some_and(|w| w.overlaps_rel_path(norm_rel));
    let root_dir = effective_sync_root_path(root_owned);
    let full_path = if norm_rel.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(norm_rel)
    };

    let tracked_exact = if norm_rel.is_empty() {
        None
    } else {
        snap.exact_tracked.get(norm_rel)
    };

    // Fast path for actively `inotify`-watched `ActiveTwoWay` roots: if `tracked_exact` is present
    // in SQLite and `ActiveFolderWatcher` has zero pending debounced changes under `norm_rel`,
    // skip synchronous FUSE/NTFS/VeraCrypt `symlink_metadata` syscalls completely.
    let (disk_meta, is_dir) = if norm_rel.is_empty() {
        (None, true)
    } else if is_watched_by_inotify && !watcher_dirty {
        if let Some(t) = tracked_exact {
            (None, t.item_type == ItemType::Folder)
        } else {
            let m = std::fs::symlink_metadata(&full_path).ok();
            let d = m.as_ref().is_some_and(|meta| meta.is_dir());
            (m, d)
        }
    } else {
        let m = std::fs::symlink_metadata(&full_path).ok();
        let d = m
            .as_ref()
            .map(|meta| meta.is_dir())
            .unwrap_or_else(|| tracked_exact.is_some_and(|t| t.item_type == ItemType::Folder));
        (m, d)
    };

    if !norm_rel.is_empty() && ignore_owned.should_ignore_local(norm_rel, is_dir) {
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Ignored,
            pinned: false,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir,
            detail: None,
        });
    }

    if !is_dir {
        if tracked_exact.is_none() && disk_meta.is_none() {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Untracked,
                pinned: false,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: false,
                detail: None,
            });
        }
        if snap
            .active_transfer_rels
            .iter()
            .any(|r| rel_matches_or_under_badge_prefix(r, norm_rel))
        {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Syncing,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: false,
                detail: None,
            });
        }
        if let Some((_, rej_msg)) = snap.rejected_uploads.iter().find(|(r, _)| r == norm_rel) {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: false,
                detail: Some(rej_msg.clone()),
            });
        }
        if let Some(tracked) = tracked_exact {
            let status = match tracked.sync_state {
                SyncState::PendingUpload | SyncState::PendingDownload => PathBadgeStatus::Syncing,
                SyncState::ConflictPendingUser | SyncState::Error => PathBadgeStatus::Error,
                SyncState::Synced => {
                    if is_watched_by_inotify && !watcher_dirty {
                        PathBadgeStatus::Offline
                    } else {
                        match disk_meta {
                            None => PathBadgeStatus::Syncing,
                            Some(ref m) => {
                                let size_diff = m.len() as i64 != tracked.size;
                                let mtime_diff =
                                    match (metadata_mtime_ns(m), tracked.local_mtime_ns) {
                                        (Some(cur), Some(saved)) => cur != saved,
                                        _ => watcher_dirty,
                                    };
                                if size_diff || mtime_diff {
                                    PathBadgeStatus::Syncing
                                } else {
                                    PathBadgeStatus::Offline
                                }
                            }
                        }
                    }
                }
            };
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: false,
                detail: None,
            });
        }
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Syncing,
            pinned: true,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir: false,
            detail: None,
        });
    }

    // Directory recursive roll-up on `ActiveTwoWay` / `LowFreqClone`:
    if !norm_rel.is_empty() && tracked_exact.is_none() && disk_meta.is_none() {
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Untracked,
            pinned: false,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir: true,
            detail: None,
        });
    }

    let dir_watcher_dirty = if tracked_exact.is_some() {
        watcher_summary.is_some_and(|w| w.overlaps_rel_path_for_tracked_dir(norm_rel))
    } else {
        watcher_dirty
    };

    if dir_watcher_dirty
        || snap
            .active_transfer_rels
            .iter()
            .any(|r| rel_matches_or_under_badge_prefix(r, norm_rel))
        || snap.non_synced_items.iter().any(|(r, st)| {
            matches!(st, SyncState::PendingUpload | SyncState::PendingDownload)
                && rel_matches_or_under_badge_prefix(r, norm_rel)
        })
    {
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Syncing,
            pinned: true,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir: true,
            detail: None,
        });
    }

    let small_subtree = if is_watched_by_inotify {
        None
    } else {
        snap.small_subtrees
            .get(norm_rel)
            .and_then(|opt| opt.as_ref())
    };

    const MAX_LOW_FREQ_SUBTREE_STAT_PROBES: usize = 64;
    if let Some(tracked_under) = small_subtree {
        for t in tracked_under
            .iter()
            .filter(|t| t.item_type == ItemType::File && t.sync_state == SyncState::Synced)
            .take(MAX_LOW_FREQ_SUBTREE_STAT_PROBES)
        {
            if cancel_flag.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let tp = root_dir.join(&t.rel_path);
            match std::fs::symlink_metadata(&tp) {
                Ok(m) => {
                    let mtime_changed = match (metadata_mtime_ns(&m), t.local_mtime_ns) {
                        (Some(cur), Some(saved)) => cur != saved,
                        _ => false,
                    };
                    if m.len() as i64 != t.size || mtime_changed {
                        return DiskSlotResult::Final(PathBadgeEntry {
                            path: raw_owned,
                            status: PathBadgeStatus::Syncing,
                            pinned: true,
                            sync_mode: Some(root_owned.sync_mode),
                            sync_root_id: Some(root_owned.id),
                            is_dir: true,
                            detail: None,
                        });
                    }
                }
                Err(_) => {
                    return DiskSlotResult::Final(PathBadgeEntry {
                        path: raw_owned,
                        status: PathBadgeStatus::Syncing,
                        pinned: true,
                        sync_mode: Some(root_owned.sync_mode),
                        sync_root_id: Some(root_owned.id),
                        is_dir: true,
                        detail: None,
                    });
                }
            }
        }
    }

    let nested_online_ids: Vec<i64> = nested_online_children
        .iter()
        .filter(|(_, child_rel)| {
            norm_rel.is_empty()
                || (child_rel != norm_rel && rel_matches_or_under_badge_prefix(child_rel, norm_rel))
        })
        .map(|(child_id, _)| *child_id)
        .collect();

    let has_local_error = snap.non_synced_items.iter().any(|(r, st)| {
        matches!(st, SyncState::ConflictPendingUser | SyncState::Error)
            && rel_matches_or_under_badge_prefix(r, norm_rel)
    });
    let first_rej_message = if has_local_error {
        None
    } else {
        snap.rejected_uploads
            .iter()
            .find(|(r, _)| rel_matches_or_under_badge_prefix(r, norm_rel))
            .map(|(_, msg)| msg.clone())
    };

    let mut has_untracked_direct_child = false;
    if !is_watched_by_inotify && !has_local_error && first_rej_message.is_none() {
        if let Some(tracked_under) = small_subtree {
            if full_path.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&full_path) {
                    for entry in rd.take(128).flatten() {
                        let name = entry.file_name();
                        let Some(name_str) = name.to_str() else {
                            continue;
                        };
                        let child_rel = if norm_rel.is_empty() {
                            name_str.to_string()
                        } else {
                            format!("{norm_rel}/{name_str}")
                        };
                        if ignore_owned.matches_builtin_or_db_exclusion_local(&child_rel) {
                            continue;
                        }
                        let child_is_dir = entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
                        if ignore_owned.should_ignore_local(&child_rel, child_is_dir) {
                            continue;
                        }
                        if !tracked_under.iter().any(|t| t.rel_path == child_rel) {
                            has_untracked_direct_child = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if nested_online_ids.is_empty() {
        if has_local_error {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: true,
                detail: None,
            });
        }
        if let Some(rej_msg) = first_rej_message {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: true,
                detail: Some(rej_msg),
            });
        }
        if has_untracked_direct_child {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Syncing,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: true,
                detail: None,
            });
        }
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Offline,
            pinned: true,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir: true,
            detail: None,
        });
    }

    let has_local_offline_files = match small_subtree {
        Some(tracked_under) => tracked_under.iter().any(|t| t.item_type == ItemType::File),
        None => snap.has_file_under.get(norm_rel).copied().unwrap_or(false),
    };

    DiskSlotResult::ContinueAfterNested {
        raw_path: raw_owned,
        root: Box::new(root_owned.clone()),
        has_local_error,
        first_rej_message,
        has_untracked_direct_child,
        has_local_offline_files,
        nested_online_ids,
    }
}

pub(super) fn paths_equal_canon_or_lex(a: &Path, b: &Path) -> bool {
    use openboxsync_core::startup::{normalize_lexical_path, resolve_existing_prefix};
    if a == b || normalize_lexical_path(a) == normalize_lexical_path(b) {
        return true;
    }
    resolve_existing_prefix(a) == resolve_existing_prefix(b)
}

pub(super) struct PreparedBadgeRoot {
    root: SyncRoot,
    lex_eff: PathBuf,
    eff_depth: usize,
}

pub(super) fn stripped_components_to_rel_path(stripped: &Path) -> String {
    stripped
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => os.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub(super) fn build_prepared_badge_roots(roots: &[SyncRoot]) -> Vec<PreparedBadgeRoot> {
    use openboxsync_core::startup::normalize_lexical_path;
    roots
        .iter()
        .filter(|r| r.enabled)
        .map(|root| {
            let lex_eff = normalize_lexical_path(effective_sync_root_path(root));
            let eff_depth = lex_eff.components().count();
            PreparedBadgeRoot {
                root: root.clone(),
                lex_eff,
                eff_depth,
            }
        })
        .collect()
}

pub(super) fn pick_closer_sync_root(
    best: &mut Option<((usize, bool, usize), SyncRoot, String)>,
    root: &SyncRoot,
    rel: String,
    eff_depth: usize,
) {
    let rel_components = if rel.is_empty() {
        0
    } else {
        rel.split('/').count()
    };
    let is_online_only = root.sync_mode == SyncMode::OnlineOnly;
    let better = match best.as_ref() {
        None => true,
        Some(((best_rel_comp, best_online, best_depth), _, _)) => {
            rel_components < *best_rel_comp
                || (rel_components == *best_rel_comp
                    && (is_online_only && !*best_online
                        || (is_online_only == *best_online && eff_depth > *best_depth)))
        }
    };
    if better {
        *best = Some((
            (rel_components, is_online_only, eff_depth),
            root.clone(),
            rel,
        ));
    }
}

pub(super) fn match_path_to_prepared_roots_lexical(
    target: &Path,
    prepared: &[PreparedBadgeRoot],
) -> Option<(SyncRoot, String)> {
    let lex_target = openboxsync_core::startup::normalize_lexical_path(target);
    let mut best: Option<((usize, bool, usize), SyncRoot, String)> = None;
    for pr in prepared {
        if let Ok(stripped) = lex_target.strip_prefix(&pr.lex_eff) {
            let rel = stripped_components_to_rel_path(stripped);
            pick_closer_sync_root(&mut best, &pr.root, rel, pr.eff_depth);
        }
    }
    best.map(|(_, r, rel)| (r, rel))
}

pub(super) fn match_resolved_path_to_roots(
    res_target: &Path,
    resolved_roots: &[(SyncRoot, PathBuf, usize)],
) -> Option<(SyncRoot, String)> {
    let mut best: Option<((usize, bool, usize), SyncRoot, String)> = None;
    for (root, res_eff, eff_depth) in resolved_roots {
        if let Ok(stripped) = res_target.strip_prefix(res_eff) {
            let rel = stripped_components_to_rel_path(stripped);
            pick_closer_sync_root(&mut best, root, rel, *eff_depth);
        }
    }
    best.map(|(_, r, rel)| (r, rel))
}

pub(super) fn resolve_target_with_parent_cache(
    target: &Path,
    fuse_mounts: &[PathBuf],
    parent_cache: &mut HashMap<PathBuf, PathBuf>,
) -> (PathBuf, bool) {
    use openboxsync_core::startup::{
        normalize_lexical_path, resolve_existing_prefix_with_fuse_mounts,
    };
    let lex = normalize_lexical_path(target);
    if fuse_mounts
        .iter()
        .any(|mp| lex == *mp || lex.starts_with(mp))
    {
        return (lex, false);
    }
    let meta = std::fs::symlink_metadata(&lex);
    let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
    // Both non-symlink existing paths and non-existent leaf paths (`NotFound`) cannot be symlinks
    // themselves, so resolving and caching their parent directory avoids repeated `canonicalize`
    // syscalls across hundreds of sibling untracked/missing paths in a badge batch.
    let can_use_parent_cache = match &meta {
        Ok(m) => !m.file_type().is_symlink(),
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    };
    if can_use_parent_cache {
        if let (Some(parent), Some(name)) = (lex.parent(), lex.file_name()) {
            let resolved_parent = parent_cache
                .entry(parent.to_path_buf())
                .or_insert_with(|| resolve_existing_prefix_with_fuse_mounts(parent, fuse_mounts));
            return (resolved_parent.join(name), is_dir);
        }
    }
    (
        resolve_existing_prefix_with_fuse_mounts(&lex, fuse_mounts),
        is_dir,
    )
}

pub(super) fn match_path_to_sync_root(
    target: &Path,
    roots: &[SyncRoot],
) -> Option<(SyncRoot, String)> {
    use openboxsync_core::startup::{
        active_openboxsync_fuse_mounts, resolve_existing_prefix_with_fuse_mounts,
    };

    let prepared = build_prepared_badge_roots(roots);
    if let Some(found) = match_path_to_prepared_roots_lexical(target, &prepared) {
        return Some(found);
    }

    let fuse_mounts = active_openboxsync_fuse_mounts();
    let res_target = resolve_existing_prefix_with_fuse_mounts(target, &fuse_mounts);
    let resolved_roots: Vec<(SyncRoot, PathBuf, usize)> = prepared
        .into_iter()
        .map(|pr| {
            let eff = effective_sync_root_path(&pr.root);
            let res = resolve_existing_prefix_with_fuse_mounts(eff, &fuse_mounts);
            (pr.root, res, pr.eff_depth)
        })
        .collect();
    match_resolved_path_to_roots(&res_target, &resolved_roots)
}

pub(super) async fn resolve_remote_entry_by_rel_path(
    client: &BoxApiClient,
    root_box_folder_id: &str,
    rel_path: &str,
) -> Result<(openboxsync_core::box_api::BoxEntry, String), String> {
    let parts: Vec<&str> = rel_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("empty relative path".to_string());
    }

    let mut cur_folder_id = root_box_folder_id.to_string();
    for (idx, part) in parts.iter().enumerate() {
        let items = client
            .list_all_folder_items(&cur_folder_id)
            .await
            .map_err(|e| e.to_string())?;
        let found = items
            .into_iter()
            .find(|e| e.name == *part)
            .ok_or_else(|| format!("Box item '{rel_path}' not found"))?;
        if idx + 1 == parts.len() {
            return Ok((found, cur_folder_id));
        }
        if found.item_type != "folder" {
            return Err(format!("'{}' is not a folder", found.name));
        }
        cur_folder_id = found.id;
    }
    Err(format!("Box item '{rel_path}' not found"))
}

pub(super) async fn eval_remote_folder_rollup_headless(
    client: &BoxApiClient,
    folder_box_id: &str,
    folder_rel: &str,
    ignore: &IgnoreFilter,
    pinned_rows: &[openboxsync_core::db::PinnedItem],
    resident_map: &std::collections::HashMap<String, u64>,
) -> PathBadgeStatus {
    let Ok(items) = client.list_all_folder_items(folder_box_id).await else {
        return PathBadgeStatus::PartialOffline;
    };
    let mut statuses = Vec::with_capacity(items.len());
    for item in items {
        let child_rel = if folder_rel.is_empty() {
            item.name.clone()
        } else {
            format!("{folder_rel}/{}", item.name)
        };
        if ignore.should_ignore_remote(&item.id, &item.item_type, &child_rel, &item.name) {
            continue;
        }
        if item.item_type == "file" {
            let pin = pinned_rows.iter().find(|p| p.box_id == item.id);
            let inherited = pinned_rows.iter().any(|p| {
                p.item_type == ItemType::Folder
                    && child_rel
                        .strip_prefix(&p.rel_path)
                        .is_some_and(|r| p.rel_path.is_empty() || r.starts_with('/'))
            });
            let is_pinned = pin.is_some() || inherited;
            let pin_hydrated = pin.is_some_and(|p| p.hydrated);
            let sz = item.size.unwrap_or(0);
            let res = resident_map.get(&item.id).copied().unwrap_or(0);
            let st = if (is_pinned && (pin_hydrated || sz == 0)) || (sz > 0 && res >= sz) {
                PathBadgeStatus::Offline
            } else if res > 0 && res < sz {
                PathBadgeStatus::PartialOffline
            } else {
                PathBadgeStatus::OnlineOnly
            };
            statuses.push(st);
        } else if item.item_type == "folder" {
            let child_folder_pinned = pinned_rows.iter().any(|p| {
                p.item_type == ItemType::Folder && (p.box_id == item.id || p.rel_path == child_rel)
            });
            if child_folder_pinned {
                statuses.push(PathBadgeStatus::Offline);
            } else {
                let pfx_slash = format!("{child_rel}/");
                let has_descendant_pin = pinned_rows
                    .iter()
                    .any(|p| p.rel_path.starts_with(&pfx_slash));
                if has_descendant_pin {
                    statuses.push(
                        Box::pin(eval_remote_folder_rollup_headless(
                            client,
                            &item.id,
                            &child_rel,
                            ignore,
                            pinned_rows,
                            resident_map,
                        ))
                        .await,
                    );
                } else {
                    statuses.push(PathBadgeStatus::OnlineOnly);
                }
            }
        }
    }
    PathBadgeStatus::combine_children(statuses, false)
}

#[cfg(test)]
mod badge_ignore_cache_tests {
    use super::*;
    use openboxsync_core::ignore::GlobalIgnoreRule;
    use tempfile::TempDir;

    fn make_excl(rule_type: ExclusionRuleType, pattern: &str) -> ExclusionRule {
        ExclusionRule {
            id: 1,
            sync_root_id: 7,
            rule_type,
            pattern: pattern.to_string(),
            created_at: "2026-12-26T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn test_badge_ignore_filter_cache_reuses_compiled_filter_and_invalidates_on_changes() {
        let tmp = TempDir::new().unwrap();
        let db_key = tmp.path().join("state.db");
        let root_dir = tmp.path().join("SyncRoot");
        std::fs::create_dir_all(&root_dir).unwrap();

        let mut cache = BadgeIgnoreFilterCache::default();
        let mut global = GlobalIgnoreConfig::default();
        let mut excl = vec![make_excl(ExclusionRuleType::Glob, "*.bak")];

        // 1. First query compiles once; repeated query hits cache with zero recompilation.
        let f1 = cache.get_or_compile(&db_key, 7, Some(&root_dir), &global, &excl);
        assert!(f1.should_ignore_local("notes.bak", false));
        assert!(!f1.should_ignore_local("notes.log", false));
        assert_eq!(cache.compile_count, 1);

        let f2 = cache.get_or_compile(&db_key, 7, Some(&root_dir), &global, &excl);
        assert!(
            Arc::ptr_eq(&f1, &f2),
            "unchanged rules must hit cached Arc<IgnoreFilter>"
        );
        assert_eq!(cache.compile_count, 1);

        // 2. Adding a global ignore rule invalidates & recompiles immediately.
        global.custom_rules.push(GlobalIgnoreRule {
            id: 1,
            pattern: "*.log".to_string(),
            enabled: true,
            created_at: "2026-12-26T00:00:00Z".to_string(),
        });
        let f3 = cache.get_or_compile(&db_key, 7, Some(&root_dir), &global, &excl);
        assert!(f3.should_ignore_local("notes.log", false));
        assert_eq!(cache.compile_count, 2);

        // 3. Changing per-root exclusion rules invalidates & recompiles.
        excl.push(make_excl(ExclusionRuleType::RelPath, "Private"));
        let f4 = cache.get_or_compile(&db_key, 7, Some(&root_dir), &global, &excl);
        assert!(f4.should_ignore_local("Private/secret.txt", false));
        assert_eq!(cache.compile_count, 3);

        // 4. Creating and modifying `.boxignore` (even same byte length within coarse mtime window)
        //    invalidates & recompiles cleanly, while unchanged reads stay cached.
        let boxignore_path = root_dir.join(BOXIGNORE_FILENAME);
        std::fs::write(&boxignore_path, "*.tmp\n").unwrap();
        let f5 = cache.get_or_compile(&db_key, 7, Some(&root_dir), &global, &excl);
        assert!(f5.should_ignore_local("scratch.tmp", false));
        assert_eq!(cache.compile_count, 4);

        let f5_hit = cache.get_or_compile(&db_key, 7, Some(&root_dir), &global, &excl);
        assert!(Arc::ptr_eq(&f5, &f5_hit));
        assert_eq!(cache.compile_count, 4);

        std::fs::write(&boxignore_path, "*.csv\n").unwrap();
        let f6 = cache.get_or_compile(&db_key, 7, Some(&root_dir), &global, &excl);
        assert!(f6.should_ignore_local("table.csv", false));
        assert!(!f6.should_ignore_local("scratch.tmp", false));
        assert_eq!(cache.compile_count, 5);
    }
}
