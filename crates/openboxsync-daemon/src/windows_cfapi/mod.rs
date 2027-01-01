//! Native Windows Cloud Files API (`CfApi`) virtual filesystem backend for `SyncMode::OnlineOnly`
//! roots and subfolder carve-outs on Windows 10 1709+ / Windows 11.
//!
//! Exposes the exact same `OnlineOnlyMountManager`, `OnlineOnlyMountHandle`, and `FuseMountError`
//! interface as the Linux `/dev/fuse` backend (`fuse_mount/`) so daemon lifecycle, IPC, badges,
//! and subfolder carve-outs remain platform-unified.

#![cfg(windows)]

pub mod ffi;
pub mod provider;

use self::provider::CfApiSyncRootProvider;
use crate::notifications::Notifier;
use crate::online_mount_shared::{
    compile_shared_global_ignore, effective_per_mount_metadata_budget, group_handles_by_depth,
    group_roots_shallowest_first,
};
pub use crate::online_mount_shared::{
    DEFAULT_TOTAL_METADATA_ENTRIES_BUDGET, MIN_PER_MOUNT_METADATA_ENTRIES,
};
use notify::RecommendedWatcher;
use openboxsync_core::box_api::{BoxApiClient, BoxEvent};
use openboxsync_core::db::{StateStore, SyncMode, SyncRoot};
use openboxsync_core::hydration::HydrationCacheManager;
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::ipc::PathBadgeStatus;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{effective_sync_root_path, probe_fuse_available};
pub use openboxsync_core::virtual_fs::{
    classify_proc_caller_identity, CallerCommResolver, OnlineOnlyMountConfig, OnlineOverlayIndex,
    DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY, DEFAULT_DIR_CACHE_TTL,
    DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES, DEFAULT_MAX_METADATA_ENTRIES,
    DEFAULT_NEW_FILE_FLUSH_COALESCE, VIRTUAL_NOINDEX_FILENAME, XDG_ROBOTS_INDEX_XATTR,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use windows_sys::Win32::Storage::CloudFilters::CF_CONNECTION_KEY;

#[derive(Debug, Error)]
pub enum FuseMountError {
    #[error("Windows Cloud Files API (CfApi) is not available on this host")]
    FuseUnavailable,

    #[error("failed mounting Online-Only CfApi root at {mountpoint}: {reason}")]
    MountFailed { mountpoint: String, reason: String },

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("database error: {0}")]
    Db(#[from] openboxsync_core::db::DbError),
}

pub fn read_proc_caller_comm(_pid: u32) -> Option<String> {
    None
}

/// Live handle to a single registered and connected Windows `CfApi` sync root.
pub struct OnlineOnlyMountHandle {
    root_id: i64,
    mountpoint: PathBuf,
    connection_key: CF_CONNECTION_KEY,
    /// Owned `Arc::into_raw` address kept alive until strictly AFTER `CfDisconnectSyncRoot` succeeds.
    callback_ctx_addr: usize,
    provider: Arc<CfApiSyncRootProvider>,
    shutdown_tx: watch::Sender<bool>,
    local_watcher: Option<RecommendedWatcher>,
    local_watcher_task: Option<JoinHandle<()>>,
    sweeper_task: Option<JoinHandle<()>>,
    disconnected: bool,
}

impl Drop for OnlineOnlyMountHandle {
    fn drop(&mut self) {
        if self.disconnected {
            return;
        }
        self.disconnected = true;
        let _ = self.shutdown_tx.send(true);
        self.local_watcher.take();
        if let Some(task) = self.local_watcher_task.take() {
            task.abort();
        }
        self.provider.active_fetches.cancel_all();
        self.provider.core.progress.cancel_all();
        if let Some(task) = self.sweeper_task.take() {
            task.abort();
        }
        let conn_key = self.connection_key;
        let ctx_addr = self.callback_ctx_addr;
        if ffi::disconnect_sync_root(conn_key).is_ok() {
            // SAFETY: `CfDisconnectSyncRoot` succeeded and guarantees all active callbacks have
            // exited before returning, so releasing the callback context `Arc` now is sound.
            unsafe {
                drop(Arc::from_raw(ctx_addr as *const CfApiSyncRootProvider));
            }
        }
    }
}

impl OnlineOnlyMountHandle {
    #[allow(clippy::too_many_arguments)]
    pub async fn mount_with_shared_ignore(
        root: SyncRoot,
        _app_paths: AppPaths,
        store: Arc<StateStore>,
        client: Arc<BoxApiClient>,
        hydration: Arc<HydrationCacheManager>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) -> Result<Self, FuseMountError> {
        if !probe_fuse_available() {
            return Err(FuseMountError::FuseUnavailable);
        }

        let mountpoint = effective_sync_root_path(&root).to_path_buf();
        fs::create_dir_all(&mountpoint)?;

        let rt_handle = tokio::runtime::Handle::current();
        let root_id = root.id;
        let root_marker_uuid = root.root_marker_uuid.clone();
        let box_folder_id = root.box_folder_id.clone();
        let provider = CfApiSyncRootProvider::new(
            root,
            mountpoint.clone(),
            store,
            client,
            hydration,
            notifier,
            config,
            shared_global_ignore,
            rt_handle,
        );
        provider.hydration.observe_uploads(
            root_id,
            Arc::downgrade(&provider)
                as std::sync::Weak<dyn openboxsync_core::hydration::UploadObserver>,
        );

        let mp_for_connect = mountpoint.clone();
        let provider_for_connect = Arc::clone(&provider);

        let connect_res =
            tokio::task::spawn_blocking(move || -> io::Result<(CF_CONNECTION_KEY, usize)> {
                ffi::register_sync_root(&mp_for_connect, &root_marker_uuid, &box_folder_id)?;
                let callbacks = CfApiSyncRootProvider::callback_table();
                let ctx_addr = Arc::into_raw(provider_for_connect) as usize;
                // SAFETY: `ctx_addr` comes from `Arc::into_raw` and is only freed strictly
                // after `disconnect_sync_root` succeeds (or immediately on connect error below).
                match unsafe {
                    ffi::connect_sync_root(&mp_for_connect, &callbacks, ctx_addr as *const c_void)
                } {
                    Ok(key) => Ok((key, ctx_addr)),
                    Err(err) => {
                        unsafe {
                            drop(Arc::from_raw(ctx_addr as *const CfApiSyncRootProvider));
                        }
                        Err(err)
                    }
                }
            })
            .await
            .map_err(|e| FuseMountError::MountFailed {
                mountpoint: mountpoint.display().to_string(),
                reason: e.to_string(),
            })?;

        let (connection_key, ctx_addr) = match connect_res {
            Ok(pair) => pair,
            Err(err) => {
                return Err(FuseMountError::MountFailed {
                    mountpoint: mountpoint.display().to_string(),
                    reason: err.to_string(),
                });
            }
        };

        // Guard against cancellation or panic between `CfConnectSyncRoot` and returning `Self`
        // so a connected callback context can never leak.
        struct ConnectRollbackGuard {
            connection_key: Option<CF_CONNECTION_KEY>,
            ctx_addr: usize,
        }
        impl ConnectRollbackGuard {
            fn disarm(&mut self) {
                self.connection_key = None;
            }
        }
        impl Drop for ConnectRollbackGuard {
            fn drop(&mut self) {
                if let Some(conn_key) = self.connection_key.take() {
                    if ffi::disconnect_sync_root(conn_key).is_ok() {
                        unsafe {
                            drop(Arc::from_raw(self.ctx_addr as *const CfApiSyncRootProvider));
                        }
                    }
                }
            }
        }
        let mut connect_guard = ConnectRollbackGuard {
            connection_key: Some(connection_key),
            ctx_addr,
        };

        // Reconcile unclean-reboot placeholders first (never dehydrating dirty edits), sweep any
        // withdrawn uploads left behind by a prior crash, then populate top-level `0 B` placeholders.
        provider.reconcile_startup_placeholders().await;
        if let Err(err) = provider.hydration.remove_withdrawn_uploads(root_id).await {
            tracing::debug!(
                root_id,
                error = %err,
                "initial Windows CfApi withdrawn-upload cleanup failed; sweeper will retry"
            );
        }
        provider.populate_root_placeholders().await;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (local_watcher, local_watcher_task) = match provider::watcher::spawn_cfapi_local_watcher(
            Arc::clone(&provider),
            shutdown_rx.clone(),
        ) {
            Some((w, t)) => (Some(w), Some(t)),
            None => (None, None),
        };
        let provider_sweep = Arc::clone(&provider);
        let sweeper_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate tick right after startup reconciliation.
            let _ = interval.tick().await;
            loop {
                tokio::select! {
                    _ = crate::wait_for_shutdown(&mut shutdown_rx) => break,
                    _ = interval.tick() => {
                        provider_sweep.replay_pending_offline_moves().await;
                        provider_sweep.retry_untracked_local_entries().await;
                        if let Err(err) = provider_sweep
                            .hydration
                            .remove_withdrawn_uploads(provider_sweep.root.id)
                            .await
                        {
                            tracing::debug!(
                                root_id = provider_sweep.root.id,
                                error = %err,
                                "periodic Windows CfApi withdrawn-upload cleanup failed; will retry"
                            );
                        }
                        provider_sweep.dehydrate_idle_clean_placeholders().await;
                    }
                }
            }
        });

        tracing::info!(
            root_id,
            mountpoint = %mountpoint.display(),
            "connected native Windows CfApi OnlineOnly sync root"
        );

        connect_guard.disarm();
        Ok(Self {
            root_id,
            mountpoint,
            connection_key,
            callback_ctx_addr: ctx_addr,
            provider,
            shutdown_tx,
            local_watcher,
            local_watcher_task,
            sweeper_task: Some(sweeper_task),
            disconnected: false,
        })
    }

    pub fn root_id(&self) -> i64 {
        self.root_id
    }

    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    pub async fn apply_box_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        self.provider
            .apply_box_events(events, full_invalidation)
            .await;
    }

    pub async fn invalidate_all_metadata(&self) {
        self.provider.apply_box_events(&[], true).await;
    }

    pub fn refresh_overlay(&self) {
        self.provider.refresh_overlay();
    }

    pub async fn invalidate_for_ignore_change_with_shared(
        &self,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) {
        self.provider
            .invalidate_for_ignore_change_with_shared(shared_global_ignore)
            .await;
    }

    pub async fn update_max_metadata_entries(&self, max_entries: usize) {
        self.provider.update_max_metadata_entries(max_entries).await;
    }

    pub async fn cancel_hydration(&self, box_file_id: &str) -> bool {
        self.provider.cancel_hydration(box_file_id).await
    }

    pub async fn cached_inode_count(&self) -> usize {
        self.provider.cached_inode_count().await
    }

    pub async fn disconnect(mut self, also_unregister: bool) -> io::Result<()> {
        let _ = self.shutdown_tx.send(true);
        self.local_watcher.take();
        if let Some(task) = self.local_watcher_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        self.provider.active_fetches.cancel_all();
        self.provider.core.progress.cancel_all();
        if let Some(task) = self.sweeper_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }

        self.disconnected = true;
        let conn_key = self.connection_key;
        let ctx_addr = self.callback_ctx_addr;
        let mp = self.mountpoint.clone();

        tokio::task::spawn_blocking(move || {
            let disc_res = ffi::disconnect_sync_root(conn_key);
            if disc_res.is_ok() {
                // SAFETY: `CfDisconnectSyncRoot` succeeded and guarantees all active callbacks
                // have exited before returning, so releasing the callback context `Arc` is sound.
                unsafe {
                    drop(Arc::from_raw(ctx_addr as *const CfApiSyncRootProvider));
                }
            } else {
                tracing::warn!(
                    connection_key = conn_key,
                    error = ?disc_res,
                    "CfDisconnectSyncRoot failed; retaining callback context Arc to avoid UAF"
                );
            }
            if also_unregister {
                let unreg_res = ffi::unregister_sync_root(&mp);
                return disc_res.and(unreg_res);
            }
            disc_res
        })
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e.to_string())))
    }
}

/// Manages active Windows `CfApi` `OnlineOnly` sync roots across the daemon (mirroring Linux's
/// `OnlineOnlyMountManager` API 1:1).
pub struct OnlineOnlyMountManager {
    app_paths: AppPaths,
    store: Arc<StateStore>,
    notifier: Arc<dyn Notifier>,
    config: OnlineOnlyMountConfig,
    lifecycle_lock: Mutex<()>,
    shutting_down: AtomicBool,
    initial_mounts_ready: AtomicBool,
    mounts: Mutex<HashMap<i64, OnlineOnlyMountHandle>>,
}

impl OnlineOnlyMountManager {
    pub fn new(
        app_paths: AppPaths,
        store: Arc<StateStore>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
    ) -> Self {
        Self {
            app_paths,
            store,
            notifier,
            config,
            lifecycle_lock: Mutex::new(()),
            shutting_down: AtomicBool::new(false),
            initial_mounts_ready: AtomicBool::new(false),
            mounts: Mutex::new(HashMap::new()),
        }
    }

    pub fn mark_initial_mounts_ready(&self) {
        self.initial_mounts_ready.store(true, Ordering::SeqCst);
    }

    pub fn is_initial_mounts_ready(&self) -> bool {
        self.initial_mounts_ready.load(Ordering::SeqCst)
    }

    pub async fn mounted_root_ids(&self) -> Vec<i64> {
        let guard = self.mounts.lock().await;
        let mut ids: Vec<i64> = guard.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub async fn has_ended_mounts(&self) -> bool {
        false
    }

    pub async fn is_mounted(&self, root_id: i64) -> bool {
        self.mounts.lock().await.contains_key(&root_id)
    }

    pub async fn cached_inode_count(&self, root_id: i64) -> Option<usize> {
        let provider = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.provider))
        }?;
        Some(provider.cached_inode_count().await)
    }

    pub async fn sync_mounts(
        &self,
        roots: &[SyncRoot],
        allow_mounts: bool,
        client_and_hydration: Option<(Arc<BoxApiClient>, Arc<HydrationCacheManager>)>,
    ) -> Result<(), FuseMountError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        if self.shutting_down.load(Ordering::SeqCst) {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        }

        let desired: HashMap<i64, SyncRoot> = if allow_mounts && client_and_hydration.is_some() {
            roots
                .iter()
                .filter(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
                .map(|r| (r.id, r.clone()))
                .collect()
        } else {
            HashMap::new()
        };

        let to_unmount: Vec<OnlineOnlyMountHandle> = {
            let mut guard = self.mounts.lock().await;
            let stale_ids: Vec<i64> = guard
                .iter()
                .filter(|(rid, handle)| match desired.get(rid) {
                    None => true,
                    Some(want) => effective_sync_root_path(want) != handle.mountpoint(),
                })
                .map(|(&rid, _)| rid)
                .collect();
            stale_ids
                .into_iter()
                .filter_map(|rid| guard.remove(&rid))
                .collect()
        };

        disconnect_handles_deepest_first(to_unmount, true).await;

        let Some((client, hydration)) = client_and_hydration else {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        };
        if !allow_mounts || desired.is_empty() {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        }
        if !probe_fuse_available() {
            tracing::warn!("skipping OnlineOnly CfApi mount: Windows Cloud Files API unavailable");
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        }

        let total_desired = desired.len();
        let per_mount_meta_budget =
            effective_per_mount_metadata_budget(self.config.max_metadata_entries, total_desired);

        let (already_mounted, existing_providers): (HashSet<i64>, Vec<Arc<CfApiSyncRootProvider>>) = {
            let guard = self.mounts.lock().await;
            (
                guard.keys().copied().collect(),
                guard.values().map(|h| Arc::clone(&h.provider)).collect(),
            )
        };
        for p in existing_providers {
            p.update_max_metadata_entries(per_mount_meta_budget).await;
        }

        let by_depth = group_roots_shallowest_first(desired, &already_mounted);

        let shared_global_ignore = if by_depth.is_empty() {
            None
        } else {
            let store_c = Arc::clone(&self.store);
            tokio::task::spawn_blocking(move || compile_shared_global_ignore(&store_c))
                .await
                .unwrap_or(None)
        };

        let mut first_err: Option<FuseMountError> = None;
        for (_depth, tier) in by_depth {
            for (rid, root) in tier {
                let mut config = self.config.clone();
                config.max_metadata_entries = per_mount_meta_budget;
                match OnlineOnlyMountHandle::mount_with_shared_ignore(
                    root,
                    self.app_paths.clone(),
                    Arc::clone(&self.store),
                    Arc::clone(&client),
                    Arc::clone(&hydration),
                    Arc::clone(&self.notifier),
                    config,
                    shared_global_ignore.clone(),
                )
                .await
                {
                    Ok(handle) => {
                        if self.shutting_down.load(Ordering::SeqCst) {
                            let _ = handle.disconnect(false).await;
                            self.initial_mounts_ready.store(true, Ordering::SeqCst);
                            return Ok(());
                        }
                        self.mounts.lock().await.insert(rid, handle);
                    }
                    Err(err) => {
                        tracing::warn!(
                            root_id = rid,
                            error = %err,
                            "Windows CfApi mount failed for root; continuing remaining mounts"
                        );
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }

        self.initial_mounts_ready.store(true, Ordering::SeqCst);
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    pub async fn unmount_root(&self, root_id: i64) -> io::Result<bool> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let removed = self.mounts.lock().await.remove(&root_id);
        if let Some(h) = removed {
            h.disconnect(true).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Temporarily disconnects all active `CfApi` sync roots without deleting registration metadata
    /// or placeholders on disk so restarts/drive recovery reconnect seamlessly.
    pub async fn unmount_all_temporary(&self) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let all: Vec<OnlineOnlyMountHandle> = {
            let mut guard = self.mounts.lock().await;
            guard.drain().map(|(_, h)| h).collect()
        };
        disconnect_handles_deepest_first(all, false).await;
    }

    /// Final daemon-shutdown disconnect (preserves placeholders and dirty edits safely across restarts).
    pub async fn unmount_all(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _lifecycle = self.lifecycle_lock.lock().await;
        let all: Vec<OnlineOnlyMountHandle> = {
            let mut guard = self.mounts.lock().await;
            guard.drain().map(|(_, h)| h).collect()
        };
        disconnect_handles_deepest_first(all, false).await;
    }

    pub async fn invalidate_root(&self, root_id: i64) {
        let provider_opt = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.provider))
        };
        if let Some(provider) = provider_opt {
            provider.apply_box_events(&[], true).await;
        }
    }

    pub async fn refresh_all_overlays(&self) {
        let providers: Vec<Arc<CfApiSyncRootProvider>> = {
            let guard = self.mounts.lock().await;
            guard.values().map(|h| Arc::clone(&h.provider)).collect()
        };
        if providers.is_empty() {
            return;
        }
        let _ = tokio::task::spawn_blocking(move || {
            for p in providers {
                p.refresh_overlay();
            }
        })
        .await;
    }

    pub async fn invalidate_for_ignore_change(&self, target_root_id: Option<i64>) {
        let store_c = Arc::clone(&self.store);
        let shared_global_ignore =
            tokio::task::spawn_blocking(move || compile_shared_global_ignore(&store_c))
                .await
                .unwrap_or(None);
        let providers: Vec<Arc<CfApiSyncRootProvider>> = {
            let guard = self.mounts.lock().await;
            guard
                .iter()
                .filter(|(&rid, _)| target_root_id.is_none_or(|tid| tid == rid))
                .map(|(_, h)| Arc::clone(&h.provider))
                .collect()
        };
        for p in providers {
            p.invalidate_for_ignore_change_with_shared(shared_global_ignore.clone())
                .await;
        }
    }

    pub async fn apply_remote_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        let providers: Vec<Arc<CfApiSyncRootProvider>> = {
            let guard = self.mounts.lock().await;
            guard.values().map(|h| Arc::clone(&h.provider)).collect()
        };
        for p in providers {
            p.apply_box_events(events, full_invalidation).await;
        }
    }

    pub async fn cancel_hydration(&self, root_id: i64, box_file_id: &str) -> bool {
        let provider_opt = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.provider))
        };
        if let Some(provider) = provider_opt {
            provider.cancel_hydration(box_file_id).await
        } else {
            false
        }
    }

    pub async fn query_rel_path_badge(
        &self,
        root_id: i64,
        rel_path: &str,
    ) -> Option<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>> {
        let provider = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.provider))
        }?;
        Some(provider.query_rel_path_badge(rel_path).await)
    }

    pub async fn query_rel_path_badges(
        &self,
        root_id: i64,
        rel_paths: &[&str],
    ) -> Option<Vec<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>>> {
        let provider = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.provider))
        }?;
        Some(provider.query_rel_path_badges(rel_paths).await)
    }

    pub async fn set_rel_path_pinned(
        &self,
        root_id: i64,
        rel_path: &str,
        pinned: bool,
    ) -> Option<Result<(PathBadgeStatus, bool, bool), i32>> {
        let provider = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.provider))
        }?;
        Some(provider.set_rel_path_pinned(rel_path, pinned).await)
    }

    pub async fn resolve_rel_path_box_item(
        &self,
        root_id: i64,
        rel_path: &str,
    ) -> Option<Result<openboxsync_core::virtual_fs::ResolvedVirtualBoxItem, i32>> {
        let provider = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.provider))
        }?;
        Some(provider.resolve_box_item_for_rel_path(rel_path).await)
    }

    pub async fn flush_dirty_rel_path(&self, root_id: i64, rel_path: &str) -> Option<bool> {
        let provider = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.provider))
        }?;
        Some(provider.flush_dirty_rel_path(rel_path).await)
    }
}

async fn disconnect_handles_deepest_first(
    handles: Vec<OnlineOnlyMountHandle>,
    also_unregister: bool,
) {
    if handles.is_empty() {
        return;
    }
    let by_depth = group_handles_by_depth(handles, OnlineOnlyMountHandle::mountpoint);
    for (_depth, tier) in by_depth.into_iter().rev() {
        for h in tier {
            let _ = h.disconnect(also_unregister).await;
        }
    }
}
