//! What it takes to talk to Box: the client with its sync engine, and the disk cache of the
//! online-only folders.

use super::boot::restore_upload_write_pacing_from_store;
use crate::daemon::{DaemonController, DaemonError};
use crate::notifications::NotificationUrgency;
use crate::watcher::ActiveFolderWatcher;
use openboxsync_core::auth::sign_in::WatchedAuthProvider;
use openboxsync_core::auth::AuthProvider;
use openboxsync_core::box_api::{
    load_cached_user_account_limits, BandwidthLimiter, BoxApiClient, BoxApiConfig,
};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::hydration::{HydrationCacheManager, HydrationConfig, HydrationError};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::queue::{CancelSignal, TwoLaneExecutor};
use openboxsync_core::reconciler::{LocalWriteHook, ReconcilePolicy, SyncEngine};
use openboxsync_core::startup::SharedMounts;
use openboxsync_core::transfers::TransferConfig;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(super) struct EngineParts<'a> {
    pub api_url: String,
    pub upload_url: String,
    pub store: &'a Arc<StateStore>,
    pub executor: &'a TwoLaneExecutor,
    pub bandwidth_limiter: &'a Arc<BandwidthLimiter>,
    pub shutdown_cancel: &'a CancelSignal,
    pub policy: &'a ReconcilePolicy,
    /// `None`: look at the disks that are connected at the time.
    pub mounts: Option<SharedMounts>,
}

impl EngineParts<'_> {
    pub fn build(self, auth: Arc<WatchedAuthProvider>) -> Result<SyncEngine, DaemonError> {
        let config = BoxApiConfig {
            api_base_url: self.api_url,
            upload_base_url: self.upload_url,
            ..BoxApiConfig::default()
        };
        let client = BoxApiClient::new(auth, config)?
            .with_bandwidth_limiter(Arc::clone(self.bandwidth_limiter))
            .with_shutdown_cancel(self.shutdown_cancel.clone());
        restore_upload_write_pacing_from_store(self.store, &client);
        client.set_cached_max_upload_size_bytes(
            load_cached_user_account_limits(self.store).and_then(|l| l.max_upload_size_bytes),
        );
        let engine = SyncEngine::new(
            client,
            Arc::clone(self.store),
            self.executor.clone(),
            TransferConfig::default(),
            self.policy.clone(),
        );
        Ok(match self.mounts {
            Some(mounts) => engine.with_shared_mounts(mounts),
            None => engine,
        })
    }
}

/// Lets the watcher know which changes on the disk are our own.
pub(super) fn local_write_hook(watcher: Arc<Mutex<ActiveFolderWatcher>>) -> LocalWriteHook {
    Arc::new(move |root_id: i64, rel_path: Option<&str>, ttl: Duration| {
        let guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
        match rel_path {
            Some(rel) => guard.suppress_rel_path(root_id, rel, ttl),
            None => guard.suppress_root(root_id, ttl),
        }
    })
}

/// Everything else works without the cache, so a failure is never the end of the program.
pub(super) fn open_online_cache(
    paths: &AppPaths,
    store: &Arc<StateStore>,
    engine: &SyncEngine,
    config: &HydrationConfig,
) -> Result<Arc<HydrationCacheManager>, HydrationError> {
    HydrationCacheManager::open(
        paths.clone(),
        Arc::clone(store),
        Arc::new(engine.client.clone()),
        config.clone(),
    )
}

impl DaemonController {
    /// Goes on with a new sign-in. Open online-only folders and running work keep their client, so
    /// nothing that is being saved there is disturbed.
    pub(super) async fn use_sign_in(
        &self,
        provider: Arc<dyn AuthProvider>,
        api_url: &str,
        upload_url: String,
    ) -> Result<Arc<WatchedAuthProvider>, DaemonError> {
        let auth = self.auth.lock().await.clone();
        if let (Some(auth), Some(engine)) = (auth, self.current_engine().await) {
            if engine.client.api_base_url() == api_url
                && engine.client.upload_base_url() == upload_url
            {
                auth.replace(provider);
                return Ok(auth);
            }
        }
        // Another Box server. What is open belongs to the old one.
        self.mount_manager.unmount_all_temporary().await;
        *self.hydration.lock().await = None;
        let watched = Arc::new(WatchedAuthProvider::new(provider, self.sign_in.clone()));
        let parts = EngineParts {
            api_url: api_url.to_string(),
            upload_url,
            store: &self.store,
            executor: &self.executor,
            bandwidth_limiter: &self.bandwidth_limiter,
            shutdown_cancel: &self.shutdown_cancel,
            policy: &self.reconcile_policy,
            mounts: (!self.use_live_mount_table).then(|| Arc::clone(&self.given_mounts)),
        };
        let built = parts.build(Arc::clone(&watched))?;
        *self.engine.lock().await = Some(Arc::new(
            built.with_local_write_hook(local_write_hook(Arc::clone(&self.watcher))),
        ));
        *self.auth.lock().await = Some(Arc::clone(&watched));
        Ok(watched)
    }

    /// Opens the cache of the online-only folders if that was not possible before, for example
    /// because its drive was not connected or the disk was full. Returns whether it is open.
    pub(in crate::daemon) async fn ensure_online_cache(&self) -> bool {
        let Some(engine) = self.current_engine().await else {
            return false;
        };
        let mut cache = self.hydration.lock().await;
        if cache.is_some() {
            return true;
        }
        match open_online_cache(&self.paths, &self.store, &engine, &self.hydration_config) {
            Ok(opened) => {
                *cache = Some(opened);
                self.online_cache_reported.store(false, Ordering::Relaxed);
                true
            }
            Err(err) => {
                drop(cache);
                if !self.online_cache_reported.swap(true, Ordering::Relaxed) {
                    self.report_missing_online_cache(&err).await;
                }
                false
            }
        }
    }

    async fn report_missing_online_cache(&self, err: &HydrationError) {
        tracing::error!(error = %err, "cannot open the cache of the online-only folders");
        let roots = self.store.list_sync_roots().unwrap_or_default();
        let is_online = |mode| mode == SyncMode::OnlineOnly;
        if !roots.iter().any(|r| r.enabled && is_online(r.sync_mode)) {
            return;
        }
        let settings = self.store.load_hydration_settings(&self.paths);
        let place = settings.map_or_else(
            |_| "its cache folder".to_string(),
            |s| s.cache_dir.display().to_string(),
        );
        self.notifier
            .notify(
                "OpenBoxSync: Online-Only Folders Unavailable",
                &format!(
                    "Cannot use {place} ({err}). Other folders keep syncing, and the online-only \
                     folders come back by themselves once this works again."
                ),
                NotificationUrgency::Critical,
            )
            .await;
    }
}
