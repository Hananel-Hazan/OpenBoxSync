//! Native Windows Cloud Files API (`CfApi`) sync-root provider layered atop
//! [`openboxsync_core::virtual_fs::VirtualFsCore`] and [`HydrationCacheManager`].
//!
//! Submodules:
//! - [`sync`]: root/folder placeholder sync, startup & idle reconciliation, ignore-rule refresh,
//!   and offline-move replay.
//! - [`callbacks`]: `cldflt.sys` callback table, RAII fetch cleanup, and safe delete/rename/close
//!   handlers.
//! - [`watcher`]: root-level `ReadDirectoryChangesW` watcher detecting new local files, new local
//!   subfolders, `.boxignore` changes, and Microsoft Office / Notepad++ atomic temp-rename saves.

#![cfg(windows)]

pub(crate) mod callbacks;
pub(crate) mod sync;
pub(crate) mod watcher;

use super::ffi;
use crate::notifications::{NotificationUrgency, Notifier};
use async_trait::async_trait;
use openboxsync_core::box_api::{BoxApiClient, BoxApiError, BoxEntry};
use openboxsync_core::db::{StateStore, SyncRoot};
use openboxsync_core::hydration::{
    DirtyFlushOutcome, HydrationCacheManager, RemoteFileSpec, UploadObserver,
};
use openboxsync_core::ignore::{IgnoreFilter, BOXIGNORE_FILENAME};
use openboxsync_core::ipc::PathBadgeStatus;
use openboxsync_core::platform::{
    remove_file_with_lock_retry, strip_windows_extended_prefix_path, to_os_fs_path,
};
use openboxsync_core::startup::{LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::{metadata_mtime_ns, parse_rfc3339_to_system_time};
use openboxsync_core::virtual_fs::{
    current_unix_ns, eval_dir_rollup_in_meta, is_rel_at_or_under, is_windows_atomic_temp_filename,
    join_rel, normalize_rel, split_parent_and_name, ActiveCfFetchRegistry, AtomicSaveTracker,
    CfFileIdentity, CfItemKind, CfPlaceholderPinState, NodeBacking, OnlineOnlyMountConfig,
    PendingOfflineMoveQueue, PreservedCloudIdentity, VirtualFsCore, VIRTUAL_ROOT_NODE_ID,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::Mutex as AsyncMutex;

pub(crate) const FAILED_SAVE_NOTIFY_COOLDOWN: Duration = Duration::from_secs(30);
const INTERNAL_DELETE_SUPPRESS_TTL: Duration = Duration::from_secs(10);

pub(crate) fn box_entry_modified_ns(entry: &BoxEntry) -> i64 {
    entry
        .effective_modified_at()
        .and_then(parse_rfc3339_to_system_time)
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or_else(current_unix_ns)
}

pub(crate) fn is_rel_pinned_in_sets(
    rel_lc: &str,
    pinned_rels: &HashSet<String>,
    pinned_folder_prefixes: &[String],
) -> bool {
    pinned_rels.contains(rel_lc)
        || pinned_folder_prefixes
            .iter()
            .any(|pfx| is_rel_at_or_under(rel_lc, pfx))
}

pub(crate) fn is_internal_root_control_file(rel_path: &str) -> bool {
    let norm = normalize_rel(rel_path);
    norm == ROOT_MARKER_FILENAME
        || norm == LEGACY_ROOT_MARKER_FILENAME
        || norm == BOXIGNORE_FILENAME
}

/// Active per-root Windows Cloud Files API (`CfApi`) provider owning shared [`VirtualFsCore`] state.
pub struct CfApiSyncRootProvider {
    pub root: SyncRoot,
    /// Canonical long Windows path (8.3 short components expanded, `\\?\` stripped) matching
    /// `cldflt.sys`'s `VolumeDosName + NormalizedPath`.
    pub mountpoint: PathBuf,
    pub store: Arc<StateStore>,
    pub client: Arc<BoxApiClient>,
    pub hydration: Arc<HydrationCacheManager>,
    pub notifier: Arc<dyn Notifier>,
    pub core: VirtualFsCore,
    pub ignore_filter: StdRwLock<Arc<IgnoreFilter>>,
    pub atomic_saves: AtomicSaveTracker,
    pub active_fetches: ActiveCfFetchRegistry,
    pub pending_offline_moves: PendingOfflineMoveQueue,
    /// Rel-paths (Unicode lowercased) of placeholders being removed internally by OpenBoxSync
    /// (ignore-rule tightening, remote-delete mirror, withdrawn-upload hide) so `NOTIFY_DELETE`
    /// and `NOTIFY_DELETE_COMPLETION` never echo them back to Box as cloud deletions.
    suppressed_internal_deletes: StdMutex<HashMap<String, (Option<String>, Instant)>>,
    /// Serializes top-down Box folder creation when uploading files inside new local subfolders.
    folder_create_lock: AsyncMutex<()>,
    /// Deduplicates concurrent local-watcher / close-completion upload staging for the exact same
    /// `(len, mtime_ns)` snapshot of a relative path (Unicode lowercased) while an upload is in
    /// flight, while still immediately staging any subsequent edit that changes `(len, mtime_ns)`.
    in_flight_stages: StdMutex<HashMap<String, (u64, i64)>>,
    pub rt_handle: TokioHandle,
}

impl CfApiSyncRootProvider {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root: SyncRoot,
        mountpoint: PathBuf,
        store: Arc<StateStore>,
        client: Arc<BoxApiClient>,
        hydration: Arc<HydrationCacheManager>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
        rt_handle: TokioHandle,
    ) -> Arc<Self> {
        // Canonicalize so Windows 8.3 short paths (e.g. `C:\Users\ALEXSM~1\...`) expand to the
        // exact long path that `cldflt.sys` supplies in `CF_CALLBACK_INFO.NormalizedPath`.
        let clean_mp = fs::canonicalize(&mountpoint)
            .map(|p| strip_windows_extended_prefix_path(&p))
            .unwrap_or_else(|_| strip_windows_extended_prefix_path(&mountpoint));
        let initial_boxignore = fs::read_to_string(clean_mp.join(BOXIGNORE_FILENAME)).ok();
        let initial_ignore = store
            .load_online_root_ignore_filter(root.id, initial_boxignore.as_deref())
            .map(Arc::new)
            .ok()
            .or(shared_global_ignore)
            .unwrap_or_else(|| Arc::new(IgnoreFilter::empty()));
        let core = VirtualFsCore::new(&store, root.id, &root.box_folder_id, config);

        Arc::new(Self {
            root,
            mountpoint: clean_mp,
            store,
            client,
            hydration,
            notifier,
            core,
            ignore_filter: StdRwLock::new(initial_ignore),
            atomic_saves: AtomicSaveTracker::default(),
            active_fetches: ActiveCfFetchRegistry::new(),
            pending_offline_moves: PendingOfflineMoveQueue::default(),
            suppressed_internal_deletes: StdMutex::new(HashMap::new()),
            folder_create_lock: AsyncMutex::new(()),
            in_flight_stages: StdMutex::new(HashMap::new()),
            rt_handle,
        })
    }

    pub(crate) fn suppress_internal_delete(&self, rel_path: &str, box_id: Option<&str>) {
        let key = normalize_rel(rel_path).to_lowercase();
        if key.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .suppressed_internal_deletes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, (_, ts)| now.duration_since(*ts) <= INTERNAL_DELETE_SUPPRESS_TTL);
        guard.insert(key, (box_id.map(str::to_string), now));
    }

    pub(crate) fn is_internal_delete_suppressed(
        &self,
        rel_path: &str,
        box_id: Option<&str>,
    ) -> bool {
        let key = normalize_rel(rel_path).to_lowercase();
        if key.is_empty() {
            return false;
        }
        let now = Instant::now();
        let mut guard = self
            .suppressed_internal_deletes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, (_, ts)| now.duration_since(*ts) <= INTERNAL_DELETE_SUPPRESS_TTL);
        guard
            .get(&key)
            .is_some_and(|(rec_id, _)| match (rec_id.as_deref(), box_id) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            })
    }

    pub(crate) fn is_pending_offline_move_for(
        &self,
        rel_path: &str,
        identity: Option<&CfFileIdentity>,
    ) -> bool {
        identity.is_some_and(|i| self.pending_offline_moves.has_pending_for_box_id(&i.box_id))
            || self.pending_offline_moves.has_pending_target_rel(rel_path)
    }

    pub fn current_ignore_filter(&self) -> Arc<IgnoreFilter> {
        self.ignore_filter
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn refresh_overlay(&self) {
        self.core.refresh_overlay(&self.store);
    }

    pub async fn update_max_metadata_entries(&self, max_entries: usize) {
        let mut meta = self.core.meta.lock().await;
        let _ = meta.set_max_entries(max_entries);
    }

    pub async fn cached_inode_count(&self) -> usize {
        self.core.meta.lock().await.inodes.len()
    }

    pub fn local_path_for_rel(&self, rel_path: &str) -> PathBuf {
        let norm = normalize_rel(rel_path);
        if norm.is_empty() {
            return self.mountpoint.clone();
        }
        let mut out = self.mountpoint.clone();
        for part in norm.split('/').filter(|s| !s.is_empty()) {
            out.push(part);
        }
        out
    }

    pub async fn cancel_hydration(&self, box_file_id: &str) -> bool {
        let cancelled_reg = self.active_fetches.cancel_by_box_file_id(box_file_id);
        let cancelled_prog = self.core.progress.cancel_file(box_file_id).is_some();
        cancelled_reg || cancelled_prog
    }

    async fn sync_uploaded_entry_to_placeholder(&self, rel_path: &str, entry: &BoxEntry) {
        let norm = normalize_rel(rel_path);
        if norm.is_empty() {
            return;
        }
        let parent_box_id = entry
            .parent
            .as_ref()
            .map(|p| p.id.clone())
            .unwrap_or_else(|| self.root.box_folder_id.clone());
        let mod_ns = box_entry_modified_ns(entry);
        let sz = entry.size.unwrap_or(0);
        let content_modified_at = entry.effective_modified_at().map(str::to_string);
        let ident = CfFileIdentity {
            sync_root_id: self.root.id,
            kind: CfItemKind::File,
            box_id: entry.id.clone(),
            parent_box_id: parent_box_id.clone(),
            rel_path: norm.clone(),
            size: sz,
            etag: entry.etag.clone(),
            sha1: entry.sha1.clone(),
            content_modified_at: content_modified_at.clone(),
        };
        let encoded = ident.encode();
        let full = self.local_path_for_rel(&norm);
        let _ = tokio::task::spawn_blocking(move || {
            let _ = ffi::update_placeholder_metadata(&full, &encoded, sz, mod_ns, true);
        })
        .await;

        let (parent_rel, leaf_name) = split_parent_and_name(&norm);
        let mut meta = self.core.meta.lock().await;
        let parent_ino = meta
            .by_box_id
            .get(&parent_box_id)
            .copied()
            .or_else(|| meta.by_rel_path.get(&normalize_rel(parent_rel)).copied())
            .unwrap_or(VIRTUAL_ROOT_NODE_ID);
        meta.upsert_node(
            parent_ino,
            leaf_name.to_string(),
            norm,
            NodeBacking::RemoteFile {
                box_id: entry.id.clone(),
                parent_box_id,
                size: sz,
                sha1: entry.sha1.clone(),
                etag: entry.etag.clone(),
                content_modified_at,
                modified_ns: mod_ns,
            },
        );
    }

    pub async fn resolve_box_item_for_rel_path(
        &self,
        rel_path: &str,
    ) -> Result<openboxsync_core::virtual_fs::ResolvedVirtualBoxItem, i32> {
        let norm = normalize_rel(rel_path);
        if norm.is_empty() {
            return Ok(openboxsync_core::virtual_fs::ResolvedVirtualBoxItem {
                box_id: self.root.box_folder_id.clone(),
                parent_box_id: None,
                name: self.root.name.clone(),
                is_dir: true,
                is_local_dirty_only: false,
            });
        }
        let full = self.local_path_for_rel(&norm);
        let norm_for_snap = norm.clone();
        let snap = tokio::task::spawn_blocking(move || {
            ffi::query_placeholder_snapshot(&full, &norm_for_snap)
        })
        .await
        .map_err(|_| 5i32)?
        .map_err(|_| 2i32)?;

        let display_name = norm
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.root.name)
            .to_string();

        if let Some(ident) = snap.identity {
            return Ok(openboxsync_core::virtual_fs::ResolvedVirtualBoxItem {
                box_id: ident.box_id,
                parent_box_id: (!ident.parent_box_id.is_empty()).then_some(ident.parent_box_id),
                name: display_name,
                is_dir: snap.is_dir,
                is_local_dirty_only: false,
            });
        }

        // Fallback to in-memory `MetadataTable` if present (0 B hydration).
        let meta = self.core.meta.lock().await;
        if let Some(&ino) = meta.by_rel_path.get(&norm) {
            if let Some(rec) = meta.get(ino).filter(|r| !r.unlinked) {
                match &rec.backing {
                    NodeBacking::RemoteFolder { box_id, .. } => {
                        return Ok(openboxsync_core::virtual_fs::ResolvedVirtualBoxItem {
                            box_id: box_id.clone(),
                            parent_box_id: None,
                            name: display_name,
                            is_dir: true,
                            is_local_dirty_only: false,
                        });
                    }
                    NodeBacking::RemoteFile {
                        box_id,
                        parent_box_id,
                        ..
                    } => {
                        return Ok(openboxsync_core::virtual_fs::ResolvedVirtualBoxItem {
                            box_id: box_id.clone(),
                            parent_box_id: Some(parent_box_id.clone()),
                            name: display_name,
                            is_dir: false,
                            is_local_dirty_only: false,
                        });
                    }
                    NodeBacking::LocalDirtyOnlyFile { parent_box_id } => {
                        return Ok(openboxsync_core::virtual_fs::ResolvedVirtualBoxItem {
                            box_id: String::new(),
                            parent_box_id: Some(parent_box_id.clone()),
                            name: display_name,
                            is_dir: false,
                            is_local_dirty_only: true,
                        });
                    }
                    _ => {}
                }
            }
        }
        Err(2i32)
    }

    pub async fn query_rel_path_badge(
        &self,
        rel_path: &str,
    ) -> Result<(PathBadgeStatus, bool, bool, Option<String>), i32> {
        let norm = normalize_rel(rel_path);
        let full = self.local_path_for_rel(&norm);
        if norm.is_empty() {
            let pinned = self
                .core
                .overlay
                .is_item_pinned(Some(&self.root.box_folder_id), "");
            let meta = self.core.meta.lock().await;
            let (_, _, pinned_rows) = self.core.overlay.snapshot_by_prefix("");
            let resident = self.hydration.resident_clean_bytes_by_file_id();
            let status = eval_dir_rollup_in_meta(
                &meta,
                VIRTUAL_ROOT_NODE_ID,
                "",
                pinned,
                &pinned_rows,
                &resident,
            );
            return Ok((status, pinned, true, None));
        }

        let snap =
            tokio::task::spawn_blocking(move || ffi::query_placeholder_snapshot(&full, &norm))
                .await
                .map_err(|_| 5i32)?
                .map_err(|_| 2i32)?;

        let box_id = snap.identity.as_ref().map(|i| i.box_id.as_str());
        let is_pinned = self.core.overlay.is_item_pinned(box_id, &snap.rel_path)
            || snap.pin_state == CfPlaceholderPinState::Pinned;
        let has_dirty = self.core.overlay.get_dirty_by_rel(&snap.rel_path).is_some()
            || !snap.in_sync
            || snap.modified_data_size > 0;
        let rejected = self.core.overlay.get_rejected_by_rel(&snap.rel_path);

        if let Some(rej) = rejected {
            return Ok((
                PathBadgeStatus::Error,
                is_pinned,
                snap.is_dir,
                Some(rej.message),
            ));
        }
        if let Some(bid) = box_id {
            if self.core.progress.is_in_progress(bid) {
                return Ok((PathBadgeStatus::Syncing, is_pinned, snap.is_dir, None));
            }
        }
        if has_dirty {
            return Ok((PathBadgeStatus::Syncing, is_pinned, snap.is_dir, None));
        }
        if is_pinned || (!snap.is_dir && snap.on_disk_data_size > 0) {
            return Ok((PathBadgeStatus::Offline, is_pinned, snap.is_dir, None));
        }
        Ok((PathBadgeStatus::OnlineOnly, false, snap.is_dir, None))
    }

    pub async fn query_rel_path_badges(
        &self,
        rel_paths: &[&str],
    ) -> Vec<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>> {
        let mut out = Vec::with_capacity(rel_paths.len());
        for rel in rel_paths {
            out.push(self.query_rel_path_badge(rel).await);
        }
        out
    }

    pub async fn set_rel_path_pinned(
        &self,
        rel_path: &str,
        pinned: bool,
    ) -> Result<(PathBadgeStatus, bool, bool), i32> {
        let norm = normalize_rel(rel_path);
        let full = self.local_path_for_rel(&norm);
        let full_for_snap = full.clone();
        let norm_for_snap = norm.clone();
        let snap = tokio::task::spawn_blocking(move || {
            ffi::query_placeholder_snapshot(&full_for_snap, &norm_for_snap)
        })
        .await
        .map_err(|_| 5i32)?
        .map_err(|_| 2i32)?;

        if snap.is_dir {
            let folder_id = snap
                .identity
                .as_ref()
                .map(|i| i.box_id.clone())
                .unwrap_or_else(|| {
                    if norm.is_empty() {
                        self.root.box_folder_id.clone()
                    } else {
                        String::new()
                    }
                });
            if pinned {
                if !folder_id.is_empty() {
                    let _ = self
                        .hydration
                        .pin_folder_offline(self.root.id, &folder_id, &norm);
                }
            } else {
                let _ = self.hydration.unpin_subtree(self.root.id, &norm).await;
            }
            let full_pin = full.clone();
            let norm_log = norm.clone();
            let root_id = self.root.id;
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = ffi::set_pin_state(&full_pin, pinned, true) {
                    tracing::warn!(
                        root_id,
                        rel_path = %norm_log,
                        pinned,
                        error = %err,
                        "CfSetPinState failed for directory"
                    );
                }
                ffi::notify_explorer_path_changed(&full_pin, true);
            })
            .await;
            self.refresh_overlay();
            let status = if pinned {
                PathBadgeStatus::Offline
            } else {
                PathBadgeStatus::OnlineOnly
            };
            return Ok((status, pinned, true));
        }

        let Some(ident) = snap.identity else {
            return Err(2i32);
        };
        let Some(mut spec) = ident.to_remote_file_spec() else {
            return Err(2i32);
        };
        if spec.rel_path.is_empty() && !norm.is_empty() {
            spec.rel_path = norm.clone();
        }

        if pinned {
            self.hydration
                .pin_file_offline(&spec)
                .await
                .map_err(|_| 5i32)?;
            let full_pin = full.clone();
            let norm_log = norm.clone();
            let root_id = self.root.id;
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = ffi::set_pin_state(&full_pin, true, false) {
                    tracing::warn!(
                        root_id,
                        rel_path = %norm_log,
                        error = %err,
                        "CfSetPinState(Pinned) failed for file"
                    );
                }
                if let Err(err) = ffi::hydrate_placeholder(&full_pin) {
                    tracing::warn!(
                        root_id,
                        rel_path = %norm_log,
                        error = %err,
                        "CfHydratePlaceholder failed for pinned file"
                    );
                }
                ffi::notify_explorer_path_changed(&full_pin, false);
            })
            .await;
            self.refresh_overlay();
            Ok((PathBadgeStatus::Offline, true, false))
        } else {
            let _ = self
                .hydration
                .unpin_item(self.root.id, &spec.box_file_id)
                .await;
            let full_unpin = full.clone();
            let norm_log = norm.clone();
            let root_id = self.root.id;
            let dirty_exists = self.core.overlay.get_dirty_by_rel(&norm).is_some();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = ffi::set_pin_state(&full_unpin, false, false) {
                    tracing::warn!(
                        root_id,
                        rel_path = %norm_log,
                        error = %err,
                        "CfSetPinState(Unpinned) failed for file"
                    );
                }
                if !dirty_exists {
                    if let Err(err) = ffi::dehydrate_placeholder(&full_unpin) {
                        tracing::debug!(
                            root_id,
                            rel_path = %norm_log,
                            error = %err,
                            "CfDehydratePlaceholder skipped after unpin"
                        );
                    }
                }
                ffi::notify_explorer_path_changed(&full_unpin, false);
            })
            .await;
            self.refresh_overlay();
            let status = if dirty_exists {
                PathBadgeStatus::Syncing
            } else {
                PathBadgeStatus::OnlineOnly
            };
            Ok((status, false, false))
        }
    }

    pub(crate) async fn resolve_parent_box_id(&self, parent_rel: &str) -> Option<String> {
        let p_rel = normalize_rel(parent_rel);
        if p_rel.is_empty() {
            return Some(self.root.box_folder_id.clone());
        }
        {
            let meta = self.core.meta.lock().await;
            if let Some(&ino) = meta.by_rel_path.get(&p_rel) {
                if let Some(NodeBacking::RemoteFolder { box_id, .. }) =
                    meta.get(ino).filter(|r| !r.unlinked).map(|r| &r.backing)
                {
                    return Some(box_id.clone());
                }
            }
        }
        let p_full = self.local_path_for_rel(&p_rel);
        tokio::task::spawn_blocking(move || {
            ffi::query_placeholder_snapshot(&p_full, &p_rel)
                .ok()
                .and_then(|s| s.identity)
                .filter(|i| i.kind == CfItemKind::Folder && !i.box_id.is_empty())
                .map(|i| i.box_id)
        })
        .await
        .ok()
        .flatten()
    }

    /// Ensures every ancestor folder in `folder_rel` exists on Box and is converted to an in-sync
    /// `CfApi` folder placeholder so files created inside brand-new local subfolders upload into
    /// their exact target folder instead of falling back to the sync root.
    pub(crate) async fn ensure_remote_folder_chain(
        &self,
        folder_rel: &str,
    ) -> Result<String, BoxApiError> {
        let norm_target = normalize_rel(folder_rel);
        if norm_target.is_empty() {
            return Ok(self.root.box_folder_id.clone());
        }
        if let Some(existing) = self.resolve_parent_box_id(&norm_target).await {
            return Ok(existing);
        }

        let _create_guard = self.folder_create_lock.lock().await;
        let mut cur_parent_id = self.root.box_folder_id.clone();
        let mut cur_rel = String::new();

        for segment in norm_target.split('/').filter(|s| !s.is_empty()) {
            let next_rel = join_rel(&cur_rel, segment);
            if let Some(existing) = self.resolve_parent_box_id(&next_rel).await {
                cur_parent_id = existing;
                cur_rel = next_rel;
                continue;
            }

            let (folder_id, folder_etag, mod_ns) =
                match self.client.create_folder(&cur_parent_id, segment).await {
                    Ok(entry) => {
                        let ns = box_entry_modified_ns(&entry);
                        (entry.id, entry.etag, ns)
                    }
                    Err(BoxApiError::Conflict { ref conflicts, .. }) => {
                        if let Some(existing_conflict) = conflicts
                            .iter()
                            .find(|c| c.item_type == "folder" && !c.id.is_empty())
                        {
                            (existing_conflict.id.clone(), None, current_unix_ns())
                        } else {
                            let items = self.client.list_all_folder_items(&cur_parent_id).await?;
                            let seg_lc = segment.to_lowercase();
                            let found = items
                                .into_iter()
                                .find(|e| {
                                    e.item_type == "folder" && e.name.to_lowercase() == seg_lc
                                })
                                .ok_or_else(|| BoxApiError::NotFound(next_rel.clone()))?;
                            let ns = box_entry_modified_ns(&found);
                            (found.id, found.etag, ns)
                        }
                    }
                    Err(err) => return Err(err),
                };

            let ident = CfFileIdentity::folder(
                self.root.id,
                &folder_id,
                &cur_parent_id,
                &next_rel,
                folder_etag.clone(),
            );
            let ident_bytes = ident.encode();
            let dir_full = self.local_path_for_rel(&next_rel);
            let rel_for_snap = next_rel.clone();
            let root_id = self.root.id;
            let _ = tokio::task::spawn_blocking(move || {
                if !to_os_fs_path(&dir_full).is_dir() {
                    return;
                }
                let is_ph = ffi::query_placeholder_snapshot(&dir_full, &rel_for_snap)
                    .map(|s| s.is_placeholder)
                    .unwrap_or(false);
                if is_ph {
                    if let Err(err) =
                        ffi::update_placeholder_metadata(&dir_full, &ident_bytes, 0, mod_ns, true)
                    {
                        tracing::debug!(
                            root_id,
                            rel_path = %rel_for_snap,
                            error = %err,
                            "CfUpdatePlaceholder failed for remote folder chain"
                        );
                    }
                } else if let Err(err) = ffi::convert_to_placeholder(&dir_full, &ident_bytes, true)
                {
                    tracing::debug!(
                        root_id,
                        rel_path = %rel_for_snap,
                        error = %err,
                        "CfConvertToPlaceholder failed for new local folder"
                    );
                }
                ffi::notify_explorer_path_changed(&dir_full, true);
            })
            .await;

            {
                let mut meta = self.core.meta.lock().await;
                let parent_ino = meta
                    .by_box_id
                    .get(&cur_parent_id)
                    .copied()
                    .or_else(|| meta.by_rel_path.get(&cur_rel).copied())
                    .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                meta.upsert_node(
                    parent_ino,
                    segment.to_string(),
                    next_rel.clone(),
                    NodeBacking::RemoteFolder {
                        box_id: folder_id.clone(),
                        etag: folder_etag,
                        modified_ns: mod_ns,
                    },
                );
            }

            cur_parent_id = folder_id;
            cur_rel = next_rel;
        }

        Ok(cur_parent_id)
    }

    pub async fn flush_dirty_rel_path(self: &Arc<Self>, rel_path: &str) -> bool {
        let norm_rel = normalize_rel(rel_path);
        let full_path = self.local_path_for_rel(&norm_rel);
        let full_meta = full_path.clone();
        let pre_disk = tokio::task::spawn_blocking(move || {
            fs::metadata(to_os_fs_path(&full_meta))
                .ok()
                .map(|m| (m.len(), metadata_mtime_ns(&m).unwrap_or(0)))
        })
        .await
        .ok()
        .flatten();
        self.flush_dirty_rel_path_with_snapshot(&norm_rel, &full_path, pre_disk)
            .await
    }

    async fn flush_dirty_rel_path_with_snapshot(
        self: &Arc<Self>,
        norm_rel: &str,
        full_owned: &Path,
        pre_disk: Option<(u64, i64)>,
    ) -> bool {
        let (parent_rel, _) = split_parent_and_name(norm_rel);
        let parent_box_id = match self.resolve_parent_box_id(parent_rel).await {
            Some(pid) => pid,
            None => match self.ensure_remote_folder_chain(parent_rel).await {
                Ok(pid) => pid,
                Err(err) => {
                    tracing::debug!(
                        root_id = self.root.id,
                        rel_path = %norm_rel,
                        parent_rel,
                        error = %err,
                        "deferring Windows CfApi upload because parent folder is not yet on Box"
                    );
                    return false;
                }
            },
        };

        match self
            .hydration
            .flush_dirty_file(self.root.id, norm_rel)
            .await
        {
            Ok(DirtyFlushOutcome::Uploaded { entry, .. }) => {
                let still_dirty = self
                    .store
                    .get_dirty_staging_by_rel_path(self.root.id, norm_rel)
                    .ok()
                    .flatten()
                    .is_some();
                let effective_parent_id = entry
                    .parent
                    .as_ref()
                    .map(|p| p.id.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(parent_box_id);
                let mod_ns = box_entry_modified_ns(&entry);
                let new_size = entry.size.unwrap_or(0);
                let ident = CfFileIdentity::file(
                    self.root.id,
                    &entry.id,
                    &effective_parent_id,
                    norm_rel,
                    new_size,
                    entry.etag.clone(),
                    entry.sha1.clone(),
                    entry.effective_modified_at().map(str::to_string),
                );
                let ident_bytes = ident.encode();
                let path_for_upd = full_owned.to_path_buf();
                let rel_for_upd = norm_rel.to_string();
                let root_id = self.root.id;
                let _ = tokio::task::spawn_blocking(move || {
                    let cur_disk = fs::metadata(to_os_fs_path(&path_for_upd))
                        .ok()
                        .map(|m| (m.len(), metadata_mtime_ns(&m).unwrap_or(0)));
                    let modified_since_stage = still_dirty
                        || match (pre_disk, cur_disk) {
                            (Some((pre_len, pre_mtime)), Some((cur_len, cur_mtime))) => {
                                pre_len != cur_len || pre_mtime != cur_mtime
                            }
                            (_, None) => true,
                            _ => false,
                        };
                    if modified_since_stage {
                        tracing::debug!(
                            root_id,
                            rel_path = %rel_for_upd,
                            "skipping CfApi IN_SYNC mark because file was edited again during upload"
                        );
                        return;
                    }
                    let is_placeholder =
                        ffi::query_placeholder_snapshot(&path_for_upd, &rel_for_upd)
                            .map(|s| s.is_placeholder)
                            .unwrap_or(false);
                    if is_placeholder {
                        if let Err(err) = ffi::update_placeholder_metadata(
                            &path_for_upd,
                            &ident_bytes,
                            new_size,
                            mod_ns,
                            true,
                        ) {
                            tracing::warn!(
                                root_id,
                                rel_path = %rel_for_upd,
                                error = %err,
                                "CfUpdatePlaceholder failed after upload"
                            );
                        }
                    } else if let Err(err) =
                        ffi::convert_to_placeholder(&path_for_upd, &ident_bytes, true)
                    {
                        tracing::warn!(
                            root_id,
                            rel_path = %rel_for_upd,
                            error = %err,
                            "CfConvertToPlaceholder failed after upload"
                        );
                    }
                    ffi::notify_explorer_path_changed(&path_for_upd, false);
                })
                .await;
                self.refresh_overlay();
                true
            }
            Ok(DirtyFlushOutcome::ReadOnlyPreserved {
                preserved_rel_path, ..
            }) => {
                tracing::warn!(
                    root_id = self.root.id,
                    rel_path = %norm_rel,
                    preserved_rel_path = %preserved_rel_path,
                    "Windows CfApi upload hit read-only Box folder; preserved local edits"
                );
                self.notifier.notify_dedup(
                    &format!("ro:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "Saved Local Copy (Read-Only Box Folder)",
                    &format!(
                        "'{norm_rel}' is read-only on Box; preserved your edits locally as '{preserved_rel_path}'."
                    ),
                    NotificationUrgency::Normal,
                );
                self.refresh_overlay();
                false
            }
            Ok(DirtyFlushOutcome::Conflict { message, .. }) => {
                tracing::warn!(
                    root_id = self.root.id,
                    rel_path = %norm_rel,
                    message = %message,
                    "Windows CfApi upload preserved conflict copy"
                );
                self.notifier.notify_dedup(
                    &format!("conflict:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "File Conflict Preserved",
                    &message,
                    NotificationUrgency::Normal,
                );
                self.refresh_overlay();
                false
            }
            Ok(DirtyFlushOutcome::Rejected { message, .. }) => {
                tracing::warn!(
                    root_id = self.root.id,
                    rel_path = %norm_rel,
                    message = %message,
                    "Windows CfApi upload rejected by Box"
                );
                self.notifier.notify_dedup(
                    &format!("reject:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "Could Not Upload Online-Only Edit",
                    &message,
                    NotificationUrgency::Normal,
                );
                self.refresh_overlay();
                false
            }
            Ok(DirtyFlushOutcome::SkippedOpenHandle) => {
                self.refresh_overlay();
                false
            }
            Err(err) => {
                tracing::debug!(
                    root_id = self.root.id,
                    rel_path = %norm_rel,
                    error = %err,
                    "deferred Windows CfApi dirty upload (staged copy stays locked on disk)"
                );
                self.refresh_overlay();
                false
            }
        }
    }

    pub(crate) async fn stage_local_file_for_upload(
        self: &Arc<Self>,
        full_path: &Path,
        rel_path: &str,
        identity_opt: Option<CfFileIdentity>,
        preserved_opt: Option<PreservedCloudIdentity>,
    ) {
        let norm_rel = normalize_rel(rel_path);
        let (parent_rel, name) = split_parent_and_name(&norm_rel);
        if norm_rel.is_empty()
            || is_internal_root_control_file(&norm_rel)
            || is_windows_atomic_temp_filename(name)
            || self
                .current_ignore_filter()
                .should_ignore_local(&norm_rel, false)
        {
            return;
        }
        let os_full = to_os_fs_path(full_path);
        let Ok(initial_meta) = fs::metadata(&os_full) else {
            return;
        };
        if !initial_meta.is_file() {
            return;
        }
        let initial_sig = (
            initial_meta.len(),
            metadata_mtime_ns(&initial_meta).unwrap_or(0),
        );
        let stage_key = norm_rel.to_lowercase();
        {
            let mut guard = self
                .in_flight_stages
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.get(&stage_key).copied() == Some(initial_sig) {
                return;
            }
            guard.insert(stage_key.clone(), initial_sig);
        }

        struct InFlightStageGuard {
            provider: Arc<CfApiSyncRootProvider>,
            key: String,
            sig: (u64, i64),
        }
        impl Drop for InFlightStageGuard {
            fn drop(&mut self) {
                let mut guard = self
                    .provider
                    .in_flight_stages
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if guard.get(&self.key).copied() == Some(self.sig) {
                    guard.remove(&self.key);
                }
            }
        }
        let stage_guard = InFlightStageGuard {
            provider: Arc::clone(self),
            key: stage_key,
            sig: initial_sig,
        };

        // Preserve box_file_id + base_etag + base_sha1 from placeholder identity, from a recent
        // Microsoft Office / Notepad++ atomic temp-rename or delete+recreate save, OR from an
        // active non-unlinked remote file record in `MetadataTable` (covers `MoveFileExW` atomic
        // overwrites where `cldflt.sys` skips `NOTIFY_RENAME` on the replaced target).
        let mut preserved = preserved_opt.or_else(|| {
            if identity_opt.is_none() {
                self.atomic_saves
                    .take_preserved_identity_for_target(&norm_rel)
            } else {
                None
            }
        });
        if identity_opt.is_none() && preserved.is_none() {
            let meta = self.core.meta.lock().await;
            let ino_opt = meta.by_rel_path.get(&norm_rel).copied().or_else(|| {
                let target_lc = norm_rel.to_lowercase();
                meta.by_rel_path
                    .iter()
                    .find(|(k, _)| k.to_lowercase() == target_lc)
                    .map(|(_, &ino)| ino)
            });
            preserved = ino_opt
                .and_then(|ino| meta.get(ino))
                .filter(|rec| !rec.unlinked)
                .and_then(|rec| match &rec.backing {
                    NodeBacking::RemoteFile {
                        box_id,
                        parent_box_id,
                        etag,
                        sha1,
                        ..
                    } => Some(PreservedCloudIdentity {
                        box_file_id: box_id.clone(),
                        parent_box_id: parent_box_id.clone(),
                        base_etag: etag.clone(),
                        base_sha1: sha1.clone(),
                        recorded_at: Instant::now(),
                    }),
                    _ => None,
                });
        }
        let parent_box_id = match identity_opt
            .as_ref()
            .map(|i| i.parent_box_id.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| preserved.as_ref().map(|p| p.parent_box_id.clone()))
        {
            Some(pid) => pid,
            None => match self.resolve_parent_box_id(parent_rel).await {
                Some(pid) => pid,
                None => match self.ensure_remote_folder_chain(parent_rel).await {
                    Ok(pid) => pid,
                    Err(err) => {
                        tracing::debug!(
                            root_id = self.root.id,
                            rel_path = %norm_rel,
                            parent_rel,
                            error = %err,
                            "deferring Windows CfApi stage because parent folder could not be created on Box yet"
                        );
                        return;
                    }
                },
            },
        };

        let target_spec: Option<RemoteFileSpec> = identity_opt
            .as_ref()
            .and_then(CfFileIdentity::to_remote_file_spec)
            .map(|mut s| {
                if s.rel_path.is_empty() {
                    s.rel_path = norm_rel.clone();
                }
                s
            })
            .or_else(|| {
                preserved.map(|p| RemoteFileSpec {
                    sync_root_id: self.root.id,
                    box_file_id: p.box_file_id,
                    parent_box_id: p.parent_box_id,
                    rel_path: norm_rel.clone(),
                    size: fs::metadata(&os_full).map(|m| m.len()).unwrap_or(0),
                    sha1: p.base_sha1,
                    etag: p.base_etag,
                    content_modified_at: None,
                })
            });

        let scratch_res = self.hydration.create_scratch_file(self.root.id).await;
        let Ok(scratch_path) = scratch_res else {
            return;
        };

        let src_copy = os_full.clone();
        let dst_copy = scratch_path.clone();
        let pre_disk = tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
            let meta = fs::metadata(&src_copy)?;
            fs::copy(&src_copy, &dst_copy)?;
            Ok((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
        })
        .await
        .ok()
        .and_then(Result::ok);
        let Some(pre_disk_snap) = pre_disk else {
            let _ = fs::remove_file(&scratch_path);
            return;
        };

        if let Err(err) = self
            .hydration
            .adopt_scratch_into_dirty_staging(
                self.root.id,
                &parent_box_id,
                &norm_rel,
                &scratch_path,
                target_spec.as_ref(),
            )
            .await
        {
            tracing::warn!(
                root_id = self.root.id,
                rel_path = %norm_rel,
                error = %err,
                "failed staging modified Windows CfApi file for upload"
            );
            let _ = fs::remove_file(&scratch_path);
            return;
        }
        self.refresh_overlay();

        // Flush immediately in the background and update placeholder in-sync metadata once uploaded.
        let this = Arc::clone(self);
        let full_owned = full_path.to_path_buf();
        let rel_owned = norm_rel;
        self.rt_handle.spawn(async move {
            let _stage_guard = stage_guard;
            let _ = this
                .flush_dirty_rel_path_with_snapshot(&rel_owned, &full_owned, Some(pre_disk_snap))
                .await;
        });
    }
}

#[async_trait]
impl UploadObserver for CfApiSyncRootProvider {
    async fn uploaded(&self, rel_path: &str, entry: &BoxEntry) {
        self.sync_uploaded_entry_to_placeholder(rel_path, entry)
            .await;
    }

    async fn upload_settled(&self, rel_path: &str, entry: &BoxEntry) {
        self.refresh_overlay();
        self.sync_uploaded_entry_to_placeholder(rel_path, entry)
            .await;
    }

    async fn hide_withdrawn(&self, entry: &BoxEntry) -> bool {
        let rel_opt = {
            let mut meta = self.core.meta.lock().await;
            let shown = meta.by_box_id.get(&entry.id).copied();
            let node = shown.and_then(|ino| meta.get(ino).cloned());
            if node.as_ref().is_some_and(|n| n.open_handles > 0) {
                return false;
            }
            node.map(|n| {
                meta.remove_inode_completely(n.ino);
                n.rel_path
            })
        };
        if let Some(rel) = rel_opt {
            let full = self.local_path_for_rel(&rel);
            let box_id = entry.id.clone();
            self.suppress_internal_delete(&rel, Some(&box_id));
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) {
                    if snap.is_placeholder
                        && snap.in_sync
                        && snap.modified_data_size == 0
                        && snap
                            .identity
                            .as_ref()
                            .is_some_and(|ident| ident.box_id == box_id)
                    {
                        let _ = remove_file_with_lock_retry(&full);
                    }
                }
            })
            .await;
        }
        true
    }
}

#[allow(dead_code)]
fn _assert_provider_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<CfApiSyncRootProvider>();
}
