//! Native Windows Cloud Files API (`CfApi`) sync-root provider layered atop
//! [`openboxsync_core::virtual_fs::VirtualFsCore`] and [`HydrationCacheManager`].
//!
//! Enforces all production Windows guardrails:
//! - Cooperative `CF_CALLBACK_TYPE_CANCEL_FETCH_DATA` abort of in-flight HTTP `Range` downloads.
//! - `CF_CALLBACK_INFO.ProcessInfo` anti-storm guard blocking Windows Defender (`MsMpEng.exe`) and
//!   Windows Search (`SearchProtocolHost.exe`, `SearchIndexer.exe`, `SearchFilterHost.exe`,
//!   `dllhost.exe`) from auto-hydrating large unpinned files.
//! - Microsoft Office / Notepad++ atomic temp-rename version preservation (`box_file_id` +
//!   `base_etag` + `base_sha1`) via [`AtomicSaveTracker`].
//! - Startup unclean-reboot reconciliation (`CfGetPlaceholderInfo` vs SQLite `dirty_staging_files`)
//!   ensuring unsynced local edits are never dehydrated or dropped.
//! - Quiet replaceable Windows Toast notification policy via [`HydrationProgressTracker`] and
//!   [`Notifier::notify_spec`].

#![cfg(windows)]

use super::ffi::{self, CfPlaceholderEntrySpec, CF_STATUS_SUCCESS};
use crate::notifications::{NotificationSpec, NotificationUrgency, Notifier};
use async_trait::async_trait;
use openboxsync_core::box_api::{BoxApiClient, BoxApiError, BoxEntry, BoxEvent};
use openboxsync_core::db::{ItemType, StateStore, SyncRoot};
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
    join_rel, normalize_rel, plan_cfapi_transfer_slices, reconcile_placeholder_on_startup,
    should_reject_cfapi_fetch_for_caller, split_parent_and_name, ActiveCfFetchRegistry,
    AtomicSaveTracker, CfFileIdentity, CfItemKind, CfPlaceholderPinState, HydrationNoticeEvent,
    NodeBacking, OnlineOnlyMountConfig, PendingOfflineMove, PendingOfflineMoveQueue,
    PlaceholderReconcileDecision, PreservedCloudIdentity, VirtualFsCore, VIRTUAL_ROOT_NODE_ID,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle as TokioHandle;
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_CLOUD_FILE_ACCESS_DENIED, STATUS_CLOUD_FILE_IN_USE,
    STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE, STATUS_CLOUD_FILE_PINNED,
    STATUS_CLOUD_FILE_REQUEST_CANCELED, STATUS_CLOUD_FILE_UNSUCCESSFUL,
};
use windows_sys::Win32::Storage::CloudFilters::{
    CF_CALLBACK_FETCH_DATA_FLAG_EXPLICIT_HYDRATION, CF_CALLBACK_INFO, CF_CALLBACK_PARAMETERS,
    CF_CALLBACK_REGISTRATION, CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, CF_CALLBACK_TYPE_FETCH_DATA,
    CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS, CF_CALLBACK_TYPE_NONE, CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,
    CF_CALLBACK_TYPE_NOTIFY_DELETE, CF_CALLBACK_TYPE_NOTIFY_DELETE_COMPLETION,
    CF_CALLBACK_TYPE_NOTIFY_FILE_CLOSE_COMPLETION, CF_CALLBACK_TYPE_NOTIFY_RENAME,
    CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION,
};

const HYDRATION_TRANSIENT_TIMEOUT_MS: i32 = 3000;
const HYDRATION_NOTIFY_PER_FILE_COOLDOWN: Duration = Duration::from_secs(60);
const FAILED_SAVE_NOTIFY_COOLDOWN: Duration = Duration::from_secs(30);
const DELETE_COMPLETION_ATOMIC_SAVE_GRACE: Duration = Duration::from_millis(300);
const CFAPI_TRANSFER_CHUNK_BYTES: u64 = 1024 * 1024; // 1 MiB aligned chunks to cldflt.sys

fn box_entry_modified_ns(entry: &BoxEntry) -> i64 {
    entry
        .effective_modified_at()
        .and_then(parse_rfc3339_to_system_time)
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or_else(current_unix_ns)
}

fn rel_path_from_windows_normalized(
    mountpoint_clean: &Path,
    volume_dos: Option<&str>,
    normalized_path: Option<&str>,
) -> Option<String> {
    let norm = normalized_path.filter(|s| !s.is_empty())?;
    let full_candidate = if let Some(dos) = volume_dos.filter(|s| !s.is_empty()) {
        if norm.starts_with('\\') {
            format!("{dos}{norm}")
        } else if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
            norm.to_string()
        } else {
            format!("{dos}\\{norm}")
        }
    } else {
        norm.to_string()
    };

    let mp_str = mountpoint_clean.to_string_lossy();
    let mp_trimmed = mp_str.trim_end_matches(['\\', '/']);
    let full_lower = full_candidate.to_ascii_lowercase();
    let mp_lower = mp_trimmed.to_ascii_lowercase();
    if let Some(rest) = full_lower.strip_prefix(&mp_lower) {
        let orig_rest = &full_candidate[mp_trimmed.len()..];
        let trimmed = orig_rest.trim_start_matches(['\\', '/']);
        if rest.is_empty() || orig_rest.starts_with('\\') || orig_rest.starts_with('/') {
            return Some(normalize_rel(&trimmed.replace('\\', "/")));
        }
    }
    None
}

fn is_rel_pinned_in_sets(
    rel_lc: &str,
    pinned_rels: &HashSet<String>,
    pinned_folder_prefixes: &[String],
) -> bool {
    pinned_rels.contains(rel_lc)
        || pinned_folder_prefixes
            .iter()
            .any(|pfx| is_rel_at_or_under(rel_lc, pfx))
}

fn is_internal_root_control_file(rel_path: &str) -> bool {
    let norm = normalize_rel(rel_path);
    norm == ROOT_MARKER_FILENAME
        || norm == LEGACY_ROOT_MARKER_FILENAME
        || norm == BOXIGNORE_FILENAME
}

/// Active per-root Windows Cloud Files API (`CfApi`) provider owning shared [`VirtualFsCore`] state.
pub struct CfApiSyncRootProvider {
    pub root: SyncRoot,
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
        let clean_mp = strip_windows_extended_prefix_path(&mountpoint);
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
            rt_handle,
        })
    }

    /// Replays clean placeholder renames/moves recorded while Box was unreachable.
    pub async fn replay_pending_offline_moves(&self) {
        let queued = self.pending_offline_moves.take_all();
        if queued.is_empty() {
            return;
        }
        let mut retry_later = Vec::new();
        for mv in queued {
            let parent_arg = mv.move_parent.then_some(mv.target_parent_box_id.as_str());
            let res = match mv.kind {
                CfItemKind::File => {
                    self.client
                        .move_or_rename_file(
                            &mv.box_id,
                            parent_arg,
                            Some(&mv.target_name),
                            mv.etag.as_deref(),
                        )
                        .await
                }
                CfItemKind::Folder => {
                    self.client
                        .move_or_rename_folder(
                            &mv.box_id,
                            parent_arg,
                            Some(&mv.target_name),
                            mv.etag.as_deref(),
                        )
                        .await
                }
            };
            match res {
                Ok(updated) => {
                    let mod_ns = box_entry_modified_ns(&updated);
                    let sz = updated.size.unwrap_or(mv.size);
                    let content_modified_at = updated
                        .effective_modified_at()
                        .map(str::to_string)
                        .or_else(|| mv.content_modified_at.clone());
                    let ident = CfFileIdentity {
                        sync_root_id: self.root.id,
                        kind: mv.kind,
                        box_id: updated.id.clone(),
                        parent_box_id: mv.target_parent_box_id.clone(),
                        rel_path: mv.target_rel.clone(),
                        size: sz,
                        etag: updated.etag.clone(),
                        sha1: updated.sha1.clone().or_else(|| mv.sha1.clone()),
                        content_modified_at: content_modified_at.clone(),
                    };
                    let encoded = ident.encode();
                    let full = self.local_path_for_rel(&mv.target_rel);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = ffi::update_placeholder_metadata(&full, &encoded, sz, mod_ns, true);
                    })
                    .await;
                    let (dst_parent_rel, leaf_name) = split_parent_and_name(&mv.target_rel);
                    let mut meta = self.core.meta.lock().await;
                    let parent_ino = meta
                        .by_box_id
                        .get(&mv.target_parent_box_id)
                        .copied()
                        .or_else(|| {
                            meta.by_rel_path
                                .get(&normalize_rel(dst_parent_rel))
                                .copied()
                        })
                        .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                    let backing = match mv.kind {
                        CfItemKind::File => NodeBacking::RemoteFile {
                            box_id: updated.id.clone(),
                            parent_box_id: mv.target_parent_box_id.clone(),
                            size: sz,
                            sha1: ident.sha1,
                            etag: updated.etag,
                            content_modified_at,
                            modified_ns: mod_ns,
                        },
                        CfItemKind::Folder => NodeBacking::RemoteFolder {
                            box_id: updated.id.clone(),
                            etag: updated.etag,
                            modified_ns: mod_ns,
                        },
                    };
                    if let Some(src_ino) = meta.by_box_id.get(&mv.box_id).copied() {
                        let prev_rel = meta
                            .get(src_ino)
                            .map(|n| n.rel_path.clone())
                            .unwrap_or_default();
                        meta.rebind_inode_on_rename(
                            src_ino,
                            parent_ino,
                            leaf_name.to_string(),
                            mv.target_rel.clone(),
                            backing,
                        );
                        if mv.kind == CfItemKind::Folder
                            && !prev_rel.is_empty()
                            && prev_rel != mv.target_rel
                        {
                            meta.rewrite_descendant_paths(&prev_rel, &mv.target_rel);
                        }
                    } else {
                        meta.upsert_node(
                            parent_ino,
                            leaf_name.to_string(),
                            mv.target_rel.clone(),
                            backing,
                        );
                    }
                    drop(meta);
                    self.refresh_overlay();
                }
                Err(BoxApiError::NotFound(_) | BoxApiError::Forbidden { .. }) => {
                    tracing::warn!(
                        root_id = self.root.id,
                        box_id = %mv.box_id,
                        target = %mv.target_rel,
                        "dropping permanently rejected Windows CfApi offline move"
                    );
                }
                Err(err) => {
                    tracing::debug!(
                        root_id = self.root.id,
                        box_id = %mv.box_id,
                        target = %mv.target_rel,
                        error = %err,
                        "Windows CfApi offline move still waiting for Box"
                    );
                    retry_later.push(mv);
                }
            }
        }
        self.pending_offline_moves.requeue_front(retry_later);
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

    pub fn callback_table() -> [CF_CALLBACK_REGISTRATION; 10] {
        [
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS,
                Callback: Some(cf_on_fetch_placeholders),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_FETCH_DATA,
                Callback: Some(cf_on_fetch_data),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_CANCEL_FETCH_DATA,
                Callback: Some(cf_on_cancel_fetch_data),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,
                Callback: Some(cf_on_notify_dehydrate),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_DELETE,
                Callback: Some(cf_on_notify_delete),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_DELETE_COMPLETION,
                Callback: Some(cf_on_notify_delete_completion),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_RENAME,
                Callback: Some(cf_on_notify_rename),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION,
                Callback: Some(cf_on_notify_rename_completion),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_FILE_CLOSE_COMPLETION,
                Callback: Some(cf_on_notify_file_close_completion),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NONE,
                Callback: None,
            },
        ]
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

    /// Populates top-level `0 B` placeholders directly inside the sync root directory and populates
    /// [`VirtualFsCore::meta`] so Explorer and `read_dir` see cloud items immediately without
    /// downloading any file bodies.
    pub async fn populate_root_placeholders(&self) {
        match self
            .fetch_and_cache_folder_specs("", &self.root.box_folder_id)
            .await
        {
            Ok(specs) => {
                let base_dir = self.mountpoint.clone();
                let res = tokio::task::spawn_blocking(move || {
                    ffi::create_placeholders(&base_dir, &specs)
                })
                .await;
                if let Ok(Err(err)) = res {
                    tracing::debug!(
                        root_id = self.root.id,
                        error = %err,
                        "initial CfCreatePlaceholders on sync root reported error"
                    );
                }
            }
            Err(err) => {
                tracing::debug!(
                    root_id = self.root.id,
                    error = %err,
                    "initial remote folder listing for CfApi root skipped"
                );
            }
        }
    }

    /// Reconciles on-disk placeholders against SQLite `dirty_staging_files` and `pinned_online_items`
    /// on daemon startup (recovering safely from crashes or unclean reboots without ever dehydrating
    /// or dropping unsynced local edits).
    pub async fn reconcile_startup_placeholders(self: &Arc<Self>) {
        let mountpoint = self.mountpoint.clone();
        let store = Arc::clone(&self.store);
        let root_id = self.root.id;
        let idle_evict_secs = self.hydration.settings().await.idle_evict_secs;

        let to_stage_and_upload = tokio::task::spawn_blocking(move || {
            let dirty_rows = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default();
            let dirty_rels: HashSet<String> = dirty_rows
                .iter()
                .map(|r| normalize_rel(&r.rel_path).to_ascii_lowercase())
                .collect();
            let pinned_rows = store
                .list_pinned_items_for_root(root_id)
                .unwrap_or_default();
            let pinned_rels: HashSet<String> = pinned_rows
                .iter()
                .map(|r| normalize_rel(&r.rel_path).to_ascii_lowercase())
                .collect();
            let pinned_folder_prefixes: Vec<String> = pinned_rows
                .iter()
                .filter(|r| r.item_type == ItemType::Folder)
                .map(|r| normalize_rel(&r.rel_path).to_ascii_lowercase())
                .collect();

            let mut dirty_candidates: Vec<(PathBuf, String, Option<CfFileIdentity>)> = Vec::new();
            let mut stack: Vec<(PathBuf, String)> = vec![(mountpoint, String::new())];
            let now = SystemTime::now();

            while let Some((dir, dir_rel)) = stack.pop() {
                let Ok(rd) = fs::read_dir(to_os_fs_path(&dir)) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let full = entry.path();
                    let rel = join_rel(&dir_rel, &name);
                    if is_internal_root_control_file(&rel) || is_windows_atomic_temp_filename(&name)
                    {
                        continue;
                    }
                    let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) else {
                        continue;
                    };
                    if snap.is_dir {
                        // Only descend into directories already populated on disk (never trigger
                        // on-demand `FETCH_PLACEHOLDERS` during startup reconciliation!).
                        if !snap.is_placeholder
                            || ffi::is_dir_placeholder_populated(&full).unwrap_or(false)
                        {
                            stack.push((full, rel));
                        }
                        continue;
                    }

                    let rel_lc = normalize_rel(&rel).to_ascii_lowercase();
                    let has_dirty = dirty_rels.contains(&rel_lc);
                    let is_pinned =
                        is_rel_pinned_in_sets(&rel_lc, &pinned_rels, &pinned_folder_prefixes);
                    let idle_expired = idle_evict_secs > 0
                        && fs::metadata(to_os_fs_path(&full))
                            .and_then(|m| m.accessed().or_else(|_| m.modified()))
                            .ok()
                            .and_then(|t| now.duration_since(t).ok())
                            .is_some_and(|age| age.as_secs() >= idle_evict_secs);

                    match reconcile_placeholder_on_startup(
                        &snap,
                        has_dirty,
                        is_pinned,
                        idle_expired,
                    ) {
                        PlaceholderReconcileDecision::PreserveAndQueueDirtyUpload => {
                            if !has_dirty {
                                dirty_candidates.push((full, rel, snap.identity));
                            }
                        }
                        PlaceholderReconcileDecision::EnsurePinnedHydrated => {
                            if snap.is_placeholder && snap.on_disk_data_size == 0 {
                                if let Err(err) = ffi::set_pin_state(&full, true, false) {
                                    tracing::warn!(
                                        root_id,
                                        rel_path = %rel,
                                        error = %err,
                                        "CfSetPinState(Pinned) failed during startup reconciliation"
                                    );
                                }
                            }
                        }
                        PlaceholderReconcileDecision::EligibleForIdleDehydration => {
                            if let Err(err) = ffi::dehydrate_placeholder(&full) {
                                tracing::debug!(
                                    root_id,
                                    rel_path = %rel,
                                    error = %err,
                                    "CfDehydratePlaceholder skipped during startup reconciliation"
                                );
                            }
                        }
                        PlaceholderReconcileDecision::HealthyInSync => {}
                    }
                }
            }
            dirty_candidates
        })
        .await
        .unwrap_or_default();

        for (full_path, rel_path, identity_opt) in to_stage_and_upload {
            self.stage_local_file_for_upload(&full_path, &rel_path, identity_opt, None)
                .await;
        }
    }

    /// Periodic idle dehydration pass aligned with `HydrationSettings.idle_evict_secs` returning
    /// closed, clean, unpinned, in-sync hydrated placeholders back to `0 B` on disk.
    pub async fn dehydrate_idle_clean_placeholders(&self) {
        let idle_secs = self.hydration.settings().await.idle_evict_secs;
        if idle_secs == 0 {
            return;
        }
        let mountpoint = self.mountpoint.clone();
        let store = Arc::clone(&self.store);
        let root_id = self.root.id;

        let _ = tokio::task::spawn_blocking(move || {
            let dirty_rels: HashSet<String> = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default()
                .into_iter()
                .map(|r| normalize_rel(&r.rel_path).to_ascii_lowercase())
                .collect();
            let pinned_rows = store
                .list_pinned_items_for_root(root_id)
                .unwrap_or_default();
            let pinned_rels: HashSet<String> = pinned_rows
                .iter()
                .map(|r| normalize_rel(&r.rel_path).to_ascii_lowercase())
                .collect();
            let pinned_folder_prefixes: Vec<String> = pinned_rows
                .iter()
                .filter(|r| r.item_type == ItemType::Folder)
                .map(|r| normalize_rel(&r.rel_path).to_ascii_lowercase())
                .collect();

            let now = SystemTime::now();
            let mut stack = vec![(mountpoint, String::new())];
            while let Some((dir, dir_rel)) = stack.pop() {
                let Ok(rd) = fs::read_dir(to_os_fs_path(&dir)) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let full = entry.path();
                    let rel = join_rel(&dir_rel, &name);
                    if is_internal_root_control_file(&rel) || is_windows_atomic_temp_filename(&name)
                    {
                        continue;
                    }
                    let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) else {
                        continue;
                    };
                    if snap.is_dir {
                        if !snap.is_placeholder
                            || ffi::is_dir_placeholder_populated(&full).unwrap_or(false)
                        {
                            stack.push((full, rel));
                        }
                        continue;
                    }
                    let rel_lc = normalize_rel(&rel).to_ascii_lowercase();
                    let has_dirty = dirty_rels.contains(&rel_lc);
                    let is_pinned =
                        is_rel_pinned_in_sets(&rel_lc, &pinned_rels, &pinned_folder_prefixes);
                    let idle_expired = fs::metadata(to_os_fs_path(&full))
                        .and_then(|m| m.accessed().or_else(|_| m.modified()))
                        .ok()
                        .and_then(|t| now.duration_since(t).ok())
                        .is_some_and(|age| age.as_secs() >= idle_secs);
                    if reconcile_placeholder_on_startup(&snap, has_dirty, is_pinned, idle_expired)
                        == PlaceholderReconcileDecision::EligibleForIdleDehydration
                    {
                        match ffi::dehydrate_placeholder(&full) {
                            Ok(()) => ffi::notify_explorer_path_changed(&full, false),
                            Err(err) => {
                                tracing::debug!(
                                    root_id,
                                    rel_path = %rel,
                                    error = %err,
                                    "CfDehydratePlaceholder skipped during idle sweep"
                                );
                            }
                        }
                    }
                }
            }
        })
        .await;
    }

    async fn fetch_and_cache_folder_specs(
        &self,
        folder_rel: &str,
        box_folder_id: &str,
    ) -> Result<Vec<CfPlaceholderEntrySpec>, String> {
        let entries = self
            .client
            .list_all_folder_items(box_folder_id)
            .await
            .map_err(|e| e.to_string())?;
        let ignore = self.current_ignore_filter();
        let norm_folder_rel = normalize_rel(folder_rel);

        let mut meta = self.core.meta.lock().await;
        let parent_ino = meta
            .by_box_id
            .get(box_folder_id)
            .copied()
            .or_else(|| meta.by_rel_path.get(&norm_folder_rel).copied())
            .unwrap_or(VIRTUAL_ROOT_NODE_ID);

        let mut child_inos = Vec::new();
        let mut specs = Vec::new();

        for entry in entries {
            let is_dir = entry.item_type == "folder";
            let child_rel = join_rel(&norm_folder_rel, &entry.name);
            if ignore.should_ignore_remote(&entry.id, &entry.item_type, &child_rel, &entry.name) {
                continue;
            }
            let modified_ns = box_entry_modified_ns(&entry);
            let (backing, identity) = if is_dir {
                let backing = NodeBacking::RemoteFolder {
                    box_id: entry.id.clone(),
                    etag: entry.etag.clone(),
                    modified_ns,
                };
                let ident = CfFileIdentity::folder(
                    self.root.id,
                    &entry.id,
                    box_folder_id,
                    &child_rel,
                    entry.etag.clone(),
                );
                (backing, ident)
            } else {
                let size = entry.size.unwrap_or(0);
                let content_mod = entry.effective_modified_at().map(str::to_string);
                let backing = NodeBacking::RemoteFile {
                    box_id: entry.id.clone(),
                    parent_box_id: box_folder_id.to_string(),
                    size,
                    sha1: entry.sha1.clone(),
                    etag: entry.etag.clone(),
                    content_modified_at: content_mod.clone(),
                    modified_ns,
                };
                let ident = CfFileIdentity::file(
                    self.root.id,
                    &entry.id,
                    box_folder_id,
                    &child_rel,
                    size,
                    entry.etag.clone(),
                    entry.sha1.clone(),
                    content_mod,
                );
                (backing, ident)
            };

            child_inos.push(meta.upsert_node_deferring_eviction(
                parent_ino,
                entry.name.clone(),
                child_rel,
                backing,
            ));
            specs.push(CfPlaceholderEntrySpec {
                relative_name: entry.name,
                is_dir,
                size: if is_dir { 0 } else { entry.size.unwrap_or(0) },
                modified_ns,
                identity_bytes: identity.encode(),
            });
        }

        let _ = meta.commit_folder_listing(parent_ino, child_inos);
        Ok(specs)
    }

    async fn sync_folder_placeholders_on_disk(&self, folder_rel: &str, box_folder_id: &str) {
        let norm_folder = normalize_rel(folder_rel);
        let folder_disk = self.local_path_for_rel(&norm_folder);
        if !norm_folder.is_empty() {
            let disk_check = folder_disk.clone();
            let rel_check = norm_folder.clone();
            let populated = tokio::task::spawn_blocking(move || {
                ffi::query_placeholder_snapshot(&disk_check, &rel_check)
                    .map(|s| {
                        s.is_dir
                            && (!s.is_placeholder
                                || ffi::is_dir_placeholder_populated(&disk_check).unwrap_or(false))
                    })
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if !populated {
                return;
            }
        }

        let specs = match self
            .fetch_and_cache_folder_specs(&norm_folder, box_folder_id)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                tracing::debug!(
                    root_id = self.root.id,
                    folder_id = %box_folder_id,
                    error = %err,
                    "CfApi folder placeholder sync skipped after listing error"
                );
                return;
            }
        };

        let store = Arc::clone(&self.store);
        let root_id = self.root.id;
        let _ = tokio::task::spawn_blocking(move || {
            let dirty_rels: HashSet<String> = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default()
                .into_iter()
                .map(|r| normalize_rel(&r.rel_path).to_ascii_lowercase())
                .collect();

            let mut remote_by_name_lc: HashMap<String, &CfPlaceholderEntrySpec> =
                HashMap::with_capacity(specs.len());
            for spec in &specs {
                remote_by_name_lc.insert(spec.relative_name.to_ascii_lowercase(), spec);
            }

            let mut existing_names_lc: HashSet<String> = HashSet::new();
            if let Ok(rd) = fs::read_dir(to_os_fs_path(&folder_disk)) {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let name_lc = name.to_ascii_lowercase();
                    let full = entry.path();
                    let rel = join_rel(&norm_folder, &name);
                    if is_internal_root_control_file(&rel) || is_windows_atomic_temp_filename(&name)
                    {
                        continue;
                    }
                    existing_names_lc.insert(name_lc.clone());
                    let rel_lc = normalize_rel(&rel).to_ascii_lowercase();
                    if dirty_rels.contains(&rel_lc) {
                        continue;
                    }
                    let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) else {
                        continue;
                    };
                    if !snap.is_placeholder || !snap.in_sync || snap.modified_data_size > 0 {
                        continue;
                    }
                    match remote_by_name_lc.get(&name_lc) {
                        None => {
                            let rm_res = if snap.is_dir {
                                fs::remove_dir(to_os_fs_path(&full))
                            } else {
                                fs::remove_file(to_os_fs_path(&full))
                            };
                            if let Err(err) = rm_res {
                                tracing::debug!(
                                    root_id,
                                    rel_path = %rel,
                                    error = %err,
                                    "could not remove remotely-deleted CfApi placeholder"
                                );
                            } else {
                                ffi::notify_explorer_path_changed(&folder_disk, true);
                            }
                        }
                        Some(spec) => {
                            let new_ident = CfFileIdentity::decode(&spec.identity_bytes);
                            let metadata_changed = snap.identity != new_ident;
                            if metadata_changed {
                                let was_pinned_file =
                                    !spec.is_dir && snap.pin_state == CfPlaceholderPinState::Pinned;
                                if was_pinned_file {
                                    // Unpin before superseding so stale hydrated bytes are replaced
                                    // rather than marked IN_SYNC with old content on disk, then
                                    // restore the pin and re-hydrate the updated remote version.
                                    if let Err(err) = ffi::set_pin_state(&full, false, false) {
                                        tracing::warn!(
                                            root_id,
                                            rel_path = %rel,
                                            error = %err,
                                            "CfSetPinState(Unpinned) failed before remote pinned update"
                                        );
                                    } else if let Err(err) = ffi::create_or_supersede_placeholders(
                                        &folder_disk,
                                        std::slice::from_ref(*spec),
                                    ) {
                                        tracing::warn!(
                                            root_id,
                                            rel_path = %rel,
                                            error = %err,
                                            "CfCreatePlaceholders(SUPERSEDE) failed during remote pinned update"
                                        );
                                        let _ = ffi::set_pin_state(&full, true, false);
                                    } else {
                                        if let Err(err) = ffi::set_pin_state(&full, true, false) {
                                            tracing::warn!(
                                                root_id,
                                                rel_path = %rel,
                                                error = %err,
                                                "CfSetPinState(Pinned) failed after remote pinned update"
                                            );
                                        }
                                        if let Err(err) = ffi::hydrate_placeholder(&full) {
                                            tracing::warn!(
                                                root_id,
                                                rel_path = %rel,
                                                error = %err,
                                                "CfHydratePlaceholder failed after remote pinned update"
                                            );
                                        }
                                        ffi::notify_explorer_path_changed(&full, false);
                                    }
                                    continue;
                                }
                                let should_supersede = !spec.is_dir || snap.is_dir != spec.is_dir;
                                let superseded = should_supersede
                                    && ffi::create_or_supersede_placeholders(
                                        &folder_disk,
                                        std::slice::from_ref(*spec),
                                    )
                                    .is_ok();
                                if superseded {
                                    ffi::notify_explorer_path_changed(&full, spec.is_dir);
                                } else if let Err(err) = ffi::update_placeholder_metadata(
                                    &full,
                                    &spec.identity_bytes,
                                    spec.size,
                                    spec.modified_ns,
                                    true,
                                ) {
                                    tracing::warn!(
                                        root_id,
                                        rel_path = %rel,
                                        error = %err,
                                        "CfUpdatePlaceholder failed during remote event sync"
                                    );
                                } else {
                                    ffi::notify_explorer_path_changed(&full, spec.is_dir);
                                }
                            }
                        }
                    }
                }
            }

            let to_create: Vec<CfPlaceholderEntrySpec> = specs
                .iter()
                .filter(|spec| {
                    let name_lc = spec.relative_name.to_ascii_lowercase();
                    let rel = join_rel(&norm_folder, &spec.relative_name);
                    let rel_lc = normalize_rel(&rel).to_ascii_lowercase();
                    !existing_names_lc.contains(&name_lc) && !dirty_rels.contains(&rel_lc)
                })
                .cloned()
                .collect();
            if !to_create.is_empty() {
                if let Err(err) = ffi::create_placeholders(&folder_disk, &to_create) {
                    tracing::warn!(
                        root_id,
                        folder = %norm_folder,
                        error = %err,
                        "CfCreatePlaceholders failed during remote event sync"
                    );
                } else {
                    ffi::notify_explorer_path_changed(&folder_disk, true);
                }
            }
        })
        .await;
    }

    pub async fn apply_box_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        if full_invalidation {
            let known_folders: Vec<(String, String)> = {
                let meta = self.core.meta.lock().await;
                meta.inodes
                    .values()
                    .filter_map(|r| match &r.backing {
                        NodeBacking::RemoteFolder { box_id, .. }
                            if !r.unlinked && !r.rel_path.is_empty() =>
                        {
                            Some((r.rel_path.clone(), box_id.clone()))
                        }
                        _ => None,
                    })
                    .collect()
            };
            let _ = self.core.invalidate_all_dirs().await;
            self.sync_folder_placeholders_on_disk("", &self.root.box_folder_id)
                .await;
            for (rel, box_id) in known_folders {
                self.sync_folder_placeholders_on_disk(&rel, &box_id).await;
            }
            return;
        }

        let mut affected_parents: HashSet<String> = HashSet::new();
        for ev in events {
            if let Some(ref src) = ev.source {
                if let Some(ref parent) = src.parent {
                    affected_parents.insert(parent.id.clone());
                }
                if src.item_type == "file" {
                    self.hydration
                        .invalidate_file_blocks_except_etag(&src.id, src.etag.as_deref());
                }
            }
        }

        let folders_to_sync: Vec<(String, String)> = {
            let meta = self.core.meta.lock().await;
            let mut out = Vec::new();
            for pid in &affected_parents {
                if pid == &self.root.box_folder_id {
                    out.push((String::new(), pid.clone()));
                } else if let Some(&ino) = meta.by_box_id.get(pid) {
                    if let Some(rec) = meta.get(ino).filter(|r| !r.unlinked && r.is_dir()) {
                        out.push((rec.rel_path.clone(), pid.clone()));
                    }
                }
            }
            out
        };

        for pid in &affected_parents {
            let _ = self.core.invalidate_folder_by_box_id(pid).await;
        }
        for (folder_rel, box_id) in folders_to_sync {
            self.sync_folder_placeholders_on_disk(&folder_rel, &box_id)
                .await;
        }
    }

    pub async fn invalidate_for_ignore_change_with_shared(
        &self,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) {
        let boxignore = fs::read_to_string(self.mountpoint.join(BOXIGNORE_FILENAME)).ok();
        let next = self
            .store
            .load_online_root_ignore_filter(self.root.id, boxignore.as_deref())
            .map(Arc::new)
            .ok()
            .or(shared_global_ignore)
            .unwrap_or_else(|| Arc::new(IgnoreFilter::empty()));
        *self
            .ignore_filter
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::clone(&next);

        let _ = self.core.invalidate_for_ignore_change(&next).await;
        let _ = self.core.invalidate_all_dirs().await;

        // Remove clean unpinned placeholders on disk that are now matched by updated ignore rules,
        // and re-create any newly un-ignored entries (e.g. negation rules like `!keep.tmp`).
        let mountpoint = self.mountpoint.clone();
        let ignore_for_sweep = Arc::clone(&next);
        let store = Arc::clone(&self.store);
        let root_id = self.root.id;
        let _ = tokio::task::spawn_blocking(move || {
            let dirty_rels: HashSet<String> = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default()
                .into_iter()
                .map(|r| normalize_rel(&r.rel_path).to_ascii_lowercase())
                .collect();
            let Ok(rd) = fs::read_dir(&mountpoint) else {
                return;
            };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let full = entry.path();
                let rel = normalize_rel(&name);
                if is_internal_root_control_file(&rel) {
                    continue;
                }
                let is_dir = full.is_dir();
                if !ignore_for_sweep.should_ignore_local(&rel, is_dir) {
                    continue;
                }
                if dirty_rels.contains(&rel.to_ascii_lowercase()) {
                    continue;
                }
                if let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) {
                    if snap.is_placeholder && snap.in_sync && snap.modified_data_size == 0 {
                        if is_dir {
                            let _ = fs::remove_dir(&full);
                        } else {
                            let _ = fs::remove_file(&full);
                        }
                    }
                }
            }
        })
        .await;

        self.populate_root_placeholders().await;
    }

    pub async fn cancel_hydration(&self, box_file_id: &str) -> bool {
        let cancelled_reg = self.active_fetches.cancel_by_box_file_id(box_file_id);
        let cancelled_prog = self.core.progress.cancel_file(box_file_id).is_some();
        cancelled_reg || cancelled_prog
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
            || snap.pin_state == openboxsync_core::virtual_fs::CfPlaceholderPinState::Pinned;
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

    async fn resolve_parent_box_id(&self, parent_rel: &str) -> Option<String> {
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
        let parent_box_id = self
            .resolve_parent_box_id(parent_rel)
            .await
            .unwrap_or_else(|| self.root.box_folder_id.clone());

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

    async fn stage_local_file_for_upload(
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
        if !os_full.is_file() {
            return;
        }

        // Preserve box_file_id + base_etag + base_sha1 from placeholder identity OR from a recent
        // Microsoft Office / Notepad++ atomic temp-rename or delete+recreate save!
        let preserved = preserved_opt.or_else(|| {
            if identity_opt.is_none() {
                self.atomic_saves
                    .take_preserved_identity_for_target(&norm_rel)
            } else {
                None
            }
        });
        let parent_box_id = match identity_opt
            .as_ref()
            .map(|i| i.parent_box_id.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| preserved.as_ref().map(|p| p.parent_box_id.clone()))
        {
            Some(pid) => pid,
            None => self
                .resolve_parent_box_id(parent_rel)
                .await
                .unwrap_or_else(|| self.root.box_folder_id.clone()),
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
            let _ = this
                .flush_dirty_rel_path_with_snapshot(&rel_owned, &full_owned, Some(pre_disk_snap))
                .await;
        });
    }

    async fn handle_fetch_placeholders_async(
        self: Arc<Self>,
        connection_key: i64,
        transfer_key: i64,
        rel_path: String,
        identity_opt: Option<CfFileIdentity>,
    ) {
        let folder_box_id = identity_opt
            .as_ref()
            .filter(|i| i.kind == CfItemKind::Folder)
            .map(|i| i.box_id.clone())
            .unwrap_or_else(|| {
                if rel_path.is_empty() {
                    self.root.box_folder_id.clone()
                } else {
                    String::new()
                }
            });

        if folder_box_id.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_placeholders(
                    connection_key,
                    transfer_key,
                    &[],
                    STATUS_CLOUD_FILE_UNSUCCESSFUL,
                )
            })
            .await;
            return;
        }

        match self
            .fetch_and_cache_folder_specs(&rel_path, &folder_box_id)
            .await
        {
            Ok(specs) => {
                let _ = tokio::task::spawn_blocking(move || {
                    ffi::execute_transfer_placeholders(
                        connection_key,
                        transfer_key,
                        &specs,
                        CF_STATUS_SUCCESS,
                    )
                })
                .await;
            }
            Err(err) => {
                tracing::warn!(
                    root_id = self.root.id,
                    folder_id = %folder_box_id,
                    error = %err,
                    "CfApi FETCH_PLACEHOLDERS failed"
                );
                let _ = tokio::task::spawn_blocking(move || {
                    ffi::execute_transfer_placeholders(
                        connection_key,
                        transfer_key,
                        &[],
                        STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE,
                    )
                })
                .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_fetch_data_async(
        self: Arc<Self>,
        connection_key: i64,
        transfer_key: i64,
        rel_path: String,
        identity_opt: Option<CfFileIdentity>,
        required_offset: u64,
        required_length: u64,
        file_size: u64,
        is_explicit: bool,
        caller_image: Option<String>,
    ) {
        let Some(mut spec) = identity_opt.and_then(|i| i.to_remote_file_spec()) else {
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_data(
                    connection_key,
                    transfer_key,
                    required_offset,
                    &[],
                    STATUS_CLOUD_FILE_UNSUCCESSFUL,
                )
            })
            .await;
            return;
        };
        if spec.rel_path.is_empty() && !rel_path.is_empty() {
            spec.rel_path = rel_path.clone();
        }

        let settings = self.hydration.settings().await;
        let is_pinned = self
            .core
            .overlay
            .is_item_pinned(Some(&spec.box_file_id), &rel_path);
        if let Some(blocked_proc) = should_reject_cfapi_fetch_for_caller(
            caller_image.as_deref(),
            is_explicit,
            is_pinned,
            spec.size.max(file_size),
            settings.thumbnailer_guard_bytes,
        ) {
            tracing::debug!(
                root_id = self.root.id,
                rel_path = %rel_path,
                caller = %blocked_proc,
                "blocked Windows background scanner from hydrating large unpinned OnlineOnly file"
            );
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_data(
                    connection_key,
                    transfer_key,
                    required_offset,
                    &[],
                    STATUS_CLOUD_FILE_ACCESS_DENIED,
                )
            })
            .await;
            return;
        }

        let effective_size = spec.size.max(file_size);
        let slices = plan_cfapi_transfer_slices(
            required_offset,
            required_length,
            effective_size,
            CFAPI_TRANSFER_CHUNK_BYTES,
        );
        if slices.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_data(connection_key, transfer_key, 0, &[], CF_STATUS_SUCCESS)
            })
            .await;
            return;
        }

        let mut cancel_rx =
            self.active_fetches
                .register(connection_key, transfer_key, &spec.box_file_id);
        let is_cache_hit = self.hydration.is_range_cached_locally(
            &spec,
            required_offset,
            required_length.min(usize::MAX as u64) as usize,
        );
        let track_notify =
            !is_cache_hit && effective_size >= self.core.config.hydration_notify_threshold_bytes;
        let min_elapsed = self.core.config.hydration_notify_min_elapsed;
        let mut file_cancel_rx = if track_notify {
            match self.core.progress.begin_or_join_read(&spec, min_elapsed) {
                Ok((rx, event)) => {
                    if let Some(ev) = event {
                        self.emit_hydration_notice(&spec, ev);
                    }
                    Some(rx)
                }
                Err(_) => {
                    self.active_fetches.unregister(connection_key, transfer_key);
                    let _ = tokio::task::spawn_blocking(move || {
                        ffi::execute_transfer_data(
                            connection_key,
                            transfer_key,
                            required_offset,
                            &[],
                            STATUS_CLOUD_FILE_REQUEST_CANCELED,
                        )
                    })
                    .await;
                    return;
                }
            }
        } else {
            None
        };

        self.hydration.register_open_cloud_reader(&spec.box_file_id);
        let mut transferred_total = 0u64;
        let mut failed_status: Option<NTSTATUS> = None;

        for (offset, len) in slices {
            if *cancel_rx.borrow() || file_cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                failed_status = Some(STATUS_CLOUD_FILE_REQUEST_CANCELED);
                break;
            }

            let mut buf = vec![0u8; len as usize];
            let read_fut = async {
                let inner = self.hydration.read_at_for_caller(
                    &spec,
                    offset,
                    &mut buf,
                    caller_image.as_deref(),
                );
                if track_notify && !min_elapsed.is_zero() {
                    let delay_fut = async {
                        tokio::time::sleep(min_elapsed).await;
                        if let Some(ev) = self
                            .core
                            .progress
                            .poll_delayed_notice(&spec.box_file_id, min_elapsed)
                        {
                            self.emit_hydration_notice(&spec, ev);
                        }
                        std::future::pending::<()>().await;
                    };
                    tokio::select! {
                        r = inner => r,
                        _ = delay_fut => unreachable!(),
                    }
                } else {
                    inner.await
                }
            };

            let read_outcome = tokio::select! {
                _ = cancel_rx.wait_for(|v| *v) => {
                    Err(STATUS_CLOUD_FILE_REQUEST_CANCELED)
                }
                _ = async {
                    if let Some(ref mut frx) = file_cancel_rx {
                        if *frx.borrow_and_update() {
                            return;
                        }
                        let _ = frx.changed().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    Err(STATUS_CLOUD_FILE_REQUEST_CANCELED)
                }
                res = read_fut => match res {
                    Ok(n) => Ok(n),
                    Err(openboxsync_core::hydration::HydrationError::ThumbnailerBlocked { .. }) => {
                        Err(STATUS_CLOUD_FILE_ACCESS_DENIED)
                    }
                    Err(_) => Err(STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE),
                },
            };

            match read_outcome {
                Ok(n) if n == len as usize => {
                    buf.truncate(n);
                    let transfer_res = tokio::task::spawn_blocking(move || {
                        ffi::execute_transfer_data(
                            connection_key,
                            transfer_key,
                            offset,
                            &buf,
                            CF_STATUS_SUCCESS,
                        )
                    })
                    .await
                    .unwrap_or_else(|e| Err(io::Error::other(e.to_string())));

                    if transfer_res.is_err() {
                        failed_status = Some(STATUS_CLOUD_FILE_UNSUCCESSFUL);
                        break;
                    }
                    transferred_total = transferred_total.saturating_add(n as u64);
                    ffi::report_provider_progress(
                        connection_key,
                        transfer_key,
                        required_length.max(transferred_total),
                        transferred_total,
                    );
                    if track_notify {
                        if let Some(ev) = self.core.progress.advance_bytes(
                            &spec.box_file_id,
                            n as u64,
                            min_elapsed,
                        ) {
                            self.emit_hydration_notice(&spec, ev);
                        }
                    }
                }
                Ok(short_n) => {
                    tracing::warn!(
                        root_id = self.root.id,
                        box_file_id = %spec.box_file_id,
                        offset,
                        expected = len,
                        actual = short_n,
                        "CfApi FETCH_DATA short or unaligned read; failing transfer cleanly"
                    );
                    failed_status = Some(STATUS_CLOUD_FILE_UNSUCCESSFUL);
                    break;
                }
                Err(status) => {
                    failed_status = Some(status);
                    break;
                }
            }
        }

        self.hydration
            .unregister_open_cloud_reader(&spec.box_file_id);
        if track_notify {
            let remaining = self.core.progress.finish_read_scope(&spec.box_file_id);
            if remaining == 0 {
                self.core.progress.remove(&spec.box_file_id);
            }
        }
        self.active_fetches.unregister(connection_key, transfer_key);

        if let Some(err_status) = failed_status {
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_data(
                    connection_key,
                    transfer_key,
                    required_offset,
                    &[],
                    err_status,
                )
            })
            .await;
        }
    }

    async fn propagate_remote_delete_and_cleanup(&self, rel_path: &str, ident: &CfFileIdentity) {
        let del_res = match ident.kind {
            CfItemKind::File => {
                self.client
                    .delete_file(&ident.box_id, ident.etag.as_deref())
                    .await
            }
            CfItemKind::Folder => {
                self.client
                    .delete_folder(&ident.box_id, false, ident.etag.as_deref())
                    .await
            }
        };
        match del_res {
            Ok(()) | Err(BoxApiError::NotFound(_)) => {}
            Err(err) => {
                tracing::warn!(
                    root_id = self.root.id,
                    rel_path = %rel_path,
                    box_id = %ident.box_id,
                    error = %err,
                    "failed propagating Windows CfApi delete to Box"
                );
                return;
            }
        }

        let _ = self
            .hydration
            .discard_dirty_staging(self.root.id, rel_path, Some(&ident.box_id))
            .await;
        match ident.kind {
            CfItemKind::File => {
                let _ = self.hydration.unpin_item(self.root.id, &ident.box_id).await;
                self.hydration
                    .invalidate_file_blocks_except_etag(&ident.box_id, None);
            }
            CfItemKind::Folder => {
                let _ = self.hydration.unpin_subtree(self.root.id, rel_path).await;
            }
        }
        {
            let mut meta = self.core.meta.lock().await;
            if let Some(&ino) = meta
                .by_box_id
                .get(&ident.box_id)
                .or_else(|| meta.by_rel_path.get(rel_path))
            {
                meta.remove_inode_completely(ino);
            }
        }
        self.refresh_overlay();
    }

    fn emit_hydration_notice(&self, spec: &RemoteFileSpec, event: HydrationNoticeEvent) {
        match event {
            HydrationNoticeEvent::StartImmediate {
                file_name,
                total_bytes,
            } => {
                self.notifier.notify_spec(
                    NotificationSpec::replaceable(
                        "hydration:active",
                        "Hydrating Online-Only File",
                        format!(
                            "Downloading '{file_name}' (0% of {} MiB)...",
                            (total_bytes / (1024 * 1024)).max(1)
                        ),
                        NotificationUrgency::Low,
                        true,
                        Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                    )
                    .with_hydration_progress(true),
                );
            }
            HydrationNoticeEvent::StartDelayed {
                file_name,
                total_bytes,
                active_total,
            } => {
                let body = if active_total > 1 {
                    format!("Opening {active_total} Online-Only files (including '{file_name}')...")
                } else {
                    format!(
                        "Downloading '{file_name}' ({} MiB)...",
                        (total_bytes / (1024 * 1024)).max(1)
                    )
                };
                self.notifier.notify_spec(
                    NotificationSpec::replaceable(
                        "hydration:active",
                        "Opening Online-Only File",
                        body,
                        NotificationUrgency::Low,
                        true,
                        Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                    )
                    .with_hydration_progress(true)
                    .with_dedup(
                        format!("hyd:{}:{}", self.root.id, spec.box_file_id),
                        HYDRATION_NOTIFY_PER_FILE_COOLDOWN,
                    ),
                );
            }
            HydrationNoticeEvent::Half {
                file_name,
                immediate_legacy,
            } => {
                self.notifier.notify_spec(
                    NotificationSpec::replaceable(
                        "hydration:active",
                        if immediate_legacy {
                            "Hydrating Online-Only File"
                        } else {
                            "Opening Online-Only File"
                        },
                        format!("Downloading '{file_name}' (50%)..."),
                        NotificationUrgency::Low,
                        true,
                        Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                    )
                    .with_hydration_progress(true),
                );
            }
            HydrationNoticeEvent::Done { file_name } => {
                self.notifier.notify_spec(
                    NotificationSpec::replaceable(
                        "hydration:active",
                        "Online-Only File Ready",
                        format!("Finished streaming '{file_name}'."),
                        NotificationUrgency::Low,
                        true,
                        Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                    )
                    .with_hydration_progress(true),
                );
            }
        }
    }
}

unsafe fn borrow_provider<'a>(info: *const CF_CALLBACK_INFO) -> Option<&'a CfApiSyncRootProvider> {
    if info.is_null() {
        return None;
    }
    let ctx = (*info).CallbackContext as *const CfApiSyncRootProvider;
    if ctx.is_null() {
        None
    } else {
        Some(&*ctx)
    }
}

unsafe fn clone_provider_arc(info: *const CF_CALLBACK_INFO) -> Option<Arc<CfApiSyncRootProvider>> {
    if info.is_null() {
        return None;
    }
    let ctx = (*info).CallbackContext as *const CfApiSyncRootProvider;
    if ctx.is_null() {
        return None;
    }
    Arc::increment_strong_count(ctx);
    Some(Arc::from_raw(ctx))
}

unsafe fn extract_identity(info: *const CF_CALLBACK_INFO) -> (Vec<u8>, Option<CfFileIdentity>) {
    if info.is_null() || (*info).FileIdentity.is_null() || (*info).FileIdentityLength == 0 {
        return (Vec::new(), None);
    }
    let raw = std::slice::from_raw_parts(
        (*info).FileIdentity.cast::<u8>(),
        (*info).FileIdentityLength as usize,
    );
    (raw.to_vec(), CfFileIdentity::decode(raw))
}

unsafe fn extract_rel_path(
    provider: &CfApiSyncRootProvider,
    info: *const CF_CALLBACK_INFO,
) -> Option<String> {
    let vol_dos = ffi::from_wide_ptr((*info).VolumeDosName);
    let norm_path = ffi::from_wide_ptr((*info).NormalizedPath);
    rel_path_from_windows_normalized(
        &provider.mountpoint,
        vol_dos.as_deref(),
        norm_path.as_deref(),
    )
}

unsafe extern "system" fn cf_on_fetch_placeholders(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let Some(rel_path) = extract_rel_path(&provider, callback_info) else {
            let _ = ffi::execute_transfer_placeholders(
                conn_key,
                transfer_key,
                &[],
                STATUS_CLOUD_FILE_UNSUCCESSFUL,
            );
            return;
        };
        let (_, identity_opt) = extract_identity(callback_info);
        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            provider
                .handle_fetch_placeholders_async(conn_key, transfer_key, rel_path, identity_opt)
                .await;
        });
    }));
}

unsafe extern "system" fn cf_on_fetch_data(
    callback_info: *const CF_CALLBACK_INFO,
    callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        if callback_parameters.is_null() {
            return;
        }
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let file_size = (*callback_info).FileSize.max(0) as u64;
        let fetch = (*callback_parameters).Anonymous.FetchData;
        let required_offset = fetch.RequiredFileOffset.max(0) as u64;
        let required_length = fetch.RequiredLength.max(0) as u64;
        let is_explicit = (fetch.Flags & CF_CALLBACK_FETCH_DATA_FLAG_EXPLICIT_HYDRATION) != 0;
        let Some(rel_path) = extract_rel_path(&provider, callback_info) else {
            let _ = ffi::execute_transfer_data(
                conn_key,
                transfer_key,
                required_offset,
                &[],
                STATUS_CLOUD_FILE_UNSUCCESSFUL,
            );
            return;
        };
        let (_, identity_opt) = extract_identity(callback_info);
        let caller_image = if (*callback_info).ProcessInfo.is_null() {
            None
        } else {
            ffi::from_wide_ptr((*(*callback_info).ProcessInfo).ImagePath)
        };

        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            provider
                .handle_fetch_data_async(
                    conn_key,
                    transfer_key,
                    rel_path,
                    identity_opt,
                    required_offset,
                    required_length,
                    file_size,
                    is_explicit,
                    caller_image,
                )
                .await;
        });
    }));
}

unsafe extern "system" fn cf_on_cancel_fetch_data(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = borrow_provider(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        provider
            .active_fetches
            .cancel_by_transfer_key(conn_key, transfer_key);
    }));
}

unsafe extern "system" fn cf_on_notify_dehydrate(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = borrow_provider(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let rel_path = extract_rel_path(provider, callback_info).unwrap_or_default();
        let (raw_ident, identity_opt) = extract_identity(callback_info);
        let box_id = identity_opt.as_ref().map(|i| i.box_id.as_str());

        let is_dirty = (!rel_path.is_empty()
            && provider.core.overlay.get_dirty_by_rel(&rel_path).is_some())
            || box_id.is_some_and(|bid| {
                provider
                    .core
                    .overlay
                    .get_file_overlay(bid, &rel_path)
                    .0
                    .is_some()
            });
        let is_pinned = provider.core.overlay.is_item_pinned(box_id, &rel_path);

        let status = if is_dirty {
            STATUS_CLOUD_FILE_IN_USE
        } else if is_pinned {
            STATUS_CLOUD_FILE_PINNED
        } else {
            CF_STATUS_SUCCESS
        };
        let _ = ffi::execute_ack_dehydrate(conn_key, transfer_key, status, &raw_ident);
    }));
}

unsafe extern "system" fn cf_on_notify_delete(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = borrow_provider(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let rel_path = extract_rel_path(provider, callback_info);
        let (_, identity_opt) = extract_identity(callback_info);

        // Record displaced cloud identity so 2-step editor delete+rename saves preserve box_file_id.
        if let Some(ref rel) = rel_path {
            if let Some(ident) = identity_opt.as_ref().filter(|i| i.kind == CfItemKind::File) {
                provider.atomic_saves.record_displaced_target(
                    rel,
                    &ident.box_id,
                    &ident.parent_box_id,
                    ident.etag.clone(),
                    ident.sha1.clone(),
                );
            }
        }
        let _ = ffi::execute_ack_delete(conn_key, transfer_key, CF_STATUS_SUCCESS);
    }));
}

unsafe extern "system" fn cf_on_notify_delete_completion(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        let Some(rel_path) = extract_rel_path(&provider, callback_info) else {
            return;
        };
        let (_, name) = split_parent_and_name(&rel_path);
        if rel_path.is_empty()
            || is_internal_root_control_file(&rel_path)
            || is_windows_atomic_temp_filename(name)
        {
            return;
        }
        let (_, identity_opt) = extract_identity(callback_info);
        let Some(ident) = identity_opt else {
            return;
        };
        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            // Brief grace window so 2-step editor delete+rename atomic saves recreate the path
            // and consume `atomic_saves` before we treat the delete as permanent on Box.
            tokio::time::sleep(DELETE_COMPLETION_ATOMIC_SAVE_GRACE).await;
            let full_path = provider.local_path_for_rel(&rel_path);
            let exists_now =
                tokio::task::spawn_blocking(move || to_os_fs_path(&full_path).exists())
                    .await
                    .unwrap_or(true);
            if exists_now {
                return;
            }
            if ident.kind == CfItemKind::File {
                let displaced = provider
                    .atomic_saves
                    .take_preserved_identity_for_target(&rel_path);
                if !displaced
                    .as_ref()
                    .is_some_and(|p| p.box_file_id == ident.box_id)
                {
                    // Identity was already consumed by an atomic save swap; never delete on Box!
                    return;
                }
            }
            provider
                .propagate_remote_delete_and_cleanup(&rel_path, &ident)
                .await;
        });
    }));
}

unsafe extern "system" fn cf_on_notify_rename(
    callback_info: *const CF_CALLBACK_INFO,
    callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = borrow_provider(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let source_rel = extract_rel_path(provider, callback_info);
        let (_, identity_opt) = extract_identity(callback_info);

        let target_rel = if callback_parameters.is_null() {
            None
        } else {
            let vol_dos = ffi::from_wide_ptr((*callback_info).VolumeDosName);
            let target_w = ffi::from_wide_ptr((*callback_parameters).Anonymous.Rename.TargetPath);
            rel_path_from_windows_normalized(
                &provider.mountpoint,
                vol_dos.as_deref(),
                target_w.as_deref(),
            )
        };

        // Microsoft Office 3-step save step 1: `rename Report.docx -> ~WRL0002.tmp`.
        // Record `Report.docx`'s cloud identity synchronously before step 2 renames `~WRL0001.tmp` onto it!
        if let (Some(ref src_rel), Some(ref dst_rel)) = (&source_rel, &target_rel) {
            let (_, target_name) = split_parent_and_name(dst_rel);
            if is_windows_atomic_temp_filename(target_name) {
                if let Some(ident) = identity_opt.as_ref().filter(|i| i.kind == CfItemKind::File) {
                    provider.atomic_saves.record_displaced_target(
                        src_rel,
                        &ident.box_id,
                        &ident.parent_box_id,
                        ident.etag.clone(),
                        ident.sha1.clone(),
                    );
                }
            }
        }

        let _ = ffi::execute_ack_rename(conn_key, transfer_key, CF_STATUS_SUCCESS);
    }));
}

unsafe extern "system" fn cf_on_notify_rename_completion(
    callback_info: *const CF_CALLBACK_INFO,
    callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        if callback_parameters.is_null() {
            return;
        }
        let target_rel_opt = extract_rel_path(&provider, callback_info);
        let vol_dos = ffi::from_wide_ptr((*callback_info).VolumeDosName);
        let source_w =
            ffi::from_wide_ptr((*callback_parameters).Anonymous.RenameCompletion.SourcePath);
        let source_rel_opt = rel_path_from_windows_normalized(
            &provider.mountpoint,
            vol_dos.as_deref(),
            source_w.as_deref(),
        );
        let (_, identity_opt) = extract_identity(callback_info);

        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            match (source_rel_opt, target_rel_opt) {
                // Moved OUT of the sync root -> treat as cloud delete (if tracked and not an atomic temp).
                (Some(source_rel), None) => {
                    let (_, src_name) = split_parent_and_name(&source_rel);
                    if !source_rel.is_empty()
                        && !is_internal_root_control_file(&source_rel)
                        && !is_windows_atomic_temp_filename(src_name)
                    {
                        if let Some(ident) = identity_opt {
                            if !provider.atomic_saves.has_pending_swap(&source_rel) {
                                provider
                                    .propagate_remote_delete_and_cleanup(&source_rel, &ident)
                                    .await;
                            }
                        }
                    }
                }
                // Moved INTO the sync root from outside -> stage as new local file upload.
                (None, Some(target_rel)) => {
                    let (_, dst_name) = split_parent_and_name(&target_rel);
                    if !target_rel.is_empty()
                        && !is_internal_root_control_file(&target_rel)
                        && !is_windows_atomic_temp_filename(dst_name)
                    {
                        let full_dst = provider.local_path_for_rel(&target_rel);
                        provider
                            .stage_local_file_for_upload(&full_dst, &target_rel, None, None)
                            .await;
                    }
                }
                (None, None) => {}
                (Some(source_rel), Some(target_rel)) => {
                    let (src_parent_rel, src_name) = split_parent_and_name(&source_rel);
                    let (dst_parent_rel, dst_name) = split_parent_and_name(&target_rel);

                    // Step 2 of Microsoft Office / Notepad++ atomic save: `~WRL0001.tmp` -> `Report.docx`.
                    if is_windows_atomic_temp_filename(src_name)
                        && !is_windows_atomic_temp_filename(dst_name)
                    {
                        let preserved = provider
                            .atomic_saves
                            .take_preserved_identity_for_swap(&source_rel, &target_rel);
                        let full_dst = provider.local_path_for_rel(&target_rel);
                        provider
                            .stage_local_file_for_upload(&full_dst, &target_rel, None, preserved)
                            .await;
                        return;
                    }

                    // Regular rename or cross-folder move of a tracked cloud item -> propagate to Box API cleanly.
                    if !is_windows_atomic_temp_filename(dst_name) && !dst_name.is_empty() {
                        if let Some(ident) = identity_opt {
                            let cross_folder =
                                normalize_rel(src_parent_rel) != normalize_rel(dst_parent_rel);
                            let dst_parent_box_id =
                                provider.resolve_parent_box_id(dst_parent_rel).await;
                            if cross_folder && dst_parent_box_id.is_none() {
                                tracing::warn!(
                                    root_id = provider.root.id,
                                    source = %source_rel,
                                    target = %target_rel,
                                    "could not resolve destination parent Box folder ID for CfApi move"
                                );
                                return;
                            }
                            let effective_parent_id = dst_parent_box_id
                                .clone()
                                .unwrap_or_else(|| ident.parent_box_id.clone());
                            let move_parent_arg = if cross_folder
                                || effective_parent_id != ident.parent_box_id
                            {
                                Some(effective_parent_id.as_str())
                            } else {
                                None
                            };

                            let res = match ident.kind {
                                CfItemKind::File => {
                                    provider
                                        .client
                                        .move_or_rename_file(
                                            &ident.box_id,
                                            move_parent_arg,
                                            Some(dst_name),
                                            ident.etag.as_deref(),
                                        )
                                        .await
                                }
                                CfItemKind::Folder => {
                                    provider
                                        .client
                                        .move_or_rename_folder(
                                            &ident.box_id,
                                            move_parent_arg,
                                            Some(dst_name),
                                            ident.etag.as_deref(),
                                        )
                                        .await
                                }
                            };
                            match res {
                                Ok(updated) => {
                                    let mut new_ident = ident.clone();
                                    new_ident.rel_path = target_rel.clone();
                                    new_ident.parent_box_id = effective_parent_id.clone();
                                    new_ident.etag = updated.etag.clone();
                                    let encoded = new_ident.encode();
                                    let full = provider.local_path_for_rel(&target_rel);
                                    let mod_ns = box_entry_modified_ns(&updated);
                                    let sz = updated.size.unwrap_or(ident.size);
                                    let root_id = provider.root.id;
                                    let rel_log = target_rel.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Err(err) = ffi::update_placeholder_metadata(
                                            &full, &encoded, sz, mod_ns, true,
                                        ) {
                                            tracing::warn!(
                                                root_id,
                                                rel_path = %rel_log,
                                                error = %err,
                                                "CfUpdatePlaceholder failed after rename/move"
                                            );
                                        }
                                    })
                                    .await;

                                    // Rebind dirty staging, pinned items, and in-memory metadata.
                                    match ident.kind {
                                        CfItemKind::Folder => {
                                            let _ = provider
                                                .hydration
                                                .rebind_dirty_staging_prefix(
                                                    provider.root.id,
                                                    &source_rel,
                                                    &target_rel,
                                                )
                                                .await;
                                            let _ = provider.store.rebind_pinned_items_prefix(
                                                provider.root.id,
                                                &source_rel,
                                                &target_rel,
                                            );
                                            let mut meta = provider.core.meta.lock().await;
                                            let src_ino_opt = meta
                                                .by_box_id
                                                .get(&ident.box_id)
                                                .copied()
                                                .or_else(|| meta.by_rel_path.get(&source_rel).copied());
                                            let new_parent_ino = meta
                                                .by_box_id
                                                .get(&effective_parent_id)
                                                .copied()
                                                .or_else(|| {
                                                    meta.by_rel_path
                                                        .get(&normalize_rel(dst_parent_rel))
                                                        .copied()
                                                })
                                                .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                                            if let Some(src_ino) = src_ino_opt {
                                                meta.rebind_inode_on_rename(
                                                    src_ino,
                                                    new_parent_ino,
                                                    updated.name,
                                                    target_rel.clone(),
                                                    NodeBacking::RemoteFolder {
                                                        box_id: updated.id,
                                                        etag: updated.etag,
                                                        modified_ns: mod_ns,
                                                    },
                                                );
                                                meta.rewrite_descendant_paths(
                                                    &source_rel,
                                                    &target_rel,
                                                );
                                            }
                                        }
                                        CfItemKind::File => {
                                            if provider
                                                .store
                                                .get_dirty_staging_by_rel_path(
                                                    provider.root.id,
                                                    &source_rel,
                                                )
                                                .ok()
                                                .flatten()
                                                .is_some()
                                            {
                                                if let Ok((mut rebound, _)) = provider
                                                    .hydration
                                                    .rebind_dirty_staging_target(
                                                        provider.root.id,
                                                        &source_rel,
                                                        &target_rel,
                                                        &effective_parent_id,
                                                        None,
                                                    )
                                                    .await
                                                {
                                                    // Box already applied the rename/move; clear
                                                    // `unsent_move` so flush does not re-send it.
                                                    if updated.etag.is_some() {
                                                        rebound.base_etag = updated.etag.clone();
                                                    }
                                                    let _ = provider.store.note_move_sent(&rebound);
                                                }
                                            }
                                            let _ = provider.store.rebind_pinned_items_prefix(
                                                provider.root.id,
                                                &source_rel,
                                                &target_rel,
                                            );
                                            let mut meta = provider.core.meta.lock().await;
                                            let src_ino_opt = meta
                                                .by_box_id
                                                .get(&ident.box_id)
                                                .copied()
                                                .or_else(|| meta.by_rel_path.get(&source_rel).copied());
                                            let new_parent_ino = meta
                                                .by_box_id
                                                .get(&effective_parent_id)
                                                .copied()
                                                .or_else(|| {
                                                    meta.by_rel_path
                                                        .get(&normalize_rel(dst_parent_rel))
                                                        .copied()
                                                })
                                                .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                                            if let Some(src_ino) = src_ino_opt {
                                                let content_modified_at = updated.effective_modified_at().map(str::to_string);
                                                meta.rebind_inode_on_rename(
                                                    src_ino,
                                                    new_parent_ino,
                                                    updated.name,
                                                    target_rel.clone(),
                                                    NodeBacking::RemoteFile {
                                                        box_id: updated.id,
                                                        parent_box_id: effective_parent_id,
                                                        size: sz,
                                                        sha1: updated.sha1.or(ident.sha1),
                                                        etag: updated.etag,
                                                        content_modified_at,
                                                        modified_ns: mod_ns,
                                                    },
                                                );
                                            }
                                        }
                                    }
                                    provider.refresh_overlay();
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        root_id = provider.root.id,
                                        source = %source_rel,
                                        target = %target_rel,
                                        error = %err,
                                        "failed propagating Windows CfApi rename/move to Box"
                                    );
                                    if !matches!(
                                        err,
                                        BoxApiError::NotFound(_) | BoxApiError::Forbidden { .. }
                                    ) {
                                        let mut new_ident = ident.clone();
                                        new_ident.rel_path = target_rel.clone();
                                        new_ident.parent_box_id = effective_parent_id.clone();
                                        let encoded = new_ident.encode();
                                        let full = provider.local_path_for_rel(&target_rel);
                                        let sz = ident.size;
                                        let fallback_mod_ns = ident
                                            .content_modified_at
                                            .as_deref()
                                            .and_then(parse_rfc3339_to_system_time)
                                            .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
                                            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64);
                                        let mod_ns = tokio::task::spawn_blocking(move || {
                                            let preserved_ns = fallback_mod_ns
                                                .or_else(|| {
                                                    fs::metadata(to_os_fs_path(&full))
                                                        .ok()
                                                        .and_then(|m| metadata_mtime_ns(&m))
                                                })
                                                .unwrap_or_else(current_unix_ns);
                                            let _ = ffi::update_placeholder_metadata(
                                                &full,
                                                &encoded,
                                                sz,
                                                preserved_ns,
                                                false,
                                            );
                                            preserved_ns
                                        })
                                        .await
                                        .unwrap_or_else(|_| current_unix_ns());

                                        let mut tracked_by_dirty_row = false;
                                        match ident.kind {
                                            CfItemKind::Folder => {
                                                let _ = provider
                                                    .hydration
                                                    .rebind_dirty_staging_prefix(
                                                        provider.root.id,
                                                        &source_rel,
                                                        &target_rel,
                                                    )
                                                    .await;
                                            }
                                            CfItemKind::File => {
                                                if provider
                                                    .store
                                                    .get_dirty_staging_by_rel_path(
                                                        provider.root.id,
                                                        &source_rel,
                                                    )
                                                    .ok()
                                                    .flatten()
                                                    .is_some()
                                                {
                                                    // Leaving `unsent_move = 1` ensures dirty
                                                    // flush sends the move to Box once online.
                                                    tracked_by_dirty_row = provider
                                                        .hydration
                                                        .rebind_dirty_staging_target(
                                                            provider.root.id,
                                                            &source_rel,
                                                            &target_rel,
                                                            &effective_parent_id,
                                                            None,
                                                        )
                                                        .await
                                                        .is_ok();
                                                }
                                            }
                                        }
                                        let _ = provider.store.rebind_pinned_items_prefix(
                                            provider.root.id,
                                            &source_rel,
                                            &target_rel,
                                        );
                                        {
                                            let mut meta = provider.core.meta.lock().await;
                                            let src_ino_opt = meta
                                                .by_box_id
                                                .get(&ident.box_id)
                                                .copied()
                                                .or_else(|| meta.by_rel_path.get(&source_rel).copied());
                                            let new_parent_ino = meta
                                                .by_box_id
                                                .get(&effective_parent_id)
                                                .copied()
                                                .or_else(|| {
                                                    meta.by_rel_path
                                                        .get(&normalize_rel(dst_parent_rel))
                                                        .copied()
                                                })
                                                .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                                            if let Some(src_ino) = src_ino_opt {
                                                let backing = match ident.kind {
                                                    CfItemKind::Folder => NodeBacking::RemoteFolder {
                                                        box_id: ident.box_id.clone(),
                                                        etag: ident.etag.clone(),
                                                        modified_ns: mod_ns,
                                                    },
                                                    CfItemKind::File => NodeBacking::RemoteFile {
                                                        box_id: ident.box_id.clone(),
                                                        parent_box_id: effective_parent_id.clone(),
                                                        size: ident.size,
                                                        sha1: ident.sha1.clone(),
                                                        etag: ident.etag.clone(),
                                                        content_modified_at: ident
                                                            .content_modified_at
                                                            .clone(),
                                                        modified_ns: mod_ns,
                                                    },
                                                };
                                                meta.rebind_inode_on_rename(
                                                    src_ino,
                                                    new_parent_ino,
                                                    dst_name.to_string(),
                                                    target_rel.clone(),
                                                    backing,
                                                );
                                                if ident.kind == CfItemKind::Folder {
                                                    meta.rewrite_descendant_paths(
                                                        &source_rel,
                                                        &target_rel,
                                                    );
                                                }
                                            }
                                        }
                                        if !tracked_by_dirty_row {
                                            provider.pending_offline_moves.record(
                                                &source_rel,
                                                PendingOfflineMove {
                                                    kind: ident.kind,
                                                    box_id: ident.box_id.clone(),
                                                    target_rel: target_rel.clone(),
                                                    target_parent_box_id: effective_parent_id
                                                        .clone(),
                                                    move_parent: move_parent_arg.is_some(),
                                                    target_name: dst_name.to_string(),
                                                    etag: ident.etag.clone(),
                                                    size: ident.size,
                                                    sha1: ident.sha1.clone(),
                                                    content_modified_at: ident
                                                        .content_modified_at
                                                        .clone(),
                                                },
                                            );
                                        }
                                        provider.refresh_overlay();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
    }));
}

unsafe extern "system" fn cf_on_notify_file_close_completion(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        let Some(rel_path) = extract_rel_path(&provider, callback_info) else {
            return;
        };
        let (_, identity_opt) = extract_identity(callback_info);
        let (_, file_name) = split_parent_and_name(&rel_path);
        if rel_path.is_empty()
            || is_internal_root_control_file(&rel_path)
            || is_windows_atomic_temp_filename(file_name)
        {
            return;
        }
        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            let full = provider.local_path_for_rel(&rel_path);
            let full_c = full.clone();
            let rel_c = rel_path.clone();
            let Ok(Ok(snap)) = tokio::task::spawn_blocking(move || {
                ffi::query_placeholder_snapshot(&full_c, &rel_c)
            })
            .await
            else {
                return;
            };
            if !snap.is_dir
                && (!snap.in_sync || snap.modified_data_size > 0 || !snap.is_placeholder)
            {
                provider
                    .stage_local_file_for_upload(
                        &full,
                        &rel_path,
                        snap.identity.or(identity_opt),
                        None,
                    )
                    .await;
            }
        });
    }));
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
