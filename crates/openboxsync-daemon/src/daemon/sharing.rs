//! Daemon-side Box sharing orchestration:
//! - Background per-root sharing capability discovery on mount / root connect (bounded concurrency,
//!   in-memory only, zero SQLite bloat, zero idle CPU).
//! - Surgical background upload-before-share across `OnlineOnly` (0 B download + dirty flush),
//!   `ActiveTwoWay`, `LowFreqClone`, and `BackupUploadOnly` roots.
//! - Zero-downgrade `Copy Box Link` with parent-folder capability fallback and 403 step-down safety.
//! - Generalized `Open on Box Website` URL resolution with multi-select tab-bomb protection.

use super::badges::{match_path_to_sync_root, resolve_remote_entry_by_rel_path};
use super::*;
use crate::notifications::NotificationSpec;
use openboxsync_core::box_api::BoxApiError;
use openboxsync_core::db::TrackedItem;
use openboxsync_core::ipc::{BoxLinksResultDto, BoxWebUrlsResultDto, ShareSettingsDto};
use openboxsync_core::platform::file_identity_for_path;
use openboxsync_core::sharing::{
    box_web_item_url, box_web_item_url_from_api_base, select_effective_link_access,
    BoxShareCapabilities, ResolvedBoxLinkItem, ResolvedBoxWebItem, SharedLinkAccess,
    MAX_FOLDER_INLINE_UPLOAD_BYTES, MAX_FOLDER_INLINE_UPLOAD_FILES, MAX_OPEN_WEB_BATCH,
    MAX_SHARE_LINK_BATCH, SHARE_ACTION_NOTIFY_SLOT,
};
use openboxsync_core::transfers::{
    compute_file_sha1, upload_file_smart, TransferError, UploadRequest,
};
use std::collections::HashSet;

const MAX_CACHED_PARENT_FOLDER_CAPABILITIES: usize = 256;
const PARENT_FOLDER_CAPABILITIES_TTL: Duration = Duration::from_secs(600);
const MAX_CONCURRENT_CAPABILITY_PROBES: usize = 2;

#[derive(Debug, Default)]
pub(super) struct ShareCapabilityCache {
    by_root_id: HashMap<i64, BoxShareCapabilities>,
    by_folder_id: HashMap<String, (BoxShareCapabilities, Instant)>,
}

impl ShareCapabilityCache {
    pub(super) fn upsert_root(
        &mut self,
        root_id: i64,
        box_folder_id: String,
        caps: BoxShareCapabilities,
    ) {
        let now = Instant::now();
        self.upsert_folder(box_folder_id, caps.clone(), now);
        self.by_root_id.insert(root_id, caps);
    }

    pub(super) fn upsert_folder(
        &mut self,
        folder_id: String,
        caps: BoxShareCapabilities,
        now: Instant,
    ) {
        if self.by_folder_id.len() >= MAX_CACHED_PARENT_FOLDER_CAPABILITIES
            && !self.by_folder_id.contains_key(&folder_id)
        {
            self.by_folder_id.retain(|_, (_, ts)| {
                now.saturating_duration_since(*ts) < PARENT_FOLDER_CAPABILITIES_TTL
            });
            if self.by_folder_id.len() >= MAX_CACHED_PARENT_FOLDER_CAPABILITIES {
                if let Some(oldest_key) = self
                    .by_folder_id
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    self.by_folder_id.remove(&oldest_key);
                }
            }
        }
        self.by_folder_id.insert(folder_id, (caps, now));
    }

    pub(super) fn get_folder(&self, folder_id: &str) -> Option<BoxShareCapabilities> {
        let (caps, ts) = self.by_folder_id.get(folder_id)?;
        if ts.elapsed() < PARENT_FOLDER_CAPABILITIES_TTL {
            Some(caps.clone())
        } else {
            None
        }
    }

    pub(super) fn get_root(&self, root_id: i64) -> Option<BoxShareCapabilities> {
        self.by_root_id.get(&root_id).cloned()
    }

    pub(super) fn retain_roots(&mut self, active_root_ids: &HashSet<i64>) {
        self.by_root_id
            .retain(|rid, _| active_root_ids.contains(rid));
    }

    pub(super) fn clear(&mut self) {
        self.by_root_id.clear();
        self.by_folder_id.clear();
    }

    pub(super) fn probed_roots_count(&self) -> usize {
        self.by_root_id.len()
    }

    /// Returns the canonical ordered union of allowed shared-link access levels observed across
    /// probed roots (empty if no roots have been probed yet).
    pub(super) fn summary_allowed_access_levels(&self) -> Vec<SharedLinkAccess> {
        let mut seen = HashSet::new();
        for caps in self.by_root_id.values() {
            if let Some(ref lvls) = caps.allowed_shared_link_access_levels {
                for &lvl in lvls {
                    seen.insert(lvl);
                }
            }
        }
        SharedLinkAccess::ALL
            .into_iter()
            .filter(|lvl| seen.contains(lvl))
            .collect()
    }
}

struct PreparedShareItem {
    local_path: Option<String>,
    root_id: Option<i64>,
    box_id: String,
    parent_box_id: Option<String>,
    name: String,
    is_dir: bool,
    uploaded_before_share: bool,
    background_upload_files: usize,
}

fn load_ignore_filter_with_ancestors(
    store: &StateStore,
    root: &SyncRoot,
    root_dir: &Path,
    norm_rel: &str,
) -> IgnoreFilter {
    let mut filter = store
        .load_root_ignore_filter(root.id, root_dir)
        .unwrap_or_else(|_| IgnoreFilter::empty());
    if root.sync_mode == SyncMode::OnlineOnly || norm_rel.is_empty() {
        return filter;
    }
    let parts: Vec<&str> = norm_rel.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() > 1 {
        let mut cur_rel = String::new();
        for seg in &parts[..parts.len() - 1] {
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);
            let bi_path = root_dir.join(&cur_rel).join(BOXIGNORE_FILENAME);
            if let Ok(content) = std::fs::read_to_string(&bi_path) {
                filter.add_boxignore_file(&cur_rel, &content);
            }
        }
    }
    let self_bi = root_dir.join(norm_rel).join(BOXIGNORE_FILENAME);
    if let Ok(content) = std::fs::read_to_string(&self_bi) {
        filter.add_boxignore_file(norm_rel, &content);
    }
    filter
}

struct UnsyncedFolderScanResult {
    inline_files: Vec<(String, PathBuf, Option<TrackedItem>)>,
    total_unsynced: usize,
    exceeded_inline: bool,
}

fn collect_unsynced_local_files_bounded(
    store: &StateStore,
    root_id: i64,
    root_dir: &Path,
    folder_rel: &str,
    base_ignore: &IgnoreFilter,
) -> UnsyncedFolderScanResult {
    let mut to_upload: Vec<(String, PathBuf, Option<TrackedItem>)> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut total_unsynced: usize = 0;
    let mut exceeded_inline = false;

    let start_dir = if folder_rel.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(folder_rel)
    };
    let mut stack: Vec<(String, PathBuf, IgnoreFilter)> =
        vec![(folder_rel.to_string(), start_dir, base_ignore.clone())];

    while let Some((cur_rel, cur_dir, mut cur_ignore)) = stack.pop() {
        if !cur_rel.is_empty() {
            if let Ok(content) = std::fs::read_to_string(cur_dir.join(BOXIGNORE_FILENAME)) {
                cur_ignore.add_boxignore_file(&cur_rel, &content);
            }
        }
        let Ok(rd) = std::fs::read_dir(&cur_dir) else {
            continue;
        };
        let mut entries: Vec<std::fs::DirEntry> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if matches!(
                name,
                ROOT_MARKER_FILENAME | LEGACY_ROOT_MARKER_FILENAME | ".noindex"
            ) {
                continue;
            }
            let child_rel = if cur_rel.is_empty() {
                name.to_string()
            } else {
                format!("{cur_rel}/{name}")
            };
            let child_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&child_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_dir = meta.is_dir();
            if cur_ignore.should_ignore_local_with_disk_root(root_dir, &child_rel, is_dir) {
                continue;
            }
            if is_dir {
                stack.push((child_rel, child_path, cur_ignore.clone()));
            } else if meta.is_file() {
                let tracked = store
                    .get_tracked_item_by_rel_path(root_id, &child_rel)
                    .ok()
                    .flatten();
                let is_clean_synced = tracked.as_ref().is_some_and(|t| {
                    t.item_type == ItemType::File
                        && t.sync_state == SyncState::Synced
                        && t.size as u64 == meta.len()
                        && t.local_mtime_ns == metadata_mtime_ns(&meta)
                });
                if !is_clean_synced {
                    total_unsynced += 1;
                    total_bytes = total_bytes.saturating_add(meta.len());
                    if total_unsynced > MAX_FOLDER_INLINE_UPLOAD_FILES
                        || total_bytes > MAX_FOLDER_INLINE_UPLOAD_BYTES
                    {
                        exceeded_inline = true;
                        // Keep counting up to a fast cap so the user sees an accurate estimate.
                        if total_unsynced >= 500 {
                            return UnsyncedFolderScanResult {
                                inline_files: Vec::new(),
                                total_unsynced,
                                exceeded_inline: true,
                            };
                        }
                    } else {
                        to_upload.push((child_rel, child_path, tracked));
                    }
                }
            }
        }
    }

    if exceeded_inline {
        UnsyncedFolderScanResult {
            inline_files: Vec::new(),
            total_unsynced,
            exceeded_inline: true,
        }
    } else {
        UnsyncedFolderScanResult {
            inline_files: to_upload,
            total_unsynced,
            exceeded_inline: false,
        }
    }
}

fn map_box_share_error(err: BoxApiError, item_name: &str) -> (&'static str, String) {
    match err {
        BoxApiError::NotFound(_) => (
            "remote_not_found",
            format!(
                "'{item_name}' was moved or deleted on Box. Run 'Refresh from Box' and try again."
            ),
        ),
        BoxApiError::Forbidden { message, .. } => (
            "share_not_allowed",
            format!("Box blocked sharing '{item_name}' due to folder or account permissions ({message})."),
        ),
        BoxApiError::Auth(a) => ("auth_error", format!("Box authentication failed: {a}")),
        BoxApiError::RateLimited {
            retry_after_secs, ..
        } => (
            "rate_limited",
            format!("Box rate-limited this request; try again in {retry_after_secs}s."),
        ),
        other => ("box_api_error", other.to_string()),
    }
}

impl DaemonController {
    /// Returns the generalized Box web application URL (`https://app.box.com/...`,
    /// `https://app.box-gov.com/...`, or custom enterprise domain) for a Box file or folder.
    pub(super) fn box_web_item_url(&self, is_dir: bool, box_item_id: &str) -> String {
        if let Ok(Some(mode_cfg)) = AuthModeConfig::load(&self.paths.auth_mode_path()) {
            let mut eps = mode_cfg.cloud_preset.endpoints();
            if let Some(ref api) = mode_cfg.api_base_url {
                if !api.trim().is_empty() {
                    eps.api_base_url = api.clone();
                }
            }
            // Prefer explicit non-default daemon `api_base_url` override when set (e.g. Custom).
            if self.api_base_url != DEFAULT_BOX_API_BASE_URL
                && !self.api_base_url.starts_with("http://127.0.0.1")
                && !self.api_base_url.starts_with("http://localhost")
            {
                eps.api_base_url = self.api_base_url.clone();
            }
            return box_web_item_url(&eps, is_dir, box_item_id);
        }
        box_web_item_url_from_api_base(&self.api_base_url, is_dir, box_item_id)
    }

    pub(super) fn cached_share_allowed_levels(&self) -> Vec<SharedLinkAccess> {
        self.share_capabilities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .summary_allowed_access_levels()
    }

    pub(super) fn get_share_settings(&self) -> Result<ShareSettingsDto, (&'static str, String)> {
        let default_access = self
            .store
            .default_shared_link_access()
            .map_err(|e| ("db_error", e.to_string()))?;
        let (allowed, probed_roots) = {
            let guard = self
                .share_capabilities
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (
                guard.summary_allowed_access_levels(),
                guard.probed_roots_count(),
            )
        };
        Ok(ShareSettingsDto {
            default_shared_link_access: default_access,
            cached_allowed_access_levels: allowed,
            probed_roots,
        })
    }

    pub(super) async fn set_default_shared_link_access(
        &self,
        access: SharedLinkAccess,
    ) -> Result<ShareSettingsDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.set_default_shared_link_access_meta(access))
            .await
            .map_err(|e| ("internal_error", e.to_string()))?
            .map_err(|e| ("db_error", e.to_string()))?;
        self.get_share_settings()
    }

    /// Asynchronously probes per-root Box sharing capabilities in the background with bounded
    /// concurrency (`<= 2`) and zero SQLite writes or startup delay.
    pub(super) fn spawn_background_share_capability_probe(self: &Arc<Self>) {
        if self.shutdown_cancel.is_cancelled() {
            return;
        }
        let ctrl = Arc::clone(self);
        tokio::spawn(async move {
            ctrl.probe_root_share_capabilities_now().await;
        });
    }

    /// Runs bounded background capability discovery for all enabled sync roots.
    pub(super) async fn probe_root_share_capabilities_now(&self) {
        if self.shutdown_cancel.is_cancelled() {
            return;
        }
        let Some(engine) = self.current_engine().await else {
            return;
        };
        let store = Arc::clone(&self.store);
        let Ok(roots) = tokio::task::spawn_blocking(move || store.list_sync_roots())
            .await
            .unwrap_or_else(|_| Ok(Vec::new()))
        else {
            return;
        };

        let enabled_roots: Vec<SyncRoot> = roots.into_iter().filter(|r| r.enabled).collect();
        let active_ids: HashSet<i64> = enabled_roots.iter().map(|r| r.id).collect();
        {
            let mut cache = self
                .share_capabilities
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cache.retain_roots(&active_ids);
        }
        if enabled_roots.is_empty() {
            return;
        }

        // Deduplicate by `box_folder_id` so multiple roots sharing a folder ID probe once.
        let mut roots_by_folder: HashMap<String, Vec<i64>> = HashMap::new();
        for r in enabled_roots {
            roots_by_folder
                .entry(r.box_folder_id)
                .or_default()
                .push(r.id);
        }

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CAPABILITY_PROBES));
        let mut join_set = tokio::task::JoinSet::new();
        for (folder_id, root_ids) in roots_by_folder {
            if self.shutdown_cancel.is_cancelled() {
                break;
            }
            let client = engine.client.clone();
            let cache = Arc::clone(&self.share_capabilities);
            let cancel = self.shutdown_cancel.clone();
            let sem_c = Arc::clone(&sem);
            join_set.spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return;
                };
                if cancel.is_cancelled() {
                    return;
                }
                match client.get_folder_share_capabilities(&folder_id).await {
                    Ok(caps) => {
                        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
                        for rid in root_ids {
                            guard.upsert_root(rid, folder_id.clone(), caps.clone());
                        }
                        tracing::debug!(
                            box_folder_id = %folder_id,
                            allowed_levels = ?caps.allowed_shared_link_access_levels,
                            can_share = ?caps.can_share,
                            "cached Box folder sharing capabilities"
                        );
                    }
                    Err(err) => {
                        tracing::debug!(
                            box_folder_id = %folder_id,
                            error = %err,
                            "skipped background Box sharing capability probe (will re-check on share action)"
                        );
                    }
                }
            });
        }

        while join_set.join_next().await.is_some() {}
    }

    fn emit_share_progress_notice(&self, title: &str, body: &str) {
        let spec = NotificationSpec::replaceable(
            SHARE_ACTION_NOTIFY_SLOT,
            title,
            body,
            NotificationUrgency::Low,
            true,
            Some(5000),
        )
        .with_explicit_user_action(true);
        self.notifier.notify_spec(spec);
    }

    async fn ensure_share_engine(&self) -> Result<Arc<SyncEngine>, (&'static str, String)> {
        {
            let st = self.state.lock().await;
            if st.phase == DaemonPhase::PausedNeedsRecovery {
                return Err((
                    "recovery_needed",
                    "OpenBoxSync is paused for recovery. Open OpenBoxSync to resolve the recovery check first."
                        .to_string(),
                ));
            }
            if st.phase == DaemonPhase::AuthRequired || !st.auth_configured {
                return Err((
                    "auth_missing",
                    "Sign in to Box in OpenBoxSync first before sharing or opening items on Box."
                        .to_string(),
                ));
            }
        }
        self.current_engine().await.ok_or((
            "auth_missing",
            "Box connection is not initialized yet. Check your Box sign-in in OpenBoxSync."
                .to_string(),
        ))
    }

    async fn ensure_remote_folder_path(
        &self,
        engine: &SyncEngine,
        root: &SyncRoot,
        folder_rel: &str,
    ) -> Result<(String, Option<String>, bool), (&'static str, String)> {
        let norm = normalize_rel_path(folder_rel);
        if norm.is_empty() {
            return Ok((root.box_folder_id.clone(), None, false));
        }

        let mut cur_parent_id = root.box_folder_id.clone();
        let mut prev_parent_id: Option<String> = None;
        let mut cur_rel = String::new();
        let mut created_any = false;
        let root_dir = effective_sync_root_path(root);

        for seg in norm.split('/').filter(|s| !s.is_empty()) {
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);

            if let Ok(Some(tracked)) = self.store.get_tracked_item_by_rel_path(root.id, &cur_rel) {
                if tracked.item_type == ItemType::Folder && !tracked.box_id.is_empty() {
                    prev_parent_id = Some(cur_parent_id);
                    cur_parent_id = tracked.box_id;
                    continue;
                }
            }

            let created_or_found = match engine.client.create_folder(&cur_parent_id, seg).await {
                Ok(entry) => {
                    created_any = true;
                    entry
                }
                Err(BoxApiError::Conflict { conflicts, .. }) => {
                    if let Some(c) = conflicts
                        .into_iter()
                        .find(|c| c.item_type == "folder" && !c.id.is_empty())
                    {
                        engine
                            .client
                            .get_folder_info(&c.id)
                            .await
                            .map_err(|e| map_box_share_error(e, seg))?
                    } else {
                        let items = engine
                            .client
                            .list_all_folder_items(&cur_parent_id)
                            .await
                            .map_err(|e| map_box_share_error(e, seg))?;
                        items
                            .into_iter()
                            .find(|e| {
                                e.item_type == "folder" && e.name.eq_ignore_ascii_case(seg)
                            })
                            .ok_or((
                                "box_conflict",
                                format!(
                                    "A different item named '{seg}' already exists in this Box folder."
                                ),
                            ))?
                    }
                }
                Err(err) => return Err(map_box_share_error(err, seg)),
            };

            let local_dir = root_dir.join(&cur_rel);
            let (local_meta, ident) = tokio::task::spawn_blocking(move || {
                let meta = std::fs::symlink_metadata(&local_dir).ok();
                let id = file_identity_for_path(&local_dir, meta.as_ref());
                (meta, id)
            })
            .await
            .unwrap_or((None, None));
            let tracked_folder = TrackedItem {
                box_id: created_or_found.id.clone(),
                parent_box_id: Some(cur_parent_id.clone()),
                sync_root_id: root.id,
                rel_path: cur_rel.clone(),
                name: created_or_found.name.clone(),
                item_type: ItemType::Folder,
                sha1: None,
                etag: created_or_found.etag.clone(),
                size: 0,
                local_mtime_ns: local_meta.as_ref().and_then(metadata_mtime_ns),
                remote_modified_at: created_or_found.effective_modified_at().map(str::to_string),
                local_ino: ident.map(|i| i.ino),
                local_dev: ident.map(|i| i.dev),
                sync_state: SyncState::Synced,
                last_synced_at: Some(format_utc(Utc::now())),
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            };
            let _ = self.store.upsert_tracked_item(&tracked_folder);
            prev_parent_id = Some(cur_parent_id);
            cur_parent_id = created_or_found.id;
        }

        Ok((cur_parent_id, prev_parent_id, created_any))
    }

    async fn upload_single_local_file_for_share(
        &self,
        engine: &SyncEngine,
        root: &SyncRoot,
        parent_folder_id: &str,
        rel_path: &str,
        local_path: &Path,
        existing_tracked: Option<&TrackedItem>,
    ) -> Result<openboxsync_core::box_api::BoxEntry, (&'static str, String)> {
        let name = Path::new(rel_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(rel_path);

        let existing_file_id = existing_tracked
            .filter(|t| t.item_type == ItemType::File && !t.box_id.is_empty())
            .map(|t| t.box_id.as_str());
        let if_match_etag = existing_tracked.and_then(|t| t.etag.as_deref());

        let req = UploadRequest {
            sync_root_id: root.id,
            rel_path,
            parent_folder_id,
            existing_file_id,
            if_match_etag,
            local_path,
            content_modified_at: None,
        };

        let outcome =
            match upload_file_smart(&engine.client, &engine.store, &req, &engine.transfer_config)
                .await
            {
                Ok(out) => out,
                Err(TransferError::Api(BoxApiError::Conflict { conflicts, .. }))
                    if existing_file_id.is_none() =>
                {
                    // A remote file with the same name already exists (e.g. before initial sync caught up):
                    // upload a new version cleanly onto the matching file ID.
                    if let Some(c) = conflicts
                        .into_iter()
                        .find(|c| c.item_type == "file" && !c.id.is_empty())
                    {
                        let retry_req = UploadRequest {
                            sync_root_id: root.id,
                            rel_path,
                            parent_folder_id,
                            existing_file_id: Some(&c.id),
                            if_match_etag: None,
                            local_path,
                            content_modified_at: None,
                        };
                        upload_file_smart(
                            &engine.client,
                            &engine.store,
                            &retry_req,
                            &engine.transfer_config,
                        )
                        .await
                        .map_err(|e| match e {
                            TransferError::Api(api_err) => map_box_share_error(api_err, name),
                            other => (
                                "upload_failed",
                                format!("Failed uploading '{name}': {other}"),
                            ),
                        })?
                    } else {
                        return Err((
                            "box_conflict",
                            format!("A conflicting item named '{name}' already exists on Box."),
                        ));
                    }
                }
                Err(TransferError::Api(api_err)) => return Err(map_box_share_error(api_err, name)),
                Err(other) => {
                    return Err((
                        "upload_failed",
                        format!("Failed uploading '{name}' before sharing: {other}"),
                    ));
                }
            };

        let entry = outcome.entry;
        let tracked_file = TrackedItem {
            box_id: entry.id.clone(),
            parent_box_id: Some(parent_folder_id.to_string()),
            sync_root_id: root.id,
            rel_path: rel_path.to_string(),
            name: entry.name.clone(),
            item_type: ItemType::File,
            sha1: entry.sha1.clone().or(Some(outcome.file_sha1_hex)),
            etag: entry.etag.clone(),
            size: entry.size.unwrap_or(outcome.source_size) as i64,
            local_mtime_ns: outcome.source_mtime_ns,
            remote_modified_at: entry.effective_modified_at().map(str::to_string),
            local_ino: outcome.source_ino,
            local_dev: outcome.source_dev,
            sync_state: SyncState::Synced,
            last_synced_at: Some(format_utc(Utc::now())),
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        };
        let _ = self.store.upsert_tracked_item(&tracked_file);
        Ok(entry)
    }

    async fn resolve_or_upload_local_path_for_share(
        &self,
        engine: &SyncEngine,
        all_roots: &[SyncRoot],
        raw_path: &str,
        action_verb: &str,
    ) -> Result<PreparedShareItem, (&'static str, String)> {
        if raw_path.trim().is_empty() {
            return Err(("invalid_path", "Target path cannot be empty.".to_string()));
        }
        let target_path = Path::new(raw_path);
        let Some((root, rel_path)) = match_path_to_sync_root(target_path, all_roots) else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Path '{}' is not inside any configured OpenBoxSync folder.",
                    target_path.display()
                ),
            ));
        };
        if !root.enabled {
            return Err((
                "root_disabled",
                format!(
                    "Folder '{}' is currently disabled in OpenBoxSync.",
                    root.name
                ),
            ));
        }

        let norm_rel = normalize_rel_path(&rel_path);
        let root_dir = effective_sync_root_path(&root);

        if norm_rel.is_empty() {
            return Ok(PreparedShareItem {
                local_path: Some(raw_path.to_string()),
                root_id: Some(root.id),
                box_id: root.box_folder_id.clone(),
                parent_box_id: None,
                name: root.name.clone(),
                is_dir: true,
                uploaded_before_share: false,
                background_upload_files: 0,
            });
        }

        if matches!(
            norm_rel.as_str(),
            ROOT_MARKER_FILENAME | LEGACY_ROOT_MARKER_FILENAME | ".noindex"
        ) {
            return Err((
                "path_ignored",
                "OpenBoxSync internal metadata files are not synced to Box and cannot be shared."
                    .to_string(),
            ));
        }

        if root.sync_mode == SyncMode::OnlineOnly {
            let ignore = self.load_root_ignore_filter(&root);
            // IMPORTANT: Never call `std::fs::symlink_metadata(target_path)` on a mounted
            // `OnlineOnly` FUSE path from inside the daemon process — blocking a Tokio worker
            // thread in a VFS syscall against our own `/dev/fuse` loop can deadlock! Check
            // file-level ignore rules first, then resolve `is_dir` purely from in-memory
            // `VirtualFsCore` metadata (or headless Box metadata) with zero VFS syscalls.
            if ignore.should_ignore_local(&norm_rel, false) {
                return Err((
                    "path_ignored",
                    format!(
                        "'{}' is excluded by your OpenBoxSync ignore rules and is not synced to Box.",
                        target_path.display()
                    ),
                ));
            }

            let mut uploaded_any = false;
            if let Some(hyd) = self.current_hydration().await {
                let prefix_slash = format!("{norm_rel}/");
                let dirty_matches: Vec<String> = self
                    .store
                    .list_dirty_staging_for_root(root.id)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|d| {
                        matches!(
                            d.dirty_state,
                            DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
                        ) && (d.rel_path == norm_rel || d.rel_path.starts_with(&prefix_slash))
                    })
                    .map(|d| d.rel_path)
                    .collect();

                if !dirty_matches.is_empty() {
                    let disp = target_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&norm_rel);
                    self.emit_share_progress_notice(
                        &format!("Uploading before {action_verb}..."),
                        &format!("Uploading unsynced changes for '{disp}' to Box first..."),
                    );
                    self.ops.preempt_if_lower_priority_active(
                        OP_PRIORITY_INTERACTIVE,
                        PreemptReason::HigherPriority,
                    );
                    let _sync_guard = tokio::select! {
                        biased;
                        _ = self.shutdown_cancel.cancelled() => {
                            return Err(("daemon_shutting_down", "Daemon is shutting down.".to_string()));
                        }
                        guard = self.sync_lock.lock() => guard,
                    };
                    let _ = hyd.wait_for_active_uploads(None).await;
                    let remaining_dirty: Vec<String> = self
                        .store
                        .list_dirty_staging_for_root(root.id)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|d| {
                            matches!(
                                d.dirty_state,
                                DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
                            ) && (d.rel_path == norm_rel || d.rel_path.starts_with(&prefix_slash))
                        })
                        .map(|d| d.rel_path)
                        .collect();
                    for d_rel in remaining_dirty {
                        if let Some(flushed) = self
                            .mount_manager
                            .flush_dirty_rel_path(root.id, &d_rel)
                            .await
                        {
                            if flushed {
                                uploaded_any = true;
                            }
                        } else if hyd.flush_dirty_file(root.id, &d_rel).await.is_ok() {
                            uploaded_any = true;
                        }
                    }
                    self.mount_manager.refresh_all_overlays().await;
                }
            }

            // Fast path: resolve directly from mounted `OnlineOnly` `VirtualFsCore` metadata cache
            // with **0 B** file content download and **zero** VFS syscalls into our own FUSE mount!
            if let Some(res) = self
                .mount_manager
                .resolve_rel_path_box_item(root.id, &norm_rel)
                .await
            {
                match res {
                    Ok(item) => {
                        if ignore.should_ignore_local(&norm_rel, item.is_dir) {
                            return Err((
                                "path_ignored",
                                format!(
                                    "'{}' is excluded by your OpenBoxSync ignore rules and is not synced to Box.",
                                    target_path.display()
                                ),
                            ));
                        }
                        if !item.is_local_dirty_only && !item.box_id.is_empty() {
                            return Ok(PreparedShareItem {
                                local_path: Some(raw_path.to_string()),
                                root_id: Some(root.id),
                                box_id: item.box_id,
                                parent_box_id: item.parent_box_id,
                                name: item.name,
                                is_dir: item.is_dir,
                                uploaded_before_share: uploaded_any,
                                background_upload_files: 0,
                            });
                        }
                        return Err((
                            "upload_failed",
                            format!(
                                "'{}' still has unsynced local changes that could not be uploaded to Box yet.",
                                item.name
                            ),
                        ));
                    }
                    Err(errno) => {
                        if ignore.should_ignore_local(&norm_rel, true) {
                            return Err((
                                "path_ignored",
                                format!(
                                    "'{}' is excluded by your OpenBoxSync ignore rules and is not synced to Box.",
                                    target_path.display()
                                ),
                            ));
                        }
                        tracing::debug!(
                            root_id = root.id,
                            rel_path = %norm_rel,
                            errno,
                            "mounted OnlineOnly lookup missed; trying headless Box path lookup"
                        );
                    }
                }
            }

            let (entry, parent_id) =
                resolve_remote_entry_by_rel_path(&engine.client, &root.box_folder_id, &norm_rel)
                    .await
                    .map_err(|msg| ("remote_not_found", msg))?;
            let is_dir = entry.item_type == "folder";
            if ignore.should_ignore_local(&norm_rel, is_dir) {
                return Err((
                    "path_ignored",
                    format!(
                        "'{}' is excluded by your OpenBoxSync ignore rules and is not synced to Box.",
                        target_path.display()
                    ),
                ));
            }
            return Ok(PreparedShareItem {
                local_path: Some(raw_path.to_string()),
                root_id: Some(root.id),
                box_id: entry.id,
                parent_box_id: Some(parent_id),
                name: entry.name,
                is_dir,
                uploaded_before_share: uploaded_any,
                background_upload_files: 0,
            });
        }

        // Disk-backed root (`ActiveTwoWay`, `LowFreqClone`, `BackupUploadOnly`).
        let local_full = root_dir.join(&norm_rel);
        let (local_meta, ignore, is_ignored) = {
            let store_c = Arc::clone(&self.store);
            let root_c = root.clone();
            let root_dir_c = root_dir.to_path_buf();
            let norm_rel_c = norm_rel.clone();
            let local_full_c = local_full.clone();
            tokio::task::spawn_blocking(
                move || -> Result<(std::fs::Metadata, IgnoreFilter, bool), (&'static str, String)> {
                    let meta = std::fs::metadata(&local_full_c).map_err(|_| {
                        (
                            "not_found",
                            format!(
                                "Local path '{}' does not exist on disk.",
                                local_full_c.display()
                            ),
                        )
                    })?;
                    let is_dir = meta.is_dir();
                    let ig = load_ignore_filter_with_ancestors(
                        &store_c,
                        &root_c,
                        &root_dir_c,
                        &norm_rel_c,
                    );
                    let ignored =
                        ig.should_ignore_local_with_disk_root(&root_dir_c, &norm_rel_c, is_dir);
                    Ok((meta, ig, ignored))
                },
            )
            .await
            .map_err(|e| ("internal_error", e.to_string()))??
        };
        let is_dir = local_meta.is_dir();

        if is_ignored {
            return Err((
                "path_ignored",
                format!(
                    "'{}' is excluded by your OpenBoxSync ignore rules and is not synced to Box.",
                    target_path.display()
                ),
            ));
        }

        let existing = self
            .store
            .get_tracked_item_by_rel_path(root.id, &norm_rel)
            .map_err(|e| ("db_error", e.to_string()))?;

        if !is_dir {
            if let Some(ref tracked) = existing {
                if tracked.item_type == ItemType::File
                    && !tracked.box_id.is_empty()
                    && tracked.sync_state == SyncState::Synced
                    && tracked.size as u64 == local_meta.len()
                {
                    let mtime_matches = tracked.local_mtime_ns == metadata_mtime_ns(&local_meta);
                    let content_matches = if mtime_matches {
                        true
                    } else if let Some(ref expected_sha1) = tracked.sha1 {
                        compute_file_sha1(&local_full, 256 * 1024)
                            .await
                            .is_ok_and(|(hex, _, _)| hex.eq_ignore_ascii_case(expected_sha1))
                    } else {
                        false
                    };
                    if content_matches {
                        return Ok(PreparedShareItem {
                            local_path: Some(raw_path.to_string()),
                            root_id: Some(root.id),
                            box_id: tracked.box_id.clone(),
                            parent_box_id: tracked.parent_box_id.clone(),
                            name: tracked.name.clone(),
                            is_dir: false,
                            uploaded_before_share: false,
                            background_upload_files: 0,
                        });
                    }
                }
            }

            let file_name = local_full
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&norm_rel);
            self.emit_share_progress_notice(
                &format!("Uploading before {action_verb}..."),
                &format!("Uploading '{file_name}' to Box first..."),
            );

            // Serialize upload-before-share mutations against `sync_lock` so concurrent syncs
            // cannot race on `transfer_sessions` or `tracked_items`.
            self.ops.preempt_if_lower_priority_active(
                OP_PRIORITY_INTERACTIVE,
                PreemptReason::HigherPriority,
            );
            let _sync_guard = tokio::select! {
                biased;
                _ = self.shutdown_cancel.cancelled() => {
                    return Err(("daemon_shutting_down", "Daemon is shutting down.".to_string()));
                }
                guard = self.sync_lock.lock() => guard,
            };

            // Re-check tracked state under `sync_lock` in case a preempted sync just uploaded it.
            let fresh_existing = self
                .store
                .get_tracked_item_by_rel_path(root.id, &norm_rel)
                .map_err(|e| ("db_error", e.to_string()))?;
            if let Some(ref tracked) = fresh_existing {
                if tracked.item_type == ItemType::File
                    && !tracked.box_id.is_empty()
                    && tracked.sync_state == SyncState::Synced
                    && tracked.size as u64 == local_meta.len()
                    && tracked.local_mtime_ns == metadata_mtime_ns(&local_meta)
                {
                    return Ok(PreparedShareItem {
                        local_path: Some(raw_path.to_string()),
                        root_id: Some(root.id),
                        box_id: tracked.box_id.clone(),
                        parent_box_id: tracked.parent_box_id.clone(),
                        name: tracked.name.clone(),
                        is_dir: false,
                        uploaded_before_share: false,
                        background_upload_files: 0,
                    });
                }
            }

            let parent_rel = norm_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            let (parent_box_id, _, _) = self
                .ensure_remote_folder_path(engine, &root, parent_rel)
                .await?;
            let uploaded = self
                .upload_single_local_file_for_share(
                    engine,
                    &root,
                    &parent_box_id,
                    &norm_rel,
                    &local_full,
                    fresh_existing.as_ref(),
                )
                .await?;
            drop(_sync_guard);
            self.notify_badge_epoch_for_paths(&[local_full]);

            return Ok(PreparedShareItem {
                local_path: Some(raw_path.to_string()),
                root_id: Some(root.id),
                box_id: uploaded.id,
                parent_box_id: Some(parent_box_id),
                name: uploaded.name,
                is_dir: false,
                uploaded_before_share: true,
                background_upload_files: 0,
            });
        }

        // Folder inside disk-backed root: check whether remote folder creation or inline file
        // uploads are actually needed so already-synced folders stay lock-free.
        let folder_name = local_full
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&root.name)
            .to_string();
        let existing_tracked_folder = existing
            .as_ref()
            .filter(|t| t.item_type == ItemType::Folder && !t.box_id.is_empty());

        let store_for_scan = Arc::clone(&self.store);
        let root_dir_owned = root_dir.to_path_buf();
        let norm_rel_owned = norm_rel.clone();
        let ignore_for_scan = ignore.clone();
        let root_id = root.id;
        let initial_scan = tokio::task::spawn_blocking(move || {
            collect_unsynced_local_files_bounded(
                &store_for_scan,
                root_id,
                &root_dir_owned,
                &norm_rel_owned,
                &ignore_for_scan,
            )
        })
        .await
        .map_err(|e| ("internal_error", e.to_string()))?;

        let needs_folder_create = existing_tracked_folder.is_none();
        let needs_inline_uploads = initial_scan.total_unsynced > 0
            && !initial_scan.exceeded_inline
            && !initial_scan.inline_files.is_empty();

        if !needs_folder_create && !needs_inline_uploads {
            let tracked = existing_tracked_folder.unwrap();
            let mut background_upload_files = 0usize;
            if initial_scan.total_unsynced > 0 {
                background_upload_files = initial_scan.total_unsynced;
                let _ = self.ops.enqueue_local_watch_sync(
                    root.id,
                    vec![norm_rel.clone()],
                    false,
                    false,
                    Some(&root.name),
                );
            }
            return Ok(PreparedShareItem {
                local_path: Some(raw_path.to_string()),
                root_id: Some(root.id),
                box_id: tracked.box_id.clone(),
                parent_box_id: tracked.parent_box_id.clone(),
                name: folder_name,
                is_dir: true,
                uploaded_before_share: false,
                background_upload_files,
            });
        }

        // Acquire `sync_lock` ONLY when creating remote folders or uploading inline files.
        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let _sync_guard = tokio::select! {
            biased;
            _ = self.shutdown_cancel.cancelled() => {
                return Err(("daemon_shutting_down", "Daemon is shutting down.".to_string()));
            }
            guard = self.sync_lock.lock() => guard,
        };

        let (folder_box_id, parent_box_id, created_folder) = self
            .ensure_remote_folder_path(engine, &root, &norm_rel)
            .await?;

        let scan_under_lock = if needs_inline_uploads {
            let store_for_rescan = Arc::clone(&self.store);
            let root_dir_rescan = root_dir.to_path_buf();
            let norm_rel_rescan = norm_rel.clone();
            let ignore_rescan = ignore.clone();
            tokio::task::spawn_blocking(move || {
                collect_unsynced_local_files_bounded(
                    &store_for_rescan,
                    root_id,
                    &root_dir_rescan,
                    &norm_rel_rescan,
                    &ignore_rescan,
                )
            })
            .await
            .map_err(|e| ("internal_error", e.to_string()))?
        } else {
            initial_scan
        };

        let UnsyncedFolderScanResult {
            inline_files,
            total_unsynced,
            exceeded_inline,
        } = scan_under_lock;

        let mut uploaded_any = created_folder;
        let mut background_upload_files = 0usize;

        if total_unsynced > 0 {
            if !exceeded_inline && !inline_files.is_empty() {
                self.emit_share_progress_notice(
                    &format!("Uploading before {action_verb}..."),
                    &format!(
                        "Uploading {} unsynced file(s) in '{}' to Box first...",
                        inline_files.len(),
                        folder_name
                    ),
                );
                for (child_rel, child_path, child_tracked) in inline_files {
                    let child_parent_rel = child_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                    let (child_parent_box_id, _, _) = self
                        .ensure_remote_folder_path(engine, &root, child_parent_rel)
                        .await?;
                    let _ = self
                        .upload_single_local_file_for_share(
                            engine,
                            &root,
                            &child_parent_box_id,
                            &child_rel,
                            &child_path,
                            child_tracked.as_ref(),
                        )
                        .await?;
                    uploaded_any = true;
                }
                drop(_sync_guard);
                self.notify_badge_epoch_for_paths(&[local_full]);
            } else {
                drop(_sync_guard);
                background_upload_files = total_unsynced;
                let _ = self.ops.enqueue_local_watch_sync(
                    root.id,
                    vec![norm_rel.clone()],
                    false,
                    false,
                    Some(&root.name),
                );
            }
        } else {
            drop(_sync_guard);
        }

        Ok(PreparedShareItem {
            local_path: Some(raw_path.to_string()),
            root_id: Some(root.id),
            box_id: folder_box_id,
            parent_box_id,
            name: folder_name.to_string(),
            is_dir: true,
            uploaded_before_share: uploaded_any,
            background_upload_files,
        })
    }

    async fn resolve_fallback_folder_capabilities(
        &self,
        engine: &SyncEngine,
        root_id: Option<i64>,
        parent_box_id: Option<&str>,
    ) -> Option<BoxShareCapabilities> {
        if let Some(pid) = parent_box_id.filter(|s| !s.is_empty()) {
            let cached = self
                .share_capabilities
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_folder(pid);
            if let Some(c) = cached {
                if c.allowed_shared_link_access_levels.is_some() {
                    return Some(c);
                }
            }
            if let Ok(fetched) = engine.client.get_folder_share_capabilities(pid).await {
                self.share_capabilities
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .upsert_folder(pid.to_string(), fetched.clone(), Instant::now());
                if fetched.allowed_shared_link_access_levels.is_some() {
                    return Some(fetched);
                }
            }
        }
        if let Some(rid) = root_id {
            let cached = self
                .share_capabilities
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_root(rid);
            if let Some(c) = cached {
                if c.allowed_shared_link_access_levels.is_some() {
                    return Some(c);
                }
            }
        }
        None
    }

    async fn resolve_or_create_single_box_link(
        &self,
        engine: &SyncEngine,
        prepared: PreparedShareItem,
        default_access: SharedLinkAccess,
        access_override: Option<SharedLinkAccess>,
    ) -> Result<ResolvedBoxLinkItem, (&'static str, String)> {
        if prepared.is_dir && prepared.box_id == "0" {
            return Err((
                "root_not_shareable",
                "Your top-level Box 'All Files' folder cannot be shared with a link. Choose a folder or file inside it, or use 'Open on Box Website'."
                    .to_string(),
            ));
        }

        // Always re-verify item-level shared link, permissions, and policy overrides live.
        let live_meta = engine
            .client
            .get_item_share_metadata(&prepared.box_id, prepared.is_dir)
            .await
            .map_err(|e| map_box_share_error(e, &prepared.name))?;

        let display_name = if !live_meta.name.trim().is_empty() {
            live_meta.name.clone()
        } else {
            prepared.name.clone()
        };
        let parent_id_for_policy = live_meta
            .parent
            .as_ref()
            .map(|p| p.id.as_str())
            .or(prepared.parent_box_id.as_deref());

        // Cache folder capabilities whenever we fetch a folder live.
        if prepared.is_dir {
            self.share_capabilities
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .upsert_folder(
                    prepared.box_id.clone(),
                    live_meta.capabilities(),
                    Instant::now(),
                );
        }

        // Never weaken or alter an existing active shared link unless the caller explicitly asked
        // for a different access level via `--access`.
        if let Some(ref existing_link) = live_meta.shared_link {
            if !existing_link.url.is_empty() {
                let existing_access = existing_link
                    .effective_access_level()
                    .unwrap_or(SharedLinkAccess::Collaborators);
                let reuse_existing = match access_override {
                    None => true,
                    Some(explicit) => explicit == existing_access,
                };
                if reuse_existing {
                    return Ok(ResolvedBoxLinkItem {
                        local_path: prepared.local_path,
                        box_id: prepared.box_id,
                        name: display_name,
                        is_dir: prepared.is_dir,
                        url: existing_link.url.clone(),
                        access: existing_access,
                        created_new: false,
                        stepped_down_from: None,
                        is_password_enabled: existing_link.is_password_enabled,
                        uploaded_before_share: prepared.uploaded_before_share,
                        background_upload_files: prepared.background_upload_files,
                    });
                }
            }
        }

        let item_caps = live_meta.capabilities();
        if item_caps.can_share == Some(false) {
            return Err((
                "share_not_allowed",
                format!("You do not have permission on Box to share '{display_name}' with a link."),
            ));
        }

        let desired_access = access_override.unwrap_or(default_access);
        let fallback_caps = if item_caps.allowed_shared_link_access_levels.is_none() {
            self.resolve_fallback_folder_capabilities(
                engine,
                prepared.root_id,
                parent_id_for_policy,
            )
            .await
        } else {
            None
        };
        let allowed_opt = item_caps.effective_allowed_access_levels(fallback_caps.as_ref());

        let candidates: Vec<SharedLinkAccess> = match allowed_opt {
            Some(allowed) => {
                let Some(first_allowed) = select_effective_link_access(desired_access, allowed)
                else {
                    return Err((
                        "share_policy_blocked",
                        format!(
                            "Your Box organization or folder policy does not allow creating a '{}' shared link for '{display_name}'.",
                            desired_access.label()
                        ),
                    ));
                };
                first_allowed
                    .step_down_candidates()
                    .iter()
                    .copied()
                    .filter(|c| allowed.contains(c))
                    .collect()
            }
            None => desired_access.step_down_candidates().to_vec(),
        };

        // Defense-in-depth: attempt the selected access level, stepping down cleanly if Box returns
        // HTTP 403 on a stricter item-level sharing policy.
        let mut last_forbidden: Option<BoxApiError> = None;
        for (idx, &cand) in candidates.iter().enumerate() {
            match engine
                .client
                .put_item_shared_link(&prepared.box_id, prepared.is_dir, cand)
                .await
            {
                Ok(updated) => {
                    let Some(link) = updated.shared_link.filter(|l| !l.url.is_empty()) else {
                        return Err((
                            "box_api_error",
                            format!("Box did not return a shared link URL for '{display_name}'."),
                        ));
                    };
                    let actual_access = link.effective_access_level().unwrap_or(cand);
                    let stepped_down_from =
                        (actual_access != desired_access).then_some(desired_access);
                    return Ok(ResolvedBoxLinkItem {
                        local_path: prepared.local_path,
                        box_id: prepared.box_id,
                        name: display_name,
                        is_dir: prepared.is_dir,
                        url: link.url,
                        access: actual_access,
                        created_new: true,
                        stepped_down_from,
                        is_password_enabled: link.is_password_enabled,
                        uploaded_before_share: prepared.uploaded_before_share,
                        background_upload_files: prepared.background_upload_files,
                    });
                }
                Err(err @ BoxApiError::Forbidden { .. }) if idx + 1 < candidates.len() => {
                    tracing::info!(
                        box_id = %prepared.box_id,
                        attempted_access = cand.as_box_api_str(),
                        error = %err,
                        "Box policy rejected broader shared-link access; stepping down"
                    );
                    last_forbidden = Some(err);
                }
                Err(err) => return Err(map_box_share_error(err, &display_name)),
            }
        }

        if let Some(err) = last_forbidden {
            Err(map_box_share_error(err, &display_name))
        } else {
            Err((
                "share_policy_blocked",
                format!("Could not create a shared link for '{display_name}'."),
            ))
        }
    }

    pub(super) async fn copy_box_links(
        &self,
        raw_paths: &[String],
        access_override: Option<SharedLinkAccess>,
    ) -> Result<BoxLinksResultDto, (&'static str, String)> {
        if raw_paths.is_empty() {
            return Err(("invalid_path", "At least one path is required.".to_string()));
        }
        let engine = self.ensure_share_engine().await?;
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let default_access = self
            .store
            .default_shared_link_access()
            .map_err(|e| ("db_error", e.to_string()))?;

        // Deduplicate preserving order and enforce batch cap cleanly.
        let mut unique_paths: Vec<String> = Vec::with_capacity(raw_paths.len());
        for raw in raw_paths {
            if !raw.is_empty() && !unique_paths.iter().any(|p| p == raw) {
                unique_paths.push(raw.clone());
            }
        }
        if unique_paths.is_empty() {
            return Err((
                "invalid_path",
                "No valid target paths provided.".to_string(),
            ));
        }
        let truncated_from = if unique_paths.len() > MAX_SHARE_LINK_BATCH {
            let orig = unique_paths.len();
            unique_paths.truncate(MAX_SHARE_LINK_BATCH);
            Some(orig)
        } else {
            None
        };

        let mut resolved_items = Vec::with_capacity(unique_paths.len());
        for raw in &unique_paths {
            let prepared = self
                .resolve_or_upload_local_path_for_share(&engine, &all_roots, raw, "sharing")
                .await?;
            let link_item = self
                .resolve_or_create_single_box_link(
                    &engine,
                    prepared,
                    default_access,
                    access_override,
                )
                .await?;
            resolved_items.push(link_item);
        }

        Ok(BoxLinksResultDto {
            items: resolved_items,
            truncated_from,
        })
    }

    pub(super) async fn copy_box_item_link(
        &self,
        box_item_id: &str,
        is_dir: bool,
        name: Option<&str>,
        parent_box_folder_id: Option<&str>,
        access_override: Option<SharedLinkAccess>,
    ) -> Result<BoxLinksResultDto, (&'static str, String)> {
        let clean_id = box_item_id.trim();
        if clean_id.is_empty() {
            return Err(("invalid_box_id", "Box item ID cannot be empty.".to_string()));
        }
        let engine = self.ensure_share_engine().await?;
        let default_access = self
            .store
            .default_shared_link_access()
            .map_err(|e| ("db_error", e.to_string()))?;

        let prepared = PreparedShareItem {
            local_path: None,
            root_id: None,
            box_id: clean_id.to_string(),
            parent_box_id: parent_box_folder_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            name: name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(clean_id)
                .to_string(),
            is_dir,
            uploaded_before_share: false,
            background_upload_files: 0,
        };
        let item = self
            .resolve_or_create_single_box_link(&engine, prepared, default_access, access_override)
            .await?;
        Ok(BoxLinksResultDto {
            items: vec![item],
            truncated_from: None,
        })
    }

    pub(super) async fn resolve_box_web_urls(
        &self,
        raw_paths: &[String],
    ) -> Result<BoxWebUrlsResultDto, (&'static str, String)> {
        if raw_paths.is_empty() {
            return Err(("invalid_path", "At least one path is required.".to_string()));
        }
        let engine = self.ensure_share_engine().await?;
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        let mut unique_paths: Vec<String> = Vec::with_capacity(raw_paths.len());
        for raw in raw_paths {
            if !raw.is_empty() && !unique_paths.iter().any(|p| p == raw) {
                unique_paths.push(raw.clone());
            }
        }
        if unique_paths.is_empty() {
            return Err((
                "invalid_path",
                "No valid target paths provided.".to_string(),
            ));
        }

        let truncated_from = if unique_paths.len() > MAX_OPEN_WEB_BATCH {
            let orig = unique_paths.len();
            unique_paths.truncate(MAX_OPEN_WEB_BATCH);
            Some(orig)
        } else {
            None
        };

        let mut items = Vec::with_capacity(unique_paths.len());
        for raw in &unique_paths {
            let prepared = self
                .resolve_or_upload_local_path_for_share(&engine, &all_roots, raw, "opening on Box")
                .await?;
            let web_url = self.box_web_item_url(prepared.is_dir, &prepared.box_id);
            items.push(ResolvedBoxWebItem {
                local_path: prepared.local_path.unwrap_or_else(|| raw.clone()),
                box_id: prepared.box_id,
                name: prepared.name,
                is_dir: prepared.is_dir,
                web_url,
                uploaded_before_share: prepared.uploaded_before_share,
            });
        }

        Ok(BoxWebUrlsResultDto {
            items,
            truncated_from,
        })
    }
}
