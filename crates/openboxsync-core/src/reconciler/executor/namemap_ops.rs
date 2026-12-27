use super::error_policy::record_upload_rejection;
use super::transfer_waf::is_box_waf_forbidden_error;
use crate::reconciler::*;
use crate::safe_namemap::{
    build_expected_namemap_entries, clear_pending_namemap_parents, encode_safe_box_name,
    encode_safe_waf_gzip_box_name, is_reserved_namemap_filename, load_pending_namemap_parents,
    record_pending_namemap_parents, sync_box_folder_namemap, BackupContentEncoding,
    IncompatibleNamePolicy, SafeNameMapError, BACKUP_NAMEMAP_FILENAME,
};

pub(super) fn reserved_namemap_conflict_message(rel_path: &str) -> String {
    format!(
        "Cannot back up '{rel_path}': filename '{BACKUP_NAMEMAP_FILENAME}' is reserved by OpenBoxSync safe filename mapping sidecars. Rename or ignore this file to clear the conflict."
    )
}

pub(super) struct BackupRemoteNameLookup<'a> {
    pub(super) root_id: i64,
    pub(super) root_dir: &'a Path,
    pub(super) target_parent_box_id: &'a str,
    pub(super) target_parent_rel: &'a str,
    pub(super) local_name: &'a str,
    pub(super) item_type: ItemType,
    pub(super) exclude_box_id: Option<&'a str>,
    pub(super) existing_local_name: Option<&'a str>,
    pub(super) existing_remote_name: Option<&'a str>,
    pub(super) existing_remote_encoding: Option<&'a str>,
    pub(super) name_policy: IncompatibleNamePolicy,
}

/// Per-parent snapshot of lowercased Box sibling names (local directory entries + tracked SQLite
/// children), supporting O(1) exclusion of a specific local filename or `box_id` without
/// re-scanning disk or re-querying SQLite for subsequent siblings in the same folder.
pub(super) struct ParentSiblings {
    local_exact: HashSet<String>,
    local_lower_counts: HashMap<String, usize>,
    tracked_by_box_id: HashMap<String, String>,
    tracked_lower_counts: HashMap<String, usize>,
}

impl ParentSiblings {
    fn load_blocking(
        store: &StateStore,
        root_id: i64,
        root_dir: &Path,
        target_parent_box_id: &str,
        target_parent_rel: &str,
    ) -> Self {
        let mut local_exact: HashSet<String> = HashSet::new();
        let mut local_lower_counts: HashMap<String, usize> = HashMap::new();
        let parent_dir = if target_parent_rel.is_empty() {
            root_dir.to_path_buf()
        } else {
            rel_path_to_local_path(root_dir, target_parent_rel)
        };
        if let Ok(rd) = fs::read_dir(to_os_fs_path(&parent_dir)) {
            for ent in rd.flatten() {
                let fname_os = ent.file_name();
                let Some(sib_name) = fname_os.to_str() else {
                    continue;
                };
                if is_builtin_local_ignored_name(sib_name) {
                    continue;
                }
                if let Ok(ft) = ent.file_type() {
                    if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                        continue;
                    }
                }
                if validate_box_item_name(sib_name).is_ok()
                    && local_exact.insert(sib_name.to_string())
                {
                    *local_lower_counts
                        .entry(sib_name.to_lowercase())
                        .or_insert(0) += 1;
                }
            }
        }

        let mut tracked_by_box_id: HashMap<String, String> = HashMap::new();
        let mut tracked_lower_counts: HashMap<String, usize> = HashMap::new();
        if let Ok(tracked_siblings) =
            store.list_direct_tracked_children(root_id, target_parent_box_id, target_parent_rel)
        {
            for sib in tracked_siblings {
                let eff_lower = sib
                    .remote_name
                    .as_deref()
                    .unwrap_or(&sib.name)
                    .to_lowercase();
                if tracked_by_box_id
                    .insert(sib.box_id, eff_lower.clone())
                    .is_none()
                {
                    *tracked_lower_counts.entry(eff_lower).or_insert(0) += 1;
                }
            }
        }
        Self {
            local_exact,
            local_lower_counts,
            tracked_by_box_id,
            tracked_lower_counts,
        }
    }

    fn contains_lower_excluding(
        &self,
        lower: &str,
        exclude_local_name: Option<&str>,
        exclude_box_id: Option<&str>,
    ) -> bool {
        let mut local_count = self.local_lower_counts.get(lower).copied().unwrap_or(0);
        if let Some(ex_local) = exclude_local_name {
            if self.local_exact.contains(ex_local) && ex_local.to_lowercase() == lower {
                local_count = local_count.saturating_sub(1);
            }
        }
        if local_count > 0 {
            return true;
        }
        let mut tracked_count = self.tracked_lower_counts.get(lower).copied().unwrap_or(0);
        if let Some(ex_id) = exclude_box_id {
            if self
                .tracked_by_box_id
                .get(ex_id)
                .is_some_and(|tracked_lower| tracked_lower == lower)
            {
                tracked_count = tracked_count.saturating_sub(1);
            }
        }
        tracked_count > 0
    }

    fn used_lower_set_excluding(
        &self,
        exclude_local_name: Option<&str>,
        exclude_box_id: Option<&str>,
    ) -> HashSet<String> {
        let excluded_local_lower = exclude_local_name
            .filter(|name| self.local_exact.contains(*name))
            .map(str::to_lowercase);
        let excluded_tracked_lower = exclude_box_id.and_then(|id| self.tracked_by_box_id.get(id));
        let mut out =
            HashSet::with_capacity(self.local_lower_counts.len() + self.tracked_lower_counts.len());
        for (lower, &count) in &self.local_lower_counts {
            let effective = if excluded_local_lower.as_deref() == Some(lower.as_str()) {
                count.saturating_sub(1)
            } else {
                count
            };
            if effective > 0 {
                out.insert(lower.clone());
            }
        }
        for (lower, &count) in &self.tracked_lower_counts {
            let effective = if excluded_tracked_lower.map(String::as_str) == Some(lower.as_str()) {
                count.saturating_sub(1)
            } else {
                count
            };
            if effective > 0 {
                out.insert(lower.clone());
            }
        }
        out
    }

    fn record_tracked_name(&mut self, box_id: Option<&str>, box_name: &str) {
        let lower = box_name.to_lowercase();
        if let Some(id) = box_id {
            if let Some(prev) = self.tracked_by_box_id.insert(id.to_string(), lower.clone()) {
                if let Some(c) = self.tracked_lower_counts.get_mut(&prev) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        self.tracked_lower_counts.remove(&prev);
                    }
                }
            }
            *self.tracked_lower_counts.entry(lower).or_insert(0) += 1;
        } else {
            *self.tracked_lower_counts.entry(lower).or_insert(0) += 1;
        }
    }
}

/// Pass-scoped cache of [`ParentSiblings`] keyed by parent Box folder ID, populated off the
/// Tokio worker pool via `spawn_blocking`.
#[derive(Default)]
pub(in crate::reconciler) struct SiblingNameCache {
    by_parent_box_id: HashMap<String, ParentSiblings>,
}

impl SiblingNameCache {
    async fn get_or_load(
        &mut self,
        store: &Arc<StateStore>,
        root_id: i64,
        root_dir: &Path,
        target_parent_box_id: &str,
        target_parent_rel: &str,
    ) -> &ParentSiblings {
        if !self.by_parent_box_id.contains_key(target_parent_box_id) {
            let store_cloned = Arc::clone(store);
            let root_dir_owned = root_dir.to_path_buf();
            let parent_id_owned = target_parent_box_id.to_string();
            let parent_rel_owned = target_parent_rel.to_string();
            let loaded = tokio::task::spawn_blocking(move || {
                ParentSiblings::load_blocking(
                    &store_cloned,
                    root_id,
                    &root_dir_owned,
                    &parent_id_owned,
                    &parent_rel_owned,
                )
            })
            .await
            .unwrap_or_else(|_| ParentSiblings {
                local_exact: HashSet::new(),
                local_lower_counts: HashMap::new(),
                tracked_by_box_id: HashMap::new(),
                tracked_lower_counts: HashMap::new(),
            });
            self.by_parent_box_id
                .insert(target_parent_box_id.to_string(), loaded);
        }
        self.by_parent_box_id
            .get(target_parent_box_id)
            .expect("inserted above")
    }

    pub(super) fn record_allocated_box_name(
        &mut self,
        parent_box_id: &str,
        box_id: Option<&str>,
        box_name: &str,
    ) {
        if let Some(entry) = self.by_parent_box_id.get_mut(parent_box_id) {
            entry.record_tracked_name(box_id, box_name);
        }
    }

    pub(super) fn invalidate_parent(&mut self, parent_box_id: &str) {
        self.by_parent_box_id.remove(parent_box_id);
    }
}

/// Standalone off-Tokio lowercased Box sibling-name snapshot for worker tasks (WAF wrap,
/// reactive SafeMap uploads) that do not hold mutable access to [`SiblingNameCache`].
pub(super) struct SiblingNameSet {
    names_lower: HashSet<String>,
}

impl SiblingNameSet {
    pub(super) async fn load_async(
        store: Arc<StateStore>,
        root_id: i64,
        root_dir: PathBuf,
        target_parent_box_id: String,
        target_parent_rel: String,
        exclude_local_name: Option<String>,
        exclude_box_id: Option<String>,
    ) -> Self {
        tokio::task::spawn_blocking(move || {
            let parent = ParentSiblings::load_blocking(
                &store,
                root_id,
                &root_dir,
                &target_parent_box_id,
                &target_parent_rel,
            );
            Self {
                names_lower: parent.used_lower_set_excluding(
                    exclude_local_name.as_deref(),
                    exclude_box_id.as_deref(),
                ),
            }
        })
        .await
        .unwrap_or_else(|_| Self {
            names_lower: HashSet::new(),
        })
    }

    #[inline]
    pub(super) fn as_set(&self) -> &HashSet<String> {
        &self.names_lower
    }
}

/// Shared reactive-400 safe-name generator for backup folder creation and move/rename paths
/// using the cached off-Tokio [`SiblingNameCache`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn encode_reactive_safe_name_cached(
    cache: &mut SiblingNameCache,
    store: &Arc<StateStore>,
    root_id: i64,
    root_dir: &Path,
    target_parent_box_id: &str,
    target_parent_rel: &str,
    local_name: &str,
    item_type: ItemType,
    exclude_box_id: Option<&str>,
) -> String {
    let siblings = cache
        .get_or_load(
            store,
            root_id,
            root_dir,
            target_parent_box_id,
            target_parent_rel,
        )
        .await;
    let used = siblings.used_lower_set_excluding(Some(local_name), exclude_box_id);
    let safe = encode_safe_box_name(local_name, item_type, &used);
    cache.record_allocated_box_name(target_parent_box_id, exclude_box_id, &safe);
    safe
}

/// Computes the optional Box-safe `remote_name` for creating, healing, or moving/renaming an item
/// into `(target_parent_box_id, target_parent_rel)` on a `BackupUploadOnly` root, reusing the
/// pass-scoped off-Tokio [`SiblingNameCache`].
///
/// Returns `Ok(None)` when `local_name` is Box-valid and non-colliding, `Ok(Some(safe_name))`
/// when safe mapping (or gzip-wrapped WAF naming) is required, or `Err(reason)` when `local_name`
/// violates Box naming rules under `IncompatibleNamePolicy::Skip`.
pub(super) async fn resolve_backup_target_remote_name_async(
    cache: &mut SiblingNameCache,
    store: &Arc<StateStore>,
    lookup: BackupRemoteNameLookup<'_>,
) -> Result<Option<String>, String> {
    let BackupRemoteNameLookup {
        root_id,
        root_dir,
        target_parent_box_id,
        target_parent_rel,
        local_name,
        item_type,
        exclude_box_id,
        existing_local_name,
        existing_remote_name,
        existing_remote_encoding,
        name_policy,
    } = lookup;

    let is_gzip_wrapped = item_type == ItemType::File
        && existing_remote_encoding
            .and_then(BackupContentEncoding::parse)
            .is_some();
    if is_gzip_wrapped {
        let siblings = cache
            .get_or_load(
                store,
                root_id,
                root_dir,
                target_parent_box_id,
                target_parent_rel,
            )
            .await;
        if existing_local_name == Some(local_name) {
            if let Some(prev_rn) = existing_remote_name {
                if validate_box_item_name(prev_rn).is_ok()
                    && !is_reserved_namemap_filename(prev_rn)
                    && !siblings.contains_lower_excluding(
                        &prev_rn.to_lowercase(),
                        Some(local_name),
                        exclude_box_id,
                    )
                {
                    return Ok(Some(prev_rn.to_string()));
                }
            }
        }
        let used = siblings.used_lower_set_excluding(Some(local_name), exclude_box_id);
        let encoded = encode_safe_waf_gzip_box_name(local_name, &used);
        cache.record_allocated_box_name(target_parent_box_id, exclude_box_id, &encoded);
        return Ok(Some(encoded));
    }

    let invalid_err = validate_box_item_name(local_name).err();
    if let Some(err) = invalid_err {
        if !name_policy.is_safe_map() {
            if existing_local_name == Some(local_name) {
                if let Some(prev_rn) = existing_remote_name {
                    if validate_box_item_name(prev_rn).is_ok()
                        && !is_reserved_namemap_filename(prev_rn)
                    {
                        return Ok(Some(prev_rn.to_string()));
                    }
                }
            }
            return Err(err.to_string());
        }
    }
    if !name_policy.is_safe_map() && existing_remote_name.is_none() {
        return Ok(None);
    }

    let local_lower = local_name.to_lowercase();
    let siblings = cache
        .get_or_load(
            store,
            root_id,
            root_dir,
            target_parent_box_id,
            target_parent_rel,
        )
        .await;
    let has_case_collision =
        siblings.contains_lower_excluding(&local_lower, Some(local_name), exclude_box_id);

    if invalid_err.is_none() && !has_case_collision {
        return Ok(None);
    }

    if existing_local_name == Some(local_name) {
        if let Some(prev_rn) = existing_remote_name {
            if validate_box_item_name(prev_rn).is_ok()
                && !is_reserved_namemap_filename(prev_rn)
                && !siblings.contains_lower_excluding(
                    &prev_rn.to_lowercase(),
                    Some(local_name),
                    exclude_box_id,
                )
            {
                return Ok(Some(prev_rn.to_string()));
            }
        }
    }

    if !name_policy.is_safe_map() {
        return Ok(None);
    }

    let used = siblings.used_lower_set_excluding(Some(local_name), exclude_box_id);
    let encoded = encode_safe_box_name(local_name, item_type, &used);
    cache.record_allocated_box_name(target_parent_box_id, exclude_box_id, &encoded);
    Ok(Some(encoded))
}

/// Deduplicated, crash-safe tracker for parent Box folders whose `.openboxsync-namemap.json`
/// sidecar needs synchronization.
///
/// Persists each newly-dirtied `(parent_box_id, parent_rel)` pair into SQLite `meta`
/// (`pending_namemap_parents:<root_id>`) immediately on first observation — before mapped
/// `TrackedItem` rows commit — so even a mid-batch `SIGKILL`, cancellation, or transient API
/// error never loses a pending sidecar update while keeping at most 1 `meta` write per dirty
/// parent per batch (`0` overhead when no mapped items are touched).
pub(in crate::reconciler) struct DirtyNameMapTracker {
    root_id: i64,
    dirty: BTreeMap<String, String>,
    persisted: HashSet<String>,
}

impl DirtyNameMapTracker {
    pub(in crate::reconciler) fn new(root_id: i64) -> Self {
        Self {
            root_id,
            dirty: BTreeMap::new(),
            persisted: HashSet::new(),
        }
    }

    #[inline]
    pub(in crate::reconciler) fn is_empty(&self) -> bool {
        self.dirty.is_empty()
    }

    pub(in crate::reconciler) fn mark(
        &mut self,
        store: &StateStore,
        parent_box_id: String,
        parent_rel: String,
    ) {
        let needs_persist = self.persisted.insert(parent_box_id.clone())
            || self.dirty.get(&parent_box_id).map(String::as_str) != Some(parent_rel.as_str());
        self.dirty.insert(parent_box_id.clone(), parent_rel.clone());
        if needs_persist {
            let _ =
                record_pending_namemap_parents(store, self.root_id, &[(parent_box_id, parent_rel)]);
        }
    }

    pub(in crate::reconciler) fn remove_deleted_folder(
        &mut self,
        store: &StateStore,
        folder_box_id: &str,
    ) {
        self.dirty.remove(folder_box_id);
        if self.persisted.remove(folder_box_id) {
            let _ =
                clear_pending_namemap_parents(store, self.root_id, &[folder_box_id.to_string()]);
        }
    }

    pub(in crate::reconciler) fn persist_all_best_effort(&self, store: &StateStore) {
        if !self.dirty.is_empty() {
            let pairs: Vec<(String, String)> = self
                .dirty
                .iter()
                .map(|(pid, rel)| (pid.clone(), rel.clone()))
                .collect();
            let _ = record_pending_namemap_parents(store, self.root_id, &pairs);
        }
    }

    pub(in crate::reconciler) fn absorb_persisted(&mut self, store: &StateStore) {
        if let Ok(pending) = load_pending_namemap_parents(store, self.root_id) {
            for (pid, rel) in pending {
                self.persisted.insert(pid.clone());
                self.dirty.entry(pid).or_insert(rel);
            }
        }
    }

    pub(in crate::reconciler) fn take_matching_ids(
        &mut self,
        folder_ids: &HashSet<&str>,
    ) -> BTreeMap<String, String> {
        if self.dirty.is_empty() || folder_ids.is_empty() {
            return BTreeMap::new();
        }
        let matching_keys: Vec<String> = self
            .dirty
            .keys()
            .filter(|pid| folder_ids.contains(pid.as_str()))
            .cloned()
            .collect();
        let mut out = BTreeMap::new();
        for key in matching_keys {
            self.persisted.remove(&key);
            if let Some(rel) = self.dirty.remove(&key) {
                out.insert(key, rel);
            }
        }
        out
    }

    pub(in crate::reconciler) fn take_one(
        &mut self,
        folder_box_id: &str,
    ) -> Option<(String, String)> {
        self.persisted.remove(folder_box_id);
        self.dirty
            .remove(folder_box_id)
            .map(|rel| (folder_box_id.to_string(), rel))
    }

    pub(in crate::reconciler) fn take_all(&mut self) -> BTreeMap<String, String> {
        self.persisted.clear();
        std::mem::take(&mut self.dirty)
    }
}

/// Persists `dirty_parents` to SQLite crash-recovery metadata first, synchronizes each Box
/// folder's `.openboxsync-namemap.json` sidecar against current SQLite `tracked_items`, and
/// clears flushed parents. Returns the number of `NameConflict` rejections recorded when a
/// colliding local file or non-sidecar remote Box item prevents sidecar update.
pub(in crate::reconciler) async fn flush_dirty_namemap_parents_with_handles(
    store: &StateStore,
    client: &BoxApiClient,
    root_id: i64,
    root_dir: &Path,
    dirty_parents: BTreeMap<String, String>,
    cancel: Option<&CancelSignal>,
) -> Result<usize, ReconcileError> {
    Box::pin(async move {
        if dirty_parents.is_empty() {
            return Ok(0);
        }
        let pairs: Vec<(String, String)> = dirty_parents
            .iter()
            .map(|(pid, rel)| (pid.clone(), rel.clone()))
            .collect();
        record_pending_namemap_parents(store, root_id, &pairs)?;

        let mut sidecar_rejections = 0usize;
        for (parent_box_id, fallback_parent_rel) in dirty_parents {
            check_cancelled(cancel)?;
            let parent_rel_path = if fallback_parent_rel.is_empty() {
                fallback_parent_rel
            } else {
                store
                    .get_tracked_item_by_box_id(&parent_box_id)?
                    .map(|t| t.rel_path)
                    .unwrap_or(fallback_parent_rel)
            };
            let sidecar_rel = if parent_rel_path.is_empty() {
                BACKUP_NAMEMAP_FILENAME.to_string()
            } else {
                format!("{parent_rel_path}/{BACKUP_NAMEMAP_FILENAME}")
            };
            let expected = build_expected_namemap_entries(store, root_id, &parent_box_id)?;
            let parent_local_dir = if parent_rel_path.is_empty() {
                root_dir.to_path_buf()
            } else {
                rel_path_to_local_path(root_dir, &parent_rel_path)
            };
            match sync_box_folder_namemap(
                client,
                &parent_box_id,
                Some(&parent_local_dir),
                &parent_rel_path,
                &expected,
                cancel,
            )
            .await
            {
                Ok(_) => {
                    clear_pending_namemap_parents(
                        store,
                        root_id,
                        std::slice::from_ref(&parent_box_id),
                    )?;
                    let _ = store.delete_rejected_upload(root_id, &sidecar_rel);
                }
                Err(SafeNameMapError::Cancelled) => return Err(ReconcileError::Cancelled),
                Err(SafeNameMapError::Api(BoxApiError::NotFound(_))) => {
                    // Parent Box folder was deleted concurrently; clear pending entry cleanly.
                    clear_pending_namemap_parents(
                        store,
                        root_id,
                        std::slice::from_ref(&parent_box_id),
                    )?;
                    let _ = store.delete_rejected_upload(root_id, &sidecar_rel);
                }
                Err(SafeNameMapError::LocalSidecarCollision {
                    dir_rel,
                    colliding_name,
                }) => {
                    let collision_rel = if dir_rel.is_empty() {
                        colliding_name
                    } else {
                        format!("{dir_rel}/{colliding_name}")
                    };
                    let local_sidecar = rel_path_to_local_path(root_dir, &collision_rel);
                    let (item_type, size, mtime_ns) =
                        fs::symlink_metadata(to_os_fs_path(&local_sidecar))
                            .ok()
                            .map(|m| {
                                let is_dir = m.is_dir();
                                (
                                    if is_dir {
                                        ItemType::Folder
                                    } else {
                                        ItemType::File
                                    },
                                    if is_dir { 0 } else { m.len() },
                                    metadata_mtime_ns(&m).unwrap_or(0),
                                )
                            })
                            .unwrap_or((ItemType::File, 0, 0));
                    let warn_msg = reserved_namemap_conflict_message(&collision_rel);
                    record_upload_rejection(
                        store,
                        root_id,
                        &collision_rel,
                        item_type,
                        size,
                        mtime_ns,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    sidecar_rejections += 1;
                }
                Err(SafeNameMapError::RemoteNonSidecarCollision { folder_id, detail }) => {
                    if expected.is_empty() {
                        // OpenBoxSync no longer needs a sidecar in this folder; stop retrying
                        // while leaving the user's pre-existing Box file completely untouched.
                        clear_pending_namemap_parents(
                            store,
                            root_id,
                            std::slice::from_ref(&parent_box_id),
                        )?;
                        let _ = store.delete_rejected_upload(root_id, &sidecar_rel);
                    } else {
                        let warn_msg = format!(
                            "Cannot write OpenBoxSync name-map sidecar '{sidecar_rel}' in Box folder '{folder_id}': existing Box item is not a valid OpenBoxSync name map ({detail}); refusing to overwrite."
                        );
                        record_upload_rejection(
                            store,
                            root_id,
                            &sidecar_rel,
                            ItemType::File,
                            0,
                            0,
                            UploadRejectionReason::NameConflict,
                            "name_conflict",
                            &warn_msg,
                        )?;
                        sidecar_rejections += 1;
                    }
                }
                Err(SafeNameMapError::Api(BoxApiError::Forbidden { code, message, .. })) => {
                    if is_box_waf_forbidden_error(code.as_deref(), &message) {
                        let warn_msg = format!(
                            "Box edge security filter blocked updating OpenBoxSync name-map sidecar '{sidecar_rel}' (HTTP 403 WAF); keeping folder queued for retry."
                        );
                        let _ = store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "upload_rejected".to_string(),
                            sync_root_id: Some(root_id),
                            box_id: Some(parent_box_id.clone()),
                            rel_path: Some(sidecar_rel),
                            message: warn_msg,
                            details_json: None,
                        });
                        sidecar_rejections += 1;
                        continue;
                    }
                    let warn_msg = format!(
                        "Cannot update OpenBoxSync name-map sidecar '{sidecar_rel}': Box folder is read-only (HTTP 403: {message})."
                    );
                    let _ = store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Warn,
                        category: "upload_rejected".to_string(),
                        sync_root_id: Some(root_id),
                        box_id: Some(parent_box_id.clone()),
                        rel_path: Some(sidecar_rel),
                        message: warn_msg,
                        details_json: None,
                    });
                    clear_pending_namemap_parents(
                        store,
                        root_id,
                        std::slice::from_ref(&parent_box_id),
                    )?;
                }
                Err(SafeNameMapError::Api(err)) => return Err(ReconcileError::Api(err)),
                Err(SafeNameMapError::Db(err)) => return Err(ReconcileError::Db(err)),
                Err(SafeNameMapError::Io(err)) => return Err(ReconcileError::Io(err)),
                Err(SafeNameMapError::InvalidManifest(msg)) => {
                    return Err(ReconcileError::Io(io::Error::other(msg)));
                }
            }
        }
        Ok(sidecar_rejections)
    })
    .await
}

impl SyncEngine {
    pub(in crate::reconciler) async fn flush_dirty_namemap_parents(
        &self,
        root_id: i64,
        root_dir: &Path,
        dirty_parents: BTreeMap<String, String>,
        cancel: Option<&CancelSignal>,
    ) -> Result<usize, ReconcileError> {
        flush_dirty_namemap_parents_with_handles(
            &self.store,
            &self.client,
            root_id,
            root_dir,
            dirty_parents,
            cancel,
        )
        .await
    }

    /// Crash-recovery helper flushing any `pending_namemap_parents:<root_id>` left over by an
    /// interrupted backup pass (`O(1)` single `meta` lookup — empty 99.999% of the time).
    pub(in crate::reconciler) async fn flush_pending_namemap_parents_if_any(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        cancel: Option<&CancelSignal>,
    ) -> Result<usize, ReconcileError> {
        if root.sync_mode != SyncMode::BackupUploadOnly {
            return Ok(0);
        }
        let pending = load_pending_namemap_parents(&self.store, root.id)?;
        if pending.is_empty() {
            return Ok(0);
        }
        let map: BTreeMap<String, String> = pending.into_iter().collect();
        self.flush_dirty_namemap_parents(root.id, root_dir, map, cancel)
            .await
    }
}
