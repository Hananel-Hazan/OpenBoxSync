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

/// Collects lowercased effective Box sibling names in `(target_parent_box_id, target_parent_rel)`
/// from both the local directory and tracked SQLite children so reactive `SafeMap` and WAF
/// gzip-wrapped encodings never collide with any existing Box sibling.
pub(super) fn collect_parent_sibling_box_names_lower(
    store: &StateStore,
    root_id: i64,
    root_dir: &Path,
    target_parent_box_id: &str,
    target_parent_rel: &str,
    exclude_local_name: Option<&str>,
    exclude_box_id: Option<&str>,
) -> HashSet<String> {
    let mut sibling_box_names_lower: HashSet<String> = HashSet::new();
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
            if exclude_local_name == Some(sib_name) || is_builtin_local_ignored_name(sib_name) {
                continue;
            }
            if let Ok(ft) = ent.file_type() {
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    continue;
                }
            }
            if validate_box_item_name(sib_name).is_ok() {
                sibling_box_names_lower.insert(sib_name.to_lowercase());
            }
        }
    }
    if let Ok(tracked_siblings) =
        store.list_direct_tracked_children(root_id, target_parent_box_id, target_parent_rel)
    {
        for sib in tracked_siblings {
            if exclude_box_id.is_some_and(|ex| sib.box_id == ex) {
                continue;
            }
            let eff_box = sib.remote_name.as_deref().unwrap_or(&sib.name);
            sibling_box_names_lower.insert(eff_box.to_lowercase());
        }
    }
    sibling_box_names_lower
}

/// Computes the optional Box-safe `remote_name` for creating, healing, or moving/renaming an item
/// into `(target_parent_box_id, target_parent_rel)` on a `BackupUploadOnly` root.
///
/// Returns `Ok(None)` when `local_name` is Box-valid and non-colliding, `Ok(Some(safe_name))`
/// when safe mapping (or gzip-wrapped WAF naming) is required, or `Err(reason)` when `local_name`
/// violates Box naming rules under `IncompatibleNamePolicy::Skip`.
pub(super) fn resolve_backup_target_remote_name(
    store: &StateStore,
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
        let sibling_box_names_lower = collect_parent_sibling_box_names_lower(
            store,
            root_id,
            root_dir,
            target_parent_box_id,
            target_parent_rel,
            Some(local_name),
            exclude_box_id,
        );
        if existing_local_name == Some(local_name) {
            if let Some(prev_rn) = existing_remote_name {
                if validate_box_item_name(prev_rn).is_ok()
                    && !is_reserved_namemap_filename(prev_rn)
                    && !sibling_box_names_lower.contains(&prev_rn.to_lowercase())
                {
                    return Ok(Some(prev_rn.to_string()));
                }
            }
        }
        return Ok(Some(encode_safe_waf_gzip_box_name(
            local_name,
            &sibling_box_names_lower,
        )));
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
    let parent_dir = if target_parent_rel.is_empty() {
        root_dir.to_path_buf()
    } else {
        rel_path_to_local_path(root_dir, target_parent_rel)
    };
    let mut sibling_box_names_lower: HashSet<String> = HashSet::new();
    let mut has_case_collision = false;

    if let Ok(rd) = fs::read_dir(to_os_fs_path(&parent_dir)) {
        for ent in rd.flatten() {
            let fname_os = ent.file_name();
            let Some(sib_name) = fname_os.to_str() else {
                continue;
            };
            if sib_name == local_name || is_builtin_local_ignored_name(sib_name) {
                continue;
            }
            if let Ok(ft) = ent.file_type() {
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    continue;
                }
            }
            if validate_box_item_name(sib_name).is_ok() {
                let sib_lower = sib_name.to_lowercase();
                if sib_lower == local_lower {
                    has_case_collision = true;
                }
                sibling_box_names_lower.insert(sib_lower);
            }
        }
    }

    if invalid_err.is_some()
        || has_case_collision
        || existing_remote_name.is_some()
        || name_policy.is_safe_map()
    {
        if let Ok(tracked_siblings) =
            store.list_direct_tracked_children(root_id, target_parent_box_id, target_parent_rel)
        {
            for sib in tracked_siblings {
                if exclude_box_id.is_some_and(|ex| sib.box_id == ex) {
                    continue;
                }
                let eff_box = sib.remote_name.as_deref().unwrap_or(&sib.name);
                let eff_lower = eff_box.to_lowercase();
                if eff_lower == local_lower {
                    has_case_collision = true;
                }
                sibling_box_names_lower.insert(eff_lower);
            }
        }
    }

    if invalid_err.is_none() && !has_case_collision {
        return Ok(None);
    }

    if existing_local_name == Some(local_name) {
        if let Some(prev_rn) = existing_remote_name {
            if validate_box_item_name(prev_rn).is_ok()
                && !is_reserved_namemap_filename(prev_rn)
                && !sibling_box_names_lower.contains(&prev_rn.to_lowercase())
            {
                return Ok(Some(prev_rn.to_string()));
            }
        }
    }

    if !name_policy.is_safe_map() {
        return Ok(None);
    }

    Ok(Some(encode_safe_box_name(
        local_name,
        item_type,
        &sibling_box_names_lower,
    )))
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
