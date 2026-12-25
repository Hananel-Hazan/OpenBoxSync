use super::delete_ops::unlink_local_path;
use super::folder_ops::ensure_remote_parents_exist;
use super::local_moves::unlink_local_path_async;
use super::transfer_ops::local_mtime_rfc3339;
use crate::reconciler::planner::{normalize_local_rel_path, parent_rel_of};
use crate::reconciler::scanner::ignore_for_rel_prefix;
use crate::reconciler::*;

pub(crate) fn verify_root_marker(
    root_dir: &Path,
    expected_uuid: &str,
) -> Result<(), ReconcileError> {
    if !root_dir.is_dir() {
        return Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "sync root directory does not exist".to_string(),
        });
    }
    match read_root_marker(root_dir) {
        Ok(marker) if marker.uuid == expected_uuid => Ok(()),
        Ok(marker) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!(
                "root marker UUID mismatch (expected {expected_uuid}, found {})",
                marker.uuid
            ),
        }),
        Err(MarkerError::Missing) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "root marker (.openboxsync-root / .boxsync-root) is missing".to_string(),
        }),
        Err(MarkerError::Invalid(d)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!("root marker invalid: {d}"),
        }),
        Err(MarkerError::Io(e)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: e.to_string(),
        }),
    }
}

pub(crate) fn verify_root_marker_for_sync_root(
    root: &SyncRoot,
    root_dir: &Path,
    state_root: Option<&Path>,
) -> Result<(), ReconcileError> {
    if !root_dir.is_dir() {
        return Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "sync root directory does not exist".to_string(),
        });
    }
    match read_root_marker_for_root(root, root_dir, state_root) {
        Ok(marker) if marker.uuid == root.root_marker_uuid => Ok(()),
        Ok(marker) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!(
                "root marker UUID mismatch (expected {}, found {})",
                root.root_marker_uuid, marker.uuid
            ),
        }),
        Err(MarkerError::Missing) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "root marker (.openboxsync-root or detached backup marker) is missing"
                .to_string(),
        }),
        Err(MarkerError::Invalid(d)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!("root marker invalid: {d}"),
        }),
        Err(MarkerError::Io(e)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: e.to_string(),
        }),
    }
}

/// Scans `root_dir/rel_prefix` for any local symlinks or non-built-in ignored files (e.g.,
/// `.boxignore`d user files like `.env`, `ExclusionRuleType::Glob` files, or non-UTF-8 files)
/// that would be silently destroyed by `dehydrate_clean_*_for_online_only`. Active nested
/// `OnlineOnly` mountpoints and built-in junk (`desktop.ini`, `thumbs.db`, `.DS_Store`, `~$*`,
/// `.openboxsync-root`, `.boxsync-root`, `*.boxpart`, `.noindex`) are skipped safely.
pub(super) fn collect_non_builtin_ignored_local_paths(
    root_dir: &Path,
    rel_prefix: &str,
    nested_online_rels: &[String],
    global_ignore: &GlobalIgnoreConfig,
    glob_exclusions: &[crate::db::ExclusionRule],
    preserve_root_boxignore: bool,
) -> io::Result<Vec<String>> {
    let start_dir = if rel_prefix.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(rel_prefix)
    };
    if !start_dir.is_dir() {
        return Ok(Vec::new());
    }

    // Load global presets/rules, per-root `Glob` exclusion rules, and `.boxignore` from root and any ancestor directories above `rel_prefix`.
    let mut boxignore_only =
        IgnoreFilter::load_from_root_with_global(root_dir, global_ignore, glob_exclusions);
    if !rel_prefix.is_empty() {
        let mut cur_rel = String::new();
        for seg in rel_prefix.split('/').filter(|s| !s.is_empty()) {
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);
            let sub_bi = root_dir.join(&cur_rel).join(BOXIGNORE_FILENAME);
            if let Ok(content) = fs::read_to_string(&sub_bi) {
                boxignore_only.add_boxignore_file(&cur_rel, &content);
            }
        }
    }

    let is_under_nested_online = |rel: &str| -> bool {
        nested_online_rels.iter().any(|p| {
            rel == p.as_str()
                || rel
                    .strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };

    let mut found = Vec::new();
    let mut stack = vec![(start_dir, rel_prefix.to_string(), boxignore_only)];

    while let Some((dir, cur_rel, mut filter)) = stack.pop() {
        if !cur_rel.is_empty() {
            let sub_bi = dir.join(BOXIGNORE_FILENAME);
            if let Ok(content) = fs::read_to_string(&sub_bi) {
                filter.add_boxignore_file(&cur_rel, &content);
            }
        }
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for entry in rd {
            let entry = entry?;
            let fname_os = entry.file_name();
            let Some(fname) = fname_os.to_str() else {
                let display_rel = if cur_rel.is_empty() {
                    fname_os.to_string_lossy().into_owned()
                } else {
                    format!("{cur_rel}/{}", fname_os.to_string_lossy())
                };
                found.push(display_rel);
                continue;
            };
            let child_rel = if cur_rel.is_empty() {
                fname.to_string()
            } else {
                format!("{cur_rel}/{fname}")
            };
            if is_under_nested_online(&child_rel) {
                continue;
            }
            if is_builtin_local_ignored_name(fname) {
                continue;
            }
            if preserve_root_boxignore && cur_rel.is_empty() && fname == BOXIGNORE_FILENAME {
                continue;
            }
            let child_path = entry.path();
            let (is_symlink, is_dir) = match entry.file_type() {
                Ok(ft) => (ft.is_symlink(), ft.is_dir()),
                Err(_) => match fs::symlink_metadata(&child_path) {
                    Ok(m) => (m.file_type().is_symlink(), m.is_dir()),
                    Err(_) => continue,
                },
            };
            if is_symlink {
                found.push(child_rel);
                continue;
            }
            if filter.should_ignore_local(&child_rel, is_dir) {
                // Non-builtin ignored file or directory (e.g. `.boxignore`d `.env` or user folder).
                found.push(child_rel);
                continue;
            }
            if is_dir {
                stack.push((child_path, child_rel, filter.clone()));
            }
        }
    }

    Ok(found)
}

pub(super) fn is_path_dirty_for_deselect(
    full_path: &Path,
    meta: &fs::Metadata,
    baseline: Option<&TrackedItem>,
) -> bool {
    is_snapshot_dirty_for_deselect(full_path, meta.len(), metadata_mtime_ns(meta), baseline)
}

pub(super) fn is_snapshot_dirty_for_deselect(
    full_path: &Path,
    size: u64,
    mtime_ns: Option<i64>,
    baseline: Option<&TrackedItem>,
) -> bool {
    let Some(b) = baseline else {
        return true;
    };
    if b.sync_state != SyncState::Synced {
        return true;
    };
    if size as i64 != b.size {
        return true;
    }
    if b.local_mtime_ns == mtime_ns {
        return false;
    }
    if let (Some(b_sha1), Ok(actual_sha1)) = (b.sha1.as_deref(), compute_sha1_hex_sync(full_path)) {
        return !b_sha1.eq_ignore_ascii_case(&actual_sha1);
    }
    true
}

/// Collects all unsynced local files belonging to skipped sibling case-collision entries
/// (both direct colliding files and files nested inside colliding folders) so strict deselect
/// never silently deletes untracked case-colliding newcomers under `AbortIfDirty`.
pub(super) fn collect_case_collision_dirty_files(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    collisions: &[CaseCollisionWarning],
) -> Result<Vec<String>, ReconcileError> {
    let mut out = Vec::new();
    for col in collisions {
        match col.item_type {
            ItemType::File => {
                let p = root_dir.join(&col.skipped_rel_path);
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if !meta.file_type().is_symlink() && meta.is_file() {
                        out.push(col.skipped_rel_path.clone());
                    }
                }
            }
            ItemType::Folder => {
                let start_path = root_dir.join(&col.skipped_rel_path);
                let start_ignore =
                    ignore_for_rel_prefix(root_dir, &col.skipped_rel_path, base_ignore);
                let mut stack = vec![(start_path, col.skipped_rel_path.clone(), start_ignore)];
                while let Some((dir_path, dir_rel, mut dir_ignore)) = stack.pop() {
                    if !dir_rel.is_empty() {
                        if let Ok(content) = fs::read_to_string(dir_path.join(BOXIGNORE_FILENAME)) {
                            dir_ignore.add_boxignore_file(&dir_rel, &content);
                        }
                    }
                    let rd = match fs::read_dir(&dir_path) {
                        Ok(r) => r,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(ReconcileError::Io(e)),
                    };
                    for child_res in rd {
                        let child = child_res?;
                        let file_name = child.file_name();
                        let Some(name) = file_name.to_str() else {
                            continue;
                        };
                        let full = child.path();
                        let meta = match fs::symlink_metadata(&full) {
                            Ok(m) => m,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                            Err(e) => return Err(ReconcileError::Io(e)),
                        };
                        if meta.file_type().is_symlink() {
                            continue;
                        }
                        let is_dir = meta.is_dir();
                        if !is_dir && !meta.is_file() {
                            continue;
                        }
                        let rel = format!("{dir_rel}/{name}");
                        if dir_ignore.should_ignore_local(&rel, is_dir) {
                            continue;
                        }
                        if is_dir {
                            stack.push((full, rel, dir_ignore.clone()));
                        } else {
                            out.push(rel);
                        }
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

impl SyncEngine {
    /// Strict Dropbox-style folder/file deselect:
    /// checks for unsynced local edits first (`AbortIfDirty` / `UploadDirtyThenRemove` / `DiscardLocalEdits`),
    /// deletes clean local copies directly from Linux disk (never Trash and never touching Box),
    /// records an exclusion rule, removes SQLite rows, and reclaims DB pages via `incremental_vacuum`.
    pub async fn deselect_subtree_strict(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
        dirty_policy: DeselectDirtyPolicy,
    ) -> Result<DeselectReport, ReconcileError> {
        let trimmed = normalize_local_rel_path(rel_path_prefix);
        if trimmed.is_empty() {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot deselect empty subtree prefix; use deselect_root_strict",
            )));
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;

        let tracked = self
            .store
            .list_tracked_items_under_prefix(root.id, &trimmed)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let mut known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();
        let parent_rel = parent_rel_of(&trimmed);
        let parent_box_id = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        };
        if let Some(pid) = parent_box_id {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        let target_path = rel_path_to_local_path(&root_dir, &trimmed);
        let mut dirty_files: Vec<(String, Option<&TrackedItem>)> = Vec::new();

        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.is_file() {
                if is_path_dirty_for_deselect(
                    &target_path,
                    &meta,
                    tracked_by_rel.get(trimmed.as_str()).copied(),
                ) {
                    dirty_files.push((
                        trimmed.clone(),
                        tracked_by_rel.get(trimmed.as_str()).copied(),
                    ));
                }
            } else if meta.is_dir() {
                let global_ignore = self.store.load_global_ignore_config()?;
                let exclusions: Vec<_> = self
                    .store
                    .list_exclusion_rules(root.id)?
                    .into_iter()
                    .filter(|r| {
                        !(r.rule_type == ExclusionRuleType::RelPath
                            && normalize_rel_path(&r.pattern) == trimmed)
                    })
                    .collect();
                let ignore = IgnoreFilter::load_from_root_with_global(
                    &root_dir,
                    &global_ignore,
                    &exclusions,
                );
                let missing_disks_scan = self.store.missing_disks(root.id)?;
                let root_dir_scan = root_dir.clone();
                let trimmed_scan = trimmed.clone();
                let ignore_scan = ignore.clone();
                let known_scan = known_tracked_rels.clone();
                let scan_out = tokio::task::spawn_blocking(move || {
                    scan_local_subtree_checked_with_context(
                        &root_dir_scan,
                        &trimmed_scan,
                        ScanContext::new(&ignore_scan, &missing_disks_scan),
                        Some(&known_scan),
                        true,
                    )
                })
                .await
                .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
                let mut seen_dirty: HashSet<String> = HashSet::new();
                for l in scan_out.entries {
                    if l.item_type != ItemType::File {
                        continue;
                    }
                    let full_path = rel_path_to_local_path(&root_dir, &l.rel_path);
                    let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                    if is_snapshot_dirty_for_deselect(
                        &full_path,
                        l.size,
                        Some(l.mtime_ns),
                        base_opt,
                    ) && seen_dirty.insert(l.rel_path.clone())
                    {
                        dirty_files.push((l.rel_path, base_opt));
                    }
                }
                for col_rel in collect_case_collision_dirty_files(
                    &root_dir,
                    &ignore,
                    &scan_out.case_collisions,
                )? {
                    if seen_dirty.insert(col_rel.clone()) {
                        let base_opt = tracked_by_rel.get(col_rel.as_str()).copied();
                        dirty_files.push((col_rel, base_opt));
                    }
                }
            }
        }

        if !dirty_files.is_empty() {
            match dirty_policy {
                DeselectDirtyPolicy::AbortIfDirty => {
                    return Err(ReconcileError::DirtyLocalEdits {
                        rel_path_prefix: trimmed,
                        dirty_paths: dirty_files.into_iter().map(|(p, _)| p).collect(),
                    });
                }
                DeselectDirtyPolicy::UploadDirtyThenRemove => {
                    let all_tracked = self.store.list_tracked_items_for_root(root.id)?;
                    self.upload_dirty_files_before_deselect(
                        root,
                        &root_dir,
                        &all_tracked,
                        dirty_files,
                    )
                    .await?;
                }
                DeselectDirtyPolicy::DiscardLocalEdits => {}
            }
        }

        // Record exclusion rule BEFORE unlinking so any concurrent watcher event ignores the path
        // immediately (rolling back only if a newly-added rule fails before unlink).
        let already_had_rel_rule = self.store.list_exclusion_rules(root.id)?.iter().any(|r| {
            r.rule_type == ExclusionRuleType::RelPath && normalize_rel_path(&r.pattern) == trimmed
        });
        if !already_had_rel_rule {
            self.store
                .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, &trimmed)?;
        }

        // Unlink clean local copies directly (never Trash, never Box DELETE, never crossing FUSE mounts,
        // and NEVER unlinking inside read-only BackupUploadOnly roots).
        if root.sync_mode != SyncMode::BackupUploadOnly {
            if let Err(err) = unlink_local_path_async(&target_path).await {
                if !already_had_rel_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        root.id,
                        ExclusionRuleType::RelPath,
                        &trimmed,
                    );
                }
                return Err(err.into());
            }
        }

        let report = self.store.deselect_subtree(root.id, &trimmed)?;
        Ok(report)
    }

    /// Strict Dropbox-style full sync root deselect:
    /// checks for unsynced local edits first (`AbortIfDirty` / `UploadDirtyThenRemove` / `DiscardLocalEdits`),
    /// optionally deletes clean local files directly from Linux disk (never Trash, never touching Box),
    /// removes the `sync_roots` row (cascading `tracked_items`), and runs `PRAGMA incremental_vacuum`.
    pub async fn deselect_root_strict(
        &self,
        root: &SyncRoot,
        dirty_policy: DeselectDirtyPolicy,
        delete_local_files: bool,
    ) -> Result<DeselectReport, ReconcileError> {
        let effective_delete_local =
            delete_local_files && root.sync_mode != SyncMode::BackupUploadOnly;
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if effective_delete_local && root_dir.is_dir() {
            self.verify_sync_root_marker(root, &root_dir)?;

            let tracked = self.store.list_tracked_items_for_root(root.id)?;
            let tracked_by_rel: HashMap<&str, &TrackedItem> =
                tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
            let known_tracked_rels: HashSet<String> =
                tracked.iter().map(|t| t.rel_path.clone()).collect();

            let ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
            let missing_disks_scan = self.store.missing_disks(root.id)?;
            let root_dir_scan = root_dir.clone();
            let ignore_scan = ignore.clone();
            let known_scan = known_tracked_rels.clone();
            let scan_out = tokio::task::spawn_blocking(move || {
                scan_local_tree_checked_with_context(
                    &root_dir_scan,
                    ScanContext::new(&ignore_scan, &missing_disks_scan),
                    Some(&known_scan),
                    true,
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            let mut dirty_files: Vec<(String, Option<&TrackedItem>)> = Vec::new();
            let mut seen_dirty: HashSet<String> = HashSet::new();
            for l in scan_out.entries {
                if l.item_type != ItemType::File {
                    continue;
                }
                let full_path = rel_path_to_local_path(&root_dir, &l.rel_path);
                let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                if is_snapshot_dirty_for_deselect(&full_path, l.size, Some(l.mtime_ns), base_opt)
                    && seen_dirty.insert(l.rel_path.clone())
                {
                    dirty_files.push((l.rel_path, base_opt));
                }
            }
            for col_rel in
                collect_case_collision_dirty_files(&root_dir, &ignore, &scan_out.case_collisions)?
            {
                if seen_dirty.insert(col_rel.clone()) {
                    let base_opt = tracked_by_rel.get(col_rel.as_str()).copied();
                    dirty_files.push((col_rel, base_opt));
                }
            }

            if !dirty_files.is_empty() {
                match dirty_policy {
                    DeselectDirtyPolicy::AbortIfDirty => {
                        return Err(ReconcileError::DirtyLocalEdits {
                            rel_path_prefix: root.name.clone(),
                            dirty_paths: dirty_files.into_iter().map(|(p, _)| p).collect(),
                        });
                    }
                    DeselectDirtyPolicy::UploadDirtyThenRemove => {
                        self.upload_dirty_files_before_deselect(
                            root,
                            &root_dir,
                            &tracked,
                            dirty_files,
                        )
                        .await?;
                    }
                    DeselectDirtyPolicy::DiscardLocalEdits => {}
                }
            }

            if let Ok(meta) = tokio::fs::symlink_metadata(to_os_fs_path(&root_dir)).await {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    unlink_local_path_async(&root_dir).await?;
                }
            }
        }

        if let Some(sr) = self.store.state_root_dir() {
            remove_detached_backup_marker(&sr, &root.root_marker_uuid);
        }
        Ok(self.store.deselect_sync_root(root.id)?)
    }

    pub(super) fn collect_nested_online_only_rel_prefixes(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<Vec<String>, ReconcileError> {
        let mut prefixes = Vec::new();
        let mut seen = HashSet::new();
        let all_roots = self.store.list_sync_roots()?;
        for child in nested_online_only_children(&all_roots, root) {
            if let Some(rel) = relative_subpath_str(root_dir, effective_sync_root_path(&child)) {
                let norm = normalize_rel_path(&rel);
                if !norm.is_empty() && seen.insert(norm.clone()) {
                    prefixes.push(norm);
                }
            }
        }
        if let Ok(mt) = MountTable::from_proc_mountinfo() {
            for mp in mt.virtual_fuse_mount_points() {
                if let Some(rel) = relative_subpath_str(root_dir, &mp) {
                    let norm = normalize_rel_path(&rel);
                    if !norm.is_empty() && seen.insert(norm.clone()) {
                        prefixes.push(norm);
                    }
                }
            }
        }
        Ok(prefixes)
    }

    /// Scans a disk-synced (`ActiveTwoWay` or `LowFreqClone`) root and returns any unsynced local
    /// file paths (non-`Synced` tracked items, modified tracked files, untracked non-ignored files,
    /// `rejected_uploads`, case-colliding files, `LeaveAlone` local items, or non-builtin ignored /
    /// symlink local files that dehydration would otherwise destroy). Active nested `OnlineOnly`
    /// carve-outs are skipped lexically without touching their FUSE mounts.
    pub fn find_dirty_local_paths_for_root(
        &self,
        root: &SyncRoot,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_root_inner(root, true)
    }

    /// Pre-deselect dirty scan for an enclosing disk root (`deselect_sync_root(..., AbortIfDirty)`):
    /// skips active nested `OnlineOnly` mounts lexically while honoring `.boxignore` build rules.
    pub fn find_dirty_local_paths_for_deselect_root(
        &self,
        root: &SyncRoot,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_root_inner(root, false)
    }

    pub(super) fn find_dirty_local_paths_for_root_inner(
        &self,
        root: &SyncRoot,
        protect_non_builtin_ignored: bool,
    ) -> Result<Vec<String>, ReconcileError> {
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if !root_dir.is_dir() {
            return Ok(Vec::new());
        }
        self.verify_sync_root_marker(root, &root_dir)?;

        let nested_online_rels = self.collect_nested_online_only_rel_prefixes(root, &root_dir)?;
        let is_under_nested_online = |rel: &str| -> bool {
            nested_online_rels.iter().any(|p| {
                rel == p.as_str()
                    || rel
                        .strip_prefix(p.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        };

        let tracked = self.store.list_tracked_items_for_root(root.id)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();

        let mut dirty_paths: Vec<String> = Vec::new();
        let mut seen_dirty: HashSet<String> = HashSet::new();

        for t in &tracked {
            if t.sync_state != SyncState::Synced
                && !is_under_nested_online(&t.rel_path)
                && seen_dirty.insert(t.rel_path.clone())
            {
                dirty_paths.push(t.rel_path.clone());
            }
        }

        if protect_non_builtin_ignored {
            for rej in self.store.list_rejected_uploads_by_prefix(root.id, "")? {
                if !is_under_nested_online(&rej.rel_path) && seen_dirty.insert(rej.rel_path.clone())
                {
                    dirty_paths.push(rej.rel_path);
                }
            }
        }

        let mut exclusions = self.store.list_exclusion_rules(root.id)?;
        if protect_non_builtin_ignored {
            for ex in &exclusions {
                if ex.rule_type == ExclusionRuleType::RelPath {
                    let ex_norm = normalize_rel_path(&ex.pattern);
                    if !ex_norm.is_empty()
                        && !is_under_nested_online(&ex_norm)
                        && fs::symlink_metadata(root_dir.join(&ex_norm)).is_ok()
                        && seen_dirty.insert(ex_norm.clone())
                    {
                        dirty_paths.push(ex_norm);
                    }
                }
            }
        }
        // Always ensure active nested OnlineOnly carve-outs are excluded lexically during local scans.
        for nested in &nested_online_rels {
            exclusions.push(crate::db::ExclusionRule {
                id: 0,
                sync_root_id: root.id,
                rule_type: ExclusionRuleType::RelPath,
                pattern: nested.clone(),
                created_at: String::new(),
            });
        }

        let global_ignore = self.store.load_global_ignore_config()?;
        let ignore =
            IgnoreFilter::load_from_root_with_global(&root_dir, &global_ignore, &exclusions);
        let missing_disks = self.store.missing_disks(root.id)?;
        let scan_out = scan_local_tree_checked_with_context(
            &root_dir,
            ScanContext::new(&ignore, &missing_disks),
            Some(&known_tracked_rels),
            true,
        )?;
        for l in scan_out.entries {
            if l.item_type != ItemType::File {
                continue;
            }
            let full_path = root_dir.join(&l.rel_path);
            let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
            if is_snapshot_dirty_for_deselect(&full_path, l.size, Some(l.mtime_ns), base_opt)
                && seen_dirty.insert(l.rel_path.clone())
            {
                dirty_paths.push(l.rel_path);
            }
        }
        for col_rel in
            collect_case_collision_dirty_files(&root_dir, &ignore, &scan_out.case_collisions)?
        {
            if seen_dirty.insert(col_rel.clone()) {
                dirty_paths.push(col_rel);
            }
        }
        if protect_non_builtin_ignored {
            let glob_exclusions: Vec<_> = exclusions
                .iter()
                .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                .cloned()
                .collect();
            for ignored_rel in collect_non_builtin_ignored_local_paths(
                &root_dir,
                "",
                &nested_online_rels,
                &global_ignore,
                &glob_exclusions,
                true,
            )? {
                if seen_dirty.insert(ignored_rel.clone()) {
                    dirty_paths.push(ignored_rel);
                }
            }
        }

        dirty_paths.sort();
        Ok(dirty_paths)
    }

    /// Dehydrates a clean `ActiveTwoWay` or `LowFreqClone` sync root prior to mounting it as
    /// `OnlineOnly`: verifies `.openboxsync-root` and zero dirty local files, unlinks clean local
    /// files/folders directly from disk (preserving `.openboxsync-root`, `.boxsync-root`, and root
    /// `.boxignore`), and clears `tracked_items` + `transfer_sessions` with `PRAGMA incremental_vacuum`.
    pub fn dehydrate_clean_root_for_online_only(
        &self,
        root: &SyncRoot,
    ) -> Result<DeselectReport, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot dehydrate read-only backup source directory to Online-Only",
            )));
        }
        let dirty_paths = self.find_dirty_local_paths_for_root(root)?;
        if !dirty_paths.is_empty() {
            return Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix: root.name.clone(),
                dirty_paths,
            });
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        if root_dir.is_dir() {
            self.verify_sync_root_marker(root, &root_dir)?;
            for entry in fs::read_dir(&root_dir)? {
                let entry = entry?;
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();
                if fname_str == crate::startup::ROOT_MARKER_FILENAME
                    || fname_str == crate::startup::LEGACY_ROOT_MARKER_FILENAME
                    || fname_str == BOXIGNORE_FILENAME
                {
                    continue;
                }
                unlink_local_path(&entry.path())?;
            }
        }

        Ok(self.store.clear_tracked_and_sessions_for_root(root.id)?)
    }

    /// Scans a subfolder (`rel_path_prefix`) inside an `ActiveTwoWay` or `LowFreqClone` root and
    /// returns any unsynced local file paths (non-`Synced` tracked items, modified tracked files,
    /// untracked non-ignored files, `rejected_uploads`, case-colliding newcomers, nested
    /// `LeaveAlone` `RelPath`-excluded local items, or non-builtin ignored/symlink files still
    /// present on disk). Active nested `OnlineOnly` carve-outs are skipped lexically without
    /// touching their FUSE mounts.
    pub fn find_dirty_local_paths_for_subtree(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_subtree_inner(root, rel_path_prefix, true)
    }

    /// Pre-deselect dirty scan for a subtree (`deselect_subtree(..., AbortIfDirty)`): skips active
    /// nested `OnlineOnly` mounts lexically (and returns empty if `rel_path_prefix` itself is an
    /// active `OnlineOnly` mount) while honoring `.boxignore` build rules.
    pub fn find_dirty_local_paths_for_deselect_subtree(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_subtree_inner(root, rel_path_prefix, false)
    }

    pub(super) fn find_dirty_local_paths_for_subtree_inner(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
        protect_non_builtin_ignored: bool,
    ) -> Result<Vec<String>, ReconcileError> {
        let trimmed = normalize_local_rel_path(rel_path_prefix);
        if trimmed.is_empty() {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "subtree prefix cannot be empty",
            )));
        }
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if !root_dir.is_dir() {
            return Ok(Vec::new());
        }
        self.verify_sync_root_marker(root, &root_dir)?;

        let nested_online_rels = self.collect_nested_online_only_rel_prefixes(root, &root_dir)?;
        let is_under_nested_online = |rel: &str| -> bool {
            nested_online_rels.iter().any(|p| {
                rel == p.as_str()
                    || rel
                        .strip_prefix(p.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        };
        // Never issue synchronous VFS calls into an active OnlineOnly FUSE mountpoint itself.
        if is_under_nested_online(&trimmed) {
            return Ok(Vec::new());
        }

        let tracked = self
            .store
            .list_tracked_items_under_prefix(root.id, &trimmed)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let mut known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();
        let parent_rel = parent_rel_of(&trimmed);
        let parent_box_id = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        };
        if let Some(pid) = parent_box_id {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        let mut dirty_paths: Vec<String> = Vec::new();
        let mut seen_dirty: HashSet<String> = HashSet::new();

        for t in &tracked {
            if t.sync_state != SyncState::Synced
                && !is_under_nested_online(&t.rel_path)
                && seen_dirty.insert(t.rel_path.clone())
            {
                dirty_paths.push(t.rel_path.clone());
            }
        }

        if protect_non_builtin_ignored {
            for rej in self
                .store
                .list_rejected_uploads_by_prefix(root.id, &trimmed)?
            {
                if !is_under_nested_online(&rej.rel_path) && seen_dirty.insert(rej.rel_path.clone())
                {
                    dirty_paths.push(rej.rel_path);
                }
            }
        }

        let all_exclusions = self.store.list_exclusion_rules(root.id)?;
        // Any user `LeaveAlone` / `RelPath`-excluded local file strictly inside `trimmed` that
        // still exists on disk (and is NOT an active nested OnlineOnly FUSE mountpoint!) is NOT
        // synced to Box and would be destroyed by dehydration.
        if protect_non_builtin_ignored {
            for ex in &all_exclusions {
                if ex.rule_type == ExclusionRuleType::RelPath {
                    let ex_norm = normalize_local_rel_path(&ex.pattern);
                    if !is_under_nested_online(&ex_norm)
                        && ex_norm
                            .strip_prefix(&trimmed)
                            .is_some_and(|rest| rest.starts_with('/'))
                        && fs::symlink_metadata(rel_path_to_local_path(&root_dir, &ex_norm)).is_ok()
                        && seen_dirty.insert(ex_norm.clone())
                    {
                        dirty_paths.push(ex_norm);
                    }
                }
            }
        }

        let target_path = rel_path_to_local_path(&root_dir, &trimmed);
        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let mut exclusions: Vec<_> = all_exclusions
                    .into_iter()
                    .filter(|r| {
                        !(r.rule_type == ExclusionRuleType::RelPath
                            && normalize_local_rel_path(&r.pattern) == trimmed)
                    })
                    .collect();
                for nested in &nested_online_rels {
                    exclusions.push(crate::db::ExclusionRule {
                        id: 0,
                        sync_root_id: root.id,
                        rule_type: ExclusionRuleType::RelPath,
                        pattern: nested.clone(),
                        created_at: String::new(),
                    });
                }
                let global_ignore = self.store.load_global_ignore_config()?;
                let ignore = IgnoreFilter::load_from_root_with_global(
                    &root_dir,
                    &global_ignore,
                    &exclusions,
                );
                let missing_disks = self.store.missing_disks(root.id)?;
                let scan_out = scan_local_subtree_checked_with_context(
                    &root_dir,
                    &trimmed,
                    ScanContext::new(&ignore, &missing_disks),
                    Some(&known_tracked_rels),
                    true,
                )?;
                for l in scan_out.entries {
                    if l.item_type != ItemType::File {
                        continue;
                    }
                    let full_path = rel_path_to_local_path(&root_dir, &l.rel_path);
                    let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                    if is_snapshot_dirty_for_deselect(
                        &full_path,
                        l.size,
                        Some(l.mtime_ns),
                        base_opt,
                    ) && seen_dirty.insert(l.rel_path.clone())
                    {
                        dirty_paths.push(l.rel_path);
                    }
                }
                for col_rel in collect_case_collision_dirty_files(
                    &root_dir,
                    &ignore,
                    &scan_out.case_collisions,
                )? {
                    if seen_dirty.insert(col_rel.clone()) {
                        dirty_paths.push(col_rel);
                    }
                }
                if protect_non_builtin_ignored {
                    let glob_exclusions: Vec<_> = exclusions
                        .iter()
                        .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                        .cloned()
                        .collect();
                    for ignored_rel in collect_non_builtin_ignored_local_paths(
                        &root_dir,
                        &trimmed,
                        &nested_online_rels,
                        &global_ignore,
                        &glob_exclusions,
                        false,
                    )? {
                        if seen_dirty.insert(ignored_rel.clone()) {
                            dirty_paths.push(ignored_rel);
                        }
                    }
                }
            }
        }

        dirty_paths.sort();
        Ok(dirty_paths)
    }

    /// Dehydrates a clean subfolder (`rel_path_prefix`) inside an `ActiveTwoWay` or `LowFreqClone`
    /// parent root prior to mounting a carved-out nested `OnlineOnly` FUSE root at that path:
    /// 1. Re-verifies `.openboxsync-root` and zero dirty local files in `rel_path_prefix`.
    /// 2. Directly unlinks all clean local files/subdirectories inside `root_dir/rel_path_prefix`
    ///    (never Trash, never touching Box, never crossing FUSE mounts), keeping the empty
    ///    directory itself as mountpoint.
    /// 3. Removes `tracked_items`, `transfer_sessions`, and `rejected_uploads` under `rel_path_prefix`
    ///    and reclaims SQLite pages via `PRAGMA incremental_vacuum`.
    pub fn dehydrate_clean_subtree_for_online_only(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<DeselectReport, ReconcileError> {
        let trimmed = normalize_local_rel_path(rel_path_prefix);
        let dirty_paths = self.find_dirty_local_paths_for_subtree(root, &trimmed)?;
        if !dirty_paths.is_empty() {
            return Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix: trimmed,
                dirty_paths,
            });
        }

        self.dehydrate_verified_clean_subtree_for_online_only(root, &trimmed)
    }

    /// Dehydrates a subtree that the caller has ALREADY verified clean under `sync_lock`
    /// (avoiding a redundant second full-subtree disk scan while still verifying the root marker
    /// and mount-safe unlinking).
    pub fn dehydrate_verified_clean_subtree_for_online_only(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<DeselectReport, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot dehydrate subfolder inside read-only backup source directory",
            )));
        }
        let trimmed = normalize_local_rel_path(rel_path_prefix);
        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let target_dir = rel_path_to_local_path(&root_dir, &trimmed);
        if target_dir.is_dir() {
            for entry in fs::read_dir(&target_dir)? {
                let entry = entry?;
                unlink_local_path(&entry.path())?;
            }
        } else {
            fs::create_dir_all(&target_dir)?;
        }

        Ok(self.store.deselect_subtree(root.id, &trimmed)?)
    }

    pub(super) async fn upload_dirty_files_before_deselect(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        tracked: &[TrackedItem],
        dirty_files: Vec<(String, Option<&TrackedItem>)>,
    ) -> Result<(), ReconcileError> {
        let trust_inodes = self.root_supports_posix_inodes(root_dir);
        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        for item in tracked {
            if item.item_type == ItemType::Folder {
                folder_id_map.insert(item.rel_path.clone(), item.box_id.clone());
            }
        }
        for (rel, base_opt) in dirty_files {
            let parent_id = ensure_remote_parents_exist(
                &self.client,
                &self.store,
                root.id,
                &root.box_folder_id,
                root_dir,
                &rel,
                trust_inodes,
                &mut folder_id_map,
            )
            .await?;
            let full_path = rel_path_to_local_path(root_dir, &rel);
            let mtime_rfc = local_mtime_rfc3339(&full_path);
            upload_file_smart(
                &self.client,
                &self.store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: &rel,
                    parent_folder_id: &parent_id,
                    existing_file_id: base_opt.map(|b| b.box_id.as_str()),
                    if_match_etag: base_opt.and_then(|b| b.etag.as_deref()),
                    local_path: &full_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                &self.transfer_config,
            )
            .await?;
        }
        Ok(())
    }

    pub(in crate::reconciler) fn verify_sync_root_marker(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<(), ReconcileError> {
        // The marker of a backup is not kept on its drive, so it says nothing about the drive.
        if self
            .mounts_now()
            .is_ok_and(|mounts| is_root_mount_missing(root, root_dir, &mounts))
        {
            return Err(ReconcileError::RootSafetyFailed {
                path: root_dir.to_path_buf(),
                detail: "the drive of this folder is not connected".to_string(),
            });
        }
        let state_root = self.store.state_root_dir();
        verify_root_marker_for_sync_root(root, root_dir, state_root.as_deref())
    }
}
