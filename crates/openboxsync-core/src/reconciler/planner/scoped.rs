use super::{
    coalesce_rel_prefixes, is_equal_or_under_any_prefix, normalize_local_rel_path, parent_rel_of,
    remote_snapshot_from_tracked, CircuitBreakerTripInput, FolderMoveBlockingRequest,
    ThreeWayBlockingRequest,
};
use crate::reconciler::executor::{leave_out_unreadable, ExecutePlanRequest, FolderMapScope};
use crate::reconciler::scanner::{
    ignore_for_rel_prefix, scan_local_direct_children_checked_with_context,
    scan_local_subtree_checked_with_context_and_parent_cache,
    should_fallback_for_scoped_deletes_cancellable_async, ParentSiblingScanCache,
};
use crate::reconciler::*;

struct ScopedCleanSubfolders {
    clean_unchanged_folder_ids: HashSet<String>,
    clean_unchanged_prefixes: Vec<String>,
    clean_unchanged_prefix_set: HashSet<String>,
}

enum ScopedRemoteFetchOutcome {
    Ready(Vec<RemoteSnapshotEntry>),
    FallbackFullRoot,
    FallbackFullDiskDiff,
}

struct ScopedRemoteFetchContext<'a> {
    root: &'a SyncRoot,
    root_dir: &'a Path,
    base_ignore: &'a IgnoreFilter,
    prefixes: &'a [String],
    baseline: &'a [TrackedItem],
    extra_source_files: &'a [TrackedItem],
    clean_subfolders: &'a ScopedCleanSubfolders,
    pre_moved_box_ids: &'a HashSet<String>,
    pre_moved_local_rels: &'a HashSet<String>,
    pre_moved_from_prefixes: &'a [String],
    cancel: Option<&'a CancelSignal>,
}

fn is_equal_or_under_prefix_set(rel_path: &str, prefix_set: &HashSet<&str>) -> bool {
    if prefix_set.is_empty() {
        return false;
    }
    if prefix_set.contains(rel_path) {
        return true;
    }
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        if prefix_set.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn prune_unchanged_scoped_subfolders(
    base_ignore: &IgnoreFilter,
    scoped_collisions: &HashMap<String, CaseCollisionWarning>,
    baseline: &mut Vec<TrackedItem>,
    local_entries: &mut Vec<LocalSnapshotEntry>,
) -> ScopedCleanSubfolders {
    let mut dirty_ancestor_folders: HashSet<String> = HashSet::new();
    {
        let mark_ancestors = |rel: &str, is_folder: bool, set: &mut HashSet<String>| {
            if is_folder && !rel.is_empty() {
                set.insert(rel.to_string());
            }
            let mut cur = rel;
            while let Some((parent, _)) = cur.rsplit_once('/') {
                if parent.is_empty() || !set.insert(parent.to_string()) {
                    break;
                }
                cur = parent;
            }
        };

        let local_ref_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
            .iter()
            .map(|l| (l.rel_path.as_str(), l))
            .collect();
        let base_ref_by_rel: HashMap<&str, &TrackedItem> =
            baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();

        for b in baseline.iter() {
            let is_dirty = base_ignore
                .should_ignore_local(&b.rel_path, b.item_type == ItemType::Folder)
                || match local_ref_by_rel.get(b.rel_path.as_str()) {
                    None => true,
                    Some(loc) => {
                        !(b.item_type == loc.item_type
                            && matches!(
                                b.sync_state,
                                SyncState::Synced | SyncState::ConflictPendingUser
                            )
                            && (b.item_type == ItemType::Folder
                                || (b.size == loc.size as i64
                                    && b.local_mtime_ns == Some(loc.mtime_ns))))
                    }
                };
            if is_dirty {
                mark_ancestors(
                    &b.rel_path,
                    b.item_type == ItemType::Folder,
                    &mut dirty_ancestor_folders,
                );
            }
        }
        for l in local_entries.iter() {
            if !base_ref_by_rel.contains_key(l.rel_path.as_str()) {
                mark_ancestors(
                    &l.rel_path,
                    l.item_type == ItemType::Folder,
                    &mut dirty_ancestor_folders,
                );
            }
        }
        for col_rel in scoped_collisions.keys() {
            mark_ancestors(col_rel, false, &mut dirty_ancestor_folders);
        }
    }

    let mut clean_unchanged_folder_ids: HashSet<String> = HashSet::new();
    let mut clean_unchanged_folder_rels_raw: Vec<String> = Vec::new();
    for b in baseline.iter() {
        if b.item_type == ItemType::Folder && !dirty_ancestor_folders.contains(&b.rel_path) {
            clean_unchanged_folder_ids.insert(b.box_id.clone());
            clean_unchanged_folder_rels_raw.push(b.rel_path.clone());
        }
    }
    let clean_unchanged_prefixes: Vec<String> =
        coalesce_rel_prefixes(&clean_unchanged_folder_rels_raw).unwrap_or_default();
    if !clean_unchanged_prefixes.is_empty() {
        let clean_prefix_lookup: HashSet<&str> = clean_unchanged_prefixes
            .iter()
            .map(String::as_str)
            .collect();
        baseline.retain(|b| !is_equal_or_under_prefix_set(&b.rel_path, &clean_prefix_lookup));
        local_entries.retain(|l| !is_equal_or_under_prefix_set(&l.rel_path, &clean_prefix_lookup));
    }
    let clean_unchanged_prefix_set: HashSet<String> =
        clean_unchanged_folder_rels_raw.into_iter().collect();

    ScopedCleanSubfolders {
        clean_unchanged_folder_ids,
        clean_unchanged_prefixes,
        clean_unchanged_prefix_set,
    }
}

struct ShallowDirScanRequest<'a> {
    root: &'a SyncRoot,
    root_dir: &'a Path,
    base_ignore: &'a IgnoreFilter,
    trust_inodes: bool,
    do_shallow_root: bool,
    norm_shallow_dirs: Vec<String>,
    combined_prefixes: &'a mut Vec<String>,
    scoped_collisions: &'a mut HashMap<String, CaseCollisionWarning>,
    scoped_invalid_names: &'a mut HashMap<String, InvalidNameWarning>,
    scoped_rejected_map: &'a mut HashMap<String, RejectedUpload>,
    cancel: Option<&'a CancelSignal>,
}

impl SyncEngine {
    async fn scan_shallow_dirs_for_dirty_prefixes(
        &self,
        req: ShallowDirScanRequest<'_>,
    ) -> Result<(), ReconcileError> {
        let ShallowDirScanRequest {
            root,
            root_dir,
            base_ignore,
            trust_inodes,
            do_shallow_root,
            norm_shallow_dirs,
            combined_prefixes,
            scoped_collisions,
            scoped_invalid_names,
            scoped_rejected_map,
            cancel,
        } = req;
        let mut shallow_targets: Vec<(String, Vec<TrackedItem>)> = Vec::new();
        if do_shallow_root {
            let direct_root_baseline =
                self.store
                    .list_direct_tracked_children(root.id, &root.box_folder_id, "")?;
            for rej in self.store.list_rejected_uploads_for_root(root.id)? {
                if parent_rel_of(&rej.rel_path).is_empty() {
                    scoped_rejected_map.insert(rej.rel_path.clone(), rej);
                }
            }
            shallow_targets.push((String::new(), direct_root_baseline));
        }
        for sdir in norm_shallow_dirs {
            match self.store.get_tracked_item_by_rel_path(root.id, &sdir)? {
                Some(tracked_dir) if tracked_dir.item_type == ItemType::Folder => {
                    let direct_base = self.store.list_direct_tracked_children(
                        root.id,
                        &tracked_dir.box_id,
                        &sdir,
                    )?;
                    for rej in self.store.list_rejected_uploads_by_prefix(root.id, &sdir)? {
                        if parent_rel_of(&rej.rel_path) == sdir {
                            scoped_rejected_map.insert(rej.rel_path.clone(), rej);
                        }
                    }
                    shallow_targets.push((sdir, direct_base));
                }
                _ => {
                    combined_prefixes.push(sdir);
                }
            }
        }

        if shallow_targets.is_empty() {
            return Ok(());
        }

        type ShallowScanOutcome = (
            Vec<String>,
            Vec<CaseCollisionWarning>,
            Vec<InvalidNameWarning>,
        );
        let shallow_root_dir = root_dir.to_path_buf();
        let shallow_base_ignore = base_ignore.clone();
        let shallow_missing_disks = self.store.missing_disks(root.id)?;
        let (shallow_discovered_prefixes, shallow_cols, shallow_invs) =
            tokio::task::spawn_blocking(move || -> Result<ShallowScanOutcome, ReconcileError> {
                let mut out_prefixes = Vec::new();
                let mut out_cols = Vec::new();
                let mut out_invs = Vec::new();
                for (dir_rel, direct_baseline) in shallow_targets {
                    if !dir_rel.is_empty()
                        && fs::symlink_metadata(shallow_root_dir.join(&dir_rel)).is_err()
                    {
                        out_prefixes.push(dir_rel);
                        continue;
                    }
                    let mut dir_ignore =
                        ignore_for_rel_prefix(&shallow_root_dir, &dir_rel, &shallow_base_ignore);
                    if !dir_rel.is_empty() {
                        if let Ok(content) = fs::read_to_string(
                            shallow_root_dir.join(&dir_rel).join(BOXIGNORE_FILENAME),
                        ) {
                            dir_ignore.add_boxignore_file(&dir_rel, &content);
                        }
                    }
                    let direct_tracked_rels: HashSet<String> =
                        direct_baseline.iter().map(|b| b.rel_path.clone()).collect();
                    let direct_scan = scan_local_direct_children_checked_with_context(
                        &shallow_root_dir,
                        &dir_rel,
                        ScanContext::new(&dir_ignore, &shallow_missing_disks),
                        Some(&direct_tracked_rels),
                        trust_inodes,
                    )?;
                    out_cols.extend(direct_scan.case_collisions);
                    out_invs.extend(direct_scan.invalid_names);

                    let direct_local_by_rel: HashMap<&str, &LocalSnapshotEntry> = direct_scan
                        .entries
                        .iter()
                        .map(|l| (l.rel_path.as_str(), l))
                        .collect();
                    let direct_base_by_rel: HashMap<&str, &TrackedItem> = direct_baseline
                        .iter()
                        .map(|b| (b.rel_path.as_str(), b))
                        .collect();

                    for base in &direct_baseline {
                        if dir_ignore
                            .should_ignore_local(&base.rel_path, base.item_type == ItemType::Folder)
                        {
                            out_prefixes.push(base.rel_path.clone());
                            continue;
                        }
                        match direct_local_by_rel.get(base.rel_path.as_str()) {
                            None => {
                                out_prefixes.push(base.rel_path.clone());
                            }
                            Some(loc) => {
                                let unchanged_item = base.item_type == loc.item_type
                                    && matches!(
                                        base.sync_state,
                                        SyncState::Synced | SyncState::ConflictPendingUser
                                    )
                                    && (base.item_type == ItemType::Folder
                                        || (base.size == loc.size as i64
                                            && base.local_mtime_ns == Some(loc.mtime_ns)));
                                if !unchanged_item {
                                    out_prefixes.push(base.rel_path.clone());
                                }
                            }
                        }
                    }
                    for loc in &direct_scan.entries {
                        if !direct_base_by_rel.contains_key(loc.rel_path.as_str()) {
                            out_prefixes.push(loc.rel_path.clone());
                        }
                    }
                }
                Ok((out_prefixes, out_cols, out_invs))
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        check_cancelled(cancel)?;
        combined_prefixes.extend(shallow_discovered_prefixes);
        for col in shallow_cols {
            scoped_collisions.insert(col.skipped_rel_path.clone(), col);
        }
        for inv in shallow_invs {
            scoped_invalid_names.insert(inv.skipped_rel_path.clone(), inv);
        }
        Ok(())
    }

    async fn pull_cross_folder_moved_source_files(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        local_entries: &[LocalSnapshotEntry],
        baseline_by_id: &mut HashMap<String, TrackedItem>,
        shared_sha1_cache: &mut HashMap<String, Option<String>>,
    ) -> Result<Option<Vec<TrackedItem>>, ReconcileError> {
        let mut extra_source_files: Vec<TrackedItem> = Vec::new();
        let baseline_rels: HashSet<String> = baseline_by_id
            .values()
            .map(|b| b.rel_path.clone())
            .collect();
        for l in local_entries {
            if baseline_rels.contains(l.rel_path.as_str()) {
                continue;
            }
            if trust_inodes {
                if let (Some(dev), Some(ino)) = (l.dev, l.ino) {
                    if let Some(existing) =
                        self.store.find_tracked_item_by_dev_ino(root.id, dev, ino)?
                    {
                        if !baseline_by_id.contains_key(&existing.box_id)
                            && fs::symlink_metadata(rel_path_to_local_path(
                                root_dir,
                                &existing.rel_path,
                            ))
                            .is_err()
                        {
                            if existing.item_type == ItemType::File
                                && existing.item_type == l.item_type
                            {
                                baseline_by_id.insert(existing.box_id.clone(), existing.clone());
                                extra_source_files.push(existing);
                            } else {
                                return Ok(None);
                            }
                        }
                    }
                }
            } else if l.item_type == ItemType::File && l.size > 0 {
                for existing in self
                    .store
                    .list_tracked_files_by_size(root.id, l.size as i64)?
                {
                    if !baseline_by_id.contains_key(&existing.box_id)
                        && fs::symlink_metadata(rel_path_to_local_path(
                            root_dir,
                            &existing.rel_path,
                        ))
                        .is_err()
                    {
                        let Some(ref ex_sha) = existing.sha1 else {
                            return Ok(None);
                        };
                        let l_sha_opt = if let Some(cached) = shared_sha1_cache.get(&l.rel_path) {
                            cached.clone()
                        } else {
                            let local_path = rel_path_to_local_path(root_dir, &l.rel_path);
                            let computed = compute_sha1_hex_async(&local_path).await.ok();
                            shared_sha1_cache.insert(l.rel_path.clone(), computed.clone());
                            computed
                        };
                        if l_sha_opt
                            .as_deref()
                            .is_some_and(|ls| ls.eq_ignore_ascii_case(ex_sha))
                        {
                            baseline_by_id.insert(existing.box_id.clone(), existing.clone());
                            extra_source_files.push(existing);
                            break;
                        }
                    }
                }
            }
        }
        Ok(Some(extra_source_files))
    }

    async fn fetch_remote_metadata_for_scoped_prefixes(
        &self,
        ctx: ScopedRemoteFetchContext<'_>,
    ) -> Result<ScopedRemoteFetchOutcome, ReconcileError> {
        let ScopedRemoteFetchContext {
            root,
            root_dir,
            base_ignore,
            prefixes,
            baseline,
            extra_source_files,
            clean_subfolders,
            pre_moved_box_ids,
            pre_moved_local_rels,
            pre_moved_from_prefixes,
            cancel,
        } = ctx;

        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut parent_listing_cache: HashMap<String, Vec<BoxEntry>> = HashMap::new();

        if !pre_moved_box_ids.is_empty() {
            for b in baseline {
                if pre_moved_box_ids.contains(&b.box_id) {
                    remote_by_id.insert(b.box_id.clone(), remote_snapshot_from_tracked(b));
                }
            }
            // If any tracked item under a moved folder was NOT matched (e.g. deleted before/after
            // the folder rename), verify just that unmatched item individually.
            for b in baseline {
                if !pre_moved_box_ids.contains(&b.box_id)
                    && is_equal_or_under_any_prefix(&b.rel_path, pre_moved_from_prefixes)
                {
                    check_cancelled(cancel)?;
                    match b.item_type {
                        ItemType::File => {
                            if let Ok(entry) =
                                await_cancellable_api(cancel, self.client.get_file_info(&b.box_id))
                                    .await
                            {
                                if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        remote_snapshot_from_entry(
                                            &entry,
                                            &b.rel_path,
                                            entry.size.unwrap_or(0),
                                            entry.sha1.clone(),
                                        ),
                                    );
                                }
                            }
                        }
                        ItemType::Folder => {
                            if let Ok(entry) = await_cancellable_api(
                                cancel,
                                self.client.get_folder_info(&b.box_id),
                            )
                            .await
                            {
                                if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        RemoteSnapshotEntry {
                                            box_id: entry.id,
                                            parent_box_id: entry
                                                .parent
                                                .as_ref()
                                                .map(|p| p.id.clone())
                                                .or_else(|| b.parent_box_id.clone()),
                                            rel_path: b.rel_path.clone(),
                                            name: entry.name,
                                            item_type: ItemType::Folder,
                                            size: 0,
                                            sha1: None,
                                            etag: entry.etag,
                                            modified_at: entry.modified_at,
                                            content_modified_at: entry.content_modified_at,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        for extra_file in extra_source_files {
            if remote_by_id.contains_key(&extra_file.box_id) {
                continue;
            }
            check_cancelled(cancel)?;
            match await_cancellable_api(cancel, self.client.get_file_info(&extra_file.box_id)).await
            {
                Ok(entry) => {
                    if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                        remote_by_id.insert(
                            entry.id.clone(),
                            remote_snapshot_from_entry(
                                &entry,
                                &extra_file.rel_path,
                                entry.size.unwrap_or(0),
                                entry.sha1.clone(),
                            ),
                        );
                    }
                }
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                Err(err) => return Err(err),
            }
        }

        for pfx in prefixes {
            check_cancelled(cancel)?;
            if pre_moved_local_rels.contains(pfx)
                || clean_subfolders.clean_unchanged_prefix_set.contains(pfx)
            {
                continue;
            }
            let pfx_ignore = ignore_for_rel_prefix(root_dir, pfx, base_ignore);
            if let Some(tracked) = self.store.get_tracked_item_by_rel_path(root.id, pfx)? {
                if pre_moved_box_ids.contains(&tracked.box_id)
                    || clean_subfolders
                        .clean_unchanged_folder_ids
                        .contains(&tracked.box_id)
                {
                    continue;
                }
                if pfx_ignore.is_box_id_excluded(&tracked.box_id)
                    || pfx_ignore.should_ignore_local_with_disk_root(
                        root_dir,
                        pfx,
                        tracked.item_type == ItemType::Folder,
                    )
                {
                    continue;
                }
                match tracked.item_type {
                    ItemType::Folder => {
                        let children = match fetch_remote_subtrees_with_options(
                            &self.client,
                            vec![(tracked.box_id.clone(), pfx.clone())],
                            RemoteCrawlOptions {
                                ignore: &pfx_ignore,
                                local_root_for_sub_boxignore: Some(root_dir),
                                concurrency: DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                cancel,
                            },
                            |entry, child_rel| {
                                !(clean_subfolders
                                    .clean_unchanged_folder_ids
                                    .contains(&entry.id)
                                    && is_equal_or_under_any_prefix(
                                        child_rel,
                                        &clean_subfolders.clean_unchanged_prefixes,
                                    ))
                            },
                            |_| {},
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                                return Ok(ScopedRemoteFetchOutcome::FallbackFullRoot);
                            }
                            Err(err) => return Err(err),
                        };
                        if children.iter().any(|c| {
                            clean_subfolders
                                .clean_unchanged_folder_ids
                                .contains(&c.box_id)
                        }) {
                            return Ok(ScopedRemoteFetchOutcome::FallbackFullRoot);
                        }
                        remote_by_id.insert(
                            tracked.box_id.clone(),
                            RemoteSnapshotEntry {
                                box_id: tracked.box_id.clone(),
                                parent_box_id: tracked.parent_box_id.clone(),
                                rel_path: tracked.rel_path.clone(),
                                name: tracked.name.clone(),
                                item_type: ItemType::Folder,
                                size: 0,
                                sha1: None,
                                etag: tracked.etag.clone(),
                                modified_at: tracked.remote_modified_at.clone(),
                                content_modified_at: tracked.remote_modified_at.clone(),
                            },
                        );
                        for child in children {
                            remote_by_id.insert(child.box_id.clone(), child);
                        }
                    }
                    ItemType::File => {
                        match await_cancellable_api(
                            cancel,
                            self.client.get_file_info(&tracked.box_id),
                        )
                        .await
                        {
                            Ok(entry) => {
                                let is_active =
                                    entry.item_status.as_deref().is_none_or(|s| s == "active");
                                if is_active {
                                    let expected_box_name =
                                        tracked.remote_name.as_deref().unwrap_or(&tracked.name);
                                    let same_name = entry.name == expected_box_name;
                                    let same_parent = match (
                                        entry.parent.as_ref().map(|p| p.id.as_str()),
                                        tracked.parent_box_id.as_deref(),
                                    ) {
                                        (Some(ep), Some(tp)) => ep == tp,
                                        _ => true,
                                    };
                                    if !same_name || !same_parent {
                                        return Ok(ScopedRemoteFetchOutcome::FallbackFullRoot);
                                    }
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        remote_snapshot_from_entry(
                                            &entry,
                                            pfx,
                                            entry.size.unwrap_or(0),
                                            entry.sha1.clone(),
                                        ),
                                    );
                                }
                            }
                            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                            Err(err) => return Err(err),
                        }
                    }
                }
            } else {
                // Brand-new local file or folder at `pfx` (not yet tracked in SQLite).
                let (parent_rel, base_name) = match pfx.rsplit_once('/') {
                    Some((p, n)) => (p, n),
                    None => ("", pfx.as_str()),
                };
                let parent_box_id = if parent_rel.is_empty() {
                    root.box_folder_id.clone()
                } else if let Some(parent_tracked) = self
                    .store
                    .get_tracked_item_by_rel_path(root.id, parent_rel)?
                    .filter(|t| t.item_type == ItemType::Folder)
                {
                    parent_tracked.box_id
                } else {
                    return Ok(ScopedRemoteFetchOutcome::FallbackFullDiskDiff);
                };

                if !parent_listing_cache.contains_key(&parent_box_id) {
                    let entries = await_cancellable_api(
                        cancel,
                        self.client.list_all_folder_items(&parent_box_id),
                    )
                    .await?;
                    parent_listing_cache.insert(parent_box_id.clone(), entries);
                }
                if let Some(matched) = parent_listing_cache
                    .get(&parent_box_id)
                    .and_then(|list| {
                        list.iter().find(|e| {
                            e.name == base_name
                                && e.item_status.as_deref().is_none_or(|s| s == "active")
                        })
                    })
                    .cloned()
                {
                    if !pfx_ignore.should_ignore_remote(
                        &matched.id,
                        &matched.item_type,
                        pfx,
                        &matched.name,
                    ) {
                        match matched.item_type.as_str() {
                            "file" => {
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    remote_snapshot_from_entry(
                                        &matched,
                                        pfx,
                                        matched.size.unwrap_or(0),
                                        matched.sha1.clone(),
                                    ),
                                );
                            }
                            "folder" => {
                                let matched_id = matched.id.clone();
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    RemoteSnapshotEntry {
                                        box_id: matched.id,
                                        parent_box_id: matched
                                            .parent
                                            .as_ref()
                                            .map(|p| p.id.clone())
                                            .or(Some(parent_box_id)),
                                        rel_path: pfx.clone(),
                                        name: matched.name,
                                        item_type: ItemType::Folder,
                                        size: 0,
                                        sha1: None,
                                        etag: matched.etag,
                                        modified_at: matched.modified_at,
                                        content_modified_at: matched.content_modified_at,
                                    },
                                );
                                let sub_entries = fetch_remote_subtrees_concurrent(
                                    &self.client,
                                    vec![(matched_id, pfx.clone())],
                                    &pfx_ignore,
                                    DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                    cancel,
                                    |_| {},
                                )
                                .await?;
                                for sub in sub_entries {
                                    remote_by_id.insert(sub.box_id.clone(), sub);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        check_cancelled(cancel)?;

        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(ScopedRemoteFetchOutcome::Ready(remote_entries))
    }

    /// Incrementally reconciles ONLY the specified dirty local relative prefixes inside `root`
    /// without listing or scanning untouched sibling subfolders.
    pub async fn reconcile_local_subtrees(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_subtrees_with_hooks(root, dirty_prefixes, None, None)
            .await
    }

    /// Scoped local subtree reconciliation with cooperative cancellation and live progress.
    pub async fn reconcile_local_subtrees_with_hooks(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_scoped_with_hooks(root, dirty_prefixes, false, cancel, progress)
            .await
    }

    /// Scoped local reconciliation supporting an optional non-recursive top-level `<sync_root>/`
    /// diff (`shallow_root_scan`) alongside `dirty_prefixes`, so moving files out of `<sync_root>/`
    /// into `<sync_root>/Subfolder` or renaming top-level folders never walks untouched sibling
    /// directory trees.
    pub async fn reconcile_local_scoped_with_hooks(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_scoped_with_shallow_dirs(
            root,
            dirty_prefixes,
            &[],
            shallow_root_scan,
            cancel,
            progress,
        )
        .await
    }

    /// Scoped local reconciliation supporting non-recursive single-directory checks (`shallow_dirs`
    /// and `shallow_root_scan`) alongside subtree `dirty_prefixes`, offloading all disk walks onto
    /// `spawn_blocking` and pruning unchanged child folder subtrees before querying Box API.
    pub async fn reconcile_local_scoped_with_shallow_dirs(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_dirs: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        let started_at = format_utc(Utc::now());
        let report = self
            .reconcile_local_scope(
                root,
                dirty_prefixes,
                shallow_dirs,
                shallow_root_scan,
                cancel,
                progress,
            )
            .await?;
        let synced: Vec<String> = dirty_prefixes
            .iter()
            .map(|raw| normalize_local_rel_path(raw))
            .filter(|prefix| !prefix.is_empty())
            .collect();
        if matches!(report, SyncRunReport::Completed { .. }) && !synced.is_empty() {
            self.store
                .forget_solved_skipped_paths(root.id, &synced, &started_at)?;
        }
        Ok(report)
    }

    async fn reconcile_local_scope(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_dirs: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return self
                .reconcile_backup_upload_only_scoped_with_hooks(
                    root,
                    dirty_prefixes,
                    shallow_dirs,
                    shallow_root_scan,
                    cancel,
                    progress,
                )
                .await;
        }
        check_cancelled(cancel)?;
        if dirty_prefixes
            .iter()
            .any(|raw| normalize_local_rel_path(raw).is_empty())
        {
            return self
                .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                .await;
        }

        let mut do_shallow_root = shallow_root_scan;
        let mut norm_shallow_dirs: Vec<String> = Vec::new();
        for raw_dir in shallow_dirs {
            let norm = normalize_local_rel_path(raw_dir);
            if norm.is_empty() {
                do_shallow_root = true;
            } else {
                norm_shallow_dirs.push(norm);
            }
        }
        norm_shallow_dirs.sort();
        norm_shallow_dirs.dedup();

        if !do_shallow_root && norm_shallow_dirs.is_empty() && dirty_prefixes.is_empty() {
            return self
                .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                .await;
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);
        self.settle_unfinished_work(root, &root_dir, trust_inodes, cancel)
            .await?;
        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        emit_progress(
            progress,
            format!("Checking local changes in '{}'", root.name),
            None,
            None,
        );

        let mut scoped_collisions: HashMap<String, CaseCollisionWarning> = HashMap::new();
        let mut scoped_invalid_names: HashMap<String, InvalidNameWarning> = HashMap::new();
        let mut scoped_rejected_map: HashMap<String, RejectedUpload> = HashMap::new();
        let mut combined_prefixes: Vec<String> = dirty_prefixes.to_vec();

        self.scan_shallow_dirs_for_dirty_prefixes(ShallowDirScanRequest {
            root,
            root_dir: &root_dir,
            base_ignore: &base_ignore,
            trust_inodes,
            do_shallow_root,
            norm_shallow_dirs,
            combined_prefixes: &mut combined_prefixes,
            scoped_collisions: &mut scoped_collisions,
            scoped_invalid_names: &mut scoped_invalid_names,
            scoped_rejected_map: &mut scoped_rejected_map,
            cancel,
        })
        .await?;

        let Some(prefixes) = coalesce_rel_prefixes(&combined_prefixes) else {
            let scoped_existing_rejected: Vec<RejectedUpload> =
                scoped_rejected_map.into_values().collect();
            let scoped_collision_vec: Vec<CaseCollisionWarning> =
                scoped_collisions.into_values().collect();
            let scoped_invalid_vec: Vec<InvalidNameWarning> =
                scoped_invalid_names.into_values().collect();
            let case_collisions_skipped = self.sync_scan_warnings(
                root.id,
                &scoped_existing_rejected,
                &scoped_collision_vec,
                &scoped_invalid_vec,
            )?;
            let mut empty = SyncRunReport::empty_completed();
            if let SyncRunReport::Completed {
                case_collisions_skipped: ref mut skipped_out,
                ..
            } = empty
            {
                *skipped_out = case_collisions_skipped;
            }
            return Ok(empty);
        };

        // 1. Query SQLite baseline ONLY for dirty prefixes (plus deduplicated direct parent siblings).
        let mut baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut known_tracked_rels: HashSet<String> = HashSet::new();
        let mut queried_parent_rels: HashSet<&str> = HashSet::new();
        for pfx in &prefixes {
            for item in self.store.list_tracked_items_by_prefix(root.id, pfx)? {
                known_tracked_rels.insert(item.rel_path.clone());
                baseline_by_id.insert(item.box_id.clone(), item);
            }
            let parent_rel = parent_rel_of(pfx);
            if queried_parent_rels.insert(parent_rel) {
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
            }
            for rej in self.store.list_rejected_uploads_by_prefix(root.id, pfx)? {
                scoped_rejected_map.insert(rej.rel_path.clone(), rej);
            }
        }

        // 2. Scan ONLY dirty local prefixes off Tokio async workers, deduplicating parent-dir
        //    sibling scans across prefixes that share the same parent directory.
        let scan_root_dir = root_dir.clone();
        let scan_ignore = base_ignore.clone();
        let scan_missing_disks = self.store.missing_disks(root.id)?;
        let scan_prefixes = prefixes.clone();
        let scan_cancel = cancel.cloned();
        let scan_out =
            tokio::task::spawn_blocking(move || -> Result<LocalScanOutput, ReconcileError> {
                let mut local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
                let mut cols: Vec<CaseCollisionWarning> = Vec::new();
                let mut invs: Vec<InvalidNameWarning> = Vec::new();
                let mut unread: Vec<String> = Vec::new();
                let mut parent_cache =
                    (scan_prefixes.len() > 1).then(ParentSiblingScanCache::default);
                for pfx in &scan_prefixes {
                    check_cancelled(scan_cancel.as_ref())?;
                    let scan_out = if let Some(ref mut cache) = parent_cache {
                        scan_local_subtree_checked_with_context_and_parent_cache(
                            &scan_root_dir,
                            pfx,
                            ScanContext::new(&scan_ignore, &scan_missing_disks),
                            Some(&known_tracked_rels),
                            trust_inodes,
                            scan_cancel.as_ref(),
                            Some(cache),
                            |_| {},
                        )?
                    } else {
                        scan_local_subtree_checked_with_context_and_progress(
                            &scan_root_dir,
                            pfx,
                            ScanContext::new(&scan_ignore, &scan_missing_disks),
                            Some(&known_tracked_rels),
                            trust_inodes,
                            scan_cancel.as_ref(),
                            |_| {},
                        )?
                    };
                    for entry in scan_out.entries {
                        local_by_rel.insert(entry.rel_path.clone(), entry);
                    }
                    cols.extend(scan_out.case_collisions);
                    invs.extend(scan_out.invalid_names);
                    unread.extend(scan_out.unreadable_prefixes);
                }
                let mut entries: Vec<LocalSnapshotEntry> = local_by_rel.into_values().collect();
                entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
                unread.sort();
                unread.dedup();
                Ok(LocalScanOutput {
                    entries,
                    case_collisions: cols,
                    invalid_names: invs,
                    unreadable_prefixes: unread,
                })
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        let (mut local_entries, subtree_cols, subtree_invs, unreadable_prefixes) = (
            scan_out.entries,
            scan_out.case_collisions,
            scan_out.invalid_names,
            scan_out.unreadable_prefixes,
        );
        check_cancelled(cancel)?;
        if !unreadable_prefixes.is_empty() {
            log_unreadable_scan_prefixes(&self.store, root.id, &unreadable_prefixes);
            baseline_by_id
                .retain(|_, b| !is_equal_or_under_any_prefix(&b.rel_path, &unreadable_prefixes));
        }
        for col in subtree_cols {
            scoped_collisions.insert(col.skipped_rel_path.clone(), col);
        }
        for inv in subtree_invs {
            scoped_invalid_names.insert(inv.skipped_rel_path.clone(), inv);
        }

        // Cross-folder move guard (direction 1).
        let mut shared_sha1_cache: HashMap<String, Option<String>> = HashMap::new();
        let Some(extra_source_files) = self
            .pull_cross_folder_moved_source_files(
                root,
                &root_dir,
                trust_inodes,
                &local_entries,
                &mut baseline_by_id,
                &mut shared_sha1_cache,
            )
            .await?
        else {
            return self
                .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                .await;
        };

        let scoped_existing_rejected: Vec<RejectedUpload> =
            scoped_rejected_map.into_values().collect();
        let scoped_collision_vec: Vec<CaseCollisionWarning> =
            scoped_collisions.values().cloned().collect();
        let scoped_invalid_vec: Vec<InvalidNameWarning> =
            scoped_invalid_names.values().cloned().collect();
        let case_collisions_skipped = self.sync_scan_warnings(
            root.id,
            &scoped_existing_rejected,
            &scoped_collision_vec,
            &scoped_invalid_vec,
        )?;

        let mut baseline: Vec<TrackedItem> = baseline_by_id.into_values().collect();
        baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        // 2a. Prune 100%-unchanged tracked subfolders under `prefixes`.
        let clean_subfolders = prune_unchanged_scoped_subfolders(
            &base_ignore,
            &scoped_collisions,
            &mut baseline,
            &mut local_entries,
        );

        // 2b. Pre-detect vanished -> new folder subtree moves before querying Box API.
        let (pre_folder_moves, baseline, local_entries, shared_sha1_cache) = self
            .detect_folder_moves_blocking(FolderMoveBlockingRequest {
                root_dir: &root_dir,
                base_ignore: &base_ignore,
                trust_inodes,
                baseline,
                local_entries,
                shared_sha1_cache,
                cancel,
            })
            .await?;
        let mut pre_moved_box_ids: HashSet<String> = HashSet::new();
        let mut pre_moved_local_rels: HashSet<String> = HashSet::new();
        let mut pre_moved_from_prefixes: Vec<String> = Vec::new();
        for mv in &pre_folder_moves {
            pre_moved_box_ids.insert(mv.folder_box_id.clone());
            pre_moved_local_rels.insert(mv.to_rel_path.clone());
            pre_moved_from_prefixes.push(mv.from_rel_path.clone());
            for (child_box_id, child_local_rel) in &mv.matched_descendants {
                pre_moved_box_ids.insert(child_box_id.clone());
                pre_moved_local_rels.insert(child_local_rel.clone());
            }
        }

        // 3. Fetch remote Box metadata ONLY for the dirty prefixes.
        let remote_entries = match self
            .fetch_remote_metadata_for_scoped_prefixes(ScopedRemoteFetchContext {
                root,
                root_dir: &root_dir,
                base_ignore: &base_ignore,
                prefixes: &prefixes,
                baseline: &baseline,
                extra_source_files: &extra_source_files,
                clean_subfolders: &clean_subfolders,
                pre_moved_box_ids: &pre_moved_box_ids,
                pre_moved_local_rels: &pre_moved_local_rels,
                pre_moved_from_prefixes: &pre_moved_from_prefixes,
                cancel,
            })
            .await?
        {
            ScopedRemoteFetchOutcome::Ready(entries) => entries,
            ScopedRemoteFetchOutcome::FallbackFullRoot => {
                return self
                    .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                    .await;
            }
            ScopedRemoteFetchOutcome::FallbackFullDiskDiff => {
                return self
                    .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                    .await;
            }
        };

        // 4. Run pure 3-way reconcile on the scoped snapshots.
        let (outcome, baseline, local_entries_opt, _remote_entries) = self
            .reconcile_three_way_blocking_with_request(ThreeWayBlockingRequest {
                root_id: root.id,
                root_dir: &root_dir,
                trust_inodes,
                baseline,
                local_entries: Some(local_entries),
                remote_entries,
                shared_sha1_cache,
                policy: self.policy.clone(),
                cancel,
            })
            .await?;
        let local_entries = local_entries_opt.unwrap_or_default();

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => self.record_circuit_breaker_trip(CircuitBreakerTripInput {
                root,
                detected_file_deletes,
                already_deleted_before_trip: 0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            }),
            ReconcileOutcome::Planned { actions } => {
                if should_fallback_for_scoped_deletes_cancellable_async(
                    &root_dir,
                    &base_ignore,
                    &baseline,
                    &actions,
                    trust_inodes,
                    cancel,
                )
                .await?
                {
                    return self
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await;
                }
                let mut refreshed_rejected = Vec::new();
                for pfx in &prefixes {
                    refreshed_rejected
                        .extend(self.store.list_rejected_uploads_by_prefix(root.id, pfx)?);
                }
                let filtered_actions = self.filter_unchanged_rejected_actions(
                    root.id,
                    &local_entries,
                    &refreshed_rejected,
                    actions,
                )?;
                self.execute_plan_with_request(ExecutePlanRequest {
                    root,
                    root_dir: &root_dir,
                    trust_inodes,
                    case_collisions_skipped,
                    actions: filtered_actions,
                    folder_map_scope: FolderMapScope::AllForRoot,
                    deferred_heavy_sink: None,
                    yield_probe: None,
                    cancel,
                    progress,
                })
                .await
            }
        }
    }

    async fn fetch_remote_subtree_ancestors_and_target(
        &self,
        root: &SyncRoot,
        trimmed: &str,
        parent_rel: &str,
        base_name: &str,
        pfx_ignore: &IgnoreFilter,
    ) -> Result<(bool, HashMap<String, RemoteSnapshotEntry>), ReconcileError> {
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut cur_parent_id = root.box_folder_id.clone();
        let mut cur_rel = String::new();
        let mut parent_found = true;

        if !parent_rel.is_empty() {
            for seg in parent_rel.split('/').filter(|s| !s.is_empty()) {
                let next_rel = if cur_rel.is_empty() {
                    seg.to_string()
                } else {
                    format!("{cur_rel}/{seg}")
                };
                if let Some(tracked_anc) = self
                    .store
                    .get_tracked_item_by_rel_path(root.id, &next_rel)?
                {
                    if tracked_anc.item_type != ItemType::Folder {
                        parent_found = false;
                        break;
                    }
                    cur_parent_id = tracked_anc.box_id;
                    cur_rel = next_rel;
                    continue;
                }

                let entries = match self.client.list_all_folder_items(&cur_parent_id).await {
                    Ok(list) => list,
                    Err(BoxApiError::NotFound(_)) => {
                        parent_found = false;
                        break;
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                };
                let Some(anc_entry) = entries.into_iter().find(|e| {
                    e.item_type == "folder"
                        && e.name == seg
                        && e.item_status.as_deref().is_none_or(|s| s == "active")
                }) else {
                    parent_found = false;
                    break;
                };
                let anc_id = anc_entry.id.clone();
                remote_by_id.insert(
                    anc_id.clone(),
                    RemoteSnapshotEntry {
                        box_id: anc_entry.id,
                        parent_box_id: anc_entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(cur_parent_id.clone())),
                        rel_path: next_rel.clone(),
                        name: anc_entry.name,
                        item_type: ItemType::Folder,
                        size: 0,
                        sha1: None,
                        etag: anc_entry.etag,
                        modified_at: anc_entry.modified_at,
                        content_modified_at: anc_entry.content_modified_at,
                    },
                );
                cur_parent_id = anc_id;
                cur_rel = next_rel;
            }
        }

        if parent_found {
            let parent_items = match self.client.list_all_folder_items(&cur_parent_id).await {
                Ok(list) => list,
                Err(BoxApiError::NotFound(_)) => Vec::new(),
                Err(err) => return Err(ReconcileError::Api(err)),
            };
            if let Some(matched) = parent_items.into_iter().find(|e| {
                e.name == base_name && e.item_status.as_deref().is_none_or(|s| s == "active")
            }) {
                if !pfx_ignore.should_ignore_remote(
                    &matched.id,
                    &matched.item_type,
                    trimmed,
                    &matched.name,
                ) {
                    match matched.item_type.as_str() {
                        "file" => {
                            remote_by_id.insert(
                                matched.id.clone(),
                                remote_snapshot_from_entry(
                                    &matched,
                                    trimmed,
                                    matched.size.unwrap_or(0),
                                    matched.sha1.clone(),
                                ),
                            );
                        }
                        "folder" => {
                            let matched_id = matched.id.clone();
                            remote_by_id.insert(
                                matched_id.clone(),
                                RemoteSnapshotEntry {
                                    box_id: matched.id,
                                    parent_box_id: matched
                                        .parent
                                        .as_ref()
                                        .map(|p| p.id.clone())
                                        .or_else(|| Some(cur_parent_id.clone())),
                                    rel_path: trimmed.to_string(),
                                    name: matched.name,
                                    item_type: ItemType::Folder,
                                    size: 0,
                                    sha1: None,
                                    etag: matched.etag,
                                    modified_at: matched.modified_at,
                                    content_modified_at: matched.content_modified_at,
                                },
                            );
                            let sub_entries = fetch_remote_subtree(
                                &self.client,
                                &matched_id,
                                trimmed,
                                pfx_ignore,
                            )
                            .await?;
                            for sub in sub_entries {
                                remote_by_id.insert(sub.box_id.clone(), sub);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok((parent_found, remote_by_id))
    }

    /// Reconciles ONLY a single relative file or folder subtree (`rel_path`) inside `root`
    /// against Box without listing or scanning untouched sibling folders (used when re-including
    /// an excluded file/subfolder or restoring a carved-out `OnlineOnly` subfolder locally).
    pub async fn reconcile_subtree_from_box(
        &self,
        root: &SyncRoot,
        rel_path: &str,
        scan_local: bool,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        if root.sync_mode == SyncMode::BackupUploadOnly {
            let norm = normalize_local_rel_path(rel_path);
            let pfxs = if norm.is_empty() {
                Vec::new()
            } else {
                vec![norm]
            };
            return self
                .reconcile_backup_upload_only_scoped_with_hooks(root, &pfxs, &[], false, None, None)
                .await;
        }
        let trimmed = normalize_local_rel_path(rel_path);
        if trimmed.is_empty() {
            return self.reconcile_and_sync_root(root, scan_local).await;
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);
        self.settle_unfinished_work(root, &root_dir, trust_inodes, None)
            .await?;

        let _ = self
            .untrack_ignored_async(root.id, &root_dir, Some(&trimmed), &[])
            .await?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let pfx_ignore = ignore_for_rel_prefix(&root_dir, &trimmed, &base_ignore);

        // 1. Load SQLite baseline strictly under `trimmed`.
        let mut baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut known_tracked_rels: HashSet<String> = HashSet::new();
        for item in self.store.list_tracked_items_by_prefix(root.id, &trimmed)? {
            known_tracked_rels.insert(item.rel_path.clone());
            baseline_by_id.insert(item.box_id.clone(), item);
        }

        let (parent_rel, base_name) = match trimmed.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", trimmed.as_str()),
        };
        if let Some(pid) = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        } {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        // 2. Optionally scan local disk strictly under `trimmed`.
        let (local_opt, case_collisions_skipped, unreadable_prefixes) = if scan_local {
            let root_dir_scan = root_dir.clone();
            let trimmed_scan = trimmed.clone();
            let base_ignore_scan = base_ignore.clone();
            let missing_disks_scan = self.store.missing_disks(root.id)?;
            let known_tracked_scan = known_tracked_rels.clone();
            let scan_out = tokio::task::spawn_blocking(move || {
                scan_local_subtree_checked_with_context(
                    &root_dir_scan,
                    &trimmed_scan,
                    ScanContext::new(&base_ignore_scan, &missing_disks_scan),
                    Some(&known_tracked_scan),
                    trust_inodes,
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            if !scan_out.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(&self.store, root.id, &scan_out.unreadable_prefixes);
            }
            let existing_rejected = self
                .store
                .list_rejected_uploads_by_prefix(root.id, &trimmed)?;
            let skipped = self.sync_scan_warnings(
                root.id,
                &existing_rejected,
                &scan_out.case_collisions,
                &scan_out.invalid_names,
            )?;
            let mut entries = scan_out.entries;
            entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            (Some(entries), skipped, scan_out.unreadable_prefixes)
        } else {
            (None, 0, Vec::new())
        };

        // 3-4. Resolve parent folder ID along `parent_rel` and fetch remote metadata for `trimmed`.
        let (parent_found, remote_by_id) = self
            .fetch_remote_subtree_ancestors_and_target(
                root,
                &trimmed,
                parent_rel,
                base_name,
                &pfx_ignore,
            )
            .await?;

        if !parent_found && local_opt.as_ref().is_some_and(|v| !v.is_empty()) {
            return self.reconcile_and_sync_root(root, scan_local).await;
        }

        let mut baseline: Vec<TrackedItem> = baseline_by_id.into_values().collect();
        baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        leave_out_unreadable(
            &self.store,
            root.id,
            &mut baseline,
            &mut remote_entries,
            &unreadable_prefixes,
        )?;

        if baseline.is_empty()
            && remote_entries.is_empty()
            && local_opt.as_ref().is_none_or(Vec::is_empty)
        {
            return Ok(SyncRunReport::empty_completed());
        }

        // 5. Reconcile & execute strictly for this subtree.
        let (outcome, _baseline, local_opt, _remote_entries) = self
            .reconcile_three_way_blocking_with_request(ThreeWayBlockingRequest {
                root_id: root.id,
                root_dir: &root_dir,
                trust_inodes,
                baseline,
                local_entries: local_opt,
                remote_entries,
                shared_sha1_cache: HashMap::new(),
                policy: self.policy.clone(),
                cancel: None,
            })
            .await?;

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => self.record_circuit_breaker_trip(CircuitBreakerTripInput {
                root,
                detected_file_deletes,
                already_deleted_before_trip: 0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            }),
            ReconcileOutcome::Planned { actions } => {
                let filtered_actions = if let Some(ref local_entries) = local_opt {
                    let scoped_rej = self
                        .store
                        .list_rejected_uploads_by_prefix(root.id, &trimmed)?;
                    self.filter_unchanged_rejected_actions(
                        root.id,
                        local_entries,
                        &scoped_rej,
                        actions,
                    )?
                } else {
                    actions
                };
                self.execute_plan(
                    root,
                    &root_dir,
                    trust_inodes,
                    case_collisions_skipped,
                    filtered_actions,
                )
                .await
            }
        }
    }
}

#[cfg(test)]
mod scoped_planner_opt_tests {
    use super::*;

    fn mk_tracked(box_id: &str, rel_path: &str, item_type: ItemType, size: i64) -> TrackedItem {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        TrackedItem {
            box_id: box_id.to_string(),
            sync_root_id: 1,
            parent_box_id: None,
            item_type,
            rel_path: rel_path.to_string(),
            name,
            size,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(100),
            local_dev: Some(1),
            local_ino: Some(10),
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: String::new(),
            remote_name: None,
        }
    }

    fn mk_local(rel_path: &str, item_type: ItemType, size: u64) -> LocalSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        LocalSnapshotEntry {
            rel_path: rel_path.to_string(),
            name,
            item_type,
            size,
            mtime_ns: 100,
            dev: Some(1),
            ino: Some(10),
            sha1: None,
            remote_name: None,
        }
    }

    #[test]
    fn test_prune_unchanged_scoped_subfolders_hashset_preserves_prefix_boundaries() {
        let mut baseline = vec![
            mk_tracked("d1", "dir", ItemType::Folder, 0),
            mk_tracked("f1", "dir/clean.txt", ItemType::File, 10),
            mk_tracked("d2", "dir2", ItemType::Folder, 0),
            mk_tracked("f2", "dir2/edited.txt", ItemType::File, 10),
            mk_tracked("d3", "parent", ItemType::Folder, 0),
            mk_tracked("d4", "parent/sub", ItemType::Folder, 0),
            mk_tracked("f3", "parent/sub/ok.txt", ItemType::File, 5),
            mk_tracked("d5", "parent/sub_dirty", ItemType::Folder, 0),
            mk_tracked("f4", "parent/sub_dirty/chg.txt", ItemType::File, 5),
        ];
        let mut local = vec![
            mk_local("dir", ItemType::Folder, 0),
            mk_local("dir/clean.txt", ItemType::File, 10),
            mk_local("dir2", ItemType::Folder, 0),
            mk_local("dir2/edited.txt", ItemType::File, 99),
            mk_local("parent", ItemType::Folder, 0),
            mk_local("parent/sub", ItemType::Folder, 0),
            mk_local("parent/sub/ok.txt", ItemType::File, 5),
            mk_local("parent/sub_dirty", ItemType::Folder, 0),
            mk_local("parent/sub_dirty/chg.txt", ItemType::File, 77),
        ];

        let ignore = IgnoreFilter::empty();
        let collisions = HashMap::new();
        let pruned =
            prune_unchanged_scoped_subfolders(&ignore, &collisions, &mut baseline, &mut local);

        assert!(pruned.clean_unchanged_folder_ids.contains("d1"));
        assert!(pruned.clean_unchanged_folder_ids.contains("d4"));
        assert!(!pruned.clean_unchanged_folder_ids.contains("d2"));
        assert!(!pruned.clean_unchanged_folder_ids.contains("d3"));
        assert!(!pruned.clean_unchanged_folder_ids.contains("d5"));

        let remaining_base: HashSet<&str> = baseline.iter().map(|b| b.rel_path.as_str()).collect();
        let remaining_local: HashSet<&str> = local.iter().map(|l| l.rel_path.as_str()).collect();
        for must_be_pruned in ["dir", "dir/clean.txt", "parent/sub", "parent/sub/ok.txt"] {
            assert!(!remaining_base.contains(must_be_pruned));
            assert!(!remaining_local.contains(must_be_pruned));
        }
        for must_stay in [
            "dir2",
            "dir2/edited.txt",
            "parent",
            "parent/sub_dirty",
            "parent/sub_dirty/chg.txt",
        ] {
            assert!(remaining_base.contains(must_stay));
            assert!(remaining_local.contains(must_stay));
        }
    }
}
