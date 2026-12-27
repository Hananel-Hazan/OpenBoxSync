use super::ipc_err;
use crate::daemon::*;

/// Above this affected tracked-item threshold, untrack & relaxation crawls are scheduled
/// asynchronously via `DurableOpPayload::ApplyIgnoreRuleEffects` so UI ignore edits
/// always return immediately even on 200K+ item roots.
const INLINE_IGNORE_UNTRACK_ITEM_LIMIT: usize = 50_000;
/// A sync that the user started is not interrupted, and may take long.
const RUNNING_SYNC_WAIT: Duration = Duration::from_secs(5);

struct IgnoreMutationApplied {
    is_relaxing: bool,
    added_negation_pattern: Option<String>,
    concrete_prefix: Option<String>,
    boxignore_upload_root: Option<(i64, String)>,
    old_boxignore_by_root: HashMap<i64, HashMap<String, Option<String>>>,
    action_summary: String,
}

struct IgnoreMutationWork {
    snapshot: IgnoreRulesSnapshotDto,
    target_root_id: Option<i64>,
    untracked_files: usize,
    untracked_folders: usize,
    untracked_bytes: u64,
    unwatched_dirs: usize,
    rescans_to_enqueue: Vec<(i64, String, Vec<String>, bool)>,
    cloud_syncs_to_enqueue: Vec<(i64, String)>,
    boxignore_upload_root: Option<(i64, String)>,
    deferred_effects: Option<(Option<i64>, bool, Option<String>)>,
    action_summary: String,
}

struct RootEffectsContext<'a> {
    store: &'a StateStore,
    watcher: &'a StdMutex<ActiveFolderWatcher>,
    all_roots: &'a [SyncRoot],
    target_root_id: Option<i64>,
    defer_heavy_untrack: bool,
    old_filters: &'a HashMap<i64, IgnoreFilter>,
    applied: &'a IgnoreMutationApplied,
}

struct RootEffectsSummary {
    untracked_files: usize,
    untracked_folders: usize,
    untracked_bytes: u64,
    unwatched_dirs: usize,
    rescans_to_enqueue: Vec<(i64, String, Vec<String>, bool)>,
    cloud_syncs_to_enqueue: Vec<(i64, String)>,
}

fn apply_ignore_rule_mutation_to_store(
    store: &StateStore,
    watcher: &StdMutex<ActiveFolderWatcher>,
    all_roots: &[SyncRoot],
    mutation: IgnoreRuleMutation,
) -> Result<IgnoreMutationApplied, (&'static str, String)> {
    let mut is_relaxing = false;
    let mut added_negation_pattern: Option<String> = None;
    let mut concrete_prefix: Option<String> = None;
    let mut boxignore_upload_root: Option<(i64, String)> = None;
    let mut old_boxignore_by_root: HashMap<i64, HashMap<String, Option<String>>> = HashMap::new();

    let action_summary = match mutation {
        IgnoreRuleMutation::SetPreset { preset, enabled } => {
            store
                .set_ignore_preset_enabled(preset, enabled)
                .map_err(|e| ("db_error", e.to_string()))?;
            is_relaxing = !enabled;
            format!(
                "{} ignore preset '{}'",
                if enabled { "Enabled" } else { "Disabled" },
                preset.label()
            )
        }
        IgnoreRuleMutation::ApplyProfileBundle { bundle } => {
            for &preset in bundle.presets() {
                store
                    .set_ignore_preset_enabled(preset, true)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
            format!(
                "Applied ignore profile bundle '{}' ({} presets)",
                bundle.label(),
                bundle.presets().len()
            )
        }
        IgnoreRuleMutation::AddGlobalRule { pattern } => {
            let clean = validate_user_ignore_pattern(&pattern)
                .map_err(|e| ("invalid_pattern", e.to_string()))?;
            store
                .add_global_ignore_rule(&clean)
                .map_err(|e| ("db_error", e.to_string()))?;
            if clean.starts_with('!') {
                is_relaxing = true;
                added_negation_pattern = Some(clean.clone());
                concrete_prefix = extract_concrete_pattern_prefix(&clean);
            }
            format!("Added global ignore rule '{clean}'")
        }
        IgnoreRuleMutation::RemoveGlobalRule { id_or_pattern } => {
            let existing = store
                .list_global_ignore_rules()
                .map_err(|e| ("db_error", e.to_string()))?;
            let trimmed = id_or_pattern.trim();
            let matched = existing
                .iter()
                .find(|r| trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed)
                .cloned()
                .ok_or_else(|| {
                    (
                        "not_found",
                        format!("Global ignore rule '{trimmed}' not found"),
                    )
                })?;
            store
                .remove_global_ignore_rule(matched.id)
                .map_err(|e| ("db_error", e.to_string()))?;
            if !matched.pattern.starts_with('!') {
                is_relaxing = true;
                concrete_prefix = extract_concrete_pattern_prefix(&matched.pattern);
            }
            format!("Removed global ignore rule '{}'", matched.pattern)
        }
        IgnoreRuleMutation::ReplaceGlobalRules { patterns } => {
            let mut cleaned = Vec::with_capacity(patterns.len());
            for pat in &patterns {
                let trimmed = pat.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let v = validate_user_ignore_pattern(trimmed)
                    .map_err(|e| ("invalid_pattern", e.to_string()))?;
                cleaned.push(v);
            }
            store
                .replace_global_ignore_rules(&cleaned)
                .map_err(|e| ("db_error", e.to_string()))?;
            is_relaxing = true;
            format!("Updated {} global ignore rule(s)", cleaned.len())
        }
        IgnoreRuleMutation::AddRootRule { root_id, pattern } => {
            let clean = validate_user_ignore_pattern(&pattern)
                .map_err(|e| ("invalid_pattern", e.to_string()))?;
            store
                .add_exclusion_rule(root_id, ExclusionRuleType::Glob, &clean)
                .map_err(|e| ("db_error", e.to_string()))?;
            if clean.starts_with('!') {
                is_relaxing = true;
                added_negation_pattern = Some(clean.clone());
                concrete_prefix = extract_concrete_pattern_prefix(&clean);
            }
            let r_name = all_roots
                .iter()
                .find(|r| r.id == root_id)
                .map(|r| r.name.as_str())
                .unwrap_or("folder");
            format!("Added ignore rule '{clean}' to '{r_name}'")
        }
        IgnoreRuleMutation::RemoveRootRule {
            root_id,
            id_or_pattern,
        } => {
            let existing = store
                .list_exclusion_rules(root_id)
                .map_err(|e| ("db_error", e.to_string()))?;
            let trimmed = id_or_pattern.trim();
            let matched = existing
                .into_iter()
                .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                .find(|r| trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed)
                .ok_or_else(|| {
                    (
                        "not_found",
                        format!("Folder ignore rule '{trimmed}' not found on root #{root_id}"),
                    )
                })?;
            store
                .remove_exclusion_rule(matched.id)
                .map_err(|e| ("db_error", e.to_string()))?;
            if !matched.pattern.starts_with('!') {
                is_relaxing = true;
                concrete_prefix = extract_concrete_pattern_prefix(&matched.pattern);
            }
            let r_name = all_roots
                .iter()
                .find(|r| r.id == root_id)
                .map(|r| r.name.as_str())
                .unwrap_or("folder");
            format!("Removed ignore rule '{}' from '{r_name}'", matched.pattern)
        }
        IgnoreRuleMutation::SaveRootBoxignore { root_id, content } => {
            let root = all_roots
                .iter()
                .find(|r| r.id == root_id)
                .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
            if matches!(
                root.sync_mode,
                SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
            ) {
                return Err((
                    "unsupported_mode",
                    "Online-Only and One-Way Backup folders use global or per-folder ignore rules instead of writing a local .boxignore file".to_string(),
                ));
            }
            for raw_line in content.lines() {
                let trimmed = raw_line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                validate_user_ignore_pattern(trimmed)
                    .map_err(|e| ("invalid_pattern", e.to_string()))?;
            }
            let root_dir = effective_sync_root_path(root);
            let bi_path = root_dir.join(BOXIGNORE_FILENAME);
            let old_txt = std::fs::read_to_string(&bi_path).ok();
            let diff = classify_boxignore_diff("", old_txt.as_deref(), Some(content.as_str()));
            is_relaxing = matches!(diff, BoxignoreDiffKind::RelaxedOrReordered);
            let mut ov = HashMap::new();
            ov.insert(String::new(), old_txt);
            old_boxignore_by_root.insert(root.id, ov);

            {
                let guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                guard.suppress_root(root_id, Duration::from_millis(800));
            }
            write_file_atomic_preserve_dir(&bi_path, content.as_bytes(), 0o644)
                .map_err(|e| ("io_error", e.to_string()))?;
            boxignore_upload_root = Some((root.id, root.name.clone()));
            format!("Saved .boxignore in '{}'", root.name)
        }
    };

    Ok(IgnoreMutationApplied {
        is_relaxing,
        added_negation_pattern,
        concrete_prefix,
        boxignore_upload_root,
        old_boxignore_by_root,
        action_summary,
    })
}

fn apply_ignore_mutation_effects_to_roots(
    ctx: &RootEffectsContext<'_>,
) -> Result<RootEffectsSummary, (&'static str, String)> {
    let new_global = ctx
        .store
        .load_global_ignore_config()
        .map_err(|e| ("db_error", e.to_string()))?;
    let mut total_untracked_files = 0usize;
    let mut total_untracked_folders = 0usize;
    let mut total_untracked_bytes = 0u64;
    let mut total_unwatched_dirs = 0usize;
    let mut rescans: Vec<(i64, String, Vec<String>, bool)> = Vec::new();
    let mut cloud_syncs: Vec<(i64, String)> = Vec::new();

    for r in ctx.all_roots {
        if r.sync_mode == SyncMode::OnlineOnly || ctx.target_root_id.is_some_and(|tid| tid != r.id)
        {
            continue;
        }
        let root_dir = effective_sync_root_path(r);
        let marker_ok =
            read_root_marker_for_root(r, root_dir, ctx.store.state_root_dir().as_deref())
                .is_ok_and(|m| m.uuid == r.root_marker_uuid);
        if !marker_ok {
            // Skip unmounted external drives so `sub/.boxignore` `!negation` overrides
            // on the unmounted filesystem are never mis-evaluated.
            continue;
        }
        if !ctx.defer_heavy_untrack {
            let rep = ctx
                .store
                .untrack_ignored_items_for_root(r.id, root_dir, &[])
                .map_err(|e| ("db_error", e.to_string()))?;
            total_untracked_files += rep.untracked_files;
            total_untracked_folders += rep.untracked_folders;
            total_untracked_bytes = total_untracked_bytes.saturating_add(rep.untracked_bytes);
        }

        if !r.enabled {
            continue;
        }

        let exclusions = ctx
            .store
            .list_exclusion_rules(r.id)
            .map_err(|e| ("db_error", e.to_string()))?;

        if r.sync_mode.uses_inotify() {
            let mut guard = ctx.watcher.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((bi_rid, _)) = &ctx.applied.boxignore_upload_root {
                if *bi_rid == r.id {
                    let bi_out = guard.apply_boxignore_changes(
                        r.id,
                        ctx.all_roots,
                        &new_global,
                        &exclusions,
                        &[String::new()],
                    );
                    guard.commit_boxignore_cache_updates(r.id, &bi_out.pending_cache_updates);
                    total_unwatched_dirs += bi_out.unwatched_dirs;
                } else {
                    total_unwatched_dirs += guard.update_root_exclusions_and_unwatch_with_global(
                        r.id,
                        ctx.all_roots,
                        &new_global,
                        &exclusions,
                    );
                }
            } else {
                total_unwatched_dirs += guard.update_root_exclusions_and_unwatch_with_global(
                    r.id,
                    ctx.all_roots,
                    &new_global,
                    &exclusions,
                );
            }
        }

        if ctx.applied.is_relaxing && !ctx.defer_heavy_untrack {
            let new_filter =
                IgnoreFilter::load_from_root_with_global(root_dir, &new_global, &exclusions);
            let mut affected_prefixes: Vec<String> = Vec::new();
            let mut shallow_root = false;
            if let Some(ref cpfx) = ctx.applied.concrete_prefix {
                affected_prefixes.push(cpfx.clone());
            }
            if let Some(old_filter) = ctx.old_filters.get(&r.id) {
                let nested_online: Vec<String> = nested_online_only_children(ctx.all_roots, r)
                    .into_iter()
                    .filter_map(|c| relative_subpath_str(root_dir, effective_sync_root_path(&c)))
                    .collect();
                let empty_ov = HashMap::new();
                let bi_ov = ctx
                    .applied
                    .old_boxignore_by_root
                    .get(&r.id)
                    .unwrap_or(&empty_ov);
                if let Ok((pfxs, sr)) = find_newly_unignored_local_prefixes_with_old_boxignores(
                    root_dir,
                    "",
                    old_filter,
                    &new_filter,
                    bi_ov,
                    &nested_online,
                ) {
                    affected_prefixes.extend(pfxs);
                    shallow_root |= sr;
                }
            }
            affected_prefixes.sort();
            affected_prefixes.dedup();

            if r.sync_mode == SyncMode::BackupUploadOnly {
                if shallow_root {
                    clear_backup_scan_checkpoint(ctx.store, r.id);
                } else {
                    invalidate_backup_checkpoint_for_prefixes(ctx.store, r.id, &affected_prefixes);
                }
            }

            if r.sync_mode.uses_inotify() {
                let mut guard = ctx.watcher.lock().unwrap_or_else(|e| e.into_inner());
                if affected_prefixes.is_empty() {
                    let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                        r.id,
                        ctx.all_roots,
                        &new_global,
                        &exclusions,
                        "",
                    );
                } else {
                    for pfx in &affected_prefixes {
                        let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                            r.id,
                            ctx.all_roots,
                            &new_global,
                            &exclusions,
                            pfx,
                        );
                    }
                }
            }

            if !affected_prefixes.is_empty() || shallow_root {
                rescans.push((r.id, r.name.clone(), affected_prefixes, shallow_root));
            } else {
                // Only queue a cloud sync when `old_filter` could actually have ignored
                // matching remote items (skipping preventive `!keep.ext` additions made
                // before any broader ignore rule exists).
                let could_unignore_remote = match (
                    ctx.applied.added_negation_pattern.as_deref(),
                    ctx.old_filters.get(&r.id),
                ) {
                    (Some(neg_pat), Some(old_f)) => {
                        let rest = neg_pat.trim_start_matches('!');
                        let is_dir = rest.ends_with('/');
                        let body = rest.trim_matches('/');
                        if body.is_empty() || body.contains(['*', '?', '[']) {
                            true
                        } else {
                            old_f.should_ignore_local(body, is_dir)
                                || old_f
                                    .should_ignore_local(&format!("__probe_dir__/{body}"), is_dir)
                        }
                    }
                    _ => true,
                };
                if could_unignore_remote {
                    cloud_syncs.push((r.id, r.name.clone()));
                }
            }
        }
    }

    Ok(RootEffectsSummary {
        untracked_files: total_untracked_files,
        untracked_folders: total_untracked_folders,
        untracked_bytes: total_untracked_bytes,
        unwatched_dirs: total_unwatched_dirs,
        rescans_to_enqueue: rescans,
        cloud_syncs_to_enqueue: cloud_syncs,
    })
}

/// Evidence of whether `DaemonController::sync_lock` is held during [`DaemonController::update_ignore_rules`].
/// When `NotHeld` (e.g. a long sync prevented acquiring `sync_lock` within `RUNNING_SYNC_WAIT`),
/// all `tracked_items` untracking and relaxing rescans are forced into the deferred
/// `ApplyIgnoreRuleEffects` op so they execute strictly under `sync_lock`.
pub(in crate::daemon) enum IgnoreSyncLock<'a> {
    Held(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>),
    AlreadyHeldByCaller,
    NotHeld,
}

impl IgnoreSyncLock<'_> {
    fn is_held(&self) -> bool {
        !matches!(self, Self::NotHeld)
    }
}

impl DaemonController {
    pub(super) async fn ipc_get_ignore_rules(&self) -> IpcResponse {
        match self.get_ignore_rules().await {
            Ok(snap) => IpcResponse::Ok(IpcPayload::IgnoreRules(snap)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_update_ignore_rules(
        &self,
        mutation: IgnoreRuleMutation,
    ) -> IpcResponse {
        // A running comparison knows only the rules it started with. It would take the files that
        // now leave the database for new ones and ask Box about them. It starts again afterwards.
        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let sync_lock = match tokio::time::timeout(RUNNING_SYNC_WAIT, self.sync_lock.lock()).await {
            Ok(guard) => IgnoreSyncLock::Held(guard),
            Err(_) => {
                tracing::info!(
                    "active sync did not yield within {:?}; deferring ignore-rule tracked cleanup under sync_lock",
                    RUNNING_SYNC_WAIT
                );
                IgnoreSyncLock::NotHeld
            }
        };
        match self.update_ignore_rules(mutation, sync_lock).await {
            Ok(dto) => IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(Box::new(dto))),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_test_ignore_path(
        &self,
        root_id: Option<i64>,
        sample_path: &str,
        is_dir: bool,
        draft_pattern: Option<&str>,
        draft_root_id: Option<i64>,
    ) -> IpcResponse {
        match self
            .test_ignore_path(root_id, sample_path, is_dir, draft_pattern, draft_root_id)
            .await
        {
            Ok(res) => IpcResponse::Ok(IpcPayload::IgnorePathTested(Box::new(res))),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_analyze_noisy_folders(
        &self,
        root_id: Option<i64>,
        limit: usize,
    ) -> IpcResponse {
        match self.analyze_noisy_folders(root_id, limit).await {
            Ok(dto) => IpcResponse::Ok(IpcPayload::NoisyFolders(dto)),
            Err(err) => ipc_err(err),
        }
    }

    pub(in crate::daemon) fn load_root_ignore_filter(&self, root: &SyncRoot) -> IgnoreFilter {
        if root.sync_mode == SyncMode::OnlineOnly {
            self.store
                .load_online_root_ignore_filter(root.id, None)
                .unwrap_or_default()
        } else {
            let root_dir = effective_sync_root_path(root);
            self.store
                .load_root_ignore_filter(root.id, root_dir)
                .unwrap_or_default()
        }
    }

    pub(in crate::daemon) async fn get_ignore_rules(
        &self,
    ) -> Result<IgnoreRulesSnapshotDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || build_ignore_rules_snapshot(&store))
            .await
            .map_err(|e| ("internal_error", e.to_string()))?
            .map_err(|e| ("db_error", e.to_string()))
    }

    pub(in crate::daemon) async fn test_ignore_path(
        &self,
        root_id: Option<i64>,
        sample_path: &str,
        is_dir: bool,
        draft_pattern: Option<&str>,
        draft_root_id: Option<i64>,
    ) -> Result<IgnorePathTestResultDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        let sample = sample_path.to_string();
        let draft = draft_pattern.map(str::to_string);
        tokio::task::spawn_blocking(move || {
            evaluate_ignore_path_test(
                &store,
                root_id,
                &sample,
                is_dir,
                draft.as_deref(),
                draft_root_id,
            )
        })
        .await
        .map_err(|e| ("internal_error", e.to_string()))?
        .map_err(|msg| ("invalid_pattern", msg))
    }

    pub(in crate::daemon) async fn analyze_noisy_folders(
        &self,
        root_id: Option<i64>,
        limit: usize,
    ) -> Result<NoisyFolderAdvisorDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        let capped = limit.clamp(1, 100);
        let candidates =
            tokio::task::spawn_blocking(move || store.analyze_noisy_folders(root_id, capped))
                .await
                .map_err(|e| ("internal_error", e.to_string()))?
                .map_err(|e| ("db_error", e.to_string()))?;
        Ok(NoisyFolderAdvisorDto {
            target_root_id: root_id,
            candidates,
        })
    }

    /// `sync_lock` guarantees whether other syncs are excluded while tracked items change.
    pub(in crate::daemon) async fn update_ignore_rules(
        &self,
        mutation: IgnoreRuleMutation,
        sync_lock: IgnoreSyncLock<'_>,
    ) -> Result<IgnoreRulesUpdateResultDto, (&'static str, String)> {
        let _ignore_guard = self.ignore_mutation_lock.lock().await;
        let sync_lock_held = sync_lock.is_held();
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);

        let work = tokio::task::spawn_blocking(
            move || -> Result<IgnoreMutationWork, (&'static str, String)> {
                let all_roots = store
                    .list_sync_roots()
                    .map_err(|e| ("db_error", e.to_string()))?;

                let target_root_id: Option<i64> = match &mutation {
                    IgnoreRuleMutation::AddRootRule { root_id, .. }
                    | IgnoreRuleMutation::RemoveRootRule { root_id, .. }
                    | IgnoreRuleMutation::SaveRootBoxignore { root_id, .. } => Some(*root_id),
                    _ => None,
                };
                if let Some(rid) = target_root_id {
                    if !all_roots.iter().any(|r| r.id == rid) {
                        return Err(("not_found", format!("Sync root #{rid} not found")));
                    }
                }

                let total_affected_tracked: usize = all_roots
                    .iter()
                    .filter(|r| {
                        r.sync_mode != SyncMode::OnlineOnly
                            && target_root_id.is_none_or(|tid| tid == r.id)
                    })
                    .map(|r| store.count_tracked_items_for_root(r.id).unwrap_or(0).max(0) as usize)
                    .sum();
                let defer_heavy_untrack =
                    !sync_lock_held || total_affected_tracked > INLINE_IGNORE_UNTRACK_ITEM_LIMIT;

                // Snapshot pre-mutation filters for affected mounted disk roots so relaxing rules can
                // pinpoint newly un-ignored local paths without crawling unrelated subtrees.
                let mut old_filters: HashMap<i64, IgnoreFilter> = HashMap::new();
                if !defer_heavy_untrack {
                    for r in &all_roots {
                        if r.enabled
                            && r.sync_mode != SyncMode::OnlineOnly
                            && target_root_id.is_none_or(|tid| tid == r.id)
                        {
                            let r_dir = effective_sync_root_path(r);
                            if read_root_marker_for_root(
                                r,
                                r_dir,
                                store.state_root_dir().as_deref(),
                            )
                            .is_ok_and(|m| m.uuid == r.root_marker_uuid)
                            {
                                if let Ok(f) = store.load_root_ignore_filter(r.id, r_dir) {
                                    old_filters.insert(r.id, f);
                                }
                            }
                        }
                    }
                }

                let applied =
                    apply_ignore_rule_mutation_to_store(&store, &watcher, &all_roots, mutation)?;
                let effects = apply_ignore_mutation_effects_to_roots(&RootEffectsContext {
                    store: &store,
                    watcher: &watcher,
                    all_roots: &all_roots,
                    target_root_id,
                    defer_heavy_untrack,
                    old_filters: &old_filters,
                    applied: &applied,
                })?;

                let snap =
                    build_ignore_rules_snapshot(&store).map_err(|e| ("db_error", e.to_string()))?;
                let deferred_effects = if defer_heavy_untrack {
                    Some((target_root_id, applied.is_relaxing, applied.concrete_prefix))
                } else {
                    None
                };
                Ok(IgnoreMutationWork {
                    snapshot: snap,
                    target_root_id,
                    untracked_files: effects.untracked_files,
                    untracked_folders: effects.untracked_folders,
                    untracked_bytes: effects.untracked_bytes,
                    unwatched_dirs: effects.unwatched_dirs,
                    rescans_to_enqueue: effects.rescans_to_enqueue,
                    cloud_syncs_to_enqueue: effects.cloud_syncs_to_enqueue,
                    boxignore_upload_root: applied.boxignore_upload_root,
                    deferred_effects,
                    action_summary: applied.action_summary,
                })
            },
        )
        .await
        .map_err(|e| ("internal_error", e.to_string()))??;

        // The syncs queued below need it.
        drop(sync_lock);

        self.mount_manager
            .invalidate_for_ignore_change(work.target_root_id)
            .await;

        let cb_cleared_reason = if work.deferred_effects.is_none() {
            self.reconcile_circuit_breaker_state().await
        } else {
            None
        };

        let mut queued_rescans = 0usize;
        if let Some((def_root, def_relax, def_pfx)) = work.deferred_effects {
            if self
                .ops
                .enqueue_apply_ignore_rule_effects(def_root, def_relax, def_pfx)
                .is_ok()
            {
                queued_rescans += 1;
            }
        }
        // Queued even while syncing is paused: nothing would ask for these passes again.
        if let Some((bi_rid, bi_rname)) = work.boxignore_upload_root {
            if self
                .ops
                .enqueue_local_watch_sync_with_boxignore(
                    bi_rid,
                    Vec::new(),
                    Vec::new(),
                    vec![String::new()],
                    false,
                    false,
                    Some(&bi_rname),
                )
                .is_ok()
            {
                queued_rescans += 1;
            }
        }
        for (rid, rname, prefixes, shallow_root) in work.rescans_to_enqueue {
            if self
                .ops
                .enqueue_local_watch_sync_with_shallow(
                    rid,
                    prefixes,
                    Vec::new(),
                    shallow_root,
                    false,
                    Some(&rname),
                )
                .is_ok()
            {
                queued_rescans += 1;
            }
        }
        for (rid, rname) in work.cloud_syncs_to_enqueue {
            if self.ops.enqueue_background_sync_now(rid, &rname).is_ok() {
                queued_rescans += 1;
            }
        }

        let mut message = work.action_summary;
        if work.untracked_files + work.untracked_folders > 0 {
            message.push_str(&format!(
                " — untracked {} file(s) and {} folder(s) locally (no files deleted)",
                work.untracked_files, work.untracked_folders
            ));
        }
        if let Some(reason) = cb_cleared_reason {
            message.push_str(&format!(" (cleared outdated safety pause: {reason})"));
        }

        let store_log = Arc::clone(&self.store);
        let log_msg = message.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = store_log.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "ignore_rules_updated".to_string(),
                sync_root_id: None,
                box_id: None,
                rel_path: None,
                message: log_msg,
                details_json: None,
            });
        })
        .await;

        let status = self.build_status().await;
        Ok(IgnoreRulesUpdateResultDto {
            snapshot: work.snapshot,
            untracked_files: work.untracked_files,
            untracked_folders: work.untracked_folders,
            untracked_bytes: work.untracked_bytes,
            unwatched_dirs: work.unwatched_dirs,
            queued_rescans,
            message,
            status: Some(status),
        })
    }

    pub(in crate::daemon) async fn apply_deferred_ignore_rule_effects(
        &self,
        target_root_id: Option<i64>,
        is_relaxing: bool,
        concrete_prefix: Option<String>,
    ) -> Result<(), String> {
        struct DeferredIgnoreEffects {
            untracked_files: usize,
            untracked_folders: usize,
            rescans_to_enqueue: Vec<(i64, String, Vec<String>, bool)>,
        }
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let DeferredIgnoreEffects {
            untracked_files,
            untracked_folders,
            rescans_to_enqueue,
        } = tokio::task::spawn_blocking(move || -> Result<DeferredIgnoreEffects, String> {
            let all_roots = store.list_sync_roots().map_err(|e| e.to_string())?;
            let new_global = store
                .load_global_ignore_config()
                .map_err(|e| e.to_string())?;
            let mut total_files = 0usize;
            let mut total_folders = 0usize;
            let mut rescans = Vec::new();
            for r in &all_roots {
                if r.sync_mode == SyncMode::OnlineOnly
                    || target_root_id.is_some_and(|tid| tid != r.id)
                {
                    continue;
                }
                let root_dir = effective_sync_root_path(r);
                let marker_ok =
                    read_root_marker_for_root(r, root_dir, store.state_root_dir().as_deref())
                        .is_ok_and(|m| m.uuid == r.root_marker_uuid);
                if !marker_ok {
                    continue;
                }
                let rep = store
                    .untrack_ignored_items_for_root(r.id, root_dir, &[])
                    .map_err(|e| e.to_string())?;
                total_files += rep.untracked_files;
                total_folders += rep.untracked_folders;

                if is_relaxing && r.enabled {
                    let exclusions = store
                        .list_exclusion_rules(r.id)
                        .map_err(|e| e.to_string())?;
                    let prefixes: Vec<String> = concrete_prefix.iter().cloned().collect();
                    if r.sync_mode == SyncMode::BackupUploadOnly {
                        if prefixes.is_empty() {
                            clear_backup_scan_checkpoint(&store, r.id);
                        } else {
                            invalidate_backup_checkpoint_for_prefixes(&store, r.id, &prefixes);
                        }
                    }
                    if r.sync_mode.uses_inotify() {
                        let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                        if prefixes.is_empty() {
                            let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                                r.id,
                                &all_roots,
                                &new_global,
                                &exclusions,
                                "",
                            );
                        } else {
                            for pfx in &prefixes {
                                let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                                    r.id,
                                    &all_roots,
                                    &new_global,
                                    &exclusions,
                                    pfx,
                                );
                            }
                        }
                    }
                    rescans.push((r.id, r.name.clone(), prefixes, false));
                }
            }
            Ok(DeferredIgnoreEffects {
                untracked_files: total_files,
                untracked_folders: total_folders,
                rescans_to_enqueue: rescans,
            })
        })
        .await
        .map_err(|e| e.to_string())??;

        let _ = self.reconcile_circuit_breaker_state().await;
        for (rid, rname, prefixes, shallow_root) in rescans_to_enqueue {
            if prefixes.is_empty() {
                let _ = self.ops.enqueue_background_sync_now(rid, &rname);
            } else {
                let _ = self.ops.enqueue_local_watch_sync_with_shallow(
                    rid,
                    prefixes,
                    Vec::new(),
                    shallow_root,
                    false,
                    Some(&rname),
                );
            }
        }
        if untracked_files + untracked_folders > 0 {
            let store_log = Arc::clone(&self.store);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store_log.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "ignore_rules_updated".to_string(),
                    sync_root_id: target_root_id,
                    box_id: None,
                    rel_path: None,
                    message: format!(
                        "Background ignore cleanup untracked {untracked_files} file(s) and {untracked_folders} folder(s) locally (no files deleted)"
                    ),
                    details_json: None,
                });
            })
            .await;
        }
        Ok(())
    }
}
