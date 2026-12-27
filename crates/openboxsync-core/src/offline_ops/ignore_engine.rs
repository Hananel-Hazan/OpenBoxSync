use super::circuit_breaker::clear_stale_circuit_breaker_report;
use crate::db::{
    DbError, ExclusionRule, ExclusionRuleType, NewPendingOperation, StateStore, SyncMode, SyncRoot,
    OP_PRIORITY_HEAVY_BACKGROUND, OP_PRIORITY_INCREMENTAL_SYNC,
};
use crate::ignore::{
    classify_boxignore_diff, normalize_rel_path, validate_user_ignore_pattern, BoxignoreDiffKind,
    GlobalIgnoreConfig, GlobalIgnoreRule, IgnoreFilter, IgnorePresetId, IgnoreProfileBundle,
    BOXIGNORE_FILENAME, PROTECTED_BUILTIN_PATTERNS,
};
use crate::ipc::{
    IgnorePathTestResultDto, IgnorePresetDto, IgnoreProfileBundleDto, IgnoreRuleMutation,
    IgnoreRulesSnapshotDto, IgnoreRulesUpdateResultDto, RootIgnoreRulesDto,
};
use crate::paths::write_file_atomic_preserve_dir;
use crate::reconciler::{clear_backup_scan_checkpoint, ReconcilePolicy};
use crate::startup::{effective_sync_root_path, read_root_marker_for_root};
use std::collections::HashSet;
use std::path::Path;

/// Builds a complete [`IgnoreRulesSnapshotDto`] from `StateStore` and root `.boxignore` files.
pub fn build_ignore_rules_snapshot(store: &StateStore) -> Result<IgnoreRulesSnapshotDto, DbError> {
    let global_cfg = store.load_global_ignore_config()?;
    let enabled_set: HashSet<IgnorePresetId> = global_cfg.enabled_presets.iter().copied().collect();
    let presets = IgnorePresetId::ALL
        .iter()
        .map(|&p| IgnorePresetDto {
            id: p,
            label: p.label().to_string(),
            description: p.description().to_string(),
            patterns: p.patterns().iter().map(|s| (*s).to_string()).collect(),
            enabled: enabled_set.contains(&p),
        })
        .collect();

    let roots = store.list_sync_roots()?;
    let mut per_root_rules = Vec::with_capacity(roots.len());
    for root in roots {
        let eff_dir = effective_sync_root_path(&root);
        let glob_rules: Vec<ExclusionRule> = store
            .list_exclusion_rules(root.id)?
            .into_iter()
            .filter(|r| r.rule_type == ExclusionRuleType::Glob)
            .collect();
        let bi_content = if root.sync_mode != SyncMode::OnlineOnly {
            std::fs::read_to_string(eff_dir.join(BOXIGNORE_FILENAME)).ok()
        } else {
            None
        };
        per_root_rules.push(RootIgnoreRulesDto {
            root_id: root.id,
            root_name: root.name.clone(),
            effective_path: eff_dir.display().to_string(),
            sync_mode: root.sync_mode,
            glob_rules,
            has_root_boxignore: bi_content.is_some(),
            root_boxignore_content: bi_content,
        });
    }

    let profile_bundles = IgnoreProfileBundle::ALL
        .iter()
        .map(|&b| {
            let bundle_presets = b.presets();
            IgnoreProfileBundleDto {
                id: b,
                label: b.label().to_string(),
                description: b.description().to_string(),
                presets: bundle_presets.to_vec(),
                all_enabled: bundle_presets.iter().all(|p| enabled_set.contains(p)),
            }
        })
        .collect();

    Ok(IgnoreRulesSnapshotDto {
        presets,
        profile_bundles,
        global_rules: global_cfg.custom_rules,
        per_root_rules,
        protected_builtin_patterns: PROTECTED_BUILTIN_PATTERNS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    })
}

/// Evaluates `sample_path` (and an optional unsaved `draft_pattern`) against active SQLite +
/// `.boxignore` rules and counts how many currently tracked items would become ignored.
pub fn evaluate_ignore_path_test(
    store: &StateStore,
    root_id: Option<i64>,
    sample_path: &str,
    is_dir: bool,
    draft_pattern: Option<&str>,
    draft_root_id: Option<i64>,
) -> Result<IgnorePathTestResultDto, String> {
    let global_cfg = store
        .load_global_ignore_config()
        .map_err(|e| e.to_string())?;
    let all_roots = store.list_sync_roots().map_err(|e| e.to_string())?;

    let target_root: Option<&SyncRoot> = match root_id {
        Some(rid) => Some(
            all_roots
                .iter()
                .find(|r| r.id == rid)
                .ok_or_else(|| format!("Sync root #{rid} not found"))?,
        ),
        None => None,
    };

    // Normalize sample_path: if the user pasted an absolute path inside `target_root` (or any root),
    // strip the root directory prefix automatically so testing is effortless!
    let mut inferred_root = target_root;
    let mut norm_sample = normalize_rel_path(sample_path.trim());
    let raw_trimmed = sample_path.trim();
    if Path::new(raw_trimmed).is_absolute() {
        let candidate_roots: Vec<&SyncRoot> = match target_root {
            Some(r) => vec![r],
            None => all_roots.iter().collect(),
        };
        if let Some((matched_r, rel)) = candidate_roots
            .into_iter()
            .filter_map(|r| {
                let eff = effective_sync_root_path(r);
                Path::new(raw_trimmed)
                    .strip_prefix(eff)
                    .ok()
                    .and_then(|s| s.to_str())
                    .map(|s| (r, normalize_rel_path(s)))
            })
            .max_by_key(|(r, _)| effective_sync_root_path(r).as_os_str().len())
        {
            inferred_root = Some(matched_r);
            norm_sample = rel;
        }
    }
    let effective_is_dir = is_dir || raw_trimmed.ends_with('/');

    let build_filter_for_root = |r: Option<&SyncRoot>,
                                 cfg: &GlobalIgnoreConfig,
                                 draft_root_glob: Option<(i64, &str)>|
     -> Result<IgnoreFilter, String> {
        match r {
            Some(root) => {
                let mut ex = store
                    .list_exclusion_rules(root.id)
                    .map_err(|e| e.to_string())?;
                if let Some((drid, dpat)) = draft_root_glob {
                    if drid == root.id {
                        ex.push(ExclusionRule {
                            id: 0,
                            sync_root_id: root.id,
                            rule_type: ExclusionRuleType::Glob,
                            pattern: dpat.to_string(),
                            created_at: String::new(),
                        });
                    }
                }
                if root.sync_mode == SyncMode::OnlineOnly {
                    Ok(IgnoreFilter::from_global_and_exclusion_rules(cfg, &ex))
                } else {
                    let root_dir = effective_sync_root_path(root);
                    let mut base = IgnoreFilter::load_from_root_with_global(root_dir, cfg, &ex);
                    // Honor any ancestor subdirectory `.boxignore` files along `norm_sample`.
                    let mut accum = String::new();
                    let parts: Vec<&str> =
                        norm_sample.split('/').filter(|s| !s.is_empty()).collect();
                    let dir_depth = if effective_is_dir {
                        parts.len()
                    } else {
                        parts.len().saturating_sub(1)
                    };
                    for seg in parts.into_iter().take(dir_depth) {
                        if !accum.is_empty() {
                            accum.push('/');
                        }
                        accum.push_str(seg);
                        if let Ok(txt) =
                            std::fs::read_to_string(root_dir.join(&accum).join(BOXIGNORE_FILENAME))
                        {
                            base.add_boxignore_file(&accum, &txt);
                        }
                    }
                    Ok(base)
                }
            }
            None => Ok(IgnoreFilter::from_global_and_exclusion_rules(cfg, &[])),
        }
    };

    let base_filter = build_filter_for_root(inferred_root, &global_cfg, None)?;
    let current = base_filter.evaluate_local_detailed(&norm_sample, effective_is_dir);

    let clean_draft = draft_pattern.map(str::trim).filter(|s| !s.is_empty());
    let (draft_evaluation, draft_tracked_preview, validated_draft) = if let Some(dp) = clean_draft {
        let validated = validate_user_ignore_pattern(dp).map_err(|e| e.to_string())?;
        let mut draft_global = global_cfg.clone();
        if draft_root_id.is_none() {
            draft_global.custom_rules.push(GlobalIgnoreRule {
                id: 0,
                pattern: validated.clone(),
                enabled: true,
                created_at: String::new(),
            });
        }
        let draft_root_glob = draft_root_id.map(|rid| (rid, validated.as_str()));

        let draft_sample_filter =
            build_filter_for_root(inferred_root, &draft_global, draft_root_glob)?;
        let draft_eval = if norm_sample.is_empty() {
            None
        } else {
            Some(draft_sample_filter.evaluate_local_detailed(&norm_sample, effective_is_dir))
        };

        // Preview how many currently tracked items would become NEWLY ignored by `validated`,
        // placing the draft rule in its true layer BEFORE `.boxignore`!
        let mut preview_roots: Vec<(i64, String, IgnoreFilter)> = Vec::new();
        for r in &all_roots {
            if !r.enabled || r.sync_mode == SyncMode::OnlineOnly {
                continue;
            }
            if let Some(scope_rid) = draft_root_id {
                if r.id != scope_rid {
                    continue;
                }
            }
            let mut ex = store
                .list_exclusion_rules(r.id)
                .map_err(|e| e.to_string())?;
            if let Some((drid, dpat)) = draft_root_glob {
                if drid == r.id {
                    ex.push(ExclusionRule {
                        id: 0,
                        sync_root_id: r.id,
                        rule_type: ExclusionRuleType::Glob,
                        pattern: dpat.to_string(),
                        created_at: String::new(),
                    });
                }
            }
            let r_dir = effective_sync_root_path(r);
            let f = IgnoreFilter::load_from_root_with_global(r_dir, &draft_global, &ex);
            preview_roots.push((r.id, r.name.clone(), f));
        }
        let preview = store
            .preview_matching_tracked_items(&preview_roots, 10)
            .map_err(|e| e.to_string())?;
        (draft_eval, Some(preview), Some(validated))
    } else {
        (None, None, None)
    };

    Ok(IgnorePathTestResultDto {
        sample_path: norm_sample,
        is_dir: effective_is_dir,
        root_id: inferred_root.map(|r| r.id),
        root_name: inferred_root.map(|r| r.name.clone()),
        current,
        draft_pattern: validated_draft,
        draft_evaluation,
        draft_tracked_preview,
    })
}

/// Applies an [`IgnoreRuleMutation`] directly against SQLite (`StateStore`) and root `.boxignore`
/// files when the background daemon is stopped or mid-restart, non-destructively untracking newly
/// ignored rows, clearing stale circuit-breaker pauses, and enqueueing durable pending operations
/// for any relaxed rules so the daemon picks them up immediately upon startup.
pub fn apply_offline_ignore_mutation(
    store: &StateStore,
    mutation: IgnoreRuleMutation,
) -> Result<IgnoreRulesUpdateResultDto, String> {
    let mut target_root_id: Option<i64> = None;
    let mut is_relaxing = false;
    let mut boxignore_saved_root: Option<(i64, String)> = None;
    let summary = match mutation {
        IgnoreRuleMutation::SetPreset { preset, enabled } => {
            store
                .set_ignore_preset_enabled(preset, enabled)
                .map_err(|e| e.to_string())?;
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
                    .map_err(|e| e.to_string())?;
            }
            format!(
                "Applied ignore profile bundle '{}' ({} presets)",
                bundle.label(),
                bundle.presets().len()
            )
        }
        IgnoreRuleMutation::AddGlobalRule { pattern } => {
            let clean = validate_user_ignore_pattern(&pattern).map_err(|e| e.to_string())?;
            store
                .add_global_ignore_rule(&clean)
                .map_err(|e| e.to_string())?;
            if clean.starts_with('!') {
                is_relaxing = true;
            }
            format!("Added global ignore rule '{clean}'")
        }
        IgnoreRuleMutation::RemoveGlobalRule { id_or_pattern } => {
            let existing = store
                .list_global_ignore_rules()
                .map_err(|e| e.to_string())?;
            let trimmed = id_or_pattern.trim();
            let matched = existing
                .into_iter()
                .find(|r| trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed)
                .ok_or_else(|| format!("Global ignore rule '{trimmed}' not found"))?;
            store
                .remove_global_ignore_rule(matched.id)
                .map_err(|e| e.to_string())?;
            if !matched.pattern.starts_with('!') {
                is_relaxing = true;
            }
            format!("Removed global ignore rule '{}'", matched.pattern)
        }
        IgnoreRuleMutation::ReplaceGlobalRules { patterns } => {
            let mut cleaned = Vec::new();
            for p in patterns {
                let t = p.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    cleaned.push(validate_user_ignore_pattern(t).map_err(|e| e.to_string())?);
                }
            }
            store
                .replace_global_ignore_rules(&cleaned)
                .map_err(|e| e.to_string())?;
            is_relaxing = true;
            format!("Updated {} global ignore rule(s)", cleaned.len())
        }
        IgnoreRuleMutation::AddRootRule { root_id, pattern } => {
            if store
                .get_sync_root(root_id)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                return Err(format!("Sync root #{root_id} not found"));
            }
            let clean = validate_user_ignore_pattern(&pattern).map_err(|e| e.to_string())?;
            store
                .add_exclusion_rule(root_id, ExclusionRuleType::Glob, &clean)
                .map_err(|e| e.to_string())?;
            if clean.starts_with('!') {
                is_relaxing = true;
            }
            target_root_id = Some(root_id);
            format!("Added ignore rule '{clean}' to root #{root_id}")
        }
        IgnoreRuleMutation::RemoveRootRule {
            root_id,
            id_or_pattern,
        } => {
            let trimmed = id_or_pattern.trim();
            let matched = store
                .list_exclusion_rules(root_id)
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                .find(|r| trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed)
                .ok_or_else(|| {
                    format!("Folder ignore rule '{trimmed}' not found on root #{root_id}")
                })?;
            store
                .remove_exclusion_rule(matched.id)
                .map_err(|e| e.to_string())?;
            if !matched.pattern.starts_with('!') {
                is_relaxing = true;
            }
            target_root_id = Some(root_id);
            format!(
                "Removed ignore rule '{}' from root #{root_id}",
                matched.pattern
            )
        }
        IgnoreRuleMutation::SaveRootBoxignore { root_id, content } => {
            let root = store
                .get_sync_root(root_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Sync root #{root_id} not found"))?;
            if matches!(
                root.sync_mode,
                SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
            ) {
                return Err(
                    "Online-Only and One-Way Backup folders use global or per-folder ignore rules instead of writing a local .boxignore file"
                        .to_string(),
                );
            }
            for raw_line in content.lines() {
                let trimmed = raw_line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    validate_user_ignore_pattern(trimmed).map_err(|e| e.to_string())?;
                }
            }
            let eff = effective_sync_root_path(&root);
            let bi_path = eff.join(BOXIGNORE_FILENAME);
            let old_txt = std::fs::read_to_string(&bi_path).ok();
            is_relaxing = matches!(
                classify_boxignore_diff("", old_txt.as_deref(), Some(content.as_str())),
                BoxignoreDiffKind::RelaxedOrReordered
            );
            write_file_atomic_preserve_dir(&bi_path, content.as_bytes(), 0o644)
                .map_err(|e| e.to_string())?;
            target_root_id = Some(root_id);
            boxignore_saved_root = Some((root.id, root.name.clone()));
            format!("Saved .boxignore in '{}'", root.name)
        }
    };

    let mut untracked_files = 0usize;
    let mut untracked_folders = 0usize;
    let mut untracked_bytes = 0u64;
    let mut queued_rescans = 0usize;
    for r in store.list_sync_roots().map_err(|e| e.to_string())? {
        if r.sync_mode == SyncMode::OnlineOnly || target_root_id.is_some_and(|tid| tid != r.id) {
            continue;
        }
        let eff = effective_sync_root_path(&r);
        if read_root_marker_for_root(&r, eff, store.state_root_dir().as_deref())
            .is_ok_and(|m| m.uuid == r.root_marker_uuid)
        {
            let rep = store
                .untrack_ignored_items_for_root(r.id, eff, &[])
                .map_err(|e| e.to_string())?;
            untracked_files += rep.untracked_files;
            untracked_folders += rep.untracked_folders;
            untracked_bytes = untracked_bytes.saturating_add(rep.untracked_bytes);
        }
        if r.enabled {
            if let Some((bi_rid, ref bi_name)) = boxignore_saved_root {
                if bi_rid == r.id {
                    let payload_json = serde_json::json!({
                        "op": "local_watch_sync",
                        "root_id": r.id,
                        "dirty_prefixes": [],
                        "shallow_dirs": [],
                        "boxignore_dirs": [""],
                        "shallow_root_scan": false,
                        "full_root_scan": false,
                    })
                    .to_string();
                    let label = format!("Sync local changes in '{bi_name}'");
                    let new_op = NewPendingOperation {
                        priority: OP_PRIORITY_INCREMENTAL_SYNC,
                        op_kind: "local_watch_sync".to_string(),
                        dedup_key: format!("local_watch:root={}", r.id),
                        sync_root_id: Some(r.id),
                        label: label.clone(),
                        payload_json,
                    };
                    let _ = store.enqueue_or_coalesce_pending_operation(&new_op, |_, incoming| {
                        (incoming.to_string(), label.clone())
                    });
                    queued_rescans += 1;
                }
            }
            if is_relaxing {
                if r.sync_mode == SyncMode::BackupUploadOnly {
                    clear_backup_scan_checkpoint(store, r.id);
                }
                let payload_json = serde_json::json!({
                    "op": "sync_now",
                    "root_id": r.id,
                })
                .to_string();
                let label = format!("Sync relaxed ignore rules in '{}'", r.name);
                let new_op = NewPendingOperation {
                    priority: OP_PRIORITY_HEAVY_BACKGROUND,
                    op_kind: "sync_now".to_string(),
                    dedup_key: format!("bg_sync_now:root={}", r.id),
                    sync_root_id: Some(r.id),
                    label: label.clone(),
                    payload_json,
                };
                let _ = store.enqueue_or_coalesce_pending_operation(&new_op, |_, incoming| {
                    (incoming.to_string(), label.clone())
                });
                queued_rescans += 1;
            }
        }
    }

    let mut message = summary;
    if let Some((_, reason)) = clear_stale_circuit_breaker_report(
        store,
        ReconcilePolicy::default().max_local_deletes_per_batch,
    ) {
        message.push_str(&format!(" (cleared outdated safety pause: {reason})"));
    }

    let snapshot = build_ignore_rules_snapshot(store).map_err(|e| e.to_string())?;
    Ok(IgnoreRulesUpdateResultDto {
        snapshot,
        untracked_files,
        untracked_folders,
        untracked_bytes,
        unwatched_dirs: 0,
        queued_rescans,
        message,
        status: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_profile_bundle_offline_and_snapshot_status() {
        let store = StateStore::open_in_memory().unwrap();
        let res = apply_offline_ignore_mutation(
            &store,
            IgnoreRuleMutation::ApplyProfileBundle {
                bundle: IgnoreProfileBundle::ResearchAndMl,
            },
        )
        .unwrap();
        let research = res
            .snapshot
            .profile_bundles
            .iter()
            .find(|b| b.id == IgnoreProfileBundle::ResearchAndMl)
            .expect("research bundle present");
        assert!(research.all_enabled);
        let git_preset = res
            .snapshot
            .presets
            .iter()
            .find(|p| p.id == IgnorePresetId::GitRepositories)
            .expect("git preset present");
        assert!(
            !git_preset.enabled,
            "applying profile bundle must never silently disable .git/ backups"
        );
    }
}
