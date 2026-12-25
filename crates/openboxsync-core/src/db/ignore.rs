use super::schema::reclaim_space_conn;
use super::tracked::rel_path_prefix_bounds;
use super::TableHint;
use super::{format_utc, DbError, ExclusionRuleType, ItemType, StateStore, SyncMode, SyncRoot};
use crate::ignore::{
    classify_custom_cache_folder_name, classify_known_noisy_folder_name, GlobalIgnoreConfig,
    GlobalIgnoreRule, IgnoreFilter, IgnorePresetId, BOXIGNORE_FILENAME,
};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionRule {
    pub id: i64,
    pub sync_root_id: i64,
    pub rule_type: ExclusionRuleType,
    pub pattern: String,
    pub created_at: String,
}

/// Summary returned when tightening ignore rules untracks existing SQLite items without deleting
/// any local or Box files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrackIgnoredReport {
    pub sync_root_id: i64,
    pub untracked_files: usize,
    pub untracked_folders: usize,
    pub untracked_bytes: u64,
    pub reclaimed_pages: i64,
    pub sample_paths: Vec<String>,
}

/// Live preview count of currently tracked SQLite items that match a candidate ignore rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedIgnorePreview {
    pub matched_files: usize,
    pub matched_folders: usize,
    pub matched_bytes: u64,
    pub sample_paths: Vec<String>,
}

/// Classification of why the Heavy / Noisy Folder Advisor surfaced a tracked subfolder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoisyFolderKind {
    BuildOrCacheClutter,
    HighFileCount,
    LargeDiskFootprint,
    LargeAndHighFileCount,
}

/// Thresholds controlling general (non-cache-named) folder recommendations in the advisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoisyFolderThresholds {
    pub min_high_file_count: usize,
    pub min_heavy_bytes: u64,
}

impl Default for NoisyFolderThresholds {
    fn default() -> Self {
        Self {
            min_high_file_count: 150,
            min_heavy_bytes: 50 * 1024 * 1024,
        }
    }
}

/// Advisor recommendation for a heavy, high-file-count, or build/cache subfolder found in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoisyFolderCandidate {
    pub sync_root_id: i64,
    pub root_name: String,
    pub rel_path: String,
    pub full_local_path: String,
    pub kind: NoisyFolderKind,
    pub reason: String,
    pub file_count: usize,
    pub folder_count: usize,
    pub total_bytes: u64,
    /// Optional reusable global folder pattern (e.g. `__pycache__/` or `node_modules/`).
    pub suggested_global_pattern: Option<String>,
    /// Anchored per-root folder pattern (e.g. `/Research/RawData/`).
    pub suggested_root_pattern: String,
    /// True when this subfolder can be switched in-place to a `0 B` Online-Only mount.
    pub can_make_online_only: bool,
}

impl StateStore {
    // --- exclusion_rules ---

    pub fn add_exclusion_rule(
        &self,
        sync_root_id: i64,
        rule_type: ExclusionRuleType,
        pattern: &str,
    ) -> Result<ExclusionRule, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(sync_root_id, rule_type, pattern) DO NOTHING;",
            params![sync_root_id, rule_type.as_str(), pattern, now],
        )?;
        conn.query_row(
            "SELECT id, sync_root_id, rule_type, pattern, created_at
             FROM exclusion_rules
             WHERE sync_root_id = ?1 AND rule_type = ?2 AND pattern = ?3;",
            params![sync_root_id, rule_type.as_str(), pattern],
            |row| {
                let rt: String = row.get(2)?;
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    rt,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .map_err(DbError::from)
        .and_then(|(id, root_id, rt, pattern, created_at)| {
            Ok(ExclusionRule {
                id,
                sync_root_id: root_id,
                rule_type: ExclusionRuleType::parse(&rt)?,
                pattern,
                created_at,
            })
        })
    }

    pub fn list_exclusion_rules(&self, sync_root_id: i64) -> Result<Vec<ExclusionRule>, DbError> {
        let conn = self.lock_read_conn();
        list_exclusion_rules_conn(&conn, sync_root_id)
    }

    pub fn remove_exclusion_rule(&self, id: i64) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM exclusion_rules WHERE id = ?1;", [id])?;
        Ok(changed > 0)
    }

    pub fn remove_exclusion_rule_by_key(
        &self,
        sync_root_id: i64,
        rule_type: ExclusionRuleType,
        pattern: &str,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM exclusion_rules
             WHERE sync_root_id = ?1 AND rule_type = ?2 AND pattern = ?3;",
            params![sync_root_id, rule_type.as_str(), pattern],
        )?;
        Ok(changed > 0)
    }

    // --- global_ignore_rules & global_ignore_presets ---

    pub fn add_global_ignore_rule(&self, pattern: &str) -> Result<GlobalIgnoreRule, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO global_ignore_rules (pattern, enabled, created_at)
             VALUES (?1, 1, ?2)
             ON CONFLICT(pattern) DO UPDATE SET enabled = 1;",
            params![pattern, now],
        )?;
        conn.query_row(
            "SELECT id, pattern, enabled, created_at
             FROM global_ignore_rules
             WHERE pattern = ?1;",
            [pattern],
            |row| {
                Ok(GlobalIgnoreRule {
                    id: row.get(0)?,
                    pattern: row.get(1)?,
                    enabled: row.get::<_, i64>(2)? != 0,
                    created_at: row.get(3)?,
                })
            },
        )
        .map_err(DbError::from)
    }

    pub fn list_global_ignore_rules(&self) -> Result<Vec<GlobalIgnoreRule>, DbError> {
        let conn = self.lock_read_conn();
        list_global_ignore_rules_conn(&conn)
    }

    pub fn set_global_ignore_rule_enabled(&self, id: i64, enabled: bool) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "UPDATE global_ignore_rules SET enabled = ?1 WHERE id = ?2;",
            params![if enabled { 1i64 } else { 0i64 }, id],
        )?;
        Ok(changed > 0)
    }

    pub fn remove_global_ignore_rule(&self, id: i64) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM global_ignore_rules WHERE id = ?1;", [id])?;
        Ok(changed > 0)
    }

    pub fn remove_global_ignore_rule_by_pattern(&self, pattern: &str) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM global_ignore_rules WHERE pattern = ?1;",
            [pattern],
        )?;
        Ok(changed > 0)
    }

    pub fn replace_global_ignore_rules(
        &self,
        patterns: &[String],
    ) -> Result<Vec<GlobalIgnoreRule>, DbError> {
        let mut conn = self.lock_conn();
        let now = format_utc(Utc::now());
        {
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM global_ignore_rules;", [])?;
            for pat in patterns {
                tx.execute(
                    "INSERT INTO global_ignore_rules (pattern, enabled, created_at)
                     VALUES (?1, 1, ?2)
                     ON CONFLICT(pattern) DO NOTHING;",
                    params![pat, now],
                )?;
            }
            tx.commit()?;
        }
        list_global_ignore_rules_conn(&conn)
    }

    pub fn list_enabled_ignore_presets(&self) -> Result<Vec<IgnorePresetId>, DbError> {
        let conn = self.lock_read_conn();
        list_enabled_ignore_presets_conn(&conn)
    }

    pub fn set_ignore_preset_enabled(
        &self,
        preset: IgnorePresetId,
        enabled: bool,
    ) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO global_ignore_presets (preset_id, enabled, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(preset_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at;",
            params![preset.as_str(), if enabled { 1i64 } else { 0i64 }, now],
        )?;
        Ok(())
    }

    pub fn load_global_ignore_config(&self) -> Result<GlobalIgnoreConfig, DbError> {
        let conn = self.lock_read_conn();
        load_global_ignore_config_conn(&conn)
    }

    /// Loads `GlobalIgnoreConfig` + per-root `exclusion_rules` under a single SQLite read lock, then
    /// reads `root_dir/.boxignore` (if present) outside the lock.
    pub fn load_root_ignore_filter(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
    ) -> Result<IgnoreFilter, DbError> {
        let (global, exclusions) = {
            let conn = self.lock_read_conn();
            let g = load_global_ignore_config_conn(&conn)?;
            let ex = list_exclusion_rules_conn(&conn, sync_root_id)?;
            (g, ex)
        };
        Ok(IgnoreFilter::load_from_root_with_global(
            root_dir,
            &global,
            &exclusions,
        ))
    }

    /// Loads `GlobalIgnoreConfig` + per-root `exclusion_rules` under a single SQLite read lock for an
    /// `OnlineOnly` FUSE root, optionally appending cached root `.boxignore` contents.
    pub fn load_online_root_ignore_filter(
        &self,
        sync_root_id: i64,
        initial_boxignore: Option<&str>,
    ) -> Result<IgnoreFilter, DbError> {
        let (global, exclusions) = {
            let conn = self.lock_read_conn();
            let g = load_global_ignore_config_conn(&conn)?;
            let ex = list_exclusion_rules_conn(&conn, sync_root_id)?;
            (g, ex)
        };
        let mut filter = IgnoreFilter::from_global_and_exclusion_rules(&global, &exclusions);
        if let Some(content) = initial_boxignore {
            filter.add_boxignore_file("", content);
        }
        Ok(filter)
    }

    /// Evaluates the current effective [`IgnoreFilter`] (presets + global rules + per-root rules +
    /// root & tracked subdirectory `.boxignore` files) against SQLite `tracked_items` for
    /// `sync_root_id`, non-destructively deleting newly ignored tracking rows + stale
    /// `rejected_uploads`/`transfer_sessions` and running `PRAGMA incremental_vacuum` (`0` local
    /// or remote file deletions, `0` Box API calls).
    pub fn untrack_ignored_items_for_root(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        extra_boxignore_dirs: &[String],
    ) -> Result<UntrackIgnoredReport, DbError> {
        self.untrack_ignored_items_for_root_prefix(
            sync_root_id,
            root_dir,
            None,
            extra_boxignore_dirs,
        )
    }

    /// Evaluates current ignore rules strictly against tracked rows matching `rel_path_prefix`
    /// (`None` = whole root, `Some(prefix)` = `prefix` and its descendants using indexed seeks on
    /// `(sync_root_id, rel_path)`), avoiding full-table loads and 100K-folder `.boxignore` probes
    /// on already-checkpointed subtrees.
    pub fn untrack_ignored_items_for_root_prefix(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        rel_path_prefix: Option<&str>,
        extra_boxignore_dirs: &[String],
    ) -> Result<UntrackIgnoredReport, DbError> {
        let prefix_bounds = rel_path_prefix.and_then(rel_path_prefix_bounds);
        let (global, exclusions, rows) = {
            let conn = self.lock_read_conn();
            let g = load_global_ignore_config_conn(&conn)?;
            let ex = list_exclusion_rules_conn(&conn, sync_root_id)?;
            let mut items = Vec::new();
            if let Some((trimmed, lower, upper)) = prefix_bounds {
                {
                    let mut exact_stmt = conn.prepare_cached(
                        "SELECT box_id, item_type, rel_path, size
                         FROM tracked_items
                         WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?;
                    let mut q = exact_stmt.query(params![sync_root_id, trimmed])?;
                    while let Some(r) = q.next()? {
                        let it_str: String = r.get(1)?;
                        items.push((
                            r.get::<_, String>(0)?,
                            ItemType::parse(&it_str)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ));
                    }
                }
                {
                    let mut range_stmt = conn.prepare_cached(
                        "SELECT box_id, item_type, rel_path, size
                         FROM tracked_items
                         WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut q = range_stmt.query(params![sync_root_id, lower, upper])?;
                    while let Some(r) = q.next()? {
                        let it_str: String = r.get(1)?;
                        items.push((
                            r.get::<_, String>(0)?,
                            ItemType::parse(&it_str)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ));
                    }
                }
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT box_id, item_type, rel_path, size
                     FROM tracked_items
                     WHERE sync_root_id = ?1
                     ORDER BY rel_path ASC;",
                )?;
                let mut q = stmt.query([sync_root_id])?;
                while let Some(r) = q.next()? {
                    let it_str: String = r.get(1)?;
                    items.push((
                        r.get::<_, String>(0)?,
                        ItemType::parse(&it_str)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ));
                }
            }
            (g, ex, items)
        };

        let mut base_ignore =
            IgnoreFilter::load_from_root_with_global(root_dir, &global, &exclusions);
        // When scoped to a nested prefix, layer ancestor `.boxignore` files along that prefix.
        let mut prefix_accum = String::new();
        if let Some(pfx) = rel_path_prefix {
            let trimmed = pfx.trim_matches('/');
            for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
                if !prefix_accum.is_empty() {
                    if let Ok(content) =
                        fs::read_to_string(root_dir.join(&prefix_accum).join(BOXIGNORE_FILENAME))
                    {
                        base_ignore.add_boxignore_file(&prefix_accum, &content);
                    }
                    prefix_accum.push('/');
                }
                prefix_accum.push_str(seg);
            }
        }

        if rows.is_empty() {
            // Still sweep stale `rejected_uploads` warnings (e.g. case collisions inside newly
            // ignored folders that were never tracked in `tracked_items`). Include `.boxignore`
            // directly at the target prefix AND any caller-provided `extra_boxignore_dirs`.
            if !prefix_accum.is_empty() {
                if let Ok(content) =
                    fs::read_to_string(root_dir.join(&prefix_accum).join(BOXIGNORE_FILENAME))
                {
                    base_ignore.add_boxignore_file(&prefix_accum, &content);
                }
            }
            let mut sub_bi_dirs: Vec<String> = extra_boxignore_dirs
                .iter()
                .map(|extra| extra.trim_matches('/').to_string())
                .filter(|norm| !norm.is_empty() && norm != &prefix_accum)
                .collect();
            sub_bi_dirs.sort_by(|a, b| {
                a.bytes()
                    .filter(|&c| c == b'/')
                    .count()
                    .cmp(&b.bytes().filter(|&c| c == b'/').count())
                    .then_with(|| a.cmp(b))
            });
            sub_bi_dirs.dedup();
            let sub_ignores_by_dir = load_sub_ignores_by_dir(root_dir, &base_ignore, &sub_bi_dirs);
            let _ = self.delete_ignored_rejected_uploads_for_prefix(
                sync_root_id,
                root_dir,
                rel_path_prefix,
                &base_ignore,
                &sub_ignores_by_dir,
            );
            return Ok(UntrackIgnoredReport {
                sync_root_id,
                ..Default::default()
            });
        }

        // Discover any subdirectory `.boxignore` files from tracked rows (including tracked folders
        // whose `.boxignore` may not yet be uploaded) + `extra_boxignore_dirs` so nested `!negation`
        // overrides are respected with zero 30K-folder disk crawl.
        let suffix = format!("/{BOXIGNORE_FILENAME}");
        let mut sub_bi_dirs: Vec<String> = Vec::new();
        for (_, item_type, rel_path, _) in &rows {
            match *item_type {
                ItemType::File => {
                    if let Some(dir_rel) = rel_path.strip_suffix(&suffix) {
                        if !dir_rel.is_empty() {
                            sub_bi_dirs.push(dir_rel.to_string());
                        }
                    }
                }
                ItemType::Folder if !rel_path.is_empty() => {
                    sub_bi_dirs.push(rel_path.clone());
                }
                _ => {}
            }
        }
        for extra in extra_boxignore_dirs {
            let norm = extra.trim_matches('/');
            if !norm.is_empty() {
                sub_bi_dirs.push(norm.to_string());
            }
        }
        sub_bi_dirs.sort_by(|a, b| {
            a.bytes()
                .filter(|&c| c == b'/')
                .count()
                .cmp(&b.bytes().filter(|&c| c == b'/').count())
                .then_with(|| a.cmp(b))
        });
        sub_bi_dirs.dedup();

        // Index loaded subdirectory filters by directory rel_path so both inheritance and per-row
        // evaluation run in O(depth) hash lookups instead of O(N * K) linear scans.
        let sub_ignores_by_dir = load_sub_ignores_by_dir(root_dir, &base_ignore, &sub_bi_dirs);

        let lookup_active_filter = |rel_path: &str| -> &IgnoreFilter {
            lookup_ancestor_ignore(&sub_ignores_by_dir, rel_path, &base_ignore)
        };

        // Pre-seed detected custom-named Python (`pyvenv.cfg`), Conda (`conda-meta`), and
        // relocated Docker Engine (`engine-id` / `overlay2`) prefixes from tracked rows so
        // descendant file rows are untracked with O(depth) hash lookups and zero per-file disk
        // syscalls (even if a synthetic row lacks its parent folder row in `tracked_items`).
        let mut detected_env_dirs: HashSet<String> = HashSet::new();
        if base_ignore.skips_detected_python_conda_envs() {
            let mut candidate_env_dirs: HashSet<String> = HashSet::new();
            for (_, item_type, rel_path, _) in &rows {
                if *item_type == ItemType::File {
                    if let Some(env_dir) = rel_path.strip_suffix("/pyvenv.cfg") {
                        if !env_dir.is_empty() {
                            candidate_env_dirs.insert(env_dir.to_string());
                        }
                    } else if let Some(env_dir) = rel_path.strip_suffix("/conda-meta/history") {
                        if !env_dir.is_empty() {
                            candidate_env_dirs.insert(env_dir.to_string());
                        }
                    } else if let Some(docker_dir) = rel_path.strip_suffix("/engine-id") {
                        if !docker_dir.is_empty() {
                            candidate_env_dirs.insert(docker_dir.to_string());
                        }
                    }
                } else if *item_type == ItemType::Folder {
                    if let Some(env_dir) = rel_path.strip_suffix("/conda-meta") {
                        if !env_dir.is_empty() {
                            candidate_env_dirs.insert(env_dir.to_string());
                        }
                    } else if let Some(docker_dir) = rel_path.strip_suffix("/overlay2") {
                        if !docker_dir.is_empty() {
                            candidate_env_dirs.insert(docker_dir.to_string());
                        }
                    }
                }
            }
            for cand in candidate_env_dirs {
                let filt = lookup_active_filter(&cand);
                if filt.should_ignore_local_dir_on_disk(&cand, &root_dir.join(&cand)) {
                    detected_env_dirs.insert(cand);
                }
            }
        }

        let has_detected_env_ancestor = |rel_path: &str, env_dirs: &HashSet<String>| -> bool {
            if env_dirs.is_empty() {
                return false;
            }
            if env_dirs.contains(rel_path) {
                return true;
            }
            for (idx, byte) in rel_path.bytes().enumerate() {
                if byte == b'/' && env_dirs.contains(&rel_path[..idx]) {
                    return true;
                }
            }
            false
        };

        let mut to_untrack: Vec<(String, String, ItemType, u64)> = Vec::new();
        for (box_id, item_type, rel_path, size) in rows {
            let active_filter = lookup_active_filter(&rel_path);
            let is_dir = item_type == ItemType::Folder;
            let mut ignored = active_filter.is_box_id_excluded(&box_id)
                || active_filter.should_ignore_local(&rel_path, is_dir)
                || has_detected_env_ancestor(&rel_path, &detected_env_dirs);
            if !ignored
                && is_dir
                && active_filter.skips_detected_python_conda_envs()
                && active_filter
                    .should_ignore_local_dir_on_disk(&rel_path, &root_dir.join(&rel_path))
            {
                detected_env_dirs.insert(rel_path.clone());
                ignored = true;
            }
            if ignored {
                to_untrack.push((box_id, rel_path, item_type, size.max(0) as u64));
            }
        }

        let stale_rejected_rels = self.collect_ignored_rejected_uploads_for_prefix(
            sync_root_id,
            root_dir,
            rel_path_prefix,
            &base_ignore,
            &sub_ignores_by_dir,
        )?;

        let mut stale_split_rels: Vec<String> = Vec::new();
        if self.may_have(TableHint::SplitBackups) {
            let pfx_trimmed = rel_path_prefix
                .map(|p| p.trim_matches('/'))
                .filter(|p| !p.is_empty());
            for split_rec in self.list_split_backups_for_root(sync_root_id)? {
                if let Some(pfx) = pfx_trimmed {
                    let under = split_rec.rel_path == pfx
                        || split_rec
                            .rel_path
                            .strip_prefix(pfx)
                            .is_some_and(|rest| rest.starts_with('/'));
                    if !under {
                        continue;
                    }
                }
                let active_filter = lookup_active_filter(&split_rec.rel_path);
                if active_filter.is_box_id_excluded(&split_rec.split_folder_box_id)
                    || active_filter.should_ignore_local(&split_rec.rel_path, false)
                    || has_detected_env_ancestor(&split_rec.rel_path, &detected_env_dirs)
                {
                    stale_split_rels.push(split_rec.rel_path);
                }
            }
        }

        if to_untrack.is_empty() && stale_rejected_rels.is_empty() && stale_split_rels.is_empty() {
            return Ok(UntrackIgnoredReport {
                sync_root_id,
                ..Default::default()
            });
        }

        let mut untracked_files = 0usize;
        let mut untracked_folders = 0usize;
        let mut untracked_bytes = 0u64;
        let mut sample_paths = Vec::with_capacity(to_untrack.len().min(15));
        let mut conn = self.lock_conn();
        let check_splits = self.may_have(TableHint::SplitBackups);
        let check_rejected = self.may_have(TableHint::RejectedUploads);
        let check_sessions = self.may_have(TableHint::TransferSessions);
        let mut split_removed = 0usize;
        let mut rejected_removed = 0usize;
        let mut sessions_removed = 0usize;
        {
            let tx = conn.transaction()?;
            {
                let mut del_item_stmt = tx.prepare_cached(
                    "DELETE FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
                )?;
                let mut del_rej_stmt = if check_rejected {
                    Some(tx.prepare_cached(
                        "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?)
                } else {
                    None
                };
                let mut del_sess_stmt = if check_sessions {
                    Some(tx.prepare_cached(
                        "DELETE FROM transfer_sessions WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?)
                } else {
                    None
                };
                let mut del_split_sess_stmt = if check_sessions && check_splits {
                    Some(tx.prepare_cached(
                        "DELETE FROM transfer_sessions
                         WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                    )?)
                } else {
                    None
                };
                let mut del_split_by_folder_stmt = if check_splits {
                    Some(tx.prepare_cached(
                        "DELETE FROM split_backups WHERE split_folder_box_id = ?1;",
                    )?)
                } else {
                    None
                };
                let mut del_split_by_rel_stmt = if check_splits {
                    Some(tx.prepare_cached(
                        "DELETE FROM split_backups WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?)
                } else {
                    None
                };

                for (box_id, rel_path, item_type, bytes) in &to_untrack {
                    let removed = del_item_stmt.execute(params![box_id, sync_root_id])?;
                    if let Some(ref mut rs) = del_rej_stmt {
                        rejected_removed += rs.execute(params![sync_root_id, rel_path])?;
                    }
                    if let Some(ref mut ss) = del_sess_stmt {
                        sessions_removed += ss.execute(params![sync_root_id, rel_path])?;
                    }
                    if check_splits {
                        if let Some(ref mut sss) = del_split_sess_stmt {
                            let split_lo = format!("{rel_path}#split:");
                            let split_hi = format!("{rel_path}#split;");
                            sessions_removed +=
                                sss.execute(params![sync_root_id, split_lo, split_hi])?;
                        }
                        if let Some(ref mut ss) = del_split_by_folder_stmt {
                            split_removed += ss.execute([box_id])?;
                        }
                    }
                    if removed > 0 {
                        match item_type {
                            ItemType::File => {
                                untracked_files += 1;
                                untracked_bytes = untracked_bytes.saturating_add(*bytes);
                            }
                            ItemType::Folder => {
                                untracked_folders += 1;
                            }
                        }
                        if sample_paths.len() < 15 {
                            sample_paths.push(rel_path.clone());
                        }
                    }
                }
                if let Some(ref mut rs) = del_rej_stmt {
                    for rej_rel in &stale_rejected_rels {
                        rejected_removed += rs.execute(params![sync_root_id, rej_rel])?;
                    }
                }
                for split_rel in &stale_split_rels {
                    if let Some(ref mut sss) = del_split_sess_stmt {
                        let split_lo = format!("{split_rel}#split:");
                        let split_hi = format!("{split_rel}#split;");
                        sessions_removed +=
                            sss.execute(params![sync_root_id, split_lo, split_hi])?;
                    }
                    if let Some(ref mut ss) = del_split_by_rel_stmt {
                        split_removed += ss.execute(params![sync_root_id, split_rel])?;
                    }
                }
            }
            tx.commit()?;
        }
        if split_removed > 0 {
            self.refresh_split_backups_hint_under_writer_lock(&conn);
        }
        if rejected_removed > 0 {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        if sessions_removed > 0 {
            self.refresh_transfer_sessions_hint_under_writer_lock(&conn);
        }
        if (untracked_files + untracked_folders) > 0 {
            if self.may_have(TableHint::MappedNames) {
                self.refresh_mapped_names_hint_under_writer_lock(&conn);
            }
            if self.may_have(TableHint::WrappedBackups) {
                self.refresh_wrapped_backups_hint_under_writer_lock(&conn);
            }
        }

        let reclaimed_pages = if untracked_files + untracked_folders > 0 {
            reclaim_space_conn(&conn)?
        } else {
            0
        };

        Ok(UntrackIgnoredReport {
            sync_root_id,
            untracked_files,
            untracked_folders,
            untracked_bytes,
            reclaimed_pages,
            sample_paths,
        })
    }

    /// Counts how many currently tracked items across `filters_by_root` would become newly ignored
    /// under a candidate filter set (used by the Live Pattern Tester before saving).
    pub fn preview_matching_tracked_items(
        &self,
        filters_by_root: &[(i64, String, IgnoreFilter)],
        sample_limit: usize,
    ) -> Result<TrackedIgnorePreview, DbError> {
        let roots_map: HashMap<i64, SyncRoot> = self
            .list_sync_roots()?
            .into_iter()
            .map(|r| (r.id, r))
            .collect();
        let global_cur = self.load_global_ignore_config()?;
        let mut cur_exclusions: HashMap<i64, Vec<ExclusionRule>> = HashMap::new();
        for (rid, _, _) in filters_by_root {
            if let Ok(ex) = self.list_exclusion_rules(*rid) {
                cur_exclusions.insert(*rid, ex);
            }
        }

        let mut preview = TrackedIgnorePreview::default();
        let multi_root = filters_by_root.len() > 1;
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT item_type, rel_path, size
             FROM tracked_items
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC;",
        )?;

        let suffix = format!("/{BOXIGNORE_FILENAME}");
        for (root_id, root_name, draft_base_filter) in filters_by_root {
            let root_dir_opt = roots_map
                .get(root_id)
                .map(|r| PathBuf::from(r.local_override_path.as_deref().unwrap_or(&r.local_path)));
            let cur_base_opt = root_dir_opt.as_ref().map(|rd| {
                let ex = cur_exclusions
                    .get(root_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                IgnoreFilter::load_from_root_with_global(rd, &global_cur, ex)
            });

            let mut root_rows = Vec::new();
            let mut rows = stmt.query([*root_id])?;
            while let Some(r) = rows.next()? {
                let it_str: String = r.get(0)?;
                let item_type = ItemType::parse(&it_str)?;
                let rel_path: String = r.get(1)?;
                let size: i64 = r.get(2)?;
                root_rows.push((item_type, rel_path, size));
            }

            let mut draft_sub_ignores: HashMap<String, IgnoreFilter> = HashMap::new();
            let mut cur_sub_ignores: HashMap<String, IgnoreFilter> = HashMap::new();
            if let Some(ref rd) = root_dir_opt {
                let mut sub_bi_dirs: Vec<String> = Vec::new();
                for (it, rel, _) in &root_rows {
                    match *it {
                        ItemType::File => {
                            if let Some(dir_rel) = rel.strip_suffix(&suffix) {
                                if !dir_rel.is_empty() {
                                    sub_bi_dirs.push(dir_rel.to_string());
                                }
                            }
                        }
                        ItemType::Folder if !rel.is_empty() => {
                            sub_bi_dirs.push(rel.clone());
                        }
                        _ => {}
                    }
                }
                sub_bi_dirs.sort_by(|a, b| {
                    a.bytes()
                        .filter(|&c| c == b'/')
                        .count()
                        .cmp(&b.bytes().filter(|&c| c == b'/').count())
                        .then_with(|| a.cmp(b))
                });
                sub_bi_dirs.dedup();

                for dir_rel in sub_bi_dirs {
                    if let Ok(content) =
                        fs::read_to_string(rd.join(&dir_rel).join(BOXIGNORE_FILENAME))
                    {
                        let mut d_inh =
                            lookup_ancestor_ignore(&draft_sub_ignores, &dir_rel, draft_base_filter)
                                .clone();
                        d_inh.add_boxignore_file(&dir_rel, &content);
                        draft_sub_ignores.insert(dir_rel.clone(), d_inh);

                        if let Some(ref cb) = cur_base_opt {
                            let mut c_inh =
                                lookup_ancestor_ignore(&cur_sub_ignores, &dir_rel, cb).clone();
                            c_inh.add_boxignore_file(&dir_rel, &content);
                            cur_sub_ignores.insert(dir_rel, c_inh);
                        }
                    }
                }
            }

            let mut draft_env_dirs: HashSet<String> = HashSet::new();
            let mut cur_env_dirs: HashSet<String> = HashSet::new();
            let has_anc = |rel: &str, dirs: &HashSet<String>| -> bool {
                !dirs.is_empty()
                    && (dirs.contains(rel)
                        || rel
                            .bytes()
                            .enumerate()
                            .any(|(idx, b)| b == b'/' && dirs.contains(&rel[..idx])))
            };

            for (item_type, rel_path, size) in root_rows {
                let is_dir = item_type == ItemType::Folder;
                let draft_eff =
                    lookup_ancestor_ignore(&draft_sub_ignores, &rel_path, draft_base_filter);
                let mut draft_ignored = draft_eff.should_ignore_local(&rel_path, is_dir)
                    || has_anc(&rel_path, &draft_env_dirs);
                if !draft_ignored && is_dir && draft_eff.skips_detected_python_conda_envs() {
                    if let Some(ref rd) = root_dir_opt {
                        if draft_eff.should_ignore_local_dir_on_disk(&rel_path, &rd.join(&rel_path))
                        {
                            draft_env_dirs.insert(rel_path.clone());
                            draft_ignored = true;
                        }
                    }
                }
                if !draft_ignored {
                    continue;
                }
                if let Some(ref cb) = cur_base_opt {
                    let cur_eff = lookup_ancestor_ignore(&cur_sub_ignores, &rel_path, cb);
                    let mut cur_ignored = cur_eff.should_ignore_local(&rel_path, is_dir)
                        || has_anc(&rel_path, &cur_env_dirs);
                    if !cur_ignored && is_dir && cur_eff.skips_detected_python_conda_envs() {
                        if let Some(ref rd) = root_dir_opt {
                            if cur_eff
                                .should_ignore_local_dir_on_disk(&rel_path, &rd.join(&rel_path))
                            {
                                cur_env_dirs.insert(rel_path.clone());
                                cur_ignored = true;
                            }
                        }
                    }
                    if cur_ignored {
                        continue;
                    }
                }

                match item_type {
                    ItemType::File => {
                        preview.matched_files += 1;
                        preview.matched_bytes =
                            preview.matched_bytes.saturating_add(size.max(0) as u64);
                    }
                    ItemType::Folder => {
                        preview.matched_folders += 1;
                    }
                }
                if preview.sample_paths.len() < sample_limit {
                    if multi_root {
                        preview
                            .sample_paths
                            .push(format!("{root_name}: {rel_path}"));
                    } else {
                        preview.sample_paths.push(rel_path);
                    }
                }
            }
        }
        Ok(preview)
    }

    /// Scans local SQLite `tracked_items` using `idx_tracked_items_root` (`< 50 ms` for 180K items,
    /// `0` disk `stat`s, `0` Box API calls) to identify heavy, high-file-count, or build/cache
    /// subfolders that are good candidates for an ignore rule or `Online-Only (0 B)` conversion.
    pub fn analyze_noisy_folders(
        &self,
        target_root_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<NoisyFolderCandidate>, DbError> {
        self.analyze_noisy_folders_with_thresholds(
            target_root_id,
            limit,
            NoisyFolderThresholds::default(),
        )
    }

    pub fn analyze_noisy_folders_with_thresholds(
        &self,
        target_root_id: Option<i64>,
        limit: usize,
        thresholds: NoisyFolderThresholds,
    ) -> Result<Vec<NoisyFolderCandidate>, DbError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        #[derive(Default)]
        struct FolderAgg {
            files: usize,
            folders: usize,
            bytes: u64,
            known_noisy: Option<(&'static str, &'static str)>,
        }

        let all_roots = self.list_sync_roots()?;
        let roots: Vec<SyncRoot> = all_roots
            .iter()
            .filter(|r| {
                r.enabled
                    && r.sync_mode != SyncMode::OnlineOnly
                    && target_root_id.is_none_or(|tid| r.id == tid)
            })
            .cloned()
            .collect();

        if roots.is_empty() {
            return Ok(Vec::new());
        }

        let all_eff_paths: Vec<(i64, PathBuf)> = all_roots
            .iter()
            .map(|r| {
                let p = PathBuf::from(r.local_override_path.as_deref().unwrap_or(&r.local_path));
                (r.id, p)
            })
            .collect();

        let mut candidates: Vec<(u64, NoisyFolderCandidate)> = Vec::new();

        for root in &roots {
            let eff_root = root
                .local_override_path
                .as_deref()
                .unwrap_or(&root.local_path);
            let mut buckets: HashMap<String, FolderAgg> = HashMap::new();
            let mut custom_cache_buckets: HashMap<String, (usize, u64)> = HashMap::new();
            let mut tracked_folders: Vec<String> = Vec::new();
            let mut deep_file_groups: Vec<(String, usize, u64)> = Vec::new();

            // Hold SQLite read lock strictly for the two indexed queries, then release before
            // sorting, prefix drill-down, and candidate scoring.
            {
                let conn = self.lock_read_conn();
                let mut folder_stmt = conn.prepare_cached(
                    "SELECT rel_path
                     FROM tracked_items
                     WHERE sync_root_id = ?1 AND item_type = 'folder';",
                )?;
                let mut file_groups_stmt = conn.prepare_cached(
                    "SELECT
                         CASE
                             WHEN length(rel_path) > length(name)
                                  AND substr(rel_path, length(rel_path) - length(name), 1) = '/'
                             THEN substr(rel_path, 1, length(rel_path) - length(name) - 1)
                             ELSE rtrim(rtrim(rel_path, replace(rel_path, '/', '')), '/')
                         END AS parent_rel,
                         COUNT(*),
                         SUM(CASE WHEN size > 0 THEN size ELSE 0 END)
                     FROM tracked_items
                     WHERE sync_root_id = ?1 AND item_type = 'file' AND instr(rel_path, '/') > 0
                     GROUP BY parent_rel;",
                )?;

                // Pass 1: Tracked folders (uses covering partial index `idx_tracked_items_root_folders`).
                let mut folder_rows = folder_stmt.query([root.id])?;
                while let Some(r) = folder_rows.next()? {
                    let rel_path: String = r.get(0)?;
                    tracked_folders.push(rel_path.clone());

                    let mut topmost_noisy: Option<(String, (&'static str, &'static str))> = None;
                    let mut cur_end = 0usize;
                    for (seg_idx, seg) in rel_path.split('/').enumerate() {
                        if seg_idx > 0 {
                            cur_end += 1;
                        }
                        cur_end += seg.len();
                        if let Some(info) = classify_known_noisy_folder_name(seg) {
                            topmost_noisy = Some((rel_path[..cur_end].to_string(), info));
                            break;
                        }
                    }

                    if let Some((noisy_rel, info)) = topmost_noisy {
                        let entry = buckets.entry(noisy_rel.clone()).or_default();
                        entry.known_noisy = Some(info);
                        if rel_path != noisy_rel {
                            entry.folders += 1;
                        }
                        continue;
                    }

                    let mut slash_positions = [0usize; 2];
                    let mut slash_count = 0usize;
                    for (idx, b) in rel_path.bytes().enumerate() {
                        if b == b'/' {
                            if slash_count < 2 {
                                slash_positions[slash_count] = idx;
                            }
                            slash_count += 1;
                        }
                    }
                    if slash_count == 0 {
                        buckets.entry(rel_path).or_default();
                        continue;
                    }
                    let depth1 = &rel_path[..slash_positions[0]];
                    buckets.entry(depth1.to_string()).or_default().folders += 1;
                    if slash_count >= 2 {
                        let depth2 = &rel_path[..slash_positions[1]];
                        buckets.entry(depth2.to_string()).or_default().folders += 1;
                    } else {
                        buckets.entry(rel_path).or_default();
                    }
                }

                // Pass 2: Tracked files pre-grouped by parent directory inside SQLite C (`~100x` fewer rows).
                let mut file_rows = file_groups_stmt.query([root.id])?;
                while let Some(r) = file_rows.next()? {
                    let parent_rel: String = r.get(0)?;
                    if parent_rel.is_empty() {
                        continue;
                    }
                    let file_count = r.get::<_, i64>(1)?.max(0) as usize;
                    let byte_sum = r.get::<_, i64>(2)?.max(0) as u64;

                    let mut topmost_noisy: Option<(String, (&'static str, &'static str))> = None;
                    let mut topmost_custom_cache: Option<String> = None;
                    let mut cur_end = 0usize;
                    for (seg_idx, seg) in parent_rel.split('/').enumerate() {
                        if seg_idx > 0 {
                            cur_end += 1;
                        }
                        cur_end += seg.len();
                        if let Some(info) = classify_known_noisy_folder_name(seg) {
                            topmost_noisy = Some((parent_rel[..cur_end].to_string(), info));
                            break;
                        }
                        if topmost_custom_cache.is_none()
                            && seg_idx >= 2
                            && classify_custom_cache_folder_name(seg).is_some()
                        {
                            topmost_custom_cache = Some(parent_rel[..cur_end].to_string());
                        }
                    }

                    if let Some((noisy_rel, info)) = topmost_noisy {
                        let entry = buckets.entry(noisy_rel).or_default();
                        entry.known_noisy = Some(info);
                        entry.files += file_count;
                        entry.bytes = entry.bytes.saturating_add(byte_sum);
                        continue;
                    }

                    if let Some(cache_rel) = topmost_custom_cache {
                        let entry = custom_cache_buckets.entry(cache_rel).or_insert((0, 0));
                        entry.0 = entry.0.saturating_add(file_count);
                        entry.1 = entry.1.saturating_add(byte_sum);
                    }

                    let mut first_slash: Option<usize> = None;
                    let mut second_slash: Option<usize> = None;
                    for (idx, b) in parent_rel.bytes().enumerate() {
                        if b == b'/' {
                            if first_slash.is_none() {
                                first_slash = Some(idx);
                            } else if second_slash.is_none() {
                                second_slash = Some(idx);
                                break;
                            }
                        }
                    }

                    // Every file inside `parent_rel` has path `{parent_rel}/{name}`, so:
                    // - `depth1` is `parent_rel[..first_slash]` (or `parent_rel` if `first_slash` is None).
                    // - `depth2` exists whenever `first_slash.is_some()` (`parent_rel` is at depth >= 2),
                    //   and equals `parent_rel[..second_slash]` (or `parent_rel` if `second_slash` is None).
                    let depth1 = match first_slash {
                        Some(idx) => &parent_rel[..idx],
                        None => parent_rel.as_str(),
                    };
                    {
                        let e1 = buckets.entry(depth1.to_string()).or_default();
                        e1.files += file_count;
                        e1.bytes = e1.bytes.saturating_add(byte_sum);
                    }
                    if first_slash.is_some() {
                        let depth2 = match second_slash {
                            Some(idx) => &parent_rel[..idx],
                            None => parent_rel.as_str(),
                        };
                        let e2 = buckets.entry(depth2.to_string()).or_default();
                        e2.files += file_count;
                        e2.bytes = e2.bytes.saturating_add(byte_sum);
                    }
                    if second_slash.is_some() {
                        deep_file_groups.push((parent_rel, file_count, byte_sum));
                    }
                }
            }

            // Sort once so `tracked_folders` lookups and descendant folder counts run in `O(log F)`
            // instead of quadratic `O(K * F)` scans.
            tracked_folders.sort_unstable();
            tracked_folders.dedup();
            let count_descendant_folders = |rel: &str| -> usize {
                let mut prefix = String::with_capacity(rel.len() + 1);
                prefix.push_str(rel);
                prefix.push('/');
                let start = tracked_folders.partition_point(|s| s.as_str() < prefix.as_str());
                // `'0'` is ASCII `0x30`, the immediate byte successor of `'/'` (`0x2F`).
                let mut upper = String::with_capacity(rel.len() + 1);
                upper.push_str(rel);
                upper.push('0');
                let end = tracked_folders.partition_point(|s| s.as_str() < upper.as_str());
                end.saturating_sub(start)
            };

            // Suppress redundant depth-1 parent when a single depth-2 child accounts for >= 85%
            // of both its files and bytes (surfacing the specific heavy subfolder instead).
            let mut suppressed_parents: HashSet<String> = HashSet::new();
            for (rel, agg) in &buckets {
                if agg.known_noisy.is_some() {
                    continue;
                }
                if let Some((parent, _)) = rel.split_once('/') {
                    if !rel[parent.len() + 1..].contains('/') {
                        let qualifies = agg.files >= thresholds.min_high_file_count
                            || agg.bytes >= thresholds.min_heavy_bytes;
                        if qualifies {
                            if let Some(p_agg) = buckets.get(parent) {
                                let files_dominated = p_agg.files == 0
                                    || u128::from(agg.files as u64) * 100
                                        >= u128::from(p_agg.files as u64) * 85;
                                let bytes_dominated = p_agg.bytes == 0
                                    || u128::from(agg.bytes) * 100 >= u128::from(p_agg.bytes) * 85;
                                if files_dominated && bytes_dominated {
                                    suppressed_parents.insert(parent.to_string());
                                }
                            }
                        }
                    }
                }
            }

            // Deep single-child dominance drill-down + deep custom-cache & flat high-file-count
            // surfacing (depth >= 3) using the already-grouped SQLite `parent_rel` pass.
            if !deep_file_groups.is_empty() {
                deep_file_groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));

                let mut by_depth2: HashMap<&str, Vec<usize>> = HashMap::new();
                for (idx, (parent_rel, _, _)) in deep_file_groups.iter().enumerate() {
                    let mut slash_seen = 0usize;
                    let mut d2_end = parent_rel.len();
                    for (pos, b) in parent_rel.bytes().enumerate() {
                        if b == b'/' {
                            slash_seen += 1;
                            if slash_seen == 2 {
                                d2_end = pos;
                                break;
                            }
                        }
                    }
                    by_depth2
                        .entry(&parent_rel[..d2_end])
                        .or_default()
                        .push(idx);
                }

                let mut drilled_inserts: Vec<(String, FolderAgg)> = Vec::new();
                for (d2_rel, group_indices) in &by_depth2 {
                    let Some(d2_agg) = buckets.get(*d2_rel) else {
                        continue;
                    };
                    if d2_agg.known_noisy.is_some() || suppressed_parents.contains(*d2_rel) {
                        continue;
                    }
                    let qualifies = d2_agg.files >= thresholds.min_high_file_count
                        || d2_agg.bytes >= thresholds.min_heavy_bytes;
                    if !qualifies {
                        continue;
                    }

                    let mut cur_rel = (*d2_rel).to_string();
                    let mut cur_files = d2_agg.files;
                    let mut cur_bytes = d2_agg.bytes;
                    // Walk down single-child dominance chain (depth 3..=8) when one immediate child
                    // accounts for >= 85% of both files and bytes.
                    for _ in 0..6 {
                        let prefix_len = cur_rel.len() + 1;
                        let mut child_totals: HashMap<&str, (usize, u64)> = HashMap::new();
                        for &gi in group_indices {
                            let (ref prel, fc, bs) = deep_file_groups[gi];
                            if prel.len() > cur_rel.len()
                                && prel.as_bytes()[cur_rel.len()] == b'/'
                                && prel.starts_with(&cur_rel)
                            {
                                let rest = &prel[prefix_len..];
                                let seg = rest.split('/').next().unwrap_or(rest);
                                let entry = child_totals.entry(seg).or_insert((0, 0));
                                entry.0 = entry.0.saturating_add(fc);
                                entry.1 = entry.1.saturating_add(bs);
                            }
                        }
                        let best = child_totals.into_iter().max_by(|a, b| {
                            a.1 .0
                                .cmp(&b.1 .0)
                                .then_with(|| a.1 .1.cmp(&b.1 .1))
                                .then_with(|| b.0.cmp(a.0))
                        });
                        let Some((seg, (cf, cb))) = best else {
                            break;
                        };
                        let child_qualifies = cf >= thresholds.min_high_file_count
                            || cb >= thresholds.min_heavy_bytes;
                        let files_dom = cur_files == 0
                            || u128::from(cf as u64) * 100 >= u128::from(cur_files as u64) * 85;
                        let bytes_dom =
                            cur_bytes == 0 || u128::from(cb) * 100 >= u128::from(cur_bytes) * 85;
                        if child_qualifies && files_dom && bytes_dom {
                            cur_rel.push('/');
                            cur_rel.push_str(seg);
                            cur_files = cf;
                            cur_bytes = cb;
                        } else {
                            break;
                        }
                    }

                    if cur_rel != *d2_rel {
                        let sub_folders = count_descendant_folders(&cur_rel);
                        suppressed_parents.insert((*d2_rel).to_string());
                        drilled_inserts.push((
                            cur_rel,
                            FolderAgg {
                                files: cur_files,
                                folders: sub_folders,
                                bytes: cur_bytes,
                                known_noisy: None,
                            },
                        ));
                    }
                }
                for (rel, agg) in drilled_inserts {
                    buckets.entry(rel).or_insert(agg);
                }

                // Surface qualifying custom cache/scratch subtrees at depth >= 3 (including nested
                // shards like `alice/exp4/model_cache/shard_00..99`) with full subtree totals.
                for (cache_rel, (files, bytes)) in custom_cache_buckets {
                    if buckets.contains_key(&cache_rel) {
                        continue;
                    }
                    if files >= thresholds.min_high_file_count
                        || bytes >= thresholds.min_heavy_bytes
                    {
                        let sub_folders = count_descendant_folders(&cache_rel);
                        buckets.insert(
                            cache_rel,
                            FolderAgg {
                                files,
                                folders: sub_folders,
                                bytes,
                                known_noisy: None,
                            },
                        );
                    }
                }

                // Surface deep flat high-file-count directories (e.g. `user/proj/frame_tiles` with
                // thousands of tiny files sitting beside heavy data folders so dominance drill-down
                // did not collapse them), aggregating full subtree totals via sorted prefix search.
                let deep_flat_file_threshold = thresholds.min_high_file_count.max(500);
                let deep_flat_candidates: Vec<(String, usize, u64)> = deep_file_groups
                    .iter()
                    .filter(|(parent_rel, file_count, _)| {
                        *file_count >= deep_flat_file_threshold && !buckets.contains_key(parent_rel)
                    })
                    .cloned()
                    .collect();
                for (parent_rel, direct_files, direct_bytes) in deep_flat_candidates {
                    let mut prefix = String::with_capacity(parent_rel.len() + 1);
                    prefix.push_str(&parent_rel);
                    prefix.push('/');
                    let mut upper = String::with_capacity(parent_rel.len() + 1);
                    upper.push_str(&parent_rel);
                    upper.push('0');
                    let start =
                        deep_file_groups.partition_point(|g| g.0.as_str() < prefix.as_str());
                    let end = deep_file_groups.partition_point(|g| g.0.as_str() < upper.as_str());
                    let mut tot_files = direct_files;
                    let mut tot_bytes = direct_bytes;
                    for (_, fc, bs) in &deep_file_groups[start..end] {
                        tot_files = tot_files.saturating_add(*fc);
                        tot_bytes = tot_bytes.saturating_add(*bs);
                    }
                    let sub_folders = count_descendant_folders(&parent_rel);
                    buckets.insert(
                        parent_rel,
                        FolderAgg {
                            files: tot_files,
                            folders: sub_folders,
                            bytes: tot_bytes,
                            known_noisy: None,
                        },
                    );
                }
            }

            for (rel, agg) in buckets {
                if suppressed_parents.contains(&rel) {
                    continue;
                }
                let (kind, reason, suggested_global_pattern, priority_boost) =
                    if let Some((label, global_pat)) = agg.known_noisy {
                        (
                            NoisyFolderKind::BuildOrCacheClutter,
                            format!("{label} (safe to ignore locally)"),
                            Some(global_pat.to_string()),
                            50_000u64,
                        )
                    } else {
                        let high_files = agg.files >= thresholds.min_high_file_count;
                        let heavy_bytes = agg.bytes >= thresholds.min_heavy_bytes;
                        if !high_files && !heavy_bytes {
                            continue;
                        }
                        let basename = rel.rsplit('/').next().unwrap_or(&rel);
                        if let Some(custom_label) = classify_custom_cache_folder_name(basename) {
                            (
                                NoisyFolderKind::BuildOrCacheClutter,
                                format!("{custom_label} (review before ignoring locally)"),
                                None,
                                25_000u64,
                            )
                        } else {
                            let avg_bytes = if agg.files > 0 {
                                agg.bytes / (agg.files as u64)
                            } else {
                                0
                            };
                            let (k, r) = match (high_files, heavy_bytes) {
                                (true, true) => (
                                    NoisyFolderKind::LargeAndHighFileCount,
                                    "Large local folder with many files".to_string(),
                                ),
                                (true, false) => (
                                    NoisyFolderKind::HighFileCount,
                                    if agg.files >= 500 && avg_bytes <= 256 * 1024 {
                                        "Many small files (slows Box upload quota & local scans)"
                                            .to_string()
                                    } else {
                                        "Many small files (adds watcher & scan overhead)"
                                            .to_string()
                                    },
                                ),
                                (false, true) => (
                                    NoisyFolderKind::LargeDiskFootprint,
                                    "Large local disk footprint (good Online-Only candidate)"
                                        .to_string(),
                                ),
                                (false, false) => unreachable!(),
                            };
                            (k, r, None, 0u64)
                        }
                    };

                let cand_path = Path::new(eff_root).join(&rel);
                let full_local_path = cand_path.display().to_string();
                let encloses_other_root = all_eff_paths.iter().any(|(other_id, other_p)| {
                    *other_id != root.id
                        && (other_p == &cand_path || other_p.starts_with(&cand_path))
                });
                let can_make_online_only = root.sync_mode != SyncMode::BackupUploadOnly
                    && tracked_folders.binary_search(&rel).is_ok()
                    && !encloses_other_root;
                let score = priority_boost
                    .saturating_add((agg.files as u64).saturating_mul(10))
                    .saturating_add(agg.bytes / (1024 * 1024));

                candidates.push((
                    score,
                    NoisyFolderCandidate {
                        sync_root_id: root.id,
                        root_name: root.name.clone(),
                        suggested_root_pattern: format!("/{rel}/"),
                        rel_path: rel,
                        full_local_path,
                        kind,
                        reason,
                        file_count: agg.files,
                        folder_count: agg.folders,
                        total_bytes: agg.bytes,
                        suggested_global_pattern,
                        can_make_online_only,
                    },
                ));
            }
        }

        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.root_name.cmp(&b.1.root_name))
                .then_with(|| a.1.rel_path.cmp(&b.1.rel_path))
        });
        candidates.truncate(limit);
        Ok(candidates.into_iter().map(|(_, c)| c).collect())
    }
}

pub(super) fn list_exclusion_rules_conn(
    conn: &Connection,
    sync_root_id: i64,
) -> Result<Vec<ExclusionRule>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, sync_root_id, rule_type, pattern, created_at
         FROM exclusion_rules
         WHERE sync_root_id = ?1
         ORDER BY id ASC;",
    )?;
    let mut rows = stmt.query([sync_root_id])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let rt: String = row.get(2)?;
        out.push(ExclusionRule {
            id: row.get(0)?,
            sync_root_id: row.get(1)?,
            rule_type: ExclusionRuleType::parse(&rt)?,
            pattern: row.get(3)?,
            created_at: row.get(4)?,
        });
    }
    Ok(out)
}

pub(super) fn list_global_ignore_rules_conn(
    conn: &Connection,
) -> Result<Vec<GlobalIgnoreRule>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, pattern, enabled, created_at
         FROM global_ignore_rules
         ORDER BY id ASC;",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(GlobalIgnoreRule {
            id: row.get(0)?,
            pattern: row.get(1)?,
            enabled: row.get::<_, i64>(2)? != 0,
            created_at: row.get(3)?,
        });
    }
    Ok(out)
}

pub(super) fn list_enabled_ignore_presets_conn(
    conn: &Connection,
) -> Result<Vec<IgnorePresetId>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT preset_id
         FROM global_ignore_presets
         WHERE enabled != 0
         ORDER BY preset_id ASC;",
    )?;
    let mut rows = stmt.query([])?;
    let mut raw_set = HashSet::new();
    while let Some(row) = rows.next()? {
        let s: String = row.get(0)?;
        if let Some(p) = IgnorePresetId::parse(&s) {
            raw_set.insert(p);
        }
    }
    Ok(IgnorePresetId::ALL
        .iter()
        .copied()
        .filter(|p| raw_set.contains(p))
        .collect())
}

pub(super) fn load_global_ignore_config_conn(
    conn: &Connection,
) -> Result<GlobalIgnoreConfig, DbError> {
    Ok(GlobalIgnoreConfig {
        enabled_presets: list_enabled_ignore_presets_conn(conn)?,
        custom_rules: list_global_ignore_rules_conn(conn)?,
    })
}

fn lookup_ancestor_ignore<'a>(
    sub_ignores_by_dir: &'a HashMap<String, IgnoreFilter>,
    rel_path: &str,
    base_ignore: &'a IgnoreFilter,
) -> &'a IgnoreFilter {
    if sub_ignores_by_dir.is_empty() {
        return base_ignore;
    }
    let mut cur = rel_path;
    while let Some((anc, _)) = cur.rsplit_once('/') {
        if let Some(f) = sub_ignores_by_dir.get(anc) {
            return f;
        }
        cur = anc;
    }
    base_ignore
}

fn load_sub_ignores_by_dir(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    sub_bi_dirs: &[String],
) -> HashMap<String, IgnoreFilter> {
    let mut sub_ignores_by_dir: HashMap<String, IgnoreFilter> = HashMap::new();
    for dir_rel in sub_bi_dirs {
        if let Ok(content) = fs::read_to_string(root_dir.join(dir_rel).join(BOXIGNORE_FILENAME)) {
            let mut inherited =
                lookup_ancestor_ignore(&sub_ignores_by_dir, dir_rel, base_ignore).clone();
            inherited.add_boxignore_file(dir_rel, &content);
            sub_ignores_by_dir.insert(dir_rel.clone(), inherited);
        }
    }
    sub_ignores_by_dir
}
