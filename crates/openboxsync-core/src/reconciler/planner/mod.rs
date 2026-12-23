mod folder_moves;
mod local_diff;
mod scoped;
mod step3b_verify;
#[cfg(test)]
mod tests;
mod three_way;

pub(super) use self::folder_moves::{
    detect_local_folder_subtree_moves, DetectedFolderSubtreeMove, FolderMoveDetectParams,
};
pub(super) use self::step3b_verify::ChangedFilesVerifyContext;
pub(super) use self::three_way::remote_snapshot_from_tracked;
pub use self::three_way::{reconcile_three_way, reconcile_three_way_with_inode_policy};

use super::scanner::LocalScanNameConfig;
use super::*;

pub(super) fn circuit_breaker_folder_group_key_for_dir(dir_rel: &str) -> String {
    let trimmed = dir_rel.trim_matches('/');
    let mut parts = trimmed.split('/').filter(|s| !s.is_empty());
    match (parts.next(), parts.next()) {
        (Some(p1), Some(p2)) => format!("{p1}/{p2}"),
        (Some(p1), None) => p1.to_string(),
        _ => "<root>".to_string(),
    }
}

pub(super) fn circuit_breaker_folder_group_key(rel_path: &str) -> String {
    let trimmed = rel_path.trim_matches('/');
    let Some((parent, _)) = trimmed.rsplit_once('/') else {
        return "<root>".to_string();
    };
    circuit_breaker_folder_group_key_for_dir(parent)
}

pub(super) struct FolderMoveBlockingRequest<'a> {
    pub(super) root_dir: &'a Path,
    pub(super) base_ignore: &'a IgnoreFilter,
    pub(super) trust_inodes: bool,
    pub(super) baseline: Vec<TrackedItem>,
    pub(super) local_entries: Vec<LocalSnapshotEntry>,
    pub(super) shared_sha1_cache: HashMap<String, Option<String>>,
    pub(super) cancel: Option<&'a CancelSignal>,
}

pub(super) struct ThreeWayBlockingRequest<'a> {
    pub(super) root_id: i64,
    pub(super) root_dir: &'a Path,
    pub(super) trust_inodes: bool,
    pub(super) baseline: Vec<TrackedItem>,
    pub(super) local_entries: Option<Vec<LocalSnapshotEntry>>,
    pub(super) remote_entries: Vec<RemoteSnapshotEntry>,
    pub(super) shared_sha1_cache: HashMap<String, Option<String>>,
    pub(super) policy: ReconcilePolicy,
    pub(super) cancel: Option<&'a CancelSignal>,
}

pub(super) struct CircuitBreakerTripInput<'a> {
    pub(super) root: &'a SyncRoot,
    pub(super) detected_file_deletes: usize,
    pub(super) already_deleted_before_trip: usize,
    pub(super) total_bytes: u64,
    pub(super) limit: usize,
    pub(super) topmost_missing_prefixes: Vec<String>,
    pub(super) folder_summaries: Vec<CircuitBreakerFolderSummary>,
    pub(super) sample_paths: Vec<String>,
}

pub(super) type FolderMoveBlockingOutput = (
    Vec<DetectedFolderSubtreeMove>,
    Vec<TrackedItem>,
    Vec<LocalSnapshotEntry>,
    HashMap<String, Option<String>>,
);

pub(super) type ThreeWayBlockingOutput = (
    ReconcileOutcome,
    Vec<TrackedItem>,
    Option<Vec<LocalSnapshotEntry>>,
    Vec<RemoteSnapshotEntry>,
);

impl SyncEngine {
    /// Returns the local-scan filename compatibility policy for `root`.
    /// Non-backup roots and clean default `Skip` backup roots return `is_zero_overhead_skip() == true`
    /// in `O(1)` time without touching SQLite `tracked_items`.
    pub(super) fn backup_scan_name_config(&self, root: &SyncRoot) -> LocalScanNameConfig {
        if root.sync_mode != SyncMode::BackupUploadOnly {
            return LocalScanNameConfig::skip_default();
        }
        let policy = self
            .store
            .get_root_incompatible_name_policy(root.id)
            .unwrap_or_default();
        let preserve_tracked_invalid_names = self
            .store
            .has_mapped_names_for_root(root.id)
            .unwrap_or(false);
        LocalScanNameConfig {
            policy,
            preserve_tracked_invalid_names,
        }
    }

    pub(super) async fn untrack_ignored_async(
        &self,
        root_id: i64,
        root_dir: &Path,
        rel_path_prefix: Option<&str>,
        extra_boxignore_dirs: &[String],
    ) -> Result<UntrackIgnoredReport, ReconcileError> {
        let store = Arc::clone(&self.store);
        let root_dir = root_dir.to_path_buf();
        let prefix = rel_path_prefix.map(str::to_string);
        let extra = extra_boxignore_dirs.to_vec();
        tokio::task::spawn_blocking(move || {
            store.untrack_ignored_items_for_root_prefix(
                root_id,
                &root_dir,
                prefix.as_deref(),
                &extra,
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?
        .map_err(ReconcileError::from)
    }

    pub(super) async fn detect_folder_moves_blocking(
        &self,
        req: FolderMoveBlockingRequest<'_>,
    ) -> Result<FolderMoveBlockingOutput, ReconcileError> {
        let FolderMoveBlockingRequest {
            root_dir,
            base_ignore,
            trust_inodes,
            baseline,
            local_entries,
            mut shared_sha1_cache,
            cancel,
        } = req;
        check_cancelled(cancel)?;
        let root_dir = root_dir.to_path_buf();
        let ignore = base_ignore.clone();
        let cancel_bg = cancel.cloned();
        let res = tokio::task::spawn_blocking(move || {
            let empty_set: HashSet<String> = HashSet::new();
            let moves = detect_local_folder_subtree_moves(
                FolderMoveDetectParams {
                    baseline: &baseline,
                    local_entries: &local_entries,
                    already_handled_box_ids: &empty_set,
                    already_used_local_rels: &empty_set,
                    trust_posix_inodes: trust_inodes,
                },
                |b| !ignore.should_ignore_local(&b.rel_path, b.item_type == ItemType::Folder),
                |_| true,
                &mut |l: &LocalSnapshotEntry| {
                    if let Some(ref s) = l.sha1 {
                        return Some(s.clone());
                    }
                    if cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled) {
                        return None;
                    }
                    shared_sha1_cache
                        .entry(l.rel_path.clone())
                        .or_insert_with(|| {
                            compute_sha1_hex_cancellable(
                                &rel_path_to_local_path(&root_dir, &l.rel_path),
                                || cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled),
                                |_| {},
                            )
                            .ok()
                            .flatten()
                        })
                        .clone()
                },
            );
            (moves, baseline, local_entries, shared_sha1_cache)
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
        check_cancelled(cancel)?;
        Ok(res)
    }

    pub(super) async fn reconcile_three_way_blocking_with_request(
        &self,
        req: ThreeWayBlockingRequest<'_>,
    ) -> Result<ThreeWayBlockingOutput, ReconcileError> {
        let ThreeWayBlockingRequest {
            root_id,
            root_dir,
            trust_inodes,
            baseline,
            local_entries,
            remote_entries,
            mut shared_sha1_cache,
            policy,
            cancel,
        } = req;
        check_cancelled(cancel)?;
        let root_dir = root_dir.to_path_buf();
        let cancel_bg = cancel.cloned();
        let res = tokio::task::spawn_blocking(move || {
            let outcome = reconcile_three_way_with_inode_policy(
                root_id,
                &baseline,
                local_entries.as_deref(),
                &remote_entries,
                &policy,
                trust_inodes,
                |rel_path| {
                    if cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled) {
                        return None;
                    }
                    shared_sha1_cache
                        .entry(rel_path.to_string())
                        .or_insert_with(|| {
                            compute_sha1_hex_cancellable(
                                &rel_path_to_local_path(&root_dir, rel_path),
                                || cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled),
                                |_| {},
                            )
                            .ok()
                            .flatten()
                        })
                        .clone()
                },
            );
            (outcome, baseline, local_entries, remote_entries)
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
        check_cancelled(cancel)?;
        Ok(res)
    }

    pub(super) fn record_circuit_breaker_trip(
        &self,
        input: CircuitBreakerTripInput<'_>,
    ) -> SyncRunReport {
        let CircuitBreakerTripInput {
            root,
            detected_file_deletes,
            already_deleted_before_trip,
            total_bytes,
            limit,
            topmost_missing_prefixes,
            folder_summaries,
            sample_paths,
        } = input;
        let report = CircuitBreakerReport {
            sync_root_id: root.id,
            root_name: root.name.clone(),
            local_root_path: effective_sync_root_path(root).display().to_string(),
            detected_file_deletes,
            already_deleted_before_trip,
            total_bytes,
            limit,
            tripped_at: format_utc(Utc::now()),
            topmost_missing_prefixes,
            folder_summaries,
            sample_paths: sample_paths.clone(),
        };
        let _ = save_circuit_breaker_report(&self.store, &report);
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Error,
            category: "circuit_breaker".to_string(),
            sync_root_id: Some(root.id),
            box_id: None,
            rel_path: sample_paths.first().cloned(),
            message: format!(
                "Mass local deletion circuit breaker tripped: {detected_file_deletes} file deletes > limit {limit}"
            ),
            details_json: serde_json::to_string(&report).ok(),
        });
        SyncRunReport::CircuitBreakerTripped {
            sync_root_id: root.id,
            detected_file_deletes,
            limit,
            sample_paths,
        }
    }
}

pub(super) fn is_equal_or_under_any_prefix(rel_path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pfx| rel_path == pfx || is_strict_descendant_of(rel_path, pfx))
}

pub(super) fn is_strict_descendant_of(rel_path: &str, prefix: &str) -> bool {
    rel_path
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Platform-aware relative-path normalizer for internal reconciler path-splitting helpers:
/// on Unix/Linux preserves literal backslashes (`\`) inside filenames by splitting strictly on
/// `'/'`; on Windows normalizes both `'/'` and `'\\'`.
#[inline]
pub(super) fn normalize_local_rel_path(raw: &str) -> String {
    #[cfg(not(windows))]
    {
        crate::platform::normalize_posix_rel_path(raw)
    }
    #[cfg(windows)]
    {
        normalize_rel_path(raw)
    }
}

pub(super) fn parent_rel_of(rel_path: &str) -> &str {
    let norm = rel_path.trim_matches('/');
    match norm.rsplit_once('/') {
        Some((parent, _)) => parent,
        None => "",
    }
}

pub(super) fn coalesce_rel_prefixes(prefixes: &[String]) -> Option<Vec<String>> {
    if prefixes.is_empty() {
        return None;
    }
    let mut cleaned = Vec::with_capacity(prefixes.len());
    for raw in prefixes {
        let norm = normalize_local_rel_path(raw);
        if norm.is_empty() {
            return None;
        }
        cleaned.push(norm);
    }
    cleaned.sort();
    cleaned.dedup();
    // Because `cleaned` is lexicographically sorted, every `/`-delimited ancestor prefix `p` of
    // `cand` strictly precedes `cand` (`p < cand`). Checking ancestor prefixes in a `HashSet`
    // runs in O(N * depth) instead of O(N * M), avoiding multi-minute stalls when resuming
    // million-file trees with tens of thousands of topmost untracked children.
    let mut out_set: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for cand in cleaned {
        let mut covered = out_set.contains(cand.as_str());
        if !covered {
            let mut end = cand.len();
            while let Some(slash_idx) = cand[..end].rfind('/') {
                if out_set.contains(&cand[..slash_idx]) {
                    covered = true;
                    break;
                }
                end = slash_idx;
            }
        }
        if !covered {
            out_set.insert(cand.clone());
            out.push(cand);
        }
    }
    Some(out)
}
