use crate::db::{ItemType, StateStore, SyncMode, SyncRoot};
use crate::reconciler::{
    scan_local_tree_checked_with_context, LocalScanOutput, LocalSnapshotEntry, RemoteSnapshotEntry,
    ScanContext,
};
use crate::startup::effective_sync_root_path;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::Path;

use super::types::{
    AdoptionAction, AdoptionCaseCollision, AdoptionError, AdoptionItem, AdoptionLocalMeta,
    AdoptionMatchKind, AdoptionPreview, AdoptionRemoteMeta, AdoptionScanOptions, AdoptionSummary,
    BulkCopyAnomalyInfo, ExcludedTopFolder, RecommendationReason, SubfolderDiskSummary,
    TimestampRelation,
};

#[derive(Debug)]
struct RawMatchedCandidate {
    item_type: ItemType,
    match_kind: AdoptionMatchKind,
    local: Option<AdoptionLocalMeta>,
    remote: Option<AdoptionRemoteMeta>,
}

/// Inputs for building a deterministic pre-flight [`AdoptionPreview`].
pub struct AdoptionPreviewInput<'a> {
    pub local_dir: &'a Path,
    pub box_folder_id: &'a str,
    pub trust_posix_inodes: bool,
    pub local_scan: LocalScanOutput,
    pub remote_entries: Vec<RemoteSnapshotEntry>,
    pub excluded_absent_top_folders: Vec<ExcludedTopFolder>,
    pub options: AdoptionScanOptions,
}

/// Pure, size-gated multi-pass adoption matcher and smart recommendation builder.
/// `local_sha1_fn` is invoked **at most once per local file**, and **only** when a remote
/// candidate shares the exact same byte size (`size`).
pub fn build_adoption_preview<H>(
    input: AdoptionPreviewInput<'_>,
    mut local_sha1_fn: H,
) -> Result<AdoptionPreview, AdoptionError>
where
    H: FnMut(&str) -> io::Result<String>,
{
    let AdoptionPreviewInput {
        local_dir,
        box_folder_id,
        trust_posix_inodes,
        local_scan,
        remote_entries,
        excluded_absent_top_folders,
        options,
    } = input;

    let local_entries = local_scan.entries;
    let total_local_bytes: u64 = local_entries
        .iter()
        .filter(|e| e.item_type == ItemType::File)
        .map(|e| e.size)
        .sum();
    let total_cloud_bytes: u64 = remote_entries
        .iter()
        .filter(|e| e.item_type == ItemType::File)
        .map(|e| e.size)
        .sum();

    let mut sha1_cache: HashMap<String, String> = HashMap::new();
    let mut local_files_hashed = 0usize;
    let mut hash_local_if_needed = |entry: &LocalSnapshotEntry| -> Result<String, AdoptionError> {
        if let Some(ref pre) = entry.sha1 {
            return Ok(pre.to_ascii_lowercase());
        }
        if let Some(cached) = sha1_cache.get(&entry.rel_path) {
            return Ok(cached.clone());
        }
        local_files_hashed += 1;
        let digest = local_sha1_fn(&entry.rel_path)?.to_ascii_lowercase();
        sha1_cache.insert(entry.rel_path.clone(), digest.clone());
        Ok(digest)
    };

    let mut local_matched = vec![false; local_entries.len()];
    let mut remote_matched = vec![false; remote_entries.len()];
    let mut raw_candidates: Vec<RawMatchedCandidate> = Vec::new();

    let local_idx_by_exact: HashMap<&str, usize> = local_entries
        .iter()
        .enumerate()
        .map(|(i, l)| (l.rel_path.as_str(), i))
        .collect();

    // Pass 1: Exact relative path match (`local.rel_path == remote.rel_path`).
    for (r_idx, r) in remote_entries.iter().enumerate() {
        let Some(&l_idx) = local_idx_by_exact.get(r.rel_path.as_str()) else {
            continue;
        };
        let l = &local_entries[l_idx];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;

        if l.item_type == ItemType::Folder && r.item_type == ItemType::Folder {
            raw_candidates.push(RawMatchedCandidate {
                item_type: ItemType::Folder,
                match_kind: AdoptionMatchKind::ExactMatch,
                local: Some(AdoptionLocalMeta::from_snapshot(l, None)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        } else if l.item_type == ItemType::File && r.item_type == ItemType::File {
            let (is_identical, computed_sha) =
                check_size_gated_sha1_match(l, r, &mut hash_local_if_needed)?;
            let match_kind = if is_identical {
                AdoptionMatchKind::ExactMatch
            } else {
                AdoptionMatchKind::Modified
            };
            raw_candidates.push(RawMatchedCandidate {
                item_type: ItemType::File,
                match_kind,
                local: Some(AdoptionLocalMeta::from_snapshot(l, computed_sha)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        } else {
            // Rare file-vs-folder type collision at the exact same path
            raw_candidates.push(RawMatchedCandidate {
                item_type: r.item_type,
                match_kind: AdoptionMatchKind::Modified,
                local: Some(AdoptionLocalMeta::from_snapshot(l, None)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        }
    }

    // Pass 2: Case-insensitive relative path match (`local.rel_path.to_lowercase() == remote.rel_path.to_lowercase()`).
    let mut unmatched_local_by_lower: HashMap<String, usize> = HashMap::new();
    for (l_idx, l) in local_entries.iter().enumerate() {
        if !local_matched[l_idx] {
            unmatched_local_by_lower
                .entry(l.rel_path.to_lowercase())
                .or_insert(l_idx);
        }
    }

    for (r_idx, r) in remote_entries.iter().enumerate() {
        if remote_matched[r_idx] {
            continue;
        }
        let lower_key = r.rel_path.to_lowercase();
        let Some(&l_idx) = unmatched_local_by_lower.get(&lower_key) else {
            continue;
        };
        if local_matched[l_idx] {
            continue;
        }
        let l = &local_entries[l_idx];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;

        if l.item_type == ItemType::Folder && r.item_type == ItemType::Folder {
            raw_candidates.push(RawMatchedCandidate {
                item_type: ItemType::Folder,
                match_kind: AdoptionMatchKind::CaseRenameMatch,
                local: Some(AdoptionLocalMeta::from_snapshot(l, None)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        } else if l.item_type == ItemType::File && r.item_type == ItemType::File {
            let (is_identical, computed_sha) =
                check_size_gated_sha1_match(l, r, &mut hash_local_if_needed)?;
            let match_kind = if is_identical {
                AdoptionMatchKind::CaseRenameMatch
            } else {
                AdoptionMatchKind::Modified
            };
            raw_candidates.push(RawMatchedCandidate {
                item_type: ItemType::File,
                match_kind,
                local: Some(AdoptionLocalMeta::from_snapshot(l, computed_sha)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        } else {
            raw_candidates.push(RawMatchedCandidate {
                item_type: r.item_type,
                match_kind: AdoptionMatchKind::Modified,
                local: Some(AdoptionLocalMeta::from_snapshot(l, None)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        }
    }

    // Pass 3: Unambiguous unique `(size, sha1)` moved file match (`size > 0`).
    // Size-gated: ONLY hash unmatched local files whose exact `size` exists among unmatched remote files!
    let mut unmatched_remote_by_size_sha: BTreeMap<(u64, String), Vec<usize>> = BTreeMap::new();
    let mut unmatched_remote_sizes: HashSet<u64> = HashSet::new();
    for (r_idx, r) in remote_entries.iter().enumerate() {
        if remote_matched[r_idx] || r.item_type != ItemType::File || r.size == 0 {
            continue;
        }
        if let Some(ref r_sha) = r.sha1 {
            if !r_sha.is_empty() {
                unmatched_remote_sizes.insert(r.size);
                unmatched_remote_by_size_sha
                    .entry((r.size, r_sha.to_ascii_lowercase()))
                    .or_default()
                    .push(r_idx);
            }
        }
    }

    let mut unmatched_local_by_size_sha: BTreeMap<(u64, String), Vec<usize>> = BTreeMap::new();
    for (l_idx, l) in local_entries.iter().enumerate() {
        if local_matched[l_idx] || l.item_type != ItemType::File || l.size == 0 {
            continue;
        }
        if !unmatched_remote_sizes.contains(&l.size) {
            continue;
        }
        let l_sha = hash_local_if_needed(l)?;
        if unmatched_remote_by_size_sha.contains_key(&(l.size, l_sha.clone())) {
            unmatched_local_by_size_sha
                .entry((l.size, l_sha))
                .or_default()
                .push(l_idx);
        }
    }

    for (key, r_indices) in &unmatched_remote_by_size_sha {
        if r_indices.len() != 1 {
            continue;
        }
        let Some(l_indices) = unmatched_local_by_size_sha.get(key) else {
            continue;
        };
        if l_indices.len() != 1 {
            continue;
        }
        let r_idx = r_indices[0];
        let l_idx = l_indices[0];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;

        let l = &local_entries[l_idx];
        let r = &remote_entries[r_idx];
        raw_candidates.push(RawMatchedCandidate {
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::MovedMatch,
            local: Some(AdoptionLocalMeta::from_snapshot(l, Some(key.1.clone()))),
            remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
        });
    }

    // Pass 4: Remaining unmatched `LocalOnly` and `CloudOnly` items.
    for (l_idx, l) in local_entries.iter().enumerate() {
        if !local_matched[l_idx] {
            let cached_sha = sha1_cache.get(&l.rel_path).cloned();
            raw_candidates.push(RawMatchedCandidate {
                item_type: l.item_type,
                match_kind: AdoptionMatchKind::LocalOnly,
                local: Some(AdoptionLocalMeta::from_snapshot(l, cached_sha)),
                remote: None,
            });
        }
    }
    for (r_idx, r) in remote_entries.iter().enumerate() {
        if !remote_matched[r_idx] {
            raw_candidates.push(RawMatchedCandidate {
                item_type: r.item_type,
                match_kind: AdoptionMatchKind::CloudOnly,
                local: None,
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        }
    }

    // Evaluate bulk `cp -r` copy-timestamp reset anomaly across all `SHA-1`-identical matched files:
    // if `> bulk_copy_anomaly_ratio_pct%` of comparable identical files have `local_mtime` newer
    // than Box's `content_modified_at` beyond `mtime_tolerance_secs`, suppress `UseLocal` auto-recommendations.
    let mtime_tolerance_secs = options.mtime_tolerance_secs.max(0);
    let anomaly_ratio_pct = options.bulk_copy_anomaly_ratio_pct.min(100);
    let mut identical_files_checked = 0usize;
    let mut local_newer_identical_files = 0usize;
    for cand in &raw_candidates {
        if cand.item_type == ItemType::File && cand.match_kind.is_zero_transfer_match() {
            if let (Some(l), Some(r)) = (&cand.local, &cand.remote) {
                if let (Some(l_ts), Some(r_ts)) = (l.mtime_secs, r.effective_mtime_secs) {
                    identical_files_checked += 1;
                    if l_ts - r_ts > mtime_tolerance_secs {
                        local_newer_identical_files += 1;
                    }
                }
            }
        }
    }
    let anomaly_detected = identical_files_checked >= options.bulk_copy_anomaly_min_samples
        && (local_newer_identical_files as u64) * 100
            > (identical_files_checked as u64) * (anomaly_ratio_pct as u64);
    let bulk_copy_anomaly = BulkCopyAnomalyInfo {
        detected: anomaly_detected,
        identical_files_checked,
        local_newer_identical_files,
    };

    // Finalize `AdoptionItem` list with timestamp deltas, size deltas, 0-byte guard, and smart recommendations.
    let mut exact_matches = 0usize;
    let mut case_rename_matches = 0usize;
    let mut moved_matches = 0usize;
    let mut modified_items = 0usize;
    let mut local_only_items = 0usize;
    let mut cloud_only_items = 0usize;
    let mut zero_transfer_bytes_matched = 0u64;

    let mut items: Vec<AdoptionItem> = Vec::with_capacity(raw_candidates.len());
    for cand in raw_candidates {
        match cand.match_kind {
            AdoptionMatchKind::ExactMatch => {
                exact_matches += 1;
                if let Some(ref r) = cand.remote {
                    zero_transfer_bytes_matched += r.size;
                }
            }
            AdoptionMatchKind::CaseRenameMatch => {
                case_rename_matches += 1;
                if let Some(ref r) = cand.remote {
                    zero_transfer_bytes_matched += r.size;
                }
            }
            AdoptionMatchKind::MovedMatch => {
                moved_matches += 1;
                if let Some(ref r) = cand.remote {
                    zero_transfer_bytes_matched += r.size;
                }
            }
            AdoptionMatchKind::Modified => modified_items += 1,
            AdoptionMatchKind::LocalOnly => local_only_items += 1,
            AdoptionMatchKind::CloudOnly => cloud_only_items += 1,
        }

        let item_key = cand
            .remote
            .as_ref()
            .map(|r| r.rel_path.clone())
            .or_else(|| cand.local.as_ref().map(|l| l.rel_path.clone()))
            .unwrap_or_default();

        let delta_time_secs = match (&cand.local, &cand.remote) {
            (Some(l), Some(r)) => l
                .mtime_secs
                .zip(r.effective_mtime_secs)
                .map(|(lt, rt)| lt - rt),
            _ => None,
        };

        let timestamp_relation = match delta_time_secs {
            Some(dt) if dt > mtime_tolerance_secs => TimestampRelation::LocalNewer,
            Some(dt) if dt < -mtime_tolerance_secs => TimestampRelation::CloudNewer,
            Some(_) => TimestampRelation::WithinTolerance,
            None => TimestampRelation::Unknown,
        };

        let delta_size_bytes = match (&cand.local, &cand.remote) {
            (Some(l), Some(r))
                if l.item_type == ItemType::File && r.item_type == ItemType::File =>
            {
                let diff = (l.size as i128) - (r.size as i128);
                Some(diff.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
            }
            _ => None,
        };

        let (recommended_action, recommendation_reason, zero_byte_guard) = compute_recommendation(
            cand.match_kind,
            cand.local.as_ref(),
            cand.remote.as_ref(),
            timestamp_relation,
            anomaly_detected,
        );

        items.push(AdoptionItem {
            item_key,
            item_type: cand.item_type,
            match_kind: cand.match_kind,
            local: cand.local,
            remote: cand.remote,
            delta_time_secs,
            delta_size_bytes,
            timestamp_relation,
            zero_byte_truncation_guard_triggered: zero_byte_guard,
            recommended_action,
            recommendation_reason,
        });
    }

    items.sort_by(|a, b| a.item_key.cmp(&b.item_key));

    let case_collisions: Vec<AdoptionCaseCollision> = local_scan
        .case_collisions
        .into_iter()
        .map(|c| AdoptionCaseCollision {
            skipped_rel_path: c.skipped_rel_path,
            skipped_name: c.skipped_name,
            kept_rel_path: c.kept_rel_path,
            kept_name: c.kept_name,
            item_type: c.item_type,
            size: c.size,
            mtime_ns: c.mtime_ns,
        })
        .collect();

    let subfolder_summaries = summarize_preview_subfolders(&local_entries, &remote_entries, &items);

    let summary = AdoptionSummary {
        exact_matches,
        case_rename_matches,
        moved_matches,
        modified_items,
        local_only_items,
        cloud_only_items,
        excluded_top_folders: excluded_absent_top_folders.len(),
        case_collisions: case_collisions.len(),
        local_files_hashed,
        zero_transfer_bytes_matched,
        total_local_bytes,
        total_cloud_bytes,
    };

    Ok(AdoptionPreview {
        local_dir: local_dir.to_path_buf(),
        box_folder_id: box_folder_id.to_string(),
        options,
        trust_posix_inodes,
        summary,
        bulk_copy_anomaly,
        excluded_absent_top_folders,
        case_collisions,
        subfolder_summaries,
        items,
        exact_matches_omitted: 0,
        non_exact_items_omitted: 0,
    })
}

fn check_size_gated_sha1_match<F>(
    local: &LocalSnapshotEntry,
    remote: &RemoteSnapshotEntry,
    hash_local: &mut F,
) -> Result<(bool, Option<String>), AdoptionError>
where
    F: FnMut(&LocalSnapshotEntry) -> Result<String, AdoptionError>,
{
    const EMPTY_SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
    if local.size != remote.size {
        return Ok((false, None));
    }
    if local.size == 0 && remote.size == 0 {
        let matches = match remote.sha1.as_deref() {
            None | Some("") => true,
            Some(r_sha) => r_sha.eq_ignore_ascii_case(EMPTY_SHA1),
        };
        return Ok((matches, Some(EMPTY_SHA1.to_string())));
    }
    let Some(ref r_sha) = remote.sha1 else {
        return Ok((false, None));
    };
    if r_sha.is_empty() {
        return Ok((false, None));
    }
    let l_sha = hash_local(local)?;
    let matches = l_sha.eq_ignore_ascii_case(r_sha);
    Ok((matches, Some(l_sha)))
}

fn compute_recommendation(
    match_kind: AdoptionMatchKind,
    local: Option<&AdoptionLocalMeta>,
    remote: Option<&AdoptionRemoteMeta>,
    timestamp_relation: TimestampRelation,
    bulk_copy_anomaly: bool,
) -> (AdoptionAction, RecommendationReason, bool) {
    match match_kind {
        AdoptionMatchKind::ExactMatch
        | AdoptionMatchKind::CaseRenameMatch
        | AdoptionMatchKind::MovedMatch => (
            AdoptionAction::AdoptMatched,
            RecommendationReason::IdenticalContentZeroTransfer,
            false,
        ),
        AdoptionMatchKind::LocalOnly => (
            AdoptionAction::UploadToBox,
            RecommendationReason::LocalOnlyUploadDefault,
            false,
        ),
        AdoptionMatchKind::CloudOnly => (
            AdoptionAction::DownloadFromBox,
            RecommendationReason::CloudOnlyDownloadDefault,
            false,
        ),
        AdoptionMatchKind::Modified => {
            let (Some(l), Some(r)) = (local, remote) else {
                return (
                    AdoptionAction::KeepBoth,
                    RecommendationReason::AmbiguousTimestampKeepBoth,
                    false,
                );
            };

            if l.item_type != ItemType::File || r.item_type != ItemType::File {
                return (
                    AdoptionAction::KeepBoth,
                    RecommendationReason::AmbiguousTimestampKeepBoth,
                    false,
                );
            }

            // 1. Strict 0-byte truncation guard: never auto-recommend overwriting a non-empty file with 0 B.
            if l.size == 0 && r.size > 0 {
                return (
                    AdoptionAction::UseCloud,
                    RecommendationReason::ZeroByteLocalTruncationGuard,
                    true,
                );
            }
            if r.size == 0 && l.size > 0 {
                return (
                    AdoptionAction::UseLocal,
                    RecommendationReason::ZeroByteCloudTruncationGuard,
                    true,
                );
            }

            // 2. Bulk `cp -r` copy-timestamp reset anomaly guard: suppress false `UseLocal` recommendations.
            if bulk_copy_anomaly {
                return match timestamp_relation {
                    TimestampRelation::CloudNewer => (
                        AdoptionAction::UseCloud,
                        RecommendationReason::CloudNewerTimestamp,
                        false,
                    ),
                    TimestampRelation::LocalNewer
                    | TimestampRelation::WithinTolerance
                    | TimestampRelation::Unknown => (
                        AdoptionAction::KeepBoth,
                        RecommendationReason::BulkCopyTimestampAnomalyKeepBoth,
                        false,
                    ),
                };
            }

            // 3. Normal `±2s` timestamp comparison.
            match timestamp_relation {
                TimestampRelation::LocalNewer => (
                    AdoptionAction::UseLocal,
                    RecommendationReason::LocalNewerTimestamp,
                    false,
                ),
                TimestampRelation::CloudNewer => (
                    AdoptionAction::UseCloud,
                    RecommendationReason::CloudNewerTimestamp,
                    false,
                ),
                TimestampRelation::WithinTolerance | TimestampRelation::Unknown => (
                    AdoptionAction::KeepBoth,
                    RecommendationReason::AmbiguousTimestampKeepBoth,
                    false,
                ),
            }
        }
    }
}

fn summarize_preview_subfolders(
    local_entries: &[LocalSnapshotEntry],
    remote_entries: &[RemoteSnapshotEntry],
    items: &[AdoptionItem],
) -> Vec<SubfolderDiskSummary> {
    #[derive(Default)]
    struct Acc {
        display_rel: String,
        box_folder_id: Option<String>,
        local_bytes: u64,
        local_file_count: usize,
        cloud_bytes: u64,
        cloud_file_count: usize,
        exists_locally: bool,
    }

    let mut by_top_lower: BTreeMap<String, Acc> = BTreeMap::new();

    for item in items {
        if item.item_type == ItemType::Folder {
            if let Some(ref r) = item.remote {
                if !r.rel_path.contains('/') {
                    let key = r.rel_path.to_lowercase();
                    let entry = by_top_lower.entry(key).or_default();
                    entry.display_rel = r.rel_path.clone();
                    entry.box_folder_id = Some(r.box_id.clone());
                    if item.local.is_some() {
                        entry.exists_locally = true;
                    }
                }
            } else if let Some(ref l) = item.local {
                if !l.rel_path.contains('/') {
                    let key = l.rel_path.to_lowercase();
                    let entry = by_top_lower.entry(key).or_default();
                    if entry.display_rel.is_empty() {
                        entry.display_rel = l.rel_path.clone();
                    }
                    entry.exists_locally = true;
                }
            }
        }
    }

    for l in local_entries {
        if l.item_type == ItemType::Folder && !l.rel_path.contains('/') {
            let key = l.rel_path.to_lowercase();
            let entry = by_top_lower.entry(key).or_default();
            if entry.display_rel.is_empty() {
                entry.display_rel = l.rel_path.clone();
            }
            entry.exists_locally = true;
        } else if l.item_type == ItemType::File {
            if let Some((top, _)) = l.rel_path.split_once('/') {
                let key = top.to_lowercase();
                let entry = by_top_lower.entry(key).or_default();
                if entry.display_rel.is_empty() {
                    entry.display_rel = top.to_string();
                }
                entry.exists_locally = true;
                entry.local_bytes += l.size;
                entry.local_file_count += 1;
            }
        }
    }

    for r in remote_entries {
        if r.item_type == ItemType::Folder && !r.rel_path.contains('/') {
            let key = r.rel_path.to_lowercase();
            let entry = by_top_lower.entry(key).or_default();
            entry.display_rel = r.rel_path.clone();
            entry.box_folder_id = Some(r.box_id.clone());
        } else if r.item_type == ItemType::File {
            if let Some((top, _)) = r.rel_path.split_once('/') {
                let key = top.to_lowercase();
                let entry = by_top_lower.entry(key).or_default();
                if entry.display_rel.is_empty() {
                    entry.display_rel = top.to_string();
                }
                entry.cloud_bytes += r.size;
                entry.cloud_file_count += 1;
            }
        }
    }

    let mut out: Vec<SubfolderDiskSummary> = by_top_lower
        .into_values()
        .map(|acc| SubfolderDiskSummary {
            name: acc.display_rel.clone(),
            rel_path: acc.display_rel,
            box_folder_id: acc.box_folder_id,
            local_bytes: acc.local_bytes,
            local_file_count: acc.local_file_count,
            cloud_bytes: acc.cloud_bytes,
            cloud_file_count: acc.cloud_file_count,
            exists_locally: acc.exists_locally,
        })
        .collect();

    out.sort_by(|a, b| {
        b.local_bytes
            .cmp(&a.local_bytes)
            .then_with(|| b.cloud_bytes.cmp(&a.cloud_bytes))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    out
}

/// Computes live per-top-level-subfolder disk usage for an adopted/active `SyncRoot` so users can
/// inspect disk usage per subfolder and convert heavy subfolders to `Online-Only (0 B)`.
pub fn compute_subfolder_disk_summaries(
    store: &StateStore,
    root: &SyncRoot,
) -> Result<Vec<SubfolderDiskSummary>, AdoptionError> {
    if root.sync_mode == SyncMode::OnlineOnly {
        return Ok(Vec::new());
    }
    let root_dir = effective_sync_root_path(root);
    if !root_dir.is_dir() {
        return Ok(Vec::new());
    }
    let ignore = store.load_root_ignore_filter(root.id, root_dir)?;
    let missing_disks = store.missing_disks(root.id)?;
    let local_scan = scan_local_tree_checked_with_context(
        root_dir,
        ScanContext::new(&ignore, &missing_disks),
        None,
        true,
    )?;
    let tracked = store.list_tracked_items_for_root(root.id)?;

    #[derive(Default)]
    struct LiveAcc {
        rel_path: String,
        box_folder_id: Option<String>,
        local_bytes: u64,
        local_file_count: usize,
        cloud_bytes: u64,
        cloud_file_count: usize,
        exists_locally: bool,
    }

    let mut map: BTreeMap<String, LiveAcc> = BTreeMap::new();

    for t in &tracked {
        if t.item_type == ItemType::Folder && !t.rel_path.contains('/') {
            let entry = map.entry(t.rel_path.clone()).or_default();
            entry.rel_path = t.rel_path.clone();
            entry.box_folder_id = Some(t.box_id.clone());
        } else if t.item_type == ItemType::File {
            if let Some((top, _)) = t.rel_path.split_once('/') {
                let entry = map.entry(top.to_string()).or_default();
                if entry.rel_path.is_empty() {
                    entry.rel_path = top.to_string();
                }
                entry.cloud_bytes += t.size.max(0) as u64;
                entry.cloud_file_count += 1;
            }
        }
    }

    for l in &local_scan.entries {
        if l.item_type == ItemType::Folder && !l.rel_path.contains('/') {
            let entry = map.entry(l.rel_path.clone()).or_default();
            if entry.rel_path.is_empty() {
                entry.rel_path = l.rel_path.clone();
            }
            entry.exists_locally = true;
        } else if l.item_type == ItemType::File {
            if let Some((top, _)) = l.rel_path.split_once('/') {
                let entry = map.entry(top.to_string()).or_default();
                if entry.rel_path.is_empty() {
                    entry.rel_path = top.to_string();
                }
                entry.exists_locally = true;
                entry.local_bytes += l.size;
                entry.local_file_count += 1;
            }
        }
    }

    let mut summaries: Vec<SubfolderDiskSummary> = map
        .into_values()
        .map(|acc| SubfolderDiskSummary {
            name: acc.rel_path.clone(),
            rel_path: acc.rel_path,
            box_folder_id: acc.box_folder_id,
            local_bytes: acc.local_bytes,
            local_file_count: acc.local_file_count,
            cloud_bytes: acc.cloud_bytes,
            cloud_file_count: acc.cloud_file_count,
            exists_locally: acc.exists_locally,
        })
        .collect();

    summaries.sort_by(|a, b| {
        b.local_bytes
            .cmp(&a.local_bytes)
            .then_with(|| b.cloud_bytes.cmp(&a.cloud_bytes))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    Ok(summaries)
}
