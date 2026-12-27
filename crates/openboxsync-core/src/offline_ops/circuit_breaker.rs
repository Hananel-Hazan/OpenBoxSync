use crate::db::{BackupDeletePolicy, DbError, StateStore, SyncMode};
use crate::startup::{effective_sync_root_path, read_root_marker_for_root};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Legacy `app_meta` key storing a single active [`CircuitBreakerReport`] across restarts.
pub const META_CIRCUIT_BREAKER_REPORT_JSON: &str = "circuit_breaker_report_json";
/// Per-root `app_meta` key prefix (`circuit_breaker_report_json:<sync_root_id>`) enabling
/// isolated per-folder mass-deletion pauses without stalling unrelated sync roots.
pub const META_CIRCUIT_BREAKER_REPORT_PREFIX: &str = "circuit_breaker_report_json:";

pub fn circuit_breaker_meta_key(sync_root_id: i64) -> String {
    format!("{META_CIRCUIT_BREAKER_REPORT_PREFIX}{sync_root_id}")
}

/// Summary of missing files grouped by folder inside a tripped mass-delete circuit breaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerFolderSummary {
    pub folder_path: String,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// Detailed persisted report captured when the `> 50` local deletion circuit breaker trips,
/// enabling the GUI/CLI to display exact affected folders/files and resolve them explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerReport {
    pub sync_root_id: i64,
    pub root_name: String,
    pub local_root_path: String,
    pub detected_file_deletes: usize,
    /// Number of remote file deletions already executed in earlier streaming slices of the same
    /// scan before the triggering slice exceeded the remaining safety budget (`0` for single-batch
    /// trips). Used by [`evaluate_persisted_circuit_breaker`] so cumulative streaming pauses are
    /// never falsely cleared as stale when the triggering slice alone holds `<= effective_limit`
    /// remaining missing files.
    #[serde(default)]
    pub already_deleted_before_trip: usize,
    pub total_bytes: u64,
    pub limit: usize,
    pub tripped_at: String,
    #[serde(default)]
    pub topmost_missing_prefixes: Vec<String>,
    #[serde(default)]
    pub folder_summaries: Vec<CircuitBreakerFolderSummary>,
    #[serde(default)]
    pub sample_paths: Vec<String>,
}

/// Loads all persisted active [`CircuitBreakerReport`] entries from SQLite `app_meta`,
/// merging per-root keys (`circuit_breaker_report_json:<root_id>`) with any legacy single key.
pub fn load_circuit_breaker_reports(store: &StateStore) -> Vec<CircuitBreakerReport> {
    let mut by_root: BTreeMap<i64, CircuitBreakerReport> = BTreeMap::new();
    if let Ok(entries) = store.list_meta_by_prefix(META_CIRCUIT_BREAKER_REPORT_PREFIX) {
        for (_, raw) in entries {
            if let Ok(rep) = serde_json::from_str::<CircuitBreakerReport>(&raw) {
                by_root.insert(rep.sync_root_id, rep);
            }
        }
    }
    if let Some(raw) = store
        .get_meta(META_CIRCUIT_BREAKER_REPORT_JSON)
        .ok()
        .flatten()
    {
        if let Ok(rep) = serde_json::from_str::<CircuitBreakerReport>(&raw) {
            by_root.entry(rep.sync_root_id).or_insert(rep);
        }
    }
    by_root.into_values().collect()
}

/// Loads any persisted active [`CircuitBreakerReport`] for a specific `sync_root_id`.
pub fn load_circuit_breaker_report_for_root(
    store: &StateStore,
    sync_root_id: i64,
) -> Option<CircuitBreakerReport> {
    if let Some(raw) = store
        .get_meta(&circuit_breaker_meta_key(sync_root_id))
        .ok()
        .flatten()
    {
        if let Ok(rep) = serde_json::from_str::<CircuitBreakerReport>(&raw) {
            return Some(rep);
        }
    }
    let legacy_raw = store.get_meta(META_CIRCUIT_BREAKER_REPORT_JSON).ok()??;
    let rep = serde_json::from_str::<CircuitBreakerReport>(&legacy_raw).ok()?;
    (rep.sync_root_id == sync_root_id).then_some(rep)
}

/// Loads the first persisted active [`CircuitBreakerReport`] from SQLite `app_meta`.
pub fn load_circuit_breaker_report(store: &StateStore) -> Option<CircuitBreakerReport> {
    load_circuit_breaker_reports(store).into_iter().next()
}

/// Persists an active per-root [`CircuitBreakerReport`] into SQLite `app_meta` so it survives
/// restarts independently of sibling sync roots.
pub fn save_circuit_breaker_report(
    store: &StateStore,
    report: &CircuitBreakerReport,
) -> Result<(), DbError> {
    if let Ok(json) = serde_json::to_string(report) {
        let key = circuit_breaker_meta_key(report.sync_root_id);
        store.set_meta(&key, &json)?;
        // Clean up legacy single-slot key if it referred to this root (or was malformed).
        if let Some(legacy_raw) = store
            .get_meta(META_CIRCUIT_BREAKER_REPORT_JSON)
            .ok()
            .flatten()
        {
            let matches_or_corrupt = serde_json::from_str::<CircuitBreakerReport>(&legacy_raw)
                .map(|r| r.sync_root_id == report.sync_root_id)
                .unwrap_or(true);
            if matches_or_corrupt {
                let _ = store.delete_meta(META_CIRCUIT_BREAKER_REPORT_JSON);
            }
        }
    }
    Ok(())
}

/// Clears a single root's persisted [`CircuitBreakerReport`] from SQLite `app_meta`.
pub fn clear_circuit_breaker_report_for_root(
    store: &StateStore,
    sync_root_id: i64,
) -> Result<(), DbError> {
    let _ = store.delete_meta(&circuit_breaker_meta_key(sync_root_id))?;
    if let Some(legacy_raw) = store
        .get_meta(META_CIRCUIT_BREAKER_REPORT_JSON)
        .ok()
        .flatten()
    {
        let matches_or_corrupt = serde_json::from_str::<CircuitBreakerReport>(&legacy_raw)
            .map(|r| r.sync_root_id == sync_root_id)
            .unwrap_or(true);
        if matches_or_corrupt {
            let _ = store.delete_meta(META_CIRCUIT_BREAKER_REPORT_JSON)?;
        }
    }
    Ok(())
}

/// Clears all persisted [`CircuitBreakerReport`] entries from SQLite `app_meta`.
pub fn clear_circuit_breaker_report(store: &StateStore) -> Result<(), DbError> {
    let _ = store.delete_meta_by_prefix(META_CIRCUIT_BREAKER_REPORT_PREFIX)?;
    let _ = store.delete_meta(META_CIRCUIT_BREAKER_REPORT_JSON)?;
    Ok(())
}

/// Result of re-evaluating a persisted [`CircuitBreakerReport`] against current sync-root state,
/// backup deletion policy, ignore rules, and actual remaining missing tracked files on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircuitBreakerValidity {
    /// No persisted circuit-breaker report exists in SQLite.
    None,
    /// The persisted report is still genuinely active (`remaining_missing_files > effective_limit`,
    /// or the target root is temporarily unmounted so clearing would be unsafe).
    StillActive {
        report: CircuitBreakerReport,
        remaining_missing_files: usize,
        effective_limit: usize,
    },
    /// The persisted report is outdated (e.g. files already deleted/untracked/ignored/restored,
    /// root removed/disabled/Online-Only, or backup delete policy changed to `keep-on-box` or a
    /// higher limit) and should be cleared automatically.
    Stale {
        report: CircuitBreakerReport,
        reason: String,
    },
}

/// Evaluates whether a specific persisted [`CircuitBreakerReport`] is still genuinely active.
///
/// Runs in `O(effective_limit)` bounded keyset batches (`O(1)` memory) and fails safe (returns
/// `StillActive`) whenever the sync root's disk or marker is temporarily unreachable/unmounted.
pub fn evaluate_persisted_circuit_breaker_report(
    store: &StateStore,
    report: CircuitBreakerReport,
    default_limit: usize,
) -> CircuitBreakerValidity {
    let root = match store.get_sync_root(report.sync_root_id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return CircuitBreakerValidity::Stale {
                reason: format!(
                    "Sync folder '{}' (#{}) was removed",
                    report.root_name, report.sync_root_id
                ),
                report,
            };
        }
        Err(_) => {
            return CircuitBreakerValidity::StillActive {
                remaining_missing_files: report.detected_file_deletes,
                effective_limit: report.limit.max(1),
                report,
            };
        }
    };
    if !root.enabled {
        return CircuitBreakerValidity::Stale {
            reason: format!("Sync folder '{}' is disabled", root.name),
            report,
        };
    }
    if root.sync_mode == SyncMode::OnlineOnly {
        return CircuitBreakerValidity::Stale {
            reason: format!("Sync folder '{}' is in Online-Only mode", root.name),
            report,
        };
    }

    let effective_limit = if root.sync_mode == SyncMode::BackupUploadOnly {
        let policy = store
            .get_root_backup_delete_policy(root.id)
            .unwrap_or_default();
        if policy == BackupDeletePolicy::MirrorUnlimited {
            return CircuitBreakerValidity::Stale {
                reason: format!(
                    "Backup folder '{}' is configured to mirror deletes without a file-count limit (unlimited)",
                    root.name
                ),
                report,
            };
        }
        let tracked_count = if matches!(policy, BackupDeletePolicy::MirrorWithSmartGuard { .. }) {
            store.count_tracked_items_for_root(root.id).unwrap_or(0) as usize
        } else {
            0
        };
        match policy.effective_delete_limit(default_limit, tracked_count) {
            None => {
                return CircuitBreakerValidity::Stale {
                    reason: format!(
                        "Backup folder '{}' is configured to keep deleted files on Box",
                        root.name
                    ),
                    report,
                };
            }
            Some(lim) => lim,
        }
    } else {
        default_limit.max(1)
    };

    if report.detected_file_deletes <= effective_limit {
        return CircuitBreakerValidity::Stale {
            reason: format!(
                "Deletion limit on '{}' is now {} (>= {} previously blocked files)",
                root.name, effective_limit, report.detected_file_deletes
            ),
            report,
        };
    }

    // Fail-safe: if the root drive/marker is currently missing or unmounted, NEVER auto-clear a
    // persisted circuit breaker (treat it as still active until the drive reconnects and validates).
    let root_dir = effective_sync_root_path(&root);
    let marker_ok = read_root_marker_for_root(&root, root_dir, store.state_root_dir().as_deref())
        .is_ok_and(|m| m.uuid == root.root_marker_uuid);
    if !marker_ok {
        return CircuitBreakerValidity::StillActive {
            remaining_missing_files: report.detected_file_deletes,
            effective_limit,
            report,
        };
    }

    let Ok(base_ignore) = store.load_root_ignore_filter(root.id, root_dir) else {
        return CircuitBreakerValidity::StillActive {
            remaining_missing_files: report.detected_file_deletes,
            effective_limit,
            report,
        };
    };

    // For cumulative streaming backup trips where `already_deleted_before_trip` files were already
    // deleted in earlier slices of the same scan, only the remaining budget needs to be exceeded
    // by still-missing files under `topmost_missing_prefixes` for the safety guard to remain active.
    let prior_deleted = report.already_deleted_before_trip;
    let remaining_budget = effective_limit.saturating_sub(prior_deleted);
    let stop_at = remaining_budget.saturating_add(1);

    match store.count_missing_non_ignored_tracked_files_capped(
        root.id,
        root_dir,
        &report.topmost_missing_prefixes,
        &base_ignore,
        stop_at,
    ) {
        Ok(0) => CircuitBreakerValidity::Stale {
            reason: format!("No missing tracked files remain in '{}'", root.name),
            report,
        },
        Ok(remaining_missing)
            if prior_deleted.saturating_add(remaining_missing) <= effective_limit =>
        {
            CircuitBreakerValidity::Stale {
                reason: format!(
                    "Only {} missing tracked file(s) remain in '{}' (limit {effective_limit})",
                    prior_deleted.saturating_add(remaining_missing),
                    root.name
                ),
                report,
            }
        }
        Ok(remaining_missing) => CircuitBreakerValidity::StillActive {
            remaining_missing_files: remaining_missing,
            effective_limit,
            report,
        },
        Err(_) => CircuitBreakerValidity::StillActive {
            remaining_missing_files: report.detected_file_deletes,
            effective_limit,
            report,
        },
    }
}

/// Evaluates all persisted per-root [`CircuitBreakerReport`] entries in SQLite.
pub fn evaluate_all_persisted_circuit_breakers(
    store: &StateStore,
    default_limit: usize,
) -> Vec<CircuitBreakerValidity> {
    load_circuit_breaker_reports(store)
        .into_iter()
        .map(|rep| evaluate_persisted_circuit_breaker_report(store, rep, default_limit))
        .collect()
}

/// Evaluates the primary persisted [`CircuitBreakerReport`] in SQLite (backwards-compatible wrapper
/// preferring any still-active report over stale entries).
pub fn evaluate_persisted_circuit_breaker(
    store: &StateStore,
    default_limit: usize,
) -> CircuitBreakerValidity {
    let all = evaluate_all_persisted_circuit_breakers(store, default_limit);
    if let Some(active) = all
        .iter()
        .find(|v| matches!(v, CircuitBreakerValidity::StillActive { .. }))
    {
        return active.clone();
    }
    all.into_iter()
        .next()
        .unwrap_or(CircuitBreakerValidity::None)
}

/// Evaluates all persisted circuit-breaker reports and deletes every outdated one from SQLite.
/// Returns all automatically cleared `(report, reason)` pairs.
pub fn clear_stale_circuit_breaker_reports(
    store: &StateStore,
    default_limit: usize,
) -> Vec<(CircuitBreakerReport, String)> {
    let mut cleared = Vec::new();
    for validity in evaluate_all_persisted_circuit_breakers(store, default_limit) {
        if let CircuitBreakerValidity::Stale { report, reason } = validity {
            let _ = clear_circuit_breaker_report_for_root(store, report.sync_root_id);
            cleared.push((report, reason));
        }
    }
    cleared
}

/// Evaluates any persisted circuit-breaker reports and deletes outdated ones from SQLite.
/// Returns `Some((report, reason))` for the first outdated report that was automatically cleared.
pub fn clear_stale_circuit_breaker_report(
    store: &StateStore,
    default_limit: usize,
) -> Option<(CircuitBreakerReport, String)> {
    clear_stale_circuit_breaker_reports(store, default_limit)
        .into_iter()
        .next()
}
