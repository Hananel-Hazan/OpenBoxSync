use crate::db::{format_utc, ItemType, StateStore, SyncState, TrackedItem};
use crate::platform::rename_with_lock_retry;
use crate::reconciler::{path_depth, LocalSnapshotEntry, ReconcileError, RemoteSnapshotEntry};
use crate::transfers::parse_rfc3339_to_system_time;
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use uuid::Uuid;

use super::types::{AdoptionError, AdoptionLocalMeta, AdoptionRemoteMeta, CASE_RENAME_TEMP_PREFIX};

/// Filesystem abstraction for 2-step case-only directory entry renames so both real `ext4`/`NTFS`/`exFAT`
/// paths and deterministic simulated case-insensitive filesystems can be tested thoroughly.
pub trait CaseRenameFs {
    fn list_entry_names(&self, dir: &Path) -> io::Result<Vec<String>>;
    fn rename_in_dir(&self, dir: &Path, from_name: &str, to_name: &str) -> io::Result<()>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StdCaseRenameFs;

impl CaseRenameFs for StdCaseRenameFs {
    fn list_entry_names(&self, dir: &Path) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if let Some(s) = entry.file_name().to_str() {
                names.push(s.to_string());
            }
        }
        Ok(names)
    }

    fn rename_in_dir(&self, dir: &Path, from_name: &str, to_name: &str) -> io::Result<()> {
        rename_with_lock_retry(&dir.join(from_name), &dir.join(to_name))
    }
}

/// Performs a 2-step case-only rename (`from_name -> .obs-case-tmp-<uuid> -> to_name`) inside `dir`
/// so case changes succeed cleanly on both case-sensitive Linux filesystems (`ext4`, `btrfs`, `xfs`)
/// and case-insensitive mounts (`NTFS`, `exFAT`, `vfat`, `CIFS`). Rolls back automatically if step 2 fails.
pub fn rename_case_two_step(dir: &Path, from_name: &str, to_name: &str) -> io::Result<bool> {
    rename_case_two_step_with_fs(&StdCaseRenameFs, dir, from_name, to_name)
}

pub fn rename_case_two_step_with_fs<F: CaseRenameFs>(
    fs_ops: &F,
    dir: &Path,
    from_name: &str,
    to_name: &str,
) -> io::Result<bool> {
    let entries = fs_ops.list_entry_names(dir)?;
    if entries.iter().any(|n| n == to_name)
        && (from_name == to_name || !entries.iter().any(|n| n == from_name))
    {
        return Ok(false);
    }

    let actual_from = if let Some(exact) = entries.iter().find(|n| n.as_str() == from_name) {
        exact.clone()
    } else if let Some(ci) = entries
        .iter()
        .find(|n| n.to_lowercase() == to_name.to_lowercase())
    {
        if ci == to_name {
            return Ok(false);
        }
        ci.clone()
    } else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "cannot find `{from_name}` inside {} for 2-step case rename to `{to_name}`",
                dir.display()
            ),
        ));
    };

    if actual_from == to_name {
        return Ok(false);
    }

    // Never silently overwrite an already-existing distinct sibling entry (e.g. a case-colliding
    // file on case-sensitive Linux filesystems where both `Report.PDF` and `report.pdf` exist!).
    if entries.iter().any(|n| n == to_name) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing 2-step case rename `{actual_from}` -> `{to_name}` inside {} because `{to_name}` already exists as a distinct sibling",
                dir.display()
            ),
        ));
    }

    let tmp_name = loop {
        let candidate = format!("{CASE_RENAME_TEMP_PREFIX}{}", Uuid::new_v4());
        if !entries
            .iter()
            .any(|n| n.eq_ignore_ascii_case(candidate.as_str()))
        {
            break candidate;
        }
    };

    fs_ops.rename_in_dir(dir, &actual_from, &tmp_name)?;
    if let Err(err) = fs_ops.rename_in_dir(dir, &tmp_name, to_name) {
        let _ = fs_ops.rename_in_dir(dir, &tmp_name, &actual_from);
        return Err(err);
    }

    Ok(true)
}

pub(super) fn map_reconcile_err(err: ReconcileError) -> AdoptionError {
    match err {
        ReconcileError::Cancelled => AdoptionError::Cancelled,
        other => AdoptionError::Reconcile(other),
    }
}

/// Preserves the scan-verified `mtime_ns` (and `size`) when persisting a zero-transfer matched
/// file into `tracked_items` so any post-scan in-place edit keeping the same byte size is still
/// detected as dirty by the next reconcile instead of being silently swallowed.
pub(super) fn preserve_verified_mtime(
    fresh_snap: &mut LocalSnapshotEntry,
    scanned: &AdoptionLocalMeta,
) {
    fresh_snap.mtime_ns = scanned.mtime_ns;
    fresh_snap.size = scanned.size;
}

pub(super) fn upsert_remote_only_baseline_for_rejected_update(
    store: &StateStore,
    root_id: i64,
    parent_id: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<(), AdoptionError> {
    store.upsert_tracked_item(&TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id: root_id,
        parent_box_id: remote
            .parent_box_id
            .clone()
            .or_else(|| Some(parent_id.to_string())),
        item_type: ItemType::File,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone(),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
        remote_name: None,
    })?;
    Ok(())
}

pub(super) fn parse_rfc3339_unix_secs(raw: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(raw.trim())
        .ok()
        .map(|dt| dt.with_timezone(&Utc).timestamp())
}

pub(super) fn apply_remote_mtime_best_effort(path: &Path, remote: &AdoptionRemoteMeta) {
    let raw_ts = remote
        .content_modified_at
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            remote
                .modified_at
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        });
    if let Some(ts) = raw_ts.and_then(parse_rfc3339_to_system_time) {
        let _ = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.set_modified(ts));
    }
}

pub(super) fn leaf_name(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

pub(super) fn rename_rel_leaf_two_step(
    root_dir: &Path,
    cur_local_rel: &str,
    target_rel: &str,
) -> io::Result<bool> {
    let from_leaf = leaf_name(cur_local_rel);
    let to_leaf = leaf_name(target_rel);
    let parent_dir = match target_rel.rsplit_once('/') {
        Some((parent_rel, _)) => root_dir.join(parent_rel),
        None => root_dir.to_path_buf(),
    };
    rename_case_two_step(&parent_dir, from_leaf, to_leaf)
}

pub(super) fn record_folder_rename(
    folder_renames: &mut Vec<(String, String)>,
    orig_local_rel: &str,
    new_rel: &str,
) {
    folder_renames.push((orig_local_rel.to_string(), new_rel.to_string()));
    folder_renames.sort_by_key(|(orig, _)| std::cmp::Reverse(path_depth(orig)));
}

pub(super) fn remap_rel_after_folder_renames(
    orig_rel: &str,
    folder_renames: &[(String, String)],
) -> String {
    for (orig_pfx, new_pfx) in folder_renames {
        if orig_rel == orig_pfx {
            return new_pfx.clone();
        }
        if let Some(tail) = orig_rel
            .strip_prefix(orig_pfx.as_str())
            .and_then(|s| s.strip_prefix('/'))
        {
            return format!("{new_pfx}/{tail}");
        }
    }
    orig_rel.to_string()
}

pub(super) fn collect_ancestor_prefixes(rel_path: &str, out: &mut HashSet<String>) {
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return;
    }
    let mut accum = String::new();
    for seg in &parts[..parts.len() - 1] {
        accum = if accum.is_empty() {
            (*seg).to_string()
        } else {
            format!("{accum}/{seg}")
        };
        out.insert(accum.clone());
    }
}

pub(super) fn is_strict_descendant(rel_path: &str, prefix: &str) -> bool {
    rel_path
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub(super) fn strict_under_any(rel_path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pfx| is_strict_descendant(rel_path, pfx))
}

pub(super) fn under_any(rel_path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pfx| rel_path == pfx || is_strict_descendant(rel_path, pfx))
}
