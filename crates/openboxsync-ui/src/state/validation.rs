//! Path expansion, sync/cache path validation, root nesting queries, and recovery issue descriptions.

use openboxsync_core::db::SyncMode;
use openboxsync_core::ignore::is_builtin_local_ignored_name;
use openboxsync_core::ipc::RootStatusSummary;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{
    active_openboxsync_fuse_mounts, is_path_inside, is_path_inside_with_fuse_mounts,
    is_strict_subpath_with_fuse_mounts, normalize_lexical_path, paths_overlap_resolved,
    resolve_existing_prefix_with_fuse_mounts, sync_root_paths_conflict_with_fuse_mounts,
    RecoveryIssue, LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME,
};
use std::cell::OnceCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Returns `true` when `err` indicates a read-only IPC timeout (`IpcError::Timeout`), meaning
/// the daemon socket IS alive but did not answer before the read deadline.
pub fn is_daemon_timeout_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("ipc request timed out")
        || lower.contains("timed out")
        || lower.contains("did not answer in time")
}

/// Returns `true` when `err` indicates an in-flight background mutation (`IpcError::StillWorking`),
/// meaning the daemon accepted the request and is calmly finishing it in the background.
pub fn is_daemon_still_working_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("is still working on this")
        || lower.contains("still working on this in the background")
}

/// Returns `true` when `err` indicates that the local OpenBoxSync daemon IPC socket is
/// genuinely stopped or unreachable (excluding timeouts where the daemon is alive and busy).
pub fn is_daemon_socket_down_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("daemon socket not available")
        || lower.contains("no such file or directory")
        || lower.contains("system cannot find the file")
        || lower.contains("connection refused")
        || lower.contains("daemon closed ipc connection")
        || lower.contains("broken pipe")
}

/// Returns `true` when `err` indicates that the local OpenBoxSync daemon IPC socket is
/// unreachable, busy/timing out on a background poll, or still starting up (rather than an
/// application-level daemon validation error).
pub fn is_daemon_unreachable_error(err: &str) -> bool {
    is_daemon_socket_down_error(err)
        || is_daemon_timeout_error(err)
        || is_daemon_still_working_error(err)
}

/// Expands leading `"~"` or `"~/..."` (and `"~\\..."`) against the real OS user home directory
/// (never `.AppImage.home`) so user-typed paths resolve cleanly before validation and IPC calls.
pub fn expand_tilde_ui_path(raw: &str, real_home: Option<&Path>) -> String {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(home) = real_home {
            return home.display().to_string();
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = real_home {
            let clean = rest.trim_start_matches(['/', '\\']);
            return if clean.is_empty() {
                home.display().to_string()
            } else {
                home.join(clean).display().to_string()
            };
        }
    }
    trimmed.to_string()
}

pub fn expand_tilde_ui_path_default(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        let home = openboxsync_core::paths::RealUserHome::resolve().ok();
        return expand_tilde_ui_path(trimmed, home.as_ref().map(|h| h.path()));
    }
    trimmed.to_string()
}

pub fn format_bytes(bytes: i64) -> String {
    if bytes < 0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub fn validate_sync_path_not_in_state_root(
    candidate: &str,
    state_root: &Path,
) -> Result<(), String> {
    let expanded = expand_tilde_ui_path_default(candidate);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return Err("Folder path cannot be empty.".to_string());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        #[cfg(windows)]
        return Err("Please provide an absolute path (e.g. C:\\Users\\user\\Box).".to_string());
        #[cfg(not(windows))]
        return Err("Please provide an absolute Linux path (e.g. /home/user/Box).".to_string());
    }
    if is_path_inside(path, state_root) {
        return Err(format!(
            "Sync data must NOT be placed inside the portable state directory ({}).",
            state_root.display()
        ));
    }
    Ok(())
}

/// Validates a user-selected `OnlineOnly` hydration cache directory in UI:
/// permits `<state_root>/hydration-cache` (portable default), while forbidding `<state_root>` itself,
/// reserved `<state_root>/{auth,logs,tmp,state.sqlite,run.sock}`, and any configured sync root.
pub fn validate_hydration_cache_ui_path(
    candidate: &str,
    paths: &AppPaths,
    roots: &[RootStatusSummary],
) -> Result<(), String> {
    let expanded = expand_tilde_ui_path_default(candidate);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return Err("Cache folder path cannot be empty.".to_string());
    }
    let cand = Path::new(trimmed);
    if !cand.is_absolute() {
        #[cfg(windows)]
        return Err("Please provide an absolute path.".to_string());
        #[cfg(not(windows))]
        return Err("Please provide an absolute Linux path.".to_string());
    }
    // Snapshot active FUSE mounts and canonicalize `cand` ONCE for the whole validation pass
    // instead of re-reading `/proc/self/mountinfo` 4x per root.
    let fuse_mounts = active_openboxsync_fuse_mounts();
    let lex_cand = normalize_lexical_path(cand);
    let res_cand = resolve_existing_prefix_with_fuse_mounts(cand, &fuse_mounts);

    let state_root = paths.root();
    if cand == state_root || is_path_inside_with_fuse_mounts(state_root, cand, &fuse_mounts) {
        return Err(format!(
            "Cache path cannot be or enclose the state directory ({}) itself (use `{}` instead).",
            state_root.display(),
            paths.default_hydration_cache_dir().display()
        ));
    }
    for reserved in [
        paths.auth_dir(),
        paths.logs_dir(),
        paths.tmp_dir(),
        paths.db_path(),
        paths.socket_path(),
    ] {
        let lex_res = normalize_lexical_path(&reserved);
        if lex_cand == lex_res
            || lex_cand.starts_with(&lex_res)
            || lex_res.starts_with(&lex_cand)
            || paths_overlap_resolved(
                &lex_cand,
                &res_cand,
                &lex_res,
                &resolve_existing_prefix_with_fuse_mounts(&reserved, &fuse_mounts),
            )
        {
            return Err(format!(
                "Cache path cannot overlap reserved state path `{}`.",
                reserved.display()
            ));
        }
    }
    for root in roots {
        let rp = Path::new(&root.effective_path);
        let lex_rp = normalize_lexical_path(rp);
        if lex_cand == lex_rp
            || lex_cand.starts_with(&lex_rp)
            || lex_rp.starts_with(&lex_cand)
            || paths_overlap_resolved(
                &lex_cand,
                &res_cand,
                &lex_rp,
                &resolve_existing_prefix_with_fuse_mounts(rp, &fuse_mounts),
            )
        {
            return Err(format!(
                "Cache path cannot be inside or enclose synced folder `{}` ({}).",
                root.name, root.effective_path
            ));
        }
    }
    Ok(())
}

pub fn describe_recovery_issue(issue: &RecoveryIssue) -> (&'static str, String) {
    match issue {
        RecoveryIssue::DbIntegrityFailed(lines) => (
            "SQLite Integrity Check Failed",
            format!("Database quick_check reported errors: {}", lines.join("; ")),
        ),
        RecoveryIssue::MachineIdChanged { stored, current } => (
            "New Machine Detected",
            format!(
                "Portable {} moved from machine `{stored}` to `{current}`. \
                 Syncing is paused until you confirm this machine.",
                if cfg!(windows) {
                    "state folder"
                } else {
                    ".AppImage.home"
                }
            ),
        ),
        RecoveryIssue::SyncRootMissing { root_id, path } => (
            "Sync Folder Missing",
            format!(
                "Sync root #{root_id} directory `{}` no longer exists on disk.",
                path.display()
            ),
        ),
        RecoveryIssue::SyncRootUnmounted {
            root_id,
            path,
            other_drive: true,
            ..
        } => (
            "A Different Drive Is Connected",
            format!(
                "Sync root #{root_id} at `{}` was backed up from another drive than the one that is \
                 connected now. Nothing was changed on Box. Connect the old drive again or, if you \
                 replaced it, relink the folder below to go on with the new one.",
                path.display()
            ),
        ),
        RecoveryIssue::SyncRootUnmounted {
            root_id,
            path,
            expected_mount_point,
            ..
        } => (
            "Waiting for Drive / Mount",
            format!(
                "Sync root #{root_id} at `{}` is waiting for `{}` to be mounted. \
                 Syncing will resume automatically once the drive is mounted, or you can relink the folder below.",
                path.display(),
                expected_mount_point
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<unknown>".to_string())
            ),
        ),
        RecoveryIssue::RootMarkerMissing { root_id, path, .. } => (
            "Root Marker (.openboxsync-root) Missing",
            format!(
                "Sync root #{root_id} at `{}` is missing its `.openboxsync-root` (or legacy `.boxsync-root`) safety marker.",
                path.display()
            ),
        ),
        RecoveryIssue::RootMarkerCorrupted {
            root_id,
            path,
            detail,
        } => (
            "Root Marker Corrupted",
            format!(
                "Sync root #{root_id} at `{}` has an unreadable root marker: {detail}",
                path.display()
            ),
        ),
        RecoveryIssue::RootMarkerMismatch {
            root_id,
            path,
            expected_uuid,
            found_uuid,
        } => (
            "Root Marker UUID Mismatch",
            format!(
                "Sync root #{root_id} at `{}` marker UUID `{found_uuid}` does not match expected `{expected_uuid}`.",
                path.display()
            ),
        ),
    }
}

/// Fast bounded check for whether a local directory already exists and contains at least one
/// non-ignored user file or folder (ignoring root markers and Windows/OS/Office clutter).
pub fn dir_has_non_ignored_entries(path: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(path) else {
        return false;
    };
    for entry in rd.take(64).flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return true;
        };
        if name_str == ROOT_MARKER_FILENAME
            || name_str == LEGACY_ROOT_MARKER_FILENAME
            || is_builtin_local_ignored_name(name_str)
        {
            continue;
        }
        return true;
    }
    false
}

fn is_strict_subpath_with_lazy_mounts(
    child: &Path,
    parent: &Path,
    fuse_mounts_cell: &OnceCell<Vec<PathBuf>>,
) -> bool {
    let lex_child = normalize_lexical_path(child);
    let lex_parent = normalize_lexical_path(parent);
    if lex_child == lex_parent {
        return false;
    }
    if lex_child.starts_with(&lex_parent) {
        return true;
    }
    let fuse_mounts = fuse_mounts_cell.get_or_init(active_openboxsync_fuse_mounts);
    is_strict_subpath_with_fuse_mounts(child, parent, fuse_mounts)
}

pub(super) fn find_enclosing_disk_root_summary_with_lazy_mounts<'a>(
    roots: &'a [RootStatusSummary],
    child: &RootStatusSummary,
    fuse_mounts_cell: &OnceCell<Vec<PathBuf>>,
) -> Option<&'a RootStatusSummary> {
    if child.sync_mode != SyncMode::OnlineOnly {
        return None;
    }
    let child_path = Path::new(&child.effective_path);
    roots
        .iter()
        .filter(|r| {
            r.id != child.id
                && r.sync_mode != SyncMode::OnlineOnly
                && is_strict_subpath_with_lazy_mounts(
                    child_path,
                    Path::new(&r.effective_path),
                    fuse_mounts_cell,
                )
        })
        .max_by_key(|r| Path::new(&r.effective_path).components().count())
}

/// Finds the enclosing local disk root (`ActiveTwoWay` or `LowFreqClone`) for a carved-out
/// `OnlineOnly` root summary, if any.
#[cfg(test)]
pub fn find_enclosing_disk_root_summary<'a>(
    roots: &'a [RootStatusSummary],
    child: &RootStatusSummary,
) -> Option<&'a RootStatusSummary> {
    let fuse_mounts_cell = OnceCell::new();
    find_enclosing_disk_root_summary_with_lazy_mounts(roots, child, &fuse_mounts_cell)
}

/// Returns only top-level mount points (excluding nested `OnlineOnly` subfolders carved out inside
/// an enclosing local disk mount point).
pub fn top_level_sync_roots(roots: &[RootStatusSummary]) -> Vec<&RootStatusSummary> {
    let fuse_mounts_cell = OnceCell::new();
    roots
        .iter()
        .filter(|r| {
            find_enclosing_disk_root_summary_with_lazy_mounts(roots, r, &fuse_mounts_cell).is_none()
        })
        .collect()
}

/// Returns all nested carved-out `OnlineOnly` subfolders whose immediate enclosing local disk root
/// is `parent`, sorted cleanly by their relative path inside `parent`.
#[cfg(test)]
pub fn child_online_only_roots<'a>(
    roots: &'a [RootStatusSummary],
    parent: &RootStatusSummary,
) -> Vec<&'a RootStatusSummary> {
    if parent.sync_mode == SyncMode::OnlineOnly {
        return Vec::new();
    }
    let fuse_mounts_cell = OnceCell::new();
    let mut children: Vec<&RootStatusSummary> = roots
        .iter()
        .filter(|r| {
            r.id != parent.id
                && find_enclosing_disk_root_summary_with_lazy_mounts(roots, r, &fuse_mounts_cell)
                    .is_some_and(|p| p.id == parent.id)
        })
        .collect();
    children.sort_by(|a, b| a.effective_path.cmp(&b.effective_path));
    children
}

/// Formats `child`'s path relative to `parent`'s effective path (falling back to `child.name`).
pub fn relative_display_in_parent(parent: &RootStatusSummary, child: &RootStatusSummary) -> String {
    Path::new(&child.effective_path)
        .strip_prefix(Path::new(&parent.effective_path))
        .ok()
        .map(|p| p.display().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| child.name.clone())
}

/// Validates that `candidate` does not illegally overlap other configured roots for `sync_mode`,
/// allowing carved-out `OnlineOnly` roots nested inside their parent disk root (and ignoring a
/// parent disk root's own nested `OnlineOnly` children when relocating the parent).
pub fn validate_sync_path_no_root_overlap_for_mode(
    candidate: &str,
    sync_mode: SyncMode,
    roots: &[RootStatusSummary],
    self_root_id: Option<i64>,
    self_box_folder_id: Option<&str>,
) -> Result<(), String> {
    let expanded = expand_tilde_ui_path_default(candidate);
    let trimmed = expanded.trim();
    let cand_path = Path::new(trimmed);
    let fuse_mounts = active_openboxsync_fuse_mounts();

    let self_root = self_root_id
        .and_then(|rid| roots.iter().find(|r| r.id == rid))
        .or_else(|| {
            self_box_folder_id.and_then(|fid| roots.iter().find(|r| r.box_folder_id == fid))
        });

    let own_nested_online_child_ids: HashSet<i64> = self_root
        .filter(|sr| sr.sync_mode != SyncMode::OnlineOnly)
        .map(|sr| {
            let sr_path = Path::new(&sr.effective_path);
            roots
                .iter()
                .filter(|other| {
                    other.id != sr.id
                        && other.sync_mode == SyncMode::OnlineOnly
                        && is_strict_subpath_with_fuse_mounts(
                            Path::new(&other.effective_path),
                            sr_path,
                            &fuse_mounts,
                        )
                })
                .map(|c| c.id)
                .collect()
        })
        .unwrap_or_default();

    for root in roots {
        if self_root_id == Some(root.id) {
            continue;
        }
        if self_box_folder_id.is_some_and(|fid| fid == root.box_folder_id) {
            continue;
        }
        if own_nested_online_child_ids.contains(&root.id) {
            continue;
        }
        let other_path = Path::new(&root.effective_path);
        if sync_root_paths_conflict_with_fuse_mounts(
            sync_mode,
            cand_path,
            root.sync_mode,
            other_path,
            &fuse_mounts,
        ) {
            return Err(format!(
                "Path overlaps existing sync root `{}` ({}). Choose a separate non-overlapping directory.",
                root.name, root.effective_path
            ));
        }
    }
    Ok(())
}
