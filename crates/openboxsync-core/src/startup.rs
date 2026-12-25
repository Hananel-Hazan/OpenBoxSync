use crate::auth::AuthProvider;
use crate::db::{
    format_utc, root_volume_uuid_key, DbError, ItemType, NewSyncRoot, StateStore, SyncMode,
    SyncRoot, SyncState, TrackedItem, ACTIVITY_LOG_MAX_ROWS,
};
#[cfg(unix)]
use crate::paths::sanitize_host_command_env;
use crate::paths::{ensure_dir_0700, write_file_atomic_preserve_dir, AppPaths, RealUserHome};
#[cfg(target_os = "linux")]
use crate::platform::FuseConnection;
use crate::platform::{
    file_identity_for_path, metadata_device_id, read_host_machine_id_platform,
    remove_file_with_lock_retry, rename_with_lock_retry, to_os_fs_path, volume_uuid,
};
use crate::reconciler::clear_backup_scan_checkpoint;
use crate::transfers::metadata_mtime_ns;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use thiserror::Error;
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;

pub const ROOT_MARKER_FILENAME: &str = ".openboxsync-root";
pub const LEGACY_ROOT_MARKER_FILENAME: &str = ".boxsync-root";
pub const FUSE_OPENBOXSYNC_FSTYPE: &str = "fuse.openboxsync";
pub const DEFAULT_STALE_BOXPART_AGE: Duration = Duration::from_secs(24 * 60 * 60);
pub const EMBEDDED_APP_ICON_SVG: &str = include_str!("../../../assets/openboxsync.svg");
pub const STATE_ICON_FILENAME: &str = "openboxsync.svg";

#[derive(Debug, Error)]
pub enum StartupError {
    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Error)]
pub enum MarkerError {
    #[error("root marker `.openboxsync-root` (or legacy `.boxsync-root`) is missing")]
    Missing,

    #[error("root marker is invalid: {0}")]
    Invalid(String),

    #[error("I/O error reading root marker: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootMarker {
    pub version: u32,
    pub uuid: String,
    pub box_folder_id: String,
    pub created_at: String,
}

impl RootMarker {
    pub fn new(box_folder_id: impl Into<String>) -> Self {
        Self {
            version: 1,
            uuid: Uuid::new_v4().to_string(),
            box_folder_id: box_folder_id.into(),
            created_at: format_utc(Utc::now()),
        }
    }

    /// The marker of a folder that is synced already.
    pub fn of(root: &SyncRoot) -> Self {
        Self {
            uuid: root.root_marker_uuid.clone(),
            ..Self::new(root.box_folder_id.clone())
        }
    }
}

/// Atomically writes `.openboxsync-root` inside `root_dir` without altering `root_dir`'s permissions.
pub fn write_root_marker(root_dir: &Path, marker: &RootMarker) -> io::Result<PathBuf> {
    let marker_path = root_dir.join(ROOT_MARKER_FILENAME);
    let json = serde_json::to_vec_pretty(marker)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_file_atomic_preserve_dir(&marker_path, &json, 0o600)?;
    Ok(marker_path)
}

/// Reads and validates `.openboxsync-root` inside `root_dir`, falling back seamlessly
/// to legacy `.boxsync-root` when `.openboxsync-root` is not present.
pub fn read_root_marker(root_dir: &Path) -> Result<RootMarker, MarkerError> {
    let primary_path = root_dir.join(ROOT_MARKER_FILENAME);
    let raw = match fs::read(&primary_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let legacy_path = root_dir.join(LEGACY_ROOT_MARKER_FILENAME);
            match fs::read(&legacy_path) {
                Ok(bytes) => bytes,
                Err(le) if le.kind() == io::ErrorKind::NotFound => {
                    return Err(MarkerError::Missing)
                }
                Err(le) => return Err(MarkerError::Io(le)),
            }
        }
        Err(e) => return Err(MarkerError::Io(e)),
    };

    let marker: RootMarker =
        serde_json::from_slice(&raw).map_err(|e| MarkerError::Invalid(e.to_string()))?;
    if marker.uuid.trim().is_empty() {
        return Err(MarkerError::Invalid("empty uuid".to_string()));
    }
    if marker.version == 0 {
        return Err(MarkerError::Invalid("version must be >= 1".to_string()));
    }
    Ok(marker)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedBackupMarker {
    pub version: u32,
    pub uuid: String,
    pub box_folder_id: String,
    pub local_path: String,
    pub created_at: String,
}

/// Returns `<state_root>/backup-markers/<uuid>.json` used by `BackupUploadOnly` roots so read-only
/// local source directories are never written to.
pub fn detached_backup_marker_path(state_root: &Path, uuid: &str) -> PathBuf {
    let safe_uuid: String = uuid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    state_root
        .join("backup-markers")
        .join(format!("{safe_uuid}.json"))
}

/// Writes `<state_root>/backup-markers/<uuid>.json` (`0600`) inside `<state_root>/backup-markers/` (`0700`).
pub fn write_detached_backup_marker(
    state_root: &Path,
    root_dir: &Path,
    marker: &RootMarker,
) -> io::Result<PathBuf> {
    let markers_dir = state_root.join("backup-markers");
    ensure_dir_0700(&markers_dir)?;
    let path = detached_backup_marker_path(state_root, &marker.uuid);
    let payload = DetachedBackupMarker {
        version: marker.version,
        uuid: marker.uuid.clone(),
        box_folder_id: marker.box_folder_id.clone(),
        local_path: root_dir.to_string_lossy().into_owned(),
        created_at: marker.created_at.clone(),
    };
    let json = serde_json::to_vec_pretty(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_file_atomic_preserve_dir(&path, &json, 0o600)?;
    Ok(path)
}

/// Best-effort cleanup of `<state_root>/backup-markers/<uuid>.json` when a root is removed.
pub fn remove_detached_backup_marker(state_root: &Path, uuid: &str) {
    let path = detached_backup_marker_path(state_root, uuid);
    let _ = fs::remove_file(path);
}

/// Indicates whether a validated root identity marker came from an on-disk
/// `.openboxsync-root` (or legacy `.boxsync-root`) file inside the sync root directory
/// or from a host-side detached JSON record under `<state_root>/backup-markers/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMarkerSource {
    OnDisk,
    Detached,
}

/// Reads and validates a root's identity marker along with its [`RootMarkerSource`]:
/// - For `ActiveTwoWay`, `LowFreqClone`, and `OnlineOnly` roots, reads `.openboxsync-root` inside `root_dir` (`OnDisk`).
/// - For `BackupUploadOnly` roots, checks `.openboxsync-root` if already present (`OnDisk`), and otherwise
///   validates `<state_root>/backup-markers/<uuid>.json` against `root_dir` with zero writes to `root_dir` (`Detached`).
pub fn read_root_marker_for_root_with_source(
    root: &SyncRoot,
    root_dir: &Path,
    state_root: Option<&Path>,
) -> Result<(RootMarker, RootMarkerSource), MarkerError> {
    if root.sync_mode != SyncMode::BackupUploadOnly {
        return read_root_marker(root_dir).map(|m| (m, RootMarkerSource::OnDisk));
    }

    match read_root_marker(root_dir) {
        Ok(m) => return Ok((m, RootMarkerSource::OnDisk)),
        Err(MarkerError::Invalid(d)) => return Err(MarkerError::Invalid(d)),
        Err(MarkerError::Missing | MarkerError::Io(_)) => {}
    }

    let Some(sr) = state_root else {
        return Ok((
            RootMarker {
                version: 1,
                uuid: root.root_marker_uuid.clone(),
                box_folder_id: root.box_folder_id.clone(),
                created_at: root.created_at.clone(),
            },
            RootMarkerSource::Detached,
        ));
    };

    let detached_path = detached_backup_marker_path(sr, &root.root_marker_uuid);
    let raw = match fs::read(&detached_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(MarkerError::Missing),
        Err(e) => return Err(MarkerError::Io(e)),
    };
    let detached: DetachedBackupMarker =
        serde_json::from_slice(&raw).map_err(|e| MarkerError::Invalid(e.to_string()))?;
    if detached.uuid.trim().is_empty() {
        return Err(MarkerError::Invalid("empty uuid".to_string()));
    }
    if detached.version == 0 {
        return Err(MarkerError::Invalid("version must be >= 1".to_string()));
    }
    let recorded = Path::new(&detached.local_path);
    let same_lex = normalize_lexical_path(recorded) == normalize_lexical_path(root_dir);
    let same_res = resolve_existing_prefix(recorded) == resolve_existing_prefix(root_dir);
    if !same_lex && !same_res {
        return Err(MarkerError::Invalid(format!(
            "detached backup marker path '{}' does not match '{}'",
            detached.local_path,
            root_dir.display()
        )));
    }
    Ok((
        RootMarker {
            version: detached.version,
            uuid: detached.uuid,
            box_folder_id: detached.box_folder_id,
            created_at: detached.created_at,
        },
        RootMarkerSource::Detached,
    ))
}

/// Reads and validates a root's identity marker:
/// - For `ActiveTwoWay`, `LowFreqClone`, and `OnlineOnly` roots, reads `.openboxsync-root` inside `root_dir`.
/// - For `BackupUploadOnly` roots, checks `.openboxsync-root` if already present, and otherwise
///   validates `<state_root>/backup-markers/<uuid>.json` against `root_dir` with zero writes to `root_dir`.
pub fn read_root_marker_for_root(
    root: &SyncRoot,
    root_dir: &Path,
    state_root: Option<&Path>,
) -> Result<RootMarker, MarkerError> {
    read_root_marker_for_root_with_source(root, root_dir, state_root).map(|(m, _)| m)
}

/// Whether the folder is certainly no longer there, or is another one now (including a swapped
/// backup drive whose permanent volume UUID no longer matches). A drive that cannot be read is no
/// answer.
pub fn is_folder_gone(store: &StateStore, root: &SyncRoot, state_root: Option<&Path>) -> bool {
    let dir = effective_sync_root_path(root);
    match fs::metadata(to_os_fs_path(dir)) {
        Ok(found) if found.is_dir() => {}
        Ok(_) => return true,
        Err(err) => {
            return matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            )
        }
    }
    match read_root_marker_for_root_with_source(root, dir, state_root) {
        Ok((marker, source)) => {
            if marker.uuid != root.root_marker_uuid {
                return true;
            }
            if source == RootMarkerSource::Detached {
                return matches!(drive_identity(store, root, dir), Ok(DriveIdentity::Other));
            }
            false
        }
        Err(MarkerError::Missing | MarkerError::Invalid(_)) => true,
        Err(MarkerError::Io(_)) => false,
    }
}

/// Call it before a backup becomes a folder that also receives changes. Nothing is written into the
/// folder of a backup, so its marker is kept elsewhere, but all other modes need it in the folder.
pub fn bring_marker_into_folder(
    store: &StateStore,
    root: &SyncRoot,
    new_mode: SyncMode,
    state_root: &Path,
    mounts: &MountTable,
) -> io::Result<()> {
    if root.sync_mode != SyncMode::BackupUploadOnly || new_mode == SyncMode::BackupUploadOnly {
        return Ok(());
    }
    let dir = effective_sync_root_path(root);
    if is_root_mount_missing(root, dir, mounts) || is_folder_gone(store, root, Some(state_root)) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{} is not there or its drive is not connected. Bring it back first, then change how it is synced.",
                dir.display()
            ),
        ));
    }
    match read_root_marker(dir) {
        Ok(marker) if marker.uuid == root.root_marker_uuid => Ok(()),
        Ok(marker) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} already carries another synced folder's marker ({} != expected {})",
                dir.display(),
                marker.uuid,
                root.root_marker_uuid
            ),
        )),
        Err(MarkerError::Missing) => write_root_marker(dir, &RootMarker::of(root)).map(|_| ()),
        Err(err) => Err(io::Error::other(err)),
    }
}

/// Returns the effective on-disk directory for a `SyncRoot` (`local_override_path` if set, else `local_path`).
pub fn effective_sync_root_path(root: &SyncRoot) -> &Path {
    root.local_override_path
        .as_deref()
        .map(Path::new)
        .unwrap_or_else(|| Path::new(&root.local_path))
}

/// Pure in-memory overlap test given already-computed lexical and canonicalized prefixes.
pub fn paths_overlap_resolved(lex_a: &Path, res_a: &Path, lex_b: &Path, res_b: &Path) -> bool {
    lex_a == lex_b
        || lex_a.starts_with(lex_b)
        || lex_b.starts_with(lex_a)
        || res_a == res_b
        || res_a.starts_with(res_b)
        || res_b.starts_with(res_a)
}

/// Returns `true` if `candidate` is equal to or nested inside `container` using a caller-supplied
/// `fuse_mounts` snapshot (checks fast lexical prefix first before issuing any `canonicalize` call).
pub fn is_path_inside_with_fuse_mounts(
    candidate: &Path,
    container: &Path,
    fuse_mounts: &[PathBuf],
) -> bool {
    let lex_candidate = normalize_lexical_path(candidate);
    let lex_container = normalize_lexical_path(container);
    if lex_candidate == lex_container || lex_candidate.starts_with(&lex_container) {
        return true;
    }
    let norm_candidate = resolve_existing_prefix_with_fuse_mounts(candidate, fuse_mounts);
    let norm_container = resolve_existing_prefix_with_fuse_mounts(container, fuse_mounts);
    norm_candidate == norm_container || norm_candidate.starts_with(&norm_container)
}

/// Returns `true` if `candidate` is equal to or nested inside `container` (lexical + canonical check).
pub fn is_path_inside(candidate: &Path, container: &Path) -> bool {
    let lex_candidate = normalize_lexical_path(candidate);
    let lex_container = normalize_lexical_path(container);
    if lex_candidate == lex_container || lex_candidate.starts_with(&lex_container) {
        return true;
    }
    let fuse_mounts = active_openboxsync_fuse_mounts();
    let norm_candidate = resolve_existing_prefix_with_fuse_mounts(candidate, &fuse_mounts);
    let norm_container = resolve_existing_prefix_with_fuse_mounts(container, &fuse_mounts);
    norm_candidate == norm_container || norm_candidate.starts_with(&norm_container)
}

/// Returns `true` when `a` and `b` are the same directory or either one is nested inside the other,
/// reusing a caller-supplied `fuse_mounts` snapshot and resolving each path at most once.
pub fn paths_overlap_with_fuse_mounts(a: &Path, b: &Path, fuse_mounts: &[PathBuf]) -> bool {
    let lex_a = normalize_lexical_path(a);
    let lex_b = normalize_lexical_path(b);
    if lex_a == lex_b || lex_a.starts_with(&lex_b) || lex_b.starts_with(&lex_a) {
        return true;
    }
    let res_a = resolve_existing_prefix_with_fuse_mounts(a, fuse_mounts);
    let res_b = resolve_existing_prefix_with_fuse_mounts(b, fuse_mounts);
    res_a == res_b || res_a.starts_with(&res_b) || res_b.starts_with(&res_a)
}

/// Returns `true` when `a` and `b` are the same directory or either one is nested inside the other.
pub fn paths_overlap(a: &Path, b: &Path) -> bool {
    let lex_a = normalize_lexical_path(a);
    let lex_b = normalize_lexical_path(b);
    if lex_a == lex_b || lex_a.starts_with(&lex_b) || lex_b.starts_with(&lex_a) {
        return true;
    }
    let fuse_mounts = active_openboxsync_fuse_mounts();
    let res_a = resolve_existing_prefix_with_fuse_mounts(a, &fuse_mounts);
    let res_b = resolve_existing_prefix_with_fuse_mounts(b, &fuse_mounts);
    res_a == res_b || res_a.starts_with(&res_b) || res_b.starts_with(&res_a)
}

/// Returns `true` when `child` is strictly nested inside `parent` (never equal to `parent`),
/// reusing a caller-supplied `fuse_mounts` snapshot.
pub fn is_strict_subpath_with_fuse_mounts(
    child: &Path,
    parent: &Path,
    fuse_mounts: &[PathBuf],
) -> bool {
    let lex_child = normalize_lexical_path(child);
    let lex_parent = normalize_lexical_path(parent);
    if lex_child == lex_parent {
        return false;
    }
    if lex_child.starts_with(&lex_parent) {
        return true;
    }
    let res_child = resolve_existing_prefix_with_fuse_mounts(child, fuse_mounts);
    let res_parent = resolve_existing_prefix_with_fuse_mounts(parent, fuse_mounts);
    res_child != res_parent && res_child.starts_with(&res_parent)
}

/// Returns `true` when `child` is strictly nested inside `parent` (never equal to `parent`).
pub fn is_strict_subpath(child: &Path, parent: &Path) -> bool {
    let lex_child = normalize_lexical_path(child);
    let lex_parent = normalize_lexical_path(parent);
    if lex_child == lex_parent {
        return false;
    }
    if lex_child.starts_with(&lex_parent) {
        return true;
    }
    let fuse_mounts = active_openboxsync_fuse_mounts();
    let res_child = resolve_existing_prefix_with_fuse_mounts(child, &fuse_mounts);
    let res_parent = resolve_existing_prefix_with_fuse_mounts(parent, &fuse_mounts);
    res_child != res_parent && res_child.starts_with(&res_parent)
}

/// Batch-friendly variant of [`sync_root_paths_conflict`] reusing a single `fuse_mounts` snapshot
/// and resolving each path at most once.
pub fn sync_root_paths_conflict_with_fuse_mounts(
    candidate_mode: SyncMode,
    candidate_path: &Path,
    other_mode: SyncMode,
    other_path: &Path,
    fuse_mounts: &[PathBuf],
) -> bool {
    let lex_cand = normalize_lexical_path(candidate_path);
    let lex_other = normalize_lexical_path(other_path);
    if lex_cand == lex_other {
        return true;
    }

    let lex_overlap = lex_cand.starts_with(&lex_other) || lex_other.starts_with(&lex_cand);
    let res_cand = resolve_existing_prefix_with_fuse_mounts(candidate_path, fuse_mounts);
    let res_other = resolve_existing_prefix_with_fuse_mounts(other_path, fuse_mounts);
    let res_overlap = res_cand == res_other
        || res_cand.starts_with(&res_other)
        || res_other.starts_with(&res_cand);

    if !lex_overlap && !res_overlap {
        return false;
    }
    if res_cand == res_other {
        return true;
    }

    let cand_strictly_inside_other =
        lex_cand.starts_with(&lex_other) || res_cand.starts_with(&res_other);
    let candidate_is_carved_child = candidate_mode == SyncMode::OnlineOnly
        && matches!(other_mode, SyncMode::ActiveTwoWay | SyncMode::LowFreqClone)
        && cand_strictly_inside_other;
    !candidate_is_carved_child
}

/// Returns `true` when registering or placing a `SyncRoot` with `(candidate_mode, candidate_path)`
/// conflicts with an existing `SyncRoot` `(other_mode, other_path)`.
///
/// Policy:
/// - Identical paths always conflict.
/// - Disk-vs-disk (`ActiveTwoWay`/`LowFreqClone`) overlap is ALWAYS forbidden.
/// - `OnlineOnly`-vs-`OnlineOnly` overlap is ALWAYS forbidden (no FUSE-inside-FUSE).
/// - A disk root inside an `OnlineOnly` root is ALWAYS forbidden.
/// - A new disk root enclosing an unrelated existing `OnlineOnly` root is forbidden.
/// - ONLY a strict child `OnlineOnly` carve-out nested inside an `ActiveTwoWay` or `LowFreqClone`
///   parent root is permitted.
pub fn sync_root_paths_conflict(
    candidate_mode: SyncMode,
    candidate_path: &Path,
    other_mode: SyncMode,
    other_path: &Path,
) -> bool {
    let fuse_mounts = active_openboxsync_fuse_mounts();
    sync_root_paths_conflict_with_fuse_mounts(
        candidate_mode,
        candidate_path,
        other_mode,
        other_path,
        &fuse_mounts,
    )
}

fn path_depth_key(path: &Path) -> (usize, usize) {
    let norm = normalize_lexical_path(path);
    (norm.components().count(), norm.as_os_str().len())
}

/// Sorts `SyncRoot`s **deepest-first** (most path components first, then longest path) so nested
/// child mounts are always unmounted or inspected before enclosing parent directories.
pub fn sort_roots_deepest_first(roots: &mut [SyncRoot]) {
    roots.sort_by(|a, b| {
        let ka = path_depth_key(effective_sync_root_path(a));
        let kb = path_depth_key(effective_sync_root_path(b));
        kb.cmp(&ka).then_with(|| b.id.cmp(&a.id))
    });
}

/// Returns all `OnlineOnly` `SyncRoot`s strictly nested inside `parent_root`'s effective path,
/// ordered **deepest-first**.
pub fn nested_online_only_children(roots: &[SyncRoot], parent_root: &SyncRoot) -> Vec<SyncRoot> {
    if !matches!(
        parent_root.sync_mode,
        SyncMode::ActiveTwoWay | SyncMode::LowFreqClone
    ) {
        return Vec::new();
    }
    let parent_eff = effective_sync_root_path(parent_root);
    let mut children: Vec<SyncRoot> = roots
        .iter()
        .filter(|r| {
            r.id != parent_root.id
                && r.sync_mode == SyncMode::OnlineOnly
                && is_strict_subpath(effective_sync_root_path(r), parent_eff)
        })
        .cloned()
        .collect();
    sort_roots_deepest_first(&mut children);
    children
}

/// Finds the deepest enclosing disk (`ActiveTwoWay` or `LowFreqClone`) `SyncRoot` strictly
/// containing `child_path`, if any.
pub fn find_enclosing_disk_root(roots: &[SyncRoot], child_path: &Path) -> Option<SyncRoot> {
    roots
        .iter()
        .filter(|r| {
            matches!(r.sync_mode, SyncMode::ActiveTwoWay | SyncMode::LowFreqClone)
                && is_strict_subpath(child_path, effective_sync_root_path(r))
        })
        .max_by_key(|r| path_depth_key(effective_sync_root_path(r)))
        .cloned()
}

/// Computes the clean relative path from `parent_dir` to strictly-nested `child_dir`
/// without calling `fs::canonicalize` inside active FUSE mounts.
pub fn relative_subpath_str(parent_dir: &Path, child_dir: &Path) -> Option<String> {
    let lex_parent = normalize_lexical_path(parent_dir);
    let lex_child = normalize_lexical_path(child_dir);
    let rel = lex_child.strip_prefix(&lex_parent).ok().or_else(|| {
        let res_parent = resolve_existing_prefix(parent_dir);
        let res_child = resolve_existing_prefix(child_dir);
        res_child.strip_prefix(&res_parent).ok().map(|_| {
            // Recompute below cleanly if lexical didn't match.
            Path::new("")
        })
    });
    let rel_path = if let Ok(r) = lex_child.strip_prefix(&lex_parent) {
        r.to_path_buf()
    } else if rel.is_some() {
        let res_parent = resolve_existing_prefix(parent_dir);
        let res_child = resolve_existing_prefix(child_dir);
        res_child.strip_prefix(&res_parent).ok()?.to_path_buf()
    } else {
        return None;
    };
    let parts: Vec<&str> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str(),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

pub(crate) fn ensure_path_outside_state_root(
    candidate: &Path,
    app_paths: &AppPaths,
) -> io::Result<()> {
    if is_path_inside(candidate, app_paths.root()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "sync path {} cannot be placed inside state directory {}",
                candidate.display(),
                app_paths.root().display()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn ensure_path_outside_custom_cache_dir(
    candidate: &Path,
    store: &StateStore,
) -> Result<(), StartupError> {
    if let Some(custom_cache) = store.custom_hydration_cache_dir()? {
        if paths_overlap(candidate, &custom_cache) {
            return Err(StartupError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "sync path {} cannot overlap hydration cache directory {}",
                    candidate.display(),
                    custom_cache.display()
                ),
            )));
        }
    }
    Ok(())
}

/// Validates that a proposed `OnlineOnly` hydration cache directory:
/// 1. Is a non-empty absolute path.
/// 2. Does not equal `<state_root>` itself or overlap internal state subdirectories/files
///    (`auth/`, `logs/`, `tmp/`, `state.sqlite`, `run.sock`), while permitting `<state_root>/hydration-cache/`.
/// 3. Never overlaps (neither inside nor enclosing) any configured `SyncRoot`'s local or override path,
///    preventing recursive sync / FUSE / `inotify` loops.
pub fn validate_cache_path_not_in_sync_roots(
    cache_dir: &Path,
    app_paths: &AppPaths,
    roots: &[SyncRoot],
) -> io::Result<()> {
    if cache_dir.as_os_str().is_empty() || !cache_dir.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "hydration cache path '{}' must be an absolute directory path",
                cache_dir.display()
            ),
        ));
    }

    let state_root = app_paths.root();
    if resolve_existing_prefix(cache_dir) == resolve_existing_prefix(state_root)
        || normalize_lexical_path(cache_dir) == normalize_lexical_path(state_root)
        || is_path_inside(state_root, cache_dir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "hydration cache path {} cannot be or enclose state directory {}",
                cache_dir.display(),
                state_root.display()
            ),
        ));
    }

    for reserved in [
        app_paths.auth_dir(),
        app_paths.logs_dir(),
        app_paths.tmp_dir(),
        app_paths.backup_markers_dir(),
        app_paths.db_path(),
        app_paths.socket_path(),
    ] {
        if paths_overlap(cache_dir, &reserved) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "hydration cache path {} cannot overlap reserved state path {}",
                    cache_dir.display(),
                    reserved.display()
                ),
            ));
        }
    }

    for root in roots {
        let effective = effective_sync_root_path(root);
        let base_local = Path::new(&root.local_path);
        if paths_overlap(cache_dir, effective) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "hydration cache path {} cannot be inside or enclose sync root '{}' ({})",
                    cache_dir.display(),
                    root.name,
                    effective.display()
                ),
            ));
        }
        if effective != base_local && paths_overlap(cache_dir, base_local) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "hydration cache path {} cannot be inside or enclose sync root '{}' ({})",
                    cache_dir.display(),
                    root.name,
                    base_local.display()
                ),
            ));
        }
    }

    Ok(())
}

/// Copies a file, link or folder with everything in it. Before the originals are removed, call
/// [`sync_tree`] for the copy.
pub(crate) fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return copy_symlink(src, &meta, dst);
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else if meta.is_file() {
        fs::copy(src, dst)?;
        if let Ok(mtime) = meta.modified() {
            let _ = open_for_attributes(dst).and_then(|f| f.set_modified(mtime));
        }
    }
    Ok(())
}

/// Also opens a file that is read-only, where the system allows it.
fn open_for_attributes(path: &Path) -> io::Result<fs::File> {
    let writable = fs::OpenOptions::new().write(true).open(path);
    writable.or_else(|_| fs::File::open(path))
}

/// Returns once everything in `path` (files and directory entries) has reached the disk.
///
/// Uses scoped file + directory `fsync` rather than Linux `syncfs()`, which would stall the
/// entire host filesystem flushing unrelated dirty pages.
pub(crate) fn sync_tree(path: &Path) -> io::Result<()> {
    fn sync_tree_inner(path: &Path) -> io::Result<()> {
        let os_path = to_os_fs_path(path);
        let meta = fs::symlink_metadata(&os_path)?;
        if meta.is_dir() {
            for entry in fs::read_dir(&os_path)? {
                sync_tree_inner(&entry?.path())?;
            }
            crate::platform::sync_dir(&os_path);
        } else if meta.is_file() {
            open_for_attributes(&os_path)?.sync_all()?;
        }
        Ok(())
    }
    sync_tree_inner(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            crate::platform::sync_dir(&to_os_fs_path(parent));
        }
    }
    Ok(())
}

fn copy_symlink(src: &Path, meta: &fs::Metadata, dst: &Path) -> io::Result<()> {
    let target = fs::read_link(src)?;
    #[cfg(unix)]
    {
        let _ = meta;
        std::os::unix::fs::symlink(&target, dst)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        let is_dir_link =
            meta.file_type().is_symlink_dir() || fs::metadata(src).is_ok_and(|m| m.is_dir());
        if is_dir_link {
            std::os::windows::fs::symlink_dir(&target, dst)
        } else {
            std::os::windows::fs::symlink_file(&target, dst)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (meta, &target, dst);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("cannot copy the link {}", src.display()),
        ))
    }
}

pub fn capture_mount_and_device(
    mount_table: &MountTable,
    dir: &Path,
) -> io::Result<(Option<String>, Option<i64>)> {
    let expected_mount_point = mount_table
        .underlying_mount_point_for(dir)
        .map(|p| p.to_string_lossy().into_owned());
    let expected_device_id = if !mount_table.has_openboxsync_fuse_mount_at(dir)
        && mount_table.supports_reliable_posix_inodes(dir)
    {
        let meta = fs::metadata(dir)?;
        metadata_device_id(dir, &meta)
    } else {
        None
    };
    Ok((expected_mount_point, expected_device_id))
}

/// Returns `true` when `err` is Linux `ENOTCONN` (`os error 107`, orphaned FUSE endpoint).
pub fn is_enotconn_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ENOTCONN)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// Resolves `(binary_path, is_fuse3)` for `fusermount3` (preferred) or legacy `fusermount` on the host.
pub fn find_fusermount_binary() -> Option<(PathBuf, bool)> {
    let candidates = [("fusermount3", true), ("fusermount", false)];
    let mut search_dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|p| env::split_paths(&p).collect())
        .unwrap_or_default();
    for std_dir in ["/usr/bin", "/bin", "/usr/local/bin"] {
        let pb = PathBuf::from(std_dir);
        if !search_dirs.contains(&pb) {
            search_dirs.push(pb);
        }
    }

    for (bin_name, is_fuse3) in candidates {
        for dir in &search_dirs {
            let full = dir.join(bin_name);
            if let Ok(meta) = fs::metadata(&full) {
                if meta.is_file() {
                    return Some((full, is_fuse3));
                }
            }
        }
    }
    None
}

pub const REQUIRE_REAL_SEAM_TESTS_ENV_VAR: &str = "OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS";

/// Returns `true` when `OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS=1` (or `true`) is set, forcing
/// real-seam desktop, FUSE, D-Bus, and launcher tests to fail closed rather than skipping.
pub fn real_seam_tests_required() -> bool {
    std::env::var(REQUIRE_REAL_SEAM_TESTS_ENV_VAR)
        .ok()
        .is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
}

/// Probes whether Online-Only virtual mounts are available on this host:
/// - Linux/Unix: rootless `/dev/fuse` + `fusermount3` (or `fusermount`).
/// - Windows: native Windows Cloud Files API (`cldapi.dll` + `cldflt.sys`, Windows 10 1709+ / Windows 11).
pub fn probe_fuse_available() -> bool {
    #[cfg(unix)]
    {
        let dev_ok = fs::metadata("/dev/fuse")
            .map(|m| m.file_type().is_char_device())
            .unwrap_or(false);
        dev_ok && find_fusermount_binary().is_some()
    }
    #[cfg(windows)]
    {
        crate::platform::probe_cfapi_available()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Platform-appropriate user-facing explanation when Online-Only virtual mounts are unavailable.
pub const fn online_only_unavailable_message() -> &'static str {
    #[cfg(windows)]
    {
        "Online-Only mode requires the Windows Cloud Files API (Windows 10 1709+ / Windows 11 on NTFS)"
    }
    #[cfg(not(windows))]
    {
        "Online-Only mode requires Linux FUSE (/dev/fuse + fusermount3)"
    }
}

/// Test helper: returns `true` when `/dev/fuse` is available; panics fail-closed on Linux when
/// `OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS=1` is set and `/dev/fuse` or `fusermount3` is unavailable.
pub fn require_or_probe_fuse_for_tests() -> bool {
    let available = probe_fuse_available();
    #[cfg(target_os = "linux")]
    if !available && real_seam_tests_required() {
        panic!(
            "{REQUIRE_REAL_SEAM_TESTS_ENV_VAR}=1 requires /dev/fuse and fusermount3 (or fusermount) to be available on Linux"
        );
    }
    available
}

/// Unmounts a FUSE mountpoint lazily (`fusermount3 -uz` / `fusermount -uz`, with `umount2(MNT_DETACH)`
/// fallback) using a sanitized host environment so AppImage `LD_LIBRARY_PATH` or portable `HOME`
/// never interferes with setuid `fusermount3`.
pub fn unmount_fuse_mountpoint(mountpoint: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let real_home = RealUserHome::resolve().ok();
        let mut last_err: Option<io::Error> = None;

        for bin_name in ["fusermount3", "fusermount"] {
            let mut cmd = std::process::Command::new(bin_name);
            if let Some(ref rh) = real_home {
                sanitize_host_command_env(&mut cmd, rh, None);
            }
            cmd.arg("-uz").arg(mountpoint);
            match cmd.output() {
                Ok(out) if out.status.success() => return Ok(()),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    // "not found in /etc/mtab" / "Invalid argument" means already unmounted.
                    let lc = stderr.to_ascii_lowercase();
                    if (lc.contains("not mounted")
                        || lc.contains("not found in")
                        || lc.contains("invalid argument"))
                        && fs::symlink_metadata(mountpoint)
                            .err()
                            .is_none_or(|e| !is_enotconn_error(&e))
                    {
                        return Ok(());
                    }
                    last_err = Some(io::Error::other(format!("{bin_name} -uz failed: {stderr}")));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => last_err = Some(e),
            }
        }

        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c_mp) = CString::new(mountpoint.as_os_str().as_bytes()) {
            let rc = unsafe { libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                return Ok(());
            }
            if last_err.is_none() {
                last_err = Some(err);
            }
        }

        Err(last_err.unwrap_or_else(|| io::Error::other("unable to unmount FUSE mountpoint")))
    }
    #[cfg(windows)]
    {
        crate::platform::unregister_cfapi_sync_root(mountpoint)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = mountpoint;
        Ok(())
    }
}

/// The kernel connections of the `fuse.openboxsync` mounts at `mountpoint`, topmost last. Reads the
/// mount list only, since touching a folder that nobody serves any more can hang.
#[cfg(target_os = "linux")]
pub fn fuse_connections_at(mountpoint: &Path) -> Vec<FuseConnection> {
    let mounts = openboxsync_fuse_mounts();
    let mount_points: Vec<PathBuf> = mounts.iter().map(|(_, at)| at.clone()).collect();
    let lexical = normalize_lexical_path(mountpoint);
    let resolved = resolve_existing_prefix_with_fuse_mounts(mountpoint, &mount_points);
    mounts
        .iter()
        .filter(|(_, at)| *at == lexical || *at == resolved)
        .filter_map(|(minor, _)| FuseConnection::open(*minor).ok())
        .collect()
}

/// Frees everything that hangs in an online-only folder because the previous run was killed.
///
/// A run killed at the wrong moment cannot end: one of its threads waits for a folder that the
/// kernel keeps locked for another program, and that program waits for an answer from the run.
/// Until then the run also keeps its locks on the database, so this has to come before the database
/// is opened. The caller must hold `run.sock`, which proves that no live run serves these folders.
#[cfg(target_os = "linux")]
pub fn release_online_folders_of_killed_run(paths: &AppPaths) {
    // A database that cannot be read is dealt with when it is opened.
    let dirs = StateStore::peek_online_only_dirs(&paths.db_path()).unwrap_or_default();
    if dirs.is_empty() {
        return;
    }
    // Parse `/proc/self/mountinfo` ONCE across all online-only roots instead of once per root.
    let mounts = openboxsync_fuse_mounts();
    if mounts.is_empty() {
        return;
    }
    let mount_points: Vec<PathBuf> = mounts.iter().map(|(_, at)| at.clone()).collect();
    let mut aborted_minors: HashSet<u32> = HashSet::new();
    for dir in &dirs {
        let lexical = normalize_lexical_path(dir);
        let resolved = resolve_existing_prefix_with_fuse_mounts(dir, &mount_points);
        for &(minor, ref at) in &mounts {
            if (*at == lexical || *at == resolved) && aborted_minors.insert(minor) {
                if let Ok(connection) = FuseConnection::open(minor) {
                    let _ = connection.abort();
                }
            }
        }
    }
}

/// Sweeps orphaned (`ENOTCONN`) or leftover `fuse.openboxsync` mounts across `roots` **deepest-first**,
/// returning the paths that were unmounted. When `force_unmount_openboxsync_fuse` is `true` (used at
/// daemon startup after acquiring the exclusive `run.sock` lock, or on daemon shutdown), any active or
/// stale `fuse.openboxsync` mount at a configured root is cleanly detached.
pub fn sweep_orphaned_fuse_mounts(
    roots: &[SyncRoot],
    force_unmount_openboxsync_fuse: bool,
) -> Vec<PathBuf> {
    let live_mt = MountTable::from_proc_mountinfo().ok();
    let mut ordered = roots.to_vec();
    sort_roots_deepest_first(&mut ordered);
    let mut unmounted = Vec::new();

    for root in &ordered {
        let eff = effective_sync_root_path(root);
        let stat_enotconn = fs::symlink_metadata(eff)
            .err()
            .is_some_and(|e| is_enotconn_error(&e));
        let listed_as_our_fuse = live_mt
            .as_ref()
            .is_some_and(|mt| mt.has_openboxsync_fuse_mount_at(eff));

        if (stat_enotconn || (force_unmount_openboxsync_fuse && listed_as_our_fuse))
            && unmount_fuse_mountpoint(eff).is_ok()
        {
            unmounted.push(eff.to_path_buf());
        }
    }

    unmounted
}

/// Refreshes `(local_dev, local_ino)` (or clears them to `(None, None)` on non-POSIX-inode mounts
/// such as `exFAT`/`NTFS`/`FUSE`/`CIFS`) for all tracked items currently present on disk in `root_id`.
/// When `refresh_matching_size_mtime` is `true` (e.g., after a cross-device copy whose destination
/// filesystem has coarser timestamp precision), `local_mtime_ns` is also refreshed for files whose
/// byte size still matches `item.size`.
pub fn refresh_root_tracked_inodes(
    store: &StateStore,
    mount_table: &MountTable,
    root_id: i64,
    refresh_matching_size_mtime: bool,
) -> Result<usize, StartupError> {
    let Some(root) = store.get_sync_root(root_id)? else {
        return Ok(0);
    };
    let root_dir = effective_sync_root_path(&root);
    if !root_dir.is_dir() {
        return Ok(0);
    }
    let trust_inodes = mount_table.supports_reliable_posix_inodes(root_dir);
    let items = store.list_tracked_items_for_root(root_id)?;
    let now = format_utc(Utc::now());
    let mut updates = Vec::new();

    for mut item in items {
        let full_path = root_dir.join(&item.rel_path);
        let Ok(meta) = fs::symlink_metadata(&full_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let (new_dev, new_ino) = if trust_inodes {
            file_identity_for_path(&full_path, Some(&meta))
                .map(|id| (Some(id.dev), Some(id.ino)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };

        let new_mtime_ns = if refresh_matching_size_mtime
            && item.item_type == ItemType::File
            && meta.is_file()
            && meta.len() as i64 == item.size
        {
            metadata_mtime_ns(&meta).or(item.local_mtime_ns)
        } else {
            item.local_mtime_ns
        };

        if item.local_dev != new_dev
            || item.local_ino != new_ino
            || item.local_mtime_ns != new_mtime_ns
        {
            item.local_dev = new_dev;
            item.local_ino = new_ino;
            item.local_mtime_ns = new_mtime_ns;
            item.updated_at = now.clone();
            updates.push(item);
        }
    }

    if !updates.is_empty() {
        store.bulk_upsert_tracked_items(&updates)?;
    }
    Ok(updates.len())
}

/// Whether a backup source still is on the drive it was on before. Asked of the drive itself, since
/// backup sources carry no marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DriveIdentity {
    Same,
    Other,
    Unknown,
}

fn drive_identity(
    store: &StateStore,
    root: &SyncRoot,
    dir: &Path,
) -> Result<DriveIdentity, StartupError> {
    let known = store.get_meta(&root_volume_uuid_key(root.id))?;
    Ok(match (known, volume_uuid(dir)) {
        (Some(known), Some(found)) if known == found => DriveIdentity::Same,
        (Some(_), Some(_)) => DriveIdentity::Other,
        _ => DriveIdentity::Unknown,
    })
}

fn persist_root_volume_uuid(
    store: &StateStore,
    root_id: i64,
    sync_mode: SyncMode,
    dir: &Path,
) -> Result<(), StartupError> {
    if sync_mode == SyncMode::OnlineOnly {
        return Ok(());
    }
    let key = root_volume_uuid_key(root_id);
    if let Some(uuid) = volume_uuid(dir) {
        store.set_meta(&key, &uuid)?;
    } else {
        let _ = store.delete_meta(&key);
    }
    Ok(())
}

/// Checks whether `dir` already proves to be the exact folder/drive `root` was synced with,
/// BEFORE any caller writes a fresh marker into `dir`.
fn is_same_synced_dir(
    store: &StateStore,
    root: &SyncRoot,
    dir: &Path,
) -> Result<bool, StartupError> {
    match root.sync_mode {
        SyncMode::OnlineOnly => Ok(true),
        SyncMode::ActiveTwoWay | SyncMode::LowFreqClone => {
            Ok(read_root_marker(dir).is_ok_and(|m| m.uuid == root.root_marker_uuid))
        }
        SyncMode::BackupUploadOnly => Ok(normalize_lexical_path(dir)
            == normalize_lexical_path(effective_sync_root_path(root))
            && drive_identity(store, root, dir)? == DriveIdentity::Same),
    }
}

/// Runs AFTER all fallible marker/mount/path updates succeed when `dir` takes the place of the
/// folder `root` was synced with so far.
///
/// Unless `already_same_dir` was true before any new marker was written, the files missing in `dir`
/// were not deleted by the user: the drive was replaced, or the root now points to an empty place.
/// Taking the old record at its word would delete them on Box.
fn forget_files_of_previous_dir(
    store: &StateStore,
    root: &SyncRoot,
    dir: &Path,
    already_same_dir: bool,
) -> Result<(), StartupError> {
    if already_same_dir {
        return Ok(());
    }
    match root.sync_mode {
        SyncMode::OnlineOnly => {}
        // A file that differs from the record may as well be an older copy, so it is compared with
        // Box like any unknown file instead of replacing what is there.
        SyncMode::ActiveTwoWay | SyncMode::LowFreqClone => {
            let unproven = store.tracked_box_ids_where(root.id, |item| {
                !is_recorded_meta_unchanged(
                    item.item_type,
                    item.sync_state,
                    item.local_mtime_ns,
                    item.size,
                    &dir.join(&item.rel_path),
                )
            })?;
            store.forget_items_and_sync_anew(root.id, &unproven)?;
        }
        // Here the disk always wins. What is there stays recorded, which spares reading a large
        // drive again.
        SyncMode::BackupUploadOnly => {
            let missing = store.tracked_box_ids_where(root.id, |item| {
                fs::symlink_metadata(to_os_fs_path(&dir.join(&item.rel_path))).is_err_and(|e| {
                    matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    )
                })
            })?;
            store.bulk_delete_tracked_items(&missing)?;
            store.delete_meta(&root_volume_uuid_key(root.id))?;
            clear_backup_scan_checkpoint(store, root.id);
        }
    }
    Ok(())
}

/// Whether `path` still holds what the program last recorded for `item`.
pub fn is_as_recorded(item: &TrackedItem, path: &Path) -> bool {
    is_recorded_meta_unchanged(
        item.item_type,
        item.sync_state,
        item.local_mtime_ns,
        item.size,
        path,
    )
}

fn is_recorded_meta_unchanged(
    item_type: ItemType,
    sync_state: SyncState,
    local_mtime_ns: Option<i64>,
    size: i64,
    path: &Path,
) -> bool {
    let Ok(meta) = fs::symlink_metadata(to_os_fs_path(path)) else {
        return false;
    };
    if item_type == ItemType::Folder {
        return meta.is_dir();
    }
    // The user is still to choose between the two versions, whichever they are.
    let awaits_choice = sync_state == SyncState::ConflictPendingUser;
    let unchanged = local_mtime_ns.is_some()
        && local_mtime_ns == metadata_mtime_ns(&meta)
        && size == meta.len() as i64;
    meta.is_file() && (awaits_choice || unchanged)
}

/// Refreshes `expected_mount_point`, `expected_device_id`, and tracked `(local_dev, local_ino)`
/// ONLY for enabled sync roots whose mount is present, directory exists, and `.openboxsync-root`
/// (or legacy `.boxsync-root`) UUID matches SQLite — used during `AcceptNewMachineId` recovery so
/// roots that genuinely exist with intact UUID markers on the new host do not trip stale `st_dev`
/// mismatches while unmounted/missing/corrupted roots still fail validation safely.
pub fn refresh_healthy_roots_for_new_machine(
    store: &StateStore,
    mount_table: &MountTable,
) -> Result<usize, StartupError> {
    let state_root = store.state_root_dir();
    let mut refreshed = 0usize;
    for root in store.list_sync_roots()? {
        if !root.enabled {
            continue;
        }
        if let Some(ref mp) = root.expected_mount_point {
            if !mount_table.is_mounted(Path::new(mp)) {
                continue;
            }
        }
        let root_dir = effective_sync_root_path(&root);
        if !root_dir.is_dir() {
            continue;
        }
        match read_root_marker_for_root(&root, root_dir, state_root.as_deref()) {
            Ok(marker) if marker.uuid == root.root_marker_uuid => {}
            _ => continue,
        }
        let same_dir = is_same_synced_dir(store, &root, root_dir)?;
        let (expected_mount_point, expected_device_id) =
            capture_mount_and_device(mount_table, root_dir)?;
        store.update_sync_root_marker(
            root.id,
            &root.root_marker_uuid,
            expected_mount_point.as_deref(),
            expected_device_id,
        )?;
        forget_files_of_previous_dir(store, &root, root_dir, same_dir)?;
        persist_root_volume_uuid(store, root.id, root.sync_mode, root_dir)?;
        refresh_root_tracked_inodes(store, mount_table, root.id, false)?;
        refreshed += 1;
    }
    Ok(refreshed)
}

/// Moves or re-maps a sync root directory (e.g., to a secondary drive) while preserving its
/// `.openboxsync-root` (or legacy `.boxsync-root`) UUID marker and updating mount/device/inode
/// expectations in SQLite. When moving a parent disk root (`ActiveTwoWay` / `LowFreqClone`) that
/// contains carved-out nested `OnlineOnly` child roots (which the caller must have unmounted
/// deepest-first), those child roots' SQLite paths and `.openboxsync-root` markers are relocated
/// alongside the parent automatically.
pub fn move_sync_root_local_dir(
    store: &StateStore,
    mount_table: &MountTable,
    app_paths: &AppPaths,
    root_id: i64,
    new_dir: &Path,
    as_override: bool,
    move_existing_files: bool,
) -> Result<SyncRoot, StartupError> {
    move_sync_root_local_dir_with_rename(
        store,
        mount_table,
        app_paths,
        root_id,
        new_dir,
        as_override,
        move_existing_files,
        rename_with_lock_retry,
    )
}

#[allow(clippy::too_many_arguments)]
fn move_sync_root_local_dir_with_rename<F>(
    store: &StateStore,
    mount_table: &MountTable,
    app_paths: &AppPaths,
    root_id: i64,
    new_dir: &Path,
    as_override: bool,
    move_existing_files: bool,
    rename_fn: F,
) -> Result<SyncRoot, StartupError>
where
    F: FnOnce(&Path, &Path) -> io::Result<()>,
{
    ensure_path_outside_state_root(new_dir, app_paths)?;
    ensure_path_outside_custom_cache_dir(new_dir, store)?;

    let root = store
        .get_sync_root(root_id)?
        .ok_or_else(|| DbError::NotFound(format!("sync_root {root_id}")))?;
    let all_roots = store.list_sync_roots()?;
    let old_dir = effective_sync_root_path(&root).to_path_buf();

    // Identify nested carved-out OnlineOnly children that travel with this parent root.
    let nested_children: Vec<(SyncRoot, String)> = nested_online_only_children(&all_roots, &root)
        .into_iter()
        .filter_map(|child| {
            let rel = relative_subpath_str(&old_dir, effective_sync_root_path(&child))?;
            Some((child, rel))
        })
        .collect();
    let nested_child_ids: HashSet<i64> = nested_children.iter().map(|(c, _)| c.id).collect();

    // Guard OnlineOnly roots from moving into an enclosing disk root (which requires coordinating
    // Box parent + parent ExclusionRules via `RenameOnlineOnlyRoot`), and track any old parent
    // whose stale `RelPath` exclusion must be cleaned when moving out to a standalone location.
    let old_enclosing_for_online_only = if root.sync_mode == SyncMode::OnlineOnly {
        find_enclosing_disk_root(&all_roots, &old_dir)
    } else {
        None
    };
    if root.sync_mode == SyncMode::OnlineOnly
        && normalize_lexical_path(&old_dir) != normalize_lexical_path(new_dir)
    {
        if let Some(new_enc) = find_enclosing_disk_root(&all_roots, new_dir) {
            return Err(StartupError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "cannot move Online-Only root '{}' inside local sync root '{}' ({}) via MoveSyncRoot; use rename-root instead so parent exclusions and Box folder stay synchronized",
                    root.name,
                    new_enc.name,
                    effective_sync_root_path(&new_enc).display()
                ),
            )));
        }
    }

    let new_dir_str = new_dir.to_string_lossy().into_owned();
    let new_dir_lex = normalize_lexical_path(new_dir);
    if let Some(other) = all_roots.iter().find(|other| {
        other.id != root.id
            && !nested_child_ids.contains(&other.id)
            && (sync_root_paths_conflict(
                root.sync_mode,
                new_dir,
                other.sync_mode,
                effective_sync_root_path(other),
            ) || (!as_override
                && (other.local_path == new_dir_str
                    || normalize_lexical_path(Path::new(&other.local_path)) == new_dir_lex)))
    }) {
        return Err(StartupError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "sync root path {} overlaps existing sync root '{}' ({})",
                new_dir.display(),
                other.name,
                effective_sync_root_path(other).display()
            ),
        )));
    }
    // Verify relocated nested OnlineOnly child destinations also remain outside cache/state and other roots.
    for (child, rel) in &nested_children {
        let new_child_dir = new_dir.join(rel);
        let new_child_str = new_child_dir.to_string_lossy().into_owned();
        let new_child_lex = normalize_lexical_path(&new_child_dir);
        ensure_path_outside_state_root(&new_child_dir, app_paths)?;
        ensure_path_outside_custom_cache_dir(&new_child_dir, store)?;
        if let Some(other) = all_roots.iter().find(|other| {
            other.id != root.id
                && !nested_child_ids.contains(&other.id)
                && (sync_root_paths_conflict(
                    SyncMode::OnlineOnly,
                    &new_child_dir,
                    other.sync_mode,
                    effective_sync_root_path(other),
                ) || (child.local_override_path.is_none()
                    && (other.local_path == new_child_str
                        || normalize_lexical_path(Path::new(&other.local_path)) == new_child_lex)))
        }) {
            return Err(StartupError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "relocated Online-Only child path {} overlaps existing sync root '{}' ({})",
                    new_child_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            )));
        }
    }

    let cleanup_copied_new_dir = |dst: &Path, existed_empty: bool| {
        let _ = fs::remove_dir_all(dst);
        if existed_empty {
            let _ = fs::create_dir_all(dst);
        }
    };

    let mut crossed_devices = false;
    let mut new_dir_existed_empty = false;
    let mut pending_old_dir_cleanup: Option<PathBuf> = None;

    let same_dir_before_write = if root.sync_mode == SyncMode::BackupUploadOnly {
        if !new_dir.is_dir() {
            return Err(StartupError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "read-only backup source directory {} must already exist on disk",
                    new_dir.display()
                ),
            )));
        }
        let same = is_same_synced_dir(store, &root, new_dir)?;
        let marker = RootMarker::of(&root);
        write_detached_backup_marker(app_paths.root(), new_dir, &marker)?;
        same
    } else {
        if normalize_lexical_path(&old_dir) != new_dir_lex {
            if is_path_inside(new_dir, &old_dir) {
                return Err(StartupError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "cannot move sync root {} inside itself ({})",
                        old_dir.display(),
                        new_dir.display()
                    ),
                )));
            }

            if move_existing_files && old_dir.is_dir() {
                if new_dir.exists() {
                    if !new_dir.is_dir() {
                        return Err(StartupError::Io(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("destination path {} is not a directory", new_dir.display()),
                        )));
                    }
                    if fs::read_dir(new_dir)?.next().is_some() {
                        return Err(StartupError::Io(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "destination directory {} already exists and is not empty",
                                new_dir.display()
                            ),
                        )));
                    }
                    new_dir_existed_empty = true;
                } else if let Some(parent) = new_dir.parent() {
                    fs::create_dir_all(parent)?;
                }

                #[cfg(windows)]
                if new_dir_existed_empty {
                    // On Windows, `fs::rename` over an existing empty directory fails with
                    // `AlreadyExists` / `PermissionDenied`; remove it first and restore on error.
                    fs::remove_dir(new_dir)?;
                }

                match rename_fn(&old_dir, new_dir) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
                        crossed_devices = true;
                        let copied = copy_tree(&old_dir, new_dir).and_then(|()| sync_tree(new_dir));
                        if let Err(copy_err) = copied {
                            cleanup_copied_new_dir(new_dir, new_dir_existed_empty);
                            return Err(StartupError::Io(copy_err));
                        }
                        let copied_marker = match read_root_marker(new_dir) {
                            Ok(m) => m,
                            Err(e) => {
                                cleanup_copied_new_dir(new_dir, new_dir_existed_empty);
                                return Err(StartupError::Io(io::Error::other(format!(
                                    "copied root marker verification failed: {e}"
                                ))));
                            }
                        };
                        if copied_marker.uuid != root.root_marker_uuid {
                            cleanup_copied_new_dir(new_dir, new_dir_existed_empty);
                            return Err(StartupError::Io(io::Error::other(
                                "copied root marker UUID mismatch after cross-device move",
                            )));
                        }
                        // Defer removing `&old_dir` until SQLite path & inode updates commit.
                        pending_old_dir_cleanup = Some(old_dir.clone());
                    }
                    Err(err) => {
                        #[cfg(windows)]
                        if new_dir_existed_empty {
                            let _ = fs::create_dir_all(new_dir);
                        }
                        return Err(StartupError::Io(err));
                    }
                }
            } else {
                fs::create_dir_all(new_dir)?;
            }
        } else {
            fs::create_dir_all(new_dir)?;
        }

        let same = is_same_synced_dir(store, &root, new_dir)?;
        match read_root_marker(new_dir) {
            Ok(m) if m.uuid == root.root_marker_uuid => {}
            _ => {
                let marker = RootMarker::of(&root);
                if let Err(err) = write_root_marker(new_dir, &marker) {
                    if pending_old_dir_cleanup.is_some() {
                        cleanup_copied_new_dir(new_dir, new_dir_existed_empty);
                    }
                    return Err(StartupError::Io(err));
                }
            }
        }
        same
    };

    let (expected_mount_point, expected_device_id) =
        match capture_mount_and_device(mount_table, new_dir) {
            Ok(pair) => pair,
            Err(err) => {
                if pending_old_dir_cleanup.is_some() {
                    cleanup_copied_new_dir(new_dir, new_dir_existed_empty);
                }
                return Err(StartupError::Io(err));
            }
        };
    let updated_res = if as_override {
        store.update_sync_root_paths(
            root.id,
            &root.local_path,
            Some(&new_dir_str),
            expected_mount_point.as_deref(),
            expected_device_id,
        )
    } else {
        store.update_sync_root_paths(
            root.id,
            &new_dir_str,
            None,
            expected_mount_point.as_deref(),
            expected_device_id,
        )
    };
    let updated = match updated_res {
        Ok(u) => u,
        Err(err) => {
            if pending_old_dir_cleanup.is_some() {
                cleanup_copied_new_dir(new_dir, new_dir_existed_empty);
            }
            return Err(StartupError::Db(err));
        }
    };
    if let Err(err) = refresh_root_tracked_inodes(store, mount_table, updated.id, crossed_devices) {
        if pending_old_dir_cleanup.is_some() {
            let _ = store.update_sync_root_paths(
                root.id,
                &root.local_path,
                root.local_override_path.as_deref(),
                root.expected_mount_point.as_deref(),
                root.expected_device_id,
            );
            cleanup_copied_new_dir(new_dir, new_dir_existed_empty);
        }
        return Err(err);
    }
    forget_files_of_previous_dir(store, &root, new_dir, same_dir_before_write)?;
    persist_root_volume_uuid(store, updated.id, updated.sync_mode, new_dir)?;

    if let Some(old_to_remove) = pending_old_dir_cleanup {
        fs::remove_dir_all(&old_to_remove)?;
    }

    // If a carved-out OnlineOnly root was moved outside its old enclosing disk root, drop the
    // stale `RelPath` exclusion while keeping `BoxItemId` intact (Box parent did not change).
    if let Some(old_enc) = old_enclosing_for_online_only {
        if normalize_lexical_path(&old_dir) != normalize_lexical_path(new_dir) {
            if let Some(old_rel) =
                relative_subpath_str(effective_sync_root_path(&old_enc), &old_dir)
            {
                let _ = store.remove_exclusion_rule_by_key(
                    old_enc.id,
                    crate::db::ExclusionRuleType::RelPath,
                    &old_rel,
                );
            }
        }
    }

    // Relocate nested carved-out OnlineOnly child roots alongside their parent.
    for (child, rel) in nested_children {
        let new_child_dir = new_dir.join(&rel);
        fs::create_dir_all(&new_child_dir)?;
        match read_root_marker(&new_child_dir) {
            Ok(m) if m.uuid == child.root_marker_uuid => {}
            _ => {
                let marker = RootMarker::of(&child);
                write_root_marker(&new_child_dir, &marker)?;
            }
        }
        let (child_mp, child_dev) = capture_mount_and_device(mount_table, &new_child_dir)?;
        let child_dir_str = new_child_dir.to_string_lossy().into_owned();
        if child.local_override_path.is_some() {
            store.update_sync_root_paths(
                child.id,
                &child.local_path,
                Some(&child_dir_str),
                child_mp.as_deref(),
                child_dev,
            )?;
        } else {
            store.update_sync_root_paths(
                child.id,
                &child_dir_str,
                None,
                child_mp.as_deref(),
                child_dev,
            )?;
        }
    }

    Ok(updated)
}

/// Relinks a missing/moved sync root to `new_path` or recreates its `.openboxsync-root` marker,
/// adopting an existing matching marker UUID if present on disk.
pub fn relink_or_recreate_root_marker(
    store: &StateStore,
    mount_table: &MountTable,
    app_paths: &AppPaths,
    root_id: i64,
    new_path: Option<&Path>,
) -> Result<SyncRoot, StartupError> {
    if let Some(p) = new_path {
        ensure_path_outside_state_root(p, app_paths)?;
        ensure_path_outside_custom_cache_dir(p, store)?;
    }

    let root = store
        .get_sync_root(root_id)?
        .ok_or_else(|| DbError::NotFound(format!("sync_root {root_id}")))?;
    let all_roots = store.list_sync_roots()?;
    let own_child_ids: HashSet<i64> = nested_online_only_children(&all_roots, &root)
        .into_iter()
        .map(|c| c.id)
        .collect();

    let target_dir = new_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| effective_sync_root_path(&root).to_path_buf());
    let old_dir_for_relink = effective_sync_root_path(&root).to_path_buf();
    let old_enclosing_for_relink = if root.sync_mode == SyncMode::OnlineOnly {
        find_enclosing_disk_root(&all_roots, &old_dir_for_relink)
    } else {
        None
    };
    if root.sync_mode == SyncMode::OnlineOnly
        && new_path.is_some()
        && normalize_lexical_path(&old_dir_for_relink) != normalize_lexical_path(&target_dir)
    {
        if let Some(new_enc) = find_enclosing_disk_root(&all_roots, &target_dir) {
            return Err(StartupError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "cannot relink Online-Only root '{}' inside local sync root '{}' ({})",
                    root.name,
                    new_enc.name,
                    effective_sync_root_path(&new_enc).display()
                ),
            )));
        }
    }
    if let Some(other) = all_roots.iter().find(|other| {
        other.id != root.id
            && !(new_path.is_none() && own_child_ids.contains(&other.id))
            && sync_root_paths_conflict(
                root.sync_mode,
                &target_dir,
                other.sync_mode,
                effective_sync_root_path(other),
            )
    }) {
        return Err(StartupError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "sync root path {} overlaps existing sync root '{}' ({})",
                target_dir.display(),
                other.name,
                effective_sync_root_path(other).display()
            ),
        )));
    }
    let (marker_uuid, same_dir_before_write) = if root.sync_mode == SyncMode::BackupUploadOnly {
        if !target_dir.is_dir() {
            return Err(StartupError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "read-only backup source directory {} must already exist on disk",
                    target_dir.display()
                ),
            )));
        }
        let same = is_same_synced_dir(store, &root, &target_dir)?;
        let marker = RootMarker::of(&root);
        write_detached_backup_marker(app_paths.root(), &target_dir, &marker)?;
        (marker.uuid, same)
    } else {
        fs::create_dir_all(&target_dir)?;
        let same = is_same_synced_dir(store, &root, &target_dir)?;

        let uuid = match read_root_marker(&target_dir) {
            Ok(existing) if existing.box_folder_id == root.box_folder_id => existing.uuid,
            _ => {
                let marker = RootMarker::of(&root);
                write_root_marker(&target_dir, &marker)?;
                marker.uuid
            }
        };
        (uuid, same)
    };

    let (expected_mount_point, expected_device_id) =
        capture_mount_and_device(mount_table, &target_dir)?;

    if let Some(p) = new_path {
        let p_str = p.to_string_lossy().into_owned();
        if root.local_override_path.is_some() {
            store.update_sync_root_paths(
                root.id,
                &root.local_path,
                Some(&p_str),
                expected_mount_point.as_deref(),
                expected_device_id,
            )?;
        } else {
            store.update_sync_root_paths(
                root.id,
                &p_str,
                None,
                expected_mount_point.as_deref(),
                expected_device_id,
            )?;
        }
    }

    let updated = store.update_sync_root_marker(
        root.id,
        &marker_uuid,
        expected_mount_point.as_deref(),
        expected_device_id,
    )?;
    forget_files_of_previous_dir(store, &root, &target_dir, same_dir_before_write)?;
    persist_root_volume_uuid(store, updated.id, updated.sync_mode, &target_dir)?;
    refresh_root_tracked_inodes(store, mount_table, updated.id, false)?;
    if let Some(old_enc) = old_enclosing_for_relink {
        if new_path.is_some()
            && normalize_lexical_path(&old_dir_for_relink) != normalize_lexical_path(&target_dir)
        {
            if let Some(old_rel) =
                relative_subpath_str(effective_sync_root_path(&old_enc), &old_dir_for_relink)
            {
                let _ = store.remove_exclusion_rule_by_key(
                    old_enc.id,
                    crate::db::ExclusionRuleType::RelPath,
                    &old_rel,
                );
            }
        }
    }
    Ok(updated)
}

/// Creates a sync root directory on disk, writes `.openboxsync-root`, captures mount/device metadata,
/// and registers it in SQLite (rejecting any conflicting path overlap while permitting carved-out
/// nested `OnlineOnly` roots strictly inside an `ActiveTwoWay` or `LowFreqClone` parent root).
pub fn initialize_sync_root(
    store: &StateStore,
    mount_table: &MountTable,
    box_folder_id: &str,
    name: &str,
    sync_mode: SyncMode,
    local_path: &Path,
    local_override_path: Option<PathBuf>,
) -> Result<SyncRoot, StartupError> {
    let effective_dir = local_override_path.as_deref().unwrap_or(local_path);
    ensure_path_outside_custom_cache_dir(effective_dir, store)?;
    if let Some(other) = store.list_sync_roots()?.into_iter().find(|other| {
        other.box_folder_id != box_folder_id
            && sync_root_paths_conflict(
                sync_mode,
                effective_dir,
                other.sync_mode,
                effective_sync_root_path(other),
            )
    }) {
        return Err(StartupError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "sync root path {} overlaps existing sync root '{}' ({})",
                effective_dir.display(),
                other.name,
                effective_sync_root_path(&other).display()
            ),
        )));
    }
    let marker = RootMarker::new(box_folder_id);
    if sync_mode == SyncMode::BackupUploadOnly {
        if !effective_dir.is_dir() {
            return Err(StartupError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "read-only backup source directory {} must already exist on disk",
                    effective_dir.display()
                ),
            )));
        }
        if let Some(sr) = store.state_root_dir() {
            write_detached_backup_marker(&sr, effective_dir, &marker)?;
        }
    } else {
        fs::create_dir_all(effective_dir)?;
        write_root_marker(effective_dir, &marker)?;
    }

    let (expected_mount_point, expected_device_id) =
        capture_mount_and_device(mount_table, effective_dir)?;

    let root = store.insert_sync_root(&NewSyncRoot {
        box_folder_id: box_folder_id.to_string(),
        name: name.to_string(),
        sync_mode,
        local_path: local_path.to_string_lossy().into_owned(),
        local_override_path: local_override_path
            .as_deref()
            .map(|p| p.to_string_lossy().into_owned()),
        root_marker_uuid: marker.uuid,
        expected_mount_point,
        expected_device_id,
        enabled: true,
    })?;
    persist_root_volume_uuid(store, root.id, sync_mode, effective_dir)?;

    Ok(root)
}

/// Single mount record parsed from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_point: PathBuf,
    pub fstype: Option<String>,
}

/// Returns `true` for any Linux FUSE filesystem type (`fuse`, `fuseblk`, `fusectl`, `fuse.*`).
pub fn is_fuse_fstype(fstype: &str) -> bool {
    let lc = fstype.trim().to_ascii_lowercase();
    lc == "fuse" || lc == "fuseblk" || lc == "fusectl" || lc.starts_with("fuse.")
}

/// Returns `true` for virtual/network Linux FUSE filesystem types (`fuse`, `fusectl`, `fuse.*`),
/// excluding block-backed `fuseblk` mounts (such as `ntfs-3g` or `fuse-exfat` local drives).
pub fn is_virtual_fuse_fstype(fstype: &str) -> bool {
    let lc = fstype.trim().to_ascii_lowercase();
    lc == "fuse" || lc == "fusectl" || lc.starts_with("fuse.")
}

/// Returns `false` for filesystems that synthesize or recycle transient inode numbers (`exFAT`,
/// `vfat`, `NTFS`, `FUSE`, `CIFS`/`SMB`, etc.), where `(dev, ino)` move detection is unsafe and
/// content-verified `(size, sha1)` matching must be used instead.
pub fn fstype_has_reliable_posix_inodes(fstype: &str) -> bool {
    let lc = fstype.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return true;
    }
    if lc.starts_with("fuse.") {
        return false;
    }
    !matches!(
        lc.as_str(),
        "exfat"
            | "vfat"
            | "fat"
            | "msdos"
            | "umsdos"
            | "ntfs"
            | "ntfs3"
            | "ntfs-3g"
            | "fuse"
            | "fuseblk"
            | "fusectl"
            | "cifs"
            | "smb"
            | "smb2"
            | "smb3"
            | "smbfs"
            | "davfs"
            | "vboxsf"
            | "9p"
            | "prl_fs"
            | "vmhgfs"
            | "vmhgfs-fuse"
    )
}

/// Returns `true` when `fstype` supports stable file identity numbers on the current OS:
/// - On Unix, delegates to [`fstype_has_reliable_posix_inodes`].
/// - On Windows, native `NTFS` and `ReFS` provide stable 64-bit file reference numbers via
///   `GetFileInformationByHandle`, whereas `exFAT`, `FAT32`, and network shares do not.
pub fn fstype_has_reliable_file_ids(fstype: &str) -> bool {
    #[cfg(windows)]
    {
        let lc = fstype.trim().to_ascii_lowercase();
        if lc.is_empty() {
            return true;
        }
        if matches!(lc.as_str(), "ntfs" | "refs") {
            return true;
        }
        if matches!(lc.as_str(), "fat32" | "udf" | "cdfs") {
            return false;
        }
        fstype_has_reliable_posix_inodes(fstype)
    }
    #[cfg(not(windows))]
    {
        fstype_has_reliable_posix_inodes(fstype)
    }
}

/// Parsed OS mount/volume table (`/proc/self/mountinfo` on Linux; Win32 logical volumes on Windows).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountTable {
    entries: Vec<MountEntry>,
    /// Position in `entries` by normalized mount point.
    by_mount_point: HashMap<PathBuf, usize>,
}

impl MountTable {
    /// Captures the live host mount/volume table for the current OS.
    pub fn from_host() -> io::Result<Self> {
        #[cfg(windows)]
        {
            let entries = crate::platform::enumerate_windows_mount_entries()?;
            Ok(Self::from_entries(entries))
        }
        #[cfg(not(windows))]
        {
            let content = fs::read_to_string("/proc/self/mountinfo")?;
            Ok(Self::parse(&content))
        }
    }

    pub fn from_proc_mountinfo() -> io::Result<Self> {
        Self::from_host()
    }

    pub fn from_mount_points<I, P>(points: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        Self::from_entries(points.into_iter().map(|p| (p.into(), None::<String>)))
    }

    pub fn from_entries<I, P, S>(items: I) -> Self
    where
        I: IntoIterator<Item = (P, Option<S>)>,
        P: Into<PathBuf>,
        S: Into<String>,
    {
        let mut by_mount_point: HashMap<PathBuf, MountEntry> = HashMap::new();
        for (raw_mp, raw_fs) in items {
            let mount_point = raw_mp.into();
            let fstype = raw_fs.map(Into::into).filter(|s| !s.trim().is_empty());
            // Later entries shadow earlier mounts at the exact same mount point (Linux stacked mounts).
            by_mount_point.insert(
                normalize_lexical_path(&mount_point),
                MountEntry {
                    mount_point,
                    fstype,
                },
            );
        }
        let mut entries: Vec<(PathBuf, MountEntry)> = by_mount_point.into_iter().collect();
        entries.sort_by(|(_, a), (_, b)| a.mount_point.cmp(&b.mount_point));
        let (mount_points, entries): (Vec<PathBuf>, Vec<MountEntry>) = entries.into_iter().unzip();
        Self {
            entries,
            by_mount_point: mount_points
                .into_iter()
                .enumerate()
                .map(|(position, mount_point)| (mount_point, position))
                .collect(),
        }
    }

    pub fn parse(content: &str) -> Self {
        let mut raw_entries: Vec<(PathBuf, Option<String>)> = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // mountinfo format:
            // mount_id parent_id major:minor root mount_point options ... - fstype source super_opts
            let tokens: Vec<&str> = trimmed.split(' ').collect();
            let Some(&raw_mp) = tokens.get(4) else {
                continue;
            };
            let mount_point = unescape_mountinfo_field(raw_mp);
            let fstype = tokens
                .iter()
                .skip(6)
                .position(|&tok| tok == "-")
                .and_then(|rel_sep_idx| tokens.get(6 + rel_sep_idx + 1))
                .map(|raw_fs| {
                    unescape_mountinfo_field(raw_fs)
                        .to_string_lossy()
                        .into_owned()
                })
                .filter(|s| !s.trim().is_empty());
            raw_entries.push((mount_point, fstype));
        }
        Self::from_entries(raw_entries)
    }

    pub fn is_mounted(&self, mount_point: &Path) -> bool {
        let norm = normalize_lexical_path(mount_point);
        self.entries
            .iter()
            .any(|e| mount_points_equal(&normalize_lexical_path(&e.mount_point), &norm))
    }

    fn deepest_entry_for(&self, path: &Path) -> Option<&MountEntry> {
        let resolved = resolve_existing_prefix(path);
        let lex = normalize_lexical_path(path);
        self.entries
            .iter()
            .filter(|e| mount_entry_matches_path(&resolved, &lex, &e.mount_point))
            .max_by_key(|e| e.mount_point.as_os_str().len())
    }

    /// Finds the deepest mounted ancestor matching `path`.
    pub fn mount_point_for(&self, path: &Path) -> Option<&Path> {
        self.deepest_entry_for(path)
            .map(|e| e.mount_point.as_path())
    }

    /// Returns `true` if `mount_point` itself is mounted as `fuse.openboxsync`.
    pub fn has_openboxsync_fuse_mount_at(&self, mount_point: &Path) -> bool {
        let norm = normalize_lexical_path(mount_point);
        self.entries.iter().any(|e| {
            mount_points_equal(&normalize_lexical_path(&e.mount_point), &norm)
                && e.fstype
                    .as_deref()
                    .is_some_and(|fs| fs.eq_ignore_ascii_case(FUSE_OPENBOXSYNC_FSTYPE))
        })
    }

    /// Finds the deepest underlying host mount point for `path`, ignoring any transient
    /// `fuse.openboxsync` virtual mount stacked on `path` so unmounting `OnlineOnly` folders
    /// never triggers a false missing-physical-drive recovery lock.
    pub fn underlying_mount_point_for(&self, path: &Path) -> Option<&Path> {
        let resolved = resolve_existing_prefix(path);
        let lex = normalize_lexical_path(path);
        self.entries
            .iter()
            .filter(|e| {
                let is_our_fuse = e
                    .fstype
                    .as_deref()
                    .is_some_and(|fs| fs.eq_ignore_ascii_case(FUSE_OPENBOXSYNC_FSTYPE));
                !is_our_fuse && mount_entry_matches_path(&resolved, &lex, &e.mount_point)
            })
            .max_by_key(|e| e.mount_point.as_os_str().len())
            .map(|e| e.mount_point.as_path())
    }

    /// Returns the filesystem type (`fstype`, e.g. `"ext4"`, `"exfat"`, `"fuseblk"`) of the
    /// deepest mounted ancestor matching `path`, if known.
    pub fn fstype_for(&self, path: &Path) -> Option<&str> {
        self.deepest_entry_for(path)
            .and_then(|e| e.fstype.as_deref())
    }

    /// Returns `true` when `path` resides on a filesystem with stable file identity semantics
    /// (POSIX `(dev, ino)` on Unix, or native NTFS/ReFS `(volume_serial, file_index)` on Windows).
    /// Returns `false` on `exFAT`, `vfat`, `FAT32`, Linux `ntfs-3g`/`fuseblk`, `FUSE`, `CIFS`/`SMB`.
    pub fn supports_reliable_posix_inodes(&self, path: &Path) -> bool {
        self.fstype_for(path)
            .is_none_or(fstype_has_reliable_file_ids)
    }

    /// Paths, relative to `folder`, of the disks and network shares mounted somewhere below it.
    pub fn disks_below(&self, folder: &Path) -> BTreeSet<String> {
        // Their content is made up by a program/kernel pseudo-FS, or is gone after a restart anyway.
        const NO_DISKS: &[&str] = &[
            "autofs",
            "binfmt_misc",
            "bpf",
            "cgroup",
            "cgroup2",
            "configfs",
            "debugfs",
            "devpts",
            "devtmpfs",
            "efivarfs",
            "fusectl",
            "hugetlbfs",
            "mqueue",
            "nsfs",
            "overlay",
            "proc",
            "pstore",
            "ramfs",
            "rpc_pipefs",
            "securityfs",
            "selinuxfs",
            "squashfs",
            "sysfs",
            "tmpfs",
            "tracefs",
        ];
        let folders = [
            normalize_lexical_path(folder),
            normalize_lexical_path(&resolve_existing_prefix(folder)),
        ];
        let is_disk = |entry: &&MountEntry| {
            let fstype = entry.fstype.as_deref().unwrap_or_default();
            !NO_DISKS.iter().any(|v| fstype.eq_ignore_ascii_case(v))
                && !fstype.eq_ignore_ascii_case(FUSE_OPENBOXSYNC_FSTYPE)
        };
        self.entries
            .iter()
            .filter(is_disk)
            .filter_map(|entry| {
                let norm_mount = normalize_lexical_path(&entry.mount_point);
                let rel_path = folders
                    .iter()
                    .find_map(|base| strip_mount_prefix_rel(&norm_mount, base))?;
                (!rel_path.is_empty()).then_some(rel_path)
            })
            .collect()
    }

    /// Returns all normalized mount points whose `fstype` is a Linux FUSE filesystem (`fuse*`).
    pub fn fuse_mount_points(&self) -> Vec<PathBuf> {
        self.entries
            .iter()
            .filter(|e| e.fstype.as_deref().is_some_and(is_fuse_fstype))
            .map(|e| normalize_lexical_path(&e.mount_point))
            .collect()
    }

    /// Returns all normalized mount points whose `fstype` is a virtual Linux FUSE filesystem
    /// (`fuse`, `fusectl`, `fuse.*`), excluding block-backed `fuseblk` (`ntfs-3g` / `fuse-exfat`).
    pub fn virtual_fuse_mount_points(&self) -> Vec<PathBuf> {
        self.entries
            .iter()
            .filter(|e| e.fstype.as_deref().is_some_and(is_virtual_fuse_fstype))
            .map(|e| normalize_lexical_path(&e.mount_point))
            .collect()
    }

    fn deepest_lexical_entry_for(&self, path: &Path) -> Option<&MountEntry> {
        let norm = normalize_lexical_path(path);
        // Upper and lower case are the same folder on Windows, so a look-up by name can miss there.
        #[cfg(windows)]
        let position = self
            .by_mount_point
            .iter()
            .filter(|(mount_point, _)| mount_point_matches_path(&norm, mount_point))
            .max_by_key(|(mount_point, _)| mount_point.as_os_str().len())
            .map(|(_, position)| position);
        #[cfg(not(windows))]
        let position = norm
            .ancestors()
            .find_map(|ancestor| self.by_mount_point.get(ancestor));
        position.map(|&position| &self.entries[position])
    }

    /// Zero-syscall lexical check returning `true` when `path`'s deepest lexical mountpoint
    /// recorded in this `MountTable` has a `fuse*` `fstype` (safe to call on Tokio threads without
    /// triggering self-FUSE re-entrancy, and accurate when non-FUSE mounts sit beneath a FUSE `/`).
    pub fn is_under_fuse_mount_lexical(&self, path: &Path) -> bool {
        self.deepest_lexical_entry_for(path)
            .and_then(|e| e.fstype.as_deref())
            .is_some_and(is_fuse_fstype)
    }

    /// Zero-syscall lexical check returning `true` when `path`'s deepest lexical mountpoint has
    /// a virtual FUSE `fstype` (`fuse`, `fusectl`, `fuse.*`, excluding `fuseblk` like `ntfs-3g`).
    pub fn is_under_virtual_fuse_mount_lexical(&self, path: &Path) -> bool {
        self.deepest_lexical_entry_for(path)
            .and_then(|e| e.fstype.as_deref())
            .is_some_and(is_virtual_fuse_fstype)
    }
}

fn unescape_mountinfo_field(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                if let Ok(oct_str) = std::str::from_utf8(oct) {
                    if let Ok(val) = u8::from_str_radix(oct_str, 8) {
                        out.push(val);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(OsString::from_vec(out))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&out).into_owned())
    }
}

pub fn active_openboxsync_fuse_mounts() -> Vec<PathBuf> {
    openboxsync_fuse_mounts()
        .into_iter()
        .map(|(_, mount_point)| mount_point)
        .collect()
}

/// `(device minor, mount point)` of every `fuse.openboxsync` mount on this host.
fn openboxsync_fuse_mounts() -> Vec<(u32, PathBuf)> {
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(content) = fs::read_to_string("/proc/self/mountinfo") else {
            return Vec::new();
        };
        let needle = FUSE_OPENBOXSYNC_FSTYPE.as_bytes();
        let mut mounts = Vec::new();
        for line in content.lines() {
            if !line
                .as_bytes()
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle))
            {
                continue;
            }
            let mut fields = line.split_whitespace();
            let (Some(device), Some(raw_mp)) = (fields.nth(2), fields.nth(1)) else {
                continue;
            };
            let Some(minor) = device.split_once(':').and_then(|(_, m)| m.parse().ok()) else {
                continue;
            };
            // After mount_point (index 4), skip index 5 (mount options) and scan to `-`,
            // then read the fstype token right after `-`.
            let fstype_matches = fields
                .skip(1)
                .skip_while(|&tok| tok != "-")
                .nth(1)
                .map(unescape_mountinfo_field)
                .is_some_and(|fs| {
                    fs.to_string_lossy()
                        .eq_ignore_ascii_case(FUSE_OPENBOXSYNC_FSTYPE)
                });
            if fstype_matches {
                let mount_point = normalize_lexical_path(&unescape_mountinfo_field(raw_mp));
                mounts.push((minor, mount_point));
            }
        }
        mounts
    }
}

pub fn resolve_existing_prefix_with_fuse_mounts(path: &Path, fuse_mounts: &[PathBuf]) -> PathBuf {
    // On Windows, a leading `/` or `\` without a drive prefix (such as POSIX fixture paths
    // `/mnt/Drive/Box`) would cause `fs::canonicalize("/")` to inject the current working drive
    // letter (`D:\...`). Keep prefix-less rooted paths lexical on Windows.
    #[cfg(windows)]
    if path.has_root() && !path.is_absolute() {
        return normalize_lexical_path(path);
    }

    let is_inside_fuse = |p: &Path| {
        let lp = normalize_lexical_path(p);
        fuse_mounts.iter().any(|mp| lp == *mp || lp.starts_with(mp))
    };

    if !is_inside_fuse(path) {
        if let Ok(canon) = fs::canonicalize(path) {
            return crate::platform::strip_windows_extended_prefix_path(&canon);
        }
    }
    let mut missing_tail = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        missing_tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if !is_inside_fuse(parent) {
            if let Ok(mut canon) = fs::canonicalize(parent) {
                canon = crate::platform::strip_windows_extended_prefix_path(&canon);
                for part in missing_tail.iter().rev() {
                    canon.push(part);
                }
                return normalize_lexical_path(&canon);
            }
        }
        cur = parent;
    }
    normalize_lexical_path(path)
}

fn mount_entry_matches_path(resolved: &Path, lex: &Path, mount_point: &Path) -> bool {
    let norm_mp = normalize_lexical_path(mount_point);
    let direct =
        mount_point_matches_path(resolved, &norm_mp) || mount_point_matches_path(lex, &norm_mp);
    #[cfg(windows)]
    {
        direct
            || (norm_mp != Path::new("/")
                && norm_mp != Path::new("\\")
                && mount_point_matches_path(resolved, &resolve_existing_prefix(mount_point)))
    }
    #[cfg(not(windows))]
    {
        direct
    }
}

fn mount_points_equal(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        let a_s = crate::platform::strip_windows_extended_prefix_path(a)
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        let b_s = crate::platform::strip_windows_extended_prefix_path(b)
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        a_s == b_s
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn strip_mount_prefix_rel(mount_point: &Path, base: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        let norm_mp = crate::platform::strip_windows_extended_prefix_path(mount_point);
        let norm_base = crate::platform::strip_windows_extended_prefix_path(base);
        let mp_raw: Vec<String> = norm_mp
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let mp_lc: Vec<String> = mp_raw
            .iter()
            .map(|s| s.replace('/', "\\").to_ascii_lowercase())
            .collect();
        let base_lc: Vec<String> = norm_base
            .components()
            .map(|c| {
                c.as_os_str()
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_ascii_lowercase()
            })
            .collect();
        if base_lc.is_empty()
            || mp_lc.len() <= base_lc.len()
            || mp_lc[..base_lc.len()] != base_lc[..]
        {
            return None;
        }
        let rel = mp_raw[base_lc.len()..].join("/");
        (!rel.is_empty()).then_some(rel)
    }
    #[cfg(not(windows))]
    {
        let below = mount_point.strip_prefix(base).ok()?;
        let rel = below
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        (!rel.is_empty()).then_some(rel)
    }
}

fn mount_point_matches_path(path: &Path, mount_point: &Path) -> bool {
    #[cfg(windows)]
    {
        let norm_path = crate::platform::strip_windows_extended_prefix_path(path);
        let norm_mp = crate::platform::strip_windows_extended_prefix_path(mount_point);
        // Synthetic single-volume root `/` used by cross-platform unit/integration fixtures;
        // real Windows volumes from `MountTable::from_host()` always carry `X:\...` prefixes.
        if (norm_mp == Path::new("/") || norm_mp == Path::new("\\"))
            && (norm_path.is_absolute() || norm_path.has_root())
        {
            return true;
        }
        let path_comps: Vec<String> = norm_path
            .components()
            .map(|c| {
                c.as_os_str()
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_ascii_lowercase()
            })
            .collect();
        let mp_comps: Vec<String> = norm_mp
            .components()
            .map(|c| {
                c.as_os_str()
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_ascii_lowercase()
            })
            .collect();
        !mp_comps.is_empty()
            && path_comps.len() >= mp_comps.len()
            && path_comps[..mp_comps.len()] == mp_comps[..]
    }
    #[cfg(not(windows))]
    {
        path == mount_point || path.starts_with(mount_point)
    }
}

/// Resolves canonical ancestor prefixes of `path` while **never** issuing synchronous VFS syscalls
/// (`fs::canonicalize`) at or inside active `fuse.openboxsync` mountpoints (preventing self-FUSE
/// re-entrancy deadlocks when called on Tokio worker threads inside the daemon).
pub fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let fuse_mounts = active_openboxsync_fuse_mounts();
    resolve_existing_prefix_with_fuse_mounts(path, &fuse_mounts)
}

pub fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Reads a trimmed machine ID from `path`.
pub fn read_machine_id_from(path: &Path) -> io::Result<String> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("machine-id file is empty: {}", path.display()),
        ));
    }
    Ok(trimmed)
}

/// Reads the host machine ID (`/etc/machine-id` on Linux, `MachineGuid` registry value on Windows).
pub fn read_host_machine_id() -> io::Result<String> {
    read_host_machine_id_platform()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutostartAction {
    DisabledNoOp,
    Created(PathBuf),
    Updated {
        path: PathBuf,
        old_exec: Option<String>,
        new_exec: String,
    },
    UpToDate(PathBuf),
    Removed(PathBuf),
    SkippedNoExecPath,
}

fn format_desktop_exec_value(exec_path: &Path) -> String {
    crate::desktop_args::desktop_format_exec_program(exec_path)
}

fn desktop_needs_explicit_home_arg(
    exec_path: &Path,
    state_root: Option<&Path>,
    real_home: Option<&RealUserHome>,
) -> Option<String> {
    let sr = state_root?;
    if let Some(rh) = real_home {
        if sr == rh.default_non_portable_state_root() {
            return None;
        }
    }
    if sr
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == ".AppImage.home" || name.ends_with(".AppImage.home"))
    {
        return None;
    }
    let mut portable_home_os = exec_path.as_os_str().to_os_string();
    portable_home_os.push(".home");
    if Path::new(&portable_home_os) == sr {
        return None;
    }
    Some(crate::desktop_args::desktop_quote_exec_arg(
        &sr.to_string_lossy(),
    ))
}

fn format_desktop_exec_prefix(
    exec_path: &Path,
    state_root: Option<&Path>,
    real_home: Option<&RealUserHome>,
) -> String {
    let exec_val = format_desktop_exec_value(exec_path);
    match desktop_needs_explicit_home_arg(exec_path, state_root, real_home) {
        Some(home_q) => format!("{exec_val} --home {home_q}"),
        None => exec_val,
    }
}

pub fn render_autostart_desktop(exec_path: &Path) -> String {
    render_autostart_desktop_with_state_root(exec_path, None, None)
}

pub fn render_autostart_desktop_with_state_root(
    exec_path: &Path,
    state_root: Option<&Path>,
    real_home: Option<&RealUserHome>,
) -> String {
    let cli_prefix = format_desktop_exec_prefix(exec_path, state_root, real_home);
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=OpenBoxSync\n\
         Comment=OpenBoxSync Background Sync Daemon & System Tray (Unofficial Box Client)\n\
         Exec={cli_prefix}\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n\
         StartupNotify=false\n"
    )
}

/// Writes the embedded OpenBoxSync SVG icon inside `state_root/openboxsync.svg` (`0644`) so
/// `~/.local/share/applications/openboxsync.desktop` displays the real OpenBoxSync icon in the
/// Start / Application Menu without writing extra files outside `.AppImage.home`.
pub fn ensure_state_icon_svg(state_root: &Path) -> io::Result<PathBuf> {
    let icon_path = state_root.join(STATE_ICON_FILENAME);
    if fs::read_to_string(&icon_path).ok().as_deref() != Some(EMBEDDED_APP_ICON_SVG) {
        write_file_atomic_preserve_dir(&icon_path, EMBEDDED_APP_ICON_SVG.as_bytes(), 0o644)?;
    }
    Ok(icon_path)
}

pub fn render_application_desktop(exec_path: &Path) -> String {
    render_application_desktop_with_icon(exec_path, None)
}

pub fn render_application_desktop_with_icon(exec_path: &Path, icon_path: Option<&Path>) -> String {
    render_application_desktop_with_options(exec_path, icon_path, None, None)
}

pub fn render_application_desktop_with_options(
    exec_path: &Path,
    icon_path: Option<&Path>,
    state_root: Option<&Path>,
    real_home: Option<&RealUserHome>,
) -> String {
    let cli_prefix = format_desktop_exec_prefix(exec_path, state_root, real_home);
    let icon_val = icon_path
        .map(|p| crate::desktop_args::escape_desktop_keyfile_string(&p.to_string_lossy()))
        .unwrap_or_else(|| "folder-cloud".to_string());
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=OpenBoxSync\n\
         Comment=Unofficial Portable Linux Sync Client for Box\n\
         Exec={cli_prefix} --ui --folders\n\
         Icon={icon_val}\n\
         StartupWMClass=openboxsync\n\
         Terminal=false\n\
         Categories=Network;FileTransfer;Utility;\n\
         StartupNotify=true\n\
         Actions=StartDaemon;Setup;Conflicts;Recovery;QuitDaemon;\n\
         \n\
         [Desktop Action StartDaemon]\n\
         Name=Start Background Sync Daemon\n\
         Exec={cli_prefix}\n\
         \n\
         [Desktop Action Setup]\n\
         Name=Open Setup Wizard\n\
         Exec={cli_prefix} --ui --setup\n\
         \n\
         [Desktop Action Conflicts]\n\
         Name=Resolve Conflicts\n\
         Exec={cli_prefix} --ui --conflicts\n\
         \n\
         [Desktop Action Recovery]\n\
         Name=Open Safety Recovery\n\
         Exec={cli_prefix} --ui --recovery\n\
         \n\
         [Desktop Action QuitDaemon]\n\
         Name=Quit OpenBoxSync Daemon\n\
         Exec={cli_prefix} quit\n"
    )
}

fn extract_desktop_exec(contents: &str) -> Option<String> {
    contents.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed.strip_prefix("Exec=").map(|v| v.trim().to_string())
    })
}

fn heal_desktop_file(
    desktop_path: PathBuf,
    expected_exec: String,
    _expected_icon: Option<&str>,
    rendered: String,
) -> io::Result<AutostartAction> {
    if !desktop_path.exists() {
        write_file_atomic_preserve_dir(&desktop_path, rendered.as_bytes(), 0o644)?;
        return Ok(AutostartAction::Created(desktop_path));
    }

    let existing = fs::read_to_string(&desktop_path)?;
    if existing == rendered {
        return Ok(AutostartAction::UpToDate(desktop_path));
    }
    let old_exec = extract_desktop_exec(&existing);

    write_file_atomic_preserve_dir(&desktop_path, rendered.as_bytes(), 0o644)?;
    Ok(AutostartAction::Updated {
        path: desktop_path,
        old_exec,
        new_exec: expected_exec,
    })
}

/// Checks and self-heals autostart when `enabled == true`
/// (`~/.config/autostart/openboxsync.desktop` on Unix; `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync` on Windows).
/// When `enabled == false`, performs zero writes outside the state root.
pub fn heal_autostart_entry(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
) -> io::Result<AutostartAction> {
    heal_autostart_entry_with_state_root(real_home, enabled, current_exec, None)
}

/// Returns `true` when `exec_path` points to the ephemeral AppImage runtime copy inside
/// `<state_root>/runtime/` (which must never be persisted into autostart, desktop shortcuts, or
/// self-update targets).
pub fn is_runtime_copy_executable(exec_path: &Path, state_root: Option<&Path>) -> bool {
    let norm_exec = normalize_lexical_path(exec_path);
    if let Some(sr) = state_root {
        let runtime_dir = normalize_lexical_path(&sr.join("runtime"));
        if norm_exec.starts_with(&runtime_dir) {
            return true;
        }
    }
    if let Some(parent) = norm_exec.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some("runtime") {
            if let Some(grandparent) = parent.parent() {
                if grandparent.join("state.sqlite").exists()
                    || grandparent.join("run.lock").exists()
                    || grandparent.join("auth").is_dir()
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn heal_autostart_entry_with_state_root(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
    state_root: Option<&Path>,
) -> io::Result<AutostartAction> {
    if !enabled {
        return Ok(AutostartAction::DisabledNoOp);
    }

    let Some(exec_path) = current_exec.filter(|p| !is_runtime_copy_executable(p, state_root))
    else {
        return Ok(AutostartAction::SkippedNoExecPath);
    };

    #[cfg(windows)]
    {
        let home_suffix =
            match desktop_needs_explicit_home_arg(exec_path, state_root, Some(real_home)) {
                Some(_) => state_root
                    .map(|sr| format!(" --home \"{}\"", sr.display()))
                    .unwrap_or_default(),
                None => String::new(),
            };
        let expected_cmd = format!(
            "\"{}\"{home_suffix} --no-ui-on-startup",
            exec_path.display()
        );
        let reg_marker =
            PathBuf::from(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync");
        match crate::platform::read_windows_autostart_value() {
            None => {
                crate::platform::write_windows_autostart_value(&expected_cmd)?;
                Ok(AutostartAction::Created(reg_marker))
            }
            Some(existing) if existing == expected_cmd => Ok(AutostartAction::UpToDate(reg_marker)),
            Some(existing) => {
                crate::platform::write_windows_autostart_value(&expected_cmd)?;
                Ok(AutostartAction::Updated {
                    path: reg_marker,
                    old_exec: Some(existing),
                    new_exec: expected_cmd,
                })
            }
        }
    }

    #[cfg(not(windows))]
    {
        let desktop_path = real_home.autostart_desktop_path();
        let expected_exec = format_desktop_exec_prefix(exec_path, state_root, Some(real_home));
        let rendered =
            render_autostart_desktop_with_state_root(exec_path, state_root, Some(real_home));
        heal_desktop_file(desktop_path, expected_exec, None, rendered)
    }
}

/// Explicitly toggles "Start on Login" in SQLite and creates/updates or removes the OS autostart entry.
pub fn set_autostart_enabled(
    store: &StateStore,
    real_home: &RealUserHome,
    exec_path: &Path,
    enabled: bool,
) -> Result<AutostartAction, StartupError> {
    store.set_autostart_enabled_meta(enabled)?;
    let state_root = store.state_root_dir();
    if enabled {
        Ok(heal_autostart_entry_with_state_root(
            real_home,
            true,
            Some(exec_path),
            state_root.as_deref(),
        )?)
    } else {
        #[cfg(windows)]
        {
            let _ = (real_home, exec_path);
            let reg_marker =
                PathBuf::from(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync");
            if crate::platform::remove_windows_autostart_value()? {
                Ok(AutostartAction::Removed(reg_marker))
            } else {
                Ok(AutostartAction::DisabledNoOp)
            }
        }
        #[cfg(not(windows))]
        {
            let desktop_path = real_home.autostart_desktop_path();
            if desktop_path.exists() {
                fs::remove_file(&desktop_path)?;
                Ok(AutostartAction::Removed(desktop_path))
            } else {
                Ok(AutostartAction::DisabledNoOp)
            }
        }
    }
}

/// Checks and self-heals `~/.local/share/applications/openboxsync.desktop` when `enabled == true`.
/// Strictly opt-in: when `enabled == false`, performs zero filesystem writes outside `.AppImage.home`.
pub fn heal_desktop_shortcut_entry(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
) -> io::Result<AutostartAction> {
    heal_desktop_shortcut_entry_with_state_root(real_home, enabled, current_exec, None)
}

pub fn heal_desktop_shortcut_entry_with_state_root(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
    state_root: Option<&Path>,
) -> io::Result<AutostartAction> {
    if !enabled {
        return Ok(AutostartAction::DisabledNoOp);
    }

    let Some(exec_path) = current_exec.filter(|p| !is_runtime_copy_executable(p, state_root))
    else {
        return Ok(AutostartAction::SkippedNoExecPath);
    };

    let icon_path = state_root.and_then(|sr| ensure_state_icon_svg(sr).ok());
    let expected_icon_str = icon_path
        .as_ref()
        .map(|p| crate::desktop_args::escape_desktop_keyfile_string(&p.to_string_lossy()));
    let desktop_path = real_home.application_desktop_path();
    let expected_exec = format!(
        "{} --ui --folders",
        format_desktop_exec_prefix(exec_path, state_root, Some(real_home))
    );
    let rendered = render_application_desktop_with_options(
        exec_path,
        icon_path.as_deref(),
        state_root,
        Some(real_home),
    );
    heal_desktop_file(
        desktop_path,
        expected_exec,
        expected_icon_str.as_deref(),
        rendered,
    )
}

/// Explicitly toggles the opt-in `~/.local/share/applications/openboxsync.desktop` launcher shortcut
/// in SQLite and creates/updates or removes the `.desktop` file.
pub fn set_desktop_shortcut_enabled(
    store: &StateStore,
    real_home: &RealUserHome,
    exec_path: &Path,
    enabled: bool,
) -> Result<AutostartAction, StartupError> {
    store.set_desktop_shortcut_enabled_meta(enabled)?;
    let state_root = store.state_root_dir();
    if enabled {
        Ok(heal_desktop_shortcut_entry_with_state_root(
            real_home,
            true,
            Some(exec_path),
            state_root.as_deref(),
        )?)
    } else {
        let desktop_path = real_home.application_desktop_path();
        if desktop_path.exists() {
            fs::remove_file(&desktop_path)?;
            Ok(AutostartAction::Removed(desktop_path))
        } else {
            Ok(AutostartAction::DisabledNoOp)
        }
    }
}

/// Async hook to abort expired Box chunked upload sessions (`DELETE /files/upload_sessions/{id}`).
#[async_trait]
pub trait UploadSessionAborter: Send + Sync {
    async fn abort_upload_session(&self, session_id: &str) -> Result<(), String>;
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepFilesResult {
    pub removed_files: Vec<PathBuf>,
    pub skipped_active: usize,
    pub errors: Vec<String>,
}

/// Deletes stale `.boxpart` temporary files older than `max_age` directly via `unlink`,
/// skipping symlinks and any path referenced by an active transfer session.
pub fn sweep_stale_boxparts(
    scan_dirs: &[PathBuf],
    active_temp_paths: &HashSet<PathBuf>,
    now: SystemTime,
    max_age: Duration,
) -> SweepFilesResult {
    sweep_stale_boxparts_skipping(scan_dirs, &[], active_temp_paths, now, max_age)
}

/// Deletes stale `.boxpart` temporary files older than `max_age` directly via `unlink`,
/// strictly skipping `skip_dirs` (such as nested `OnlineOnly` or `fuse*` mountpoints), symlinks,
/// and any path referenced by an active transfer session.
pub fn sweep_stale_boxparts_skipping(
    scan_dirs: &[PathBuf],
    skip_dirs: &[PathBuf],
    active_temp_paths: &HashSet<PathBuf>,
    now: SystemTime,
    max_age: Duration,
) -> SweepFilesResult {
    sweep_stale_boxparts_with_ignores(scan_dirs, skip_dirs, &[], active_temp_paths, now, max_age)
}

/// Deletes stale `.boxpart` temporary files older than `max_age`, pre-filtering regular non-`.boxpart`
/// files via `readdir` `d_type` + filename suffix BEFORE calling `symlink_metadata`, and skipping
/// both `skip_dirs` and ignored/excluded directories under `root_ignores`.
pub fn sweep_stale_boxparts_with_ignores(
    scan_dirs: &[PathBuf],
    skip_dirs: &[PathBuf],
    root_ignores: &[(PathBuf, crate::ignore::IgnoreFilter)],
    active_temp_paths: &HashSet<PathBuf>,
    now: SystemTime,
    max_age: Duration,
) -> SweepFilesResult {
    let normalized_active: HashSet<PathBuf> = active_temp_paths
        .iter()
        .map(|p| normalize_lexical_path(p))
        .collect();
    let normalized_skips: Vec<PathBuf> = skip_dirs
        .iter()
        .map(|p| normalize_lexical_path(p))
        .collect();
    let normalized_root_ignores: Vec<(PathBuf, &crate::ignore::IgnoreFilter)> = root_ignores
        .iter()
        .map(|(root, ig)| (normalize_lexical_path(root), ig))
        .collect();

    let is_skipped_dir = |p: &Path| {
        let lp = normalize_lexical_path(p);
        if normalized_skips
            .iter()
            .any(|sk| lp == *sk || lp.starts_with(sk))
        {
            return true;
        }
        for (norm_root, ig) in &normalized_root_ignores {
            if lp != *norm_root && lp.starts_with(norm_root) {
                if let Some(rel) = relative_subpath_str(norm_root, &lp) {
                    if !rel.ends_with(".boxpart") && ig.should_ignore_local(&rel, true) {
                        return true;
                    }
                }
            }
        }
        false
    };

    let mut result = SweepFilesResult::default();
    let mut stack: Vec<PathBuf> = scan_dirs
        .iter()
        .filter(|d| !is_skipped_dir(d))
        .cloned()
        .collect();

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound || is_enotconn_error(&e) => continue,
            Err(e) => {
                result
                    .errors
                    .push(format!("read_dir {}: {e}", dir.display()));
                continue;
            }
        };

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if is_enotconn_error(&e) => continue,
                Err(e) => {
                    result
                        .errors
                        .push(format!("dir entry {}: {e}", dir.display()));
                    continue;
                }
            };
            let file_name = entry.file_name();
            let is_boxpart = file_name.to_str().is_some_and(|n| {
                n.ends_with(".boxpart")
                    || (n.starts_with("openboxsync-waf-") && n.ends_with(".gz.tmp"))
            });
            let path = entry.path();

            // Zero-`lstat` fast path using `readdir` `d_type`: skip non-`.boxpart` regular files,
            // symlinks, and excluded/ignored subdirectories without issuing `symlink_metadata`.
            match entry.file_type() {
                Ok(ft) => {
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        if !is_skipped_dir(&path) {
                            stack.push(path);
                        }
                        continue;
                    }
                    if !ft.is_file() || !is_boxpart {
                        continue;
                    }
                }
                Err(e) if is_enotconn_error(&e) => continue,
                Err(_) => {
                    if is_skipped_dir(&path) {
                        continue;
                    }
                }
            }

            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if is_enotconn_error(&e) => continue,
                Err(e) => {
                    result
                        .errors
                        .push(format!("metadata {}: {e}", path.display()));
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if !is_skipped_dir(&path) {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() || !is_boxpart {
                continue;
            }

            let norm_path = normalize_lexical_path(&path);
            let canon_path = fs::canonicalize(&path)
                .ok()
                .map(|p| crate::platform::strip_windows_extended_prefix_path(&p));
            if normalized_active.contains(&norm_path)
                || canon_path.as_ref().is_some_and(|cp| {
                    normalized_active.contains(cp) || active_temp_paths.contains(cp)
                })
            {
                result.skipped_active += 1;
                continue;
            }

            let modified = match meta.modified() {
                Ok(m) => m,
                Err(e) => {
                    result.errors.push(format!("mtime {}: {e}", path.display()));
                    continue;
                }
            };

            let is_stale = match now.duration_since(modified) {
                Ok(age) => age >= max_age,
                Err(_) => false,
            };
            if !is_stale {
                continue;
            }

            match remove_file_with_lock_retry(&path) {
                Ok(()) => result.removed_files.push(path),
                Err(e) => result
                    .errors
                    .push(format!("remove {}: {e}", path.display())),
            }
        }
    }

    result
}

#[derive(Debug, Clone)]
pub struct StartupEnvironment {
    pub app_paths: AppPaths,
    pub real_user_home: RealUserHome,
    pub machine_id: String,
    pub mount_table: MountTable,
    pub current_exec: Option<PathBuf>,
    pub now: DateTime<Utc>,
    pub now_system: SystemTime,
    pub stale_boxpart_age: Duration,
}

impl StartupEnvironment {
    /// Builds a `StartupEnvironment` from the live host OS.
    pub fn from_host(app_paths: AppPaths) -> io::Result<Self> {
        let real_user_home = RealUserHome::resolve()?;
        let machine_id = read_host_machine_id()?;
        let mount_table = MountTable::from_proc_mountinfo()?;
        let current_exec = env::var_os("APPIMAGE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env::current_exe()
                    .ok()
                    .filter(|exe| !is_runtime_copy_executable(exe, Some(app_paths.root())))
            });

        Ok(Self {
            app_paths,
            real_user_home,
            machine_id,
            mount_table,
            current_exec,
            now: Utc::now(),
            now_system: SystemTime::now(),
            stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryIssue {
    DbIntegrityFailed(Vec<String>),
    MachineIdChanged {
        stored: String,
        current: String,
    },
    SyncRootMissing {
        root_id: i64,
        path: PathBuf,
    },
    SyncRootUnmounted {
        root_id: i64,
        path: PathBuf,
        expected_mount_point: Option<PathBuf>,
        /// Another drive is there in place of the one that is missing.
        #[serde(default)]
        other_drive: bool,
    },
    RootMarkerMissing {
        root_id: i64,
        path: PathBuf,
        expected_uuid: String,
    },
    RootMarkerCorrupted {
        root_id: i64,
        path: PathBuf,
        detail: String,
    },
    RootMarkerMismatch {
        root_id: i64,
        path: PathBuf,
        expected_uuid: String,
        found_uuid: String,
    },
}

/// Returns `true` when `issues` is non-empty and consists exclusively of missing-drive issues
/// (`RecoveryIssue::SyncRootUnmounted { other_drive: false, .. }`), indicating the daemon can
/// calmly wait for the drive to mount and auto-resume rather than escalating to a critical manual
/// recovery lock. A replaced drive (`other_drive: true`) will never come back on its own and MUST
/// trigger recovery.
pub fn is_waiting_for_drive_only(issues: &[RecoveryIssue]) -> bool {
    !issues.is_empty()
        && issues.iter().all(|issue| {
            matches!(
                issue,
                RecoveryIssue::SyncRootUnmounted {
                    other_drive: false,
                    ..
                }
            )
        })
}

pub fn concerns_a_single_folder(issue: &RecoveryIssue) -> bool {
    !recovery_issue_root_ids(std::slice::from_ref(issue)).is_empty()
}

/// Whether nothing is wrong but single folders, so that looking at them again may end the wait.
pub fn concern_single_folders(issues: &[RecoveryIssue]) -> bool {
    !issues.is_empty() && issues.iter().all(concerns_a_single_folder)
}

/// Whether a drive was replaced. Unlike a missing one it does not come back by itself.
pub fn is_other_drive_connected(issues: &[RecoveryIssue]) -> bool {
    issues.iter().any(|issue| {
        matches!(
            issue,
            RecoveryIssue::SyncRootUnmounted {
                other_drive: true,
                ..
            }
        )
    })
}

/// Returns the set of sync root IDs currently flagged in `issues` so `ActiveFolderWatcher`
/// never attaches `inotify` watches to unmounted empty mountpoint directories.
pub fn recovery_issue_root_ids(issues: &[RecoveryIssue]) -> HashSet<i64> {
    issues
        .iter()
        .filter_map(|issue| match issue {
            RecoveryIssue::SyncRootMissing { root_id, .. }
            | RecoveryIssue::SyncRootUnmounted { root_id, .. }
            | RecoveryIssue::RootMarkerMissing { root_id, .. }
            | RecoveryIssue::RootMarkerCorrupted { root_id, .. }
            | RecoveryIssue::RootMarkerMismatch { root_id, .. } => Some(*root_id),
            RecoveryIssue::DbIntegrityFailed(_) | RecoveryIssue::MachineIdChanged { .. } => None,
        })
        .collect()
}

/// Returns a deduplicated, sorted list of human-readable mount points (falling back to root paths)
/// for all `RecoveryIssue::SyncRootUnmounted` entries in `issues`.
pub fn format_waiting_mount_points(issues: &[RecoveryIssue]) -> Vec<String> {
    let mut labels: Vec<String> = issues
        .iter()
        .filter_map(|issue| match issue {
            RecoveryIssue::SyncRootUnmounted {
                path,
                expected_mount_point,
                ..
            } => Some(
                expected_mount_point
                    .as_deref()
                    .unwrap_or(path.as_path())
                    .display()
                    .to_string(),
            ),
            _ => None,
        })
        .collect();
    labels.sort();
    labels.dedup();
    labels
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootValidationResult {
    /// What nothing may be synced with.
    pub issues: Vec<RecoveryIssue>,
    /// What concerns single folders, which wait while the healthy ones go on.
    pub waiting_folders: Vec<RecoveryIssue>,
    pub healthy_roots: Vec<i64>,
    pub healthy_root_dirs: Vec<PathBuf>,
    pub skip_boxpart_dirs: Vec<PathBuf>,
    pub unmounted_stale_fuse_roots: Vec<PathBuf>,
}

pub(crate) fn is_root_mount_missing(
    root: &SyncRoot,
    effective_path: &Path,
    mount_table: &MountTable,
) -> bool {
    root.expected_mount_point.as_deref().is_some_and(|mp| {
        let mp_path = Path::new(mp);
        if mount_table.is_mounted(mp_path) {
            return false;
        }
        // Never mistake an unmounted OnlineOnly virtual FUSE root directory itself for a
        // missing physical drive when its enclosing host mount point is present.
        if root.sync_mode == SyncMode::OnlineOnly
            && normalize_lexical_path(mp_path) == normalize_lexical_path(effective_path)
        {
            if let Some(parent_dir) = effective_path.parent() {
                if mount_table.mount_point_for(parent_dir).is_some() {
                    return false;
                }
            }
        }
        true
    })
}

/// The mounts to go by instead of those of this computer. Shared, because they change.
pub type SharedMounts = Arc<Mutex<MountTable>>;

/// Fast, zero-disk-I/O check inspecting only `mount_table` for enabled sync roots whose expected
/// underlying mount point has disappeared (e.g., VeraCrypt or removable drive unmounted).
pub fn detect_unmounted_roots(
    store: &StateStore,
    mount_table: &MountTable,
) -> Result<Vec<RecoveryIssue>, StartupError> {
    let mut unmounted = Vec::new();
    for root in store.list_sync_roots()? {
        if !root.enabled {
            continue;
        }
        let effective_path = effective_sync_root_path(&root).to_path_buf();
        if is_root_mount_missing(&root, &effective_path, mount_table) {
            unmounted.push(RecoveryIssue::SyncRootUnmounted {
                root_id: root.id,
                path: effective_path,
                expected_mount_point: root.expected_mount_point.map(PathBuf::from),
                other_drive: false,
            });
        }
    }
    Ok(unmounted)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StartupMode {
    NeedsFirstRunSetup,
    Ready,
    PausedNeedsRecovery(Vec<RecoveryIssue>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthHealth {
    NotChecked,
    Healthy,
    NeedsReauth(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    pub pruned_activity_rows: usize,
    pub reclaimed_db_pages: i64,
    pub boxparts_removed: Vec<PathBuf>,
    pub boxparts_skipped_active: usize,
    pub aborted_upload_sessions: Vec<String>,
    pub abort_errors: Vec<String>,
    pub file_sweep_errors: Vec<String>,
    #[serde(default)]
    pub unmounted_stale_fuse_roots: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupReport {
    pub mode: StartupMode,
    pub db_integrity_ok: bool,
    #[serde(default)]
    pub previous_run_unclean: bool,
    #[serde(default)]
    pub deep_integrity_check_ran: bool,
    pub autostart: AutostartAction,
    pub desktop_shortcut: AutostartAction,
    pub auth_health: AuthHealth,
    pub healthy_roots: Vec<i64>,
    /// See [`RootValidationResult::waiting_folders`].
    #[serde(default)]
    pub waiting_folders: Vec<RecoveryIssue>,
    pub sweep: SweepReport,
}

/// Validates machine identity, sync root mounts and `.openboxsync-root` (or legacy `.boxsync-root`)
/// markers, autostart/application `.desktop` paths, optional Box auth health, and performs
/// self-cleaning sweeps before sync workers start.
pub struct StartupValidator;

/// Returns the numbers of removed log lines and freed database pages.
fn tidy_up_records(store: &StateStore) -> Result<(usize, i64), DbError> {
    let pruned = store.prune_activity_log(ACTIVITY_LOG_MAX_ROWS)?;
    store.prune_unconfirmed_transfers()?;
    store.prune_unconfirmed_moves()?;
    store.prune_withdrawn_uploads()?;
    Ok((pruned, store.reclaim_space_for_startup()?))
}

impl StartupValidator {
    /// Lightweight validation of `machine_id`, sync-root mounts, device IDs, and
    /// `.openboxsync-root` UUID markers without running slow SQLite `quick_check` or
    /// full-tree `.boxpart` sweeps (used for fast event-driven mount-resume checks).
    pub fn validate_roots_and_machine(
        store: &StateStore,
        env: &StartupEnvironment,
    ) -> Result<RootValidationResult, StartupError> {
        let mut issues = Vec::new();

        // 1. Machine ID check
        let machine_id_matched = match store.machine_id()? {
            Some(stored) if stored == env.machine_id => true,
            Some(stored) => {
                issues.push(RecoveryIssue::MachineIdChanged {
                    stored,
                    current: env.machine_id.clone(),
                });
                false
            }
            None => {
                issues.push(RecoveryIssue::MachineIdChanged {
                    stored: "<missing>".to_string(),
                    current: env.machine_id.clone(),
                });
                false
            }
        };

        // 2. Sync root existence, mount check, device check, and .openboxsync-root UUID verification.
        // Recover orphaned FUSE `ENOTCONN` endpoints deepest-first BEFORE validating enclosing parents.
        let mut enabled_roots: Vec<SyncRoot> = store
            .list_sync_roots()?
            .into_iter()
            .filter(|r| r.enabled)
            .collect();
        let mut unmounted_stale_fuse_roots = Vec::new();
        let mut ordered_for_enotconn = enabled_roots.clone();
        sort_roots_deepest_first(&mut ordered_for_enotconn);
        for root in &ordered_for_enotconn {
            let effective_path = effective_sync_root_path(root).to_path_buf();
            if fs::symlink_metadata(&effective_path)
                .err()
                .is_some_and(|e| is_enotconn_error(&e))
                && unmount_fuse_mountpoint(&effective_path).is_ok()
            {
                unmounted_stale_fuse_roots.push(effective_path);
            }
        }

        let mut healthy_roots = Vec::new();
        let mut healthy_root_dirs = Vec::new();
        let mut skip_boxpart_dirs: Vec<PathBuf> = env.mount_table.virtual_fuse_mount_points();
        for root in &enabled_roots {
            if matches!(
                root.sync_mode,
                SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
            ) {
                skip_boxpart_dirs.push(effective_sync_root_path(root).to_path_buf());
            }
        }

        for root in enabled_roots.drain(..) {
            let effective_path = effective_sync_root_path(&root).to_path_buf();

            if is_root_mount_missing(&root, &effective_path, &env.mount_table) {
                issues.push(RecoveryIssue::SyncRootUnmounted {
                    root_id: root.id,
                    path: effective_path,
                    expected_mount_point: root.expected_mount_point.map(PathBuf::from),
                    other_drive: false,
                });
                continue;
            }

            if !effective_path.is_dir() {
                issues.push(RecoveryIssue::SyncRootMissing {
                    root_id: root.id,
                    path: effective_path,
                });
                continue;
            }

            let mut dev_mismatch = false;
            if !env
                .mount_table
                .has_openboxsync_fuse_mount_at(&effective_path)
                && env
                    .mount_table
                    .supports_reliable_posix_inodes(&effective_path)
            {
                if let Some(expected_dev) = root.expected_device_id {
                    let meta = fs::metadata(&effective_path)?;
                    if let Some(actual_dev) = metadata_device_id(&effective_path, &meta) {
                        if actual_dev != expected_dev {
                            dev_mismatch = true;
                        }
                    }
                }
            }

            let marker_res = read_root_marker_for_root_with_source(
                &root,
                &effective_path,
                Some(env.app_paths.root()),
            );
            let on_disk_marker = matches!(marker_res, Ok((_, RootMarkerSource::OnDisk)));
            let drive = if root.sync_mode == SyncMode::BackupUploadOnly && !on_disk_marker {
                drive_identity(store, &root, &effective_path)?
            } else {
                DriveIdentity::Unknown
            };
            if drive == DriveIdentity::Other {
                // Another drive in the same place, possibly under the same device number. Its files
                // are not the ones backed up so far, so none of those counts as deleted.
                issues.push(RecoveryIssue::SyncRootUnmounted {
                    root_id: root.id,
                    path: effective_path,
                    expected_mount_point: root.expected_mount_point.map(PathBuf::from),
                    other_drive: true,
                });
                continue;
            }
            if dev_mismatch {
                match marker_res {
                    Ok((ref marker, _))
                        if marker.uuid == root.root_marker_uuid
                            && machine_id_matched
                            && drive == DriveIdentity::Same =>
                    {
                        // Drives are numbered in the order they are found, which may differ after
                        // every reboot.
                        let (mount_point, device) =
                            capture_mount_and_device(&env.mount_table, &effective_path)?;
                        if let (Some(old), Some(new)) = (root.expected_device_id, device) {
                            store.renumber_tracked_device(root.id, old, new)?;
                        }
                        store.update_sync_root_marker(
                            root.id,
                            &root.root_marker_uuid,
                            mount_point.as_deref(),
                            device,
                        )?;
                    }
                    Ok((ref marker, RootMarkerSource::OnDisk))
                        if marker.uuid == root.root_marker_uuid && machine_id_matched =>
                    {
                        // Encrypted/removable volumes (VeraCrypt, LUKS, dynamic USB block devices)
                        // frequently receive a new kernel `st_dev` across remounts even though the
                        // volume is mounted on the same host with an intact on-disk cryptographic
                        // root marker UUID. Refresh stored device & tracked `(local_dev, local_ino)`
                        // expectations seamlessly instead of wedging in `WaitingForDrive`.
                        // Detached host-side backup markers NEVER prove the underlying volume is
                        // mounted and therefore MUST NOT auto-heal across a device mismatch.
                        let (refreshed_mp, refreshed_dev) =
                            capture_mount_and_device(&env.mount_table, &effective_path)?;
                        store.update_sync_root_marker(
                            root.id,
                            &root.root_marker_uuid,
                            refreshed_mp.as_deref(),
                            refreshed_dev,
                        )?;
                        refresh_root_tracked_inodes(store, &env.mount_table, root.id, false)?;
                    }
                    Ok((marker, _)) if marker.uuid != root.root_marker_uuid => {
                        issues.push(RecoveryIssue::RootMarkerMismatch {
                            root_id: root.id,
                            path: effective_path,
                            expected_uuid: root.root_marker_uuid,
                            found_uuid: marker.uuid,
                        });
                        continue;
                    }
                    _ => {
                        issues.push(RecoveryIssue::SyncRootUnmounted {
                            root_id: root.id,
                            path: effective_path,
                            expected_mount_point: root.expected_mount_point.map(PathBuf::from),
                            other_drive: false,
                        });
                        continue;
                    }
                }
            }

            match marker_res {
                Ok((marker, source)) if marker.uuid == root.root_marker_uuid => {
                    if source == RootMarkerSource::Detached && drive == DriveIdentity::Unknown {
                        let key = root_volume_uuid_key(root.id);
                        if let (None, Some(uuid)) =
                            (store.get_meta(&key)?, volume_uuid(&effective_path))
                        {
                            store.set_meta(&key, &uuid)?;
                        }
                    }
                    healthy_roots.push(root.id);
                    if !matches!(
                        root.sync_mode,
                        SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                    ) {
                        healthy_root_dirs.push(effective_path);
                    }
                }
                Ok((marker, _)) => {
                    issues.push(RecoveryIssue::RootMarkerMismatch {
                        root_id: root.id,
                        path: effective_path,
                        expected_uuid: root.root_marker_uuid,
                        found_uuid: marker.uuid,
                    });
                }
                Err(MarkerError::Missing) => {
                    issues.push(RecoveryIssue::RootMarkerMissing {
                        root_id: root.id,
                        path: effective_path,
                        expected_uuid: root.root_marker_uuid,
                    });
                }
                Err(MarkerError::Invalid(detail)) => {
                    issues.push(RecoveryIssue::RootMarkerCorrupted {
                        root_id: root.id,
                        path: effective_path,
                        detail,
                    });
                }
                Err(MarkerError::Io(e)) => {
                    issues.push(RecoveryIssue::RootMarkerCorrupted {
                        root_id: root.id,
                        path: effective_path,
                        detail: e.to_string(),
                    });
                }
            }
        }

        // A failed drive or a deleted folder is no reason to leave the others without a backup.
        let waiting_folders =
            if !healthy_roots.is_empty() && issues.iter().all(concerns_a_single_folder) {
                std::mem::take(&mut issues)
            } else {
                Vec::new()
            };

        Ok(RootValidationResult {
            issues,
            waiting_folders,
            healthy_roots,
            healthy_root_dirs,
            skip_boxpart_dirs,
            unmounted_stale_fuse_roots,
        })
    }

    pub async fn validate(
        store: &StateStore,
        env: &StartupEnvironment,
        auth: Option<&dyn AuthProvider>,
        aborter: Option<&dyn UploadSessionAborter>,
    ) -> Result<StartupReport, StartupError> {
        let mut issues = Vec::new();
        let mut db_integrity_ok = true;
        let prev_run = store.inspect_previous_daemon_run()?;
        let previous_run_unclean = prev_run.unclean_shutdown;
        let deep_integrity_check_ran = previous_run_unclean;

        let integrity_res = if previous_run_unclean {
            store.integrity_check()
        } else {
            store.quick_check()
        };
        match integrity_res {
            Ok(()) => {}
            Err(DbError::IntegrityFailed(lines)) => {
                db_integrity_ok = false;
                issues.push(RecoveryIssue::DbIntegrityFailed(lines));
            }
            Err(damage) if damage.is_damage() => {
                db_integrity_ok = false;
                issues.push(RecoveryIssue::DbIntegrityFailed(vec![damage.to_string()]));
            }
            // For example a lock or too little memory: the records are fine, and it is tried again.
            Err(other) => return Err(other.into()),
        }
        if !db_integrity_ok {
            return Ok(StartupReport {
                mode: StartupMode::PausedNeedsRecovery(issues),
                db_integrity_ok,
                previous_run_unclean,
                deep_integrity_check_ran,
                autostart: AutostartAction::DisabledNoOp,
                desktop_shortcut: AutostartAction::DisabledNoOp,
                auth_health: AuthHealth::NotChecked,
                healthy_roots: Vec::new(),
                waiting_folders: Vec::new(),
                sweep: SweepReport::default(),
            });
        }

        if issues.is_empty() && !store.is_initialized()? {
            return Ok(StartupReport {
                mode: StartupMode::NeedsFirstRunSetup,
                db_integrity_ok,
                previous_run_unclean,
                deep_integrity_check_ran,
                autostart: AutostartAction::DisabledNoOp,
                desktop_shortcut: AutostartAction::DisabledNoOp,
                auth_health: AuthHealth::NotChecked,
                healthy_roots: Vec::new(),
                waiting_folders: Vec::new(),
                sweep: SweepReport::default(),
            });
        }

        let root_val = Self::validate_roots_and_machine(store, env)?;
        issues.extend(root_val.issues);
        let waiting_folders = root_val.waiting_folders;
        let healthy_roots = root_val.healthy_roots;
        let healthy_root_dirs = root_val.healthy_root_dirs;
        let skip_boxpart_dirs = root_val.skip_boxpart_dirs;
        let unmounted_stale_fuse_roots = root_val.unmounted_stale_fuse_roots;

        // 3. Opt-in autostart & desktop shortcut .desktop path self-heal
        // (strictly touches real_user_home ONLY when enabled == true)
        // A home that cannot be written to is no reason not to sync.
        let or_leave_as_is = |healed: io::Result<AutostartAction>| {
            healed.unwrap_or_else(|err| {
                tracing::warn!(error = %err, "could not repair the start menu or autostart entry");
                AutostartAction::DisabledNoOp
            })
        };
        let autostart = or_leave_as_is(heal_autostart_entry_with_state_root(
            &env.real_user_home,
            store.autostart_enabled()?,
            env.current_exec.as_deref(),
            Some(env.app_paths.root()),
        ));
        let desktop_shortcut = or_leave_as_is(heal_desktop_shortcut_entry_with_state_root(
            &env.real_user_home,
            store.desktop_shortcut_enabled()?,
            env.current_exec.as_deref(),
            Some(env.app_paths.root()),
        ));
        let _ = crate::badges::heal_file_manager_badges(
            Some(store),
            &env.app_paths,
            &env.real_user_home,
            store.file_manager_badges_enabled()?,
            env.current_exec.as_deref(),
        );
        if let Some(ref exec_path) = env.current_exec {
            let _ = crate::service::heal_systemd_user_service_if_enabled(
                store,
                &env.real_user_home,
                exec_path,
                env.app_paths.root(),
            );
        }

        // 4. Optional Box auth check
        let auth_health = match auth {
            None => AuthHealth::NotChecked,
            Some(provider) => match provider.access_token().await {
                Ok(_) => AuthHealth::Healthy,
                Err(err) if err.is_transient() => {
                    tracing::warn!(
                        error = %err,
                        "startup Box token check hit transient server/network error; deferring auth check instead of marking credentials revoked"
                    );
                    AuthHealth::NotChecked
                }
                Err(err) => AuthHealth::NeedsReauth(err.to_string()),
            },
        };

        // 5. Self-cleaning sweep
        let (pruned_activity_rows, reclaimed_db_pages) =
            tidy_up_records(store).unwrap_or_else(|err| {
                tracing::warn!(error = %err, "could not tidy up the records, maybe the disk is full");
                (0, 0)
            });

        let active_temp_paths: HashSet<PathBuf> = store
            .list_active_temp_paths(env.now)?
            .into_iter()
            .map(PathBuf::from)
            .collect();

        let mut root_ignores: Vec<(PathBuf, crate::ignore::IgnoreFilter)> = Vec::new();
        for &rid in &healthy_roots {
            if let Ok(Some(r)) = store.get_sync_root(rid) {
                if r.sync_mode != SyncMode::OnlineOnly {
                    let eff = effective_sync_root_path(&r).to_path_buf();
                    let ig = store
                        .load_root_ignore_filter(r.id, &eff)
                        .unwrap_or_default();
                    root_ignores.push((eff, ig));
                }
            }
        }

        let mut scan_dirs = vec![env.app_paths.tmp_dir()];
        scan_dirs.extend(healthy_root_dirs);
        let now_system = env.now_system;
        let stale_boxpart_age = env.stale_boxpart_age;
        let boxpart_sweep = tokio::task::spawn_blocking(move || {
            sweep_stale_boxparts_with_ignores(
                &scan_dirs,
                &skip_boxpart_dirs,
                &root_ignores,
                &active_temp_paths,
                now_system,
                stale_boxpart_age,
            )
        })
        .await
        .map_err(|e| StartupError::Io(io::Error::other(e.to_string())))?;

        let mut aborted_upload_sessions = Vec::new();
        let mut abort_errors = Vec::new();
        if let Some(aborter) = aborter {
            for session in store.list_expired_upload_sessions(env.now)? {
                match aborter.abort_upload_session(&session.session_id).await {
                    Ok(()) => {
                        let _ = store.delete_transfer_session(&session.session_id);
                        aborted_upload_sessions.push(session.session_id);
                    }
                    Err(err) => {
                        abort_errors.push(format!("{}: {err}", session.session_id));
                    }
                }
            }
        }

        let mode = if issues.is_empty() {
            StartupMode::Ready
        } else {
            StartupMode::PausedNeedsRecovery(issues)
        };

        if previous_run_unclean {
            let pid_label = prev_run
                .previous_pid
                .map(|p| format!(" (PID {p})"))
                .unwrap_or_default();
            let (level, summary) = match &mode {
                StartupMode::Ready => (
                    crate::db::ActivityLevel::Info,
                    format!(
                        "Previous background sync service stopped unexpectedly{pid_label}; completed full database & mount integrity check and started cleanly."
                    ),
                ),
                StartupMode::PausedNeedsRecovery(found) => (
                    crate::db::ActivityLevel::Warn,
                    format!(
                        "Previous background sync service stopped unexpectedly{pid_label}; integrity check paused syncing for {} issue(s).",
                        found.len()
                    ),
                ),
                StartupMode::NeedsFirstRunSetup => (
                    crate::db::ActivityLevel::Info,
                    format!(
                        "Previous background sync service stopped unexpectedly{pid_label}; setup still required."
                    ),
                ),
            };
            let _ = store.log_activity(&crate::db::NewActivityEntry {
                level,
                category: "startup_recovery".to_string(),
                sync_root_id: None,
                box_id: None,
                rel_path: None,
                message: summary,
                details_json: None,
            });
        }

        Ok(StartupReport {
            mode,
            db_integrity_ok,
            previous_run_unclean,
            deep_integrity_check_ran,
            autostart,
            desktop_shortcut,
            auth_health,
            healthy_roots,
            waiting_folders,
            sweep: SweepReport {
                pruned_activity_rows,
                reclaimed_db_pages,
                boxparts_removed: boxpart_sweep.removed_files,
                boxparts_skipped_active: boxpart_sweep.skipped_active,
                aborted_upload_sessions,
                abort_errors,
                file_sweep_errors: boxpart_sweep.errors,
                unmounted_stale_fuse_roots,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_mountinfo_parse_unescapes_spaces_and_matches_deepest_mount() {
        let sample = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
55 24 8:17 / /mnt/Box\\040Drive rw,relatime shared:2 - ext4 /dev/sdb1 rw\n\
56 55 8:18 / /mnt/Box\\040Drive/sub rw,relatime shared:3 - ext4 /dev/sdb2 rw\n";

        let table = MountTable::parse(sample);
        assert!(table.is_mounted(Path::new("/")));
        assert!(table.is_mounted(Path::new("/mnt/Box Drive")));
        assert!(table.is_mounted(Path::new("/mnt/Box Drive/sub")));
        assert!(!table.is_mounted(Path::new("/mnt/Missing")));

        assert_eq!(
            table.mount_point_for(Path::new("/mnt/Box Drive/sub/data/file.bin")),
            Some(Path::new("/mnt/Box Drive/sub"))
        );
        assert_eq!(
            table.mount_point_for(Path::new("/mnt/Box Drive/other")),
            Some(Path::new("/mnt/Box Drive"))
        );
        assert_eq!(
            table.mount_point_for(Path::new("/home/user/Box")),
            Some(Path::new("/"))
        );
    }

    #[test]
    fn test_root_marker_roundtrip_without_altering_sync_dir_permissions() {
        let tmp = TempDir::new().unwrap();
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sync_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let marker = RootMarker::new("0");
        write_root_marker(&sync_dir, &marker).unwrap();
        let loaded = read_root_marker(&sync_dir).unwrap();
        assert_eq!(loaded, marker);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&sync_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
    }

    #[test]
    fn test_render_autostart_desktop_quotes_spaces() {
        let content =
            render_autostart_desktop(Path::new("/home/user/My Apps/OpenBoxSync-x86_64.AppImage"));
        assert!(content.contains("Exec=\"/home/user/My Apps/OpenBoxSync-x86_64.AppImage\"\n"));
        assert!(content.contains("Name=OpenBoxSync\n"));

        let app_content = render_application_desktop_with_icon(
            Path::new("/home/user/My Apps/OpenBoxSync-x86_64.AppImage"),
            Some(Path::new(
                "/home/user/My Apps/OpenBoxSync-x86_64.AppImage.home/openboxsync.svg",
            )),
        );
        assert!(app_content
            .contains("Exec=\"/home/user/My Apps/OpenBoxSync-x86_64.AppImage\" --ui --folders\n"));
        assert!(app_content.contains(
            "Icon=/home/user/My Apps/OpenBoxSync-x86_64.AppImage.home/openboxsync.svg\n"
        ));
        assert!(app_content.contains("StartupWMClass=openboxsync\n"));
    }

    #[test]
    fn test_legacy_boxsync_root_marker_fallback_on_read_move_and_relink() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);

        // Simulate an existing v0.1.0 sync root on disk with ONLY `.boxsync-root`
        let legacy_dir = tmp.path().join("LegacyBox");
        fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_marker = RootMarker::new("42");
        let legacy_path = legacy_dir.join(LEGACY_ROOT_MARKER_FILENAME);
        fs::write(
            &legacy_path,
            serde_json::to_vec_pretty(&legacy_marker).unwrap(),
        )
        .unwrap();
        assert!(!legacy_dir.join(ROOT_MARKER_FILENAME).exists());

        // 1. read_root_marker seamlessly reads `.boxsync-root`
        let read_back = read_root_marker(&legacy_dir).unwrap();
        assert_eq!(read_back, legacy_marker);

        // Register in SQLite and move root -> preserves legacy marker UUID cleanly
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "42".to_string(),
                name: "LegacyBox".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: legacy_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: legacy_marker.uuid.clone(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let moved_dir = tmp.path().join("MovedLegacyBox");
        let moved = move_sync_root_local_dir(
            &store, &mounts, &app_paths, root.id, &moved_dir, false, true,
        )
        .unwrap();
        assert_eq!(moved.root_marker_uuid, legacy_marker.uuid);
        assert_eq!(
            read_root_marker(&moved_dir).unwrap().uuid,
            legacy_marker.uuid
        );

        // Relink to another pre-existing `.boxsync-root` directory adopts its UUID
        let second_legacy = tmp.path().join("SecondLegacyBox");
        fs::create_dir_all(&second_legacy).unwrap();
        let second_marker = RootMarker::new("42");
        fs::write(
            second_legacy.join(LEGACY_ROOT_MARKER_FILENAME),
            serde_json::to_vec_pretty(&second_marker).unwrap(),
        )
        .unwrap();
        let relinked = relink_or_recreate_root_marker(
            &store,
            &mounts,
            &app_paths,
            root.id,
            Some(&second_legacy),
        )
        .unwrap();
        assert_eq!(relinked.root_marker_uuid, second_marker.uuid);
    }

    #[test]
    fn test_move_sync_root_rejects_state_dir_and_moves_files_with_marker() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("BoxSync.AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);

        let initial_dir = tmp.path().join("Box");
        let root = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "Box",
            SyncMode::ActiveTwoWay,
            &initial_dir,
            None,
        )
        .unwrap();
        fs::write(initial_dir.join("hello.txt"), b"world").unwrap();

        // Reject destination inside .AppImage.home
        let forbidden = app_paths.root().join("Box");
        let err = move_sync_root_local_dir(
            &store, &mounts, &app_paths, root.id, &forbidden, false, true,
        )
        .unwrap_err();
        assert!(
            matches!(err, StartupError::Io(ref io_e) if io_e.kind() == io::ErrorKind::InvalidInput)
        );

        // Move to secondary path preserving files and marker
        let moved_dir = tmp.path().join("SecondaryDrive/BoxData");
        let moved =
            move_sync_root_local_dir(&store, &mounts, &app_paths, root.id, &moved_dir, true, true)
                .unwrap();
        assert_eq!(
            moved.local_override_path.as_deref(),
            Some(moved_dir.to_string_lossy().as_ref())
        );
        assert!(!initial_dir.exists());
        assert_eq!(fs::read(moved_dir.join("hello.txt")).unwrap(), b"world");
        assert_eq!(
            read_root_marker(&moved_dir).unwrap().uuid,
            root.root_marker_uuid
        );
    }

    #[test]
    fn test_relink_or_recreate_root_marker_adopts_or_writes_marker() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);

        let orig = tmp.path().join("Box");
        let root = initialize_sync_root(
            &store,
            &mounts,
            "123",
            "Datasets",
            SyncMode::LowFreqClone,
            &orig,
            None,
        )
        .unwrap();

        // Delete marker and recreate
        fs::remove_file(orig.join(ROOT_MARKER_FILENAME)).unwrap();
        let recreated =
            relink_or_recreate_root_marker(&store, &mounts, &app_paths, root.id, None).unwrap();
        assert_eq!(recreated.root_marker_uuid, root.root_marker_uuid);
        assert_eq!(read_root_marker(&orig).unwrap().uuid, root.root_marker_uuid);

        // Relink to a new directory that already has a valid marker for the same box_folder_id
        let relocated = tmp.path().join("RelocatedDatasets");
        fs::create_dir_all(&relocated).unwrap();
        let existing_marker = RootMarker::new("123");
        write_root_marker(&relocated, &existing_marker).unwrap();

        let relinked =
            relink_or_recreate_root_marker(&store, &mounts, &app_paths, root.id, Some(&relocated))
                .unwrap();
        assert_eq!(relinked.local_path, relocated.to_string_lossy());
        assert_eq!(relinked.root_marker_uuid, existing_marker.uuid);
    }

    #[test]
    fn test_lost_marker_forgets_only_files_that_are_not_as_recorded() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);
        let dir = tmp.path().join("Box");
        let mode = SyncMode::ActiveTwoWay;
        let root = initialize_sync_root(&store, &mounts, "1", "Box", mode, &dir, None).unwrap();

        fs::create_dir_all(dir.join("sub")).unwrap();
        let record = |rel_path: &str, item_type: ItemType, sync_state: SyncState| {
            let path = dir.join(rel_path);
            if item_type == ItemType::File {
                fs::write(&path, b"synced").unwrap();
            }
            let meta = fs::metadata(&path).unwrap();
            store
                .upsert_tracked_item(&TrackedItem {
                    box_id: rel_path.to_string(),
                    sync_root_id: root.id,
                    parent_box_id: Some("1".to_string()),
                    item_type,
                    rel_path: rel_path.to_string(),
                    name: rel_path.rsplit('/').next().unwrap().to_string(),
                    size: 6,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: metadata_mtime_ns(&meta),
                    local_dev: None,
                    local_ino: None,
                    sync_state,
                    last_synced_at: None,
                    updated_at: format_utc(Utc::now()),
                    remote_name: None,
                })
                .unwrap();
        };
        record("sub", ItemType::Folder, SyncState::Synced);
        for name in ["sub/same.txt", "sub/other.txt", "sub/gone.txt"] {
            record(name, ItemType::File, SyncState::Synced);
        }
        record("asked.bin", ItemType::File, SyncState::ConflictPendingUser);
        fs::write(dir.join("sub/other.txt"), b"another version").unwrap();
        fs::write(dir.join("asked.bin"), b"another version").unwrap();
        fs::remove_file(dir.join("sub/gone.txt")).unwrap();
        store
            .update_sync_root_last_full_scan(root.id, Utc::now())
            .unwrap();

        // With its marker in place it is the same folder, so the changes are the user's.
        relink_or_recreate_root_marker(&store, &mounts, &app_paths, root.id, None).unwrap();
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 5);

        fs::remove_file(dir.join(ROOT_MARKER_FILENAME)).unwrap();
        relink_or_recreate_root_marker(&store, &mounts, &app_paths, root.id, None).unwrap();
        let known: Vec<String> = store
            .list_tracked_items_for_root(root.id)
            .unwrap()
            .into_iter()
            .map(|item| item.rel_path)
            .collect();
        assert_eq!(known, ["asked.bin", "sub", "sub/same.txt"]);
        let root = store.get_sync_root(root.id).unwrap().unwrap();
        assert!(root.last_full_scan_at.is_none());
    }

    #[test]
    fn test_mountinfo_utf8_paths_and_machine_id_validation() {
        let sample = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
55 24 8:17 / /mnt/Données\\040Box rw,relatime shared:2 - ext4 /dev/sdb1 rw\n";
        let table = MountTable::parse(sample);
        assert!(table.is_mounted(Path::new("/mnt/Données Box")));
        assert_eq!(
            table.mount_point_for(Path::new("/mnt/Données Box/Archive")),
            Some(Path::new("/mnt/Données Box"))
        );

        let tmp = TempDir::new().unwrap();
        let empty_mid = tmp.path().join("machine-id");
        fs::write(&empty_mid, "   \n").unwrap();
        assert!(matches!(
            read_machine_id_from(&empty_mid),
            Err(e) if e.kind() == io::ErrorKind::InvalidData
        ));

        let valid_mid = tmp.path().join("machine-id-ok");
        fs::write(&valid_mid, "abc123def456\n").unwrap();
        assert_eq!(read_machine_id_from(&valid_mid).unwrap(), "abc123def456");
    }

    #[test]
    fn test_move_sync_root_into_existing_empty_dir_and_reject_non_empty_or_self_subdir() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);

        let orig = tmp.path().join("BoxOrig");
        let root = initialize_sync_root(
            &store,
            &mounts,
            "10",
            "BoxOrig",
            SyncMode::ActiveTwoWay,
            &orig,
            None,
        )
        .unwrap();
        fs::write(orig.join("data.bin"), b"important-data").unwrap();

        // 1. Reject moving into own subdirectory
        let self_sub = orig.join("nested");
        let err_sub =
            move_sync_root_local_dir(&store, &mounts, &app_paths, root.id, &self_sub, false, true)
                .unwrap_err();
        assert!(
            matches!(err_sub, StartupError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput)
        );

        // 2. Reject moving into non-empty destination directory
        let non_empty = tmp.path().join("NonEmptyDest");
        fs::create_dir_all(&non_empty).unwrap();
        fs::write(non_empty.join("existing.txt"), b"keep").unwrap();
        let err_non_empty = move_sync_root_local_dir(
            &store, &mounts, &app_paths, root.id, &non_empty, false, true,
        )
        .unwrap_err();
        assert!(
            matches!(err_non_empty, StartupError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists)
        );
        assert!(orig.join("data.bin").exists());

        // 3. Moving into an existing EMPTY directory (e.g., created in kdialog/zenity) moves files + marker
        let empty_dest = tmp.path().join("PickedEmptyDir");
        fs::create_dir_all(&empty_dest).unwrap();
        let moved = move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            root.id,
            &empty_dest,
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            moved.local_override_path.as_deref(),
            Some(empty_dest.to_string_lossy().as_ref())
        );
        assert!(!orig.exists());
        assert_eq!(
            fs::read(empty_dest.join("data.bin")).unwrap(),
            b"important-data"
        );
        assert_eq!(
            read_root_marker(&empty_dest).unwrap().uuid,
            root.root_marker_uuid
        );
    }

    #[test]
    fn test_mountinfo_fstype_detection_and_posix_inode_support() {
        let sample = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
55 24 8:17 / /mnt/External\\040SSD rw,nosuid,nodev - exfat /dev/sda1 rw,uid=1000,gid=1000\n\
56 24 0:42 / /mnt/WindowsShare rw,relatime - cifs //nas/box rw\n\
57 24 8:33 / /mnt/WinNTFS rw,relatime - fuseblk /dev/sdb1 rw\n\
58 24 0:55 / /mnt/Rclone rw,nosuid - fuse.rclone rclone:box rw\n\
59 24 8:49 / /mnt/Stacked rw,relatime - btrfs /dev/sdc1 rw\n\
60 59 0:66 / /mnt/Stacked rw,nosuid - fuse.sshfs user@host:/data rw\n";

        let table = MountTable::parse(sample);
        assert_eq!(table.fstype_for(Path::new("/home/alice/Box")), Some("ext4"));
        assert!(table.supports_reliable_posix_inodes(Path::new("/home/alice/Box")));

        assert_eq!(
            table.fstype_for(Path::new("/mnt/External SSD/BoxArchive")),
            Some("exfat")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/External SSD/BoxArchive")));

        assert_eq!(
            table.fstype_for(Path::new("/mnt/WindowsShare/Team")),
            Some("cifs")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/WindowsShare/Team")));

        assert_eq!(
            table.fstype_for(Path::new("/mnt/WinNTFS/Data")),
            Some("fuseblk")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/WinNTFS/Data")));

        assert_eq!(
            table.fstype_for(Path::new("/mnt/Rclone/Sub")),
            Some("fuse.rclone")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/Rclone/Sub")));

        // Stacked mount at `/mnt/Stacked`: topmost `fuse.sshfs` shadows underlying `btrfs`
        assert_eq!(
            table.fstype_for(Path::new("/mnt/Stacked/Project")),
            Some("fuse.sshfs")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/Stacked/Project")));
    }

    #[tokio::test]
    async fn test_exfat_sync_root_skips_volatile_device_id_check_while_enforcing_mount_and_uuid_marker(
    ) {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
        fs::create_dir_all(real_home.path()).unwrap();

        let exfat_mount = tmp.path().join("media/ExfatDrive");
        let sync_dir = exfat_mount.join("BoxClone");
        fs::create_dir_all(&exfat_mount).unwrap();

        let mounts = MountTable::from_entries([
            (PathBuf::from("/"), Some("ext4".to_string())),
            (exfat_mount.clone(), Some("exfat".to_string())),
        ]);

        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        store.set_initialized(true).unwrap();
        store.set_machine_id("mach-exfat-1").unwrap();

        let root = initialize_sync_root(
            &store,
            &mounts,
            "777",
            "BoxClone",
            SyncMode::LowFreqClone,
            &sync_dir,
            None,
        )
        .unwrap();
        assert_eq!(
            root.expected_mount_point.as_deref(),
            Some(exfat_mount.to_string_lossy().as_ref())
        );
        // exFAT roots do not pin volatile anonymous block device IDs:
        assert_eq!(root.expected_device_id, None);

        // Even if an older DB row recorded a stale synthetic device_id (`999_999_999`),
        // StartupValidator must succeed when the exFAT mount is present and `.openboxsync-root` matches:
        store
            .update_sync_root_paths(
                root.id,
                &root.local_path,
                root.local_override_path.as_deref(),
                root.expected_mount_point.as_deref(),
                Some(999_999_999),
            )
            .unwrap();

        let env = StartupEnvironment {
            app_paths: app_paths.clone(),
            real_user_home: real_home.clone(),
            machine_id: "mach-exfat-1".to_string(),
            mount_table: mounts,
            current_exec: None,
            now: Utc::now(),
            now_system: SystemTime::now(),
            stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
        };
        let ok_report = StartupValidator::validate(&store, &env, None, None)
            .await
            .unwrap();
        assert_eq!(ok_report.mode, StartupMode::Ready);
        assert_eq!(ok_report.healthy_roots, vec![root.id]);

        // Unmounting the exFAT drive MUST still trip `SyncRootUnmounted`!
        let unmounted_env = StartupEnvironment {
            mount_table: MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]),
            ..env
        };
        let unmounted_report = StartupValidator::validate(&store, &unmounted_env, None, None)
            .await
            .unwrap();
        assert!(matches!(
            unmounted_report.mode,
            StartupMode::PausedNeedsRecovery(ref issues)
                if matches!(issues.as_slice(), [RecoveryIssue::SyncRootUnmounted { root_id, .. }] if *root_id == root.id)
        ));
    }

    #[test]
    fn test_paths_overlap_rejects_nested_and_enclosing_sync_roots() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]);
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();

        let parent_dir = tmp.path().join("Box");
        let nested_dir = parent_dir.join("Datasets");
        let sibling_dir = tmp.path().join("ExternalDatasets");

        let root_parent = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "All Files",
            SyncMode::ActiveTwoWay,
            &parent_dir,
            None,
        )
        .unwrap();

        // Child nested inside parent must fail:
        let nested_err = initialize_sync_root(
            &store,
            &mounts,
            "555",
            "Datasets",
            SyncMode::LowFreqClone,
            &nested_dir,
            None,
        )
        .unwrap_err();
        assert!(nested_err
            .to_string()
            .contains("overlaps existing sync root"));

        // Non-overlapping sibling directory succeeds:
        let root_sib = initialize_sync_root(
            &store,
            &mounts,
            "555",
            "Datasets",
            SyncMode::LowFreqClone,
            &sibling_dir,
            None,
        )
        .unwrap();

        // Moving or relinking sibling inside parent (or enclosing both) must also fail:
        assert!(move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            root_sib.id,
            &nested_dir,
            false,
            false,
        )
        .is_err());
        assert!(move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            root_sib.id,
            tmp.path(),
            false,
            false,
        )
        .is_err());
        assert!(relink_or_recreate_root_marker(
            &store,
            &mounts,
            &app_paths,
            root_sib.id,
            Some(&parent_dir.join("Sub")),
        )
        .is_err());
        assert_eq!(root_parent.box_folder_id, "0");
    }

    #[tokio::test]
    async fn test_refresh_healthy_roots_for_new_machine_and_tracked_inode_refresh() {
        use crate::db::{SyncState, TrackedItem};

        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
        fs::create_dir_all(real_home.path()).unwrap();

        let ext4_mounts =
            MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]);
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        store.set_initialized(true).unwrap();
        store.set_machine_id("old-machine").unwrap();

        let healthy_dir = tmp.path().join("HealthyRoot");
        let missing_marker_dir = tmp.path().join("TamperedRoot");
        let r_ok = initialize_sync_root(
            &store,
            &ext4_mounts,
            "10",
            "Healthy",
            SyncMode::ActiveTwoWay,
            &healthy_dir,
            None,
        )
        .unwrap();
        let r_bad = initialize_sync_root(
            &store,
            &ext4_mounts,
            "20",
            "Tampered",
            SyncMode::ActiveTwoWay,
            &missing_marker_dir,
            None,
        )
        .unwrap();

        fs::write(healthy_dir.join("doc.txt"), b"hello").unwrap();
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: "f-doc".to_string(),
                sync_root_id: r_ok.id,
                parent_box_id: Some("10".to_string()),
                item_type: ItemType::File,
                rel_path: "doc.txt".to_string(),
                name: "doc.txt".to_string(),
                size: 5,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(123),
                local_dev: Some(999_888),
                local_ino: Some(777_666),
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();

        // Simulate stale old-machine `expected_device_id` on `r_ok` AND deleted marker on `r_bad`:
        store
            .update_sync_root_marker(
                r_ok.id,
                &r_ok.root_marker_uuid,
                r_ok.expected_mount_point.as_deref(),
                Some(999_888),
            )
            .unwrap();
        fs::remove_file(missing_marker_dir.join(ROOT_MARKER_FILENAME)).unwrap();

        // Accept new machine: `r_ok` refreshes its device_id + tracked `(local_dev, local_ino)`,
        // while `r_bad` stays untouched so StartupValidator still flags it and lets only it wait.
        store.set_machine_id("new-machine").unwrap();
        let refreshed = refresh_healthy_roots_for_new_machine(&store, &ext4_mounts).unwrap();
        assert_eq!(refreshed, 1);

        let item_after = store.get_tracked_item_by_box_id("f-doc").unwrap().unwrap();
        assert_ne!(item_after.local_dev, Some(999_888));
        assert_ne!(item_after.local_ino, Some(777_666));
        assert!(item_after.local_dev.is_some() && item_after.local_ino.is_some());

        let env = StartupEnvironment {
            app_paths: app_paths.clone(),
            real_user_home: real_home,
            machine_id: "new-machine".to_string(),
            mount_table: ext4_mounts,
            current_exec: None,
            now: Utc::now(),
            now_system: SystemTime::now(),
            stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
        };
        let report = StartupValidator::validate(&store, &env, None, None)
            .await
            .unwrap();
        assert_eq!(report.healthy_roots, vec![r_ok.id]);
        assert_eq!(report.mode, StartupMode::Ready);
        assert!(matches!(
            report.waiting_folders.as_slice(),
            [RecoveryIssue::RootMarkerMissing { root_id, .. }] if *root_id == r_bad.id
        ));

        // Moving `r_ok` onto an exFAT mount clears `local_dev`/`local_ino` to `(None, None)`:
        let exfat_mount = tmp.path().join("media/ExfatMove");
        fs::create_dir_all(&exfat_mount).unwrap();
        let mixed_mounts = MountTable::from_entries([
            (PathBuf::from("/"), Some("ext4".to_string())),
            (exfat_mount.clone(), Some("exfat".to_string())),
        ]);
        move_sync_root_local_dir(
            &store,
            &mixed_mounts,
            &app_paths,
            r_ok.id,
            &exfat_mount.join("HealthyMoved"),
            true,
            true,
        )
        .unwrap();
        let item_exfat = store.get_tracked_item_by_box_id("f-doc").unwrap().unwrap();
        assert_eq!(item_exfat.local_dev, None);
        assert_eq!(item_exfat.local_ino, None);
    }

    #[test]
    fn mount_table_underlying_mount_point_ignores_stacked_openboxsync_fuse() {
        let tmp = TempDir::new().unwrap();
        let ssd_mount = tmp.path().join("mnt/ssd");
        let fuse_root = ssd_mount.join("BoxOnline");
        let other_fuse = ssd_mount.join("RcloneMount");
        fs::create_dir_all(&fuse_root).unwrap();
        fs::create_dir_all(&other_fuse).unwrap();

        let mt = MountTable::from_entries([
            (PathBuf::from("/"), Some("ext4".to_string())),
            (ssd_mount.clone(), Some("ext4".to_string())),
            (fuse_root.clone(), Some(FUSE_OPENBOXSYNC_FSTYPE.to_string())),
            (other_fuse.clone(), Some("fuse.rclone".to_string())),
        ]);

        assert!(mt.has_openboxsync_fuse_mount_at(&fuse_root));
        assert!(!mt.has_openboxsync_fuse_mount_at(&ssd_mount));
        assert!(!mt.has_openboxsync_fuse_mount_at(&other_fuse));

        // `mount_point_for` returns the deepest entry (`fuse_root`), whereas
        // `underlying_mount_point_for` skips stacked `fuse.openboxsync` and resolves `/mnt/ssd`
        // so unmounting `OnlineOnly` folders on shutdown never triggers a false missing-drive lock.
        assert_eq!(mt.mount_point_for(&fuse_root), Some(fuse_root.as_path()));
        assert_eq!(
            mt.underlying_mount_point_for(&fuse_root),
            Some(ssd_mount.as_path())
        );
        assert_eq!(
            mt.underlying_mount_point_for(&fuse_root.join("nested/file.txt")),
            Some(ssd_mount.as_path())
        );

        // Non-OpenBoxSync FUSE mounts (e.g. an external user mount) are still treated as real mounts.
        assert_eq!(
            mt.underlying_mount_point_for(&other_fuse),
            Some(other_fuse.as_path())
        );
        assert!(!mt.supports_reliable_posix_inodes(&fuse_root));
        assert!(mt.is_under_fuse_mount_lexical(&fuse_root.join("sub/a.bin")));
        assert!(mt.is_under_fuse_mount_lexical(&other_fuse));
        assert!(!mt.is_under_fuse_mount_lexical(&ssd_mount));
    }

    #[test]
    fn test_carved_out_online_only_overlap_policy_and_parent_move_relocation() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]);
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();

        let parent_dir = tmp.path().join("Box");
        let child_a_dir = parent_dir.join("Archive");
        let child_b_dir = parent_dir.join("Projects/DeepMedia");

        let parent = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "Box",
            SyncMode::ActiveTwoWay,
            &parent_dir,
            None,
        )
        .unwrap();

        // Disk-vs-disk nested overlap MUST stay forbidden:
        assert!(initialize_sync_root(
            &store,
            &mounts,
            "100",
            "Work",
            SyncMode::LowFreqClone,
            &parent_dir.join("Work"),
            None,
        )
        .is_err());

        // Strict child OnlineOnly carve-outs inside disk parent ARE permitted:
        let child_a = initialize_sync_root(
            &store,
            &mounts,
            "200",
            "Archive",
            SyncMode::OnlineOnly,
            &child_a_dir,
            None,
        )
        .unwrap();
        let child_b = initialize_sync_root(
            &store,
            &mounts,
            "300",
            "DeepMedia",
            SyncMode::OnlineOnly,
            &child_b_dir,
            None,
        )
        .unwrap();

        // OnlineOnly-inside-OnlineOnly and disk-inside-OnlineOnly MUST stay forbidden:
        assert!(initialize_sync_root(
            &store,
            &mounts,
            "201",
            "SubArchive",
            SyncMode::OnlineOnly,
            &child_a_dir.join("SubArchive"),
            None,
        )
        .is_err());
        assert!(initialize_sync_root(
            &store,
            &mounts,
            "202",
            "DiskInFuse",
            SyncMode::ActiveTwoWay,
            &child_a_dir.join("DiskInFuse"),
            None,
        )
        .is_err());

        // Deepest-first child ordering: `Projects/DeepMedia` before `Archive`.
        let roots = store.list_sync_roots().unwrap();
        let nested = nested_online_only_children(&roots, &parent);
        assert_eq!(nested.len(), 2);
        assert_eq!(nested[0].id, child_b.id);
        assert_eq!(nested[1].id, child_a.id);

        // Moving parent relocates nested OnlineOnly child roots and preserves their UUID markers.
        let moved_parent_dir = tmp.path().join("MovedBox");
        let moved_parent = move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            parent.id,
            &moved_parent_dir,
            false,
            true,
        )
        .unwrap();
        assert_eq!(effective_sync_root_path(&moved_parent), moved_parent_dir);

        let child_a_after = store.get_sync_root(child_a.id).unwrap().unwrap();
        let child_b_after = store.get_sync_root(child_b.id).unwrap().unwrap();
        assert_eq!(
            effective_sync_root_path(&child_a_after),
            moved_parent_dir.join("Archive")
        );
        assert_eq!(
            effective_sync_root_path(&child_b_after),
            moved_parent_dir.join("Projects/DeepMedia")
        );
        assert_eq!(
            read_root_marker(&moved_parent_dir.join("Archive"))
                .unwrap()
                .uuid,
            child_a.root_marker_uuid
        );
        assert_eq!(
            read_root_marker(&moved_parent_dir.join("Projects/DeepMedia"))
                .unwrap()
                .uuid,
            child_b.root_marker_uuid
        );

        // Relinking parent marker in-place must succeed even with nested OnlineOnly children.
        relink_or_recreate_root_marker(&store, &mounts, &app_paths, moved_parent.id, None).unwrap();
    }

    #[test]
    fn test_mount_table_deepest_lexical_entry_and_virtual_fuse_vs_fuseblk() {
        let mountinfo = "\
10 1 0:20 / / rw,relatime - fuse.overlayfs overlay rw
11 10 8:1 / /home rw,relatime - ext4 /dev/sda1 rw
12 10 8:2 / /mnt/win rw,relatime - fuseblk /dev/sdb1 rw
13 11 0:42 / /home/alice/Box/Archive rw,nosuid,nodev - fuse.openboxsync openboxsync rw
";
        let mt = MountTable::parse(mountinfo);

        // Deepest mount for `/home/alice/Box` is `/home` (ext4), NOT `/` (fuse.overlayfs)!
        assert!(!mt.is_under_fuse_mount_lexical(Path::new("/home/alice/Box")));
        assert!(!mt.is_under_virtual_fuse_mount_lexical(Path::new("/home/alice/Box")));

        // `ntfs-3g` / `fuseblk` is a real block device, NOT a virtual FUSE mount!
        assert!(mt.is_under_fuse_mount_lexical(Path::new("/mnt/win/Box")));
        assert!(!mt.is_under_virtual_fuse_mount_lexical(Path::new("/mnt/win/Box")));

        // Active `fuse.openboxsync` mount IS a virtual FUSE mount.
        assert!(mt.is_under_fuse_mount_lexical(Path::new("/home/alice/Box/Archive")));
        assert!(
            mt.is_under_virtual_fuse_mount_lexical(Path::new("/home/alice/Box/Archive/doc.pdf"))
        );
        assert!(mt.has_openboxsync_fuse_mount_at(Path::new("/home/alice/Box/Archive")));

        // Virtual FUSE mount points exclude `fuseblk` but include `fuse.overlayfs` & `fuse.openboxsync`.
        let v_mps = mt.virtual_fuse_mount_points();
        assert!(v_mps.contains(&PathBuf::from("/home/alice/Box/Archive")));
        assert!(!v_mps.contains(&PathBuf::from("/mnt/win")));
    }

    #[test]
    fn test_cross_device_move_preserves_symlinks_commits_db_before_delete_and_guards_local_path() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("state"));
        app_paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_mount_points([tmp.path().to_path_buf()]);
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();

        let root_a_dir = tmp.path().join("RootA");
        let root_a = initialize_sync_root(
            &store,
            &mounts,
            "100",
            "RootA",
            SyncMode::ActiveTwoWay,
            &root_a_dir,
            None,
        )
        .unwrap();
        fs::create_dir_all(root_a_dir.join("sub")).unwrap();
        fs::write(root_a_dir.join("sub/data.txt"), b"important-payload").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("sub/data.txt", root_a_dir.join("data_link")).unwrap();
            std::os::unix::fs::symlink("sub", root_a_dir.join("dir_link")).unwrap();
        }

        // 1. Cross-device move MUST preserve symlinks, commit DB, and remove old_dir only afterward.
        let dest_empty = tmp.path().join("CrossDeviceDest");
        fs::create_dir_all(&dest_empty).unwrap();
        let moved = move_sync_root_local_dir_with_rename(
            &store,
            &mounts,
            &app_paths,
            root_a.id,
            &dest_empty,
            false,
            true,
            |_src, _dst| Err(io::Error::from(io::ErrorKind::CrossesDevices)),
        )
        .unwrap();
        assert_eq!(effective_sync_root_path(&moved), dest_empty);
        assert!(
            !root_a_dir.exists(),
            "old_dir should be removed after DB commit"
        );
        assert_eq!(
            fs::read(dest_empty.join("sub/data.txt")).unwrap(),
            b"important-payload"
        );
        assert_eq!(
            read_root_marker(&dest_empty).unwrap().uuid,
            root_a.root_marker_uuid
        );
        #[cfg(unix)]
        {
            let file_link_meta = fs::symlink_metadata(dest_empty.join("data_link")).unwrap();
            assert!(file_link_meta.file_type().is_symlink());
            assert_eq!(
                fs::read_link(dest_empty.join("data_link")).unwrap(),
                PathBuf::from("sub/data.txt")
            );
            let dir_link_meta = fs::symlink_metadata(dest_empty.join("dir_link")).unwrap();
            assert!(dir_link_meta.file_type().is_symlink());
            assert_eq!(
                fs::read_link(dest_empty.join("dir_link")).unwrap(),
                PathBuf::from("sub")
            );
        }

        // 2. Upfront `other.local_path` uniqueness check rejects moving into another root's base
        //    `local_path` even when that other root has an active `local_override_path`, without
        //    touching files on disk.
        let root_b_base = tmp.path().join("RootBBase");
        let root_b_override = tmp.path().join("RootBOverride");
        let root_b = initialize_sync_root(
            &store,
            &mounts,
            "200",
            "RootB",
            SyncMode::ActiveTwoWay,
            &root_b_base,
            None,
        )
        .unwrap();
        move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            root_b.id,
            &root_b_override,
            true,
            true,
        )
        .unwrap();
        let collide_err = move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            moved.id,
            &root_b_base,
            false,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            collide_err,
            StartupError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert!(
            dest_empty.join("sub/data.txt").is_file(),
            "rejected move must leave source directory intact"
        );

        // 3. If SQLite update fails mid cross-device move, copied destination is cleaned up and
        //    source directory (with all files & symlinks) is preserved untouched.
        let fail_db_dir = tmp.path().join("FailDbState");
        let fail_paths = AppPaths::from_root(fail_db_dir);
        fail_paths.ensure_dirs().unwrap();
        let fail_store = StateStore::open_in_app_paths(&fail_paths).unwrap();
        let src_dir = tmp.path().join("RollbackSrc");
        let rollback_root = initialize_sync_root(
            &fail_store,
            &mounts,
            "300",
            "RollbackRoot",
            SyncMode::ActiveTwoWay,
            &src_dir,
            None,
        )
        .unwrap();
        fs::write(src_dir.join("precious.txt"), b"do-not-lose").unwrap();
        // Install a SQLite trigger that forces `update_sync_root_paths` to fail cleanly.
        {
            let conn = rusqlite::Connection::open(fail_paths.db_path()).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_root_path_update BEFORE UPDATE ON sync_roots
                 BEGIN SELECT RAISE(ABORT, 'simulated db failure'); END;",
            )
            .unwrap();
        }
        let aborted_dst = tmp.path().join("AbortedCrossDeviceDst");
        let move_err = move_sync_root_local_dir_with_rename(
            &fail_store,
            &mounts,
            &fail_paths,
            rollback_root.id,
            &aborted_dst,
            false,
            true,
            |_src, _dst| Err(io::Error::from(io::ErrorKind::CrossesDevices)),
        )
        .unwrap_err();
        assert!(matches!(move_err, StartupError::Db(_)));
        assert!(
            src_dir.join("precious.txt").is_file(),
            "source directory must be preserved when DB commit fails on cross-device move"
        );
        assert!(
            !aborted_dst.exists(),
            "partially copied destination must be cleaned up when DB commit fails"
        );

        // 4. Same-device move into a pre-existing empty target directory succeeds cleanly.
        let pre_empty = tmp.path().join("PreExistingEmptyTarget");
        fs::create_dir_all(&pre_empty).unwrap();
        let moved2 = move_sync_root_local_dir(
            &store, &mounts, &app_paths, moved.id, &pre_empty, false, true,
        )
        .unwrap();
        assert_eq!(effective_sync_root_path(&moved2), pre_empty);
        assert_eq!(
            fs::read(pre_empty.join("sub/data.txt")).unwrap(),
            b"important-payload"
        );
    }

    #[test]
    fn test_is_waiting_for_drive_only_rejects_other_drive_and_waf_tmp_swept() {
        let issues_other = vec![RecoveryIssue::SyncRootUnmounted {
            root_id: 1,
            path: PathBuf::from("/mnt/ext/Ext"),
            expected_mount_point: Some(PathBuf::from("/mnt/ext")),
            other_drive: true,
        }];
        assert!(
            !is_waiting_for_drive_only(&issues_other),
            "other_drive=true must require recovery and never be classified as waiting_for_drive_only"
        );
        let issues_missing = vec![RecoveryIssue::SyncRootUnmounted {
            root_id: 1,
            path: PathBuf::from("/mnt/ext/Ext"),
            expected_mount_point: Some(PathBuf::from("/mnt/ext")),
            other_drive: false,
        }];
        assert!(is_waiting_for_drive_only(&issues_missing));

        let tmp = TempDir::new().unwrap();
        let waf_tmp = tmp.path().join("openboxsync-waf-12345.gz.tmp");
        fs::write(&waf_tmp, b"partial-gzip").unwrap();
        let swept = sweep_stale_boxparts_with_ignores(
            &[tmp.path().to_path_buf()],
            &[],
            &[],
            &HashSet::new(),
            SystemTime::now(),
            Duration::ZERO,
        );
        assert_eq!(swept.removed_files.len(), 1);
        assert!(swept.errors.is_empty());
        assert!(
            !waf_tmp.exists(),
            "stale openboxsync-waf-*.gz.tmp must be swept"
        );
    }
}
