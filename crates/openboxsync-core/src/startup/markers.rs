use super::mounts::{normalize_lexical_path, resolve_existing_prefix, MountTable};
use super::root_ops::{drive_identity, effective_sync_root_path, DriveIdentity};
use super::validator::is_root_mount_missing;
use super::{MarkerError, LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use crate::db::{format_utc, StateStore, SyncMode, SyncRoot};
use crate::paths::{ensure_dir_0700, write_file_atomic_preserve_dir};
use crate::platform::to_os_fs_path;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use uuid::Uuid;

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
    let _ = crate::platform::remove_file_with_lock_retry(&path);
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

