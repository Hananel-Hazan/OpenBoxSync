use super::desktop::{
    heal_autostart_entry_with_state_root, heal_desktop_shortcut_entry_with_state_root,
    is_runtime_copy_executable, read_host_machine_id, AutostartAction,
};
use super::markers::{read_root_marker_for_root_with_source, RootMarkerSource};
use super::mounts::{
    capture_mount_and_device, is_enotconn_error, normalize_lexical_path, unmount_fuse_mountpoint,
    MountTable,
};
use super::root_ops::{
    drive_identity, effective_sync_root_path, refresh_root_tracked_inodes, relative_subpath_str,
    sort_roots_deepest_first, DriveIdentity,
};
use super::{MarkerError, StartupError, DEFAULT_STALE_BOXPART_AGE};
use crate::auth::AuthProvider;
use crate::db::{
    root_volume_uuid_key, DbError, StateStore, SyncMode, SyncRoot, ACTIVITY_LOG_MAX_ROWS,
};
use crate::paths::{AppPaths, RealUserHome};
use crate::platform::{metadata_device_id, remove_file_with_lock_retry, volume_uuid};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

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
        // Synthetic single-volume root `/` used by cross-platform fixtures when validated against
        // a live Windows host mount table (`C:\`, `D:\`, ...); real Windows volumes always store
        // their explicit `X:\` or volume mount path and are still checked strictly above.
        #[cfg(windows)]
        if (mp == "/" || mp == "\\") && mount_table.mount_point_for(effective_path).is_some() {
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
    #[serde(default)]
    pub badges_healed: bool,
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
                badges_healed: false,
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
                badges_healed: false,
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
        let badges_healed = match crate::badges::heal_file_manager_badges(
            Some(store),
            &env.app_paths,
            &env.real_user_home,
            store.file_manager_badges_enabled()?,
            env.current_exec.as_deref(),
        ) {
            Ok(healed) => healed,
            Err(err) => {
                tracing::warn!(error = %err, "could not heal opt-in file manager badges on startup");
                false
            }
        };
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
            badges_healed,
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
