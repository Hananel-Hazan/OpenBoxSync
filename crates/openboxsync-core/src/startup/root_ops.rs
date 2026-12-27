use super::markers::{
    read_root_marker, read_root_marker_for_root, write_detached_backup_marker, write_root_marker,
    RootMarker,
};
use super::mounts::{
    active_openboxsync_fuse_mounts, capture_mount_and_device, normalize_lexical_path,
    resolve_existing_prefix, resolve_existing_prefix_with_fuse_mounts, MountTable,
};
use super::StartupError;
use crate::db::{
    format_utc, root_volume_uuid_key, DbError, ItemType, NewSyncRoot, StateStore, SyncMode,
    SyncRoot, SyncState, TrackedItem,
};
use crate::paths::AppPaths;
use crate::platform::{
    copy_tree, file_identity_for_path, remove_dir_all_with_lock_retry, rename_with_lock_retry,
    sync_tree, to_os_fs_path, volume_uuid,
};
use crate::reconciler::clear_backup_scan_checkpoint;
use crate::transfers::metadata_mtime_ns;
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Returns the effective on-disk directory for a `SyncRoot` (`local_override_path` if set, else `local_path`).
pub fn effective_sync_root_path(root: &SyncRoot) -> &Path {
    root.effective_local_path()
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
pub(super) enum DriveIdentity {
    Same,
    Other,
    Unknown,
}

pub(super) fn drive_identity(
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
pub(super) fn move_sync_root_local_dir_with_rename<F>(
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
        let _ = remove_dir_all_with_lock_retry(dst);
        if existed_empty {
            let _ = fs::create_dir_all(to_os_fs_path(dst));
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
                    if fs::read_dir(to_os_fs_path(new_dir))?.next().is_some() {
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
                    fs::create_dir_all(to_os_fs_path(parent))?;
                }

                #[cfg(windows)]
                if new_dir_existed_empty {
                    // On Windows, `fs::rename` over an existing empty directory fails with
                    // `AlreadyExists` / `PermissionDenied`; remove it first and restore on error.
                    fs::remove_dir(to_os_fs_path(new_dir))?;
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
        remove_dir_all_with_lock_retry(&old_to_remove)?;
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

