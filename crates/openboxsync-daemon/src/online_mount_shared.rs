//! Platform-neutral helpers shared by the Linux `/dev/fuse` (`fuse_mount/manager.rs`) and
//! Windows Cloud Files API (`windows_cfapi/mod.rs`) `OnlineOnlyMountManager` implementations.

#[cfg(any(target_os = "linux", windows))]
use openboxsync_core::db::{StateStore, SyncRoot};
#[cfg(any(target_os = "linux", windows))]
use openboxsync_core::ignore::IgnoreFilter;
#[cfg(any(target_os = "linux", windows))]
use openboxsync_core::startup::effective_sync_root_path;
#[cfg(any(target_os = "linux", windows))]
use openboxsync_core::virtual_fs::DEFAULT_MAX_METADATA_ENTRIES;
#[cfg(any(target_os = "linux", windows))]
use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(any(target_os = "linux", windows))]
use std::path::Path;
#[cfg(any(target_os = "linux", windows))]
use std::sync::Arc;

/// Daemon-wide total metadata entry budget shared across all active `OnlineOnly` mounts when
/// using the default per-mount limit so 50+ mounts stay well under steady-state RSS targets.
pub const DEFAULT_TOTAL_METADATA_ENTRIES_BUDGET: usize = 100_000;

/// Minimum per-mount metadata entries floor when sharing [`DEFAULT_TOTAL_METADATA_ENTRIES_BUDGET`].
pub const MIN_PER_MOUNT_METADATA_ENTRIES: usize = 2_000;

/// Computes the effective per-mount metadata cap. Custom (non-default) configs are preserved
/// verbatim, while default configs scale smoothly across many concurrent mounts (`<= 100K` total
/// cached inodes across 50 mounts instead of `50 * 50K = 2.5M`).
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn effective_per_mount_metadata_budget(
    configured_per_mount: usize,
    total_online_mounts: usize,
) -> usize {
    if configured_per_mount != DEFAULT_MAX_METADATA_ENTRIES || total_online_mounts <= 2 {
        return configured_per_mount;
    }
    (DEFAULT_TOTAL_METADATA_ENTRIES_BUDGET / total_online_mounts)
        .clamp(MIN_PER_MOUNT_METADATA_ENTRIES, DEFAULT_MAX_METADATA_ENTRIES)
}

#[cfg(any(target_os = "linux", windows))]
pub(crate) fn compile_shared_global_ignore(store: &StateStore) -> Option<Arc<IgnoreFilter>> {
    store
        .load_global_ignore_config()
        .ok()
        .map(|g| Arc::new(IgnoreFilter::from_global_and_exclusion_rules(&g, &[])))
}

/// Groups not-yet-mounted `OnlineOnly` roots by path component depth (shallowest-first) so parent
/// mounts are always established before nested child carve-out mounts.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn group_roots_shallowest_first(
    desired: HashMap<i64, SyncRoot>,
    already_mounted: &HashSet<i64>,
) -> BTreeMap<usize, Vec<(i64, SyncRoot)>> {
    let mut by_depth: BTreeMap<usize, Vec<(i64, SyncRoot)>> = BTreeMap::new();
    for (rid, root) in desired {
        if already_mounted.contains(&rid) {
            continue;
        }
        let depth = effective_sync_root_path(&root).components().count();
        by_depth.entry(depth).or_default().push((rid, root));
    }
    for tier in by_depth.values_mut() {
        tier.sort_by_key(|(rid, _)| *rid);
    }
    by_depth
}

/// Groups mount handles by path component depth so callers iterating `.into_iter().rev()` always
/// detach nested child carve-out mounts deepest-first before any enclosing parent root.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn group_handles_by_depth<T>(
    handles: Vec<T>,
    mountpoint_of: impl Fn(&T) -> &Path,
) -> BTreeMap<usize, Vec<T>> {
    let mut by_depth: BTreeMap<usize, Vec<T>> = BTreeMap::new();
    for handle in handles {
        let depth = mountpoint_of(&handle).components().count();
        by_depth.entry(depth).or_default().push(handle);
    }
    by_depth
}
