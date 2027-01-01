//! Daemon local disk health probe orchestrator, incident reconciliation, and notification policy.
//!
//! Resolves every local disk backing a configured sync root (including submounts), the hydration
//! cache, or OpenBoxSync's state directory. Strictly observational: never wakes sleeping disks,
//! never triggers self-tests, and never pauses or changes syncing.

pub mod udisks2;

use chrono::{DateTime, Utc};
use openboxsync_core::alerts::{AlertIncidentKind, AlertIncidentUpdate};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::disk_health::evaluate::{
    compute_io_interval_delta, detect_replaced_or_retired_disks, evaluate_disk_health,
};
use openboxsync_core::disk_health::{
    DiskHealthRecord, DiskHealthSnapshotDto, DiskHealthState, DiskIoStatCounter, DiskProbeInput,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::effective_sync_root_path;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Default periodic cadence between background disk health checks (`15` minutes).
pub const DEFAULT_DISK_HEALTH_CHECK_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(15 * 60);

/// Initial delay after daemon boot before running the first background disk health check so
/// daemon startup stays instant.
pub const DEFAULT_DISK_HEALTH_INITIAL_DELAY: std::time::Duration =
    std::time::Duration::from_secs(20);

/// Desktop notification event emitted when a disk enters `Watch` or `Failing`, or worsens after
/// being acknowledged. Never fires while an incident is acknowledged and unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskHealthDesktopAlert {
    pub disk_id: String,
    pub display_name: String,
    pub state: DiskHealthState,
    pub title: String,
    pub body: String,
}

/// In-memory tracking state for delta latency intervals and non-nagging desktop notifications.
#[derive(Debug, Default, Clone)]
pub struct DiskHealthMonitorState {
    prev_io: HashMap<String, (Instant, DiskIoStatCounter)>,
    last_notified_fingerprints: HashMap<String, String>,
}

impl DiskHealthMonitorState {
    /// Updates the in-memory I/O counter anchor for `disk_id` and returns an interval latency
    /// delta when a valid window (`60s..=6h`, `>= 200` reads) completes.
    ///
    /// Preserves the existing anchor across short manual refreshes (`< 60s`) and brief quiet
    /// intervals (`< 30m` with `< 200` reads) so clicking "Re-check Disks" or running
    /// `openboxsync disks --refresh` never starves the slowness baseline.
    pub fn record_io_sample(
        &mut self,
        disk_id: &str,
        counter: DiskIoStatCounter,
        now: Instant,
    ) -> Option<openboxsync_core::disk_health::DiskIoIntervalDelta> {
        let Some(&(prev_at, prev_cnt)) = self.prev_io.get(disk_id) else {
            self.prev_io.insert(disk_id.to_string(), (now, counter));
            return None;
        };
        let dt = now.saturating_duration_since(prev_at).as_secs_f64();
        if counter.reads_completed < prev_cnt.reads_completed
            || counter.read_time_ms < prev_cnt.read_time_ms
            || dt > 6.0 * 3600.0
        {
            self.prev_io.insert(disk_id.to_string(), (now, counter));
            return None;
        }
        if dt < 60.0 {
            return None;
        }
        if let Some(delta) = compute_io_interval_delta(prev_cnt, counter, dt) {
            self.prev_io.insert(disk_id.to_string(), (now, counter));
            return Some(delta);
        }
        if dt >= 30.0 * 60.0 {
            self.prev_io.insert(disk_id.to_string(), (now, counter));
        }
        None
    }
}

/// One monitored path + role label + optional owning `sync_root_id` (for exact read-fault
/// attribution and mount-boundary guards).
#[derive(Debug, Clone)]
pub struct MonitoredLocation {
    pub path: PathBuf,
    pub role: String,
    pub sync_root_id: Option<i64>,
    /// Relative prefix inside `sync_root_id` when this entry represents a submount (`disks_below_roots`).
    pub submount_rel_prefix: Option<String>,
    /// Enclosing sync root path when this entry is a submount, used to verify the submount sits on
    /// a distinct mount point from its parent root.
    pub parent_root_path: Option<PathBuf>,
    /// Expected mount point from `sync_roots.expected_mount_point` so an unmounted external drive
    /// whose empty mount directory still exists on `/` is never misattributed to the OS disk.
    pub expected_mount_point: Option<PathBuf>,
    /// Only `true` for uncreated hydration cache directories (`"Cache"`), never for sync roots.
    pub allow_ancestor_fallback: bool,
}

/// Attributes each `skipped_paths` (`problem = 'disk_fault'`) relative path to the deepest matching
/// monitored location for its `sync_root_id` (distinguishing submounts from parent roots so faults
/// on one disk are never double-counted onto another disk).
pub fn attribute_disk_faults_to_locations(
    locations: &[MonitoredLocation],
    fault_paths_by_root: &HashMap<i64, Vec<String>>,
) -> Vec<u64> {
    let mut counts = vec![0u64; locations.len()];
    for (&root_id, rel_paths) in fault_paths_by_root {
        let mut root_loc_idx: Option<usize> = None;
        let mut sub_locs: Vec<(usize, &str)> = Vec::new();
        for (idx, loc) in locations.iter().enumerate() {
            if loc.sync_root_id != Some(root_id) {
                continue;
            }
            if let Some(ref prefix) = loc.submount_rel_prefix {
                let norm = prefix.trim_matches('/');
                if !norm.is_empty() {
                    sub_locs.push((idx, norm));
                }
            } else if root_loc_idx.is_none() {
                root_loc_idx = Some(idx);
            }
        }
        // Sort longest submount prefix first so nested submounts win over shallower ones.
        sub_locs.sort_by_key(|a| std::cmp::Reverse(a.1.len()));

        for raw_rel in rel_paths {
            let rel = raw_rel.trim_matches('/');
            let matched_sub = sub_locs.iter().find_map(|&(idx, prefix)| {
                rel.strip_prefix(prefix)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                    .then_some(idx)
            });
            if let Some(idx) = matched_sub.or(root_loc_idx) {
                counts[idx] = counts[idx].saturating_add(1);
            }
        }
    }
    counts
}

/// Returns `true` when `resolved_mount_point` indicates that `loc` is actually unmounted (e.g.
/// an empty mountpoint directory `/mnt/data0` still sitting on `/` after the drive was unplugged,
/// or a submount whose directory fell back onto its parent root's filesystem).
pub fn is_location_unmounted_for_mount_point(
    loc: &MonitoredLocation,
    resolved_mount_point: &Path,
    parent_root_mount_point: Option<&Path>,
) -> bool {
    if let Some(ref expected) = loc.expected_mount_point {
        if resolved_mount_point != expected.as_path() {
            let resolved_norm = normalize_mount_cmp_str(resolved_mount_point);
            let expected_norm = normalize_mount_cmp_str(expected);
            if resolved_norm != expected_norm {
                return true;
            }
        }
    }
    if loc.submount_rel_prefix.is_some() {
        if let Some(parent_mp) = parent_root_mount_point {
            if normalize_mount_cmp_str(resolved_mount_point) == normalize_mount_cmp_str(parent_mp) {
                return true;
            }
        }
    }
    false
}

fn normalize_mount_cmp_str(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    if stripped.len() > 1 {
        stripped.trim_end_matches(['/', '\\']).to_string()
    } else {
        stripped.to_string()
    }
}

/// When SMART telemetry cannot be read (e.g. UDisks2 stopped/timed out or Windows `CreateFileW`
/// transiently failed), matches an unambiguous active prior record owning the exact same mount
/// points so the existing disk transitions cleanly to `Unavailable` instead of spawning a
/// duplicate fallback ID or falsely retiring an open failing-disk alert.
pub fn match_prior_disk_for_unavailable_probe(
    mount_points: &BTreeSet<String>,
    prior_records: &[DiskHealthRecord],
) -> Option<(String, String)> {
    if mount_points.is_empty() {
        return None;
    }
    let exact_matches: Vec<&DiskHealthRecord> = prior_records
        .iter()
        .filter(|r| {
            r.active
                && !r.mount_points.is_empty()
                && r.mount_points.len() == mount_points.len()
                && r.mount_points.iter().all(|mp| mount_points.contains(mp))
        })
        .collect();
    if exact_matches.len() == 1 {
        let m = exact_matches[0];
        return Some((m.disk_id.clone(), m.display_name.clone()));
    }
    let subset_matches: Vec<&DiskHealthRecord> = prior_records
        .iter()
        .filter(|r| {
            r.active
                && !r.mount_points.is_empty()
                && mount_points.iter().all(|mp| r.mount_points.contains(mp))
        })
        .collect();
    if subset_matches.len() == 1 {
        let m = subset_matches[0];
        return Some((m.disk_id.clone(), m.display_name.clone()));
    }
    None
}

/// Collects every path OpenBoxSync depends on: enabled local sync roots (plus mounted disks below
/// them), the hydration cache directory, and the state/records directory.
///
/// Unmounted submounts (`disks_below_roots` with `is_mounted = 0`) still retain their role in
/// `configured_roles` so temporarily unplugged sub-disks are never prematurely retired.
pub fn collect_monitored_locations(
    paths: &AppPaths,
    store: &StateStore,
    hydration_cache_dir: &Path,
) -> (Vec<MonitoredLocation>, HashSet<String>) {
    let mut locs = Vec::new();
    let mut configured_roles = HashSet::new();

    if let Ok(roots) = store.list_sync_roots() {
        for root in roots {
            if !root.enabled || root.sync_mode == SyncMode::OnlineOnly {
                continue;
            }
            let eff = effective_sync_root_path(&root).to_path_buf();
            let role = format!("Synced: {}", root.name);
            configured_roles.insert(role.clone());
            locs.push(MonitoredLocation {
                path: eff.clone(),
                role,
                sync_root_id: Some(root.id),
                submount_rel_prefix: None,
                parent_root_path: None,
                expected_mount_point: root
                    .expected_mount_point
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from),
                allow_ancestor_fallback: false,
            });
            // Track all known local disks mounted inside this synced folder (`disks_below_roots`).
            if let Ok(submounts) = store.list_all_disks_below(root.id) {
                for (sub_rel, is_mounted) in submounts {
                    let sub_role = format!("Synced: {} ({})", root.name, sub_rel);
                    configured_roles.insert(sub_role.clone());
                    if is_mounted {
                        let sub_path = eff.join(&sub_rel);
                        locs.push(MonitoredLocation {
                            path: sub_path,
                            role: sub_role,
                            sync_root_id: Some(root.id),
                            submount_rel_prefix: Some(sub_rel),
                            parent_root_path: Some(eff.clone()),
                            expected_mount_point: None,
                            allow_ancestor_fallback: false,
                        });
                    }
                }
            }
        }
    }

    configured_roles.insert("Cache".to_string());
    locs.push(MonitoredLocation {
        path: hydration_cache_dir.to_path_buf(),
        role: "Cache".to_string(),
        sync_root_id: None,
        submount_rel_prefix: None,
        parent_root_path: None,
        expected_mount_point: None,
        allow_ancestor_fallback: true,
    });

    configured_roles.insert("Records".to_string());
    locs.push(MonitoredLocation {
        path: paths.root().to_path_buf(),
        role: "Records".to_string(),
        sync_root_id: None,
        submount_rel_prefix: None,
        parent_root_path: None,
        expected_mount_point: None,
        allow_ancestor_fallback: false,
    });

    (locs, configured_roles)
}

/// Probes all local physical disks backing monitored OpenBoxSync locations on the current OS.
pub async fn probe_monitored_local_disks(
    paths: &AppPaths,
    store: &StateStore,
    hydration_cache_dir: &Path,
    monitor_state: &mut DiskHealthMonitorState,
) -> (Vec<DiskProbeInput>, HashSet<String>, HashSet<String>) {
    let (locations, configured_roles) =
        collect_monitored_locations(paths, store, hydration_cache_dir);
    let fault_paths_by_root = store.list_disk_fault_paths_by_root().unwrap_or_default();
    let location_fault_counts =
        attribute_disk_faults_to_locations(&locations, &fault_paths_by_root);
    let prior_records = store.list_disk_health_records(true).unwrap_or_default();

    #[cfg(target_os = "linux")]
    {
        probe_linux_disks(
            locations,
            configured_roles,
            location_fault_counts,
            prior_records,
            monitor_state,
        )
        .await
    }

    #[cfg(windows)]
    {
        probe_windows_disks(
            locations,
            configured_roles,
            location_fault_counts,
            prior_records,
            monitor_state,
        )
        .await
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (
            locations,
            location_fault_counts,
            prior_records,
            monitor_state,
        );
        (Vec::new(), HashSet::new(), configured_roles)
    }
}

#[cfg(target_os = "linux")]
async fn probe_linux_disks(
    locations: Vec<MonitoredLocation>,
    configured_roles: HashSet<String>,
    location_fault_counts: Vec<u64>,
    prior_records: Vec<DiskHealthRecord>,
    monitor_state: &mut DiskHealthMonitorState,
) -> (Vec<DiskProbeInput>, HashSet<String>, HashSet<String>) {
    use openboxsync_core::disk_health::linux_sysfs::{
        find_mount_for_path, guess_bus_kind_from_dev_name, is_non_local_disk_fstype,
        parse_detailed_mountinfo, read_linux_block_stat, read_linux_ext4_errors_count,
        read_linux_sysfs_disk_fallback_info, resolve_mount_physical_block_devices, LiveLinuxSysfs,
    };
    use openboxsync_core::disk_health::DiskSmartProbe;

    // 1. Resolve mountinfo + sysfs topology FIRST (off the Tokio async runtime) so we know the
    //    exact set of monitored whole-disk block devices before querying UDisks2, and skip
    //    `autofs` / NFS / CIFS mounts BEFORE calling `exists()` or `canonicalize()`.
    #[derive(Default)]
    struct DevAgg {
        roles: BTreeSet<String>,
        mount_points: BTreeSet<String>,
        mounted_devs: BTreeSet<String>,
        location_indices: BTreeSet<usize>,
    }

    let (dev_aggs, present_mounts, stats_by_dev, ext4_errors_by_mounted_dev, fallback_by_dev) =
        tokio::task::spawn_blocking(move || {
            let Ok(mountinfo_raw) = std::fs::read_to_string("/proc/self/mountinfo") else {
                return (
                    HashMap::<String, DevAgg>::new(),
                    HashSet::<String>::new(),
                    HashMap::<String, DiskIoStatCounter>::new(),
                    HashMap::<String, u64>::new(),
                    HashMap::<String, (String, Option<bool>, String)>::new(),
                );
            };
            let mounts = parse_detailed_mountinfo(&mountinfo_raw);
            let topo = LiveLinuxSysfs;
            let mut aggs: HashMap<String, DevAgg> = HashMap::new();
            let mut present_mounts: HashSet<String> = HashSet::new();

            for (loc_idx, loc) in locations.iter().enumerate() {
                // Guard BEFORE touching the filesystem: if `/proc/self/mountinfo` already shows
                // this path sits on `autofs` or a network/virtual mount (NFS/CIFS/SSHFS), skip
                // immediately without calling `exists()`/`canonicalize()` (never wake automounts
                // or block in D-state on stale NFS shares!).
                if let Some(raw_mnt) = find_mount_for_path(&mounts, &loc.path, true) {
                    if is_non_local_disk_fstype(&raw_mnt.fstype) {
                        continue;
                    }
                }

                // Resolve existing path (only allow stepping up to an ancestor for uncreated
                // hydration cache dirs, never for sync roots whose drive may be unmounted).
                let probe_path = if loc.path.exists() {
                    loc.path.clone()
                } else if loc.allow_ancestor_fallback {
                    let mut cur = loc.path.parent();
                    let mut found = None;
                    while let Some(p) = cur {
                        if let Some(m) = find_mount_for_path(&mounts, p, true) {
                            if is_non_local_disk_fstype(&m.fstype) {
                                break;
                            }
                        }
                        if p.exists() {
                            found = Some(p.to_path_buf());
                            break;
                        }
                        cur = p.parent();
                    }
                    let Some(p) = found else {
                        continue;
                    };
                    p
                } else {
                    continue;
                };

                let canon = std::fs::canonicalize(&probe_path).unwrap_or(probe_path);
                let Some(mnt) = find_mount_for_path(&mounts, &canon, true) else {
                    continue;
                };
                // Local disks only: network drops (NFS/CIFS/SSHFS/etc.) are never disk faults.
                if is_non_local_disk_fstype(&mnt.fstype) {
                    continue;
                }

                let parent_mp = loc.parent_root_path.as_deref().and_then(|pr| {
                    let pr_canon = std::fs::canonicalize(pr).unwrap_or_else(|_| pr.to_path_buf());
                    find_mount_for_path(&mounts, &pr_canon, true).map(|m| m.mount_point.as_path())
                });
                if is_location_unmounted_for_mount_point(loc, &mnt.mount_point, parent_mp) {
                    continue;
                }

                let mp_str = mnt.mount_point.display().to_string();
                present_mounts.insert(mp_str.clone());

                let (mounted_devs, phys_devs) = resolve_mount_physical_block_devices(&topo, mnt);
                for pdev in phys_devs {
                    let entry = aggs.entry(pdev).or_default();
                    entry.roles.insert(loc.role.clone());
                    entry.mount_points.insert(mp_str.clone());
                    for mdev in &mounted_devs {
                        entry.mounted_devs.insert(mdev.clone());
                    }
                    entry.location_indices.insert(loc_idx);
                }
            }

            let mut stats_by_dev = HashMap::new();
            let mut ext4_errors = HashMap::new();
            let mut fallback_by_dev = HashMap::new();
            for (pdev, agg) in &aggs {
                if let Some(st) = read_linux_block_stat(pdev) {
                    stats_by_dev.insert(pdev.clone(), st);
                }
                fallback_by_dev.insert(pdev.clone(), read_linux_sysfs_disk_fallback_info(pdev));
                for mdev in &agg.mounted_devs {
                    if !ext4_errors.contains_key(mdev) {
                        if let Some(cnt) = read_linux_ext4_errors_count(mdev) {
                            ext4_errors.insert(mdev.clone(), cnt);
                        }
                    }
                }
            }

            (
                aggs,
                present_mounts,
                stats_by_dev,
                ext4_errors,
                fallback_by_dev,
            )
        })
        .await
        .unwrap_or_default();

    if dev_aggs.is_empty() {
        return (Vec::new(), present_mounts, configured_roles);
    }

    // 2. Read cached SMART snapshot from UDisks2 strictly for our monitored physical block
    //    devices (never wakes disks; graceful error if missing or timed out).
    let needed_devs: HashSet<String> = dev_aggs.keys().cloned().collect();
    let udisks_res = udisks2::live::query_udisks2_snapshot(Some(&needed_devs)).await;
    let (udisks_snap, udisks_err) = match udisks_res {
        Ok(snap) => (Some(snap), None),
        Err(reason) => (None, Some(reason)),
    };

    let now_mono = Instant::now();
    // Group by canonical `disk_id` so multi-namespace NVMe or multipath paths pointing to the same
    // physical drive merge cleanly into one `DiskProbeInput` instead of duplicating or clobbering.
    struct MergedDisk {
        display_name: String,
        bus_kind: openboxsync_core::disk_health::DiskBusKind,
        is_ssd: Option<bool>,
        smart: DiskSmartProbe,
        roles: BTreeSet<String>,
        mount_points: BTreeSet<String>,
        mounted_devs: BTreeSet<String>,
        location_indices: BTreeSet<usize>,
        primary_stat: Option<DiskIoStatCounter>,
    }

    let mut merged: BTreeMap<String, MergedDisk> = BTreeMap::new();
    let mut sorted_devs: Vec<String> = dev_aggs.keys().cloned().collect();
    sorted_devs.sort();

    for pdev in sorted_devs {
        let Some(agg) = dev_aggs.get(&pdev) else {
            continue;
        };
        let (disk_id, display_name, bus_kind, is_ssd, smart) =
            match udisks_snap.as_ref().and_then(|s| s.by_block_dev.get(&pdev)) {
                Some(info) => (
                    info.disk_id.clone(),
                    info.display_name.clone(),
                    info.bus_kind,
                    info.is_ssd,
                    info.smart.clone(),
                ),
                None => {
                    let (mut model, ssd, mut fallback_id) =
                        fallback_by_dev.get(&pdev).cloned().unwrap_or_else(|| {
                            (
                                pdev.clone(),
                                None,
                                openboxsync_core::disk_health::hash_disk_id(&pdev),
                            )
                        });
                    // When UDisks2 is down/timed out (or did not return this drive), reuse the
                    // prior active `disk_id` for these exact mount points so the SAME disk cleanly
                    // transitions to `Unavailable` without creating duplicates or closing alerts.
                    if let Some((prior_id, prior_name)) =
                        match_prior_disk_for_unavailable_probe(&agg.mount_points, &prior_records)
                    {
                        fallback_id = prior_id;
                        if model == pdev && !prior_name.is_empty() {
                            model = prior_name;
                        }
                    }
                    let reason = udisks_err.clone().unwrap_or_else(|| {
                        "SMART telemetry not exposed by UDisks2 for this disk".to_string()
                    });
                    (
                        fallback_id,
                        model,
                        guess_bus_kind_from_dev_name(&pdev),
                        ssd,
                        DiskSmartProbe::Unavailable { reason },
                    )
                }
            };

        let entry = merged.entry(disk_id).or_insert_with(|| MergedDisk {
            display_name,
            bus_kind,
            is_ssd,
            smart,
            roles: BTreeSet::new(),
            mount_points: BTreeSet::new(),
            mounted_devs: BTreeSet::new(),
            location_indices: BTreeSet::new(),
            primary_stat: stats_by_dev.get(&pdev).copied(),
        });
        entry.roles.extend(agg.roles.iter().cloned());
        entry.mount_points.extend(agg.mount_points.iter().cloned());
        entry.mounted_devs.extend(agg.mounted_devs.iter().cloned());
        entry
            .location_indices
            .extend(agg.location_indices.iter().copied());
        if entry.primary_stat.is_none() {
            entry.primary_stat = stats_by_dev.get(&pdev).copied();
        }
    }

    let mut inputs = Vec::with_capacity(merged.len());
    for (disk_id, item) in merged {
        let fs_errors: u64 = item
            .mounted_devs
            .iter()
            .filter_map(|m| ext4_errors_by_mounted_dev.get(m).copied())
            .sum();
        let read_fault_files: u64 = item
            .location_indices
            .iter()
            .filter_map(|&idx| location_fault_counts.get(idx).copied())
            .sum();
        let io_delta = item
            .primary_stat
            .and_then(|cnt| monitor_state.record_io_sample(&disk_id, cnt, now_mono));

        inputs.push(DiskProbeInput {
            disk_id,
            display_name: item.display_name,
            bus_kind: item.bus_kind,
            is_ssd: item.is_ssd,
            roles: item.roles.into_iter().collect(),
            mount_points: item.mount_points.into_iter().collect(),
            smart: item.smart,
            fs_errors,
            read_fault_files,
            io_delta,
        });
    }

    (inputs, present_mounts, configured_roles)
}

#[cfg(windows)]
async fn probe_windows_disks(
    locations: Vec<MonitoredLocation>,
    configured_roles: HashSet<String>,
    location_fault_counts: Vec<u64>,
    prior_records: Vec<DiskHealthRecord>,
    monitor_state: &mut DiskHealthMonitorState,
) -> (Vec<DiskProbeInput>, HashSet<String>, HashSet<String>) {
    use openboxsync_core::disk_health::windows_probe::live::{
        probe_windows_physical_disk, resolve_windows_local_physical_disks,
    };
    use openboxsync_core::disk_health::DiskSmartProbe;

    #[derive(Default)]
    struct WinDiskAgg {
        roles: BTreeSet<String>,
        mount_points: BTreeSet<String>,
        location_indices: BTreeSet<usize>,
    }

    let (probed, aggs, present_mounts) = tokio::task::spawn_blocking(move || {
        let mut aggs: HashMap<u32, WinDiskAgg> = HashMap::new();
        let mut present_mounts: HashSet<String> = HashSet::new();

        for (loc_idx, loc) in locations.iter().enumerate() {
            let probe_path = if loc.path.exists() {
                loc.path.clone()
            } else if loc.allow_ancestor_fallback {
                let mut cur = loc.path.parent();
                let mut found = None;
                while let Some(p) = cur {
                    if p.exists() {
                        found = Some(p.to_path_buf());
                        break;
                    }
                    cur = p.parent();
                }
                let Some(p) = found else {
                    continue;
                };
                p
            } else {
                continue;
            };
            let Some((vol_root, disk_nums)) = resolve_windows_local_physical_disks(&probe_path)
            else {
                continue;
            };
            let parent_mp = loc
                .parent_root_path
                .as_deref()
                .and_then(resolve_windows_local_physical_disks)
                .map(|(v, _)| PathBuf::from(v));
            if is_location_unmounted_for_mount_point(
                loc,
                Path::new(&vol_root),
                parent_mp.as_deref(),
            ) {
                continue;
            }
            present_mounts.insert(vol_root.clone());
            for disk_num in disk_nums {
                let entry = aggs.entry(disk_num).or_default();
                entry.roles.insert(loc.role.clone());
                entry.mount_points.insert(vol_root.clone());
                entry.location_indices.insert(loc_idx);
            }
        }

        let mut disk_nums: Vec<u32> = aggs.keys().copied().collect();
        disk_nums.sort_unstable();
        let probed: Vec<_> = disk_nums
            .into_iter()
            .map(probe_windows_physical_disk)
            .collect();
        (probed, aggs, present_mounts)
    })
    .await
    .unwrap_or_default();

    struct MergedWinDisk {
        display_name: String,
        bus_kind: openboxsync_core::disk_health::DiskBusKind,
        is_ssd: Option<bool>,
        smart: DiskSmartProbe,
        roles: BTreeSet<String>,
        mount_points: BTreeSet<String>,
        location_indices: BTreeSet<usize>,
        primary_stat: Option<DiskIoStatCounter>,
    }

    let now_mono = Instant::now();
    let mut merged: BTreeMap<String, MergedWinDisk> = BTreeMap::new();
    for mut p in probed {
        let Some(agg) = aggs.get(&p.disk_number) else {
            continue;
        };
        if !p.has_hardware_id && matches!(p.smart, DiskSmartProbe::Unavailable { .. }) {
            if let Some((prior_id, prior_name)) =
                match_prior_disk_for_unavailable_probe(&agg.mount_points, &prior_records)
            {
                p.disk_id = prior_id;
                if p.display_name == format!("PhysicalDrive{}", p.disk_number)
                    && !prior_name.is_empty()
                {
                    p.display_name = prior_name;
                }
            }
        }
        let entry = merged.entry(p.disk_id).or_insert_with(|| MergedWinDisk {
            display_name: p.display_name,
            bus_kind: p.bus_kind,
            is_ssd: p.is_ssd,
            smart: p.smart,
            roles: BTreeSet::new(),
            mount_points: BTreeSet::new(),
            location_indices: BTreeSet::new(),
            primary_stat: p.io_stat,
        });
        entry.roles.extend(agg.roles.iter().cloned());
        entry.mount_points.extend(agg.mount_points.iter().cloned());
        entry
            .location_indices
            .extend(agg.location_indices.iter().copied());
        if entry.primary_stat.is_none() {
            entry.primary_stat = p.io_stat;
        }
    }

    let mut inputs = Vec::with_capacity(merged.len());
    for (disk_id, item) in merged {
        let read_fault_files: u64 = item
            .location_indices
            .iter()
            .filter_map(|&idx| location_fault_counts.get(idx).copied())
            .sum();
        let io_delta = item
            .primary_stat
            .and_then(|cnt| monitor_state.record_io_sample(&disk_id, cnt, now_mono));
        inputs.push(DiskProbeInput {
            disk_id,
            display_name: item.display_name,
            bus_kind: item.bus_kind,
            is_ssd: item.is_ssd,
            roles: item.roles.into_iter().collect(),
            mount_points: item.mount_points.into_iter().collect(),
            smart: item.smart,
            fs_errors: 0,
            read_fault_files,
            io_delta,
        });
    }

    (inputs, present_mounts, configured_roles)
}

/// Evaluates `inputs`, updates SQLite `disk_health_state` + 90-day capped `disk_health_daily`,
/// reconciles per-disk `AlertIncident`s, retires physically replaced disks, and returns desktop
/// notifications for unacknowledged new/worsened trouble.
pub fn reconcile_disk_health_pass(
    store: &StateStore,
    inputs: &[DiskProbeInput],
    present_mounts: &HashSet<String>,
    configured_roles: &HashSet<String>,
    now: DateTime<Utc>,
    monitor_state: &mut DiskHealthMonitorState,
) -> (DiskHealthSnapshotDto, Vec<DiskHealthDesktopAlert>, bool) {
    let previous_records = store.list_disk_health_records(false).unwrap_or_default();
    let prev_by_id: HashMap<&str, _> = previous_records
        .iter()
        .map(|r| (r.disk_id.as_str(), r))
        .collect();
    let prev_open_incidents: HashMap<String, openboxsync_core::alerts::AlertIncident> = store
        .list_open_alert_incidents()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| i.kind == AlertIncidentKind::DiskHealth)
        .map(|i| (i.incident_key.clone(), i))
        .collect();

    let mut current_records = Vec::with_capacity(inputs.len());
    let mut desktop_alerts = Vec::new();
    let mut alerts_changed = false;

    for input in inputs {
        let prev = prev_by_id.get(input.disk_id.as_str()).copied();
        let history = store
            .list_disk_daily_history(&input.disk_id)
            .unwrap_or_default();
        let eval = evaluate_disk_health(input, prev, &history, now);

        if let Err(err) =
            store.upsert_disk_health_state_and_daily(&eval.record, &eval.updated_today)
        {
            tracing::warn!(
                disk_id = %eval.record.disk_id,
                error = %err,
                "failed to persist disk health reading"
            );
        }

        let incident_key = AlertIncidentKind::DiskHealth.disk_key(&eval.record.disk_id);
        match eval.record.state {
            DiskHealthState::Failing | DiskHealthState::Watch => {
                if let (Some(sev), Some(summary), Some(details), Some(fp)) = (
                    eval.alert_severity,
                    eval.alert_summary,
                    eval.alert_details,
                    eval.alert_fingerprint,
                ) {
                    let mut upd = AlertIncidentUpdate::new(
                        incident_key.clone(),
                        AlertIncidentKind::DiskHealth,
                        None,
                        summary.clone(),
                        details,
                    )
                    .with_fingerprint(fp.clone());
                    upd.severity = sev;
                    let prev_inc = prev_open_incidents.get(&incident_key);
                    if let Ok(inc) = store.upsert_open_alert_incident(&upd, now) {
                        let is_snoozed = inc.is_snoozed_at(now);
                        let stepped_down = prev_inc.is_some_and(|p| {
                            p.severity == openboxsync_core::alerts::AlertIncidentSeverity::Critical
                                && inc.severity
                                    == openboxsync_core::alerts::AlertIncidentSeverity::Warning
                        });
                        let woke_or_new = prev_inc.is_none()
                            || (!stepped_down
                                && prev_inc.is_some_and(|p| {
                                    p.fingerprint != inc.fingerprint
                                        || (p.fingerprint.is_none() && p.severity != inc.severity)
                                        || (p.is_snoozed_at(now) && !is_snoozed)
                                }));
                        if woke_or_new || (!is_snoozed && inc.is_due_at(now)) {
                            alerts_changed = true;
                        }
                        if !is_snoozed {
                            let prev_fp = monitor_state
                                .last_notified_fingerprints
                                .get(&eval.record.disk_id);
                            if stepped_down {
                                monitor_state
                                    .last_notified_fingerprints
                                    .insert(eval.record.disk_id.clone(), fp);
                            } else if prev_fp.map(String::as_str) != Some(fp.as_str()) {
                                monitor_state
                                    .last_notified_fingerprints
                                    .insert(eval.record.disk_id.clone(), fp);
                                let title = if eval.record.state == DiskHealthState::Failing {
                                    format!("Disk Failing: {}", eval.record.display_name)
                                } else {
                                    format!("Disk Health Warning: {}", eval.record.display_name)
                                };
                                desktop_alerts.push(DiskHealthDesktopAlert {
                                    disk_id: eval.record.disk_id.clone(),
                                    display_name: eval.record.display_name.clone(),
                                    state: eval.record.state,
                                    title,
                                    body: summary,
                                });
                            }
                        }
                    }
                }
            }
            DiskHealthState::Healthy => {
                if store
                    .resolve_alert_incident(&incident_key, now)
                    .unwrap_or(false)
                {
                    alerts_changed = true;
                }
                monitor_state
                    .last_notified_fingerprints
                    .remove(&eval.record.disk_id);
            }
            DiskHealthState::Unavailable => {
                // Rule: "cannot be checked" NEVER closes an existing alert!
            }
        }

        current_records.push(eval.record);
    }

    // Retire physically replaced or removed-root disks and resolve their old incidents.
    let retired = detect_replaced_or_retired_disks(
        &previous_records,
        &current_records,
        present_mounts,
        configured_roles,
    );
    if !retired.is_empty() {
        for old_id in &retired {
            let old_key = AlertIncidentKind::DiskHealth.disk_key(old_id);
            if store.resolve_alert_incident(&old_key, now).unwrap_or(false) {
                alerts_changed = true;
            }
            monitor_state.last_notified_fingerprints.remove(old_id);
            monitor_state.prev_io.remove(old_id);
        }
        let _ = store.delete_retired_disk_health_records(&retired);
    }

    let snapshot = store.build_disk_health_snapshot(now).unwrap_or_default();
    (snapshot, desktop_alerts, alerts_changed)
}
