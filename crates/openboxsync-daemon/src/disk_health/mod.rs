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
    DiskHealthSnapshotDto, DiskHealthState, DiskIoStatCounter, DiskProbeInput,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::effective_sync_root_path;
use std::collections::{BTreeSet, HashMap, HashSet};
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
#[derive(Debug, Default)]
pub struct DiskHealthMonitorState {
    prev_io: HashMap<String, (Instant, DiskIoStatCounter)>,
    last_notified_fingerprints: HashMap<String, String>,
}

impl DiskHealthMonitorState {
    pub fn record_io_sample(
        &mut self,
        disk_id: &str,
        counter: DiskIoStatCounter,
        now: Instant,
    ) -> Option<openboxsync_core::disk_health::DiskIoIntervalDelta> {
        let delta = self.prev_io.get(disk_id).and_then(|&(prev_at, prev_cnt)| {
            let dt = now.saturating_duration_since(prev_at).as_secs_f64();
            compute_io_interval_delta(prev_cnt, counter, dt)
        });
        self.prev_io.insert(disk_id.to_string(), (now, counter));
        delta
    }
}

/// One monitored path + role label + optional owning `sync_root_id` (for read-fault attribution).
#[derive(Debug, Clone)]
pub struct MonitoredLocation {
    pub path: PathBuf,
    pub role: String,
    pub sync_root_id: Option<i64>,
}

/// Collects every path OpenBoxSync depends on: enabled local sync roots (plus mounted disks below
/// them), the hydration cache directory, and the state/records directory.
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
            });
            // Also monitor local disks mounted inside this synced folder (`disks_below_roots`).
            if let Ok(submounts) = store.list_mounted_disks_below(root.id) {
                for sub_rel in submounts {
                    let sub_path = eff.join(&sub_rel);
                    let sub_role = format!("Synced: {} ({})", root.name, sub_rel);
                    configured_roles.insert(sub_role.clone());
                    locs.push(MonitoredLocation {
                        path: sub_path,
                        role: sub_role,
                        sync_root_id: Some(root.id),
                    });
                }
            }
        }
    }

    configured_roles.insert("Cache".to_string());
    locs.push(MonitoredLocation {
        path: hydration_cache_dir.to_path_buf(),
        role: "Cache".to_string(),
        sync_root_id: None,
    });

    configured_roles.insert("Records".to_string());
    locs.push(MonitoredLocation {
        path: paths.root().to_path_buf(),
        role: "Records".to_string(),
        sync_root_id: None,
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
    let faults_by_root = store.count_disk_fault_paths_by_root().unwrap_or_default();

    #[cfg(target_os = "linux")]
    {
        probe_linux_disks(locations, configured_roles, faults_by_root, monitor_state).await
    }

    #[cfg(windows)]
    {
        probe_windows_disks(locations, configured_roles, faults_by_root, monitor_state).await
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (locations, faults_by_root, monitor_state);
        (Vec::new(), HashSet::new(), configured_roles)
    }
}

#[cfg(target_os = "linux")]
async fn probe_linux_disks(
    locations: Vec<MonitoredLocation>,
    configured_roles: HashSet<String>,
    faults_by_root: HashMap<i64, u64>,
    monitor_state: &mut DiskHealthMonitorState,
) -> (Vec<DiskProbeInput>, HashSet<String>, HashSet<String>) {
    use openboxsync_core::disk_health::linux_sysfs::{
        find_mount_for_path, guess_bus_kind_from_dev_name, is_non_local_disk_fstype,
        parse_detailed_mountinfo, read_linux_block_stat, read_linux_ext4_errors_count,
        read_linux_sysfs_disk_fallback_info, resolve_physical_block_devices, LiveLinuxSysfs,
        SysfsBlockTopology,
    };
    use openboxsync_core::disk_health::DiskSmartProbe;

    // 1. Read cached SMART snapshot from UDisks2 (never wakes disks; graceful error if missing).
    let udisks_res = udisks2::live::query_udisks2_snapshot().await;
    let (udisks_snap, udisks_err) = match udisks_res {
        Ok(snap) => (Some(snap), None),
        Err(reason) => (None, Some(reason)),
    };

    // 2. Resolve mountinfo + sysfs topology off the Tokio async runtime.
    #[derive(Default)]
    struct DevAgg {
        roles: BTreeSet<String>,
        mount_points: BTreeSet<String>,
        mounted_devs: BTreeSet<String>,
        local_root_ids: HashSet<i64>,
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

            for loc in locations {
                // Only inspect locations that exist (or whose parent exists for uncreated cache dir).
                let probe_path = if loc.path.exists() {
                    loc.path.clone()
                } else if let Some(parent) = loc.path.parent().filter(|p| p.exists()) {
                    parent.to_path_buf()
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
                let mp_str = mnt.mount_point.display().to_string();
                present_mounts.insert(mp_str.clone());

                let Some(mounted_dev) = topo.block_name_for_devno(mnt.major, mnt.minor) else {
                    continue;
                };
                let phys_devs = resolve_physical_block_devices(&topo, &mounted_dev);
                for pdev in phys_devs {
                    let entry = aggs.entry(pdev).or_default();
                    entry.roles.insert(loc.role.clone());
                    entry.mount_points.insert(mp_str.clone());
                    entry.mounted_devs.insert(mounted_dev.clone());
                    if let Some(rid) = loc.sync_root_id {
                        entry.local_root_ids.insert(rid);
                    }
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

    let now_mono = Instant::now();
    let mut inputs = Vec::with_capacity(dev_aggs.len());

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
                    let (model, ssd, fallback_id) =
                        fallback_by_dev.get(&pdev).cloned().unwrap_or_else(|| {
                            (
                                pdev.clone(),
                                None,
                                openboxsync_core::disk_health::hash_disk_id(&pdev),
                            )
                        });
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

        let fs_errors: u64 = agg
            .mounted_devs
            .iter()
            .filter_map(|m| ext4_errors_by_mounted_dev.get(m).copied())
            .sum();
        let read_fault_files: u64 = agg
            .local_root_ids
            .iter()
            .filter_map(|rid| faults_by_root.get(rid).copied())
            .sum();
        let io_delta = stats_by_dev
            .get(&pdev)
            .copied()
            .and_then(|cnt| monitor_state.record_io_sample(&disk_id, cnt, now_mono));

        inputs.push(DiskProbeInput {
            disk_id,
            display_name,
            bus_kind,
            is_ssd,
            roles: agg.roles.iter().cloned().collect(),
            mount_points: agg.mount_points.iter().cloned().collect(),
            smart,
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
    faults_by_root: HashMap<i64, u64>,
    monitor_state: &mut DiskHealthMonitorState,
) -> (Vec<DiskProbeInput>, HashSet<String>, HashSet<String>) {
    use openboxsync_core::disk_health::windows_probe::live::{
        probe_windows_physical_disk, resolve_windows_local_physical_disks,
    };

    #[derive(Default)]
    struct WinDiskAgg {
        roles: BTreeSet<String>,
        mount_points: BTreeSet<String>,
        local_root_ids: HashSet<i64>,
    }

    let (probed, aggs, present_mounts) = tokio::task::spawn_blocking(move || {
        let mut aggs: HashMap<u32, WinDiskAgg> = HashMap::new();
        let mut present_mounts: HashSet<String> = HashSet::new();

        for loc in locations {
            let probe_path = if loc.path.exists() {
                loc.path.clone()
            } else if let Some(parent) = loc.path.parent().filter(|p| p.exists()) {
                parent.to_path_buf()
            } else {
                continue;
            };
            let Some((vol_root, disk_nums)) = resolve_windows_local_physical_disks(&probe_path)
            else {
                continue;
            };
            present_mounts.insert(vol_root.clone());
            for disk_num in disk_nums {
                let entry = aggs.entry(disk_num).or_default();
                entry.roles.insert(loc.role.clone());
                entry.mount_points.insert(vol_root.clone());
                if let Some(rid) = loc.sync_root_id {
                    entry.local_root_ids.insert(rid);
                }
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

    let now_mono = Instant::now();
    let mut inputs = Vec::with_capacity(probed.len());
    for p in probed {
        let Some(agg) = aggs.get(&p.disk_number) else {
            continue;
        };
        let read_fault_files: u64 = agg
            .local_root_ids
            .iter()
            .filter_map(|rid| faults_by_root.get(rid).copied())
            .sum();
        let io_delta = p
            .io_stat
            .and_then(|cnt| monitor_state.record_io_sample(&p.disk_id, cnt, now_mono));
        inputs.push(DiskProbeInput {
            disk_id: p.disk_id,
            display_name: p.display_name,
            bus_kind: p.bus_kind,
            is_ssd: p.is_ssd,
            roles: agg.roles.iter().cloned().collect(),
            mount_points: agg.mount_points.iter().cloned().collect(),
            smart: p.smart,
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
                    if let Ok(inc) = store.upsert_open_alert_incident(&upd, now) {
                        alerts_changed = true;
                        let is_snoozed = inc.is_snoozed_at(now);
                        if !is_snoozed {
                            let prev_fp = monitor_state
                                .last_notified_fingerprints
                                .get(&eval.record.disk_id);
                            if prev_fp.map(String::as_str) != Some(fp.as_str()) {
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

    // Retire physically replaced disks and resolve their old incidents automatically.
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
