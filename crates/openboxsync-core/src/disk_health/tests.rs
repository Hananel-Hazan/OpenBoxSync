use super::evaluate::{
    compute_io_interval_delta, detect_lasting_slowness, detect_lasting_slowness_at,
    detect_replaced_or_retired_disks, evaluate_disk_health,
};
use super::linux_sysfs::{
    find_mount_for_path, is_non_local_disk_fstype, parse_detailed_mountinfo,
    parse_ext4_errors_count, parse_sys_block_stat, resolve_mount_physical_block_devices,
    resolve_physical_block_devices, MockSysfsTopology,
};
use super::windows_probe::{
    parse_nvme_health_log_page, parse_windows_disk_performance, parse_windows_predict_failure,
    parse_windows_seek_penalty_is_ssd, parse_windows_temperature_descriptor,
};
use super::*;
use crate::alerts::AlertIncidentSeverity;
use chrono::{Duration, TimeZone, Utc};
use std::collections::HashSet;
use std::path::Path;

fn ata_attr(
    id: u8,
    name: &str,
    value: i32,
    threshold: i32,
    pretty: i64,
    unit: i32,
) -> AtaSmartAttribute {
    AtaSmartAttribute {
        id,
        name: name.to_string(),
        flags: 0x0032,
        value,
        worst: value,
        threshold,
        pretty,
        pretty_unit: unit,
    }
}

fn sample_toshiba_failing_input(
    reallocated: u64,
    pending: u64,
    temp_k: f64,
    poh_hours: u64,
) -> DiskProbeInput {
    DiskProbeInput {
        disk_id: hash_disk_id("synthetic-toshiba-failing-unit"),
        display_name: "TOSHIBA HDWD130".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: data0".to_string()],
        mount_points: vec!["/mnt/data0".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_265_780),
            // Real Toshiba disk reports SmartFailing=false despite 690 bad/pending sectors!
            smart_failing: false,
            num_attributes_failing: 0,
            num_attributes_failed_in_past: 0,
            num_bad_sectors: (reallocated + pending) as i64,
            power_on_seconds: Some(poh_hours * 3600),
            temperature_kelvin: Some(temp_k),
            selftest_status: Some("success".to_string()),
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 83, 5, reallocated as i64, 3),
                ata_attr(10, "spin-retry-count", 100, 60, 0, 1),
                ata_attr(197, "current-pending-sector", 97, 0, pending as i64, 3),
                ata_attr(198, "offline-uncorrectable", 100, 0, 0, 3),
                ata_attr(199, "udma-crc-error-count", 200, 0, 1, 1),
            ],
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    }
}

#[test]
fn test_replay_failing_hdd_with_690_bad_sectors_alarms_critical_on_first_check() {
    let now = Utc.with_ymd_and_hms(2026, 12, 26, 6, 0, 0).unwrap();
    let input = sample_toshiba_failing_input(450, 240, 316.0, 55_804);
    let eval = evaluate_disk_health(&input, None, &[], now);

    assert_eq!(eval.record.state, DiskHealthState::Failing);
    assert_eq!(eval.alert_severity, Some(AlertIncidentSeverity::Critical));
    assert_eq!(eval.record.bad_sectors_total, Some(690));
    assert_eq!(eval.record.reallocated_sectors, Some(450));
    assert_eq!(eval.record.pending_sectors, Some(240));
    assert_eq!(eval.record.temperature_c, Some(43));
    assert_eq!(eval.record.power_on_hours, Some(55_804));
    assert!(eval.alert_fingerprint.is_some());
    assert!(
        eval.record
            .reasons
            .iter()
            .any(|r| r.code == "bad_sectors_many"),
        "expected bad_sectors_many reason, got: {:?}",
        eval.record.reasons
    );
}

#[test]
fn test_replay_ssd_with_single_bad_sector_is_watch_not_critical_until_growth() {
    let day1 = Utc.with_ymd_and_hms(2026, 12, 20, 10, 0, 0).unwrap();
    let mut input = DiskProbeInput {
        disk_id: hash_disk_id("synthetic-ssd-1-bad"),
        display_name: "CT500MX500SSD4".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(true),
        roles: vec!["Records".to_string()],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_265_350),
            smart_failing: false,
            num_attributes_failing: 0,
            num_attributes_failed_in_past: 0,
            num_bad_sectors: 1,
            power_on_seconds: Some(141_624_000),
            temperature_kelvin: Some(311.0),
            selftest_status: Some("success".to_string()),
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 100, 10, 1, 3),
                ata_attr(180, "unused-reserved-blocks", -1, 0, 36, 1),
                ata_attr(197, "current-pending-sector", 100, 0, 0, 3),
                ata_attr(198, "offline-uncorrectable", 100, 0, 0, 3),
                ata_attr(199, "udma-crc-error-count", 100, 0, 0, 1),
            ],
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };

    let eval1 = evaluate_disk_health(&input, None, &[], day1);
    assert_eq!(eval1.record.state, DiskHealthState::Watch);
    assert_eq!(eval1.alert_severity, Some(AlertIncidentSeverity::Warning));

    // Next check: static at 1 bad sector -> remains Watch (never Critical).
    let day2 = day1 + Duration::days(1);
    let eval2 = evaluate_disk_health(
        &input,
        Some(&eval1.record),
        std::slice::from_ref(&eval1.updated_today),
        day2,
    );
    assert_eq!(eval2.record.state, DiskHealthState::Watch);
    assert_eq!(eval2.alert_fingerprint, eval1.alert_fingerprint);

    // Day 3: bad sectors grow 1 -> 2 -> immediately Critical and stays Critical on subsequent flat check!
    if let DiskSmartProbe::Ata(ref mut ata) = input.smart {
        ata.num_bad_sectors = 2;
        ata.attributes[0].pretty = 2;
    }
    let day3 = day1 + Duration::days(2);
    let hist = vec![eval1.updated_today.clone(), eval2.updated_today.clone()];
    let eval3 = evaluate_disk_health(&input, Some(&eval2.record), &hist, day3);
    assert_eq!(eval3.record.state, DiskHealthState::Failing);
    assert_eq!(eval3.alert_severity, Some(AlertIncidentSeverity::Critical));
    assert_ne!(
        eval3.alert_fingerprint, eval2.alert_fingerprint,
        "growth from Watch to Failing must change fingerprint to wake Acknowledge"
    );

    // 15 minutes later (flat at 2): must NOT flap back down to Watch!
    let eval4 = evaluate_disk_health(
        &input,
        Some(&eval3.record),
        &[
            eval1.updated_today,
            eval2.updated_today,
            eval3.updated_today.clone(),
        ],
        day3 + Duration::minutes(15),
    );
    assert_eq!(eval4.record.state, DiskHealthState::Failing);
    assert_eq!(eval4.alert_fingerprint, eval3.alert_fingerprint);
}

#[test]
fn test_replay_crucial_mx500_rated_wear_is_watch_not_failing_and_static_crc_hdd_is_healthy() {
    let now = Utc.with_ymd_and_hms(2026, 12, 26, 6, 0, 0).unwrap();

    // Real Crucial MX500 reading: ID 202 raw=100 (100% rated TBW used), unused reserved blocks=36.
    let mx500 = DiskProbeInput {
        disk_id: hash_disk_id("synthetic-mx500-wear"),
        display_name: "CT500MX500SSD4".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(true),
        roles: vec!["Records".to_string()],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_265_350),
            smart_failing: false,
            num_attributes_failing: 0,
            num_attributes_failed_in_past: 0,
            num_bad_sectors: 0,
            power_on_seconds: Some(141_624_000),
            temperature_kelvin: Some(311.0),
            selftest_status: Some("success".to_string()),
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 100, 10, 0, 3),
                ata_attr(180, "unused-reserved-blocks", -1, 0, 36, 1),
                ata_attr(197, "current-pending-sector", 100, 0, 0, 3),
                ata_attr(198, "offline-uncorrectable", 100, 0, 0, 3),
                ata_attr(202, "ta-increase-count", -1, 1, 100, 1),
            ],
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let eval_ssd = evaluate_disk_health(&mx500, None, &[], now);
    assert_eq!(eval_ssd.record.state, DiskHealthState::Watch);
    assert_eq!(eval_ssd.record.wear_used_pct, Some(100));
    assert!(eval_ssd
        .record
        .reasons
        .iter()
        .any(|r| r.code == "ssd_wear_high"));

    // Real healthy HDD with historical static udma-crc-error-count = 2 and Seagate-packed attr 188.
    let mut hdd = DiskProbeInput {
        disk_id: hash_disk_id("synthetic-seagate-healthy"),
        display_name: "ST20000NM007D-3DJ103".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: data1".to_string()],
        mount_points: vec!["/mnt/data1".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_236_980),
            smart_failing: false,
            num_attributes_failing: 0,
            num_attributes_failed_in_past: 0,
            num_bad_sectors: 0,
            power_on_seconds: Some(56_120_400),
            temperature_kelvin: Some(318.0),
            selftest_status: Some("success".to_string()),
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 100, 10, 0, 3),
                ata_attr(188, "command-timeout", 100, 0, 12_885_098_499, 1),
                ata_attr(197, "current-pending-sector", 100, 0, 0, 3),
                ata_attr(198, "offline-uncorrectable", 100, 0, 0, 3),
                ata_attr(199, "udma-crc-error-count", 200, 0, 2, 1),
            ],
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let eval_hdd = evaluate_disk_health(&hdd, None, &[], now);
    assert_eq!(eval_hdd.record.state, DiskHealthState::Healthy);

    // Cable error count grows 2 -> 3 on next day -> Watch!
    if let DiskSmartProbe::Ata(ref mut ata) = hdd.smart {
        ata.attributes[4].pretty = 3;
    }
    let eval_crc = evaluate_disk_health(
        &hdd,
        Some(&eval_hdd.record),
        &[eval_hdd.updated_today],
        now + Duration::days(1),
    );
    assert_eq!(eval_crc.record.state, DiskHealthState::Watch);
    assert!(eval_crc
        .record
        .reasons
        .iter()
        .any(|r| r.code == "cable_errors_growing"));
}

#[test]
fn test_replay_healthy_nvme_with_high_err_log_and_aborted_selftest_plus_spare_exhaustion() {
    let now = Utc.with_ymd_and_hms(2026, 12, 26, 6, 0, 0).unwrap();
    let mut nvme = DiskProbeInput {
        disk_id: hash_disk_id("synthetic-nvme-samsung"),
        display_name: "SAMSUNG MZVPW256HEGL".to_string(),
        bus_kind: DiskBusKind::Nvme,
        is_ssd: Some(true),
        roles: vec!["Records".to_string(), "Cache".to_string()],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::Nvme(NvmeSmartSnapshot {
            smart_updated_unix: Some(1_798_265_780),
            critical_warnings: Vec::new(),
            avail_spare_pct: Some(100),
            spare_thresh_pct: Some(5),
            percent_used: Some(30),
            media_errors: Some(0),
            // Real healthy Samsung NVMe has 613 / 2168 non-media error log entries!
            num_err_log_entries: Some(2168),
            power_on_hours: Some(8_755),
            temperature_kelvin: Some(325),
            selftest_status: Some("aborted".to_string()),
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };

    let eval_ok = evaluate_disk_health(&nvme, None, &[], now);
    assert_eq!(eval_ok.record.state, DiskHealthState::Healthy);
    assert_eq!(eval_ok.record.temperature_c, Some(52));
    assert_eq!(eval_ok.record.power_on_hours, Some(8_755));

    // Spare drops to threshold -> Failing (Critical)!
    if let DiskSmartProbe::Nvme(ref mut n) = nvme.smart {
        n.avail_spare_pct = Some(5);
    }
    let eval_spare =
        evaluate_disk_health(&nvme, Some(&eval_ok.record), &[eval_ok.updated_today], now);
    assert_eq!(eval_spare.record.state, DiskHealthState::Failing);
    assert!(eval_spare
        .record
        .reasons
        .iter()
        .any(|r| r.code == "spare_exhausted"));
}

#[test]
fn test_slow_but_healthy_disk_never_warns_while_lasting_degradation_is_watch_only() {
    let base_day = chrono::NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();

    // 1. Slow but healthy disk (like the 20TB HDD averaging ~43.5 ms every day at Medium load).
    let healthy_slow: Vec<DiskDailyHistoryRow> = (0..14)
        .map(|d| DiskDailyHistoryRow {
            disk_id: "disk-healthy-slow".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            medium_reads: 2_000,
            medium_read_ms: 87_000 + (d as u64 % 3) * 1_500, // ~43.5 - 45.0 ms every day
            ..Default::default()
        })
        .collect();
    assert!(
        detect_lasting_slowness(&healthy_slow).is_none(),
        "consistently slow healthy disk must NOT trigger slowness warning"
    );

    // 2. Healthy disk with a single slow day spike (must NOT trigger; requires multiple days).
    let mut single_spike: Vec<DiskDailyHistoryRow> = (0..12)
        .map(|d| DiskDailyHistoryRow {
            disk_id: "disk-spike".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            medium_reads: 2_000,
            medium_read_ms: 20_000, // 10 ms normal
            ..Default::default()
        })
        .collect();
    single_spike.push(DiskDailyHistoryRow {
        disk_id: "disk-spike".to_string(),
        day_utc: (base_day + Duration::days(12))
            .format("%Y-%m-%d")
            .to_string(),
        medium_reads: 2_000,
        medium_read_ms: 140_000, // 70 ms for 1 day only
        ..Default::default()
    });
    assert!(
        detect_lasting_slowness(&single_spike).is_none(),
        "a single slow day must NOT trigger lasting slowness"
    );

    // 3. Disk degrading from 10 ms to ~45 ms across 3 recent active days at the same Medium load -> Watch ONLY!
    let mut degraded: Vec<DiskDailyHistoryRow> = (0..10)
        .map(|d| DiskDailyHistoryRow {
            disk_id: "disk-degraded".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            medium_reads: 2_000,
            medium_read_ms: 20_000, // 10 ms baseline
            ..Default::default()
        })
        .collect();
    for d in 10..13 {
        degraded.push(DiskDailyHistoryRow {
            disk_id: "disk-degraded".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            medium_reads: 2_000,
            medium_read_ms: 90_000, // 45 ms (>= 3x AND >= +25 ms)
            ..Default::default()
        });
    }
    assert!(detect_lasting_slowness(&degraded).is_some());

    // Confirm slowness alone only ever yields Watch, never Failing.
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 12, 0, 0).unwrap();
    let input = DiskProbeInput {
        disk_id: "disk-degraded".to_string(),
        display_name: "WDC WD8002FZWX".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: Data".to_string()],
        mount_points: vec!["/mnt/data".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_265_350),
            smart_failing: false,
            num_bad_sectors: 0,
            ..Default::default()
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let eval = evaluate_disk_health(&input, None, &degraded, now);
    assert_eq!(eval.record.state, DiskHealthState::Watch);
    assert!(eval.record.slowness_active);

    // 4. Fast NVMe moving from 0.1 ms to 0.5 ms stays Healthy (+25 ms floor).
    let mut fast_nvme: Vec<DiskDailyHistoryRow> = (0..10)
        .map(|d| DiskDailyHistoryRow {
            disk_id: "disk-nvme".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            light_reads: 5_000,
            light_read_ms: 500, // 0.1 ms
            ..Default::default()
        })
        .collect();
    for d in 10..13 {
        fast_nvme.push(DiskDailyHistoryRow {
            disk_id: "disk-nvme".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            light_reads: 5_000,
            light_read_ms: 2_500, // 0.5 ms
            ..Default::default()
        });
    }
    assert!(detect_lasting_slowness(&fast_nvme).is_none());
}

#[test]
fn test_read_faults_and_fs_errors_and_unavailable_never_healthy() {
    let now = Utc.with_ymd_and_hms(2026, 12, 26, 6, 0, 0).unwrap();

    // Unavailable SMART with zero errors -> Unavailable (never Healthy!).
    let mut input = DiskProbeInput {
        disk_id: hash_disk_id("synthetic-usb-no-smart"),
        display_name: "USB Enclosure".to_string(),
        bus_kind: DiskBusKind::Scsi,
        is_ssd: None,
        roles: vec!["Synced: Backup".to_string()],
        mount_points: vec!["/mnt/usb".to_string()],
        smart: DiskSmartProbe::Unavailable {
            reason: "UDisks2 not running".to_string(),
        },
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let eval_unavail = evaluate_disk_health(&input, None, &[], now);
    assert_eq!(eval_unavail.record.state, DiskHealthState::Unavailable);
    assert_eq!(
        eval_unavail.record.state.display_label(),
        "Cannot be checked"
    );

    // ext4 errors -> Watch even when SMART unavailable.
    input.fs_errors = 2;
    let eval_fs = evaluate_disk_health(&input, Some(&eval_unavail.record), &[], now);
    assert_eq!(eval_fs.record.state, DiskHealthState::Watch);

    // 3+ distinct local files hitting read faults -> Failing (Critical)!
    input.fs_errors = 0;
    input.read_fault_files = 3;
    let eval_faults = evaluate_disk_health(&input, Some(&eval_unavail.record), &[], now);
    assert_eq!(eval_faults.record.state, DiskHealthState::Failing);
    assert_eq!(
        eval_faults.alert_severity,
        Some(AlertIncidentSeverity::Critical)
    );
}

#[test]
fn test_linux_sysfs_raid_lvm_luks_whole_disk_and_network_exclusions() {
    let mut topo = MockSysfsTopology::default();
    // LUKS dm-0 -> nvme1n1p5 -> nvme1n1
    topo.slaves
        .insert("dm-0".to_string(), vec!["nvme1n1p5".to_string()]);
    topo.part_to_parent
        .insert("nvme1n1p5".to_string(), "nvme1n1".to_string());
    // LVM dm-2 -> MD RAID1 md0 -> sda1 + sdb1 -> sda, sdb
    topo.slaves
        .insert("dm-2".to_string(), vec!["md0".to_string()]);
    topo.slaves.insert(
        "md0".to_string(),
        vec!["sda1".to_string(), "sdb1".to_string()],
    );
    topo.part_to_parent
        .insert("sda1".to_string(), "sda".to_string());
    topo.part_to_parent
        .insert("sdb1".to_string(), "sdb".to_string());

    assert_eq!(
        resolve_physical_block_devices(&topo, "dm-0"),
        vec!["nvme1n1"]
    );
    assert_eq!(
        resolve_physical_block_devices(&topo, "dm-2"),
        vec!["sda", "sdb"]
    );
    // Whole-disk ext4 without partitions (e.g. /dev/sdc)
    assert_eq!(resolve_physical_block_devices(&topo, "sdc"), vec!["sdc"]);
    // Virtual devices ignored
    assert!(resolve_physical_block_devices(&topo, "loop14").is_empty());
    assert!(resolve_physical_block_devices(&topo, "zram0").is_empty());

    // Network vs local fstypes
    assert!(is_non_local_disk_fstype("nfs4"));
    assert!(is_non_local_disk_fstype("cifs"));
    assert!(is_non_local_disk_fstype("smb3"));
    assert!(is_non_local_disk_fstype("fuse.sshfs"));
    assert!(is_non_local_disk_fstype("fuse.openboxsync"));
    assert!(is_non_local_disk_fstype("tmpfs"));
    assert!(!is_non_local_disk_fstype("ext4"));
    assert!(!is_non_local_disk_fstype("btrfs"));
    assert!(!is_non_local_disk_fstype("xfs"));
    assert!(!is_non_local_disk_fstype("ntfs3"));
    assert!(!is_non_local_disk_fstype("fuseblk"));

    // Parse real mountinfo + /sys/block/stat + ext4 errors
    let mi = "\
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
90 28 8:16 / /mnt/whole rw,relatime - ext4 /dev/sdb rw
91 28 0:55 / /mnt/nas rw,relatime - nfs4 nas.local:/export rw
92 28 0:56 / /home/u/Box/Online rw,nosuid - fuse.openboxsync openboxsync rw
";
    let entries = parse_detailed_mountinfo(mi);
    let m_root =
        find_mount_for_path(&entries, Path::new("/home/u/Box/Online/a.pdf"), true).unwrap();
    assert_eq!(m_root.fstype, "ext4");
    assert_eq!((m_root.major, m_root.minor), (259, 2));
    let m_nas = find_mount_for_path(&entries, Path::new("/mnt/nas/file"), true).unwrap();
    assert!(is_non_local_disk_fstype(&m_nas.fstype));

    let stat = parse_sys_block_stat(
        " 1105343 247110 128840034 828011 3485390 2508331 611182082 110042057 0 2464020 111523072 0 0 0 0 147291 653003",
    )
    .unwrap();
    assert_eq!(stat.reads_completed, 1_105_343);
    assert_eq!(stat.read_time_ms, 828_011);
    assert_eq!(stat.io_time_ms, 2_464_020);
    assert_eq!(parse_ext4_errors_count("3\n"), Some(3));

    // Interval latency delta bucketing
    let next = DiskIoStatCounter {
        reads_completed: stat.reads_completed + 1_000,
        read_time_ms: stat.read_time_ms + 12_000,
        writes_completed: stat.writes_completed + 200,
        write_time_ms: stat.write_time_ms + 4_000,
        io_time_ms: stat.io_time_ms + 200_000, // 200s busy over 900s = 22.2% -> Medium
    };
    let delta = compute_io_interval_delta(stat, next, 900.0).unwrap();
    assert_eq!(delta.bucket, DiskLoadBucket::Medium);
    assert_eq!(delta.reads, 1_000);
    assert_eq!(delta.read_time_ms, 12_000);
}

#[test]
fn test_windows_ioctl_binary_parsers_and_privacy_hashing() {
    // 1. NVMe 512-byte health log page
    let mut nvme_buf = vec![0u8; 512];
    nvme_buf[0] = 0x01; // spare critical warning bit
    nvme_buf[1..3].copy_from_slice(&315u16.to_le_bytes()); // 42 C
    nvme_buf[3] = 4; // avail_spare = 4%
    nvme_buf[4] = 10; // spare_thresh = 10%
    nvme_buf[5] = 92; // percent_used = 92%
    nvme_buf[128..136].copy_from_slice(&12_345u64.to_le_bytes());
    nvme_buf[160..168].copy_from_slice(&7u64.to_le_bytes());
    let parsed_nvme = parse_nvme_health_log_page(&nvme_buf).unwrap();
    assert_eq!(parsed_nvme.critical_warnings, vec!["spare"]);
    assert_eq!(parsed_nvme.temperature_kelvin, Some(315));
    assert_eq!(parsed_nvme.avail_spare_pct, Some(4));
    assert_eq!(parsed_nvme.spare_thresh_pct, Some(10));
    assert_eq!(parsed_nvme.percent_used, Some(92));
    assert_eq!(parsed_nvme.power_on_hours, Some(12_345));
    assert_eq!(parsed_nvme.media_errors, Some(7));

    // 2. DISK_PERFORMANCE
    let mut perf_buf = vec![0u8; 64];
    perf_buf[16..24].copy_from_slice(&500_000_000i64.to_le_bytes()); // 50,000 ms
    perf_buf[24..32].copy_from_slice(&200_000_000i64.to_le_bytes()); // 20,000 ms
    perf_buf[40..44].copy_from_slice(&1_000u32.to_le_bytes());
    perf_buf[44..48].copy_from_slice(&500u32.to_le_bytes());
    let io = parse_windows_disk_performance(&perf_buf).unwrap();
    assert_eq!(io.reads_completed, 1_000);
    assert_eq!(io.read_time_ms, 50_000);
    assert_eq!(io.writes_completed, 500);
    assert_eq!(io.write_time_ms, 20_000);

    // 3. STORAGE_TEMPERATURE_DATA_DESCRIPTOR & STORAGE_PREDICT_FAILURE
    let mut temp_buf = vec![0u8; 48];
    temp_buf[12..14].copy_from_slice(&1u16.to_le_bytes());
    temp_buf[26..28].copy_from_slice(&39i16.to_le_bytes());
    assert_eq!(parse_windows_temperature_descriptor(&temp_buf), Some(39));
    let pred_buf = 1u32.to_le_bytes();
    assert_eq!(
        parse_windows_predict_failure(&pred_buf, Some(39)),
        Some(DiskSmartProbe::GenericPredict {
            predict_failure: true,
            temperature_c: Some(39),
        })
    );

    // 4. Privacy: raw serial never appears in disk_id
    let raw_serial = "SECRET-SERIAL-99887766";
    let hashed = hash_disk_id(raw_serial);
    assert!(hashed.starts_with("disk-"));
    assert_eq!(hashed.len(), 21);
    assert!(!hashed.contains("SECRET"));
    assert!(!hashed.contains("99887766"));
}

#[test]
fn test_detect_replaced_vs_unplugged_disk() {
    let now = Utc.with_ymd_and_hms(2026, 12, 26, 6, 0, 0).unwrap();
    let old_input = sample_toshiba_failing_input(450, 240, 316.0, 55_804);
    let old_eval = evaluate_disk_health(&old_input, None, &[], now);

    // Case A: temporarily unplugged (/mnt/data0 absent, no replacement disk present) -> NOT retired!
    let present_none = HashSet::new();
    let configured_roles: HashSet<String> = ["Synced: data0".to_string()].into_iter().collect();
    let retired_unplugged = detect_replaced_or_retired_disks(
        std::slice::from_ref(&old_eval.record),
        &[],
        &present_none,
        &configured_roles,
    );
    assert!(
        retired_unplugged.is_empty(),
        "temporarily unplugged failing disk must NOT be retired"
    );

    // Case B: physically replaced at /mnt/data0 by a brand-new disk -> retired!
    let new_input = DiskProbeInput {
        disk_id: hash_disk_id("brand-new-replacement-disk"),
        display_name: "WDC WD4003FFBX".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: data0".to_string()],
        mount_points: vec!["/mnt/data0".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_300_000),
            smart_failing: false,
            num_bad_sectors: 0,
            power_on_seconds: Some(3600),
            temperature_kelvin: Some(306.0),
            ..Default::default()
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let new_eval = evaluate_disk_health(&new_input, None, &[], now + Duration::days(1));
    let present_replaced: HashSet<String> = ["/mnt/data0".to_string()].into_iter().collect();
    let retired_replaced = detect_replaced_or_retired_disks(
        std::slice::from_ref(&old_eval.record),
        &[new_eval.record],
        &present_replaced,
        &configured_roles,
    );
    assert_eq!(retired_replaced, vec![old_eval.record.disk_id]);
}

#[test]
fn test_btrfs_single_and_multidevice_raid_resolve_despite_zero_major() {
    let mi = "\
29 1 0:25 /@ / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,compress=zstd:1
30 29 0:40 / /mnt/pool rw,relatime - btrfs /dev/mapper/crypt_a rw
";
    let entries = parse_detailed_mountinfo(mi);
    let mut topo = MockSysfsTopology::default();
    topo.mount_source_to_name
        .insert("/dev/nvme0n1p2".to_string(), "nvme0n1p2".to_string());
    topo.mount_source_to_name
        .insert("/dev/mapper/crypt_a".to_string(), "dm-1".to_string());
    topo.btrfs_pools
        .push(vec!["dm-1".to_string(), "sdb1".to_string()]);
    topo.slaves
        .insert("dm-1".to_string(), vec!["sda1".to_string()]);
    topo.part_to_parent
        .insert("nvme0n1p2".to_string(), "nvme0n1".to_string());
    topo.part_to_parent
        .insert("sda1".to_string(), "sda".to_string());
    topo.part_to_parent
        .insert("sdb1".to_string(), "sdb".to_string());

    let (m_single, p_single) = resolve_mount_physical_block_devices(&topo, &entries[0]);
    assert_eq!(m_single, vec!["nvme0n1p2"]);
    assert_eq!(p_single, vec!["nvme0n1"]);

    let (m_raid, p_raid) = resolve_mount_physical_block_devices(&topo, &entries[1]);
    assert_eq!(m_raid, vec!["dm-1", "sdb1"]);
    assert_eq!(p_raid, vec!["sda", "sdb"]);
}

#[test]
fn test_stale_and_scattered_slowness_never_false_alarm() {
    let base_day = chrono::NaiveDate::from_ymd_opt(2026, 10, 1).unwrap();
    let mut old_slow: Vec<DiskDailyHistoryRow> = (0..10)
        .map(|d| DiskDailyHistoryRow {
            disk_id: "disk-old-slow".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            heavy_reads: 2_000,
            heavy_read_ms: 20_000, // 10 ms baseline
            ..Default::default()
        })
        .collect();
    for d in 10..13 {
        old_slow.push(DiskDailyHistoryRow {
            disk_id: "disk-old-slow".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            heavy_reads: 2_000,
            heavy_read_ms: 100_000, // 50 ms slow for 3 days in October
            ..Default::default()
        });
    }
    // On Oct 13 (right when the slowness occurred), it IS active.
    assert!(detect_lasting_slowness_at(&old_slow, base_day + Duration::days(12)).is_some());
    // 30 days later (heavy bucket idle since, disk normal in light load), stale slowness MUST clear!
    assert!(
        detect_lasting_slowness_at(&old_slow, base_day + Duration::days(42)).is_none(),
        "stale slowness from 30 days ago must not keep warning"
    );

    // 3 isolated slow days spaced 20 days apart (outside 14-day recent span) must NOT warn.
    let mut scattered: Vec<DiskDailyHistoryRow> = (0..10)
        .map(|d| DiskDailyHistoryRow {
            disk_id: "disk-scattered".to_string(),
            day_utc: (base_day + Duration::days(d))
                .format("%Y-%m-%d")
                .to_string(),
            medium_reads: 2_000,
            medium_read_ms: 20_000,
            ..Default::default()
        })
        .collect();
    for offset in [15, 35, 55] {
        scattered.push(DiskDailyHistoryRow {
            disk_id: "disk-scattered".to_string(),
            day_utc: (base_day + Duration::days(offset))
                .format("%Y-%m-%d")
                .to_string(),
            medium_reads: 2_000,
            medium_read_ms: 100_000,
            ..Default::default()
        });
    }
    assert!(
        detect_lasting_slowness_at(&scattered, base_day + Duration::days(55)).is_none(),
        "3 isolated slow days spread 20 days apart must not trigger lasting slowness"
    );
}

#[test]
fn test_ata_uncollected_smart_id180_id231_guards_and_watermark_wakes() {
    let now = Utc.with_ymd_and_hms(2026, 12, 26, 6, 0, 0).unwrap();

    // 1. Uncollected ATA SMART (smart_updated_unix=None, attrs empty) with default num_bad_sectors=0
    //    must report Unavailable ("Cannot be checked"), NEVER Healthy.
    let uncollected = DiskProbeInput {
        disk_id: hash_disk_id("uncollected-ata"),
        display_name: "WDC WD20EZBX".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Records".to_string()],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: None,
            num_bad_sectors: 0,
            ..Default::default()
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let eval_uncol = evaluate_disk_health(&uncollected, None, &[], now);
    assert_eq!(eval_uncol.record.state, DiskHealthState::Unavailable);

    // 2. Healthy SSD with vendor ID 180 (non-unused name or healthy value=100, raw=0) and ID 231
    //    repurposed as Temperature_Celsius (value=10, unit=4 mK) must stay Healthy!
    let vendor_quirk_ssd = DiskProbeInput {
        disk_id: hash_disk_id("vendor-quirk-ssd"),
        display_name: "Kingston SA400S37".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(true),
        roles: vec!["Records".to_string()],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_265_350),
            num_bad_sectors: 0,
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 100, 10, 0, 3),
                ata_attr(180, "unused-reserved-blocks", 100, 10, 0, 1),
                ata_attr(231, "temperature-celsius", 10, 0, 283_150, 4),
            ],
            ..Default::default()
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let eval_quirk = evaluate_disk_health(&vendor_quirk_ssd, None, &[], now);
    assert_eq!(
        eval_quirk.record.state,
        DiskHealthState::Healthy,
        "healthy SSD with ID 180 value=100 and ID 231 temperature must stay Healthy, got {:?}",
        eval_quirk.record.reasons
    );
    assert_eq!(eval_quirk.record.wear_used_pct, None);

    // 3. Reported uncorrectable (ID 187) growth from 2 -> 6 must change watermark fingerprint!
    let mut rep_unc_disk = DiskProbeInput {
        disk_id: hash_disk_id("id187-disk"),
        display_name: "ST4000VN008".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: Data".to_string()],
        mount_points: vec!["/mnt/data".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_265_350),
            num_bad_sectors: 0,
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 100, 10, 0, 3),
                ata_attr(187, "reported-uncorrect", 98, 0, 2, 1),
            ],
            ..Default::default()
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let e1 = evaluate_disk_health(&rep_unc_disk, None, &[], now);
    assert_eq!(e1.record.state, DiskHealthState::Watch);
    if let DiskSmartProbe::Ata(ref mut a) = rep_unc_disk.smart {
        a.attributes[1].pretty = 6;
    }
    let e2 = evaluate_disk_health(
        &rep_unc_disk,
        Some(&e1.record),
        &[e1.updated_today],
        now + Duration::hours(1),
    );
    assert_ne!(
        e1.alert_fingerprint, e2.alert_fingerprint,
        "ID 187 reported-uncorrectable growth must change watermark fingerprint"
    );

    // 4. NVMe critical warning escalation (`reliability` -> `reliability` + `read_only`) must wake Acknowledge!
    let mut nvme = DiskProbeInput {
        disk_id: hash_disk_id("nvme-cw-escalate"),
        display_name: "Samsung 980 PRO".to_string(),
        bus_kind: DiskBusKind::Nvme,
        is_ssd: Some(true),
        roles: vec!["Records".to_string()],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::Nvme(NvmeSmartSnapshot {
            smart_updated_unix: Some(1_798_265_350),
            critical_warnings: vec!["reliability".to_string()],
            avail_spare_pct: Some(100),
            spare_thresh_pct: Some(10),
            percent_used: Some(10),
            media_errors: Some(0),
            ..Default::default()
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let n1 = evaluate_disk_health(&nvme, None, &[], now);
    assert_eq!(n1.record.state, DiskHealthState::Failing);
    if let DiskSmartProbe::Nvme(ref mut s) = nvme.smart {
        s.critical_warnings.push("read_only".to_string());
    }
    let n2 = evaluate_disk_health(
        &nvme,
        Some(&n1.record),
        &[n1.updated_today],
        now + Duration::hours(1),
    );
    assert_ne!(
        n1.alert_fingerprint, n2.alert_fingerprint,
        "new NVMe critical warning flag (read_only) must wake Acknowledge"
    );
}

#[test]
fn test_unavailable_fallback_never_retires_failing_disk_and_removed_root_does_retire() {
    let now = Utc.with_ymd_and_hms(2026, 12, 26, 6, 0, 0).unwrap();
    let old_input = sample_toshiba_failing_input(450, 240, 316.0, 55_804);
    let old_eval = evaluate_disk_health(&old_input, None, &[], now);

    // Case 1: UDisks2 outage produces a DIFFERENT fallback `disk_id` with `smart_available = false`
    //         on the same mount `/mnt/data0`. Must NOT retire the failing disk!
    let fallback_unavail = DiskProbeInput {
        disk_id: hash_disk_id("sysfs:/sys/devices/pci/sdb:TOSHIBA HDWD130"),
        display_name: "TOSHIBA HDWD130".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: data0".to_string()],
        mount_points: vec!["/mnt/data0".to_string()],
        smart: DiskSmartProbe::Unavailable {
            reason: "UDisks2 query timed out".to_string(),
        },
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let unavail_eval =
        evaluate_disk_health(&fallback_unavail, None, &[], now + Duration::minutes(15));
    let present: HashSet<String> = ["/mnt/data0".to_string()].into_iter().collect();
    let roles: HashSet<String> = ["Synced: data0".to_string()].into_iter().collect();
    let retired_on_outage = detect_replaced_or_retired_disks(
        std::slice::from_ref(&old_eval.record),
        &[unavail_eval.record],
        &present,
        &roles,
    );
    assert!(
        retired_on_outage.is_empty(),
        "Unavailable fallback probe must NEVER retire an existing failing disk"
    );

    // Case 2: User permanently removes sync root `data0` (its role leaves `configured_roles`,
    //         and its mount is no longer probed so `present` is empty) -> MUST retire cleanly!
    let empty_present: HashSet<String> = HashSet::new();
    let other_roles: HashSet<String> = ["Records".to_string(), "Cache".to_string()]
        .into_iter()
        .collect();
    let retired_removed = detect_replaced_or_retired_disks(
        std::slice::from_ref(&old_eval.record),
        &[],
        &empty_present,
        &other_roles,
    );
    assert_eq!(
        retired_removed,
        vec![old_eval.record.disk_id],
        "permanently removed sync root must retire its old disk record"
    );
}

#[test]
fn test_windows_multi_sensor_temp_seek_penalty_and_public_role_sanitization() {
    // Sensor 0 = 0x8000 (-32768 not reported), sensor 1 = 44 C.
    let mut temp_buf = vec![0u8; 24 + 32];
    temp_buf[12..14].copy_from_slice(&2u16.to_le_bytes());
    temp_buf[26..28].copy_from_slice(&i16::MIN.to_le_bytes());
    temp_buf[24 + 16 + 2..24 + 16 + 4].copy_from_slice(&44i16.to_le_bytes());
    assert_eq!(parse_windows_temperature_descriptor(&temp_buf), Some(44));

    // DEVICE_SEEK_PENALTY_DESCRIPTOR: byte 8 == 0 -> SSD, byte 8 == 1 -> HDD.
    let mut ssd_buf = [0u8; 12];
    ssd_buf[8] = 0;
    assert_eq!(parse_windows_seek_penalty_is_ssd(&ssd_buf), Some(true));
    ssd_buf[8] = 1;
    assert_eq!(parse_windows_seek_penalty_is_ssd(&ssd_buf), Some(false));

    // Public status role sanitization strips submount relative directory paths.
    assert_eq!(
        sanitize_role_for_public_status("Synced: HomeBackups (alice/private/subdisk)"),
        "Synced: HomeBackups (submount)"
    );
    assert_eq!(
        sanitize_role_for_public_status("Synced: HomeBackups"),
        "Synced: HomeBackups"
    );
    assert_eq!(sanitize_role_for_public_status("Cache"), "Cache");
}

#[test]
fn test_parse_detailed_mountinfo_uses_byte_exact_octal_unescaper() {
    let mi = "\
90 28 8:16 / /mnt/My\\040Caf\\303\\251 rw,relatime - ext4 /dev/disk/by-label/My\\040Disk rw
91 28 8:32 / /mnt/octal\\400literal rw,relatime - ext4 /dev/sdd\\777 rw
";
    let entries = parse_detailed_mountinfo(mi);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].mount_point, Path::new("/mnt/My Café"));
    assert_eq!(entries[0].mount_source, "/dev/disk/by-label/My Disk");
    // Out-of-range octal sequences (`\400`, `\777`) must remain literal rather than overflowing u8.
    assert_eq!(entries[1].mount_point, Path::new("/mnt/octal\\400literal"));
    assert_eq!(entries[1].mount_source, "/dev/sdd\\777");
}

#[test]
fn test_crucial_mx500_transient_pending_flicker_ignored_while_persistent_pending_confirms() {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 28, 2, 28, 0).unwrap();
    let make_mx500 = |pending: i64, smart_unix: u64| DiskProbeInput {
        disk_id: hash_disk_id("mx500-flicker-test"),
        display_name: "CT500MX500SSD4".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(true),
        roles: vec![
            "Cache".to_string(),
            "Records".to_string(),
            "Synced: etc".to_string(),
            "Synced: home".to_string(),
        ],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(smart_unix),
            smart_failing: false,
            num_attributes_failing: 0,
            num_attributes_failed_in_past: 0,
            num_bad_sectors: pending,
            power_on_seconds: Some(39_357 * 3600),
            temperature_kelvin: Some(306.0),
            selftest_status: Some("success".to_string()),
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 100, 10, 0, 3),
                ata_attr(180, "unused-reserved-blocks", -1, 0, 36, 1),
                ata_attr(197, "current-pending-sector", 100, 0, pending, 3),
                ata_attr(198, "offline-uncorrectable", 100, 0, 0, 3),
                ata_attr(202, "ta-increase-count", -1, 1, 100, 1),
            ],
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };

    // Poll 1: normal worn MX500 (pending=0, wear=100%) -> Watch.
    let e1 = evaluate_disk_health(&make_mx500(0, 1_798_424_880), None, &[], t0);
    assert_eq!(e1.record.state, DiskHealthState::Watch);
    assert_eq!(e1.alert_severity, Some(AlertIncidentSeverity::Warning));

    // Poll 2: firmware flickers pending 0 -> 1 on a first SMART reading -> stays Watch
    // (unconfirmed), does NOT poison bad_sectors_max or change the alert fingerprint!
    let t1 = t0 + Duration::minutes(15);
    let e2 = evaluate_disk_health(
        &make_mx500(1, 1_798_425_780),
        Some(&e1.record),
        std::slice::from_ref(&e1.updated_today),
        t1,
    );
    assert_eq!(e2.record.state, DiskHealthState::Watch);
    assert_eq!(e2.record.bad_sectors_total, Some(0));
    assert_eq!(e2.updated_today.bad_sectors_max, Some(0));
    assert_eq!(e2.alert_fingerprint, e1.alert_fingerprint);
    assert_eq!(e2.record.watermark.unconfirmed_pending_sectors, Some(1));
    assert!(e2
        .record
        .watermark
        .unconfirmed_pending_first_seen_at
        .is_some());

    // Poll 2b: manual "Re-check Disks" 30s later with the SAME cached SMART timestamp -> still unconfirmed!
    let e2b = evaluate_disk_health(
        &make_mx500(1, 1_798_425_780),
        Some(&e2.record),
        std::slice::from_ref(&e2.updated_today),
        t1 + Duration::seconds(30),
    );
    assert_eq!(e2b.record.state, DiskHealthState::Watch);
    assert_eq!(e2b.alert_fingerprint, e1.alert_fingerprint);

    // Poll 2c: multi-poll 45-minute firmware blink across fresh SMART snapshots still stays Watch
    // and preserves the original first_seen_at timestamp!
    let t_45m = t1 + Duration::minutes(45);
    let e2c = evaluate_disk_health(
        &make_mx500(1, 1_798_428_480),
        Some(&e2b.record),
        std::slice::from_ref(&e2b.updated_today),
        t_45m,
    );
    assert_eq!(e2c.record.state, DiskHealthState::Watch);
    assert_eq!(e2c.record.bad_sectors_total, Some(0));
    assert_eq!(e2c.alert_fingerprint, e1.alert_fingerprint);
    assert_eq!(
        e2c.record.watermark.unconfirmed_pending_first_seen_at,
        e2.record.watermark.unconfirmed_pending_first_seen_at
    );

    // Poll 2d: active growth (pending 1 -> 2 on a fresh SMART reading at +15m) escalates
    // immediately without waiting 2 hours because climbing pending sectors indicate real trouble!
    let e2_growing = evaluate_disk_health(
        &make_mx500(2, 1_798_426_680),
        Some(&e2b.record),
        std::slice::from_ref(&e2b.updated_today),
        t1 + Duration::minutes(15),
    );
    assert_eq!(e2_growing.record.state, DiskHealthState::Failing);
    assert_eq!(e2_growing.record.bad_sectors_total, Some(2));
    assert_ne!(e2_growing.alert_fingerprint, e1.alert_fingerprint);

    // Poll 3a: blink clears back to 0 at +60m -> stays calm Watch, tracker clears!
    let t_60m = t1 + Duration::minutes(60);
    let e3_cleared = evaluate_disk_health(
        &make_mx500(0, 1_798_429_380),
        Some(&e2c.record),
        std::slice::from_ref(&e2c.updated_today),
        t_60m,
    );
    assert_eq!(e3_cleared.record.state, DiskHealthState::Watch);
    assert_eq!(e3_cleared.alert_fingerprint, e1.alert_fingerprint);
    assert_eq!(
        e3_cleared.record.watermark.unconfirmed_pending_sectors,
        None
    );
    assert_eq!(
        e3_cleared
            .record
            .watermark
            .unconfirmed_pending_first_seen_at,
        None
    );

    // Poll 3b-stale: +2h later with the SAME stale cached SMART timestamp -> still unconfirmed!
    let t_2h = t1 + Duration::hours(2);
    let e3_stale = evaluate_disk_health(
        &make_mx500(1, 1_798_425_780),
        Some(&e2c.record),
        std::slice::from_ref(&e2c.updated_today),
        t_2h,
    );
    assert_eq!(e3_stale.record.state, DiskHealthState::Watch);
    assert_eq!(e3_stale.alert_fingerprint, e1.alert_fingerprint);

    // Poll 3b: if pending=1 PERSISTS continuously for >= 2h onto a NEW distinct SMART snapshot ->
    // confirmed Failing (Critical)!
    let e3_confirmed = evaluate_disk_health(
        &make_mx500(1, 1_798_432_980),
        Some(&e2c.record),
        std::slice::from_ref(&e2c.updated_today),
        t_2h,
    );
    assert_eq!(e3_confirmed.record.state, DiskHealthState::Failing);
    assert_eq!(
        e3_confirmed.alert_severity,
        Some(AlertIncidentSeverity::Critical)
    );
    assert_eq!(e3_confirmed.record.bad_sectors_total, Some(1));
    assert_ne!(e3_confirmed.alert_fingerprint, e1.alert_fingerprint);

    // Poll 4: when pending clears back to 0 on a worn SSD, live display state & severity heal
    // cleanly back to Watch/Warning while the monotonic watermark keeps bad_sectors_max=1 and the
    // same alert_fingerprint so repeated 0 -> 1 -> 0 flickers never trigger duplicate alerts!
    let t_healed = t_2h + Duration::minutes(15);
    let e4_healed = evaluate_disk_health(
        &make_mx500(0, 1_798_433_880),
        Some(&e3_confirmed.record),
        std::slice::from_ref(&e3_confirmed.updated_today),
        t_healed,
    );
    assert_eq!(e4_healed.record.state, DiskHealthState::Watch);
    assert_eq!(
        e4_healed.alert_severity,
        Some(AlertIncidentSeverity::Warning)
    );
    assert_eq!(
        e4_healed.record.watermark.severity,
        Some(DiskHealthState::Failing)
    );
    assert_eq!(e4_healed.record.watermark.bad_sectors_max, 1);
    assert_eq!(e4_healed.alert_fingerprint, e3_confirmed.alert_fingerprint);

    // Poll 5: if pending=1 returns later (even past 2h), live state shows Failing again, but
    // alert_fingerprint stays identical to e3_confirmed (zero duplicate alert storm)!
    let t_rebounce_start = t_healed + Duration::minutes(15);
    let e5_unconfirmed = evaluate_disk_health(
        &make_mx500(1, 1_798_434_780),
        Some(&e4_healed.record),
        std::slice::from_ref(&e4_healed.updated_today),
        t_rebounce_start,
    );
    assert_eq!(e5_unconfirmed.record.state, DiskHealthState::Watch);
    assert_eq!(
        e5_unconfirmed.alert_fingerprint,
        e3_confirmed.alert_fingerprint
    );
    let e5_confirmed = evaluate_disk_health(
        &make_mx500(1, 1_798_441_980),
        Some(&e5_unconfirmed.record),
        std::slice::from_ref(&e5_unconfirmed.updated_today),
        t_rebounce_start + Duration::hours(2),
    );
    assert_eq!(e5_confirmed.record.state, DiskHealthState::Failing);
    assert_eq!(
        e5_confirmed.alert_fingerprint,
        e3_confirmed.alert_fingerprint
    );

    // Poll 6: genuine worsening (pending=2) DOES change the watermark and wakes alerts immediately!
    let e6_worse = evaluate_disk_health(
        &make_mx500(2, 1_798_442_880),
        Some(&e5_confirmed.record),
        std::slice::from_ref(&e5_confirmed.updated_today),
        t_rebounce_start + Duration::hours(2) + Duration::minutes(15),
    );
    assert_eq!(e6_worse.record.state, DiskHealthState::Failing);
    assert_eq!(e6_worse.record.watermark.bad_sectors_max, 2);
    assert_ne!(e6_worse.alert_fingerprint, e3_confirmed.alert_fingerprint);
}

#[test]
fn test_plain_english_disk_guidance_explains_what_why_and_next_steps() {
    let reasons = vec![DiskHealthReason {
        code: "ssd_wear_high".to_string(),
        severity: DiskHealthState::Watch,
        message: "SSD has used 100% of its rated write life".to_string(),
    }];
    let g = explain_disk_health(
        "CT500MX500SSD4",
        &["Cache".to_string(), "Synced: home".to_string()],
        DiskHealthState::Watch,
        &reasons,
        Some(true),
    );
    assert!(g.what_is_happening.contains("CT500MX500SSD4"));
    assert!(g.what_is_happening.contains("home"));
    assert!(g.why_you_see_this.contains("manufacturer-rated write life"));
    assert!(!g.next_steps.is_empty());
}
