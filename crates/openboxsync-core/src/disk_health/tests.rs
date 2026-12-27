use super::evaluate::{
    compute_io_interval_delta, detect_lasting_slowness, detect_replaced_or_retired_disks,
    evaluate_disk_health,
};
use super::linux_sysfs::{
    find_mount_for_path, is_non_local_disk_fstype, parse_detailed_mountinfo,
    parse_ext4_errors_count, parse_sys_block_stat, resolve_physical_block_devices,
    MockSysfsTopology,
};
use super::windows_probe::{
    parse_nvme_health_log_page, parse_windows_disk_performance, parse_windows_predict_failure,
    parse_windows_temperature_descriptor,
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
