//! Linux mountinfo, `/sys/block/*/stat`, `/sys/fs/ext4/*/errors_count`, and stacked block-device
//! (`dm-*` LUKS/LVM, `md*` RAID, partitions, whole-disk) graph resolution.
//!
//! Pure parsing and graph-walking functions compile on all platforms so RAID/LVM/LUKS/network
//! topologies are unit-tested everywhere; live filesystem readers are gated `#[cfg(target_os = "linux")]`.

use super::{DiskBusKind, DiskIoStatCounter};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

/// Parsed `/proc/self/mountinfo` record carrying device numbers, fstype, and mount source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedMountEntry {
    pub major: u32,
    pub minor: u32,
    pub mount_point: PathBuf,
    pub fstype: String,
    pub mount_source: String,
}

/// Returns `true` when `fstype` is a network, FUSE, or virtual/pseudo filesystem that does NOT
/// represent a local physical disk.
///
/// Local block-backed `fuseblk` (such as `ntfs-3g` or `exfat-fuse`) IS treated as local.
pub fn is_non_local_disk_fstype(fstype: &str) -> bool {
    let lc = fstype.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return true;
    }
    if lc == "fuseblk" {
        return false;
    }
    if lc == "fuse" || lc == "fusectl" || lc.starts_with("fuse.") {
        return true;
    }
    matches!(
        lc.as_str(),
        "nfs"
            | "nfs4"
            | "cifs"
            | "smb"
            | "smb2"
            | "smb3"
            | "smbfs"
            | "davfs"
            | "sshfs"
            | "glusterfs"
            | "ceph"
            | "lustre"
            | "9p"
            | "vboxsf"
            | "vmhgfs"
            | "prl_fs"
            | "tmpfs"
            | "ramfs"
            | "devtmpfs"
            | "overlay"
            | "squashfs"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "debugfs"
            | "tracefs"
            | "securityfs"
            | "pstore"
            | "efivarfs"
            | "autofs"
            | "mqueue"
            | "hugetlbfs"
            | "configfs"
            | "bpf"
            | "rpc_pipefs"
            | "nsfs"
            | "iso9660"
            | "udf"
    )
}

/// Returns `true` for virtual/non-physical kernel block devices (`loop*`, `ram*`, `zram*`, `sr*`).
pub fn is_virtual_block_device(dev_name: &str) -> bool {
    let d = dev_name.trim();
    d.starts_with("loop")
        || d.starts_with("ram")
        || d.starts_with("zram")
        || d.starts_with("sr")
        || d.starts_with("fd")
        || d.starts_with("nbd")
}

fn unescape_mountinfo_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let o1 = bytes[i + 1];
            let o2 = bytes[i + 2];
            let o3 = bytes[i + 3];
            if (b'0'..=b'7').contains(&o1)
                && (b'0'..=b'7').contains(&o2)
                && (b'0'..=b'7').contains(&o3)
            {
                let val = ((o1 - b'0') << 6) | ((o2 - b'0') << 3) | (o3 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `/proc/self/mountinfo` into detailed mount records, preserving later stacked mounts.
pub fn parse_detailed_mountinfo(content: &str) -> Vec<DetailedMountEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split(' ').collect();
        let Some(&maj_min) = tokens.get(2) else {
            continue;
        };
        let Some(&raw_mp) = tokens.get(4) else {
            continue;
        };
        let Some((maj_s, min_s)) = maj_min.split_once(':') else {
            continue;
        };
        let (Ok(major), Ok(minor)) = (maj_s.parse::<u32>(), min_s.parse::<u32>()) else {
            continue;
        };
        let Some(sep_idx) = tokens.iter().position(|&t| t == "-") else {
            continue;
        };
        let fstype = tokens.get(sep_idx + 1).copied().unwrap_or("").to_string();
        let mount_source = tokens
            .get(sep_idx + 2)
            .map(|s| unescape_mountinfo_field(s))
            .unwrap_or_default();
        let mount_point = PathBuf::from(unescape_mountinfo_field(raw_mp));
        out.push(DetailedMountEntry {
            major,
            minor,
            mount_point,
            fstype,
            mount_source,
        });
    }
    out
}

/// Finds the deepest (most specific) mount entry matching `path`, skipping stacked
/// `fuse.openboxsync` overlays when `skip_openboxsync_fuse` is `true`.
pub fn find_mount_for_path<'a>(
    entries: &'a [DetailedMountEntry],
    path: &Path,
    skip_openboxsync_fuse: bool,
) -> Option<&'a DetailedMountEntry> {
    let mut best: Option<&'a DetailedMountEntry> = None;
    let mut best_len = 0usize;
    for entry in entries {
        if skip_openboxsync_fuse && entry.fstype == "fuse.openboxsync" {
            continue;
        }
        if path.starts_with(&entry.mount_point) {
            let len = entry.mount_point.as_os_str().len();
            if len >= best_len {
                best_len = len;
                best = Some(entry);
            }
        }
    }
    best
}

/// Parses Linux `/sys/block/<dev>/stat` (11..17 whitespace-separated integers).
pub fn parse_sys_block_stat(content: &str) -> Option<DiskIoStatCounter> {
    let nums: Vec<u64> = content
        .split_whitespace()
        .filter_map(|t| t.parse::<u64>().ok())
        .collect();
    if nums.len() < 11 {
        return None;
    }
    Some(DiskIoStatCounter {
        reads_completed: nums[0],
        read_time_ms: nums[3],
        writes_completed: nums[4],
        write_time_ms: nums[7],
        io_time_ms: nums[9],
    })
}

/// Parses `/sys/fs/ext4/<dev>/errors_count`.
pub fn parse_ext4_errors_count(content: &str) -> Option<u64> {
    content.trim().parse::<u64>().ok()
}

/// Abstract view of Linux `/sys/block` + `/sys/dev/block` topology so RAID, LVM, LUKS, partition,
/// and whole-disk resolution can be unit-tested deterministically without touching host sysfs.
pub trait SysfsBlockTopology {
    /// Resolves `(major, minor)` to its kernel block device name (e.g. `"nvme0n1p2"`, `"dm-0"`,
    /// `"sdb"`, `"md0"`).
    fn block_name_for_devno(&self, major: u32, minor: u32) -> Option<String>;

    /// If `dev_name` is a partition (e.g. `"nvme0n1p2"` or `"sda1"`), returns its parent whole
    /// block device (e.g. `"nvme0n1"`, `"sda"`). Returns `None` for whole disks / DM / MD devices.
    fn parent_disk_for_partition(&self, dev_name: &str) -> Option<String>;

    /// Lists lower-layer block devices under `/sys/block/<dev_name>/slaves/` (used for `dm-*`
    /// LUKS/LVM/multipath and `md*` software RAID).
    fn slave_devices(&self, dev_name: &str) -> Vec<String>;

    /// Fallback block-device resolver from `/proc/self/mountinfo` `mount_source` (e.g.
    /// `"/dev/nvme0n1p2"` or `"/dev/mapper/cryptroot"`) for filesystems like Btrfs whose
    /// mountinfo `(major, minor)` uses an anonymous `0:N` superblock device number.
    fn block_name_for_mount_source(&self, _mount_source: &str) -> Option<String> {
        None
    }

    /// For multi-device Btrfs filesystems, returns all member block device names listed under
    /// `/sys/fs/btrfs/<fs_uuid>/devices/` that belong to the pool containing `dev_name`.
    fn btrfs_pool_block_devices(&self, _dev_name: &str) -> Vec<String> {
        Vec::new()
    }
}

/// Resolves a parsed local [`DetailedMountEntry`] to `(mounted_block_devs, physical_whole_disks)`.
///
/// Handles standard block mounts (`major:minor` -> `/sys/dev/block`), anonymous-superblock mounts
/// such as Btrfs (`major == 0`, falling back to `mount_source`), multi-device Btrfs pools
/// (`/sys/fs/btrfs/*/devices/`), partitions, LUKS/LVM (`dm-*`), and MD-RAID (`md*`).
pub fn resolve_mount_physical_block_devices(
    topo: &dyn SysfsBlockTopology,
    mount: &DetailedMountEntry,
) -> (Vec<String>, Vec<String>) {
    let primary = topo
        .block_name_for_devno(mount.major, mount.minor)
        .or_else(|| topo.block_name_for_mount_source(&mount.mount_source));
    let Some(primary_dev) = primary else {
        return (Vec::new(), Vec::new());
    };

    let mut mounted_devs: BTreeSet<String> = BTreeSet::new();
    mounted_devs.insert(primary_dev.clone());
    if mount.fstype.eq_ignore_ascii_case("btrfs") {
        for peer in topo.btrfs_pool_block_devices(&primary_dev) {
            mounted_devs.insert(peer);
        }
    }

    let mut physical: BTreeSet<String> = BTreeSet::new();
    for mdev in &mounted_devs {
        for pdev in resolve_physical_block_devices(topo, mdev) {
            physical.insert(pdev);
        }
    }

    (
        mounted_devs.into_iter().collect(),
        physical.into_iter().collect(),
    )
}

/// Walks down partitions, DM/LUKS/LVM, and MD RAID stacks to collect every underlying physical
/// whole-disk block device name (e.g. `["nvme1n1"]` for LUKS on `nvme1n1p5`, or `["sda", "sdb"]`
/// for RAID1 `md0` on `sda1`+`sdb1`).
///
/// Filters out virtual devices (`loop*`, `zram*`, `ram*`, `sr*`) and guards against cycles.
pub fn resolve_physical_block_devices(
    topo: &dyn SysfsBlockTopology,
    start_dev_name: &str,
) -> Vec<String> {
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut physical: BTreeSet<String> = BTreeSet::new();

    queue.push_back(start_dev_name.to_string());
    visited.insert(start_dev_name.to_string());

    while let Some(dev) = queue.pop_front() {
        if is_virtual_block_device(&dev) {
            continue;
        }
        // 1. If this is a partition, step up to its parent whole device first.
        if let Some(parent) = topo.parent_disk_for_partition(&dev) {
            if visited.insert(parent.clone()) {
                queue.push_back(parent);
            }
            continue;
        }
        // 2. If this stacked device (DM/LVM/LUKS/MD RAID) has slaves, expand all of them.
        let slaves = topo.slave_devices(&dev);
        if !slaves.is_empty() {
            for slave in slaves {
                if visited.insert(slave.clone()) {
                    queue.push_back(slave);
                }
            }
            continue;
        }
        // 3. Leaf whole block device (ignore empty DM/MD virtual devices with no slaves).
        if !dev.starts_with("dm-") && !dev.starts_with("md") {
            physical.insert(dev);
        }
    }

    physical.into_iter().collect()
}

/// Infers `DiskBusKind` from a Linux whole-disk block device name when UDisks2 is unavailable.
pub fn guess_bus_kind_from_dev_name(dev_name: &str) -> DiskBusKind {
    if dev_name.starts_with("nvme") {
        DiskBusKind::Nvme
    } else if dev_name.starts_with("sd") || dev_name.starts_with("hd") {
        DiskBusKind::Ata
    } else {
        DiskBusKind::Unknown
    }
}

/// Live Linux `/sys` topology implementation (read-only, zero root needed).
#[cfg(target_os = "linux")]
pub struct LiveLinuxSysfs;

#[cfg(target_os = "linux")]
impl SysfsBlockTopology for LiveLinuxSysfs {
    fn block_name_for_devno(&self, major: u32, minor: u32) -> Option<String> {
        let link = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
        let target = std::fs::canonicalize(link).ok()?;
        target.file_name()?.to_str().map(str::to_string)
    }

    fn parent_disk_for_partition(&self, dev_name: &str) -> Option<String> {
        // In sysfs, partitions live at `/sys/class/block/<part>` -> `.../<parent>/<part>` and
        // have a `partition` attribute file (whereas whole disks live under `/sys/block/<disk>`).
        let class_path = PathBuf::from(format!("/sys/class/block/{dev_name}"));
        if !class_path.join("partition").exists() {
            return None;
        }
        let canon = std::fs::canonicalize(class_path).ok()?;
        let parent = canon.parent()?;
        parent.file_name()?.to_str().map(str::to_string)
    }

    fn slave_devices(&self, dev_name: &str) -> Vec<String> {
        let slaves_dir = PathBuf::from(format!("/sys/class/block/{dev_name}/slaves"));
        let Ok(entries) = std::fs::read_dir(slaves_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                out.push(name.to_string());
            }
        }
        out.sort();
        out
    }

    fn block_name_for_mount_source(&self, mount_source: &str) -> Option<String> {
        let src = mount_source.trim();
        if !src.starts_with("/dev/") {
            return None;
        }
        let target = std::fs::canonicalize(src).ok()?;
        let name = target.file_name()?.to_str()?;
        if PathBuf::from(format!("/sys/class/block/{name}")).exists() {
            Some(name.to_string())
        } else {
            None
        }
    }

    fn btrfs_pool_block_devices(&self, dev_name: &str) -> Vec<String> {
        let Ok(pools) = std::fs::read_dir("/sys/fs/btrfs") else {
            return Vec::new();
        };
        for pool in pools.flatten() {
            let devices_dir = pool.path().join("devices");
            let Ok(entries) = std::fs::read_dir(devices_dir) else {
                continue;
            };
            let mut members = Vec::new();
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    members.push(name.to_string());
                }
            }
            if members.iter().any(|m| m == dev_name) {
                members.sort();
                return members;
            }
        }
        Vec::new()
    }
}

/// Reads `/sys/block/<dev>/stat` on Linux.
#[cfg(target_os = "linux")]
pub fn read_linux_block_stat(dev_name: &str) -> Option<DiskIoStatCounter> {
    let raw = std::fs::read_to_string(format!("/sys/block/{dev_name}/stat")).ok()?;
    parse_sys_block_stat(&raw)
}

/// Reads `/sys/fs/ext4/<dev>/errors_count` on Linux (returns `None` if not ext4 or unreadable).
#[cfg(target_os = "linux")]
pub fn read_linux_ext4_errors_count(mounted_dev_name: &str) -> Option<u64> {
    let raw =
        std::fs::read_to_string(format!("/sys/fs/ext4/{mounted_dev_name}/errors_count")).ok()?;
    parse_ext4_errors_count(&raw)
}

/// Reads fallback model / SSD-flag / privacy-hashed identity from `/sys/block/<dev>` when UDisks2
/// is missing or stopped. Never returns raw serials or WWNs in display fields.
#[cfg(target_os = "linux")]
pub fn read_linux_sysfs_disk_fallback_info(dev_name: &str) -> (String, Option<bool>, String) {
    let model = std::fs::read_to_string(format!("/sys/block/{dev_name}/device/model"))
        .ok()
        .map(|s| super::sanitize_disk_display_name(&s, dev_name))
        .unwrap_or_else(|| dev_name.to_string());
    let is_ssd = std::fs::read_to_string(format!("/sys/block/{dev_name}/queue/rotational"))
        .ok()
        .and_then(|s| match s.trim() {
            "0" => Some(true),
            "1" => Some(false),
            _ => None,
        });
    // Prefer hardware WWID/serial if readable for hashing into `disk-<16hex>`; fall back to
    // sysfs device path + model so identity stays stable across checks without leaking raw IDs.
    let raw_id = std::fs::read_to_string(format!("/sys/block/{dev_name}/device/wwid"))
        .or_else(|_| std::fs::read_to_string(format!("/sys/block/{dev_name}/device/serial")))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let dev_link = std::fs::canonicalize(format!("/sys/block/{dev_name}"))
                .ok()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| dev_name.to_string());
            format!("sysfs:{dev_link}:{model}")
        });
    (model, is_ssd, super::hash_disk_id(&raw_id))
}

/// Helper in-memory topology fixture for cross-platform unit tests.
#[derive(Debug, Default)]
pub struct MockSysfsTopology {
    pub devno_to_name: HashMap<(u32, u32), String>,
    pub mount_source_to_name: HashMap<String, String>,
    pub btrfs_pools: Vec<Vec<String>>,
    pub part_to_parent: HashMap<String, String>,
    pub slaves: HashMap<String, Vec<String>>,
}

impl SysfsBlockTopology for MockSysfsTopology {
    fn block_name_for_devno(&self, major: u32, minor: u32) -> Option<String> {
        self.devno_to_name.get(&(major, minor)).cloned()
    }

    fn parent_disk_for_partition(&self, dev_name: &str) -> Option<String> {
        self.part_to_parent.get(dev_name).cloned()
    }

    fn slave_devices(&self, dev_name: &str) -> Vec<String> {
        self.slaves.get(dev_name).cloned().unwrap_or_default()
    }

    fn block_name_for_mount_source(&self, mount_source: &str) -> Option<String> {
        self.mount_source_to_name.get(mount_source).cloned()
    }

    fn btrfs_pool_block_devices(&self, dev_name: &str) -> Vec<String> {
        for pool in &self.btrfs_pools {
            if pool.iter().any(|m| m == dev_name) {
                return pool.clone();
            }
        }
        Vec::new()
    }
}
