use super::root_ops::{effective_sync_root_path, sort_roots_deepest_first};
use super::FUSE_OPENBOXSYNC_FSTYPE;
use crate::db::{DbError, StateStore, SyncRoot};
#[cfg(target_os = "linux")]
use crate::paths::AppPaths;
#[cfg(unix)]
use crate::paths::{sanitize_host_command_env, RealUserHome};
use crate::platform::metadata_device_id;
#[cfg(target_os = "linux")]
use crate::platform::FuseConnection;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::path::{Component, Path, PathBuf};

impl StateStore {
    /// Updates `disks_below_roots` for every non-`OnlineOnly` sync root against `mounts`.
    pub fn note_mounted_disks(&self, mounts: &MountTable) -> Result<(), DbError> {
        self.sync_mounted_disks_with(|root_dir| mounts.disks_below(root_dir))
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

pub(crate) fn unescape_mountinfo_field(raw: &str) -> PathBuf {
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
pub(super) fn openboxsync_fuse_mounts() -> Vec<(u32, PathBuf)> {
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

pub(super) fn mount_point_matches_path(path: &Path, mount_point: &Path) -> bool {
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

#[cfg(test)]
mod mountinfo_unescape_tests {
    use super::*;

    #[test]
    fn test_unescape_mountinfo_field_octal_utf8_and_overflow_safety() {
        assert_eq!(
            unescape_mountinfo_field("/mnt/My\\040Drive\\011Tab\\134Back"),
            PathBuf::from("/mnt/My Drive\tTab\\Back")
        );
        // Multi-byte UTF-8 sequence (`é` = 0xC3 0xA9 = \303\251).
        assert_eq!(
            unescape_mountinfo_field("/mnt/caf\\303\\251"),
            PathBuf::from("/mnt/café")
        );
        // Out-of-range octal (> 0o377) must stay literal instead of overflowing `u8` to NUL/junk.
        assert_eq!(
            unescape_mountinfo_field("/mnt/bad\\400dir\\777end"),
            PathBuf::from("/mnt/bad\\400dir\\777end")
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = unescape_mountinfo_field("/mnt/raw\\377byte");
            assert_eq!(raw.as_os_str().as_bytes(), b"/mnt/raw\xffbyte");
        }
    }
}
