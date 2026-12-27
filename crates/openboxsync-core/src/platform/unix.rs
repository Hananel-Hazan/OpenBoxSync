use crate::paths::{
    apply_file_permissions_with, ensure_dir_0700, sanitize_host_command_env, RealUserHome,
};
use crate::platform::fs_safety::FileIdentity;
use std::ffi::{CStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::time::Duration;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};

pub type IpcClientStream = UnixStream;
pub type IpcClientReadHalf = OwnedReadHalf;
pub type IpcClientWriteHalf = OwnedWriteHalf;

pub type IpcServerStream = UnixStream;
pub type IpcServerReadHalf = OwnedReadHalf;
pub type IpcServerWriteHalf = OwnedWriteHalf;

/// Splits a connected client IPC stream into owned read and write halves.
pub fn split_ipc_client_stream(stream: IpcClientStream) -> (IpcClientReadHalf, IpcClientWriteHalf) {
    stream.into_split()
}

/// Splits an accepted server IPC stream into owned read and write halves.
pub fn split_ipc_server_stream(stream: IpcServerStream) -> (IpcServerReadHalf, IpcServerWriteHalf) {
    stream.into_split()
}

/// Connects to the daemon's Unix domain socket at `endpoint_path`.
pub async fn connect_ipc_stream(endpoint_path: &Path) -> io::Result<IpcClientStream> {
    UnixStream::connect(endpoint_path).await
}

/// Returns `true` if a live daemon is currently accepting connections at `endpoint_path`.
///
/// The connection alone does not prove that: a killed daemon keeps its socket open for as long as
/// one of its threads waits in the kernel.
pub async fn probe_ipc_endpoint_alive(endpoint_path: &Path, timeout: Duration) -> bool {
    let Ok(Ok(stream)) = tokio::time::timeout(timeout, UnixStream::connect(endpoint_path)).await
    else {
        return false;
    };
    let listener = stream.peer_cred().ok().and_then(|cred| cred.pid());
    // Zero stands for a process outside of this PID namespace.
    !listener.is_some_and(|pid| pid > 0 && !is_process_pid_alive(pid as u32))
}

/// Cross-platform IPC listener backed by a `0600` Unix domain socket on Unix.
pub struct IpcServerListener {
    inner: UnixListener,
}

impl IpcServerListener {
    pub async fn bind(endpoint_path: &Path) -> io::Result<Self> {
        if let Some(parent) = endpoint_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if endpoint_path.exists() {
            if probe_ipc_endpoint_alive(endpoint_path, Duration::from_millis(250)).await {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "another OpenBoxSync daemon is already listening on {}",
                        endpoint_path.display()
                    ),
                ));
            }
            fs::remove_file(endpoint_path)?;
        }
        let inner = UnixListener::bind(endpoint_path)?;
        fs::set_permissions(endpoint_path, fs::Permissions::from_mode(0o600))?;
        Ok(Self { inner })
    }

    pub async fn accept(&self) -> io::Result<IpcServerStream> {
        let (stream, _addr) = self.inner.accept().await?;
        Ok(stream)
    }

    pub fn cleanup_endpoint_file(endpoint_path: &Path) {
        let _ = fs::remove_file(endpoint_path);
    }
}

/// Resolves the real user's home directory strictly from `/etc/passwd` (`getpwuid_r`).
pub fn resolve_real_user_home_path() -> io::Result<PathBuf> {
    let uid = unsafe { libc::getuid() };
    let mut buf_len: usize = 16384;

    loop {
        let mut buf: Vec<libc::c_char> = vec![0; buf_len];
        let mut pwd = MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = ptr::null_mut();

        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };

        if rc == 0 {
            if result.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no /etc/passwd entry for uid {uid}"),
                ));
            }
            let pwd = unsafe { pwd.assume_init() };
            if pwd.pw_dir.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("empty pw_dir in /etc/passwd for uid {uid}"),
                ));
            }
            let dir_bytes = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_bytes().to_vec();
            if dir_bytes.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("empty home directory for uid {uid}"),
                ));
            }
            return Ok(PathBuf::from(OsString::from_vec(dir_bytes)));
        }

        if rc == libc::ERANGE {
            buf_len = buf_len.saturating_mul(2);
            if buf_len > 1024 * 1024 {
                return Err(io::Error::other("getpwuid_r buffer exceeded 1 MiB"));
            }
            continue;
        }

        return Err(io::Error::from_raw_os_error(rc));
    }
}

pub fn default_non_portable_state_root_for(real_home: &Path) -> PathBuf {
    real_home.join(".local").join("share").join("openboxsync")
}

pub fn default_system_state_root_path() -> PathBuf {
    PathBuf::from("/var/lib/openboxsync")
}

pub fn read_host_machine_id_platform() -> io::Result<String> {
    let read_from = |path: &Path| -> io::Result<String> {
        let raw = fs::read_to_string(path)?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("machine-id file is empty: {}", path.display()),
            ));
        }
        Ok(trimmed)
    };
    match read_from(Path::new("/etc/machine-id")) {
        Ok(id) => Ok(id),
        Err(first_err) => read_from(Path::new("/var/lib/dbus/machine-id")).map_err(|_| first_err),
    }
}

pub fn apply_owner_only_dir_acl(dir: &Path, strict: bool) -> io::Result<()> {
    apply_file_permissions_with(0o700, strict, |m| {
        fs::set_permissions(dir, fs::Permissions::from_mode(m))
    })
}

pub fn apply_owner_only_file_acl(path: &Path, strict: bool) -> io::Result<()> {
    apply_file_permissions_with(0o600, strict, |m| {
        fs::set_permissions(path, fs::Permissions::from_mode(m))
    })
}

/// On Unix, secrets are protected by `0600` files inside a `0700` `<state_root>/auth/` directory.
pub fn protect_secret_bytes(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    Ok(plaintext.to_vec())
}

/// On Unix, secret files are read directly after verifying `0600` filesystem isolation.
pub fn unprotect_secret_bytes(stored: &[u8]) -> io::Result<Vec<u8>> {
    Ok(stored.to_vec())
}

/// Returns POSIX `(dev, ino)` file identity when `ino > 0`.
pub fn file_identity_for_path(path: &Path, meta: Option<&fs::Metadata>) -> Option<FileIdentity> {
    let owned_meta;
    let m = match meta {
        Some(existing) => existing,
        None => {
            owned_meta = fs::symlink_metadata(path).ok()?;
            &owned_meta
        }
    };
    let ino = m.ino() as i64;
    if ino > 0 {
        Some(FileIdentity {
            dev: m.dev() as i64,
            ino,
        })
    } else {
        None
    }
}

pub fn metadata_device_id(_path: &Path, meta: &fs::Metadata) -> Option<i64> {
    Some(meta.dev() as i64)
}

/// The permanent id of the file system that holds `dir`. Unlike the device id, which numbers drives
/// in the order the kernel found them, it survives reboots and belongs to one drive only. `None`
/// where the file system has none, or is not directly on a block device (network, btrfs, tmpfs).
pub fn volume_uuid(dir: &Path) -> Option<String> {
    let device = fs::metadata(dir).ok()?.dev();
    fs::read_dir("/dev/disk/by-uuid")
        .ok()?
        .flatten()
        .find(|link| fs::metadata(link.path()).is_ok_and(|m| m.rdev() == device))
        .and_then(|link| link.file_name().into_string().ok())
}

pub fn open_url_on_host_platform(
    url: &str,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
) -> io::Result<()> {
    let mut cmd = Command::new("xdg-open");
    sanitize_host_command_env(&mut cmd, real_home, state_root);
    if real_home.path().is_dir() {
        cmd.current_dir(real_home.path());
    }
    configure_detached_command(&mut cmd);
    cmd.arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// On Unix, `openboxsync-ui` handles native folder pickers (`kdialog`/`zenity` with sanitized env).
pub fn open_native_directory_picker_platform(
    _title: &str,
    _initial_dir: Option<&Path>,
) -> Option<io::Result<Option<PathBuf>>> {
    None
}

pub fn configure_detached_command(cmd: &mut Command) {
    // SAFETY: `libc::setsid()` is async-signal-safe and called inside `pre_exec` immediately after `fork`.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn child_process_group_kill_target(pid: u32) -> Option<libc::pid_t> {
    let signed = libc::pid_t::try_from(pid).ok()?;
    // Reject `0` (caller's own process group), `1` (`-1` broadcasts to every user process), and
    // any `pid > pid_t::MAX` (wraps negative, turning `-pid` into an unintended positive PID or
    // overflowing `i32::MIN`).
    if signed <= 1 {
        return None;
    }
    signed.checked_neg()
}

pub fn terminate_child_process_tree(pid: u32) {
    if let Some(target_pgid) = child_process_group_kill_target(pid) {
        // SAFETY: `target_pgid` is strictly `<= -2`, sending `SIGKILL` solely to the child's
        // dedicated process group created via `setsid`.
        unsafe {
            let _ = libc::kill(target_pgid, libc::SIGKILL);
        }
    }
}

/// Cross-process advisory exclusive file lock backed by `flock(LOCK_EX | LOCK_NB)`.
pub struct AdvisoryFileLock {
    file: File,
}

impl Drop for AdvisoryFileLock {
    fn drop(&mut self) {
        // SAFETY: `self.file` holds a valid open file descriptor.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl AdvisoryFileLock {
    /// Writes the current process ID through the already-locked handle (avoiding Windows
    /// `ERROR_LOCK_VIOLATION` on a second open and Unix path-recreation races).
    pub fn write_pid(&mut self) -> io::Result<()> {
        let pid = std::process::id().to_string();
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(pid.as_bytes())?;
        self.file.flush()?;
        Ok(())
    }

    pub fn try_acquire_exclusive(lock_path: &Path) -> io::Result<Option<Self>> {
        if let Some(parent) = lock_path.parent() {
            ensure_dir_0700(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)?;

        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Some(Self { file }));
        }
        let err = io::Error::last_os_error();
        let would_block = err.kind() == io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN);
        if would_block {
            Ok(None)
        } else {
            Err(err)
        }
    }

    pub async fn acquire_exclusive(
        lock_path: &Path,
        mut cancel: Option<&mut tokio::sync::watch::Receiver<bool>>,
    ) -> io::Result<Self> {
        if let Some(parent) = lock_path.parent() {
            ensure_dir_0700(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)?;

        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = io::Error::last_os_error();
            let would_block = err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
                || err.kind() == io::ErrorKind::Interrupted;
            if !would_block {
                return Err(err);
            }

            if let Some(ref mut rx) = cancel {
                if *rx.borrow() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "lock acquisition cancelled",
                    ));
                }
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "lock acquisition cancelled",
                            ));
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
            } else {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

/// Linux kernel `PF_EXITING` flag bit in `/proc/<pid>/stat` field 9 (`flags`).
#[cfg(target_os = "linux")]
const LINUX_PF_EXITING: u64 = 0x0000_0004;

/// Bitmask for `SIGKILL` (signal 9 -> 0-indexed bit 8) in `/proc/<pid>/status` `SigPnd`/`ShdPnd`.
#[cfg(target_os = "linux")]
const LINUX_SIGKILL_MASK: u64 = 1u64 << 8;

/// Returns `true` if Linux `/proc/<pid>/stat` (and optional `/proc/<pid>/status`) shows a dead
/// process: zombie (`Z`), dead (`X`), or an uninterruptible-sleep (`D`) process that has already
/// entered `do_exit()` (`PF_EXITING`) or has a fatal `SIGKILL` pending (for example, a killed
/// daemon trapped in a kernel FUSE syscall waiting on its own dead `/dev/fuse` mount).
#[cfg(target_os = "linux")]
fn proc_stat_indicates_dead(stat_raw: &str, status_raw: Option<&str>) -> bool {
    let Some((_, after_comm)) = stat_raw.rsplit_once(") ") else {
        return false;
    };
    let mut fields = after_comm.split_ascii_whitespace();
    let Some(state) = fields.next() else {
        return false;
    };
    if state.starts_with('Z') || state.starts_with('X') {
        return true;
    }
    if state.starts_with('D') {
        // After `state`, fields are: ppid(1), pgrp(2), session(3), tty_nr(4), tpgid(5), flags(6).
        if let Some(flags_str) = fields.nth(5) {
            if let Ok(flags) = flags_str.parse::<u64>() {
                if (flags & LINUX_PF_EXITING) != 0 {
                    return true;
                }
            }
        }
        if let Some(status) = status_raw {
            for line in status.lines() {
                if let Some(hex_val) = line
                    .strip_prefix("SigPnd:")
                    .or_else(|| line.strip_prefix("ShdPnd:"))
                {
                    if let Ok(mask) = u64::from_str_radix(hex_val.trim(), 16) {
                        if (mask & LINUX_SIGKILL_MASK) != 0 {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Returns `true` if OS process `pid` currently exists and has not exited into a zombie or dying
/// uninterruptible-sleep state.
///
/// Works even when the target process runs under another local UID (such as the dedicated
/// `openboxsync` system backup user), where `kill(pid, 0)` returns `EPERM`.
pub fn is_process_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat_raw) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            let needs_status = stat_raw
                .rsplit_once(") ")
                .is_some_and(|(_, after)| after.starts_with('D'));
            let status_raw = if needs_status {
                fs::read_to_string(format!("/proc/{pid}/status")).ok()
            } else {
                None
            };
            if proc_stat_indicates_dead(&stat_raw, status_raw.as_deref()) {
                return false;
            }
        }
    }
    // SAFETY: `kill(pid, 0)` sends signal 0 (no signal delivered), performing only kernel
    // existence and permission checks on `pid`.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Asks a process that this one has started to stop.
pub fn ask_process_to_end(pid: u32) {
    if is_process_pid_alive(pid) {
        // SAFETY: plain syscall; `is_process_pid_alive` refuses 0 and numbers that turn negative.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    }
}

/// Computes available bytes from `statvfs` fields, falling back to `f_bsize` when `f_frsize == 0`
/// (as seen on some FUSE/network filesystems) and using saturating multiplication.
fn compute_statvfs_free_bytes(bavail: u64, frsize: u64, bsize: u64) -> u64 {
    let block = if frsize > 0 { frsize } else { bsize };
    bavail.saturating_mul(block)
}

/// Room for more files on the disk that holds `path`.
pub fn free_bytes(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` ends with NUL, and the buffer is only read after the call has filled it.
    let stat = unsafe {
        if libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) != 0 {
            return None;
        }
        stat.assume_init()
    };
    // The width of these fields differs between systems.
    #[allow(clippy::unnecessary_cast)]
    Some(compute_statvfs_free_bytes(
        stat.f_bavail as u64,
        stat.f_frsize as u64,
        stat.f_bsize as u64,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_statvfs_free_bytes_handles_zero_frsize_and_overflow() {
        assert_eq!(compute_statvfs_free_bytes(100, 4096, 8192), 409_600);
        // Some FUSE/virtual filesystems report `f_frsize == 0` and populate `f_bsize`.
        assert_eq!(compute_statvfs_free_bytes(100, 0, 4096), 409_600);
        // Huge values saturate instead of overflowing.
        assert_eq!(compute_statvfs_free_bytes(u64::MAX, 4096, 4096), u64::MAX);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_proc_stat_indicates_dead_handles_d_state_fuse_kill() {
        // Normal running / sleeping / normal disk-I/O 'D' processes are alive.
        let running = "1234 (openboxsync) S 1 1234 1234 0 -1 4194304 0 0";
        assert!(!proc_stat_indicates_dead(running, None));

        let healthy_d = "1234 (openboxsync) D 1 1234 1234 0 -1 4194304 0 0";
        let healthy_status =
            "State:\tD (disk sleep)\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\n";
        assert!(!proc_stat_indicates_dead(healthy_d, Some(healthy_status)));

        // Zombie and dead states are dead.
        assert!(proc_stat_indicates_dead(
            "1234 (openboxsync) Z 1 1234 1234 0 -1 4194308 0 0",
            None
        ));
        assert!(proc_stat_indicates_dead(
            "1234 (openboxsync) X 1 1234 1234 0 -1 4194308 0 0",
            None
        ));

        // 'D'-state process with `PF_EXITING` (bit 0x4) is dead (stuck exiting on dead FUSE mount).
        let exiting_d = "1234 (openboxsync) D 1 1234 1234 0 -1 4194308 0 0";
        assert!(proc_stat_indicates_dead(exiting_d, Some(healthy_status)));

        // 'D'-state process with pending `SIGKILL` (bit 8 = 0x100) in `SigPnd` or `ShdPnd` is dead.
        let sigkill_status =
            "State:\tD (disk sleep)\nSigPnd:\t0000000000000100\nShdPnd:\t0000000000000000\n";
        assert!(proc_stat_indicates_dead(healthy_d, Some(sigkill_status)));

        let shdkill_status =
            "State:\tD (disk sleep)\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000100\n";
        assert!(proc_stat_indicates_dead(healthy_d, Some(shdkill_status)));

        // Process name containing parentheses parses via `rsplit_once(") ")`.
        let paren_comm = "1234 (box (fuse) ) D 1 1234 1234 0 -1 4194308 0 0";
        assert!(proc_stat_indicates_dead(paren_comm, None));
    }

    #[test]
    fn test_terminate_child_process_tree_guards_invalid_and_overflowing_pids() {
        let max_valid = libc::pid_t::MAX as u32;
        assert_eq!(child_process_group_kill_target(0), None);
        assert_eq!(child_process_group_kill_target(1), None);
        assert_eq!(child_process_group_kill_target(2), Some(-2));
        assert_eq!(
            child_process_group_kill_target(max_valid),
            Some(-libc::pid_t::MAX)
        );
        assert_eq!(child_process_group_kill_target(max_valid + 1), None);
        assert_eq!(child_process_group_kill_target(u32::MAX), None);

        let wrapping_self = 0u32.wrapping_sub(std::process::id());
        assert_eq!(child_process_group_kill_target(wrapping_self), None);

        // Must be strict no-ops (must never signal 0, -1, overflow i32::MIN, or kill self).
        terminate_child_process_tree(0);
        terminate_child_process_tree(1);
        terminate_child_process_tree(max_valid + 1);
        terminate_child_process_tree(u32::MAX);
        terminate_child_process_tree(wrapping_self);

        // Valid detached child process group still terminates cleanly.
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_detached_command(&mut cmd);
        let mut child = cmd.spawn().expect("spawn sleep");
        terminate_child_process_tree(child.id());
        let status = child.wait().expect("reap terminated child");
        assert!(!status.success());
    }
}
