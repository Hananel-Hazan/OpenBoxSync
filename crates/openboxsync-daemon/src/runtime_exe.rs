//! Keeps the background program running when its AppImage is unmounted underneath it.
//!
//! An AppImage serves its files from a small mount process that lives next to the program. At
//! shutdown or logout systemd stops both at once. The mount usually goes first, and the program is
//! then killed (`SIGBUS`) as soon as it touches a page of its own executable that is not in memory,
//! before it can finish the work in progress and close its database. Running from an ordinary copy
//! of the executable removes that dependency.

use openboxsync_core::paths::{ensure_dir_0700, AppPaths};
use openboxsync_core::platform::{rename_with_lock_retry, sync_dir};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const RUNTIME_DIR: &str = "runtime";

/// When running from inside an AppImage mount, continues as the same process (same id, arguments,
/// and environment) from a copy of the executable in the state folder. Returns in every other case,
/// and when the copy cannot be made or started, so the program then simply runs as before.
pub fn leave_package_mount(paths: &AppPaths) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let appdir = std::env::var_os("APPDIR").map(PathBuf::from);
    if !is_inside_package(&exe, appdir.as_deref()) {
        return;
    }
    let copy = match install_copy(&exe, &paths.root().join(RUNTIME_DIR)) {
        Ok(copy) => copy,
        Err(err) => {
            eprintln!("Warning: could not copy the program out of its package: {err}");
            return;
        }
    };
    let mut args = std::env::args_os();
    let arg0 = args.next().unwrap_or_else(|| OsString::from("openboxsync"));
    let err = Command::new(&copy).arg0(arg0).args(args).exec();
    if err.kind() == io::ErrorKind::PermissionDenied {
        // State directory is likely mounted `noexec`; remove the unusable copy so we don't keep
        // an extra binary around on disk.
        let _ = fs::remove_file(&copy);
    }
    eprintln!(
        "Warning: could not start the program from {}: {err}",
        copy.display()
    );
}

fn is_inside_package(exe: &Path, appdir: Option<&Path>) -> bool {
    appdir.is_some_and(|dir| !dir.as_os_str().is_empty() && exe.starts_with(dir))
}

fn fast_identity_matches(exe: &Path, target: &Path, dir: &Path) -> io::Result<bool> {
    // Any leftover legacy `copying` file indicates an interrupted prior copy -> force full check.
    if dir.join("copying").exists() {
        return Ok(false);
    }
    let (Ok(exe_meta), Ok(target_meta)) = (fs::metadata(exe), fs::metadata(target)) else {
        return Ok(false);
    };
    if exe_meta.len() != target_meta.len() {
        return Ok(false);
    }
    let (Ok(exe_mtime), Ok(target_mtime)) = (exe_meta.modified(), target_meta.modified()) else {
        return Ok(false);
    };
    if exe_mtime != target_mtime {
        return Ok(false);
    }
    // Verify head, middle, and tail 4 KiB slices (<= 12 KiB total instead of 2x full 25 MB
    // binary read) so same-mtime / power-cut tail zeroing is caught immediately without sidecar
    // stamp files in `runtime/`.
    let len = exe_meta.len();
    let sample_len = (len as usize).min(4096);
    let mut fa = File::open(exe)?;
    let mut fb = File::open(target)?;
    let mut ba = vec![0u8; sample_len];
    let mut bb = vec![0u8; sample_len];
    let offsets: [u64; 3] = [
        0,
        (len / 2).saturating_sub((sample_len / 2) as u64),
        len.saturating_sub(sample_len as u64),
    ];
    let mut last_off = u64::MAX;
    for off in offsets {
        if off == last_off {
            continue;
        }
        last_off = off;
        fa.seek(SeekFrom::Start(off))?;
        fb.seek(SeekFrom::Start(off))?;
        fa.read_exact(&mut ba)?;
        fb.read_exact(&mut bb)?;
        if ba != bb {
            return Ok(false);
        }
    }
    Ok(true)
}

fn sync_target_mtime_to_exe(exe: &Path, target: &Path) {
    if let Ok(mtime) = fs::metadata(exe).and_then(|m| m.modified()) {
        if let Ok(f) = OpenOptions::new().write(true).open(target) {
            let _ = f.set_modified(mtime);
        }
    }
}

/// Makes `dir` hold an identical, executable copy of `exe` and returns its path. Uses a fast
/// length + mtime + head/middle/tail verification on warm starts, falling back to full content
/// comparison when metadata differs so damaged or older copies are always replaced.
fn install_copy(exe: &Path, dir: &Path) -> io::Result<PathBuf> {
    let name = exe
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "executable has no name"))?;
    let target = dir.join(name);
    if fast_identity_matches(exe, &target, dir).unwrap_or(false) {
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o700));
        return Ok(target);
    }
    if same_contents(exe, &target)? {
        // Ensure `+x` (`0o700`) is intact before reusing an existing runtime copy.
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_file(dir.join("copying"));
        sync_target_mtime_to_exe(exe, &target);
        return Ok(target);
    }
    ensure_dir_0700(dir)?;
    // Clean up any legacy fixed staging file left by earlier versions.
    let _ = fs::remove_file(dir.join("copying"));
    // PID-unique staging name so two concurrent starts never stomp each other's temp file.
    let partial = dir.join(format!("openboxsync.tmp.{}", std::process::id()));
    match fs::remove_file(&partial) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let exe_mtime = fs::metadata(exe).and_then(|m| m.modified()).ok();
    let write_res = (|| -> io::Result<()> {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&partial)?;
        io::copy(&mut File::open(exe)?, &mut out)?;
        if let Some(mtime) = exe_mtime {
            let _ = out.set_modified(mtime);
        }
        out.sync_all()?;
        drop(out);
        rename_with_lock_retry(&partial, &target)?;
        sync_dir(dir);
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&partial);
        return Err(err);
    }
    Ok(target)
}

fn same_contents(a: &Path, b: &Path) -> io::Result<bool> {
    let mut b = match File::open(b) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let mut a = File::open(a)?;
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut buf_a, mut buf_b) = (vec![0u8; 256 * 1024], vec![0u8; 256 * 1024]);
    loop {
        let n = a.read(&mut buf_a)?;
        if n == 0 {
            return Ok(true);
        }
        match b.read_exact(&mut buf_b[..n]) {
            Ok(()) if buf_a[..n] == buf_b[..n] => {}
            Ok(()) => return Ok(false),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_only_an_executable_inside_the_package_is_copied_out() {
        let exe = Path::new("/tmp/.mount_OpenBoAbC/usr/bin/openboxsync");
        assert!(is_inside_package(
            exe,
            Some(Path::new("/tmp/.mount_OpenBoAbC"))
        ));
        // An unrelated AppImage (for example a terminal) can leave its own APPDIR behind.
        assert!(!is_inside_package(
            Path::new("/usr/local/bin/openboxsync"),
            Some(Path::new("/tmp/.mount_TermXyZ"))
        ));
        assert!(!is_inside_package(exe, Some(Path::new(""))));
        assert!(!is_inside_package(exe, None));
    }

    #[test]
    fn test_copy_is_reused_and_replaced_when_old_damaged_or_interrupted() {
        let tmp = tempfile::TempDir::new().unwrap();
        let exe = tmp.path().join("openboxsync");
        let dir = tmp.path().join("state/runtime");
        fs::create_dir(tmp.path().join("state")).unwrap();
        fs::write(&exe, vec![7u8; 600_000]).unwrap();

        let copy = install_copy(&exe, &dir).unwrap();
        assert_eq!(copy, dir.join("openboxsync"));
        assert_eq!(fs::read(&copy).unwrap(), fs::read(&exe).unwrap());
        assert_eq!(
            fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let first = fs::metadata(&copy).unwrap().modified().unwrap();
        install_copy(&exe, &dir).unwrap();
        assert_eq!(fs::metadata(&copy).unwrap().modified().unwrap(), first);

        // Same length, zero-filled tail: what a power cut can leave behind.
        let mut damaged = vec![7u8; 600_000];
        damaged[500_000..].fill(0);
        fs::write(&copy, &damaged).unwrap();
        fs::write(dir.join("copying"), b"half").unwrap();
        install_copy(&exe, &dir).unwrap();
        assert_eq!(fs::read(&copy).unwrap(), fs::read(&exe).unwrap());

        fs::write(&exe, vec![9u8; 700_000]).unwrap();
        install_copy(&exe, &dir).unwrap();
        assert_eq!(fs::read(&copy).unwrap(), vec![9u8; 700_000]);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn test_fast_identity_detects_same_mtime_tail_corruption_without_sidecar_files() {
        let tmp = tempfile::TempDir::new().unwrap();
        let exe = tmp.path().join("openboxsync");
        let dir = tmp.path().join("state/runtime");
        fs::create_dir(tmp.path().join("state")).unwrap();
        fs::write(&exe, vec![5u8; 100_000]).unwrap();

        let copy = install_copy(&exe, &dir).unwrap();
        assert!(fast_identity_matches(&exe, &copy, &dir).unwrap());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        // Corrupt a single byte near the tail while restoring identical mtime.
        let orig_mtime = fs::metadata(&exe).unwrap().modified().unwrap();
        let mut bad = vec![5u8; 100_000];
        bad[99_999] = 0;
        fs::write(&copy, &bad).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&copy)
            .unwrap()
            .set_modified(orig_mtime)
            .unwrap();
        assert!(!fast_identity_matches(&exe, &copy, &dir).unwrap());

        install_copy(&exe, &dir).unwrap();
        assert_eq!(fs::read(&copy).unwrap(), vec![5u8; 100_000]);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }
}
