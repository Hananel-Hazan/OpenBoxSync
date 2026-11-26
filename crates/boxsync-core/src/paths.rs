use rand::RngCore;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::ffi::CStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Real OS user home directory resolved from `/etc/passwd` (`getpwuid_r`),
/// bypassing `$HOME` so `.AppImage.home` overrides never bury synced data inside `.AppImage.home`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealUserHome(PathBuf);

impl RealUserHome {
    /// Resolves the real user's home directory strictly from `/etc/passwd` on Unix.
    pub fn resolve() -> io::Result<Self> {
        #[cfg(unix)]
        {
            resolve_real_user_home_unix()
        }
        #[cfg(not(unix))]
        {
            env::var_os("HOME")
                .or_else(|| env::var_os("USERPROFILE"))
                .filter(|v| !v.is_empty())
                .map(|v| Self(PathBuf::from(v)))
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "user home is not set"))
        }
    }

    /// Creates a `RealUserHome` from an explicit path (useful in isolated tests).
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Suggested default local sync folder (`~/Box` in the real user's home).
    pub fn default_sync_root(&self) -> PathBuf {
        self.0.join("Box")
    }

    /// Real user's XDG autostart directory (`~/.config/autostart`).
    pub fn autostart_dir(&self) -> PathBuf {
        self.0.join(".config").join("autostart")
    }

    /// Real user's optional autostart desktop file (`~/.config/autostart/boxsync.desktop`).
    pub fn autostart_desktop_path(&self) -> PathBuf {
        self.autostart_dir().join("boxsync.desktop")
    }
}

#[cfg(unix)]
fn resolve_real_user_home_unix() -> io::Result<RealUserHome> {
    use std::ffi::OsString;
    use std::mem::MaybeUninit;
    use std::ptr;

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
            return Ok(RealUserHome(PathBuf::from(OsString::from_vec(dir_bytes))));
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

/// Resolved state paths strictly isolated inside the configured state root
/// (e.g., `.AppImage.home`, `--home`, `BOXSYNC_HOME`, or `$HOME/.local/share/boxsync`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    root: PathBuf,
}

impl AppPaths {
    /// Resolves the isolated state root using the following priority:
    /// 1. Explicit `home_override` (e.g., `--home <PATH>`)
    /// 2. `BOXSYNC_HOME` environment variable
    /// 3. `$HOME` directly when running inside an AppImage with portable `.AppImage.home` active
    /// 4. `$HOME/.local/share/boxsync` otherwise
    pub fn resolve(home_override: Option<PathBuf>) -> io::Result<Self> {
        let boxsync_home = env::var_os("BOXSYNC_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let appimage = env::var_os("APPIMAGE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let env_home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let real_home = RealUserHome::resolve().ok();

        Self::resolve_with_env(
            home_override,
            boxsync_home,
            appimage,
            env_home,
            real_home.as_ref().map(|h| h.path()),
        )
    }

    /// Pure resolution helper for deterministic unit testing without mutating process env.
    pub fn resolve_with_env(
        home_override: Option<PathBuf>,
        boxsync_home: Option<PathBuf>,
        appimage: Option<PathBuf>,
        env_home: Option<PathBuf>,
        real_user_home: Option<&Path>,
    ) -> io::Result<Self> {
        let root = if let Some(dir) = home_override {
            dir
        } else if let Some(val) = boxsync_home.filter(|p| !p.as_os_str().is_empty()) {
            val
        } else {
            let home = env_home
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;

            if let Some(appimage_path) = appimage.filter(|p| !p.as_os_str().is_empty()) {
                if is_portable_appimage_home(&appimage_path, &home, real_user_home) {
                    home
                } else {
                    home.join(".local").join("share").join("boxsync")
                }
            } else {
                home.join(".local").join("share").join("boxsync")
            }
        };

        Ok(Self { root })
    }

    /// Creates an `AppPaths` rooted directly at `root`.
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn auth_dir(&self) -> PathBuf {
        self.root.join("auth")
    }

    pub fn oauth_client_path(&self) -> PathBuf {
        self.auth_dir().join("oauth_client.json")
    }

    pub fn oauth_tokens_path(&self) -> PathBuf {
        self.auth_dir().join("oauth2_tokens.json")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    pub fn log_file_path(&self) -> PathBuf {
        self.logs_dir().join("boxsync.log")
    }

    pub fn log_backup_path(&self) -> PathBuf {
        self.logs_dir().join("boxsync.log.1")
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.join("state.sqlite")
    }

    pub fn socket_path(&self) -> PathBuf {
        self.root.join("run.sock")
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    /// Ensures the state root, `auth`, `logs`, and `tmp` directories exist with `0700` permissions on Unix.
    pub fn ensure_dirs(&self) -> io::Result<()> {
        ensure_dir_0700(&self.root)?;
        ensure_dir_0700(&self.auth_dir())?;
        ensure_dir_0700(&self.logs_dir())?;
        ensure_dir_0700(&self.tmp_dir())?;
        Ok(())
    }
}

fn is_portable_appimage_home(
    appimage_path: &Path,
    env_home: &Path,
    real_user_home: Option<&Path>,
) -> bool {
    if let Some(real_home) = real_user_home {
        if normalize_trailing_slash(env_home) != normalize_trailing_slash(real_home) {
            return true;
        }
    }

    let mut expected_portable = appimage_path.as_os_str().to_os_string();
    expected_portable.push(".home");
    if normalize_trailing_slash(env_home) == normalize_trailing_slash(Path::new(&expected_portable))
    {
        return true;
    }

    env_home
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(".AppImage.home"))
}

fn normalize_trailing_slash(path: &Path) -> PathBuf {
    let s = path.as_os_str().to_string_lossy();
    if s.len() > 1 && s.ends_with('/') {
        PathBuf::from(s.trim_end_matches('/'))
    } else {
        path.to_path_buf()
    }
}

/// Creates `dir` (and parents if needed) and enforces `0700` mode on `dir` on Unix.
pub fn ensure_dir_0700(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Atomically writes `bytes` to `path` via a sibling temporary file with `0600` permissions on Unix.
pub fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;
    ensure_dir_0700(parent)?;
    write_file_atomic_in_existing_dir(path, bytes, 0o600)
}

/// Atomically writes `bytes` to `path` via a sibling temporary file without altering `parent` permissions.
pub fn write_file_atomic_preserve_dir(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;
    fs::create_dir_all(parent)?;
    write_file_atomic_in_existing_dir(path, bytes, mode)
}

fn write_file_atomic_in_existing_dir(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;

    let mut suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut suffix);
    let tmp_name = format!(
        ".{}.tmp.{}.{:016x}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        std::process::id(),
        u64::from_le_bytes(suffix)
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(mode);

        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn test_app_paths_ensure_dirs_and_atomic_write_permissions() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();

        assert!(paths.tmp_dir().is_dir());
        assert_eq!(paths.db_path(), paths.root().join("state.sqlite"));
        assert_eq!(paths.socket_path(), paths.root().join("run.sock"));
        assert_eq!(paths.config_path(), paths.root().join("config.json"));
        assert_eq!(paths.log_file_path(), paths.logs_dir().join("boxsync.log"));
        assert_eq!(
            paths.log_backup_path(),
            paths.logs_dir().join("boxsync.log.1")
        );

        let target = paths.oauth_tokens_path();
        write_file_atomic_0600(&target, br#"{"ok":true}"#).unwrap();
        assert_eq!(fs::read(&target).unwrap(), br#"{"ok":true}"#);

        #[cfg(unix)]
        {
            let auth_mode = fs::metadata(paths.auth_dir()).unwrap().permissions().mode() & 0o777;
            let tmp_mode = fs::metadata(paths.tmp_dir()).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(auth_mode, 0o700);
            assert_eq!(tmp_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }

    #[test]
    fn test_real_user_home_resolves_from_passwd_and_derives_paths() {
        let real = RealUserHome::resolve().unwrap();
        assert!(real.path().is_absolute());
        assert!(real.path().is_dir());
        assert_eq!(real.default_sync_root(), real.path().join("Box"));
        assert_eq!(
            real.autostart_desktop_path(),
            real.path()
                .join(".config")
                .join("autostart")
                .join("boxsync.desktop")
        );
    }

    #[test]
    fn test_resolve_with_env_priority_and_appimage_portable_detection() {
        let real = Path::new("/home/alice");

        // 1. Explicit --home wins over everything
        let p1 = AppPaths::resolve_with_env(
            Some(PathBuf::from("/tmp/explicit")),
            Some(PathBuf::from("/tmp/env-home")),
            Some(PathBuf::from("/opt/BoxSync.AppImage")),
            Some(PathBuf::from("/opt/BoxSync.AppImage.home")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p1.root(), Path::new("/tmp/explicit"));

        // 2. BOXSYNC_HOME wins over APPIMAGE / HOME
        let p2 = AppPaths::resolve_with_env(
            None,
            Some(PathBuf::from("/tmp/boxsync-home")),
            Some(PathBuf::from("/opt/BoxSync.AppImage")),
            Some(PathBuf::from("/opt/BoxSync.AppImage.home")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p2.root(), Path::new("/tmp/boxsync-home"));

        // 3a. Portable AppImage (.AppImage.home overrides $HOME) -> uses $HOME directly
        let p3 = AppPaths::resolve_with_env(
            None,
            None,
            Some(PathBuf::from("/opt/BoxSync.AppImage")),
            Some(PathBuf::from("/opt/BoxSync.AppImage.home")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p3.root(), Path::new("/opt/BoxSync.AppImage.home"));

        // 3b. Non-portable AppImage ($HOME == real user home) -> uses ~/.local/share/boxsync
        let p4 = AppPaths::resolve_with_env(
            None,
            None,
            Some(PathBuf::from("/opt/BoxSync.AppImage")),
            Some(PathBuf::from("/home/alice")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p4.root(), Path::new("/home/alice/.local/share/boxsync"));

        // 4. Standard binary without APPIMAGE -> uses ~/.local/share/boxsync
        let p5 = AppPaths::resolve_with_env(
            None,
            None,
            None,
            Some(PathBuf::from("/home/alice")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p5.root(), Path::new("/home/alice/.local/share/boxsync"));
    }
}
