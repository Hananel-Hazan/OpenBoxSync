use rand::RngCore;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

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

    /// Default standard-mode (non-portable) state directory (`~/.local/share/openboxsync`).
    pub fn default_non_portable_state_root(&self) -> PathBuf {
        self.0.join(".local").join("share").join("openboxsync")
    }

    /// Real user's XDG autostart directory (`~/.config/autostart`).
    pub fn autostart_dir(&self) -> PathBuf {
        self.0.join(".config").join("autostart")
    }

    /// Real user's optional autostart desktop file (`~/.config/autostart/openboxsync.desktop`).
    pub fn autostart_desktop_path(&self) -> PathBuf {
        self.autostart_dir().join("openboxsync.desktop")
    }

    /// Real user's XDG applications directory (`~/.local/share/applications`).
    pub fn applications_dir(&self) -> PathBuf {
        self.0.join(".local").join("share").join("applications")
    }

    /// Real user's optional application launcher shortcut (`~/.local/share/applications/openboxsync.desktop`).
    pub fn application_desktop_path(&self) -> PathBuf {
        self.applications_dir().join("openboxsync.desktop")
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
/// (e.g., `.AppImage.home`, `--home`, `OPENBOXSYNC_HOME`, legacy `BOXSYNC_HOME`,
/// or `$HOME/.local/share/openboxsync`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    root: PathBuf,
}

impl AppPaths {
    /// Resolves the isolated state root using the following priority:
    /// 1. Explicit `home_override` (e.g., `--home <PATH>`)
    /// 2. `OPENBOXSYNC_HOME` environment variable
    /// 3. Legacy `BOXSYNC_HOME` environment variable fallback
    /// 4. `$HOME` directly when running inside an AppImage with portable `.AppImage.home` active
    /// 5. `$HOME/.local/share/openboxsync` otherwise
    pub fn resolve(home_override: Option<PathBuf>) -> io::Result<Self> {
        let openboxsync_home = env::var_os("OPENBOXSYNC_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let legacy_boxsync_home = env::var_os("BOXSYNC_HOME")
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
            openboxsync_home,
            legacy_boxsync_home,
            appimage,
            env_home,
            real_home.as_ref().map(|h| h.path()),
        )
    }

    /// Pure resolution helper for deterministic unit testing without mutating process env.
    pub fn resolve_with_env(
        home_override: Option<PathBuf>,
        openboxsync_home: Option<PathBuf>,
        legacy_boxsync_home: Option<PathBuf>,
        appimage: Option<PathBuf>,
        env_home: Option<PathBuf>,
        real_user_home: Option<&Path>,
    ) -> io::Result<Self> {
        let root = if let Some(dir) = home_override.filter(|p| !p.as_os_str().is_empty()) {
            dir
        } else if let Some(val) = openboxsync_home.filter(|p| !p.as_os_str().is_empty()) {
            val
        } else if let Some(val) = legacy_boxsync_home.filter(|p| !p.as_os_str().is_empty()) {
            val
        } else {
            let home = env_home
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;

            if let Some(appimage_path) = appimage.filter(|p| !p.as_os_str().is_empty()) {
                if is_portable_appimage_home(&appimage_path, &home, real_user_home) {
                    home
                } else {
                    home.join(".local").join("share").join("openboxsync")
                }
            } else {
                home.join(".local").join("share").join("openboxsync")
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

    pub fn auth_mode_path(&self) -> PathBuf {
        self.auth_dir().join("auth_mode.json")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    pub fn log_file_path(&self) -> PathBuf {
        self.logs_dir().join("openboxsync.log")
    }

    pub fn log_backup_path(&self) -> PathBuf {
        self.logs_dir().join("openboxsync.log.1")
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

    /// Default zero-at-rest hydration cache directory (`<state_root>/hydration-cache`).
    pub fn default_hydration_cache_dir(&self) -> PathBuf {
        self.root.join("hydration-cache")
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
    ensure_dir_0700_with_policy(dir, true)
}

/// Creates `dir` and sets `0700` permissions on Unix. When `strict_permissions` is `false`
/// (for user-chosen external cache directories on `exFAT`/`NTFS`/`FUSE`), `EPERM`/`EOPNOTSUPP`
/// on `chmod` is tolerated; inside `<state_root>` (`strict_permissions == true`) it is enforced.
pub fn ensure_dir_0700_with_policy(dir: &Path, strict_permissions: bool) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    apply_file_permissions_with(0o700, strict_permissions, |m| {
        fs::set_permissions(dir, fs::Permissions::from_mode(m))
    })?;
    #[cfg(not(unix))]
    let _ = strict_permissions;
    Ok(())
}

/// Atomically writes `bytes` to `path` via a sibling temporary file with strict `0600` permissions on Unix.
/// Strictly enforced inside `.AppImage.home` (fails if `chmod 0600` is rejected).
pub fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;
    ensure_dir_0700(parent)?;
    write_file_atomic_in_existing_dir(parent, path, bytes, 0o600, true)
}

/// Atomically writes `bytes` to `path` via a sibling temporary file without altering `parent` permissions.
/// Used outside `.AppImage.home` (e.g. `.openboxsync-root` on `exFAT`/`NTFS`/`FUSE` drives and `.desktop` entries),
/// tolerating `EPERM`/`EOPNOTSUPP` when the host filesystem does not support POSIX `chmod`.
pub fn write_file_atomic_preserve_dir(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;
    fs::create_dir_all(parent)?;
    write_file_atomic_in_existing_dir(parent, path, bytes, mode, false)
}

/// Returns `true` if `err` is a non-POSIX filesystem `chmod` rejection (`EPERM`, `EOPNOTSUPP`,
/// `ENOTSUP`, or `ENOSYS`) commonly returned on `exFAT`, `vfat`, `NTFS`, or `FUSE` mounts.
pub fn is_ignorable_external_chmod_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        if let Some(code) = err.raw_os_error() {
            return code == libc::EPERM
                || code == libc::EOPNOTSUPP
                || code == libc::ENOTSUP
                || code == libc::ENOSYS;
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

pub(crate) fn apply_file_permissions_with<F>(
    mode: u32,
    strict_permissions: bool,
    set_perm: F,
) -> io::Result<()>
where
    F: FnOnce(u32) -> io::Result<()>,
{
    match set_perm(mode) {
        Ok(()) => Ok(()),
        Err(err) if !strict_permissions && is_ignorable_external_chmod_error(&err) => Ok(()),
        Err(err) => Err(err),
    }
}

fn write_file_atomic_in_existing_dir(
    parent: &Path,
    path: &Path,
    bytes: &[u8],
    mode: u32,
    strict_permissions: bool,
) -> io::Result<()> {
    let mut suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut suffix);
    let tmp_name = format!(
        ".{}.tmp.{}.{:016x}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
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
        apply_file_permissions_with(mode, strict_permissions, |m| {
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m))
        })?;
        #[cfg(not(unix))]
        let _ = strict_permissions;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

const APPIMAGE_STRIP_ENV_KEYS: &[&str] = &["APPDIR", "APPIMAGE", "OWD", "ARGV0", "LD_LIBRARY_PATH"];

const APPDIR_DEPENDENT_ENV_KEYS: &[&str] = &[
    "QT_PLUGIN_PATH",
    "GSETTINGS_SCHEMA_DIR",
    "GIO_MODULE_DIR",
    "PERLLIB",
    "PYTHONHOME",
    "PYTHONPATH",
];

fn normalize_lexical(path: &Path) -> PathBuf {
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

fn path_equal_or_inside_lexical(candidate: &Path, container: &Path) -> bool {
    if candidate.as_os_str().is_empty() || container.as_os_str().is_empty() {
        return false;
    }
    let norm_cand = normalize_lexical(candidate);
    let norm_cont = normalize_lexical(container);
    norm_cand == norm_cont || norm_cand.starts_with(&norm_cont)
}

fn has_portable_appimage_dir_component(path: &Path) -> bool {
    path.components().any(|comp| {
        comp.as_os_str()
            .to_str()
            .is_some_and(|s| s.ends_with(".AppImage.home") || s.ends_with(".AppImage.config"))
    })
}

fn is_polluted_host_path(
    candidate: &Path,
    state_root: Option<&Path>,
    portable_env_home: Option<&Path>,
    appdir: Option<&Path>,
) -> bool {
    has_portable_appimage_dir_component(candidate)
        || state_root.is_some_and(|sr| path_equal_or_inside_lexical(candidate, sr))
        || portable_env_home.is_some_and(|ph| path_equal_or_inside_lexical(candidate, ph))
        || appdir.is_some_and(|ad| path_equal_or_inside_lexical(candidate, ad))
}

/// Restores `HOME` to the real `/etc/passwd` user home and strips AppImage runtime overrides
/// (`APPDIR`, `APPIMAGE`, `OWD`, `ARGV0`, `LD_LIBRARY_PATH`) plus any `.AppImage.home`-pointed
/// `XDG_*` variables on `cmd` before spawning external host desktop tools (`xdg-open`, `kdialog`, `zenity`).
pub fn sanitize_host_command_env(
    cmd: &mut Command,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
) {
    sanitize_host_command_env_from_vars(cmd, env::vars_os(), real_home, state_root);
}

/// Deterministic variant of [`sanitize_host_command_env`] accepting an explicit environment snapshot.
pub fn sanitize_host_command_env_from_vars<I, K, V>(
    cmd: &mut Command,
    env_vars: I,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
) where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    let snapshot: Vec<(OsString, OsString)> = env_vars
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();

    let portable_env_home: Option<PathBuf> = snapshot
        .iter()
        .find(|(k, _)| k == OsStr::new("HOME"))
        .map(|(_, v)| PathBuf::from(v))
        .filter(|h| {
            !h.as_os_str().is_empty()
                && normalize_trailing_slash(h) != normalize_trailing_slash(real_home.path())
        });

    let appdir: Option<PathBuf> = snapshot
        .iter()
        .find(|(k, _)| k == OsStr::new("APPDIR"))
        .map(|(_, v)| PathBuf::from(v))
        .filter(|p| !p.as_os_str().is_empty());

    cmd.env("HOME", real_home.path());
    for key in APPIMAGE_STRIP_ENV_KEYS {
        cmd.env_remove(key);
    }

    for (key, val) in &snapshot {
        let Some(key_str) = key.to_str() else {
            continue;
        };

        if key_str == "XDG_DATA_DIRS" || key_str == "XDG_CONFIG_DIRS" {
            let val_lossy = val.to_string_lossy();
            let segments: Vec<&str> = val_lossy.split(':').filter(|s| !s.is_empty()).collect();
            let clean_segments: Vec<&str> = segments
                .iter()
                .copied()
                .filter(|seg| {
                    !is_polluted_host_path(
                        Path::new(seg),
                        state_root,
                        portable_env_home.as_deref(),
                        appdir.as_deref(),
                    )
                })
                .collect();
            if clean_segments.len() != segments.len() {
                if clean_segments.is_empty() {
                    cmd.env_remove(key);
                } else {
                    cmd.env(key, clean_segments.join(":"));
                }
            }
            continue;
        }

        if key_str.starts_with("XDG_") {
            let candidate = Path::new(val);
            if is_polluted_host_path(
                candidate,
                state_root,
                portable_env_home.as_deref(),
                appdir.as_deref(),
            ) {
                cmd.env_remove(key);
            }
            continue;
        }

        if APPDIR_DEPENDENT_ENV_KEYS.contains(&key_str) {
            let val_lossy = val.to_string_lossy();
            let segments: Vec<&str> = val_lossy.split(':').filter(|s| !s.is_empty()).collect();
            let clean_segments: Vec<&str> = segments
                .iter()
                .copied()
                .filter(|seg| {
                    !is_polluted_host_path(
                        Path::new(seg),
                        state_root,
                        portable_env_home.as_deref(),
                        appdir.as_deref(),
                    )
                })
                .collect();
            if clean_segments.len() != segments.len() {
                if clean_segments.is_empty() {
                    cmd.env_remove(key);
                } else {
                    cmd.env(key, clean_segments.join(":"));
                }
            }
        }
    }
}

/// Spawns `xdg-open <url>` on the host desktop with a sanitized `RealUserHome` environment
/// and reaps the child asynchronously on a helper thread so no zombie process remains.
pub fn open_url_on_host(url: &str, state_root: Option<&Path>) -> io::Result<()> {
    let real_home = RealUserHome::resolve()?;
    let mut cmd = Command::new("xdg-open");
    sanitize_host_command_env(&mut cmd, &real_home, state_root);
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
        assert_eq!(
            paths.auth_mode_path(),
            paths.auth_dir().join("auth_mode.json")
        );
        assert_eq!(
            paths.log_file_path(),
            paths.logs_dir().join("openboxsync.log")
        );
        assert_eq!(
            paths.log_backup_path(),
            paths.logs_dir().join("openboxsync.log.1")
        );
        assert_eq!(
            paths.default_hydration_cache_dir(),
            paths.root().join("hydration-cache")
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
            real.default_non_portable_state_root(),
            real.path().join(".local").join("share").join("openboxsync")
        );
        assert_eq!(
            real.autostart_desktop_path(),
            real.path()
                .join(".config")
                .join("autostart")
                .join("openboxsync.desktop")
        );
        assert_eq!(
            real.application_desktop_path(),
            real.path()
                .join(".local")
                .join("share")
                .join("applications")
                .join("openboxsync.desktop")
        );
    }

    #[test]
    fn test_resolve_with_env_priority_boxsync_fallback_and_appimage_portable_detection() {
        let real = Path::new("/home/alice");

        // 1. Explicit --home wins over everything
        let p1 = AppPaths::resolve_with_env(
            Some(PathBuf::from("/tmp/explicit")),
            Some(PathBuf::from("/tmp/openboxsync-home")),
            Some(PathBuf::from("/tmp/boxsync-home")),
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage")),
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage.home")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p1.root(), Path::new("/tmp/explicit"));

        // 2a. OPENBOXSYNC_HOME wins over legacy BOXSYNC_HOME and APPIMAGE / HOME
        let p2 = AppPaths::resolve_with_env(
            None,
            Some(PathBuf::from("/tmp/openboxsync-home")),
            Some(PathBuf::from("/tmp/legacy-boxsync-home")),
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage")),
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage.home")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p2.root(), Path::new("/tmp/openboxsync-home"));

        // 2b. Legacy BOXSYNC_HOME fallback works when OPENBOXSYNC_HOME is unset or empty
        let p2_legacy = AppPaths::resolve_with_env(
            Some(PathBuf::new()),
            Some(PathBuf::new()),
            Some(PathBuf::from("/tmp/legacy-boxsync-home")),
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage")),
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage.home")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p2_legacy.root(), Path::new("/tmp/legacy-boxsync-home"));

        // 3a. Portable AppImage (.AppImage.home overrides $HOME) -> uses $HOME directly
        let p3 = AppPaths::resolve_with_env(
            None,
            None,
            None,
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage")),
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage.home")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p3.root(), Path::new("/opt/OpenBoxSync.AppImage.home"));

        // 3b. Non-portable AppImage ($HOME == real user home) -> uses ~/.local/share/openboxsync
        let p4 = AppPaths::resolve_with_env(
            None,
            None,
            None,
            Some(PathBuf::from("/opt/OpenBoxSync.AppImage")),
            Some(PathBuf::from("/home/alice")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p4.root(), Path::new("/home/alice/.local/share/openboxsync"));

        // 4. Standard binary without APPIMAGE -> uses ~/.local/share/openboxsync
        let p5 = AppPaths::resolve_with_env(
            None,
            None,
            None,
            None,
            Some(PathBuf::from("/home/alice")),
            Some(real),
        )
        .unwrap();
        assert_eq!(p5.root(), Path::new("/home/alice/.local/share/openboxsync"));
    }

    #[test]
    fn test_sanitize_host_command_env_restores_real_home_and_strips_appimage_pollution() {
        let tmp = TempDir::new().unwrap();
        let real_home = RealUserHome::from_path(tmp.path().join("real-alice"));
        fs::create_dir_all(real_home.path()).unwrap();
        let portable_home = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
        let appdir = tmp.path().join("mount_OpenBo123");

        let mut cmd = Command::new("/usr/bin/env");
        cmd.env("HOME", &portable_home)
            .env("APPIMAGE", "/opt/OpenBoxSync-x86_64.AppImage")
            .env("APPDIR", &appdir)
            .env("OWD", "/tmp")
            .env("ARGV0", "./OpenBoxSync-x86_64.AppImage")
            .env("LD_LIBRARY_PATH", format!("{}/usr/lib", appdir.display()))
            .env("XDG_CONFIG_HOME", portable_home.join(".config"))
            .env("XDG_CACHE_HOME", portable_home.join(".cache"))
            .env(
                "XDG_DATA_HOME",
                "/opt/OpenBoxSync-x86_64.AppImage.config/data",
            )
            .env(
                "XDG_DATA_DIRS",
                format!("{}/usr/share:/usr/local/share:/usr/share", appdir.display()),
            )
            .env(
                "QT_PLUGIN_PATH",
                format!("{}/usr/plugins", appdir.display()),
            )
            .env("XDG_RUNTIME_DIR", "/run/user/1000")
            .env("XDG_CURRENT_DESKTOP", "KDE")
            .env("WAYLAND_DISPLAY", "wayland-0");

        let synthetic_env = vec![
            ("HOME".to_string(), portable_home.display().to_string()),
            (
                "APPIMAGE".to_string(),
                "/opt/OpenBoxSync-x86_64.AppImage".to_string(),
            ),
            ("APPDIR".to_string(), appdir.display().to_string()),
            ("OWD".to_string(), "/tmp".to_string()),
            (
                "ARGV0".to_string(),
                "./OpenBoxSync-x86_64.AppImage".to_string(),
            ),
            (
                "LD_LIBRARY_PATH".to_string(),
                format!("{}/usr/lib", appdir.display()),
            ),
            (
                "XDG_CONFIG_HOME".to_string(),
                portable_home.join(".config").display().to_string(),
            ),
            (
                "XDG_CACHE_HOME".to_string(),
                portable_home.join(".cache").display().to_string(),
            ),
            (
                "XDG_DATA_HOME".to_string(),
                "/opt/OpenBoxSync-x86_64.AppImage.config/data".to_string(),
            ),
            (
                "XDG_DATA_DIRS".to_string(),
                format!("{}/usr/share:/usr/local/share:/usr/share", appdir.display()),
            ),
            (
                "QT_PLUGIN_PATH".to_string(),
                format!("{}/usr/plugins", appdir.display()),
            ),
            ("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string()),
            ("XDG_CURRENT_DESKTOP".to_string(), "KDE".to_string()),
            ("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()),
        ];

        sanitize_host_command_env_from_vars(
            &mut cmd,
            synthetic_env,
            &real_home,
            Some(&portable_home),
        );

        let out = cmd.output().unwrap();
        assert!(out.status.success());
        let child_env: std::collections::HashMap<String, String> =
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();

        assert_eq!(
            child_env.get("HOME").map(String::as_str),
            Some(real_home.path().to_str().unwrap())
        );
        for stripped in [
            "APPIMAGE",
            "APPDIR",
            "OWD",
            "ARGV0",
            "LD_LIBRARY_PATH",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "QT_PLUGIN_PATH",
        ] {
            assert!(
                !child_env.contains_key(stripped),
                "expected {stripped} to be stripped from host subprocess env"
            );
        }
        assert_eq!(
            child_env.get("XDG_DATA_DIRS").map(String::as_str),
            Some("/usr/local/share:/usr/share")
        );
        assert_eq!(
            child_env.get("XDG_RUNTIME_DIR").map(String::as_str),
            Some("/run/user/1000")
        );
        assert_eq!(
            child_env.get("XDG_CURRENT_DESKTOP").map(String::as_str),
            Some("KDE")
        );
        assert_eq!(
            child_env.get("WAYLAND_DISPLAY").map(String::as_str),
            Some("wayland-0")
        );

        // In standard non-portable mode (HOME == real_home), user's real XDG_CONFIG_HOME is preserved.
        let custom_xdg_cfg = real_home.path().join(".custom-xdg-config");
        let mut std_cmd = Command::new("/usr/bin/env");
        std_cmd
            .env("HOME", real_home.path())
            .env("XDG_CONFIG_HOME", &custom_xdg_cfg);
        sanitize_host_command_env_from_vars(
            &mut std_cmd,
            vec![
                ("HOME".to_string(), real_home.path().display().to_string()),
                (
                    "XDG_CONFIG_HOME".to_string(),
                    custom_xdg_cfg.display().to_string(),
                ),
            ],
            &real_home,
            Some(&real_home.default_non_portable_state_root()),
        );
        let std_out = std_cmd.output().unwrap();
        let std_map: std::collections::HashMap<String, String> =
            String::from_utf8_lossy(&std_out.stdout)
                .lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert_eq!(
            std_map.get("XDG_CONFIG_HOME").map(String::as_str),
            Some(custom_xdg_cfg.to_str().unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_external_chmod_tolerates_eperm_and_eopnotsupp_while_strict_0600_enforces() {
        for ignorable_errno in [libc::EPERM, libc::EOPNOTSUPP, libc::ENOTSUP, libc::ENOSYS] {
            let err = io::Error::from_raw_os_error(ignorable_errno);
            assert!(
                is_ignorable_external_chmod_error(&err),
                "errno {ignorable_errno} must be treated as ignorable on external non-POSIX mounts"
            );
            // Non-strict (outside .AppImage.home, e.g. exFAT/NTFS/FUSE .openboxsync-root) tolerates it:
            assert!(apply_file_permissions_with(0o600, false, |_| {
                Err(io::Error::from_raw_os_error(ignorable_errno))
            })
            .is_ok());
            // Strict (inside .AppImage.home) NEVER ignores chmod failures:
            assert!(apply_file_permissions_with(0o600, true, |_| {
                Err(io::Error::from_raw_os_error(ignorable_errno))
            })
            .is_err());
        }

        for fatal_errno in [libc::EACCES, libc::EROFS, libc::ENOENT] {
            let err = io::Error::from_raw_os_error(fatal_errno);
            assert!(!is_ignorable_external_chmod_error(&err));
            assert!(apply_file_permissions_with(0o600, false, |_| {
                Err(io::Error::from_raw_os_error(fatal_errno))
            })
            .is_err());
        }
    }
}
