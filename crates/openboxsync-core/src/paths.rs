use crate::platform::{
    apply_owner_only_dir_acl, configure_detached_command, daemon_binary_name,
    default_non_portable_state_root_for, default_system_state_root_path, open_url_on_host_platform,
    protect_secret_bytes, rename_with_lock_retry, resolve_real_user_home_path,
    unprotect_secret_bytes,
};
#[cfg(windows)]
use crate::platform::{apply_owner_only_file_acl, detect_portable_exe_home_dir};
use rand::RngCore;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;

/// Environment variable that explicitly opts into allowing OpenBoxSync to run as `root` (`uid 0`),
/// intended strictly for isolated containers or specialized non-desktop setups.
pub const ALLOW_ROOT_ENV_VAR: &str = "OPENBOXSYNC_ALLOW_ROOT";

/// Environment variable that forces headless server/SSH operation (`1` / `true` / `yes`),
/// disabling system tray D-Bus registration, desktop notifications, and automatic `--ui` launches.
pub const HEADLESS_ENV_VAR: &str = "OPENBOXSYNC_HEADLESS";

/// Environment variable selecting the isolated system backup service profile (`/var/lib/openboxsync`).
pub const SYSTEM_MODE_ENV_VAR: &str = "OPENBOXSYNC_SYSTEM";

/// Default state directory for the dedicated multi-user system backup service (`--system`).
pub const DEFAULT_SYSTEM_STATE_ROOT: &str = "/var/lib/openboxsync";

/// Read-only sanitized status snapshot written (`0644`) inside `<state_root>/public-status.json`
/// when `--system` mode is active so unprivileged desktop UI sessions can inspect backup health
/// without accessing `0600` credentials, SQLite, or `run.sock`.
pub const PUBLIC_SYSTEM_STATUS_FILENAME: &str = "public-status.json";

/// Optional opt-in Prometheus/OpenMetrics textfile snapshot written (`0644`) inside
/// `<state_root>/public-metrics.prom` when `--system` metrics export is enabled.
pub const PUBLIC_SYSTEM_METRICS_FILENAME: &str = "public-metrics.prom";

fn parse_env_truthy(raw: Option<&str>) -> Option<bool> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "1"
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
    {
        Some(true)
    } else if trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else {
        None
    }
}

/// Pure, deterministic check for headless operation:
/// 1. Explicit `--headless` CLI flag (`explicit_flag == true`) always enables headless mode.
/// 2. `OPENBOXSYNC_HEADLESS=1|true|yes|on` forces headless mode (while `=0|false` defers to display presence).
/// 3. Automatically enables headless mode whenever both `DISPLAY` and `WAYLAND_DISPLAY` are unset or empty.
pub fn is_headless_environment_with(
    explicit_flag: bool,
    headless_env: Option<&str>,
    display: Option<&OsStr>,
    wayland_display: Option<&OsStr>,
) -> bool {
    if explicit_flag {
        return true;
    }
    if parse_env_truthy(headless_env) == Some(true) {
        return true;
    }
    let has_display =
        display.is_some_and(|v| !v.is_empty()) || wayland_display.is_some_and(|v| !v.is_empty());
    !has_display
}

/// Returns `true` when OpenBoxSync should run in headless mode (no tray, no notifications, no GUI spawns).
pub fn is_headless_environment(explicit_flag: bool) -> bool {
    let headless_env = env::var(HEADLESS_ENV_VAR).ok();
    #[cfg(windows)]
    {
        explicit_flag || parse_env_truthy(headless_env.as_deref()) == Some(true)
    }
    #[cfg(not(windows))]
    {
        let display = env::var_os("DISPLAY");
        let wayland = env::var_os("WAYLAND_DISPLAY");
        is_headless_environment_with(
            explicit_flag,
            headless_env.as_deref(),
            display.as_deref(),
            wayland.as_deref(),
        )
    }
}

/// Pure, deterministic check for graphical desktop display availability given explicit display
/// environment values (used on Unix; on Windows `!headless_mode` determines availability).
pub fn has_graphical_display_with(
    headless_mode: bool,
    display: Option<&OsStr>,
    wayland_display: Option<&OsStr>,
) -> bool {
    if headless_mode {
        return false;
    }
    #[cfg(windows)]
    {
        let _ = (display, wayland_display);
        true
    }
    #[cfg(not(windows))]
    {
        display.is_some_and(|v| !v.is_empty()) || wayland_display.is_some_and(|v| !v.is_empty())
    }
}

/// Returns `true` when a graphical desktop session is available and `headless_mode` is `false`.
pub fn has_graphical_display(headless_mode: bool) -> bool {
    #[cfg(windows)]
    {
        !headless_mode
    }
    #[cfg(not(windows))]
    {
        let display = env::var_os("DISPLAY");
        let wayland = env::var_os("WAYLAND_DISPLAY");
        has_graphical_display_with(headless_mode, display.as_deref(), wayland.as_deref())
    }
}

/// Pure check for `--system` multi-user backup profile (`--system` or `OPENBOXSYNC_SYSTEM=1`).
pub fn is_system_mode_enabled_with(explicit_flag: bool, system_env: Option<&str>) -> bool {
    explicit_flag || parse_env_truthy(system_env) == Some(true)
}

/// Returns `true` when `--system` service mode is active.
pub fn is_system_mode_enabled(explicit_flag: bool) -> bool {
    let sys_env = env::var(SYSTEM_MODE_ENV_VAR).ok();
    is_system_mode_enabled_with(explicit_flag, sys_env.as_deref())
}

/// Real OS user home directory resolved from `/etc/passwd` (`getpwuid_r`),
/// bypassing `$HOME` so `.AppImage.home` overrides never bury synced data inside `.AppImage.home`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealUserHome(PathBuf);

impl RealUserHome {
    /// Resolves the real user's home directory strictly from `/etc/passwd` on Unix or
    /// `SHGetKnownFolderPath(FOLDERID_Profile)` / `%USERPROFILE%` on Windows.
    pub fn resolve() -> io::Result<Self> {
        resolve_real_user_home_path().map(Self)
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

    /// Default standard-mode (non-portable) state directory (`~/.local/share/openboxsync` on Unix,
    /// `%LOCALAPPDATA%\OpenBoxSync` on Windows).
    pub fn default_non_portable_state_root(&self) -> PathBuf {
        default_non_portable_state_root_for(&self.0)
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

    /// Real user's `systemd --user` unit directory (`~/.config/systemd/user`).
    pub fn systemd_user_dir(&self) -> PathBuf {
        self.0.join(".config").join("systemd").join("user")
    }

    /// Real user's `systemd --user` service unit (`~/.config/systemd/user/openboxsync.service`).
    pub fn systemd_user_service_path(&self) -> PathBuf {
        self.systemd_user_dir().join("openboxsync.service")
    }

    /// Real user's companion `systemd --user` watchdog service unit (`openboxsync-watchdog.service`).
    pub fn systemd_user_watchdog_service_path(&self) -> PathBuf {
        self.systemd_user_dir().join("openboxsync-watchdog.service")
    }

    /// Real user's companion `systemd --user` watchdog timer unit (`openboxsync-watchdog.timer`).
    pub fn systemd_user_watchdog_timer_path(&self) -> PathBuf {
        self.systemd_user_dir().join("openboxsync-watchdog.timer")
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
        Self::resolve_for_mode(home_override, is_system_mode_enabled(false))
    }

    /// Resolves `AppPaths` honoring `--system` (`/var/lib/openboxsync`) when `system_mode` is `true`
    /// and neither `home_override` nor `OPENBOXSYNC_HOME` was explicitly specified.
    pub fn resolve_for_mode(home_override: Option<PathBuf>, system_mode: bool) -> io::Result<Self> {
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
            .or_else(|| env::var_os("USERPROFILE"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let real_home = RealUserHome::resolve().ok();

        #[cfg(windows)]
        if home_override
            .as_deref()
            .is_none_or(|p| p.as_os_str().is_empty())
            && openboxsync_home
                .as_deref()
                .is_none_or(|p| p.as_os_str().is_empty())
            && !system_mode
            && legacy_boxsync_home
                .as_deref()
                .is_none_or(|p| p.as_os_str().is_empty())
        {
            if let Ok(exe) = env::current_exe() {
                if let Some(portable_home) = detect_portable_exe_home_dir(&exe) {
                    return Ok(Self {
                        root: portable_home,
                    });
                }
            }
            if let Some(ref rh) = real_home {
                return Ok(Self {
                    root: rh.default_non_portable_state_root(),
                });
            }
        }

        Self::resolve_with_env_and_system(
            home_override,
            openboxsync_home,
            legacy_boxsync_home,
            appimage,
            env_home,
            real_home.as_ref().map(|h| h.path()),
            system_mode,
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
        Self::resolve_with_env_and_system(
            home_override,
            openboxsync_home,
            legacy_boxsync_home,
            appimage,
            env_home,
            real_user_home,
            false,
        )
    }

    /// Pure resolution helper supporting `--system` profile selection.
    pub fn resolve_with_env_and_system(
        home_override: Option<PathBuf>,
        openboxsync_home: Option<PathBuf>,
        legacy_boxsync_home: Option<PathBuf>,
        appimage: Option<PathBuf>,
        env_home: Option<PathBuf>,
        real_user_home: Option<&Path>,
        system_mode: bool,
    ) -> io::Result<Self> {
        let root = if let Some(dir) = home_override.filter(|p| !p.as_os_str().is_empty()) {
            dir
        } else if let Some(val) = openboxsync_home.filter(|p| !p.as_os_str().is_empty()) {
            val
        } else if system_mode {
            default_system_state_root_path()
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

    pub fn ccg_config_path(&self) -> PathBuf {
        self.auth_dir().join("ccg_config.json")
    }

    pub fn ccg_tokens_path(&self) -> PathBuf {
        self.auth_dir().join("ccg_tokens.json")
    }

    pub fn jwt_config_path(&self) -> PathBuf {
        self.auth_dir().join("jwt_config.json")
    }

    pub fn jwt_tokens_path(&self) -> PathBuf {
        self.auth_dir().join("jwt_tokens.json")
    }

    pub fn auth_mode_path(&self) -> PathBuf {
        self.auth_dir().join("auth_mode.json")
    }

    /// Protected alert-email configuration and transport credentials (`<state_root>/auth/alert_email.json`).
    /// Always stored with `0600` permissions on Unix (owner-only NTFS ACL + optional DPAPI on Windows).
    pub fn alert_email_config_path(&self) -> PathBuf {
        self.auth_dir().join("alert_email.json")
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

    /// Edits of online-only files whose names were lost with the records about them.
    pub fn recovered_edits_dir(&self) -> PathBuf {
        self.root.join("recovered edits")
    }

    /// Locked by the running program from its first step to its last.
    pub fn run_lock_path(&self) -> PathBuf {
        self.root.join("run.lock")
    }

    pub fn socket_path(&self) -> PathBuf {
        self.root.join("run.sock")
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Detached `0700` directory storing root markers for `BackupUploadOnly` roots so OpenBoxSync
    /// never writes `.openboxsync-root` inside read-only multi-user source directories.
    pub fn backup_markers_dir(&self) -> PathBuf {
        self.root.join("backup-markers")
    }

    /// Sanitized read-only status snapshot (`0644`) written when `--system` mode is active.
    pub fn public_status_path(&self) -> PathBuf {
        self.root.join(PUBLIC_SYSTEM_STATUS_FILENAME)
    }

    /// Default path for the opt-in Prometheus/OpenMetrics textfile snapshot (`0644`).
    pub fn public_metrics_path(&self) -> PathBuf {
        self.root.join(PUBLIC_SYSTEM_METRICS_FILENAME)
    }

    /// Default zero-at-rest hydration cache directory (`<state_root>/hydration-cache`).
    pub fn default_hydration_cache_dir(&self) -> PathBuf {
        self.root.join("hydration-cache")
    }

    /// Ensures the state root, `auth`, `logs`, and `tmp` directories exist with `0700` permissions on Unix.
    pub fn ensure_dirs(&self) -> io::Result<()> {
        self.ensure_dirs_for_mode(false)
    }

    /// Ensures state directories exist. When `system_mode` is `true`, `<state_root>` uses `0755`
    /// so unprivileged desktop sessions can read `public-status.json` (`0644`), while `auth/`,
    /// `logs/`, `tmp/`, `backup-markers/`, `state.sqlite`, and `run.sock` remain strictly `0700`/`0600`.
    pub fn ensure_dirs_for_mode(&self, system_mode: bool) -> io::Result<()> {
        if system_mode {
            fs::create_dir_all(&self.root)?;
            #[cfg(unix)]
            apply_file_permissions_with(0o755, false, |m| {
                fs::set_permissions(&self.root, fs::Permissions::from_mode(m))
            })?;
        } else {
            ensure_dir_0700(&self.root)?;
        }
        ensure_dir_0700(&self.auth_dir())?;
        ensure_dir_0700(&self.logs_dir())?;
        ensure_dir_0700(&self.tmp_dir())?;
        ensure_dir_0700(&self.backup_markers_dir())?;
        Ok(())
    }
}

fn is_same_home_directory(a: &Path, b: &Path) -> bool {
    if normalize_trailing_slash(a) == normalize_trailing_slash(b) {
        return true;
    }
    // Handle symlinked `/home <-> /var/home` layouts (e.g. Fedora Silverblue / Kinoite / ostree)
    // so `$HOME=/home/alice` with `/etc/passwd` `/var/home/alice` never falsely triggers portable mode.
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn is_portable_appimage_home(
    appimage_path: &Path,
    env_home: &Path,
    real_user_home: Option<&Path>,
) -> bool {
    if let Some(real_home) = real_user_home {
        if !is_same_home_directory(env_home, real_home) {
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
    apply_owner_only_dir_acl(dir, strict_permissions)?;
    Ok(())
}

/// Atomically writes `bytes` to `path` via a sibling temporary file with owner-only permissions
/// (`0600` on Unix, owner-only NTFS DACL on Windows).
/// Strictly enforced inside `.AppImage.home` / `<exe>.home`.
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

/// Atomically writes auth/credential secret `plaintext` to `path` with owner-only permissions
/// (`0600` on Unix; NTFS owner-only ACL + optional DPAPI `CryptProtectData` envelope on Windows).
pub fn write_secret_file_atomic(path: &Path, plaintext: &[u8]) -> io::Result<()> {
    let protected = protect_secret_bytes(plaintext)?;
    write_file_atomic_0600(path, &protected)
}

/// Writes over an existing secret file. This works on a full disk, where a new file has no room,
/// but being killed in the middle damages the file: only for content that is worthless by now.
pub fn overwrite_secret_file(path: &Path, plaintext: &[u8]) -> io::Result<()> {
    let protected = protect_secret_bytes(plaintext)?;
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all(&protected)?;
    file.set_len(protected.len() as u64)?;
    file.sync_all()
}

/// Reads an auth/credential secret file written by [`write_secret_file_atomic`], transparently
/// unwrapping Windows DPAPI envelopes when present while accepting plaintext JSON as well.
pub fn read_secret_file(path: &Path) -> io::Result<Vec<u8>> {
    let stored = fs::read(path)?;
    unprotect_secret_bytes(&stored)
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

#[cfg(unix)]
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
        // Close handle before applying ACL / renaming so Windows never fails with sharing violation.
        drop(file);
        #[cfg(unix)]
        apply_file_permissions_with(mode, strict_permissions, |m| {
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m))
        })?;
        #[cfg(not(unix))]
        if mode == 0o600 {
            apply_owner_only_file_acl(&tmp_path, strict_permissions)?;
        }
        rename_with_lock_retry(&tmp_path, path)?;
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
        .filter(|h| !h.as_os_str().is_empty() && !is_same_home_directory(h, real_home.path()));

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

/// Opens `url` (or a local folder path) in the host desktop's default browser / file manager
/// (`xdg-open` with sanitized `RealUserHome` env on Unix; `ShellExecuteW` on Windows).
pub fn open_url_on_host(url: &str, state_root: Option<&Path>) -> io::Result<()> {
    let real_home = RealUserHome::resolve()?;
    open_url_on_host_platform(url, &real_home, state_root)
}

/// Pure, testable check ensuring OpenBoxSync is not accidentally invoked as `root` (`euid == 0`).
///
/// Running as `root` resolves `/root/.local/share/openboxsync` instead of the user's configuration
/// (or creates `root:root` `0600`/`0700` files inside `.AppImage.home` and sync folders, locking
/// the desktop user out). Setting `OPENBOXSYNC_ALLOW_ROOT=1` explicitly overrides this guard.
pub fn check_not_running_as_root_with(
    euid: u32,
    allow_root_val: Option<&str>,
    sudo_user: Option<&str>,
) -> io::Result<()> {
    if euid != 0 {
        return Ok(());
    }
    let explicitly_allowed = allow_root_val
        .map(str::trim)
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if explicitly_allowed {
        return Ok(());
    }

    let user_hint = sudo_user
        .map(str::trim)
        .filter(|u| !u.is_empty() && *u != "root")
        .map(|u| format!(" (detected SUDO_USER={u}; run without sudo as `{u}`)"))
        .unwrap_or_default();

    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "Refusing to run OpenBoxSync as root (uid 0){user_hint}.\n\
             Running as root looks under /root instead of your regular user configuration and can \
             leave root-owned files inside .AppImage.home or your sync folders.\n\
             Exit your root shell (or drop sudo) and run OpenBoxSync as your regular user.\n\
             (To override in an isolated container, set {ALLOW_ROOT_ENV_VAR}=1.)"
        ),
    ))
}

/// Refuses to run OpenBoxSync when invoked with effective UID `0` on Unix unless
/// `OPENBOXSYNC_ALLOW_ROOT=1` is explicitly set.
pub fn ensure_not_running_as_root() -> io::Result<()> {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid()` is always safe and has no preconditions.
        let euid = unsafe { libc::geteuid() };
        let allow_root = env::var(ALLOW_ROOT_ENV_VAR).ok();
        let sudo_user = env::var("SUDO_USER").ok();
        check_not_running_as_root_with(euid, allow_root.as_deref(), sudo_user.as_deref())
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

/// Formats an actionable recovery hint when accessing `state_root` fails with `PermissionDenied`.
pub fn format_state_root_permission_hint(state_root: &Path) -> String {
    #[cfg(windows)]
    {
        format!(
            "Permission denied accessing OpenBoxSync state directory '{}'. \
             Check folder permissions in Properties -> Security, or if OpenBoxSync was \
             previously run as Administrator restore access with: \
             icacls \"{}\" /grant \"%USERNAME%:(OI)(CI)F\"",
            state_root.display(),
            state_root.display()
        )
    }
    #[cfg(not(windows))]
    {
        format!(
            "Permission denied accessing OpenBoxSync state directory '{}'. \
             If OpenBoxSync was previously run as root, restore ownership with: \
             sudo chown -R \"$USER:$USER\" \"{}\"",
            state_root.display(),
            state_root.display()
        )
    }
}

/// Returns an actionable error hint when an unprivileged user invokes an administrative
/// `--system` command against a root/`openboxsync`-owned state directory (such as
/// `/var/lib/openboxsync`).
pub fn format_system_admin_permission_hint(state_root: &Path) -> String {
    format!(
        "Administrator access is required to run this '--system' command against '{}'. \
         Re-run with sudo (for example: sudo openboxsync --system ...), or run \
         'openboxsync --system status' for the read-only public status view.",
        state_root.display()
    )
}

/// Resolved target executable for launching the background `openboxsync` daemon process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonLaunchExecutable {
    pub program: PathBuf,
    /// `true` when `program` is an outer `.AppImage` bundle that should be invoked with a
    /// sanitized host environment so it mounts its own independent runtime independent of the UI.
    pub is_appimage: bool,
}

/// Pure resolver for the executable that starts the background `openboxsync` daemon:
/// 1. `$APPIMAGE` when present and pointing to an existing file (so the detached daemon outlives
///    the `--ui` process's temporary `/tmp/.mount_*` mount cleanly).
/// 2. `$APPDIR/usr/bin/openboxsync` when present as a file.
/// 3. Sibling `openboxsync` next to `current_exe` (covering both `openboxsync` and `openboxsync-ui`).
/// 4. `PATH` fallback `"openboxsync"`.
pub fn resolve_daemon_executable_with(
    appimage_env: Option<&Path>,
    appdir_env: Option<&Path>,
    current_exe: Option<&Path>,
) -> DaemonLaunchExecutable {
    if let Some(appimage) = appimage_env.filter(|p| !p.as_os_str().is_empty() && p.is_file()) {
        return DaemonLaunchExecutable {
            program: appimage.to_path_buf(),
            is_appimage: true,
        };
    }

    if let Some(appdir) = appdir_env.filter(|p| !p.as_os_str().is_empty()) {
        let candidate = appdir.join("usr/bin/openboxsync");
        if candidate.is_file() {
            return DaemonLaunchExecutable {
                program: candidate,
                is_appimage: false,
            };
        }
    }

    let bin_name = daemon_binary_name();
    if let Some(exe) = current_exe {
        if let Some(dir) = exe.parent() {
            for candidate_name in [bin_name, "openboxsync"] {
                let sibling = dir.join(candidate_name);
                if sibling.is_file() {
                    return DaemonLaunchExecutable {
                        program: sibling,
                        is_appimage: false,
                    };
                }
            }
        }
        if matches!(
            exe.file_name().and_then(|n| n.to_str()),
            Some(n) if n == bin_name || n == "openboxsync"
        ) && exe.is_file()
        {
            return DaemonLaunchExecutable {
                program: exe.to_path_buf(),
                is_appimage: false,
            };
        }
    }

    DaemonLaunchExecutable {
        program: PathBuf::from(bin_name),
        is_appimage: false,
    }
}

/// Resolves the background `openboxsync` daemon executable for the current process.
pub fn resolve_daemon_executable() -> DaemonLaunchExecutable {
    let appimage = env::var_os("APPIMAGE").map(PathBuf::from);
    let appdir = env::var_os("APPDIR").map(PathBuf::from);
    let current_exe = env::current_exe().ok();
    resolve_daemon_executable_with(
        appimage.as_deref(),
        appdir.as_deref(),
        current_exe.as_deref(),
    )
}

/// Launch parameters for starting a detached background `openboxsync` daemon process.
#[derive(Debug, Clone)]
pub struct DetachedDaemonLaunch {
    pub state_root: PathBuf,
    pub api_base_url: String,
    pub upload_base_url: String,
    pub no_tray: bool,
    pub no_notifications: bool,
}

/// Builds the detached daemon `Command` using `target` and an explicit environment snapshot.
pub fn build_detached_daemon_command_with<I, K, V>(
    target: &DaemonLaunchExecutable,
    launch: &DetachedDaemonLaunch,
    env_vars: I,
    real_home: Option<&RealUserHome>,
) -> Command
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    let mut cmd = Command::new(&target.program);
    if target.is_appimage {
        if let Some(rh) = real_home {
            sanitize_host_command_env_from_vars(&mut cmd, env_vars, rh, Some(&launch.state_root));
        } else {
            for key in APPIMAGE_STRIP_ENV_KEYS {
                cmd.env_remove(key);
            }
        }
    }
    cmd.arg("--home")
        .arg(&launch.state_root)
        .arg("--no-ui-on-startup")
        .arg("--api-base-url")
        .arg(&launch.api_base_url)
        .arg("--upload-base-url")
        .arg(&launch.upload_base_url);
    if launch.no_tray {
        cmd.arg("--no-tray");
    }
    if launch.no_notifications {
        cmd.arg("--no-notifications");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

/// How the next run of the program was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonLaunch {
    /// As a process of its own, with this id.
    Process(u32),
    /// By the service manager, which first stops this process and then watches over the new one.
    ByServiceManager,
}

/// Spawns the background `openboxsync` daemon detached in its own session (`setsid()` on Unix)
/// and reaps the child handle on a background helper thread so closing the UI never terminates
/// the daemon and stopping the daemon never leaves a zombie process.
pub fn spawn_detached_daemon(launch: &DetachedDaemonLaunch) -> io::Result<DaemonLaunch> {
    let target = resolve_daemon_executable();
    spawn_detached_daemon_with_target(&target, launch, false)
}

/// Spawns `target` detached in its own session (`setsid()` on Unix), optionally opening `--ui`
/// immediately after startup (used after a confirmed in-place AppImage self-upgrade).
///
/// When launching an installed `.AppImage` inside a Linux desktop session (`DISPLAY` or
/// `WAYLAND_DISPLAY` present) where `systemd-run` is available, wraps the detached launch in an
/// XDG `app-openboxsync-*.scope` user unit so KDE Plasma System Monitor and Mission Center display
/// **OpenBoxSync** on their **Applications** page (falling back seamlessly to bare `setsid()`).
pub fn spawn_detached_daemon_with_target(
    target: &DaemonLaunchExecutable,
    launch: &DetachedDaemonLaunch,
    relaunch_ui_on_startup: bool,
) -> io::Result<DaemonLaunch> {
    spawn_detached_daemon_with_options(target, launch, relaunch_ui_on_startup, &[])
}

/// Spawns `target` detached with optional preserved CLI flags (`--headless`, `--log-format`,
/// `--debounce-ms`) and clean `systemd --user` service handoff (`KillMode=control-group` safe).
pub fn spawn_detached_daemon_with_options(
    target: &DaemonLaunchExecutable,
    launch: &DetachedDaemonLaunch,
    relaunch_ui_on_startup: bool,
    extra_args: &[String],
) -> io::Result<DaemonLaunch> {
    let real_home = RealUserHome::resolve().ok();

    #[cfg(target_os = "linux")]
    if try_handoff_systemd_user_service_restart(real_home.as_ref(), &launch.state_root) {
        return Ok(DaemonLaunch::ByServiceManager);
    }

    #[cfg(target_os = "linux")]
    if target.is_appimage && should_wrap_in_xdg_systemd_app_scope() {
        if let Ok(pid) = spawn_via_systemd_app_scope(
            target,
            launch,
            relaunch_ui_on_startup,
            extra_args,
            real_home.as_ref(),
        ) {
            return Ok(DaemonLaunch::Process(pid));
        }
    }

    let mut cmd = build_daemon_spawn_command(
        target,
        launch,
        relaunch_ui_on_startup,
        extra_args,
        env::vars_os(),
        real_home.as_ref(),
    );

    configure_detached_command(&mut cmd);

    let mut child = cmd.spawn()?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(DaemonLaunch::Process(pid))
}

#[cfg(target_os = "linux")]
fn parse_openboxsync_systemd_service_from_cgroup(cgroup_text: &str) -> Option<String> {
    for line in cgroup_text.lines() {
        let Some(cgroup_path) = line.rsplit(':').next().map(str::trim) else {
            continue;
        };
        let Some(leaf) = cgroup_path.rsplit('/').next().map(str::trim) else {
            continue;
        };
        // Strictly match when THIS process itself is inside an `openboxsync*.service` cgroup
        // (`openboxsync.service` or `openboxsync-desktop.service`), so isolated `--home` runs,
        // portable AppImage instances, and integration tests launched from desktop scopes never
        // hijack or restart an unrelated running user service.
        if leaf.starts_with("openboxsync") && leaf.ends_with(".service") {
            return Some(leaf.to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn detect_current_systemd_user_service_unit() -> Option<String> {
    let raw = fs::read_to_string("/proc/self/cgroup").ok()?;
    parse_openboxsync_systemd_service_from_cgroup(&raw)
}

#[cfg(target_os = "linux")]
fn try_handoff_systemd_user_service_restart(
    real_home: Option<&RealUserHome>,
    state_root: &Path,
) -> bool {
    if env::var_os("INVOCATION_ID").is_none_or(|v| v.is_empty()) {
        return false;
    }
    let Some(active_unit) = detect_current_systemd_user_service_unit() else {
        return false;
    };
    if !is_systemd_user_manager_alive(real_home, state_root) {
        return false;
    }
    let mut check = Command::new("systemctl");
    if let Some(rh) = real_home {
        sanitize_host_command_env_from_vars(&mut check, env::vars_os(), rh, Some(state_root));
    } else {
        for key in APPIMAGE_STRIP_ENV_KEYS {
            check.env_remove(key);
        }
    }
    let is_active = check
        .args(["--user", "is-active", "--quiet", active_unit.as_str()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !is_active {
        return false;
    }

    let mut restart = Command::new("systemd-run");
    if let Some(rh) = real_home {
        sanitize_host_command_env_from_vars(&mut restart, env::vars_os(), rh, Some(state_root));
    } else {
        for key in APPIMAGE_STRIP_ENV_KEYS {
            restart.env_remove(key);
        }
    }
    restart
        .args([
            "--user",
            "--quiet",
            "--collect",
            "--",
            "systemctl",
            "--user",
            "restart",
            active_unit.as_str(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Only until the request is accepted. It would die with this process otherwise.
    restart.status().is_ok_and(|status| status.success())
}

fn build_daemon_spawn_command<I, K, V>(
    target: &DaemonLaunchExecutable,
    launch: &DetachedDaemonLaunch,
    relaunch_ui_on_startup: bool,
    extra_args: &[String],
    env_vars: I,
    real_home: Option<&RealUserHome>,
) -> Command
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    if !relaunch_ui_on_startup && extra_args.is_empty() {
        return build_detached_daemon_command_with(target, launch, env_vars, real_home);
    }
    let mut c = Command::new(&target.program);
    if target.is_appimage {
        if let Some(rh) = real_home {
            sanitize_host_command_env_from_vars(&mut c, env_vars, rh, Some(&launch.state_root));
        } else {
            for key in APPIMAGE_STRIP_ENV_KEYS {
                c.env_remove(key);
            }
        }
    }
    c.arg("--home").arg(&launch.state_root);
    if relaunch_ui_on_startup {
        c.arg("--open-ui-on-startup");
    } else {
        c.arg("--no-ui-on-startup");
    }
    c.arg("--api-base-url")
        .arg(&launch.api_base_url)
        .arg("--upload-base-url")
        .arg(&launch.upload_base_url);
    if launch.no_tray {
        c.arg("--no-tray");
    }
    if launch.no_notifications {
        c.arg("--no-notifications");
    }
    for extra in extra_args {
        c.arg(extra);
    }
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

#[cfg(target_os = "linux")]
fn should_wrap_in_xdg_systemd_app_scope() -> bool {
    let has_display = env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    let has_dbus = env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
    has_display && has_dbus
}

#[cfg(target_os = "linux")]
fn is_systemd_user_manager_alive(real_home: Option<&RealUserHome>, state_root: &Path) -> bool {
    let mut probe = Command::new("systemctl");
    if let Some(rh) = real_home {
        sanitize_host_command_env_from_vars(&mut probe, env::vars_os(), rh, Some(state_root));
    } else {
        for key in APPIMAGE_STRIP_ENV_KEYS {
            probe.env_remove(key);
        }
    }
    probe
        .args(["--user", "show-environment"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    probe.status().is_ok_and(|st| st.success())
}

#[cfg(target_os = "linux")]
fn spawn_via_systemd_app_scope(
    target: &DaemonLaunchExecutable,
    launch: &DetachedDaemonLaunch,
    relaunch_ui_on_startup: bool,
    extra_args: &[String],
    real_home: Option<&RealUserHome>,
) -> io::Result<u32> {
    use std::time::{SystemTime, UNIX_EPOCH};

    // Verify `systemd --user` is actually reachable before calling `systemd-run --user --scope`
    // (`cmd.spawn()` alone succeeds whenever `/usr/bin/systemd-run` exists on disk, even inside
    // containers/WSL/`dbus-run-session` where `systemd-run` would immediately exit 1).
    if !is_systemd_user_manager_alive(real_home, &launch.state_root) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "systemd --user manager is not running",
        ));
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let unit_name = format!("app-openboxsync-{}-{nonce}", std::process::id());

    let mut cmd = Command::new("systemd-run");
    if let Some(rh) = real_home {
        sanitize_host_command_env_from_vars(&mut cmd, env::vars_os(), rh, Some(&launch.state_root));
    } else {
        for key in APPIMAGE_STRIP_ENV_KEYS {
            cmd.env_remove(key);
        }
    }
    cmd.arg("--user")
        .arg("--scope")
        .arg("--quiet")
        .arg("--collect")
        .arg(format!("--unit={unit_name}"))
        .arg("--")
        .arg(&target.program)
        .arg("--home")
        .arg(&launch.state_root);
    if relaunch_ui_on_startup {
        cmd.arg("--open-ui-on-startup");
    } else {
        cmd.arg("--no-ui-on-startup");
    }
    cmd.arg("--api-base-url")
        .arg(&launch.api_base_url)
        .arg("--upload-base-url")
        .arg(&launch.upload_base_url);
    if launch.no_tray {
        cmd.arg("--no-tray");
    }
    if launch.no_notifications {
        cmd.arg("--no-notifications");
    }
    for extra in extra_args {
        cmd.arg(extra);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // SAFETY: `libc::setsid()` is async-signal-safe and called inside `pre_exec` immediately after `fork`.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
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
        #[cfg(unix)]
        assert_eq!(
            real.default_non_portable_state_root(),
            real.path().join(".local").join("share").join("openboxsync")
        );
        #[cfg(windows)]
        assert!(real
            .default_non_portable_state_root()
            .ends_with("OpenBoxSync"));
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

    #[cfg(unix)]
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

    #[test]
    fn test_root_user_guard_blocks_euid_zero_unless_explicitly_allowed() {
        assert!(check_not_running_as_root_with(1000, None, None).is_ok());
        assert!(check_not_running_as_root_with(1000, Some("0"), Some("alice")).is_ok());

        let err_plain = check_not_running_as_root_with(0, None, None).unwrap_err();
        assert_eq!(err_plain.kind(), io::ErrorKind::PermissionDenied);
        let msg_plain = err_plain.to_string();
        assert!(msg_plain.contains("Refusing to run OpenBoxSync as root"));
        assert!(msg_plain.contains(ALLOW_ROOT_ENV_VAR));
        assert!(!msg_plain.contains("SUDO_USER"));

        let err_sudo = check_not_running_as_root_with(0, Some("0"), Some("alice")).unwrap_err();
        assert_eq!(err_sudo.kind(), io::ErrorKind::PermissionDenied);
        assert!(err_sudo.to_string().contains("SUDO_USER=alice"));

        assert!(check_not_running_as_root_with(0, Some("1"), Some("alice")).is_ok());
        assert!(check_not_running_as_root_with(0, Some("true"), None).is_ok());
        assert!(check_not_running_as_root_with(0, Some("false"), None).is_err());

        let hint = format_state_root_permission_hint(Path::new("/opt/OpenBoxSync.AppImage.home"));
        assert!(hint.contains("/opt/OpenBoxSync.AppImage.home"));
        #[cfg(not(windows))]
        assert!(hint.contains("chown -R"));
        #[cfg(windows)]
        assert!(hint.contains("icacls"));
    }

    #[test]
    fn test_resolve_daemon_executable_prefers_appimage_then_appdir_then_sibling() {
        let tmp = TempDir::new().unwrap();
        let fake_appimage = tmp.path().join("OpenBoxSync-x86_64.AppImage");
        let fake_appdir = tmp.path().join("mount");
        let appdir_bin = fake_appdir.join("usr/bin/openboxsync");
        let target_dir = tmp.path().join("target/debug");
        let sibling_daemon = target_dir.join("openboxsync");
        let sibling_ui = target_dir.join("openboxsync-ui");

        fs::create_dir_all(appdir_bin.parent().unwrap()).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(&fake_appimage, b"appimage").unwrap();
        fs::write(&appdir_bin, b"daemon").unwrap();
        fs::write(&sibling_daemon, b"daemon").unwrap();
        fs::write(&sibling_ui, b"ui").unwrap();

        // 1. Existing APPIMAGE wins over APPDIR and sibling
        let res1 = resolve_daemon_executable_with(
            Some(&fake_appimage),
            Some(&fake_appdir),
            Some(&sibling_ui),
        );
        assert_eq!(res1.program, fake_appimage);
        assert!(res1.is_appimage);

        // 2. Non-existent APPIMAGE falls back to APPDIR/usr/bin/openboxsync
        let missing_appimage = tmp.path().join("missing.AppImage");
        let res2 = resolve_daemon_executable_with(
            Some(&missing_appimage),
            Some(&fake_appdir),
            Some(&sibling_ui),
        );
        assert_eq!(res2.program, appdir_bin);
        assert!(!res2.is_appimage);

        // 3. Without APPIMAGE/APPDIR, openboxsync-ui resolves sibling openboxsync
        let res3 = resolve_daemon_executable_with(None, None, Some(&sibling_ui));
        assert_eq!(res3.program, sibling_daemon);
        assert!(!res3.is_appimage);

        // 4. Fallback to PATH when nothing exists
        let res4 = resolve_daemon_executable_with(None, None, None);
        assert_eq!(res4.program, PathBuf::from(daemon_binary_name()));
        assert!(!res4.is_appimage);
    }

    #[cfg(unix)]
    #[test]
    fn test_build_detached_daemon_command_sanitizes_appimage_env_and_forwards_flags() {
        let tmp = TempDir::new().unwrap();
        let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
        let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
        let target = DaemonLaunchExecutable {
            program: PathBuf::from("/usr/bin/env"),
            is_appimage: true,
        };
        let launch = DetachedDaemonLaunch {
            state_root: state_root.clone(),
            api_base_url: "https://api.box.com".to_string(),
            upload_base_url: "https://upload.box.com".to_string(),
            no_tray: true,
            no_notifications: true,
        };
        let env_vars = vec![
            ("HOME".to_string(), state_root.display().to_string()),
            (
                "APPIMAGE".to_string(),
                "/opt/OpenBoxSync-x86_64.AppImage".to_string(),
            ),
            ("APPDIR".to_string(), "/tmp/.mount_OpenBoTEST".to_string()),
            (
                "LD_LIBRARY_PATH".to_string(),
                "/tmp/.mount_OpenBoTEST/usr/lib".to_string(),
            ),
            ("DISPLAY".to_string(), ":0".to_string()),
        ];

        let cmd = build_detached_daemon_command_with(&target, &launch, env_vars, Some(&real_home));
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "--home",
                state_root.to_str().unwrap(),
                "--no-ui-on-startup",
                "--api-base-url",
                "https://api.box.com",
                "--upload-base-url",
                "https://upload.box.com",
                "--no-tray",
                "--no-notifications",
            ]
        );

        let envs: std::collections::HashMap<String, Option<String>> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            envs.get("HOME"),
            Some(&Some(real_home.path().to_string_lossy().into_owned()))
        );
        assert_eq!(envs.get("APPIMAGE"), Some(&None));
        assert_eq!(envs.get("APPDIR"), Some(&None));
        assert_eq!(envs.get("LD_LIBRARY_PATH"), Some(&None));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_parse_openboxsync_systemd_service_from_cgroup_never_matches_unrelated_units() {
        assert_eq!(
            parse_openboxsync_systemd_service_from_cgroup(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/openboxsync.service\n"
            )
            .as_deref(),
            Some("openboxsync.service")
        );
        assert_eq!(
            parse_openboxsync_systemd_service_from_cgroup(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/openboxsync-desktop.service\n"
            )
            .as_deref(),
            Some("openboxsync-desktop.service")
        );
        assert_eq!(
            parse_openboxsync_systemd_service_from_cgroup(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-antigravity-123.scope\n"
            ),
            None
        );
        assert_eq!(
            parse_openboxsync_systemd_service_from_cgroup(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/konsole.service\n"
            ),
            None
        );
    }

    #[test]
    fn test_has_graphical_display_respects_headless_and_platform() {
        assert!(!has_graphical_display(true));
        assert!(!has_graphical_display_with(
            true,
            Some(OsStr::new(":0")),
            Some(OsStr::new("wayland-0")),
        ));

        #[cfg(windows)]
        {
            assert!(has_graphical_display(false));
            assert!(has_graphical_display_with(false, None, None));
            assert!(has_graphical_display_with(
                false,
                Some(OsStr::new("")),
                Some(OsStr::new("")),
            ));
        }

        #[cfg(not(windows))]
        {
            assert!(!has_graphical_display_with(false, None, None));
            assert!(!has_graphical_display_with(
                false,
                Some(OsStr::new("")),
                Some(OsStr::new("")),
            ));
            assert!(has_graphical_display_with(
                false,
                Some(OsStr::new(":0")),
                None,
            ));
            assert!(has_graphical_display_with(
                false,
                None,
                Some(OsStr::new("wayland-0")),
            ));
            assert!(has_graphical_display_with(
                false,
                Some(OsStr::new("")),
                Some(OsStr::new("wayland-1")),
            ));
        }
    }
}
