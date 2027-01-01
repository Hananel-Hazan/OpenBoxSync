use crate::db::{format_utc, DbError, StateStore};
use crate::paths::{sanitize_host_command_env, RealUserHome};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use ring::digest as ring_digest;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const DEFAULT_GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/Hananel-Hazan/OpenBoxSync/releases/latest";
pub const RELEASE_API_URL_ENV_VAR: &str = "OPENBOXSYNC_RELEASE_API_URL";
pub const DEFAULT_UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(48 * 60 * 60);

pub const META_UPDATE_AUTO_CHECK_ENABLED: &str = "update_auto_check_enabled";
pub const META_UPDATE_LAST_CHECKED_AT: &str = "update_last_checked_at";
pub const META_UPDATE_SKIPPED_VERSION: &str = "update_skipped_version";
pub const META_UPDATE_CACHED_RELEASE_JSON: &str = "update_cached_release_json";
pub const META_UPDATE_LAST_NOTIFIED_VERSION: &str = "update_last_notified_version";
pub const META_PENDING_UPGRADE_COMPLETE_NOTICE: &str = "update_pending_complete_notice";
pub const META_PENDING_UPGRADE_RELAUNCH_UI: &str = "update_pending_relaunch_ui";

const MAX_CHECKSUM_BYTES: usize = 256 * 1024;
const MAX_RELEASE_METADATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_APPIMAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RELEASE_NOTES_CHARS: usize = 2_400;

enum CappedBodyError {
    Http(reqwest::Error),
    TooLarge,
}

/// Streams a bounded HTTP response body without ever buffering more than `max_bytes` in memory.
/// Rejects oversized responses immediately if `Content-Length` exceeds `max_bytes` or as soon as
/// streamed chunks cross the cap.
async fn read_response_bytes_capped(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, CappedBodyError> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(CappedBodyError::TooLarge);
        }
    }
    let prealloc = resp
        .content_length()
        .and_then(|cl| usize::try_from(cl).ok())
        .map(|n| n.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(prealloc);
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(CappedBodyError::Http)?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CappedBodyError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Streams up to `max_bytes` of an HTTP error body for diagnostics, stopping immediately at the cap.
async fn read_error_body_lossy_capped(resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let Ok(chunk) = chunk_res else {
            break;
        };
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("SQLite error: {0}")]
    Db(#[from] DbError),

    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("GitHub Releases API returned HTTP {status}: {body}")]
    ApiStatus { status: u16, body: String },

    #[error("invalid semantic version `{0}`")]
    InvalidVersion(String),

    #[error("unsupported CPU architecture `{0}` for AppImage self-update")]
    UnsupportedArch(String),

    #[error("release `{version}` does not include expected asset `{asset_name}`")]
    MissingAppImageAsset { version: String, asset_name: String },

    #[error("release `{version}` does not provide a SHA-256 checksum for `{asset_name}`")]
    MissingChecksumAsset { version: String, asset_name: String },

    #[error("could not parse a valid 64-character hex SHA-256 digest for `{asset_name}`")]
    InvalidChecksumFormat { asset_name: String },

    #[error(
        "SHA-256 verification failed for `{asset_name}` (expected {expected}, computed {actual}); existing binary was left untouched"
    )]
    ChecksumMismatch {
        asset_name: String,
        expected: String,
        actual: String,
    },

    #[error(
        "downloaded AppImage failed binary header check ({0}); existing binary was left untouched"
    )]
    InvalidAppImageHeader(String),

    #[error(
        "downloaded AppImage failed pre-swap `--smoke-check` execution ({0}); existing binary was left untouched"
    )]
    SmokeCheckFailed(String),

    #[error("downloaded asset exceeded maximum allowed size ({max_bytes} bytes)")]
    AssetTooLarge { max_bytes: u64 },

    #[error(
        "could not locate an installed `.AppImage` file to update in place (run from an AppImage or pass `--appimage-path <FILE>`)"
    )]
    AppImagePathNotFound,

    #[error("target AppImage path `{path}` is not writable: {detail}")]
    TargetNotWritable { path: String, detail: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateInstallKind {
    LinuxAppImage,
    LinuxHeadlessTarball,
    WindowsPortableZip,
}

impl UpdateInstallKind {
    /// Infers the release packaging format from an explicit or detected target binary path.
    /// When no path is supplied, defaults to `WindowsPortableZip` on Windows and `LinuxAppImage`
    /// on Unix/Linux (preserving existing AppImage defaults).
    pub fn for_target_path(path: Option<&Path>) -> Self {
        if let Some(p) = path {
            if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                if ext.eq_ignore_ascii_case("appimage") {
                    return Self::LinuxAppImage;
                }
                if ext.eq_ignore_ascii_case("exe") {
                    return Self::WindowsPortableZip;
                }
            }
            return if cfg!(windows) {
                Self::WindowsPortableZip
            } else {
                Self::LinuxHeadlessTarball
            };
        }
        if cfg!(windows) {
            Self::WindowsPortableZip
        } else {
            Self::LinuxAppImage
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::LinuxAppImage => "Linux AppImage",
            Self::LinuxHeadlessTarball => "Linux Headless Tarball",
            Self::WindowsPortableZip => "Windows Portable Zip",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    pub fn current() -> Result<Self, UpdateError> {
        Self::from_arch_str(env::consts::ARCH)
    }

    pub fn from_arch_str(arch: &str) -> Result<Self, UpdateError> {
        match arch {
            "x86_64" => Ok(Self::X86_64),
            "aarch64" => Ok(Self::Aarch64),
            other => Err(UpdateError::UnsupportedArch(other.to_string())),
        }
    }

    pub fn expected_asset_name(self) -> &'static str {
        self.expected_asset_name_for_kind(UpdateInstallKind::LinuxAppImage)
    }

    pub fn expected_asset_name_for_kind(self, kind: UpdateInstallKind) -> &'static str {
        match (self, kind) {
            (Self::X86_64, UpdateInstallKind::LinuxAppImage) => "OpenBoxSync-x86_64.AppImage",
            (Self::Aarch64, UpdateInstallKind::LinuxAppImage) => "OpenBoxSync-aarch64.AppImage",
            (Self::X86_64, UpdateInstallKind::LinuxHeadlessTarball) => {
                "openboxsync-headless-x86_64.tar.gz"
            }
            (Self::Aarch64, UpdateInstallKind::LinuxHeadlessTarball) => {
                "openboxsync-headless-aarch64.tar.gz"
            }
            (Self::X86_64, UpdateInstallKind::WindowsPortableZip) => {
                "OpenBoxSync-windows-x86_64.zip"
            }
            (Self::Aarch64, UpdateInstallKind::WindowsPortableZip) => {
                "OpenBoxSync-windows-aarch64.zip"
            }
        }
    }

    pub fn elf_e_machine(self) -> u16 {
        match self {
            Self::X86_64 => 0x003E,  // EM_X86_64
            Self::Aarch64 => 0x00B7, // EM_AARCH64
        }
    }

    pub fn pe_machine(self) -> u16 {
        match self {
            Self::X86_64 => 0x8664,  // IMAGE_FILE_MACHINE_AMD64
            Self::Aarch64 => 0xAA64, // IMAGE_FILE_MACHINE_ARM64
        }
    }
}

/// Computes the lowercase hex `SHA-256` digest of an in-memory byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(ring_digest::digest(&ring_digest::SHA256, bytes).as_ref())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub tweak: u64,
    pub prerelease: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, UpdateError> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let (without_build, build_meta) = match without_v.split_once('+') {
            Some((lhs, rhs)) => (lhs, Some(rhs.trim())),
            None => (without_build_noop(without_v), None),
        };
        let (core, prerelease) = match without_build.split_once('-') {
            Some((c, pre)) if !pre.trim().is_empty() => (c, Some(pre.trim().to_string())),
            Some((c, _)) => (c, None),
            None => (without_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 && parts.len() != 4 {
            return Err(UpdateError::InvalidVersion(raw.to_string()));
        }
        let major = parts[0]
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;
        let minor = parts[1]
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;
        let patch = parts[2]
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;
        let tweak = if parts.len() == 4 {
            parts[3]
                .parse::<u64>()
                .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?
        } else if let Some(bm) = build_meta {
            if !bm.is_empty() && bm.chars().all(|c| c.is_ascii_digit()) {
                bm.parse::<u64>().unwrap_or(0)
            } else {
                0
            }
        } else {
            0
        };
        Ok(Self {
            major,
            minor,
            patch,
            tweak,
            prerelease,
        })
    }

    pub fn normalized_string(&self) -> String {
        let core = if self.tweak > 0 {
            format!(
                "{}.{}.{}.{}",
                self.major, self.minor, self.patch, self.tweak
            )
        } else {
            format!("{}.{}.{}", self.major, self.minor, self.patch)
        };
        match &self.prerelease {
            Some(pre) => format!("{core}-{pre}"),
            None => core,
        }
    }
}

#[inline]
fn without_build_noop(s: &str) -> &str {
    s
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| self.tweak.cmp(&other.tweak))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                // Stable release is strictly newer than pre-release of the same M.m.p.
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.normalized_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub body_highlights: String,
    pub asset_name: String,
    pub appimage_download_url: String,
    pub appimage_size: u64,
    #[serde(default)]
    pub checksum_download_url: Option<String>,
    #[serde(default)]
    pub checksum_asset_name: Option<String>,
    #[serde(default)]
    pub inline_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatusDto {
    pub current_version: String,
    pub auto_check_enabled: bool,
    pub last_checked_at: Option<String>,
    pub skipped_version: Option<String>,
    pub appimage_path: Option<String>,
    #[serde(default)]
    pub install_kind: Option<UpdateInstallKind>,
    pub can_self_update_in_place: bool,
    pub update_available: bool,
    pub available_release: Option<ReleaseInfo>,
}

#[derive(Debug, Clone)]
pub struct UpdaterConfig {
    pub release_api_url: String,
    pub check_interval: Duration,
    pub request_timeout: Duration,
    pub download_timeout: Duration,
    pub arch: Option<TargetArch>,
    pub require_appimage_magic: bool,
    pub run_smoke_check_before_swap: bool,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        let release_api_url = env::var(RELEASE_API_URL_ENV_VAR)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_GITHUB_LATEST_RELEASE_URL.to_string());
        Self {
            release_api_url,
            check_interval: DEFAULT_UPDATE_CHECK_INTERVAL,
            request_timeout: Duration::from_secs(20),
            download_timeout: Duration::from_secs(300),
            arch: TargetArch::current().ok(),
            require_appimage_magic: true,
            run_smoke_check_before_swap: true,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GithubReleaseResponse {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAssetResponse>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetResponse {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwappedUpdateOutcome {
    pub old_version: String,
    pub new_version: String,
    pub appimage_path: PathBuf,
    pub sha256_hex: String,
    pub bytes_written: u64,
    #[serde(default)]
    pub prev_backup_path: Option<PathBuf>,
}

fn canonicalize_if_symlink(path: &Path) -> PathBuf {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        if let Ok(resolved) = fs::canonicalize(path) {
            return crate::platform::strip_windows_extended_prefix_path(&resolved);
        }
    }
    path.to_path_buf()
}

/// Resolves the installed outer `.AppImage` path (`--appimage-path` override or `$APPIMAGE`),
/// dereferencing symlinks so atomic `rename(2)` updates the underlying binary rather than
/// clobbering a user's `~/bin/openboxsync` symlink.
pub fn resolve_installed_appimage_path(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(explicit) = override_path.filter(|p| !p.as_os_str().is_empty()) {
        if explicit.is_file() {
            return Some(canonicalize_if_symlink(explicit));
        }
    }
    let from_env = env::var_os("APPIMAGE").map(PathBuf::from)?;
    if !from_env.as_os_str().is_empty() && from_env.is_file() {
        Some(canonicalize_if_symlink(&from_env))
    } else {
        None
    }
}

/// Resolves the target binary path and packaging kind for cross-platform self-update:
/// 1. Explicit `--appimage-path` / `--binary-path` override (if it exists on disk),
/// 2. `$APPIMAGE` environment variable (Linux AppImage),
/// 3. Current executable (`std::env::current_exe()`) when `allow_standalone_current_exe` is true
///    (Linux standalone headless installs and Windows portable `.exe` installs).
pub fn resolve_self_update_target(
    override_path: Option<&Path>,
    allow_standalone_current_exe: bool,
) -> Option<(PathBuf, UpdateInstallKind)> {
    if let Some(explicit) = override_path.filter(|p| !p.as_os_str().is_empty()) {
        if explicit.is_file() {
            let resolved = canonicalize_if_symlink(explicit);
            let kind = UpdateInstallKind::for_target_path(Some(&resolved));
            return Some((resolved, kind));
        }
    }
    if let Some(from_env) = env::var_os("APPIMAGE").map(PathBuf::from) {
        if !from_env.as_os_str().is_empty() && from_env.is_file() {
            let resolved = canonicalize_if_symlink(&from_env);
            return Some((resolved, UpdateInstallKind::LinuxAppImage));
        }
    }
    if allow_standalone_current_exe {
        if let Ok(exe) = env::current_exe() {
            if exe.is_file() && !crate::startup::is_runtime_copy_executable(&exe, None) {
                let resolved = crate::platform::strip_windows_extended_prefix_path(
                    &canonicalize_if_symlink(&exe),
                );
                let kind = UpdateInstallKind::for_target_path(Some(&resolved));
                return Some((resolved, kind));
            }
        }
    }
    None
}

/// Returns `true` when both `appimage_path` and its parent directory are writable by the current
/// user (false for root-owned system installs such as `/opt` or `/usr/local/bin`).
pub fn is_appimage_target_writable(appimage_path: &Path) -> bool {
    let parent_dir = appimage_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !appimage_path.is_file() || !parent_dir.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_file) = CString::new(appimage_path.as_os_str().as_bytes()) else {
            return false;
        };
        let Ok(c_dir) = CString::new(parent_dir.as_os_str().as_bytes()) else {
            return false;
        };
        unsafe {
            libc::access(c_file.as_ptr(), libc::W_OK) == 0
                && libc::access(c_dir.as_ptr(), libc::W_OK) == 0
        }
    }
    #[cfg(not(unix))]
    {
        fs::metadata(appimage_path).is_ok_and(|m| !m.permissions().readonly())
            && probe_dir_writable(parent_dir)
    }
}

#[cfg(any(not(unix), test))]
fn probe_dir_writable(dir: &Path) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe_path = dir.join(format!(
        ".openboxsync-write-probe.{}.{}.{}",
        std::process::id(),
        nanos,
        seq
    ));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe_path);
            true
        }
        Err(_) => false,
    }
}

/// Returns the sibling rollback backup path `<parent>/.<filename>.prev` for `target_appimage_path`.
pub fn sibling_prev_appimage_path(target_appimage_path: &Path) -> PathBuf {
    let parent_dir = target_appimage_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base_name = target_appimage_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("OpenBoxSync.AppImage");
    parent_dir.join(format!(".{base_name}.prev"))
}

/// Atomically restores `<parent>/.<filename>.prev` over `target_binary_path` if a pre-handoff
/// relaunch or post-swap startup health check fails.
///
/// Works on both Unix (atomic `rename(2)` over target) and Windows (moves broken target aside to
/// `.<filename>.broken.<pid>.<rand>`, renames `.prev` into place, then best-effort unlinks the
/// broken binary).
pub fn rollback_from_prev_binary(target_binary_path: &Path) -> io::Result<bool> {
    let target_resolved = canonicalize_if_symlink(target_binary_path);
    let target_binary_path = target_resolved.as_path();
    let prev = sibling_prev_appimage_path(target_binary_path);
    if !prev.is_file() {
        return Ok(false);
    }

    #[cfg(unix)]
    {
        fs::rename(&prev, target_binary_path)?;
        if let Some(parent) = target_binary_path.parent() {
            if let Ok(dir_file) = File::open(parent) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(true)
    }

    #[cfg(not(unix))]
    {
        let parent_dir = target_binary_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let base_name = target_binary_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("openboxsync.exe");
        let broken_tmp = parent_dir.join(format!(
            ".{base_name}.broken.{}.{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let moved_target = if target_binary_path.exists() {
            fs::rename(target_binary_path, &broken_tmp)?;
            true
        } else {
            false
        };
        if let Err(err) = fs::rename(&prev, target_binary_path) {
            if moved_target {
                let _ = fs::rename(&broken_tmp, target_binary_path);
            }
            return Err(err);
        }
        if moved_target {
            let _ = fs::remove_file(&broken_tmp);
        }
        Ok(true)
    }
}

/// Alias kept for existing AppImage callers and tests.
pub fn rollback_from_prev_appimage(target_appimage_path: &Path) -> io::Result<bool> {
    rollback_from_prev_binary(target_appimage_path)
}

/// Runs a caller-supplied post-swap health verification against `target_binary_path`.
/// If the probe fails, automatically restores `.<filename>.prev`, sweeps orphan staging files,
/// and returns an `UpdateError::SmokeCheckFailed` explaining whether rollback succeeded.
pub fn verify_post_swap_or_rollback<F>(
    target_binary_path: &Path,
    health_probe: F,
) -> Result<(), UpdateError>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    match health_probe(target_binary_path) {
        Ok(()) => {
            sweep_stale_appimage_update_artifacts(target_binary_path);
            Ok(())
        }
        Err(reason) => {
            let rolled_back = rollback_from_prev_binary(target_binary_path).unwrap_or(false);
            sweep_stale_non_prev_update_artifacts(target_binary_path);
            let suffix = if rolled_back {
                "automatically rolled back to previous working binary"
            } else {
                "rollback backup was unavailable or could not be restored"
            };
            Err(UpdateError::SmokeCheckFailed(format!(
                "post-swap health check failed ({reason}); {suffix}"
            )))
        }
    }
}

fn sweep_stale_non_prev_update_artifacts(target_binary_path: &Path) {
    let parent_dir = target_binary_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(base_name) = target_binary_path.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let stem = target_binary_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(base_name);
    let new_prefix = format!(".{base_name}.new.");
    let stem_new_prefix = format!(".{stem}.new.");
    let dl_prefix = format!(".{base_name}.dl.");
    let broken_prefix = format!(".{base_name}.broken.");
    let my_pid = std::process::id();

    let Ok(rd) = fs::read_dir(parent_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let rest_opt = name_str
            .strip_prefix(&new_prefix)
            .or_else(|| name_str.strip_prefix(&stem_new_prefix))
            .or_else(|| name_str.strip_prefix(&dl_prefix))
            .or_else(|| name_str.strip_prefix(&broken_prefix));
        if let Some(rest) = rest_opt {
            let pid_alive = rest
                .split('.')
                .next()
                .and_then(|p| p.parse::<u32>().ok())
                .is_some_and(|pid| pid == my_pid || is_pid_currently_alive(pid));
            if !pid_alive {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Sweeps any leftover `.<filename>.prev` rollback backup and orphan staging/download/broken
/// files next to `target_appimage_path` once the upgraded daemon has started healthy.
pub fn sweep_stale_appimage_update_artifacts(target_appimage_path: &Path) {
    let prev = sibling_prev_appimage_path(target_appimage_path);
    if prev.is_file() {
        let _ = fs::remove_file(&prev);
    }
    sweep_stale_non_prev_update_artifacts(target_appimage_path);
}

/// Cross-platform helper indicating whether a process PID is currently alive (`kill(pid, 0)` on
/// Unix; `OpenProcess` + `GetExitCodeProcess` on Windows).
pub fn is_pid_currently_alive(pid: u32) -> bool {
    #[cfg(any(unix, windows))]
    {
        crate::platform::is_process_pid_alive(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// Reads whether periodic background GitHub Release checks are enabled (defaults to `true`).
pub fn is_auto_update_check_enabled(store: &StateStore) -> Result<bool, DbError> {
    Ok(store
        .get_meta(META_UPDATE_AUTO_CHECK_ENABLED)?
        .as_deref()
        .is_none_or(|v| v != "false" && v != "0"))
}

pub fn set_auto_update_check_enabled(store: &StateStore, enabled: bool) -> Result<(), DbError> {
    store.set_meta(
        META_UPDATE_AUTO_CHECK_ENABLED,
        if enabled { "true" } else { "false" },
    )
}

pub fn skipped_update_version(store: &StateStore) -> Result<Option<String>, DbError> {
    Ok(store
        .get_meta(META_UPDATE_SKIPPED_VERSION)?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

pub fn set_skipped_update_version(
    store: &StateStore,
    version: Option<&str>,
) -> Result<(), DbError> {
    match version.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
        SemVer::parse(s)
            .map(|v| v.normalized_string())
            .unwrap_or_else(|_| s.trim_start_matches(['v', 'V']).to_string())
    }) {
        Some(norm) => store.set_meta(META_UPDATE_SKIPPED_VERSION, &norm),
        None => {
            let _ = store.delete_meta(META_UPDATE_SKIPPED_VERSION)?;
            Ok(())
        }
    }
}

/// Returns `true` if `auto_check_enabled` is true and either no check has run yet or at least
/// `interval` has elapsed since `update_last_checked_at`.
pub fn is_periodic_update_check_due(
    store: &StateStore,
    now: DateTime<Utc>,
    interval: Duration,
) -> bool {
    if !is_auto_update_check_enabled(store).unwrap_or(true) {
        return false;
    }
    let Ok(Some(last_raw)) = store.get_meta(META_UPDATE_LAST_CHECKED_AT) else {
        return true;
    };
    let Ok(last_dt) = DateTime::parse_from_rfc3339(&last_raw) else {
        return true;
    };
    let min_delta =
        ChronoDuration::from_std(interval).unwrap_or_else(|_| ChronoDuration::hours(48));
    now.signed_duration_since(last_dt.with_timezone(&Utc)) >= min_delta
}

/// Builds a non-blocking `UpdateStatusDto` snapshot strictly from local SQLite `meta` (zero network I/O).
pub fn load_cached_update_status(
    store: &StateStore,
    current_version: &str,
    override_appimage_path: Option<&Path>,
) -> UpdateStatusDto {
    load_cached_update_status_for_target(store, current_version, override_appimage_path, false)
}

/// Builds a non-blocking `UpdateStatusDto` snapshot with optional standalone executable detection
/// (Linux headless binary or Windows portable `.exe`) when `$APPIMAGE` is not set.
pub fn load_cached_update_status_for_target(
    store: &StateStore,
    current_version: &str,
    override_binary_path: Option<&Path>,
    allow_standalone_current_exe: bool,
) -> UpdateStatusDto {
    let auto_check_enabled = is_auto_update_check_enabled(store).unwrap_or(true);
    let last_checked_at = store.get_meta(META_UPDATE_LAST_CHECKED_AT).ok().flatten();
    let skipped_version = skipped_update_version(store).ok().flatten();
    let resolved_target =
        resolve_self_update_target(override_binary_path, allow_standalone_current_exe);
    let can_self_update_in_place = resolved_target
        .as_ref()
        .is_some_and(|(p, _)| is_appimage_target_writable(p));
    let install_kind = resolved_target.as_ref().map(|(_, k)| *k);
    let appimage_path = resolved_target.map(|(p, _)| p.display().to_string());

    let cached_release: Option<ReleaseInfo> = store
        .get_meta(META_UPDATE_CACHED_RELEASE_JSON)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<ReleaseInfo>(&raw).ok());

    let current_sem = SemVer::parse(current_version).ok();
    let mut update_available = false;
    let mut available_release = None;

    if let (Some(cur), Some(rel)) = (current_sem, cached_release) {
        if let Ok(rel_sem) = SemVer::parse(&rel.version) {
            if rel_sem > cur {
                let is_skipped = skipped_version
                    .as_deref()
                    .and_then(|s| SemVer::parse(s).ok())
                    .is_some_and(|sk| sk == rel_sem);
                if !is_skipped {
                    update_available = true;
                }
                available_release = Some(rel);
            }
        }
    }

    UpdateStatusDto {
        current_version: SemVer::parse(current_version)
            .map(|v| v.normalized_string())
            .unwrap_or_else(|_| current_version.to_string()),
        auto_check_enabled,
        last_checked_at,
        skipped_version,
        appimage_path,
        install_kind,
        can_self_update_in_place,
        update_available,
        available_release,
    }
}

/// Queries GitHub's `/releases/latest` endpoint, persists `update_last_checked_at` and cached
/// release metadata in SQLite `meta`, and returns the updated `UpdateStatusDto`.
///
/// When `ignore_skipped` is `true` (e.g., user explicitly clicked **Check for Updates** or ran
/// `openboxsync update --check`), `update_available` is reported even if the version was previously
/// marked skipped.
pub async fn check_for_updates(
    store: &StateStore,
    config: &UpdaterConfig,
    current_version: &str,
    override_appimage_path: Option<&Path>,
    ignore_skipped: bool,
) -> Result<UpdateStatusDto, UpdateError> {
    let install_kind = UpdateInstallKind::for_target_path(override_appimage_path);
    check_for_updates_for_kind(
        store,
        config,
        current_version,
        override_appimage_path,
        install_kind,
        ignore_skipped,
    )
    .await
}

/// Cross-platform variant of `check_for_updates` that explicitly selects the expected release asset
/// for `install_kind` (`LinuxAppImage`, `LinuxHeadlessTarball`, or `WindowsPortableZip`).
pub async fn check_for_updates_for_kind(
    store: &StateStore,
    config: &UpdaterConfig,
    current_version: &str,
    override_binary_path: Option<&Path>,
    install_kind: UpdateInstallKind,
    ignore_skipped: bool,
) -> Result<UpdateStatusDto, UpdateError> {
    let arch = config
        .arch
        .ok_or_else(|| UpdateError::UnsupportedArch(env::consts::ARCH.to_string()))?;
    let client = build_updater_http_client(config.request_timeout)?;

    let resp = client
        .get(&config.release_api_url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await?;

    let status_code = resp.status();
    if !status_code.is_success() {
        let body = read_error_body_lossy_capped(resp, MAX_ERROR_BODY_BYTES).await;
        return Err(UpdateError::ApiStatus {
            status: status_code.as_u16(),
            body: format_github_api_error_body(status_code.as_u16(), &body),
        });
    }

    let metadata_bytes = read_response_bytes_capped(resp, MAX_RELEASE_METADATA_BYTES)
        .await
        .map_err(|err| match err {
            CappedBodyError::Http(e) => UpdateError::Http(e),
            CappedBodyError::TooLarge => UpdateError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "GitHub release metadata exceeded maximum allowed size ({MAX_RELEASE_METADATA_BYTES} bytes)"
                ),
            )),
        })?;
    let gh: GithubReleaseResponse = serde_json::from_slice(&metadata_bytes).map_err(|e| {
        UpdateError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid GitHub release JSON: {e}"),
        ))
    })?;
    let now_str = format_utc(Utc::now());
    store.set_meta(META_UPDATE_LAST_CHECKED_AT, &now_str)?;

    let allow_standalone = install_kind != UpdateInstallKind::LinuxAppImage;

    if gh.draft || gh.prerelease {
        let _ = store.delete_meta(META_UPDATE_CACHED_RELEASE_JSON);
        return Ok(load_cached_update_status_for_target(
            store,
            current_version,
            override_binary_path,
            allow_standalone,
        ));
    }

    let rel_sem = SemVer::parse(&gh.tag_name)?;
    let expected_asset = arch.expected_asset_name_for_kind(install_kind);
    let Some(app_asset) = gh
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(expected_asset))
    else {
        return Err(UpdateError::MissingAppImageAsset {
            version: rel_sem.normalized_string(),
            asset_name: expected_asset.to_string(),
        });
    };

    let per_asset_sha_name = format!("{}.sha256", app_asset.name);
    let checksum_asset = gh
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&per_asset_sha_name))
        .or_else(|| {
            gh.assets.iter().find(|a| {
                a.name.eq_ignore_ascii_case("SHA256SUMS.txt")
                    || a.name.eq_ignore_ascii_case("SHA256SUMS")
                    || a.name.eq_ignore_ascii_case("sha256sums.txt")
            })
        });

    let inline_sha256 = app_asset
        .digest
        .as_deref()
        .and_then(parse_github_digest_sha256);

    let release_info = ReleaseInfo {
        tag_name: gh.tag_name,
        version: rel_sem.normalized_string(),
        html_url: gh.html_url,
        published_at: gh.published_at,
        body_highlights: summarize_release_notes(
            gh.body.as_deref().unwrap_or(""),
            MAX_RELEASE_NOTES_CHARS,
        ),
        asset_name: app_asset.name.clone(),
        appimage_download_url: app_asset.browser_download_url.clone(),
        appimage_size: app_asset.size,
        checksum_download_url: checksum_asset.map(|c| c.browser_download_url.clone()),
        checksum_asset_name: checksum_asset.map(|c| c.name.clone()),
        inline_sha256,
    };

    if let Ok(json) = serde_json::to_string(&release_info) {
        store.set_meta(META_UPDATE_CACHED_RELEASE_JSON, &json)?;
    }

    let mut status = load_cached_update_status_for_target(
        store,
        current_version,
        override_binary_path,
        allow_standalone,
    );
    if status.install_kind.is_none() {
        status.install_kind = Some(install_kind);
    }
    if ignore_skipped {
        if let (Ok(cur), Ok(rel)) = (
            SemVer::parse(current_version),
            SemVer::parse(&release_info.version),
        ) {
            if rel > cur {
                status.update_available = true;
            }
        }
    }
    Ok(status)
}

/// Downloads the target architecture `.AppImage` (or inferred binary package) and its `SHA-256`
/// checksum, cryptographically verifies the digest and binary header, runs `--smoke-check`, saves
/// a sibling `.<filename>.prev` rollback backup, and swaps the binary into place.
pub async fn download_verify_and_swap_appimage(
    config: &UpdaterConfig,
    release: &ReleaseInfo,
    current_version: &str,
    target_appimage_path: &Path,
) -> Result<SwappedUpdateOutcome, UpdateError> {
    let kind = infer_install_kind_for_swap(release, target_appimage_path);
    download_verify_and_swap_binary(config, release, current_version, target_appimage_path, kind)
        .await
}

fn infer_install_kind_for_swap(
    release: &ReleaseInfo,
    target_binary_path: &Path,
) -> UpdateInstallKind {
    let lower_asset = release.asset_name.to_ascii_lowercase();
    if lower_asset.ends_with(".tar.gz") || lower_asset.ends_with(".tgz") {
        UpdateInstallKind::LinuxHeadlessTarball
    } else if lower_asset.ends_with(".zip") {
        UpdateInstallKind::WindowsPortableZip
    } else if lower_asset.ends_with(".appimage") {
        UpdateInstallKind::LinuxAppImage
    } else {
        UpdateInstallKind::for_target_path(Some(target_binary_path))
    }
}

/// Cross-platform in-place binary updater supporting:
/// - `LinuxAppImage` (direct ELF64 + `AI\x02` Type-2 AppImage swap),
/// - `LinuxHeadlessTarball` (`.tar.gz` extraction of `openboxsync` + ELF64 verification),
/// - `WindowsPortableZip` (`.zip` extraction of `openboxsync.exe` + PE32+ verification +
///   rename-aside swap safe for running Windows executables).
///
/// Always keeps a sibling `.<filename>.prev` backup until post-start health checks clear it,
/// and removes all temporary download/staging artifacts automatically on any failure.
pub async fn download_verify_and_swap_binary(
    config: &UpdaterConfig,
    release: &ReleaseInfo,
    current_version: &str,
    target_binary_path: &Path,
    install_kind: UpdateInstallKind,
) -> Result<SwappedUpdateOutcome, UpdateError> {
    use tokio::io::AsyncWriteExt as _;

    let arch = config
        .arch
        .ok_or_else(|| UpdateError::UnsupportedArch(env::consts::ARCH.to_string()))?;

    let target_input = target_binary_path.to_path_buf();
    let (target_resolved, parent_dir) = tokio::task::spawn_blocking(move || {
        let resolved = canonicalize_if_symlink(&target_input);
        let parent = resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        if !parent.is_dir() {
            return Err(UpdateError::TargetNotWritable {
                path: resolved.display().to_string(),
                detail: format!("parent directory '{}' does not exist", parent.display()),
            });
        }
        if resolved.exists() && !is_appimage_target_writable(&resolved) {
            return Err(UpdateError::TargetNotWritable {
                path: resolved.display().to_string(),
                detail: "install directory or target binary is read-only for the current user"
                    .to_string(),
            });
        }
        Ok((resolved, parent))
    })
    .await
    .map_err(|e| UpdateError::Io(io::Error::other(e.to_string())))??;
    let target_binary_path = target_resolved.as_path();

    // 1. Fetch & parse authoritative SHA-256 checksum BEFORE touching the filesystem.
    let expected_sha256 = resolve_expected_sha256(config, release).await?;

    struct TempCleanupGuard {
        path: PathBuf,
        armed: bool,
    }
    impl Drop for TempCleanupGuard {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    let base_name = target_binary_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("OpenBoxSync.AppImage")
        .to_string();
    let pid = std::process::id();
    let nonce: u32 = rand::random();

    // 2. Stream download to a sibling temp file while computing SHA-256 on the fly.
    let download_path = match install_kind {
        UpdateInstallKind::LinuxAppImage => {
            parent_dir.join(format!(".{base_name}.new.{pid}.{nonce}"))
        }
        UpdateInstallKind::LinuxHeadlessTarball | UpdateInstallKind::WindowsPortableZip => {
            parent_dir.join(format!(".{base_name}.dl.{pid}.{nonce}"))
        }
    };
    let mut dl_file = {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        opts.open(&download_path)
            .await
            .map_err(|e| UpdateError::TargetNotWritable {
                path: target_binary_path.display().to_string(),
                detail: e.to_string(),
            })?
    };
    let mut dl_guard = TempCleanupGuard {
        path: download_path.clone(),
        armed: true,
    };

    let dl_client = build_updater_http_client(config.download_timeout)?;
    let resp = dl_client.get(&release.appimage_download_url).send().await?;
    let status_code = resp.status();
    if !status_code.is_success() {
        let body = read_error_body_lossy_capped(resp, MAX_ERROR_BODY_BYTES).await;
        return Err(UpdateError::ApiStatus {
            status: status_code.as_u16(),
            body: format_github_api_error_body(status_code.as_u16(), &body),
        });
    }
    if resp
        .content_length()
        .is_some_and(|cl| cl > MAX_APPIMAGE_BYTES)
    {
        return Err(UpdateError::AssetTooLarge {
            max_bytes: MAX_APPIMAGE_BYTES,
        });
    }

    let mut hasher = ring_digest::Context::new(&ring_digest::SHA256);
    let mut bytes_written = 0u64;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        bytes_written = bytes_written.saturating_add(chunk.len() as u64);
        if bytes_written > MAX_APPIMAGE_BYTES {
            return Err(UpdateError::AssetTooLarge {
                max_bytes: MAX_APPIMAGE_BYTES,
            });
        }
        hasher.update(&chunk);
        dl_file.write_all(&chunk).await?;
    }
    dl_file.flush().await?;
    dl_file.sync_all().await?;
    drop(dl_file);

    // 3. Mandatory SHA-256 verification of the downloaded release asset.
    let actual_sha256 = hex::encode(hasher.finish().as_ref());
    if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
        return Err(UpdateError::ChecksumMismatch {
            asset_name: release.asset_name.clone(),
            expected: expected_sha256,
            actual: actual_sha256,
        });
    }

    // 4 & 5. Offload blocking archive extraction, staged write+fsync, binary header verification,
    //        and Unix `0755` chmod off Tokio worker threads.
    let dl_for_prep = download_path.clone();
    let parent_for_prep = parent_dir.clone();
    let target_for_prep = target_resolved.clone();
    let base_name_for_prep = base_name.clone();
    let require_appimage_magic = config.require_appimage_magic;
    let (candidate_path, extracted_temp_path) = tokio::task::spawn_blocking(
        move || -> Result<(PathBuf, Option<PathBuf>), UpdateError> {
            let mut local_extracted_guard: Option<TempCleanupGuard> = None;
            let candidate_path = match install_kind {
                UpdateInstallKind::LinuxAppImage => {
                    verify_appimage_elf_header(&dl_for_prep, arch, require_appimage_magic)?;
                    dl_for_prep.clone()
                }
                UpdateInstallKind::LinuxHeadlessTarball => {
                    let archive_bytes = fs::read(&dl_for_prep)?;
                    let max_bytes = MAX_APPIMAGE_BYTES as usize;
                    let extracted = crate::archive::extract_file_from_tar_gz(
                        &archive_bytes,
                        &base_name_for_prep,
                        max_bytes,
                    )
                    .or_else(|_| {
                        crate::archive::extract_file_from_tar_gz(
                            &archive_bytes,
                            "openboxsync",
                            max_bytes,
                        )
                    })
                    .or_else(|_| {
                        crate::archive::extract_file_from_tar_gz(
                            &archive_bytes,
                            "openboxsync-daemon",
                            max_bytes,
                        )
                    })
                    .map_err(|e| {
                        UpdateError::InvalidAppImageHeader(format!(
                            "failed to extract headless binary from tar.gz archive: {e}"
                        ))
                    })?;
                    let staged_path =
                        parent_for_prep.join(format!(".{base_name_for_prep}.new.{pid}.{nonce}"));
                    let mut staged_file = create_private_temp_file(&staged_path).map_err(|e| {
                        UpdateError::TargetNotWritable {
                            path: target_for_prep.display().to_string(),
                            detail: e.to_string(),
                        }
                    })?;
                    local_extracted_guard = Some(TempCleanupGuard {
                        path: staged_path.clone(),
                        armed: true,
                    });
                    staged_file.write_all(&extracted)?;
                    staged_file.flush()?;
                    staged_file.sync_all()?;
                    drop(staged_file);
                    let _ = fs::remove_file(&dl_for_prep);

                    verify_appimage_elf_header(&staged_path, arch, false)?;
                    staged_path
                }
                UpdateInstallKind::WindowsPortableZip => {
                    let archive_bytes = fs::read(&dl_for_prep)?;
                    let entries = crate::archive::read_zip_entries(
                        &archive_bytes,
                        MAX_APPIMAGE_BYTES as usize,
                    )
                    .map_err(|e| {
                        UpdateError::InvalidAppImageHeader(format!(
                            "failed to read Windows zip archive: {e}"
                        ))
                    })?;
                    let target_lower = base_name_for_prep.to_ascii_lowercase();
                    let chosen = entries
                        .iter()
                        .find(|(name, _)| {
                            Path::new(name)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|leaf| leaf.eq_ignore_ascii_case(&target_lower))
                        })
                        .or_else(|| {
                            entries.iter().find(|(name, _)| {
                                Path::new(name)
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .is_some_and(|leaf| {
                                        leaf.eq_ignore_ascii_case("openboxsync.exe")
                                            || leaf.eq_ignore_ascii_case("openboxsync-daemon.exe")
                                    })
                            })
                        })
                        .ok_or_else(|| {
                            UpdateError::InvalidAppImageHeader(format!(
                                "Windows zip archive did not contain `{base_name_for_prep}` or `openboxsync.exe`"
                            ))
                        })?;

                    // Keep `.exe` extension on Windows so `CreateProcessW` can execute `--smoke-check`.
                    let stem = target_for_prep
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("openboxsync");
                    let staged_path = if base_name_for_prep.to_ascii_lowercase().ends_with(".exe") {
                        parent_for_prep.join(format!(".{stem}.new.{pid}.{nonce}.exe"))
                    } else {
                        parent_for_prep.join(format!(".{base_name_for_prep}.new.{pid}.{nonce}"))
                    };
                    let mut staged_file = create_private_temp_file(&staged_path).map_err(|e| {
                        UpdateError::TargetNotWritable {
                            path: target_for_prep.display().to_string(),
                            detail: e.to_string(),
                        }
                    })?;
                    local_extracted_guard = Some(TempCleanupGuard {
                        path: staged_path.clone(),
                        armed: true,
                    });
                    staged_file.write_all(&chosen.1)?;
                    staged_file.flush()?;
                    staged_file.sync_all()?;
                    drop(staged_file);
                    let _ = fs::remove_file(&dl_for_prep);

                    verify_pe_header(&staged_path, arch)?;
                    staged_path
                }
            };

            // Set `0755` executable permissions on Unix (tolerating non-POSIX `exFAT`/`NTFS` errors)
            // before running `<candidate> --smoke-check`.
            #[cfg(unix)]
            if let Err(chmod_err) =
                fs::set_permissions(&candidate_path, fs::Permissions::from_mode(0o755))
            {
                let non_posix_perm_err = matches!(
                    chmod_err.raw_os_error(),
                    Some(libc::EPERM | libc::ENOSYS | libc::EINVAL | libc::ENOTSUP)
                );
                if !non_posix_perm_err {
                    return Err(UpdateError::Io(chmod_err));
                }
            }

            let extracted_path = local_extracted_guard.as_mut().map(|g| {
                g.armed = false;
                g.path.clone()
            });
            Ok((candidate_path, extracted_path))
        },
    )
    .await
    .map_err(|e| UpdateError::Io(io::Error::other(e.to_string())))??;

    let mut extracted_guard = extracted_temp_path.map(|path| {
        dl_guard.armed = false;
        TempCleanupGuard { path, armed: true }
    });

    if config.run_smoke_check_before_swap {
        let smoke_target = candidate_path.clone();
        let is_appimage = install_kind == UpdateInstallKind::LinuxAppImage;
        tokio::task::spawn_blocking(move || run_binary_smoke_check(&smoke_target, is_appimage))
            .await
            .map_err(|e| UpdateError::SmokeCheckFailed(format!("smoke-check join error: {e}")))??;
    }

    // 6. Offload `.prev` rollback backup (hardlink or `fs::copy`), atomic swap, and parent dir
    //    `sync_all()` off Tokio worker threads.
    let target_for_swap = target_resolved.clone();
    let candidate_for_swap = candidate_path.clone();
    let parent_for_swap = parent_dir.clone();
    let prev_backup_path =
        tokio::task::spawn_blocking(move || -> Result<Option<PathBuf>, UpdateError> {
            let prev = sibling_prev_appimage_path(&target_for_swap);
            let backed = {
                #[cfg(unix)]
                {
                    let backed = if target_for_swap.is_file() {
                        let _ = fs::remove_file(&prev);
                        let ok = fs::hard_link(&target_for_swap, &prev)
                            .or_else(|_| fs::copy(&target_for_swap, &prev).map(|_| ()))
                            .is_ok();
                        ok.then_some(prev)
                    } else {
                        None
                    };
                    fs::rename(&candidate_for_swap, &target_for_swap)?;
                    backed
                }
                #[cfg(not(unix))]
                {
                    let moved_old = if target_for_swap.is_file() {
                        let _ = fs::remove_file(&prev);
                        fs::rename(&target_for_swap, &prev)?;
                        true
                    } else {
                        false
                    };
                    if let Err(rename_err) = fs::rename(&candidate_for_swap, &target_for_swap) {
                        if moved_old {
                            let _ = fs::rename(&prev, &target_for_swap);
                        }
                        return Err(UpdateError::Io(rename_err));
                    }
                    moved_old.then_some(prev)
                }
            };
            if let Ok(dir_file) = File::open(&parent_for_swap) {
                let _ = dir_file.sync_all();
            }
            Ok(backed)
        })
        .await
        .map_err(|e| UpdateError::Io(io::Error::other(e.to_string())))??;

    dl_guard.armed = false;
    if let Some(ref mut eg) = extracted_guard {
        eg.armed = false;
    }

    Ok(SwappedUpdateOutcome {
        old_version: SemVer::parse(current_version)
            .map(|v| v.normalized_string())
            .unwrap_or_else(|_| current_version.to_string()),
        new_version: release.version.clone(),
        appimage_path: target_binary_path.to_path_buf(),
        sha256_hex: actual_sha256,
        bytes_written,
        prev_backup_path,
    })
}

fn run_binary_smoke_check(candidate_path: &Path, is_appimage: bool) -> Result<(), UpdateError> {
    const MAX_SMOKE_STDERR_BYTES: usize = 64 * 1024;

    let mut cmd = Command::new(candidate_path);
    if let Ok(rh) = RealUserHome::resolve() {
        sanitize_host_command_env(&mut cmd, &rh, None);
    }
    cmd.arg("--smoke-check")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if is_appimage {
        cmd.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }

    let mut child = cmd.spawn().map_err(|e| {
        UpdateError::SmokeCheckFailed(format!(
            "failed to execute `{}`: {e}",
            candidate_path.display()
        ))
    })?;

    // Drain stderr concurrently on a bounded helper thread so verbose output can never fill
    // the OS pipe buffer and deadlock `try_wait()`.
    let stderr_reader = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut captured = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if captured.len() < MAX_SMOKE_STDERR_BYTES {
                            let take = (MAX_SMOKE_STDERR_BYTES - captured.len()).min(n);
                            captured.extend_from_slice(&buf[..take]);
                        }
                    }
                }
            }
            String::from_utf8_lossy(&captured).into_owned()
        })
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    let wait_res = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(UpdateError::SmokeCheckFailed(
                        "timed out after 20s".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(UpdateError::SmokeCheckFailed(format!("wait error: {e}")));
            }
        }
    };

    let stderr_buf = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let status = wait_res?;
    if status.success() {
        return Ok(());
    }
    let detail = summarize_release_notes(stderr_buf.trim(), 240);
    Err(UpdateError::SmokeCheckFailed(if detail.is_empty() {
        format!("exited with status {status}")
    } else {
        format!("exited with status {status}: {detail}")
    }))
}

async fn resolve_expected_sha256(
    config: &UpdaterConfig,
    release: &ReleaseInfo,
) -> Result<String, UpdateError> {
    if let Some(ref checksum_url) = release.checksum_download_url {
        let client = build_updater_http_client(config.request_timeout)?;
        let resp = client.get(checksum_url).send().await?;
        let status_code = resp.status();
        if !status_code.is_success() {
            let body = read_error_body_lossy_capped(resp, MAX_ERROR_BODY_BYTES).await;
            return Err(UpdateError::ApiStatus {
                status: status_code.as_u16(),
                body: format_github_api_error_body(status_code.as_u16(), &body),
            });
        }
        let bytes = read_response_bytes_capped(resp, MAX_CHECKSUM_BYTES)
            .await
            .map_err(|err| match err {
                CappedBodyError::Http(e) => UpdateError::Http(e),
                CappedBodyError::TooLarge => UpdateError::InvalidChecksumFormat {
                    asset_name: release.asset_name.clone(),
                },
            })?;
        let text = String::from_utf8_lossy(&bytes);
        return parse_sha256_for_asset(&text, &release.asset_name).ok_or_else(|| {
            UpdateError::InvalidChecksumFormat {
                asset_name: release.asset_name.clone(),
            }
        });
    }

    if let Some(ref digest_hex) = release.inline_sha256 {
        if is_valid_sha256_hex(digest_hex) {
            return Ok(digest_hex.to_ascii_lowercase());
        }
    }

    Err(UpdateError::MissingChecksumAsset {
        version: release.version.clone(),
        asset_name: release.asset_name.clone(),
    })
}

/// Parses a 64-hex SHA-256 digest for `asset_name` from either a multi-line `SHA256SUMS.txt` file
/// or a single-asset `<asset>.sha256` file.
pub fn parse_sha256_for_asset(checksum_text: &str, asset_name: &str) -> Option<String> {
    let mut unnamed_single_digest: Option<String> = None;
    let mut non_empty_lines = 0usize;

    for raw_line in checksum_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        non_empty_lines += 1;

        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        if !is_valid_sha256_hex(first) {
            continue;
        }
        let rest: Vec<&str> = parts.collect();
        if rest.is_empty() {
            unnamed_single_digest = Some(first.to_ascii_lowercase());
            continue;
        }
        let raw_target = rest.join(" ");
        let cleaned_target = raw_target.trim_start_matches('*').trim_start_matches("./");
        let file_part = Path::new(cleaned_target)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(cleaned_target);
        if file_part.eq_ignore_ascii_case(asset_name) {
            return Some(first.to_ascii_lowercase());
        }
    }

    if non_empty_lines == 1 {
        return unnamed_single_digest;
    }
    None
}

/// Verifies that `path` begins with a valid 64-bit little-endian ELF executable/shared header
/// matching `arch.elf_e_machine()` and (when `require_appimage_magic` is true) carries the Type-2
/// AppImage `AI\x02` signature at byte offset `8..11`.
pub fn verify_appimage_elf_header(
    path: &Path,
    arch: TargetArch,
    require_appimage_magic: bool,
) -> Result<(), UpdateError> {
    let mut f = File::open(path)?;
    let mut header = [0u8; 64];
    let mut read_total = 0usize;
    while read_total < header.len() {
        let n = f.read(&mut header[read_total..])?;
        if n == 0 {
            return Err(UpdateError::InvalidAppImageHeader(format!(
                "file truncated ({read_total} bytes < 64-byte ELF64 header)"
            )));
        }
        read_total += n;
    }

    if &header[0..4] != b"\x7fELF" {
        return Err(UpdateError::InvalidAppImageHeader(
            "missing ELF magic (\\x7fELF)".to_string(),
        ));
    }
    if header[4] != 2 {
        return Err(UpdateError::InvalidAppImageHeader(format!(
            "expected 64-bit ELF (EI_CLASS=2), found {}",
            header[4]
        )));
    }
    if header[5] != 1 {
        return Err(UpdateError::InvalidAppImageHeader(format!(
            "expected little-endian ELF (EI_DATA=1), found {}",
            header[5]
        )));
    }
    if require_appimage_magic && &header[8..11] != b"AI\x02" {
        return Err(UpdateError::InvalidAppImageHeader(
            "missing Type-2 AppImage magic (AI\\x02 at offset 8)".to_string(),
        ));
    }

    let e_type = u16::from_le_bytes([header[16], header[17]]);
    if e_type != 2 && e_type != 3 {
        return Err(UpdateError::InvalidAppImageHeader(format!(
            "unexpected ELF type {e_type} (expected ET_EXEC=2 or ET_DYN=3)"
        )));
    }

    let e_machine = u16::from_le_bytes([header[18], header[19]]);
    let expected_machine = arch.elf_e_machine();
    if e_machine != expected_machine {
        return Err(UpdateError::InvalidAppImageHeader(format!(
            "ELF CPU architecture mismatch (found 0x{e_machine:04x}, expected 0x{expected_machine:04x} for {:?})",
            arch
        )));
    }

    Ok(())
}

/// Verifies that `path` begins with a valid Windows PE executable (`MZ` DOS header -> `PE\0\0`
/// signature -> `COFF` machine matching `arch.pe_machine()`).
pub fn verify_pe_header(path: &Path, arch: TargetArch) -> Result<(), UpdateError> {
    use std::io::Seek;

    let mut f = File::open(path)?;
    let mut dos = [0u8; 64];
    f.read_exact(&mut dos).map_err(|_| {
        UpdateError::InvalidAppImageHeader("file truncated (< 64-byte DOS/PE header)".to_string())
    })?;
    if &dos[0..2] != b"MZ" {
        return Err(UpdateError::InvalidAppImageHeader(
            "missing Windows PE DOS magic (MZ)".to_string(),
        ));
    }
    let pe_offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if !(64..=64 * 1024).contains(&pe_offset) {
        return Err(UpdateError::InvalidAppImageHeader(format!(
            "invalid PE header offset ({pe_offset})"
        )));
    }
    f.seek(io::SeekFrom::Start(pe_offset)).map_err(|e| {
        UpdateError::InvalidAppImageHeader(format!("failed to seek to PE header: {e}"))
    })?;
    let mut pe_sig = [0u8; 6];
    f.read_exact(&mut pe_sig).map_err(|_| {
        UpdateError::InvalidAppImageHeader("truncated PE signature/COFF header".to_string())
    })?;
    if &pe_sig[0..4] != b"PE\0\0" {
        return Err(UpdateError::InvalidAppImageHeader(
            "missing PE\\0\\0 signature".to_string(),
        ));
    }
    let machine = u16::from_le_bytes([pe_sig[4], pe_sig[5]]);
    let expected = arch.pe_machine();
    if machine != expected {
        return Err(UpdateError::InvalidAppImageHeader(format!(
            "PE CPU architecture mismatch (found 0x{machine:04x}, expected 0x{expected:04x} for {:?})",
            arch
        )));
    }
    Ok(())
}

fn parse_github_digest_sha256(raw: &str) -> Option<String> {
    let hex_part = raw.trim().strip_prefix("sha256:")?;
    is_valid_sha256_hex(hex_part).then(|| hex_part.to_ascii_lowercase())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn summarize_release_notes(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars).collect();
    format!("{}...", prefix.trim_end())
}

fn build_updater_http_client(timeout: Duration) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .user_agent(format!(
            "OpenBoxSync/{} (+https://github.com/Hananel-Hazan/OpenBoxSync)",
            crate::APP_VERSION
        ))
        .connect_timeout(Duration::from_secs(15))
        .timeout(timeout)
        .build()
}

fn format_github_api_error_body(status: u16, raw_body: &str) -> String {
    let extracted_msg = serde_json::from_str::<serde_json::Value>(raw_body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .and_then(|m| m.as_str())
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty());

    if status == 404 {
        return "no public release found (the repository may be private or have no published releases yet)"
            .to_string();
    }
    if (status == 403 || status == 429)
        && extracted_msg
            .as_deref()
            .unwrap_or(raw_body)
            .to_ascii_lowercase()
            .contains("rate limit")
    {
        return "GitHub API rate limit reached; try again later".to_string();
    }
    if let Some(msg) = extracted_msg {
        return summarize_release_notes(&msg, 300);
    }
    summarize_release_notes(raw_body, 300)
}

fn create_private_temp_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn build_synthetic_appimage_bytes(arch: TargetArch, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[8..11].copy_from_slice(b"AI\x02"); // Type-2 AppImage magic
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&arch.elf_e_machine().to_le_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_semver_ordering_and_tag_normalization() {
        let v044 = SemVer::parse("v0.4.4").unwrap();
        let v045 = SemVer::parse("0.4.5").unwrap();
        let v050_rc1 = SemVer::parse("v0.5.0-rc.1").unwrap();
        let v050 = SemVer::parse("v0.5.0+build123").unwrap();

        assert!(v045 > v044);
        assert!(v050_rc1 > v045);
        assert!(v050 > v050_rc1);
        assert_eq!(v050.normalized_string(), "0.5.0");

        let v049 = SemVer::parse("v0.4.9").unwrap();
        let v0491 = SemVer::parse("0.4.9.1").unwrap();
        let v0492 = SemVer::parse("v0.4.9.2").unwrap();
        let v0492_plus = SemVer::parse("0.4.9+2").unwrap();
        let v0410 = SemVer::parse("0.4.10").unwrap();
        assert!(v0491 > v049);
        assert!(v0492 > v0491);
        assert_eq!(v0492, v0492_plus);
        assert_eq!(v0492.normalized_string(), "0.4.9.2");
        assert!(v0410 > v0492);

        assert!(SemVer::parse("not-a-version").is_err());
    }

    #[test]
    fn test_parse_sha256_for_asset_supports_sha256sums_and_single_digest() {
        let sums = "\
# Release checksums
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  OpenBoxSync-aarch64.AppImage
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *./OpenBoxSync-x86_64.AppImage
";
        assert_eq!(
            parse_sha256_for_asset(sums, "OpenBoxSync-x86_64.AppImage").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            parse_sha256_for_asset(sums, "OpenBoxSync-aarch64.AppImage").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        let single = "FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210\n";
        assert_eq!(
            parse_sha256_for_asset(single, "OpenBoxSync-x86_64.AppImage").as_deref(),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );
    }

    #[test]
    fn test_verify_appimage_elf_header_rejects_bad_magic_and_wrong_arch() {
        let tmp = TempDir::new().unwrap();
        let valid_x64 = tmp.path().join("valid_x64.AppImage");
        fs::write(
            &valid_x64,
            build_synthetic_appimage_bytes(TargetArch::X86_64, b"squashfs-payload"),
        )
        .unwrap();
        assert!(verify_appimage_elf_header(&valid_x64, TargetArch::X86_64, true).is_ok());
        assert!(verify_appimage_elf_header(&valid_x64, TargetArch::Aarch64, true).is_err());

        let html_err = tmp.path().join("error.html");
        fs::write(
            &html_err,
            b"<html>502 Bad Gateway - padding to exceed sixty four bytes of content</html>",
        )
        .unwrap();
        assert!(verify_appimage_elf_header(&html_err, TargetArch::X86_64, true).is_err());
    }

    #[test]
    fn test_format_github_api_error_body_cleans_404_rate_limit_and_json() {
        let raw_404 = r#"{"message":"Not Found","documentation_url":"https://docs.github.com/rest/releases/releases#get-the-latest-release","status":"404"}"#;
        let msg_404 = format_github_api_error_body(404, raw_404);
        assert!(msg_404.contains("no public release found"));
        assert!(!msg_404.contains("documentation_url"));

        let raw_rl = r#"{"message":"API rate limit exceeded for 1.2.3.4","documentation_url":"https://docs.github.com/rest/overview/resources-in-the-rest-api#rate-limiting"}"#;
        let msg_rl = format_github_api_error_body(403, raw_rl);
        assert!(msg_rl.contains("rate limit"));
        assert!(!msg_rl.contains("documentation_url"));

        let raw_500 =
            r#"{"message":"Internal Server Error","documentation_url":"https://docs.github.com"}"#;
        assert_eq!(
            format_github_api_error_body(500, raw_500),
            "Internal Server Error"
        );
    }

    #[test]
    fn test_probe_dir_writable_succeeds_and_leaves_no_probe_files() {
        let tmp = TempDir::new().unwrap();
        assert!(probe_dir_writable(tmp.path()));
        assert_eq!(
            fs::read_dir(tmp.path()).unwrap().count(),
            0,
            "write probe must remove its temporary probe file immediately"
        );
        assert!(!probe_dir_writable(&tmp.path().join("does-not-exist")));
    }

    #[cfg(unix)]
    #[test]
    fn test_run_binary_smoke_check_drains_large_stdout_and_stderr_without_deadlock() {
        let tmp = TempDir::new().unwrap();
        let ok_script = tmp.path().join("smoke_ok.sh");
        fs::write(
            &ok_script,
            "#!/bin/sh\ndd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'O'\ndd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'E' >&2\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o755)).unwrap();
        run_binary_smoke_check(&ok_script, false).unwrap();

        let fail_script = tmp.path().join("smoke_fail.sh");
        fs::write(
            &fail_script,
            "#!/bin/sh\necho 'missing shared lib' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o755)).unwrap();
        let err = run_binary_smoke_check(&fail_script, false).unwrap_err();
        assert!(
            err.to_string().contains("missing shared lib"),
            "expected captured stderr in SmokeCheckFailed, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_is_pid_currently_alive_delegates_and_rejects_invalid_or_overflowing_pids() {
        assert!(!is_pid_currently_alive(0));
        assert!(!is_pid_currently_alive(u32::MAX));
        assert!(!is_pid_currently_alive((i32::MAX as u32) + 1));
        assert!(is_pid_currently_alive(std::process::id()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_resolve_expected_sha256_and_metadata_cap_streaming_response_bodies() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let streamed_body_bytes_sent = Arc::new(AtomicUsize::new(0));
        let sent_ctr = Arc::clone(&streamed_body_bytes_sent);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let sent_ctr = Arc::clone(&sent_ctr);
                tokio::spawn(async move {
                    let mut req_buf = Vec::with_capacity(512);
                    let mut tmp = [0u8; 256];
                    loop {
                        let n = match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        req_buf.extend_from_slice(&tmp[..n]);
                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() > 8192 {
                            break;
                        }
                    }
                    let req_text = String::from_utf8_lossy(&req_buf);
                    let first_line = req_text.lines().next().unwrap_or("");

                    if first_line.starts_with("GET /checksum-cl") {
                        // Advertises an oversized Content-Length; client must abort before reading.
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            MAX_CHECKSUM_BYTES + 1024
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                    } else if first_line.starts_with("GET /checksum-stream") {
                        // Omits Content-Length and tries to stream 8 MiB; client must abort as
                        // soon as chunks cross MAX_CHECKSUM_BYTES instead of buffering the stream.
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n";
                        if stream.write_all(hdr.as_bytes()).await.is_err() {
                            return;
                        }
                        let chunk = vec![b'a'; 16 * 1024];
                        for i in 0..512 {
                            if stream.write_all(&chunk).await.is_err() {
                                break;
                            }
                            sent_ctr.fetch_add(chunk.len(), Ordering::SeqCst);
                            // Pace every 64 KiB so large Linux loopback socket buffers cannot
                            // accept megabytes before the client task reads and closes the stream.
                            if i % 4 == 3 {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                            }
                        }
                    } else if first_line.starts_with("GET /release-oversized") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            MAX_RELEASE_METADATA_BYTES + 4096
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                    } else if first_line.starts_with("GET /error-huge") {
                        let hdr = "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n";
                        if stream.write_all(hdr.as_bytes()).await.is_err() {
                            return;
                        }
                        let chunk = vec![b'E'; 16 * 1024];
                        for _ in 0..32 {
                            if stream.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        let base = format!("http://{addr}");
        let cfg = UpdaterConfig {
            release_api_url: format!("{base}/release-oversized"),
            request_timeout: Duration::from_secs(5),
            download_timeout: Duration::from_secs(5),
            arch: Some(TargetArch::X86_64),
            ..UpdaterConfig::default()
        };

        let make_release = |checksum_path: &str| ReleaseInfo {
            tag_name: "v9.9.9".to_string(),
            version: "9.9.9".to_string(),
            html_url: format!("{base}/releases/v9.9.9"),
            published_at: None,
            body_highlights: String::new(),
            asset_name: "OpenBoxSync-x86_64.AppImage".to_string(),
            appimage_download_url: format!("{base}/app.AppImage"),
            appimage_size: 1024,
            checksum_download_url: Some(format!("{base}{checksum_path}")),
            checksum_asset_name: Some("SHA256SUMS.txt".to_string()),
            inline_sha256: None,
        };

        // 1. Oversized Content-Length rejected before buffering body.
        let err_cl = resolve_expected_sha256(&cfg, &make_release("/checksum-cl"))
            .await
            .unwrap_err();
        assert!(
            matches!(err_cl, UpdateError::InvalidChecksumFormat { .. }),
            "expected InvalidChecksumFormat for oversized Content-Length checksum, got: {err_cl:?}"
        );

        // 2. Oversized chunked/unframed stream aborted promptly once cap is exceeded.
        let err_stream = resolve_expected_sha256(&cfg, &make_release("/checksum-stream"))
            .await
            .unwrap_err();
        assert!(
            matches!(err_stream, UpdateError::InvalidChecksumFormat { .. }),
            "expected InvalidChecksumFormat for oversized streamed checksum, got: {err_stream:?}"
        );
        // The server attempts to write 8 MiB; closing the connection once MAX_CHECKSUM_BYTES is
        // exceeded ensures far less than the full 8 MiB is transferred.
        assert!(
            streamed_body_bytes_sent.load(Ordering::SeqCst) < 4 * 1024 * 1024,
            "expected streaming checksum abort well below 8 MiB, sent={}",
            streamed_body_bytes_sent.load(Ordering::SeqCst)
        );

        // 3. Oversized GitHub release metadata rejected cleanly by `check_for_updates_for_kind`.
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("updater-cap.db")).unwrap();
        let err_meta = check_for_updates_for_kind(
            &store,
            &cfg,
            "0.1.0",
            None,
            UpdateInstallKind::LinuxAppImage,
            true,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_meta, UpdateError::Io(_))
                && err_meta
                    .to_string()
                    .contains("exceeded maximum allowed size"),
            "expected bounded metadata rejection, got: {err_meta:?}"
        );

        // 4. Oversized error response body is bounded cleanly to MAX_ERROR_BODY_BYTES.
        let client = build_updater_http_client(Duration::from_secs(5)).unwrap();
        let err_resp = client
            .get(format!("{base}/error-huge"))
            .send()
            .await
            .unwrap();
        let capped_err = read_error_body_lossy_capped(err_resp, MAX_ERROR_BODY_BYTES).await;
        assert_eq!(capped_err.len(), MAX_ERROR_BODY_BYTES);

        server_task.abort();
    }

    #[test]
    fn test_is_pid_currently_alive_reports_self_on_unix_and_windows() {
        assert!(is_pid_currently_alive(std::process::id()));
        assert!(!is_pid_currently_alive(0));
    }
}
