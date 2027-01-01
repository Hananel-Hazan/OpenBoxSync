use crate::desktop_args::xml_escape;
use ring::digest as ring_digest;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Threshold (in UTF-16 code units / characters) beyond which Windows paths are prefixed
/// with `\\?\` (or `\\?\UNC\`) to avoid legacy 260-character `MAX_PATH` failures.
pub const WINDOWS_EXTENDED_PATH_THRESHOLD: usize = 240;

/// Activity log category recorded when a remote Box item cannot be materialized on Windows
/// due to reserved device names, forbidden characters, or trailing dots/spaces.
pub const ACTIVITY_CATEGORY_WINDOWS_NAME_INCOMPATIBLE: &str = "windows_name_incompatible";

/// Backoff delays used when retrying filesystem operations blocked by transient Windows
/// mandatory file locks (e.g., Office, antivirus real-time scan, Search Indexer).
const LOCK_RETRY_DELAYS_MS: &[u64] = &[25, 50, 100, 200, 400];

/// Cross-platform file identity (`(dev, ino)` on Unix, `(volume_serial, file_index)` on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub dev: i64,
    pub ino: i64,
}

/// Validates a single local file or folder basename against Box's universal REST API naming rules
/// (independent of host OS): rejects `/` and `\` (including literal POSIX backslashes such as
/// Ubuntu `systemd` unit files `snap-canonical\x2dlivepatch-425.mount`), ASCII control chars
/// (`0x00..=0x1F`, `0x7F`), trailing ASCII spaces, Unicode characters outside the Basic
/// Multilingual Plane (`> U+FFFF`, such as 4-byte emojis), `.` / `..`, empty names, and names
/// exceeding Box's 255-character limit.
pub fn validate_box_item_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name == "." || name == ".." {
        return Err("name cannot be empty, '.', or '..'");
    }
    if name.contains('/') || name.contains('\\') {
        return Err("Box forbids '/' and '\\' characters in file and folder names");
    }
    if name
        .chars()
        .any(|c| (c as u32) <= 0x1F || (c as u32) == 0x7F)
    {
        return Err("Box forbids control characters in file and folder names");
    }
    if name.ends_with(' ') {
        return Err("Box forbids trailing spaces in file and folder names");
    }
    if name.chars().any(|c| (c as u32) > 0xFFFF) {
        return Err(
            "Box forbids Unicode characters outside the Basic Multilingual Plane (such as emojis)",
        );
    }
    if name.chars().count() > 255 {
        return Err("name exceeds Box's 255-character limit");
    }
    Ok(())
}

/// Strictly normalizes a relative sync path to forward slashes (`/`), stripping leading/trailing
/// separators and collapsing repeated slashes, returning `Cow::Borrowed` with zero allocation
/// when `raw` is already normalized (no `\`, no leading/trailing `/`, no `//`, and no `.` segment).
pub fn normalize_rel_path_slashes_cow(raw: &str) -> std::borrow::Cow<'_, str> {
    let bytes = raw.as_bytes();
    let mut needs_alloc = false;
    if !bytes.is_empty() {
        if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
            needs_alloc = true;
        } else {
            let mut seg_start = 0usize;
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'\\' {
                    needs_alloc = true;
                    break;
                }
                if b == b'/' {
                    let seg_len = i - seg_start;
                    if seg_len == 0 || (seg_len == 1 && bytes[seg_start] == b'.') {
                        needs_alloc = true;
                        break;
                    }
                    seg_start = i + 1;
                }
            }
            if !needs_alloc {
                let seg_len = bytes.len() - seg_start;
                if seg_len == 1 && bytes[seg_start] == b'.' {
                    needs_alloc = true;
                }
            }
        }
    }
    if !needs_alloc {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(seg);
    }
    std::borrow::Cow::Owned(out)
}

/// Strictly normalizes a relative sync path to forward slashes (`/`), stripping leading/trailing
/// separators and collapsing repeated slashes. Used across all platforms before storing or
/// querying `rel_path` in SQLite.
pub fn normalize_rel_path_slashes(raw: &str) -> String {
    normalize_rel_path_slashes_cow(raw).into_owned()
}

/// Normalizes an already `/`-delimited POSIX relative path while preserving literal backslash (`\`)
/// characters inside Linux/Unix filenames (splitting strictly on `'/'`), returning `Cow::Borrowed`
/// with zero allocation when `raw` is already normalized.
pub fn normalize_posix_rel_path_cow(raw: &str) -> std::borrow::Cow<'_, str> {
    let bytes = raw.as_bytes();
    let mut needs_alloc = false;
    if !bytes.is_empty() {
        if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
            needs_alloc = true;
        } else {
            let mut seg_start = 0usize;
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'/' {
                    if i == seg_start || (i == seg_start + 1 && bytes[seg_start] == b'.') {
                        needs_alloc = true;
                        break;
                    }
                    seg_start = i + 1;
                }
            }
            if !needs_alloc && bytes.len() == seg_start + 1 && bytes[seg_start] == b'.' {
                needs_alloc = true;
            }
        }
    }
    if !needs_alloc {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(seg);
    }
    std::borrow::Cow::Owned(out)
}

/// Normalizes an already `/`-delimited POSIX relative path while preserving literal backslash (`\`)
/// characters inside Linux/Unix filenames (splitting strictly on `'/'`).
pub fn normalize_posix_rel_path(raw: &str) -> String {
    normalize_posix_rel_path_cow(raw).into_owned()
}

/// Converts a `/`-normalized relative path into an OS-native path under `root`, applying
/// Windows extended-length (`\\?\`) prefixing when needed on Windows.
///
/// On Unix, splits strictly on `'/'` so filenames containing literal backslashes (`\`) resolve
/// to their exact on-disk path. On Windows, splits on both `'/'` and `'\\'`.
pub fn rel_path_to_local_path(root: &Path, rel_path: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    #[cfg(windows)]
    let segments = rel_path.split(['/', '\\']);
    #[cfg(not(windows))]
    let segments = rel_path.split('/');
    for seg in segments {
        if seg.is_empty() || seg == "." {
            continue;
        }
        out.push(seg);
    }
    to_os_fs_path(&out)
}

/// Pure, cross-platform formatter adding the Windows `\\?\` (or `\\?\UNC\`) extended-length prefix
/// to an absolute Windows path when its length reaches `threshold` UTF-16 code units.
///
/// Lexically collapses `.`, `..`, and redundant `\` separators before prefixing because Win32
/// verbatim (`\\?\`) paths bypass kernel path normalization and reject `.`/`..`/`\\` segments.
/// Leaves paths that already start with `\\?\` or `\\.\`, relative paths, and short paths untouched.
pub fn apply_windows_extended_prefix_str(raw: &str, threshold: usize) -> String {
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return raw.to_string();
    }

    // Normalize forward slashes to backslashes for Windows path canonical form.
    let normalized: String = raw
        .chars()
        .map(|c| if c == '/' { '\\' } else { c })
        .collect();

    if normalized.encode_utf16().count() < threshold {
        return raw.to_string();
    }

    // Check UNC path: `\\server\share\...`
    if let Some(rest) = normalized.strip_prefix(r"\\") {
        if !rest.is_empty() && !rest.starts_with('\\') {
            let mut parts = rest.split('\\').filter(|s| !s.is_empty());
            if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
                let mut stack: Vec<&str> = Vec::new();
                for seg in parts {
                    match seg {
                        "." => {}
                        ".." => {
                            stack.pop();
                        }
                        other => stack.push(other),
                    }
                }
                let mut out = format!(r"\\?\UNC\{server}\{share}");
                for seg in stack {
                    out.push('\\');
                    out.push_str(seg);
                }
                return out;
            }
            return format!(r"\\?\UNC\{rest}");
        }
    }

    // Check drive-rooted absolute path: `C:\...`
    let bytes = normalized.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let drive_prefix = &normalized[..2];
        let mut stack: Vec<&str> = Vec::new();
        for seg in normalized[3..].split('\\') {
            match seg {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                other => stack.push(other),
            }
        }
        let mut out = format!(r"\\?\{drive_prefix}\");
        for (i, seg) in stack.iter().enumerate() {
            if i > 0 {
                out.push('\\');
            }
            out.push_str(seg);
        }
        return out;
    }

    raw.to_string()
}

/// Returns a filesystem path safe for OS calls, applying `\\?\` extended-length prefixing on
/// Windows when the path exceeds [`WINDOWS_EXTENDED_PATH_THRESHOLD`]. On Unix, returns `path` unchanged.
pub fn to_os_fs_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        let prefixed = apply_windows_extended_prefix_str(&raw, WINDOWS_EXTENDED_PATH_THRESHOLD);
        if prefixed.as_str() == raw.as_ref() {
            path.to_path_buf()
        } else {
            PathBuf::from(prefixed)
        }
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Strips a leading `\\?\UNC\` or `\\?\` prefix for human-readable display/comparison on Windows.
pub fn strip_windows_extended_prefix(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

/// Strips a leading Windows `\\?\` / `\\?\UNC\` verbatim prefix from a `Path` (no-op on Unix).
pub fn strip_windows_extended_prefix_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str() {
            return PathBuf::from(strip_windows_extended_prefix(raw));
        }
    }
    path.to_path_buf()
}

/// Reason a remote Box filename cannot be created on Windows filesystems.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsNameViolation {
    Empty,
    ForbiddenChar { component: String, ch: char },
    ControlChar { component: String, code: u32 },
    ReservedDeviceName { component: String, stem: String },
    TrailingDotOrSpace { component: String },
}

impl std::fmt::Display for WindowsNameViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "path component is empty"),
            Self::ForbiddenChar { component, ch } => write!(
                f,
                "name '{component}' contains Windows-forbidden character '{ch}'"
            ),
            Self::ControlChar { component, code } => write!(
                f,
                "name '{component}' contains Windows-forbidden control character (0x{code:02X})"
            ),
            Self::ReservedDeviceName { component, stem } => write!(
                f,
                "name '{component}' uses Windows reserved device name '{stem}'"
            ),
            Self::TrailingDotOrSpace { component } => write!(
                f,
                "name '{component}' ends with a dot or space, which Windows does not allow"
            ),
        }
    }
}

const WINDOWS_RESERVED_DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates a single path segment (file or folder name) against Windows filename rules:
/// - Forbidden characters: `< > : " / \ | ? *` and ASCII control chars `0x00..=0x1F`
/// - Reserved DOS device names (case-insensitive, bare or with extension like `CON.txt` or `nul.tar.gz`)
/// - Trailing ASCII space `' '` or dot `'.'`
pub fn validate_windows_component_name(name: &str) -> Result<(), WindowsNameViolation> {
    if name.is_empty() {
        return Err(WindowsNameViolation::Empty);
    }

    for ch in name.chars() {
        let code = ch as u32;
        if code <= 0x1F {
            return Err(WindowsNameViolation::ControlChar {
                component: name.to_string(),
                code,
            });
        }
        if matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            return Err(WindowsNameViolation::ForbiddenChar {
                component: name.to_string(),
                ch,
            });
        }
    }

    if name.ends_with('.') || name.ends_with(' ') {
        return Err(WindowsNameViolation::TrailingDotOrSpace {
            component: name.to_string(),
        });
    }

    // Windows treats reserved names as invalid both bare (`CON`) and with any extension (`CON.txt`,
    // `CON .txt`, `nul.tar.gz`). Strip trailing spaces/dots from the first dot-delimited stem.
    let raw_stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper_stem = raw_stem.to_ascii_uppercase();
    if WINDOWS_RESERVED_DEVICE_NAMES.contains(&upper_stem.as_str()) {
        return Err(WindowsNameViolation::ReservedDeviceName {
            component: name.to_string(),
            stem: upper_stem,
        });
    }

    Ok(())
}

/// Validates every segment of a `/`-separated relative Box path against Windows filename rules.
pub fn validate_windows_rel_path(rel_path: &str) -> Result<(), WindowsNameViolation> {
    let trimmed = rel_path.trim_matches('/');
    if trimmed.is_empty() {
        return Err(WindowsNameViolation::Empty);
    }
    for segment in trimmed.split('/') {
        validate_windows_component_name(segment)?;
    }
    Ok(())
}

/// Returns `true` when `err` represents a transient Windows file-sharing or mandatory lock error
/// (`ERROR_SHARING_VIOLATION` = 32, `ERROR_LOCK_VIOLATION` = 33, or transient `ERROR_ACCESS_DENIED` = 5
/// during Office saves / antivirus scans).
pub fn is_transient_lock_error(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        if matches!(err.raw_os_error(), Some(32 | 33 | 5)) {
            return true;
        }
    }
    #[cfg(not(windows))]
    {
        // Still recognize explicit raw codes in cross-platform unit tests if constructed.
        let _ = err;
    }
    false
}

/// Whether the error means that no file or folder stands at the path that was looked at. Any other
/// error says nothing about that: a folder that cannot be read is not a deleted folder.
pub fn means_nothing_is_there(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Whether this program or the whole computer ran out of something, so that the next file would
/// fail in the same way.
pub fn is_lack_of_resources(err: &io::Error) -> bool {
    #[cfg(unix)]
    let codes = [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::ENOBUFS];
    // Too many open files; not enough memory; insufficient system resources.
    #[cfg(windows)]
    let codes = [4, 8, 14, 1450];
    err.kind() == io::ErrorKind::OutOfMemory
        || err.raw_os_error().is_some_and(|code| codes.contains(&code))
}

/// Whether the disk, or the connection to a network disk, reports a fault at this place. Other
/// places on it may still be readable.
pub fn is_disk_fault(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    let codes = [
        libc::EIO,
        libc::ENXIO,
        libc::ENODEV,
        libc::EUCLEAN,
        libc::EBADMSG,
        libc::ESTALE,
        libc::ENOTCONN,
        libc::ECONNABORTED,
        libc::EHOSTDOWN,
        libc::EHOSTUNREACH,
        libc::ETIMEDOUT,
        libc::EREMOTEIO,
    ];
    #[cfg(all(unix, not(target_os = "linux")))]
    let codes = [libc::EIO, libc::ENXIO, libc::ENODEV, libc::ESTALE];
    // Data error; sector not found; general failure; device or network name gone; device error;
    // file or disk structure damaged.
    #[cfg(windows)]
    let codes = [23, 27, 31, 55, 64, 1117, 1392, 1393];
    err.raw_os_error().is_some_and(|code| codes.contains(&code))
}

/// Pure helper testing whether a Windows raw Win32 error code is a transient sharing/lock error.
pub fn is_windows_sharing_or_lock_code(code: i32) -> bool {
    matches!(code, 32 | 33 | 5)
}

/// Retries a fallible filesystem operation on transient Windows mandatory file locks using
/// bounded exponential backoff (`25ms -> 50ms -> 100ms -> 200ms -> 400ms`).
pub fn retry_on_lock_io_with<T, F, P>(
    mut op: F,
    is_retryable: P,
    delays_ms: &[u64],
) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
    P: Fn(&io::Error) -> bool,
{
    let mut attempt = 0usize;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) if attempt < delays_ms.len() && is_retryable(&err) => {
                let ms = delays_ms[attempt];
                attempt += 1;
                if ms > 0 {
                    std::thread::sleep(Duration::from_millis(ms));
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// Retries a synchronous filesystem operation when Windows returns a transient sharing/lock error.
pub fn retry_on_lock_io<T, F>(op: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    retry_on_lock_io_with(op, is_transient_lock_error, LOCK_RETRY_DELAYS_MS)
}

/// Makes names already created, replaced, or removed inside `dir` survive a power cut.
///
/// Syncing a file protects only its contents: until the directory itself is synced, a power cut
/// can bring back the old name (or the old file behind it) even though the database already
/// records the new state. Call this after the change and before recording it.
///
/// Best effort: the change is already in place, and some filesystems refuse to sync directories,
/// so a failure is logged rather than reported. No-op on Windows, which cannot sync a directory
/// through the standard file API.
pub fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        match fs::File::open(dir).and_then(|d| d.sync_all()) {
            Ok(()) => {
                #[cfg(test)]
                synced_dirs::record(dir);
            }
            // The directory itself was removed; syncing its parent covers that change.
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::debug!(dir = %dir.display(), error = %err, "could not sync directory");
            }
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// The kernel writes changed data to disk by itself within about 30 seconds.
#[cfg(unix)]
const WRITTEN_BACK_BY_KERNEL_AFTER: Duration = Duration::from_secs(60);

/// Makes a file that was changed moments ago survive a power cut, together with its name.
///
/// Best effort, like [`sync_dir`]. Older files are already on disk and cost only a `stat`. No-op on
/// Windows, where syncing needs write access to the user's file.
pub fn sync_if_recently_changed(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // The change time, because tools such as `cp -p` and `tar` write new files with an old
        // modification time.
        let is_recent = |meta: &fs::Metadata| {
            let changed = Duration::new(meta.ctime().max(0) as u64, meta.ctime_nsec() as u32);
            std::time::UNIX_EPOCH
                .checked_add(changed)
                .and_then(|changed| changed.elapsed().ok())
                .is_none_or(|age| age < WRITTEN_BACK_BY_KERNEL_AFTER)
        };
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() && is_recent(&meta) => {}
            _ => return,
        }
        if let Err(err) = fs::File::open(path).and_then(|file| file.sync_all()) {
            tracing::debug!(path = %path.display(), error = %err, "could not sync file");
            return;
        }
        if let Some(parent) = path.parent() {
            sync_dir(parent);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Records which directories [`sync_dir`] synced, so tests can assert the ordering guarantee that
/// only a real power cut would otherwise reveal.
#[cfg(all(test, unix))]
pub(crate) mod synced_dirs {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static SYNCED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(super) fn record(dir: &Path) {
        SYNCED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(dir.to_path_buf());
    }

    /// Number of times `dir` was synced. Use a directory unique to the test.
    pub(crate) fn count(dir: &Path) -> usize {
        SYNCED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|d| d.as_path() == dir)
            .count()
    }
}

/// Atomically renames `from` -> `to` and makes the new name survive a power cut ([`sync_dir`]),
/// applying Windows `\\?\` extended-path prefixing and bounded retry around Windows mandatory
/// file locks (Office / antivirus handles).
pub fn rename_with_lock_retry(from: &Path, to: &Path) -> io::Result<()> {
    let src = to_os_fs_path(from);
    let dst = to_os_fs_path(to);
    retry_on_lock_io(|| fs::rename(&src, &dst))?;
    if let Some(parent) = dst.parent() {
        sync_dir(parent);
    }
    Ok(())
}

/// Removes a file, applying Windows `\\?\` extended-path prefixing and bounded retry around
/// transient Windows sharing/lock errors.
pub fn remove_file_with_lock_retry(path: &Path) -> io::Result<()> {
    let target = to_os_fs_path(path);
    retry_on_lock_io(|| fs::remove_file(&target))
}

/// Removes an empty directory, applying Windows `\\?\` extended-path prefixing and bounded retry
/// around transient Windows sharing/lock errors.
pub fn remove_dir_with_lock_retry(path: &Path) -> io::Result<()> {
    let target = to_os_fs_path(path);
    retry_on_lock_io(|| fs::remove_dir(&target))
}

/// Removes a directory recursively, applying Windows `\\?\` extended-path prefixing and bounded
/// retry around transient Windows sharing/lock errors.
pub fn remove_dir_all_with_lock_retry(path: &Path) -> io::Result<()> {
    let target = to_os_fs_path(path);
    retry_on_lock_io(|| fs::remove_dir_all(&target))
}

/// Static PowerShell script used on Windows to display Toast notifications.
///
/// All dynamic values (`OBS_TOAST_XML`, `OBS_TOAST_TAG`, `OBS_TOAST_APP_ID`) are passed via child
/// process environment variables rather than interpolated into `-Command`, eliminating PowerShell
/// quoting/injection vectors (including Windows PowerShell 5.1 Unicode typographic quotes).
pub const WINDOWS_TOAST_PS_SCRIPT: &str = "\
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; \
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
$xml.LoadXml($env:OBS_TOAST_XML); \
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); \
if ($env:OBS_TOAST_TAG) { $toast.Tag = $env:OBS_TOAST_TAG; $toast.Group = 'obs' }; \
try { [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:OBS_TOAST_APP_ID).Show($toast) } \
catch { [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($toast) }";

pub const OBS_TOAST_XML_ENV: &str = "OBS_TOAST_XML";
pub const OBS_TOAST_TAG_ENV: &str = "OBS_TOAST_TAG";
pub const OBS_TOAST_APP_ID_ENV: &str = "OBS_TOAST_APP_ID";

/// Static PowerShell script used on Windows to open a native `FolderBrowserDialog`.
///
/// All dynamic values (`OBS_PICKER_TITLE`, `OBS_PICKER_INITIAL`) are passed via child process
/// environment variables so untrusted directory names or titles are never parsed by PowerShell.
/// Guards `UseDescriptionForTitle` via `PSObject.Properties` for Windows PowerShell 5.1 (.NET 4.x)
/// compatibility.
pub const WINDOWS_DIR_PICKER_PS_SCRIPT: &str = "\
Add-Type -AssemblyName System.Windows.Forms; \
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog; \
$dlg.Description = $env:OBS_PICKER_TITLE; \
if ($dlg.PSObject.Properties['UseDescriptionForTitle']) { $dlg.UseDescriptionForTitle = $true }; \
if ($env:OBS_PICKER_INITIAL) { $dlg.SelectedPath = $env:OBS_PICKER_INITIAL }; \
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { \
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
Write-Output $dlg.SelectedPath }";

pub const OBS_PICKER_TITLE_ENV: &str = "OBS_PICKER_TITLE";
pub const OBS_PICKER_INITIAL_ENV: &str = "OBS_PICKER_INITIAL";

fn strip_illegal_xml10_control_chars(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            let code = c as u32;
            code == 0x09 || code == 0x0A || code == 0x0D || code >= 0x20
        })
        .collect()
}

/// Sanitizes a Windows Toast notification `Tag` identifier (`<= 16` ASCII `[A-Za-z0-9_-]`).
pub fn sanitize_windows_toast_tag(raw: &str) -> String {
    let mut out = String::with_capacity(16);
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
        if out.len() >= 16 {
            break;
        }
    }
    if out.is_empty() {
        "obs".to_string()
    } else {
        out
    }
}

/// Builds XML-escaped `ToastGeneric` payload for `Windows.Data.Xml.Dom.XmlDocument::LoadXml`.
pub fn build_windows_toast_xml(title: &str, body: &str) -> String {
    let safe_title = xml_escape(&strip_illegal_xml10_control_chars(title));
    let safe_body = xml_escape(&strip_illegal_xml10_control_chars(body));
    format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>{safe_title}</text><text>{safe_body}</text></binding></visual></toast>"
    )
}

/// Returns the static Windows Toast PowerShell script alongside the environment variables carrying
/// all dynamic toast fields (explicitly overriding `OBS_TOAST_TAG` to empty when unset).
pub fn build_windows_toast_command_parts(
    title: &str,
    body: &str,
    slot_key: Option<&str>,
    app_id: &str,
) -> (&'static str, [(&'static str, String); 3]) {
    let xml = build_windows_toast_xml(title, body);
    let tag = slot_key.map(sanitize_windows_toast_tag).unwrap_or_default();
    (
        WINDOWS_TOAST_PS_SCRIPT,
        [
            (OBS_TOAST_XML_ENV, xml),
            (OBS_TOAST_TAG_ENV, tag),
            (OBS_TOAST_APP_ID_ENV, app_id.to_string()),
        ],
    )
}

/// Returns the static Windows directory picker PowerShell script alongside the environment
/// variables carrying `title` and optional existing `initial_dir`.
pub fn build_windows_dir_picker_command_parts(
    title: &str,
    initial_dir: Option<&Path>,
) -> (&'static str, [(&'static str, OsString); 2]) {
    let initial = initial_dir
        .map(|d| d.as_os_str().to_os_string())
        .unwrap_or_default();
    (
        WINDOWS_DIR_PICKER_PS_SCRIPT,
        [
            (OBS_PICKER_TITLE_ENV, OsString::from(title)),
            (OBS_PICKER_INITIAL_ENV, initial),
        ],
    )
}

fn is_path_absolute_any_os(path: &Path) -> bool {
    if path.is_absolute() {
        return true;
    }
    let raw = path.to_string_lossy();
    let b = raw.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || raw.starts_with(r"\\")
}

/// Derives a deterministic, collision-resistant Windows Named Pipe path
/// (`\\.\pipe\openboxsync-<24-hex>`) from an IPC endpoint / state-root `socket_path`.
///
/// Resolves relative paths against `std::env::current_dir()`, canonicalizes an existing parent
/// directory (expanding Windows 8.3 short names and stripping `\\?\` verbatim prefixes) before
/// re-joining `file_name()`, and normalizes separators and ASCII case so equivalent paths always
/// map to the exact same Named Pipe.
pub fn windows_pipe_name_for_path(socket_path: &Path) -> String {
    let rooted = if !is_path_absolute_any_os(socket_path) {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(socket_path),
            Err(_) => socket_path.to_path_buf(),
        }
    } else {
        socket_path.to_path_buf()
    };

    let mut normalized = PathBuf::new();
    for comp in rooted.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    let resolved = match (normalized.parent(), normalized.file_name()) {
        (Some(parent), Some(file_name)) if !parent.as_os_str().is_empty() && parent.exists() => {
            match fs::canonicalize(parent) {
                Ok(canon_parent) => {
                    strip_windows_extended_prefix_path(&canon_parent).join(file_name)
                }
                Err(_) => normalized,
            }
        }
        _ => normalized,
    };

    let canonical = strip_windows_extended_prefix(&resolved.to_string_lossy())
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let digest = ring_digest::digest(&ring_digest::SHA256, canonical.as_bytes());
    let short_hex = hex::encode(&digest.as_ref()[..12]);
    format!(r"\\.\pipe\openboxsync-{short_hex}")
}

/// Checks if a portable `<exe>.home` directory exists beside `exe_path` (e.g.,
/// `OpenBoxSync.exe.home\` beside `OpenBoxSync.exe`, or `openboxsync.exe.home\` beside
/// `openboxsync.exe`), returning that directory when present on disk.
pub fn detect_portable_exe_home_dir(exe_path: &Path) -> Option<PathBuf> {
    let mut candidate = exe_path.as_os_str().to_os_string();
    candidate.push(".home");
    let direct = PathBuf::from(candidate);
    if direct.is_dir() {
        return Some(direct);
    }

    // Also support launching `openboxsync-ui.exe` next to `OpenBoxSync.exe.home` or `openboxsync.exe.home`.
    if let Some(dir) = exe_path.parent() {
        for shared_name in ["OpenBoxSync.exe.home", "openboxsync.exe.home"] {
            let sibling = dir.join(shared_name);
            if sibling.is_dir() {
                return Some(sibling);
            }
        }
    }

    None
}

/// Copies a file, symlink, or directory tree recursively to `dst`, preserving file modification
/// times. Call [`sync_tree`] on `dst` before removing the source originals.
pub fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    let os_src = to_os_fs_path(src);
    let os_dst = to_os_fs_path(dst);
    let meta = fs::symlink_metadata(&os_src)?;
    if meta.file_type().is_symlink() {
        return copy_symlink(&os_src, &meta, &os_dst);
    }
    if meta.is_dir() {
        fs::create_dir_all(&os_dst)?;
        for entry in fs::read_dir(&os_src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else if meta.is_file() {
        fs::copy(&os_src, &os_dst)?;
        if let Ok(mtime) = meta.modified() {
            let _ = open_for_attributes(&os_dst).and_then(|f| f.set_modified(mtime));
        }
    }
    Ok(())
}

/// Opens a file with write access when permitted, falling back to read-only access for metadata or
/// sync operations where the OS allows it.
fn open_for_attributes(path: &Path) -> io::Result<fs::File> {
    let writable = fs::OpenOptions::new().write(true).open(path);
    writable.or_else(|_| fs::File::open(path))
}

/// Returns once every file and directory entry inside `path` has been flushed to disk.
///
/// Uses scoped file + directory `fsync` rather than Linux `syncfs()`, which would stall the
/// entire host filesystem flushing unrelated dirty pages. On Windows, temporarily clears the
/// read-only attribute if `FlushFileBuffers` requires write access and restores it afterwards.
pub fn sync_tree(path: &Path) -> io::Result<()> {
    fn sync_file_durable(os_path: &Path) -> io::Result<()> {
        match fs::OpenOptions::new().write(true).open(os_path) {
            Ok(f) => f.sync_all(),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                #[cfg(windows)]
                {
                    if let Ok(meta) = fs::metadata(os_path) {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            #[allow(clippy::permissions_set_readonly_false)]
                            perms.set_readonly(false);
                            if fs::set_permissions(os_path, perms.clone()).is_ok() {
                                let res = fs::OpenOptions::new()
                                    .write(true)
                                    .open(os_path)
                                    .and_then(|f| f.sync_all());
                                perms.set_readonly(true);
                                let _ = fs::set_permissions(os_path, perms);
                                return res;
                            }
                        }
                    }
                    // Fall back to read-only open if ACLs still deny write access; ignore
                    // `PermissionDenied` from `FlushFileBuffers` on unmodifiable read-only files.
                    match fs::File::open(os_path).and_then(|f| f.sync_all()) {
                        Ok(()) => Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
                        Err(e) => Err(e),
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = err;
                    fs::File::open(os_path)?.sync_all()
                }
            }
            Err(_) => fs::File::open(os_path)?.sync_all(),
        }
    }

    fn sync_tree_inner(path: &Path) -> io::Result<()> {
        let os_path = to_os_fs_path(path);
        let meta = fs::symlink_metadata(&os_path)?;
        if meta.is_dir() {
            for entry in fs::read_dir(&os_path)? {
                sync_tree_inner(&entry?.path())?;
            }
            sync_dir(&os_path);
        } else if meta.is_file() {
            sync_file_durable(&os_path)?;
        }
        Ok(())
    }
    sync_tree_inner(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            sync_dir(&to_os_fs_path(parent));
        }
    }
    Ok(())
}

fn copy_symlink(src: &Path, meta: &fs::Metadata, dst: &Path) -> io::Result<()> {
    let target = fs::read_link(src)?;
    #[cfg(unix)]
    {
        let _ = meta;
        std::os::unix::fs::symlink(&target, dst)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        let is_dir_link =
            meta.file_type().is_symlink_dir() || fs::metadata(src).is_ok_and(|m| m.is_dir());
        if is_dir_link {
            std::os::windows::fs::symlink_dir(&target, dst)
        } else {
            std::os::windows::fs::symlink_file(&target, dst)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (meta, &target, dst);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("cannot copy the link {}", src.display()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_rel_path_slashes_converts_backslashes_and_collapses() {
        assert_eq!(normalize_rel_path_slashes(r"a\b\c.txt"), "a/b/c.txt");
        assert_eq!(normalize_rel_path_slashes("/a//b/./c/"), "a/b/c");
        assert_eq!(normalize_rel_path_slashes(r"\foo\\bar\"), "foo/bar");
        assert_eq!(normalize_rel_path_slashes(""), "");
    }

    #[test]
    fn test_normalize_posix_rel_path_preserves_literal_backslashes_and_spaces() {
        assert_eq!(
            normalize_posix_rel_path(r"etc/systemd/system/snap-canonical\x2dlivepatch-425.mount"),
            r"etc/systemd/system/snap-canonical\x2dlivepatch-425.mount"
        );
        assert_eq!(
            normalize_posix_rel_path(r"/a//./b\c/d\e.txt/"),
            r"a/b\c/d\e.txt"
        );
        assert_eq!(
            normalize_posix_rel_path("Image Series Stitched /frame 01.tif"),
            "Image Series Stitched /frame 01.tif"
        );
        assert_eq!(normalize_posix_rel_path("///./"), "");
        assert_eq!(normalize_posix_rel_path(""), "");
    }

    #[test]
    fn test_rel_path_to_local_path_backslash_semantics() {
        #[cfg(not(windows))]
        {
            let root = Path::new("/backup_root");
            let local = rel_path_to_local_path(
                root,
                r"etc/systemd/system/snap-canonical\x2dlivepatch-425.mount",
            );
            assert_eq!(
                local,
                PathBuf::from(
                    r"/backup_root/etc/systemd/system/snap-canonical\x2dlivepatch-425.mount"
                )
            );
            assert_eq!(
                local.file_name().and_then(|n| n.to_str()),
                Some(r"snap-canonical\x2dlivepatch-425.mount")
            );
            let spaced = rel_path_to_local_path(root, "Image Series Stitched /frame.tif");
            assert_eq!(
                spaced,
                PathBuf::from("/backup_root/Image Series Stitched /frame.tif")
            );
        }

        #[cfg(windows)]
        {
            let root = Path::new(r"C:\Backup");
            let local = rel_path_to_local_path(root, r"sub/nested\file.txt");
            assert_eq!(local, PathBuf::from(r"C:\Backup\sub\nested\file.txt"));
        }
    }

    #[test]
    fn test_windows_extended_path_prefixing() {
        // Short paths are untouched
        assert_eq!(
            apply_windows_extended_prefix_str(r"C:\Users\Alice\Box\a.txt", 240),
            r"C:\Users\Alice\Box\a.txt"
        );
        // Long drive-rooted path gets `\\?\`
        let long_tail = "segment/".repeat(35);
        let long_drive = format!(r"C:\Users\Alice\{long_tail}file.pdf");
        let prefixed = apply_windows_extended_prefix_str(&long_drive, 240);
        assert!(prefixed.starts_with(r"\\?\C:\Users\Alice\"));
        assert!(!prefixed.contains('/'));
        assert_eq!(
            strip_windows_extended_prefix(&prefixed),
            long_drive.replace('/', r"\")
        );

        // Long UNC path gets `\\?\UNC\`
        let long_unc = format!(r"\\fileserver\share\{long_tail}file.pdf");
        let prefixed_unc = apply_windows_extended_prefix_str(&long_unc, 240);
        assert!(prefixed_unc.starts_with(r"\\?\UNC\fileserver\share\"));
        assert_eq!(
            strip_windows_extended_prefix(&prefixed_unc),
            long_unc.replace('/', r"\")
        );

        // Already prefixed path is idempotent
        assert_eq!(apply_windows_extended_prefix_str(&prefixed, 240), prefixed);

        // Relative dot / dot-dot and redundant separators must be lexically collapsed
        // before prepending `\\?\` (Win32 bypasses path normalization on verbatim paths).
        let long_dirty_drive = format!(r"C:\Users\.\Alice\tmp\..\{long_tail}\\sub\.\..\file.pdf");
        let clean_drive = apply_windows_extended_prefix_str(&long_dirty_drive, 240);
        assert!(clean_drive.starts_with(r"\\?\C:\Users\Alice\"));
        assert!(!clean_drive.contains(r"\.\"));
        assert!(!clean_drive.contains(r"\..\"));
        assert!(!clean_drive[4..].contains(r"\\"));
        assert!(clean_drive.ends_with(r"\file.pdf"));

        let long_dirty_unc = format!(r"\\fileserver\share\.\a\b\..\{long_tail}file.pdf");
        let clean_unc = apply_windows_extended_prefix_str(&long_dirty_unc, 240);
        assert!(clean_unc.starts_with(r"\\?\UNC\fileserver\share\a\"));
        assert!(!clean_unc.contains(r"\.\"));
        assert!(!clean_unc.contains(r"\..\"));
    }

    #[test]
    fn test_validate_windows_component_and_rel_path_rules() {
        // Valid names
        assert!(validate_windows_rel_path("Documents/2026/report_final.pdf").is_ok());
        assert!(validate_windows_rel_path("console/printer/com10.txt").is_ok());
        assert!(validate_windows_rel_path("שלום/תיקייה/file (1).xlsx").is_ok());

        // Reserved DOS device names (bare, lowercase, with extension, or trailing spaces before dot)
        for bad in [
            "CON",
            "con.txt",
            "Prn.pdf",
            "AUX",
            "nul.tar.gz",
            "COM1",
            "com9.log",
            "LPT1.doc",
            "lpt9",
            "sub/NUL/file.txt",
        ] {
            assert!(
                matches!(
                    validate_windows_rel_path(bad),
                    Err(WindowsNameViolation::ReservedDeviceName { .. })
                ),
                "expected ReservedDeviceName for '{bad}'"
            );
        }

        // Forbidden characters
        for bad in [
            "a<b.txt",
            "a>b.txt",
            "12:30 meeting.txt",
            r#"quote"name.txt"#,
            "pipe|name.txt",
            "what?.txt",
            "star*.txt",
            r"back\slash.txt",
        ] {
            assert!(
                matches!(
                    validate_windows_component_name(bad),
                    Err(WindowsNameViolation::ForbiddenChar { .. })
                ),
                "expected ForbiddenChar for '{bad}'"
            );
        }

        // Control chars
        assert!(matches!(
            validate_windows_component_name("line\nbreak.txt"),
            Err(WindowsNameViolation::ControlChar { .. })
        ));

        // Trailing dot or space
        for bad in ["trailing.", "trailing ", "sub/dir./file.txt", "sub/dir /a"] {
            assert!(
                matches!(
                    validate_windows_rel_path(bad),
                    Err(WindowsNameViolation::TrailingDotOrSpace { .. })
                ),
                "expected TrailingDotOrSpace for '{bad}'"
            );
        }
    }

    #[test]
    fn test_retry_on_lock_io_retries_transient_errors_and_stops_on_fatal() {
        let mut attempts = 0usize;
        let result = retry_on_lock_io_with(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(io::Error::from_raw_os_error(32))
                } else {
                    Ok("succeeded")
                }
            },
            |e| {
                e.raw_os_error()
                    .is_some_and(is_windows_sharing_or_lock_code)
            },
            &[0, 0, 0, 0],
        )
        .unwrap();
        assert_eq!(result, "succeeded");
        assert_eq!(attempts, 3);

        // Non-lock error fails immediately on first attempt
        let mut fatal_attempts = 0usize;
        let fatal = retry_on_lock_io_with(
            || -> io::Result<()> {
                fatal_attempts += 1;
                Err(io::Error::new(io::ErrorKind::NotFound, "missing"))
            },
            |e| {
                e.raw_os_error()
                    .is_some_and(is_windows_sharing_or_lock_code)
            },
            &[0, 0, 0],
        );
        assert!(fatal.is_err());
        assert_eq!(fatal_attempts, 1);
    }

    #[test]
    fn test_windows_pipe_name_is_deterministic_and_case_separator_insensitive() {
        let p1 = windows_pipe_name_for_path(Path::new(r"C:\Users\Alice\OpenBoxSync\run.sock"));
        let p2 = windows_pipe_name_for_path(Path::new("c:/users/alice/openboxsync/run.sock"));
        let p3 = windows_pipe_name_for_path(Path::new(r"C:\Users\Bob\OpenBoxSync\run.sock"));
        assert!(p1.starts_with(r"\\.\pipe\openboxsync-"));
        assert_eq!(p1, p2);
        assert_ne!(p1, p3);
    }

    #[test]
    fn test_windows_pipe_name_relative_and_absolute_equivalence() {
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            windows_pipe_name_for_path(Path::new("run.sock")),
            windows_pipe_name_for_path(&cwd.join("run.sock"))
        );
        assert_eq!(
            windows_pipe_name_for_path(Path::new("./nonexistent-obs-state/run.sock")),
            windows_pipe_name_for_path(&cwd.join("nonexistent-obs-state").join("run.sock"))
        );

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let direct = state_dir.join("run.sock");
        let dotted = state_dir.join("..").join("state").join("run.sock");
        assert_eq!(
            windows_pipe_name_for_path(&direct),
            windows_pipe_name_for_path(&dotted)
        );
    }

    #[test]
    fn test_windows_powershell_scripts_isolate_unicode_quotes_and_metacharacters() {
        let hostile_title =
            "Shared \u{2018}file\u{2019} \u{201A}$(calc.exe)\u{201B}; `whoami` <tag>&\"'";
        let hostile_body = "Path C:\\Box\\\u{2018}; Start-Process calc #\u{2019} `n $(1+1) & <ok>";
        let hostile_slot = "slot\u{2018}';calc";

        let (toast_script, toast_env) = build_windows_toast_command_parts(
            hostile_title,
            hostile_body,
            Some(hostile_slot),
            "OpenBoxSync.Desktop",
        );
        assert_eq!(toast_script, WINDOWS_TOAST_PS_SCRIPT);
        for forbidden in [
            "\u{2018}",
            "\u{2019}",
            "\u{201A}",
            "\u{201B}",
            "calc.exe",
            "whoami",
            "Start-Process",
            "$(",
            "`",
            "SuppressPopup",
        ] {
            assert!(
                !toast_script.contains(forbidden),
                "toast script must never contain dynamic/forbidden token `{forbidden}`"
            );
        }
        assert!(toast_script.contains("$env:OBS_TOAST_XML"));
        assert!(toast_script.contains("$env:OBS_TOAST_TAG"));
        assert!(toast_script.contains("$env:OBS_TOAST_APP_ID"));

        let xml_val = &toast_env[0].1;
        assert_eq!(toast_env[0].0, OBS_TOAST_XML_ENV);
        assert!(xml_val.contains("&lt;tag&gt;&amp;&quot;&apos;"));
        assert!(xml_val.contains('\u{2018}'));
        assert_eq!(toast_env[1].0, OBS_TOAST_TAG_ENV);
        assert!(toast_env[1]
            .1
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_eq!(
            toast_env[2],
            (OBS_TOAST_APP_ID_ENV, "OpenBoxSync.Desktop".to_string())
        );

        let (_, no_slot_env) =
            build_windows_toast_command_parts("Title", "Body", None, "OpenBoxSync.Desktop");
        assert_eq!(no_slot_env[1], (OBS_TOAST_TAG_ENV, String::new()));

        let hostile_dir = Path::new("C:\\Users\\Alice\\\u{2018}; $(calc.exe) `id`\u{2019}");
        let (picker_script, picker_env) =
            build_windows_dir_picker_command_parts(hostile_title, Some(hostile_dir));
        assert_eq!(picker_script, WINDOWS_DIR_PICKER_PS_SCRIPT);
        for forbidden in [
            "\u{2018}", "\u{2019}", "\u{201A}", "\u{201B}", "calc.exe", "whoami", "$(", "`",
            "Alice",
        ] {
            assert!(
                !picker_script.contains(forbidden),
                "picker script must never contain dynamic/forbidden token `{forbidden}`"
            );
        }
        assert!(picker_script.contains("$env:OBS_PICKER_TITLE"));
        assert!(picker_script.contains("$env:OBS_PICKER_INITIAL"));
        assert!(
            picker_script.contains("PSObject.Properties['UseDescriptionForTitle']"),
            "picker script must guard UseDescriptionForTitle for PowerShell 5.1 compatibility"
        );
        assert_eq!(picker_env[0].0, OBS_PICKER_TITLE_ENV);
        assert_eq!(picker_env[0].1, OsString::from(hostile_title));
        assert_eq!(picker_env[1].0, OBS_PICKER_INITIAL_ENV);
        assert_eq!(picker_env[1].1, hostile_dir.as_os_str());
    }

    #[test]
    fn test_detect_portable_exe_home_dir_finds_exe_home_and_sibling_home() {
        let tmp = tempfile::TempDir::new().unwrap();
        let exe = tmp.path().join("OpenBoxSync.exe");
        let ui_exe = tmp.path().join("openboxsync-ui.exe");
        let portable = tmp.path().join("OpenBoxSync.exe.home");

        assert_eq!(detect_portable_exe_home_dir(&exe), None);
        fs::create_dir_all(&portable).unwrap();
        assert_eq!(detect_portable_exe_home_dir(&exe), Some(portable.clone()));
        assert_eq!(detect_portable_exe_home_dir(&ui_exe), Some(portable));
    }

    #[cfg(unix)]
    #[test]
    fn test_rename_makes_the_new_name_survive_a_power_cut() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (from, to) = (tmp.path().join("from"), tmp.path().join("to"));
        fs::create_dir(&from).unwrap();
        fs::create_dir(&to).unwrap();
        fs::write(from.join("a.bin"), b"a").unwrap();
        rename_with_lock_retry(&from.join("a.bin"), &to.join("b.bin")).unwrap();
        assert_eq!(fs::read(to.join("b.bin")).unwrap(), b"a");
        assert_eq!(synced_dirs::count(&to), 1);
        assert!(rename_with_lock_retry(&from.join("gone"), &to.join("c.bin")).is_err());
        assert_eq!(synced_dirs::count(&to), 1);
    }

    #[cfg(unix)]
    #[test]
    fn test_sync_if_recently_changed_goes_by_the_real_write_time() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = tmp.path().join("copied.bin");
        fs::write(&file, b"new content").unwrap();
        // `cp -p` and `tar` give a file they have just written an old modification time.
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000))
            .unwrap();
        sync_if_recently_changed(&file);
        assert_eq!(synced_dirs::count(tmp.path()), 1);
        sync_if_recently_changed(&tmp.path().join("missing"));
        sync_if_recently_changed(tmp.path());
        assert_eq!(synced_dirs::count(tmp.path()), 1);
    }

    #[test]
    fn test_sync_tree_succeeds_on_read_only_files() {
        let tmp = tempfile::TempDir::new().unwrap();
        let sub = tmp.path().join("nested");
        fs::create_dir_all(&sub).unwrap();
        let ro_file = sub.join("readonly.dat");
        fs::write(&ro_file, b"immutable payload").unwrap();
        let mut perms = fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_file, perms).unwrap();

        sync_tree(tmp.path()).expect("sync_tree must succeed on read-only files");
        assert!(
            fs::metadata(&ro_file).unwrap().permissions().readonly(),
            "read-only permission must remain preserved after sync_tree"
        );

        // Restore write permission so TempDir cleanup succeeds on all platforms (including Windows).
        let mut restore = fs::metadata(&ro_file).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        restore.set_readonly(false);
        fs::set_permissions(&ro_file, restore).unwrap();
    }
}
