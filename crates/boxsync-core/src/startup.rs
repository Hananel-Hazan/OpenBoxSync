use crate::auth::AuthProvider;
use crate::db::{
    format_utc, DbError, NewSyncRoot, StateStore, SyncMode, SyncRoot, ACTIVITY_LOG_MAX_ROWS,
};
use crate::paths::{write_file_atomic_preserve_dir, AppPaths, RealUserHome};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};
use thiserror::Error;
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

pub const ROOT_MARKER_FILENAME: &str = ".boxsync-root";
pub const DEFAULT_STALE_BOXPART_AGE: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Error)]
pub enum StartupError {
    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Error)]
pub enum MarkerError {
    #[error("root marker `.boxsync-root` is missing")]
    Missing,

    #[error("root marker `.boxsync-root` is invalid: {0}")]
    Invalid(String),

    #[error("I/O error reading root marker: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootMarker {
    pub version: u32,
    pub uuid: String,
    pub box_folder_id: String,
    pub created_at: String,
}

impl RootMarker {
    pub fn new(box_folder_id: impl Into<String>) -> Self {
        Self {
            version: 1,
            uuid: Uuid::new_v4().to_string(),
            box_folder_id: box_folder_id.into(),
            created_at: format_utc(Utc::now()),
        }
    }
}

/// Atomically writes `.boxsync-root` inside `root_dir` without altering `root_dir`'s permissions.
pub fn write_root_marker(root_dir: &Path, marker: &RootMarker) -> io::Result<PathBuf> {
    let marker_path = root_dir.join(ROOT_MARKER_FILENAME);
    let json = serde_json::to_vec_pretty(marker)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_file_atomic_preserve_dir(&marker_path, &json, 0o600)?;
    Ok(marker_path)
}

/// Reads and validates `.boxsync-root` inside `root_dir`.
pub fn read_root_marker(root_dir: &Path) -> Result<RootMarker, MarkerError> {
    let marker_path = root_dir.join(ROOT_MARKER_FILENAME);
    let raw = match fs::read(&marker_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(MarkerError::Missing),
        Err(e) => return Err(MarkerError::Io(e)),
    };

    let marker: RootMarker =
        serde_json::from_slice(&raw).map_err(|e| MarkerError::Invalid(e.to_string()))?;
    if marker.uuid.trim().is_empty() {
        return Err(MarkerError::Invalid("empty uuid".to_string()));
    }
    if marker.version == 0 {
        return Err(MarkerError::Invalid("version must be >= 1".to_string()));
    }
    Ok(marker)
}

/// Returns the effective on-disk directory for a `SyncRoot` (`local_override_path` if set, else `local_path`).
pub fn effective_sync_root_path(root: &SyncRoot) -> &Path {
    root.local_override_path
        .as_deref()
        .map(Path::new)
        .unwrap_or_else(|| Path::new(&root.local_path))
}

/// Creates a sync root directory on disk, writes `.boxsync-root`, captures mount/device metadata,
/// and registers it in SQLite.
pub fn initialize_sync_root(
    store: &StateStore,
    mount_table: &MountTable,
    box_folder_id: &str,
    name: &str,
    sync_mode: SyncMode,
    local_path: &Path,
    local_override_path: Option<PathBuf>,
) -> Result<SyncRoot, StartupError> {
    let effective_dir = local_override_path.as_deref().unwrap_or(local_path);
    fs::create_dir_all(effective_dir)?;

    let marker = RootMarker::new(box_folder_id);
    write_root_marker(effective_dir, &marker)?;

    let expected_mount_point = mount_table
        .mount_point_for(effective_dir)
        .map(|p| p.to_string_lossy().into_owned());

    #[cfg(unix)]
    let expected_device_id = Some(fs::metadata(effective_dir)?.dev() as i64);
    #[cfg(not(unix))]
    let expected_device_id = None;

    let root = store.insert_sync_root(&NewSyncRoot {
        box_folder_id: box_folder_id.to_string(),
        name: name.to_string(),
        sync_mode,
        local_path: local_path.to_string_lossy().into_owned(),
        local_override_path: local_override_path.map(|p| p.to_string_lossy().into_owned()),
        root_marker_uuid: marker.uuid,
        expected_mount_point,
        expected_device_id,
        enabled: true,
    })?;

    Ok(root)
}

/// Parsed Linux mount table from `/proc/self/mountinfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountTable {
    mount_points: Vec<PathBuf>,
}

impl MountTable {
    pub fn from_proc_mountinfo() -> io::Result<Self> {
        let content = fs::read_to_string("/proc/self/mountinfo")?;
        Ok(Self::parse(&content))
    }

    pub fn from_mount_points<I, P>(points: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        let mut mount_points: Vec<PathBuf> = points.into_iter().map(Into::into).collect();
        mount_points.sort();
        mount_points.dedup();
        Self { mount_points }
    }

    pub fn parse(content: &str) -> Self {
        let mut mount_points = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // mountinfo format:
            // mount_id parent_id major:minor root mount_point options ... - fstype source super_opts
            let mut fields = trimmed.split(' ');
            if let Some(raw_mp) = fields.nth(4) {
                mount_points.push(PathBuf::from(unescape_mountinfo_field(raw_mp)));
            }
        }
        mount_points.sort();
        mount_points.dedup();
        Self { mount_points }
    }

    pub fn is_mounted(&self, mount_point: &Path) -> bool {
        let norm = normalize_lexical_path(mount_point);
        self.mount_points
            .iter()
            .any(|mp| normalize_lexical_path(mp) == norm)
    }

    /// Finds the deepest mounted ancestor matching `path`.
    pub fn mount_point_for(&self, path: &Path) -> Option<&Path> {
        let resolved = resolve_existing_prefix(path);
        self.mount_points
            .iter()
            .filter(|mp| {
                let norm_mp = normalize_lexical_path(mp);
                resolved == norm_mp || resolved.starts_with(&norm_mp)
            })
            .max_by_key(|mp| mp.as_os_str().len())
            .map(|p| p.as_path())
    }
}

fn unescape_mountinfo_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                if let Ok(oct_str) = std::str::from_utf8(oct) {
                    if let Ok(val) = u8::from_str_radix(oct_str, 8) {
                        out.push(val as char);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn resolve_existing_prefix(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut missing_tail = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        missing_tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for part in missing_tail.iter().rev() {
                canon.push(part);
            }
            return normalize_lexical_path(&canon);
        }
        cur = parent;
    }
    normalize_lexical_path(path)
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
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

/// Reads a trimmed machine ID from `path`.
pub fn read_machine_id_from(path: &Path) -> io::Result<String> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("machine-id file is empty: {}", path.display()),
        ));
    }
    Ok(trimmed)
}

/// Reads the host machine ID from `/etc/machine-id` (fallback `/var/lib/dbus/machine-id`).
pub fn read_host_machine_id() -> io::Result<String> {
    match read_machine_id_from(Path::new("/etc/machine-id")) {
        Ok(id) => Ok(id),
        Err(first_err) => read_machine_id_from(Path::new("/var/lib/dbus/machine-id"))
            .map_err(|_| first_err),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutostartAction {
    DisabledNoOp,
    Created(PathBuf),
    Updated {
        path: PathBuf,
        old_exec: Option<String>,
        new_exec: String,
    },
    UpToDate(PathBuf),
    Removed(PathBuf),
    SkippedNoExecPath,
}

fn format_desktop_exec_value(exec_path: &Path) -> String {
    let s = exec_path.to_string_lossy();
    let needs_quotes = s.chars().any(|c| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | '`' | '>' | '<' | '~' | '|' | '&' | ';' | '(' | ')')
    });
    if !needs_quotes {
        return s.into_owned();
    }
    let mut escaped = String::with_capacity(s.len() + 4);
    escaped.push('"');
    for ch in s.chars() {
        if matches!(ch, '"' | '\\' | '$' | '`') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('"');
    escaped
}

pub fn render_autostart_desktop(exec_path: &Path) -> String {
    let exec_val = format_desktop_exec_value(exec_path);
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=BoxSync\n\
         Comment=Box Linux Sync Daemon & Tray\n\
         Exec={exec_val}\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n\
         StartupNotify=false\n"
    )
}

fn extract_desktop_exec(contents: &str) -> Option<String> {
    contents.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed.strip_prefix("Exec=").map(|v| v.trim().to_string())
    })
}

/// Checks and self-heals `~/.config/autostart/boxsync.desktop` when `enabled == true`.
/// When `enabled == false`, performs zero filesystem writes outside `.AppImage.home`.
pub fn heal_autostart_entry(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
) -> io::Result<AutostartAction> {
    if !enabled {
        return Ok(AutostartAction::DisabledNoOp);
    }

    let Some(exec_path) = current_exec else {
        return Ok(AutostartAction::SkippedNoExecPath);
    };

    let desktop_path = real_home.autostart_desktop_path();
    let expected_exec = format_desktop_exec_value(exec_path);
    let rendered = render_autostart_desktop(exec_path);

    if !desktop_path.exists() {
        write_file_atomic_preserve_dir(&desktop_path, rendered.as_bytes(), 0o644)?;
        return Ok(AutostartAction::Created(desktop_path));
    }

    let existing = fs::read_to_string(&desktop_path)?;
    let old_exec = extract_desktop_exec(&existing);
    if old_exec.as_deref() == Some(expected_exec.as_str()) {
        return Ok(AutostartAction::UpToDate(desktop_path));
    }

    write_file_atomic_preserve_dir(&desktop_path, rendered.as_bytes(), 0o644)?;
    Ok(AutostartAction::Updated {
        path: desktop_path,
        old_exec,
        new_exec: expected_exec,
    })
}

/// Explicitly toggles "Start on KDE Login" in SQLite and creates/updates or removes `boxsync.desktop`.
pub fn set_autostart_enabled(
    store: &StateStore,
    real_home: &RealUserHome,
    exec_path: &Path,
    enabled: bool,
) -> Result<AutostartAction, StartupError> {
    store.set_autostart_enabled_meta(enabled)?;
    if enabled {
        Ok(heal_autostart_entry(real_home, true, Some(exec_path))?)
    } else {
        let desktop_path = real_home.autostart_desktop_path();
        if desktop_path.exists() {
            fs::remove_file(&desktop_path)?;
            Ok(AutostartAction::Removed(desktop_path))
        } else {
            Ok(AutostartAction::DisabledNoOp)
        }
    }
}

/// Async hook to abort expired Box chunked upload sessions (`DELETE /files/upload_sessions/{id}`).
#[async_trait]
pub trait UploadSessionAborter: Send + Sync {
    async fn abort_upload_session(&self, session_id: &str) -> Result<(), String>;
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepFilesResult {
    pub removed_files: Vec<PathBuf>,
    pub skipped_active: usize,
    pub errors: Vec<String>,
}

/// Deletes stale `.boxpart` temporary files older than `max_age` directly via `unlink`,
/// skipping symlinks and any path referenced by an active transfer session.
pub fn sweep_stale_boxparts(
    scan_dirs: &[PathBuf],
    active_temp_paths: &HashSet<PathBuf>,
    now: SystemTime,
    max_age: Duration,
) -> SweepFilesResult {
    let normalized_active: HashSet<PathBuf> = active_temp_paths
        .iter()
        .map(|p| normalize_lexical_path(p))
        .collect();

    let mut result = SweepFilesResult::default();
    let mut stack: Vec<PathBuf> = scan_dirs.to_vec();

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                result
                    .errors
                    .push(format!("read_dir {}: {e}", dir.display()));
                continue;
            }
        };

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    result.errors.push(format!("dir entry {}: {e}", dir.display()));
                    continue;
                }
            };
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    result
                        .errors
                        .push(format!("metadata {}: {e}", path.display()));
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let is_boxpart = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".boxpart"));
            if !is_boxpart {
                continue;
            }

            let norm_path = normalize_lexical_path(&path);
            let canon_path = fs::canonicalize(&path).ok();
            if normalized_active.contains(&norm_path)
                || canon_path
                    .as_ref()
                    .is_some_and(|cp| normalized_active.contains(cp) || active_temp_paths.contains(cp))
            {
                result.skipped_active += 1;
                continue;
            }

            let modified = match meta.modified() {
                Ok(m) => m,
                Err(e) => {
                    result
                        .errors
                        .push(format!("mtime {}: {e}", path.display()));
                    continue;
                }
            };

            let is_stale = match now.duration_since(modified) {
                Ok(age) => age >= max_age,
                Err(_) => false,
            };
            if !is_stale {
                continue;
            }

            match fs::remove_file(&path) {
                Ok(()) => result.removed_files.push(path),
                Err(e) => result
                    .errors
                    .push(format!("remove {}: {e}", path.display())),
            }
        }
    }

    result
}

#[derive(Debug, Clone)]
pub struct StartupEnvironment {
    pub app_paths: AppPaths,
    pub real_user_home: RealUserHome,
    pub machine_id: String,
    pub mount_table: MountTable,
    pub current_exec: Option<PathBuf>,
    pub now: DateTime<Utc>,
    pub now_system: SystemTime,
    pub stale_boxpart_age: Duration,
}

impl StartupEnvironment {
    /// Builds a `StartupEnvironment` from the live host OS.
    pub fn from_host(app_paths: AppPaths) -> io::Result<Self> {
        let real_user_home = RealUserHome::resolve()?;
        let machine_id = read_host_machine_id()?;
        let mount_table = MountTable::from_proc_mountinfo()?;
        let current_exec = env::var_os("APPIMAGE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| env::current_exe().ok());

        Ok(Self {
            app_paths,
            real_user_home,
            machine_id,
            mount_table,
            current_exec,
            now: Utc::now(),
            now_system: SystemTime::now(),
            stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryIssue {
    DbIntegrityFailed(Vec<String>),
    MachineIdChanged {
        stored: String,
        current: String,
    },
    SyncRootMissing {
        root_id: i64,
        path: PathBuf,
    },
    SyncRootUnmounted {
        root_id: i64,
        path: PathBuf,
        expected_mount_point: Option<PathBuf>,
    },
    RootMarkerMissing {
        root_id: i64,
        path: PathBuf,
        expected_uuid: String,
    },
    RootMarkerCorrupted {
        root_id: i64,
        path: PathBuf,
        detail: String,
    },
    RootMarkerMismatch {
        root_id: i64,
        path: PathBuf,
        expected_uuid: String,
        found_uuid: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StartupMode {
    NeedsFirstRunSetup,
    Ready,
    PausedNeedsRecovery(Vec<RecoveryIssue>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthHealth {
    NotChecked,
    Healthy,
    NeedsReauth(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    pub pruned_activity_rows: usize,
    pub reclaimed_db_pages: i64,
    pub boxparts_removed: Vec<PathBuf>,
    pub boxparts_skipped_active: usize,
    pub aborted_upload_sessions: Vec<String>,
    pub abort_errors: Vec<String>,
    pub file_sweep_errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupReport {
    pub mode: StartupMode,
    pub db_integrity_ok: bool,
    pub autostart: AutostartAction,
    pub auth_health: AuthHealth,
    pub healthy_roots: Vec<i64>,
    pub sweep: SweepReport,
}

/// Validates machine identity, sync root mounts and `.boxsync-root` markers, autostart path,
/// optional Box auth health, and performs self-cleaning sweeps before sync workers start.
pub struct StartupValidator;

impl StartupValidator {
    pub async fn validate(
        store: &StateStore,
        env: &StartupEnvironment,
        auth: Option<&dyn AuthProvider>,
        aborter: Option<&dyn UploadSessionAborter>,
    ) -> Result<StartupReport, StartupError> {
        let mut issues = Vec::new();
        let mut db_integrity_ok = true;

        if let Err(DbError::IntegrityFailed(lines)) = store.quick_check() {
            db_integrity_ok = false;
            issues.push(RecoveryIssue::DbIntegrityFailed(lines));
        }

        if issues.is_empty() && !store.is_initialized()? {
            return Ok(StartupReport {
                mode: StartupMode::NeedsFirstRunSetup,
                db_integrity_ok,
                autostart: AutostartAction::DisabledNoOp,
                auth_health: AuthHealth::NotChecked,
                healthy_roots: Vec::new(),
                sweep: SweepReport::default(),
            });
        }

        // 1. Machine ID check
        match store.machine_id()? {
            Some(stored) if stored == env.machine_id => {}
            Some(stored) => issues.push(RecoveryIssue::MachineIdChanged {
                stored,
                current: env.machine_id.clone(),
            }),
            None => issues.push(RecoveryIssue::MachineIdChanged {
                stored: "<missing>".to_string(),
                current: env.machine_id.clone(),
            }),
        }

        // 2. Sync root existence, mount check, device check, and .boxsync-root UUID verification
        let roots = store.list_sync_roots()?;
        let mut healthy_roots = Vec::new();
        let mut healthy_root_dirs = Vec::new();

        for root in roots.into_iter().filter(|r| r.enabled) {
            let effective_path = effective_sync_root_path(&root).to_path_buf();

            let mount_missing = root
                .expected_mount_point
                .as_deref()
                .is_some_and(|mp| !env.mount_table.is_mounted(Path::new(mp)));

            if mount_missing {
                issues.push(RecoveryIssue::SyncRootUnmounted {
                    root_id: root.id,
                    path: effective_path,
                    expected_mount_point: root.expected_mount_point.map(PathBuf::from),
                });
                continue;
            }

            if !effective_path.is_dir() {
                issues.push(RecoveryIssue::SyncRootMissing {
                    root_id: root.id,
                    path: effective_path,
                });
                continue;
            }

            #[cfg(unix)]
            if let Some(expected_dev) = root.expected_device_id {
                let actual_dev = fs::metadata(&effective_path)?.dev() as i64;
                if actual_dev != expected_dev {
                    issues.push(RecoveryIssue::SyncRootUnmounted {
                        root_id: root.id,
                        path: effective_path,
                        expected_mount_point: root.expected_mount_point.map(PathBuf::from),
                    });
                    continue;
                }
            }

            match read_root_marker(&effective_path) {
                Ok(marker) if marker.uuid == root.root_marker_uuid => {
                    healthy_roots.push(root.id);
                    healthy_root_dirs.push(effective_path);
                }
                Ok(marker) => {
                    issues.push(RecoveryIssue::RootMarkerMismatch {
                        root_id: root.id,
                        path: effective_path,
                        expected_uuid: root.root_marker_uuid,
                        found_uuid: marker.uuid,
                    });
                }
                Err(MarkerError::Missing) => {
                    issues.push(RecoveryIssue::RootMarkerMissing {
                        root_id: root.id,
                        path: effective_path,
                        expected_uuid: root.root_marker_uuid,
                    });
                }
                Err(MarkerError::Invalid(detail)) => {
                    issues.push(RecoveryIssue::RootMarkerCorrupted {
                        root_id: root.id,
                        path: effective_path,
                        detail,
                    });
                }
                Err(MarkerError::Io(e)) => {
                    issues.push(RecoveryIssue::RootMarkerCorrupted {
                        root_id: root.id,
                        path: effective_path,
                        detail: e.to_string(),
                    });
                }
            }
        }

        // 3. Autostart .desktop path self-heal (only touches real_user_home if enabled == true)
        let autostart = heal_autostart_entry(
            &env.real_user_home,
            store.autostart_enabled()?,
            env.current_exec.as_deref(),
        )?;

        // 4. Optional Box auth check
        let auth_health = match auth {
            None => AuthHealth::NotChecked,
            Some(provider) => match provider.access_token().await {
                Ok(_) => AuthHealth::Healthy,
                Err(err) => AuthHealth::NeedsReauth(err.to_string()),
            },
        };

        // 5. Self-cleaning sweep
        let pruned_activity_rows = store.prune_activity_log(ACTIVITY_LOG_MAX_ROWS)?;
        let reclaimed_db_pages = store.reclaim_space()?;

        let active_temp_paths: HashSet<PathBuf> = store
            .list_active_temp_paths(env.now)?
            .into_iter()
            .map(PathBuf::from)
            .collect();

        let mut scan_dirs = vec![env.app_paths.tmp_dir()];
        scan_dirs.extend(healthy_root_dirs);
        let boxpart_sweep = sweep_stale_boxparts(
            &scan_dirs,
            &active_temp_paths,
            env.now_system,
            env.stale_boxpart_age,
        );

        let mut aborted_upload_sessions = Vec::new();
        let mut abort_errors = Vec::new();
        if let Some(aborter) = aborter {
            for session in store.list_expired_upload_sessions(env.now)? {
                match aborter.abort_upload_session(&session.session_id).await {
                    Ok(()) => {
                        let _ = store.delete_transfer_session(&session.session_id);
                        aborted_upload_sessions.push(session.session_id);
                    }
                    Err(err) => {
                        abort_errors.push(format!("{}: {err}", session.session_id));
                    }
                }
            }
        }

        let mode = if issues.is_empty() {
            StartupMode::Ready
        } else {
            StartupMode::PausedNeedsRecovery(issues)
        };

        Ok(StartupReport {
            mode,
            db_integrity_ok,
            autostart,
            auth_health,
            healthy_roots,
            sweep: SweepReport {
                pruned_activity_rows,
                reclaimed_db_pages,
                boxparts_removed: boxpart_sweep.removed_files,
                boxparts_skipped_active: boxpart_sweep.skipped_active,
                aborted_upload_sessions,
                abort_errors,
                file_sweep_errors: boxpart_sweep.errors,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_mountinfo_parse_unescapes_spaces_and_matches_deepest_mount() {
        let sample = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
55 24 8:17 / /mnt/Box\\040Drive rw,relatime shared:2 - ext4 /dev/sdb1 rw\n\
56 55 8:18 / /mnt/Box\\040Drive/sub rw,relatime shared:3 - ext4 /dev/sdb2 rw\n";

        let table = MountTable::parse(sample);
        assert!(table.is_mounted(Path::new("/")));
        assert!(table.is_mounted(Path::new("/mnt/Box Drive")));
        assert!(table.is_mounted(Path::new("/mnt/Box Drive/sub")));
        assert!(!table.is_mounted(Path::new("/mnt/Missing")));

        assert_eq!(
            table.mount_point_for(Path::new("/mnt/Box Drive/sub/data/file.bin")),
            Some(Path::new("/mnt/Box Drive/sub"))
        );
        assert_eq!(
            table.mount_point_for(Path::new("/mnt/Box Drive/other")),
            Some(Path::new("/mnt/Box Drive"))
        );
        assert_eq!(
            table.mount_point_for(Path::new("/home/alice/Box")),
            Some(Path::new("/"))
        );
    }

    #[test]
    fn test_root_marker_roundtrip_without_altering_sync_dir_permissions() {
        let tmp = TempDir::new().unwrap();
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sync_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let marker = RootMarker::new("0");
        write_root_marker(&sync_dir, &marker).unwrap();
        let loaded = read_root_marker(&sync_dir).unwrap();
        assert_eq!(loaded, marker);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&sync_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
    }

    #[test]
    fn test_render_autostart_desktop_quotes_spaces() {
        let content =
            render_autostart_desktop(Path::new("/home/user/My Apps/BoxSync-x86_64.AppImage"));
        assert!(content.contains("Exec=\"/home/user/My Apps/BoxSync-x86_64.AppImage\"\n"));
    }
}
