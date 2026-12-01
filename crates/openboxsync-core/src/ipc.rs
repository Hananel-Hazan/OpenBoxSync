use crate::adopt::{AdoptionPlan, AdoptionPreview, AdoptionReport, AdoptionScanOptions};
use crate::db::{ActivityEntry, SyncMode};
use crate::queue::QueueMetricsSnapshot;
use crate::reconciler::{ConflictResolutionChoice, DeselectDirtyPolicy};
use crate::startup::{AuthHealth, RecoveryIssue};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub const MAX_IPC_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BADGE_QUERY_PATHS: usize = 2048;
pub const XATTR_OPENBOXSYNC_STATUS: &str = "user.openboxsync.status";
pub const XATTR_OPENBOXSYNC_PIN: &str = "user.openboxsync.pin";
const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(30);
const SOCKET_PING_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("daemon socket not available at {path}: {source}")]
    Connect {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("IPC JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("IPC response exceeded {MAX_IPC_MESSAGE_BYTES} bytes")]
    MessageTooLarge,

    #[error("daemon closed IPC connection without responding")]
    UnexpectedEof,

    #[error("IPC request timed out")]
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonPhase {
    Starting,
    NeedsFirstRunSetup,
    Idle,
    Syncing,
    Paused,
    PausedNeedsRecovery,
    AuthRequired,
    Error,
}

impl DaemonPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Starting => "Starting",
            Self::NeedsFirstRunSetup => "Setup Required",
            Self::Idle => "Idle",
            Self::Syncing => "Syncing",
            Self::Paused => "Paused",
            Self::PausedNeedsRecovery => "Recovery Needed",
            Self::AuthRequired => "Re-auth Required",
            Self::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueMetricsDto {
    pub fast_in_flight: usize,
    pub heavy_in_flight: usize,
    pub fast_completed: usize,
    pub heavy_completed: usize,
    pub fast_failed: usize,
    pub heavy_failed: usize,
    pub paused: bool,
}

impl From<QueueMetricsSnapshot> for QueueMetricsDto {
    fn from(m: QueueMetricsSnapshot) -> Self {
        Self {
            fast_in_flight: m.fast_in_flight,
            heavy_in_flight: m.heavy_in_flight,
            fast_completed: m.fast_completed,
            heavy_completed: m.heavy_completed,
            fast_failed: m.fast_failed,
            heavy_failed: m.heavy_failed,
            paused: m.paused,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootStatusSummary {
    pub id: i64,
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub effective_path: String,
    pub enabled: bool,
    pub watched_by_inotify: bool,
    pub tracked_items: i64,
    pub last_full_scan_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictSummary {
    pub box_id: String,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub size: i64,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    pub uptime_secs: u64,
    pub state_root: String,
    pub phase: DaemonPhase,
    pub paused: bool,
    pub autostart_enabled: bool,
    #[serde(default)]
    pub desktop_shortcut_enabled: bool,
    #[serde(default)]
    pub badges_enabled: bool,
    pub auth_configured: bool,
    pub auth_health: AuthHealth,
    pub watched_roots_count: usize,
    pub roots: Vec<RootStatusSummary>,
    pub queue: QueueMetricsDto,
    pub pending_conflicts: usize,
    #[serde(default)]
    pub rejected_uploads_count: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub recovery_issues: Vec<RecoveryIssue>,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxFolderItemDto {
    pub id: String,
    pub name: String,
    pub item_type: String,
    pub size: Option<i64>,
    pub modified_at: Option<String>,
    pub selected_root_id: Option<i64>,
    pub sync_mode: Option<SyncMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxFolderListing {
    pub folder_id: String,
    pub entries: Vec<BoxFolderItemDto>,
    pub next_marker: Option<String>,
    pub total_count: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionDto {
    KeepLocal,
    KeepBox,
    KeepBoth,
}

impl From<ConflictResolutionDto> for ConflictResolutionChoice {
    fn from(value: ConflictResolutionDto) -> Self {
        match value {
            ConflictResolutionDto::KeepLocal => Self::KeepLocal,
            ConflictResolutionDto::KeepBox => Self::KeepBox,
            ConflictResolutionDto::KeepBoth => Self::KeepBoth,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeselectDirtyPolicyDto {
    AbortIfDirty,
    UploadDirtyThenRemove,
    DiscardLocalEdits,
}

impl From<DeselectDirtyPolicyDto> for DeselectDirtyPolicy {
    fn from(value: DeselectDirtyPolicyDto) -> Self {
        match value {
            DeselectDirtyPolicyDto::AbortIfDirty => Self::AbortIfDirty,
            DeselectDirtyPolicyDto::UploadDirtyThenRemove => Self::UploadDirtyThenRemove,
            DeselectDirtyPolicyDto::DiscardLocalEdits => Self::DiscardLocalEdits,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecoveryAction {
    AcceptNewMachineId,
    RelinkRoot { root_id: i64, new_path: String },
    RecreateRootMarker { root_id: i64 },
    DisableRoot { root_id: i64 },
    Revalidate,
    ClearCircuitBreakerAndResume,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCheckInfo {
    pub state_root: String,
    pub real_user_home: String,
    pub default_sync_root: String,
    pub machine_id: String,
    pub inotify_max_user_watches: Option<u64>,
    pub is_portable_appimage: bool,
    pub appimage_path: Option<String>,
    #[serde(default)]
    pub tray_watcher_available: bool,
    #[serde(default)]
    pub fuse_available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathBadgeStatus {
    Syncing,
    Error,
    PartialOffline,
    Offline,
    OnlineOnly,
    Ignored,
    Untracked,
}

impl PathBadgeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Syncing => "syncing",
            Self::Error => "error",
            Self::PartialOffline => "partial_offline",
            Self::Offline => "offline",
            Self::OnlineOnly => "online_only",
            Self::Ignored => "ignored",
            Self::Untracked => "untracked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "syncing" => Some(Self::Syncing),
            "error" => Some(Self::Error),
            "partial_offline" => Some(Self::PartialOffline),
            "offline" => Some(Self::Offline),
            "online_only" => Some(Self::OnlineOnly),
            "ignored" => Some(Self::Ignored),
            "untracked" => Some(Self::Untracked),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Syncing => "Syncing",
            Self::Error => "Error",
            Self::PartialOffline => "Partial Offline",
            Self::Offline => "Offline",
            Self::OnlineOnly => "Online-Only",
            Self::Ignored => "Ignored",
            Self::Untracked => "Untracked",
        }
    }

    /// Rolls up child file/subfolder statuses into a parent directory status enforcing strict
    /// precedence: `Syncing` > `Error` > `PartialOffline` / `Offline` > `OnlineOnly`.
    pub fn combine_children<I>(children: I, folder_pinned: bool) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        let mut count = 0usize;
        let mut has_syncing = false;
        let mut has_error = false;
        let mut has_partial = false;
        let mut has_offline = false;
        let mut has_online_only = false;

        for st in children {
            match st {
                Self::Ignored | Self::Untracked => continue,
                Self::Syncing => has_syncing = true,
                Self::Error => has_error = true,
                Self::PartialOffline => has_partial = true,
                Self::Offline => has_offline = true,
                Self::OnlineOnly => has_online_only = true,
            }
            count += 1;
        }

        if has_syncing {
            Self::Syncing
        } else if has_error {
            Self::Error
        } else if count == 0 {
            if folder_pinned {
                Self::Offline
            } else {
                Self::OnlineOnly
            }
        } else if has_partial || (has_offline && has_online_only) {
            Self::PartialOffline
        } else if has_offline {
            Self::Offline
        } else {
            Self::OnlineOnly
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathBadgeEntry {
    pub path: String,
    pub status: PathBadgeStatus,
    pub pinned: bool,
    pub sync_mode: Option<SyncMode>,
    pub sync_root_id: Option<i64>,
    pub is_dir: bool,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationStatusDto {
    pub cache_dir: String,
    pub default_cache_dir: String,
    pub is_default_cache_dir: bool,
    pub max_cache_bytes: u64,
    pub idle_evict_secs: u64,
    pub thumbnailer_guard_bytes: u64,
    pub clean_block_count: usize,
    pub clean_cache_bytes: u64,
    pub active_read_blocks: usize,
    pub dirty_file_count: usize,
    pub dirty_locked_bytes: u64,
    pub pinned_file_count: usize,
    pub pinned_bytes: u64,
    pub mounted_online_only_roots: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgeIntegrationTargetDto {
    pub id: String,
    pub label: String,
    pub installed: bool,
    pub paths: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgesStatusDto {
    pub enabled: bool,
    pub real_user_home: String,
    pub socket_path: String,
    pub dolphin_plugin_binary_installed: bool,
    pub targets: Vec<BadgeIntegrationTargetDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    SystemInfo,
    ReloadAuth,
    CompleteSetup {
        default_root_path: String,
        enable_autostart: bool,
        #[serde(default)]
        enable_desktop_shortcut: bool,
    },
    ListBoxFolder {
        folder_id: String,
        marker: Option<String>,
        limit: u64,
    },
    UpsertSyncRoot {
        box_folder_id: String,
        name: String,
        sync_mode: SyncMode,
        local_path: String,
        local_override_path: Option<String>,
    },
    MoveSyncRoot {
        root_id: i64,
        new_path: String,
        as_override: bool,
        move_existing_files: bool,
    },
    DeselectSyncRoot {
        root_id: i64,
        dirty_policy: DeselectDirtyPolicyDto,
        delete_local_files: bool,
    },
    DeselectSubtree {
        root_id: i64,
        rel_path_prefix: String,
        dirty_policy: DeselectDirtyPolicyDto,
    },
    ResolveConflict {
        box_id: String,
        choice: ConflictResolutionDto,
    },
    ApplyRecovery {
        action: RecoveryAction,
    },
    SyncNow {
        root_id: Option<i64>,
    },
    Scan {
        root_id: Option<i64>,
    },
    Pause,
    Resume,
    SetAutostart {
        enabled: bool,
    },
    SetDesktopShortcut {
        enabled: bool,
    },
    GetHydrationStatus,
    UpdateHydrationSettings {
        max_cache_bytes: u64,
        idle_evict_secs: u64,
        #[serde(default)]
        thumbnailer_guard_bytes: Option<u64>,
    },
    MoveHydrationCache {
        new_cache_dir: String,
    },
    EmptyHydrationCache,
    SetPathPinned {
        path: String,
        pinned: bool,
    },
    QueryPathBadges {
        paths: Vec<String>,
    },
    GetBadgesStatus,
    SetFileManagerBadges {
        enabled: bool,
    },
    ScanAdoption {
        local_dir: String,
        box_folder_id: String,
        #[serde(default)]
        options: AdoptionScanOptions,
    },
    ExecuteAdoption {
        local_dir: String,
        box_folder_id: String,
        #[serde(default)]
        root_name: Option<String>,
        sync_mode: SyncMode,
        #[serde(default)]
        local_override_path: Option<String>,
        #[serde(default)]
        options: AdoptionScanOptions,
        #[serde(default)]
        plan: AdoptionPlan,
        #[serde(default)]
        reuse_cached_preview: bool,
    },
    MakeSubtreeOnlineOnly {
        path: String,
    },
    RestoreSubtreeLocal {
        path: String,
    },
    RenameOnlineOnlyRoot {
        root_or_path: String,
        new_name: String,
        #[serde(default)]
        new_parent_path: Option<String>,
    },
    ListConflicts,
    RecentActivity {
        limit: usize,
    },
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Ok(IpcPayload),
    Error { code: String, message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcPayload {
    Pong {
        pid: u32,
    },
    Status(DaemonStatus),
    Ack {
        message: String,
        status: DaemonStatus,
    },
    SystemInfo(SystemCheckInfo),
    AuthReloaded {
        user_name: Option<String>,
        user_login: Option<String>,
        enterprise: Option<String>,
        status: DaemonStatus,
    },
    FolderListing(BoxFolderListing),
    RootUpdated {
        root: RootStatusSummary,
        status: DaemonStatus,
    },
    DirtyFilesBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
    HydrationStatus(HydrationStatusDto),
    HydrationCacheEmptied {
        evicted_blocks: usize,
        evicted_bytes: u64,
        hydration: HydrationStatusDto,
    },
    PathPinUpdated {
        entry: PathBadgeEntry,
        message: String,
    },
    PathBadges(Vec<PathBadgeEntry>),
    BadgesStatus(BadgesStatusDto),
    AdoptionPreview(Box<AdoptionPreview>),
    AdoptionCompleted {
        report: Box<AdoptionReport>,
        status: DaemonStatus,
    },
    Conflicts(Vec<ConflictSummary>),
    Activity(Vec<ActivityEntry>),
}

/// Async client talking over `.AppImage.home/run.sock` using newline-delimited JSON.
pub struct IpcClient;

impl IpcClient {
    pub async fn send(socket_path: &Path, request: &IpcRequest) -> Result<IpcResponse, IpcError> {
        Self::send_with_timeout(socket_path, request, DEFAULT_IPC_TIMEOUT).await
    }

    pub async fn send_with_timeout(
        socket_path: &Path,
        request: &IpcRequest,
        timeout: Duration,
    ) -> Result<IpcResponse, IpcError> {
        tokio::time::timeout(timeout, async {
            let stream =
                UnixStream::connect(socket_path)
                    .await
                    .map_err(|source| IpcError::Connect {
                        path: socket_path.display().to_string(),
                        source,
                    })?;

            let (reader, mut writer) = stream.into_split();
            let mut line = serde_json::to_vec(request)?;
            line.push(b'\n');
            writer.write_all(&line).await?;
            writer.flush().await?;

            let mut buf_reader = BufReader::new(reader);
            let mut resp_line = Vec::new();
            let read =
                read_line_capped(&mut buf_reader, &mut resp_line, MAX_IPC_MESSAGE_BYTES).await?;
            if read == 0 {
                return Err(IpcError::UnexpectedEof);
            }
            let resp: IpcResponse = serde_json::from_slice(&resp_line)?;
            Ok(resp)
        })
        .await
        .map_err(|_| IpcError::Timeout)?
    }
}

/// Checks whether a live daemon is actively listening on `socket_path`.
pub async fn is_socket_alive(socket_path: &Path) -> bool {
    matches!(
        tokio::time::timeout(SOCKET_PING_TIMEOUT, UnixStream::connect(socket_path)).await,
        Ok(Ok(_))
    )
}

pub async fn read_line_capped<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, IpcError> {
    out.clear();
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err(IpcError::MessageTooLarge);
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            total += take;
            return Ok(total);
        }
        let len = buf.len();
        if total + len > max_bytes {
            return Err(IpcError::MessageTooLarge);
        }
        out.extend_from_slice(buf);
        reader.consume(len);
        total += len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_request_and_response_json_roundtrip() {
        let requests = vec![
            IpcRequest::Ping,
            IpcRequest::Status,
            IpcRequest::SystemInfo,
            IpcRequest::ReloadAuth,
            IpcRequest::CompleteSetup {
                default_root_path: "/home/alice/Box".to_string(),
                enable_autostart: false,
                enable_desktop_shortcut: true,
            },
            IpcRequest::ListBoxFolder {
                folder_id: "0".to_string(),
                marker: Some("m1".to_string()),
                limit: 200,
            },
            IpcRequest::UpsertSyncRoot {
                box_folder_id: "123".to_string(),
                name: "Datasets".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: "/home/alice/Box/Datasets".to_string(),
                local_override_path: Some("/mnt/nvme/Datasets".to_string()),
            },
            IpcRequest::MoveSyncRoot {
                root_id: 2,
                new_path: "/mnt/data/Datasets".to_string(),
                as_override: true,
                move_existing_files: true,
            },
            IpcRequest::DeselectSyncRoot {
                root_id: 2,
                dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                delete_local_files: true,
            },
            IpcRequest::DeselectSubtree {
                root_id: 1,
                rel_path_prefix: "Archive".to_string(),
                dirty_policy: DeselectDirtyPolicyDto::UploadDirtyThenRemove,
            },
            IpcRequest::ResolveConflict {
                box_id: "999".to_string(),
                choice: ConflictResolutionDto::KeepBoth,
            },
            IpcRequest::ApplyRecovery {
                action: RecoveryAction::RelinkRoot {
                    root_id: 1,
                    new_path: "/mnt/usb/Box".to_string(),
                },
            },
            IpcRequest::SyncNow { root_id: Some(7) },
            IpcRequest::Scan { root_id: None },
            IpcRequest::Pause,
            IpcRequest::Resume,
            IpcRequest::SetAutostart { enabled: true },
            IpcRequest::SetDesktopShortcut { enabled: true },
            IpcRequest::GetHydrationStatus,
            IpcRequest::UpdateHydrationSettings {
                max_cache_bytes: 4 * 1024 * 1024 * 1024,
                idle_evict_secs: 600,
                thumbnailer_guard_bytes: Some(2 * 1024 * 1024),
            },
            IpcRequest::MoveHydrationCache {
                new_cache_dir: "/mnt/nvme/openboxsync-cache".to_string(),
            },
            IpcRequest::EmptyHydrationCache,
            IpcRequest::SetPathPinned {
                path: "/home/alice/Box/Datasets/paper.pdf".to_string(),
                pinned: true,
            },
            IpcRequest::QueryPathBadges {
                paths: vec![
                    "/home/alice/Box/Datasets".to_string(),
                    "/home/alice/Box/Datasets/paper.pdf".to_string(),
                ],
            },
            IpcRequest::GetBadgesStatus,
            IpcRequest::SetFileManagerBadges { enabled: true },
            IpcRequest::ScanAdoption {
                local_dir: "/home/alice/OldBox".to_string(),
                box_folder_id: "0".to_string(),
                options: AdoptionScanOptions::default(),
            },
            IpcRequest::ExecuteAdoption {
                local_dir: "/home/alice/OldBox".to_string(),
                box_folder_id: "0".to_string(),
                root_name: Some("Box".to_string()),
                sync_mode: SyncMode::ActiveTwoWay,
                local_override_path: None,
                options: AdoptionScanOptions::default(),
                plan: AdoptionPlan::default(),
                reuse_cached_preview: true,
            },
            IpcRequest::MakeSubtreeOnlineOnly {
                path: "/home/alice/Box/Archive".to_string(),
            },
            IpcRequest::RestoreSubtreeLocal {
                path: "/home/alice/Box/Archive".to_string(),
            },
            IpcRequest::RenameOnlineOnlyRoot {
                root_or_path: "/home/alice/Box/Archive".to_string(),
                new_name: "ColdArchive".to_string(),
                new_parent_path: None,
            },
            IpcRequest::ListConflicts,
            IpcRequest::RecentActivity { limit: 25 },
            IpcRequest::Quit,
        ];

        for req in requests {
            let raw = serde_json::to_string(&req).unwrap();
            let decoded: IpcRequest = serde_json::from_str(&raw).unwrap();
            assert_eq!(decoded, req);
        }

        let status = DaemonStatus {
            pid: 4242,
            uptime_secs: 120,
            state_root: "/tmp/box.home".to_string(),
            phase: DaemonPhase::Idle,
            paused: false,
            autostart_enabled: true,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            auth_configured: true,
            auth_health: AuthHealth::Healthy,
            watched_roots_count: 1,
            roots: vec![RootStatusSummary {
                id: 1,
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                effective_path: "/home/alice/Box".to_string(),
                enabled: true,
                watched_by_inotify: true,
                tracked_items: 123,
                last_full_scan_at: None,
            }],
            queue: QueueMetricsDto::default(),
            pending_conflicts: 0,
            rejected_uploads_count: 1,
            warnings: vec!["[413 File Size Limit] video.mp4: exceeds account limit".to_string()],
            recovery_issues: Vec::new(),
            last_sync_at: None,
            last_error: None,
        };

        let resp = IpcResponse::Ok(IpcPayload::Status(status.clone()));
        let raw = serde_json::to_string(&resp).unwrap();
        let decoded: IpcResponse = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded, resp);

        let err_resp = IpcResponse::Error {
            code: "recovery_required".to_string(),
            message: "root marker missing".to_string(),
        };
        let raw_err = serde_json::to_string(&err_resp).unwrap();
        assert_eq!(
            serde_json::from_str::<IpcResponse>(&raw_err).unwrap(),
            err_resp
        );

        let extra_payloads = vec![
            IpcPayload::SystemInfo(SystemCheckInfo {
                state_root: "/opt/OpenBoxSync.AppImage.home".to_string(),
                real_user_home: "/home/alice".to_string(),
                default_sync_root: "/home/alice/Box".to_string(),
                machine_id: "abc123".to_string(),
                inotify_max_user_watches: Some(516750),
                is_portable_appimage: true,
                appimage_path: Some("/opt/OpenBoxSync.AppImage".to_string()),
                tray_watcher_available: true,
                fuse_available: true,
            }),
            IpcPayload::FolderListing(BoxFolderListing {
                folder_id: "0".to_string(),
                entries: vec![BoxFolderItemDto {
                    id: "10".to_string(),
                    name: "Work".to_string(),
                    item_type: "folder".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: Some(1),
                    sync_mode: Some(SyncMode::ActiveTwoWay),
                }],
                next_marker: None,
                total_count: Some(1),
            }),
            IpcPayload::DirtyFilesBlocked {
                rel_path_prefix: "Work".to_string(),
                dirty_paths: vec!["Work/draft.txt".to_string()],
            },
            IpcPayload::HydrationStatus(HydrationStatusDto {
                cache_dir: "/opt/OpenBoxSync.AppImage.home/hydration-cache".to_string(),
                default_cache_dir: "/opt/OpenBoxSync.AppImage.home/hydration-cache".to_string(),
                is_default_cache_dir: true,
                max_cache_bytes: 2 * 1024 * 1024 * 1024,
                idle_evict_secs: 300,
                thumbnailer_guard_bytes: 2 * 1024 * 1024,
                clean_block_count: 0,
                clean_cache_bytes: 0,
                active_read_blocks: 0,
                dirty_file_count: 0,
                dirty_locked_bytes: 0,
                pinned_file_count: 1,
                pinned_bytes: 4096,
                mounted_online_only_roots: 1,
            }),
            IpcPayload::PathBadges(vec![PathBadgeEntry {
                path: "/home/alice/Box/Work".to_string(),
                status: PathBadgeStatus::PartialOffline,
                pinned: false,
                sync_mode: Some(SyncMode::OnlineOnly),
                sync_root_id: Some(1),
                is_dir: true,
                detail: None,
            }]),
        ];
        for p in extra_payloads {
            let r = IpcResponse::Ok(p);
            let s = serde_json::to_string(&r).unwrap();
            assert_eq!(serde_json::from_str::<IpcResponse>(&s).unwrap(), r);
        }
    }

    #[test]
    fn test_path_badge_status_rollup_precedence() {
        // Syncing > Error > PartialOffline / Offline > OnlineOnly
        assert_eq!(
            PathBadgeStatus::combine_children(
                [
                    PathBadgeStatus::OnlineOnly,
                    PathBadgeStatus::Error,
                    PathBadgeStatus::Syncing,
                    PathBadgeStatus::Offline,
                ],
                false
            ),
            PathBadgeStatus::Syncing
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [
                    PathBadgeStatus::OnlineOnly,
                    PathBadgeStatus::Error,
                    PathBadgeStatus::Offline,
                ],
                false
            ),
            PathBadgeStatus::Error
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [PathBadgeStatus::OnlineOnly, PathBadgeStatus::Offline],
                false
            ),
            PathBadgeStatus::PartialOffline
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [PathBadgeStatus::PartialOffline, PathBadgeStatus::Offline],
                true
            ),
            PathBadgeStatus::PartialOffline
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [
                    PathBadgeStatus::Offline,
                    PathBadgeStatus::Offline,
                    PathBadgeStatus::Ignored
                ],
                false
            ),
            PathBadgeStatus::Offline
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [PathBadgeStatus::OnlineOnly, PathBadgeStatus::Untracked],
                false
            ),
            PathBadgeStatus::OnlineOnly
        );
        assert_eq!(
            PathBadgeStatus::combine_children(std::iter::empty(), false),
            PathBadgeStatus::OnlineOnly
        );
        assert_eq!(
            PathBadgeStatus::combine_children(std::iter::empty(), true),
            PathBadgeStatus::Offline
        );

        for st in [
            PathBadgeStatus::Syncing,
            PathBadgeStatus::Error,
            PathBadgeStatus::PartialOffline,
            PathBadgeStatus::Offline,
            PathBadgeStatus::OnlineOnly,
            PathBadgeStatus::Ignored,
            PathBadgeStatus::Untracked,
        ] {
            assert_eq!(PathBadgeStatus::parse(st.as_str()), Some(st));
        }
    }
}
