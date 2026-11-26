use crate::db::{ActivityEntry, SyncMode};
use crate::queue::QueueMetricsSnapshot;
use crate::startup::{AuthHealth, RecoveryIssue};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub const MAX_IPC_MESSAGE_BYTES: usize = 1024 * 1024;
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
    pub auth_configured: bool,
    pub auth_health: AuthHealth,
    pub watched_roots_count: usize,
    pub roots: Vec<RootStatusSummary>,
    pub queue: QueueMetricsDto,
    pub pending_conflicts: usize,
    pub recovery_issues: Vec<RecoveryIssue>,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    SyncNow { root_id: Option<i64> },
    Scan { root_id: Option<i64> },
    Pause,
    Resume,
    SetAutostart { enabled: bool },
    ListConflicts,
    RecentActivity { limit: usize },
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
    Pong { pid: u32 },
    Status(DaemonStatus),
    Ack { message: String, status: DaemonStatus },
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
            let stream = UnixStream::connect(socket_path).await.map_err(|source| {
                IpcError::Connect {
                    path: socket_path.display().to_string(),
                    source,
                }
            })?;

            let (reader, mut writer) = stream.into_split();
            let mut line = serde_json::to_vec(request)?;
            line.push(b'\n');
            writer.write_all(&line).await?;
            writer.flush().await?;

            let mut buf_reader = BufReader::new(reader);
            let mut resp_line = Vec::new();
            let read = read_line_capped(&mut buf_reader, &mut resp_line, MAX_IPC_MESSAGE_BYTES).await?;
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
            IpcRequest::SyncNow { root_id: Some(7) },
            IpcRequest::Scan { root_id: None },
            IpcRequest::Pause,
            IpcRequest::Resume,
            IpcRequest::SetAutostart { enabled: true },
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
    }
}
