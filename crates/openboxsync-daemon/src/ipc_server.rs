use openboxsync_core::ipc::{read_line_capped, IpcRequest, IpcResponse};
use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener, IpcServerStream};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;

const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_IPC_CONNECTIONS: usize = 128;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(15);
const IPC_ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const IPC_ACCEPT_WARN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum IpcServerError {
    #[error("another OpenBoxSync daemon is already listening on {0}")]
    AlreadyRunning(PathBuf),

    #[error("IPC socket I/O error: {0}")]
    Io(#[from] io::Error),
}

pub async fn bind_ipc_listener(socket_path: &Path) -> Result<IpcServerListener, IpcServerError> {
    match IpcServerListener::bind(socket_path).await {
        Ok(listener) => Ok(listener),
        Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
            Err(IpcServerError::AlreadyRunning(socket_path.to_path_buf()))
        }
        Err(err) => Err(IpcServerError::Io(err)),
    }
}

pub fn spawn_ipc_server<F, Fut>(
    listener: IpcServerListener,
    _socket_path: PathBuf,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: F,
) -> JoinHandle<()>
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send + 'static,
{
    let handler = Arc::new(handler);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNECTIONS));
    tokio::spawn(async move {
        let mut last_accept_warn: Option<Instant> = None;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok(stream) => {
                            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                tokio::spawn(async move {
                                    let (_, mut writer) = split_ipc_server_stream(stream);
                                    let resp = IpcResponse::Error {
                                        code: "daemon_busy".to_string(),
                                        message: "Too many concurrent IPC requests; retry shortly".to_string(),
                                    };
                                    let _ = tokio::time::timeout(
                                        IPC_IO_TIMEOUT,
                                        write_response(&mut writer, &resp),
                                    )
                                    .await;
                                });
                                continue;
                            };
                            let h = Arc::clone(&handler);
                            let conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(err) = handle_connection(stream, h, conn_shutdown).await {
                                    tracing::debug!(error = %err, "IPC connection closed with error");
                                }
                            });
                        }
                        Err(err) => {
                            let should_log = last_accept_warn
                                .is_none_or(|ts| ts.elapsed() >= IPC_ACCEPT_WARN_INTERVAL);
                            if should_log {
                                last_accept_warn = Some(Instant::now());
                                tracing::warn!(error = %err, "IPC accept error; backing off briefly");
                            }
                            tokio::time::sleep(IPC_ACCEPT_ERROR_BACKOFF).await;
                        }
                    }
                }
            }
        }

        // Drop `listener` immediately so new `connect()` probes stop succeeding, then drain all
        // in-flight IPC connection handlers (especially mutating requests) before returning so
        // `DaemonHandle::wait` can safely unmount FUSE mounts and mark SQLite clean shutdown.
        drop(listener);
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            conn_sem.acquire_many(MAX_CONCURRENT_IPC_CONNECTIONS as u32),
        )
        .await;
    })
}

async fn handle_connection<F, Fut>(
    stream: IpcServerStream,
    handler: std::sync::Arc<F>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), io::Error>
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send + 'static,
{
    let (reader, mut writer) = split_ipc_server_stream(stream);
    let mut buf_reader = BufReader::new(reader);
    let mut req_buf = Vec::new();

    if *shutdown_rx.borrow() {
        return Ok(());
    }

    let read_res = tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|v| *v) => return Ok(()),
        res = tokio::time::timeout(
            IPC_IO_TIMEOUT,
            read_line_capped(&mut buf_reader, &mut req_buf, MAX_REQUEST_BYTES),
        ) => res,
    };
    let n = match read_res {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => {
            let resp = IpcResponse::Error {
                code: "bad_request".to_string(),
                message: err.to_string(),
            };
            let _ = tokio::time::timeout(IPC_IO_TIMEOUT, write_response(&mut writer, &resp)).await;
            return Ok(());
        }
        Err(_) => {
            let resp = IpcResponse::Error {
                code: "request_timeout".to_string(),
                message: "IPC request timed out waiting for client newline".to_string(),
            };
            let _ = tokio::time::timeout(IPC_IO_TIMEOUT, write_response(&mut writer, &resp)).await;
            return Ok(());
        }
    };
    if n == 0 {
        return Ok(());
    }

    let response = match serde_json::from_slice::<IpcRequest>(&req_buf) {
        Ok(req) => {
            if is_cancel_safe_read_only_request(&req) {
                // Poll disconnect & shutdown FIRST (`biased`) so clients that already dropped
                // right after writing their request never invoke `handler(req)` or spawn
                // background SQLite/filesystem work.
                tokio::select! {
                    biased;
                    _ = shutdown_rx.wait_for(|v| *v) => {
                        return Ok(());
                    }
                    _ = wait_for_client_disconnect(&mut buf_reader) => {
                        return Ok(());
                    }
                    resp = handler(req) => resp,
                }
            } else {
                handler(req).await
            }
        }
        Err(err) => IpcResponse::Error {
            code: "invalid_json".to_string(),
            message: err.to_string(),
        },
    };

    match tokio::time::timeout(IPC_IO_TIMEOUT, write_response(&mut writer, &response)).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "IPC response write timed out",
        )),
    }
}

fn is_cancel_safe_read_only_request(req: &IpcRequest) -> bool {
    matches!(
        req,
        IpcRequest::Ping
            | IpcRequest::Status
            | IpcRequest::SystemInfo
            | IpcRequest::QueryPathBadges { .. }
            | IpcRequest::GetHydrationStatus
            | IpcRequest::ListConflicts
            | IpcRequest::ListBoxFolder { .. }
            | IpcRequest::ListUnsyncedRemoteFolders { .. }
            | IpcRequest::GetAdoptionJob { .. }
            | IpcRequest::GetBadgesStatus
            | IpcRequest::RecentActivity { .. }
            | IpcRequest::GetIgnoreRules
            | IpcRequest::TestIgnorePath { .. }
            | IpcRequest::AnalyzeNoisyFolders { .. }
            | IpcRequest::GetTransferSettings
            | IpcRequest::GetShareSettings
            | IpcRequest::GetAlertEmailStatus
            | IpcRequest::ListAlertIncidents { .. }
            | IpcRequest::GetBackupReport
            | IpcRequest::ExportConfigSnapshot
            | IpcRequest::QueryActivityHistory { .. }
    )
}

async fn wait_for_client_disconnect<R: AsyncBufReadExt + Unpin>(reader: &mut R) {
    loop {
        match reader.fill_buf().await {
            Ok([]) | Err(_) => return,
            Ok(buf) => {
                let len = buf.len();
                reader.consume(len);
            }
        }
    }
}

async fn write_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    resp: &IpcResponse,
) -> Result<(), io::Error> {
    let mut bytes = serde_json::to_vec(resp).map_err(io::Error::other)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}
