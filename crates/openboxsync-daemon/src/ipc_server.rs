use openboxsync_core::ipc::{read_line_capped, IpcRequest, IpcResponse};
use openboxsync_core::paths::AppPaths;
#[cfg(target_os = "linux")]
use openboxsync_core::platform::is_process_pid_alive;
use openboxsync_core::platform::{
    probe_ipc_endpoint_alive, split_ipc_server_stream, AdvisoryFileLock, IpcServerListener,
    IpcServerStream,
};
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
const IPC_PREDECESSOR_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longer than all the time limits of a shutdown together.
const LONGEST_SHUTDOWN: Duration = Duration::from_secs(60);
const IPC_BIND_RETRY_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Error)]
pub enum IpcServerError {
    #[error("another OpenBoxSync daemon is already listening on {0}")]
    AlreadyRunning(PathBuf),

    #[error("the previous run of OpenBoxSync has not ended yet")]
    PreviousRunNotEnded,

    #[error("IPC socket I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Of all the programs that use the same state folder, only the one with the returned lock may touch
/// the records, the mounts and the socket. The socket alone does not tell: a program that is about
/// to end closes it first, and still has edits to send and mounts to take down. Returns `None` on a
/// disk that has no locks, where the socket has to do.
pub async fn become_the_only_run(
    paths: &AppPaths,
    mut shutdown_rx: Option<&mut watch::Receiver<bool>>,
) -> Result<Option<AdvisoryFileLock>, IpcServerError> {
    let lock_path = paths.run_lock_path();
    let start = Instant::now();
    #[cfg(target_os = "linux")]
    let mut released_dead_pid: Option<u32> = None;
    loop {
        match AdvisoryFileLock::try_acquire_exclusive(&lock_path) {
            Ok(Some(mut lock)) => {
                // Tells a later start whether this run was killed (written via the locked handle
                // so Windows never hits ERROR_LOCK_VIOLATION and Unix has zero path race).
                let _ = lock.write_pid();
                return Ok(Some(lock));
            }
            Ok(None) => {}
            Err(err) if has_no_locks(&err) => {
                tracing::warn!(error = %err, "the disk of the state folder has no file locks");
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        }
        if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(IpcServerError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "daemon startup cancelled by shutdown signal while waiting for run.lock",
            )));
        }
        // Probe `run.sock` immediately instead of stalling 5 seconds behind an already-live daemon.
        // A shutting-down predecessor unbinds/stops listening on `run.sock` BEFORE finishing flush
        // and releasing `run.lock`, so an active listener proves another daemon is running now.
        let socket_path = paths.socket_path();
        if probe_ipc_endpoint_alive(&socket_path, Duration::from_millis(250)).await {
            return Err(IpcServerError::AlreadyRunning(socket_path));
        }
        let holder: Option<u32> = std::fs::read_to_string(&lock_path)
            .ok()
            .and_then(|pid| pid.trim().parse().ok());
        #[cfg(target_os = "linux")]
        if let Some(pid) = holder {
            if !is_process_pid_alive(pid) && released_dead_pid != Some(pid) {
                released_dead_pid = Some(pid);
                let paths_owned = paths.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    openboxsync_core::startup::release_online_folders_of_killed_run(&paths_owned);
                })
                .await;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = holder;
        if start.elapsed() >= LONGEST_SHUTDOWN {
            return Err(IpcServerError::PreviousRunNotEnded);
        }
        if let Some(rx) = shutdown_rx.as_deref_mut() {
            tokio::select! {
                _ = rx.wait_for(|v| *v) => {
                    return Err(IpcServerError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "daemon startup cancelled by shutdown signal while waiting for run.lock",
                    )));
                }
                () = tokio::time::sleep(IPC_BIND_RETRY_INTERVAL) => {}
            }
        } else {
            tokio::time::sleep(IPC_BIND_RETRY_INTERVAL).await;
        }
    }
}

fn has_no_locks(err: &io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ENOLCK) {
        return true;
    }
    err.kind() == io::ErrorKind::Unsupported
}

/// A daemon that was just killed or is about to stop holds its socket for a moment longer. The next
/// one waits for that moment instead of giving up.
pub async fn bind_ipc_listener(socket_path: &Path) -> Result<IpcServerListener, IpcServerError> {
    let deadline = Instant::now() + IPC_PREDECESSOR_EXIT_TIMEOUT;
    loop {
        match IpcServerListener::bind(socket_path).await {
            Ok(listener) => return Ok(listener),
            Err(err) if err.kind() != io::ErrorKind::AddrInUse => {
                return Err(IpcServerError::Io(err));
            }
            Err(_) if Instant::now() >= deadline => {
                return Err(IpcServerError::AlreadyRunning(socket_path.to_path_buf()));
            }
            Err(_) => tokio::time::sleep(IPC_BIND_RETRY_INTERVAL).await,
        }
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
            if req.only_reads() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_a_start_waits_for_the_previous_daemon_to_be_gone() {
        let tmp = tempfile::TempDir::new().unwrap();
        let socket = tmp.path().join("run.sock");
        let previous = bind_ipc_listener(&socket).await.unwrap();
        let next = tokio::spawn({
            let socket = socket.clone();
            async move { bind_ipc_listener(&socket).await }
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!next.is_finished());
        drop(previous);
        assert!(next.await.unwrap().is_ok());
    }
}
