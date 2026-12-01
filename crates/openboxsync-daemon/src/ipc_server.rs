use openboxsync_core::ipc::{is_socket_alive, read_line_capped, IpcRequest, IpcResponse};
use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum IpcServerError {
    #[error("another OpenBoxSync daemon is already listening on {0}")]
    AlreadyRunning(PathBuf),

    #[error("IPC socket I/O error: {0}")]
    Io(#[from] io::Error),
}

pub async fn bind_ipc_listener(socket_path: &Path) -> Result<UnixListener, IpcServerError> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }

    if socket_path.exists() {
        if is_socket_alive(socket_path).await {
            return Err(IpcServerError::AlreadyRunning(socket_path.to_path_buf()));
        }
        fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub fn spawn_ipc_server<F, Fut>(
    listener: UnixListener,
    socket_path: PathBuf,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: F,
) -> JoinHandle<()>
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send + 'static,
{
    let handler = std::sync::Arc::new(handler);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let h = std::sync::Arc::clone(&handler);
                            tokio::spawn(async move {
                                if let Err(err) = handle_connection(stream, h).await {
                                    tracing::debug!(error = %err, "IPC connection closed with error");
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "IPC accept error");
                        }
                    }
                }
            }
        }

        let _ = fs::remove_file(&socket_path);
    })
}

async fn handle_connection<F, Fut>(
    stream: UnixStream,
    handler: std::sync::Arc<F>,
) -> Result<(), io::Error>
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send + 'static,
{
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut req_buf = Vec::new();

    let n = match read_line_capped(&mut buf_reader, &mut req_buf, MAX_REQUEST_BYTES).await {
        Ok(n) => n,
        Err(err) => {
            let resp = IpcResponse::Error {
                code: "bad_request".to_string(),
                message: err.to_string(),
            };
            write_response(&mut writer, &resp).await?;
            return Ok(());
        }
    };
    if n == 0 {
        return Ok(());
    }

    let response = match serde_json::from_slice::<IpcRequest>(&req_buf) {
        Ok(req) => handler(req).await,
        Err(err) => IpcResponse::Error {
            code: "invalid_json".to_string(),
            message: err.to_string(),
        },
    };

    write_response(&mut writer, &response).await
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
