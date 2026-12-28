pub mod daemon;
pub mod disk_health;
#[cfg(target_os = "linux")]
pub mod fuse_mount;
#[cfg(windows)]
#[path = "windows_cfapi/mod.rs"]
pub mod fuse_mount;
#[cfg(not(any(target_os = "linux", windows)))]
#[path = "fuse_mount_stub.rs"]
pub mod fuse_mount;
pub mod ipc_server;
pub mod mount_watch;
pub mod notifications;
pub(crate) mod online_mount_shared;
pub mod ops;
pub mod tray;
pub mod watcher;

/// Waits until the daemon shutdown watch channel turns `true` (or its sender drops), dropping the
/// non-`Send` `watch::Ref` immediately so this future is safe to poll inside `tokio::select!`
/// arms of `tokio::spawn` tasks.
pub(crate) async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}
