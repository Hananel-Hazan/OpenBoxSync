use openboxsync_core::startup::MountTable;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::mpsc;

/// Zero-CPU Linux kernel mount-table monitor using `poll(POLLPRI | POLLERR)` on
/// `/proc/self/mountinfo` paired with an `eventfd` for instant deterministic shutdown.
///
/// The kernel wakes `poll(2)` immediately whenever any filesystem is mounted or unmounted
/// (e.g., an encrypted volume mounting at `/mnt/data` or a USB drive being plugged in or removed), with
/// zero timers and zero background disk polling.
pub struct MountTableMonitor {
    shutdown_flag: Arc<AtomicBool>,
    #[cfg(target_os = "linux")]
    wake_fd: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

impl MountTableMonitor {
    #[cfg(target_os = "linux")]
    pub fn start(tx: mpsc::UnboundedSender<MountTable>) -> io::Result<Self> {
        let mut mountinfo = File::open("/proc/self/mountinfo")?;
        // Perform an initial full read so the kernel initializes `seq_file`'s `poll_event`
        // counter and does not immediately spuriously trigger `POLLPRI`.
        let mut buf = String::new();
        let _ = mountinfo.read_to_string(&mut buf);

        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_efd < 0 {
            return Err(io::Error::last_os_error());
        }
        let wake_fd = unsafe { OwnedFd::from_raw_fd(raw_efd) };
        let wake_fd_dup = wake_fd.try_clone()?;

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let flag_for_thread = Arc::clone(&shutdown_flag);

        let thread = std::thread::Builder::new()
            .name("obs-mount-watch".to_string())
            .spawn(move || {
                run_linux_mountinfo_poll_loop(mountinfo, wake_fd_dup, flag_for_thread, tx);
            })?;

        Ok(Self {
            shutdown_flag,
            wake_fd,
            thread: Some(thread),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn start(_tx: mpsc::UnboundedSender<MountTable>) -> io::Result<Self> {
        Ok(Self {
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            thread: None,
        })
    }

    pub fn is_running(&self) -> bool {
        self.thread
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }

    pub fn shutdown(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        {
            let val: u64 = 1;
            let _ = unsafe {
                libc::write(
                    self.wake_fd.as_raw_fd(),
                    (&val as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MountTableMonitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(target_os = "linux")]
fn run_linux_mountinfo_poll_loop(
    mut mountinfo: File,
    wake_fd: OwnedFd,
    shutdown_flag: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<MountTable>,
) {
    let mut fds = [
        libc::pollfd {
            fd: mountinfo.as_raw_fd(),
            events: libc::POLLPRI | libc::POLLERR,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let mut buf = String::with_capacity(16 * 1024);

    while !shutdown_flag.load(Ordering::SeqCst) {
        fds[0].revents = 0;
        fds[1].revents = 0;

        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            tracing::warn!(error = %err, "mountinfo poll(2) exited with error");
            break;
        }
        if shutdown_flag.load(Ordering::SeqCst) || (fds[1].revents & libc::POLLIN) != 0 {
            break;
        }

        if (fds[0].revents & (libc::POLLPRI | libc::POLLERR)) != 0 {
            buf.clear();
            if let Err(err) = mountinfo.seek(SeekFrom::Start(0)) {
                tracing::warn!(error = %err, "failed to seek /proc/self/mountinfo");
                break;
            }
            if let Err(err) = mountinfo.read_to_string(&mut buf) {
                tracing::warn!(error = %err, "failed to read /proc/self/mountinfo");
                break;
            }
            let table = MountTable::parse(&buf);
            if tx.send(table).is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mount_table_monitor_starts_idle_and_shuts_down_cleanly() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut monitor = MountTableMonitor::start(tx).unwrap();
        // Give the poll thread a brief moment to verify it blocks idly without spurious events.
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            rx.try_recv().is_err(),
            "mount monitor should stay idle without mount table changes"
        );
        monitor.shutdown();
    }
}
