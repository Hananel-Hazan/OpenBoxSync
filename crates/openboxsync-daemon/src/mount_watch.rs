use openboxsync_core::startup::MountTable;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::mpsc;

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::{Read, Seek, SeekFrom};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[cfg(windows)]
use std::sync::atomic::AtomicIsize;

/// Zero-CPU kernel mount/volume change monitor:
/// - **Linux:** `poll(POLLPRI | POLLERR)` on `/proc/self/mountinfo` paired with an `eventfd`.
/// - **Windows:** Hidden Win32 window receiving `WM_DEVICECHANGE` (`DBT_DEVICEARRIVAL` /
///   `DBT_DEVICEREMOVECOMPLETE`) for instant VeraCrypt/USB volume arrival and removal events.
pub struct MountTableMonitor {
    shutdown_flag: Arc<AtomicBool>,
    #[cfg(target_os = "linux")]
    wake_fd: OwnedFd,
    #[cfg(windows)]
    hwnd_raw: Arc<AtomicIsize>,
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

    #[cfg(windows)]
    pub fn start(tx: mpsc::UnboundedSender<MountTable>) -> io::Result<Self> {
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let hwnd_raw = Arc::new(AtomicIsize::new(0));
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<io::Result<()>>();

        let flag_for_thread = Arc::clone(&shutdown_flag);
        let hwnd_for_thread = Arc::clone(&hwnd_raw);

        let thread = std::thread::Builder::new()
            .name("obs-mount-watch".to_string())
            .spawn(move || {
                run_windows_devicechange_loop(flag_for_thread, hwnd_for_thread, tx, ready_tx);
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                shutdown_flag,
                hwnd_raw,
                thread: Some(thread),
            }),
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(err)
            }
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other(
                    "Windows WM_DEVICECHANGE monitor thread exited during startup",
                ))
            }
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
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
        #[cfg(windows)]
        {
            let raw = self.hwnd_raw.load(Ordering::SeqCst);
            if raw != 0 {
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                        raw as windows_sys::Win32::Foundation::HWND,
                        windows_sys::Win32::UI::WindowsAndMessaging::WM_CLOSE,
                        0,
                        0,
                    );
                }
            }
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

#[cfg(windows)]
fn run_windows_devicechange_loop(
    shutdown_flag: Arc<AtomicBool>,
    hwnd_slot: Arc<AtomicIsize>,
    tx: mpsc::UnboundedSender<MountTable>,
    ready_tx: std::sync::mpsc::Sender<io::Result<()>>,
) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowLongPtrW, IsWindow, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
        TranslateMessage, GWLP_USERDATA, MSG, WM_CLOSE, WM_DESTROY, WM_DEVICECHANGE, WNDCLASSW,
    };

    const DBT_DEVICEARRIVAL: usize = 0x8000;
    const DBT_DEVICEREMOVECOMPLETE: usize = 0x8004;
    const DBT_DEVNODES_CHANGED: usize = 0x0007;

    struct WindowState {
        tx: mpsc::UnboundedSender<MountTable>,
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match msg {
            WM_DEVICECHANGE => {
                if matches!(
                    wparam,
                    DBT_DEVICEARRIVAL | DBT_DEVICEREMOVECOMPLETE | DBT_DEVNODES_CHANGED
                ) {
                    let user_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowState;
                    if !user_ptr.is_null() {
                        let state = &*user_ptr;
                        if let Ok(table) = MountTable::from_host() {
                            let _ = state.tx.send(table);
                        }
                    }
                }
                1
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }))
        .unwrap_or(0)
    }

    let class_name: Vec<u16> = OsStr::new("OpenBoxSyncMountWatchClass")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: ptr::null_mut(),
        hCursor: ptr::null_mut(),
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: class_name.as_ptr(),
    };
    unsafe {
        RegisterClassW(&wc);
    }

    // Create a hidden top-level window (NOT HWND_MESSAGE, because Windows only broadcasts
    // `WM_DEVICECHANGE` to top-level windows).
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        let _ = ready_tx.send(Err(io::Error::last_os_error()));
        return;
    }

    let state = Box::new(WindowState { tx });
    let state_ptr = Box::into_raw(state);
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
    }
    hwnd_slot.store(hwnd as isize, Ordering::SeqCst);
    let _ = ready_tx.send(Ok(()));

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    while !shutdown_flag.load(Ordering::SeqCst) {
        let rc = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
        if rc <= 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    hwnd_slot.store(0, Ordering::SeqCst);
    unsafe {
        if IsWindow(hwnd) != 0 {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
        }
        drop(Box::from_raw(state_ptr));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mount_table_monitor_starts_idle_and_shuts_down_cleanly() {
        // Other programs, and the tests next to this one, may mount something at any time.
        let stayed_idle = (0..40).any(|_| {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let mut monitor = MountTableMonitor::start(tx).unwrap();
            // Give the poll thread a brief moment to verify it blocks idly without spurious events.
            std::thread::sleep(std::time::Duration::from_millis(50));
            let idle = rx.try_recv().is_err();
            monitor.shutdown();
            idle
        });
        assert!(
            stayed_idle,
            "mount monitor should stay idle without mount table changes"
        );
    }
}
