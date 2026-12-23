//! Non-blocking Windows Toast notification backend via a dedicated background worker queue.

use super::policy::NotificationSpec;
use openboxsync_core::platform::fs_safety::build_windows_toast_command_parts;
use std::collections::VecDeque;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex, Once};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const WORKER_QUEUE_CAPACITY: usize = 64;
const WINDOWS_TOAST_APP_ID: &str = "OpenBoxSync.Desktop";
const WINDOWS_TOAST_TIMEOUT: Duration = Duration::from_secs(10);
const WINDOWS_TOAST_POLL_INTERVAL: Duration = Duration::from_millis(25);
static REGISTER_AUMID_ONCE: Once = Once::new();

fn ensure_windows_toast_aumid_registered() {
    REGISTER_AUMID_ONCE.call_once(|| {
        let subkey: Vec<u16> = "Software\\Classes\\AppUserModelId\\OpenBoxSync.Desktop\0"
            .encode_utf16()
            .collect();
        let val_name: Vec<u16> = "DisplayName\0".encode_utf16().collect();
        let display: Vec<u16> = "OpenBoxSync\0".encode_utf16().collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: Valid NUL-terminated UTF-16 buffers under `HKCU` (per-user, no elevation needed).
        unsafe {
            let rc = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if rc == 0 && !hkey.is_null() {
                let byte_len = (display.len() * std::mem::size_of::<u16>()) as u32;
                let _ = RegSetValueExW(
                    hkey,
                    val_name.as_ptr(),
                    0,
                    REG_SZ,
                    display.as_ptr().cast::<u8>(),
                    byte_len,
                );
                let _ = RegCloseKey(hkey);
            }
        }
    });
}

#[derive(Debug)]
pub struct PlatformDesktopBackend {
    tx: Mutex<Option<mpsc::SyncSender<NotificationSpec>>>,
}

impl Default for PlatformDesktopBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformDesktopBackend {
    pub fn new() -> Self {
        Self {
            tx: Mutex::new(None),
        }
    }

    fn ensure_sender(&self) -> mpsc::SyncSender<NotificationSpec> {
        let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref existing) = *guard {
            return existing.clone();
        }
        let (tx, rx) = mpsc::sync_channel::<NotificationSpec>(WORKER_QUEUE_CAPACITY);
        let _ = std::thread::Builder::new()
            .name("obs-win-toast".to_string())
            .spawn(move || {
                let mut pending: VecDeque<NotificationSpec> = VecDeque::new();
                loop {
                    if pending.is_empty() {
                        let Ok(first) = rx.recv() else {
                            break;
                        };
                        push_coalesced_notification(&mut pending, first);
                    }
                    while let Ok(next) = rx.try_recv() {
                        push_coalesced_notification(&mut pending, next);
                    }
                    if let Some(spec) = pending.pop_front() {
                        send_windows_toast(&spec);
                    }
                }
            });
        *guard = Some(tx.clone());
        tx
    }

    pub fn enqueue(&self, spec: NotificationSpec) {
        let tx = self.ensure_sender();
        let _ = tx.try_send(spec);
    }

    pub async fn send_direct(&self, spec: &NotificationSpec) {
        let cloned = spec.clone();
        let _ = tokio::task::spawn_blocking(move || send_windows_toast(&cloned)).await;
    }
}

fn push_coalesced_notification(pending: &mut VecDeque<NotificationSpec>, spec: NotificationSpec) {
    if let Some(ref slot) = spec.slot_key {
        if let Some(existing) = pending
            .iter_mut()
            .find(|item| item.slot_key.as_deref() == Some(slot.as_str()))
        {
            *existing = spec;
            return;
        }
    }
    pending.push_back(spec);
}

fn send_windows_toast(spec: &NotificationSpec) {
    ensure_windows_toast_aumid_registered();
    let (script, env_vars) = build_windows_toast_command_parts(
        &spec.title,
        &spec.body,
        spec.slot_key.as_deref(),
        WINDOWS_TOAST_APP_ID,
    );

    let mut child = match Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .envs(env_vars)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            tracing::debug!(title = %spec.title, error = %err, "failed to dispatch Windows toast notification");
            return;
        }
    };

    let deadline = Instant::now() + WINDOWS_TOAST_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    tracing::debug!(
                        title = %spec.title,
                        "timed out waiting for Windows toast notification PowerShell helper"
                    );
                    return;
                }
                std::thread::sleep(WINDOWS_TOAST_POLL_INTERVAL);
            }
            Err(err) => {
                tracing::debug!(title = %spec.title, error = %err, "failed to poll Windows toast helper");
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notifications::policy::NotificationUrgency;

    #[test]
    fn test_windows_toast_queue_coalesces_duplicate_slots_in_place() {
        let mut pending = VecDeque::new();
        push_coalesced_notification(
            &mut pending,
            NotificationSpec::replaceable(
                "sync:status",
                "Sync 1",
                "first",
                NotificationUrgency::Low,
                true,
                None,
            ),
        );
        push_coalesced_notification(
            &mut pending,
            NotificationSpec::basic("Standalone", "msg", NotificationUrgency::Normal),
        );
        push_coalesced_notification(
            &mut pending,
            NotificationSpec::replaceable(
                "sync:status",
                "Sync 2",
                "updated",
                NotificationUrgency::Low,
                true,
                None,
            ),
        );
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].title, "Sync 2");
        assert_eq!(pending[1].title, "Standalone");
    }
}
