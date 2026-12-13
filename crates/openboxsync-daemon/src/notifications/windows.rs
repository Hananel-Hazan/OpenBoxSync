//! Non-blocking Windows Toast notification backend via a dedicated background worker queue.

use super::policy::NotificationSpec;
use openboxsync_core::desktop_args::xml_escape;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const WORKER_QUEUE_CAPACITY: usize = 64;
const WINDOWS_TOAST_APP_ID: &str = "OpenBoxSync.Desktop";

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
                while let Ok(spec) = rx.recv() {
                    send_windows_toast(&spec);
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

fn sanitize_toast_tag(raw: &str) -> String {
    let mut out = String::with_capacity(16);
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
        if out.len() >= 16 {
            break;
        }
    }
    if out.is_empty() {
        "obs".to_string()
    } else {
        out
    }
}

fn send_windows_toast(spec: &NotificationSpec) {
    let safe_title = xml_escape(&spec.title).replace('\'', "''");
    let safe_body = xml_escape(&spec.body).replace('\'', "''");
    let tag_assign = match spec.slot_key.as_deref() {
        Some(slot) => {
            let tag = sanitize_toast_tag(slot);
            format!("$toast.Tag = '{tag}'; $toast.Group = 'obs'; ")
        }
        None => String::new(),
    };
    let suppress_popup = if spec.transient {
        "$toast.SuppressPopup = $false; "
    } else {
        ""
    };

    let script = format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
         [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; \
         $xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
         $xml.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>{safe_title}</text><text>{safe_body}</text></binding></visual></toast>'); \
         $toast = [Windows.UI.Notifications.ToastNotification]::new($xml); \
         {tag_assign}{suppress_popup}\
         try {{ [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{WINDOWS_TOAST_APP_ID}').Show($toast) }} \
         catch {{ [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($toast) }}"
    );

    if let Err(err) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        tracing::debug!(title = %spec.title, error = %err, "failed to dispatch Windows toast notification");
    }
}
