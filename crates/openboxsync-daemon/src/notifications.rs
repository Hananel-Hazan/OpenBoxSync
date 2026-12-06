use async_trait::async_trait;

#[cfg(unix)]
use notify_rust::{Notification, Urgency};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationUrgency {
    Low,
    Normal,
    Critical,
}

#[async_trait]
pub trait Notifier: Send + Sync {
    async fn notify(&self, title: &str, body: &str, urgency: NotificationUrgency);
}

/// Cross-platform desktop notification sender:
/// - **Unix:** FreeDesktop notifications backed by pure-Rust `zbus` (`notify-rust`).
/// - **Windows:** Native Windows Toast notification via WinRT ToastNotificationManager.
#[derive(Debug, Default, Clone)]
pub struct DesktopNotifier;

#[cfg(unix)]
#[async_trait]
impl Notifier for DesktopNotifier {
    async fn notify(&self, title: &str, body: &str, urgency: NotificationUrgency) {
        let mapped_urgency = match urgency {
            NotificationUrgency::Low => Urgency::Low,
            NotificationUrgency::Normal => Urgency::Normal,
            NotificationUrgency::Critical => Urgency::Critical,
        };

        let mut notification = Notification::new();
        notification
            .appname("OpenBoxSync")
            .summary(title)
            .body(body)
            .icon("folder-cloud")
            .urgency(mapped_urgency);

        if let Err(err) = notification.show_async().await {
            tracing::warn!(title = %title, error = %err, "failed to send desktop notification");
        }
    }
}

#[cfg(windows)]
#[async_trait]
impl Notifier for DesktopNotifier {
    async fn notify(&self, title: &str, body: &str, _urgency: NotificationUrgency) {
        let title_owned = title.to_string();
        let body_owned = body.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            send_windows_toast(&title_owned, &body_owned);
        })
        .await;
    }
}

#[cfg(windows)]
fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(windows)]
fn send_windows_toast(title: &str, body: &str) {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let safe_title = xml_escape(title).replace('\'', "''");
    let safe_body = xml_escape(body).replace('\'', "''");
    let script = format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
         [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; \
         $xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
         $xml.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>{safe_title}</text><text>{safe_body}</text></binding></visual></toast>'); \
         $toast = [Windows.UI.Notifications.ToastNotification]::new($xml); \
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('OpenBoxSync').Show($toast)"
    );

    if let Err(err) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        tracing::debug!(title = %title, error = %err, "failed to dispatch Windows toast notification");
    }
}

/// Silent notifier used when `--no-notifications` is passed or in isolated tests.
#[derive(Debug, Default, Clone)]
pub struct NoopNotifier;

#[async_trait]
impl Notifier for NoopNotifier {
    async fn notify(&self, _title: &str, _body: &str, _urgency: NotificationUrgency) {}
}
