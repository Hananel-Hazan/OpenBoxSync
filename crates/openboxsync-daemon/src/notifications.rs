use async_trait::async_trait;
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

/// FreeDesktop notification sender backed by pure-Rust `zbus` (`notify-rust`).
#[derive(Debug, Default, Clone)]
pub struct DesktopNotifier;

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

/// Silent notifier used when `--no-notifications` is passed or in isolated tests.
#[derive(Debug, Default, Clone)]
pub struct NoopNotifier;

#[async_trait]
impl Notifier for NoopNotifier {
    async fn notify(&self, _title: &str, _body: &str, _urgency: NotificationUrgency) {}
}
