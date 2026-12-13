//! Non-blocking FreeDesktop (`org.freedesktop.Notifications` via `notify-rust` / `zbus`)
//! notification dispatcher for Unix desktops.

use super::policy::{NotificationSpec, NotificationUrgency};
use notify_rust::{Hint, Notification, Timeout, Urgency};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::mpsc;

const WORKER_QUEUE_CAPACITY: usize = 64;
const DBUS_NOTIFY_CALL_TIMEOUT: Duration = Duration::from_secs(4);

/// Non-blocking Unix notification backend backed by a bounded background worker queue and
/// per-`slot_key` FreeDesktop `replaces_id` tracking.
#[derive(Debug)]
pub struct PlatformDesktopBackend {
    tx: Mutex<Option<mpsc::Sender<NotificationSpec>>>,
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

    fn ensure_sender(&self) -> Option<mpsc::Sender<NotificationSpec>> {
        let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref existing) = *guard {
            if !existing.is_closed() {
                return Some(existing.clone());
            }
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return None;
        };
        let (tx, rx) = mpsc::channel(WORKER_QUEUE_CAPACITY);
        handle.spawn(run_unix_notification_worker(rx));
        *guard = Some(tx.clone());
        Some(tx)
    }

    /// Enqueues `spec` without blocking the calling task (never awaits D-Bus).
    pub fn enqueue(&self, spec: NotificationSpec) {
        if let Some(tx) = self.ensure_sender() {
            if let Err(mpsc::error::TrySendError::Full(dropped)) = tx.try_send(spec) {
                tracing::debug!(
                    title = %dropped.title,
                    "dropping desktop notification because background notification queue is full"
                );
            }
        }
    }

    /// Dispatches `spec` directly (bounded by a 4s D-Bus timeout) for short-lived CLI `--notify`
    /// invocations so the process does not exit before the notification reaches D-Bus.
    pub async fn send_direct(&self, spec: &NotificationSpec) {
        let mut slot_ids = HashMap::new();
        dispatch_one_unix(spec, &mut slot_ids).await;
    }
}

async fn run_unix_notification_worker(mut rx: mpsc::Receiver<NotificationSpec>) {
    let mut slot_ids: HashMap<String, u32> = HashMap::new();

    while let Some(mut spec) = rx.recv().await {
        // Coalesce queued replaceable updates targeting the same `slot_key` while D-Bus was busy.
        if spec.slot_key.is_some() {
            while let Ok(next) = rx.try_recv() {
                if next.slot_key == spec.slot_key {
                    spec = next;
                } else {
                    dispatch_one_unix(&next, &mut slot_ids).await;
                }
            }
        }
        dispatch_one_unix(&spec, &mut slot_ids).await;
    }
}

async fn dispatch_one_unix(spec: &NotificationSpec, slot_ids: &mut HashMap<String, u32>) {
    let mapped_urgency = match spec.urgency {
        NotificationUrgency::Low => Urgency::Low,
        NotificationUrgency::Normal => Urgency::Normal,
        NotificationUrgency::Critical => Urgency::Critical,
    };

    let mut notification = Notification::new();
    notification
        .appname("OpenBoxSync")
        .summary(&spec.title)
        .body(&spec.body)
        .icon("folder-cloud")
        .urgency(mapped_urgency)
        .hint(Hint::DesktopEntry("openboxsync".to_string()));

    if spec.transient {
        notification.hint(Hint::Transient(true));
    }
    if let Some(ms) = spec.timeout_ms {
        notification.timeout(Timeout::Milliseconds(ms.max(0) as u32));
    }
    if let Some(ref slot) = spec.slot_key {
        if let Some(&existing_id) = slot_ids.get(slot) {
            notification.id(existing_id);
        }
    }

    match tokio::time::timeout(DBUS_NOTIFY_CALL_TIMEOUT, notification.show_async()).await {
        Ok(Ok(handle)) => {
            if let Some(ref slot) = spec.slot_key {
                if slot_ids.len() >= 128 && !slot_ids.contains_key(slot) {
                    slot_ids.clear();
                }
                slot_ids.insert(slot.clone(), handle.id());
            }
        }
        Ok(Err(err)) => {
            tracing::warn!(title = %spec.title, error = %err, "failed to send desktop notification");
        }
        Err(_) => {
            tracing::warn!(
                title = %spec.title,
                "timed out waiting for desktop notification server over D-Bus"
            );
        }
    }
}
