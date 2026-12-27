use async_trait::async_trait;
use openboxsync_daemon::notifications::{NotificationUrgency, Notifier};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct RecordingNotifier {
    events: Arc<Mutex<Vec<(String, String, NotificationUrgency)>>>,
}

impl RecordingNotifier {
    pub fn snapshot(&self) -> Vec<(String, String, NotificationUrgency)> {
        self.events.lock().unwrap().clone()
    }
}

#[async_trait]
impl Notifier for RecordingNotifier {
    async fn notify(&self, title: &str, body: &str, urgency: NotificationUrgency) {
        self.events
            .lock()
            .unwrap()
            .push((title.to_string(), body.to_string(), urgency));
    }
}
