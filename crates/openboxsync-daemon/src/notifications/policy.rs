//! Notification filtering, replaceable-slot coalescing, and cooldown deduplication policy.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationUrgency {
    Low,
    Normal,
    Critical,
}

/// User-configurable desktop notification verbosity policy.
///
/// Critical safety alerts (such as mass-deletion circuit breaker stops, missing drive recovery,
/// or permanent sign-in expiry) always pass regardless of mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationMode {
    /// Show errors, safety alerts, updates, and explicit user-requested `--notify` confirmations,
    /// while keeping routine background file opens quiet.
    #[default]
    ImportantOnly,
    /// Also show a single replaceable, auto-dismissing transient popup when a slow uncached
    /// Online-Only download is in progress.
    SlowDownloadsProgress,
    /// Suppress routine and normal popups in favor of the system tray / UI status (critical safety
    /// stops remain visible).
    QuietTrayOnly,
}

impl NotificationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImportantOnly => "important_only",
            Self::SlowDownloadsProgress => "slow_downloads",
            Self::QuietTrayOnly => "quiet_tray_only",
        }
    }

    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "slow_downloads" | "slow_downloads_progress" | "minimal_progress" => {
                Self::SlowDownloadsProgress
            }
            "quiet" | "quiet_tray_only" | "tray_only" => Self::QuietTrayOnly,
            _ => Self::ImportantOnly,
        }
    }
}

/// Structured notification payload supporting in-place popup replacement (`slot_key`),
/// cooldown deduplication (`dedup_key`), transient hints, and auto-dismiss timeouts.
#[derive(Debug, Clone)]
pub struct NotificationSpec {
    pub title: String,
    pub body: String,
    pub urgency: NotificationUrgency,
    /// Optional logical slot (e.g. `"hydration:active"` or `"sync:status"`). Subsequent
    /// notifications with the same `slot_key` replace the active popup in-place instead of stacking.
    pub slot_key: Option<String>,
    /// Optional deduplication key combined with `cooldown` to suppress repeated identical alerts.
    pub dedup_key: Option<String>,
    pub cooldown: Option<Duration>,
    /// Hint to the desktop notification server not to persist this popup in the notification history drawer.
    pub transient: bool,
    /// Optional auto-dismiss timeout in milliseconds (e.g. `2500` for transient status cards).
    pub timeout_ms: Option<i32>,
    /// Marks slow Online-Only download progress popups governed by [`NotificationMode::SlowDownloadsProgress`].
    pub is_hydration_progress: bool,
    /// Explicit CLI `--notify` user action feedback (passes in `ImportantOnly` and `SlowDownloadsProgress`).
    pub explicit_user_action: bool,
}

impl NotificationSpec {
    pub fn basic(
        title: impl Into<String>,
        body: impl Into<String>,
        urgency: NotificationUrgency,
    ) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            urgency,
            slot_key: None,
            dedup_key: None,
            cooldown: None,
            transient: urgency == NotificationUrgency::Low,
            timeout_ms: None,
            is_hydration_progress: false,
            explicit_user_action: false,
        }
    }

    pub fn replaceable(
        slot_key: impl Into<String>,
        title: impl Into<String>,
        body: impl Into<String>,
        urgency: NotificationUrgency,
        transient: bool,
        timeout_ms: Option<i32>,
    ) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            urgency,
            slot_key: Some(slot_key.into()),
            dedup_key: None,
            cooldown: None,
            transient,
            timeout_ms,
            is_hydration_progress: false,
            explicit_user_action: false,
        }
    }

    pub fn with_dedup(mut self, dedup_key: impl Into<String>, cooldown: Duration) -> Self {
        self.dedup_key = Some(dedup_key.into());
        self.cooldown = Some(cooldown);
        self
    }

    pub fn with_hydration_progress(mut self, is_progress: bool) -> Self {
        self.is_hydration_progress = is_progress;
        self
    }

    pub fn with_explicit_user_action(mut self, explicit: bool) -> Self {
        self.explicit_user_action = explicit;
        self
    }
}

const MAX_DEDUP_ENTRIES: usize = 256;

#[derive(Debug)]
struct PolicyInner {
    mode: NotificationMode,
    last_emitted: HashMap<String, Instant>,
}

/// Thread-safe policy evaluator enforcing `NotificationMode` filtering and bounded cooldown dedup.
#[derive(Debug)]
pub struct NotificationPolicy {
    inner: RwLock<PolicyInner>,
}

impl Default for NotificationPolicy {
    fn default() -> Self {
        Self::new(NotificationMode::default())
    }
}

impl NotificationPolicy {
    pub fn new(mode: NotificationMode) -> Self {
        Self {
            inner: RwLock::new(PolicyInner {
                mode,
                last_emitted: HashMap::new(),
            }),
        }
    }

    pub fn mode(&self) -> NotificationMode {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).mode
    }

    pub fn set_mode(&self, mode: NotificationMode) {
        self.inner.write().unwrap_or_else(|e| e.into_inner()).mode = mode;
    }

    /// Evaluates whether `spec` should be dispatched right now, updating cooldown state when allowed.
    pub fn should_dispatch(&self, spec: &NotificationSpec) -> bool {
        self.should_dispatch_at(spec, Instant::now())
    }

    pub fn should_dispatch_at(&self, spec: &NotificationSpec, now: Instant) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());

        // 1. Mode gate: Critical safety alerts always pass.
        if spec.urgency != NotificationUrgency::Critical {
            match guard.mode {
                NotificationMode::QuietTrayOnly => return false,
                NotificationMode::ImportantOnly => {
                    if spec.is_hydration_progress {
                        return false;
                    }
                    if spec.urgency == NotificationUrgency::Low && !spec.explicit_user_action {
                        return false;
                    }
                }
                NotificationMode::SlowDownloadsProgress => {}
            }
        }

        // 2. Cooldown deduplication gate.
        if let (Some(ref key), Some(cooldown)) = (&spec.dedup_key, spec.cooldown) {
            if !cooldown.is_zero() {
                if let Some(&prev) = guard.last_emitted.get(key) {
                    if now
                        .checked_duration_since(prev)
                        .is_some_and(|d| d < cooldown)
                    {
                        return false;
                    }
                }
                if guard.last_emitted.len() >= MAX_DEDUP_ENTRIES {
                    // Evict oldest timestamp so dedup memory stays strictly O(1).
                    if let Some(oldest_key) = guard
                        .last_emitted
                        .iter()
                        .min_by_key(|(_, &ts)| ts)
                        .map(|(k, _)| k.clone())
                    {
                        guard.last_emitted.remove(&oldest_key);
                    }
                }
                guard.last_emitted.insert(key.clone(), now);
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_notification_policy_modes_and_cooldown_dedup() {
        let policy = NotificationPolicy::new(NotificationMode::ImportantOnly);
        let t0 = Instant::now();

        // Hydration progress is suppressed in ImportantOnly, allowed in SlowDownloadsProgress.
        let hyd = NotificationSpec::replaceable(
            "hydration",
            "Opening Online File",
            "Downloading report.pdf...",
            NotificationUrgency::Low,
            true,
            Some(2500),
        )
        .with_hydration_progress(true);
        assert!(!policy.should_dispatch_at(&hyd, t0));

        policy.set_mode(NotificationMode::SlowDownloadsProgress);
        assert!(policy.should_dispatch_at(&hyd, t0));

        // Cooldown suppresses duplicate alerts within window, passes after window, and Critical passes in QuietTrayOnly.
        let err_alert = NotificationSpec::basic(
            "Upload Rejected",
            "Quota exceeded",
            NotificationUrgency::Normal,
        )
        .with_dedup("quota:root1", Duration::from_secs(30));
        assert!(policy.should_dispatch_at(&err_alert, t0));
        assert!(!policy.should_dispatch_at(&err_alert, t0 + Duration::from_secs(10)));
        assert!(policy.should_dispatch_at(&err_alert, t0 + Duration::from_secs(31)));

        policy.set_mode(NotificationMode::QuietTrayOnly);
        assert!(!policy.should_dispatch_at(
            &NotificationSpec::basic("Info", "Normal msg", NotificationUrgency::Normal),
            t0
        ));
        assert!(policy.should_dispatch_at(
            &NotificationSpec::basic(
                "Safety Stop",
                "Circuit breaker tripped",
                NotificationUrgency::Critical
            ),
            t0
        ));
    }
}
