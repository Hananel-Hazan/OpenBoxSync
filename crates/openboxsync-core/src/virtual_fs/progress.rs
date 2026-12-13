//! Cross-platform quiet hydration progress, trailer-seek anti-storm tracking, and per-file
//! cancellation state machine shared across Linux `/dev/fuse` and Windows `CfApi`.

use super::meta_cache::split_parent_and_name;
use crate::hydration::RemoteFileSpec;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::watch;

struct ActiveHydrationEntry {
    file_name: String,
    total_bytes: u64,
    hydrated_bytes: u64,
    active_reads: usize,
    started_at: Instant,
    last_activity: Instant,
    notified_start: bool,
    notified_half: bool,
    notified_done: bool,
    cancelled: bool,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HydrationCancelledError;

/// Notification emission instructions produced by [`HydrationProgressTracker`] without coupling
/// `openboxsync-core` to OS-specific notification transports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HydrationNoticeEvent {
    StartImmediate {
        file_name: String,
        total_bytes: u64,
    },
    StartDelayed {
        file_name: String,
        total_bytes: u64,
        active_total: usize,
    },
    Half {
        file_name: String,
        immediate_legacy: bool,
    },
    Done {
        file_name: String,
    },
}

/// Thread-safe, lock-order-leaf tracker for in-flight `OnlineOnly` file hydrations.
#[derive(Default)]
pub struct HydrationProgressTracker {
    entries: Mutex<HashMap<String, ActiveHydrationEntry>>,
}

impl HydrationProgressTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_in_progress(&self, box_file_id: &str) -> bool {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(box_file_id)
            .is_some_and(|e| !e.notified_done && !e.cancelled)
    }

    /// Registers or joins an active hydration read for `spec`. Returns `Err(HydrationCancelledError)`
    /// when this file's hydration was explicitly cancelled by the user.
    pub fn begin_or_join_read(
        &self,
        spec: &RemoteFileSpec,
        min_elapsed: Duration,
    ) -> Result<(watch::Receiver<bool>, Option<HydrationNoticeEvent>), HydrationCancelledError>
    {
        let immediate_legacy = min_elapsed.is_zero();
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(&spec.box_file_id) {
            if existing.cancelled {
                return Err(HydrationCancelledError);
            }
            existing.active_reads = existing.active_reads.saturating_add(1);
            existing.last_activity = Instant::now();
            return Ok((existing.cancel_tx.subscribe(), None));
        }

        let (_, base_name) = split_parent_and_name(&spec.rel_path);
        let display_name = if base_name.is_empty() {
            spec.rel_path.clone()
        } else {
            base_name.to_string()
        };
        let now = Instant::now();
        let (tx, rx) = watch::channel(false);
        let event = immediate_legacy.then(|| HydrationNoticeEvent::StartImmediate {
            file_name: display_name.clone(),
            total_bytes: spec.size,
        });
        guard.insert(
            spec.box_file_id.clone(),
            ActiveHydrationEntry {
                file_name: display_name,
                total_bytes: spec.size,
                hydrated_bytes: 0,
                active_reads: 1,
                started_at: now,
                last_activity: now,
                notified_start: immediate_legacy,
                notified_half: false,
                notified_done: false,
                cancelled: false,
                cancel_tx: tx,
            },
        );
        Ok((rx, event))
    }

    pub fn finish_read_scope(&self, box_file_id: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(box_file_id) {
            entry.active_reads = entry.active_reads.saturating_sub(1);
            entry.last_activity = Instant::now();
        }
    }

    pub fn poll_delayed_notice(
        &self,
        box_file_id: &str,
        min_elapsed: Duration,
    ) -> Option<HydrationNoticeEvent> {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let active_total = guard
            .values()
            .filter(|e| !e.cancelled && !e.notified_done && e.active_reads > 0)
            .count();
        let entry = guard.get_mut(box_file_id)?;
        if entry.cancelled
            || entry.notified_done
            || entry.notified_start
            || entry.active_reads == 0
            || entry.started_at.elapsed() < min_elapsed
        {
            return None;
        }
        entry.notified_start = true;
        Some(HydrationNoticeEvent::StartDelayed {
            file_name: entry.file_name.clone(),
            total_bytes: entry.total_bytes,
            active_total,
        })
    }

    /// Advances cumulative hydrated byte count (protecting PDF/MP4/ZIP trailer seeks from falsely
    /// completing or re-triggering popups before `hydrated_bytes >= total_bytes`).
    pub fn advance_bytes(
        &self,
        box_file_id: &str,
        delta_bytes: u64,
        min_elapsed: Duration,
    ) -> Option<HydrationNoticeEvent> {
        let immediate_legacy = min_elapsed.is_zero();
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get_mut(box_file_id)?;
        entry.last_activity = Instant::now();
        entry.hydrated_bytes = entry
            .hydrated_bytes
            .saturating_add(delta_bytes)
            .min(entry.total_bytes);
        let name = entry.file_name.clone();
        if !entry.notified_done && entry.hydrated_bytes >= entry.total_bytes {
            entry.notified_done = true;
            if immediate_legacy {
                Some(HydrationNoticeEvent::Done { file_name: name })
            } else {
                None
            }
        } else if !entry.notified_half
            && entry.notified_start
            && entry.hydrated_bytes * 2 >= entry.total_bytes
        {
            entry.notified_half = true;
            Some(HydrationNoticeEvent::Half {
                file_name: name,
                immediate_legacy,
            })
        } else {
            None
        }
    }

    /// Marks `box_file_id` cancelled and signals all active readers; returns `Some(file_name)` when found.
    pub fn cancel_file(&self, box_file_id: &str) -> Option<String> {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get_mut(box_file_id)?;
        entry.cancelled = true;
        let _ = entry.cancel_tx.send(true);
        Some(entry.file_name.clone())
    }

    /// Cancels all active hydrations (used during clean mount shutdown / unmount).
    pub fn cancel_all(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        for entry in guard.values_mut() {
            entry.cancelled = true;
            let _ = entry.cancel_tx.send(true);
        }
    }

    pub fn remove(&self, box_file_id: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(box_file_id);
    }

    pub fn active_badge_box_ids(&self, idle_grace: Duration) -> HashSet<String> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        guard
            .iter()
            .filter(|(_, p)| {
                !p.cancelled
                    && (p.active_reads > 0
                        || now.saturating_duration_since(p.last_activity) < idle_grace)
            })
            .map(|(k, _)| k.clone())
            .collect()
    }
}
