mod coordinator;
mod low_freq;
mod sync_passes;
#[cfg(test)]
mod tests;

use super::*;

pub(crate) use self::low_freq::demoted_yield_priority_for_op;

enum CoordinatorDispatchOutcome {
    Coordinated(Box<CoordinatedOutcome>),
    BackgroundNoOp,
}

/// Number of consecutive backup time-slices (`3 × 45m = 2h15m`) a higher-priority backup tier may
/// run while a strictly lower-priority backup root is queued before granting `1` fairness slice
/// (`45m`) to the waiting lower-priority tier (`3:1` weighted fairness).
pub(crate) const BACKUP_FAIR_STREAK_LIMIT_SLICES: u32 = 3;

/// In-memory weighted-fairness state for multi-tier `LowFreqScan` scheduling (`High`/`Normal`/`Low`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct FairBackupSchedulerState {
    pub(crate) higher_tier_slices_since_lower_turn: u32,
    pub(crate) pending_lower_tier_min_priority: Option<i32>,
    pub(crate) active_op_is_fair_turn: bool,
}

impl FairBackupSchedulerState {
    /// Returns how many consecutive time-slices the current higher-priority op should run before
    /// yielding directly to a waiting strictly lower-priority backup root when no equal/higher
    /// peer is waiting.
    pub(crate) fn remaining_slices_before_lower_tier_yield(&self) -> u32 {
        BACKUP_FAIR_STREAK_LIMIT_SLICES
            .saturating_sub(self.higher_tier_slices_since_lower_turn)
            .max(1)
    }

    /// Claims the next runnable pending operation from `store`, honoring a pending one-shot
    /// lower-priority fairness turn while still letting urgent interactive/watch/event ops
    /// (`priority < OP_PRIORITY_HEAVY_BACKGROUND`) run immediately.
    pub(crate) fn claim_next(
        &mut self,
        store: &StateStore,
        max_priority: i32,
        now: chrono::DateTime<Utc>,
    ) -> Result<Option<PendingOperation>, openboxsync_core::db::DbError> {
        if max_priority >= OP_PRIORITY_HEAVY_BACKGROUND {
            if let Some(min_prio) = self.pending_lower_tier_min_priority {
                // Always prioritize interactive, local-watch, and remote-event ops first without
                // dropping the pending lower-tier fairness turn.
                if let Some(urgent) =
                    store.claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND - 1, now)?
                {
                    self.active_op_is_fair_turn = false;
                    return Ok(Some(urgent));
                }
                self.pending_lower_tier_min_priority = None;
                if let Some(fair_op) = store.claim_next_pending_operation_in_priority_range(
                    min_prio,
                    max_priority,
                    now,
                )? {
                    self.active_op_is_fair_turn = true;
                    self.higher_tier_slices_since_lower_turn = 0;
                    return Ok(Some(fair_op));
                }
            }
        }
        self.active_op_is_fair_turn = false;
        store.claim_next_pending_operation(max_priority, now)
    }

    pub(crate) fn on_queue_idle(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn on_op_completed(&mut self) {
        if self.active_op_is_fair_turn {
            self.active_op_is_fair_turn = false;
            self.higher_tier_slices_since_lower_turn = 0;
        }
    }

    pub(crate) fn on_yielded_for_lower_tier(&mut self, min_priority: i32) {
        self.active_op_is_fair_turn = false;
        self.higher_tier_slices_since_lower_turn = 0;
        self.pending_lower_tier_min_priority = Some(min_priority);
    }

    pub(crate) fn on_yielded_at_checkpoint(
        &mut self,
        op_kind: &str,
        op_priority: i32,
        has_waiting_lower_tier: bool,
    ) {
        if self.active_op_is_fair_turn {
            self.active_op_is_fair_turn = false;
            self.higher_tier_slices_since_lower_turn = 0;
            return;
        }
        if op_kind == "low_freq_scan" && op_priority < OP_PRIORITY_BACKGROUND_MAX {
            if has_waiting_lower_tier {
                self.higher_tier_slices_since_lower_turn =
                    self.higher_tier_slices_since_lower_turn.saturating_add(1);
                if self.higher_tier_slices_since_lower_turn >= BACKUP_FAIR_STREAK_LIMIT_SLICES {
                    self.higher_tier_slices_since_lower_turn = 0;
                    self.pending_lower_tier_min_priority = Some(op_priority + 1);
                }
            } else {
                self.higher_tier_slices_since_lower_turn = 0;
            }
        }
    }
}

impl DaemonController {
    pub(super) async fn clear_syncing_phase_without_error(&self) {
        let changed = {
            let mut st = self.state.lock().await;
            if !st.paused && st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                st.phase = DaemonPhase::Idle;
                true
            } else {
                false
            }
        };
        if changed {
            self.refresh_tray().await;
        }
    }

    pub(super) async fn set_syncing_phase(&self, syncing: bool) {
        {
            let mut st = self.state.lock().await;
            if syncing
                && !st.paused
                && st.recovery_issues.is_empty()
                && st.phase != DaemonPhase::AuthRequired
            {
                st.phase = DaemonPhase::Syncing;
            }
        }
        self.refresh_tray().await;
    }

    pub(super) async fn finish_sync_cycle(&self) {
        let mut persisted_ts: Option<String> = None;
        {
            let mut st = self.state.lock().await;
            if !st.paused {
                let now_ts = format_utc(Utc::now());
                st.last_sync_at = Some(now_ts.clone());
                persisted_ts = Some(now_ts);
                if st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                    st.phase = DaemonPhase::Idle;
                    st.last_error = None;
                }
            }
        }
        if let Some(ts) = persisted_ts {
            let store = Arc::clone(&self.store);
            let _ =
                tokio::task::spawn_blocking(move || store.set_persisted_last_sync_at(&ts)).await;
        }
        self.refresh_tray().await;
    }
}
