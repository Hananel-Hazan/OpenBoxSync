//! Event-driven adaptive bandwidth schedule, metered-network, and battery pacing controller.
//!
//! Zero-idle-CPU invariants:
//! - When no schedules, metered rules, or battery rules are active, the background monitor task
//!   parks indefinitely on `pacing_wake.notified().await` (0 timer wakeups, 0.0% CPU).
//! - When only time-of-day schedules are active, the loop sleeps until the next schedule boundary
//!   (capped at 15 minutes so suspend/resume and DST transitions settle promptly).
//! - When metered-network or battery rules are active, OS power/network state is probed on a
//!   lightweight periodic interval (30s default) without linking any GUI, Qt/GTK, or C libraries.
//! - Auto-pause never overrides an explicit user pause (`user_paused`) or safety/recovery phases,
//!   and an explicit user `Resume` sets a temporary override until the triggering condition clears.

use super::lifecycle::compute_active_phase;
use super::*;
use openboxsync_core::pacing::{
    current_local_clock_minute, evaluate_effective_pacing, next_schedule_transition_delay,
    AdaptivePacingPolicy, SystemPacingEnvironment,
};

#[cfg(target_os = "linux")]
const NM_BUS_NAME: &str = "org.freedesktop.NetworkManager";
#[cfg(target_os = "linux")]
const NM_OBJECT_PATH: &str = "/org/freedesktop/NetworkManager";

/// Probes Linux NetworkManager's `Metered` D-Bus property via pure-Rust `zbus`.
///
/// NetworkManager `NMMetered` enum values:
/// - `0`: unknown
/// - `1`: yes (explicitly metered)
/// - `2`: no (explicitly unmetered)
/// - `3`: guess-yes (e.g., Android/iOS hotspot DHCP option)
/// - `4`: guess-no
#[cfg(target_os = "linux")]
async fn probe_linux_networkmanager_metered(nm_unavailable: &AtomicBool) -> Option<bool> {
    if nm_unavailable.load(Ordering::Relaxed) {
        return None;
    }

    let probe = async {
        let conn = zbus::Connection::system().await.ok()?;
        let proxy = zbus::Proxy::new(&conn, NM_BUS_NAME, NM_OBJECT_PATH, NM_BUS_NAME)
            .await
            .ok()?;
        let metered: u32 = proxy.get_property("Metered").await.ok()?;
        Some(metered)
    };

    match tokio::time::timeout(Duration::from_millis(500), probe).await {
        Ok(Some(code)) => match code {
            1 | 3 => Some(true),
            2 | 4 => Some(false),
            _ => None,
        },
        Ok(None) => {
            // System D-Bus or NetworkManager is absent (common on headless systemd-networkd hosts).
            // Cache unavailability until pacing settings are updated so we avoid noisy D-Bus errors.
            nm_unavailable.store(true, Ordering::Relaxed);
            None
        }
        Err(_) => None,
    }
}

/// Probes current OS power & metered-network state using zero-bloat native mechanisms.
pub(super) async fn probe_system_pacing_environment(
    nm_unavailable: &AtomicBool,
    need_metered: bool,
    need_battery: bool,
) -> SystemPacingEnvironment {
    #[cfg(target_os = "linux")]
    {
        let (on_battery, battery_percent) = if need_battery {
            tokio::task::spawn_blocking(openboxsync_core::pacing::probe_local_power_state)
                .await
                .unwrap_or((None, None))
        } else {
            (None, None)
        };
        let metered_network = if need_metered {
            probe_linux_networkmanager_metered(nm_unavailable).await
        } else {
            None
        };
        SystemPacingEnvironment {
            metered_network,
            on_battery,
            battery_percent,
        }
    }

    #[cfg(windows)]
    {
        let _ = nm_unavailable;
        if !need_metered && !need_battery {
            return SystemPacingEnvironment::default();
        }
        let mut env =
            tokio::task::spawn_blocking(openboxsync_core::pacing::probe_windows_pacing_environment)
                .await
                .unwrap_or_default();
        if !need_metered {
            env.metered_network = None;
        }
        if !need_battery {
            env.on_battery = None;
            env.battery_percent = None;
        }
        env
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (nm_unavailable, need_metered, need_battery);
        SystemPacingEnvironment::default()
    }
}

enum PacingTransition {
    None,
    AutoPaused(String),
    AutoResumed,
    ReasonChanged,
}

impl DaemonController {
    pub(super) fn current_pacing_clock(&self) -> (chrono::Weekday, u16, u8) {
        if let Some(ref clock_override) = self.pacing_clock_override {
            if let Some((wd, min)) = *clock_override.lock().unwrap_or_else(|e| e.into_inner()) {
                return (wd, min, 0);
            }
        }
        current_local_clock_minute()
    }

    /// Evaluates the current adaptive pacing policy against the local clock and OS power/network
    /// state, updates the live GCRA `BandwidthLimiter`, and applies auto-pause / auto-resume
    /// transitions without overriding manual `user_paused` or safety/recovery phases.
    pub(super) async fn evaluate_and_apply_pacing(&self) -> AdaptivePacingPolicy {
        let settings = {
            let st = self.state.lock().await;
            st.transfer_settings.clone()
        };

        let (weekday, minute_of_day, _second) = self.current_pacing_clock();
        let policy = settings
            .pacing
            .clone()
            .normalized()
            .unwrap_or_else(|_| settings.pacing.clone());

        let overridden_env = self
            .pacing_env_override
            .as_ref()
            .and_then(|ov| *ov.lock().unwrap_or_else(|e| e.into_inner()));
        let env = if let Some(overridden) = overridden_env {
            overridden
        } else if policy.needs_environment_probe() {
            probe_system_pacing_environment(
                &self.nm_unavailable,
                policy.metered_network_action
                    != openboxsync_core::pacing::PacingConditionAction::Ignore,
                policy.low_battery_action
                    != openboxsync_core::pacing::PacingConditionAction::Ignore,
            )
            .await
        } else {
            SystemPacingEnvironment::default()
        };

        let decision = evaluate_effective_pacing(
            settings.max_upload_kbps,
            settings.max_download_kbps,
            &policy,
            env,
            weekday,
            minute_of_day,
        );

        let prev_up_kbps = self.bandwidth_limiter.max_upload_bytes_per_sec() / 1024;
        let prev_down_kbps = self.bandwidth_limiter.max_download_bytes_per_sec() / 1024;
        let limits_changed = prev_up_kbps != decision.effective_upload_kbps
            || prev_down_kbps != decision.effective_download_kbps;
        if limits_changed {
            self.bandwidth_limiter.set_limits_kbps(
                decision.effective_upload_kbps,
                decision.effective_download_kbps,
            );
            tracing::info!(
                effective_upload_kbps = decision.effective_upload_kbps,
                effective_download_kbps = decision.effective_download_kbps,
                reason = ?decision.active_reason,
                "applied adaptive bandwidth pacing limits"
            );
        }

        let initialized = self.store.is_initialized().unwrap_or(false);
        let transition = {
            let mut st = self.state.lock().await;
            let prev_reason = st.pacing_active_reason.clone();
            st.pacing_env = env;
            st.pacing_pause_condition_active = decision.auto_pause;

            if !decision.auto_pause {
                st.pacing_override_until_clear = false;
                st.pacing_active_reason = decision.active_reason.clone();
                if st.pacing_paused {
                    st.pacing_paused = false;
                    if !st.user_paused
                        && st.recovery_issues.is_empty()
                        && st.phase == DaemonPhase::Paused
                    {
                        st.paused = false;
                        st.phase = compute_active_phase(&st.auth_health, initialized, false);
                        PacingTransition::AutoResumed
                    } else if prev_reason != st.pacing_active_reason || limits_changed {
                        PacingTransition::ReasonChanged
                    } else {
                        PacingTransition::None
                    }
                } else if prev_reason != st.pacing_active_reason || limits_changed {
                    PacingTransition::ReasonChanged
                } else {
                    PacingTransition::None
                }
            } else if st.pacing_override_until_clear {
                st.pacing_paused = false;
                st.pacing_active_reason = decision
                    .active_reason
                    .as_ref()
                    .map(|r| format!("{r} (resumed by user)"));
                if prev_reason != st.pacing_active_reason || limits_changed {
                    PacingTransition::ReasonChanged
                } else {
                    PacingTransition::None
                }
            } else {
                st.pacing_active_reason = decision.active_reason.clone();
                let eligible_for_auto_pause = !st.user_paused
                    && st.recovery_issues.is_empty()
                    && !matches!(
                        st.phase,
                        DaemonPhase::WaitingForDrive
                            | DaemonPhase::PausedNeedsRecovery
                            | DaemonPhase::AuthRequired
                            | DaemonPhase::NeedsFirstRunSetup
                            | DaemonPhase::Error
                    );
                if eligible_for_auto_pause && (!st.pacing_paused || !st.paused) {
                    st.pacing_paused = true;
                    st.paused = true;
                    st.phase = DaemonPhase::Paused;
                    PacingTransition::AutoPaused(
                        decision
                            .active_reason
                            .clone()
                            .unwrap_or_else(|| "Adaptive pacing rule".to_string()),
                    )
                } else if prev_reason != st.pacing_active_reason || limits_changed {
                    PacingTransition::ReasonChanged
                } else {
                    PacingTransition::None
                }
            }
        };

        match transition {
            PacingTransition::AutoPaused(reason) => {
                self.ops.preempt_if_lower_priority_active(
                    OP_PRIORITY_INTERACTIVE,
                    PreemptReason::Paused,
                );
                self.executor.pause();
                tracing::info!(reason = %reason, "auto-paused background sync due to pacing rule");
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "pacing_auto_paused".to_string(),
                    sync_root_id: None,
                    box_id: None,
                    rel_path: None,
                    message: format!("Auto-paused background sync: {reason}"),
                    details_json: None,
                });
                self.refresh_tray().await;
            }
            PacingTransition::AutoResumed => {
                self.executor.resume();
                self.ops.wake();
                tracing::info!("auto-resumed background sync after pacing pause condition cleared");
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "pacing_auto_resumed".to_string(),
                    sync_root_id: None,
                    box_id: None,
                    rel_path: None,
                    message: "Auto-resumed background sync after pacing condition cleared."
                        .to_string(),
                    details_json: None,
                });
                self.refresh_tray().await;
            }
            PacingTransition::ReasonChanged => {
                self.refresh_tray().await;
            }
            PacingTransition::None => {}
        }

        policy
    }

    pub(super) async fn run_pacing_monitor_loop(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let mut policy = self.evaluate_and_apply_pacing().await;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            if !policy.has_any_active_automation() {
                // True zero-idle-CPU park when no schedules, metered rules, or battery rules exist.
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = self.pacing_wake.notified() => {}
                }
            } else {
                let (weekday, minute_of_day, second) = self.current_pacing_clock();
                let max_wait = if policy.needs_environment_probe() {
                    self.pacing_poll_interval.max(Duration::from_millis(25))
                } else {
                    Duration::from_secs(900)
                };
                let delay = next_schedule_transition_delay(
                    &policy,
                    weekday,
                    minute_of_day,
                    second,
                    max_wait,
                )
                .unwrap_or(max_wait)
                .min(max_wait)
                .max(Duration::from_millis(25));

                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = self.pacing_wake.notified() => {}
                    _ = tokio::time::sleep(delay) => {}
                }
            }

            if *shutdown_rx.borrow() {
                break;
            }
            policy = self.evaluate_and_apply_pacing().await;
        }
    }
}
