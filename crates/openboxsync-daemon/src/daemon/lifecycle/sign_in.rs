use super::compute_active_phase;
use crate::daemon::DaemonController;
use crate::notifications::NotificationUrgency;
use openboxsync_core::auth::sign_in::SignIn;
use openboxsync_core::ipc::DaemonPhase;
use openboxsync_core::startup::AuthHealth;
use std::time::Duration;
use tokio::sync::watch;

impl DaemonController {
    /// Stops syncing when Box refuses the sign-in and starts it again when Box accepts it. After a
    /// refusal nothing else asks for a token, so this asks again from time to time: the clock of
    /// the computer may have been wrong, or the user signed in with the command line.
    pub(in crate::daemon) async fn follow_sign_in(
        &self,
        mut shutdown_rx: watch::Receiver<bool>,
        check_interval: Duration,
    ) {
        let mut answers = self.sign_in.subscribe();
        loop {
            let answer = answers.borrow_and_update().clone();
            self.apply_sign_in(&answer).await;
            let refused = matches!(answer, SignIn::Refused(_));
            let is_time_to_ask = tokio::select! {
                _ = shutdown_rx.wait_for(|stop| *stop) => return,
                changed = answers.changed() => match changed {
                    Ok(()) => false,
                    Err(_) => return,
                },
                () = tokio::time::sleep(check_interval), if refused => true,
            };
            if is_time_to_ask {
                if let Some(auth) = self.current_auth().await {
                    // Whatever Box answers arrives through `answers`.
                    let _ = auth.access_token().await;
                }
            }
        }
    }

    async fn apply_sign_in(&self, answer: &SignIn) {
        let health = match answer {
            SignIn::Unknown => return,
            SignIn::Accepted => AuthHealth::Healthy,
            SignIn::Refused(why) => AuthHealth::NeedsReauth(why.clone()),
        };
        let initialized = self.store.is_initialized().unwrap_or(false);
        let (stopped, resumed) = {
            let mut st = self.state.lock().await;
            if st.auth_health == health {
                return;
            }
            st.auth_health = health;
            let before = st.phase;
            if matches!(
                before,
                DaemonPhase::Idle | DaemonPhase::Syncing | DaemonPhase::AuthRequired
            ) {
                let now = compute_active_phase(&st.auth_health, initialized, st.paused);
                if now == DaemonPhase::AuthRequired || before == DaemonPhase::AuthRequired {
                    st.phase = now;
                }
            }
            let required = |phase| phase == DaemonPhase::AuthRequired;
            (
                !required(before) && required(st.phase),
                required(before) && !required(st.phase),
            )
        };
        if stopped {
            tracing::warn!("Box refused the sign-in; syncing waits until the user signs in again");
            self.notifier
                .notify(
                    "OpenBoxSync Authentication Required",
                    "Box credentials need re-authentication before syncing can continue.",
                    NotificationUrgency::Critical,
                )
                .await;
        }
        if resumed {
            tracing::info!("Box accepts the sign-in again; syncing goes on");
            if let Err(err) = self.sync_online_only_mounts().await {
                tracing::warn!(error = %err, "failed to connect the online-only folders");
            }
            self.ops.wake();
        }
        self.reconcile_alert_incidents().await;
        self.refresh_tray().await;
    }
}
