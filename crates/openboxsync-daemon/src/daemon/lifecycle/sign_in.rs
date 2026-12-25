use super::boot::resolve_auth_provider;
use super::compute_active_phase;
use crate::daemon::DaemonController;
use crate::notifications::NotificationUrgency;
use openboxsync_core::auth::probe::probe_box_user_with_as_user;
use openboxsync_core::auth::sign_in::SignIn;
use openboxsync_core::auth::{resolve_configured_api_urls, AuthError, AuthProvider};
use openboxsync_core::ipc::DaemonPhase;
use openboxsync_core::startup::AuthHealth;
use std::sync::Arc;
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
                tokio::select! {
                    biased;
                    _ = shutdown_rx.wait_for(|stop| *stop) => return,
                    () = self.reprobe_refused_sign_in() => {}
                }
            }
        }
    }

    /// Reloads auth config from disk (when not overridden in tests) and verifies the token live
    /// against Box instead of trusting a cached revoked access token.
    async fn reprobe_refused_sign_in(&self) {
        let raw_provider: Option<Arc<dyn AuthProvider>> = self
            .auth_override
            .clone()
            .or_else(|| resolve_auth_provider(&self.paths));
        let Some(raw_provider) = raw_provider else {
            return;
        };
        let (effective_api_url, effective_upload_url) =
            resolve_configured_api_urls(&self.paths, &self.api_base_url, &self.upload_base_url);

        let token = match raw_provider.access_token().await {
            Ok(t) => t,
            Err(err) if err.is_transient() => return,
            Err(err) => {
                self.sign_in.send_if_modified(|before| {
                    let next = SignIn::Refused(err.to_string());
                    let changed = *before != next;
                    *before = next;
                    changed
                });
                return;
            }
        };

        let as_user = raw_provider.as_user_id();
        let probe_res =
            match probe_box_user_with_as_user(&effective_api_url, &token, as_user.as_deref()).await
            {
                Err(AuthError::NotAuthenticated(_)) => {
                    // Cached token was revoked on Box: attempt one forced refresh and re-probe.
                    match raw_provider.force_refresh_if_matches(&token).await {
                        Ok(fresh) => {
                            probe_box_user_with_as_user(
                                &effective_api_url,
                                &fresh,
                                as_user.as_deref(),
                            )
                            .await
                        }
                        Err(err) => Err(err),
                    }
                }
                other => other,
            };

        match probe_res {
            Ok(_) => {
                if self.auth_override.is_none() {
                    if let Err(err) = self
                        .use_sign_in(raw_provider, &effective_api_url, effective_upload_url)
                        .await
                    {
                        tracing::warn!(error = %err, "failed to switch to reloaded Box sign-in");
                        return;
                    }
                }
                self.sign_in.send_if_modified(|before| {
                    let changed = *before != SignIn::Accepted;
                    *before = SignIn::Accepted;
                    changed
                });
            }
            Err(err) if err.is_transient() => {}
            Err(err) => {
                self.sign_in.send_if_modified(|before| {
                    let next = SignIn::Refused(err.to_string());
                    let changed = *before != next;
                    *before = next;
                    changed
                });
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
                DaemonPhase::Idle
                    | DaemonPhase::Syncing
                    | DaemonPhase::AuthRequired
                    | DaemonPhase::Error
            ) {
                let now = compute_active_phase(&st.auth_health, initialized, st.paused);
                if now == DaemonPhase::AuthRequired
                    || before == DaemonPhase::AuthRequired
                    || (before == DaemonPhase::Error && now == DaemonPhase::Idle)
                {
                    st.phase = now;
                    if now == DaemonPhase::Idle {
                        st.last_error = None;
                    }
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
