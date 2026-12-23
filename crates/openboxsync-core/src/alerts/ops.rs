use super::config::{
    load_alert_email_config, save_alert_email_config, AlertEmailConfig, AlertEmailConfigError,
    AlertEmailConfigureRequest, AlertEmailStatusDto, VERIFICATION_CODE_TTL_SECS,
};
use super::incidents::{
    compose_test_alert_email_message, compose_verification_email_message,
    dispatch_due_alert_emails_with_mode, AlertDispatchOutcome, AlertIncidentDto, AlertIncidentKind,
    AlertIncidentUpdate,
};
use super::local_hostname_label;
use super::report::{
    load_weekly_report_baseline, load_weekly_report_last_sent_at, next_weekly_report_at,
};
use super::transport::{build_transport, AlertDeliveryError, AlertEmailTransport};
use crate::db::{format_utc, DbError, StateStore};
use crate::paths::AppPaths;
use crate::service::{HealthCheckVerdict, HEALTH_EXIT_DAEMON_UNREACHABLE};
use chrono::{DateTime, Local, Utc};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AlertOperationError {
    #[error("{0}")]
    Config(#[from] AlertEmailConfigError),

    #[error("{0}")]
    Delivery(#[from] AlertDeliveryError),

    #[error("{0}")]
    Db(#[from] DbError),

    #[error("alert email is not configured yet")]
    NotConfigured,

    #[error("alert email must be verified before sending a test alert")]
    NotVerified,
}

impl AlertOperationError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Config(_) => "invalid_alert_config",
            Self::Delivery(d) => d.kind.as_str(),
            Self::Db(_) => "db_error",
            Self::NotConfigured => "alert_not_configured",
            Self::NotVerified => "alert_not_verified",
        }
    }

    pub fn friendly_message(&self) -> String {
        match self {
            Self::Delivery(d) => d.friendly_summary(),
            other => other.to_string(),
        }
    }
}

/// Builds a redacted [`AlertEmailStatusDto`] from `<state_root>/auth/alert_email.json` + SQLite.
pub fn build_alert_email_status_dto(
    paths: &AppPaths,
    store: &StateStore,
    headless_verification_required: bool,
    suggested_recipient_email: Option<String>,
    now: DateTime<Utc>,
) -> AlertEmailStatusDto {
    let (open_count, unsnoozed_count) = store.count_open_alert_incidents(now).unwrap_or((0, 0));
    let latest = store.latest_alert_delivery().ok().flatten();
    let last_delivery_at = latest.as_ref().map(|d| d.sent_at.clone());
    let last_delivery_error = latest
        .as_ref()
        .filter(|d| !d.succeeded)
        .and_then(|d| d.error_message.clone());

    let last_weekly_sent_dt = load_weekly_report_last_sent_at(store);
    let baseline_seeded_dt = load_weekly_report_baseline(store).and_then(|b| {
        DateTime::parse_from_rfc3339(&b.captured_at)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    });

    match load_alert_email_config(paths).ok().flatten() {
        Some(cfg) => {
            let mut dto = cfg.to_status_dto(
                open_count,
                unsnoozed_count,
                last_delivery_at,
                last_delivery_error,
                headless_verification_required,
                suggested_recipient_email,
            );
            dto.last_weekly_report_sent_at = last_weekly_sent_dt.map(format_utc);
            if cfg.is_verified_and_active() && cfg.weekly_report.enabled {
                let now_local = now.with_timezone(&Local);
                dto.next_weekly_report_at = next_weekly_report_at(
                    &now_local,
                    &cfg.weekly_report,
                    last_weekly_sent_dt,
                    baseline_seeded_dt,
                )
                .map(format_utc);
            }
            dto
        }
        None => AlertEmailStatusDto::unconfigured(
            open_count,
            unsnoozed_count,
            headless_verification_required,
            suggested_recipient_email,
        ),
    }
}

/// Returns `true` when `<state_root>/auth/alert_email.json` holds an enabled, fully verified
/// alert email configuration.
pub fn is_alert_email_verified_in_paths(paths: &AppPaths) -> bool {
    load_alert_email_config(paths)
        .ok()
        .flatten()
        .is_some_and(|c| c.is_verified_and_active())
}

/// Validates, merges, and persists `<state_root>/auth/alert_email.json`, returning the redacted DTO.
pub fn configure_alert_email_in_paths(
    paths: &AppPaths,
    store: &StateStore,
    req: AlertEmailConfigureRequest,
    headless_verification_required: bool,
    suggested_recipient_email: Option<String>,
    now: DateTime<Utc>,
) -> Result<AlertEmailStatusDto, AlertOperationError> {
    let existing = load_alert_email_config(paths)?;
    let merged = req.into_merged_config(existing.as_ref())?;
    save_alert_email_config(paths, &merged)?;
    Ok(build_alert_email_status_dto(
        paths,
        store,
        headless_verification_required,
        suggested_recipient_email,
        now,
    ))
}

/// Issues fresh 6-digit verification challenge(s) (storing only salted SHA-256 hashes on disk)
/// and delivers the verification email(s) immediately via the configured transport.
pub async fn send_alert_verification_codes_in_paths(
    paths: &AppPaths,
    store: &StateStore,
    recipient_opt: Option<&str>,
    transport_override: Option<Arc<dyn AlertEmailTransport>>,
    now: DateTime<Utc>,
) -> Result<(Vec<String>, u64, String), AlertOperationError> {
    let mut cfg = load_alert_email_config(paths)?.ok_or(AlertOperationError::NotConfigured)?;
    cfg.validate()?;

    let targets: Vec<String> =
        if let Some(r) = recipient_opt.map(str::trim).filter(|s| !s.is_empty()) {
            vec![r.to_string()]
        } else {
            let unverified = cfg.unverified_recipients();
            if unverified.is_empty() {
                cfg.recipients.clone()
            } else {
                unverified
            }
        };

    // Pre-validate every target recipient and resend cooldown on a clone before sending any email,
    // without mutating `cfg` until each recipient's delivery actually succeeds.
    {
        let mut precheck = cfg.clone();
        for target in &targets {
            let _ = precheck.issue_verification_challenge(target, now)?;
        }
    }

    let transport = match transport_override {
        Some(t) => t,
        None => build_transport(&cfg.transport)?,
    };
    let host = local_hostname_label();

    let mut sent_recipients = Vec::with_capacity(targets.len());
    for recip in &targets {
        let mut candidate_cfg = cfg.clone();
        let code = candidate_cfg.issue_verification_challenge(recip, now)?;
        let msg = compose_verification_email_message(&candidate_cfg, recip, &code, &host);
        match transport.send_email(&msg).await {
            Ok(()) => {
                // Commit this recipient's pending challenge ONLY after transport delivery succeeds.
                cfg = candidate_cfg;
                sent_recipients.push(recip.clone());
                let _ = store.record_alert_delivery(
                    "verification",
                    transport.kind_label(),
                    std::slice::from_ref(recip),
                    &[],
                    true,
                    None,
                    None,
                    now,
                );
            }
            Err(err) => {
                let summary = err.friendly_summary();
                let _ = store.record_alert_delivery(
                    "verification",
                    transport.kind_label(),
                    std::slice::from_ref(recip),
                    &[],
                    false,
                    Some(err.kind.as_str()),
                    Some(&summary),
                    now,
                );
                // Persist only challenges for recipients whose email already succeeded.
                if !sent_recipients.is_empty() {
                    let _ = save_alert_email_config(paths, &cfg);
                }
                return Err(AlertOperationError::Delivery(err));
            }
        }
    }

    save_alert_email_config(paths, &cfg)?;
    let msg = format!(
        "Sent 6-digit verification code to {} (expires in {} minutes).",
        sent_recipients.join(", "),
        VERIFICATION_CODE_TTL_SECS / 60
    );
    Ok((sent_recipients, VERIFICATION_CODE_TTL_SECS, msg))
}

/// Validates a 6-digit verification code and saves updated verification state atomically.
pub fn verify_alert_email_code_in_paths(
    paths: &AppPaths,
    store: &StateStore,
    recipient_opt: Option<&str>,
    code: &str,
    headless_verification_required: bool,
    suggested_recipient_email: Option<String>,
    now: DateTime<Utc>,
) -> Result<(String, AlertEmailStatusDto), AlertOperationError> {
    let mut cfg = load_alert_email_config(paths)?.ok_or(AlertOperationError::NotConfigured)?;
    let verify_res = cfg.verify_code(recipient_opt, code, now);
    // Persist attempt increments / expiry pruning even on wrong code so brute-force limits stick,
    // and propagate save errors whenever verification succeeded so callers never see a false success.
    let save_res = save_alert_email_config(paths, &cfg);
    let verified_recipient = verify_res?;
    save_res?;
    let dto = build_alert_email_status_dto(
        paths,
        store,
        headless_verification_required,
        suggested_recipient_email,
        now,
    );
    Ok((verified_recipient, dto))
}

/// Sends a test alert email after verifying that alert email configuration is already verified.
pub async fn send_test_alert_email_in_paths(
    paths: &AppPaths,
    store: &StateStore,
    transport_override: Option<Arc<dyn AlertEmailTransport>>,
    now: DateTime<Utc>,
) -> Result<String, AlertOperationError> {
    let cfg = load_alert_email_config(paths)?.ok_or(AlertOperationError::NotConfigured)?;
    if !cfg.is_fully_verified() {
        return Err(AlertOperationError::NotVerified);
    }
    let transport = match transport_override {
        Some(t) => t,
        None => build_transport(&cfg.transport)?,
    };
    let host = local_hostname_label();
    let msg = compose_test_alert_email_message(&cfg, &host);
    match transport.send_email(&msg).await {
        Ok(()) => {
            let _ = store.record_alert_delivery(
                "test",
                transport.kind_label(),
                &cfg.recipients,
                &[],
                true,
                None,
                None,
                now,
            );
            Ok(format!(
                "Test alert email sent to {}.",
                cfg.recipients.join(", ")
            ))
        }
        Err(err) => {
            let summary = err.friendly_summary();
            let _ = store.record_alert_delivery(
                "test",
                transport.kind_label(),
                &cfg.recipients,
                &[],
                false,
                Some(err.kind.as_str()),
                Some(&summary),
                now,
            );
            Err(AlertOperationError::Delivery(err))
        }
    }
}

/// Lists alert incidents as DTOs from SQLite.
pub fn list_alert_incidents_dto(
    store: &StateStore,
    include_resolved: bool,
    limit: usize,
    now: DateTime<Utc>,
) -> Result<Vec<AlertIncidentDto>, DbError> {
    let rows = store.list_alert_incidents(include_resolved, limit)?;
    Ok(rows
        .into_iter()
        .map(|inc| AlertIncidentDto::from_incident(inc, now))
        .collect())
}

/// Watchdog email handler invoked by `openboxsync status --check --email-on-failure`.
/// Reads `<state_root>/auth/alert_email.json` directly even when `run.sock` is unreachable,
/// records/resolves `daemon_unreachable` (or non-daemon-down unhealthy verdicts when the daemon
/// is not dispatching them itself) in SQLite `alert_incidents`, and runs the same consolidated
/// daily-reminder dispatcher.
pub async fn run_watchdog_email_check(
    paths: &AppPaths,
    system_mode: bool,
    verdict: &HealthCheckVerdict,
    transport_override: Option<Arc<dyn AlertEmailTransport>>,
    now: DateTime<Utc>,
) -> Option<AlertDispatchOutcome> {
    let cfg: AlertEmailConfig = load_alert_email_config(paths).ok()??;
    if !cfg.is_verified_and_active() {
        return None;
    }

    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode).ok()?;
    let host = local_hostname_label();
    let unreachable_key = AlertIncidentKind::DaemonUnreachable.global_key();

    if verdict.healthy {
        let _ = store.resolve_alert_incident(&unreachable_key, now);
    } else if verdict.exit_code == HEALTH_EXIT_DAEMON_UNREACHABLE {
        let status_cmd = if system_mode {
            "openboxsync --system status"
        } else {
            "openboxsync status"
        };
        let mut update = AlertIncidentUpdate::new(
            unreachable_key,
            AlertIncidentKind::DaemonUnreachable,
            None,
            format!("OpenBoxSync daemon is down or unreachable ({})", verdict.status_code),
            format!(
                "Health check failed: {}. Restart the service or run `{status_cmd}` to inspect logs.",
                verdict.reason
            ),
        );
        // Immediate alert on dead daemon when watchdog fires (zero extra coalesce delay needed).
        update.coalesce_secs_override = Some(0);
        let _ = store.upsert_open_alert_incident(&update, now);
    }

    dispatch_due_alert_emails_with_mode(&store, &cfg, &host, system_mode, transport_override, now)
        .await
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::config::{
        AlertEmailConfigureRequest, AlertTransportConfig, SendmailConfig,
        DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
    };
    use crate::alerts::transport::{AlertDeliveryError, AlertDeliveryErrorKind, AlertEmailMessage};
    use async_trait::async_trait;
    use tempfile::TempDir;

    struct FailSecondRecipientTransport;

    #[async_trait]
    impl AlertEmailTransport for FailSecondRecipientTransport {
        fn kind_label(&self) -> &'static str {
            "mock"
        }

        async fn send_email(&self, msg: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
            if msg.to.iter().any(|r| r == "second@example.com") {
                Err(AlertDeliveryError::new(
                    AlertDeliveryErrorKind::SoftBounceOrTransient,
                    "simulated bounce for second recipient",
                    None,
                ))
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn test_verification_challenge_not_persisted_for_failed_recipient() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        let now = Utc::now();

        let req = AlertEmailConfigureRequest {
            enabled: true,
            recipients: vec![
                "first@example.com".to_string(),
                "second@example.com".to_string(),
            ],
            from_address: "alerts@example.com".to_string(),
            from_name: None,
            transport: AlertTransportConfig::Sendmail(SendmailConfig::default()),
            reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
            preferred_digest_hour_local: None,
            send_resolved_emails: true,
            weekly_report: None,
        };
        configure_alert_email_in_paths(&paths, &store, req, false, None, now).unwrap();

        let err = send_alert_verification_codes_in_paths(
            &paths,
            &store,
            None,
            Some(Arc::new(FailSecondRecipientTransport)),
            now,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AlertOperationError::Delivery(_)));

        let saved = load_alert_email_config(&paths).unwrap().unwrap();
        assert!(
            saved.pending_challenges.contains_key("first@example.com"),
            "delivered recipient's pending challenge must be persisted"
        );
        assert!(
            !saved.pending_challenges.contains_key("second@example.com"),
            "failed recipient's unsent pending challenge must NOT be persisted"
        );
    }
}
