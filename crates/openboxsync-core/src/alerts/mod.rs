//! Box-independent verified alert email configuration, secret redaction,
//! multi-transport delivery (pure-Rust SMTP over TLS, HTTPS Email APIs/webhooks,
//! and Unix `sendmail`/`msmtp`), and persistent daily error-reminder incident tracking.

pub mod config;
pub mod http;
pub mod incidents;
pub mod ops;
mod records;
pub mod report;
pub mod sendmail;
pub mod smtp;
pub mod transport;

pub use self::config::{
    generate_six_digit_code, is_valid_email_address, load_alert_email_config, parse_recipient_list,
    save_alert_email_config, AlertEmailConfig, AlertEmailConfigError, AlertEmailConfigureRequest,
    AlertEmailStatusDto, AlertEmailSummaryDto, AlertTransportConfig, HttpEmailConfig,
    HttpEmailProvider, PendingVerificationChallenge, RecipientVerificationState, ReportWeekday,
    SendmailConfig, SmtpConfig, SmtpProviderPreset, SmtpSecurityMode, WeeklyReportSchedule,
    DEFAULT_ALERT_REMINDER_INTERVAL_SECS, DEFAULT_WEEKLY_REPORT_HOUR,
    MAX_ALERT_REMINDER_INTERVAL_SECS, MIN_ALERT_REMINDER_INTERVAL_SECS, VERIFICATION_CODE_TTL_SECS,
    VERIFICATION_MAX_ATTEMPTS, VERIFICATION_RESEND_COOLDOWN_SECS,
};
pub use self::incidents::{
    compose_alert_email_message, compose_alert_email_message_with_mode,
    compose_resolved_email_message, compose_test_alert_email_message,
    compose_verification_email_message, compute_alert_fingerprint, compute_next_reminder_at,
    delivery_retry_backoff_secs, dispatch_due_alert_emails, dispatch_due_alert_emails_with_mode,
    evaluate_alert_dispatch_plan, format_duration_brief, is_snooze_until_changed_token,
    parse_snooze_duration_secs, AlertDeliveryRecord, AlertDispatchOutcome, AlertDispatchPlan,
    AlertIncident, AlertIncidentDto, AlertIncidentKind, AlertIncidentSeverity, AlertIncidentStatus,
    AlertIncidentUpdate, ALERT_DELIVERY_LOG_MAX_ROWS, ALERT_INCIDENTS_MAX_RESOLVED_ROWS,
    ALERT_SNOOZE_UNTIL_CHANGED, BATCH_COALESCE_SECS, CRITICAL_COALESCE_SECS,
    MAX_ALERT_EMAILS_PER_HOUR,
};
pub use self::ops::{
    build_alert_email_status_dto, configure_alert_email_in_paths, is_alert_email_verified_in_paths,
    list_alert_incidents_dto, run_watchdog_email_check, send_alert_verification_codes_in_paths,
    send_test_alert_email_in_paths, verify_alert_email_code_in_paths, AlertOperationError,
};
pub use self::records::OwnRecordsWatch;
pub use self::report::{
    build_backup_status_report, capture_backup_report_baseline, compose_backup_status_report_email,
    dispatch_due_weekly_report, ensure_weekly_report_baseline_seeded, format_bytes_delta,
    format_compact_bytes, format_compact_count, format_count_delta, format_relative_age,
    is_weekly_report_due, load_weekly_report_baseline, load_weekly_report_last_sent_at,
    load_weekly_report_next_retry_at, next_weekly_report_at, parse_report_time_hm,
    parse_report_weekday, render_report_html, render_report_plain_text, scheduled_slots_around,
    send_backup_status_report_now, update_weekly_report_schedule_in_paths,
    BackupReportBaselineSnapshot, BackupReportTotals, BackupStatusReport, DiskStatusReportRow,
    ReportOpenIssueSummary, RootReportBaseline, RootStatusReportRow, WeeklyReportDispatchOutcome,
    META_WEEKLY_REPORT_LAST_SENT_AT, META_WEEKLY_REPORT_NEXT_RETRY_AT,
    META_WEEKLY_REPORT_RETRY_ATTEMPTS, META_WEEKLY_REPORT_SNAPSHOT_JSON,
};
pub use self::transport::{
    build_transport, AlertDeliveryError, AlertDeliveryErrorKind, AlertEmailMessage,
    AlertEmailTransport,
};

use std::env;

/// Returns a safe, human-readable machine hostname for alert email subjects and bodies.
pub fn local_hostname_label() -> String {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return sanitize_single_line(trimmed, 64);
            }
        }
    }
    #[cfg(unix)]
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return sanitize_single_line(trimmed, 64);
        }
    }
    "openboxsync-host".to_string()
}

/// Collapses CR/LF/TAB and control characters into single ASCII spaces so arbitrary filenames,
/// error messages, and alert summaries always render cleanly on a single line.
pub fn sanitize_single_line_display(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Strips CR/LF/control characters from a header or display fragment and caps its byte length.
pub fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let collapsed = sanitize_single_line_display(raw);
    crate::truncate_utf8(&collapsed, max_bytes)
}

/// Masks an email address for safe logging (e.g., `alice@example.com` -> `al***@example.com`).
pub fn mask_email_for_log(email: &str) -> String {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return "[invalid-email]".to_string();
    };
    let prefix: String = local.chars().take(2).collect();
    if prefix.is_empty() {
        format!("***@{domain}")
    } else {
        format!("{prefix}***@{domain}")
    }
}

/// Scrubs credentials, Bearer/Basic tokens, signed Box download URLs, and sensitive query
/// parameters from arbitrary text before writing logs, SQLite incident records, or email bodies.
pub fn redact_sensitive_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    // Pass 1: redact `Bearer <tok>` and `Basic <tok>` (case-insensitive prefix match).
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next_auth = ["bearer ", "basic "]
            .iter()
            .filter_map(|kw| lower.find(kw).map(|idx| (idx, kw.len())))
            .min_by_key(|(idx, _)| *idx);

        match next_auth {
            Some((idx, kw_len)) => {
                // Ensure word boundary before Bearer/Basic so normal words aren't mangled.
                let boundary_ok = idx == 0
                    || !rest[..idx]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                out.push_str(&rest[..idx + kw_len]);
                rest = &rest[idx + kw_len..];
                if boundary_ok {
                    let token_len = rest
                        .find(|c: char| {
                            c.is_whitespace()
                                || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
                        })
                        .unwrap_or(rest.len());
                    if token_len > 0 {
                        out.push_str("[REDACTED]");
                        rest = &rest[token_len..];
                    }
                }
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }

    // Pass 2: redact URL userinfo (`https://user:pass@host`), signed `dl.boxcloud.com` URLs,
    // and sensitive query parameters (`access_token=`, `api_key=`, `token=`, `secret=`, `password=`).
    let pass2 = redact_urls_in_text(&out);
    // Pass 3: redact JSON secret key-value fields (`"password":"..."`, `"api_key":"..."`, etc.).
    redact_json_secret_fields(&pass2)
}

fn redact_urls_in_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next_scheme = ["https://", "http://", "smtps://", "smtp://"]
            .iter()
            .filter_map(|s| lower.find(s))
            .min();

        let Some(idx) = next_scheme else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..idx]);
        rest = &rest[idx..];
        let url_end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}')
            })
            .unwrap_or(rest.len());
        let raw_url = &rest[..url_end];
        out.push_str(&redact_single_url(raw_url));
        rest = &rest[url_end..];
    }

    out
}

fn redact_single_url(raw: &str) -> String {
    let Ok(mut parsed) = url::Url::parse(raw) else {
        return raw.to_string();
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_username("REDACTED");
        let _ = parsed.set_password(None);
    }
    if parsed
        .host_str()
        .is_some_and(|h| h.eq_ignore_ascii_case("dl.boxcloud.com") || h.ends_with(".boxcloud.com"))
    {
        parsed.set_path("/[REDACTED]");
        parsed.set_query(None);
        return parsed.to_string();
    }
    if parsed.query().is_some() {
        let sensitive_keys = [
            "access_token",
            "refresh_token",
            "client_secret",
            "api_key",
            "apikey",
            "token",
            "secret",
            "password",
            "pass",
            "sig",
            "signature",
            "x-amz-signature",
            "x-amz-credential",
            "x-amz-security-token",
            "auth",
            "key",
        ];
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
                let kl = k.to_ascii_lowercase();
                if sensitive_keys
                    .iter()
                    .any(|s| kl == *s || kl.ends_with("_secret") || kl.ends_with("_token"))
                {
                    (k.into_owned(), "REDACTED".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        parsed.query_pairs_mut().clear().extend_pairs(pairs);
    }
    parsed.to_string()
}

fn redact_json_secret_fields(input: &str) -> String {
    const SECRET_JSON_KEYS: &[&str] = &[
        "\"password\"",
        "\"api_key\"",
        "\"client_secret\"",
        "\"access_token\"",
        "\"refresh_token\"",
        "\"auth_header_value\"",
        "\"private_key\"",
        "\"passphrase\"",
    ];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next_key = SECRET_JSON_KEYS
            .iter()
            .filter_map(|k| lower.find(k).map(|idx| (idx, k.len())))
            .min_by_key(|(idx, _)| *idx);

        let Some((idx, klen)) = next_key else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..idx + klen]);
        rest = &rest[idx + klen..];

        // Skip optional whitespace, `:`, optional whitespace, then redact quoted string value.
        let mut chars = rest.char_indices().peekable();
        let mut colon_pos = None;
        while let Some(&(pos, ch)) = chars.peek() {
            if ch.is_whitespace() {
                chars.next();
            } else if ch == ':' {
                colon_pos = Some(pos);
                chars.next();
                break;
            } else {
                break;
            }
        }
        let Some(_) = colon_pos else {
            continue;
        };
        while let Some(&(_, ch)) = chars.peek() {
            if ch.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        let Some(&(quote_start, '"')) = chars.peek() else {
            continue;
        };
        chars.next();
        let mut escaped = false;
        let mut quote_end = None;
        for (pos, ch) in chars {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quote_end = Some(pos);
                break;
            }
        }
        if let Some(end_pos) = quote_end {
            out.push_str(&rest[..quote_start]);
            out.push_str("\"[REDACTED]\"");
            rest = &rest[end_pos + 1..];
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_sensitive_text_scrubs_tokens_urls_and_json_secrets() {
        let raw = "Auth failed: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig; \
                   url=https://alice:hunter2@smtp.example.com/send?api_key=sk_live_999&mode=test; \
                   dl=https://dl.boxcloud.com/d/1/abc123?sig=xyz; \
                   body={\"password\": \"my-secret-pw\", \"user\": \"alice\"}";
        let redacted = redact_sensitive_text(raw);
        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"), "{redacted}");
        assert!(!redacted.contains("hunter2"), "{redacted}");
        assert!(!redacted.contains("sk_live_999"), "{redacted}");
        assert!(!redacted.contains("abc123"), "{redacted}");
        assert!(!redacted.contains("my-secret-pw"), "{redacted}");
        assert!(redacted.contains("Bearer [REDACTED]"), "{redacted}");
        assert!(redacted.contains("mode=test"), "{redacted}");
        assert!(redacted.contains("\"user\": \"alice\""), "{redacted}");
    }

    #[test]
    fn test_mask_email_for_log() {
        assert_eq!(mask_email_for_log("alice@example.edu"), "al***@example.edu");
        assert_eq!(mask_email_for_log("a@b.io"), "a***@b.io");
    }

    #[test]
    fn test_sanitize_single_line_display_collapses_newlines_and_control_chars() {
        assert_eq!(
            sanitize_single_line_display("line1\nline2\r\n\tline3\x00\x1b[31m  end  "),
            "line1 line2 line3 [31m end"
        );
        assert_eq!(sanitize_single_line_display("  \r\n\t  "), "");
        assert_eq!(
            sanitize_single_line_display("dir/bad\nname\rfile.txt"),
            "dir/bad name file.txt"
        );
    }
}
