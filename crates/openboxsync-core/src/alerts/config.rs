use crate::paths::{read_secret_file, write_secret_file_atomic, AppPaths};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ring::digest as ring_digest;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io;
use std::path::Path;
use thiserror::Error;

/// Default daily reminder interval (`86,400s` = 24 hours).
pub const DEFAULT_ALERT_REMINDER_INTERVAL_SECS: u64 = 24 * 60 * 60;
/// Minimum reminder interval (`300s` = 5 minutes).
pub const MIN_ALERT_REMINDER_INTERVAL_SECS: u64 = 5 * 60;
/// Maximum reminder interval (`7` days).
pub const MAX_ALERT_REMINDER_INTERVAL_SECS: u64 = 7 * 24 * 60 * 60;
/// Lifetime of a 6-digit email verification code (`900s` = 15 minutes).
pub const VERIFICATION_CODE_TTL_SECS: u64 = 15 * 60;
/// Maximum wrong guesses allowed before invalidating a verification challenge.
pub const VERIFICATION_MAX_ATTEMPTS: u8 = 5;
/// Minimum cooldown between verification code resends to the same recipient (`30s`).
pub const VERIFICATION_RESEND_COOLDOWN_SECS: u64 = 30;

#[derive(Debug, Error)]
pub enum AlertEmailConfigError {
    #[error("invalid email address `{0}`")]
    InvalidEmail(String),

    #[error("at least one recipient email address is required")]
    EmptyRecipients,

    #[error("sender (`from`) email address is required")]
    EmptyFromAddress,

    #[error("invalid alert email configuration: {0}")]
    InvalidConfig(String),

    #[error("verification code resend cooldown active; please wait {remaining_secs}s before requesting another code")]
    ResendCooldown { remaining_secs: u64 },

    #[error("no pending verification challenge found for {0}; send a verification code first")]
    NoPendingChallenge(String),

    #[error("verification code has expired; please send a new 6-digit code")]
    ChallengeExpired,

    #[error("too many incorrect verification attempts ({VERIFICATION_MAX_ATTEMPTS} max); please send a new 6-digit code")]
    TooManyAttempts,

    #[error("incorrect 6-digit verification code ({remaining_attempts} attempt(s) remaining)")]
    IncorrectCode { remaining_attempts: u8 },

    #[error("alert email configuration changed since the verification code was sent; please send a new code")]
    ChallengeStale,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Validates a single email address strictly against control/header-injection characters and
/// basic `local@domain` structure (allowing `localhost` for local relays).
pub fn is_valid_email_address(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 254 {
        return false;
    }
    if s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';' | '"'))
    {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.contains('@') {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    if domain.starts_with('.')
        || domain.ends_with('.')
        || domain.starts_with('-')
        || domain.ends_with('-')
        || domain.contains("..")
    {
        return false;
    }
    let domain_ok = domain.eq_ignore_ascii_case("localhost")
        || (domain.contains('.')
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            }));
    domain_ok
}

/// Parses and validates a single or comma/semicolon-separated list of recipient email addresses,
/// trimming whitespace and deduplicating case-insensitively while preserving order.
pub fn parse_recipient_list(raw: &str) -> Result<Vec<String>, AlertEmailConfigError> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for part in raw.split([',', ';', '\n']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_valid_email_address(trimmed) {
            return Err(AlertEmailConfigError::InvalidEmail(trimmed.to_string()));
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower) {
            out.push(trimmed.to_string());
        }
    }
    if out.is_empty() {
        return Err(AlertEmailConfigError::EmptyRecipients);
    }
    if out.len() > 20 {
        return Err(AlertEmailConfigError::InvalidConfig(
            "at most 20 alert recipients may be configured".to_string(),
        ));
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurityMode {
    /// Implicit TLS (`SMTPS`, typically port `465`).
    ImplicitTls,
    /// Opportunistic/required `STARTTLS` upgrade (typically port `587`).
    #[default]
    StartTls,
    /// Unencrypted plain SMTP (for local/campus loopback relays such as `localhost:25`).
    Plain,
}

impl SmtpSecurityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImplicitTls => "smtps",
            Self::StartTls => "starttls",
            Self::Plain => "plain",
        }
    }

    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "smtps" | "tls" | "implicit_tls" | "implicit-tls" | "ssl" => Some(Self::ImplicitTls),
            "starttls" | "start_tls" | "start-tls" => Some(Self::StartTls),
            "plain" | "none" | "unencrypted" => Some(Self::Plain),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ImplicitTls => "SMTPS (Implicit TLS, port 465)",
            Self::StartTls => "STARTTLS (port 587)",
            Self::Plain => "Plain / Local Relay (port 25)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpProviderPreset {
    Gmail,
    Microsoft365,
    ICloud,
    Fastmail,
    LocalRelay,
    #[default]
    Custom,
}

impl SmtpProviderPreset {
    pub const ALL: [Self; 6] = [
        Self::Gmail,
        Self::Microsoft365,
        Self::ICloud,
        Self::Fastmail,
        Self::LocalRelay,
        Self::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Gmail => "Gmail (App Password)",
            Self::Microsoft365 => "Microsoft 365 / Outlook",
            Self::ICloud => "iCloud Mail",
            Self::Fastmail => "Fastmail",
            Self::LocalRelay => "Local / Campus Relay (localhost:25)",
            Self::Custom => "Custom / Campus SMTP",
        }
    }

    pub fn default_host_port_security(self) -> (&'static str, u16, SmtpSecurityMode) {
        match self {
            Self::Gmail => ("smtp.gmail.com", 465, SmtpSecurityMode::ImplicitTls),
            Self::Microsoft365 => ("smtp.office365.com", 587, SmtpSecurityMode::StartTls),
            Self::ICloud => ("smtp.mail.me.com", 587, SmtpSecurityMode::StartTls),
            Self::Fastmail => ("smtp.fastmail.com", 465, SmtpSecurityMode::ImplicitTls),
            Self::LocalRelay => ("127.0.0.1", 25, SmtpSecurityMode::Plain),
            Self::Custom => ("", 587, SmtpSecurityMode::StartTls),
        }
    }

    pub fn setup_hint(self) -> &'static str {
        match self {
            Self::Gmail => "Turn on 2-Step Verification in your Google Account, create a 16-character App Password at myaccount.google.com/apppasswords, and enter it here (Google blocks regular account passwords for SMTP with 535).",
            Self::Microsoft365 => "Use your full Outlook/Microsoft 365 email as the username. Most university/enterprise Microsoft 365 accounts disable basic SMTP AUTH due to MFA/SSO — use an HTTPS Email API (port 443, e.g. Resend/Brevo) or a Gmail App Password instead.",
            Self::ICloud => "Generate an app-specific password at appleid.apple.com and use your full iCloud address as the username.",
            Self::Fastmail => "Create a dedicated SMTP app password in Fastmail Settings -> Privacy & Security -> Integrations.",
            Self::LocalRelay => "Sends directly through an unauthenticated local or campus mail relay (for example 127.0.0.1:25) without a username or password. Note: university/corporate filters often drop unauthenticated workstation mail unless forwarded through a campus smarthost.",
            Self::Custom => "Enter your mail server hostname, port (465 for SMTPS, 587 for STARTTLS, or 25 for a local relay), and credentials if required.",
        }
    }

    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gmail" | "google" => Some(Self::Gmail),
            "microsoft365" | "m365" | "office365" | "outlook" => Some(Self::Microsoft365),
            "icloud" | "apple" => Some(Self::ICloud),
            "fastmail" => Some(Self::Fastmail),
            "local" | "local-relay" | "local_relay" | "relay" => Some(Self::LocalRelay),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub security: SmtpSecurityMode,
    #[serde(default)]
    pub preset: SmtpProviderPreset,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("security", &self.security)
            .field("preset", &self.preset)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpEmailProvider {
    #[default]
    Resend,
    Mailgun,
    Postmark,
    SendGrid,
    Brevo,
    GenericWebhook,
}

impl HttpEmailProvider {
    pub const ALL: [Self; 6] = [
        Self::Resend,
        Self::Mailgun,
        Self::Postmark,
        Self::SendGrid,
        Self::Brevo,
        Self::GenericWebhook,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resend => "resend",
            Self::Mailgun => "mailgun",
            Self::Postmark => "postmark",
            Self::SendGrid => "sendgrid",
            Self::Brevo => "brevo",
            Self::GenericWebhook => "generic_webhook",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Resend => "Resend (HTTPS port 443)",
            Self::Mailgun => "Mailgun (HTTPS port 443)",
            Self::Postmark => "Postmark (HTTPS port 443)",
            Self::SendGrid => "SendGrid (HTTPS port 443)",
            Self::Brevo => "Brevo (HTTPS port 443)",
            Self::GenericWebhook => "Custom HTTPS JSON Webhook",
        }
    }

    pub fn default_endpoint_url(self) -> Option<&'static str> {
        match self {
            Self::Resend => Some("https://api.resend.com/emails"),
            Self::Mailgun => None, // requires domain path: https://api.mailgun.net/v3/<domain>/messages
            Self::Postmark => Some("https://api.postmarkapp.com/email"),
            Self::SendGrid => Some("https://api.sendgrid.com/v3/mail/send"),
            Self::Brevo => Some("https://api.brevo.com/v3/smtp/email"),
            Self::GenericWebhook => None,
        }
    }

    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "resend" => Some(Self::Resend),
            "mailgun" => Some(Self::Mailgun),
            "postmark" => Some(Self::Postmark),
            "sendgrid" => Some(Self::SendGrid),
            "brevo" | "sendinblue" => Some(Self::Brevo),
            "webhook" | "generic" | "generic_webhook" | "generic-webhook" => {
                Some(Self::GenericWebhook)
            }
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpEmailConfig {
    pub provider: HttpEmailProvider,
    /// Optional explicit endpoint URL (required for `Mailgun` and `GenericWebhook`; overrides
    /// built-in API URLs for EU regions or local test servers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Optional custom auth header name for `GenericWebhook` (e.g. `Authorization` or `X-API-Key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header_name: Option<String>,
    /// Optional custom auth header value for `GenericWebhook`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header_value: Option<String>,
}

impl fmt::Debug for HttpEmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpEmailConfig")
            .field("provider", &self.provider)
            .field("endpoint_url", &self.endpoint_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("auth_header_name", &self.auth_header_name)
            .field(
                "auth_header_value",
                &self.auth_header_value.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SendmailConfig {
    /// Optional explicit path to `sendmail` or `msmtp`. When `None`, auto-detects standard Unix paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AlertTransportConfig {
    Smtp(SmtpConfig),
    HttpApi(HttpEmailConfig),
    Sendmail(SendmailConfig),
}

impl fmt::Debug for AlertTransportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Smtp(cfg) => f.debug_tuple("Smtp").field(cfg).finish(),
            Self::HttpApi(cfg) => f.debug_tuple("HttpApi").field(cfg).finish(),
            Self::Sendmail(cfg) => f.debug_tuple("Sendmail").field(cfg).finish(),
        }
    }
}

impl AlertTransportConfig {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Smtp(_) => "smtp",
            Self::HttpApi(_) => "http_api",
            Self::Sendmail(_) => "sendmail",
        }
    }

    pub fn redacted_summary(&self) -> String {
        match self {
            Self::Smtp(s) => {
                let auth_part = match s.username.as_deref().map(str::trim) {
                    Some(u) if !u.is_empty() => format!(" (user: {u})"),
                    _ => " (no auth)".to_string(),
                };
                format!(
                    "SMTP {} {}:{} [{}]{}",
                    s.preset.label(),
                    s.host,
                    s.port,
                    s.security.as_str(),
                    auth_part
                )
            }
            Self::HttpApi(h) => {
                let endpoint = h
                    .endpoint_url
                    .as_deref()
                    .or_else(|| h.provider.default_endpoint_url())
                    .unwrap_or("(no URL configured)");
                let safe_url = crate::alerts::redact_single_url(endpoint);
                format!("HTTPS API {} ({})", h.provider.as_str(), safe_url)
            }
            Self::Sendmail(sm) => match sm.binary_path.as_deref() {
                Some(p) if !p.trim().is_empty() => format!("Local mailer ({})", p.trim()),
                _ => "Local mailer (auto-detect sendmail/msmtp)".to_string(),
            },
        }
    }

    pub fn has_stored_secret(&self) -> bool {
        match self {
            Self::Smtp(s) => s.password.as_deref().is_some_and(|p| !p.is_empty()),
            Self::HttpApi(h) => {
                h.api_key.as_deref().is_some_and(|k| !k.is_empty())
                    || h.auth_header_value
                        .as_deref()
                        .is_some_and(|v| !v.is_empty())
            }
            Self::Sendmail(_) => false,
        }
    }

    pub fn validate(&self) -> Result<(), AlertEmailConfigError> {
        match self {
            Self::Smtp(s) => {
                let host = s.host.trim();
                if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(AlertEmailConfigError::InvalidConfig(
                        "SMTP server hostname is required and must not contain spaces".to_string(),
                    ));
                }
                if s.port == 0 {
                    return Err(AlertEmailConfigError::InvalidConfig(
                        "SMTP port must be between 1 and 65535".to_string(),
                    ));
                }
                if s.username.as_deref().is_some_and(|u| !u.trim().is_empty())
                    && s.password.as_deref().is_none_or(|p| p.is_empty())
                {
                    return Err(AlertEmailConfigError::InvalidConfig(
                        "SMTP password / App Password is required when a username is set"
                            .to_string(),
                    ));
                }
                Ok(())
            }
            Self::HttpApi(h) => {
                let endpoint = h
                    .endpoint_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| h.provider.default_endpoint_url())
                    .ok_or_else(|| {
                        AlertEmailConfigError::InvalidConfig(format!(
                            "endpoint URL is required for HTTPS provider `{}`",
                            h.provider.as_str()
                        ))
                    })?;
                let parsed = url::Url::parse(endpoint).map_err(|e| {
                    AlertEmailConfigError::InvalidConfig(format!("invalid endpoint URL: {e}"))
                })?;
                let is_loopback = parsed.host_str().is_some_and(|host| {
                    host == "127.0.0.1" || host == "localhost" || host == "::1"
                });
                if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
                    return Err(AlertEmailConfigError::InvalidConfig(
                        "HTTPS Email API endpoint must use https:// (plain http:// is allowed only for localhost/127.0.0.1 testing)"
                            .to_string(),
                    ));
                }
                if h.provider != HttpEmailProvider::GenericWebhook
                    && h.api_key.as_deref().is_none_or(|k| k.trim().is_empty())
                {
                    return Err(AlertEmailConfigError::InvalidConfig(format!(
                        "API key is required for {}",
                        h.provider.label()
                    )));
                }
                Ok(())
            }
            Self::Sendmail(sm) => {
                if let Some(ref p) = sm.binary_path {
                    if p.trim().is_empty() || p.chars().any(|c| c.is_control() || matches!(c, '\0'))
                    {
                        return Err(AlertEmailConfigError::InvalidConfig(
                            "invalid sendmail/msmtp binary path".to_string(),
                        ));
                    }
                }
                Ok(())
            }
        }
    }
}

/// Default weekly backup status report hour (`7` = 07:00 local machine time).
pub const DEFAULT_WEEKLY_REPORT_HOUR: u8 = 7;

/// Day of the week for the scheduled weekly backup status report (defaults to `Monday`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportWeekday {
    #[default]
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

impl ReportWeekday {
    pub const ALL: &'static [Self] = &[
        Self::Monday,
        Self::Tuesday,
        Self::Wednesday,
        Self::Thursday,
        Self::Friday,
        Self::Saturday,
        Self::Sunday,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monday => "monday",
            Self::Tuesday => "tuesday",
            Self::Wednesday => "wednesday",
            Self::Thursday => "thursday",
            Self::Friday => "friday",
            Self::Saturday => "saturday",
            Self::Sunday => "sunday",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Monday => "Mon",
            Self::Tuesday => "Tue",
            Self::Wednesday => "Wed",
            Self::Thursday => "Thu",
            Self::Friday => "Fri",
            Self::Saturday => "Sat",
            Self::Sunday => "Sun",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Monday => "Monday",
            Self::Tuesday => "Tuesday",
            Self::Wednesday => "Wednesday",
            Self::Thursday => "Thursday",
            Self::Friday => "Friday",
            Self::Saturday => "Saturday",
            Self::Sunday => "Sunday",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Some(Self::Monday),
            "tue" | "tues" | "tuesday" => Some(Self::Tuesday),
            "wed" | "weds" | "wednesday" => Some(Self::Wednesday),
            "thu" | "thur" | "thurs" | "thursday" => Some(Self::Thursday),
            "fri" | "friday" => Some(Self::Friday),
            "sat" | "saturday" => Some(Self::Saturday),
            "sun" | "sunday" => Some(Self::Sunday),
            _ => None,
        }
    }

    pub fn to_chrono_weekday(self) -> chrono::Weekday {
        match self {
            Self::Monday => chrono::Weekday::Mon,
            Self::Tuesday => chrono::Weekday::Tue,
            Self::Wednesday => chrono::Weekday::Wed,
            Self::Thursday => chrono::Weekday::Thu,
            Self::Friday => chrono::Weekday::Fri,
            Self::Saturday => chrono::Weekday::Sat,
            Self::Sunday => chrono::Weekday::Sun,
        }
    }
}

/// User-configurable weekly backup status report schedule (defaults to Monday at `07:00` local
/// machine time whenever verified alert email is enabled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeeklyReportSchedule {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub weekday: ReportWeekday,
    #[serde(default = "default_weekly_report_hour")]
    pub hour: u8,
    #[serde(default)]
    pub minute: u8,
}

fn default_weekly_report_hour() -> u8 {
    DEFAULT_WEEKLY_REPORT_HOUR
}

impl Default for WeeklyReportSchedule {
    fn default() -> Self {
        Self {
            enabled: true,
            weekday: ReportWeekday::Monday,
            hour: DEFAULT_WEEKLY_REPORT_HOUR,
            minute: 0,
        }
    }
}

impl WeeklyReportSchedule {
    pub fn validate(&self) -> Result<(), AlertEmailConfigError> {
        if self.hour > 23 {
            return Err(AlertEmailConfigError::InvalidConfig(
                "weekly report hour must be between 0 and 23".to_string(),
            ));
        }
        if self.minute > 59 {
            return Err(AlertEmailConfigError::InvalidConfig(
                "weekly report minute must be between 0 and 59".to_string(),
            ));
        }
        Ok(())
    }

    pub fn format_time_hm(&self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    pub fn format_summary(&self) -> String {
        if !self.enabled {
            return "Disabled".to_string();
        }
        format!(
            "{} {:02}:{:02} (local time)",
            self.weekday.short_label(),
            self.hour,
            self.minute
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientVerificationState {
    pub verified_at: String,
    pub transport_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingVerificationChallenge {
    pub recipient: String,
    pub salt_hex: String,
    pub code_hash_hex: String,
    pub expires_at: String,
    pub attempts: u8,
    pub last_sent_at: String,
    pub transport_fingerprint: String,
}

/// Complete alert-email configuration persisted strictly inside `<state_root>/auth/alert_email.json`
/// (`0600` on Unix; owner-only NTFS ACL + optional DPAPI on Windows).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEmailConfig {
    pub enabled: bool,
    pub recipients: Vec<String>,
    pub from_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    pub transport: AlertTransportConfig,
    #[serde(default = "default_reminder_interval_secs")]
    pub reminder_interval_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_digest_hour_local: Option<u8>,
    #[serde(default = "default_true")]
    pub send_resolved_emails: bool,
    #[serde(default)]
    pub weekly_report: WeeklyReportSchedule,
    #[serde(default)]
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_transport_fingerprint: Option<String>,
    #[serde(default)]
    pub recipient_verifications: BTreeMap<String, RecipientVerificationState>,
    #[serde(default)]
    pub pending_challenges: BTreeMap<String, PendingVerificationChallenge>,
}

fn default_reminder_interval_secs() -> u64 {
    DEFAULT_ALERT_REMINDER_INTERVAL_SECS
}

fn default_true() -> bool {
    true
}

impl fmt::Debug for AlertEmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertEmailConfig")
            .field("enabled", &self.enabled)
            .field("recipients", &self.recipients)
            .field("from_address", &self.from_address)
            .field("from_name", &self.from_name)
            .field("transport", &self.transport)
            .field("reminder_interval_secs", &self.reminder_interval_secs)
            .field(
                "preferred_digest_hour_local",
                &self.preferred_digest_hour_local,
            )
            .field("send_resolved_emails", &self.send_resolved_emails)
            .field("weekly_report", &self.weekly_report)
            .field("verified", &self.verified)
            .field("verified_at", &self.verified_at)
            .field(
                "verified_transport_fingerprint",
                &self.verified_transport_fingerprint,
            )
            .field("pending_challenges_count", &self.pending_challenges.len())
            .finish()
    }
}

impl AlertEmailConfig {
    /// Computes a deterministic SHA-256 fingerprint covering sender, canonical recipient set,
    /// transport type, host/port/endpoint, and secret credential digest. Any change to recipients
    /// or transport credentials changes this fingerprint and invalidates prior verification.
    pub fn transport_fingerprint(&self) -> String {
        let mut h = ring_digest::Context::new(&ring_digest::SHA256);
        h.update(b"openboxsync-alert-fp-v1\0");
        h.update(self.from_address.trim().to_ascii_lowercase().as_bytes());
        h.update(b"\0");
        let mut sorted_recips: Vec<String> = self
            .recipients
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .collect();
        sorted_recips.sort();
        sorted_recips.dedup();
        for r in &sorted_recips {
            h.update(r.as_bytes());
            h.update(b",");
        }
        h.update(b"\0");
        match &self.transport {
            AlertTransportConfig::Smtp(s) => {
                h.update(b"smtp\0");
                h.update(s.host.trim().to_ascii_lowercase().as_bytes());
                h.update(b"\0");
                h.update(&s.port.to_le_bytes());
                h.update(s.security.as_str().as_bytes());
                h.update(b"\0");
                h.update(s.username.as_deref().unwrap_or("").trim().as_bytes());
                h.update(b"\0");
                h.update(s.password.as_deref().unwrap_or("").as_bytes());
            }
            AlertTransportConfig::HttpApi(http) => {
                h.update(b"http_api\0");
                h.update(http.provider.as_str().as_bytes());
                h.update(b"\0");
                let endpoint = http
                    .endpoint_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| http.provider.default_endpoint_url())
                    .unwrap_or("");
                h.update(endpoint.as_bytes());
                h.update(b"\0");
                h.update(http.api_key.as_deref().unwrap_or("").as_bytes());
                h.update(b"\0");
                h.update(
                    http.auth_header_name
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase()
                        .as_bytes(),
                );
                h.update(b"\0");
                h.update(http.auth_header_value.as_deref().unwrap_or("").as_bytes());
            }
            AlertTransportConfig::Sendmail(sm) => {
                h.update(b"sendmail\0");
                h.update(sm.binary_path.as_deref().unwrap_or("").trim().as_bytes());
            }
        }
        hex::encode(h.finish().as_ref())
    }

    /// Validates all fields of this alert email configuration.
    pub fn validate(&self) -> Result<(), AlertEmailConfigError> {
        if self.recipients.is_empty() {
            return Err(AlertEmailConfigError::EmptyRecipients);
        }
        for r in &self.recipients {
            if !is_valid_email_address(r) {
                return Err(AlertEmailConfigError::InvalidEmail(r.clone()));
            }
        }
        let from = self.from_address.trim();
        if from.is_empty() {
            return Err(AlertEmailConfigError::EmptyFromAddress);
        }
        if !is_valid_email_address(from) {
            return Err(AlertEmailConfigError::InvalidEmail(from.to_string()));
        }
        if let Some(hour) = self.preferred_digest_hour_local {
            if hour > 23 {
                return Err(AlertEmailConfigError::InvalidConfig(
                    "preferred local digest hour must be between 0 and 23".to_string(),
                ));
            }
        }
        if !(MIN_ALERT_REMINDER_INTERVAL_SECS..=MAX_ALERT_REMINDER_INTERVAL_SECS)
            .contains(&self.reminder_interval_secs)
        {
            return Err(AlertEmailConfigError::InvalidConfig(format!(
                "reminder interval must be between {}s and {}s",
                MIN_ALERT_REMINDER_INTERVAL_SECS, MAX_ALERT_REMINDER_INTERVAL_SECS
            )));
        }
        self.weekly_report.validate()?;
        self.transport.validate()
    }

    /// Returns `true` strictly when alerts are enabled AND every configured recipient is verified
    /// under the current transport fingerprint.
    pub fn is_verified_and_active(&self) -> bool {
        self.enabled && self.is_fully_verified()
    }

    /// Returns `true` when every configured recipient is verified under the current fingerprint.
    pub fn is_fully_verified(&self) -> bool {
        if self.recipients.is_empty() || !self.verified {
            return false;
        }
        let fp = self.transport_fingerprint();
        if self.verified_transport_fingerprint.as_deref() != Some(fp.as_str()) {
            return false;
        }
        self.recipients.iter().all(|r| {
            let key = r.trim().to_ascii_lowercase();
            self.recipient_verifications
                .get(&key)
                .is_some_and(|v| v.transport_fingerprint == fp)
        })
    }

    /// Lists recipients that still need 6-digit verification under the current fingerprint.
    pub fn unverified_recipients(&self) -> Vec<String> {
        let fp = self.transport_fingerprint();
        self.recipients
            .iter()
            .filter(|r| {
                let key = r.trim().to_ascii_lowercase();
                !self
                    .recipient_verifications
                    .get(&key)
                    .is_some_and(|v| v.transport_fingerprint == fp)
            })
            .cloned()
            .collect()
    }

    /// Invalidates all verification state and pending challenges (called automatically whenever
    /// recipients, sender, or transport credentials change).
    pub fn invalidate_verification(&mut self) {
        self.verified = false;
        self.verified_at = None;
        self.verified_transport_fingerprint = None;
        self.recipient_verifications.clear();
        self.pending_challenges.clear();
    }

    /// Creates (and stores only the salted SHA-256 hash of) a fresh 6-digit verification challenge
    /// for `recipient`, enforcing the resend cooldown (`30s`). Returns the plaintext 6-digit code
    /// strictly in memory for immediate transport delivery.
    pub fn issue_verification_challenge(
        &mut self,
        recipient: &str,
        now: DateTime<Utc>,
    ) -> Result<String, AlertEmailConfigError> {
        let recip_lower = recipient.trim().to_ascii_lowercase();
        let canonical_recip = self
            .recipients
            .iter()
            .find(|r| r.trim().to_ascii_lowercase() == recip_lower)
            .cloned()
            .ok_or_else(|| {
                AlertEmailConfigError::InvalidConfig(format!(
                    "recipient `{recipient}` is not in the configured recipients list"
                ))
            })?;

        if let Some(existing) = self.pending_challenges.get(&recip_lower) {
            if let Ok(last_sent) = DateTime::parse_from_rfc3339(&existing.last_sent_at) {
                let elapsed = now
                    .signed_duration_since(last_sent.with_timezone(&Utc))
                    .num_seconds();
                if elapsed >= 0 && (elapsed as u64) < VERIFICATION_RESEND_COOLDOWN_SECS {
                    return Err(AlertEmailConfigError::ResendCooldown {
                        remaining_secs: VERIFICATION_RESEND_COOLDOWN_SECS - elapsed as u64,
                    });
                }
            }
        }

        let code = generate_six_digit_code()?;
        let salt_hex = generate_random_hex_16()?;
        let code_hash_hex = hash_verification_code(&salt_hex, &recip_lower, &code);
        let fp = self.transport_fingerprint();
        let expires_at = (now + Duration::seconds(VERIFICATION_CODE_TTL_SECS as i64))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        let last_sent_at = now.to_rfc3339_opts(SecondsFormat::Secs, true);

        self.pending_challenges.insert(
            recip_lower,
            PendingVerificationChallenge {
                recipient: canonical_recip,
                salt_hex,
                code_hash_hex,
                expires_at,
                attempts: 0,
                last_sent_at,
                transport_fingerprint: fp,
            },
        );
        Ok(code)
    }

    /// Verifies a submitted 6-digit code against stored salted SHA-256 challenge(s) using
    /// constant-time equality. Marks `self.verified = true` once every configured recipient
    /// has verified under the current transport fingerprint.
    pub fn verify_code(
        &mut self,
        recipient: Option<&str>,
        submitted_code: &str,
        now: DateTime<Utc>,
    ) -> Result<String, AlertEmailConfigError> {
        let normalized_code: String = submitted_code
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if normalized_code.len() != 6 {
            return Err(AlertEmailConfigError::InvalidConfig(
                "verification code must be exactly 6 digits".to_string(),
            ));
        }

        let fp = self.transport_fingerprint();

        let target_key = if let Some(r) = recipient.map(str::trim).filter(|s| !s.is_empty()) {
            r.to_ascii_lowercase()
        } else if self.pending_challenges.len() == 1 {
            self.pending_challenges
                .keys()
                .next()
                .cloned()
                .unwrap_or_default()
        } else if self.pending_challenges.is_empty() {
            return Err(AlertEmailConfigError::NoPendingChallenge(
                "any configured recipient".to_string(),
            ));
        } else {
            // Multiple pending recipients: check whether any active challenge matches this code.
            let matched = self.pending_challenges.iter().find_map(|(k, ch)| {
                if ch.transport_fingerprint != fp || ch.attempts >= VERIFICATION_MAX_ATTEMPTS {
                    return None;
                }
                let not_expired = DateTime::parse_from_rfc3339(&ch.expires_at)
                    .ok()
                    .is_some_and(|exp| now <= exp.with_timezone(&Utc));
                if !not_expired {
                    return None;
                }
                let expected = hash_verification_code(&ch.salt_hex, k, &normalized_code);
                ct_eq_bytes(expected.as_bytes(), ch.code_hash_hex.as_bytes()).then(|| k.clone())
            });
            match matched {
                Some(k) => k,
                None => {
                    // Increment attempt counters on all active challenges when ambiguous code fails.
                    let mut min_remaining = VERIFICATION_MAX_ATTEMPTS;
                    let mut expired_all = true;
                    for ch in self.pending_challenges.values_mut() {
                        let not_expired = DateTime::parse_from_rfc3339(&ch.expires_at)
                            .ok()
                            .is_some_and(|exp| now <= exp.with_timezone(&Utc));
                        if not_expired && ch.attempts < VERIFICATION_MAX_ATTEMPTS {
                            expired_all = false;
                            ch.attempts = ch.attempts.saturating_add(1);
                            min_remaining =
                                min_remaining.min(VERIFICATION_MAX_ATTEMPTS - ch.attempts);
                        }
                    }
                    if expired_all {
                        return Err(AlertEmailConfigError::ChallengeExpired);
                    }
                    if min_remaining == 0 {
                        return Err(AlertEmailConfigError::TooManyAttempts);
                    }
                    return Err(AlertEmailConfigError::IncorrectCode {
                        remaining_attempts: min_remaining,
                    });
                }
            }
        };

        let Some(challenge) = self.pending_challenges.get_mut(&target_key) else {
            return Err(AlertEmailConfigError::NoPendingChallenge(
                recipient.unwrap_or(&target_key).to_string(),
            ));
        };

        if challenge.transport_fingerprint != fp {
            self.pending_challenges.remove(&target_key);
            return Err(AlertEmailConfigError::ChallengeStale);
        }

        let expired = DateTime::parse_from_rfc3339(&challenge.expires_at)
            .ok()
            .is_none_or(|exp| now > exp.with_timezone(&Utc));
        if expired {
            self.pending_challenges.remove(&target_key);
            return Err(AlertEmailConfigError::ChallengeExpired);
        }

        if challenge.attempts >= VERIFICATION_MAX_ATTEMPTS {
            return Err(AlertEmailConfigError::TooManyAttempts);
        }

        let computed = hash_verification_code(&challenge.salt_hex, &target_key, &normalized_code);
        if !ct_eq_bytes(computed.as_bytes(), challenge.code_hash_hex.as_bytes()) {
            challenge.attempts = challenge.attempts.saturating_add(1);
            let remaining = VERIFICATION_MAX_ATTEMPTS.saturating_sub(challenge.attempts);
            if remaining == 0 {
                return Err(AlertEmailConfigError::TooManyAttempts);
            }
            return Err(AlertEmailConfigError::IncorrectCode {
                remaining_attempts: remaining,
            });
        }

        let verified_recipient = challenge.recipient.clone();
        self.pending_challenges.remove(&target_key);
        let now_str = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        self.recipient_verifications.insert(
            target_key,
            RecipientVerificationState {
                verified_at: now_str.clone(),
                transport_fingerprint: fp.clone(),
            },
        );

        let all_verified = self.recipients.iter().all(|r| {
            let key = r.trim().to_ascii_lowercase();
            self.recipient_verifications
                .get(&key)
                .is_some_and(|v| v.transport_fingerprint == fp)
        });
        if all_verified {
            self.verified = true;
            self.verified_at = Some(now_str);
            self.verified_transport_fingerprint = Some(fp);
        }

        Ok(verified_recipient)
    }

    /// Builds a redacted [`AlertEmailStatusDto`] safe for IPC, CLI, Settings UI, and logs.
    #[allow(clippy::too_many_arguments)]
    pub fn to_status_dto(
        &self,
        open_incidents_count: usize,
        active_unsnoozed_incidents_count: usize,
        last_delivery_at: Option<String>,
        last_delivery_error: Option<String>,
        headless_verification_required: bool,
        suggested_recipient_email: Option<String>,
    ) -> AlertEmailStatusDto {
        let verified = self.is_fully_verified();
        let unverified_recipients = self.unverified_recipients();
        let pending_verification_recipients: Vec<String> = self
            .pending_challenges
            .values()
            .map(|c| c.recipient.clone())
            .collect();

        let (
            smtp_host,
            smtp_port,
            smtp_security,
            smtp_preset,
            smtp_username,
            http_provider,
            http_endpoint_url,
            http_auth_header_name,
            sendmail_binary_path,
        ) = match &self.transport {
            AlertTransportConfig::Smtp(s) => (
                Some(s.host.clone()),
                Some(s.port),
                Some(s.security),
                Some(s.preset),
                s.username.clone(),
                None,
                None,
                None,
                None,
            ),
            AlertTransportConfig::HttpApi(h) => (
                None,
                None,
                None,
                None,
                None,
                Some(h.provider),
                h.endpoint_url
                    .as_deref()
                    .map(crate::alerts::redact_single_url),
                h.auth_header_name.clone(),
                None,
            ),
            AlertTransportConfig::Sendmail(sm) => (
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                sm.binary_path.clone(),
            ),
        };

        AlertEmailStatusDto {
            configured: true,
            enabled: self.enabled,
            verified,
            verified_at: if verified {
                self.verified_at.clone()
            } else {
                None
            },
            recipients: self.recipients.clone(),
            unverified_recipients,
            pending_verification_recipients,
            from_address: Some(self.from_address.clone()),
            from_name: self.from_name.clone(),
            transport_kind: Some(self.transport.kind_str().to_string()),
            transport_summary: Some(self.transport.redacted_summary()),
            has_stored_secret: self.transport.has_stored_secret(),
            smtp_host,
            smtp_port,
            smtp_security,
            smtp_preset,
            smtp_username,
            http_provider,
            http_endpoint_url,
            http_auth_header_name,
            sendmail_binary_path,
            reminder_interval_secs: self.reminder_interval_secs,
            preferred_digest_hour_local: self.preferred_digest_hour_local,
            send_resolved_emails: self.send_resolved_emails,
            weekly_report: self.weekly_report.clone(),
            last_weekly_report_sent_at: None,
            next_weekly_report_at: None,
            open_incidents_count,
            active_unsnoozed_incidents_count,
            last_delivery_at,
            last_delivery_error,
            headless_verification_required,
            suggested_recipient_email,
        }
    }

    pub fn to_summary_dto(&self, open_incidents_count: usize) -> AlertEmailSummaryDto {
        AlertEmailSummaryDto {
            configured: true,
            enabled: self.enabled,
            verified: self.is_fully_verified(),
            recipient_count: self.recipients.len(),
            transport_kind: Some(self.transport.kind_str().to_string()),
            open_incidents_count,
        }
    }
}

/// IPC / CLI / UI mutation request for saving or updating alert email configuration.
/// Secrets (`password`, `api_key`, `auth_header_value`) left as `None` or empty preserve the
/// previously stored secret when editing the same transport type; supplying a new secret replaces
/// it and automatically resets verification.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEmailConfigureRequest {
    pub enabled: bool,
    pub recipients: Vec<String>,
    pub from_address: String,
    #[serde(default)]
    pub from_name: Option<String>,
    pub transport: AlertTransportConfig,
    #[serde(default = "default_reminder_interval_secs")]
    pub reminder_interval_secs: u64,
    #[serde(default)]
    pub preferred_digest_hour_local: Option<u8>,
    #[serde(default = "default_true")]
    pub send_resolved_emails: bool,
    #[serde(default)]
    pub weekly_report: Option<WeeklyReportSchedule>,
}

impl fmt::Debug for AlertEmailConfigureRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertEmailConfigureRequest")
            .field("enabled", &self.enabled)
            .field("recipients", &self.recipients)
            .field("from_address", &self.from_address)
            .field("from_name", &self.from_name)
            .field("transport", &self.transport)
            .field("reminder_interval_secs", &self.reminder_interval_secs)
            .field(
                "preferred_digest_hour_local",
                &self.preferred_digest_hour_local,
            )
            .field("send_resolved_emails", &self.send_resolved_emails)
            .field("weekly_report", &self.weekly_report)
            .finish()
    }
}

impl AlertEmailConfigureRequest {
    /// Merges this update with any existing saved [`AlertEmailConfig`], preserving stored secrets
    /// when omitted on edit and preserving verification ONLY when the transport fingerprint
    /// (recipients, sender, transport host/port/url, and credentials) is completely unchanged.
    pub fn into_merged_config(
        mut self,
        existing: Option<&AlertEmailConfig>,
    ) -> Result<AlertEmailConfig, AlertEmailConfigError> {
        // Normalize & validate recipients.
        let joined = self.recipients.join(",");
        let recipients = parse_recipient_list(&joined)?;
        let from_address = self.from_address.trim().to_string();
        if from_address.is_empty() {
            return Err(AlertEmailConfigError::EmptyFromAddress);
        }
        if !is_valid_email_address(&from_address) {
            return Err(AlertEmailConfigError::InvalidEmail(from_address));
        }

        // Preserve stored secrets if omitted on edit of same transport variant.
        if let Some(prev) = existing {
            match (&mut self.transport, &prev.transport) {
                (AlertTransportConfig::Smtp(new_s), AlertTransportConfig::Smtp(old_s)) => {
                    if new_s.password.as_deref().is_none_or(|p| p.is_empty())
                        && new_s.username.as_deref().map(str::trim)
                            == old_s.username.as_deref().map(str::trim)
                        && new_s.host.trim().eq_ignore_ascii_case(old_s.host.trim())
                    {
                        new_s.password = old_s.password.clone();
                    }
                }
                (AlertTransportConfig::HttpApi(new_h), AlertTransportConfig::HttpApi(old_h))
                    if new_h.provider == old_h.provider =>
                {
                    if new_h.api_key.as_deref().is_none_or(|k| k.is_empty()) {
                        new_h.api_key = old_h.api_key.clone();
                    }
                    if new_h
                        .auth_header_value
                        .as_deref()
                        .is_none_or(|v| v.is_empty())
                        && new_h.auth_header_name == old_h.auth_header_name
                    {
                        new_h.auth_header_value = old_h.auth_header_value.clone();
                    }
                }
                _ => {}
            }
        }

        let weekly_report = self
            .weekly_report
            .or_else(|| existing.map(|p| p.weekly_report.clone()))
            .unwrap_or_default();

        let mut cfg = AlertEmailConfig {
            enabled: self.enabled,
            recipients,
            from_address,
            from_name: self
                .from_name
                .map(|s| crate::alerts::sanitize_single_line(&s, 80))
                .filter(|s| !s.is_empty()),
            transport: self.transport,
            reminder_interval_secs: self.reminder_interval_secs,
            preferred_digest_hour_local: self.preferred_digest_hour_local,
            send_resolved_emails: self.send_resolved_emails,
            weekly_report,
            verified: false,
            verified_at: None,
            verified_transport_fingerprint: None,
            recipient_verifications: BTreeMap::new(),
            pending_challenges: BTreeMap::new(),
        };
        cfg.validate()?;

        if let Some(prev) = existing {
            let new_fp = cfg.transport_fingerprint();
            let old_fp = prev.transport_fingerprint();
            if new_fp == old_fp {
                cfg.verified = prev.verified;
                cfg.verified_at = prev.verified_at.clone();
                cfg.verified_transport_fingerprint = prev.verified_transport_fingerprint.clone();
                cfg.recipient_verifications = prev.recipient_verifications.clone();
                cfg.pending_challenges = prev.pending_challenges.clone();
            }
        }

        Ok(cfg)
    }
}

/// Compact redacted summary embedded in [`crate::ipc::DaemonStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEmailSummaryDto {
    pub configured: bool,
    pub enabled: bool,
    pub verified: bool,
    pub recipient_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_kind: Option<String>,
    pub open_incidents_count: usize,
}

/// Strictly redacted alert-email status DTO safe for IPC, CLI `--json`, and Settings UI
/// (never includes passwords, API keys, or custom auth header values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEmailStatusDto {
    pub configured: bool,
    pub enabled: bool,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default)]
    pub unverified_recipients: Vec<String>,
    #[serde(default)]
    pub pending_verification_recipients: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_summary: Option<String>,
    #[serde(default)]
    pub has_stored_secret: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_security: Option<SmtpSecurityMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_preset: Option<SmtpProviderPreset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_provider: Option<HttpEmailProvider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_endpoint_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_auth_header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sendmail_binary_path: Option<String>,
    pub reminder_interval_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_digest_hour_local: Option<u8>,
    pub send_resolved_emails: bool,
    #[serde(default)]
    pub weekly_report: WeeklyReportSchedule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_weekly_report_sent_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_weekly_report_at: Option<String>,
    pub open_incidents_count: usize,
    pub active_unsnoozed_incidents_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delivery_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delivery_error: Option<String>,
    pub headless_verification_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_recipient_email: Option<String>,
}

impl AlertEmailStatusDto {
    pub fn unconfigured(
        open_incidents_count: usize,
        active_unsnoozed_incidents_count: usize,
        headless_verification_required: bool,
        suggested_recipient_email: Option<String>,
    ) -> Self {
        Self {
            configured: false,
            enabled: false,
            verified: false,
            verified_at: None,
            recipients: Vec::new(),
            unverified_recipients: Vec::new(),
            pending_verification_recipients: Vec::new(),
            from_address: None,
            from_name: None,
            transport_kind: None,
            transport_summary: None,
            has_stored_secret: false,
            smtp_host: None,
            smtp_port: None,
            smtp_security: None,
            smtp_preset: None,
            smtp_username: None,
            http_provider: None,
            http_endpoint_url: None,
            http_auth_header_name: None,
            sendmail_binary_path: None,
            reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
            preferred_digest_hour_local: None,
            send_resolved_emails: true,
            weekly_report: WeeklyReportSchedule::default(),
            last_weekly_report_sent_at: None,
            next_weekly_report_at: None,
            open_incidents_count,
            active_unsnoozed_incidents_count,
            last_delivery_at: None,
            last_delivery_error: None,
            headless_verification_required,
            suggested_recipient_email,
        }
    }
}

/// Generates a cryptographically uniform 6-digit verification code (`"000000"`..=`"999999"`)
/// via `ring::rand::SystemRandom` with rejection sampling (zero modulo bias).
pub fn generate_six_digit_code() -> Result<String, AlertEmailConfigError> {
    let rng = SystemRandom::new();
    const RANGE: u32 = 1_000_000;
    const LIMIT: u32 = (u32::MAX / RANGE) * RANGE;
    let mut buf = [0u8; 4];
    loop {
        rng.fill(&mut buf).map_err(|_| {
            AlertEmailConfigError::Io(io::Error::other(
                "OS CSPRNG unavailable for verification code",
            ))
        })?;
        let n = u32::from_be_bytes(buf);
        if n < LIMIT {
            return Ok(format!("{:06}", n % RANGE));
        }
    }
}

fn generate_random_hex_16() -> Result<String, AlertEmailConfigError> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 16];
    rng.fill(&mut buf).map_err(|_| {
        AlertEmailConfigError::Io(io::Error::other(
            "OS CSPRNG unavailable for verification salt",
        ))
    })?;
    Ok(hex::encode(buf))
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn hash_verification_code(salt_hex: &str, recipient_lower: &str, code: &str) -> String {
    let mut h = ring_digest::Context::new(&ring_digest::SHA256);
    h.update(b"openboxsync-alert-code-v1:");
    h.update(salt_hex.as_bytes());
    h.update(b":");
    h.update(recipient_lower.as_bytes());
    h.update(b":");
    h.update(code.as_bytes());
    hex::encode(h.finish().as_ref())
}

/// Loads `<state_root>/auth/alert_email.json` if present (transparently unwrapping Windows DPAPI
/// envelopes when used). Returns `Ok(None)` when not yet configured.
pub fn load_alert_email_config(
    paths: &AppPaths,
) -> Result<Option<AlertEmailConfig>, AlertEmailConfigError> {
    load_alert_email_config_from_path(&paths.alert_email_config_path())
}

pub fn load_alert_email_config_from_path(
    path: &Path,
) -> Result<Option<AlertEmailConfig>, AlertEmailConfigError> {
    match read_secret_file(path) {
        Ok(bytes) => {
            let cfg: AlertEmailConfig = serde_json::from_slice(&bytes)?;
            Ok(Some(cfg))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AlertEmailConfigError::Io(err)),
    }
}

/// Atomically persists `<state_root>/auth/alert_email.json` with `0600` Unix permissions
/// (owner-only NTFS ACL + optional DPAPI on Windows).
pub fn save_alert_email_config(
    paths: &AppPaths,
    config: &AlertEmailConfig,
) -> Result<(), AlertEmailConfigError> {
    save_alert_email_config_to_path(&paths.alert_email_config_path(), config)
}

pub fn save_alert_email_config_to_path(
    path: &Path,
    config: &AlertEmailConfig,
) -> Result<(), AlertEmailConfigError> {
    let bytes = serde_json::to_vec_pretty(config)?;
    write_secret_file_atomic(path, &bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_smtp_req(recipients: &[&str], password: &str) -> AlertEmailConfigureRequest {
        AlertEmailConfigureRequest {
            enabled: true,
            recipients: recipients.iter().map(|s| (*s).to_string()).collect(),
            from_address: "alerts@example.com".to_string(),
            from_name: Some("OpenBoxSync".to_string()),
            transport: AlertTransportConfig::Smtp(SmtpConfig {
                host: "smtp.gmail.com".to_string(),
                port: 465,
                security: SmtpSecurityMode::ImplicitTls,
                preset: SmtpProviderPreset::Gmail,
                username: Some("alerts@example.com".to_string()),
                password: Some(password.to_string()),
            }),
            reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
            preferred_digest_hour_local: Some(8),
            send_resolved_emails: true,
            weekly_report: None,
        }
    }

    #[test]
    fn test_debug_redacts_secrets_and_verification_lifecycle() {
        let now = Utc::now();
        let mut cfg = sample_smtp_req(&["ops@example.com", "backup@example.com"], "top-secret-pw")
            .into_merged_config(None)
            .unwrap();

        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("top-secret-pw"),
            "secret leaked in Debug: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));
        assert!(!cfg.is_fully_verified());
        assert_eq!(cfg.unverified_recipients().len(), 2);

        // Issue challenges for both recipients; verify raw code is never stored on disk.
        let code1 = cfg
            .issue_verification_challenge("ops@example.com", now)
            .unwrap();
        let code2 = cfg
            .issue_verification_challenge("backup@example.com", now)
            .unwrap();
        assert_eq!(code1.len(), 6);
        assert_eq!(code2.len(), 6);
        let serialized = serde_json::to_string(&cfg).unwrap();
        assert!(!serialized.contains(&format!("\"{code1}\"")));

        // Resend cooldown enforced.
        let cooldown_err = cfg
            .issue_verification_challenge("ops@example.com", now + Duration::seconds(5))
            .unwrap_err();
        assert!(matches!(
            cooldown_err,
            AlertEmailConfigError::ResendCooldown { .. }
        ));

        // Verify first recipient -> not fully verified yet until second recipient verifies too.
        cfg.verify_code(Some("ops@example.com"), &code1, now + Duration::seconds(10))
            .unwrap();
        assert!(!cfg.is_fully_verified());
        assert_eq!(cfg.unverified_recipients(), vec!["backup@example.com"]);

        // Wrong code decrements attempts.
        let wrong = if code2 == "000000" {
            "111111"
        } else {
            "000000"
        };
        let err = cfg
            .verify_code(
                Some("backup@example.com"),
                wrong,
                now + Duration::seconds(12),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            AlertEmailConfigError::IncorrectCode {
                remaining_attempts: 4
            }
        ));

        // Correct code completes verification.
        cfg.verify_code(
            Some("backup@example.com"),
            &code2,
            now + Duration::seconds(15),
        )
        .unwrap();
        assert!(cfg.is_fully_verified());
        assert!(cfg.unverified_recipients().is_empty());

        // Changing non-secret cadence preserves verification AND stored password.
        let mut cadence_edit = sample_smtp_req(&["ops@example.com", "backup@example.com"], "");
        cadence_edit.reminder_interval_secs = 43_200;
        let kept = cadence_edit.into_merged_config(Some(&cfg)).unwrap();
        assert!(kept.is_fully_verified());
        assert!(kept.transport.has_stored_secret());

        // Changing password or recipient immediately invalidates verification.
        let pw_edit = sample_smtp_req(&["ops@example.com", "backup@example.com"], "new-pw")
            .into_merged_config(Some(&kept))
            .unwrap();
        assert!(!pw_edit.is_fully_verified());

        let recip_edit =
            sample_smtp_req(&["ops@example.com", "other@example.com"], "top-secret-pw")
                .into_merged_config(Some(&kept))
                .unwrap();
        assert!(!recip_edit.is_fully_verified());
    }

    #[test]
    fn test_verification_expiry_and_max_attempts() {
        let now = Utc::now();
        let mut cfg = sample_smtp_req(&["ops@example.com"], "pw")
            .into_merged_config(None)
            .unwrap();
        let code = cfg
            .issue_verification_challenge("ops@example.com", now)
            .unwrap();
        let wrong = if code == "123456" { "654321" } else { "123456" };
        for i in 1..=VERIFICATION_MAX_ATTEMPTS {
            let err = cfg
                .verify_code(
                    Some("ops@example.com"),
                    wrong,
                    now + Duration::seconds(i as i64),
                )
                .unwrap_err();
            if i < VERIFICATION_MAX_ATTEMPTS {
                assert!(matches!(err, AlertEmailConfigError::IncorrectCode { .. }));
            } else {
                assert!(matches!(err, AlertEmailConfigError::TooManyAttempts));
            }
        }
        // Even correct code is rejected once max attempts reached.
        let err = cfg
            .verify_code(Some("ops@example.com"), &code, now + Duration::seconds(20))
            .unwrap_err();
        assert!(matches!(err, AlertEmailConfigError::TooManyAttempts));

        // Issue a fresh code after cooldown and verify expiry after 15 min.
        let t2 = now + Duration::seconds(60);
        let code2 = cfg
            .issue_verification_challenge("ops@example.com", t2)
            .unwrap();
        let exp_err = cfg
            .verify_code(
                Some("ops@example.com"),
                &code2,
                t2 + Duration::seconds(VERIFICATION_CODE_TTL_SECS as i64 + 1),
            )
            .unwrap_err();
        assert!(matches!(exp_err, AlertEmailConfigError::ChallengeExpired));
    }

    #[test]
    fn test_parse_recipient_list_rejects_injection() {
        assert_eq!(
            parse_recipient_list("Admin@Example.com, ops@example.edu; admin@example.com").unwrap(),
            vec!["Admin@Example.com", "ops@example.edu"]
        );
        assert!(parse_recipient_list("bad\r\nBcc: evil@x.com").is_err());
        assert!(parse_recipient_list("not-an-email").is_err());
        assert!(is_valid_email_address("root@localhost"));
    }
}
