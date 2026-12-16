use super::config::{is_valid_email_address, AlertTransportConfig};
use super::http::HttpEmailTransport;
use super::sendmail::SendmailTransport;
use super::smtp::SmtpTransport;
use super::{local_hostname_label, redact_sensitive_text, sanitize_single_line};
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertDeliveryErrorKind {
    AuthenticationFailed,
    PortBlockedOrUnreachable,
    SoftBounceOrTransient,
    HardRejection,
    TlsError,
    MailerUnavailable,
    ConfigurationInvalid,
}

impl AlertDeliveryErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthenticationFailed => "authentication_failed",
            Self::PortBlockedOrUnreachable => "port_blocked_or_unreachable",
            Self::SoftBounceOrTransient => "soft_bounce_or_transient",
            Self::HardRejection => "hard_rejection",
            Self::TlsError => "tls_error",
            Self::MailerUnavailable => "mailer_unavailable",
            Self::ConfigurationInvalid => "configuration_invalid",
        }
    }

    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::SoftBounceOrTransient | Self::PortBlockedOrUnreachable
        )
    }
}

#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub struct AlertDeliveryError {
    pub kind: AlertDeliveryErrorKind,
    pub message: String,
    pub hint: Option<String>,
}

impl AlertDeliveryError {
    pub fn new(
        kind: AlertDeliveryErrorKind,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            kind,
            message: redact_sensitive_text(&message.into()),
            hint: hint.map(|h| redact_sensitive_text(&h)),
        }
    }

    pub fn friendly_summary(&self) -> String {
        match &self.hint {
            Some(h) if !h.is_empty() => format!("{} — Hint: {}", self.message, h),
            _ => self.message.clone(),
        }
    }

    pub fn is_retryable(&self) -> bool {
        self.kind.is_retryable()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertEmailMessage {
    pub from_address: String,
    pub from_name: Option<String>,
    pub to: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub body_html: Option<String>,
    pub message_id: String,
}

impl AlertEmailMessage {
    pub fn new(
        from_address: impl Into<String>,
        from_name: Option<String>,
        to: Vec<String>,
        subject: impl Into<String>,
        body_text: impl Into<String>,
    ) -> Self {
        let from_addr = from_address.into().trim().to_string();
        let domain = from_addr
            .split_once('@')
            .map(|(_, d)| d.to_string())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(local_hostname_label);
        let msg_id = format!("<openboxsync-{}@{domain}>", Uuid::new_v4());
        Self {
            from_address: from_addr,
            from_name: from_name
                .map(|n| sanitize_single_line(&n, 80))
                .filter(|n| !n.is_empty()),
            to,
            subject: sanitize_single_line(&subject.into(), 240),
            body_text: redact_sensitive_text(&body_text.into()),
            body_html: None,
            message_id: msg_id,
        }
    }

    /// Attaches an HTML alternative body (scrubbed for secrets) so mail clients render rich tables
    /// while preserving `body_text` as the plain-text fallback.
    pub fn with_html(mut self, html: impl Into<String>) -> Self {
        let scrubbed = redact_sensitive_text(&html.into());
        if !scrubbed.trim().is_empty() {
            self.body_html = Some(scrubbed);
        }
        self
    }

    /// Formats a strictly header-injection-safe RFC 5322 plain-text message with `\r\n` line endings.
    pub fn render_rfc5322(&self) -> Result<String, AlertDeliveryError> {
        if !is_valid_email_address(&self.from_address) {
            return Err(AlertDeliveryError::new(
                AlertDeliveryErrorKind::ConfigurationInvalid,
                format!("invalid sender email address `{}`", self.from_address),
                None,
            ));
        }
        if self.to.is_empty() {
            return Err(AlertDeliveryError::new(
                AlertDeliveryErrorKind::ConfigurationInvalid,
                "email has no recipients",
                None,
            ));
        }
        for recip in &self.to {
            if !is_valid_email_address(recip) {
                return Err(AlertDeliveryError::new(
                    AlertDeliveryErrorKind::ConfigurationInvalid,
                    format!("invalid recipient email address `{recip}`"),
                    None,
                ));
            }
        }

        let from_header = match &self.from_name {
            Some(name) => {
                let escaped = sanitize_single_line(name, 80)
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"");
                format!("\"{escaped}\" <{}>", self.from_address)
            }
            None => format!("<{}>", self.from_address),
        };
        let to_header = self
            .to
            .iter()
            .map(|r| format!("<{}>", r.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let date_header = Utc::now().to_rfc2822();
        let subject_header = sanitize_single_line(&self.subject, 240);
        let msg_id_header = sanitize_single_line(&self.message_id, 160);

        let normalize_crlf = |raw: &str| -> String {
            let mut out = String::with_capacity(raw.len() + 32);
            for line in raw.replace("\r\n", "\n").split('\n') {
                out.push_str(line.trim_end_matches('\r'));
                out.push_str("\r\n");
            }
            out
        };
        let normalized_body = normalize_crlf(&self.body_text);

        if let Some(ref raw_html) = self.body_html {
            let boundary = format!("openboxsync-alt-{}", Uuid::new_v4().simple());
            let normalized_html = normalize_crlf(raw_html);
            return Ok(format!(
                "From: {from_header}\r\n\
                 To: {to_header}\r\n\
                 Date: {date_header}\r\n\
                 Message-ID: {msg_id_header}\r\n\
                 Subject: {subject_header}\r\n\
                 MIME-Version: 1.0\r\n\
                 Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\
                 Auto-Submitted: auto-generated\r\n\
                 X-Auto-Response-Suppress: All\r\n\
                 \r\n\
                 --{boundary}\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 Content-Transfer-Encoding: 8bit\r\n\
                 \r\n\
                 {normalized_body}\r\n\
                 --{boundary}\r\n\
                 Content-Type: text/html; charset=utf-8\r\n\
                 Content-Transfer-Encoding: 8bit\r\n\
                 \r\n\
                 {normalized_html}\r\n\
                 --{boundary}--\r\n"
            ));
        }

        Ok(format!(
            "From: {from_header}\r\n\
             To: {to_header}\r\n\
             Date: {date_header}\r\n\
             Message-ID: {msg_id_header}\r\n\
             Subject: {subject_header}\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 8bit\r\n\
             Auto-Submitted: auto-generated\r\n\
             X-Auto-Response-Suppress: All\r\n\
             \r\n\
             {normalized_body}"
        ))
    }
}

#[async_trait]
pub trait AlertEmailTransport: Send + Sync {
    fn kind_label(&self) -> &'static str;
    async fn send_email(&self, message: &AlertEmailMessage) -> Result<(), AlertDeliveryError>;
}

/// Builds the configured Box-independent async email transport.
pub fn build_transport(
    config: &AlertTransportConfig,
) -> Result<Arc<dyn AlertEmailTransport>, AlertDeliveryError> {
    match config {
        AlertTransportConfig::Smtp(smtp_cfg) => Ok(Arc::new(SmtpTransport::new(smtp_cfg.clone())?)),
        AlertTransportConfig::HttpApi(http_cfg) => {
            Ok(Arc::new(HttpEmailTransport::new(http_cfg.clone())?))
        }
        AlertTransportConfig::Sendmail(sm_cfg) => {
            Ok(Arc::new(SendmailTransport::new(sm_cfg.clone())))
        }
    }
}
