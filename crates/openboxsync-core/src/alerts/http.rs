use super::config::{HttpEmailConfig, HttpEmailProvider};
use super::local_hostname_label;
use super::transport::{
    AlertDeliveryError, AlertDeliveryErrorKind, AlertEmailMessage, AlertEmailTransport,
};
use async_trait::async_trait;
use chrono::{SecondsFormat, Utc};
use reqwest::header::{HeaderName, HeaderValue};
use std::time::Duration;

const HTTP_EMAIL_TIMEOUT: Duration = Duration::from_secs(20);

/// Async HTTPS Email API / Webhook transport over port `443` (`reqwest` + `rustls`),
/// built for servers, VMs, and HPC clusters where outbound SMTP ports (`25`/`465`/`587`) are blocked.
pub struct HttpEmailTransport {
    config: HttpEmailConfig,
    client: reqwest::Client,
}

impl HttpEmailTransport {
    pub fn new(config: HttpEmailConfig) -> Result<Self, AlertDeliveryError> {
        let client = reqwest::Client::builder()
            .timeout(HTTP_EMAIL_TIMEOUT)
            .user_agent(format!("OpenBoxSync/{}", crate::APP_VERSION))
            .build()
            .map_err(|e| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::ConfigurationInvalid,
                    format!("failed to build HTTPS email client: {e}"),
                    None,
                )
            })?;
        Ok(Self { config, client })
    }

    fn resolved_endpoint(&self) -> Result<String, AlertDeliveryError> {
        self.config
            .endpoint_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.config.provider.default_endpoint_url())
            .map(str::to_string)
            .ok_or_else(|| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::ConfigurationInvalid,
                    format!(
                        "no endpoint URL configured for HTTPS email provider `{}`",
                        self.config.provider.as_str()
                    ),
                    None,
                )
            })
    }

    fn require_api_key(&self) -> Result<&str, AlertDeliveryError> {
        self.config
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::ConfigurationInvalid,
                    format!("API key is missing for {}", self.config.provider.label()),
                    None,
                )
            })
    }
}

#[async_trait]
impl AlertEmailTransport for HttpEmailTransport {
    fn kind_label(&self) -> &'static str {
        "http_api"
    }

    async fn send_email(&self, message: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
        let endpoint = self.resolved_endpoint()?;
        let from_display = match &message.from_name {
            Some(name) if !name.is_empty() => format!("{} <{}>", name, message.from_address),
            _ => message.from_address.clone(),
        };

        let request = match self.config.provider {
            HttpEmailProvider::Resend => {
                let api_key = self.require_api_key()?;
                let mut payload = serde_json::json!({
                    "from": from_display,
                    "to": message.to,
                    "subject": message.subject,
                    "text": message.body_text,
                });
                if let (Some(html), Some(obj)) = (&message.body_html, payload.as_object_mut()) {
                    obj.insert("html".to_string(), serde_json::Value::String(html.clone()));
                }
                self.client
                    .post(&endpoint)
                    .bearer_auth(api_key)
                    .json(&payload)
            }
            HttpEmailProvider::Mailgun => {
                let api_key = self.require_api_key()?;
                let to_csv = message.to.join(",");
                let mut form: Vec<(&str, &str)> = vec![
                    ("from", from_display.as_str()),
                    ("to", to_csv.as_str()),
                    ("subject", message.subject.as_str()),
                    ("text", message.body_text.as_str()),
                ];
                if let Some(ref html) = message.body_html {
                    form.push(("html", html.as_str()));
                }
                self.client
                    .post(&endpoint)
                    .basic_auth("api", Some(api_key))
                    .form(&form)
            }
            HttpEmailProvider::Postmark => {
                let api_key = self.require_api_key()?;
                let mut payload = serde_json::json!({
                    "From": from_display,
                    "To": message.to.join(","),
                    "Subject": message.subject,
                    "TextBody": message.body_text,
                });
                if let (Some(html), Some(obj)) = (&message.body_html, payload.as_object_mut()) {
                    obj.insert(
                        "HtmlBody".to_string(),
                        serde_json::Value::String(html.clone()),
                    );
                }
                self.client
                    .post(&endpoint)
                    .header("X-Postmark-Server-Token", api_key)
                    .header("Accept", "application/json")
                    .json(&payload)
            }
            HttpEmailProvider::SendGrid => {
                let api_key = self.require_api_key()?;
                let to_objs: Vec<_> = message
                    .to
                    .iter()
                    .map(|e| serde_json::json!({ "email": e }))
                    .collect();
                let from_obj = match &message.from_name {
                    Some(name) if !name.is_empty() => serde_json::json!({
                        "email": message.from_address,
                        "name": name,
                    }),
                    _ => serde_json::json!({ "email": message.from_address }),
                };
                let mut content = vec![serde_json::json!({
                    "type": "text/plain",
                    "value": message.body_text,
                })];
                if let Some(ref html) = message.body_html {
                    content.push(serde_json::json!({
                        "type": "text/html",
                        "value": html,
                    }));
                }
                let payload = serde_json::json!({
                    "personalizations": [{ "to": to_objs }],
                    "from": from_obj,
                    "subject": message.subject,
                    "content": content,
                });
                self.client
                    .post(&endpoint)
                    .bearer_auth(api_key)
                    .json(&payload)
            }
            HttpEmailProvider::Brevo => {
                let api_key = self.require_api_key()?;
                let to_objs: Vec<_> = message
                    .to
                    .iter()
                    .map(|e| serde_json::json!({ "email": e }))
                    .collect();
                let sender_obj = match &message.from_name {
                    Some(name) if !name.is_empty() => serde_json::json!({
                        "email": message.from_address,
                        "name": name,
                    }),
                    _ => serde_json::json!({ "email": message.from_address }),
                };
                let mut payload = serde_json::json!({
                    "sender": sender_obj,
                    "to": to_objs,
                    "subject": message.subject,
                    "textContent": message.body_text,
                });
                if let (Some(html), Some(obj)) = (&message.body_html, payload.as_object_mut()) {
                    obj.insert(
                        "htmlContent".to_string(),
                        serde_json::Value::String(html.clone()),
                    );
                }
                self.client
                    .post(&endpoint)
                    .header("api-key", api_key)
                    .header("Accept", "application/json")
                    .json(&payload)
            }
            HttpEmailProvider::GenericWebhook => {
                let mut payload = serde_json::json!({
                    "event": "openboxsync_alert",
                    "app": crate::APP_NAME,
                    "version": crate::APP_VERSION,
                    "host": local_hostname_label(),
                    "from": message.from_address,
                    "from_name": message.from_name,
                    "to": message.to,
                    "subject": message.subject,
                    "text": message.body_text,
                    "message_id": message.message_id,
                    "timestamp": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                });
                if let (Some(html), Some(obj)) = (&message.body_html, payload.as_object_mut()) {
                    obj.insert("html".to_string(), serde_json::Value::String(html.clone()));
                }
                let mut builder = self.client.post(&endpoint).json(&payload);
                if let Some(api_key) = self
                    .config
                    .api_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|k| !k.is_empty())
                {
                    if self
                        .config
                        .auth_header_name
                        .as_deref()
                        .is_none_or(|n| n.trim().is_empty())
                    {
                        builder = builder.bearer_auth(api_key);
                    }
                }
                if let (Some(h_name), Some(h_val)) = (
                    self.config
                        .auth_header_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    self.config
                        .auth_header_value
                        .as_deref()
                        .filter(|s| !s.is_empty()),
                ) {
                    let parsed_name = HeaderName::from_bytes(h_name.as_bytes()).map_err(|_| {
                        AlertDeliveryError::new(
                            AlertDeliveryErrorKind::ConfigurationInvalid,
                            format!("invalid webhook header name `{h_name}`"),
                            None,
                        )
                    })?;
                    let parsed_val = HeaderValue::from_str(h_val).map_err(|_| {
                        AlertDeliveryError::new(
                            AlertDeliveryErrorKind::ConfigurationInvalid,
                            "invalid webhook header value",
                            None,
                        )
                    })?;
                    builder = builder.header(parsed_name, parsed_val);
                }
                builder
            }
        };

        let resp = request.send().await.map_err(|err| {
            AlertDeliveryError::new(
                AlertDeliveryErrorKind::SoftBounceOrTransient,
                format!(
                    "HTTPS Email API ({}) request failed: {err}",
                    self.config.provider.as_str()
                ),
                Some(
                    "Check outbound HTTPS (port 443) connectivity and the API endpoint URL."
                        .to_string(),
                ),
            )
        })?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let body_snippet = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect::<String>();

        let code = status.as_u16();
        let (kind, hint) = match code {
            401 | 403 => (
                AlertDeliveryErrorKind::AuthenticationFailed,
                Some(format!(
                    "{} rejected the API key or sender permissions (HTTP {code}). Verify your API key and verified sender domain.",
                    self.config.provider.label()
                )),
            ),
            429 | 500..=599 => (
                AlertDeliveryErrorKind::SoftBounceOrTransient,
                Some("Temporary provider error or rate limit; OpenBoxSync will retry automatically.".to_string()),
            ),
            _ => (
                AlertDeliveryErrorKind::HardRejection,
                Some("Verify the sender (`From`) domain, recipient email(s), and provider URL.".to_string()),
            ),
        };

        Err(AlertDeliveryError::new(
            kind,
            format!(
                "HTTPS Email API ({}) returned HTTP {code}: {}",
                self.config.provider.as_str(),
                body_snippet.trim()
            ),
            hint,
        ))
    }
}
