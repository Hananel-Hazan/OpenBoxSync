pub mod box_cli;
pub mod oauth2;
pub mod probe;
pub mod server_auth;
pub mod sign_in;
pub mod token_cache;

use crate::auth::oauth2::{
    sanitize_oauth_input, OAuth2ClientConfig, DEFAULT_AUTHORIZE_URL, DEFAULT_REDIRECT_URI,
    DEFAULT_TOKEN_URL,
};
use crate::auth::server_auth::{CcgConfig, JwtServerConfig};
use crate::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use crate::paths::{write_file_atomic_0600, AppPaths};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use url::Url;

pub(crate) const TOKEN_HTTP_MAX_RETRIES: usize = 4;
pub(crate) const DEFAULT_TOKEN_RETRY_BASE_DELAY: Duration = Duration::from_millis(500);
pub(crate) const STILL_VALID_FALLBACK_MIN_SECS: i64 = 15;
const MAX_TOKEN_RETRY_DELAY: Duration = Duration::from_secs(30);

#[inline]
pub(crate) fn is_transient_token_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

fn parse_token_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    let secs: u64 = raw.trim().parse().ok()?;
    Some(Duration::from_secs(secs.max(1)).min(MAX_TOKEN_RETRY_DELAY))
}

fn compute_token_retry_delay(
    base_delay: Duration,
    attempt: usize,
    retry_after: Option<Duration>,
) -> Duration {
    let base = retry_after.unwrap_or_else(|| {
        let shift = (attempt as u32).min(5);
        let scaled = base_delay.saturating_mul(1u32 << shift);
        scaled.min(Duration::from_secs(15))
    });
    let max_jitter_ms = (base.as_millis() as u64 / 4).clamp(1, 500);
    let jitter_ms = rand::Rng::gen_range(&mut rand::thread_rng(), 0..=max_jitter_ms);
    (base + Duration::from_millis(jitter_ms)).min(MAX_TOKEN_RETRY_DELAY)
}

pub(crate) fn proactive_refresh_cooldown(base_delay: Duration) -> Duration {
    base_delay
        .saturating_mul(30)
        .clamp(Duration::from_millis(50), Duration::from_secs(15))
}

pub(crate) fn expired_refresh_cooldown(base_delay: Duration) -> Duration {
    base_delay
        .saturating_mul(4)
        .clamp(Duration::from_millis(20), Duration::from_secs(3))
}

fn is_answer_of_box(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .is_ok_and(|answer| answer.get("error").is_some() || answer.get("code").is_some())
}

/// Reads the answer to a token request. A page instead of a token did not come from Box.
pub(crate) fn parse_token_answer<T: serde::de::DeserializeOwned>(
    body: &str,
) -> Result<T, AuthError> {
    serde_json::from_str(body)
        .map_err(|err| AuthError::Http(format!("unexpected answer to a token request: {err}")))
}

/// Whether the text of a failed command says that Box could not be reached.
fn says_box_is_unreachable(text: &str) -> bool {
    const SIGNS: &[&str] = &[
        "enotfound",
        "eai_again",
        "econnrefused",
        "econnreset",
        "econnaborted",
        "etimedout",
        "enetunreach",
        "enetdown",
        "ehostunreach",
        "ehostdown",
        "epipe",
        "socket hang up",
        "getaddrinfo",
        "network is unreachable",
        "network unreachable",
        "network is down",
        "network error",
        "network timeout",
        "timed out",
        "timeout",
        "service unavailable",
        "bad gateway",
        "internal server error",
        "too many requests",
    ];
    let text = text.to_ascii_lowercase();
    SIGNS.iter().any(|sign| text.contains(sign))
}

/// Posts a form-encoded Box OAuth/CCG/JWT token request with bounded exponential backoff,
/// `Retry-After` awareness, and zero secret logging on transient `408`/`429`/`5xx`/transport
/// failures. Permanent client/credential errors (`400`, `401`, `403`) fail fast without retry.
pub(crate) async fn post_token_form_with_retry<F>(
    http: &reqwest::Client,
    token_url: &str,
    provider_label: &'static str,
    base_retry_delay: Duration,
    mut build_form: F,
    format_error: fn(&str) -> String,
) -> Result<String, AuthError>
where
    F: FnMut() -> Result<Vec<(&'static str, String)>, AuthError>,
{
    for attempt in 0..=TOKEN_HTTP_MAX_RETRIES {
        let form = build_form()?;
        let resp = match http.post(token_url).form(&form).send().await {
            Ok(r) => r,
            Err(err) => {
                let transient_net =
                    err.is_timeout() || err.is_connect() || err.is_request() || err.is_body();
                if transient_net && attempt < TOKEN_HTTP_MAX_RETRIES {
                    let delay = compute_token_retry_delay(base_retry_delay, attempt, None);
                    tracing::warn!(
                        provider = provider_label,
                        attempt = attempt + 1,
                        max_retries = TOKEN_HTTP_MAX_RETRIES,
                        delay_ms = delay.as_millis() as u64,
                        "transient Box token transport error; retrying"
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Err(AuthError::Http(err.to_string()));
            }
        };

        let status = resp.status();
        let retry_after = parse_token_retry_after(resp.headers());
        let body = resp
            .text()
            .await
            .map_err(|e| AuthError::Http(e.to_string()))?;

        if status.is_success() {
            return Ok(body);
        }

        let code = status.as_u16();
        if is_transient_token_http_status(code) && attempt < TOKEN_HTTP_MAX_RETRIES {
            let delay = compute_token_retry_delay(base_retry_delay, attempt, retry_after);
            tracing::warn!(
                provider = provider_label,
                status = code,
                attempt = attempt + 1,
                max_retries = TOKEN_HTTP_MAX_RETRIES,
                delay_ms = delay.as_millis() as u64,
                "transient Box token HTTP error; retrying"
            );
            tokio::time::sleep(delay).await;
            continue;
        }

        // Hotel networks and company gateways answer in the name of Box with pages of their own
        // (including HTTP 400 HTML pages). Require Box's JSON error shape on HTTP 400 as well.
        if code != 401 && !is_answer_of_box(&body) {
            return Err(AuthError::Http(format!(
                "unexpected answer to a token request (HTTP {code}): {}",
                format_error(&body)
            )));
        }
        return Err(AuthError::TokenRefreshFailed {
            status: code,
            message: format_error(&body),
        });
    }

    Err(AuthError::Http(
        "token request exhausted retries".to_string(),
    ))
}

pub const GOVCLOUD_BOX_API_BASE_URL: &str = "https://api.box-gov.com";
pub const GOVCLOUD_BOX_UPLOAD_BASE_URL: &str = "https://upload.box-gov.com";
pub const GOVCLOUD_AUTHORIZE_URL: &str = "https://account.box-gov.com/api/oauth2/authorize";
pub const GOVCLOUD_TOKEN_URL: &str = "https://api.box-gov.com/oauth2/token";

pub const STANDARD_DEVELOPER_CONSOLE_URL: &str = "https://app.box.com/developers/console";
pub const GOVCLOUD_DEVELOPER_CONSOLE_URL: &str = "https://app.box-gov.com/developers/console";

/// Box cloud environment preset for OAuth 2.0, REST API, and upload endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoxCloudPreset {
    #[default]
    Standard,
    GovCloud,
    Custom,
}

impl BoxCloudPreset {
    pub fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard Box (box.com)",
            Self::GovCloud => "Box GovCloud (box-gov.com)",
            Self::Custom => "Custom",
        }
    }

    pub fn developer_console_url(self) -> &'static str {
        match self {
            Self::Standard | Self::Custom => STANDARD_DEVELOPER_CONSOLE_URL,
            Self::GovCloud => GOVCLOUD_DEVELOPER_CONSOLE_URL,
        }
    }

    pub fn endpoints(self) -> BoxCloudEndpoints {
        match self {
            Self::Standard | Self::Custom => BoxCloudEndpoints::standard(),
            Self::GovCloud => BoxCloudEndpoints::govcloud(),
        }
    }

    pub fn detect(endpoints: &BoxCloudEndpoints) -> Self {
        let norm = endpoints.normalized();
        if norm == BoxCloudEndpoints::standard() {
            Self::Standard
        } else if norm == BoxCloudEndpoints::govcloud() {
            Self::GovCloud
        } else {
            Self::Custom
        }
    }
}

/// Complete endpoint set for a Box cloud environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxCloudEndpoints {
    pub authorize_url: String,
    pub token_url: String,
    pub api_base_url: String,
    pub upload_base_url: String,
}

impl Default for BoxCloudEndpoints {
    fn default() -> Self {
        Self::standard()
    }
}

impl BoxCloudEndpoints {
    pub fn standard() -> Self {
        Self {
            authorize_url: DEFAULT_AUTHORIZE_URL.to_string(),
            token_url: DEFAULT_TOKEN_URL.to_string(),
            api_base_url: DEFAULT_BOX_API_BASE_URL.to_string(),
            upload_base_url: DEFAULT_BOX_UPLOAD_BASE_URL.to_string(),
        }
    }

    pub fn govcloud() -> Self {
        Self {
            authorize_url: GOVCLOUD_AUTHORIZE_URL.to_string(),
            token_url: GOVCLOUD_TOKEN_URL.to_string(),
            api_base_url: GOVCLOUD_BOX_API_BASE_URL.to_string(),
            upload_base_url: GOVCLOUD_BOX_UPLOAD_BASE_URL.to_string(),
        }
    }

    pub fn normalized(&self) -> Self {
        let trim_url = |raw: &str, fallback: &str| {
            let cleaned = sanitize_oauth_input(raw);
            let trimmed = cleaned.trim_end_matches('/');
            if trimmed.is_empty() {
                fallback.to_string()
            } else {
                trimmed.to_string()
            }
        };
        Self {
            authorize_url: trim_url(&self.authorize_url, DEFAULT_AUTHORIZE_URL),
            token_url: trim_url(&self.token_url, DEFAULT_TOKEN_URL),
            api_base_url: trim_url(&self.api_base_url, DEFAULT_BOX_API_BASE_URL),
            upload_base_url: trim_url(&self.upload_base_url, DEFAULT_BOX_UPLOAD_BASE_URL),
        }
    }
}

/// Persisted authentication mode selection (`native` OAuth2 vs `cli` `@box/cli` bridge)
/// and selected Box cloud endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthModeConfig {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_bin: Option<PathBuf>,
    #[serde(default)]
    pub cloud_preset: BoxCloudPreset,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_base_url: Option<String>,
}

impl AuthModeConfig {
    pub fn native(preset: BoxCloudPreset, endpoints: &BoxCloudEndpoints) -> Self {
        let norm = endpoints.normalized();
        Self {
            mode: "native".to_string(),
            cli_bin: None,
            cloud_preset: preset,
            api_base_url: Some(norm.api_base_url),
            upload_base_url: Some(norm.upload_base_url),
        }
    }

    pub fn cli(cli_bin: PathBuf, preset: BoxCloudPreset, endpoints: &BoxCloudEndpoints) -> Self {
        let norm = endpoints.normalized();
        Self {
            mode: "cli".to_string(),
            cli_bin: Some(cli_bin),
            cloud_preset: preset,
            api_base_url: Some(norm.api_base_url),
            upload_base_url: Some(norm.upload_base_url),
        }
    }

    pub fn ccg(preset: BoxCloudPreset, endpoints: &BoxCloudEndpoints) -> Self {
        let norm = endpoints.normalized();
        Self {
            mode: "ccg".to_string(),
            cli_bin: None,
            cloud_preset: preset,
            api_base_url: Some(norm.api_base_url),
            upload_base_url: Some(norm.upload_base_url),
        }
    }

    pub fn jwt(preset: BoxCloudPreset, endpoints: &BoxCloudEndpoints) -> Self {
        let norm = endpoints.normalized();
        Self {
            mode: "jwt".to_string(),
            cli_bin: None,
            cloud_preset: preset,
            api_base_url: Some(norm.api_base_url),
            upload_base_url: Some(norm.upload_base_url),
        }
    }

    pub fn load(path: &Path) -> Result<Option<Self>, AuthError> {
        match fs::read(path) {
            Ok(raw) => Ok(Some(serde_json::from_slice(&raw)?)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AuthError::Io(e)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_file_atomic_0600(path, &bytes)?;
        Ok(())
    }
}

/// Resolves the effective `(api_base_url, upload_base_url)` for the daemon or CLI:
/// 1. Explicit CLI/test overrides (`!= DEFAULT_BOX_*_BASE_URL`) take highest priority.
/// 2. Otherwise, persisted URLs from `auth_mode.json` or `oauth_client.json` (e.g. GovCloud or Custom) are used.
/// 3. Falls back to Standard Box URLs (`https://api.box.com`, `https://upload.box.com`).
pub fn resolve_configured_api_urls(
    paths: &AppPaths,
    cli_api_base_url: &str,
    cli_upload_base_url: &str,
) -> (String, String) {
    let mut saved_api: Option<String> = None;
    let mut saved_upload: Option<String> = None;

    if let Ok(Some(mode_cfg)) = AuthModeConfig::load(&paths.auth_mode_path()) {
        let preset_defaults = mode_cfg.cloud_preset.endpoints();
        saved_api = mode_cfg
            .api_base_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                (mode_cfg.cloud_preset == BoxCloudPreset::GovCloud)
                    .then_some(preset_defaults.api_base_url)
            });
        saved_upload = mode_cfg
            .upload_base_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                (mode_cfg.cloud_preset == BoxCloudPreset::GovCloud)
                    .then_some(preset_defaults.upload_base_url)
            });
    }

    if (saved_api.is_none() || saved_upload.is_none()) && paths.oauth_client_path().exists() {
        if let Ok(oauth_cfg) = OAuth2ClientConfig::load(&paths.oauth_client_path()) {
            let eps = oauth_cfg.endpoints();
            if saved_api.is_none() {
                saved_api = Some(eps.api_base_url);
            }
            if saved_upload.is_none() {
                saved_upload = Some(eps.upload_base_url);
            }
        }
    }

    if (saved_api.is_none() || saved_upload.is_none()) && paths.ccg_config_path().exists() {
        if let Ok(ccg_cfg) = CcgConfig::load(&paths.ccg_config_path()) {
            let eps = ccg_cfg.endpoints();
            if saved_api.is_none() {
                saved_api = Some(eps.api_base_url);
            }
            if saved_upload.is_none() {
                saved_upload = Some(eps.upload_base_url);
            }
        }
    }

    if (saved_api.is_none() || saved_upload.is_none()) && paths.jwt_config_path().exists() {
        if let Ok(jwt_cfg) = JwtServerConfig::load(&paths.jwt_config_path()) {
            let eps = jwt_cfg.endpoints();
            if saved_api.is_none() {
                saved_api = Some(eps.api_base_url);
            }
            if saved_upload.is_none() {
                saved_upload = Some(eps.upload_base_url);
            }
        }
    }

    let api_trimmed = cli_api_base_url.trim().trim_end_matches('/');
    let effective_api = if !api_trimmed.is_empty() && api_trimmed != DEFAULT_BOX_API_BASE_URL {
        api_trimmed.to_string()
    } else {
        saved_api.unwrap_or_else(|| DEFAULT_BOX_API_BASE_URL.to_string())
    };

    let upload_trimmed = cli_upload_base_url.trim().trim_end_matches('/');
    let effective_upload =
        if !upload_trimmed.is_empty() && upload_trimmed != DEFAULT_BOX_UPLOAD_BASE_URL {
            upload_trimmed.to_string()
        } else {
            saved_upload.unwrap_or_else(|| DEFAULT_BOX_UPLOAD_BASE_URL.to_string())
        };

    (effective_api, effective_upload)
}

/// Plain-English troubleshooting guidance mapped from Box OAuth 2.0 or local listener errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthErrorHint {
    pub title: &'static str,
    pub guidance: String,
}

/// Formats a clear diagnostic message when binding the local loopback OAuth callback port fails.
pub fn format_loopback_bind_error(host: &str, port: u16, err: &std::io::Error) -> String {
    match err.kind() {
        ErrorKind::AddrInUse => format!(
            "failed to bind OAuth callback {host}:{port} (address already in use): \
             another login attempt or local process is already listening on {host}:{port}. \
             Cancel any active login, stop the process using port {port}, or update the Redirect URI port in both Box Developer Console and OpenBoxSync."
        ),
        ErrorKind::PermissionDenied => format!(
            "failed to bind OAuth callback {host}:{port} (permission denied): \
             ports below 1024 require root privileges on Linux; use an unprivileged port such as 53682."
        ),
        ErrorKind::AddrNotAvailable => format!(
            "failed to bind OAuth callback {host}:{port} (address not available): \
             use a local loopback host such as 127.0.0.1 (e.g. {DEFAULT_REDIRECT_URI})."
        ),
        _ => format!("failed to bind OAuth callback {host}:{port}: {err}"),
    }
}

/// Validates a loopback Redirect URI and probes whether its local TCP port can be bound right now.
pub fn probe_loopback_redirect_uri(redirect_uri: &str) -> Result<(String, u16), String> {
    let cleaned = sanitize_oauth_input(redirect_uri);
    let target = if cleaned.is_empty() {
        DEFAULT_REDIRECT_URI
    } else {
        cleaned.as_str()
    };

    let parsed = Url::parse(target).map_err(|e| format!("Invalid Redirect URI `{target}`: {e}"))?;

    if parsed.scheme() != "http" {
        return Err(format!(
            "Loopback Redirect URI must use `http://` (found `{}://`). Local OAuth callback listeners do not use TLS; try `{DEFAULT_REDIRECT_URI}`.",
            parsed.scheme()
        ));
    }

    let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
    if host != "127.0.0.1" && host != "localhost" && host != "::1" {
        return Err(format!(
            "Redirect URI host `{host}` is not a local loopback address (`127.0.0.1` or `localhost`). Use `{DEFAULT_REDIRECT_URI}`."
        ));
    }

    let port = parsed.port().ok_or_else(|| {
        format!(
            "Redirect URI `{target}` does not specify an explicit port (port 80 requires root). Use `{DEFAULT_REDIRECT_URI}`."
        )
    })?;

    let listener = StdTcpListener::bind((host.as_str(), port))
        .map_err(|e| format_loopback_bind_error(&host, port, &e))?;
    let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    drop(listener);
    Ok((host, bound_port))
}

/// Maps raw Box OAuth2, callback, loopback-port, or `@box/cli` error strings into actionable plain-English hints.
pub fn explain_auth_error(raw_error: &str, redirect_uri: &str) -> Option<OAuthErrorHint> {
    let lower = raw_error.to_ascii_lowercase();
    let clean_redirect = {
        let s = sanitize_oauth_input(redirect_uri);
        if s.is_empty() {
            DEFAULT_REDIRECT_URI.to_string()
        } else {
            s
        }
    };

    if lower.contains("redirect_uri_mismatch")
        || lower.contains("redirect uri mismatch")
        || lower.contains("invalid redirect_uri")
        || lower.contains("redirect_uri is invalid")
    {
        return Some(OAuthErrorHint {
            title: "Redirect URI Mismatch (`redirect_uri_mismatch`)",
            guidance: format!(
                "Open Box Developer Console -> your Custom App -> Configuration -> OAuth 2.0 Redirect URIs, \
                 set the URI to `{clean_redirect}` character-for-character (note `http://` and `127.0.0.1` vs `localhost`), \
                 and click 'Save Changes' in the top-right corner of Box before retrying."
            ),
        });
    }

    if lower.contains("invalid_client") || lower.contains("client credentials are invalid") {
        return Some(OAuthErrorHint {
            title: "Invalid Client ID or Client Secret (`invalid_client`)",
            guidance: "Verify both Client ID and Client Secret in Box Developer Console -> Configuration -> OAuth 2.0 Credentials. \
                       Make sure your app was created with 'User Authentication (OAuth 2.0)' (not Server Authentication / JWT / CCG), \
                       and click 'Save Changes' in Box if you recently reset the Client Secret."
                .to_string(),
        });
    }

    if lower.contains("disabled_by_administrator")
        || lower.contains("disabled by your enterprise administrator")
        || lower.contains("disabled by administrator")
        || lower.contains("app_not_authorized")
        || lower.contains("unauthorized_client")
        || lower.contains("restricted_client")
        || lower.contains("blocked by admin")
        || lower.contains("enterprise administrator")
        || (lower.contains("access_denied")
            && (lower.contains("admin")
                || lower.contains("enterprise")
                || lower.contains("disabled")
                || lower.contains("policy")))
    {
        return Some(OAuthErrorHint {
            title: "Custom App Restricted by Enterprise Administrator",
            guidance: "First, in Box Developer Console -> Configuration -> Application Scopes, uncheck admin-only scopes \
                       (such as 'Perform Actions as Users' / `as-user`, 'Manage users', and 'Manage enterprise properties') and click 'Save Changes'. \
                       If your organization blocks all unpublished custom OAuth apps, switch to the '@box/cli Bridge' tab above (`box login -d`), \
                       which authenticates via Box's official first-party CLI app."
                .to_string(),
        });
    }

    if lower.contains("access_denied") {
        return Some(OAuthErrorHint {
            title: "Authorization Denied (`access_denied`)",
            guidance: "Access was declined on the Box consent page or blocked by enterprise policy. \
                       Click 'Grant access to Box' when prompted, ensure admin-only scopes (`as-user`) are unchecked in Box Developer Console, \
                       or try the '@box/cli Bridge' tab (`box login -d`) if your IT admin restricts custom apps."
                .to_string(),
        });
    }

    if lower.contains("address already in use")
        || lower.contains("addrinuse")
        || lower.contains("failed to bind oauth callback")
        || lower.contains("loopback redirect uri must use `http://`")
    {
        return Some(OAuthErrorHint {
            title: "Local Loopback Callback Port Issue",
            guidance: format!(
                "OpenBoxSync could not bind the local callback listener for `{clean_redirect}`. \
                 Cancel any earlier login attempt, check that no other process is listening on that port (click 'Check Port'), \
                 and ensure the Redirect URI starts with `http://127.0.0.1:` (not `https://`)."
            ),
        });
    }

    if lower.contains("invalid_grant") {
        return Some(OAuthErrorHint {
            title: "Expired Authorization Code or Refresh Token (`invalid_grant`)",
            guidance: "Box authorization codes expire after ~30 seconds and refresh tokens are single-use. \
                       Click 'Sign In with Box (Browser)' to complete a fresh sign-in."
                .to_string(),
        });
    }

    if lower.contains("timed out") {
        return Some(OAuthErrorHint {
            title: "Login Timed Out Waiting for Browser Callback",
            guidance: format!(
                "Complete Box SSO and 2FA in your browser within 3 minutes. If Box showed an error page in the browser instead of redirecting back \
                 (for example `Error: redirect_uri_mismatch` or 'Disabled by Administrator'), verify `{clean_redirect}` is saved in Box Developer Console \
                 or switch to the '@box/cli Bridge' tab."
            ),
        });
    }

    if lower.contains("box cli binary not found") {
        return Some(OAuthErrorHint {
            title: "`@box/cli` (`box`) Not Found",
            guidance: "Install the official Box CLI v4.6.0+ (`npm install --global @box/cli@latest` or download a standalone `@box/cli` release) \
                       and verify `box --version` works, provide the full binary path, or use the 'Browser Sign-In (Recommended)' tab (zero Node.js required)."
                .to_string(),
        });
    }

    if lower.contains("minimum supported v4.6.0")
        || lower.contains("does not advertise `-d`")
        || lower.contains("does not advertise `--code`")
        || lower.contains("older than the minimum supported")
    {
        return Some(OAuthErrorHint {
            title: "Outdated `@box/cli` Version (`>= 4.6.0` Required)",
            guidance: format!(
                "OpenBoxSync requires `@box/cli` v4.6.0 or newer (tested up to v{}) for `box login -d` support. \
                 Upgrade with `npm install --global @box/cli@latest` (or `box update` for standalone installs), \
                 or switch to the 'Browser Sign-In (Recommended)' tab.",
                crate::auth::box_cli::TESTED_BOX_CLI_VERSION
            ),
        });
    }

    if lower.contains("all supported `@box/cli` oauth callback ports") {
        return Some(OAuthErrorHint {
            title: "All `@box/cli` Local Callback Ports Busy",
            guidance: "Box's built-in CLI app only accepts callbacks on localhost ports 3000, 3001, 4000, 5000, or 8080, and all five are currently occupied on 127.0.0.1. \
                       Stop one of the local dev servers using those ports and retry, or switch to 'Browser Sign-In (Recommended)' which uses port 53682."
                .to_string(),
        });
    }

    if lower.contains("post-login verification (`box users:get me --json`)")
        || lower.contains("reported an authorization error despite exit 0")
    {
        return Some(OAuthErrorHint {
            title: "`@box/cli` Sign-In Did Not Complete",
            guidance: "The Box CLI exited before storing a verified Box user session (for example if the browser sign-in window was closed, timed out, or enterprise SSO rejected access). \
                       Click 'Sign In with Box CLI' again and finish approving access in your browser until Box confirms completion."
                .to_string(),
        });
    }

    None
}

/// Errors raised during Box authentication, token refresh, or API probing.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("auth configuration missing at {0}")]
    ConfigMissing(PathBuf),

    #[error("not authenticated: {0}")]
    NotAuthenticated(String),

    #[error("token refresh failed (HTTP {status}): {message}")]
    TokenRefreshFailed { status: u16, message: String },

    #[error("HTTP request error: {0}")]
    Http(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid OAuth callback state or missing authorization code")]
    InvalidState,

    #[error("OAuth callback error `{error}`: {}", description.as_deref().unwrap_or("no description"))]
    CallbackError {
        error: String,
        description: Option<String>,
    },

    #[error("OAuth login cancelled by user")]
    LoginCancelled,

    #[error("OAuth login timed out after {0}s waiting for browser callback")]
    LoginTimedOut(u64),

    #[error("Box CLI binary not found at {0}")]
    CliNotFound(PathBuf),

    #[error("Box CLI command failed: {0}")]
    CliFailed(String),

    #[error("invalid URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
}

impl AuthError {
    pub fn user_hint(&self, redirect_uri: &str) -> Option<OAuthErrorHint> {
        explain_auth_error(&self.to_string(), redirect_uri)
    }

    /// Returns `true` when trying again later can help: Box was overloaded (`408`/`429`/`5xx`) or
    /// could not be reached, or something on this computer was in the way (full disk, a lock).
    /// Otherwise the user has to sign in again (`400`/`401`/`403`).
    pub fn is_transient(&self) -> bool {
        match self {
            Self::TokenRefreshFailed { status, .. } => is_transient_token_http_status(*status),
            Self::Http(_) | Self::Io(_) | Self::LoginTimedOut(_) => true,
            Self::CliFailed(text) => says_box_is_unreachable(text),
            _ => false,
        }
    }
}

/// Unified async authentication provider for Box REST v2.0 clients.
#[async_trait]
pub trait AuthProvider: Send + Sync {
    /// Human-readable identifier for this authentication backend.
    fn provider_name(&self) -> &'static str;

    /// Returns a valid Box OAuth access token, refreshing automatically if near expiry.
    async fn access_token(&self) -> Result<String, AuthError>;

    /// Forces an immediate token refresh/rotation and returns the new access token.
    async fn force_refresh(&self) -> Result<String, AuthError>;

    /// Single-flight deduplicated refresh after a `401 Unauthorized` response: if another
    /// concurrent caller already rotated the cached token away from `failed_token`, returns the
    /// newer token immediately without issuing another `/oauth2/token` request.
    async fn force_refresh_if_matches(&self, _failed_token: &str) -> Result<String, AuthError> {
        self.force_refresh().await
    }

    /// Returns true if persisted or cached credentials appear available.
    async fn is_authenticated(&self) -> bool;

    /// Optional Box User ID to impersonate via the `As-User` HTTP header when using an
    /// enterprise-authorized Service Account (`CCG` or `JWT` with `Perform Actions as Users` scope).
    fn as_user_id(&self) -> Option<String> {
        None
    }

    /// Best-effort flush of any rotated tokens kept in memory after a transient disk write error
    /// (called on clean shutdown so rotated single-use refresh tokens are not lost).
    async fn flush_unsaved_tokens(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use tempfile::TempDir;

    #[test]
    fn test_box_cloud_preset_endpoints_and_detection() {
        let std_eps = BoxCloudPreset::Standard.endpoints();
        assert_eq!(std_eps.authorize_url, DEFAULT_AUTHORIZE_URL);
        assert_eq!(std_eps.token_url, DEFAULT_TOKEN_URL);
        assert_eq!(std_eps.api_base_url, DEFAULT_BOX_API_BASE_URL);
        assert_eq!(std_eps.upload_base_url, DEFAULT_BOX_UPLOAD_BASE_URL);
        assert_eq!(BoxCloudPreset::detect(&std_eps), BoxCloudPreset::Standard);
        assert_eq!(
            BoxCloudPreset::Standard.developer_console_url(),
            "https://app.box.com/developers/console"
        );

        let gov_eps = BoxCloudPreset::GovCloud.endpoints();
        assert_eq!(
            gov_eps.authorize_url,
            "https://account.box-gov.com/api/oauth2/authorize"
        );
        assert_eq!(gov_eps.token_url, "https://api.box-gov.com/oauth2/token");
        assert_eq!(gov_eps.api_base_url, "https://api.box-gov.com");
        assert_eq!(gov_eps.upload_base_url, "https://upload.box-gov.com");
        assert_eq!(BoxCloudPreset::detect(&gov_eps), BoxCloudPreset::GovCloud);
        assert_eq!(
            BoxCloudPreset::GovCloud.developer_console_url(),
            "https://app.box-gov.com/developers/console"
        );

        let mut custom_eps = std_eps;
        custom_eps.api_base_url = "https://api.ent.box.com/".to_string();
        assert_eq!(BoxCloudPreset::detect(&custom_eps), BoxCloudPreset::Custom);
        assert_eq!(
            custom_eps.normalized().api_base_url,
            "https://api.ent.box.com"
        );
    }

    #[test]
    fn test_resolve_configured_api_urls_respects_override_and_saved_govcloud() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();

        // 1. Unconfigured defaults -> Standard Box
        assert_eq!(
            resolve_configured_api_urls(
                &paths,
                DEFAULT_BOX_API_BASE_URL,
                DEFAULT_BOX_UPLOAD_BASE_URL
            ),
            (
                DEFAULT_BOX_API_BASE_URL.to_string(),
                DEFAULT_BOX_UPLOAD_BASE_URL.to_string()
            )
        );

        // 2. Saved GovCloud in auth_mode.json -> returns GovCloud URLs when CLI uses defaults
        AuthModeConfig::native(
            BoxCloudPreset::GovCloud,
            &BoxCloudPreset::GovCloud.endpoints(),
        )
        .save(&paths.auth_mode_path())
        .unwrap();
        assert_eq!(
            resolve_configured_api_urls(
                &paths,
                DEFAULT_BOX_API_BASE_URL,
                DEFAULT_BOX_UPLOAD_BASE_URL
            ),
            (
                GOVCLOUD_BOX_API_BASE_URL.to_string(),
                GOVCLOUD_BOX_UPLOAD_BASE_URL.to_string()
            )
        );

        // 3. Explicit CLI/test wiremock override wins over saved GovCloud
        assert_eq!(
            resolve_configured_api_urls(
                &paths,
                "http://127.0.0.1:19999/",
                "http://127.0.0.1:29999/"
            ),
            (
                "http://127.0.0.1:19999".to_string(),
                "http://127.0.0.1:29999".to_string()
            )
        );
    }

    #[test]
    fn test_explain_auth_error_covers_redirect_mismatch_invalid_client_and_admin_disabled() {
        let redirect = "http://127.0.0.1:53682/callback";

        let h_mismatch = explain_auth_error(
            "OAuth callback error `redirect_uri_mismatch`: The redirect URI does not match",
            redirect,
        )
        .expect("expected redirect_uri_mismatch hint");
        assert!(h_mismatch.title.contains("Redirect URI Mismatch"));
        assert!(h_mismatch.guidance.contains(redirect));
        assert!(h_mismatch.guidance.contains("Save Changes"));

        let h_client = explain_auth_error(
            "token refresh failed (HTTP 400): invalid_client: The client credentials are invalid",
            redirect,
        )
        .expect("expected invalid_client hint");
        assert!(h_client.title.contains("Invalid Client ID"));
        assert!(h_client
            .guidance
            .contains("User Authentication (OAuth 2.0)"));

        let h_admin = explain_auth_error(
            "OAuth callback error `unauthorized_client`: This app is disabled by your enterprise administrator",
            redirect,
        )
        .expect("expected admin-disabled hint");
        assert!(h_admin.title.contains("Enterprise Administrator"));
        assert!(h_admin.guidance.contains("@box/cli"));
        assert!(h_admin.guidance.contains("as-user"));

        let h_port = explain_auth_error(
            "failed to bind OAuth callback 127.0.0.1:53682 (address already in use)",
            redirect,
        )
        .expect("expected port-in-use hint");
        assert!(h_port.title.contains("Port"));

        let h_cli_old = explain_auth_error(
            "Box CLI command failed: Installed `@box/cli` v4.5.0 is older than the minimum supported v4.6.0",
            redirect,
        )
        .expect("expected outdated @box/cli hint");
        assert!(h_cli_old.title.contains("Outdated `@box/cli`"));
        assert!(h_cli_old
            .guidance
            .contains("npm install --global @box/cli@latest"));

        let h_cli_ports = explain_auth_error(
            "all supported `@box/cli` OAuth callback ports (3000, 3001, 4000, 5000, 8080) are currently in use",
            redirect,
        )
        .expect("expected @box/cli busy ports hint");
        assert!(h_cli_ports.title.contains("Callback Ports Busy"));

        let h_cli_post = explain_auth_error(
            "post-login verification (`box users:get me --json`) failed after `box login` exited 0",
            redirect,
        )
        .expect("expected post-login verification hint");
        assert!(h_cli_post.title.contains("Did Not Complete"));

        assert!(explain_auth_error("completely unrelated custom string", redirect).is_none());
    }

    #[test]
    fn test_probe_loopback_redirect_uri_detects_in_use_and_bad_scheme() {
        // Bad scheme (https instead of http)
        let https_err =
            probe_loopback_redirect_uri("https://127.0.0.1:53682/callback").unwrap_err();
        assert!(https_err.contains("must use `http://`"));

        // Non-loopback host
        let remote_err =
            probe_loopback_redirect_uri("http://example.com:53682/callback").unwrap_err();
        assert!(remote_err.contains("not a local loopback"));

        // Held port -> AddrInUse diagnostic
        let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let in_use_err =
            probe_loopback_redirect_uri(&format!(" \"http://127.0.0.1:{port}/callback\" "))
                .unwrap_err();
        assert!(in_use_err.contains("address already in use"));
        assert!(in_use_err.contains(&port.to_string()));
        drop(held);

        // Available loopback port -> succeeds cleanly without ephemeral port race
        let (host, ok_port) = probe_loopback_redirect_uri("http://127.0.0.1:0/callback").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert!(ok_port > 0);
    }
}
