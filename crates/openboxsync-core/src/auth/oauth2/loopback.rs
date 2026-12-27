//! Loopback HTTP redirect server and manual authorization code/URL parser for native Box OAuth2.
//!
//! Handles browser TCP preconnects concurrently via a bounded [`tokio::task::JoinSet`] so idle
//! speculative connections from Chrome/Firefox never stall the real `/callback` redirect.

use super::{sanitize_oauth_input, StoredOAuth2Tokens, DEFAULT_REDIRECT_URI};
use crate::auth::AuthError;
use std::io::ErrorKind;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use url::Url;

/// How long an idle accepted loopback TCP connection may stay silent before timing out.
const SILENT_BROWSER_CONNECTION: Duration = Duration::from_secs(2);
const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_LOOPBACK_CONNS: usize = 32;

pub(super) struct LoopbackCallbackResult {
    pub(super) stream: TcpStream,
    pub(super) auth_code: String,
}

async fn read_loopback_request(mut stream: TcpStream) -> Option<(TcpStream, String)> {
    let mut buf = vec![0u8; MAX_CALLBACK_REQUEST_BYTES];
    let n = tokio::time::timeout(SILENT_BROWSER_CONNECTION, stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_str.lines().next().unwrap_or_default();
    let raw_target = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    Some((stream, raw_target))
}

/// Accepts loopback HTTP connections concurrently, returning the first valid OAuth callback
/// targeting `expected_path` while immediately releasing `listener` on completion, error,
/// timeout, or cancellation.
pub(super) async fn accept_loopback_callback(
    listener: TcpListener,
    expected_state: &str,
    expected_path: &str,
    timeout: Duration,
    mut cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<LoopbackCallbackResult, AuthError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let timeout_secs = timeout.as_secs().max(1);
    let mut readers: JoinSet<Option<(TcpStream, String)>> = JoinSet::new();

    loop {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            readers.abort_all();
            drop(listener);
            return Err(AuthError::LoginCancelled);
        }

        let (mut stream, raw_target) = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel_rx) => {
                readers.abort_all();
                drop(listener);
                return Err(AuthError::LoginCancelled);
            }
            _ = tokio::time::sleep_until(deadline) => {
                readers.abort_all();
                drop(listener);
                return Err(AuthError::LoginTimedOut(timeout_secs));
            }
            Some(joined) = readers.join_next(), if !readers.is_empty() => {
                match joined {
                    Ok(Some(req)) => req,
                    _ => continue,
                }
            }
            accept_res = listener.accept(), if readers.len() < MAX_CONCURRENT_LOOPBACK_CONNS => {
                let (stream, _) = accept_res?;
                readers.spawn(read_loopback_request(stream));
                continue;
            }
        };

        let parsed = match Url::parse(&format!("http://localhost{raw_target}")) {
            Ok(url) => url,
            Err(_) => {
                send_http_html(
                    &mut stream,
                    "400 Bad Request",
                    "Bad Request",
                    "Malformed callback request.",
                )
                .await;
                continue;
            }
        };

        if parsed.path() != expected_path {
            send_http_html(
                &mut stream,
                "404 Not Found",
                "Not Found",
                "Unexpected path.",
            )
            .await;
            continue;
        }

        // Release the listening socket and abort any remaining silent preconnect sockets immediately.
        readers.abort_all();
        drop(listener);

        let mut code: Option<String> = None;
        let mut state: Option<String> = None;
        let mut error: Option<String> = None;
        let mut error_description: Option<String> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => error = Some(v.into_owned()),
                "error_description" => error_description = Some(v.into_owned()),
                _ => {}
            }
        }

        if let Some(err) = error {
            send_http_html(
                &mut stream,
                "400 Bad Request",
                "Box OAuth2 Authorization Error",
                "Authorization failed. You may close this tab and check the CLI output.",
            )
            .await;
            return Err(AuthError::CallbackError {
                error: err,
                description: error_description,
            });
        }

        let (Some(auth_code), Some(got_state)) = (code, state) else {
            send_http_html(
                &mut stream,
                "400 Bad Request",
                "Invalid OAuth Callback",
                "Missing code or state parameter.",
            )
            .await;
            return Err(AuthError::InvalidState);
        };

        if got_state != expected_state {
            send_http_html(
                &mut stream,
                "400 Bad Request",
                "Invalid OAuth State",
                "CSRF state mismatch.",
            )
            .await;
            return Err(AuthError::InvalidState);
        }

        return Ok(LoopbackCallbackResult { stream, auth_code });
    }
}

impl super::NativeOAuth2Provider {
    /// Accepts the loopback HTTP redirect on `listener`, validates `expected_state`,
    /// exchanges the authorization code for tokens, and saves them with `0600` permissions.
    ///
    /// Aborts and drops `listener` immediately (releasing the loopback port) if `timeout`
    /// elapses or `cancel_rx` signals `true` / closes.
    pub async fn login_with_listener(
        &self,
        listener: TcpListener,
        expected_state: &str,
        expected_path: &str,
        timeout: Duration,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<StoredOAuth2Tokens, AuthError> {
        let mut cb =
            accept_loopback_callback(listener, expected_state, expected_path, timeout, cancel_rx)
                .await?;
        let token_params = [
            ("grant_type", "authorization_code"),
            ("code", cb.auth_code.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
            ("redirect_uri", self.config.redirect_uri.as_str()),
        ];

        match self.post_token_form(&token_params).await {
            Ok(tokens) => {
                self.adopt_new_sign_in(&tokens).await?;
                send_http_html(
                    &mut cb.stream,
                    "200 OK",
                    "OpenBoxSync Connected to Box",
                    "Sign-in succeeded! You can close this browser tab and return to OpenBoxSync.",
                )
                .await;
                Ok(tokens)
            }
            Err(err) => {
                send_http_html(
                    &mut cb.stream,
                    "500 Internal Server Error",
                    "Token Exchange Failed",
                    "Could not exchange authorization code for Box tokens. Check CLI/daemon logs.",
                )
                .await;
                Err(err)
            }
        }
    }
}

/// Parses and validates the loopback `(host, port, path)` from a Box OAuth 2.0 Redirect URI.
pub fn parse_loopback_callback_target(
    redirect_uri: &str,
) -> Result<(String, u16, String), AuthError> {
    let cleaned = sanitize_oauth_input(redirect_uri);
    let target = if cleaned.is_empty() {
        DEFAULT_REDIRECT_URI
    } else {
        cleaned.as_str()
    };
    let redirect = Url::parse(target)?;
    if redirect.scheme() != "http" {
        return Err(AuthError::Io(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "Loopback Redirect URI must use `http://` (found `{}://`); try `{DEFAULT_REDIRECT_URI}`",
                redirect.scheme()
            ),
        )));
    }
    let host = redirect.host_str().unwrap_or("127.0.0.1").to_string();
    let port = redirect.port_or_known_default().unwrap_or(53682);
    let expected_path = redirect.path().to_string();
    Ok((host, port, expected_path))
}

/// Extracts and validates an OAuth 2.0 authorization `code` from a pasted browser redirect URL
/// (e.g. `http://127.0.0.1:53682/callback?code=ABC&state=XYZ`), a query fragment (`?code=...`),
/// or a bare authorization code string.
///
/// If the pasted input contains a `state=` query parameter and `expected_state` is provided,
/// CSRF `state` equality is strictly enforced.
pub fn parse_manual_authorization_input(
    raw_input: &str,
    expected_state: Option<&str>,
) -> Result<String, AuthError> {
    let cleaned = sanitize_oauth_input(raw_input);
    if cleaned.is_empty() {
        return Err(AuthError::InvalidState);
    }

    let as_url = if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        Some(Url::parse(&cleaned)?)
    } else if cleaned.starts_with("/callback?")
        || cleaned.starts_with('?')
        || cleaned.contains("code=")
        || cleaned.contains("error=")
    {
        let q = cleaned
            .trim_start_matches('/')
            .trim_start_matches("callback");
        let q_with_mark = if q.starts_with('?') {
            q.to_string()
        } else {
            format!("?{q}")
        };
        Some(Url::parse(&format!(
            "http://127.0.0.1/callback{q_with_mark}"
        ))?)
    } else {
        None
    };

    if let Some(parsed) = as_url {
        let mut code: Option<String> = None;
        let mut state: Option<String> = None;
        let mut error: Option<String> = None;
        let mut error_description: Option<String> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => error = Some(v.into_owned()),
                "error_description" => error_description = Some(v.into_owned()),
                _ => {}
            }
        }

        if let Some(err) = error {
            return Err(AuthError::CallbackError {
                error: err,
                description: error_description,
            });
        }

        if let Some(exp) = expected_state.filter(|s| !s.is_empty()) {
            if let Some(ref got) = state {
                if got != exp {
                    return Err(AuthError::InvalidState);
                }
            }
        }

        let extracted = code.map(|c| sanitize_oauth_input(&c)).unwrap_or_default();
        if extracted.is_empty() {
            return Err(AuthError::InvalidState);
        }
        return Ok(extracted);
    }

    if cleaned.chars().any(char::is_whitespace) {
        return Err(AuthError::InvalidState);
    }
    Ok(cleaned)
}

async fn wait_for_cancel(cancel_rx: &mut Option<watch::Receiver<bool>>) {
    match cancel_rx {
        Some(rx) => {
            let _ = rx.wait_for(|v| *v).await;
        }
        None => std::future::pending::<()>().await,
    }
}

pub(super) async fn send_http_html(stream: &mut TcpStream, status: &str, title: &str, body: &str) {
    let html = format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>{title}</title></head>\
         <body style='font-family:sans-serif;max-width:640px;margin:48px auto;padding:16px'>\
         <h2>{title}</h2><p>{body}</p></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}
