mod loopback;
#[cfg(test)]
mod tests;

pub use self::loopback::{parse_loopback_callback_target, parse_manual_authorization_input};
pub use crate::auth::token_cache::wait_for_token_renewal;

use crate::auth::token_cache::{
    acquire_oauth2_tokens_lock, is_token_expiring_within, load_json_secret,
    load_json_secret_tolerating_corrupt, oauth2_tokens_lock_path, save_json_secret_atomic,
    TokenCacheState,
};
use crate::auth::{
    expired_refresh_cooldown, format_loopback_bind_error, parse_token_answer,
    post_token_form_with_retry, proactive_refresh_cooldown, AuthError, AuthProvider,
    BoxCloudEndpoints, BoxCloudPreset, DEFAULT_TOKEN_RETRY_BASE_DELAY,
    STILL_VALID_FALLBACK_MIN_SECS,
};
use crate::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use crate::paths::{overwrite_secret_file, read_secret_file, write_secret_file_atomic};
use crate::platform::AdvisoryFileLock;
use async_trait::async_trait;
use chrono::Utc;
use rand::distributions::Alphanumeric;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;

pub const DEFAULT_REDIRECT_URI: &str = "http://127.0.0.1:53682/callback";
pub const DEFAULT_AUTHORIZE_URL: &str = "https://account.box.com/api/oauth2/authorize";
pub const DEFAULT_TOKEN_URL: &str = "https://api.box.com/oauth2/token";
pub const DEFAULT_OAUTH_LOGIN_TIMEOUT: Duration = Duration::from_secs(180);

/// Optional compile-time OAuth 2.0 Client ID for custom/enterprise builds (unset in public builds).
pub const COMPILE_TIME_DEFAULT_CLIENT_ID: Option<&str> =
    option_env!("OPENBOXSYNC_DEFAULT_CLIENT_ID");

/// Optional compile-time OAuth 2.0 Client Secret for custom/enterprise builds (unset in public builds).
pub const COMPILE_TIME_DEFAULT_CLIENT_SECRET: Option<&str> =
    option_env!("OPENBOXSYNC_DEFAULT_CLIENT_SECRET");

const REFRESH_MARGIN_SECS: i64 = 120;

/// Persists `oauth_client.json` and `auth_mode.json` while holding `<tokens_path>.lock` so a
/// concurrent daemon token refresh never observes a half-switched client/mode pair.
pub async fn save_oauth_config_under_lock(
    tokens_path: &Path,
    client_path: &Path,
    auth_mode_path: &Path,
    config: &OAuth2ClientConfig,
    preset: BoxCloudPreset,
) -> Result<(), AuthError> {
    let _file_lock = acquire_oauth2_tokens_lock(tokens_path).await?;
    config.save(client_path)?;
    crate::auth::AuthModeConfig::native(preset, &config.endpoints()).save(auth_mode_path)?;
    Ok(())
}

/// Trims leading/trailing whitespace and removes matching surrounding quotes (`"..."`, `'...'`, `` `...` ``)
/// from pasted OAuth credentials or URLs.
pub fn sanitize_oauth_input(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        if s.len() >= 2 {
            let bytes = s.as_bytes();
            let first = bytes[0];
            let last = bytes[bytes.len() - 1];
            if (first == b'"' && last == b'"')
                || (first == b'\'' && last == b'\'')
                || (first == b'`' && last == b'`')
            {
                s = s[1..s.len() - 1].trim();
                continue;
            }
        }
        break;
    }
    s.to_string()
}

/// Resolves sanitized `(client_id, client_secret)` from optional raw compile-time values,
/// returning `None` if either is unset or blank after trimming.
pub fn resolve_default_credentials_from_raw(
    raw_id: Option<&str>,
    raw_secret: Option<&str>,
) -> Option<(String, String)> {
    let id = sanitize_oauth_input(raw_id?);
    let secret = sanitize_oauth_input(raw_secret?);
    if id.is_empty() || secret.is_empty() {
        None
    } else {
        Some((id, secret))
    }
}

/// Returns optional compile-time default OAuth credentials if both `OPENBOXSYNC_DEFAULT_CLIENT_ID`
/// and `OPENBOXSYNC_DEFAULT_CLIENT_SECRET` were provided at build time.
pub fn resolve_compile_time_default_credentials() -> Option<(String, String)> {
    resolve_default_credentials_from_raw(
        COMPILE_TIME_DEFAULT_CLIENT_ID,
        COMPILE_TIME_DEFAULT_CLIENT_SECRET,
    )
}

fn default_redirect_uri() -> String {
    DEFAULT_REDIRECT_URI.to_string()
}

fn default_authorize_url() -> String {
    DEFAULT_AUTHORIZE_URL.to_string()
}

fn default_token_url() -> String {
    DEFAULT_TOKEN_URL.to_string()
}

fn default_api_base_url() -> String {
    DEFAULT_BOX_API_BASE_URL.to_string()
}

fn default_upload_base_url() -> String {
    DEFAULT_BOX_UPLOAD_BASE_URL.to_string()
}

fn default_token_type() -> String {
    "bearer".to_string()
}

/// Client credentials and endpoints for Box's standard OAuth 2.0 Authorization Code flow.
/// Note: Box does not support PKCE on standard OAuth 2.0 apps, so `client_secret` is required.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuth2ClientConfig {
    pub client_id: String,
    pub client_secret: String,
    #[serde(default = "default_redirect_uri")]
    pub redirect_uri: String,
    #[serde(default = "default_authorize_url")]
    pub authorize_url: String,
    #[serde(default = "default_token_url")]
    pub token_url: String,
    #[serde(default)]
    pub cloud_preset: BoxCloudPreset,
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_upload_base_url")]
    pub upload_base_url: String,
}

impl fmt::Debug for OAuth2ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2ClientConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("cloud_preset", &self.cloud_preset)
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("api_base_url", &self.api_base_url)
            .field("upload_base_url", &self.upload_base_url)
            .finish()
    }
}

impl OAuth2ClientConfig {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: Option<String>,
    ) -> Self {
        Self::with_preset(
            client_id,
            client_secret,
            redirect_uri,
            BoxCloudPreset::Standard,
        )
    }

    pub fn with_preset(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: Option<String>,
        preset: BoxCloudPreset,
    ) -> Self {
        let endpoints = preset.endpoints();
        Self::with_endpoints(client_id, client_secret, redirect_uri, preset, endpoints)
    }

    pub fn with_endpoints(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: Option<String>,
        preset: BoxCloudPreset,
        endpoints: BoxCloudEndpoints,
    ) -> Self {
        let norm_eps = endpoints.normalized();
        let clean_redirect = redirect_uri
            .map(|r| sanitize_oauth_input(&r))
            .filter(|r| !r.is_empty())
            .unwrap_or_else(default_redirect_uri);

        Self {
            client_id: sanitize_oauth_input(&client_id.into()),
            client_secret: sanitize_oauth_input(&client_secret.into()),
            redirect_uri: clean_redirect,
            authorize_url: norm_eps.authorize_url,
            token_url: norm_eps.token_url,
            cloud_preset: preset,
            api_base_url: norm_eps.api_base_url,
            upload_base_url: norm_eps.upload_base_url,
        }
    }

    pub fn endpoints(&self) -> BoxCloudEndpoints {
        BoxCloudEndpoints {
            authorize_url: self.authorize_url.clone(),
            token_url: self.token_url.clone(),
            api_base_url: self.api_base_url.clone(),
            upload_base_url: self.upload_base_url.clone(),
        }
        .normalized()
    }

    pub fn load(path: &Path) -> Result<Self, AuthError> {
        match read_secret_file(path) {
            Ok(raw) => {
                let mut parsed: Self = serde_json::from_slice(&raw)?;
                parsed.client_id = sanitize_oauth_input(&parsed.client_id);
                parsed.client_secret = sanitize_oauth_input(&parsed.client_secret);
                parsed.redirect_uri = {
                    let r = sanitize_oauth_input(&parsed.redirect_uri);
                    if r.is_empty() {
                        default_redirect_uri()
                    } else {
                        r
                    }
                };
                Ok(parsed)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                Err(AuthError::ConfigMissing(path.to_path_buf()))
            }
            Err(e) => Err(AuthError::Io(e)),
        }
    }

    /// Loads `oauth_client.json` from `path`, falling back to optional compile-time default credentials
    /// (`OPENBOXSYNC_DEFAULT_CLIENT_ID` / `OPENBOXSYNC_DEFAULT_CLIENT_SECRET`) when `path` is missing.
    pub fn load_or_compile_time_default(path: &Path) -> Result<Self, AuthError> {
        Self::load_or_default_from_raw(
            path,
            COMPILE_TIME_DEFAULT_CLIENT_ID,
            COMPILE_TIME_DEFAULT_CLIENT_SECRET,
        )
    }

    pub fn load_or_default_from_raw(
        path: &Path,
        raw_id: Option<&str>,
        raw_secret: Option<&str>,
    ) -> Result<Self, AuthError> {
        match Self::load(path) {
            Ok(cfg) => Ok(cfg),
            Err(AuthError::ConfigMissing(missing_path)) => {
                if let Some((id, secret)) = resolve_default_credentials_from_raw(raw_id, raw_secret)
                {
                    Ok(Self::new(id, secret, None))
                } else {
                    Err(AuthError::ConfigMissing(missing_path))
                }
            }
            Err(other) => Err(other),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_secret_file_atomic(path, &bytes)?;
        Ok(())
    }
}

/// Persisted Box OAuth 2.0 access and rotating single-use refresh tokens.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredOAuth2Tokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    pub obtained_at: i64,
    #[serde(default = "default_token_type")]
    pub token_type: String,
}

impl fmt::Debug for StoredOAuth2Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredOAuth2Tokens")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("obtained_at", &self.obtained_at)
            .field("token_type", &self.token_type)
            .finish()
    }
}

impl StoredOAuth2Tokens {
    /// Returns true if the token is already expired or expires within `margin_secs`.
    pub fn is_expiring_within(&self, margin_secs: i64) -> bool {
        is_token_expiring_within(self.obtained_at, self.expires_in, margin_secs)
    }

    pub fn load(path: &Path) -> Result<Option<Self>, AuthError> {
        load_json_secret(path)
    }

    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        save_json_secret_atomic(path, self)
    }

    /// Saves over tokens that Box has just replaced. Those are worth nothing any more, so there
    /// is nothing to lose when only writing over them is possible.
    fn save_over_replaced(&self, path: &Path) -> Result<(), AuthError> {
        self.save(path).or_else(|err| {
            let bytes = serde_json::to_vec_pretty(self)?;
            overwrite_secret_file(path, &bytes).map_err(|_| err)
        })
    }
}

#[derive(Deserialize)]
struct BoxTokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: i64,
    #[serde(default = "default_token_type")]
    token_type: String,
}

type OAuth2TokenState = TokenCacheState<StoredOAuth2Tokens>;

/// A self-contained token endpoint request, so it can run in its own task.
struct TokenRequest {
    http: reqwest::Client,
    token_url: String,
    retry_base_delay: Duration,
    form: Vec<(&'static str, String)>,
}

impl TokenRequest {
    async fn send(&self) -> Result<StoredOAuth2Tokens, AuthError> {
        let body = post_token_form_with_retry(
            &self.http,
            &self.token_url,
            "native-oauth2",
            self.retry_base_delay,
            || Ok(self.form.clone()),
            format_oauth_token_error_body,
        )
        .await?;

        let parsed: BoxTokenResponse = parse_token_answer(&body)?;
        Ok(StoredOAuth2Tokens {
            access_token: parsed.access_token,
            refresh_token: parsed.refresh_token,
            expires_in: parsed.expires_in,
            obtained_at: Utc::now().timestamp(),
            token_type: parsed.token_type,
        })
    }
}

/// Native Rust Box OAuth 2.0 Authorization Code provider with single-flight rotating refresh.
pub struct NativeOAuth2Provider {
    config: OAuth2ClientConfig,
    tokens_path: PathBuf,
    http: reqwest::Client,
    retry_base_delay: Duration,
    state: Arc<Mutex<OAuth2TokenState>>,
    unsaved: Arc<StdMutex<Option<UnsavedTokens>>>,
}

/// Tokens that did not get onto the disk, which knows only worthless ones by now.
struct UnsavedTokens {
    tokens: StoredOAuth2Tokens,
    /// The refresh token of the worthless ones.
    replaced: String,
    next_try: tokio::time::Instant,
}

impl UnsavedTokens {
    const TRY_EVERY: Duration = Duration::from_secs(30);

    fn new(tokens: StoredOAuth2Tokens, replaced: String) -> Self {
        let next_try = tokio::time::Instant::now() + Self::TRY_EVERY;
        Self {
            tokens,
            replaced,
            next_try,
        }
    }
}

impl NativeOAuth2Provider {
    pub fn new(config: OAuth2ClientConfig, tokens_path: PathBuf) -> Result<Self, AuthError> {
        let initial = load_tokens_tolerating_corrupt(&tokens_path)?;
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| AuthError::Http(e.to_string()))?;

        Ok(Self {
            config,
            tokens_path,
            http,
            retry_base_delay: DEFAULT_TOKEN_RETRY_BASE_DELAY,
            state: Arc::new(Mutex::new(OAuth2TokenState {
                token: initial,
                refresh_cooldown_until: None,
            })),
            unsaved: Arc::default(),
        })
    }

    pub(super) async fn adopt_new_sign_in(
        &self,
        tokens: &StoredOAuth2Tokens,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let _file_lock = acquire_oauth2_tokens_lock(&self.tokens_path).await?;
        tokens.save(&self.tokens_path)?;
        *self.unsaved.lock().unwrap_or_else(|e| e.into_inner()) = None;
        state.token = Some(tokens.clone());
        state.refresh_cooldown_until = None;
        Ok(())
    }

    /// The newest tokens if they were not on the disk so far, after trying to save them once more.
    /// Tokens that got there meanwhile are of a newer sign-in and are never written over.
    #[cfg(test)]
    fn unsaved_tokens(&self, holds_file_lock: bool) -> Option<StoredOAuth2Tokens> {
        Self::run_unsaved_tokens_io(&self.unsaved, &self.tokens_path, holds_file_lock, false)
    }

    fn run_unsaved_tokens_io(
        unsaved: &Arc<StdMutex<Option<UnsavedTokens>>>,
        tokens_path: &Path,
        holds_file_lock: bool,
        force_save: bool,
    ) -> Option<StoredOAuth2Tokens> {
        let (tokens, replaced, is_time_to_try) = {
            let guard = unsaved.lock().unwrap_or_else(|e| e.into_inner());
            let waiting = guard.as_ref()?;
            let is_time_to_try = force_save || waiting.next_try <= tokio::time::Instant::now();
            (
                waiting.tokens.clone(),
                waiting.replaced.clone(),
                is_time_to_try,
            )
        };
        if !is_time_to_try && !holds_file_lock {
            return Some(tokens);
        }
        let lock_path = oauth2_tokens_lock_path(tokens_path);
        let file_lock = if holds_file_lock {
            None
        } else {
            AdvisoryFileLock::try_acquire_exclusive(&lock_path)
                .ok()
                .flatten()
        };
        if file_lock.is_none() && !holds_file_lock {
            return Some(tokens);
        }
        let on_disk = StoredOAuth2Tokens::load(tokens_path).ok().flatten();
        let is_known = |token: &String| *token == replaced || *token == tokens.refresh_token;
        if let Some(newer) = on_disk.filter(|on_disk| !is_known(&on_disk.refresh_token)) {
            let mut guard = unsaved.lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .as_ref()
                .is_some_and(|w| w.tokens.refresh_token == tokens.refresh_token)
            {
                *guard = None;
            }
            return Some(newer);
        }
        if is_time_to_try {
            let saved = tokens.save_over_replaced(tokens_path).is_ok();
            let mut guard = unsaved.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(waiting) = guard.as_mut() {
                if waiting.tokens.refresh_token == tokens.refresh_token {
                    if saved {
                        *guard = None;
                    } else {
                        *waiting = UnsavedTokens::new(tokens.clone(), replaced);
                    }
                }
            }
        }
        Some(tokens)
    }

    async fn unsaved_tokens_async(
        &self,
        holds_file_lock: bool,
        force_save: bool,
    ) -> Option<StoredOAuth2Tokens> {
        {
            let guard = self.unsaved.lock().unwrap_or_else(|e| e.into_inner());
            let waiting = guard.as_ref()?;
            let is_time_to_try = force_save || waiting.next_try <= tokio::time::Instant::now();
            if !is_time_to_try && !holds_file_lock {
                return Some(waiting.tokens.clone());
            }
        }
        let unsaved = Arc::clone(&self.unsaved);
        let tokens_path = self.tokens_path.clone();
        tokio::task::spawn_blocking(move || {
            Self::run_unsaved_tokens_io(&unsaved, &tokens_path, holds_file_lock, force_save)
        })
        .await
        .ok()
        .flatten()
    }

    /// Overrides the base retry delay for transient token-endpoint errors (used by tests).
    pub fn with_retry_base_delay(mut self, delay: Duration) -> Self {
        self.retry_base_delay = delay;
        self
    }

    /// Generates a cryptographically random URL-safe CSRF `state` token.
    pub fn generate_state() -> String {
        rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(32)
            .map(char::from)
            .collect()
    }

    /// Builds the Box OAuth 2.0 authorization URL (`response_type=code` + `state`).
    pub fn build_authorize_url(&self, state: &str) -> Result<Url, AuthError> {
        let mut url = Url::parse(&self.config.authorize_url)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("state", state);
        Ok(url)
    }

    /// Runs an interactive loopback OAuth 2.0 browser login and persists the tokens atomically.
    pub async fn interactive_login(
        &self,
        open_browser: bool,
    ) -> Result<StoredOAuth2Tokens, AuthError> {
        let (host, port, expected_path) =
            parse_loopback_callback_target(&self.config.redirect_uri)?;

        let listener = TcpListener::bind((host.as_str(), port))
            .await
            .map_err(|e| {
                AuthError::Io(std::io::Error::new(
                    e.kind(),
                    format_loopback_bind_error(&host, port, &e),
                ))
            })?;
        let state = Self::generate_state();
        let auth_url = self.build_authorize_url(&state)?;

        eprintln!(
            "\nOpen this URL in your browser to authorize Box:\n{}\n",
            auth_url
        );
        if open_browser {
            let state_root = self.tokens_path.parent().and_then(Path::parent);
            let _ = crate::paths::open_url_on_host(auth_url.as_str(), state_root);
        } else {
            eprintln!(
                "Headless tip: forward the callback port from your desktop (`ssh -L {port}:{host}:{port} <server>`),\n\
                 or re-run with `--manual-code` to paste the redirected URL directly without port forwarding.\n"
            );
        }

        self.login_with_listener(
            listener,
            &state,
            &expected_path,
            DEFAULT_OAUTH_LOGIN_TIMEOUT,
            None,
        )
        .await
    }

    /// Exchanges an authorization `code` directly for Box OAuth 2.0 tokens and persists them (`0600`).
    pub async fn exchange_authorization_code(
        &self,
        auth_code: &str,
    ) -> Result<StoredOAuth2Tokens, AuthError> {
        let clean_code = sanitize_oauth_input(auth_code);
        if clean_code.is_empty() {
            return Err(AuthError::InvalidState);
        }
        let token_params = [
            ("grant_type", "authorization_code"),
            ("code", clean_code.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
            ("redirect_uri", self.config.redirect_uri.as_str()),
        ];
        let tokens = self.post_token_form(&token_params).await?;
        self.adopt_new_sign_in(&tokens).await?;
        Ok(tokens)
    }

    /// Completes manual copy-paste OAuth 2.0 login from a pasted redirect URL or authorization code.
    pub async fn manual_code_login_with_input(
        &self,
        pasted_input: &str,
        expected_state: Option<&str>,
    ) -> Result<StoredOAuth2Tokens, AuthError> {
        let code = parse_manual_authorization_input(pasted_input, expected_state)?;
        self.exchange_authorization_code(&code).await
    }

    /// Prints the Box authorization URL for opening on another machine (zero local port binding
    /// or browser required), reads the redirected URL or authorization code from stdin, validates
    /// CSRF `state` if a URL/query was pasted, and exchanges it for `0600` tokens.
    pub async fn interactive_manual_code_login(&self) -> Result<StoredOAuth2Tokens, AuthError> {
        let state = Self::generate_state();
        let auth_url = self.build_authorize_url(&state)?;

        eprintln!(
            "\n=== OpenBoxSync Headless OAuth 2.0 Copy-Paste Sign-In ===\n\
             1. Open this URL in a browser on any computer:\n\n   {}\n\n\
             2. Sign in to Box and click 'Grant access to Box'.\n\
             3. Your browser will redirect to `{}`\n\
                (it is normal if that page says 'Unable to connect' on a different machine).\n\
             4. Copy the FULL redirected URL from your browser's address bar (or the `code=...` value)\n\
                and paste it below:\n",
            auth_url, self.config.redirect_uri
        );
        eprint!("Redirect URL or code: ");
        let _ = std::io::Write::flush(&mut std::io::stderr());

        let pasted = tokio::task::spawn_blocking(|| -> Result<String, std::io::Error> {
            let mut line = String::new();
            let n = std::io::stdin().read_line(&mut line)?;
            if n == 0 && line.is_empty() {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "EOF on stdin while waiting for OAuth redirect URL or code",
                ));
            }
            Ok(line)
        })
        .await
        .map_err(|e| AuthError::Io(std::io::Error::other(e.to_string())))??;

        self.manual_code_login_with_input(&pasted, Some(&state))
            .await
    }

    pub(super) async fn post_token_form(
        &self,
        params: &[(&'static str, &str)],
    ) -> Result<StoredOAuth2Tokens, AuthError> {
        self.token_request(params).send().await
    }

    fn token_request(&self, params: &[(&'static str, &str)]) -> TokenRequest {
        TokenRequest {
            http: self.http.clone(),
            token_url: self.config.token_url.clone(),
            retry_base_delay: self.retry_base_delay,
            form: params.iter().map(|(k, v)| (*k, (*v).to_string())).collect(),
        }
    }

    /// Performs token refresh while holding both the single-flight `state` mutex and a
    /// cross-process advisory file lock (`<tokens_path>.lock`) so Box's single-use rotating
    /// refresh token is never spent concurrently twice across processes or tasks.
    async fn refresh_locked(
        &self,
        state: &mut OAuth2TokenState,
        failed_token: Option<&str>,
    ) -> Result<String, AuthError> {
        let file_lock = acquire_oauth2_tokens_lock(&self.tokens_path).await?;

        // Re-read tokens from unsaved in-memory buffer or disk under the cross-process lock:
        // a peer process or earlier refresh may have already rotated the single-use refresh token.
        let candidate_tokens = if let Some(newest) = self.unsaved_tokens_async(true, false).await {
            Some(newest)
        } else {
            load_tokens_tolerating_corrupt(&self.tokens_path)?
        };
        if let Some(disk_tokens) = candidate_tokens {
            let rotated_on_disk = state.token.as_ref().is_none_or(|cur| {
                cur.refresh_token != disk_tokens.refresh_token
                    || cur.access_token != disk_tokens.access_token
            });
            let matches_failed =
                failed_token.is_some_and(|failed| disk_tokens.access_token == failed);
            if rotated_on_disk
                && !matches_failed
                && !disk_tokens.is_expiring_within(STILL_VALID_FALLBACK_MIN_SECS)
            {
                let access = disk_tokens.access_token.clone();
                state.token = Some(disk_tokens);
                state.refresh_cooldown_until = None;
                return Ok(access);
            }
            // Refresh using the newest available refresh token rather than a stale in-memory copy.
            state.token = Some(disk_tokens);
        }

        let refresh_token = state
            .token
            .as_ref()
            .ok_or_else(|| {
                AuthError::NotAuthenticated(format!(
                    "no OAuth2 tokens stored at {}; run `openboxsync auth-test --login`",
                    self.tokens_path.display()
                ))
            })?
            .refresh_token
            .clone();

        // Box invalidates the old refresh token when it answers, so the new one must reach the disk
        // even if whoever asked for it is cancelled meanwhile (timeout, pause, shutdown). The task
        // holds the file lock until then: other callers and `wait_for_token_renewal` wait for it.
        let request = self.token_request(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
        ]);
        let tokens_path = self.tokens_path.clone();
        let unsaved = Arc::clone(&self.unsaved);
        let on_disk = {
            let unsaved = unsaved.lock().unwrap_or_else(|e| e.into_inner());
            unsaved.as_ref().map(|waiting| waiting.replaced.clone())
        };
        let replaced = on_disk.unwrap_or(refresh_token);
        let updated = tokio::spawn(async move {
            let _file_lock = file_lock;
            let answer = request.send().await;
            let still_unsaved = match &answer {
                Ok(updated) => match updated.save_over_replaced(&tokens_path) {
                    Ok(()) => None,
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            "could not save the renewed Box sign-in; keeping it in memory and trying again"
                        );
                        Some(UnsavedTokens::new(updated.clone(), replaced))
                    }
                },
                Err(err) if err.is_transient() => return answer,
                // Worthless too. The user can have signed in again meanwhile.
                Err(_) => None,
            };
            *unsaved.lock().unwrap_or_else(|e| e.into_inner()) = still_unsaved;
            answer
        })
        .await
        .map_err(|e| AuthError::Http(format!("token renewal interrupted: {e}")))??;

        let access = updated.access_token.clone();
        state.token = Some(updated);
        state.refresh_cooldown_until = None;
        Ok(access)
    }
}

#[async_trait]
impl AuthProvider for NativeOAuth2Provider {
    fn provider_name(&self) -> &'static str {
        "native-oauth2"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        let mut guard = self.state.lock().await;
        if let Some(newest) = self.unsaved_tokens_async(false, false).await {
            guard.token = Some(newest);
        } else if guard.token.is_none() {
            guard.token = load_tokens_tolerating_corrupt(&self.tokens_path)?;
        }

        let mut still_valid_fallback: Option<String> = None;
        if let Some(ref current) = guard.token {
            if !current.is_expiring_within(REFRESH_MARGIN_SECS) {
                return Ok(current.access_token.clone());
            }
            if !current.is_expiring_within(STILL_VALID_FALLBACK_MIN_SECS) {
                if guard
                    .refresh_cooldown_until
                    .is_some_and(|until| tokio::time::Instant::now() < until)
                {
                    return Ok(current.access_token.clone());
                }
                still_valid_fallback = Some(current.access_token.clone());
            }
        }

        if still_valid_fallback.is_none() {
            if let Some(until) = guard.refresh_cooldown_until {
                let now = tokio::time::Instant::now();
                if until > now {
                    tokio::time::sleep(until - now).await;
                }
            }
        }

        match self.refresh_locked(&mut guard, None).await {
            Ok(tok) => Ok(tok),
            Err(err) if err.is_transient() => {
                if let Some(fallback) = still_valid_fallback {
                    guard.refresh_cooldown_until = Some(
                        tokio::time::Instant::now()
                            + proactive_refresh_cooldown(self.retry_base_delay),
                    );
                    tracing::warn!(
                        provider = "native-oauth2",
                        error = %err,
                        "proactive Box token refresh transiently failed; reusing still-valid access token during cooldown"
                    );
                    Ok(fallback)
                } else {
                    guard.refresh_cooldown_until = Some(
                        tokio::time::Instant::now()
                            + expired_refresh_cooldown(self.retry_base_delay),
                    );
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        let mut guard = self.state.lock().await;
        if let Some(newest) = self.unsaved_tokens_async(false, false).await {
            guard.token = Some(newest);
        } else if guard.token.is_none() {
            guard.token = load_tokens_tolerating_corrupt(&self.tokens_path)?;
        }
        self.refresh_locked(&mut guard, None).await
    }

    async fn force_refresh_if_matches(&self, failed_token: &str) -> Result<String, AuthError> {
        let mut guard = self.state.lock().await;
        if let Some(newest) = self.unsaved_tokens_async(false, false).await {
            guard.token = Some(newest);
        } else if guard.token.is_none() {
            guard.token = load_tokens_tolerating_corrupt(&self.tokens_path)?;
        }
        if let Some(ref current) = guard.token {
            if current.access_token != failed_token
                && !current.is_expiring_within(STILL_VALID_FALLBACK_MIN_SECS)
            {
                return Ok(current.access_token.clone());
            }
        }
        self.refresh_locked(&mut guard, Some(failed_token)).await
    }

    async fn is_authenticated(&self) -> bool {
        let guard = self.state.lock().await;
        if guard.token.is_some() {
            return true;
        }
        StoredOAuth2Tokens::load(&self.tokens_path)
            .ok()
            .flatten()
            .is_some()
    }

    async fn flush_unsaved_tokens(&self) {
        let has_unsaved = self
            .unsaved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if !has_unsaved {
            return;
        }
        if let Ok(_lock) = acquire_oauth2_tokens_lock(&self.tokens_path).await {
            let _ = self.unsaved_tokens_async(true, true).await;
        }
    }
}

fn load_tokens_tolerating_corrupt(path: &Path) -> Result<Option<StoredOAuth2Tokens>, AuthError> {
    load_json_secret_tolerating_corrupt(path, "OAuth2")
}

#[derive(Deserialize)]
struct BoxOAuthErrorEnvelope {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn format_oauth_token_error_body(body: &str) -> String {
    if let Ok(env) = serde_json::from_str::<BoxOAuthErrorEnvelope>(body) {
        match (
            env.error.filter(|s| !s.trim().is_empty()),
            env.error_description.filter(|s| !s.trim().is_empty()),
        ) {
            (Some(err), Some(desc)) => {
                return crate::truncate_utf8(&format!("{err}: {desc}"), 300);
            }
            (Some(err), None) => return crate::truncate_utf8(&err, 300),
            _ => {}
        }
    }
    crate::truncate_utf8(body.trim(), 300)
}
