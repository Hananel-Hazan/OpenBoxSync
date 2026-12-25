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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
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
/// How long a connection from the browser may stay silent before the next one is looked at.
const SILENT_BROWSER_CONNECTION: Duration = Duration::from_secs(2);

const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const DEFAULT_OAUTH2_TOKENS_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

fn oauth2_tokens_lock_path(tokens_path: &Path) -> PathBuf {
    let mut os = tokens_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

async fn acquire_oauth2_tokens_lock(tokens_path: &Path) -> Result<AdvisoryFileLock, AuthError> {
    let lock_path = oauth2_tokens_lock_path(tokens_path);
    tokio::time::timeout(
        DEFAULT_OAUTH2_TOKENS_LOCK_TIMEOUT,
        AdvisoryFileLock::acquire_exclusive(&lock_path, None),
    )
    .await
    .map_err(|_| AuthError::LoginTimedOut(DEFAULT_OAUTH2_TOKENS_LOCK_TIMEOUT.as_secs().max(1)))?
    .map_err(AuthError::Io)
}

/// Waits up to `timeout` for a token renewal in progress to finish and be saved. Box has already
/// invalidated the previous refresh token by then, so exiting before the save would leave the user
/// signed out. Returns `false` if the renewal is still running or lock acquisition failed.
pub async fn wait_for_token_renewal(tokens_path: &Path, timeout: Duration) -> bool {
    if !oauth2_tokens_lock_path(tokens_path).exists() {
        return true;
    }
    matches!(
        tokio::time::timeout(timeout, acquire_oauth2_tokens_lock(tokens_path)).await,
        Ok(Ok(_))
    )
}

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
        let expires_at = self.obtained_at.saturating_add(self.expires_in);
        Utc::now().timestamp() >= expires_at.saturating_sub(margin_secs)
    }

    pub fn load(path: &Path) -> Result<Option<Self>, AuthError> {
        match read_secret_file(path) {
            Ok(raw) => Ok(Some(serde_json::from_slice(&raw)?)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AuthError::Io(e)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_secret_file_atomic(path, &bytes)?;
        Ok(())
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

#[derive(Default)]
struct OAuth2TokenState {
    tokens: Option<StoredOAuth2Tokens>,
    refresh_cooldown_until: Option<tokio::time::Instant>,
}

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
                tokens: initial,
                refresh_cooldown_until: None,
            })),
            unsaved: Arc::default(),
        })
    }

    async fn adopt_new_sign_in(&self, tokens: &StoredOAuth2Tokens) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let _file_lock = acquire_oauth2_tokens_lock(&self.tokens_path).await?;
        tokens.save(&self.tokens_path)?;
        *self.unsaved.lock().unwrap_or_else(|e| e.into_inner()) = None;
        state.tokens = Some(tokens.clone());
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
        mut cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<StoredOAuth2Tokens, AuthError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let timeout_secs = timeout.as_secs().max(1);

        loop {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                drop(listener);
                return Err(AuthError::LoginCancelled);
            }

            let mut stream = tokio::select! {
                biased;
                _ = wait_for_cancel(&mut cancel_rx) => {
                    drop(listener);
                    return Err(AuthError::LoginCancelled);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    drop(listener);
                    return Err(AuthError::LoginTimedOut(timeout_secs));
                }
                accept_res = listener.accept() => {
                    let (stream, _) = accept_res?;
                    stream
                }
            };

            let mut buf = vec![0u8; MAX_CALLBACK_REQUEST_BYTES];
            let read_res = tokio::select! {
                biased;
                _ = wait_for_cancel(&mut cancel_rx) => {
                    drop(listener);
                    return Err(AuthError::LoginCancelled);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    drop(listener);
                    return Err(AuthError::LoginTimedOut(timeout_secs));
                }
                // Browsers open spare connections and leave them silent; the real answer then
                // waits in a second one.
                res = tokio::time::timeout(SILENT_BROWSER_CONNECTION, stream.read(&mut buf)) => res,
            };
            let Ok(Ok(n @ 1..)) = read_res else {
                continue;
            };

            let req_str = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_str.lines().next().unwrap_or_default();
            let raw_target = first_line.split_whitespace().nth(1).unwrap_or("/");
            let parsed = Url::parse(&format!("http://localhost{raw_target}"))?;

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

            // Release the listening socket as soon as we have received the callback request.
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

            let token_params = [
                ("grant_type", "authorization_code"),
                ("code", auth_code.as_str()),
                ("client_id", self.config.client_id.as_str()),
                ("client_secret", self.config.client_secret.as_str()),
                ("redirect_uri", self.config.redirect_uri.as_str()),
            ];
            let tokens = tokio::select! {
                biased;
                _ = wait_for_cancel(&mut cancel_rx) => {
                    return Err(AuthError::LoginCancelled);
                }
                res = self.post_token_form(&token_params) => res?,
            };

            self.adopt_new_sign_in(&tokens).await?;

            send_http_html(
                &mut stream,
                "200 OK",
                "OpenBoxSync OAuth2 Login Succeeded",
                "Authentication complete. You may close this browser tab.",
            )
            .await;

            return Ok(tokens);
        }
    }

    async fn post_token_form(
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
            let rotated_on_disk = state.tokens.as_ref().is_none_or(|cur| {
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
                state.tokens = Some(disk_tokens);
                state.refresh_cooldown_until = None;
                return Ok(access);
            }
            // Refresh using the newest available refresh token rather than a stale in-memory copy.
            state.tokens = Some(disk_tokens);
        }

        let refresh_token = state
            .tokens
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
        state.tokens = Some(updated);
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
            guard.tokens = Some(newest);
        } else if guard.tokens.is_none() {
            guard.tokens = StoredOAuth2Tokens::load(&self.tokens_path)?;
        }

        let mut still_valid_fallback: Option<String> = None;
        if let Some(ref current) = guard.tokens {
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
            guard.tokens = Some(newest);
        } else if guard.tokens.is_none() {
            guard.tokens = load_tokens_tolerating_corrupt(&self.tokens_path)?;
        }
        self.refresh_locked(&mut guard, None).await
    }

    async fn force_refresh_if_matches(&self, failed_token: &str) -> Result<String, AuthError> {
        let mut guard = self.state.lock().await;
        if let Some(newest) = self.unsaved_tokens_async(false, false).await {
            guard.tokens = Some(newest);
        } else if guard.tokens.is_none() {
            guard.tokens = load_tokens_tolerating_corrupt(&self.tokens_path)?;
        }
        if let Some(ref current) = guard.tokens {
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
        if guard.tokens.is_some() {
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
    match StoredOAuth2Tokens::load(path) {
        Ok(tokens) => Ok(tokens),
        Err(AuthError::Json(err)) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "ignoring corrupt or truncated OAuth2 token file; re-login or refresh required"
            );
            Ok(None)
        }
        Err(err) => Err(err),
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

async fn wait_for_cancel(cancel_rx: &mut Option<watch::Receiver<bool>>) {
    match cancel_rx {
        Some(rx) => loop {
            if *rx.borrow() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        },
        None => std::future::pending::<()>().await,
    }
}

async fn send_http_html(stream: &mut tokio::net::TcpStream, status: &str, title: &str, body: &str) {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    fn test_config(server: &MockServer) -> OAuth2ClientConfig {
        OAuth2ClientConfig {
            client_id: "test-client-id".to_string(),
            client_secret: "super-secret-value".to_string(),
            redirect_uri: "http://127.0.0.1:0/callback".to_string(),
            authorize_url: format!("{}/authorize", server.uri()),
            token_url: format!("{}/oauth2/token", server.uri()),
            cloud_preset: BoxCloudPreset::Custom,
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
        }
    }

    #[test]
    fn test_oauth2_debug_redacts_secrets() {
        let cfg = OAuth2ClientConfig::new("cid-123", "my-client-secret", None);
        let cfg_dbg = format!("{cfg:?}");
        assert!(cfg_dbg.contains("cid-123"));
        assert!(!cfg_dbg.contains("my-client-secret"));

        let toks = StoredOAuth2Tokens {
            access_token: "secret-access-tok".to_string(),
            refresh_token: "secret-refresh-tok".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp(),
            token_type: "bearer".to_string(),
        };
        let toks_dbg = format!("{toks:?}");
        assert!(!toks_dbg.contains("secret-access-tok"));
        assert!(!toks_dbg.contains("secret-refresh-tok"));
    }

    #[tokio::test]
    async fn test_oauth2_auto_refresh_and_rotation() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=old-refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "new-access-1",
                "refresh_token": "new-refresh-1",
                "expires_in": 3600,
                "token_type": "bearer"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        let expired = StoredOAuth2Tokens {
            access_token: "stale-access".to_string(),
            refresh_token: "old-refresh".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 4000,
            token_type: "bearer".to_string(),
        };
        expired.save(&tokens_path).unwrap();

        let provider =
            NativeOAuth2Provider::new(test_config(&server), tokens_path.clone()).unwrap();
        let tok1 = provider.access_token().await.unwrap();
        assert_eq!(tok1, "new-access-1");

        // Second call should reuse cached token without hitting the mock server again.
        let tok2 = provider.access_token().await.unwrap();
        assert_eq!(tok2, "new-access-1");

        let persisted = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(persisted.refresh_token, "new-refresh-1");

        #[cfg(unix)]
        {
            let mode = fs::metadata(&tokens_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    struct CountingResponder(Arc<AtomicUsize>);

    impl Respond for CountingResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": format!("rotated-access-{n}"),
                "refresh_token": format!("rotated-refresh-{n}"),
                "expires_in": 3600,
                "token_type": "bearer"
            }))
        }
    }

    #[tokio::test]
    async fn test_oauth2_concurrent_refresh_single_flight() {
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(CountingResponder(hits.clone()))
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        StoredOAuth2Tokens {
            access_token: "expired".to_string(),
            refresh_token: "single-use-refresh".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 5000,
            token_type: "bearer".to_string(),
        }
        .save(&tokens_path)
        .unwrap();

        let provider =
            Arc::new(NativeOAuth2Provider::new(test_config(&server), tokens_path).unwrap());

        let mut handles = Vec::new();
        for _ in 0..5 {
            let p = provider.clone();
            handles.push(tokio::spawn(async move { p.access_token().await.unwrap() }));
        }

        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.unwrap());
        }

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(results.iter().all(|t| t == "rotated-access-1"));
    }

    #[tokio::test]
    async fn test_oauth2_loopback_callback_flow_and_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .and(body_string_contains("grant_type=authorization_code"))
            .and(body_string_contains("code=auth-code-42"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "initial-access",
                "refresh_token": "initial-refresh",
                "expires_in": 3600,
                "token_type": "bearer"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        let provider =
            Arc::new(NativeOAuth2Provider::new(test_config(&server), tokens_path.clone()).unwrap());

        // 1. Happy path
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p_clone = provider.clone();
        let srv_task = tokio::spawn(async move {
            p_clone
                .login_with_listener(
                    listener,
                    "expected-state",
                    "/callback",
                    Duration::from_secs(5),
                    None,
                )
                .await
        });

        // A spare connection the browser opened first and never uses.
        let _silent = tokio::net::TcpStream::connect(addr).await.unwrap();
        let client = reqwest::Client::new();
        let cb_url = format!("http://{addr}/callback?code=auth-code-42&state=expected-state");
        let resp = client.get(&cb_url).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let tokens = srv_task.await.unwrap().unwrap();
        assert_eq!(tokens.access_token, "initial-access");
        assert!(tokens_path.exists());

        // 2. State mismatch
        let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let p_clone2 = provider.clone();
        let srv_task2 = tokio::spawn(async move {
            p_clone2
                .login_with_listener(
                    listener2,
                    "expected-state",
                    "/callback",
                    Duration::from_secs(5),
                    None,
                )
                .await
        });
        let resp2 = client
            .get(format!("http://{addr2}/callback?code=x&state=wrong"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), 400);
        assert!(matches!(
            srv_task2.await.unwrap(),
            Err(AuthError::InvalidState)
        ));

        // 3. OAuth error callback
        let listener3 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let p_clone3 = provider.clone();
        let srv_task3 = tokio::spawn(async move {
            p_clone3
                .login_with_listener(
                    listener3,
                    "expected-state",
                    "/callback",
                    Duration::from_secs(5),
                    None,
                )
                .await
        });
        let resp3 = client
            .get(format!(
                "http://{addr3}/callback?error=access_denied&error_description=user%20cancelled"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp3.status(), 400);
        assert!(matches!(
            srv_task3.await.unwrap(),
            Err(AuthError::CallbackError { ref error, .. }) if error == "access_denied"
        ));
    }

    #[tokio::test]
    async fn test_oauth2_loopback_cancel_and_timeout_release_port_immediately() {
        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        let provider =
            Arc::new(NativeOAuth2Provider::new(test_config(&server), tokens_path).unwrap());

        async fn bind_non_ephemeral_test_loopback() -> TcpListener {
            // Bind below Linux's default ephemeral outbound client range (32768..60999) so
            // parallel `reqwest`/`wiremock` unit tests never steal the port right after release.
            for port in 21400u16..22400u16 {
                if let Ok(l) = TcpListener::bind(("127.0.0.1", port)).await {
                    return l;
                }
            }
            TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
        }

        // Helper tolerating brief (<150ms) sibling-test `fork() -> execve()` `CLOEXEC` FD windows
        // when parallel `box_cli` unit tests spawn child processes while still proving immediate
        // release (vs the 180s `DEFAULT_OAUTH_LOGIN_TIMEOUT`).
        async fn assert_port_released_promptly(addr: std::net::SocketAddr, context: &str) {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            loop {
                match TcpListener::bind(addr).await {
                    Ok(rebound) => {
                        drop(rebound);
                        return;
                    }
                    Err(err)
                        if err.kind() == std::io::ErrorKind::AddrInUse
                            && tokio::time::Instant::now() < deadline =>
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(err) => panic!("port must be released promptly after {context}: {err}"),
                }
            }
        }

        // 1. Cancel via watch signal releases the TCP port immediately.
        let listener = bind_non_ephemeral_test_loopback().await;
        let addr = listener.local_addr().unwrap();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let p_clone = provider.clone();
        let task = tokio::spawn(async move {
            p_clone
                .login_with_listener(
                    listener,
                    "state-1",
                    "/callback",
                    DEFAULT_OAUTH_LOGIN_TIMEOUT,
                    Some(cancel_rx),
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        cancel_tx.send(true).unwrap();

        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("cancel must return immediately")
            .unwrap();
        assert!(matches!(res, Err(AuthError::LoginCancelled)));

        // Re-binding the exact same loopback port must succeed promptly.
        assert_port_released_promptly(addr, "cancel").await;

        // 2. Timeout aborts cleanly and releases the TCP port.
        let listener2 = bind_non_ephemeral_test_loopback().await;
        let addr2 = listener2.local_addr().unwrap();
        let res2 = provider
            .login_with_listener(
                listener2,
                "state-2",
                "/callback",
                Duration::from_millis(80),
                None,
            )
            .await;
        assert!(matches!(res2, Err(AuthError::LoginTimedOut(_))));

        assert_port_released_promptly(addr2, "timeout").await;
    }

    #[test]
    fn test_sanitize_oauth_input_and_compile_time_default_hooks() {
        assert_eq!(sanitize_oauth_input("  \"abc-123\" \n"), "abc-123");
        assert_eq!(sanitize_oauth_input(" '  sec-xyz  ' "), "sec-xyz");
        assert_eq!(
            sanitize_oauth_input("`http://127.0.0.1:53682/callback`"),
            "http://127.0.0.1:53682/callback"
        );
        assert_eq!(sanitize_oauth_input("   \"\"   "), "");

        // Default open-source build ships zero embedded client credentials unless explicitly set at compile time
        if COMPILE_TIME_DEFAULT_CLIENT_ID.is_none() && COMPILE_TIME_DEFAULT_CLIENT_SECRET.is_none()
        {
            assert!(resolve_compile_time_default_credentials().is_none());
        } else if COMPILE_TIME_DEFAULT_CLIENT_ID.is_some()
            && COMPILE_TIME_DEFAULT_CLIENT_SECRET.is_some()
        {
            assert!(resolve_compile_time_default_credentials().is_some());
        }
        assert!(resolve_default_credentials_from_raw(None, Some("sec")).is_none());
        assert!(resolve_default_credentials_from_raw(Some("id"), None).is_none());
        assert!(resolve_default_credentials_from_raw(Some("   "), Some("sec")).is_none());
        assert_eq!(
            resolve_default_credentials_from_raw(Some(" \"my-id\" "), Some(" 'my-sec'\n")),
            Some(("my-id".to_string(), "my-sec".to_string()))
        );

        let tmp = TempDir::new().unwrap();
        let missing_cfg = tmp.path().join("oauth_client.json");
        assert!(matches!(
            OAuth2ClientConfig::load_or_default_from_raw(&missing_cfg, None, None),
            Err(AuthError::ConfigMissing(_))
        ));

        let fallback_cfg = OAuth2ClientConfig::load_or_default_from_raw(
            &missing_cfg,
            Some(" \"built-in-id\" "),
            Some(" \"built-in-secret\" "),
        )
        .unwrap();
        assert_eq!(fallback_cfg.client_id, "built-in-id");
        assert_eq!(fallback_cfg.client_secret, "built-in-secret");
        assert_eq!(fallback_cfg.cloud_preset, BoxCloudPreset::Standard);

        // Saved oauth_client.json on disk overrides compile-time defaults
        let disk_cfg = OAuth2ClientConfig::with_preset(
            " \"disk-id\" ",
            " 'disk-secret' ",
            Some(" \"http://127.0.0.1:54321/callback\" ".to_string()),
            BoxCloudPreset::GovCloud,
        );
        disk_cfg.save(&missing_cfg).unwrap();
        let loaded = OAuth2ClientConfig::load_or_default_from_raw(
            &missing_cfg,
            Some("built-in-id"),
            Some("built-in-secret"),
        )
        .unwrap();
        assert_eq!(loaded.client_id, "disk-id");
        assert_eq!(loaded.client_secret, "disk-secret");
        assert_eq!(loaded.redirect_uri, "http://127.0.0.1:54321/callback");
        assert_eq!(loaded.cloud_preset, BoxCloudPreset::GovCloud);
        assert_eq!(
            loaded.authorize_url,
            "https://account.box-gov.com/api/oauth2/authorize"
        );
        assert_eq!(loaded.token_url, "https://api.box-gov.com/oauth2/token");
        assert_eq!(loaded.api_base_url, "https://api.box-gov.com");
        assert_eq!(loaded.upload_base_url, "https://upload.box-gov.com");
    }

    #[tokio::test]
    async fn test_govcloud_authorize_url_and_token_error_envelope_hints() {
        let gov_cfg =
            OAuth2ClientConfig::with_preset("gov-cid", "gov-csec", None, BoxCloudPreset::GovCloud);
        let tmp = TempDir::new().unwrap();
        let gov_provider =
            NativeOAuth2Provider::new(gov_cfg, tmp.path().join("tokens.json")).unwrap();
        let auth_url = gov_provider.build_authorize_url("csrf-123").unwrap();
        assert_eq!(auth_url.host_str(), Some("account.box-gov.com"));
        assert_eq!(auth_url.path(), "/api/oauth2/authorize");

        // Verify structured OAuth error JSON from /oauth2/token produces clean error + hint
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "The client credentials are invalid"
            })))
            .mount(&server)
            .await;

        let tok_path = tmp.path().join("expired.json");
        StoredOAuth2Tokens {
            access_token: "stale".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 7200,
            token_type: "bearer".to_string(),
        }
        .save(&tok_path)
        .unwrap();

        let provider = NativeOAuth2Provider::new(test_config(&server), tok_path).unwrap();
        let err = provider.access_token().await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid_client: The client credentials are invalid"));
        let hint = err
            .user_hint(DEFAULT_REDIRECT_URI)
            .expect("expected invalid_client hint");
        assert!(hint.title.contains("Invalid Client ID"));
        assert!(!err.is_transient());
    }

    #[tokio::test]
    async fn test_oauth2_transient_429_retries_still_valid_fallback_and_deduplicates_401_refresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tmp = TempDir::new().unwrap();

        // 1. Expired token + two transient HTTP 429 responses followed by 200 OK succeeds seamlessly!
        let server = MockServer::start().await;
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 2 {
                    ResponseTemplate::new(429).set_body_json(serde_json::json!({
                        "error": "temporarily_unavailable",
                        "error_description": "The server is currently unable to handle the request"
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "access_token": format!("recovered-access-{n}"),
                        "refresh_token": format!("recovered-refresh-{n}"),
                        "expires_in": 3600,
                        "token_type": "bearer"
                    }))
                }
            })
            .mount(&server)
            .await;

        let tok_path = tmp.path().join("retry_tokens.json");
        StoredOAuth2Tokens {
            access_token: "expired-tok".to_string(),
            refresh_token: "ref-retry".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 7200,
            token_type: "bearer".to_string(),
        }
        .save(&tok_path)
        .unwrap();

        let provider = NativeOAuth2Provider::new(test_config(&server), tok_path)
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(5));
        let tok = provider.access_token().await.unwrap();
        assert_eq!(tok, "recovered-access-3");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // 2. Concurrent `force_refresh_if_matches` after 401 with the same stale token calls
        //    `/oauth2/token` strictly ONCE across 4 concurrent workers!
        let before_401 = attempts.load(Ordering::SeqCst);
        let p_arc = Arc::new(provider);
        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&p_arc);
            handles.push(tokio::spawn(async move {
                p.force_refresh_if_matches("recovered-access-3")
                    .await
                    .unwrap()
            }));
        }
        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.unwrap());
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst) - before_401,
            1,
            "4 concurrent 401 force refreshes for the same failed token must deduplicate to 1 POST"
        );
        assert!(results.iter().all(|t| t == "recovered-access-4"));

        // 3. Proactive pre-expiry refresh (60s left, within 120s margin) hitting persistent HTTP 429
        //    falls back to the still-valid token and enters cooldown instead of hammering Box!
        let server_429 = MockServer::start().await;
        let hits_429 = Arc::new(AtomicUsize::new(0));
        let hits_429_srv = Arc::clone(&hits_429);
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(move |_req: &wiremock::Request| {
                hits_429_srv.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(429).set_body_json(serde_json::json!({
                    "error": "temporarily_unavailable",
                    "error_description": "overloaded"
                }))
            })
            .mount(&server_429)
            .await;

        let tok_path_2 = tmp.path().join("proactive_tokens.json");
        StoredOAuth2Tokens {
            access_token: "still-valid-60s".to_string(),
            refresh_token: "ref-proactive".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 3540, // 60s remaining (> 15s fallback min)
            token_type: "bearer".to_string(),
        }
        .save(&tok_path_2)
        .unwrap();

        let p_proactive = NativeOAuth2Provider::new(test_config(&server_429), tok_path_2)
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(5));
        let t1 = p_proactive.access_token().await.unwrap();
        assert_eq!(t1, "still-valid-60s");
        let after_first_hits = hits_429.load(Ordering::SeqCst);
        // Immediate subsequent calls during cooldown reuse still-valid token with ZERO extra HTTP hits!
        let t2 = p_proactive.access_token().await.unwrap();
        let t3 = p_proactive.access_token().await.unwrap();
        assert_eq!(t2, "still-valid-60s");
        assert_eq!(t3, "still-valid-60s");
        assert_eq!(
            hits_429.load(Ordering::SeqCst),
            after_first_hits,
            "cooldown must prevent thundering-herd retries while current token is still valid"
        );

        // 4. Verify AuthError::is_transient distinguishes 429/503 from permanent 400/401.
        assert!(AuthError::TokenRefreshFailed {
            status: 429,
            message: "temporarily_unavailable".to_string()
        }
        .is_transient());
        assert!(AuthError::TokenRefreshFailed {
            status: 503,
            message: "service unavailable".to_string()
        }
        .is_transient());
        assert!(!AuthError::TokenRefreshFailed {
            status: 400,
            message: "invalid_grant".to_string()
        }
        .is_transient());
    }

    #[tokio::test]
    async fn test_oauth2_cross_process_file_lock_adopts_rotated_token_without_respend() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let refresh_hits = Arc::new(AtomicUsize::new(0));
        let refresh_hits_srv = Arc::clone(&refresh_hits);

        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = refresh_hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(60))
                    .set_body_json(serde_json::json!({
                        "access_token": format!("rotated-access-{n}"),
                        "refresh_token": format!("rotated-refresh-{n}"),
                        "expires_in": 3600,
                        "token_type": "bearer"
                    }))
            })
            .mount(&server)
            .await;

        let tok_path = tmp.path().join("shared_tokens.json");
        StoredOAuth2Tokens {
            access_token: "expired-access".to_string(),
            refresh_token: "single-use-refresh-1".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 7200,
            token_type: "bearer".to_string(),
        }
        .save(&tok_path)
        .unwrap();

        // Two distinct `NativeOAuth2Provider` instances sharing `tok_path` simulate two OS
        // processes racing to refresh Box's single-use rotating refresh token concurrently.
        let proc_a = Arc::new(
            NativeOAuth2Provider::new(test_config(&server), tok_path.clone())
                .unwrap()
                .with_retry_base_delay(Duration::from_millis(5)),
        );
        let proc_b = Arc::new(
            NativeOAuth2Provider::new(test_config(&server), tok_path.clone())
                .unwrap()
                .with_retry_base_delay(Duration::from_millis(5)),
        );

        let (res_a, res_b) = tokio::join!(proc_a.access_token(), proc_b.access_token());
        assert_eq!(res_a.unwrap(), "rotated-access-1");
        assert_eq!(res_b.unwrap(), "rotated-access-1");
        assert_eq!(
            refresh_hits.load(Ordering::SeqCst),
            1,
            "cross-process advisory lock must serialize refresh and adopt rotated disk token"
        );

        // Concurrent 401 `force_refresh_if_matches` across both processes also hits Box once.
        let (r401_a, r401_b) = tokio::join!(
            proc_a.force_refresh_if_matches("rotated-access-1"),
            proc_b.force_refresh_if_matches("rotated-access-1"),
        );
        assert_eq!(r401_a.unwrap(), "rotated-access-2");
        assert_eq!(r401_b.unwrap(), "rotated-access-2");
        assert_eq!(
            refresh_hits.load(Ordering::SeqCst),
            2,
            "second peer process must adopt rotated token on disk after 401 without re-spending refresh token"
        );
    }

    /// Box invalidates the old refresh token when it answers. If the new one is not saved because
    /// whoever asked for it gave up waiting, the user has to sign in again.
    #[tokio::test]
    async fn test_oauth2_renewal_is_saved_even_when_its_caller_gives_up() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(400))
                    .set_body_json(serde_json::json!({
                        "access_token": "new-access",
                        "refresh_token": "new-refresh",
                        "expires_in": 3600,
                        "token_type": "bearer"
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("oauth2_tokens.json");
        assert!(
            wait_for_token_renewal(&tokens_path, Duration::from_millis(10)).await,
            "nothing to wait for"
        );
        StoredOAuth2Tokens {
            access_token: "stale".to_string(),
            refresh_token: "single-use".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 5000,
            token_type: "bearer".to_string(),
        }
        .save(&tokens_path)
        .unwrap();
        let provider =
            NativeOAuth2Provider::new(test_config(&server), tokens_path.clone()).unwrap();

        let gave_up =
            tokio::time::timeout(Duration::from_millis(150), provider.access_token()).await;
        assert!(gave_up.is_err());
        assert!(!wait_for_token_renewal(&tokens_path, Duration::from_millis(20)).await);
        assert!(wait_for_token_renewal(&tokens_path, Duration::from_secs(10)).await);
        let saved = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(saved.refresh_token, "new-refresh");
        assert_eq!(provider.access_token().await.unwrap(), "new-access");
    }

    fn expired_tokens(refresh_token: &str) -> StoredOAuth2Tokens {
        StoredOAuth2Tokens {
            access_token: "stale".to_string(),
            refresh_token: refresh_token.to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 7200,
            token_type: "bearer".to_string(),
        }
    }

    /// Box accepts each refresh token once, so losing the answer means signing in again.
    #[tokio::test]
    async fn test_a_renewed_sign_in_that_cannot_be_saved_is_kept_and_saved_later() {
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("tokens.json");
        expired_tokens("refresh-0").save(&tokens_path).unwrap();
        let server = MockServer::start().await;
        let (blocked, renewals) = (tokens_path.clone(), std::sync::atomic::AtomicUsize::new(0));
        Mock::given(method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let n = renewals.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = String::from_utf8_lossy(&request.body);
                assert!(
                    body.contains(&format!("refresh_token=refresh-{n}")),
                    "{body}"
                );
                if n == 0 {
                    // No file can be put here now.
                    std::fs::remove_file(&blocked).unwrap();
                    std::fs::create_dir(&blocked).unwrap();
                }
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": format!("access-{}", n + 1),
                    "refresh_token": format!("refresh-{}", n + 1),
                    "expires_in": 3600,
                }))
            })
            .mount(&server)
            .await;
        let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path.clone())
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(5));
        assert_eq!(provider.access_token().await.unwrap(), "access-1");
        assert_eq!(provider.access_token().await.unwrap(), "access-1");
        assert_eq!(provider.force_refresh().await.unwrap(), "access-2");

        std::fs::remove_dir(&tokens_path).unwrap();
        assert_eq!(provider.force_refresh().await.unwrap(), "access-3");
        let saved = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(saved.refresh_token, "refresh-3");
        assert!(provider.unsaved_tokens(false).is_none());
    }

    /// The disk was full at a renewal, and meanwhile the user signed in with another account.
    #[tokio::test]
    async fn test_an_unsaved_renewal_does_not_replace_a_newer_sign_in() {
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("tokens.json");
        expired_tokens("refresh-0").save(&tokens_path).unwrap();
        let server = MockServer::start().await;
        let blocked = tokens_path.clone();
        Mock::given(method("POST"))
            .respond_with(move |_: &wiremock::Request| {
                std::fs::remove_file(&blocked).unwrap();
                std::fs::create_dir(&blocked).unwrap();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "access-1",
                    "refresh_token": "refresh-1",
                    "expires_in": 3600,
                }))
            })
            .expect(1)
            .mount(&server)
            .await;
        let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path.clone())
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(5));
        assert_eq!(provider.access_token().await.unwrap(), "access-1");

        std::fs::remove_dir(&tokens_path).unwrap();
        let newer = StoredOAuth2Tokens {
            access_token: "newer".to_string(),
            obtained_at: Utc::now().timestamp(),
            ..expired_tokens("newer-refresh")
        };
        newer.save(&tokens_path).unwrap();
        provider.unsaved.lock().unwrap().as_mut().unwrap().next_try = tokio::time::Instant::now();
        assert_eq!(provider.access_token().await.unwrap(), "newer");
        let saved = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(saved.refresh_token, "newer-refresh");
        assert_eq!(provider.access_token().await.unwrap(), "newer");
    }

    #[test]
    fn test_writing_over_a_secret_file_leaves_nothing_of_the_old_content() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("tokens.json");
        assert!(overwrite_secret_file(&path, b"no such file").is_err());
        write_secret_file_atomic(&path, b"a long old secret").unwrap();
        for text in ["short", "a much longer secret than before"] {
            overwrite_secret_file(&path, text.as_bytes()).unwrap();
            assert_eq!(read_secret_file(&path).unwrap(), text.as_bytes());
        }
    }

    /// The page of a hotel network or a company gateway is not a refusal by Box.
    #[tokio::test]
    async fn test_only_box_can_refuse_the_sign_in() {
        let page = "<html>Please accept the terms of use</html>";
        let refusal = r#"{"error":"access_denied","error_description":"no longer allowed"}"#;
        for (status, body, refused) in [
            (200, page, false),
            (403, page, false),
            (407, page, false),
            (511, page, false),
            (403, refusal, true),
            (400, r#"{"error":"invalid_grant"}"#, true),
        ] {
            let tmp = TempDir::new().unwrap();
            let tokens_path = tmp.path().join("tokens.json");
            expired_tokens("refresh").save(&tokens_path).unwrap();
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status).set_body_string(body))
                .mount(&server)
                .await;
            let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path)
                .unwrap()
                .with_retry_base_delay(Duration::from_millis(1));
            let err = provider.access_token().await.unwrap_err();
            assert_eq!(!err.is_transient(), refused, "{status}: {err}");
        }
    }

    #[tokio::test]
    async fn test_corrupt_token_file_tolerated_and_400_non_box_html_is_transient() {
        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        std::fs::create_dir_all(tokens_path.parent().unwrap()).unwrap();
        // Truncated/corrupt JSON must not prevent constructing `NativeOAuth2Provider` for re-login.
        std::fs::write(&tokens_path, b"{truncated-json").unwrap();
        let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path.clone())
            .expect("corrupt token file must not block NativeOAuth2Provider::new");
        assert!(!provider.is_authenticated().await);

        // Non-Box HTML 400 (e.g. corporate proxy) must be transient (not sign-out refusal).
        expired_tokens("refresh-400").save(&tokens_path).unwrap();
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(400).set_body_string("<html>Bad Request from proxy</html>"),
            )
            .mount(&server)
            .await;
        let p2 = NativeOAuth2Provider::new(test_config(&server), tokens_path)
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(1));
        let err = p2.access_token().await.unwrap_err();
        assert!(
            err.is_transient(),
            "non-Box HTML 400 must be transient: {err}"
        );
    }

    #[tokio::test]
    async fn test_force_refresh_consults_unsaved_tokens_and_flush_persists_on_shutdown() {
        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        expired_tokens("refresh-0").save(&tokens_path).unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let blocked = tokens_path.clone();
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(move |_req: &Request| {
                let n = hits_clone.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    let _ = std::fs::remove_file(&blocked);
                    let _ = std::fs::create_dir(&blocked);
                }
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": format!("rotated-access-{n}"),
                    "refresh_token": format!("rotated-refresh-{n}"),
                    "expires_in": 3600,
                    "token_type": "bearer"
                }))
            })
            .mount(&server)
            .await;

        let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path.clone())
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(1));

        let tok1 = provider.access_token().await.unwrap();
        assert_eq!(tok1, "rotated-access-1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let adopted = provider
            .force_refresh_if_matches("stale-tok")
            .await
            .unwrap();
        assert_eq!(adopted, "rotated-access-1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        std::fs::remove_dir(&tokens_path).unwrap();
        provider.flush_unsaved_tokens().await;
        let persisted = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(persisted.access_token, "rotated-access-1");
        assert_eq!(persisted.refresh_token, "rotated-refresh-1");
    }
}
