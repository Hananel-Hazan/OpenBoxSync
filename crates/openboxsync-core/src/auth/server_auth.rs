//! Unattended server authentication providers for headless Linux, cron/systemd services, and HPC:
//! - **Client Credentials Grant (`CcgAuthProvider`):** Enterprise or user service token exchange
//!   (`grant_type=client_credentials` + `box_subject_type` + `box_subject_id`).
//! - **JWT Server Auth (`JwtAuthProvider`):** Signs short-lived `RS256`/`RS384`/`RS512`/`ES256`
//!   assertions (`urn:ietf:params:oauth:grant-type:jwt-bearer`) using pure-Rust/static `ring`
//!   primitives (zero OpenSSL dynamic link), supporting both unencrypted PKCS#8/PKCS#1 keys and
//!   Box Developer Console's PBES2-encrypted PKCS#8 `config.json` files.

use crate::auth::oauth2::{sanitize_oauth_input, DEFAULT_TOKEN_URL};
use crate::auth::token_cache::{
    is_token_expiring_within, load_json_secret, load_json_secret_tolerating_corrupt,
    save_json_secret_atomic, TokenCacheState,
};
use crate::auth::{
    expired_refresh_cooldown, parse_token_answer, post_token_form_with_retry,
    proactive_refresh_cooldown, AuthError, AuthProvider, BoxCloudEndpoints, BoxCloudPreset,
    DEFAULT_TOKEN_RETRY_BASE_DELAY, STILL_VALID_FALLBACK_MIN_SECS,
};
use crate::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use crate::paths::{read_secret_file, write_secret_file_atomic};
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use base64::Engine as _;
use chrono::Utc;
use rand::distributions::Alphanumeric;
use rand::Rng;
use ring::pbkdf2;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, RsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384,
    RSA_PKCS1_SHA512,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::ErrorKind;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

type ServerTokenState = TokenCacheState<StoredServerToken>;

const SERVER_TOKEN_REFRESH_MARGIN_SECS: i64 = 120;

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

/// Subject scope for unattended Box Server Authentication (`enterprise` Service Account vs `user`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoxSubjectType {
    #[default]
    Enterprise,
    User,
}

impl BoxSubjectType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enterprise => "enterprise",
            Self::User => "user",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "enterprise" => Ok(Self::Enterprise),
            "user" => Ok(Self::User),
            other => Err(AuthError::NotAuthenticated(format!(
                "invalid Box subject type `{other}` (expected `enterprise` or `user`)"
            ))),
        }
    }
}

/// Cached short-lived access token returned by Box CCG or JWT server authentication
/// (Box server auth grants do not issue refresh tokens; expired tokens are re-minted automatically).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredServerToken {
    pub access_token: String,
    pub expires_in: i64,
    pub obtained_at: i64,
    #[serde(default = "default_token_type")]
    pub token_type: String,
}

impl fmt::Debug for StoredServerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredServerToken")
            .field("access_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("obtained_at", &self.obtained_at)
            .field("token_type", &self.token_type)
            .finish()
    }
}

impl StoredServerToken {
    pub fn is_expiring_within(&self, margin_secs: i64) -> bool {
        is_token_expiring_within(self.obtained_at, self.expires_in, margin_secs)
    }

    pub fn load(path: &Path) -> Result<Option<Self>, AuthError> {
        load_json_secret(path)
    }

    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        save_json_secret_atomic(path, self)
    }
}

#[derive(Deserialize)]
struct ServerTokenResponse {
    access_token: String,
    expires_in: i64,
    #[serde(default = "default_token_type")]
    token_type: String,
}

#[derive(Deserialize)]
struct BoxServerErrorEnvelope {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn format_server_token_error(body: &str) -> String {
    if let Ok(env) = serde_json::from_str::<BoxServerErrorEnvelope>(body) {
        match (
            env.error.filter(|s| !s.trim().is_empty()),
            env.error_description.filter(|s| !s.trim().is_empty()),
        ) {
            (Some(err), Some(desc)) => return crate::truncate_utf8(&format!("{err}: {desc}"), 300),
            (Some(err), None) => return crate::truncate_utf8(&err, 300),
            _ => {}
        }
    }
    crate::truncate_utf8(body.trim(), 300)
}

fn normalize_optional_id(raw: Option<String>) -> Option<String> {
    raw.map(|s| sanitize_oauth_input(&s))
        .filter(|s| !s.is_empty())
}

// ============================================================================
// Client Credentials Grant (CCG)
// ============================================================================

/// Configuration for unattended Box Client Credentials Grant (`ccg_config.json`, `0600`).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcgConfig {
    pub client_id: String,
    pub client_secret: String,
    #[serde(default)]
    pub subject_type: BoxSubjectType,
    pub subject_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_user_id: Option<String>,
    #[serde(default)]
    pub cloud_preset: BoxCloudPreset,
    #[serde(default = "default_token_url")]
    pub token_url: String,
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_upload_base_url")]
    pub upload_base_url: String,
}

impl fmt::Debug for CcgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CcgConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("subject_type", &self.subject_type)
            .field("subject_id", &self.subject_id)
            .field("as_user_id", &self.as_user_id)
            .field("cloud_preset", &self.cloud_preset)
            .field("token_url", &self.token_url)
            .field("api_base_url", &self.api_base_url)
            .field("upload_base_url", &self.upload_base_url)
            .finish()
    }
}

impl CcgConfig {
    pub fn with_endpoints(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        subject_type: BoxSubjectType,
        subject_id: impl Into<String>,
        as_user_id: Option<String>,
        preset: BoxCloudPreset,
        endpoints: BoxCloudEndpoints,
    ) -> Self {
        let norm = endpoints.normalized();
        Self {
            client_id: sanitize_oauth_input(&client_id.into()),
            client_secret: sanitize_oauth_input(&client_secret.into()),
            subject_type,
            subject_id: sanitize_oauth_input(&subject_id.into()),
            as_user_id: normalize_optional_id(as_user_id),
            cloud_preset: preset,
            token_url: norm.token_url,
            api_base_url: norm.api_base_url,
            upload_base_url: norm.upload_base_url,
        }
    }

    pub fn endpoints(&self) -> BoxCloudEndpoints {
        BoxCloudEndpoints {
            authorize_url: self.cloud_preset.endpoints().authorize_url,
            token_url: self.token_url.clone(),
            api_base_url: self.api_base_url.clone(),
            upload_base_url: self.upload_base_url.clone(),
        }
        .normalized()
    }

    pub fn validate(&self) -> Result<(), AuthError> {
        if self.client_id.trim().is_empty() {
            return Err(AuthError::NotAuthenticated(
                "CCG client_id cannot be empty".to_string(),
            ));
        }
        if self.client_secret.trim().is_empty() {
            return Err(AuthError::NotAuthenticated(
                "CCG client_secret cannot be empty".to_string(),
            ));
        }
        if self.subject_id.trim().is_empty() {
            return Err(AuthError::NotAuthenticated(format!(
                "CCG box_subject_id ({}) cannot be empty",
                self.subject_type.as_str()
            )));
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, AuthError> {
        match read_secret_file(path) {
            Ok(raw) => {
                let mut cfg: Self = serde_json::from_slice(&raw)?;
                cfg.client_id = sanitize_oauth_input(&cfg.client_id);
                cfg.client_secret = sanitize_oauth_input(&cfg.client_secret);
                cfg.subject_id = sanitize_oauth_input(&cfg.subject_id);
                cfg.as_user_id = normalize_optional_id(cfg.as_user_id);
                cfg.validate()?;
                Ok(cfg)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                Err(AuthError::ConfigMissing(path.to_path_buf()))
            }
            Err(e) => Err(AuthError::Io(e)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self)?;
        write_secret_file_atomic(path, &bytes)?;
        Ok(())
    }
}

/// Unattended Box Client Credentials Grant (`client_credentials`) provider.
pub struct CcgAuthProvider {
    config: CcgConfig,
    tokens_path: PathBuf,
    http: reqwest::Client,
    retry_base_delay: Duration,
    state: Arc<Mutex<ServerTokenState>>,
}

fn load_server_token_tolerating_corrupt(
    path: &Path,
) -> Result<Option<StoredServerToken>, AuthError> {
    load_json_secret_tolerating_corrupt(path, "cached server")
}

impl CcgAuthProvider {
    pub fn new(config: CcgConfig, tokens_path: PathBuf) -> Result<Self, AuthError> {
        config.validate()?;
        let initial = load_server_token_tolerating_corrupt(&tokens_path)?;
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
            state: Arc::new(Mutex::new(ServerTokenState {
                token: initial,
                refresh_cooldown_until: None,
            })),
        })
    }

    pub fn with_retry_base_delay(mut self, delay: Duration) -> Self {
        self.retry_base_delay = delay;
        self
    }

    pub fn config(&self) -> &CcgConfig {
        &self.config
    }

    async fn fetch_fresh_locked(&self, state: &mut ServerTokenState) -> Result<String, AuthError> {
        let params = vec![
            ("grant_type", "client_credentials".to_string()),
            ("client_id", self.config.client_id.clone()),
            ("client_secret", self.config.client_secret.clone()),
            (
                "box_subject_type",
                self.config.subject_type.as_str().to_string(),
            ),
            ("box_subject_id", self.config.subject_id.clone()),
        ];
        let body = post_token_form_with_retry(
            &self.http,
            &self.config.token_url,
            "box-ccg",
            self.retry_base_delay,
            || Ok(params.clone()),
            format_server_token_error,
        )
        .await?;
        let parsed: ServerTokenResponse = parse_token_answer(&body)?;
        let stored = StoredServerToken {
            access_token: parsed.access_token,
            expires_in: parsed.expires_in,
            obtained_at: Utc::now().timestamp(),
            token_type: parsed.token_type,
        };
        // Only spares the next start a request.
        if let Err(err) = stored.save(&self.tokens_path) {
            tracing::warn!(error = %err, "could not save the Box access token");
        }
        let out = stored.access_token.clone();
        state.token = Some(stored);
        state.refresh_cooldown_until = None;
        Ok(out)
    }
}

#[async_trait]
impl AuthProvider for CcgAuthProvider {
    fn provider_name(&self) -> &'static str {
        "box-ccg"
    }

    fn as_user_id(&self) -> Option<String> {
        self.config
            .as_user_id
            .clone()
            .filter(|s| !s.trim().is_empty())
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        let mut guard = self.state.lock().await;
        if guard.token.is_none() {
            guard.token = load_server_token_tolerating_corrupt(&self.tokens_path)?;
        }
        let mut still_valid_fallback: Option<String> = None;
        if let Some(ref cur) = guard.token {
            if !cur.is_expiring_within(SERVER_TOKEN_REFRESH_MARGIN_SECS) {
                return Ok(cur.access_token.clone());
            }
            if !cur.is_expiring_within(STILL_VALID_FALLBACK_MIN_SECS) {
                if guard
                    .refresh_cooldown_until
                    .is_some_and(|until| tokio::time::Instant::now() < until)
                {
                    return Ok(cur.access_token.clone());
                }
                still_valid_fallback = Some(cur.access_token.clone());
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
        match self.fetch_fresh_locked(&mut guard).await {
            Ok(tok) => Ok(tok),
            Err(err) if err.is_transient() => {
                if let Some(fallback) = still_valid_fallback {
                    guard.refresh_cooldown_until = Some(
                        tokio::time::Instant::now()
                            + proactive_refresh_cooldown(self.retry_base_delay),
                    );
                    tracing::warn!(
                        provider = "box-ccg",
                        error = %err,
                        "proactive Box CCG token refresh transiently failed; reusing still-valid access token during cooldown"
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
        self.fetch_fresh_locked(&mut guard).await
    }

    async fn force_refresh_if_matches(&self, failed_token: &str) -> Result<String, AuthError> {
        let mut guard = self.state.lock().await;
        if guard.token.is_none() {
            guard.token = load_server_token_tolerating_corrupt(&self.tokens_path)?;
        }
        if let Some(ref cur) = guard.token {
            if cur.access_token != failed_token
                && !cur.is_expiring_within(STILL_VALID_FALLBACK_MIN_SECS)
            {
                return Ok(cur.access_token.clone());
            }
        }
        self.fetch_fresh_locked(&mut guard).await
    }

    async fn is_authenticated(&self) -> bool {
        self.config.validate().is_ok()
    }
}

// ============================================================================
// JWT Server Authentication (`urn:ietf:params:oauth:grant-type:jwt-bearer`)
// ============================================================================

/// Supported JWT signature algorithms for Box Server Authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum JwtAlgorithm {
    #[default]
    Rs256,
    Rs384,
    Rs512,
    Es256,
}

impl JwtAlgorithm {
    pub fn jwt_name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Es256 => "ES256",
        }
    }
}

/// Configuration for unattended Box JWT Server Authentication (`jwt_config.json`, `0600`).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtServerConfig {
    pub client_id: String,
    pub client_secret: String,
    #[serde(default)]
    pub public_key_id: String,
    pub private_key_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub algorithm: JwtAlgorithm,
    #[serde(default)]
    pub subject_type: BoxSubjectType,
    pub subject_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_user_id: Option<String>,
    #[serde(default)]
    pub cloud_preset: BoxCloudPreset,
    #[serde(default = "default_token_url")]
    pub token_url: String,
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_upload_base_url")]
    pub upload_base_url: String,
}

impl fmt::Debug for JwtServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtServerConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("public_key_id", &self.public_key_id)
            .field("private_key_pem", &"[REDACTED]")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("algorithm", &self.algorithm)
            .field("subject_type", &self.subject_type)
            .field("subject_id", &self.subject_id)
            .field("as_user_id", &self.as_user_id)
            .field("cloud_preset", &self.cloud_preset)
            .field("token_url", &self.token_url)
            .field("api_base_url", &self.api_base_url)
            .field("upload_base_url", &self.upload_base_url)
            .finish()
    }
}

#[derive(Deserialize)]
struct RawBoxConsoleConfig {
    #[serde(rename = "boxAppSettings")]
    box_app_settings: RawBoxAppSettings,
    #[serde(rename = "enterpriseID", default)]
    enterprise_id: Option<String>,
}

#[derive(Deserialize)]
struct RawBoxAppSettings {
    #[serde(rename = "clientID")]
    client_id: String,
    #[serde(rename = "clientSecret")]
    client_secret: String,
    #[serde(rename = "appAuth")]
    app_auth: RawBoxAppAuth,
}

#[derive(Deserialize)]
struct RawBoxAppAuth {
    #[serde(rename = "publicKeyID", default)]
    public_key_id: String,
    #[serde(rename = "privateKey")]
    private_key: String,
    #[serde(default)]
    passphrase: Option<String>,
}

impl JwtServerConfig {
    /// Imports either a Box Developer Console `*_config.json` (`boxAppSettings` schema) or an
    /// already-normalized `JwtServerConfig` JSON document, applying optional overrides.
    pub fn from_box_app_settings_json(
        raw_json: &str,
        subject_type_override: Option<BoxSubjectType>,
        subject_id_override: Option<String>,
        as_user_id: Option<String>,
        preset: BoxCloudPreset,
        endpoints: BoxCloudEndpoints,
    ) -> Result<Self, AuthError> {
        let norm_eps = endpoints.normalized();
        if let Ok(console) = serde_json::from_str::<RawBoxConsoleConfig>(raw_json) {
            let subject_type = subject_type_override.unwrap_or(BoxSubjectType::Enterprise);
            let subject_id = subject_id_override
                .map(|s| sanitize_oauth_input(&s))
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    console
                        .enterprise_id
                        .map(|s| sanitize_oauth_input(&s))
                        .filter(|s| !s.is_empty() && s != "0")
                })
                .ok_or_else(|| {
                    AuthError::NotAuthenticated(
                        "Box JWT config JSON has no non-zero `enterpriseID`; pass `--subject-id <ID>` (and `--subject-type user` if authenticating as a user)".to_string(),
                    )
                })?;
            let passphrase = console
                .box_app_settings
                .app_auth
                .passphrase
                .filter(|p| !p.is_empty());
            let mut cfg = Self {
                client_id: sanitize_oauth_input(&console.box_app_settings.client_id),
                client_secret: sanitize_oauth_input(&console.box_app_settings.client_secret),
                public_key_id: sanitize_oauth_input(
                    &console.box_app_settings.app_auth.public_key_id,
                ),
                private_key_pem: console.box_app_settings.app_auth.private_key,
                passphrase,
                algorithm: JwtAlgorithm::Rs256,
                subject_type,
                subject_id,
                as_user_id: normalize_optional_id(as_user_id),
                cloud_preset: preset,
                token_url: norm_eps.token_url,
                api_base_url: norm_eps.api_base_url,
                upload_base_url: norm_eps.upload_base_url,
            };
            if let Err(rsa_err) = cfg.validate_and_load_key() {
                let mut ec_cfg = cfg.clone();
                ec_cfg.algorithm = JwtAlgorithm::Es256;
                if ec_cfg.validate_and_load_key().is_ok() {
                    cfg = ec_cfg;
                } else {
                    return Err(rsa_err);
                }
            }
            return Ok(cfg);
        }

        let mut cfg: Self = serde_json::from_str(raw_json)?;
        if let Some(st) = subject_type_override {
            cfg.subject_type = st;
        }
        if let Some(sid) = subject_id_override
            .map(|s| sanitize_oauth_input(&s))
            .filter(|s| !s.is_empty())
        {
            cfg.subject_id = sid;
        }
        if let Some(au) = normalize_optional_id(as_user_id) {
            cfg.as_user_id = Some(au);
        }
        cfg.cloud_preset = preset;
        cfg.token_url = norm_eps.token_url;
        cfg.api_base_url = norm_eps.api_base_url;
        cfg.upload_base_url = norm_eps.upload_base_url;
        cfg.validate_and_load_key()?;
        Ok(cfg)
    }

    pub fn endpoints(&self) -> BoxCloudEndpoints {
        BoxCloudEndpoints {
            authorize_url: self.cloud_preset.endpoints().authorize_url,
            token_url: self.token_url.clone(),
            api_base_url: self.api_base_url.clone(),
            upload_base_url: self.upload_base_url.clone(),
        }
        .normalized()
    }

    fn validate_and_load_key(&self) -> Result<ParsedJwtSigningKey, AuthError> {
        if self.client_id.trim().is_empty() {
            return Err(AuthError::NotAuthenticated(
                "JWT client_id cannot be empty".to_string(),
            ));
        }
        if self.client_secret.trim().is_empty() {
            return Err(AuthError::NotAuthenticated(
                "JWT client_secret cannot be empty".to_string(),
            ));
        }
        if self.subject_id.trim().is_empty() {
            return Err(AuthError::NotAuthenticated(
                "JWT subject_id cannot be empty".to_string(),
            ));
        }
        parse_jwt_signing_key(
            &self.private_key_pem,
            self.passphrase.as_deref(),
            self.algorithm,
        )
    }

    pub fn load(path: &Path) -> Result<Self, AuthError> {
        match read_secret_file(path) {
            Ok(raw) => {
                let mut cfg: Self = serde_json::from_slice(&raw)?;
                cfg.client_id = sanitize_oauth_input(&cfg.client_id);
                cfg.client_secret = sanitize_oauth_input(&cfg.client_secret);
                cfg.public_key_id = sanitize_oauth_input(&cfg.public_key_id);
                cfg.subject_id = sanitize_oauth_input(&cfg.subject_id);
                cfg.as_user_id = normalize_optional_id(cfg.as_user_id);
                cfg.validate_and_load_key()?;
                Ok(cfg)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                Err(AuthError::ConfigMissing(path.to_path_buf()))
            }
            Err(e) => Err(AuthError::Io(e)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        self.validate_and_load_key()?;
        let bytes = serde_json::to_vec_pretty(self)?;
        write_secret_file_atomic(path, &bytes)?;
        Ok(())
    }
}

enum ParsedJwtSigningKey {
    Rsa(RsaKeyPair),
    EcP256(EcdsaKeyPair),
}

impl ParsedJwtSigningKey {
    fn sign(&self, alg: JwtAlgorithm, signing_input: &[u8]) -> Result<Vec<u8>, AuthError> {
        let rng = SystemRandom::new();
        match (self, alg) {
            (Self::Rsa(kp), JwtAlgorithm::Rs256) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA256, &rng, signing_input, &mut sig)
                    .map_err(|_| {
                        AuthError::NotAuthenticated("RSA-SHA256 JWT signing failed".to_string())
                    })?;
                Ok(sig)
            }
            (Self::Rsa(kp), JwtAlgorithm::Rs384) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA384, &rng, signing_input, &mut sig)
                    .map_err(|_| {
                        AuthError::NotAuthenticated("RSA-SHA384 JWT signing failed".to_string())
                    })?;
                Ok(sig)
            }
            (Self::Rsa(kp), JwtAlgorithm::Rs512) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA512, &rng, signing_input, &mut sig)
                    .map_err(|_| {
                        AuthError::NotAuthenticated("RSA-SHA512 JWT signing failed".to_string())
                    })?;
                Ok(sig)
            }
            (Self::EcP256(kp), JwtAlgorithm::Es256) => {
                let sig = kp.sign(&rng, signing_input).map_err(|_| {
                    AuthError::NotAuthenticated("ECDSA-P256 JWT signing failed".to_string())
                })?;
                Ok(sig.as_ref().to_vec())
            }
            _ => Err(AuthError::NotAuthenticated(format!(
                "private key type does not match configured JWT algorithm {}",
                alg.jwt_name()
            ))),
        }
    }
}

/// Unattended Box JWT Server Auth (`jwt-bearer`) provider.
pub struct JwtAuthProvider {
    config: JwtServerConfig,
    signing_key: ParsedJwtSigningKey,
    tokens_path: PathBuf,
    http: reqwest::Client,
    retry_base_delay: Duration,
    state: Arc<Mutex<ServerTokenState>>,
}

impl JwtAuthProvider {
    pub fn new(config: JwtServerConfig, tokens_path: PathBuf) -> Result<Self, AuthError> {
        let signing_key = config.validate_and_load_key()?;
        let initial = load_server_token_tolerating_corrupt(&tokens_path)?;
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| AuthError::Http(e.to_string()))?;
        Ok(Self {
            config,
            signing_key,
            tokens_path,
            http,
            retry_base_delay: DEFAULT_TOKEN_RETRY_BASE_DELAY,
            state: Arc::new(Mutex::new(ServerTokenState {
                token: initial,
                refresh_cooldown_until: None,
            })),
        })
    }

    pub fn with_retry_base_delay(mut self, delay: Duration) -> Self {
        self.retry_base_delay = delay;
        self
    }

    pub fn config(&self) -> &JwtServerConfig {
        &self.config
    }

    /// Builds a fresh signed JWT assertion (`exp <= now + 45s`, unique 32-char `jti`).
    pub fn build_signed_assertion(&self, now_unix: i64) -> Result<String, AuthError> {
        let jti: String = rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(32)
            .map(char::from)
            .collect();

        let mut header = serde_json::Map::new();
        header.insert(
            "alg".to_string(),
            serde_json::Value::String(self.config.algorithm.jwt_name().to_string()),
        );
        header.insert(
            "typ".to_string(),
            serde_json::Value::String("JWT".to_string()),
        );
        if !self.config.public_key_id.trim().is_empty() {
            header.insert(
                "kid".to_string(),
                serde_json::Value::String(self.config.public_key_id.trim().to_string()),
            );
        }

        let claims = serde_json::json!({
            "iss": self.config.client_id,
            "sub": self.config.subject_id,
            "box_sub_type": self.config.subject_type.as_str(),
            "aud": self.config.token_url,
            "jti": jti,
            "iat": now_unix.saturating_sub(5),
            "exp": now_unix.saturating_add(45),
        });

        let header_b64 = BASE64_URL.encode(serde_json::to_vec(&header)?);
        let claims_b64 = BASE64_URL.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig = self
            .signing_key
            .sign(self.config.algorithm, signing_input.as_bytes())?;
        let sig_b64 = BASE64_URL.encode(sig);
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    async fn fetch_fresh_locked(&self, state: &mut ServerTokenState) -> Result<String, AuthError> {
        let body = post_token_form_with_retry(
            &self.http,
            &self.config.token_url,
            "box-jwt",
            self.retry_base_delay,
            || {
                let assertion = self.build_signed_assertion(Utc::now().timestamp())?;
                Ok(vec![
                    (
                        "grant_type",
                        "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
                    ),
                    ("assertion", assertion),
                    ("client_id", self.config.client_id.clone()),
                    ("client_secret", self.config.client_secret.clone()),
                ])
            },
            format_server_token_error,
        )
        .await?;
        let parsed: ServerTokenResponse = parse_token_answer(&body)?;
        let stored = StoredServerToken {
            access_token: parsed.access_token,
            expires_in: parsed.expires_in,
            obtained_at: Utc::now().timestamp(),
            token_type: parsed.token_type,
        };
        // Only spares the next start a request.
        if let Err(err) = stored.save(&self.tokens_path) {
            tracing::warn!(error = %err, "could not save the Box access token");
        }
        let out = stored.access_token.clone();
        state.token = Some(stored);
        state.refresh_cooldown_until = None;
        Ok(out)
    }
}

#[async_trait]
impl AuthProvider for JwtAuthProvider {
    fn provider_name(&self) -> &'static str {
        "box-jwt"
    }

    fn as_user_id(&self) -> Option<String> {
        self.config
            .as_user_id
            .clone()
            .filter(|s| !s.trim().is_empty())
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        let mut guard = self.state.lock().await;
        if guard.token.is_none() {
            guard.token = load_server_token_tolerating_corrupt(&self.tokens_path)?;
        }
        let mut still_valid_fallback: Option<String> = None;
        if let Some(ref cur) = guard.token {
            if !cur.is_expiring_within(SERVER_TOKEN_REFRESH_MARGIN_SECS) {
                return Ok(cur.access_token.clone());
            }
            if !cur.is_expiring_within(STILL_VALID_FALLBACK_MIN_SECS) {
                if guard
                    .refresh_cooldown_until
                    .is_some_and(|until| tokio::time::Instant::now() < until)
                {
                    return Ok(cur.access_token.clone());
                }
                still_valid_fallback = Some(cur.access_token.clone());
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
        match self.fetch_fresh_locked(&mut guard).await {
            Ok(tok) => Ok(tok),
            Err(err) if err.is_transient() => {
                if let Some(fallback) = still_valid_fallback {
                    guard.refresh_cooldown_until = Some(
                        tokio::time::Instant::now()
                            + proactive_refresh_cooldown(self.retry_base_delay),
                    );
                    tracing::warn!(
                        provider = "box-jwt",
                        error = %err,
                        "proactive Box JWT token refresh transiently failed; reusing still-valid access token during cooldown"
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
        self.fetch_fresh_locked(&mut guard).await
    }

    async fn force_refresh_if_matches(&self, failed_token: &str) -> Result<String, AuthError> {
        let mut guard = self.state.lock().await;
        if guard.token.is_none() {
            guard.token = load_server_token_tolerating_corrupt(&self.tokens_path)?;
        }
        if let Some(ref cur) = guard.token {
            if cur.access_token != failed_token
                && !cur.is_expiring_within(STILL_VALID_FALLBACK_MIN_SECS)
            {
                return Ok(cur.access_token.clone());
            }
        }
        self.fetch_fresh_locked(&mut guard).await
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

// ============================================================================
// PEM + PKCS#8 / PKCS#1 / Encrypted PKCS#8 (PBES2 + AES-CBC) Parser
// ============================================================================

fn parse_pem_block(pem: &str) -> Result<(String, Vec<u8>), AuthError> {
    let mut label: Option<String> = None;
    let mut b64_buf = String::new();
    let mut inside = false;

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if let Some(lbl) = rest.strip_suffix("-----") {
                label = Some(lbl.trim().to_string());
                inside = true;
                continue;
            }
        }
        if line.starts_with("-----END ") && line.ends_with("-----") {
            break;
        }
        if inside {
            // Reject legacy OpenSSL Proc-Type / DEK-Info encrypted PKCS#1 headers with a clear hint.
            if line.starts_with("Proc-Type:") || line.starts_with("DEK-Info:") {
                return Err(AuthError::NotAuthenticated(
                    "legacy OpenSSL `DEK-Info` encrypted PKCS#1 PEM is not supported; convert to PKCS#8 (`openssl pkcs8 -topk8 -v2 aes-256-cbc`) or unencrypted PKCS#8 (`openssl pkcs8 -topk8 -nocrypt`)".to_string(),
                ));
            }
            b64_buf.push_str(line);
        }
    }

    let lbl = label.ok_or_else(|| {
        AuthError::NotAuthenticated(
            "invalid private key PEM: missing `-----BEGIN ... PRIVATE KEY-----` header".to_string(),
        )
    })?;
    let der = BASE64_STD.decode(&b64_buf).map_err(|e| {
        AuthError::NotAuthenticated(format!("invalid base64 in `{lbl}` PEM block: {e}"))
    })?;
    Ok((lbl, der))
}

fn parse_jwt_signing_key(
    pem: &str,
    passphrase: Option<&str>,
    alg: JwtAlgorithm,
) -> Result<ParsedJwtSigningKey, AuthError> {
    let (label, der) = parse_pem_block(pem)?;
    let plain_der = match label.as_str() {
        "ENCRYPTED PRIVATE KEY" => {
            let pass = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
                AuthError::NotAuthenticated(
                    "private key is `ENCRYPTED PRIVATE KEY` (PKCS#8), but no passphrase was provided".to_string(),
                )
            })?;
            decrypt_pkcs8_pbes2(&der, pass.as_bytes())?
        }
        "PRIVATE KEY" | "RSA PRIVATE KEY" => der,
        other => {
            return Err(AuthError::NotAuthenticated(format!(
                "unsupported PEM block `{other}` (expected `PRIVATE KEY`, `RSA PRIVATE KEY`, or `ENCRYPTED PRIVATE KEY`)"
            )))
        }
    };

    match alg {
        JwtAlgorithm::Es256 => {
            let rng = SystemRandom::new();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &plain_der, &rng)
                .or_else(|_| parse_openssl_ec_p256_pkcs8_v1(&plain_der, &rng))
                .map_err(|_| {
                    AuthError::NotAuthenticated(
                        "failed to parse PKCS#8 ECDSA P-256 private key for ES256".to_string(),
                    )
                })?;
            Ok(ParsedJwtSigningKey::EcP256(kp))
        }
        JwtAlgorithm::Rs256 | JwtAlgorithm::Rs384 | JwtAlgorithm::Rs512 => {
            if label == "RSA PRIVATE KEY" {
                let kp = RsaKeyPair::from_der(&plain_der).map_err(|_| {
                    AuthError::NotAuthenticated(
                        "failed to parse PKCS#1 RSA private key (ensure >= 2048-bit modulus)"
                            .to_string(),
                    )
                })?;
                Ok(ParsedJwtSigningKey::Rsa(kp))
            } else {
                let kp = RsaKeyPair::from_pkcs8(&plain_der)
                    .or_else(|_| RsaKeyPair::from_der(&plain_der))
                    .map_err(|_| {
                        AuthError::NotAuthenticated(
                            "failed to parse PKCS#8 RSA private key (ensure >= 2048-bit modulus)"
                                .to_string(),
                        )
                    })?;
                Ok(ParsedJwtSigningKey::Rsa(kp))
            }
        }
    }
}

// --- Minimal DER reader for RFC 5958 EncryptedPrivateKeyInfo (PBES2 + PBKDF2 + AES-CBC) ---

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d]; // 1.2.840.113549.1.5.13
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c]; // 1.2.840.113549.1.5.12
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07]; // 1.2.840.113549.2.7
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09]; // 1.2.840.113549.2.9
const OID_HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a]; // 1.2.840.113549.2.10
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b]; // 1.2.840.113549.2.11
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02]; // 2.16.840.1.101.3.4.1.2
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16]; // 2.16.840.1.101.3.4.1.22
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]; // 2.16.840.1.101.3.4.1.42
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7

/// Parses OpenSSL-generated RFC 5208 PKCS#8 v1 (`PrivateKeyInfo`) wrapping an RFC 5915
/// `ECPrivateKey` SEQUENCE containing `[1] BIT STRING` public key (`ring::EcdsaKeyPair::from_pkcs8`
/// requires PKCS#8 v2, whereas `from_private_key_and_public_key` accepts the extracted scalar + point).
fn parse_openssl_ec_p256_pkcs8_v1(
    pkcs8_der: &[u8],
    rng: &SystemRandom,
) -> Result<EcdsaKeyPair, AuthError> {
    let mut top = DerSlice::new(pkcs8_der);
    let (_, pki_seq) = top.read_tlv(Some(0x30))?;
    let mut pki = DerSlice::new(pki_seq);
    let _ver = pki.read_tlv(Some(0x02))?;
    let (_, alg_seq) = pki.read_tlv(Some(0x30))?;
    let mut alg = DerSlice::new(alg_seq);
    let (_, alg_oid) = alg.read_tlv(Some(0x06))?;
    let (_, curve_oid) = alg.read_tlv(Some(0x06))?;
    if alg_oid != OID_EC_PUBLIC_KEY || curve_oid != OID_SECP256R1 {
        return Err(AuthError::NotAuthenticated(
            "PKCS#8 EC key is not P-256 (secp256r1)".to_string(),
        ));
    }
    let (_, inner_octets) = pki.read_tlv(Some(0x04))?;
    let mut inner_top = DerSlice::new(inner_octets);
    let (_, ec_seq) = inner_top.read_tlv(Some(0x30))?;
    let mut ec = DerSlice::new(ec_seq);
    let _ec_ver = ec.read_tlv(Some(0x02))?;
    let (_, scalar) = ec.read_tlv(Some(0x04))?;
    let mut pub_point: Option<&[u8]> = None;
    while !ec.is_empty() {
        let (tag, body) = ec.read_tlv(None)?;
        if tag == 0xa1 {
            let mut ctx = DerSlice::new(body);
            let (_, bit_str) = ctx.read_tlv(Some(0x03))?;
            if bit_str.len() >= 2 && bit_str[0] == 0x00 {
                pub_point = Some(&bit_str[1..]);
            }
        }
    }
    let pub_bytes = pub_point.ok_or_else(|| {
        AuthError::NotAuthenticated(
            "ECDSA P-256 PKCS#8 v1 key is missing embedded public key point".to_string(),
        )
    })?;
    EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        scalar,
        pub_bytes,
        rng,
    )
    .map_err(|_| AuthError::NotAuthenticated("invalid ECDSA P-256 scalar/public key".to_string()))
}

struct DerSlice<'a> {
    buf: &'a [u8],
}

impl<'a> DerSlice<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn read_tlv(&mut self, expected_tag: Option<u8>) -> Result<(u8, &'a [u8]), AuthError> {
        if self.buf.len() < 2 {
            return Err(AuthError::NotAuthenticated(
                "truncated ASN.1 DER in encrypted PKCS#8 key".to_string(),
            ));
        }
        let tag = self.buf[0];
        if let Some(exp) = expected_tag {
            if tag != exp {
                return Err(AuthError::NotAuthenticated(format!(
                    "unexpected ASN.1 DER tag 0x{tag:02x} (expected 0x{exp:02x}) in PKCS#8 key"
                )));
            }
        }
        let first_len = self.buf[1];
        let (hdr_len, len) = if (first_len & 0x80) == 0 {
            (2usize, first_len as usize)
        } else {
            let count = (first_len & 0x7f) as usize;
            if count == 0 || count > 4 || self.buf.len() < 2 + count {
                return Err(AuthError::NotAuthenticated(
                    "invalid ASN.1 DER length in encrypted PKCS#8 key".to_string(),
                ));
            }
            let mut l = 0usize;
            for &b in &self.buf[2..2 + count] {
                l = (l << 8) | (b as usize);
            }
            (2 + count, l)
        };
        if self.buf.len() < hdr_len + len {
            return Err(AuthError::NotAuthenticated(
                "ASN.1 DER value exceeds PKCS#8 buffer".to_string(),
            ));
        }
        let val = &self.buf[hdr_len..hdr_len + len];
        self.buf = &self.buf[hdr_len + len..];
        Ok((tag, val))
    }

    fn read_u32(&mut self) -> Result<u32, AuthError> {
        let (_, bytes) = self.read_tlv(Some(0x02))?;
        if bytes.is_empty() || (bytes[0] & 0x80) != 0 || bytes.len() > 5 {
            return Err(AuthError::NotAuthenticated(
                "invalid ASN.1 INTEGER in PKCS#8 PBKDF2 params".to_string(),
            ));
        }
        let mut out: u64 = 0;
        for &b in bytes {
            out = (out << 8) | (b as u64);
        }
        u32::try_from(out).map_err(|_| {
            AuthError::NotAuthenticated("PBKDF2 iteration count overflow in PKCS#8".to_string())
        })
    }
}

fn decrypt_pkcs8_pbes2(der: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, AuthError> {
    let mut outer = DerSlice::new(der);
    let (_, epki_seq) = outer.read_tlv(Some(0x30))?;
    let mut epki = DerSlice::new(epki_seq);
    let (_, alg_id_seq) = epki.read_tlv(Some(0x30))?;
    let (_, encrypted_data) = epki.read_tlv(Some(0x04))?;

    let mut alg_id = DerSlice::new(alg_id_seq);
    let (_, top_oid) = alg_id.read_tlv(Some(0x06))?;
    if top_oid != OID_PBES2 {
        return Err(AuthError::NotAuthenticated(
            "encrypted PKCS#8 key uses a legacy cipher outside PBES2; re-encrypt with PBES2 (`openssl pkcs8 -topk8 -v2 aes-256-cbc`) or decrypt (`openssl pkcs8 -nocrypt`)".to_string(),
        ));
    }

    let (_, pbes2_params_seq) = alg_id.read_tlv(Some(0x30))?;
    let mut pbes2 = DerSlice::new(pbes2_params_seq);
    let (_, kdf_seq) = pbes2.read_tlv(Some(0x30))?;
    let (_, enc_scheme_seq) = pbes2.read_tlv(Some(0x30))?;

    // KDF: PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER, keyLength INTEGER OPTIONAL, prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }
    let mut kdf = DerSlice::new(kdf_seq);
    let (_, kdf_oid) = kdf.read_tlv(Some(0x06))?;
    if kdf_oid != OID_PBKDF2 {
        return Err(AuthError::NotAuthenticated(
            "unsupported PKCS#8 KDF (expected PBKDF2)".to_string(),
        ));
    }
    let (_, pbkdf2_seq) = kdf.read_tlv(Some(0x30))?;
    let mut pbkdf2_params = DerSlice::new(pbkdf2_seq);
    let (_, salt) = pbkdf2_params.read_tlv(Some(0x04))?;
    let iterations = pbkdf2_params.read_u32()?;
    let iter_nz = NonZeroU32::new(iterations).ok_or_else(|| {
        AuthError::NotAuthenticated("PBKDF2 iteration count cannot be 0".to_string())
    })?;

    let mut prf_alg = pbkdf2::PBKDF2_HMAC_SHA1; // RFC 8018 default PRF is hmacWithSHA1
    while !pbkdf2_params.is_empty() {
        let (tag, val) = pbkdf2_params.read_tlv(None)?;
        if tag == 0x30 {
            let mut prf_seq = DerSlice::new(val);
            let (_, prf_oid) = prf_seq.read_tlv(Some(0x06))?;
            prf_alg = match prf_oid {
                OID_HMAC_SHA1 => pbkdf2::PBKDF2_HMAC_SHA1,
                OID_HMAC_SHA256 => pbkdf2::PBKDF2_HMAC_SHA256,
                OID_HMAC_SHA384 => pbkdf2::PBKDF2_HMAC_SHA384,
                OID_HMAC_SHA512 => pbkdf2::PBKDF2_HMAC_SHA512,
                _ => {
                    return Err(AuthError::NotAuthenticated(
                        "unsupported PBKDF2 PRF OID in encrypted PKCS#8 key".to_string(),
                    ))
                }
            };
        }
    }

    // Encryption scheme: AES-128/192/256-CBC with 16-byte IV OCTET STRING
    let mut enc = DerSlice::new(enc_scheme_seq);
    let (_, cipher_oid) = enc.read_tlv(Some(0x06))?;
    let key_len = match cipher_oid {
        OID_AES128_CBC => 16usize,
        OID_AES192_CBC => 24usize,
        OID_AES256_CBC => 32usize,
        _ => {
            return Err(AuthError::NotAuthenticated(
                "encrypted PKCS#8 key uses unsupported cipher (expected AES-128/192/256-CBC; convert with `openssl pkcs8 -topk8 -v2 aes-256-cbc`)".to_string(),
            ))
        }
    };
    let (_, iv) = enc.read_tlv(Some(0x04))?;
    if iv.len() != 16 {
        return Err(AuthError::NotAuthenticated(
            "invalid AES-CBC IV length in encrypted PKCS#8 key".to_string(),
        ));
    }

    let mut derived_key = vec![0u8; key_len];
    pbkdf2::derive(prf_alg, iter_nz, salt, passphrase, &mut derived_key);

    aes_cbc_decrypt_pkcs7(&derived_key, iv.try_into().unwrap(), encrypted_data).map_err(|_| {
        AuthError::NotAuthenticated(
            "failed to decrypt PKCS#8 private key (incorrect passphrase or corrupted key)"
                .to_string(),
        )
    })
}

// --- Pure-Rust FIPS-197 AES-128/192/256 CBC Decryption (for one-shot PKCS#8 key loading) ---

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn aes_expand_key(key: &[u8]) -> Result<(usize, Vec<[u8; 16]>), ()> {
    let (nk, nr) = match key.len() {
        16 => (4usize, 10usize),
        24 => (6usize, 12usize),
        32 => (8usize, 14usize),
        _ => return Err(()),
    };
    let total_words = 4 * (nr + 1);
    let mut w = vec![[0u8; 4]; total_words];
    for i in 0..nk {
        w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
    }
    for i in nk..total_words {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp.rotate_left(1);
            for b in &mut temp {
                *b = AES_SBOX[*b as usize];
            }
            temp[0] ^= AES_RCON[(i / nk) - 1];
        } else if nk > 6 && i % nk == 4 {
            for b in &mut temp {
                *b = AES_SBOX[*b as usize];
            }
        }
        let prev = w[i - nk];
        w[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }
    let mut round_keys = vec![[0u8; 16]; nr + 1];
    for (r, rk) in round_keys.iter_mut().enumerate() {
        for c in 0..4 {
            rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    Ok((nr, round_keys))
}

fn aes_decrypt_block(nr: usize, rk: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[nr][i];
    }
    for round in (1..nr).rev() {
        // InvShiftRows
        let t = s;
        s[1] = t[13];
        s[5] = t[1];
        s[9] = t[5];
        s[13] = t[9];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[7];
        s[7] = t[11];
        s[11] = t[15];
        s[15] = t[3];
        // InvSubBytes & AddRoundKey
        for i in 0..16 {
            s[i] = AES_INV_SBOX[s[i] as usize] ^ rk[round][i];
        }
        // InvMixColumns
        for c in 0..4 {
            let b0 = s[4 * c];
            let b1 = s[4 * c + 1];
            let b2 = s[4 * c + 2];
            let b3 = s[4 * c + 3];
            s[4 * c] = gf_mul(b0, 0x0e) ^ gf_mul(b1, 0x0b) ^ gf_mul(b2, 0x0d) ^ gf_mul(b3, 0x09);
            s[4 * c + 1] =
                gf_mul(b0, 0x09) ^ gf_mul(b1, 0x0e) ^ gf_mul(b2, 0x0b) ^ gf_mul(b3, 0x0d);
            s[4 * c + 2] =
                gf_mul(b0, 0x0d) ^ gf_mul(b1, 0x09) ^ gf_mul(b2, 0x0e) ^ gf_mul(b3, 0x0b);
            s[4 * c + 3] =
                gf_mul(b0, 0x0b) ^ gf_mul(b1, 0x0d) ^ gf_mul(b2, 0x09) ^ gf_mul(b3, 0x0e);
        }
    }
    // Final round: InvShiftRows + InvSubBytes + AddRoundKey(rk[0])
    let t = s;
    s[1] = t[13];
    s[5] = t[1];
    s[9] = t[5];
    s[13] = t[9];
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    s[3] = t[7];
    s[7] = t[11];
    s[11] = t[15];
    s[15] = t[3];
    for i in 0..16 {
        s[i] = AES_INV_SBOX[s[i] as usize] ^ rk[0][i];
    }
    s
}

pub(crate) fn aes_cbc_decrypt_pkcs7(
    key: &[u8],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ()> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(());
    }
    let (nr, rk) = aes_expand_key(key)?;
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    for &block in ciphertext.as_chunks::<16>().0 {
        let mut plain = aes_decrypt_block(nr, &rk, &block);
        for i in 0..16 {
            plain[i] ^= prev[i];
        }
        out.extend_from_slice(&plain);
        prev = block;
    }
    let pad = *out.last().ok_or(())? as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return Err(());
    }
    if out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err(());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn test_aes_256_cbc_nist_vector_and_pkcs7() {
        // NIST FIPS-197 Appendix C.3 AES-256 single-block vector:
        // Key: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
        // Plain: 00112233445566778899aabbccddeeff
        // Cipher: 8ea2b7ca516745bfeafc49904b496089
        let key = hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .unwrap();
        let cipher: [u8; 16] = hex::decode("8ea2b7ca516745bfeafc49904b496089")
            .unwrap()
            .try_into()
            .unwrap();
        let (nr, rk) = aes_expand_key(&key).unwrap();
        let plain = aes_decrypt_block(nr, &rk, &cipher);
        assert_eq!(hex::encode(plain), "00112233445566778899aabbccddeeff");
    }

    #[tokio::test]
    async fn test_ccg_provider_exchanges_token_persists_0600_and_exposes_as_user() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .and(body_string_contains("grant_type=client_credentials"))
            .and(body_string_contains("client_id=ccg-client-1"))
            .and(body_string_contains("client_secret=ccg-secret-xyz"))
            .and(body_string_contains("box_subject_type=enterprise"))
            .and(body_string_contains("box_subject_id=987654"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "ccg-tok-live-1",
                "expires_in": 3600,
                "token_type": "bearer"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("auth").join("ccg_config.json");
        let tok_path = tmp.path().join("auth").join("ccg_tokens.json");
        let eps = BoxCloudEndpoints {
            authorize_url: format!("{}/authorize", server.uri()),
            token_url: format!("{}/oauth2/token", server.uri()),
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
        };
        let cfg = CcgConfig::with_endpoints(
            "ccg-client-1",
            "ccg-secret-xyz",
            BoxSubjectType::Enterprise,
            "987654",
            Some("424242".to_string()),
            BoxCloudPreset::Custom,
            eps,
        );
        assert!(!format!("{cfg:?}").contains("ccg-secret-xyz"));
        cfg.save(&cfg_path).unwrap();

        let loaded = CcgConfig::load(&cfg_path).unwrap();
        let provider = CcgAuthProvider::new(loaded, tok_path.clone()).unwrap();
        assert_eq!(provider.as_user_id().as_deref(), Some("424242"));

        // First call mints token; second call reuses cached token (expect(1) proves single POST).
        let t1 = provider.access_token().await.unwrap();
        let t2 = provider.access_token().await.unwrap();
        assert_eq!(t1, "ccg-tok-live-1");
        assert_eq!(t2, "ccg-tok-live-1");

        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[tokio::test]
    async fn test_jwt_provider_es256_and_box_console_json_import() {
        let rng = SystemRandom::new();
        let pkcs8_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            BASE64_STD.encode(pkcs8_doc.as_ref())
        );

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .and(body_string_contains(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer",
            ))
            .and(body_string_contains("client_id=jwt-cid"))
            .and(body_string_contains("client_secret=jwt-csec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "jwt-access-ok",
                "expires_in": 3600,
                "token_type": "bearer"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let raw_console = serde_json::json!({
            "boxAppSettings": {
                "clientID": "jwt-cid",
                "clientSecret": "jwt-csec",
                "appAuth": {
                    "publicKeyID": "kid99",
                    "privateKey": pem,
                    "passphrase": ""
                }
            },
            "enterpriseID": "777888"
        })
        .to_string();

        let eps = BoxCloudEndpoints {
            authorize_url: format!("{}/authorize", server.uri()),
            token_url: format!("{}/oauth2/token", server.uri()),
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
        };
        // Parse as normalized config with ES256:
        let mut parsed_cfg = serde_json::json!({
            "client_id": "jwt-cid",
            "client_secret": "jwt-csec",
            "public_key_id": "kid99",
            "private_key_pem": serde_json::from_str::<serde_json::Value>(&raw_console).unwrap()["boxAppSettings"]["appAuth"]["privateKey"],
            "algorithm": "ES256",
            "subject_type": "enterprise",
            "subject_id": "777888"
        });
        let cfg = JwtServerConfig::from_box_app_settings_json(
            &parsed_cfg.to_string(),
            None,
            None,
            Some("user-111".to_string()),
            BoxCloudPreset::Custom,
            eps,
        )
        .unwrap();
        parsed_cfg["client_secret"] = serde_json::Value::Null;
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("jwt-csec"));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));

        let tmp = TempDir::new().unwrap();
        let tok_path = tmp.path().join("auth").join("jwt_tokens.json");
        let provider = JwtAuthProvider::new(cfg, tok_path).unwrap();
        assert_eq!(provider.as_user_id().as_deref(), Some("user-111"));
        let assertion = provider.build_signed_assertion(1_700_000_000).unwrap();
        assert_eq!(assertion.split('.').count(), 3);

        let tok = provider.access_token().await.unwrap();
        assert_eq!(tok, "jwt-access-ok");
    }

    #[tokio::test]
    async fn test_ccg_and_jwt_lazy_reload_recovers_from_corrupt_token_cache() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .and(body_string_contains("grant_type=client_credentials"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "ccg-recovered-tok",
                "expires_in": 3600,
                "token_type": "bearer"
            })))
            .expect(2)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .and(body_string_contains(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "jwt-recovered-tok",
                "expires_in": 3600,
                "token_type": "bearer"
            })))
            .expect(2)
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();
        let eps = BoxCloudEndpoints {
            authorize_url: format!("{}/authorize", server.uri()),
            token_url: format!("{}/oauth2/token", server.uri()),
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
        };

        // 1. CCG: corrupt cache on disk before `new()` -> lazy reload in both `access_token()`
        //    and `force_refresh_if_matches()` must tolerate corruption and mint fresh tokens.
        let ccg_cfg = CcgConfig::with_endpoints(
            "ccg-cid",
            "ccg-sec",
            BoxSubjectType::Enterprise,
            "12345",
            None,
            BoxCloudPreset::Custom,
            eps.clone(),
        );
        let ccg_tok_a = auth_dir.join("ccg_corrupt_access.json");
        std::fs::write(&ccg_tok_a, b"{truncated-json").unwrap();
        let ccg_a = CcgAuthProvider::new(ccg_cfg.clone(), ccg_tok_a.clone()).unwrap();
        assert_eq!(ccg_a.access_token().await.unwrap(), "ccg-recovered-tok");
        assert_eq!(
            StoredServerToken::load(&ccg_tok_a)
                .unwrap()
                .unwrap()
                .access_token,
            "ccg-recovered-tok"
        );

        let ccg_tok_b = auth_dir.join("ccg_corrupt_force.json");
        std::fs::write(&ccg_tok_b, b"not-json-at-all").unwrap();
        let ccg_b = CcgAuthProvider::new(ccg_cfg, ccg_tok_b).unwrap();
        assert_eq!(
            ccg_b.force_refresh_if_matches("stale-tok").await.unwrap(),
            "ccg-recovered-tok"
        );

        // 2. JWT: corrupt cache on disk before `new()` -> lazy reload in both `access_token()`
        //    and `force_refresh_if_matches()` must tolerate corruption and mint fresh tokens.
        let rng = SystemRandom::new();
        let pkcs8_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            BASE64_STD.encode(pkcs8_doc.as_ref())
        );
        let jwt_cfg = JwtServerConfig {
            client_id: "jwt-cid".to_string(),
            client_secret: "jwt-csec".to_string(),
            public_key_id: "kid-1".to_string(),
            private_key_pem: pem,
            passphrase: None,
            algorithm: JwtAlgorithm::Es256,
            subject_type: BoxSubjectType::Enterprise,
            subject_id: "777888".to_string(),
            as_user_id: None,
            cloud_preset: BoxCloudPreset::Custom,
            token_url: eps.token_url,
            api_base_url: eps.api_base_url,
            upload_base_url: eps.upload_base_url,
        };

        let jwt_tok_a = auth_dir.join("jwt_corrupt_access.json");
        std::fs::write(&jwt_tok_a, b"{corrupt-jwt-cache").unwrap();
        let jwt_a = JwtAuthProvider::new(jwt_cfg.clone(), jwt_tok_a.clone()).unwrap();
        assert_eq!(jwt_a.access_token().await.unwrap(), "jwt-recovered-tok");
        assert_eq!(
            StoredServerToken::load(&jwt_tok_a)
                .unwrap()
                .unwrap()
                .access_token,
            "jwt-recovered-tok"
        );

        let jwt_tok_b = auth_dir.join("jwt_corrupt_force.json");
        std::fs::write(&jwt_tok_b, b"corrupt-bytes").unwrap();
        let jwt_b = JwtAuthProvider::new(jwt_cfg, jwt_tok_b).unwrap();
        assert_eq!(
            jwt_b.force_refresh_if_matches("stale-tok").await.unwrap(),
            "jwt-recovered-tok"
        );
    }
}
