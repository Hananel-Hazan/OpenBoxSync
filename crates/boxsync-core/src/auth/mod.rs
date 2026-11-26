pub mod box_cli;
pub mod oauth2;
pub mod probe;

use async_trait::async_trait;
use std::path::PathBuf;
use thiserror::Error;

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

    #[error("Box CLI binary not found at {0}")]
    CliNotFound(PathBuf),

    #[error("Box CLI command failed: {0}")]
    CliFailed(String),

    #[error("invalid URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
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

    /// Returns true if persisted or cached credentials appear available.
    async fn is_authenticated(&self) -> bool;
}
