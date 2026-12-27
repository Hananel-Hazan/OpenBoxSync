//! Shared token cache, file-lock, and secret persistence helpers used by OAuth2, CCG, and JWT
//! authentication providers.

use crate::auth::AuthError;
use crate::paths::{read_secret_file, write_secret_file_atomic};
use crate::platform::AdvisoryFileLock;
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_OAUTH2_TOKENS_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Generic in-memory cached token + transient refresh cooldown state shared across OAuth2,
/// CCG, and JWT providers.
pub(crate) struct TokenCacheState<T> {
    pub(crate) token: Option<T>,
    pub(crate) refresh_cooldown_until: Option<tokio::time::Instant>,
}

impl<T> Default for TokenCacheState<T> {
    fn default() -> Self {
        Self {
            token: None,
            refresh_cooldown_until: None,
        }
    }
}

/// Returns `true` if a token obtained at `obtained_at` with lifetime `expires_in` seconds is
/// already expired or expires within `margin_secs`.
#[inline]
pub(crate) fn is_token_expiring_within(
    obtained_at: i64,
    expires_in: i64,
    margin_secs: i64,
) -> bool {
    let expires_at = obtained_at.saturating_add(expires_in);
    Utc::now().timestamp() >= expires_at.saturating_sub(margin_secs)
}

/// Loads a JSON secret file from `path`, returning `Ok(None)` when missing.
pub(crate) fn load_json_secret<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, AuthError> {
    match read_secret_file(path) {
        Ok(raw) => Ok(Some(serde_json::from_slice(&raw)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AuthError::Io(e)),
    }
}

/// Loads a JSON secret file from `path`, logging a warning and returning `Ok(None)` if the file
/// is corrupt or truncated (so fresh sign-in / token renewal can proceed cleanly).
pub(crate) fn load_json_secret_tolerating_corrupt<T: DeserializeOwned>(
    path: &Path,
    label: &str,
) -> Result<Option<T>, AuthError> {
    match load_json_secret(path) {
        Ok(val) => Ok(val),
        Err(AuthError::Json(err)) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "ignoring corrupt or truncated {label} token file; re-login or refresh required"
            );
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Atomically persists a JSON secret file with `0600` permissions.
pub(crate) fn save_json_secret_atomic<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), AuthError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_secret_file_atomic(path, &bytes)?;
    Ok(())
}

pub(crate) fn oauth2_tokens_lock_path(tokens_path: &Path) -> PathBuf {
    let mut os = tokens_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

pub(crate) async fn acquire_oauth2_tokens_lock(
    tokens_path: &Path,
) -> Result<AdvisoryFileLock, AuthError> {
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
