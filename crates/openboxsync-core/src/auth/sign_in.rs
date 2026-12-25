//! Watches whether Box still accepts the user's sign-in.

use super::{AuthError, AuthProvider};
use async_trait::async_trait;
use std::sync::{Arc, RwLock};
use tokio::sync::watch;

/// What the last answer of Box says about the sign-in. A failed attempt to reach Box says nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SignIn {
    #[default]
    Unknown,
    Accepted,
    /// The user has to sign in again; the text says why.
    Refused(String),
}

/// Passes everything on to the real provider and reports a change to whoever watches. When the user
/// signs in again the real provider is replaced here, so everyone who talks to Box goes on with the
/// new sign-in.
pub struct WatchedAuthProvider {
    inner: RwLock<Arc<dyn AuthProvider>>,
    sign_in: watch::Sender<SignIn>,
}

impl WatchedAuthProvider {
    pub fn new(inner: Arc<dyn AuthProvider>, sign_in: watch::Sender<SignIn>) -> Self {
        Self {
            inner: RwLock::new(inner),
            sign_in,
        }
    }

    pub fn replace(&self, inner: Arc<dyn AuthProvider>) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = inner;
    }

    fn current(&self) -> Arc<dyn AuthProvider> {
        Arc::clone(&self.inner.read().unwrap_or_else(|e| e.into_inner()))
    }

    fn note(
        &self,
        asked: &Arc<dyn AuthProvider>,
        answer: Result<String, AuthError>,
    ) -> Result<String, AuthError> {
        let now = match &answer {
            Ok(_) => SignIn::Accepted,
            Err(err) if err.is_transient() => return answer,
            Err(err) => SignIn::Refused(err.to_string()),
        };
        // An old sign-in says nothing about the one that has replaced it.
        if Arc::ptr_eq(asked, &self.current()) {
            self.sign_in.send_if_modified(|before| {
                let changed = *before != now;
                *before = now;
                changed
            });
        }
        answer
    }
}

#[async_trait]
impl AuthProvider for WatchedAuthProvider {
    fn provider_name(&self) -> &'static str {
        self.current().provider_name()
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        let provider = self.current();
        self.note(&provider, provider.access_token().await)
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        let provider = self.current();
        self.note(&provider, provider.force_refresh().await)
    }

    async fn force_refresh_if_matches(&self, failed_token: &str) -> Result<String, AuthError> {
        let provider = self.current();
        let answer = provider.force_refresh_if_matches(failed_token).await;
        self.note(&provider, answer)
    }

    async fn is_authenticated(&self) -> bool {
        self.current().is_authenticated().await
    }

    fn as_user_id(&self) -> Option<String> {
        self.current().as_user_id()
    }

    async fn flush_unsaved_tokens(&self) {
        self.current().flush_unsaved_tokens().await;
    }
}
