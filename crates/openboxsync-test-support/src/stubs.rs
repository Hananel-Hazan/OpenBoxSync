//! Shared auth, wiremock range-download, multipart/range parsing, and deterministic test-data
//! helpers used across `openboxsync-core` and `openboxsync-daemon` integration test suites.

use async_trait::async_trait;
use openboxsync_core::auth::{AuthError, AuthProvider};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

pub use crate::live_mock_box::{parse_multipart_upload, sha1_hex};

/// Configurable static [`AuthProvider`] for integration tests.
#[derive(Debug, Clone)]
pub struct StaticAuthProvider {
    provider_name: &'static str,
    access_token: String,
    refreshed_token: String,
    authenticated: bool,
}

impl Default for StaticAuthProvider {
    fn default() -> Self {
        Self {
            provider_name: "TestBearer",
            access_token: "test-bearer-token".to_string(),
            refreshed_token: "test-bearer-token-refreshed".to_string(),
            authenticated: true,
        }
    }
}

impl StaticAuthProvider {
    pub fn new(token: impl Into<String>) -> Self {
        let tok = token.into();
        let refreshed = format!("{tok}-refreshed");
        Self {
            access_token: tok,
            refreshed_token: refreshed,
            ..Self::default()
        }
    }

    pub fn with_name(provider_name: &'static str, token: impl Into<String>) -> Self {
        Self {
            provider_name,
            ..Self::new(token)
        }
    }

    pub fn with_refreshed_token(mut self, token: impl Into<String>) -> Self {
        self.refreshed_token = token.into();
        self
    }

    pub fn with_authenticated(mut self, authenticated: bool) -> Self {
        self.authenticated = authenticated;
        self
    }
}

#[async_trait]
impl AuthProvider for StaticAuthProvider {
    fn provider_name(&self) -> &'static str {
        self.provider_name
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok(self.access_token.clone())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok(self.refreshed_token.clone())
    }

    async fn is_authenticated(&self) -> bool {
        self.authenticated
    }
}

/// Zero-size default [`AuthProvider`] stub matching the common `Arc::new(DummyAuth)` pattern.
#[derive(Debug, Clone, Copy, Default)]
pub struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearer"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token-refreshed".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

/// Wiremock responder implementing RFC 9110 `Range: bytes=start-end` / `bytes=start-`,
/// `If-Range` ETag validation, `206 Partial Content`, `416 Range Not Satisfiable`, and full
/// `200 OK` fallback, with optional call counter and artificial latency.
#[derive(Clone)]
pub struct RangeBytesResponder {
    pub data: Arc<Vec<u8>>,
    pub etag: String,
    pub calls: Arc<AtomicUsize>,
    pub delay: Duration,
}

impl RangeBytesResponder {
    pub fn new(data: Arc<Vec<u8>>, etag: impl Into<String>) -> Self {
        Self {
            data,
            etag: etag.into(),
            calls: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
        }
    }

    pub fn with_calls(mut self, calls: Arc<AtomicUsize>) -> Self {
        self.calls = calls;
        self
    }

    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    pub fn calls(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.calls)
    }
}

impl Respond for RangeBytesResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let total = self.data.len();

        let if_range_matches = request
            .headers
            .get("if-range")
            .and_then(|v| v.to_str().ok())
            .is_none_or(|ir| ir.trim_matches('"') == self.etag);

        let mut resp = if if_range_matches {
            if let Some(range_hdr) = request.headers.get("range").and_then(|v| v.to_str().ok()) {
                if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                    if let Some((start_s, end_s)) = spec.split_once('-') {
                        if let Ok(start) = start_s.trim().parse::<usize>() {
                            if start >= total {
                                let mut r = ResponseTemplate::new(416)
                                    .insert_header("Content-Range", format!("bytes */{total}"));
                                if !self.delay.is_zero() {
                                    r = r.set_delay(self.delay);
                                }
                                return r;
                            }
                            let end_incl = if end_s.trim().is_empty() {
                                total - 1
                            } else {
                                end_s
                                    .trim()
                                    .parse::<usize>()
                                    .unwrap_or(total - 1)
                                    .min(total - 1)
                            };
                            let mut r = ResponseTemplate::new(206)
                                .insert_header("ETag", format!("\"{}\"", self.etag))
                                .insert_header(
                                    "Content-Range",
                                    format!("bytes {start}-{end_incl}/{total}"),
                                )
                                .set_body_bytes(self.data[start..=end_incl].to_vec());
                            if !self.delay.is_zero() {
                                r = r.set_delay(self.delay);
                            }
                            return r;
                        }
                    }
                }
            }
            ResponseTemplate::new(200)
                .insert_header("ETag", format!("\"{}\"", self.etag))
                .set_body_bytes(self.data.as_slice().to_vec())
        } else {
            ResponseTemplate::new(200)
                .insert_header("ETag", format!("\"{}\"", self.etag))
                .set_body_bytes(self.data.as_slice().to_vec())
        };

        if !self.delay.is_zero() {
            resp = resp.set_delay(self.delay);
        }
        resp
    }
}

/// Parses an HTTP `Content-Range: bytes <start>-<end>/<total>` header into `(start, len)`.
pub fn parse_content_range_offset(req: &Request) -> Option<(u64, u64)> {
    let raw = req.headers.get("content-range")?.to_str().ok()?;
    let bytes_part = raw.strip_prefix("bytes ")?;
    let (range_part, _total) = bytes_part.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let start: u64 = start_s.parse().ok()?;
    let end: u64 = end_s.parse().ok()?;
    Some((start, end.saturating_sub(start).saturating_add(1)))
}

/// Deterministic xorshift byte generator for repeatable transfer/stress tests.
pub fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

/// Deterministic linear-congruential payload generator matching hydration block tests.
pub fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (idx, b) in out.iter_mut().enumerate() {
        *b = ((idx.wrapping_mul(131).wrapping_add(seed as usize)) & 0xFF) as u8;
    }
    out
}

/// Advances a file's mtime forward by `secs` seconds so coarse filesystem timestamps register edits.
pub fn bump_mtime_forward(path: &Path, secs: u64) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let target = std::time::SystemTime::now() + Duration::from_secs(secs);
        let _ = f.set_modified(target);
    }
}

/// Standard HTML `403 Forbidden` response simulating a Box/Cloudflare WAF rejection.
pub fn waf_403_html_response() -> ResponseTemplate {
    ResponseTemplate::new(403).set_body_string(
        "<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body>403 Forbidden</body></html>",
    )
}

/// Mounts idle `/2.0/events` + `/realtime` mocks so daemon long-polling stays quiet in tests.
pub async fn mount_idle_events_mock(server: &MockServer, cursor: &str) {
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": cursor
        })))
        .mount(server)
        .await;
}
