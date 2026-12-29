//! Box REST v2.0 HTTP/2 client, adaptive rate-limit coordinator, and chunked upload primitives.
//!
//! ### OpenAPI Schema Source of Truth & Bulk Download Notes
//! - Authoritative Box REST v2.0 request/response schemas live in Box's versioned OpenAPI
//!   repository (`https://github.com/box/box-openapi`, under `openapi/`).
//! - Future optional optimization note for massive initial small-file downloads: `POST /2.0/zip_downloads`
//!   bundles up to 10,000 files (~25 GB) per archive, **but** Box resolves archive members at
//!   extraction time without `etag` version pinning — so any future bulk-archive path must verify
//!   per-file byte size and `SHA-1` against expected metadata before recording `TrackedItem` rows.

mod endpoints;
mod http;
mod rate_limit;
mod redact;
mod types;

#[cfg(test)]
mod tests;

pub use self::rate_limit::BandwidthLimiter;
pub(crate) use self::redact::redact_urls_and_tokens;
pub use self::redact::{sanitize_reqwest_error, sanitize_url_for_diagnostics};
pub(crate) use self::types::deserialize_opt_nonneg_u64;
pub use self::types::{
    format_box_small_file_cap_note, format_box_upload_pacing_summary, is_legacy_html_error_message,
    is_waf_upload_rejection_after_wrap_message, is_waf_upload_rejection_message,
    load_cached_user_account_limits, sanitize_multipart_filename, save_cached_user_account_limits,
    validate_box_item_name, BoxApiConfig, BoxApiError, BoxApiTelemetrySnapshot, BoxConflictItem,
    BoxEntry, BoxEvent, BoxMiniRef, BoxPathCollection, BoxUserAccountLimits, EventsResponse,
    FolderItemsPage, LongPollResult, LongPollServer, PlanPartHit, PlanPartInput, PlanPartMiss,
    UploadPlanResponse, UploadSession, UploadSessionEndpoints, UploadWritePacingSnapshot,
    UploadedPart, BOX_EDGE_WAF_BLOCKED_AFTER_WRAP_MESSAGE, BOX_EDGE_WAF_BLOCKED_CODE,
    BOX_EDGE_WAF_BLOCKED_MESSAGE, BOX_USER_LIMITS_CACHE_TTL_SECS, DEFAULT_BOX_API_BASE_URL,
    DEFAULT_BOX_UPLOAD_BASE_URL, DEFAULT_FOLDER_ITEM_FIELDS, DEFAULT_LONG_POLL_TIMEOUT,
    MAX_BOX_ERROR_BODY_BYTES, MAX_BOX_ITEM_NAME_CHARS, MAX_BOX_JSON_RESPONSE_BYTES,
    MAX_RATE_LIMIT_COOLDOWN, META_BOX_USER_ACCOUNT_LIMITS_JSON,
    SMALL_FILE_CAP_BANDWIDTH_THRESHOLD_BPS, UPLOAD_WRITE_PACING_SNAPSHOT_MAX_AGE_SECS,
    UPLOAD_WRITE_PACING_STATE_META_KEY,
};
#[cfg(test)]
pub(crate) use self::types::{map_error_status, map_error_status_with_request_id};

use self::http::{compute_upload_timeout_with_cap, CachedDownloadRedirect};
use self::rate_limit::{
    RateLimitThrottleState, MAX_UPLOAD_WRITE_MIN_INTERVAL, UPLOAD_WRITE_IDLE_RESET_AFTER,
    UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING,
};
use self::redact::format_reqwest_error;
use self::types::BoxApiTelemetry;
use crate::auth::AuthProvider;
use crate::reconciler::CancelSignal;
use crate::startup::UploadSessionAborter;
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Box REST v2.0 HTTP/2 client backed by `reqwest` + `rustls` and `AuthProvider`.
#[derive(Clone)]
pub struct BoxApiClient {
    http: reqwest::Client,
    /// Dedicated HTTP client for Box realtime long-polling without the standard `120s`
    /// `read_timeout` so idle channels can wait cleanly up to Box's advertised `retry_timeout`.
    long_poll_http: reqwest::Client,
    auth: Arc<dyn AuthProvider>,
    config: BoxApiConfig,
    /// Shared client-wide `429 Retry-After` cooldown deadline and adaptive concurrency state so
    /// concurrent workers pause and throttle cooperatively during rate-limit bursts.
    rate_limit_state: Arc<Mutex<RateLimitThrottleState>>,
    /// Short-lived cache of pre-signed `dl.boxcloud.com` redirect URLs keyed by `(file_id, etag)`
    /// so sequential `4 MiB` hydration chunks stream directly from Box CDN (`256` fewer API calls/GB).
    download_redirect_cache: Arc<Mutex<HashMap<(String, String), CachedDownloadRedirect>>>,
    /// Bounded cache of `.openboxsync-namemap.json` sidecar Box file IDs keyed by `parent_box_id`
    /// so repeated backup sidecar updates avoid re-paginating large folders.
    namemap_sidecar_ids: Arc<Mutex<HashMap<String, String>>>,
    /// Shared atomic API call, `429`, and retry telemetry counters.
    telemetry: Arc<BoxApiTelemetry>,
    /// Shared optional upload/download bandwidth limiter (`0` = unlimited).
    bandwidth: Arc<BandwidthLimiter>,
    /// Lock-free cached Box account single-file `max_upload_size` in bytes (`0` = unknown/unset).
    cached_max_upload_size_bytes: Arc<AtomicU64>,
    /// Client-wide shutdown cancellation signal so active `429`/retry sleeps abort immediately on stop.
    shutdown_cancel: CancelSignal,
    /// Maximum buffered byte length accepted for Box API JSON responses.
    max_json_response_bytes: usize,
    /// Maximum buffered byte length read when inspecting error responses.
    max_error_body_bytes: usize,
}

impl BoxApiClient {
    pub fn new(auth: Arc<dyn AuthProvider>, config: BoxApiConfig) -> Result<Self, BoxApiError> {
        let connect_timeout = config.request_timeout.min(Duration::from_secs(30));
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(connect_timeout)
            .read_timeout(config.request_timeout)
            .pool_max_idle_per_host(16)
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_nodelay(true)
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .http2_adaptive_window(true)
            .http2_keep_alive_interval(Some(Duration::from_secs(30)))
            .http2_keep_alive_timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| BoxApiError::Http(format_reqwest_error(&e, "")))?;
        let long_poll_http = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(connect_timeout)
            .pool_max_idle_per_host(2)
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .http2_keep_alive_interval(Some(Duration::from_secs(30)))
            .http2_keep_alive_timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| BoxApiError::Http(format_reqwest_error(&e, "")))?;
        Ok(Self {
            http,
            long_poll_http,
            auth,
            config,
            rate_limit_state: Arc::new(Mutex::new(RateLimitThrottleState::default())),
            download_redirect_cache: Arc::new(Mutex::new(HashMap::new())),
            namemap_sidecar_ids: Arc::new(Mutex::new(HashMap::new())),
            telemetry: Arc::new(BoxApiTelemetry::default()),
            bandwidth: Arc::new(BandwidthLimiter::default()),
            cached_max_upload_size_bytes: Arc::new(AtomicU64::new(0)),
            shutdown_cancel: CancelSignal::new(),
            max_json_response_bytes: MAX_BOX_JSON_RESPONSE_BYTES,
            max_error_body_bytes: MAX_BOX_ERROR_BODY_BYTES,
        })
    }

    pub fn with_bandwidth_limiter(mut self, limiter: Arc<BandwidthLimiter>) -> Self {
        self.bandwidth = limiter;
        self
    }

    /// Overrides the maximum buffered byte size for JSON responses (clamped to `>= 1`).
    pub fn with_max_json_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_json_response_bytes = max_bytes.max(1);
        self
    }

    /// Overrides the maximum buffered byte size read from error responses (clamped to `>= 1`).
    pub fn with_max_error_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_error_body_bytes = max_bytes.max(1);
        self
    }

    /// Attaches a shared daemon shutdown [`CancelSignal`] so in-flight HTTP retries, `429`
    /// cooldown sleeps, and upload pacing waits unwind immediately during graceful shutdown.
    pub fn with_shutdown_cancel(mut self, cancel: CancelSignal) -> Self {
        self.shutdown_cancel = cancel;
        self
    }

    pub fn cached_namemap_sidecar_id(&self, parent_box_id: &str) -> Option<String> {
        self.namemap_sidecar_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(parent_box_id)
            .cloned()
    }

    pub fn cache_namemap_sidecar_id(&self, parent_box_id: &str, sidecar_file_id: String) {
        const MAX_CACHED_SIDECARS: usize = 4_096;
        let mut cache = self
            .namemap_sidecar_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_CACHED_SIDECARS && !cache.contains_key(parent_box_id) {
            cache.clear();
        }
        cache.insert(parent_box_id.to_string(), sidecar_file_id);
    }

    pub fn evict_namemap_sidecar_id(&self, parent_box_id: &str) {
        self.namemap_sidecar_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(parent_box_id);
    }

    /// Triggers this client's shutdown cancellation signal immediately.
    pub fn cancel_shutdown(&self) {
        self.shutdown_cancel.cancel();
    }

    pub fn bandwidth_limiter(&self) -> &Arc<BandwidthLimiter> {
        &self.bandwidth
    }

    pub fn set_bandwidth_limits_kbps(&self, max_upload_kbps: u64, max_download_kbps: u64) {
        self.bandwidth
            .set_limits_kbps(max_upload_kbps, max_download_kbps);
    }

    /// Returns a lock-free reading of cumulative uploaded bytes observed by this client.
    pub fn upload_bytes_total(&self) -> u64 {
        self.telemetry.upload_bytes_total.load(Ordering::Relaxed)
    }

    /// Returns a lock-free monotonic count of successful HTTP responses received from Box.
    pub fn box_responses_total(&self) -> u64 {
        self.telemetry.box_responses_total.load(Ordering::Relaxed)
    }

    /// Returns a point-in-time snapshot of outgoing request, `429`, retry, and active upload pacing state.
    pub fn telemetry_snapshot(&self) -> BoxApiTelemetrySnapshot {
        self.telemetry_snapshot_at(tokio::time::Instant::now())
    }

    fn telemetry_snapshot_at(&self, now: tokio::time::Instant) -> BoxApiTelemetrySnapshot {
        let mut snap = self.telemetry.snapshot();
        if let Ok(guard) = self.rate_limit_state.lock() {
            let idle_expired = guard.last_upload_write_request_at.is_some_and(|prev| {
                now.saturating_duration_since(prev) >= UPLOAD_WRITE_IDLE_RESET_AFTER
            });
            if !idle_expired {
                let effective = guard
                    .upload_write_min_interval
                    .max(guard.upload_write_learned_floor)
                    .min(MAX_UPLOAD_WRITE_MIN_INTERVAL);
                if !effective.is_zero() {
                    snap.upload_pacing_interval_ms = effective.as_millis() as u64;
                    snap.upload_pacing_multi_host =
                        guard.upload_write_learned_floor > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING;
                }
            }
        }
        snap
    }

    /// Returns the cached Box account single-file upload limit in bytes, if known (`> 0`).
    pub fn cached_max_upload_size_bytes(&self) -> Option<u64> {
        let v = self.cached_max_upload_size_bytes.load(Ordering::Relaxed);
        (v > 0).then_some(v)
    }

    /// Updates the lock-free cached Box account single-file upload limit (`None` or `0` clears).
    pub fn set_cached_max_upload_size_bytes(&self, bytes: Option<u64>) {
        self.cached_max_upload_size_bytes
            .store(bytes.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn config(&self) -> &BoxApiConfig {
        &self.config
    }

    pub(crate) fn upload_timeout_for_bytes(&self, payload_bytes: usize) -> Duration {
        compute_upload_timeout_with_cap(
            self.config.request_timeout,
            payload_bytes,
            self.bandwidth.max_upload_bytes_per_sec(),
        )
    }

    fn api_url(&self, path: &str) -> String {
        let base = self.config.api_base_url.trim_end_matches('/');
        let rel = path.trim_start_matches('/');
        format!("{base}/{rel}")
    }

    fn upload_url(&self, path: &str) -> String {
        let base = self.config.upload_base_url.trim_end_matches('/');
        let rel = path.trim_start_matches('/');
        format!("{base}/{rel}")
    }

    /// Returns the configured Box REST API base URL (e.g. `https://api.box.com` or GovCloud).
    pub fn api_base_url(&self) -> &str {
        &self.config.api_base_url
    }

    pub fn upload_base_url(&self) -> &str {
        &self.config.upload_base_url
    }
}

#[async_trait]
impl UploadSessionAborter for BoxApiClient {
    async fn abort_upload_session(&self, session_id: &str) -> Result<(), String> {
        match self.abort_upload_session_by_id(session_id).await {
            Ok(()) | Err(BoxApiError::NotFound(_)) => Ok(()),
            Err(err) => Err(err.to_string()),
        }
    }
}
