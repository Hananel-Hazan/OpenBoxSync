use super::rate_limit::{
    backoff_delay, is_chunked_upload_part_request, parse_retry_after,
    rate_limit_bucket_for_request, rate_limit_jitter, RateLimitBucket,
};
use super::redact::{
    format_reqwest_error, parse_box_request_id, redact_token, sanitize_url_for_diagnostics,
};
use super::types::{map_error_status_with_request_id, BoxApiError, MAX_RATE_LIMIT_COOLDOWN};
use super::BoxApiClient;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, IF_MATCH};
use reqwest::{Method, Response, StatusCode};
use ring::digest as ring_digest;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const MIN_UPLOAD_FLOOR_BYTES_PER_SEC: u64 = 64 * 1024;
pub(super) const MAX_UPLOAD_CHUNK_TIMEOUT: Duration = Duration::from_secs(1800);
const SHORT_TEST_TIMEOUT_THRESHOLD: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy)]
pub(super) struct RequestRetryPolicy<'a> {
    pub(super) allow_416: bool,
    /// `true` for idempotent methods (`GET`, `HEAD`, `OPTIONS`, `DELETE`, `PUT`, and `/plan`)
    /// where mid-flight TCP/HTTP2 resets or broken pipes are safe to retry transparently.
    pub(super) idempotent: bool,
    /// `true` when a mid-JSON TCP drop / truncated body AFTER receiving a `2xx` response header
    /// can be safely re-issued without duplicating side effects (`GET`, `HEAD`, `OPTIONS`,
    /// `/plan`, and byte-addressed upload parts).
    pub(super) retry_body_read: bool,
    /// Optional per-request total deadline. `None` for streaming downloads that rely on
    /// `connect_timeout` + `read_timeout` so multi-GB transfers never abort while actively flowing.
    pub(super) total_timeout: Option<Duration>,
    /// Optional tracker set to `true` whenever an attempt encounters an uncertain post-connect
    /// outcome (such as a response timeout or `5xx` gateway error) so mutating callers can
    /// reconcile server state cleanly if a retry hits `409 item_name_in_use`.
    pub(super) ambiguous_write_tracker: Option<&'a AtomicBool>,
}

enum JsonResponseError {
    BodyRead(BoxApiError),
    Permanent(BoxApiError),
}

impl JsonResponseError {
    fn into_error(self) -> BoxApiError {
        match self {
            Self::BodyRead(err) | Self::Permanent(err) => err,
        }
    }
}

pub(super) const DOWNLOAD_REDIRECT_CACHE_MAX_ENTRIES: usize = 512;
pub(super) const DOWNLOAD_REDIRECT_CACHE_TTL: Duration = Duration::from_secs(8 * 60);

#[derive(Debug, Clone)]
pub(super) struct CachedDownloadRedirect {
    pub(super) signed_url: String,
    pub(super) expires_at: tokio::time::Instant,
}

pub(super) fn format_if_range_entity_tag(etag: &str) -> String {
    let trimmed = etag.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || trimmed.starts_with("W/\"")
    {
        trimmed.to_string()
    } else {
        format!("\"{}\"", trimmed.trim_matches('"'))
    }
}

pub(super) fn sha1_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(ring_digest::digest(&ring_digest::SHA1_FOR_LEGACY_USE_ONLY, bytes).as_ref())
}

pub(super) fn decode_sha1_base64_to_hex(raw_b64: &str) -> Option<String> {
    let decoded = BASE64.decode(raw_b64.trim()).ok()?;
    (decoded.len() == 20).then(|| hex::encode(decoded))
}

pub(super) fn normalize_box_rfc3339(raw: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| {
            dt.with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        })
        .unwrap_or_else(|_| raw.trim().to_string())
}

pub(super) fn if_match_headers(
    if_match_etag: Option<&str>,
) -> Result<Option<HeaderMap>, BoxApiError> {
    let Some(etag) = if_match_etag else {
        return Ok(None);
    };
    let mut headers = HeaderMap::new();
    let val = HeaderValue::from_str(etag).map_err(|e| BoxApiError::Http(e.to_string()))?;
    headers.insert(IF_MATCH, val);
    Ok(Some(headers))
}

#[cfg(test)]
pub(super) fn compute_upload_timeout(base_timeout: Duration, payload_bytes: usize) -> Duration {
    compute_upload_timeout_with_cap(base_timeout, payload_bytes, 0)
}

pub(super) fn compute_upload_timeout_with_cap(
    base_timeout: Duration,
    payload_bytes: usize,
    max_upload_bps: u64,
) -> Duration {
    if base_timeout < SHORT_TEST_TIMEOUT_THRESHOLD {
        return base_timeout;
    }
    let effective_floor = if max_upload_bps > 0 {
        MIN_UPLOAD_FLOOR_BYTES_PER_SEC.min(max_upload_bps).max(1024)
    } else {
        MIN_UPLOAD_FLOOR_BYTES_PER_SEC
    };
    let transfer_secs = (payload_bytes as u64).div_ceil(effective_floor);
    let cap = if max_upload_bps > 0 {
        MAX_UPLOAD_CHUNK_TIMEOUT.max(Duration::from_secs(transfer_secs.saturating_add(120)))
    } else {
        MAX_UPLOAD_CHUNK_TIMEOUT
    };
    base_timeout
        .saturating_add(Duration::from_secs(transfer_secs))
        .min(cap)
}

pub(super) fn is_idempotent_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::PUT | Method::DELETE
    )
}

fn is_transient_transport_error(err: &reqwest::Error, idempotent: bool) -> bool {
    if err.is_timeout() || err.is_connect() {
        return true;
    }
    idempotent && !err.is_builder() && !err.is_redirect() && (err.is_request() || err.is_body())
}

impl BoxApiClient {
    pub(super) async fn request_json<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        headers: Option<HeaderMap>,
        json_body: Option<serde_json::Value>,
    ) -> Result<T, BoxApiError> {
        let policy = RequestRetryPolicy {
            allow_416: false,
            idempotent: is_idempotent_method(&method),
            retry_body_read: matches!(method, Method::GET | Method::HEAD | Method::OPTIONS),
            total_timeout: Some(self.config.request_timeout),
            ambiguous_write_tracker: None,
        };
        self.execute_json_with_policy(policy, || {
            let mut req = self.http.request(method.clone(), url);
            if let Some(ref hdrs) = headers {
                req = req.headers(hdrs.clone());
            }
            if let Some(ref body) = json_body {
                req = req.json(body);
            }
            Ok(req)
        })
        .await
    }

    pub(super) async fn request_empty(
        &self,
        method: Method,
        url: &str,
        headers: Option<HeaderMap>,
        json_body: Option<serde_json::Value>,
    ) -> Result<(), BoxApiError> {
        let policy = RequestRetryPolicy {
            allow_416: false,
            idempotent: is_idempotent_method(&method),
            retry_body_read: false,
            total_timeout: Some(self.config.request_timeout),
            ambiguous_write_tracker: None,
        };
        let resp = self
            .send_with_retry_inner(
                || {
                    let mut req = self.http.request(method.clone(), url);
                    if let Some(ref hdrs) = headers {
                        req = req.headers(hdrs.clone());
                    }
                    if let Some(ref body) = json_body {
                        req = req.json(body);
                    }
                    Ok(req)
                },
                policy,
            )
            .await?;
        let _ = self.read_response_text_lossy_cancellable(resp).await?;
        Ok(())
    }

    pub(super) async fn access_token_cancellable(&self) -> Result<String, BoxApiError> {
        if self.shutdown_cancel.is_cancelled() {
            return Err(BoxApiError::Cancelled);
        }
        tokio::select! {
            biased;
            _ = self.shutdown_cancel.cancelled() => Err(BoxApiError::Cancelled),
            res = self.auth.access_token() => res.map_err(Into::into),
        }
    }

    pub(super) async fn force_refresh_cancellable(
        &self,
        failed_token: &str,
    ) -> Result<String, BoxApiError> {
        if self.shutdown_cancel.is_cancelled() {
            return Err(BoxApiError::Cancelled);
        }
        tokio::select! {
            biased;
            _ = self.shutdown_cancel.cancelled() => Err(BoxApiError::Cancelled),
            res = self.auth.force_refresh_if_matches(failed_token) => res.map_err(Into::into),
        }
    }

    pub(super) async fn read_response_text_lossy_cancellable(
        &self,
        mut resp: Response,
    ) -> Result<String, BoxApiError> {
        if self.shutdown_cancel.is_cancelled() {
            return Err(BoxApiError::Cancelled);
        }
        let cap = self.max_error_body_bytes;
        let initial_cap = resp
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
            .min(cap)
            .min(8 * 1024);
        let mut buf = Vec::with_capacity(initial_cap);
        while buf.len() < cap {
            let chunk_res = tokio::select! {
                biased;
                _ = self.shutdown_cancel.cancelled() => return Err(BoxApiError::Cancelled),
                res = resp.chunk() => res,
            };
            match chunk_res {
                Ok(Some(chunk)) => {
                    let remaining = cap - buf.len();
                    let take = chunk.len().min(remaining);
                    buf.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    async fn parse_json_response_capped_cancellable<T: serde::de::DeserializeOwned>(
        &self,
        mut resp: Response,
        max_bytes: usize,
    ) -> Result<T, JsonResponseError> {
        if self.shutdown_cancel.is_cancelled() {
            return Err(JsonResponseError::Permanent(BoxApiError::Cancelled));
        }
        if let Some(cl) = resp.content_length() {
            if cl > max_bytes as u64 {
                return Err(JsonResponseError::Permanent(BoxApiError::Http(format!(
                    "Box API JSON response exceeded maximum allowed size ({cl} > {max_bytes} bytes)"
                ))));
            }
        }
        let initial_cap = resp
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
            .min(max_bytes)
            .min(64 * 1024);
        let mut buf = Vec::with_capacity(initial_cap);
        loop {
            let chunk_res = tokio::select! {
                biased;
                _ = self.shutdown_cancel.cancelled() => {
                    return Err(JsonResponseError::Permanent(BoxApiError::Cancelled));
                }
                res = resp.chunk() => res,
            };
            match chunk_res {
                Ok(Some(chunk)) => {
                    if buf.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(JsonResponseError::Permanent(BoxApiError::Http(format!(
                            "Box API JSON response exceeded maximum allowed size ({max_bytes} bytes)"
                        ))));
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(err) => {
                    return Err(JsonResponseError::BodyRead(BoxApiError::Http(
                        format_reqwest_error(&err, ""),
                    )));
                }
            }
        }
        serde_json::from_slice(&buf).map_err(|err| {
            if err.is_eof() {
                JsonResponseError::BodyRead(BoxApiError::Json(err))
            } else {
                JsonResponseError::Permanent(BoxApiError::Json(err))
            }
        })
    }

    pub(super) async fn parse_json_response_cancellable<T: serde::de::DeserializeOwned>(
        &self,
        resp: Response,
    ) -> Result<T, BoxApiError> {
        self.parse_json_response_capped_cancellable(resp, self.max_json_response_bytes)
            .await
            .map_err(JsonResponseError::into_error)
    }

    pub(super) async fn execute_json_with_policy<T, F>(
        &self,
        policy: RequestRetryPolicy<'_>,
        build_req: F,
    ) -> Result<T, BoxApiError>
    where
        T: serde::de::DeserializeOwned,
        F: Fn() -> Result<reqwest::RequestBuilder, BoxApiError>,
    {
        let mut start_attempt = 0usize;
        loop {
            if self.shutdown_cancel.is_cancelled() {
                return Err(BoxApiError::Cancelled);
            }
            let (resp, used_attempt) = self
                .send_with_retry_from(start_attempt, &build_req, policy)
                .await?;
            match self
                .parse_json_response_capped_cancellable(resp, self.max_json_response_bytes)
                .await
            {
                Ok(parsed) => return Ok(parsed),
                Err(JsonResponseError::BodyRead(err))
                    if policy.retry_body_read && used_attempt < self.config.max_retries =>
                {
                    self.telemetry.retries_total.fetch_add(1, Ordering::Relaxed);
                    let base_delay = backoff_delay(self.config.base_retry_delay, used_attempt)
                        .min(Duration::from_secs(30));
                    let sleep_for = base_delay + rate_limit_jitter(base_delay);
                    tracing::warn!(
                        attempt = used_attempt + 1,
                        max_retries = self.config.max_retries,
                        delay_ms = sleep_for.as_millis() as u64,
                        error = %err,
                        "transient Box API JSON body read error on idempotent request; retrying"
                    );
                    tokio::select! {
                        biased;
                        _ = self.shutdown_cancel.cancelled() => return Err(BoxApiError::Cancelled),
                        _ = tokio::time::sleep(sleep_for) => {}
                    }
                    start_attempt = used_attempt + 1;
                }
                Err(JsonResponseError::BodyRead(err)) => {
                    if let Some(flag) = policy.ambiguous_write_tracker {
                        flag.store(true, Ordering::SeqCst);
                    }
                    return Err(err);
                }
                Err(JsonResponseError::Permanent(err)) => return Err(err),
            }
        }
    }

    pub(super) async fn send_with_retry_allowing_416<F>(
        &self,
        build_req: F,
    ) -> Result<Response, BoxApiError>
    where
        F: Fn() -> Result<reqwest::RequestBuilder, BoxApiError>,
    {
        self.send_with_retry_inner(
            build_req,
            RequestRetryPolicy {
                allow_416: true,
                idempotent: true,
                retry_body_read: false,
                // Streaming file downloads use `connect_timeout` + `read_timeout` so multi-GB
                // downloads never abort mid-stream while data is actively flowing.
                total_timeout: None,
                ambiguous_write_tracker: None,
            },
        )
        .await
    }

    pub(super) async fn send_with_retry_inner<F>(
        &self,
        build_req: F,
        policy: RequestRetryPolicy<'_>,
    ) -> Result<Response, BoxApiError>
    where
        F: Fn() -> Result<reqwest::RequestBuilder, BoxApiError>,
    {
        let (resp, _) = self.send_with_retry_from(0, build_req, policy).await?;
        Ok(resp)
    }

    async fn send_with_retry_from<F>(
        &self,
        start_attempt: usize,
        build_req: F,
        policy: RequestRetryPolicy<'_>,
    ) -> Result<(Response, usize), BoxApiError>
    where
        F: Fn() -> Result<reqwest::RequestBuilder, BoxApiError>,
    {
        let mut refreshed_after_401 = false;
        let mut token = self.access_token_cancellable().await?;
        let mut attempt = start_attempt;

        while attempt <= self.config.max_retries {
            if self.shutdown_cancel.is_cancelled() {
                return Err(BoxApiError::Cancelled);
            }
            let mut req_builder = build_req()?.header(AUTHORIZATION, format!("Bearer {token}"));
            if let Some(as_user) = self
                .auth
                .as_user_id()
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                req_builder = req_builder.header("As-User", as_user);
            }
            if let Some(total_timeout) = policy.total_timeout {
                req_builder = req_builder.timeout(total_timeout);
            }
            let built_req = req_builder
                .build()
                .map_err(|e| BoxApiError::Http(format_reqwest_error(&e, &token)))?;
            let bucket = rate_limit_bucket_for_request(built_req.method(), built_req.url());
            let is_chunked_part =
                is_chunked_upload_part_request(built_req.method(), built_req.url());
            if !self
                .wait_for_rate_limit_cooldown_in_bucket(bucket, None)
                .await
            {
                return Err(BoxApiError::Cancelled);
            }
            if bucket == RateLimitBucket::UploadWrite
                && !self.wait_for_upload_write_pacing_slot().await
            {
                return Err(BoxApiError::Cancelled);
            }
            if is_chunked_part {
                self.record_active_upload_transfer_activity();
            }
            let diag_method = built_req.method().as_str().to_string();
            let diag_endpoint = sanitize_url_for_diagnostics(built_req.url());

            self.telemetry
                .requests_total
                .fetch_add(1, Ordering::Relaxed);
            let exec_res = tokio::select! {
                biased;
                _ = self.shutdown_cancel.cancelled() => return Err(BoxApiError::Cancelled),
                res = self.http.execute(built_req) => res,
            };
            let resp = match exec_res {
                Ok(r) => r,
                Err(err) => {
                    if !err.is_connect() {
                        if let Some(flag) = policy.ambiguous_write_tracker {
                            flag.store(true, Ordering::SeqCst);
                        }
                    }
                    let msg = format_reqwest_error(&err, &token);
                    if attempt < self.config.max_retries
                        && is_transient_transport_error(&err, policy.idempotent)
                    {
                        self.telemetry.retries_total.fetch_add(1, Ordering::Relaxed);
                        let base_delay = backoff_delay(self.config.base_retry_delay, attempt)
                            .min(Duration::from_secs(30));
                        let sleep_for = base_delay + rate_limit_jitter(base_delay);
                        tracing::warn!(
                            method = %diag_method,
                            endpoint = %diag_endpoint,
                            attempt = attempt + 1,
                            max_retries = self.config.max_retries,
                            delay_ms = sleep_for.as_millis() as u64,
                            error = %msg,
                            "transient Box API transport error; retrying"
                        );
                        tokio::select! {
                            biased;
                            _ = self.shutdown_cancel.cancelled() => return Err(BoxApiError::Cancelled),
                            _ = tokio::time::sleep(sleep_for) => {}
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(BoxApiError::Http(msg));
                }
            };

            let status = resp.status();
            if status.is_success()
                || (policy.allow_416 && status == StatusCode::RANGE_NOT_SATISFIABLE)
            {
                if is_chunked_part {
                    self.record_active_upload_transfer_activity();
                }
                self.telemetry
                    .box_responses_total
                    .fetch_add(1, Ordering::Relaxed);
                return Ok((resp, attempt));
            }

            if status.is_server_error() {
                if let Some(flag) = policy.ambiguous_write_tracker {
                    flag.store(true, Ordering::SeqCst);
                }
            }

            if status == StatusCode::UNAUTHORIZED && !refreshed_after_401 {
                // One-shot token refresh must still re-issue the request even when
                // `attempt == self.config.max_retries` (including `max_retries == 0`).
                refreshed_after_401 = true;
                self.telemetry.retries_total.fetch_add(1, Ordering::Relaxed);
                token = self.force_refresh_cancellable(&token).await?;
                continue;
            }

            let retry_after = parse_retry_after(resp.headers());
            let header_request_id = parse_box_request_id(resp.headers(), &token);
            let body_text = self.read_response_text_lossy_cancellable(resp).await?;
            let clean_body = redact_token(&body_text, &token);
            let mapped = map_error_status_with_request_id(
                status,
                &clean_body,
                retry_after,
                header_request_id,
            );

            if status == StatusCode::TOO_MANY_REQUESTS {
                self.telemetry
                    .rate_limited_total
                    .fetch_add(1, Ordering::Relaxed);
                let cooldown = retry_after
                    .filter(|&s| s > 0)
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| backoff_delay(self.config.base_retry_delay, attempt))
                    .min(MAX_RATE_LIMIT_COOLDOWN);
                self.record_rate_limit_cooldown_in_bucket(bucket, cooldown, retry_after);
            }

            if mapped.is_transient_http_error(status) && attempt < self.config.max_retries {
                self.telemetry.retries_total.fetch_add(1, Ordering::Relaxed);
                let delay = retry_after
                    .filter(|&s| s > 0)
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| backoff_delay(self.config.base_retry_delay, attempt));
                let max_cap = if status == StatusCode::TOO_MANY_REQUESTS {
                    MAX_RATE_LIMIT_COOLDOWN
                } else {
                    Duration::from_secs(30)
                };
                let capped = delay.min(max_cap);
                let jitter = rate_limit_jitter(capped);
                let sleep_for = capped + jitter;
                tracing::warn!(
                    method = %diag_method,
                    endpoint = %diag_endpoint,
                    attempt = attempt + 1,
                    max_retries = self.config.max_retries,
                    status = status.as_u16(),
                    request_id = mapped.request_id().unwrap_or("-"),
                    delay_ms = sleep_for.as_millis() as u64,
                    "transient Box API HTTP error; retrying"
                );
                tokio::select! {
                    biased;
                    _ = self.shutdown_cancel.cancelled() => return Err(BoxApiError::Cancelled),
                    _ = tokio::time::sleep(sleep_for) => {}
                }
                attempt += 1;
                continue;
            }

            if let Some(req_id) = mapped.request_id() {
                tracing::debug!(
                    method = %diag_method,
                    endpoint = %diag_endpoint,
                    status = status.as_u16(),
                    request_id = req_id,
                    "Box API request returned non-retried status"
                );
            }
            return Err(mapped);
        }

        Err(BoxApiError::Http(
            "exhausted Box API retries without response".to_string(),
        ))
    }
}
