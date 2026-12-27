//! Box REST v2.0 HTTP/2 client, adaptive rate-limit coordinator, and chunked upload primitives.
//!
//! ### OpenAPI Schema Source of Truth & Bulk Download Notes
//! - Authoritative Box REST v2.0 request/response schemas live in Box's versioned OpenAPI
//!   repository (`https://github.com/box/box-openapi`, under `openapi/`).
//! - Future optional optimization note for massive initial small-file downloads: `POST /2.0/zip_downloads`
//!   bundles up to 10,000 files (~25 GB) per archive, **but** Box resolves archive members at
//!   extraction time without `etag` version pinning — so any future bulk-archive path must verify
//!   per-file byte size and `SHA-1` against expected metadata before recording `TrackedItem` rows.

use crate::auth::{AuthError, AuthProvider};
use crate::reconciler::CancelSignal;
use crate::sharing::{
    BoxItemShareMetadata, BoxShareCapabilities, SharedLinkAccess, BOX_FOLDER_CAPABILITY_FIELDS,
    BOX_SHARE_ITEM_FIELDS,
};
use crate::startup::UploadSessionAborter;
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use bytes::Bytes;
use rand::Rng;
use reqwest::header::{
    HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, IF_MATCH,
    IF_RANGE, RANGE, RETRY_AFTER,
};
use reqwest::multipart::{Form, Part};
use reqwest::{Method, Response, StatusCode};
use ring::digest as ring_digest;
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use url::Url;

pub const DEFAULT_BOX_API_BASE_URL: &str = "https://api.box.com";
pub const DEFAULT_BOX_UPLOAD_BASE_URL: &str = "https://upload.box.com";
pub const DEFAULT_FOLDER_ITEM_FIELDS: &str =
    "id,type,name,size,sha1,etag,modified_at,content_modified_at,parent,item_status";
/// Maximum item name length enforced by the Box REST v2.0 API (`maxLength: 255` characters).
pub const MAX_BOX_ITEM_NAME_CHARS: usize = 255;
/// Upper bound on actor-wide `429 Retry-After` cooldown delays (`60s`).
pub const MAX_RATE_LIMIT_COOLDOWN: Duration = Duration::from_secs(60);
const MIN_UPLOAD_FLOOR_BYTES_PER_SEC: u64 = 64 * 1024;
const MAX_UPLOAD_CHUNK_TIMEOUT: Duration = Duration::from_secs(1800);
const SHORT_TEST_TIMEOUT_THRESHOLD: Duration = Duration::from_secs(30);
/// Default ceiling for Box's `/2.0/events` realtime long-poll requests (Box advertises
/// `retry_timeout` around `610s`; we allow headroom above that with no 120s `read_timeout`).
pub const DEFAULT_LONG_POLL_TIMEOUT: Duration = Duration::from_secs(660);
/// Hard upper bound (`16 MiB`) for buffered Box API JSON response bodies so a corrupted or
/// malicious upstream payload cannot OOM the daemon.
pub const MAX_BOX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound (`64 KiB`) for buffered error response bodies inspected for Box error codes
/// or WAF HTML detection.
pub const MAX_BOX_ERROR_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct BoxApiConfig {
    pub api_base_url: String,
    pub upload_base_url: String,
    pub max_retries: usize,
    pub base_retry_delay: Duration,
    pub request_timeout: Duration,
}

impl Default for BoxApiConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_BOX_API_BASE_URL.to_string(),
            upload_base_url: DEFAULT_BOX_UPLOAD_BASE_URL.to_string(),
            max_retries: 4,
            base_retry_delay: Duration::from_millis(250),
            request_timeout: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxConflictItem {
    #[serde(default, deserialize_with = "deserialize_string_or_u64")]
    pub id: String,
    #[serde(rename = "type", default)]
    pub item_type: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// Synthetic `BoxApiError::Forbidden` code emitted when Box's edge/WAF security filter rejects
/// a request with a non-JSON HTML `403 Forbidden` page (e.g. an upload body containing `<?php`),
/// allowing callers to distinguish firewall content blocks from Box read-only folder permissions.
pub const BOX_EDGE_WAF_BLOCKED_CODE: &str = "box_edge_waf_blocked";

/// Canonical sanitized user-facing description for Box edge/WAF HTTP `403` HTML responses.
pub const BOX_EDGE_WAF_BLOCKED_MESSAGE: &str = "Blocked by Box upload security filter (edge HTTP 403 HTML response; file content or name triggered a firewall rule, not a folder permission error)";

/// Canonical sanitized description when a Box edge/WAF HTTP `403` HTML block persists even after
/// opt-in `BackupUploadOnly` gzip backup wrapping (prevents infinite wrap-retry loops).
pub const BOX_EDGE_WAF_BLOCKED_AFTER_WRAP_MESSAGE: &str = "Blocked by Box upload security filter even after gzip backup wrapping (edge HTTP 403 HTML response; permanent skip)";

fn looks_like_html_error_body(body: &str) -> bool {
    let trimmed = body.trim_start();
    let prefix = crate::truncate_utf8(trimmed, 64).to_ascii_lowercase();
    prefix.starts_with("<!doctype html") || prefix.starts_with("<html")
}

/// Returns `true` when a stored error message contains a legacy pre-v0.6.3 raw HTML error page
/// (such as `<!doctype html>...<title>403</title>403 Forbidden` embedded inside a `rejected_uploads`
/// message before `sanitize_non_json_error_body` existed).
pub fn is_legacy_html_error_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("<!doctype html") || lower.contains("<html")
}

/// Returns `true` when an error message identifies a Box edge/WAF upload security-filter block
/// (either already sanitized or legacy raw-HTML `403`).
pub fn is_waf_upload_rejection_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("upload security filter")
        || lower.contains(BOX_EDGE_WAF_BLOCKED_CODE)
        || is_legacy_html_error_message(message)
}

/// Returns `true` when a Box edge/WAF upload block already failed even after opt-in gzip backup
/// wrapping, so startup/policy sweeps must not clear and re-attempt it endlessly.
pub fn is_waf_upload_rejection_after_wrap_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    is_waf_upload_rejection_message(message) && lower.contains("after gzip backup wrapping")
}

fn sanitize_non_json_error_body(status: StatusCode, body: &str) -> (Option<String>, String) {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return (
            None,
            status.canonical_reason().unwrap_or("error").to_string(),
        );
    }
    if looks_like_html_error_body(trimmed) {
        if status == StatusCode::FORBIDDEN {
            return (
                Some(BOX_EDGE_WAF_BLOCKED_CODE.to_string()),
                BOX_EDGE_WAF_BLOCKED_MESSAGE.to_string(),
            );
        }
        return (
            None,
            format!(
                "HTTP {} {} (HTML error response)",
                status.as_u16(),
                status.canonical_reason().unwrap_or("error")
            ),
        );
    }
    (None, crate::truncate_utf8(trimmed, 240))
}

fn fmt_request_id_suffix(request_id: &Option<String>) -> String {
    match request_id.as_deref() {
        Some(id) if !id.trim().is_empty() => format!(" [request_id={id}]"),
        _ => String::new(),
    }
}

/// Lightweight atomic Box REST API telemetry counters exposed for diagnostics and `status --json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxApiTelemetrySnapshot {
    pub requests_total: u64,
    pub rate_limited_total: u64,
    pub retries_total: u64,
    #[serde(default)]
    pub upload_bytes_total: u64,
    /// Active adaptive spacing (`ms`) applied to Box upload-creation `POST` endpoints (`0` = unthrottled).
    #[serde(default)]
    pub upload_pacing_interval_ms: u64,
    /// `true` when learned pacing exceeds the single-host ~240/min ceiling (`> 320 ms`),
    /// indicating another machine or process is sharing the same Box account's upload quota.
    #[serde(default)]
    pub upload_pacing_multi_host: bool,
}

/// Formats active Box adaptive upload pacing for CLI and UI status displays (`None` when unthrottled).
pub fn format_box_upload_pacing_summary(interval_ms: u64, multi_host: bool) -> Option<String> {
    if interval_ms == 0 {
        return None;
    }
    let files_per_sec = 1000.0 / (interval_ms as f64);
    let files_per_min = (60_000.0 / (interval_ms as f64)).round() as u64;
    let mode = if multi_host {
        "shared-account / multi-host pacing"
    } else {
        "Box upload quota pacing"
    };
    Some(format!(
        "~{files_per_sec:.1} files/s (~{files_per_min}/min, {interval_ms} ms spacing; {mode})"
    ))
}

#[derive(Debug, Default)]
struct BoxApiTelemetry {
    requests_total: AtomicU64,
    rate_limited_total: AtomicU64,
    retries_total: AtomicU64,
    upload_bytes_total: AtomicU64,
    /// Successful HTTP responses received from Box (proving Box is reachable without heuristics).
    box_responses_total: AtomicU64,
}

impl BoxApiTelemetry {
    fn snapshot(&self) -> BoxApiTelemetrySnapshot {
        BoxApiTelemetrySnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            rate_limited_total: self.rate_limited_total.load(Ordering::Relaxed),
            retries_total: self.retries_total.load(Ordering::Relaxed),
            upload_bytes_total: self.upload_bytes_total.load(Ordering::Relaxed),
            upload_pacing_interval_ms: 0,
            upload_pacing_multi_host: false,
        }
    }
}

#[derive(Debug, Error)]
pub enum BoxApiError {
    #[error("authentication error: {0}")]
    Auth(#[from] AuthError),

    #[error("HTTP transport error: {0}")]
    Http(String),

    #[error("forbidden (403): {message}{}", fmt_request_id_suffix(request_id))]
    Forbidden {
        code: Option<String>,
        message: String,
        request_id: Option<String>,
    },

    #[error(
        "precondition failed (412 If-Match): {message}{}",
        fmt_request_id_suffix(request_id)
    )]
    PreconditionFailed {
        message: String,
        request_id: Option<String>,
    },

    #[error("resource not found (404): {0}")]
    NotFound(String),

    #[error("conflict (409): {message}{}", fmt_request_id_suffix(request_id))]
    Conflict {
        code: Option<String>,
        message: String,
        conflicts: Vec<BoxConflictItem>,
        request_id: Option<String>,
    },

    #[error(
        "chunk upload part conflict (409): {message}{}",
        fmt_request_id_suffix(request_id)
    )]
    UploadPartConflict {
        code: Option<String>,
        message: String,
        request_id: Option<String>,
    },

    #[error(
        "file size limit exceeded (HTTP {status}): {message}{}",
        fmt_request_id_suffix(request_id)
    )]
    FileSizeLimitExceeded {
        status: u16,
        code: Option<String>,
        message: String,
        request_id: Option<String>,
    },

    #[error(
        "Box storage quota exceeded (HTTP {status}): {message}{}",
        fmt_request_id_suffix(request_id)
    )]
    StorageQuotaExceeded {
        status: u16,
        code: Option<String>,
        message: String,
        request_id: Option<String>,
    },

    #[error(
        "rate limited (429, retry after {retry_after_secs}s): {message}{}",
        fmt_request_id_suffix(request_id)
    )]
    RateLimited {
        retry_after_secs: u64,
        message: String,
        request_id: Option<String>,
    },

    #[error(
        "Box API error (HTTP {status}): {message}{}",
        fmt_request_id_suffix(request_id)
    )]
    Api {
        status: u16,
        code: Option<String>,
        message: String,
        request_id: Option<String>,
    },

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Box API request cancelled")]
    Cancelled,
}

impl BoxApiError {
    /// Box could not be reached or was too busy to answer; nothing is wrong with the request.
    pub fn is_box_unreachable(&self) -> bool {
        match self {
            Self::Auth(err) => err.is_transient(),
            Self::Http(_)
            | Self::RateLimited { .. }
            | Self::Api {
                status: 500..=599, ..
            } => true,
            _ => false,
        }
    }

    /// Returns the captured Box `request_id` (from JSON body or `box-request-id` header), if any.
    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::Forbidden { request_id, .. }
            | Self::PreconditionFailed { request_id, .. }
            | Self::Conflict { request_id, .. }
            | Self::UploadPartConflict { request_id, .. }
            | Self::FileSizeLimitExceeded { request_id, .. }
            | Self::StorageQuotaExceeded { request_id, .. }
            | Self::RateLimited { request_id, .. }
            | Self::Api { request_id, .. } => request_id.as_deref(),
            Self::NotFound(msg) => {
                let (_, tail) = msg.rsplit_once(" [request_id=")?;
                let id = tail.strip_suffix(']')?;
                (!id.is_empty()).then_some(id)
            }
            _ => None,
        }
    }

    /// Returns `true` when this error is a `409` `item_name_in_use` name collision on Box.
    pub fn is_item_name_in_use(&self) -> bool {
        match self {
            Self::Conflict {
                code, conflicts, ..
            } => {
                code.as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case("item_name_in_use"))
                    || !conflicts.is_empty()
            }
            Self::UploadPartConflict { .. } => false,
            _ => false,
        }
    }

    /// Returns `true` when an upload/mutation was deterministically rejected by Box policy/permissions
    /// and an active chunked upload session should be aborted rather than kept for retry.
    ///
    /// Note: [`Self::UploadPartConflict`] is recoverable mid-session via `list_parts` / retry and
    /// intentionally returns `false`.
    pub fn is_non_retried_transfer_rejection(&self) -> bool {
        match self {
            Self::Forbidden { .. }
            | Self::FileSizeLimitExceeded { .. }
            | Self::StorageQuotaExceeded { .. }
            | Self::PreconditionFailed { .. } => true,
            Self::Conflict { .. } => self.is_item_name_in_use(),
            Self::UploadPartConflict { .. } => false,
            Self::Api {
                status: 400,
                code: Some(ref code),
                ..
            } => matches!(code.as_str(), "item_name_too_long" | "item_name_invalid"),
            _ => false,
        }
    }

    fn is_transient_http_error(&self, status: StatusCode) -> bool {
        match self {
            Self::RateLimited { .. } => true,
            Self::Forbidden { .. }
            | Self::FileSizeLimitExceeded { .. }
            | Self::StorageQuotaExceeded { .. }
            | Self::Conflict { .. }
            | Self::PreconditionFailed { .. }
            | Self::NotFound(_) => false,
            Self::Api { .. } => {
                status.is_server_error()
                    && status != StatusCode::INSUFFICIENT_STORAGE
                    && status != StatusCode::NOT_IMPLEMENTED
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxMiniRef {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type", default)]
    pub item_type: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BoxPathCollection {
    #[serde(default)]
    pub total_count: Option<u64>,
    #[serde(default)]
    pub entries: Vec<BoxMiniRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxEntry {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type", default)]
    pub item_type: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub modified_at: Option<String>,
    #[serde(default)]
    pub content_modified_at: Option<String>,
    #[serde(default)]
    pub parent: Option<BoxMiniRef>,
    #[serde(default)]
    pub path_collection: Option<BoxPathCollection>,
    #[serde(default)]
    pub item_status: Option<String>,
}

impl BoxEntry {
    /// Returns Box's `content_modified_at` if present and non-empty, falling back to `modified_at`.
    pub fn effective_modified_at(&self) -> Option<&str> {
        self.content_modified_at
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.modified_at.as_deref().filter(|s| !s.trim().is_empty()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderItemsPage {
    pub entries: Vec<BoxEntry>,
    #[serde(default)]
    pub next_marker: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    pub total_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsResponse {
    #[serde(default)]
    pub chunk_size: Option<u64>,
    #[serde(deserialize_with = "deserialize_string_or_u64")]
    pub next_stream_position: String,
    #[serde(default)]
    pub entries: Vec<BoxEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxEvent {
    pub event_id: String,
    pub event_type: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub source: Option<BoxEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongPollServer {
    pub url: String,
    #[serde(default)]
    pub max_retries: Option<String>,
    #[serde(default)]
    pub retry_timeout: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongPollResult {
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSession {
    pub id: String,
    #[serde(rename = "type", default)]
    pub session_type: Option<String>,
    #[serde(default)]
    pub num_parts_processed: Option<u64>,
    pub part_size: u64,
    #[serde(default)]
    pub total_parts: Option<u64>,
    pub session_expires_at: String,
    pub session_endpoints: UploadSessionEndpoints,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSessionEndpoints {
    pub upload_part: String,
    pub commit: String,
    pub abort: String,
    #[serde(default)]
    pub list_parts: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub log_event: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanPartInput {
    pub offset: u64,
    pub size: u64,
    pub sha512: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanPartHit {
    pub part_id: String,
    pub offset: u64,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha512: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanPartMiss {
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadPlanResponse {
    #[serde(default)]
    pub hits: Vec<PlanPartHit>,
    #[serde(default)]
    pub misses: Vec<PlanPartMiss>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedPart {
    pub part_id: String,
    pub offset: u64,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha512: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct UploadPartWrapper {
    part: UploadedPart,
}

#[derive(Debug, Clone, Deserialize)]
struct ListPartsResponse {
    #[serde(default)]
    entries: Vec<UploadedPart>,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    total_count: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct OptionsEventsResponse {
    #[serde(default)]
    entries: Vec<LongPollServer>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum EntryOrEntries {
    Entries { entries: Vec<BoxEntry> },
    Single(Box<BoxEntry>),
}

impl EntryOrEntries {
    fn into_single(self) -> Result<BoxEntry, BoxApiError> {
        match self {
            Self::Single(e) => Ok(*e),
            Self::Entries { mut entries } => entries.drain(..).next().ok_or_else(|| {
                BoxApiError::Http("Box API returned empty `entries` array".to_string())
            }),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum BoxConflictsField {
    Many(Vec<BoxConflictItem>),
    One(BoxConflictItem),
}

#[derive(Debug, Deserialize)]
struct BoxErrorBody {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    context_info: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy)]
struct RequestRetryPolicy<'a> {
    allow_416: bool,
    /// `true` for idempotent methods (`GET`, `HEAD`, `OPTIONS`, `DELETE`, `PUT`, and `/plan`)
    /// where mid-flight TCP/HTTP2 resets or broken pipes are safe to retry transparently.
    idempotent: bool,
    /// `true` when a mid-JSON TCP drop / truncated body AFTER receiving a `2xx` response header
    /// can be safely re-issued without duplicating side effects (`GET`, `HEAD`, `OPTIONS`,
    /// `/plan`, and byte-addressed upload parts).
    retry_body_read: bool,
    /// Optional per-request total deadline. `None` for streaming downloads that rely on
    /// `connect_timeout` + `read_timeout` so multi-GB transfers never abort while actively flowing.
    total_timeout: Option<Duration>,
    /// Optional tracker set to `true` whenever an attempt encounters an uncertain post-connect
    /// outcome (such as a response timeout or `5xx` gateway error) so mutating callers can
    /// reconcile server state cleanly if a retry hits `409 item_name_in_use`.
    ambiguous_write_tracker: Option<&'a AtomicBool>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateLimitBucket {
    /// General Box API (`api.box.com` metadata, folder creation, downloads, and chunked `PUT`
    /// part uploads, which do not share Box's 240/min upload-creation quota).
    General,
    /// Box upload-creation `POST` endpoints (`POST .../files/content`,
    /// `POST .../files/{id}/content`, `POST .../files/upload_sessions`,
    /// `POST .../files/{id}/upload_sessions`, and `POST .../files/upload_sessions/{id}/commit`),
    /// which share Box's ~240 uploads/min burst quota so bursts never stall chunked `PUT` part
    /// uploads or metadata requests.
    UploadWrite,
}

/// Initial per-request pacing applied to Box upload-creation `POST` endpoints after Box returns
/// a real quota-window `429` (`Retry-After >= 2s`), keeping sustained bulk uploads right beneath
/// Box's ~240 uploads/min ceiling without burst-and-retry waste while leaving unthrottled bursts
/// and local tests at full speed.
const INITIAL_UPLOAD_WRITE_MIN_INTERVAL: Duration = Duration::from_millis(255);
const MAX_UPLOAD_WRITE_MIN_INTERVAL: Duration = Duration::from_millis(1000);
/// Upper bound of the single-host Box ~240 uploads/min steady-state pacing regime (`320 ms`).
/// Floors learned above this ceiling indicate multi-host/shared-account contention (e.g. 2+
/// servers syncing the same Box account simultaneously) and use AIMD fairness control:
/// multiplicative rate decrease (`+8.3%` interval step-up) on `429` and additive rate increase
/// (`+0.20 req/s` per quiet probe) with gradual backoff halving up to `1000 ms`.
const UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING: Duration = Duration::from_millis(320);
const UPLOAD_WRITE_LEARNED_FLOOR_CAP: Duration = MAX_UPLOAD_WRITE_MIN_INTERVAL;
const UPLOAD_WRITE_STEP_UP_COOLDOWN: Duration = Duration::from_secs(15);
const UPLOAD_WRITE_RELAX_AFTER_QUIET: Duration = Duration::from_secs(300);
const UPLOAD_WRITE_RELAX_STEP_INTERVAL: Duration = Duration::from_secs(120);
const UPLOAD_WRITE_FLOOR_PROBE_AFTER_QUIET: Duration = Duration::from_secs(7200);
const UPLOAD_WRITE_FLOOR_PROBE_MAX_BACKOFF_MULT: u32 = 12; // 12 × 2h = 24h cap
const UPLOAD_WRITE_PROBE_VERIFY_WINDOW: Duration = Duration::from_secs(1800);
/// Contention-regime downward probing (`> 320 ms`): starts at 30 minutes (`30m -> 1h -> 2h -> 4h`
/// with per-process phase jitter up to `+12%`) and verifies over 20 minutes, using additive rate
/// increase (`+0.20 req/s` per probe) so slower hosts reclaim fair share faster than faster hosts
/// without 15-minute `429` sawtooth oscillations.
const UPLOAD_WRITE_CONTENTION_PROBE_AFTER_QUIET: Duration = Duration::from_secs(1800);
const UPLOAD_WRITE_CONTENTION_PROBE_MAX_BACKOFF_MULT: u32 = 8; // 8 × 30m = 4h cap
const UPLOAD_WRITE_CONTENTION_PROBE_VERIFY_WINDOW: Duration = Duration::from_secs(1200);
const UPLOAD_WRITE_CONTENTION_ADDITIVE_RATE_STEP_PER_SEC: f64 = 0.20;
const UPLOAD_WRITE_IDLE_RESET_AFTER: Duration = Duration::from_secs(1800);
const UPLOAD_WRITE_MIN_RELAX_FLOOR: Duration = Duration::from_millis(50);

/// SQLite `meta` key caching per-account Box upload & storage limits (`GET /2.0/users/me`).
pub const META_BOX_USER_ACCOUNT_LIMITS_JSON: &str = "box_user_account_limits_json";
/// Cache TTL (`24 hours`) for persisted [`BoxUserAccountLimits`] before re-fetching from Box.
pub const BOX_USER_LIMITS_CACHE_TTL_SECS: i64 = 24 * 60 * 60;

/// Per-user Box account upload and storage limits discovered dynamically from `GET /2.0/users/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxUserAccountLimits {
    pub user_id: String,
    #[serde(default)]
    pub max_upload_size_bytes: Option<u64>,
    #[serde(default)]
    pub space_amount_bytes: Option<u64>,
    #[serde(default)]
    pub space_used_bytes: Option<u64>,
    pub fetched_at: String,
}

#[derive(Debug, Deserialize)]
struct RawBoxUserLimitsResponse {
    #[serde(default, deserialize_with = "deserialize_string_or_u64")]
    id: String,
    #[serde(default, deserialize_with = "deserialize_opt_nonneg_u64")]
    max_upload_size: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_nonneg_u64")]
    space_amount: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_nonneg_u64")]
    space_used: Option<u64>,
}

/// Loads previously persisted Box account limits from SQLite `meta`, if present and valid JSON.
pub fn load_cached_user_account_limits(
    store: &crate::db::StateStore,
) -> Option<BoxUserAccountLimits> {
    let raw = store.get_meta(META_BOX_USER_ACCOUNT_LIMITS_JSON).ok()??;
    serde_json::from_str(&raw).ok()
}

/// Persists discovered Box account limits into SQLite `meta`.
pub fn save_cached_user_account_limits(
    store: &crate::db::StateStore,
    limits: &BoxUserAccountLimits,
) -> Result<(), crate::db::DbError> {
    let json = serde_json::to_string(limits).map_err(|e| {
        crate::db::DbError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    })?;
    store.set_meta(META_BOX_USER_ACCOUNT_LIMITS_JSON, &json)
}

/// SQLite `meta` key persisting recent learned Box upload pacing across daemon restarts so
/// multi-host servers and upgraded daemons warm-start smoothly without cold-start `429` bursts.
pub const UPLOAD_WRITE_PACING_STATE_META_KEY: &str = "box_api_upload_pacing_state_json";
/// Maximum age of a persisted upload pacing snapshot before it is treated as stale (`2 hours`).
pub const UPLOAD_WRITE_PACING_SNAPSHOT_MAX_AGE_SECS: i64 = 7200;

/// Serializable snapshot of learned Box upload-write pacing state persisted across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadWritePacingSnapshot {
    pub learned_floor_ms: u64,
    pub min_interval_ms: u64,
    #[serde(default)]
    pub probe_backoff_mult: u32,
    pub saved_at_unix_secs: i64,
}

fn aimd_probe_floor_ms(cur_floor_ms: u64, in_contention_regime: bool) -> u64 {
    if in_contention_regime {
        let cur_rate = 1000.0 / (cur_floor_ms.max(1) as f64);
        let next_rate = cur_rate + UPLOAD_WRITE_CONTENTION_ADDITIVE_RATE_STEP_PER_SEC;
        let probed = (1000.0 / next_rate).round() as u64;
        probed
            .min(cur_floor_ms.saturating_sub(5))
            .max(INITIAL_UPLOAD_WRITE_MIN_INTERVAL.as_millis() as u64)
    } else {
        cur_floor_ms * 19 / 20
    }
}

fn contention_probe_jitter_pct() -> u64 {
    // Deterministic per-process phase offset (`0..=12%`) so two hosts that restarted together
    // probe slightly out of phase instead of slamming Box's quota window on the exact same second.
    u64::from(std::process::id() % 13)
}

fn rate_limit_bucket_for_request(method: &reqwest::Method, url: &reqwest::Url) -> RateLimitBucket {
    if *method == reqwest::Method::POST {
        let p = url.path();
        let is_direct_upload =
            p.ends_with("/files/content") || (p.contains("/files/") && p.ends_with("/content"));
        let is_session_create = p.ends_with("/files/upload_sessions")
            || (p.contains("/files/") && p.ends_with("/upload_sessions"));
        let is_session_commit = p.contains("/files/upload_sessions/") && p.ends_with("/commit");
        if is_direct_upload || is_session_create || is_session_commit {
            return RateLimitBucket::UploadWrite;
        }
    }
    RateLimitBucket::General
}

#[derive(Debug, Default)]
struct RateLimitThrottleState {
    cooldown_until: Option<tokio::time::Instant>,
    upload_write_cooldown_until: Option<tokio::time::Instant>,
    upload_write_min_interval: Duration,
    /// Learned steady-state spacing floor derived from real quota-window `429` responses so
    /// continuous bulk uploads do not sawtooth back past Box's ~240/min ceiling every 5 minutes.
    upload_write_learned_floor: Duration,
    next_upload_write_slot: Option<tokio::time::Instant>,
    last_upload_write_request_at: Option<tokio::time::Instant>,
    last_upload_write_429_at: Option<tokio::time::Instant>,
    last_upload_write_step_up_at: Option<tokio::time::Instant>,
    last_upload_write_relax_at: Option<tokio::time::Instant>,
    last_upload_write_floor_probe_at: Option<tokio::time::Instant>,
    /// Pre-probe stable floor remembered across the `UPLOAD_WRITE_PROBE_VERIFY_WINDOW` so a
    /// rejected probe snaps straight back without multi-step `429` oscillation.
    upload_write_pre_probe_floor: Option<Duration>,
    /// Exponential backoff multiplier (`1 -> 2 -> 4 -> 8 -> 12` = `2h -> 24h`) on rejected probes,
    /// reset back to `1` once a probe survives cleanly past `UPLOAD_WRITE_PROBE_VERIFY_WINDOW`.
    upload_write_probe_backoff_mult: u32,
    recent_429_count: u32,
    last_429_at: Option<tokio::time::Instant>,
}

const MAX_PACED_UPLOAD_SLICE_BYTES: usize = 64 * 1024;
const MIN_PACED_UPLOAD_SLICE_BYTES: usize = 4 * 1024;

/// Shared lock-free-when-unlimited GCRA bandwidth limiter (`0` = unlimited) coordinating smooth
/// upload and download pacing across concurrent fast-lane, heavy-lane, and FUSE hydration workers.
#[derive(Debug, Default)]
pub struct BandwidthLimiter {
    max_upload_bps: AtomicU64,
    max_download_bps: AtomicU64,
    upload_next_at: Mutex<Option<tokio::time::Instant>>,
    download_next_at: Mutex<Option<tokio::time::Instant>>,
    limit_changed: tokio::sync::Notify,
}

impl BandwidthLimiter {
    pub fn new(max_upload_kbps: u64, max_download_kbps: u64) -> Self {
        let limiter = Self::default();
        limiter.set_limits_kbps(max_upload_kbps, max_download_kbps);
        limiter
    }

    /// Updates upload/download rate caps in KiB/s (`0` = unlimited) live without restarting workers.
    pub fn set_limits_kbps(&self, max_upload_kbps: u64, max_download_kbps: u64) {
        self.max_upload_bps
            .store(max_upload_kbps.saturating_mul(1024), Ordering::Relaxed);
        self.max_download_bps
            .store(max_download_kbps.saturating_mul(1024), Ordering::Relaxed);
        if let Ok(mut g) = self.upload_next_at.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.download_next_at.lock() {
            *g = None;
        }
        self.limit_changed.notify_waiters();
    }

    pub fn max_upload_bytes_per_sec(&self) -> u64 {
        self.max_upload_bps.load(Ordering::Relaxed)
    }

    pub fn max_download_bytes_per_sec(&self) -> u64 {
        self.max_download_bps.load(Ordering::Relaxed)
    }

    pub fn limits_kbps(&self) -> (u64, u64) {
        (
            self.max_upload_bytes_per_sec() / 1024,
            self.max_download_bytes_per_sec() / 1024,
        )
    }

    pub async fn acquire_upload(&self, bytes: usize) {
        acquire_gcra_slot(
            &self.upload_next_at,
            &self.max_upload_bps,
            &self.limit_changed,
            bytes,
        )
        .await;
    }

    pub async fn acquire_download(&self, bytes: usize) {
        acquire_gcra_slot(
            &self.download_next_at,
            &self.max_download_bps,
            &self.limit_changed,
            bytes,
        )
        .await;
    }
}

async fn acquire_gcra_slot(
    slot: &Mutex<Option<tokio::time::Instant>>,
    rate_bps_atomic: &AtomicU64,
    limit_changed: &tokio::sync::Notify,
    bytes: usize,
) {
    if bytes == 0 {
        return;
    }
    loop {
        let rate_bps = rate_bps_atomic.load(Ordering::Relaxed);
        if rate_bps == 0 {
            return;
        }
        // Register notification BEFORE computing wait_until so a concurrent `set_limits_kbps`
        // cannot be missed between reading the rate and sleeping.
        let notified = limit_changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let rate_bps_now = rate_bps_atomic.load(Ordering::Relaxed);
        if rate_bps_now == 0 {
            return;
        }

        let now = tokio::time::Instant::now();
        let advance_nanos = ((bytes as u128).saturating_mul(1_000_000_000u128)
            / (rate_bps_now as u128))
            .min(u64::MAX as u128) as u64;
        let advance = Duration::from_nanos(advance_nanos);
        let burst_window = Duration::from_millis(40);

        let wait_until = {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            let earliest = now.checked_sub(burst_window).unwrap_or(now);
            let base = guard.map(|t| t.max(earliest)).unwrap_or(now);
            let next = base + advance;
            *guard = Some(next);
            (next > now).then_some(next)
        };

        let Some(deadline) = wait_until else {
            return;
        };

        tokio::select! {
            biased;
            _ = notified => {
                // Rate cap changed live (e.g. raised or cleared); re-evaluate immediately.
                continue;
            }
            _ = tokio::time::sleep_until(deadline) => {
                return;
            }
        }
    }
}

fn paced_upload_body(bytes: Bytes, limiter: Arc<BandwidthLimiter>) -> reqwest::Body {
    if limiter.max_upload_bytes_per_sec() == 0 || bytes.is_empty() {
        return reqwest::Body::from(bytes);
    }
    let stream =
        futures_util::stream::unfold((bytes, 0usize, limiter), |(buf, offset, lim)| async move {
            if offset >= buf.len() {
                return None;
            }
            let rate_bps = lim.max_upload_bytes_per_sec();
            let slice_size = if rate_bps == 0 {
                buf.len() - offset
            } else {
                // Keep per-slice pacing <= ~125ms so low caps (e.g. 4–16 KiB/s) stay smooth and
                // never trigger upstream HTTP read timeouts.
                ((rate_bps / 8) as usize)
                    .clamp(MIN_PACED_UPLOAD_SLICE_BYTES, MAX_PACED_UPLOAD_SLICE_BYTES)
            };
            let end = (offset + slice_size).min(buf.len());
            let slice = buf.slice(offset..end);
            lim.acquire_upload(slice.len()).await;
            Some((Ok::<Bytes, std::io::Error>(slice), (buf, end, lim)))
        });
    reqwest::Body::wrap_stream(stream)
}

const DOWNLOAD_REDIRECT_CACHE_MAX_ENTRIES: usize = 512;
const DOWNLOAD_REDIRECT_CACHE_TTL: Duration = Duration::from_secs(8 * 60);

#[derive(Debug, Clone)]
struct CachedDownloadRedirect {
    signed_url: String,
    expires_at: tokio::time::Instant,
}

fn format_if_range_entity_tag(etag: &str) -> String {
    let trimmed = etag.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || trimmed.starts_with("W/\"")
    {
        trimmed.to_string()
    } else {
        format!("\"{}\"", trimmed.trim_matches('"'))
    }
}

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

    /// Fetches dynamic per-account Box upload & storage limits from `GET /2.0/users/me`
    /// and updates this client's in-memory `cached_max_upload_size_bytes`.
    pub async fn get_current_user_limits(&self) -> Result<BoxUserAccountLimits, BoxApiError> {
        let url = self
            .api_url("2.0/users/me?fields=id,name,login,max_upload_size,space_amount,space_used");
        let raw: RawBoxUserLimitsResponse =
            self.request_json(Method::GET, &url, None, None).await?;
        let fetched_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let limits = BoxUserAccountLimits {
            user_id: raw.id,
            max_upload_size_bytes: raw.max_upload_size.filter(|&v| v > 0),
            space_amount_bytes: raw.space_amount,
            space_used_bytes: raw.space_used,
            fetched_at,
        };
        self.set_cached_max_upload_size_bytes(limits.max_upload_size_bytes);
        Ok(limits)
    }

    /// Ensures this client's cached Box account limits are populated, reusing SQLite `meta`
    /// with zero API calls while within [`BOX_USER_LIMITS_CACHE_TTL_SECS`] (24h) and falling
    /// back to any stale cached value when offline or experiencing transient API errors.
    pub async fn ensure_user_limits_cached(
        &self,
        store: &crate::db::StateStore,
    ) -> Option<BoxUserAccountLimits> {
        let cached = load_cached_user_account_limits(store);
        if let Some(ref lim) = cached {
            if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(&lim.fetched_at) {
                let age_secs = chrono::Utc::now()
                    .signed_duration_since(parsed.with_timezone(&chrono::Utc))
                    .num_seconds();
                if (-300..BOX_USER_LIMITS_CACHE_TTL_SECS).contains(&age_secs) {
                    self.set_cached_max_upload_size_bytes(lim.max_upload_size_bytes);
                    return Some(lim.clone());
                }
            }
        }
        match self.get_current_user_limits().await {
            Ok(fresh) => {
                let _ = save_cached_user_account_limits(store, &fresh);
                Some(fresh)
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "failed to refresh Box user account limits; falling back to cached value if available"
                );
                if let Some(stale) = cached {
                    self.set_cached_max_upload_size_bytes(stale.max_upload_size_bytes);
                    Some(stale)
                } else {
                    None
                }
            }
        }
    }

    /// Exports learned Box upload-write pacing state when non-zero and recently active, so the
    /// daemon can persist it across restarts and avoid cold-start `429` bursts.
    pub fn export_upload_write_pacing_snapshot(
        &self,
        now_unix_secs: i64,
    ) -> Option<UploadWritePacingSnapshot> {
        let guard = self.rate_limit_state.lock().ok()?;
        if guard.upload_write_learned_floor.is_zero() {
            return None;
        }
        let now = tokio::time::Instant::now();
        if guard.last_upload_write_request_at.is_some_and(|prev| {
            now.saturating_duration_since(prev) >= UPLOAD_WRITE_IDLE_RESET_AFTER
        }) {
            return None;
        }
        let floor_ms = (guard.upload_write_learned_floor.as_millis() as u64)
            .min(UPLOAD_WRITE_LEARNED_FLOOR_CAP.as_millis() as u64);
        let min_interval_ms = (guard.upload_write_min_interval.as_millis() as u64)
            .max(floor_ms)
            .min(MAX_UPLOAD_WRITE_MIN_INTERVAL.as_millis() as u64);
        Some(UploadWritePacingSnapshot {
            learned_floor_ms: floor_ms,
            min_interval_ms,
            probe_backoff_mult: guard.upload_write_probe_backoff_mult.max(1),
            saved_at_unix_secs: now_unix_secs,
        })
    }

    /// Restores a fresh persisted upload-write pacing snapshot on daemon startup. Returns `true`
    /// when applied and `false` when expired, invalid, or out-of-range.
    pub fn restore_upload_write_pacing_snapshot(
        &self,
        snapshot: &UploadWritePacingSnapshot,
        now_unix_secs: i64,
    ) -> bool {
        let min_valid_floor = INITIAL_UPLOAD_WRITE_MIN_INTERVAL.as_millis() as u64;
        if snapshot.learned_floor_ms < min_valid_floor {
            return false;
        }
        let age_secs = now_unix_secs.saturating_sub(snapshot.saved_at_unix_secs);
        if age_secs > UPLOAD_WRITE_PACING_SNAPSHOT_MAX_AGE_SECS
            || snapshot.saved_at_unix_secs > now_unix_secs.saturating_add(300)
        {
            return false;
        }
        let Ok(mut guard) = self.rate_limit_state.lock() else {
            return false;
        };
        let cap_ms = UPLOAD_WRITE_LEARNED_FLOOR_CAP.as_millis() as u64;
        let floor_ms = snapshot.learned_floor_ms.clamp(min_valid_floor, cap_ms);
        let interval_ms = snapshot.min_interval_ms.clamp(floor_ms, cap_ms);
        let now = tokio::time::Instant::now();
        let max_mult = if Duration::from_millis(floor_ms) > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING {
            UPLOAD_WRITE_CONTENTION_PROBE_MAX_BACKOFF_MULT
        } else {
            UPLOAD_WRITE_FLOOR_PROBE_MAX_BACKOFF_MULT
        };
        guard.upload_write_learned_floor = Duration::from_millis(floor_ms);
        guard.upload_write_min_interval = Duration::from_millis(interval_ms);
        guard.upload_write_probe_backoff_mult = snapshot.probe_backoff_mult.clamp(1, max_mult);
        guard.last_upload_write_request_at = Some(now);
        guard.last_upload_write_429_at = Some(now);
        guard.last_upload_write_floor_probe_at = Some(now);
        guard.upload_write_pre_probe_floor = None;
        guard.next_upload_write_slot = None;
        true
    }

    /// Returns the remaining shared actor-wide `429` cooldown duration, if currently active.
    pub fn active_rate_limit_cooldown_remaining(&self) -> Option<Duration> {
        let deadline = self
            .rate_limit_state
            .lock()
            .ok()
            .and_then(|guard| guard.cooldown_until)?;
        let now = tokio::time::Instant::now();
        (deadline > now).then(|| deadline - now)
    }

    /// Waits for any active actor-wide `429 Retry-After` cooldown to expire, honoring an optional
    /// [`CancelSignal`]. Re-checks on wake in case another worker extended the deadline while sleeping.
    /// Returns `false` if interrupted by `cancel`.
    pub async fn wait_for_rate_limit_cooldown_cancellable(
        &self,
        cancel: Option<&CancelSignal>,
    ) -> bool {
        self.wait_for_rate_limit_cooldown_in_bucket(RateLimitBucket::General, cancel)
            .await
    }

    async fn wait_for_rate_limit_cooldown_in_bucket(
        &self,
        bucket: RateLimitBucket,
        cancel: Option<&CancelSignal>,
    ) -> bool {
        loop {
            if self.shutdown_cancel.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled)
            {
                return false;
            }
            let deadline = {
                self.rate_limit_state
                    .lock()
                    .ok()
                    .and_then(|guard| match bucket {
                        RateLimitBucket::General => guard.cooldown_until,
                        RateLimitBucket::UploadWrite => guard.upload_write_cooldown_until,
                    })
            };
            let Some(until) = deadline else {
                return true;
            };
            let now = tokio::time::Instant::now();
            if until <= now {
                return true;
            }
            let remaining = until - now;
            let jitter = rate_limit_jitter(remaining);
            match cancel {
                Some(sig) => {
                    tokio::select! {
                        biased;
                        _ = self.shutdown_cancel.cancelled() => return false,
                        _ = sig.cancelled() => return false,
                        _ = tokio::time::sleep(remaining + jitter) => {}
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = self.shutdown_cancel.cancelled() => return false,
                        _ = tokio::time::sleep(remaining + jitter) => {}
                    }
                }
            }
        }
    }

    async fn wait_for_upload_write_pacing_slot(&self) -> bool {
        if self.shutdown_cancel.is_cancelled() {
            return false;
        }
        let sleep_until = {
            let Ok(mut guard) = self.rate_limit_state.lock() else {
                return true;
            };
            let now = tokio::time::Instant::now();
            // After a genuine idle period with zero upload-write traffic, clear learned pacing so
            // future sporadic bursts run unthrottled again.
            if guard.last_upload_write_request_at.is_some_and(|prev| {
                now.saturating_duration_since(prev) >= UPLOAD_WRITE_IDLE_RESET_AFTER
            }) {
                guard.upload_write_min_interval = Duration::ZERO;
                guard.upload_write_learned_floor = Duration::ZERO;
                guard.next_upload_write_slot = None;
                guard.last_upload_write_relax_at = None;
                guard.last_upload_write_floor_probe_at = None;
                guard.upload_write_pre_probe_floor = None;
                guard.upload_write_probe_backoff_mult = 0;
            }
            guard.last_upload_write_request_at = Some(now);
            if guard.upload_write_min_interval.is_zero() {
                return true;
            }
            // If a recent floor probe survived cleanly past the verification window without
            // triggering any `429`, commit the lower floor. In single-host steady state, reset
            // backoff to 1x; in multi-host contention, halve backoff gradually so one quiet dip
            // never restarts rapid `429` oscillation while genuine contention-exit still recovers.
            let verify_regime_floor = guard
                .upload_write_pre_probe_floor
                .unwrap_or(guard.upload_write_learned_floor);
            let verify_in_contention = verify_regime_floor > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING;
            let verify_window = if verify_in_contention {
                UPLOAD_WRITE_CONTENTION_PROBE_VERIFY_WINDOW
            } else {
                UPLOAD_WRITE_PROBE_VERIFY_WINDOW
            };
            if guard.upload_write_pre_probe_floor.is_some()
                && guard
                    .last_upload_write_floor_probe_at
                    .is_some_and(|probe_at| {
                        now.saturating_duration_since(probe_at) >= verify_window
                    })
            {
                guard.upload_write_pre_probe_floor = None;
                guard.upload_write_probe_backoff_mult = if verify_in_contention {
                    (guard.upload_write_probe_backoff_mult / 2).max(1)
                } else {
                    1
                };
            }
            // Runtime self-adaptation:
            // - Inside single-host steady regime (`<= 320 ms`), probe gently down by 5% after an
            //   exponentially backed-off quiet window (`2h -> 4h -> 8h -> 16h -> 24h`) so 24/7
            //   backups stay virtually 429-free while still discovering Box quota increases.
            // - Above `320 ms` (multi-host shared-account contention), use AIMD additive rate
            //   probing (`+0.20 req/s` every `30m -> 1h -> 2h -> 4h` + PID phase jitter) so
            //   slower hosts reclaim fair share faster than faster hosts and both settle cleanly.
            let in_contention_regime =
                guard.upload_write_learned_floor > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING;
            let (base_probe_quiet, max_probe_mult) = if in_contention_regime {
                (
                    UPLOAD_WRITE_CONTENTION_PROBE_AFTER_QUIET,
                    UPLOAD_WRITE_CONTENTION_PROBE_MAX_BACKOFF_MULT,
                )
            } else {
                (
                    UPLOAD_WRITE_FLOOR_PROBE_AFTER_QUIET,
                    UPLOAD_WRITE_FLOOR_PROBE_MAX_BACKOFF_MULT,
                )
            };
            let probe_backoff = guard
                .upload_write_probe_backoff_mult
                .clamp(1, max_probe_mult);
            let base_quiet = base_probe_quiet.saturating_mul(probe_backoff);
            let probe_quiet = if in_contention_regime {
                let jitter_secs = base_quiet
                    .as_secs()
                    .saturating_mul(contention_probe_jitter_pct())
                    / 100;
                base_quiet.saturating_add(Duration::from_secs(jitter_secs))
            } else {
                base_quiet
            };
            if !guard.upload_write_learned_floor.is_zero()
                && guard
                    .last_upload_write_429_at
                    .is_some_and(|last| now.saturating_duration_since(last) >= probe_quiet)
                && guard
                    .last_upload_write_floor_probe_at
                    .is_none_or(|prev| now.saturating_duration_since(prev) >= probe_quiet)
            {
                guard.upload_write_pre_probe_floor = Some(guard.upload_write_learned_floor);
                let cur_floor_ms = guard.upload_write_learned_floor.as_millis() as u64;
                let probed_ms = aimd_probe_floor_ms(cur_floor_ms, in_contention_regime);
                guard.upload_write_learned_floor =
                    if probed_ms < UPLOAD_WRITE_MIN_RELAX_FLOOR.as_millis() as u64 {
                        Duration::ZERO
                    } else {
                        Duration::from_millis(probed_ms)
                    };
                guard.last_upload_write_floor_probe_at = Some(now);
            }
            if guard.last_upload_write_429_at.is_some_and(|last| {
                now.saturating_duration_since(last) >= UPLOAD_WRITE_RELAX_AFTER_QUIET
            }) && guard.last_upload_write_relax_at.is_none_or(|prev| {
                now.saturating_duration_since(prev) >= UPLOAD_WRITE_RELAX_STEP_INTERVAL
            }) {
                let floor = guard.upload_write_learned_floor;
                let relaxed_ms = (guard.upload_write_min_interval.as_millis() as u64) * 19 / 20;
                let candidate = if floor.is_zero()
                    && relaxed_ms < UPLOAD_WRITE_MIN_RELAX_FLOOR.as_millis() as u64
                {
                    Duration::ZERO
                } else {
                    Duration::from_millis(relaxed_ms).max(floor)
                };
                guard.upload_write_min_interval = candidate;
                guard.last_upload_write_relax_at = Some(now);
                if guard.upload_write_min_interval.is_zero() {
                    guard.next_upload_write_slot = None;
                    return true;
                }
            }
            let interval = guard.upload_write_min_interval;
            let floor = guard
                .upload_write_cooldown_until
                .map_or(now, |cd| cd.max(now));
            let slot = guard
                .next_upload_write_slot
                .map_or(floor, |next| next.max(floor));
            guard.next_upload_write_slot = Some(slot + interval);
            (slot > now).then_some(slot)
        };
        if let Some(target) = sleep_until {
            tokio::select! {
                biased;
                _ = self.shutdown_cancel.cancelled() => return false,
                _ = tokio::time::sleep_until(target) => {}
            }
            return self
                .wait_for_rate_limit_cooldown_in_bucket(RateLimitBucket::UploadWrite, None)
                .await;
        }
        true
    }

    fn record_rate_limit_cooldown(&self, delay: Duration) {
        self.record_rate_limit_cooldown_in_bucket(RateLimitBucket::General, delay, None);
    }

    fn record_rate_limit_cooldown_in_bucket(
        &self,
        bucket: RateLimitBucket,
        delay: Duration,
        retry_after_secs: Option<u64>,
    ) {
        let capped = delay.min(MAX_RATE_LIMIT_COOLDOWN);
        let now = tokio::time::Instant::now();
        let until = now + capped;
        if let Ok(mut guard) = self.rate_limit_state.lock() {
            match bucket {
                RateLimitBucket::General => {
                    let should_extend =
                        guard.cooldown_until.is_none_or(|existing| until > existing);
                    if should_extend {
                        guard.cooldown_until = Some(until);
                    }
                    if guard.last_429_at.is_some_and(|prev| {
                        now.saturating_duration_since(prev) >= Duration::from_secs(60)
                    }) {
                        guard.recent_429_count = 0;
                    }
                    guard.recent_429_count = guard.recent_429_count.saturating_add(1).min(10);
                    guard.last_429_at = Some(now);
                }
                RateLimitBucket::UploadWrite => {
                    let should_extend = guard
                        .upload_write_cooldown_until
                        .is_none_or(|existing| until > existing);
                    if should_extend {
                        guard.upload_write_cooldown_until = Some(until);
                    }
                    if guard
                        .next_upload_write_slot
                        .is_none_or(|existing| until > existing)
                    {
                        guard.next_upload_write_slot = Some(until);
                    }
                    let verify_window = if guard
                        .upload_write_pre_probe_floor
                        .unwrap_or(guard.upload_write_learned_floor)
                        > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING
                    {
                        UPLOAD_WRITE_CONTENTION_PROBE_VERIFY_WINDOW
                    } else {
                        UPLOAD_WRITE_PROBE_VERIFY_WINDOW
                    };
                    let rejected_recent_probe =
                        guard.upload_write_pre_probe_floor.take().filter(|_| {
                            guard
                                .last_upload_write_floor_probe_at
                                .is_some_and(|probe_at| {
                                    now.saturating_duration_since(probe_at) < verify_window
                                })
                        });
                    guard.last_upload_write_429_at = Some(now);
                    guard.last_upload_write_floor_probe_at = Some(now);
                    if retry_after_secs.is_some_and(|s| s >= 2) {
                        if let Some(prev_stable_floor) = rejected_recent_probe {
                            let cur_ms = guard.upload_write_min_interval.as_millis() as u64;
                            let next_floor = Duration::from_millis(cur_ms.saturating_add(5))
                                .max(prev_stable_floor)
                                .min(UPLOAD_WRITE_LEARNED_FLOOR_CAP);
                            guard.upload_write_learned_floor = next_floor;
                            let next_ms = (next_floor.as_millis() as u64 * 115 / 100)
                                .max(next_floor.as_millis() as u64 + 10);
                            guard.upload_write_min_interval =
                                Duration::from_millis(next_ms).min(MAX_UPLOAD_WRITE_MIN_INTERVAL);
                            let max_mult = if next_floor > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING {
                                UPLOAD_WRITE_CONTENTION_PROBE_MAX_BACKOFF_MULT
                            } else {
                                UPLOAD_WRITE_FLOOR_PROBE_MAX_BACKOFF_MULT
                            };
                            guard.upload_write_probe_backoff_mult = guard
                                .upload_write_probe_backoff_mult
                                .max(1)
                                .saturating_mul(2)
                                .min(max_mult);
                            guard.last_upload_write_step_up_at = Some(now);
                        } else if guard.upload_write_min_interval.is_zero() {
                            guard.upload_write_min_interval = INITIAL_UPLOAD_WRITE_MIN_INTERVAL;
                            guard.upload_write_learned_floor = guard
                                .upload_write_learned_floor
                                .max(INITIAL_UPLOAD_WRITE_MIN_INTERVAL);
                            guard.upload_write_probe_backoff_mult =
                                guard.upload_write_probe_backoff_mult.max(1);
                            guard.last_upload_write_step_up_at = Some(now);
                        } else if guard.last_upload_write_step_up_at.is_none_or(|prev| {
                            now.saturating_duration_since(prev) >= UPLOAD_WRITE_STEP_UP_COOLDOWN
                        }) {
                            let cur_ms = guard.upload_write_min_interval.as_millis() as u64;
                            // Inside single-host steady bounds (`<= 320 ms`), nudge the learned
                            // floor tightly (`+5 ms`) to stay close to Box's ~240/min ceiling.
                            // Above `320 ms` (multi-host shared-account contention), scale floor
                            // steps proportionally (`+8%`) up to `1000 ms` so competing machines
                            // converge cleanly in ~6–8 steps instead of colliding every 5 minutes.
                            let floor_step = if cur_ms
                                >= UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING.as_millis() as u64
                            {
                                (cur_ms / 12).max(5)
                            } else {
                                5
                            };
                            let next_floor =
                                Duration::from_millis(cur_ms.saturating_add(floor_step))
                                    .min(UPLOAD_WRITE_LEARNED_FLOOR_CAP);
                            guard.upload_write_learned_floor =
                                guard.upload_write_learned_floor.max(next_floor);
                            let next_ms = (cur_ms * 115 / 100).max(cur_ms + 10);
                            guard.upload_write_min_interval =
                                Duration::from_millis(next_ms).min(MAX_UPLOAD_WRITE_MIN_INTERVAL);
                            guard.last_upload_write_step_up_at = Some(now);
                        }
                    }
                }
            }
        }
    }

    /// Computes an adaptive crawl concurrency limit that steps down (`max -> 3 -> 2 -> 1`)
    /// during Box HTTP `429` bursts and smoothly recovers after 30–60s of quiet traffic.
    pub fn effective_crawl_concurrency(&self, max_concurrency: usize) -> usize {
        let cap = max_concurrency.max(1);
        if cap <= 1 {
            return 1;
        }
        let now = tokio::time::Instant::now();
        let Ok(mut guard) = self.rate_limit_state.lock() else {
            return cap;
        };
        let Some(last) = guard.last_429_at else {
            return cap;
        };
        let elapsed = now.saturating_duration_since(last);
        if elapsed >= Duration::from_secs(60) {
            guard.recent_429_count = 0;
            guard.last_429_at = None;
            return cap;
        }
        let effective_hits = if elapsed >= Duration::from_secs(30) {
            guard.recent_429_count / 2
        } else {
            guard.recent_429_count
        };
        match effective_hits {
            0 => cap,
            1..=2 => cap.min(3),
            3..=4 => cap.min(2),
            _ => 1,
        }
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

    /// Lists a single page of folder items using marker or offset pagination.
    pub async fn list_folder_items_page(
        &self,
        folder_id: &str,
        marker: Option<&str>,
        offset: Option<u64>,
        limit: u64,
    ) -> Result<FolderItemsPage, BoxApiError> {
        let mut url = Url::parse(&self.api_url(&format!("2.0/folders/{folder_id}/items")))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("fields", DEFAULT_FOLDER_ITEM_FIELDS);
            qp.append_pair("limit", &limit.to_string());
            if let Some(m) = marker {
                qp.append_pair("usemarker", "true");
                qp.append_pair("marker", m);
            } else if let Some(off) = offset {
                qp.append_pair("offset", &off.to_string());
            } else {
                qp.append_pair("usemarker", "true");
            }
        }
        self.request_json(Method::GET, url.as_str(), None, None)
            .await
    }

    /// Paginates through all items inside a Box folder (`marker` preferred, `offset` fallback).
    pub async fn list_all_folder_items(
        &self,
        folder_id: &str,
    ) -> Result<Vec<BoxEntry>, BoxApiError> {
        const PAGE_LIMIT: u64 = 1000;
        let mut all = Vec::new();
        let mut marker: Option<String> = None;
        let mut offset: Option<u64> = None;

        loop {
            let page = self
                .list_folder_items_page(folder_id, marker.as_deref(), offset, PAGE_LIMIT)
                .await?;
            let fetched = page.entries.len() as u64;
            all.extend(page.entries);

            if let Some(next) = page.next_marker.filter(|m| !m.is_empty()) {
                marker = Some(next);
                offset = None;
                continue;
            }

            if let Some(total) = page.total_count {
                let current_offset = page.offset.unwrap_or(0) + fetched;
                if current_offset < total && fetched > 0 {
                    offset = Some(current_offset);
                    marker = None;
                    continue;
                }
            }
            break;
        }

        Ok(all)
    }

    pub async fn get_file_info(&self, file_id: &str) -> Result<BoxEntry, BoxApiError> {
        let mut url = Url::parse(&self.api_url(&format!("2.0/files/{file_id}")))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("fields", DEFAULT_FOLDER_ITEM_FIELDS);
        self.request_json(Method::GET, url.as_str(), None, None)
            .await
    }

    pub async fn get_folder_info(&self, folder_id: &str) -> Result<BoxEntry, BoxApiError> {
        let mut url = Url::parse(&self.api_url(&format!("2.0/folders/{folder_id}")))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("fields", DEFAULT_FOLDER_ITEM_FIELDS);
        self.request_json(Method::GET, url.as_str(), None, None)
            .await
    }

    /// Returns the configured Box REST API base URL (e.g. `https://api.box.com` or GovCloud).
    pub fn api_base_url(&self) -> &str {
        &self.config.api_base_url
    }

    pub fn upload_base_url(&self) -> &str {
        &self.config.upload_base_url
    }

    /// Fetches item-level shared-link state, permissions, and allowed access levels/roles
    /// (`GET /2.0/{files,folders}/{id}?fields=...`).
    pub async fn get_item_share_metadata(
        &self,
        item_id: &str,
        is_dir: bool,
    ) -> Result<BoxItemShareMetadata, BoxApiError> {
        let kind = if is_dir { "folders" } else { "files" };
        let mut url = Url::parse(&self.api_url(&format!("2.0/{kind}/{item_id}")))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("fields", BOX_SHARE_ITEM_FIELDS);
        self.request_json(Method::GET, url.as_str(), None, None)
            .await
    }

    /// Probes lightweight per-folder sharing permissions and tenant-allowed access levels/roles
    /// (`GET /2.0/folders/{id}?fields=id,type,name,permissions,allowed_shared_link_access_levels,allowed_invitee_roles`).
    pub async fn get_folder_share_capabilities(
        &self,
        folder_id: &str,
    ) -> Result<BoxShareCapabilities, BoxApiError> {
        let mut url = Url::parse(&self.api_url(&format!("2.0/folders/{folder_id}")))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("fields", BOX_FOLDER_CAPABILITY_FIELDS);
        let meta: BoxItemShareMetadata = self
            .request_json(Method::GET, url.as_str(), None, None)
            .await?;
        Ok(meta.capabilities())
    }

    /// Creates or updates a Box shared link on a file or folder (`PUT /2.0/{files,folders}/{id}`).
    pub async fn put_item_shared_link(
        &self,
        item_id: &str,
        is_dir: bool,
        access: SharedLinkAccess,
    ) -> Result<BoxItemShareMetadata, BoxApiError> {
        let kind = if is_dir { "folders" } else { "files" };
        let mut url = Url::parse(&self.api_url(&format!("2.0/{kind}/{item_id}")))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("fields", BOX_SHARE_ITEM_FIELDS);
        let payload = serde_json::json!({
            "shared_link": {
                "access": access.as_box_api_str()
            }
        });
        self.request_json(Method::PUT, url.as_str(), None, Some(payload))
            .await
    }

    pub async fn create_folder(
        &self,
        parent_folder_id: &str,
        name: &str,
    ) -> Result<BoxEntry, BoxApiError> {
        validate_box_item_name(name)?;
        let url = self.api_url("2.0/folders");
        let body = serde_json::json!({
            "name": name,
            "parent": { "id": parent_folder_id }
        });
        let had_ambiguous = AtomicBool::new(false);
        let policy = RequestRetryPolicy {
            allow_416: false,
            idempotent: false,
            retry_body_read: false,
            total_timeout: Some(self.config.request_timeout),
            ambiguous_write_tracker: Some(&had_ambiguous),
        };
        let res = self
            .execute_json_with_policy(policy, || Ok(self.http.post(&url).json(&body)))
            .await;

        match res {
            Ok(entry) => Ok(entry),
            Err(err)
                if !matches!(err, BoxApiError::Cancelled)
                    && !self.shutdown_cancel.is_cancelled()
                    && had_ambiguous.load(Ordering::SeqCst) =>
            {
                if let Some(reconciled) = self
                    .reconcile_ambiguous_folder_create(parent_folder_id, name, &err)
                    .await
                {
                    tracing::info!(
                        parent_folder_id,
                        folder_name = name,
                        box_id = %reconciled.id,
                        "reconciled folder created on Box across ambiguous timeout/5xx retry"
                    );
                    return Ok(reconciled);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Returns the folder `name` in `parent_folder_id`, and whether it was created just now.
    pub async fn find_or_create_folder(
        &self,
        parent_folder_id: &str,
        name: &str,
    ) -> Result<(BoxEntry, bool), BoxApiError> {
        let refusal = match self.create_folder(parent_folder_id, name).await {
            Err(err @ BoxApiError::Conflict { .. }) => err,
            created => return created.map(|entry| (entry, true)),
        };
        if let BoxApiError::Conflict { conflicts, .. } = &refusal {
            let existing = conflicts
                .iter()
                .find(|c| c.item_type == "folder" && !c.id.is_empty());
            if let Some(existing) = existing {
                return Ok((self.get_folder_info(&existing.id).await?, false));
            }
        }
        let items = self.list_all_folder_items(parent_folder_id).await?;
        items
            .into_iter()
            .find(|e| e.item_type == "folder" && e.name.eq_ignore_ascii_case(name))
            .map(|e| (e, false))
            .ok_or(refusal)
    }

    /// Returns the id of the folder at `rel_path` below `base_folder_id`, creating what is missing.
    pub async fn ensure_folder_path(
        &self,
        base_folder_id: &str,
        rel_path: &str,
    ) -> Result<String, BoxApiError> {
        let mut folder_id = base_folder_id.to_string();
        for name in rel_path.split('/').filter(|s| !s.is_empty()) {
            folder_id = self.find_or_create_folder(&folder_id, name).await?.0.id;
        }
        Ok(folder_id)
    }

    async fn reconcile_ambiguous_folder_create(
        &self,
        parent_folder_id: &str,
        name: &str,
        err: &BoxApiError,
    ) -> Option<BoxEntry> {
        if let BoxApiError::Conflict { conflicts, .. } = err {
            for c in conflicts {
                if c.item_type == "folder"
                    && !c.id.is_empty()
                    && c.name.as_deref().is_none_or(|n| n == name)
                {
                    if let Ok(entry) = self.get_folder_info(&c.id).await {
                        if entry.item_type == "folder"
                            && entry.name == name
                            && entry
                                .parent
                                .as_ref()
                                .is_none_or(|p| p.id == parent_folder_id)
                        {
                            return Some(entry);
                        }
                    }
                }
            }
        }
        if matches!(
            err,
            BoxApiError::Conflict { .. }
                | BoxApiError::Http(_)
                | BoxApiError::Api {
                    status: 500..=599,
                    ..
                }
        ) {
            if let Ok(items) = self.list_all_folder_items(parent_folder_id).await {
                if let Some(found) = items
                    .into_iter()
                    .find(|e| e.item_type == "folder" && e.name == name)
                {
                    return Some(found);
                }
            }
        }
        None
    }

    pub async fn move_or_rename_file(
        &self,
        file_id: &str,
        new_parent_id: Option<&str>,
        new_name: Option<&str>,
        if_match_etag: Option<&str>,
    ) -> Result<BoxEntry, BoxApiError> {
        if let Some(name) = new_name {
            validate_box_item_name(name)?;
        }
        let url = self.api_url(&format!("2.0/files/{file_id}"));
        let mut payload = serde_json::Map::new();
        if let Some(name) = new_name {
            payload.insert("name".to_string(), serde_json::json!(name));
        }
        if let Some(parent_id) = new_parent_id {
            payload.insert("parent".to_string(), serde_json::json!({ "id": parent_id }));
        }
        let headers = if_match_headers(if_match_etag)?;
        self.request_json(
            Method::PUT,
            &url,
            headers,
            Some(serde_json::Value::Object(payload)),
        )
        .await
    }

    pub async fn move_or_rename_folder(
        &self,
        folder_id: &str,
        new_parent_id: Option<&str>,
        new_name: Option<&str>,
        if_match_etag: Option<&str>,
    ) -> Result<BoxEntry, BoxApiError> {
        if let Some(name) = new_name {
            validate_box_item_name(name)?;
        }
        let url = self.api_url(&format!("2.0/folders/{folder_id}"));
        let mut payload = serde_json::Map::new();
        if let Some(name) = new_name {
            payload.insert("name".to_string(), serde_json::json!(name));
        }
        if let Some(parent_id) = new_parent_id {
            payload.insert("parent".to_string(), serde_json::json!({ "id": parent_id }));
        }
        let headers = if_match_headers(if_match_etag)?;
        self.request_json(
            Method::PUT,
            &url,
            headers,
            Some(serde_json::Value::Object(payload)),
        )
        .await
    }

    /// Moves a file to Box Cloud Trash (`DELETE /2.0/files/{id}`).
    pub async fn delete_file(
        &self,
        file_id: &str,
        if_match_etag: Option<&str>,
    ) -> Result<(), BoxApiError> {
        let url = self.api_url(&format!("2.0/files/{file_id}"));
        let headers = if_match_headers(if_match_etag)?;
        self.request_empty(Method::DELETE, &url, headers, None)
            .await
    }

    /// Takes a file out of the trash again, with its versions and shared link.
    pub async fn restore_file(&self, file_id: &str) -> Result<BoxEntry, BoxApiError> {
        let mut url = Url::parse(&self.api_url(&format!("2.0/files/{file_id}")))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("fields", DEFAULT_FOLDER_ITEM_FIELDS);
        self.request_json(
            Method::POST,
            url.as_str(),
            None,
            Some(serde_json::json!({})),
        )
        .await
    }

    /// Moves a folder to Box Cloud Trash (`DELETE /2.0/folders/{id}`).
    pub async fn delete_folder(
        &self,
        folder_id: &str,
        recursive: bool,
        if_match_etag: Option<&str>,
    ) -> Result<(), BoxApiError> {
        let mut url = Url::parse(&self.api_url(&format!("2.0/folders/{folder_id}")))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("recursive", if recursive { "true" } else { "false" });
        let headers = if_match_headers(if_match_etag)?;
        self.request_empty(Method::DELETE, url.as_str(), headers, None)
            .await
    }

    pub async fn get_current_stream_position(&self) -> Result<String, BoxApiError> {
        let url = self.api_url("2.0/events?stream_position=now");
        let resp: EventsResponse = self.request_json(Method::GET, &url, None, None).await?;
        Ok(resp.next_stream_position)
    }

    pub async fn get_events(
        &self,
        stream_position: &str,
        limit: u64,
    ) -> Result<EventsResponse, BoxApiError> {
        let mut url = Url::parse(&self.api_url("2.0/events"))
            .map_err(|e| BoxApiError::Http(e.to_string()))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("stream_type", "changes");
            qp.append_pair("stream_position", stream_position);
            qp.append_pair("limit", &limit.to_string());
        }
        self.request_json(Method::GET, url.as_str(), None, None)
            .await
    }

    pub async fn get_long_poll_server(&self) -> Result<LongPollServer, BoxApiError> {
        let url = self.api_url("2.0/events");
        let resp: OptionsEventsResponse =
            self.request_json(Method::OPTIONS, &url, None, None).await?;
        resp.entries
            .into_iter()
            .next()
            .ok_or_else(|| BoxApiError::Http("no long-poll server returned".to_string()))
    }

    pub async fn poll_realtime_server(
        &self,
        server_url: &str,
    ) -> Result<LongPollResult, BoxApiError> {
        self.poll_realtime_server_with_timeout(server_url, DEFAULT_LONG_POLL_TIMEOUT)
            .await
    }

    /// Waits on a Box realtime long-poll URL using the dedicated long-poll HTTP client (no `120s`
    /// `read_timeout` cap and zero automatic retry/warn loops).
    ///
    /// If the idle connection reaches `timeout` without an event from Box, this returns a normal
    /// `LongPollResult { message: "reconnect" }` at `DEBUG` level so the caller refreshes its
    /// long-poll channel via `OPTIONS /2.0/events` cleanly without noisy `WARN` logs.
    pub async fn poll_realtime_server_with_timeout(
        &self,
        server_url: &str,
        timeout: Duration,
    ) -> Result<LongPollResult, BoxApiError> {
        let mut refreshed_after_401 = false;
        let mut token = self.access_token_cancellable().await?;

        loop {
            if !self.wait_for_rate_limit_cooldown_cancellable(None).await {
                return Err(BoxApiError::Cancelled);
            }
            self.telemetry
                .requests_total
                .fetch_add(1, Ordering::Relaxed);
            let req = self
                .long_poll_http
                .get(server_url)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .timeout(timeout);
            let send_res = tokio::select! {
                biased;
                _ = self.shutdown_cancel.cancelled() => return Err(BoxApiError::Cancelled),
                res = req.send() => res,
            };
            let resp = match send_res {
                Ok(r) => r,
                Err(err) if err.is_timeout() => {
                    tracing::debug!(
                        timeout_secs = timeout.as_secs(),
                        "Box realtime long-poll reached idle timeout; requesting fresh channel"
                    );
                    return Ok(LongPollResult {
                        message: "reconnect".to_string(),
                    });
                }
                Err(err) => {
                    let msg = format_reqwest_error(&err, &token);
                    return Err(BoxApiError::Http(msg));
                }
            };

            let status = resp.status();
            if status.is_success() {
                self.telemetry
                    .box_responses_total
                    .fetch_add(1, Ordering::Relaxed);
                return self.parse_json_response_cancellable(resp).await;
            }
            if status == StatusCode::UNAUTHORIZED && !refreshed_after_401 {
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
                let delay = retry_after
                    .map(Duration::from_secs)
                    .unwrap_or(Duration::from_secs(5))
                    .min(MAX_RATE_LIMIT_COOLDOWN);
                self.record_rate_limit_cooldown(delay);
            }
            return Err(mapped);
        }
    }

    /// Uploads a new file (`< 20 MB` recommended) via multipart `POST /api/2.0/files/content`.
    ///
    /// Keeps `attributes` strictly before `file`, preserves the exact UTF-8 filename inside the
    /// authoritative JSON `attributes` part while passing a sanitized ASCII token in the
    /// `Content-Disposition` header, and reconciles ambiguous timeout/`5xx` writes against Box.
    pub async fn upload_new_file(
        &self,
        parent_folder_id: &str,
        file_name: &str,
        bytes: Bytes,
        content_modified_at: Option<&str>,
    ) -> Result<BoxEntry, BoxApiError> {
        validate_box_item_name(file_name)?;
        let url = self.upload_url("api/2.0/files/content");
        let mut attrs = serde_json::json!({
            "name": file_name,
            "parent": { "id": parent_folder_id }
        });
        if let Some(ts) = content_modified_at {
            attrs["content_modified_at"] = serde_json::json!(normalize_box_rfc3339(ts));
        }
        let attrs_json = serde_json::to_string(&attrs)?;
        let safe_header_filename = sanitize_multipart_filename(file_name);

        let upload_timeout = self.upload_timeout_for_bytes(bytes.len());
        let had_ambiguous = AtomicBool::new(false);
        let res: Result<EntryOrEntries, BoxApiError> = self
            .execute_json_with_policy(
                RequestRetryPolicy {
                    allow_416: false,
                    idempotent: false,
                    retry_body_read: false,
                    total_timeout: Some(upload_timeout),
                    ambiguous_write_tracker: Some(&had_ambiguous),
                },
                || {
                    // Box requires `attributes` BEFORE `file` in multipart uploads.
                    let file_part = if self.bandwidth.max_upload_bytes_per_sec() > 0 {
                        Part::stream_with_length(
                            paced_upload_body(bytes.clone(), Arc::clone(&self.bandwidth)),
                            bytes.len() as u64,
                        )
                        .file_name(safe_header_filename.clone())
                    } else {
                        Part::stream_with_length(
                            reqwest::Body::from(bytes.clone()),
                            bytes.len() as u64,
                        )
                        .file_name(safe_header_filename.clone())
                    };
                    let form = Form::new()
                        .text("attributes", attrs_json.clone())
                        .part("file", file_part);
                    Ok(self.http.post(&url).multipart(form))
                },
            )
            .await;

        let payload_bytes = bytes.len() as u64;
        match res {
            Ok(parsed) => {
                let entry = parsed.into_single()?;
                self.telemetry
                    .upload_bytes_total
                    .fetch_add(payload_bytes, Ordering::Relaxed);
                Ok(entry)
            }
            Err(err)
                if !matches!(err, BoxApiError::Cancelled)
                    && !self.shutdown_cancel.is_cancelled()
                    && had_ambiguous.load(Ordering::SeqCst) =>
            {
                if let Some(reconciled) = self
                    .reconcile_ambiguous_new_file_upload(parent_folder_id, file_name, &bytes, &err)
                    .await
                {
                    tracing::info!(
                        parent_folder_id,
                        file_name,
                        box_id = %reconciled.id,
                        "reconciled file uploaded on Box across ambiguous timeout/5xx retry"
                    );
                    self.telemetry
                        .upload_bytes_total
                        .fetch_add(payload_bytes, Ordering::Relaxed);
                    return Ok(reconciled);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    async fn reconcile_ambiguous_new_file_upload(
        &self,
        parent_folder_id: &str,
        file_name: &str,
        bytes: &Bytes,
        err: &BoxApiError,
    ) -> Option<BoxEntry> {
        let expected_size = bytes.len() as u64;
        let expected_sha1 = sha1_hex_bytes(bytes);

        if let BoxApiError::Conflict { conflicts, .. } = err {
            for c in conflicts {
                if c.item_type == "file" && !c.id.is_empty() {
                    if let Ok(entry) = self.get_file_info(&c.id).await {
                        if entry.item_type == "file"
                            && entry.name == file_name
                            && entry.size == Some(expected_size)
                            && entry
                                .sha1
                                .as_deref()
                                .is_some_and(|s| s.eq_ignore_ascii_case(&expected_sha1))
                        {
                            return Some(entry);
                        }
                    }
                }
            }
        }
        if matches!(
            err,
            BoxApiError::Conflict { .. }
                | BoxApiError::Http(_)
                | BoxApiError::Api {
                    status: 500..=599,
                    ..
                }
        ) {
            if let Ok(items) = self.list_all_folder_items(parent_folder_id).await {
                if let Some(found) = items.into_iter().find(|e| {
                    e.item_type == "file"
                        && e.name == file_name
                        && e.size == Some(expected_size)
                        && e.sha1
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case(&expected_sha1))
                }) {
                    return Some(found);
                }
            }
        }
        None
    }

    /// Uploads a new version of an existing file (`< 20 MB` recommended) with `If-Match` safety,
    /// reconciling ambiguous timeout/`5xx` retries if Box already committed the new version.
    pub async fn upload_file_version(
        &self,
        file_id: &str,
        file_name: &str,
        bytes: Bytes,
        if_match_etag: Option<&str>,
        content_modified_at: Option<&str>,
    ) -> Result<BoxEntry, BoxApiError> {
        validate_box_item_name(file_name)?;
        let url = self.upload_url(&format!("api/2.0/files/{file_id}/content"));
        let mut attrs = serde_json::json!({
            "name": file_name,
        });
        if let Some(ts) = content_modified_at {
            attrs["content_modified_at"] = serde_json::json!(normalize_box_rfc3339(ts));
        }
        let attrs_json = serde_json::to_string(&attrs)?;
        let safe_header_filename = sanitize_multipart_filename(file_name);
        let headers = if_match_headers(if_match_etag)?;
        let upload_timeout = self.upload_timeout_for_bytes(bytes.len());
        let had_ambiguous = AtomicBool::new(false);

        let res: Result<EntryOrEntries, BoxApiError> = self
            .execute_json_with_policy(
                RequestRetryPolicy {
                    allow_416: false,
                    idempotent: false,
                    retry_body_read: false,
                    total_timeout: Some(upload_timeout),
                    ambiguous_write_tracker: Some(&had_ambiguous),
                },
                || {
                    // Box requires `attributes` BEFORE `file` in multipart uploads.
                    let file_part = if self.bandwidth.max_upload_bytes_per_sec() > 0 {
                        Part::stream_with_length(
                            paced_upload_body(bytes.clone(), Arc::clone(&self.bandwidth)),
                            bytes.len() as u64,
                        )
                        .file_name(safe_header_filename.clone())
                    } else {
                        Part::stream_with_length(
                            reqwest::Body::from(bytes.clone()),
                            bytes.len() as u64,
                        )
                        .file_name(safe_header_filename.clone())
                    };
                    let form = Form::new()
                        .text("attributes", attrs_json.clone())
                        .part("file", file_part);
                    let mut req = self.http.post(&url).multipart(form);
                    if let Some(ref hdrs) = headers {
                        req = req.headers(hdrs.clone());
                    }
                    Ok(req)
                },
            )
            .await;

        let payload_bytes = bytes.len() as u64;
        match res {
            Ok(parsed) => {
                let entry = parsed.into_single()?;
                self.telemetry
                    .upload_bytes_total
                    .fetch_add(payload_bytes, Ordering::Relaxed);
                Ok(entry)
            }
            Err(err)
                if !matches!(err, BoxApiError::Cancelled)
                    && !self.shutdown_cancel.is_cancelled()
                    && had_ambiguous.load(Ordering::SeqCst) =>
            {
                if let Some(entry) = self
                    .reconcile_ambiguous_file_version_upload(file_id, &bytes, &err)
                    .await
                {
                    tracing::info!(
                        box_id = %entry.id,
                        file_name,
                        "reconciled file version upload across ambiguous timeout/5xx retry"
                    );
                    self.telemetry
                        .upload_bytes_total
                        .fetch_add(payload_bytes, Ordering::Relaxed);
                    return Ok(entry);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    async fn reconcile_ambiguous_file_version_upload(
        &self,
        file_id: &str,
        bytes: &Bytes,
        err: &BoxApiError,
    ) -> Option<BoxEntry> {
        if !matches!(
            err,
            BoxApiError::PreconditionFailed { .. }
                | BoxApiError::Conflict { .. }
                | BoxApiError::Http(_)
                | BoxApiError::Api {
                    status: 500..=599,
                    ..
                }
        ) {
            return None;
        }
        let expected_size = bytes.len() as u64;
        let expected_sha1 = sha1_hex_bytes(bytes);
        let entry = self.get_file_info(file_id).await.ok()?;
        if entry.item_type == "file"
            && entry.size == Some(expected_size)
            && entry
                .sha1
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(&expected_sha1))
        {
            Some(entry)
        } else {
            None
        }
    }

    pub async fn create_upload_session(
        &self,
        folder_id: &str,
        file_name: &str,
        file_size: u64,
    ) -> Result<UploadSession, BoxApiError> {
        validate_box_item_name(file_name)?;
        let url = self.upload_url("api/2.0/files/upload_sessions");
        let body = serde_json::json!({
            "folder_id": folder_id,
            "file_size": file_size,
            "file_name": file_name,
        });
        self.request_json(Method::POST, &url, None, Some(body))
            .await
    }

    pub async fn create_file_version_upload_session(
        &self,
        file_id: &str,
        file_name: Option<&str>,
        file_size: u64,
    ) -> Result<UploadSession, BoxApiError> {
        if let Some(name) = file_name {
            validate_box_item_name(name)?;
        }
        let url = self.upload_url(&format!("api/2.0/files/{file_id}/upload_sessions"));
        let mut body = serde_json::json!({
            "file_size": file_size,
        });
        if let Some(name) = file_name {
            body["file_name"] = serde_json::json!(name);
        }
        self.request_json(Method::POST, &url, None, Some(body))
            .await
    }

    pub async fn plan_upload_session(
        &self,
        plan_url: &str,
        parts: &[PlanPartInput],
    ) -> Result<UploadPlanResponse, BoxApiError> {
        let body = serde_json::json!({ "parts": parts });
        self.execute_json_with_policy(
            RequestRetryPolicy {
                allow_416: false,
                idempotent: true,
                retry_body_read: true,
                total_timeout: Some(self.config.request_timeout),
                ambiguous_write_tracker: None,
            },
            || Ok(self.http.post(plan_url).json(&body)),
        )
        .await
    }

    pub async fn upload_session_part(
        &self,
        upload_part_url: &str,
        offset: u64,
        total_size: u64,
        part_sha1_base64: &str,
        chunk: Bytes,
    ) -> Result<UploadedPart, BoxApiError> {
        if chunk.is_empty() {
            return Err(BoxApiError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot upload empty chunk part",
            )));
        }
        let end = offset + (chunk.len() as u64) - 1;
        let content_range = format!("bytes {offset}-{end}/{total_size}");
        let digest = format!("sha={part_sha1_base64}");
        let part_timeout = self.upload_timeout_for_bytes(chunk.len());

        let part_bytes = chunk.len() as u64;
        let wrapper: UploadPartWrapper =
            match self
                .execute_json_with_policy(
                    RequestRetryPolicy {
                        allow_416: false,
                        idempotent: true,
                        retry_body_read: true,
                        total_timeout: Some(part_timeout),
                        ambiguous_write_tracker: None,
                    },
                    || {
                        let mut req = self
                            .http
                            .put(upload_part_url)
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .header(CONTENT_RANGE, &content_range)
                            .header("Digest", &digest);
                        if self.bandwidth.max_upload_bytes_per_sec() > 0 {
                            req = req.header(CONTENT_LENGTH, chunk.len() as u64).body(
                                paced_upload_body(chunk.clone(), Arc::clone(&self.bandwidth)),
                            );
                        } else {
                            req = req.body(chunk.clone());
                        }
                        Ok(req)
                    },
                )
                .await
            {
                Ok(w) => w,
                Err(BoxApiError::Conflict {
                    code,
                    message,
                    request_id,
                    ..
                }) => {
                    return Err(BoxApiError::UploadPartConflict {
                        code,
                        message,
                        request_id,
                    });
                }
                Err(err) => return Err(err),
            };
        self.telemetry
            .upload_bytes_total
            .fetch_add(part_bytes, Ordering::Relaxed);
        Ok(wrapper.part)
    }

    pub async fn list_upload_session_parts(
        &self,
        list_parts_url: &str,
    ) -> Result<Vec<UploadedPart>, BoxApiError> {
        let mut parts = Vec::new();
        let mut offset = 0u64;
        const LIMIT: u64 = 1000;

        loop {
            let mut url =
                Url::parse(list_parts_url).map_err(|e| BoxApiError::Http(e.to_string()))?;
            url.query_pairs_mut()
                .append_pair("offset", &offset.to_string())
                .append_pair("limit", &LIMIT.to_string());

            let page: ListPartsResponse = self
                .request_json(Method::GET, url.as_str(), None, None)
                .await?;
            let count = page.entries.len() as u64;
            parts.extend(page.entries);

            let total = page.total_count.unwrap_or(parts.len() as u64);
            let next_offset = page.offset.unwrap_or(offset) + count;
            if count == 0 || next_offset >= total {
                break;
            }
            offset = next_offset;
        }

        Ok(parts)
    }

    /// Commits a chunked upload session, handling HTTP 202 `Retry-After` assembly polling and
    /// reconciling ambiguous timeout/`5xx` retries if Box already committed the session.
    pub async fn commit_upload_session(
        &self,
        commit_url: &str,
        parts: &[UploadedPart],
        whole_file_sha1_base64: &str,
        if_match_etag: Option<&str>,
        content_modified_at: Option<&str>,
    ) -> Result<BoxEntry, BoxApiError> {
        let mut payload = serde_json::json!({ "parts": parts });
        if let Some(ts) = content_modified_at {
            payload["attributes"] =
                serde_json::json!({ "content_modified_at": normalize_box_rfc3339(ts) });
        }
        let digest = format!("sha={whole_file_sha1_base64}");
        let mut headers = if_match_headers(if_match_etag)?.unwrap_or_default();
        headers.insert(
            "Digest",
            HeaderValue::from_str(&digest).map_err(|e| BoxApiError::Http(e.to_string()))?,
        );

        let expected_size: u64 = parts.iter().map(|p| p.size).sum();
        let had_ambiguous = AtomicBool::new(false);
        let max_accepted_polls = 10usize;
        for poll in 0..=max_accepted_polls {
            let send_res = self
                .send_with_retry_inner(
                    || {
                        Ok(self
                            .http
                            .post(commit_url)
                            .headers(headers.clone())
                            .json(&payload))
                    },
                    RequestRetryPolicy {
                        allow_416: false,
                        idempotent: false,
                        retry_body_read: false,
                        total_timeout: Some(self.config.request_timeout),
                        ambiguous_write_tracker: Some(&had_ambiguous),
                    },
                )
                .await;

            let resp = match send_res {
                Ok(r) => r,
                Err(BoxApiError::Conflict { ref conflicts, .. })
                    if had_ambiguous.load(Ordering::SeqCst) =>
                {
                    if let Some(expected_hex) = decode_sha1_base64_to_hex(whole_file_sha1_base64) {
                        for c in conflicts {
                            if c.item_type == "file" && !c.id.is_empty() {
                                if let Ok(entry) = self.get_file_info(&c.id).await {
                                    if entry.size == Some(expected_size)
                                        && entry
                                            .sha1
                                            .as_deref()
                                            .is_some_and(|s| s.eq_ignore_ascii_case(&expected_hex))
                                    {
                                        tracing::info!(
                                            box_id = %entry.id,
                                            "reconciled chunked upload commit across ambiguous timeout/5xx retry"
                                        );
                                        return Ok(entry);
                                    }
                                }
                            }
                        }
                    }
                    return Err(send_res.unwrap_err());
                }
                Err(err) => return Err(err),
            };

            let status = resp.status();
            if status == StatusCode::ACCEPTED {
                // Once Box returns `202 Accepted`, server-side assembly is underway and a later
                // poll may observe `409`/`412`/`404` if assembly finishes between polls.
                had_ambiguous.store(true, Ordering::SeqCst);
                let retry_secs = parse_retry_after(resp.headers()).unwrap_or(1);
                let header_request_id = parse_box_request_id(resp.headers(), "");
                if poll == max_accepted_polls {
                    return Err(BoxApiError::Api {
                        status: 202,
                        code: Some("commit_processing_timeout".to_string()),
                        message: "upload commit stayed in 202 Accepted state".to_string(),
                        request_id: header_request_id,
                    });
                }
                let delay = if retry_secs == 0 {
                    self.config.base_retry_delay
                } else {
                    Duration::from_secs(retry_secs).min(Duration::from_secs(15))
                };
                tokio::select! {
                    biased;
                    _ = self.shutdown_cancel.cancelled() => return Err(BoxApiError::Cancelled),
                    _ = tokio::time::sleep(delay) => {}
                }
                continue;
            }

            let parsed: EntryOrEntries = self.parse_json_response_cancellable(resp).await?;
            return parsed.into_single();
        }

        unreachable!("loop returns on commit or timeout")
    }

    pub async fn abort_upload_session_by_url(&self, abort_url: &str) -> Result<(), BoxApiError> {
        self.request_empty(Method::DELETE, abort_url, None, None)
            .await
    }

    pub async fn abort_upload_session_by_id(&self, session_id: &str) -> Result<(), BoxApiError> {
        let url = self.upload_url(&format!("api/2.0/files/upload_sessions/{session_id}"));
        self.abort_upload_session_by_url(&url).await
    }

    /// Opens a streaming download for `GET /2.0/files/{id}/content`, optionally with `Range` and `If-Range`.
    /// Returns `Ok(Response)` for `200 OK`, `206 Partial Content`, or `416 Range Not Satisfiable`.
    pub async fn download_file_range(
        &self,
        file_id: &str,
        start_offset: Option<u64>,
        if_range_etag: Option<&str>,
    ) -> Result<Response, BoxApiError> {
        let url = self.api_url(&format!("2.0/files/{file_id}/content"));
        let mut headers = HeaderMap::new();
        if let Some(start) = start_offset {
            let range_val = format!("bytes={start}-");
            headers.insert(
                RANGE,
                HeaderValue::from_str(&range_val).map_err(|e| BoxApiError::Http(e.to_string()))?,
            );
            if let Some(etag) = if_range_etag {
                let quoted = format_if_range_entity_tag(etag);
                headers.insert(
                    IF_RANGE,
                    HeaderValue::from_str(&quoted).map_err(|e| BoxApiError::Http(e.to_string()))?,
                );
            }
        }

        self.send_with_retry_allowing_416(|| {
            let mut req = self.http.get(&url);
            if !headers.is_empty() {
                req = req.headers(headers.clone());
            }
            Ok(req)
        })
        .await
    }

    /// Downloads a bounded inclusive byte range (`Range: bytes={start_offset}-{end_inclusive}`)
    /// for `GET /2.0/files/{id}/content`, optionally guarded by `If-Range: <etag>`.
    /// Returns `Ok(Response)` for `206 Partial Content`, `200 OK` (if `If-Range` did not match),
    /// or `416 Range Not Satisfiable`.
    pub async fn download_file_byte_range(
        &self,
        file_id: &str,
        start_offset: u64,
        end_inclusive: u64,
        if_range_etag: Option<&str>,
    ) -> Result<Response, BoxApiError> {
        if end_inclusive < start_offset {
            return Err(BoxApiError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid byte range {start_offset}..={end_inclusive}"),
            )));
        }
        let url = self.api_url(&format!("2.0/files/{file_id}/content"));
        let mut headers = HeaderMap::new();
        let range_val = format!("bytes={start_offset}-{end_inclusive}");
        headers.insert(
            RANGE,
            HeaderValue::from_str(&range_val).map_err(|e| BoxApiError::Http(e.to_string()))?,
        );
        if let Some(etag) = if_range_etag {
            let quoted = format_if_range_entity_tag(etag);
            headers.insert(
                IF_RANGE,
                HeaderValue::from_str(&quoted).map_err(|e| BoxApiError::Http(e.to_string()))?,
            );
        }

        // Fast path: reuse a fresh pre-signed `dl.boxcloud.com` redirect URL for `(file_id, etag)`
        // without consuming `api.box.com` quota or leaking the Bearer token to the CDN.
        if let Some(etag) = if_range_etag.filter(|e| !e.is_empty()) {
            let clean_etag = etag.trim().trim_matches('"').to_string();
            let cached_signed = {
                let mut cache = self
                    .download_redirect_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let key = (file_id.to_string(), clean_etag.clone());
                match cache.get(&key) {
                    Some(entry) if entry.expires_at > tokio::time::Instant::now() => {
                        Some(entry.signed_url.clone())
                    }
                    Some(_) => {
                        cache.remove(&key);
                        None
                    }
                    None => None,
                }
            };
            if let Some(signed_url) = cached_signed {
                if !self
                    .wait_for_rate_limit_cooldown_in_bucket(RateLimitBucket::General, None)
                    .await
                {
                    return Err(BoxApiError::Cancelled);
                }
                let direct_res = tokio::select! {
                    biased;
                    _ = self.shutdown_cancel.cancelled() => return Err(BoxApiError::Cancelled),
                    res = self
                        .http
                        .get(&signed_url)
                        .headers(headers.clone())
                        .send() => res,
                };
                match direct_res {
                    Ok(resp)
                        if matches!(
                            resp.status(),
                            StatusCode::PARTIAL_CONTENT
                                | StatusCode::OK
                                | StatusCode::RANGE_NOT_SATISFIABLE
                        ) =>
                    {
                        self.telemetry
                            .box_responses_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(resp);
                    }
                    Ok(resp) if resp.status() == StatusCode::TOO_MANY_REQUESTS => {
                        self.telemetry
                            .rate_limited_total
                            .fetch_add(1, Ordering::Relaxed);
                        let retry_after = parse_retry_after(resp.headers());
                        let cooldown = retry_after
                            .filter(|&s| s > 0)
                            .map(Duration::from_secs)
                            .unwrap_or_else(|| backoff_delay(self.config.base_retry_delay, 0))
                            .min(MAX_RATE_LIMIT_COOLDOWN);
                        self.record_rate_limit_cooldown_in_bucket(
                            RateLimitBucket::General,
                            cooldown,
                            retry_after,
                        );
                        let mut cache = self
                            .download_redirect_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        cache.remove(&(file_id.to_string(), clean_etag));
                    }
                    _ => {
                        if self.shutdown_cancel.is_cancelled() {
                            return Err(BoxApiError::Cancelled);
                        }
                        let mut cache = self
                            .download_redirect_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        cache.remove(&(file_id.to_string(), clean_etag));
                    }
                }
            }
        }

        let resp = self
            .send_with_retry_allowing_416(|| {
                let mut req = self.http.get(&url);
                if !headers.is_empty() {
                    req = req.headers(headers.clone());
                }
                Ok(req)
            })
            .await?;

        if let Some(etag) = if_range_etag.filter(|e| !e.is_empty()) {
            if resp.status() == StatusCode::PARTIAL_CONTENT && resp.url().as_str() != url {
                let clean_etag = etag.trim().trim_matches('"').to_string();
                let mut cache = self
                    .download_redirect_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if cache.len() >= DOWNLOAD_REDIRECT_CACHE_MAX_ENTRIES {
                    let now = tokio::time::Instant::now();
                    cache.retain(|_, v| v.expires_at > now);
                    if cache.len() >= DOWNLOAD_REDIRECT_CACHE_MAX_ENTRIES {
                        cache.clear();
                    }
                }
                cache.insert(
                    (file_id.to_string(), clean_etag),
                    CachedDownloadRedirect {
                        signed_url: resp.url().to_string(),
                        expires_at: tokio::time::Instant::now() + DOWNLOAD_REDIRECT_CACHE_TTL,
                    },
                );
            }
        }

        Ok(resp)
    }

    async fn request_json<T: serde::de::DeserializeOwned>(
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

    async fn request_empty(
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

    async fn access_token_cancellable(&self) -> Result<String, BoxApiError> {
        if self.shutdown_cancel.is_cancelled() {
            return Err(BoxApiError::Cancelled);
        }
        tokio::select! {
            biased;
            _ = self.shutdown_cancel.cancelled() => Err(BoxApiError::Cancelled),
            res = self.auth.access_token() => res.map_err(Into::into),
        }
    }

    async fn force_refresh_cancellable(&self, failed_token: &str) -> Result<String, BoxApiError> {
        if self.shutdown_cancel.is_cancelled() {
            return Err(BoxApiError::Cancelled);
        }
        tokio::select! {
            biased;
            _ = self.shutdown_cancel.cancelled() => Err(BoxApiError::Cancelled),
            res = self.auth.force_refresh_if_matches(failed_token) => res.map_err(Into::into),
        }
    }

    async fn read_response_text_lossy_cancellable(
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

    async fn parse_json_response_cancellable<T: serde::de::DeserializeOwned>(
        &self,
        resp: Response,
    ) -> Result<T, BoxApiError> {
        self.parse_json_response_capped_cancellable(resp, self.max_json_response_bytes)
            .await
            .map_err(JsonResponseError::into_error)
    }

    async fn execute_json_with_policy<T, F>(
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

    async fn send_with_retry_allowing_416<F>(&self, build_req: F) -> Result<Response, BoxApiError>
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

    async fn send_with_retry_inner<F>(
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

        for attempt in start_attempt..=self.config.max_retries {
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
                        continue;
                    }
                    return Err(BoxApiError::Http(msg));
                }
            };

            let status = resp.status();
            if status.is_success()
                || (policy.allow_416 && status == StatusCode::RANGE_NOT_SATISFIABLE)
            {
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

#[async_trait]
impl UploadSessionAborter for BoxApiClient {
    async fn abort_upload_session(&self, session_id: &str) -> Result<(), String> {
        match self.abort_upload_session_by_id(session_id).await {
            Ok(()) | Err(BoxApiError::NotFound(_)) => Ok(()),
            Err(err) => Err(err.to_string()),
        }
    }
}

/// Validates that a Box file or folder name conforms to Box REST v2.0 naming rules
/// (delegating to [`crate::platform::validate_box_item_name`] so pre-flight client validation
/// and scanner/SafeMap validation enforce identical naming rules).
pub fn validate_box_item_name(name: &str) -> Result<(), BoxApiError> {
    if let Err(reason) = crate::platform::validate_box_item_name(name) {
        let code = if reason.contains("255") {
            "item_name_too_long"
        } else {
            "item_name_invalid"
        };
        return Err(BoxApiError::Api {
            status: 400,
            code: Some(code.to_string()),
            message: reason.to_string(),
            request_id: None,
        });
    }
    Ok(())
}

/// Produces a safe ASCII `Content-Disposition` `filename="..."` token for multipart uploads
/// (stripping CR/LF/control chars and replacing `"`, `\`, `/`, and non-ASCII characters with `_`),
/// while the exact unmodified UTF-8 filename is sent inside Box's authoritative `attributes` JSON.
pub fn sanitize_multipart_filename(file_name: &str) -> String {
    let mut out = String::with_capacity(file_name.len().min(MAX_BOX_ITEM_NAME_CHARS));
    for c in file_name.chars() {
        if c.is_control() {
            continue;
        }
        if c.is_ascii() && !matches!(c, '"' | '\\' | '/') {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim().trim_matches('.');
    if trimmed.is_empty() {
        "upload.bin".to_string()
    } else {
        out
    }
}

fn sha1_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(ring_digest::digest(&ring_digest::SHA1_FOR_LEGACY_USE_ONLY, bytes).as_ref())
}

fn decode_sha1_base64_to_hex(raw_b64: &str) -> Option<String> {
    let decoded = BASE64.decode(raw_b64.trim()).ok()?;
    (decoded.len() == 20).then(|| hex::encode(decoded))
}

pub fn sanitize_url_for_diagnostics(url: &Url) -> String {
    // Strip query parameters (such as realtime channel tokens or signed S3/CDN download params)
    // and fragment tokens; also redact capability paths on Box download CDNs (`public.boxcloud.com/d/...`).
    let host = url.host_str().unwrap_or("box");
    let host_lc = host.to_ascii_lowercase();
    let path = url.path();
    let is_signed_download_host = host_lc.ends_with(".boxcloud.com")
        || host_lc == "boxcloud.com"
        || host_lc.contains("amazonaws.com")
        || host_lc.contains("cloudflarestorage.com");
    let safe_path = if is_signed_download_host
        || path.starts_with("/d/")
        || path.contains("/d/")
        || path.contains("/shared_files/")
        || path.contains("/public/")
    {
        "/[redacted-download-path]"
    } else {
        path
    };
    crate::truncate_utf8(&format!("{}://{host}{safe_path}", url.scheme()), 160)
}

fn parse_box_request_id(headers: &HeaderMap, token: &str) -> Option<String> {
    for key in ["box-request-id", "x-box-request-id"] {
        if let Some(val) = headers.get(key).and_then(|v| v.to_str().ok()) {
            let cleaned: String = redact_token(val, token)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let trimmed = cleaned.trim();
            if !trimmed.is_empty() {
                return Some(crate::truncate_utf8(trimmed, 128));
            }
        }
    }
    None
}

fn normalize_box_rfc3339(raw: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| {
            dt.with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        })
        .unwrap_or_else(|_| raw.trim().to_string())
}

fn if_match_headers(if_match_etag: Option<&str>) -> Result<Option<HeaderMap>, BoxApiError> {
    let Some(etag) = if_match_etag else {
        return Ok(None);
    };
    let mut headers = HeaderMap::new();
    let val = HeaderValue::from_str(etag).map_err(|e| BoxApiError::Http(e.to_string()))?;
    headers.insert(IF_MATCH, val);
    Ok(Some(headers))
}

#[cfg(test)]
pub(crate) fn map_error_status(
    status: StatusCode,
    body: &str,
    retry_after: Option<u64>,
) -> BoxApiError {
    map_error_status_with_request_id(status, body, retry_after, None)
}

pub(crate) fn map_error_status_with_request_id(
    status: StatusCode,
    body: &str,
    retry_after: Option<u64>,
    header_request_id: Option<String>,
) -> BoxApiError {
    let parsed: Option<BoxErrorBody> = serde_json::from_str(body).ok();
    let mut code = parsed
        .as_ref()
        .and_then(|p| p.code.clone())
        .filter(|c| !c.trim().is_empty());
    let request_id = parsed
        .as_ref()
        .and_then(|p| p.request_id.clone())
        .map(|id| id.chars().filter(|c| !c.is_control()).collect::<String>())
        .filter(|id| !id.trim().is_empty())
        .map(|id| crate::truncate_utf8(id.trim(), 128))
        .or(header_request_id);
    let conflicts = parsed
        .as_ref()
        .and_then(|p| p.context_info.as_ref())
        .and_then(|ci| ci.get("conflicts"))
        .and_then(|raw| serde_json::from_value::<BoxConflictsField>(raw.clone()).ok())
        .map(|cf| match cf {
            BoxConflictsField::Many(v) => v,
            BoxConflictsField::One(one) => vec![one],
        })
        .unwrap_or_default();
    let message = match parsed
        .and_then(|p| p.message)
        .filter(|m| !m.trim().is_empty())
    {
        Some(m) => m,
        None => {
            let (fallback_code, sanitized) = sanitize_non_json_error_body(status, body);
            if code.is_none() {
                code = fallback_code;
            }
            sanitized
        }
    };

    if let Some(code_lc) = code.as_deref().map(|c| c.trim().to_ascii_lowercase()) {
        match code_lc.as_str() {
            "storage_limit_exceeded" | "insufficient_storage" => {
                return BoxApiError::StorageQuotaExceeded {
                    status: status.as_u16(),
                    code,
                    message,
                    request_id,
                };
            }
            "file_size_limit_exceeded" | "total_size_too_large" => {
                return BoxApiError::FileSizeLimitExceeded {
                    status: status.as_u16(),
                    code,
                    message,
                    request_id,
                };
            }
            "item_name_in_use" => {
                return BoxApiError::Conflict {
                    code,
                    message,
                    conflicts,
                    request_id,
                };
            }
            _ => {}
        }
    }

    match status {
        StatusCode::FORBIDDEN => BoxApiError::Forbidden {
            code,
            message,
            request_id,
        },
        StatusCode::PAYLOAD_TOO_LARGE => BoxApiError::FileSizeLimitExceeded {
            status: status.as_u16(),
            code,
            message,
            request_id,
        },
        StatusCode::INSUFFICIENT_STORAGE => BoxApiError::StorageQuotaExceeded {
            status: status.as_u16(),
            code,
            message,
            request_id,
        },
        StatusCode::PRECONDITION_FAILED => BoxApiError::PreconditionFailed {
            message,
            request_id,
        },
        StatusCode::NOT_FOUND => {
            let suffix = fmt_request_id_suffix(&request_id);
            BoxApiError::NotFound(format!("{message}{suffix}"))
        }
        StatusCode::CONFLICT => BoxApiError::Conflict {
            code,
            message,
            conflicts,
            request_id,
        },
        StatusCode::TOO_MANY_REQUESTS => BoxApiError::RateLimited {
            retry_after_secs: retry_after.unwrap_or(1),
            message,
            request_id,
        },
        _ => BoxApiError::Api {
            status: status.as_u16(),
            code,
            message,
            request_id,
        },
    }
}

fn parse_retry_after(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs);
    }
    if let Ok(float_secs) = raw.parse::<f64>() {
        if float_secs.is_finite() && float_secs >= 0.0 {
            return Some(float_secs.ceil() as u64);
        }
    }
    None
}

fn backoff_delay(base: Duration, attempt: usize) -> Duration {
    let mult = 1u32.checked_shl(attempt as u32).unwrap_or(16).min(16);
    base.saturating_mul(mult)
}

fn rate_limit_jitter(base: Duration) -> Duration {
    let max_jitter_ms = (base.as_millis() as u64 / 4).min(250);
    if max_jitter_ms == 0 {
        return Duration::from_millis(0);
    }
    Duration::from_millis(rand::thread_rng().gen_range(0..=max_jitter_ms))
}

#[cfg(test)]
fn compute_upload_timeout(base_timeout: Duration, payload_bytes: usize) -> Duration {
    compute_upload_timeout_with_cap(base_timeout, payload_bytes, 0)
}

fn compute_upload_timeout_with_cap(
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

fn is_idempotent_method(method: &Method) -> bool {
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

/// Formats a `reqwest::Error` (and up to 8 nested `source()` causes) while redacting OAuth Bearer
/// tokens, query-string channel/signature secrets, and Box CDN download capability paths (`/d/...`).
pub fn sanitize_reqwest_error(err: &reqwest::Error, token: &str) -> String {
    format_reqwest_error(err, token)
}

fn format_reqwest_error(err: &reqwest::Error, token: &str) -> String {
    use std::error::Error as StdError;

    let mut parts = vec![err.to_string()];
    let mut current: Option<&(dyn StdError + 'static)> = err.source();
    for _ in 0..8 {
        let Some(src) = current else {
            break;
        };
        let text = src.to_string();
        if !text.trim().is_empty() && parts.last().is_none_or(|prev| prev != &text) {
            parts.push(text);
        }
        current = src.source();
    }
    redact_urls_and_tokens(&parts.join(": "), token)
}

pub(crate) fn redact_urls_and_tokens(input: &str, token: &str) -> String {
    let token_clean = redact_token(input, token);
    let mut out = String::with_capacity(token_clean.len());
    let mut rest = token_clean.as_str();

    while let Some(pos) = rest
        .find("https://")
        .into_iter()
        .chain(rest.find("http://"))
        .min()
    {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let mut end = after.len();
        for (idx, ch) in after.char_indices() {
            if ch.is_whitespace() || matches!(ch, '"' | '\'' | '>' | ']' | ',') {
                end = idx;
                break;
            }
            if ch == ')' {
                // `reqwest::Error` formats `for url (https://...)` with a closing `)`.
                end = idx;
                break;
            }
        }
        let raw_url = &after[..end];
        let sanitized = match Url::parse(raw_url) {
            Ok(parsed) => sanitize_url_for_diagnostics(&parsed),
            Err(_) => raw_url
                .split(['?', '#'])
                .next()
                .unwrap_or("[redacted-url]")
                .to_string(),
        };
        out.push_str(&sanitized);
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn redact_token(input: &str, token: &str) -> String {
    if token.is_empty() {
        return input.to_string();
    }
    input.replace(token, "[REDACTED]")
}

fn deserialize_string_or_u64<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrU64;

    impl<'de> de::Visitor<'de> for StringOrU64 {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a string or unsigned integer")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(value.to_string())
        }

        fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
            Ok(value)
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(value.to_string())
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            Ok(value.to_string())
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(String::new())
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(String::new())
        }
    }

    deserializer.deserialize_any(StringOrU64)
}

pub(crate) fn deserialize_opt_nonneg_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptNonNegU64;

    impl<'de> de::Visitor<'de> for OptNonNegU64 {
        type Value = Option<u64>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an optional integer (negative treated as unlimited/none)")
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(Some(value))
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            Ok(u64::try_from(value).ok())
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            d.deserialize_any(self)
        }
    }

    deserializer.deserialize_any(OptNonNegU64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct StaticTestAuth {
        token: std::sync::Mutex<String>,
        refreshed_to: String,
        refresh_calls: AtomicUsize,
    }

    impl StaticTestAuth {
        fn new(initial: &str, refreshed_to: &str) -> Self {
            Self {
                token: std::sync::Mutex::new(initial.to_string()),
                refreshed_to: refreshed_to.to_string(),
                refresh_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl AuthProvider for StaticTestAuth {
        fn provider_name(&self) -> &'static str {
            "TestAuth"
        }

        async fn access_token(&self) -> Result<String, AuthError> {
            Ok(self.token.lock().unwrap().clone())
        }

        async fn force_refresh(&self) -> Result<String, AuthError> {
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            let mut guard = self.token.lock().unwrap();
            *guard = self.refreshed_to.clone();
            Ok(guard.clone())
        }

        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    fn test_client(server: &MockServer, auth: Arc<StaticTestAuth>) -> BoxApiClient {
        BoxApiClient::new(
            auth,
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 2,
                base_retry_delay: Duration::from_millis(10),
                request_timeout: Duration::from_secs(10),
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_list_all_folder_items_marker_pagination_and_401_refresh() {
        let server = MockServer::start().await;
        let auth = Arc::new(StaticTestAuth::new("stale-token", "fresh-token"));
        let client = test_client(&server, auth.clone());

        Mock::given(method("GET"))
            .and(path("/2.0/folders/0/items"))
            .and(header("authorization", "Bearer stale-token"))
            .respond_with(ResponseTemplate::new(401).set_body_string("expired"))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/0/items"))
            .and(header("authorization", "Bearer fresh-token"))
            .and(query_param("usemarker", "true"))
            .and(query_param("marker", "m-page-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [
                    { "id": "202", "type": "file", "name": "two.txt", "size": 20, "etag": "e2" }
                ],
                "next_marker": null
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/0/items"))
            .and(header("authorization", "Bearer fresh-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [
                    { "id": "101", "type": "folder", "name": "Docs", "etag": "e1" }
                ],
                "next_marker": "m-page-2"
            })))
            .mount(&server)
            .await;

        let items = client.list_all_folder_items("0").await.unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "Docs");
        assert_eq!(items[1].name, "two.txt");
        assert_eq!(auth.refresh_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_events_accepts_numeric_or_string_stream_position_and_long_poll() {
        let server = MockServer::start().await;
        let auth = Arc::new(StaticTestAuth::new("tok", "tok"));
        let client = test_client(&server, auth);

        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .and(query_param("stream_position", "now"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "next_stream_position": 77123456789_u64,
                "entries": []
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .and(query_param("stream_position", "77123456789"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "chunk_size": 1,
                "next_stream_position": "77123456999",
                "entries": [
                    {
                        "event_id": "evt-1",
                        "event_type": "ITEM_UPLOAD",
                        "source": { "id": "55", "type": "file", "name": "paper.pdf" }
                    }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("OPTIONS"))
            .and(path("/2.0/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{
                    "type": "realtime_server",
                    "url": format!("{}/realtime?channel=abc", server.uri()),
                    "max_retries": "10",
                    "retry_timeout": 610
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/realtime"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "message": "new_change"
            })))
            .mount(&server)
            .await;

        let pos = client.get_current_stream_position().await.unwrap();
        assert_eq!(pos, "77123456789");

        let events = client.get_events(&pos, 100).await.unwrap();
        assert_eq!(events.next_stream_position, "77123456999");
        assert_eq!(events.entries.len(), 1);
        assert_eq!(events.entries[0].event_type, "ITEM_UPLOAD");

        let lp = client.get_long_poll_server().await.unwrap();
        let res = client.poll_realtime_server(&lp.url).await.unwrap();
        assert_eq!(res.message, "new_change");
    }

    #[tokio::test]
    async fn test_if_match_412_and_rate_limit_retry() {
        let server = MockServer::start().await;
        let auth = Arc::new(StaticTestAuth::new("secret-tok", "secret-tok"));
        let client = test_client(&server, auth);

        Mock::given(method("PUT"))
            .and(path("/2.0/files/99"))
            .and(header("if-match", "old-etag"))
            .respond_with(ResponseTemplate::new(412).set_body_json(serde_json::json!({
                "type": "error",
                "status": 412,
                "code": "precondition_failed",
                "message": "The resource has been modified"
            })))
            .mount(&server)
            .await;

        let err = client
            .move_or_rename_file("99", None, Some("renamed.txt"), Some("old-etag"))
            .await
            .unwrap_err();
        assert!(matches!(err, BoxApiError::PreconditionFailed { .. }));
        assert!(!err.to_string().contains("secret-tok"));

        // 429 retry exhaustion redacts token and returns RateLimited
        Mock::given(method("DELETE"))
            .and(path("/2.0/files/77"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "0")
                    .set_body_string("rate limited for secret-tok"),
            )
            .mount(&server)
            .await;

        let rate_err = client.delete_file("77", None).await.unwrap_err();
        assert!(matches!(rate_err, BoxApiError::RateLimited { .. }));
        assert!(!rate_err.to_string().contains("secret-tok"));
    }

    #[tokio::test]
    async fn test_offset_pagination_folder_file_crud_and_session_parts() {
        let server = MockServer::start().await;
        let auth = Arc::new(StaticTestAuth::new("tok", "tok"));
        let client = test_client(&server, auth);

        // Offset pagination (no next_marker, uses offset + total_count)
        Mock::given(method("GET"))
            .and(path("/2.0/folders/10/items"))
            .and(query_param("offset", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{ "id": "f2", "type": "file", "name": "two.txt" }],
                "offset": 1,
                "limit": 1000,
                "total_count": 2
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/10/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{ "id": "f1", "type": "file", "name": "one.txt" }],
                "offset": 0,
                "limit": 1000,
                "total_count": 2
            })))
            .mount(&server)
            .await;

        let all = client.list_all_folder_items("10").await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].name, "one.txt");
        assert_eq!(all[1].name, "two.txt");

        Mock::given(method("GET"))
            .and(path("/2.0/files/55"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "55", "type": "file", "name": "spec.pdf", "size": 42, "etag": "e1"
            })))
            .mount(&server)
            .await;
        assert_eq!(client.get_file_info("55").await.unwrap().name, "spec.pdf");

        Mock::given(method("GET"))
            .and(path("/2.0/folders/10"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "10", "type": "folder", "name": "Research", "etag": "ef1"
            })))
            .mount(&server)
            .await;
        assert_eq!(client.get_folder_info("10").await.unwrap().name, "Research");

        Mock::given(method("POST"))
            .and(path("/2.0/folders"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "11", "type": "folder", "name": "NewSub", "etag": "ef2"
            })))
            .mount(&server)
            .await;
        assert_eq!(client.create_folder("10", "NewSub").await.unwrap().id, "11");

        Mock::given(method("PUT"))
            .and(path("/2.0/folders/11"))
            .and(header("if-match", "ef2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "11", "type": "folder", "name": "RenamedSub", "etag": "ef3"
            })))
            .mount(&server)
            .await;
        assert_eq!(
            client
                .move_or_rename_folder("11", None, Some("RenamedSub"), Some("ef2"))
                .await
                .unwrap()
                .name,
            "RenamedSub"
        );

        Mock::given(method("DELETE"))
            .and(path("/2.0/folders/11"))
            .and(query_param("recursive", "true"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client.delete_folder("11", true, None).await.unwrap();

        // list_upload_session_parts pagination
        Mock::given(method("GET"))
            .and(path("/api/2.0/files/upload_sessions/s1/parts"))
            .and(query_param("offset", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{ "part_id": "p2", "offset": 100, "size": 50 }],
                "offset": 1,
                "total_count": 2
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/2.0/files/upload_sessions/s1/parts"))
            .and(query_param("offset", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{ "part_id": "p1", "offset": 0, "size": 100 }],
                "offset": 0,
                "total_count": 2
            })))
            .mount(&server)
            .await;
        let parts = client
            .list_upload_session_parts(&format!(
                "{}/api/2.0/files/upload_sessions/s1/parts",
                server.uri()
            ))
            .await
            .unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].part_id, "p2");

        // UploadSessionAborter treats 404 as already aborted
        Mock::given(method("DELETE"))
            .and(path("/api/2.0/files/upload_sessions/expired-404"))
            .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
            .mount(&server)
            .await;
        client.abort_upload_session("expired-404").await.unwrap();
    }

    #[test]
    fn test_normalize_box_rfc3339_strips_fractional_seconds_for_upload_api() {
        assert_eq!(
            normalize_box_rfc3339("2024-06-15T12:34:56.789123Z"),
            "2024-06-15T12:34:56Z"
        );
        assert_eq!(
            normalize_box_rfc3339("2024-06-15T05:34:56.500-07:00"),
            "2024-06-15T12:34:56Z"
        );
        assert_eq!(
            normalize_box_rfc3339("2024-06-15T12:34:56Z"),
            "2024-06-15T12:34:56Z"
        );
    }

    #[tokio::test]
    async fn test_non_retried_403_413_507_and_409_error_envelopes() {
        let server = MockServer::start().await;
        let auth = Arc::new(StaticTestAuth::new("secret-bearer", "secret-bearer"));
        let client = test_client(&server, auth);

        // 1. 403 Forbidden (read-only shared folder) — exact .expect(1) proves zero retries
        Mock::given(method("POST"))
            .and(path("/2.0/folders"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "type": "error",
                "status": 403,
                "code": "access_denied_insufficient_permissions",
                "message": "Access denied - insufficient permission (secret-bearer)"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err_403 = client.create_folder("0", "ReadOnlySub").await.unwrap_err();
        assert!(err_403.is_non_retried_transfer_rejection());
        assert!(!err_403.to_string().contains("secret-bearer"));
        assert!(matches!(
            err_403,
            BoxApiError::Forbidden {
                ref code,
                ref message,
                ..
            } if code.as_deref() == Some("access_denied_insufficient_permissions")
                && message.contains("insufficient permission")
        ));

        // 2a. 413 Payload Too Large -> FileSizeLimitExceeded without retrying
        Mock::given(method("POST"))
            .and(path("/api/2.0/files/content"))
            .respond_with(ResponseTemplate::new(413).set_body_json(serde_json::json!({
                "type": "error",
                "status": 413,
                "code": "file_size_limit_exceeded",
                "message": "File size exceeds the 250 MB Personal Free account limit"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err_413 = client
            .upload_new_file("0", "movie.mp4", Bytes::from_static(b"tiny-mock"), None)
            .await
            .unwrap_err();
        assert!(err_413.is_non_retried_transfer_rejection());
        assert!(matches!(
            err_413,
            BoxApiError::FileSizeLimitExceeded {
                status: 413,
                ref code,
                ..
            } if code.as_deref() == Some("file_size_limit_exceeded")
        ));

        // 2b. HTTP 400 with Box JSON code `file_size_limit_exceeded` (e.g. session preflight) -> FileSizeLimitExceeded
        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "type": "error",
                "status": 400,
                "code": "file_size_limit_exceeded",
                "message": "File size exceeds folder owner's limit"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err_400_size = client
            .create_upload_session("0", "big.iso", 600 * 1024 * 1024)
            .await
            .unwrap_err();
        assert!(matches!(
            err_400_size,
            BoxApiError::FileSizeLimitExceeded { status: 400, .. }
        ));

        // 3. HTTP 507 Insufficient Storage / `storage_limit_exceeded` -> StorageQuotaExceeded with ZERO 5xx retries!
        Mock::given(method("POST"))
            .and(path("/api/2.0/files/f-quota/content"))
            .respond_with(ResponseTemplate::new(507).set_body_json(serde_json::json!({
                "type": "error",
                "status": 507,
                "code": "storage_limit_exceeded",
                "message": "Account storage limit reached"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err_507 = client
            .upload_file_version(
                "f-quota",
                "report.pdf",
                Bytes::from_static(b"updated"),
                Some("e1"),
                None,
            )
            .await
            .unwrap_err();
        assert!(err_507.is_non_retried_transfer_rejection());
        assert!(matches!(
            err_507,
            BoxApiError::StorageQuotaExceeded {
                status: 507,
                ref code,
                ..
            } if code.as_deref() == Some("storage_limit_exceeded")
        ));

        // 4a. 409 item_name_in_use with array `context_info.conflicts`
        Mock::given(method("PUT"))
            .and(path("/2.0/files/f-conflict-arr"))
            .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
                "type": "error",
                "status": 409,
                "code": "item_name_in_use",
                "message": "Item with the same name already exists",
                "context_info": {
                    "conflicts": [
                        { "id": "8801", "type": "file", "name": "Report.pdf" }
                    ]
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err_409_arr = client
            .move_or_rename_file("f-conflict-arr", None, Some("report.pdf"), None)
            .await
            .unwrap_err();
        assert!(err_409_arr.is_item_name_in_use());
        match err_409_arr {
            BoxApiError::Conflict { conflicts, .. } => {
                assert_eq!(conflicts.len(), 1);
                assert_eq!(conflicts[0].id, "8801");
                assert_eq!(conflicts[0].item_type, "file");
                assert_eq!(conflicts[0].name.as_deref(), Some("Report.pdf"));
            }
            other => panic!("expected Conflict, got {other:?}"),
        }

        // 4b. 409 item_name_in_use with single-object `context_info.conflicts` (Box folder create shape)
        Mock::given(method("PUT"))
            .and(path("/2.0/folders/fld-conflict-obj"))
            .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
                "type": "error",
                "status": 409,
                "code": "item_name_in_use",
                "message": "Item with the same name already exists",
                "context_info": {
                    "conflicts": { "id": 9902, "type": "folder", "name": "Archive" }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err_409_obj = client
            .move_or_rename_folder("fld-conflict-obj", None, Some("archive"), None)
            .await
            .unwrap_err();
        assert!(err_409_obj.is_item_name_in_use());
        match err_409_obj {
            BoxApiError::Conflict { conflicts, .. } => {
                assert_eq!(conflicts.len(), 1);
                assert_eq!(conflicts[0].id, "9902");
                assert_eq!(conflicts[0].item_type, "folder");
                assert_eq!(conflicts[0].name.as_deref(), Some("Archive"));
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn test_upload_timeout_scaling_for_chunked_parts_and_short_tests() {
        // Default 120s base timeout scales up generously for 8 MiB / 20 MiB / 64 MiB chunks
        // so slow residential uplinks never abort mid-part.
        let base = Duration::from_secs(120);
        assert_eq!(
            compute_upload_timeout(base, 8 * 1024 * 1024),
            Duration::from_secs(120 + 128)
        );
        assert_eq!(
            compute_upload_timeout(base, 20 * 1024 * 1024),
            Duration::from_secs(120 + 320)
        );
        assert_eq!(
            compute_upload_timeout(base, 64 * 1024 * 1024),
            Duration::from_secs(120 + 1024)
        );
        // Very large payloads cap cleanly at 30 minutes.
        assert_eq!(
            compute_upload_timeout(base, 512 * 1024 * 1024),
            MAX_UPLOAD_CHUNK_TIMEOUT
        );
        // Short test timeouts (< 30s) remain exact so timeout unit tests stay fast.
        assert_eq!(
            compute_upload_timeout(Duration::from_secs(5), 64 * 1024 * 1024),
            Duration::from_secs(5)
        );
    }

    #[tokio::test]
    async fn test_upload_session_part_retries_on_abrupt_connection_reset_and_reports_source_cause()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Bind a raw TCP server that abruptly drops the first connection mid-request
        // (simulating a transient TCP/HTTP2 reset during a chunk PUT) and succeeds on retry.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let srv_task = tokio::spawn(async move {
            for attempt in 0..2usize {
                let (mut stream, _) = listener.accept().await.unwrap();
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                if attempt == 0 {
                    // Drop socket immediately without any HTTP response -> transport error.
                    drop(stream);
                    continue;
                }
                let body = r#"{"part":{"part_id":"P-RETRY","offset":0,"size":11,"sha1":"abc"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            }
        });

        let auth = Arc::new(StaticTestAuth::new("secret-tok-xyz", "secret-tok-xyz"));
        let client = BoxApiClient::new(
            auth,
            BoxApiConfig {
                api_base_url: format!("http://{addr}"),
                upload_base_url: format!("http://{addr}"),
                max_retries: 2,
                base_retry_delay: Duration::from_millis(5),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();

        let part = client
            .upload_session_part(
                &format!("http://{addr}/api/2.0/files/upload_sessions/s-reset"),
                0,
                11,
                "Zm9v",
                Bytes::from_static(b"hello-chunk"),
            )
            .await
            .expect("idempotent chunk PUT must recover from transient socket drop");
        assert_eq!(part.part_id, "P-RETRY");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        srv_task.await.unwrap();

        // Also verify that non-retried transport errors include underlying root cause
        // and redact Bearer tokens cleanly.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let no_retry_client = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok-secret", "tok-secret")),
            BoxApiConfig {
                api_base_url: format!("http://{closed_addr}"),
                upload_base_url: format!("http://{closed_addr}"),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(2),
            },
        )
        .unwrap();
        let err = no_retry_client
            .get_folder_info("0")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("error sending request") && err.contains(':'),
            "expected chained transport cause in error message, got: {err}"
        );
        assert!(!err.contains("tok-secret"));
    }

    #[tokio::test]
    async fn test_realtime_long_poll_bypasses_short_read_timeout_and_reconnects_without_retries() {
        let server = MockServer::start().await;
        let auth = Arc::new(StaticTestAuth::new("lp-secret-tok", "lp-secret-tok"));

        // Configure an aggressive `request_timeout` (150ms) so standard requests time out fast,
        // while `poll_realtime_server_with_timeout` uses its dedicated long-poll HTTP client
        // without the standard `read_timeout`.
        let client = BoxApiClient::new(
            auth,
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 4,
                base_retry_delay: Duration::from_millis(5),
                request_timeout: Duration::from_millis(150),
            },
        )
        .unwrap();

        // 1. A delayed 300ms response (> 150ms standard read_timeout) must succeed cleanly.
        Mock::given(method("GET"))
            .and(path("/realtime-slow-ok"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(300))
                    .set_body_json(serde_json::json!({ "message": "new_change" })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let ok_res = client
            .poll_realtime_server_with_timeout(
                &format!("{}/realtime-slow-ok", server.uri()),
                Duration::from_secs(2),
            )
            .await
            .expect("long-poll must ignore standard client read_timeout");
        assert_eq!(ok_res.message, "new_change");

        // 2. When the long-poll hits its own idle timeout, it must execute strictly ONCE
        //    (no 4x retry storm) and return a clean `"reconnect"` message.
        Mock::given(method("GET"))
            .and(path("/realtime-idle"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(5))
                    .set_body_json(serde_json::json!({ "message": "new_change" })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let idle_res = client
            .poll_realtime_server_with_timeout(
                &format!("{}/realtime-idle", server.uri()),
                Duration::from_millis(200),
            )
            .await
            .expect("idle long-poll timeout should return reconnect cleanly");
        assert_eq!(idle_res.message, "reconnect");
    }

    #[tokio::test]
    async fn test_adaptive_429_crawl_concurrency_step_down_and_recovery() {
        let client = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok2")),
            BoxApiConfig::default(),
        )
        .expect("client");
        assert_eq!(client.effective_crawl_concurrency(8), 8);

        // First 429 hit steps down from 8 -> 3.
        client.record_rate_limit_cooldown(Duration::from_millis(50));
        assert_eq!(client.effective_crawl_concurrency(8), 3);

        // Sustained 429 burst steps down 3 -> 2 -> 1.
        client.record_rate_limit_cooldown(Duration::from_millis(50));
        assert_eq!(client.effective_crawl_concurrency(8), 3);
        client.record_rate_limit_cooldown(Duration::from_millis(50));
        assert_eq!(client.effective_crawl_concurrency(8), 2);
        client.record_rate_limit_cooldown(Duration::from_millis(50));
        client.record_rate_limit_cooldown(Duration::from_millis(50));
        assert_eq!(client.effective_crawl_concurrency(8), 1);

        // Aging past 60s restores full concurrency.
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            guard.last_429_at = Some(tokio::time::Instant::now() - Duration::from_secs(61));
        }
        assert_eq!(client.effective_crawl_concurrency(8), 8);
    }

    #[tokio::test]
    async fn test_small_upload_429_cooldown_does_not_stall_general_or_chunked_requests() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/2.0/files/content"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "10")
                    .set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 429,
                        "code": "rate_limit_exceeded",
                        "message": "upload burst limit"
                    })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "folder",
                "id": "0",
                "name": "All Files"
            })))
            .mount(&server)
            .await;

        let cfg = BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            ..BoxApiConfig::default()
        };
        let client =
            BoxApiClient::new(Arc::new(StaticTestAuth::new("tok", "tok2")), cfg).expect("client");

        // Trigger a 10s 429 cooldown strictly on `POST /api/2.0/files/content`.
        let err = client
            .upload_new_file("0", "small.txt", Bytes::from_static(b"hi"), None)
            .await
            .unwrap_err();
        assert!(matches!(err, BoxApiError::RateLimited { .. }));

        // General/chunked requests (such as `GET /2.0/folders/0`) MUST NOT wait 10s!
        assert!(client.active_rate_limit_cooldown_remaining().is_none());
        let started = std::time::Instant::now();
        let info = client.get_folder_info("0").await.expect("folder info");
        assert_eq!(info.id, "0");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "small-upload 429 must not stall general/chunked requests, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn test_upload_write_bucket_classification_and_adaptive_pacing() {
        let post = reqwest::Method::POST;
        let put = reqwest::Method::PUT;
        let get = reqwest::Method::GET;

        let url = |u: &str| reqwest::Url::parse(u).unwrap();
        assert_eq!(
            rate_limit_bucket_for_request(
                &post,
                &url("https://upload.box.com/api/2.0/files/content")
            ),
            RateLimitBucket::UploadWrite
        );
        assert_eq!(
            rate_limit_bucket_for_request(
                &post,
                &url("https://upload.box.com/api/2.0/files/99/content")
            ),
            RateLimitBucket::UploadWrite
        );
        assert_eq!(
            rate_limit_bucket_for_request(
                &post,
                &url("https://upload.box.com/api/2.0/files/upload_sessions")
            ),
            RateLimitBucket::UploadWrite
        );
        assert_eq!(
            rate_limit_bucket_for_request(
                &post,
                &url("https://upload.app.box.com/api/2.0/files/upload_sessions/ABC/commit")
            ),
            RateLimitBucket::UploadWrite
        );
        // Chunked part PUTs, /plan, folder creates, and downloads remain in General!
        assert_eq!(
            rate_limit_bucket_for_request(
                &put,
                &url("https://upload.app.box.com/api/2.0/files/upload_sessions/ABC")
            ),
            RateLimitBucket::General
        );
        assert_eq!(
            rate_limit_bucket_for_request(
                &post,
                &url("https://upload.app.box.com/api/2.0/files/upload_sessions/ABC/plan")
            ),
            RateLimitBucket::General
        );
        assert_eq!(
            rate_limit_bucket_for_request(&post, &url("https://api.box.com/2.0/folders")),
            RateLimitBucket::General
        );
        assert_eq!(
            rate_limit_bucket_for_request(&get, &url("https://api.box.com/2.0/files/99/content")),
            RateLimitBucket::General
        );

        let client = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok2")),
            BoxApiConfig::default(),
        )
        .expect("client");

        // A transient 429 without Retry-After >= 2s must NOT engage sustained pacing.
        client.record_rate_limit_cooldown_in_bucket(
            RateLimitBucket::UploadWrite,
            Duration::from_millis(10),
            None,
        );
        assert_eq!(
            client
                .rate_limit_state
                .lock()
                .unwrap()
                .upload_write_min_interval,
            Duration::ZERO
        );

        // A real quota-window 429 (`Retry-After >= 2s`) engages smooth adaptive pacing and
        // staggers 3 concurrent upload-write reservations across >= 2 intervals.
        client.record_rate_limit_cooldown_in_bucket(
            RateLimitBucket::UploadWrite,
            Duration::from_millis(20),
            Some(12),
        );
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(
                guard.upload_write_min_interval,
                INITIAL_UPLOAD_WRITE_MIN_INTERVAL
            );
            guard.upload_write_cooldown_until = None;
            guard.next_upload_write_slot = None;
        }
        let started = std::time::Instant::now();
        tokio::join!(
            client.wait_for_upload_write_pacing_slot(),
            client.wait_for_upload_write_pacing_slot(),
            client.wait_for_upload_write_pacing_slot(),
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(450),
            "expected 3 concurrent upload-write slots to stagger over >= 2 intervals, got {:?}",
            elapsed
        );

        // Learned pacing floor must prevent 5-minute quiet relaxation from dropping below the
        // discovered safe rate ceiling and causing sawtooth 429 oscillations.
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            guard.last_upload_write_step_up_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(30))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
        }
        client.record_rate_limit_cooldown_in_bucket(
            RateLimitBucket::UploadWrite,
            Duration::from_millis(20),
            Some(12),
        );
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(
                guard.upload_write_learned_floor,
                Duration::from_millis(260),
                "a second 429 at 255ms must raise the learned floor to 260ms"
            );
            assert!(guard.upload_write_min_interval >= Duration::from_millis(290));
            // Simulate 10 quiet minutes with ongoing uploads: interval relaxes gently down to the
            // learned floor (260ms) and stops there instead of oscillating back below 250ms.
            guard.upload_write_cooldown_until = None;
            guard.next_upload_write_slot = None;
            guard.last_upload_write_429_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(600))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
            guard.last_upload_write_request_at = Some(tokio::time::Instant::now());
        }
        for _ in 0..8 {
            {
                let mut guard = client.rate_limit_state.lock().unwrap();
                guard.last_upload_write_relax_at = None;
                guard.next_upload_write_slot = None;
            }
            assert!(client.wait_for_upload_write_pacing_slot().await);
        }
        {
            let guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(
                guard.upload_write_min_interval,
                Duration::from_millis(260),
                "continuous bulk relaxation must settle at the learned floor instead of sawtoothing"
            );
        }

        // After 2+ continuous quiet hours without a 429, runtime self-adaptation gently probes
        // the learned floor downward by 5% so Box quota increases are picked up automatically
        // without causing periodic 429 bursts on continuous backup servers.
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            guard.last_upload_write_429_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(7260))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
            guard.last_upload_write_floor_probe_at = None;
            guard.last_upload_write_relax_at = None;
            guard.next_upload_write_slot = None;
        }
        assert!(client.wait_for_upload_write_pacing_slot().await);
        {
            let guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(
                guard.upload_write_learned_floor,
                Duration::from_millis(247),
                "sustained 2h quiet period must probe learned floor down by 5% (260ms -> 247ms)"
            );
            assert_eq!(
                guard.upload_write_pre_probe_floor,
                Some(Duration::from_millis(260)),
                "probing downward must remember the previous stable floor"
            );
            assert!(
                guard.upload_write_min_interval < Duration::from_millis(260),
                "upload_write_min_interval must follow the newly probed floor downward"
            );
        }

        // If that probe triggers a quota-window 429 inside the verification window, snap straight
        // back to the pre-probe stable floor (260ms, never oscillating at 252ms) and double the
        // backoff multiplier so the next probe waits 4h instead of bouncing every 2h.
        client.record_rate_limit_cooldown_in_bucket(
            RateLimitBucket::UploadWrite,
            Duration::from_millis(20),
            Some(12),
        );
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(
                guard.upload_write_learned_floor,
                Duration::from_millis(260),
                "rejected probe must snap immediately back to pre-probe floor (260ms)"
            );
            assert_eq!(guard.upload_write_pre_probe_floor, None);
            assert_eq!(guard.upload_write_probe_backoff_mult, 2);
            // After only 2h quiet, backoff_mult=2 must NOT probe yet.
            guard.upload_write_cooldown_until = None;
            guard.next_upload_write_slot = None;
            guard.last_upload_write_429_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(7260))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
            guard.last_upload_write_floor_probe_at = guard.last_upload_write_429_at;
        }
        assert!(client.wait_for_upload_write_pacing_slot().await);
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(
                guard.upload_write_learned_floor,
                Duration::from_millis(260),
                "2h quiet must NOT probe while backoff_mult=2 (requires 4h)"
            );
            // After 4h quiet, probe fires again and if it survives past the 30m verify window,
            // backoff resets back to 1x.
            guard.last_upload_write_429_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(14_460))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
            guard.last_upload_write_floor_probe_at = guard.last_upload_write_429_at;
            guard.next_upload_write_slot = None;
        }
        assert!(client.wait_for_upload_write_pacing_slot().await);
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(guard.upload_write_learned_floor, Duration::from_millis(247));
            assert_eq!(
                guard.upload_write_pre_probe_floor,
                Some(Duration::from_millis(260))
            );
            guard.last_upload_write_floor_probe_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(1860))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
            guard.next_upload_write_slot = None;
        }
        assert!(client.wait_for_upload_write_pacing_slot().await);
        {
            let guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(guard.upload_write_pre_probe_floor, None);
            assert_eq!(
                guard.upload_write_probe_backoff_mult, 1,
                "successful probe past verification window must reset backoff to 1x"
            );
        }

        // Shutdown cancellation must interrupt long 429 retry sleeps immediately instead of
        // risking a systemd SIGKILL on stop.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/0"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "45"))
            .mount(&server)
            .await;
        let shutdown_sig = CancelSignal::new();
        let cancel_client = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok2")),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 3,
                ..BoxApiConfig::default()
            },
        )
        .expect("cancel client")
        .with_shutdown_cancel(shutdown_sig.clone());
        let trigger = shutdown_sig.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            trigger.cancel();
        });
        let cancel_started = std::time::Instant::now();
        let err = cancel_client
            .get_folder_info("0")
            .await
            .expect_err("shutdown cancel must abort 429 retry sleep");
        assert!(
            matches!(err, BoxApiError::Cancelled),
            "expected BoxApiError::Cancelled, got {err:?}"
        );
        assert!(
            cancel_started.elapsed() < Duration::from_secs(2),
            "expected prompt shutdown unwind during 45s Retry-After sleep, took {:?}",
            cancel_started.elapsed()
        );
    }

    #[tokio::test]
    async fn test_shutdown_cancel_aborts_stalled_auth_refresh_and_stalled_response_body() {
        use tokio::io::AsyncWriteExt;

        struct HangingAuth;
        #[async_trait]
        impl AuthProvider for HangingAuth {
            fn provider_name(&self) -> &'static str {
                "HangingAuth"
            }
            async fn access_token(&self) -> Result<String, AuthError> {
                std::future::pending::<Result<String, AuthError>>().await
            }
            async fn force_refresh(&self) -> Result<String, AuthError> {
                std::future::pending::<Result<String, AuthError>>().await
            }
            async fn is_authenticated(&self) -> bool {
                true
            }
        }

        // 1. Stalled auth token fetch/refresh must unwind immediately on shutdown_cancel.
        let auth_sig = CancelSignal::new();
        let auth_client = BoxApiClient::new(
            Arc::new(HangingAuth),
            BoxApiConfig {
                api_base_url: "http://127.0.0.1:1".to_string(),
                upload_base_url: "http://127.0.0.1:1".to_string(),
                ..BoxApiConfig::default()
            },
        )
        .expect("auth client")
        .with_shutdown_cancel(auth_sig.clone());
        let auth_trigger = auth_sig.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            auth_trigger.cancel();
        });
        let t0 = std::time::Instant::now();
        let err = auth_client
            .get_folder_info("0")
            .await
            .expect_err("stalled access_token must abort on shutdown");
        assert!(matches!(err, BoxApiError::Cancelled), "got {err:?}");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "stalled access_token took too long to unwind: {:?}",
            t0.elapsed()
        );

        // 2. Stalled HTTP 200 response body read must unwind immediately on shutdown_cancel.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{\"id\":\"0\"",
                    )
                    .await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let body_sig = CancelSignal::new();
        let body_client = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok2")),
            BoxApiConfig {
                api_base_url: format!("http://{addr}"),
                upload_base_url: format!("http://{addr}"),
                ..BoxApiConfig::default()
            },
        )
        .expect("body client")
        .with_shutdown_cancel(body_sig.clone());
        let body_trigger = body_sig.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            body_trigger.cancel();
        });
        let t1 = std::time::Instant::now();
        let body_err = body_client
            .get_folder_info("0")
            .await
            .expect_err("stalled response body must abort on shutdown");
        assert!(
            matches!(body_err, BoxApiError::Cancelled),
            "got {body_err:?}"
        );
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "stalled response body took too long to unwind: {:?}",
            t1.elapsed()
        );
        srv.abort();
    }

    #[tokio::test]
    async fn test_multi_host_upload_write_429_converges_above_320ms_and_recovers_on_quiet() {
        let client = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok2")),
            BoxApiConfig::default(),
        )
        .expect("client");

        // Simulate sustained multi-host contention (e.g., 2 servers sharing one 240/min Box
        // account -> ~500 ms each): repeated quota-window 429s must lift the learned floor past
        // the old 320 ms ceiling cleanly up toward >= 500 ms without clamping at 320 ms.
        for _ in 0..8 {
            {
                let mut guard = client.rate_limit_state.lock().unwrap();
                guard.last_upload_write_step_up_at = Some(
                    tokio::time::Instant::now()
                        .checked_sub(Duration::from_secs(30))
                        .unwrap_or_else(tokio::time::Instant::now),
                );
            }
            client.record_rate_limit_cooldown_in_bucket(
                RateLimitBucket::UploadWrite,
                Duration::from_millis(10),
                Some(12),
            );
        }
        let contended_floor = {
            let guard = client.rate_limit_state.lock().unwrap();
            assert!(
                guard.upload_write_learned_floor > Duration::from_millis(450),
                "multi-host contention must lift learned floor above 450 ms (got {:?})",
                guard.upload_write_learned_floor
            );
            assert!(guard.upload_write_learned_floor <= MAX_UPLOAD_WRITE_MIN_INTERVAL);
            guard.upload_write_learned_floor
        };

        // 15 minutes of quiet traffic must NOT prematurely probe in multi-host contention (avoids
        // 15m sawtooth 429 storms when 2+ servers share one Box account).
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            guard.upload_write_cooldown_until = None;
            guard.next_upload_write_slot = None;
            guard.last_upload_write_429_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(960))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
            guard.last_upload_write_floor_probe_at = guard.last_upload_write_429_at;
            guard.last_upload_write_request_at = Some(tokio::time::Instant::now());
        }
        assert!(client.wait_for_upload_write_pacing_slot().await);
        {
            let guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(
                guard.upload_write_learned_floor, contended_floor,
                "15m quiet window must NOT prematurely probe in multi-host contention"
            );
        }

        // Once the competing host finishes, 35 minutes of quiet traffic (exceeding 30m + up to 12%
        // PID jitter) must probe downward via AIMD additive rate increase (`+0.20 req/s`).
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            guard.upload_write_cooldown_until = None;
            guard.next_upload_write_slot = None;
            guard.last_upload_write_429_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(2100))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
            guard.last_upload_write_floor_probe_at = guard.last_upload_write_429_at;
            guard.last_upload_write_request_at = Some(tokio::time::Instant::now());
        }
        assert!(client.wait_for_upload_write_pacing_slot().await);
        let probed_floor = {
            let guard = client.rate_limit_state.lock().unwrap();
            assert!(
                guard.upload_write_learned_floor < contended_floor,
                "35m quiet window in multi-host contention regime must probe floor downward ({:?} -> {:?})",
                contended_floor,
                guard.upload_write_learned_floor
            );
            guard.upload_write_learned_floor
        };

        // Surviving a clean 20m verify window in contention regime halves backoff (`8 -> 4`)
        // instead of snapping straight back to `1`.
        {
            let mut guard = client.rate_limit_state.lock().unwrap();
            guard.upload_write_probe_backoff_mult = 8;
            guard.upload_write_pre_probe_floor = Some(contended_floor);
            guard.upload_write_learned_floor = probed_floor;
            guard.last_upload_write_floor_probe_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(1260))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
            guard.next_upload_write_slot = None;
        }
        assert!(client.wait_for_upload_write_pacing_slot().await);
        {
            let guard = client.rate_limit_state.lock().unwrap();
            assert_eq!(guard.upload_write_pre_probe_floor, None);
            assert_eq!(
                guard.upload_write_probe_backoff_mult, 4,
                "clean contention probe verify must halve backoff (8 -> 4) rather than snapping to 1"
            );
        }
    }

    #[test]
    fn test_aimd_contention_probe_converges_asymmetric_hosts_to_fair_share() {
        // Under additive rate increase (+0.20 req/s), a starved host at 1000 ms (1.0 req/s) drops
        // by a much larger percentage (~16.7% -> 833 ms) than a fast host at 350 ms (~6.6% -> 327 ms),
        // mathematically pulling asymmetric multi-host shares back toward 50/50 fairness.
        let slow_next = aimd_probe_floor_ms(1000, true);
        let fast_next = aimd_probe_floor_ms(350, true);
        assert_eq!(slow_next, 833);
        assert_eq!(fast_next, 327);

        let mut fast_ms: u64 = 350;
        let mut slow_ms: u64 = 950;
        let initial_ratio = (slow_ms as f64) / (fast_ms as f64);
        for _ in 0..20 {
            // Both probe additively (+0.20 req/s).
            fast_ms = aimd_probe_floor_ms(fast_ms, fast_ms > 320);
            slow_ms = aimd_probe_floor_ms(slow_ms, slow_ms > 320);
            // Combined rate exceeds 4.0 req/s -> both take proportional multiplicative decrease (+8.3%).
            let combined_rate = 1000.0 / (fast_ms as f64) + 1000.0 / (slow_ms as f64);
            if combined_rate > 4.0 {
                fast_ms = (fast_ms + (fast_ms / 12).max(5)).min(1000);
                slow_ms = (slow_ms + (slow_ms / 12).max(5)).min(1000);
            }
        }
        let ratio = (slow_ms as f64) / (fast_ms as f64);
        assert!(
            ratio < 1.25 && ratio < initial_ratio * 0.5,
            "AIMD cycles must converge asymmetric 350ms vs 950ms hosts toward fair share (got fast={fast_ms}ms slow={slow_ms}ms ratio={ratio:.2})"
        );
    }

    #[test]
    fn test_upload_write_pacing_snapshot_export_restore_and_expiry() {
        let client_a = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok2")),
            BoxApiConfig::default(),
        )
        .expect("client_a");
        assert!(client_a
            .export_upload_write_pacing_snapshot(10_000)
            .is_none());

        {
            let mut guard = client_a.rate_limit_state.lock().unwrap();
            guard.upload_write_learned_floor = Duration::from_millis(520);
            guard.upload_write_min_interval = Duration::from_millis(580);
            guard.upload_write_probe_backoff_mult = 4;
            guard.last_upload_write_request_at = Some(tokio::time::Instant::now());
        }
        let snap = client_a
            .export_upload_write_pacing_snapshot(10_000)
            .expect("active learned pacing snapshot");
        assert_eq!(snap.learned_floor_ms, 520);
        assert_eq!(snap.min_interval_ms, 580);
        assert_eq!(snap.probe_backoff_mult, 4);

        // Fresh snapshot (< 2h old) restores cleanly onto a restarted client.
        let client_b = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok2")),
            BoxApiConfig::default(),
        )
        .expect("client_b");
        assert!(client_b.restore_upload_write_pacing_snapshot(&snap, 10_600));
        {
            let guard = client_b.rate_limit_state.lock().unwrap();
            assert_eq!(guard.upload_write_learned_floor, Duration::from_millis(520));
            assert_eq!(guard.upload_write_min_interval, Duration::from_millis(580));
            assert_eq!(guard.upload_write_probe_backoff_mult, 4);
        }

        // Expired snapshot (> 2h old) is ignored so idle daemons start unthrottled.
        let client_c = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok2")),
            BoxApiConfig::default(),
        )
        .expect("client_c");
        assert!(!client_c.restore_upload_write_pacing_snapshot(&snap, 10_000 + 8_000));
        {
            let guard = client_c.rate_limit_state.lock().unwrap();
            assert!(guard.upload_write_learned_floor.is_zero());
            assert!(guard.upload_write_min_interval.is_zero());
        }
    }

    #[test]
    fn test_html_403_waf_response_classified_cleanly_without_raw_html() {
        let html_403 = "<!doctype html><meta charset=\"utf-8\"><meta name=viewport content=\"width=device-width\"><title>403</title>403 Forbidden";
        let err = map_error_status(StatusCode::FORBIDDEN, html_403, None);
        match err {
            BoxApiError::Forbidden { code, message, .. } => {
                assert_eq!(code.as_deref(), Some(BOX_EDGE_WAF_BLOCKED_CODE));
                assert!(
                    !message.contains("<!doctype") && !message.contains("<title>"),
                    "HTML tags must be stripped from error message: {message}"
                );
                assert!(
                    message.contains("security filter"),
                    "HTML 403 must be clearly labeled as a Box upload security filter block: {message}"
                );
            }
            other => panic!("expected Forbidden with WAF code, got {other:?}"),
        }

        let html_502 = "<html><body><h1>502 Bad Gateway</h1></body></html>";
        let err_502 = map_error_status(StatusCode::BAD_GATEWAY, html_502, None);
        assert!(!err_502.to_string().contains("<html>"));
    }

    #[tokio::test]
    async fn test_409_classification_empty_body_vs_item_name_in_use_vs_upload_part_conflict() {
        // 1. Empty-body 409 has `code: None` and `conflicts: []` -> NOT `is_item_name_in_use()`.
        let empty_409 = map_error_status_with_request_id(
            StatusCode::CONFLICT,
            "",
            None,
            Some("req-empty-409".to_string()),
        );
        assert!(!empty_409.is_item_name_in_use());
        assert_eq!(empty_409.request_id(), Some("req-empty-409"));

        // 2. Explicit `item_name_in_use` code -> `is_item_name_in_use()` is true even with empty conflicts.
        let code_409 = map_error_status(
            StatusCode::CONFLICT,
            r#"{"code":"item_name_in_use","message":"Item already exists"}"#,
            None,
        );
        assert!(code_409.is_item_name_in_use());

        // 3. Populated `conflicts` array -> `is_item_name_in_use()` is true even if `code` omitted.
        let conflicts_409 = map_error_status(
            StatusCode::CONFLICT,
            r#"{"message":"Conflict","context_info":{"conflicts":[{"id":"12","type":"file","name":"a.bin"}]}}"#,
            None,
        );
        assert!(conflicts_409.is_item_name_in_use());

        // 4. `upload_session_part` returning HTTP 409 maps to `UploadPartConflict`, NOT `Conflict`
        //    or a non-retried transfer rejection, while preserving `request_id`.
        let server = MockServer::start().await;
        let auth = Arc::new(StaticTestAuth::new("tok", "tok"));
        let client = test_client(&server, auth);
        Mock::given(method("PUT"))
            .and(path("/api/2.0/files/upload_sessions/s-part-409"))
            .respond_with(
                ResponseTemplate::new(409)
                    .insert_header("box-request-id", "req-part-409")
                    .set_body_string(""),
            )
            .expect(1)
            .mount(&server)
            .await;

        let part_err = client
            .upload_session_part(
                &format!("{}/api/2.0/files/upload_sessions/s-part-409", server.uri()),
                0,
                16,
                "Zm9v",
                Bytes::from_static(b"0123456789abcdef"),
            )
            .await
            .unwrap_err();
        assert!(matches!(part_err, BoxApiError::UploadPartConflict { .. }));
        assert!(!part_err.is_item_name_in_use());
        assert!(!part_err.is_non_retried_transfer_rejection());
        assert_eq!(part_err.request_id(), Some("req-part-409"));
    }

    #[tokio::test]
    async fn test_user_account_limits_fetch_ttl_cache_and_offline_fallback() {
        let server = MockServer::start().await;
        let auth = Arc::new(StaticTestAuth::new("tok", "tok"));
        let client = test_client(&server, auth);
        let tmp = tempfile::TempDir::new().unwrap();
        let store = crate::db::StateStore::open(&tmp.path().join("limits.sqlite")).unwrap();

        assert_eq!(client.cached_max_upload_size_bytes(), None);
        assert_eq!(load_cached_user_account_limits(&store), None);

        Mock::given(method("GET"))
            .and(path("/2.0/users/me"))
            .and(query_param(
                "fields",
                "id,name,login,max_upload_size,space_amount,space_used",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "998877",
                "name": "Researcher",
                "login": "r@example.edu",
                "max_upload_size": 16_106_127_360_u64,
                "space_amount": -1_i64,
                "space_used": 2_097_152_u64
            })))
            .expect(1)
            .mount(&server)
            .await;

        let fetched = client
            .ensure_user_limits_cached(&store)
            .await
            .expect("should fetch limits from Box");
        assert_eq!(fetched.user_id, "998877");
        assert_eq!(fetched.max_upload_size_bytes, Some(16_106_127_360));
        assert_eq!(fetched.space_amount_bytes, None);
        assert_eq!(fetched.space_used_bytes, Some(2_097_152));
        assert_eq!(client.cached_max_upload_size_bytes(), Some(16_106_127_360));

        // Fresh client reading from SQLite within 24h TTL must make ZERO HTTP requests.
        let client2 = test_client(&server, Arc::new(StaticTestAuth::new("tok", "tok")));
        assert_eq!(client2.cached_max_upload_size_bytes(), None);
        let cached = client2
            .ensure_user_limits_cached(&store)
            .await
            .expect("should hit SQLite cache without API call");
        assert_eq!(cached.max_upload_size_bytes, Some(16_106_127_360));
        assert_eq!(client2.cached_max_upload_size_bytes(), Some(16_106_127_360));

        // Stale cache (> 24h old) when Box is unreachable falls back gracefully to stale limits.
        let stale = BoxUserAccountLimits {
            user_id: "998877".to_string(),
            max_upload_size_bytes: Some(5_368_709_120),
            space_amount_bytes: Some(107_374_182_400),
            space_used_bytes: Some(1024),
            fetched_at: "2020-01-01T00:00:00Z".to_string(),
        };
        save_cached_user_account_limits(&store, &stale).unwrap();
        let offline_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/users/me"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&offline_server)
            .await;
        let offline_client = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok")),
            BoxApiConfig {
                api_base_url: offline_server.uri(),
                upload_base_url: offline_server.uri(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(2),
            },
        )
        .unwrap();
        let fallback = offline_client
            .ensure_user_limits_cached(&store)
            .await
            .expect("stale cache fallback when offline");
        assert_eq!(fallback.max_upload_size_bytes, Some(5_368_709_120));
        assert_eq!(
            offline_client.cached_max_upload_size_bytes(),
            Some(5_368_709_120)
        );
    }

    #[test]
    fn test_validate_box_item_name_enforces_universal_box_rules() {
        assert!(validate_box_item_name("normal_file.txt").is_ok());
        assert!(validate_box_item_name("a:b?c.txt").is_ok());
        assert!(validate_box_item_name("bmp_\u{2713}.txt").is_ok());

        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "bad\x07.txt",
            "trailing ",
            "emoji_\u{1F9EA}.txt",
        ] {
            match validate_box_item_name(bad) {
                Err(BoxApiError::Api {
                    status: 400,
                    code: Some(code),
                    ..
                }) => assert_eq!(code, "item_name_invalid", "unexpected code for {bad:?}"),
                other => panic!("expected 400 item_name_invalid for {bad:?}, got {other:?}"),
            }
        }

        let too_long = "a".repeat(256);
        match validate_box_item_name(&too_long) {
            Err(BoxApiError::Api {
                status: 400,
                code: Some(code),
                ..
            }) => assert_eq!(code, "item_name_too_long"),
            other => panic!("expected 400 item_name_too_long, got {other:?}"),
        }
    }

    #[test]
    fn test_telemetry_snapshot_reports_upload_pacing_and_formatter() {
        assert!(format_box_upload_pacing_summary(0, false).is_none());
        let single_txt = format_box_upload_pacing_summary(260, false).unwrap();
        assert!(single_txt.contains("260 ms"));
        assert!(single_txt.contains("Box upload quota pacing"));
        let multi_txt = format_box_upload_pacing_summary(600, true).unwrap();
        assert!(multi_txt.contains("600 ms"));
        assert!(multi_txt.contains("shared-account / multi-host pacing"));

        let client = BoxApiClient::new(
            Arc::new(StaticTestAuth::new("tok", "tok")),
            BoxApiConfig::default(),
        )
        .unwrap();
        let initial = client.telemetry_snapshot();
        assert_eq!(initial.upload_pacing_interval_ms, 0);
        assert!(!initial.upload_pacing_multi_host);

        let now_secs = chrono::Utc::now().timestamp();
        assert!(client.restore_upload_write_pacing_snapshot(
            &UploadWritePacingSnapshot {
                learned_floor_ms: 280,
                min_interval_ms: 280,
                probe_backoff_mult: 1,
                saved_at_unix_secs: now_secs,
            },
            now_secs,
        ));
        let single = client.telemetry_snapshot();
        assert_eq!(single.upload_pacing_interval_ms, 280);
        assert!(!single.upload_pacing_multi_host);

        assert!(client.restore_upload_write_pacing_snapshot(
            &UploadWritePacingSnapshot {
                learned_floor_ms: 580,
                min_interval_ms: 600,
                probe_backoff_mult: 2,
                saved_at_unix_secs: now_secs,
            },
            now_secs,
        ));
        let multi = client.telemetry_snapshot();
        assert_eq!(multi.upload_pacing_interval_ms, 600);
        assert!(multi.upload_pacing_multi_host);

        // Once the clock advances past `UPLOAD_WRITE_IDLE_RESET_AFTER`, telemetry clears pacing
        // cleanly on every OS regardless of host uptime (including freshly booted Windows CI VMs).
        let future_now =
            tokio::time::Instant::now() + UPLOAD_WRITE_IDLE_RESET_AFTER + Duration::from_secs(1);
        let idle = client.telemetry_snapshot_at(future_now);
        assert_eq!(idle.upload_pacing_interval_ms, 0);
        assert!(!idle.upload_pacing_multi_host);
    }
}
