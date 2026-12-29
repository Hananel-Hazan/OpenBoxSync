use crate::auth::AuthError;
use reqwest::StatusCode;
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;

pub const DEFAULT_BOX_API_BASE_URL: &str = "https://api.box.com";
pub const DEFAULT_BOX_UPLOAD_BASE_URL: &str = "https://upload.box.com";
pub const DEFAULT_FOLDER_ITEM_FIELDS: &str =
    "id,type,name,size,sha1,etag,modified_at,content_modified_at,parent,item_status";
/// Maximum item name length enforced by the Box REST v2.0 API (`maxLength: 255` characters).
pub const MAX_BOX_ITEM_NAME_CHARS: usize = 255;
/// Upper bound on actor-wide `429 Retry-After` cooldown delays (`60s`).
pub const MAX_RATE_LIMIT_COOLDOWN: Duration = Duration::from_secs(60);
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

/// Bandwidth threshold (`2 MiB/s`) below which active upload-write pacing with zero heavy-lane
/// transfers indicates Box's files-per-minute quota (not network bandwidth) is capping speed.
pub const SMALL_FILE_CAP_BANDWIDTH_THRESHOLD_BPS: u64 = 2 * 1024 * 1024;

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

/// Returns a plain-English note when small-file uploads are paced by Box's files-per-minute
/// limit rather than internet bandwidth (`None` when unthrottled, when large files dominate the
/// heavy lane, or when throughput is already `>= 2 MiB/s`).
pub fn format_box_small_file_cap_note(
    interval_ms: u64,
    multi_host: bool,
    bytes_per_sec: Option<u64>,
    heavy_in_flight: usize,
) -> Option<String> {
    if interval_ms == 0 || heavy_in_flight > 0 {
        return None;
    }
    if bytes_per_sec.is_some_and(|bps| bps >= SMALL_FILE_CAP_BANDWIDTH_THRESHOLD_BPS) {
        return None;
    }
    let files_per_sec = 1000.0 / (interval_ms as f64);
    if multi_host {
        Some(format!(
            "Speed is capped by Box's file-count limit shared with another machine (~{files_per_sec:.1} files/s on small files), not your internet speed."
        ))
    } else {
        Some(format!(
            "Speed is capped by Box's file-count limit (~{files_per_sec:.1} files/s on small files), not your internet speed."
        ))
    }
}

#[derive(Debug, Default)]
pub(super) struct BoxApiTelemetry {
    pub(super) requests_total: AtomicU64,
    pub(super) rate_limited_total: AtomicU64,
    pub(super) retries_total: AtomicU64,
    pub(super) upload_bytes_total: AtomicU64,
    /// Successful HTTP responses received from Box (proving Box is reachable without heuristics).
    pub(super) box_responses_total: AtomicU64,
}

impl BoxApiTelemetry {
    pub(super) fn snapshot(&self) -> BoxApiTelemetrySnapshot {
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

    pub(super) fn is_transient_http_error(&self, status: StatusCode) -> bool {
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
pub(super) struct UploadPartWrapper {
    pub(super) part: UploadedPart,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct ListPartsResponse {
    #[serde(default)]
    pub(super) entries: Vec<UploadedPart>,
    #[serde(default)]
    pub(super) offset: Option<u64>,
    #[serde(default)]
    pub(super) total_count: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct OptionsEventsResponse {
    #[serde(default)]
    pub(super) entries: Vec<LongPollServer>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(super) enum EntryOrEntries {
    Entries { entries: Vec<BoxEntry> },
    Single(Box<BoxEntry>),
}

impl EntryOrEntries {
    pub(super) fn into_single(self) -> Result<BoxEntry, BoxApiError> {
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
pub(super) struct RawBoxUserLimitsResponse {
    #[serde(default, deserialize_with = "deserialize_string_or_u64")]
    pub(super) id: String,
    #[serde(default, deserialize_with = "deserialize_opt_nonneg_u64")]
    pub(super) max_upload_size: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_nonneg_u64")]
    pub(super) space_amount: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_nonneg_u64")]
    pub(super) space_used: Option<u64>,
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
