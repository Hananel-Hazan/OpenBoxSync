use super::http::{
    decode_sha1_base64_to_hex, format_if_range_entity_tag, if_match_headers, normalize_box_rfc3339,
    sha1_hex_bytes, CachedDownloadRedirect, RequestRetryPolicy,
    DOWNLOAD_REDIRECT_CACHE_MAX_ENTRIES, DOWNLOAD_REDIRECT_CACHE_TTL,
};
use super::rate_limit::{backoff_delay, paced_upload_body, parse_retry_after, RateLimitBucket};
use super::redact::{format_reqwest_error, parse_box_request_id, redact_token};
use super::types::{
    load_cached_user_account_limits, map_error_status_with_request_id, sanitize_multipart_filename,
    save_cached_user_account_limits, validate_box_item_name, BoxApiError, BoxEntry,
    BoxUserAccountLimits, EntryOrEntries, EventsResponse, FolderItemsPage, ListPartsResponse,
    LongPollResult, LongPollServer, OptionsEventsResponse, PlanPartInput, RawBoxUserLimitsResponse,
    UploadPartWrapper, UploadPlanResponse, UploadSession, UploadedPart,
    BOX_USER_LIMITS_CACHE_TTL_SECS, DEFAULT_FOLDER_ITEM_FIELDS, DEFAULT_LONG_POLL_TIMEOUT,
    MAX_RATE_LIMIT_COOLDOWN,
};
use super::BoxApiClient;
use crate::sharing::{
    BoxItemShareMetadata, BoxShareCapabilities, SharedLinkAccess, BOX_FOLDER_CAPABILITY_FIELDS,
    BOX_SHARE_ITEM_FIELDS,
};
use bytes::Bytes;
use reqwest::header::{
    HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, IF_RANGE,
    RANGE,
};
use reqwest::multipart::{Form, Part};
use reqwest::{Method, Response, StatusCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

impl BoxApiClient {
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
}
