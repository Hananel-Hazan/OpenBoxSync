use super::http::{compute_upload_timeout, normalize_box_rfc3339, MAX_UPLOAD_CHUNK_TIMEOUT};
use super::rate_limit::{
    aimd_probe_floor_ms, rate_limit_bucket_for_request, RateLimitBucket,
    INITIAL_UPLOAD_WRITE_MIN_INTERVAL, MAX_UPLOAD_WRITE_MIN_INTERVAL,
    UPLOAD_WRITE_IDLE_RESET_AFTER,
};
use super::*;
use crate::auth::{AuthError, AuthProvider};
use bytes::Bytes;
use reqwest::StatusCode;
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
async fn test_upload_session_part_retries_on_abrupt_connection_reset_and_reports_source_cause() {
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
        rate_limit_bucket_for_request(&post, &url("https://upload.box.com/api/2.0/files/content")),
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
    assert!(format_box_small_file_cap_note(0, false, Some(100_000), 0).is_none());
    assert!(format_box_small_file_cap_note(360, true, Some(100_000), 1).is_none());
    assert!(
        format_box_small_file_cap_note(360, true, Some(20 * 1024 * 1024), 0).is_none(),
        "high MB/s should not show small-file cap note"
    );
    let single_cap = format_box_small_file_cap_note(260, false, Some(120_000), 0).unwrap();
    assert!(single_cap.contains("file-count limit"));
    assert!(single_cap.contains("3.8 files/s"));
    let multi_cap = format_box_small_file_cap_note(600, true, Some(50_000), 0).unwrap();
    assert!(multi_cap.contains("shared with another machine"));
    assert!(multi_cap.contains("1.7 files/s"));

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

#[tokio::test]
async fn test_chunked_upload_parts_prevent_false_idle_reset_of_learned_pacing() {
    let server = MockServer::start().await;
    let auth = Arc::new(StaticTestAuth::new("tok", "tok"));
    let client = test_client(&server, auth);

    // Seed a learned multi-host pacing floor (500 ms = 2 files/s) whose last small-file POST
    // was 25 minutes ago, then upload a chunked part PUT.
    let now_secs = chrono::Utc::now().timestamp();
    assert!(client.restore_upload_write_pacing_snapshot(
        &UploadWritePacingSnapshot {
            learned_floor_ms: 500,
            min_interval_ms: 500,
            probe_backoff_mult: 2,
            saved_at_unix_secs: now_secs,
        },
        now_secs,
    ));
    {
        let mut guard = client.rate_limit_state.lock().unwrap();
        guard.last_upload_write_request_at = Some(
            tokio::time::Instant::now()
                .checked_sub(Duration::from_secs(1500))
                .unwrap_or_else(tokio::time::Instant::now),
        );
    }

    Mock::given(method("PUT"))
        .and(path("/api/2.0/files/upload_sessions/sess-keepalive"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "part": {
                "part_id": "p1",
                "offset": 0,
                "size": 4,
                "sha1": "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    client
        .upload_session_part(
            &format!(
                "{}/api/2.0/files/upload_sessions/sess-keepalive",
                server.uri()
            ),
            0,
            4,
            "qUqP5cyxm6YcTAhz05Hph5gvu9M=",
            Bytes::from_static(b"test"),
        )
        .await
        .expect("chunked part upload should succeed");

    // The chunked PUT must have refreshed the upload-activity clock so the learned 500 ms
    // multi-host floor survives and is NOT wiped when small-file uploads resume.
    {
        let mut guard = client.rate_limit_state.lock().unwrap();
        guard.next_upload_write_slot = None;
        let since_last = tokio::time::Instant::now()
            .saturating_duration_since(guard.last_upload_write_request_at.unwrap());
        assert!(
            since_last < Duration::from_secs(10),
            "chunked part PUT must refresh upload activity timestamp (got {since_last:?})"
        );
    }
    assert!(client.wait_for_upload_write_pacing_slot().await);
    let snap = client.telemetry_snapshot();
    assert_eq!(snap.upload_pacing_interval_ms, 500);
    assert!(snap.upload_pacing_multi_host);
}

#[tokio::test]
async fn test_two_host_pacing_rebalances_from_severe_asymmetry_without_starvation() {
    // Reproduce the real-world asymmetric lock-in (fast host at 350 ms vs starved host at 1000 ms)
    // through the full BoxApiClient state machine: probe rejections in contention must preserve
    // net AIMD progress on the starved host and cap deep-starvation backoff at 4x (2h) while
    // back-to-back 429s never compound off an already-inflated temporary min_interval.
    let fast = BoxApiClient::new(
        Arc::new(StaticTestAuth::new("tok", "tok")),
        BoxApiConfig::default(),
    )
    .unwrap();
    let slow = BoxApiClient::new(
        Arc::new(StaticTestAuth::new("tok", "tok")),
        BoxApiConfig::default(),
    )
    .unwrap();
    let now_secs = chrono::Utc::now().timestamp();
    assert!(fast.restore_upload_write_pacing_snapshot(
        &UploadWritePacingSnapshot {
            learned_floor_ms: 350,
            min_interval_ms: 350,
            probe_backoff_mult: 1,
            saved_at_unix_secs: now_secs,
        },
        now_secs,
    ));
    assert!(slow.restore_upload_write_pacing_snapshot(
        &UploadWritePacingSnapshot {
            learned_floor_ms: 1000,
            min_interval_ms: 1000,
            probe_backoff_mult: 4,
            saved_at_unix_secs: now_secs,
        },
        now_secs,
    ));

    // Simulate 15 quiet probe rounds where min_interval settles to learned_floor during each quiet
    // period and combined rate > 4.0 req/s triggers 429 on both hosts.
    for _ in 0..15 {
        for client in [&fast, &slow] {
            {
                let mut g = client.rate_limit_state.lock().unwrap();
                g.upload_write_cooldown_until = None;
                g.next_upload_write_slot = None;
                // Over > 4.5h of quiet continuous traffic, temporary min_interval relaxes down to
                // learned_floor well before the probe triggers.
                g.upload_write_min_interval = g.upload_write_learned_floor;
                let past = tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(17_000))
                    .unwrap_or_else(tokio::time::Instant::now);
                g.last_upload_write_429_at = Some(past);
                g.last_upload_write_floor_probe_at = Some(past);
                g.last_upload_write_relax_at = Some(past);
                g.last_upload_write_request_at = Some(tokio::time::Instant::now());
            }
            assert!(client.wait_for_upload_write_pacing_slot().await);
            // Let min_interval finish relaxing to the newly probed learned_floor as real traffic
            // does within a few minutes of a probe.
            let mut g = client.rate_limit_state.lock().unwrap();
            g.upload_write_min_interval = g.upload_write_learned_floor;
        }

        let fast_ms = fast.telemetry_snapshot().upload_pacing_interval_ms.max(1);
        let slow_ms = slow.telemetry_snapshot().upload_pacing_interval_ms.max(1);
        let combined = 1000.0 / (fast_ms as f64) + 1000.0 / (slow_ms as f64);
        if combined > 4.0 {
            for client in [&fast, &slow] {
                {
                    let mut g = client.rate_limit_state.lock().unwrap();
                    g.last_upload_write_step_up_at = Some(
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
        }
    }

    let (fast_floor, slow_floor, slow_backoff) = {
        let fg = fast.rate_limit_state.lock().unwrap();
        let sg = slow.rate_limit_state.lock().unwrap();
        (
            fg.upload_write_learned_floor.as_millis() as u64,
            sg.upload_write_learned_floor.as_millis() as u64,
            sg.upload_write_probe_backoff_mult,
        )
    };
    assert!(
        slow_floor < 650,
        "starved host must climb well off 1000 ms ceiling (got fast={fast_floor}ms slow={slow_floor}ms)"
    );
    assert!(
        fast_floor > 400,
        "dominant host must yield share above 400 ms (got fast={fast_floor}ms slow={slow_floor}ms)"
    );
    let ratio = (slow_floor.max(fast_floor) as f64) / (slow_floor.min(fast_floor).max(1) as f64);
    assert!(
        ratio < 1.30,
        "asymmetric hosts must rebalance cleanly toward fair share (got fast={fast_floor}ms slow={slow_floor}ms ratio={ratio:.2})"
    );
    if slow_floor > 600 {
        assert!(
            slow_backoff <= 4,
            "deeply starved host backoff must cap at 4x (2h), got {slow_backoff}"
        );
    }

    // Back-to-back 429s in contention must step cleanly from learned_floor (~+10%), NOT compound
    // off inflated min_interval (+24.5%/hit).
    let burst = BoxApiClient::new(
        Arc::new(StaticTestAuth::new("tok", "tok")),
        BoxApiConfig::default(),
    )
    .unwrap();
    assert!(burst.restore_upload_write_pacing_snapshot(
        &UploadWritePacingSnapshot {
            learned_floor_ms: 500,
            min_interval_ms: 500,
            probe_backoff_mult: 1,
            saved_at_unix_secs: now_secs,
        },
        now_secs,
    ));
    for _ in 0..3 {
        {
            let mut g = burst.rate_limit_state.lock().unwrap();
            g.last_upload_write_step_up_at = Some(
                tokio::time::Instant::now()
                    .checked_sub(Duration::from_secs(30))
                    .unwrap_or_else(tokio::time::Instant::now),
            );
        }
        burst.record_rate_limit_cooldown_in_bucket(
            RateLimitBucket::UploadWrite,
            Duration::from_millis(10),
            Some(12),
        );
    }
    let burst_floor = burst
        .rate_limit_state
        .lock()
        .unwrap()
        .upload_write_learned_floor
        .as_millis() as u64;
    assert!(
        (640..=680).contains(&burst_floor),
        "3 back-to-back contention 429s from 500 ms should step ~+10% each (~665 ms), not compound to >715 ms (got {burst_floor} ms)"
    );
}
