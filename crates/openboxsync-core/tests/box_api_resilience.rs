use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use bytes::Bytes;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{
    sanitize_multipart_filename, validate_box_item_name, BoxApiClient, BoxApiConfig, BoxApiError,
    UploadedPart, MAX_BOX_ITEM_NAME_CHARS,
};
use openboxsync_core::db::StateStore;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::reconciler::CancelSignal;
use openboxsync_core::transfers::{upload_file_smart, TransferConfig, UploadRequest};
use serde_json::json;
use sha1::{Digest as _, Sha1};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct TestBearerAuth {
    token: String,
}

impl TestBearerAuth {
    fn new(token: &str) -> Self {
        Self {
            token: token.to_string(),
        }
    }
}

#[async_trait]
impl AuthProvider for TestBearerAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearerAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok(self.token.clone())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok(self.token.clone())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn sha1_b64(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    BASE64.encode(h.finalize())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_shared_actor_429_cooldown_halts_eight_concurrent_workers_and_supports_cancel() {
    let server = MockServer::start().await;
    let during_cooldown_hits = Arc::new(AtomicUsize::new(0));
    let total_hits = Arc::new(AtomicUsize::new(0));
    let cooldown_window = Arc::new(std::sync::Mutex::new(None::<(Instant, Instant)>));

    struct RateLimitOnceResponder {
        total_hits: Arc<AtomicUsize>,
        during_cooldown_hits: Arc<AtomicUsize>,
        cooldown_window: Arc<std::sync::Mutex<Option<(Instant, Instant)>>>,
    }

    impl Respond for RateLimitOnceResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let now = Instant::now();
            let prev = self.total_hits.fetch_add(1, Ordering::SeqCst);
            if prev == 0 {
                let start = now + Duration::from_millis(80);
                let end = now + Duration::from_millis(920);
                *self.cooldown_window.lock().unwrap() = Some((start, end));
                return ResponseTemplate::new(429)
                    .insert_header("Retry-After", "1")
                    .insert_header("box-request-id", "req-429-first")
                    .set_body_json(json!({
                        "type": "error",
                        "status": 429,
                        "code": "rate_limit_exceeded",
                        "message": "Too many requests",
                        "request_id": "req-429-body"
                    }));
            }

            if let Some((start, end)) = *self.cooldown_window.lock().unwrap() {
                if now >= start && now < end {
                    self.during_cooldown_hits.fetch_add(1, Ordering::SeqCst);
                }
            }

            ResponseTemplate::new(200).set_body_json(json!({
                "type": "folder",
                "id": "10",
                "name": "Folder10",
                "etag": "1"
            }))
        }
    }

    Mock::given(method("GET"))
        .and(path("/2.0/folders/10"))
        .respond_with(RateLimitOnceResponder {
            total_hits: Arc::clone(&total_hits),
            during_cooldown_hits: Arc::clone(&during_cooldown_hits),
            cooldown_window: Arc::clone(&cooldown_window),
        })
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("super-secret-actor-token")),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 2,
            base_retry_delay: Duration::from_millis(25),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    // Trigger the initial 429 on worker 0 while 7 sibling workers launch 120ms later (inside the 1s cooldown).
    let started = Instant::now();
    let mut handles = Vec::new();
    for worker_idx in 0..8usize {
        let c = client.clone();
        handles.push(tokio::spawn(async move {
            if worker_idx > 0 {
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            c.get_folder_info("10").await.unwrap()
        }));
    }

    for h in handles {
        let entry = h.await.unwrap();
        assert_eq!(entry.id, "10");
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(950),
        "all 8 workers must honor the 1s shared Retry-After gate, elapsed={elapsed:?}"
    );
    assert_eq!(
        during_cooldown_hits.load(Ordering::SeqCst),
        0,
        "zero sibling requests may hit Box while the shared actor 429 cooldown is active"
    );

    let snap = client.telemetry_snapshot();
    assert_eq!(snap.rate_limited_total, 1);
    assert_eq!(snap.retries_total, 1);
    assert_eq!(snap.requests_total, 9);

    // Also verify `max_retries = 0` STILL records the shared cooldown AND `CancelSignal` aborts waits immediately.
    let no_retry_client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("super-secret-actor-token")),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(25),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    Mock::given(method("GET"))
        .and(path("/2.0/folders/429only"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "5")
                .set_body_string("throttled"),
        )
        .mount(&server)
        .await;
    let err = no_retry_client
        .get_folder_info("429only")
        .await
        .unwrap_err();
    assert!(matches!(err, BoxApiError::RateLimited { .. }));
    assert!(no_retry_client
        .active_rate_limit_cooldown_remaining()
        .is_some());

    let cancel = CancelSignal::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_trigger.cancel();
    });
    let wait_started = Instant::now();
    let completed = no_retry_client
        .wait_for_rate_limit_cooldown_cancellable(Some(&cancel))
        .await;
    assert!(!completed);
    assert!(wait_started.elapsed() < Duration::from_millis(500));
}

#[tokio::test]
async fn test_request_id_capture_from_json_and_headers_with_zero_token_leakage() {
    let server = MockServer::start().await;
    let secret = "secret-bearer-xyz-987654";
    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new(secret)),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    // 1. JSON body `request_id` takes precedence and formats cleanly with zero token leakage.
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-403"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("box-request-id", "hdr-fallback-id")
                .set_body_json(json!({
                    "type": "error",
                    "status": 403,
                    "code": "access_denied_insufficient_permissions",
                    "message": format!("Denied for token {secret}"),
                    "request_id": "json-req-id-001"
                })),
        )
        .mount(&server)
        .await;

    let err_json = client.get_file_info("f-403").await.unwrap_err();
    assert_eq!(err_json.request_id(), Some("json-req-id-001"));
    let rendered = err_json.to_string();
    assert!(rendered.contains("[request_id=json-req-id-001]"));
    assert!(!rendered.contains(secret));
    assert!(rendered.contains("[REDACTED]"));

    // 2. Non-JSON 502 / 404 falls back to `box-request-id` response header.
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-502"))
        .respond_with(
            ResponseTemplate::new(502)
                .insert_header("box-request-id", format!("gw-502-{secret}"))
                .set_body_string("Bad Gateway"),
        )
        .mount(&server)
        .await;

    let err_hdr = client.get_file_info("f-502").await.unwrap_err();
    assert_eq!(err_hdr.request_id(), Some("gw-502-[REDACTED]"));
    assert!(!err_hdr.to_string().contains(secret));

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-404"))
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("x-box-request-id", "nf-req-77")
                .set_body_string("Not Found"),
        )
        .mount(&server)
        .await;

    let err_nf = client.get_file_info("f-404").await.unwrap_err();
    assert_eq!(err_nf.request_id(), Some("nf-req-77"));
    assert!(err_nf.to_string().contains("[request_id=nf-req-77]"));
}

#[tokio::test]
async fn test_multipart_filename_sanitization_attributes_ordering_and_255_char_validation() {
    assert_eq!(
        sanitize_multipart_filename(" tricky\"quote\\slash\r\nדוח_2026.pdf"),
        " tricky_quote_slash____2026.pdf"
    );
    assert_eq!(sanitize_multipart_filename("..."), "upload.bin");

    // 255-character validation allows 255 Unicode chars (even > 255 UTF-8 bytes) and rejects 256+.
    let valid_hebrew_200 = "א".repeat(200);
    assert!(valid_hebrew_200.len() > 255);
    assert!(validate_box_item_name(&valid_hebrew_200).is_ok());

    let too_long_256 = "a".repeat(MAX_BOX_ITEM_NAME_CHARS + 1);
    let long_err = validate_box_item_name(&too_long_256).unwrap_err();
    assert!(long_err.is_non_retried_transfer_rejection());

    let server = MockServer::start().await;
    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok")),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    // Backslash is Box-forbidden and rejected pre-flight; verify both the sanitizer and pre-flight rejection.
    let backslash_name = "Draft \"Q4\" \\ Final — דוח.txt";
    let sanitized_backslash =
        openboxsync_core::box_api::sanitize_multipart_filename(backslash_name);
    assert!(
        !sanitized_backslash.contains('\\')
            && !sanitized_backslash.contains('"')
            && sanitized_backslash.is_ascii()
    );
    let backslash_err = client
        .upload_new_file("0", backslash_name, Bytes::from_static(b"x"), None)
        .await
        .expect_err("backslashes must be rejected pre-flight as Box-invalid");
    assert!(matches!(
        backslash_err,
        BoxApiError::Api {
            status: 400,
            code: Some(ref c),
            ..
        } if c == "item_name_invalid"
    ));

    let tricky_name = "Draft \"Q4\" ; Final — דוח.txt";
    let payload = b"exact-utf8-multipart-test";
    let payload_sha1 = sha1_hex(payload);

    struct MultipartInspector {
        expected_name: String,
        expected_sha1: String,
    }

    impl Respond for MultipartInspector {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let body_str = String::from_utf8_lossy(&req.body);
            let attrs_pos = body_str
                .find("name=\"attributes\"")
                .expect("multipart must include attributes part");
            let file_pos = body_str
                .find("name=\"file\"")
                .expect("multipart must include file part");
            assert!(
                attrs_pos < file_pos,
                "Box requires `attributes` part strictly before `file` part"
            );

            // Extract Content-Disposition header line for `file` part: must contain zero unescaped quotes/backslashes/non-ASCII.
            let file_section = &body_str[file_pos..];
            let header_line = file_section.lines().next().unwrap_or_default();
            assert!(
                !header_line.contains('\\') && header_line.is_ascii(),
                "Content-Disposition filename must be pure unescaped ASCII, got: {header_line}"
            );

            // Meanwhile the JSON `attributes` body must preserve the exact UTF-8 name!
            assert!(
                body_str.contains(&serde_json::to_string(&self.expected_name).unwrap()),
                "JSON attributes must preserve exact UTF-8 filename"
            );

            ResponseTemplate::new(201).set_body_json(json!({
                "entries": [{
                    "id": "f-tricky-1",
                    "type": "file",
                    "name": self.expected_name,
                    "size": 25,
                    "sha1": self.expected_sha1,
                    "etag": "1"
                }]
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(MultipartInspector {
            expected_name: tricky_name.to_string(),
            expected_sha1: payload_sha1,
        })
        .expect(1)
        .mount(&server)
        .await;

    let uploaded = client
        .upload_new_file("0", tricky_name, Bytes::from_static(payload), None)
        .await
        .unwrap();
    assert_eq!(uploaded.id, "f-tricky-1");
    assert_eq!(uploaded.name, tricky_name);
}

#[tokio::test]
async fn test_ambiguous_write_reconciliation_prevents_duplicates_across_folder_file_and_session_commit(
) {
    let server = MockServer::start().await;
    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok")),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 1,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_millis(150),
        },
    )
    .unwrap();

    // 1. `create_folder`: Attempt 1 returns 502 after creating folder server-side; Attempt 2 gets 409 item_name_in_use -> reconciled cleanly!
    let folder_attempts = Arc::new(AtomicUsize::new(0));
    struct AmbiguousFolderCreate(Arc<AtomicUsize>);
    impl Respond for AmbiguousFolderCreate {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(502).set_body_string("Bad Gateway after commit")
            } else {
                ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item with the same name already exists",
                    "context_info": {
                        "conflicts": { "id": "fld-reconciled", "type": "folder", "name": "NewLabData" }
                    }
                }))
            }
        }
    }
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(AmbiguousFolderCreate(Arc::clone(&folder_attempts)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-reconciled"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "fld-reconciled",
            "type": "folder",
            "name": "NewLabData",
            "etag": "1",
            "parent": { "id": "0", "type": "folder", "name": "All Files" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let created_fld = client.create_folder("0", "NewLabData").await.unwrap();
    assert_eq!(created_fld.id, "fld-reconciled");

    // 2. `upload_new_file`: Attempt 1 times out (server committed file); Attempt 2 gets 409 -> reconciled by exact SHA-1 & size!
    let file_bytes = b"committed-behind-timeout-bytes";
    let file_sha1 = sha1_hex(file_bytes);
    let upload_attempts = Arc::new(AtomicUsize::new(0));
    struct AmbiguousFileUpload(Arc<AtomicUsize>);
    impl Respond for AmbiguousFileUpload {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(201).set_delay(Duration::from_millis(350))
            } else {
                ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item with the same name already exists",
                    "context_info": {
                        "conflicts": [{ "id": "file-reconciled-9", "type": "file", "name": "experiment.csv" }]
                    }
                }))
            }
        }
    }
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(AmbiguousFileUpload(Arc::clone(&upload_attempts)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-reconciled-9"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "file-reconciled-9",
            "type": "file",
            "name": "experiment.csv",
            "size": file_bytes.len(),
            "sha1": file_sha1,
            "etag": "1"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let reconciled_file = client
        .upload_new_file("0", "experiment.csv", Bytes::from_static(file_bytes), None)
        .await
        .unwrap();
    assert_eq!(reconciled_file.id, "file-reconciled-9");

    // 3. `upload_file_smart` chunked `commit_upload_session`: commit returns 502 then 404 (session already consumed & committed on Box) -> reconciled cleanly via parent folder lookup!
    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("state"));
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    let sync_dir = tmp.path().join("BoxSync");
    fs::create_dir_all(&sync_dir).unwrap();
    let mounts = openboxsync_core::startup::MountTable::from_mount_points(["/"]);
    let root = openboxsync_core::startup::initialize_sync_root(
        &store,
        &mounts,
        "folder-dest",
        "BoxSync",
        openboxsync_core::db::SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    let big_bytes = vec![0x42u8; 64 * 1024];
    let big_sha1_hex = sha1_hex(&big_bytes);
    let big_sha1_b64 = sha1_b64(&big_bytes);
    let local_big = sync_dir.join("big_archive.bin");
    fs::write(&local_big, &big_bytes).unwrap();

    let base = server.uri();
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "sess-ambig-1",
            "part_size": 65536,
            "total_parts": 1,
            "session_expires_at": "2099-01-01T00:00:00Z",
            "session_endpoints": {
                "upload_part": format!("{base}/api/2.0/files/upload_sessions/sess-ambig-1"),
                "commit": format!("{base}/api/2.0/files/upload_sessions/sess-ambig-1/commit"),
                "abort": format!("{base}/api/2.0/files/upload_sessions/sess-ambig-1")
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/2.0/files/upload_sessions/sess-ambig-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "part": {
                "part_id": "P1",
                "offset": 0,
                "size": big_bytes.len(),
                "sha1": big_sha1_hex
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let commit_attempts = Arc::new(AtomicUsize::new(0));
    struct AmbiguousSessionCommit(Arc<AtomicUsize>);
    impl Respond for AmbiguousSessionCommit {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(503).set_body_string("Service Unavailable after commit")
            } else {
                ResponseTemplate::new(404).set_body_string("upload_session_not_found")
            }
        }
    }
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions/sess-ambig-1/commit"))
        .respond_with(AmbiguousSessionCommit(Arc::clone(&commit_attempts)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder-dest/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{
                "id": "file-chunked-committed",
                "type": "file",
                "name": "big_archive.bin",
                "size": big_bytes.len(),
                "sha1": big_sha1_hex,
                "etag": "2"
            }],
            "total_count": 1,
            "offset": 0,
            "limit": 1000
        })))
        .expect(1)
        .mount(&server)
        .await;

    let outcome = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "big_archive.bin",
            parent_folder_id: "folder-dest",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &local_big,
            content_modified_at: None,
        },
        &TransferConfig {
            chunked_threshold_bytes: 32 * 1024,
            hash_buffer_bytes: 16 * 1024,
            part_upload_concurrency: 1,
            enable_delta_plan: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.entry.id, "file-chunked-committed");
    assert!(outcome.used_chunked);

    // Also test direct `commit_upload_session` reconciling 409 conflict after 502.
    let commit_409_attempts = Arc::new(AtomicUsize::new(0));
    struct AmbiguousCommit409(Arc<AtomicUsize>);
    impl Respond for AmbiguousCommit409 {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(502).set_body_string("Bad Gateway")
            } else {
                ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Conflict",
                    "context_info": {
                        "conflicts": [{ "id": "file-chunked-committed", "type": "file", "name": "big_archive.bin" }]
                    }
                }))
            }
        }
    }
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions/sess-ambig-2/commit"))
        .respond_with(AmbiguousCommit409(Arc::clone(&commit_409_attempts)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-chunked-committed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "file-chunked-committed",
            "type": "file",
            "name": "big_archive.bin",
            "size": big_bytes.len(),
            "sha1": big_sha1_hex,
            "etag": "2"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let direct_committed = client
        .commit_upload_session(
            &format!("{base}/api/2.0/files/upload_sessions/sess-ambig-2/commit"),
            &[UploadedPart {
                part_id: "P1".to_string(),
                offset: 0,
                size: big_bytes.len() as u64,
                sha1: Some(big_sha1_hex),
                sha512: None,
            }],
            &big_sha1_b64,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(direct_committed.id, "file-chunked-committed");
}

#[tokio::test]
async fn test_upload_file_version_ambiguous_502_then_412_reconciliation_and_url_redaction() {
    use openboxsync_core::box_api::sanitize_url_for_diagnostics;

    // Capability `/d/` and `boxcloud.com` / S3 presigned URLs must never leak tokens or paths.
    assert_eq!(
        sanitize_url_for_diagnostics(
            &reqwest::Url::parse(
                "https://dl.boxcloud.com/d/1/secret-cap-token-xyz/download?access_token=abc"
            )
            .unwrap()
        ),
        "https://dl.boxcloud.com/[redacted-download-path]"
    );
    assert_eq!(
        sanitize_url_for_diagnostics(
            &reqwest::Url::parse("https://api.box.com/d/1/secret-cap-token-xyz/content").unwrap()
        ),
        "https://api.box.com/[redacted-download-path]"
    );

    let server = MockServer::start().await;
    let payload = b"updated-version-payload-after-502";
    let payload_sha1 = sha1_hex(payload);

    // Simulate first `POST /api/2.0/files/f-ver-1/content` succeeding on Box behind a 502 gateway
    // drop, so the retry with `If-Match: 1` receives `412 Precondition Failed` and reconciles via
    // `GET /2.0/files/f-ver-1` verifying both `size` and `sha1`!
    let ver_attempts = Arc::new(AtomicUsize::new(0));
    struct AmbiguousVersionUpload(Arc<AtomicUsize>);
    impl Respond for AmbiguousVersionUpload {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(502).set_body_string("Bad Gateway")
            } else {
                ResponseTemplate::new(412).set_body_json(json!({
                    "type": "error",
                    "status": 412,
                    "code": "precondition_failed",
                    "message": "The resource has been modified"
                }))
            }
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-ver-1/content"))
        .respond_with(AmbiguousVersionUpload(Arc::clone(&ver_attempts)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ver-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "f-ver-1",
            "type": "file",
            "name": "spec.md",
            "size": payload.len(),
            "sha1": payload_sha1,
            "etag": "2"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Also verify `Retry-After: 0` on 429 falls back to `base_retry_delay` rather than 0ms spin.
    let rl_attempts = Arc::new(AtomicUsize::new(0));
    struct ZeroRetryAfter429(Arc<AtomicUsize>);
    impl Respond for ZeroRetryAfter429 {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "0")
                    .set_body_string("Too Many Requests")
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "f-rl-ok",
                    "type": "file",
                    "name": "ok.txt",
                    "size": 2,
                    "etag": "1"
                }))
            }
        }
    }
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-rl-ok"))
        .respond_with(ZeroRetryAfter429(Arc::clone(&rl_attempts)))
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok")),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 2,
            base_retry_delay: Duration::from_millis(35),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    let reconciled = client
        .upload_file_version(
            "f-ver-1",
            "spec.md",
            bytes::Bytes::from_static(payload),
            None,
            Some("1"),
        )
        .await
        .unwrap();
    assert_eq!(reconciled.id, "f-ver-1");
    assert_eq!(reconciled.etag.as_deref(), Some("2"));

    let t0 = std::time::Instant::now();
    let rl_entry = client.get_file_info("f-rl-ok").await.unwrap();
    assert_eq!(rl_entry.id, "f-rl-ok");
    assert!(
        t0.elapsed() >= Duration::from_millis(25),
        "Retry-After: 0 must fall back to non-zero base_retry_delay"
    );
}
