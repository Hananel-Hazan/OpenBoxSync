use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use bytes::Bytes;
use openboxsync_core::box_api::{
    sanitize_multipart_filename, validate_box_item_name, BoxApiClient, BoxApiConfig, BoxApiError,
    UploadedPart, MAX_BOX_ITEM_NAME_CHARS,
};
use openboxsync_core::db::StateStore;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::reconciler::CancelSignal;
use openboxsync_core::transfers::{upload_file_smart, TransferConfig, UploadRequest};
use openboxsync_test_support::{sha1_hex, StaticAuthProvider};
use serde_json::json;
use sha1::{Digest as _, Sha1};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

type TestBearerAuth = StaticAuthProvider;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_idempotent_get_retries_on_mid_json_tcp_drop_and_post_does_not() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let get_cl_attempts = Arc::new(AtomicUsize::new(0));
    let get_eof_attempts = Arc::new(AtomicUsize::new(0));
    let post_attempts = Arc::new(AtomicUsize::new(0));
    let reconcile_list_hits = Arc::new(AtomicUsize::new(0));

    let cl_ctr = Arc::clone(&get_cl_attempts);
    let eof_ctr = Arc::clone(&get_eof_attempts);
    let post_ctr = Arc::clone(&post_attempts);
    let list_ctr = Arc::clone(&reconcile_list_hits);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cl_ctr = Arc::clone(&cl_ctr);
            let eof_ctr = Arc::clone(&eof_ctr);
            let post_ctr = Arc::clone(&post_ctr);
            let list_ctr = Arc::clone(&list_ctr);
            tokio::spawn(async move {
                let mut req_buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 512];
                loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() > 16 * 1024 {
                        break;
                    }
                }
                let req_text = String::from_utf8_lossy(&req_buf);
                let first_line = req_text.lines().next().unwrap_or("");

                if first_line.starts_with("GET /2.0/files/f-drop-cl") {
                    let attempt = cl_ctr.fetch_add(1, Ordering::SeqCst);
                    if attempt == 0 {
                        // Advertise 120 bytes, write partial JSON, and sever TCP mid-body.
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 120\r\nConnection: close\r\n\r\n{\"id\":\"f-drop-cl\",\"type\":\"file\",\"name\":\"par",
                            )
                            .await;
                    } else {
                        let body = r#"{"id":"f-drop-cl","type":"file","name":"recovered-cl.txt","size":12,"etag":"1"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                } else if first_line.starts_with("GET /2.0/files/f-drop-eof") {
                    let attempt = eof_ctr.fetch_add(1, Ordering::SeqCst);
                    if attempt == 0 {
                        // Close without Content-Length mid-JSON so body read ends cleanly on EOF
                        // and `serde_json` reports an EOF truncation error.
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"id\":\"f-drop-eof\",\"type\":\"file\",\"name\":\"tru",
                            )
                            .await;
                    } else {
                        let body = r#"{"id":"f-drop-eof","type":"file","name":"recovered-eof.txt","size":9,"etag":"2"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                } else if first_line.starts_with("POST /2.0/folders") {
                    post_ctr.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 120\r\nConnection: close\r\n\r\n{\"id\":\"dir-1\",\"type\":\"folder\",\"na",
                        )
                        .await;
                } else if first_line.starts_with("GET /2.0/folders/0/items") {
                    list_ctr.fetch_add(1, Ordering::SeqCst);
                    let body = r#"{"entries":[]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let base_url = format!("http://{addr}");
    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok-drop")),
        BoxApiConfig {
            api_base_url: base_url.clone(),
            upload_base_url: base_url,
            max_retries: 2,
            base_retry_delay: Duration::from_millis(15),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    let cl_entry = client.get_file_info("f-drop-cl").await.unwrap();
    assert_eq!(cl_entry.id, "f-drop-cl");
    assert_eq!(cl_entry.name, "recovered-cl.txt");
    assert_eq!(get_cl_attempts.load(Ordering::SeqCst), 2);

    let eof_entry = client.get_file_info("f-drop-eof").await.unwrap();
    assert_eq!(eof_entry.id, "f-drop-eof");
    assert_eq!(eof_entry.name, "recovered-eof.txt");
    assert_eq!(get_eof_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(client.telemetry_snapshot().retries_total, 2);

    // Non-idempotent POST must NOT retry on a mid-JSON TCP drop (would risk duplicate creation),
    // and must mark `ambiguous_write_tracker` so reconciliation checks the parent folder once.
    let post_err = client
        .create_folder("0", "DoNotDuplicateFolder")
        .await
        .expect_err("truncated POST response must fail without retrying");
    assert!(
        matches!(post_err, BoxApiError::Http(_) | BoxApiError::Json(_)),
        "expected transport/JSON error on truncated POST, got: {post_err:?}"
    );
    assert_eq!(
        post_attempts.load(Ordering::SeqCst),
        1,
        "non-idempotent POST must not retry on mid-JSON body read drop"
    );
    assert_eq!(
        reconcile_list_hits.load(Ordering::SeqCst),
        1,
        "truncated POST response must trigger ambiguous-write reconciliation lookup"
    );
    assert_eq!(client.telemetry_snapshot().retries_total, 2);

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_response_body_caps_reject_oversized_json_and_bound_error_bodies() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let big_cl_attempts = Arc::new(AtomicUsize::new(0));
    let big_chunked_attempts = Arc::new(AtomicUsize::new(0));
    let cl_ctr = Arc::clone(&big_cl_attempts);
    let chunked_ctr = Arc::clone(&big_chunked_attempts);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cl_ctr = Arc::clone(&cl_ctr);
            let chunked_ctr = Arc::clone(&chunked_ctr);
            tokio::spawn(async move {
                let mut req_buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 512];
                loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() > 16 * 1024 {
                        break;
                    }
                }
                let req_text = String::from_utf8_lossy(&req_buf);
                let first_line = req_text.lines().next().unwrap_or("");

                if first_line.starts_with("GET /2.0/files/f-big-cl") {
                    cl_ctr.fetch_add(1, Ordering::SeqCst);
                    let pad = "a".repeat(300);
                    let body = format!(r#"{{"id":"f-big-cl","type":"file","name":"{pad}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /2.0/files/f-big-chunked") {
                    chunked_ctr.fetch_add(1, Ordering::SeqCst);
                    let chunk1 = format!(
                        r#"{{"id":"f-big-chunked","type":"file","name":"{}"#,
                        "b".repeat(60)
                    );
                    let chunk2 = format!(r#"{}"}}"#, "c".repeat(120));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                        chunk1.len(),
                        chunk1,
                        chunk2.len(),
                        chunk2
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /2.0/files/f-big-err") {
                    let huge_err = "E".repeat(4096);
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge_err}",
                        huge_err.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let base_url = format!("http://{addr}");
    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok-cap")),
        BoxApiConfig {
            api_base_url: base_url.clone(),
            upload_base_url: base_url,
            max_retries: 2,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap()
    .with_max_json_response_bytes(128)
    .with_max_error_body_bytes(64);

    // 1. Oversized Content-Length JSON response rejected upfront without retrying.
    let err_cl = client
        .get_file_info("f-big-cl")
        .await
        .expect_err("oversized Content-Length JSON must be rejected");
    match &err_cl {
        BoxApiError::Http(msg) => assert!(
            msg.contains("maximum allowed size"),
            "expected size-cap error message, got: {msg}"
        ),
        other => panic!("expected BoxApiError::Http size-cap error, got: {other:?}"),
    }
    assert_eq!(
        big_cl_attempts.load(Ordering::SeqCst),
        1,
        "size-cap rejection is permanent and must not be retried"
    );

    // 2. Oversized chunked JSON response without Content-Length rejected while streaming.
    let err_chunked = client
        .get_file_info("f-big-chunked")
        .await
        .expect_err("oversized chunked JSON must be rejected without OOM");
    match &err_chunked {
        BoxApiError::Http(msg) => assert!(
            msg.contains("maximum allowed size"),
            "expected size-cap error message, got: {msg}"
        ),
        other => panic!("expected BoxApiError::Http size-cap error, got: {other:?}"),
    }
    assert_eq!(
        big_chunked_attempts.load(Ordering::SeqCst),
        1,
        "chunked size-cap rejection is permanent and must not be retried"
    );

    // 3. Oversized error response body is cleanly truncated at `max_error_body_bytes`.
    let err_body = client
        .get_file_info("f-big-err")
        .await
        .expect_err("400 error must return BoxApiError::Api");
    match err_body {
        BoxApiError::Api {
            status, message, ..
        } => {
            assert_eq!(status, 400);
            assert!(
                !message.is_empty() && message.len() <= 64,
                "error body must be bounded to <= 64 bytes, got {} bytes",
                message.len()
            );
        }
        other => panic!("expected BoxApiError::Api(400), got: {other:?}"),
    }

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cached_cdn_redirect_honors_shutdown_cancel_and_429_cooldown() {
    let server = MockServer::start().await;
    let cdn_url = format!("{}/cdn/signed/f-cdn", server.uri());

    let api_hits = Arc::new(AtomicUsize::new(0));
    let cdn_hits = Arc::new(AtomicUsize::new(0));
    // 0 = 206 fast, 1 = 206 slow (5s delay), 2 = 429 Retry-After: 1 (auto-flips back to 0)
    let cdn_mode = Arc::new(AtomicUsize::new(0));

    struct RedirectResponder {
        api_hits: Arc<AtomicUsize>,
        location: String,
    }
    impl Respond for RedirectResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.api_hits.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(302).insert_header("Location", self.location.as_str())
        }
    }

    struct CdnResponder {
        cdn_hits: Arc<AtomicUsize>,
        mode: Arc<AtomicUsize>,
    }
    impl Respond for CdnResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.cdn_hits.fetch_add(1, Ordering::SeqCst);
            match self.mode.load(Ordering::SeqCst) {
                1 => ResponseTemplate::new(206)
                    .set_delay(Duration::from_secs(5))
                    .set_body_bytes(b"slow-cdn".as_slice()),
                2 => {
                    self.mode.store(0, Ordering::SeqCst);
                    ResponseTemplate::new(429)
                        .insert_header("Retry-After", "1")
                        .set_body_string("CDN rate limit")
                }
                _ => ResponseTemplate::new(206).set_body_bytes(b"01234567".as_slice()),
            }
        }
    }

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-cdn/content"))
        .respond_with(RedirectResponder {
            api_hits: Arc::clone(&api_hits),
            location: cdn_url,
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/cdn/signed/f-cdn"))
        .respond_with(CdnResponder {
            cdn_hits: Arc::clone(&cdn_hits),
            mode: Arc::clone(&cdn_mode),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-trigger-429"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "3")
                .set_body_string("Too Many Requests"),
        )
        .mount(&server)
        .await;

    let cancel = CancelSignal::new();
    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok-cdn")),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 2,
            base_retry_delay: Duration::from_millis(20),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap()
    .with_shutdown_cancel(cancel.clone());

    // 1. Prime redirect cache via API 302 -> CDN 206, then verify second range hits CDN directly.
    let r1 = client
        .download_file_byte_range("f-cdn", 0, 7, Some("etag-1"))
        .await
        .unwrap();
    assert_eq!(r1.bytes().await.unwrap().as_ref(), b"01234567");
    assert_eq!(api_hits.load(Ordering::SeqCst), 1);
    assert_eq!(cdn_hits.load(Ordering::SeqCst), 1);

    let r2 = client
        .download_file_byte_range("f-cdn", 8, 15, Some("etag-1"))
        .await
        .unwrap();
    assert_eq!(r2.bytes().await.unwrap().as_ref(), b"01234567");
    assert_eq!(
        api_hits.load(Ordering::SeqCst),
        1,
        "cached CDN redirect must bypass api.box.com"
    );
    assert_eq!(cdn_hits.load(Ordering::SeqCst), 2);

    // 2. Cached CDN returning 429 records account-wide cooldown, evicts cache, waits cooldown,
    // and succeeds cleanly via fallback.
    cdn_mode.store(2, Ordering::SeqCst);
    let t_429 = Instant::now();
    let r3 = client
        .download_file_byte_range("f-cdn", 16, 23, Some("etag-1"))
        .await
        .unwrap();
    assert_eq!(r3.bytes().await.unwrap().as_ref(), b"01234567");
    assert!(
        t_429.elapsed() >= Duration::from_millis(850),
        "fallback after cached CDN 429 must honor recorded Retry-After cooldown (elapsed {:?})",
        t_429.elapsed()
    );
    assert_eq!(client.telemetry_snapshot().rate_limited_total, 1);
    assert_eq!(api_hits.load(Ordering::SeqCst), 2);
    assert_eq!(cdn_hits.load(Ordering::SeqCst), 4);

    // 3. Mid-flight shutdown_cancel aborts slow cached CDN GET promptly.
    cdn_mode.store(1, Ordering::SeqCst);
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_trigger.cancel();
    });
    let t_cancel = Instant::now();
    let err_inflight = client
        .download_file_byte_range("f-cdn", 24, 31, Some("etag-1"))
        .await
        .expect_err("slow cached CDN GET must unwind on shutdown_cancel");
    assert!(
        matches!(err_inflight, BoxApiError::Cancelled),
        "expected Cancelled, got: {err_inflight:?}"
    );
    assert!(
        t_cancel.elapsed() < Duration::from_secs(1),
        "mid-flight cached CDN cancel must unwind immediately, took {:?}",
        t_cancel.elapsed()
    );

    // 4. Pre-cancelled client fails immediately without touching CDN or API.
    let api_before = api_hits.load(Ordering::SeqCst);
    let cdn_before = cdn_hits.load(Ordering::SeqCst);
    let err_pre = client
        .download_file_byte_range("f-cdn", 32, 39, Some("etag-1"))
        .await
        .expect_err("pre-cancelled cached CDN GET must fail immediately");
    assert!(matches!(err_pre, BoxApiError::Cancelled));
    assert_eq!(api_hits.load(Ordering::SeqCst), api_before);
    assert_eq!(cdn_hits.load(Ordering::SeqCst), cdn_before);

    // 5. Existing account-wide 429 cooldown blocks cached CDN GET and respects cancel during wait.
    cdn_mode.store(0, Ordering::SeqCst);
    let cancel2 = CancelSignal::new();
    let client2 = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok-cdn-2")),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(20),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap()
    .with_shutdown_cancel(cancel2.clone());

    let prime = client2
        .download_file_byte_range("f-cdn", 0, 7, Some("etag-2"))
        .await
        .unwrap();
    assert_eq!(prime.bytes().await.unwrap().as_ref(), b"01234567");

    // Record a 3-second general 429 cooldown without retrying.
    let rl_err = client2
        .get_file_info("f-trigger-429")
        .await
        .expect_err("expected 429 rate-limited response");
    assert!(matches!(rl_err, BoxApiError::RateLimited { .. }));

    let cdn_before_wait = cdn_hits.load(Ordering::SeqCst);
    let cancel2_trigger = cancel2.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel2_trigger.cancel();
    });
    let t_wait = Instant::now();
    let err_wait = client2
        .download_file_byte_range("f-cdn", 8, 15, Some("etag-2"))
        .await
        .expect_err("cached CDN GET must wait on active 429 cooldown and honor cancel");
    assert!(matches!(err_wait, BoxApiError::Cancelled));
    assert!(t_wait.elapsed() < Duration::from_millis(800));
    assert_eq!(
        cdn_hits.load(Ordering::SeqCst),
        cdn_before_wait,
        "cached CDN GET must not fire while an account-wide 429 cooldown is active"
    );
}

#[test]
fn test_ring_sha256_matches_nist_vectors_across_migrated_helpers() {
    use openboxsync_core::alerts::{
        compute_alert_fingerprint, AlertEmailConfig, AlertTransportConfig, SendmailConfig,
        WeeklyReportSchedule,
    };
    use openboxsync_core::disk_health::hash_disk_id;
    use openboxsync_core::platform::windows_pipe_name_for_path;
    use openboxsync_core::safe_namemap::sha256_name_tag;
    use openboxsync_core::split_backup::{split_folder_name_for, SPLIT_BACKUP_FOLDER_SUFFIX};
    use openboxsync_core::updater::sha256_hex;
    use std::path::Path;

    // 1. NIST FIPS 180-4 SHA-256 and SHA-512 known-answer vectors.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex::encode(ring::digest::digest(&ring::digest::SHA512, b"abc").as_ref()),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    // 2. safe_namemap::sha256_name_tag uses first 8 lowercase hex chars of SHA-256.
    assert_eq!(sha256_name_tag("abc"), "ba7816bf");

    // 3. split_backup::split_folder_name_for truncates >255-char names with SHA-256 8-hex tag.
    let long_name = "x".repeat(260);
    let split_dir = split_folder_name_for(&long_name);
    let expected_tag = &sha256_hex(long_name.as_bytes())[..8];
    assert!(split_dir.ends_with(&format!("-{expected_tag}{SPLIT_BACKUP_FOLDER_SUFFIX}")));
    assert!(split_dir.chars().count() <= 255);

    // 4. disk_health::hash_disk_id uses `disk-<first-16-hex>` of SHA-256("openboxsync-disk-id-v1:<id>").
    let expected_disk_hex = sha256_hex(b"openboxsync-disk-id-v1:S4EMNX0N123456");
    assert_eq!(
        hash_disk_id("  S4EMNX0N123456 "),
        format!("disk-{}", &expected_disk_hex[..16])
    );

    // 5. alerts::compute_alert_fingerprint hashes length-prefixed parts via SHA-256.
    let mut expected_fp_input = Vec::new();
    for part in ["disk_failing", "disk-1"] {
        expected_fp_input.extend_from_slice(&(part.len() as u64).to_le_bytes());
        expected_fp_input.extend_from_slice(part.as_bytes());
    }
    assert_eq!(
        compute_alert_fingerprint(&["disk_failing".to_string(), "disk-1".to_string()]),
        sha256_hex(&expected_fp_input)
    );

    // 6. platform::windows_pipe_name_for_path produces deterministic SHA-256 pipe suffix.
    let pipe = windows_pipe_name_for_path(Path::new("/nonexistent/openboxsync/run.sock"));
    let pipe_suffix = pipe
        .strip_prefix(r"\\.\pipe\openboxsync-")
        .expect("pipe name must carry openboxsync prefix");
    assert_eq!(pipe_suffix.len(), 24);
    assert!(pipe_suffix.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(
        pipe,
        windows_pipe_name_for_path(Path::new("/nonexistent/openboxsync/./run.sock"))
    );

    // 7. alerts::AlertEmailConfig::transport_fingerprint produces 64-hex SHA-256 digest.
    let cfg = AlertEmailConfig {
        enabled: true,
        recipients: vec!["ops@example.test".to_string()],
        from_address: "alerts@example.test".to_string(),
        from_name: None,
        transport: AlertTransportConfig::Sendmail(SendmailConfig {
            binary_path: Some("/usr/sbin/sendmail".to_string()),
        }),
        reminder_interval_secs: 86_400,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: WeeklyReportSchedule::default(),
        verified: false,
        verified_at: None,
        verified_transport_fingerprint: None,
        recipient_verifications: std::collections::BTreeMap::new(),
        pending_challenges: std::collections::BTreeMap::new(),
    };
    let tfp = cfg.transport_fingerprint();
    assert_eq!(tfp.len(), 64);
    assert!(tfp.chars().all(|c| c.is_ascii_hexdigit()));
    let mut expected_tfp_input = Vec::new();
    expected_tfp_input.extend_from_slice(b"openboxsync-alert-fp-v1\0");
    expected_tfp_input.extend_from_slice(b"alerts@example.test\0");
    expected_tfp_input.extend_from_slice(b"ops@example.test,\0");
    expected_tfp_input.extend_from_slice(b"sendmail\0/usr/sbin/sendmail");
    assert_eq!(tfp, sha256_hex(&expected_tfp_input));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_chunked_mid_json_tcp_truncation_and_malformed_binary_bodies() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let chunked_get_attempts = Arc::new(AtomicUsize::new(0));
    let chunked_post_attempts = Arc::new(AtomicUsize::new(0));
    let binary_json_attempts = Arc::new(AtomicUsize::new(0));
    let syntax_err_attempts = Arc::new(AtomicUsize::new(0));

    let cg = Arc::clone(&chunked_get_attempts);
    let cp = Arc::clone(&chunked_post_attempts);
    let bj = Arc::clone(&binary_json_attempts);
    let se = Arc::clone(&syntax_err_attempts);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cg = Arc::clone(&cg);
            let cp = Arc::clone(&cp);
            let bj = Arc::clone(&bj);
            let se = Arc::clone(&se);
            tokio::spawn(async move {
                let mut req_buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 512];
                loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() > 16 * 1024 {
                        break;
                    }
                }
                let req_text = String::from_utf8_lossy(&req_buf);
                let first_line = req_text.lines().next().unwrap_or("");

                if first_line.starts_with("GET /2.0/files/f-chunk-drop") {
                    let n = cg.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        // Send a partial HTTP/1.1 chunked JSON body with NO terminating `0\r\n\r\n`
                        // and sever the TCP connection mid-chunk.
                        let partial = r#"{"id":"f-chunk-drop","type":"file""#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}",
                            partial.len() + 32,
                            partial
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let body = r#"{"id":"f-chunk-drop","type":"file","name":"chunk-ok.txt","size":5,"etag":"1"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                } else if first_line.starts_with("POST /2.0/folders") {
                    cp.fetch_add(1, Ordering::SeqCst);
                    // Partial chunked JSON response on non-idempotent POST.
                    let partial = r#"{"id":"dir-chunk","type":"folder""#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}",
                        partial.len() + 40,
                        partial
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /2.0/folders/0/items") {
                    let body = r#"{"entries":[]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /2.0/files/f-bin-200") {
                    bj.fetch_add(1, Ordering::SeqCst);
                    let mut raw = Vec::new();
                    let payload: &[u8] =
                        &[0xFF, 0xFE, 0x00, 0x80, 0xC0, 0xAF, b'{', 0xED, 0xA0, 0x80];
                    raw.extend_from_slice(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        )
                        .as_bytes(),
                    );
                    raw.extend_from_slice(payload);
                    let _ = stream.write_all(&raw).await;
                } else if first_line.starts_with("GET /2.0/files/f-bad-syntax") {
                    se.fetch_add(1, Ordering::SeqCst);
                    let body = r#"{"id":"f-bad-syntax","type":"file","broken":[}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /2.0/files/f-bin-err") {
                    let mut payload = vec![0xFFu8; 2048];
                    payload[0] = b'B';
                    payload[1] = 0xC3; // truncated 2-byte UTF-8 sequence boundary
                    let mut raw = Vec::new();
                    raw.extend_from_slice(
                        format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        )
                        .as_bytes(),
                    );
                    raw.extend_from_slice(&payload);
                    let _ = stream.write_all(&raw).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let base_url = format!("http://{addr}");
    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok-malformed")),
        BoxApiConfig {
            api_base_url: base_url.clone(),
            upload_base_url: base_url,
            max_retries: 2,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap()
    .with_max_error_body_bytes(64);

    // 1. Chunked mid-JSON TCP drop on idempotent GET retries and recovers.
    let recovered = client.get_file_info("f-chunk-drop").await.unwrap();
    assert_eq!(recovered.id, "f-chunk-drop");
    assert_eq!(recovered.name, "chunk-ok.txt");
    assert_eq!(chunked_get_attempts.load(Ordering::SeqCst), 2);

    // 2. Chunked mid-JSON TCP drop on non-idempotent POST does NOT retry.
    let post_err = client
        .create_folder("0", "ChunkedNoRetry")
        .await
        .expect_err("truncated chunked POST must fail without retrying");
    assert!(matches!(
        post_err,
        BoxApiError::Http(_) | BoxApiError::Json(_)
    ));
    assert_eq!(chunked_post_attempts.load(Ordering::SeqCst), 1);

    // 3. Raw binary / invalid UTF-8 200 OK body fails immediately with BoxApiError::Json (0 retries).
    let bin_err = client
        .get_file_info("f-bin-200")
        .await
        .expect_err("binary garbage 200 body must fail with JSON parse error");
    assert!(matches!(bin_err, BoxApiError::Json(_)));
    assert_eq!(binary_json_attempts.load(Ordering::SeqCst), 1);

    // 4. Complete syntactically invalid JSON fails immediately without retrying (not EOF truncation).
    let syn_err = client
        .get_file_info("f-bad-syntax")
        .await
        .expect_err("malformed syntax JSON must fail immediately");
    assert!(matches!(syn_err, BoxApiError::Json(_)));
    assert_eq!(syntax_err_attempts.load(Ordering::SeqCst), 1);

    // 5. Oversized invalid-UTF-8 400 error body is lossily decoded & bounded cleanly without OOM/panic.
    let err_bin = client
        .get_file_info("f-bin-err")
        .await
        .expect_err("400 binary error must map cleanly to BoxApiError::Api");
    match err_bin {
        BoxApiError::Api {
            status, message, ..
        } => {
            assert_eq!(status, 400);
            assert!(message.starts_with('B'));
            // Each of the <= 64 raw bytes expands to at most 3 UTF-8 bytes (U+FFFD).
            assert!(message.len() <= 64 * 3);
        }
        other => panic!("expected BoxApiError::Api(400), got: {other:?}"),
    }

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_simultaneous_cross_bucket_429_and_401_refresh_storm() {
    use openboxsync_core::auth::oauth2::{
        NativeOAuth2Provider, OAuth2ClientConfig, StoredOAuth2Tokens,
    };
    use openboxsync_core::auth::{BoxCloudEndpoints, BoxCloudPreset};
    use tokio::sync::Barrier;

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let tokens_path = tmp.path().join("oauth2_tokens.json");

    // Seed initial token `tok-v1` (not yet expired by local clock, but rejected with 401 by server).
    StoredOAuth2Tokens {
        access_token: "tok-v1".to_string(),
        refresh_token: "rt-v1".to_string(),
        expires_in: 3600,
        obtained_at: chrono::Utc::now().timestamp(),
        token_type: "bearer".to_string(),
    }
    .save(&tokens_path)
    .unwrap();

    let oauth_cfg = OAuth2ClientConfig::with_endpoints(
        "storm-client-id",
        "storm-client-secret",
        None,
        BoxCloudPreset::Standard,
        BoxCloudEndpoints {
            authorize_url: format!("{}/oauth2/authorize", server.uri()),
            token_url: format!("{}/oauth2/token", server.uri()),
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
        },
    );
    let auth = Arc::new(NativeOAuth2Provider::new(oauth_cfg, tokens_path.clone()).unwrap());

    // Track single-flight OAuth refresh hits and per-bucket 429 cooldown compliance windows.
    let refresh_hits = Arc::new(AtomicUsize::new(0));
    let general_429_sent = Arc::new(AtomicUsize::new(0));
    let upload_429_sent = Arc::new(AtomicUsize::new(0));
    let general_during_cooldown = Arc::new(AtomicUsize::new(0));
    let upload_during_cooldown = Arc::new(AtomicUsize::new(0));
    let general_window = Arc::new(std::sync::Mutex::new(None::<(Instant, Instant)>));
    let upload_window = Arc::new(std::sync::Mutex::new(None::<(Instant, Instant)>));

    struct TokenRefreshResponder {
        refresh_hits: Arc<AtomicUsize>,
    }
    impl Respond for TokenRefreshResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            self.refresh_hits.fetch_add(1, Ordering::SeqCst);
            let body = String::from_utf8_lossy(&req.body);
            assert!(
                body.contains("refresh_token=rt-v1"),
                "expected rotating refresh_token=rt-v1, got: {body}"
            );
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(60))
                .set_body_json(json!({
                    "access_token": "tok-v2",
                    "refresh_token": "rt-v2",
                    "expires_in": 3600,
                    "token_type": "bearer"
                }))
        }
    }

    fn is_v2_authorized(req: &Request) -> bool {
        req.headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h == "Bearer tok-v2")
    }

    fn unauthorized_401() -> ResponseTemplate {
        ResponseTemplate::new(401).set_body_json(json!({
            "type": "error",
            "status": 401,
            "code": "unauthorized",
            "message": "Expired access token"
        }))
    }

    fn record_or_check_cooldown(
        sent_flag: &AtomicUsize,
        window_lock: &std::sync::Mutex<Option<(Instant, Instant)>>,
        violations: &AtomicUsize,
    ) -> Option<ResponseTemplate> {
        let now = Instant::now();
        if sent_flag.fetch_add(1, Ordering::SeqCst) == 0 {
            // Grace buffer of 200ms allows already-in-flight peer requests launched before the
            // client observed this 429; any retry firing inside [+200ms, +850ms] is a violation.
            *window_lock.lock().unwrap() = Some((
                now + Duration::from_millis(200),
                now + Duration::from_millis(850),
            ));
            return Some(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "1")
                    .set_body_json(json!({
                        "type": "error",
                        "status": 429,
                        "code": "rate_limit_exceeded",
                        "message": "Storm rate limit"
                    })),
            );
        }
        if let Some((start, end)) = *window_lock.lock().unwrap() {
            if now >= start && now <= end {
                violations.fetch_add(1, Ordering::SeqCst);
            }
        }
        None
    }

    struct GeneralBucketResponder {
        kind: &'static str,
        server_uri: String,
        sent_429: Arc<AtomicUsize>,
        window: Arc<std::sync::Mutex<Option<(Instant, Instant)>>>,
        violations: Arc<AtomicUsize>,
    }
    impl Respond for GeneralBucketResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            if !is_v2_authorized(req) {
                return unauthorized_401();
            }
            if let Some(rl) =
                record_or_check_cooldown(&self.sent_429, &self.window, &self.violations)
            {
                return rl;
            }
            match self.kind {
                "file_info" => ResponseTemplate::new(200).set_body_json(json!({
                    "id": "f-gen",
                    "type": "file",
                    "name": "meta.txt",
                    "size": 10,
                    "etag": "1"
                })),
                "events" => ResponseTemplate::new(200).set_body_json(json!({
                    "entries": [],
                    "chunk_size": 0,
                    "next_stream_position": "pos-storm-99"
                })),
                "hydration_redirect" => ResponseTemplate::new(302).insert_header(
                    "Location",
                    format!("{}/cdn/hyd/chunk", self.server_uri).as_str(),
                ),
                _ => unreachable!(),
            }
        }
    }

    struct UploadBucketResponder {
        sent_429: Arc<AtomicUsize>,
        window: Arc<std::sync::Mutex<Option<(Instant, Instant)>>>,
        violations: Arc<AtomicUsize>,
        seq: AtomicUsize,
    }
    impl Respond for UploadBucketResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            if !is_v2_authorized(req) {
                return unauthorized_401();
            }
            if let Some(rl) =
                record_or_check_cooldown(&self.sent_429, &self.window, &self.violations)
            {
                return rl;
            }
            let id = self.seq.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(201).set_body_json(json!({
                "entries": [{
                    "id": format!("f-up-{id}"),
                    "type": "file",
                    "name": format!("up-{id}.bin"),
                    "size": 8,
                    "etag": "1"
                }]
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(TokenRefreshResponder {
            refresh_hits: Arc::clone(&refresh_hits),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-gen"))
        .respond_with(GeneralBucketResponder {
            kind: "file_info",
            server_uri: server.uri(),
            sent_429: Arc::clone(&general_429_sent),
            window: Arc::clone(&general_window),
            violations: Arc::clone(&general_during_cooldown),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(GeneralBucketResponder {
            kind: "events",
            server_uri: server.uri(),
            sent_429: Arc::clone(&general_429_sent),
            window: Arc::clone(&general_window),
            violations: Arc::clone(&general_during_cooldown),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-hyd/content"))
        .respond_with(GeneralBucketResponder {
            kind: "hydration_redirect",
            server_uri: server.uri(),
            sent_429: Arc::clone(&general_429_sent),
            window: Arc::clone(&general_window),
            violations: Arc::clone(&general_during_cooldown),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/cdn/hyd/chunk"))
        .respond_with(ResponseTemplate::new(206).set_body_bytes(b"hyd-data".as_slice()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(UploadBucketResponder {
            sent_429: Arc::clone(&upload_429_sent),
            window: Arc::clone(&upload_window),
            violations: Arc::clone(&upload_during_cooldown),
            seq: AtomicUsize::new(0),
        })
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        auth,
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 4,
            base_retry_delay: Duration::from_millis(20),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap();

    // Launch 12 concurrent tasks across all 4 workloads simultaneously behind a barrier.
    let barrier = Arc::new(Barrier::new(12));
    let mut handles = Vec::with_capacity(12);

    // 3x General metadata GET
    for _ in 0..3 {
        let c = client.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let entry = c.get_file_info("f-gen").await.unwrap();
            assert_eq!(entry.id, "f-gen");
        }));
    }

    // 3x UploadWrite POST
    for i in 0..3 {
        let c = client.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let entry = c
                .upload_new_file(
                    "0",
                    &format!("up-{i}.bin"),
                    Bytes::from_static(b"12345678"),
                    None,
                )
                .await
                .unwrap();
            assert!(entry.id.starts_with("f-up-"));
        }));
    }

    // 3x FUSE hydration range download GET -> 302 -> CDN 206
    for i in 0..3 {
        let c = client.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let resp = c
                .download_file_byte_range("f-hyd", i * 8, i * 8 + 7, Some("etag-hyd"))
                .await
                .unwrap();
            assert_eq!(resp.bytes().await.unwrap().as_ref(), b"hyd-data");
        }));
    }

    // 3x /2.0/events GET
    for _ in 0..3 {
        let c = client.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let ev = c.get_events("pos-0", 100).await.unwrap();
            assert_eq!(ev.next_stream_position, "pos-storm-99");
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(
        refresh_hits.load(Ordering::SeqCst),
        1,
        "all 12 simultaneous 401s across all 4 workloads must coalesce into a single OAuth refresh"
    );
    assert_eq!(
        general_during_cooldown.load(Ordering::SeqCst),
        0,
        "General/Events/Hydration tasks must respect shared General 429 cooldown"
    );
    assert_eq!(
        upload_during_cooldown.load(Ordering::SeqCst),
        0,
        "UploadWrite tasks must respect shared UploadWrite 429 cooldown"
    );
    assert!(
        client.telemetry_snapshot().rate_limited_total >= 2,
        "expected >= 2 cross-bucket 429s observed, got {}",
        client.telemetry_snapshot().rate_limited_total
    );

    // Persisted token cache on disk must hold the rotated token pair.
    let saved = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
    assert_eq!(saved.access_token, "tok-v2");
    assert_eq!(saved.refresh_token, "rt-v2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_clean_eof_truncated_json_post_reconciles_folder_new_file_and_version() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let new_file_bytes = b"clean-eof-new-file-payload";
    let new_file_sha1 = sha1_hex(new_file_bytes);
    let version_bytes = b"clean-eof-version-payload-v2";
    let version_sha1 = sha1_hex(version_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let folder_posts = Arc::new(AtomicUsize::new(0));
    let new_file_posts = Arc::new(AtomicUsize::new(0));
    let version_posts = Arc::new(AtomicUsize::new(0));
    let unreconciled_posts = Arc::new(AtomicUsize::new(0));

    let folder_ctr = Arc::clone(&folder_posts);
    let new_file_ctr = Arc::clone(&new_file_posts);
    let version_ctr = Arc::clone(&version_posts);
    let unreconciled_ctr = Arc::clone(&unreconciled_posts);
    let new_file_sha1_srv = new_file_sha1.clone();
    let new_file_len = new_file_bytes.len();
    let version_sha1_srv = version_sha1.clone();
    let version_len = version_bytes.len();

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let folder_ctr = Arc::clone(&folder_ctr);
            let new_file_ctr = Arc::clone(&new_file_ctr);
            let version_ctr = Arc::clone(&version_ctr);
            let unreconciled_ctr = Arc::clone(&unreconciled_ctr);
            let new_file_sha1_srv = new_file_sha1_srv.clone();
            let version_sha1_srv = version_sha1_srv.clone();
            tokio::spawn(async move {
                // Read headers and drain the full Content-Length request body before responding so
                // the client finishes sending cleanly and observes a pure HTTP/1.1 EOF mid-JSON
                // (`BoxApiError::Json(e)` with `e.is_eof() == true`) rather than a write error.
                let mut req_buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 1024];
                let header_end = loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if req_buf.len() > 64 * 1024 {
                        return;
                    }
                };
                let headers_str = String::from_utf8_lossy(&req_buf[..header_end]).into_owned();
                let content_length: usize = headers_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while req_buf.len() - header_end < content_length {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                }

                let first_line = headers_str.lines().next().unwrap_or("");
                let req_body_text = String::from_utf8_lossy(&req_buf[header_end..]);

                if first_line.starts_with("POST /2.0/folders ") {
                    if req_body_text.contains("\"UnreconciledFolder\"") {
                        unreconciled_ctr.fetch_add(1, Ordering::SeqCst);
                    } else {
                        folder_ctr.fetch_add(1, Ordering::SeqCst);
                    }
                    // No Content-Length + Connection: close + truncated JSON => BoxApiError::Json(eof).
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"id\":\"dir-eof\",\"type\":\"folder\",\"na",
                        )
                        .await;
                } else if first_line.starts_with("POST /api/2.0/files/content ") {
                    new_file_ctr.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"entries\":[{\"id\":\"f-eof-new\",\"type\":\"file\",\"na",
                        )
                        .await;
                } else if first_line.starts_with("POST /api/2.0/files/f-eof-ver/content ") {
                    version_ctr.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"entries\":[{\"id\":\"f-eof-ver\",\"type\":\"file\",\"et",
                        )
                        .await;
                } else if first_line.starts_with("GET /2.0/folders/parent-ok/items") {
                    let body = json!({
                        "entries": [
                            {
                                "id": "dir-eof",
                                "type": "folder",
                                "name": "ReconciledEofDir",
                                "etag": "1"
                            },
                            {
                                "id": "f-eof-new",
                                "type": "file",
                                "name": "reconciled-eof.bin",
                                "size": new_file_len,
                                "sha1": new_file_sha1_srv,
                                "etag": "1"
                            }
                        ]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /2.0/folders/parent-empty/items") {
                    let body = r#"{"entries":[]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /2.0/files/f-eof-ver") {
                    let body = json!({
                        "id": "f-eof-ver",
                        "type": "file",
                        "name": "versioned.bin",
                        "size": version_len,
                        "sha1": version_sha1_srv,
                        "etag": "2"
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let base_url = format!("http://{addr}");
    let client = BoxApiClient::new(
        Arc::new(TestBearerAuth::new("tok-eof-post")),
        BoxApiConfig {
            api_base_url: base_url.clone(),
            upload_base_url: base_url,
            max_retries: 2,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    // Sanity check: confirm our clean-EOF response produces `BoxApiError::Json(e)` with `is_eof()`.
    let unreconciled_err = client
        .create_folder("parent-empty", "UnreconciledFolder")
        .await
        .expect_err("absent folder must propagate the original EOF JSON error");
    assert!(
        matches!(unreconciled_err, BoxApiError::Json(ref e) if e.is_eof()),
        "expected BoxApiError::Json(eof) on clean-EOF truncated POST, got: {unreconciled_err:?}"
    );
    assert_eq!(unreconciled_posts.load(Ordering::SeqCst), 1);

    // 1. Folder creation reconciles cleanly on clean-EOF truncated JSON.
    let dir = client
        .create_folder("parent-ok", "ReconciledEofDir")
        .await
        .expect("create_folder must reconcile clean-EOF truncated JSON");
    assert_eq!(dir.id, "dir-eof");
    assert_eq!(folder_posts.load(Ordering::SeqCst), 1);

    // 2. New file upload reconciles cleanly on clean-EOF truncated JSON (matching size + sha1).
    let uploaded = client
        .upload_new_file(
            "parent-ok",
            "reconciled-eof.bin",
            Bytes::from_static(new_file_bytes),
            None,
        )
        .await
        .expect("upload_new_file must reconcile clean-EOF truncated JSON");
    assert_eq!(uploaded.id, "f-eof-new");
    assert_eq!(new_file_posts.load(Ordering::SeqCst), 1);

    // 3. File version upload reconciles cleanly on clean-EOF truncated JSON (matching size + sha1).
    let versioned = client
        .upload_file_version(
            "f-eof-ver",
            "versioned.bin",
            Bytes::from_static(version_bytes),
            Some("1"),
            None,
        )
        .await
        .expect("upload_file_version must reconcile clean-EOF truncated JSON");
    assert_eq!(versioned.id, "f-eof-ver");
    assert_eq!(versioned.etag.as_deref(), Some("2"));
    assert_eq!(version_posts.load(Ordering::SeqCst), 1);

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_401_refresh_succeeds_with_zero_retries_and_on_final_retry_attempt() {
    use openboxsync_core::auth::{AuthError, AuthProvider};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct RotatingTestAuth {
        token: std::sync::Mutex<String>,
        refreshed_to: String,
        refresh_calls: AtomicUsize,
    }

    impl RotatingTestAuth {
        fn new(initial: &str, refreshed_to: &str) -> Self {
            Self {
                token: std::sync::Mutex::new(initial.to_string()),
                refreshed_to: refreshed_to.to_string(),
                refresh_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl AuthProvider for RotatingTestAuth {
        fn provider_name(&self) -> &'static str {
            "RotatingTestAuth"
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

    // Part 1 & 2: MockServer handles `max_retries = 0` (401 -> refresh -> 200, and persistent
    // 401 -> refresh -> 401 -> Unauthorized) and `max_retries = 1` (503 on attempt 0 -> 401 on
    // final attempt 1 -> refresh -> 200).
    let server = MockServer::start().await;

    struct AuthCheckResponder {
        expected_token: &'static str,
        id: &'static str,
    }
    impl Respond for AuthCheckResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == format!("Bearer {}", self.expected_token) {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": self.id,
                    "type": "file",
                    "name": "ok.txt",
                    "size": 2,
                    "etag": "1"
                }))
            } else {
                ResponseTemplate::new(401).set_body_string("expired token")
            }
        }
    }

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-zero-retry"))
        .respond_with(AuthCheckResponder {
            expected_token: "fresh-zero",
            id: "f-zero-retry",
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-always-401"))
        .respond_with(ResponseTemplate::new(401).set_body_string("permanently revoked"))
        .mount(&server)
        .await;

    let final_503_hits = Arc::new(AtomicUsize::new(0));
    struct Five03Then401Responder(Arc<AtomicUsize>);
    impl Respond for Five03Then401Responder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let hit = self.0.fetch_add(1, Ordering::SeqCst);
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if hit == 0 {
                ResponseTemplate::new(503).set_body_string("Service Unavailable")
            } else if auth != "Bearer fresh-after-503" {
                ResponseTemplate::new(401).set_body_string("expired on final attempt")
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "f-final-503",
                    "type": "file",
                    "name": "recovered.txt",
                    "size": 5,
                    "etag": "1"
                }))
            }
        }
    }
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-final-503"))
        .respond_with(Five03Then401Responder(Arc::clone(&final_503_hits)))
        .mount(&server)
        .await;

    // 1a. `max_retries = 0`: initial 401 refreshes token and sends the refreshed retry cleanly.
    let auth_zero = Arc::new(RotatingTestAuth::new("stale-zero", "fresh-zero"));
    let client_zero = BoxApiClient::new(
        Arc::clone(&auth_zero) as Arc<dyn AuthProvider>,
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    let entry_zero = client_zero
        .get_file_info("f-zero-retry")
        .await
        .expect("401 refresh must still send refreshed retry when max_retries == 0");
    assert_eq!(entry_zero.id, "f-zero-retry");
    assert_eq!(auth_zero.refresh_calls.load(Ordering::SeqCst), 1);

    // 1b. Persistent 401 with `max_retries = 0` refreshes only once and returns `Unauthorized`
    // (never looping or returning "exhausted Box API retries without response").
    let auth_revoked = Arc::new(RotatingTestAuth::new("stale-revoked", "still-revoked"));
    let client_revoked = BoxApiClient::new(
        Arc::clone(&auth_revoked) as Arc<dyn AuthProvider>,
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    let err_revoked = client_revoked
        .get_file_info("f-always-401")
        .await
        .expect_err("persistent 401 must fail with HTTP 401 Api error");
    assert!(
        matches!(err_revoked, BoxApiError::Api { status: 401, .. }),
        "expected BoxApiError::Api {{ status: 401, .. }}, got: {err_revoked:?}"
    );
    assert_eq!(auth_revoked.refresh_calls.load(Ordering::SeqCst), 1);

    // 2. `max_retries = 1`: 503 consumes attempt 0, then 401 arrives on final attempt 1 ->
    // refreshes token and completes cleanly.
    let auth_final = Arc::new(RotatingTestAuth::new("stale-after-503", "fresh-after-503"));
    let client_final = BoxApiClient::new(
        Arc::clone(&auth_final) as Arc<dyn AuthProvider>,
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 1,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    let entry_final = client_final
        .get_file_info("f-final-503")
        .await
        .expect("401 on final retry attempt must still send refreshed retry");
    assert_eq!(entry_final.id, "f-final-503");
    assert_eq!(auth_final.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(final_503_hits.load(Ordering::SeqCst), 3);

    // 3. `max_retries = 1`: mid-JSON EOF drop on attempt 0 advances `start_attempt` to `1`
    // (`== max_retries`), where a 401 arrives and must still refresh and succeed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let eof_401_hits = Arc::new(AtomicUsize::new(0));
    let hits_ctr = Arc::clone(&eof_401_hits);
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits_ctr = Arc::clone(&hits_ctr);
            tokio::spawn(async move {
                let mut req_buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 512];
                loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() > 8192 {
                        break;
                    }
                }
                let req_text = String::from_utf8_lossy(&req_buf);
                let hit = hits_ctr.fetch_add(1, Ordering::SeqCst);
                if hit == 0 {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"id\":\"f-eof-401\",\"type\":\"file\",\"na",
                        )
                        .await;
                } else if !req_text.contains("Authorization: Bearer fresh-after-eof")
                    && !req_text.contains("authorization: Bearer fresh-after-eof")
                {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nexpired",
                        )
                        .await;
                } else {
                    let body = r#"{"id":"f-eof-401","type":"file","name":"eof-401-ok.txt","size":3,"etag":"1"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let auth_eof = Arc::new(RotatingTestAuth::new("stale-after-eof", "fresh-after-eof"));
    let base_url = format!("http://{addr}");
    let client_eof = BoxApiClient::new(
        Arc::clone(&auth_eof) as Arc<dyn AuthProvider>,
        BoxApiConfig {
            api_base_url: base_url.clone(),
            upload_base_url: base_url,
            max_retries: 1,
            base_retry_delay: Duration::from_millis(10),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    let entry_eof = client_eof
        .get_file_info("f-eof-401")
        .await
        .expect("401 on final start_attempt after mid-JSON EOF must refresh and succeed");
    assert_eq!(entry_eof.id, "f-eof-401");
    assert_eq!(auth_eof.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(eof_401_hits.load(Ordering::SeqCst), 3);

    tcp_task.abort();
}
