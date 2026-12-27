use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::skipped_paths::SkipProblem;
use openboxsync_core::db::{
    format_utc, ExclusionRuleType, ItemType, StateStore, SyncMode, SyncRoot, SyncState,
    TrackedItem, TransferDirection, TransferSession,
};
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    fetch_remote_tree, scan_local_tree, ConflictResolutionChoice, DeselectDirtyPolicy,
    ReconcileError, ReconcilePolicy, SyncEngine, SyncRunReport,
};
use openboxsync_core::startup::{initialize_sync_root, MountTable, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::{
    boxpart_path_for, download_file_resumable, upload_file_smart, DownloadRequest, ReplacePolicy,
    TransferConfig, TransferError, UploadRequest,
};
use ring::digest as ring_digest;
use sha1::{Digest as _, Sha1};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn dev_ino_for_path(path: &Path) -> (Option<i64>, Option<i64>) {
    openboxsync_core::platform::file_identity_for_path(path, None)
        .map(|id| (Some(id.dev), Some(id.ino)))
        .unwrap_or((None, None))
}

struct DummyAuth;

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

fn make_client(server: &MockServer) -> BoxApiClient {
    BoxApiClient::new(
        Arc::new(DummyAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 2,
            base_retry_delay: Duration::from_millis(5),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap()
}

fn setup_root(tmp: &TempDir, mode: SyncMode) -> (Arc<StateStore>, SyncRoot, std::path::PathBuf) {
    let home = tmp.path().join(".AppImage.home");
    let store = Arc::new(StateStore::open(&home.join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("BoxRoot");
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(&store, &mounts, "0", "Box", mode, &sync_dir, None).unwrap();
    (store, root, sync_dir)
}

fn test_policy() -> ReconcilePolicy {
    ReconcilePolicy {
        large_conflict_threshold_bytes: 500 * 1024 * 1024,
        max_local_deletes_per_batch: 50,
        low_freq_scan_interval: Duration::from_secs(24 * 60 * 60),
        hostname: "testbox".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 11, 26),
    }
}

fn make_engine(server: &MockServer, store: Arc<StateStore>, policy: ReconcilePolicy) -> SyncEngine {
    SyncEngine::new(
        make_client(server),
        store,
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        policy,
    )
}

fn tracked_from_local_file(
    root: &SyncRoot,
    box_id: &str,
    rel_path: &str,
    full_path: &Path,
    bytes: &[u8],
    etag: &str,
) -> TrackedItem {
    let meta = fs::metadata(full_path).unwrap();
    let sha1 = hex::encode(Sha1::digest(bytes));
    let (dev, ino) = dev_ino_for_path(full_path);
    let mtime_ns = meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::File,
        rel_path: rel_path.to_string(),
        name: Path::new(rel_path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string(),
        size: bytes.len() as i64,
        sha1: Some(sha1),
        etag: Some(etag.to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(mtime_ns),
        local_dev: dev,
        local_ino: ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
        remote_name: None,
    }
}

#[tokio::test]
async fn test_delta_plan_uploads_only_single_modified_part_and_commits() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let part_size: usize = 512 * 1024;
    let total_size = part_size * 5;
    let payload: Vec<u8> = (0..total_size)
        .map(|i| ((i * 17 + 3) % 251) as u8)
        .collect();
    let file_path = sync_dir.join("dataset.bin");
    fs::write(&file_path, &payload).unwrap();

    let whole_sha1_b64 = BASE64.encode(Sha1::digest(&payload));
    let part2_offset = part_size * 2;
    let part2_slice = &payload[part2_offset..part2_offset + part_size];
    let part2_sha1_b64 = BASE64.encode(Sha1::digest(part2_slice));
    let part2_sha1_hex = hex::encode(Sha1::digest(part2_slice));

    let session_url = format!(
        "{}/api/2.0/files/upload_sessions/sess-delta-1",
        server.uri()
    );
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/file-delta-1/upload_sessions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "sess-delta-1",
            "type": "upload_session",
            "part_size": part_size,
            "total_parts": 5,
            "session_expires_at": format_utc(Utc::now() + ChronoDuration::hours(24)),
            "session_endpoints": {
                "upload_part": session_url,
                "commit": format!("{session_url}/commit"),
                "abort": session_url,
                "list_parts": format!("{session_url}/parts"),
                "plan": format!("{session_url}/plan")
            }
        })))
        .mount(&server)
        .await;

    // /plan returns 4 server hits (parts 0, 1, 3, 4) and 1 miss (part 2)
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions/sess-delta-1/plan"))
        .respond_with(move |req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let req_parts = body["parts"].as_array().unwrap();
            assert_eq!(req_parts.len(), 5);
            let mut hits = Vec::new();
            let mut misses = Vec::new();
            for (idx, p) in req_parts.iter().enumerate() {
                let offset = p["offset"].as_u64().unwrap();
                let size = p["size"].as_u64().unwrap();
                let sha512 = p["sha512"].as_str().unwrap().to_string();
                let expected_sha512 = hex::encode(
                    ring_digest::digest(
                        &ring_digest::SHA512,
                        &payload[offset as usize..(offset + size) as usize],
                    )
                    .as_ref(),
                );
                assert_eq!(sha512, expected_sha512);
                if idx == 2 {
                    misses.push(serde_json::json!({ "offset": offset, "size": size }));
                } else {
                    hits.push(serde_json::json!({
                        "part_id": format!("HIT-{idx}"),
                        "offset": offset,
                        "size": size,
                        "sha512": sha512
                    }));
                }
            }
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hits": hits,
                "misses": misses
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    // Only the single missed part (part 2) must be PUT!
    Mock::given(method("PUT"))
        .and(path("/api/2.0/files/upload_sessions/sess-delta-1"))
        .and(header(
            "content-range",
            format!(
                "bytes {}-{}/{}",
                part2_offset,
                part2_offset + part_size - 1,
                total_size
            )
            .as_str(),
        ))
        .and(header("digest", format!("sha={part2_sha1_b64}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "part": {
                "part_id": "MISS-2",
                "offset": part2_offset,
                "size": part_size,
                "sha1": part2_sha1_hex
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Commit receives 202 Accepted first, then 201 Created with all 5 parts
    struct CommitResponder {
        calls: AtomicUsize,
        whole_sha1_b64: String,
    }
    impl Respond for CommitResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                req.headers.get("if-match").unwrap().to_str().unwrap(),
                "etag-v1"
            );
            assert_eq!(
                req.headers.get("digest").unwrap().to_str().unwrap(),
                format!("sha={}", self.whole_sha1_b64)
            );
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let parts = body["parts"].as_array().unwrap();
            assert_eq!(parts.len(), 5);
            assert_eq!(parts[0]["part_id"], "HIT-0");
            assert_eq!(parts[2]["part_id"], "MISS-2");
            assert_eq!(parts[4]["part_id"], "HIT-4");

            if n == 0 {
                ResponseTemplate::new(202).insert_header("Retry-After", "0")
            } else {
                ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "id": "file-delta-1",
                        "type": "file",
                        "name": "dataset.bin",
                        "size": 5 * 512 * 1024,
                        "etag": "etag-v2"
                    }]
                }))
            }
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions/sess-delta-1/commit"))
        .respond_with(CommitResponder {
            calls: AtomicUsize::new(0),
            whole_sha1_b64: whole_sha1_b64.clone(),
        })
        .expect(2)
        .mount(&server)
        .await;

    let client = make_client(&server);
    let outcome = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "dataset.bin",
            parent_folder_id: "0",
            existing_file_id: Some("file-delta-1"),
            if_match_etag: Some("etag-v1"),
            local_path: &file_path,
            content_modified_at: None,
        },
        &TransferConfig {
            chunked_threshold_bytes: 1024 * 1024,
            hash_buffer_bytes: 64 * 1024,
            part_upload_concurrency: 2,
            enable_delta_plan: true,
        },
    )
    .await
    .unwrap();

    assert!(outcome.used_chunked);
    assert!(!outcome.resumed_session);
    assert_eq!(outcome.total_parts, 5);
    assert_eq!(outcome.parts_reused, 4);
    assert_eq!(outcome.parts_uploaded, 1);
    assert_eq!(outcome.entry.etag.as_deref(), Some("etag-v2"));
    assert!(store
        .get_transfer_session("sess-delta-1")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_interrupted_upload_session_resumes_from_sqlite_with_plan_404_fallback() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let part_size: usize = 512 * 1024;
    let total_size = part_size * 3;
    let payload: Vec<u8> = (0..total_size).map(|i| (i % 251) as u8).collect();
    let file_path = sync_dir.join("resume.bin");
    fs::write(&file_path, &payload).unwrap();

    // Seed an active interrupted upload session where part 0 and part 1 were already uploaded.
    let session_id = "sess-resume-99";
    let session_url = format!(
        "{}/api/2.0/files/upload_sessions/{session_id}",
        server.uri()
    );
    let persisted = serde_json::json!({
        "endpoints": {
            "upload_part": session_url,
            "commit": format!("{session_url}/commit"),
            "abort": session_url,
            "plan": format!("{session_url}/plan")
        },
        "parts": [
            {
                "part_id": "DONE-0",
                "offset": 0,
                "size": part_size,
                "sha1": hex::encode(Sha1::digest(&payload[..part_size]))
            },
            {
                "part_id": "DONE-1",
                "offset": part_size,
                "size": part_size,
                "sha1": hex::encode(Sha1::digest(&payload[part_size..part_size * 2]))
            }
        ]
    });
    let now = Utc::now();
    store
        .upsert_transfer_session(&TransferSession {
            session_id: session_id.to_string(),
            sync_root_id: root.id,
            box_item_id: Some("f-res".to_string()),
            rel_path: "resume.bin".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: total_size as i64,
            part_size: part_size as i64,
            completed_parts_json: persisted.to_string(),
            etag: Some("etag-r1".to_string()),
            expires_at: format_utc(now + ChronoDuration::hours(12)),
            created_at: format_utc(now),
            updated_at: format_utc(now),
        })
        .unwrap();

    // /plan returns 404 -> falls back cleanly, uploading ONLY part 2 (skipping parts 0 and 1)!
    Mock::given(method("POST"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{session_id}/plan"
        )))
        .respond_with(ResponseTemplate::new(404).set_body_string("not supported"))
        .mount(&server)
        .await;

    let part2_offset = part_size * 2;
    Mock::given(method("PUT"))
        .and(path(format!("/api/2.0/files/upload_sessions/{session_id}")))
        .and(header(
            "content-range",
            format!("bytes {part2_offset}-{}/{total_size}", total_size - 1).as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "part": {
                "part_id": "DONE-2",
                "offset": part2_offset,
                "size": part_size,
                "sha1": hex::encode(Sha1::digest(&payload[part2_offset..]))
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{session_id}/commit"
        )))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-res",
                "type": "file",
                "name": "resume.bin",
                "size": total_size,
                "etag": "etag-r2"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server);
    let out = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "resume.bin",
            parent_folder_id: "0",
            existing_file_id: Some("f-res"),
            if_match_etag: Some("etag-r1"),
            local_path: &file_path,
            content_modified_at: None,
        },
        &TransferConfig {
            chunked_threshold_bytes: 1024 * 1024,
            hash_buffer_bytes: 64 * 1024,
            part_upload_concurrency: 2,
            enable_delta_plan: true,
        },
    )
    .await
    .unwrap();

    assert!(out.resumed_session);
    assert_eq!(out.parts_reused, 2);
    assert_eq!(out.parts_uploaded, 1);
    assert!(store.get_transfer_session(session_id).unwrap().is_none());
}

#[tokio::test]
async fn test_resumable_boxpart_download_range_if_range_and_sha1_mismatch() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let full_bytes: Vec<u8> = (0..256).map(|i| (i * 7) as u8).collect();
    let expected_sha1 = hex::encode(Sha1::digest(&full_bytes));
    let target = sync_dir.join("model.weights");
    let boxpart = boxpart_path_for(&target);
    fs::write(&boxpart, &full_bytes[..100]).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/files/dl-1/content"))
        .and(header("range", "bytes=100-"))
        .and(header("if-range", "\"etag-dl-1\""))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("Content-Range", "bytes 100-255/256")
                .set_body_bytes(&full_bytes[100..]),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server);
    let dl = download_file_resumable(
        &client,
        &store,
        &DownloadRequest {
            sync_root_id: root.id,
            box_file_id: "dl-1",
            rel_path: "model.weights",
            target_path: &target,
            expected_etag: Some("etag-dl-1"),
            expected_sha1: Some(&expected_sha1),
            expected_size: Some(256),
            content_modified_at: Some("2025-01-02T03:04:05Z"),
            replace: ReplacePolicy::AnyFile,
        },
    )
    .await
    .unwrap();

    assert_eq!(dl.resumed_from_bytes, 100);
    assert_eq!(dl.size, 256);
    assert_eq!(fs::read(&target).unwrap(), full_bytes);
    assert!(!boxpart.exists());
    let disk_mtime = fs::metadata(&target)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(disk_mtime, 1_735_787_045);
    assert_eq!(dl.local_mtime_ns, Some(1_735_787_045_000_000_000));

    // Now test checksum mismatch rejects corrupted download safely
    let bad_target = sync_dir.join("corrupt.bin");
    Mock::given(method("GET"))
        .and(path("/2.0/files/dl-bad/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"wrong-bytes"))
        .mount(&server)
        .await;

    let err = download_file_resumable(
        &client,
        &store,
        &DownloadRequest {
            sync_root_id: root.id,
            box_file_id: "dl-bad",
            rel_path: "corrupt.bin",
            target_path: &bad_target,
            expected_etag: None,
            expected_sha1: Some("0000000000000000000000000000000000000000"),
            expected_size: Some(11),
            content_modified_at: None,
            replace: ReplacePolicy::AnyFile,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, TransferError::ChecksumMismatch { .. }));
    assert!(!bad_target.exists());
    assert!(!boxpart_path_for(&bad_target).exists());
}

#[tokio::test]
async fn test_local_inode_move_and_remote_move_without_reupload() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let sub_dir = sync_dir.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let src_file = sync_dir.join("alpha.txt");
    let content = b"hello move detector!";
    fs::write(&src_file, content).unwrap();

    // Seed baseline with folder `sub` and file `alpha.txt`
    let (sub_dev, sub_ino) = dev_ino_for_path(&sub_dir);
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "fld-sub".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "sub".to_string(),
            name: "sub".to_string(),
            size: 0,
            sha1: None,
            etag: Some("ef1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: sub_dev,
            local_ino: sub_ino,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();
    let base_file =
        tracked_from_local_file(&root, "file-mv-1", "alpha.txt", &src_file, content, "e1");
    store.upsert_tracked_item(&base_file).unwrap();

    // Move locally via rename (preserves dev+ino)
    let dst_file = sub_dir.join("beta.txt");
    fs::rename(&src_file, &dst_file).unwrap();

    // Remote still has alpha.txt at root
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-sub", "type": "folder", "name": "sub", "etag": "ef1" },
                { "id": "file-mv-1", "type": "file", "name": "alpha.txt", "size": content.len(), "sha1": base_file.sha1, "etag": "e1" }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/2.0/files/file-mv-1"))
        .respond_with(|req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["name"], "beta.txt");
            assert_eq!(body["parent"]["id"], "fld-sub");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "file-mv-1",
                "type": "file",
                "name": "beta.txt",
                "size": 20,
                "sha1": hex::encode(Sha1::digest(b"hello move detector!")),
                "etag": "e2",
                "parent": { "id": "fld-sub", "type": "folder" }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    // Must NOT upload content or delete
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file-mv-1"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let report = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            remote_deletes: 0,
            ..
        }
    ));
    let updated = store
        .get_tracked_item_by_box_id("file-mv-1")
        .unwrap()
        .unwrap();
    assert_eq!(updated.rel_path, "sub/beta.txt");

    // Part 2: Remote move (sub/beta.txt -> sub/gamma.txt) triggers local rename without download
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{ "id": "fld-sub", "type": "folder", "name": "sub", "etag": "ef1" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-mv-1",
                "type": "file",
                "name": "gamma.txt",
                "size": content.len(),
                "sha1": base_file.sha1,
                "etag": "e2",
                "parent": { "id": "fld-sub", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-mv-1/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let report2 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report2,
        SyncRunReport::Completed {
            local_moves: 1,
            downloads: 0,
            ..
        }
    ));
    assert!(!dst_file.exists());
    assert_eq!(fs::read(sub_dir.join("gamma.txt")).unwrap(), content);
}

#[tokio::test]
async fn test_small_vs_large_conflict_and_resolution_end_to_end() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Small file conflict (< threshold): both sides edited
    let small_path = sync_dir.join("notes.txt");
    fs::write(&small_path, b"v1").unwrap();
    let small_base = tracked_from_local_file(&root, "f-sm", "notes.txt", &small_path, b"v1", "e1");
    store.upsert_tracked_item(&small_base).unwrap();
    fs::write(&small_path, b"local-edited-version").unwrap();

    // Large file conflict (>= threshold = 512 bytes for this test): both sides edited
    let large_path = sync_dir.join("archive.bin");
    let large_v1 = vec![1u8; 600];
    fs::write(&large_path, &large_v1).unwrap();
    let large_base =
        tracked_from_local_file(&root, "f-lg", "archive.bin", &large_path, &large_v1, "el1");
    store.upsert_tracked_item(&large_base).unwrap();
    let large_local = vec![2u8; 700];
    fs::write(&large_path, &large_local).unwrap();

    let remote_small_bytes = b"remote-edited-notes";
    let remote_small_sha1 = hex::encode(Sha1::digest(remote_small_bytes));
    let remote_large_bytes = vec![3u8; 800];
    let remote_large_sha1 = hex::encode(Sha1::digest(&remote_large_bytes));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "f-sm",
                    "type": "file",
                    "name": "notes.txt",
                    "size": remote_small_bytes.len(),
                    "sha1": remote_small_sha1,
                    "etag": "e2"
                },
                {
                    "id": "f-lg",
                    "type": "file",
                    "name": "archive.bin",
                    "size": remote_large_bytes.len(),
                    "sha1": remote_large_sha1,
                    "etag": "el2"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-sm/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_small_bytes.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    // Large file content must NOT be downloaded automatically!
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-lg/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-sm-conflict",
                "type": "file",
                "name": "notes (conflicted copy 2026-11-26 testbox).txt",
                "size": 20,
                "sha1": hex::encode(Sha1::digest(b"local-edited-version")),
                "etag": "ec1"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let mut policy = test_policy();
    policy.large_conflict_threshold_bytes = 512;
    let engine = make_engine(&server, store.clone(), policy);

    let report = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report,
        SyncRunReport::Completed {
            small_conflicts_resolved: 1,
            large_conflicts_flagged: 1,
            ..
        }
    ));

    // Small conflict produced conflicted copy + downloaded Box version
    let conflict_copy = sync_dir.join("notes (conflicted copy 2026-11-26 testbox).txt");
    assert_eq!(fs::read(&conflict_copy).unwrap(), b"local-edited-version");
    assert_eq!(fs::read(&small_path).unwrap(), remote_small_bytes);

    // Large conflict paused as ConflictPendingUser and left local archive.bin untouched
    let pending = store
        .list_tracked_items_by_state(root.id, SyncState::ConflictPendingUser)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].box_id, "f-lg");
    assert_eq!(fs::read(&large_path).unwrap(), large_local);

    // Now resolve the large conflict with KeepBox
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-lg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-lg",
            "type": "file",
            "name": "archive.bin",
            "size": remote_large_bytes.len(),
            "sha1": remote_large_sha1,
            "etag": "el2",
            "parent": { "id": "0", "type": "folder" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-lg/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_large_bytes.clone()))
        .mount(&server)
        .await;

    let resolved = engine
        .resolve_large_conflict(&root, "f-lg", ConflictResolutionChoice::KeepBox)
        .await
        .unwrap();
    assert_eq!(resolved.sync_state, SyncState::Synced);
    assert_eq!(fs::read(&large_path).unwrap(), remote_large_bytes);
}

#[tokio::test]
async fn test_circuit_breaker_missing_marker_and_direct_unlink_on_remote_delete() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Seed 51 tracked files that are all absent from local disk -> trips >50 circuit breaker
    let mut remote_entries = Vec::new();
    for i in 0..51 {
        let name = format!("f_{i:02}.txt");
        let p = sync_dir.join(&name);
        fs::write(&p, b"data").unwrap();
        let item = tracked_from_local_file(&root, &format!("box-{i}"), &name, &p, b"data", "e1");
        store.upsert_tracked_item(&item).unwrap();
        fs::remove_file(&p).unwrap();
        remote_entries.push(serde_json::json!({
            "id": format!("box-{i}"),
            "type": "file",
            "name": name,
            "size": 4,
            "sha1": item.sha1,
            "etag": "e1"
        }));
    }

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": remote_entries
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let report = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report,
        SyncRunReport::CircuitBreakerTripped {
            detected_file_deletes: 51,
            limit: 50,
            ..
        }
    ));

    // Missing .boxsync-root marker also blocks sync
    fs::remove_file(sync_dir.join(ROOT_MARKER_FILENAME)).unwrap();
    let err = engine
        .reconcile_and_sync_root(&root, true)
        .await
        .unwrap_err();
    assert!(matches!(err, ReconcileError::RootSafetyFailed { .. }));

    // Re-test remote delete -> direct Linux unlink (never Trash)
    let tmp2 = TempDir::new().unwrap();
    let (store2, root2, sync_dir2) = setup_root(&tmp2, SyncMode::ActiveTwoWay);
    let victim = sync_dir2.join("gone_on_box.txt");
    fs::write(&victim, b"bye").unwrap();
    store2
        .upsert_tracked_item(&tracked_from_local_file(
            &root2,
            "box-victim",
            "gone_on_box.txt",
            &victim,
            b"bye",
            "e1",
        ))
        .unwrap();

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .mount(&server)
        .await;

    let engine2 = make_engine(&server, store2.clone(), test_policy());
    let rep2 = engine2.reconcile_and_sync_root(&root2, true).await.unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            local_deletes: 1,
            ..
        }
    ));
    assert!(!victim.exists());
    assert!(!tmp2
        .path()
        .join(".AppImage.home/.local/share/Trash")
        .exists());
}

#[tokio::test]
async fn test_low_freq_clone_live_events_and_strict_deselect_with_vacuum() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, mut root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);

    // Mark LowFreqClone local scan as recent, and put an untracked local file on disk
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    root = store.get_sync_root(root.id).unwrap().unwrap();
    fs::write(sync_dir.join("unscanned_local.txt"), b"local draft").unwrap();
    store.set_event_stream_position("100").unwrap();

    let remote_bytes = b"live-from-events";
    let remote_sha1 = hex::encode(Sha1::digest(remote_bytes));

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "101",
            "entries": [{
                "event_id": "ev-1",
                "event_type": "ITEM_CREATE",
                "source": { "id": "f-ev-1", "type": "file", "name": "remote_new.txt" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "101"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "101",
            "entries": []
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "f-ev-1",
                    "type": "file",
                    "name": "remote_new.txt",
                    "size": remote_bytes.len(),
                    "sha1": remote_sha1,
                    "etag": "ev1"
                },
                { "id": "wl-1", "type": "web_link", "name": "CourseLink" },
                { "id": "bn-1", "type": "file", "name": "Meeting.boxnote" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ev-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_bytes.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    // LowFreqClone live event apply must NOT upload unscanned_local.txt
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let ev_report = engine.apply_remote_events(&root).await.unwrap();
    assert!(matches!(
        ev_report,
        SyncRunReport::Completed {
            downloads: 1,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(
        fs::read(sync_dir.join("remote_new.txt")).unwrap(),
        remote_bytes
    );
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("101")
    );
    // Virtual items must never enter SQLite
    assert!(store.get_tracked_item_by_box_id("wl-1").unwrap().is_none());
    assert!(store.get_tracked_item_by_box_id("bn-1").unwrap().is_none());

    // Strict Dropbox-style deselect test on a subtree with dirty edit + clean file
    let proj_dir = sync_dir.join("Projects");
    fs::create_dir_all(&proj_dir).unwrap();
    let file_a = proj_dir.join("a.txt");
    fs::write(&file_a, b"v1").unwrap();
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "fld-proj".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Projects".to_string(),
            name: "Projects".to_string(),
            size: 0,
            sha1: None,
            etag: Some("ep1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();
    store
        .upsert_tracked_item(&tracked_from_local_file(
            &root,
            "f-proj-a",
            "Projects/a.txt",
            &file_a,
            b"v1",
            "ea1",
        ))
        .unwrap();

    // Modify a.txt locally -> AbortIfDirty refuses deselect
    fs::write(&file_a, b"unsynced local edit").unwrap();
    let abort_err = engine
        .deselect_subtree_strict(&root, "Projects", DeselectDirtyPolicy::AbortIfDirty)
        .await
        .unwrap_err();
    assert!(matches!(abort_err, ReconcileError::DirtyLocalEdits { .. }));
    assert!(file_a.exists());

    // UploadDirtyThenRemove uploads dirty edit first, never calls Box DELETE, deletes local disk, vacuums DB
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-proj-a/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-proj-a",
                "type": "file",
                "name": "a.txt",
                "size": 19,
                "etag": "ea2"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let deselect_rep = engine
        .deselect_subtree_strict(
            &root,
            "Projects",
            DeselectDirtyPolicy::UploadDirtyThenRemove,
        )
        .await
        .unwrap();
    assert_eq!(deselect_rep.deleted_items, 2);
    assert!(!proj_dir.exists());
    assert!(store
        .list_tracked_items_under_prefix(root.id, "Projects")
        .unwrap()
        .is_empty());

    // Ensure `.git` is synced by default unless listed in `.boxignore`
    let git_dir = sync_dir.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let default_scan = scan_local_tree(&sync_dir, &IgnoreFilter::empty()).unwrap();
    assert!(default_scan.iter().any(|e| e.rel_path == ".git/HEAD"));

    // And remote fetch skips excluded `Projects` completely
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-proj", "type": "folder", "name": "Projects", "etag": "ep1" },
                { "id": "f-ev-1", "type": "file", "name": "remote_new.txt", "size": 16, "etag": "ev1" }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-proj/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let exclusions = store.list_exclusion_rules(root.id).unwrap();
    let ignore = IgnoreFilter::load_from_root(&sync_dir, &exclusions);
    let remote_after = fetch_remote_tree(&make_client(&server), "0", &ignore)
        .await
        .unwrap();
    assert_eq!(remote_after.len(), 1);
    assert_eq!(remote_after[0].rel_path, "remote_new.txt");
}

#[tokio::test]
async fn test_deselect_root_strict_blocks_dirty_and_cleans_local_without_touching_box() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let file_a = sync_dir.join("clean.txt");
    fs::write(&file_a, b"v1").unwrap();
    store
        .upsert_tracked_item(&tracked_from_local_file(
            &root,
            "f-root-clean",
            "clean.txt",
            &file_a,
            b"v1",
            "ec1",
        ))
        .unwrap();

    // Dirty local edit blocks AbortIfDirty
    fs::write(&file_a, b"dirty-edit").unwrap();
    let engine = make_engine(&server, store.clone(), test_policy());
    let err = engine
        .deselect_root_strict(&root, DeselectDirtyPolicy::AbortIfDirty, true)
        .await
        .unwrap_err();
    assert!(matches!(err, ReconcileError::DirtyLocalEdits { .. }));
    assert!(sync_dir.exists());

    // Box DELETE must never be called
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // DiscardLocalEdits removes local dir directly and removes root + rows from SQLite
    let rep = engine
        .deselect_root_strict(&root, DeselectDirtyPolicy::DiscardLocalEdits, true)
        .await
        .unwrap();
    assert_eq!(rep.deleted_items, 1);
    assert!(!sync_dir.exists());
    assert!(store.get_sync_root(root.id).unwrap().is_none());
    assert_eq!(store.count_tracked_items().unwrap(), 0);
}

#[tokio::test]
async fn test_non_empty_folder_rename_local_and_remote_without_retransfer() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let old_dir = sync_dir.join("OldFolder");
    fs::create_dir_all(&old_dir).unwrap();
    let child_path = old_dir.join("nested.txt");
    let payload = b"nested folder contents";
    fs::write(&child_path, payload).unwrap();

    let (dir_dev, dir_ino) = dev_ino_for_path(&old_dir);
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "fld-1".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "OldFolder".to_string(),
            name: "OldFolder".to_string(),
            size: 0,
            sha1: None,
            etag: Some("ef1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: dir_dev,
            local_ino: dir_ino,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();
    let child_base = tracked_from_local_file(
        &root,
        "fil-1",
        "OldFolder/nested.txt",
        &child_path,
        payload,
        "e1",
    );
    store.upsert_tracked_item(&child_base).unwrap();

    // 1. Local non-empty folder rename (OldFolder -> NewFolder) must issue 1 folder PUT and 0 file PUTs
    let new_dir = sync_dir.join("NewFolder");
    fs::rename(&old_dir, &new_dir).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{ "id": "fld-1", "type": "folder", "name": "OldFolder", "etag": "ef1" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fil-1",
                "type": "file",
                "name": "nested.txt",
                "size": payload.len(),
                "sha1": child_base.sha1,
                "etag": "e1",
                "parent": { "id": "fld-1", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/fld-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-1",
            "type": "folder",
            "name": "NewFolder",
            "etag": "ef2",
            "parent": { "id": "0", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/fil-1"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep1 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(
        store
            .get_tracked_item_by_box_id("fil-1")
            .unwrap()
            .unwrap()
            .rel_path,
        "NewFolder/nested.txt"
    );

    // 2. Remote non-empty folder rename (NewFolder -> FinalFolder) must rename once locally with 0 downloads
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{ "id": "fld-1", "type": "folder", "name": "FinalFolder", "etag": "ef3" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fil-1",
                "type": "file",
                "name": "nested.txt",
                "size": payload.len(),
                "sha1": child_base.sha1,
                "etag": "e1",
                "parent": { "id": "fld-1", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/fil-1/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let rep2 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            local_moves: 1,
            downloads: 0,
            ..
        }
    ));
    assert!(!new_dir.exists());
    assert_eq!(
        fs::read(sync_dir.join("FinalFolder/nested.txt")).unwrap(),
        payload
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("fil-1")
            .unwrap()
            .unwrap()
            .rel_path,
        "FinalFolder/nested.txt"
    );
}

#[tokio::test]
async fn test_multipage_events_drain_and_circuit_breaker_preserves_cursor() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);
    store.set_event_stream_position("200").unwrap();

    // Two pages of events
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "201",
            "entries": [{ "event_id": "e1", "event_type": "ITEM_CREATE" }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "201"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "202",
            "entries": [{ "event_id": "e2", "event_type": "ITEM_CREATE" }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "202"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "202",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    let remote_bytes = b"page2-file";
    let sha1 = hex::encode(Sha1::digest(remote_bytes));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-page2",
                "type": "file",
                "name": "page2.txt",
                "size": remote_bytes.len(),
                "sha1": sha1,
                "etag": "e1"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-page2/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_bytes.as_slice()))
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.apply_remote_events(&root).await.unwrap();
    assert!(matches!(rep, SyncRunReport::Completed { downloads: 1, .. }));
    assert_eq!(fs::read(sync_dir.join("page2.txt")).unwrap(), remote_bytes);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("202")
    );

    // Now test circuit breaker preserves cursor when an ActiveTwoWay root trips >50 deletes
    let tmp2 = TempDir::new().unwrap();
    let (store2, root2, sync_dir2) = setup_root(&tmp2, SyncMode::ActiveTwoWay);
    store2.set_event_stream_position("300").unwrap();
    let mut remote_entries = Vec::new();
    for i in 0..51 {
        let name = format!("cb_{i:02}.txt");
        let p = sync_dir2.join(&name);
        fs::write(&p, b"x").unwrap();
        let item = tracked_from_local_file(&root2, &format!("cb-{i}"), &name, &p, b"x", "e1");
        store2.upsert_tracked_item(&item).unwrap();
        fs::remove_file(&p).unwrap();
        remote_entries.push(serde_json::json!({
            "id": format!("cb-{i}"),
            "type": "file",
            "name": name,
            "size": 1,
            "sha1": item.sha1,
            "etag": "e1"
        }));
    }

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "300"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "301",
            "entries": [{ "event_id": "e3", "event_type": "ITEM_CREATE" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "301"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "301",
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": remote_entries
        })))
        .mount(&server)
        .await;

    let engine2 = make_engine(&server, store2.clone(), test_policy());
    let rep2 = engine2.apply_remote_events(&root2).await.unwrap();
    assert!(matches!(rep2, SyncRunReport::CircuitBreakerTripped { .. }));
    assert_eq!(
        store2.event_stream_position().unwrap().as_deref(),
        Some("300")
    );
}

#[tokio::test]
async fn test_download_preserves_content_modified_at_and_avoids_false_dirty_hash_on_rescan() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);

    let payload = b"remote-dataset-with-historical-mtime";
    let sha1 = hex::encode(Sha1::digest(payload));
    // Prefer content_modified_at (2022-05-01T10:20:30Z = 1651400430) over modified_at
    let content_ts = "2022-05-01T10:20:30Z";
    let modified_ts = "2026-11-26T00:00:00Z";

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "f-hist-1",
                    "type": "file",
                    "name": "historical.dat",
                    "size": payload.len(),
                    "sha1": sha1,
                    "etag": "e1",
                    "modified_at": modified_ts,
                    "content_modified_at": content_ts
                },
                {
                    "id": "f-fallback-1",
                    "type": "file",
                    "name": "fallback.dat",
                    "size": payload.len(),
                    "sha1": sha1,
                    "etag": "e2",
                    "modified_at": "2024-02-03T04:05:06Z"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-hist-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.as_slice()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-fallback-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, false).await.unwrap();
    assert!(matches!(rep, SyncRunReport::Completed { downloads: 2, .. }));

    let hist_meta = fs::metadata(sync_dir.join("historical.dat")).unwrap();
    let hist_secs = hist_meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(hist_secs, 1_651_400_430);

    let fallback_meta = fs::metadata(sync_dir.join("fallback.dat")).unwrap();
    let fallback_secs = fallback_meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(fallback_secs, 1_706_933_106);

    // Verify TrackedItem.local_mtime_ns matches disk mtime_ns and a subsequent full local scan
    // triggers 0 SHA-1 hash callbacks and 0 actions (preventing false dirty hashes on LowFreqClone 24h scans).
    let baseline = store.list_tracked_items_for_root(root.id).unwrap();
    let ignore = IgnoreFilter::load_from_root(&sync_dir, &[]);
    let local = scan_local_tree(&sync_dir, &ignore).unwrap();
    let remote = fetch_remote_tree(&engine.client, &root.box_folder_id, &ignore)
        .await
        .unwrap();

    let hash_calls = AtomicUsize::new(0);
    let outcome = openboxsync_core::reconciler::reconcile_three_way(
        root.id,
        &baseline,
        &local,
        &remote,
        &test_policy(),
        |_rel| {
            hash_calls.fetch_add(1, Ordering::SeqCst);
            None
        },
    );
    assert!(matches!(
        outcome,
        openboxsync_core::reconciler::ReconcileOutcome::Planned { ref actions } if actions.is_empty()
    ));
    assert_eq!(
        hash_calls.load(Ordering::SeqCst),
        0,
        "matching disk mtime_ns must prevent SHA-1 re-hashing on subsequent local scan"
    );
}

#[tokio::test]
async fn test_reconcile_local_subtrees_single_subfolder_edit_never_lists_or_touches_siblings() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let dir_a = sync_dir.join("sub_a");
    let dir_b = sync_dir.join("sub_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let file_a = dir_a.join("note.txt");
    let file_b = dir_b.join("sibling_huge.bin");
    fs::write(&file_a, b"v1-note").unwrap();
    fs::write(&file_b, b"sibling-v1").unwrap();

    for (box_id, rel, name, dir_path) in [
        ("fld-a", "sub_a", "sub_a", &dir_a),
        ("fld-b", "sub_b", "sub_b", &dir_b),
    ] {
        let (dev, ino) = dev_ino_for_path(dir_path);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: name.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: dev,
                local_ino: ino,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }

    let mut base_a =
        tracked_from_local_file(&root, "f-a", "sub_a/note.txt", &file_a, b"v1-note", "ea1");
    base_a.parent_box_id = Some("fld-a".to_string());
    store.upsert_tracked_item(&base_a).unwrap();

    let mut base_b = tracked_from_local_file(
        &root,
        "f-b",
        "sub_b/sibling_huge.bin",
        &file_b,
        b"sibling-v1",
        "eb1",
    );
    base_b.parent_box_id = Some("fld-b".to_string());
    store.upsert_tracked_item(&base_b).unwrap();

    // Edit note.txt in sub_a AND also modify sibling_huge.bin in sub_b (if sub_b were scanned it would upload!).
    let new_a = b"v2-updated-note";
    fs::write(&file_a, new_a).unwrap();
    fs::write(&file_b, b"sibling-dirty-should-not-be-scanned").unwrap();

    // Root "0" and sibling "fld-b" MUST NOT be listed!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-b/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // ONLY fld-a is listed and f-a is uploaded!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-a",
                "type": "file",
                "name": "note.txt",
                "size": 7,
                "sha1": base_a.sha1,
                "etag": "ea1",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-a/content"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-a",
                "type": "file",
                "name": "note.txt",
                "size": new_a.len(),
                "sha1": hex::encode(Sha1::digest(new_a)),
                "etag": "ea2",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine
        .reconcile_local_subtrees(&root, &["sub_a".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep,
        SyncRunReport::Completed {
            uploads: 1,
            downloads: 0,
            ..
        }
    ));
    assert_eq!(
        store
            .get_tracked_item_by_box_id("f-a")
            .unwrap()
            .unwrap()
            .etag
            .as_deref(),
        Some("ea2")
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("f-b")
            .unwrap()
            .unwrap()
            .etag
            .as_deref(),
        Some("eb1")
    );
}

#[tokio::test]
async fn test_reconcile_local_subtrees_cross_subfolder_move_and_safety_guard() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let dir_a = sync_dir.join("sub_a");
    let dir_b = sync_dir.join("sub_b");
    let dir_c = sync_dir.join("sub_c");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_c).unwrap();

    for (box_id, rel, dir_path) in [
        ("fld-a", "sub_a", &dir_a),
        ("fld-b", "sub_b", &dir_b),
        ("fld-c", "sub_c", &dir_c),
    ] {
        let (dev, ino) = dev_ino_for_path(dir_path);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: rel.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: dev,
                local_ino: ino,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }

    let payload = b"8gb-simulated-dataset-payload";
    let path_a = dir_a.join("big.bin");
    fs::write(&path_a, payload).unwrap();
    let mut base_big =
        tracked_from_local_file(&root, "f-big", "sub_a/big.bin", &path_a, payload, "e1");
    base_big.parent_box_id = Some("fld-a".to_string());
    store.upsert_tracked_item(&base_big).unwrap();

    // Part 1: Cross-subfolder `mv sub_a/big.bin sub_b/big.bin` with dirty_prefixes = ["sub_a", "sub_b"].
    // Must execute ONE PUT without listing root "0" or untouched sibling "fld-c", and zero uploads/deletes!
    let path_b = dir_b.join("big.bin");
    fs::rename(&path_a, &path_b).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-c/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": payload.len(),
                "sha1": base_big.sha1,
                "etag": "e1",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/f-big"))
        .respond_with(|req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["parent"]["id"], "fld-b");
            assert_eq!(body["name"], "big.bin");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": 29,
                "sha1": hex::encode(Sha1::digest(b"8gb-simulated-dataset-payload")),
                "etag": "e2",
                "parent": { "id": "fld-b", "type": "folder" }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-big"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep1 = engine
        .reconcile_local_subtrees(&root, &["sub_a".to_string(), "sub_b".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            remote_deletes: 0,
            ..
        }
    ));
    assert_eq!(
        store
            .get_tracked_item_by_box_id("f-big")
            .unwrap()
            .unwrap()
            .rel_path,
        "sub_b/big.bin"
    );

    // Part 2: Cross-folder move safety guard when ONLY source prefix ["sub_b"] is passed
    // after `mv sub_b/big.bin sub_c/big.bin` (destination sub_c was NOT in dirty_prefixes!).
    // Must detect moved inode, fall back to full root scan, and execute ONE PUT with ZERO DELETE!
    server.reset().await;
    let path_c = dir_c.join("big.bin");
    fs::rename(&path_b, &path_c).unwrap();

    // Local-first delta fallback MUST NOT crawl untouched Box root "0" or untouched sibling "sub_a"!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": payload.len(),
                "sha1": base_big.sha1,
                "etag": "e2",
                "parent": { "id": "fld-b", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-big"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-big",
            "type": "file",
            "name": "big.bin",
            "size": payload.len(),
            "sha1": base_big.sha1,
            "etag": "e2",
            "item_status": "active",
            "parent": { "id": "fld-b", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-c/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/f-big"))
        .respond_with(|req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["parent"]["id"], "fld-c");
            assert_eq!(body["name"], "big.bin");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": 29,
                "sha1": hex::encode(Sha1::digest(b"8gb-simulated-dataset-payload")),
                "etag": "e3",
                "parent": { "id": "fld-c", "type": "folder" }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-big"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let rep2 = engine
        .reconcile_local_subtrees(&root, &["sub_b".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            remote_deletes: 0,
            ..
        }
    ));
    assert_eq!(
        store
            .get_tracked_item_by_box_id("f-big")
            .unwrap()
            .unwrap()
            .rel_path,
        "sub_c/big.bin"
    );

    // Part 3: Genuine deletion (`rm sub_c/big.bin`) with ["sub_c"] deletes remotely without listing siblings!
    server.reset().await;
    fs::remove_file(&path_c).unwrap();
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-c/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": payload.len(),
                "sha1": base_big.sha1,
                "etag": "e3",
                "parent": { "id": "fld-c", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-big"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let rep3 = engine
        .reconcile_local_subtrees(&root, &["sub_c".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep3,
        SyncRunReport::Completed {
            remote_deletes: 1,
            ..
        }
    ));
    assert!(store.get_tracked_item_by_box_id("f-big").unwrap().is_none());
}

#[tokio::test]
async fn test_apply_remote_events_skips_unselected_folders_and_scopes_affected_folder() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);

    let dir_a = sync_dir.join("sub_a");
    let dir_b = sync_dir.join("sub_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    for (box_id, rel, dir_path) in [("fld-a", "sub_a", &dir_a), ("fld-b", "sub_b", &dir_b)] {
        let (dev, ino) = dev_ino_for_path(dir_path);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: rel.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: dev,
                local_ino: ino,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }
    store.set_event_stream_position("500").unwrap();

    // 1. Events strictly inside an unselected Box folder ("unselected-999") -> ZERO folder listings!
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "500"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "501",
            "entries": [
                {
                    "event_id": "ev-unselected-1",
                    "event_type": "ITEM_UPLOAD",
                    "source": {
                        "id": "f-unselected-1",
                        "type": "file",
                        "name": "other.pdf",
                        "parent": { "id": "unselected-999", "type": "folder" }
                    }
                },
                {
                    "event_id": "ev-comment-1",
                    "event_type": "COMMENT_CREATE",
                    "source": { "id": "c-1", "type": "comment" }
                }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "501"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "501",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let reports1 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(reports1.is_empty(), "untouched roots must be skipped");
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("501")
    );

    // 2. Event inside tracked subfolder `fld-a` -> ONLY `fld-a` is listed (0 calls to `0` or `fld-b`)!
    server.reset().await;
    let fresh_bytes = b"fresh-in-sub-a";
    let fresh_sha1 = hex::encode(Sha1::digest(fresh_bytes));
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "501"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "502",
            "entries": [{
                "event_id": "ev-sub-a-1",
                "event_type": "ITEM_CREATE",
                "source": {
                    "id": "f-fresh-a",
                    "type": "file",
                    "name": "fresh.txt",
                    "parent": { "id": "fld-a", "type": "folder" }
                }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "502"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "502",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-fresh-a",
                "type": "file",
                "name": "fresh.txt",
                "size": fresh_bytes.len(),
                "sha1": fresh_sha1,
                "etag": "efresh1",
                "content_modified_at": "2024-07-04T12:00:00Z",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-fresh-a/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(fresh_bytes.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let reports2 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert_eq!(reports2.len(), 1);
    assert!(matches!(
        reports2[0].1,
        SyncRunReport::Completed { downloads: 1, .. }
    ));
    assert_eq!(fs::read(dir_a.join("fresh.txt")).unwrap(), fresh_bytes);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("502")
    );

    // 3. Folder-tree rename (`ITEM_RENAME` on `fld-b`) falls back cleanly to full `fetch_remote_tree`!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "502"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "503",
            "entries": [{
                "event_id": "ev-fld-rename",
                "event_type": "ITEM_RENAME",
                "source": {
                    "id": "fld-b",
                    "type": "folder",
                    "name": "sub_b_renamed",
                    "parent": { "id": "0", "type": "folder" }
                }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "503"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "503",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-a", "type": "folder", "name": "sub_a", "etag": "ef1" },
                { "id": "fld-b", "type": "folder", "name": "sub_b_renamed", "etag": "ef2" }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-fresh-a",
                "type": "file",
                "name": "fresh.txt",
                "size": fresh_bytes.len(),
                "sha1": fresh_sha1,
                "etag": "efresh1",
                "content_modified_at": "2024-07-04T12:00:00Z",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let reports3 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert_eq!(reports3.len(), 1);
    assert!(matches!(
        reports3[0].1,
        SyncRunReport::Completed { local_moves: 1, .. }
    ));
    assert!(!dir_b.exists());
    assert!(sync_dir.join("sub_b_renamed").is_dir());
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("503")
    );
}

#[tokio::test]
async fn test_legacy_boxsync_root_marker_allows_safe_sync_and_deletes_without_reupload() {
    use openboxsync_core::startup::LEGACY_ROOT_MARKER_FILENAME;

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Replace `.openboxsync-root` with legacy `.boxsync-root` on disk to simulate an upgraded v0.1.0 sync folder
    let new_marker_path = sync_dir.join(ROOT_MARKER_FILENAME);
    let legacy_marker_path = sync_dir.join(LEGACY_ROOT_MARKER_FILENAME);
    fs::rename(&new_marker_path, &legacy_marker_path).unwrap();
    assert!(!new_marker_path.exists());
    assert!(legacy_marker_path.is_file());

    // Seed a tracked file that was deleted locally -> pre-delete verify_root_marker must accept `.boxsync-root`
    // and `.boxsync-root` itself must never be uploaded as a new local file.
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "f-legacy-del".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: "old_note.txt".to_string(),
            name: "old_note.txt".to_string(),
            size: 5,
            sha1: Some("a".repeat(40)),
            etag: Some("el1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1234),
            local_dev: Some(1),
            local_ino: Some(1),
            sync_state: SyncState::Synced,
            last_synced_at: Some(format_utc(Utc::now())),
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-legacy-del",
                "type": "file",
                "name": "old_note.txt",
                "size": 5,
                "sha1": "a".repeat(40),
                "etag": "el1",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-legacy-del"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep,
        SyncRunReport::Completed {
            remote_deletes: 1,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 0);
}

#[tokio::test]
async fn test_resumed_upload_session_merges_server_parts_and_recreates_expired_404_session() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let part_size: usize = 512 * 1024;
    let total_size = part_size * 2;
    let payload: Vec<u8> = (0..total_size).map(|i| ((i * 7) % 251) as u8).collect();
    let file_path = sync_dir.join("server-parts.bin");
    fs::write(&file_path, &payload).unwrap();

    // Case A: SQLite has 0 parts recorded, but Box's `list_parts` already has part 0 ->
    // upload_file_smart merges server-side parts and uploads ONLY part 1!
    let sess_a = "sess-list-merge";
    let sess_a_url = format!("{}/api/2.0/files/upload_sessions/{sess_a}", server.uri());
    let persisted_a = serde_json::json!({
        "endpoints": {
            "upload_part": sess_a_url,
            "commit": format!("{sess_a_url}/commit"),
            "abort": sess_a_url,
            "list_parts": format!("{sess_a_url}/parts")
        },
        "parts": []
    });
    let now = Utc::now();
    store
        .upsert_transfer_session(&TransferSession {
            session_id: sess_a.to_string(),
            sync_root_id: root.id,
            box_item_id: None,
            rel_path: "server-parts.bin".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: total_size as i64,
            part_size: part_size as i64,
            completed_parts_json: persisted_a.to_string(),
            etag: None,
            expires_at: format_utc(now + ChronoDuration::hours(12)),
            created_at: format_utc(now),
            updated_at: format_utc(now),
        })
        .unwrap();

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_a}/parts"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "part_id": "SRV-0",
                "offset": 0,
                "size": part_size,
                "sha1": hex::encode(Sha1::digest(&payload[..part_size]))
            }],
            "offset": 0,
            "total_count": 1
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("/api/2.0/files/upload_sessions/{sess_a}")))
        .and(header(
            "content-range",
            format!("bytes {part_size}-{}/{total_size}", total_size - 1).as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "part": {
                "part_id": "SRV-1",
                "offset": part_size,
                "size": part_size,
                "sha1": hex::encode(Sha1::digest(&payload[part_size..]))
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_a}/commit"
        )))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-srv-merged",
                "type": "file",
                "name": "server-parts.bin",
                "size": total_size,
                "etag": "0"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server);
    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: 512 * 1024,
        hash_buffer_bytes: 64 * 1024,
        part_upload_concurrency: 2,
        enable_delta_plan: false,
    };
    let out_a = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "server-parts.bin",
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            content_modified_at: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    assert!(out_a.resumed_session);
    assert_eq!(out_a.parts_reused, 1);
    assert_eq!(out_a.parts_uploaded, 1);
    assert!(store.get_transfer_session(sess_a).unwrap().is_none());

    // Case B: Persisted session returns 404 on `list_parts` -> deletes stale SQLite session
    // and transparently creates a fresh Box upload session!
    let sess_dead = "sess-dead-404";
    let sess_dead_url = format!("{}/api/2.0/files/upload_sessions/{sess_dead}", server.uri());
    let persisted_dead = serde_json::json!({
        "endpoints": {
            "upload_part": sess_dead_url,
            "commit": format!("{sess_dead_url}/commit"),
            "abort": sess_dead_url,
            "list_parts": format!("{sess_dead_url}/parts")
        },
        "parts": []
    });
    store
        .upsert_transfer_session(&TransferSession {
            session_id: sess_dead.to_string(),
            sync_root_id: root.id,
            box_item_id: None,
            rel_path: "server-parts.bin".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: total_size as i64,
            part_size: part_size as i64,
            completed_parts_json: persisted_dead.to_string(),
            etag: None,
            expires_at: format_utc(now + ChronoDuration::hours(12)),
            created_at: format_utc(now),
            updated_at: format_utc(now),
        })
        .unwrap();

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_dead}/parts"
        )))
        .respond_with(ResponseTemplate::new(404).set_body_string("session gone"))
        .expect(1)
        .mount(&server)
        .await;

    let sess_fresh = "sess-fresh-new";
    let sess_fresh_url = format!(
        "{}/api/2.0/files/upload_sessions/{sess_fresh}",
        server.uri()
    );
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": sess_fresh,
            "type": "upload_session",
            "part_size": part_size,
            "total_parts": 2,
            "session_expires_at": format_utc(now + ChronoDuration::hours(12)),
            "session_endpoints": {
                "upload_part": sess_fresh_url,
                "commit": format!("{sess_fresh_url}/commit"),
                "abort": sess_fresh_url,
                "list_parts": format!("{sess_fresh_url}/parts")
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("/api/2.0/files/upload_sessions/{sess_fresh}")))
        .and(header(
            "content-range",
            format!("bytes 0-{}/{total_size}", part_size - 1).as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "part": {
                "part_id": "NEW-0",
                "offset": 0,
                "size": part_size,
                "sha1": hex::encode(Sha1::digest(&payload[..part_size]))
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("/api/2.0/files/upload_sessions/{sess_fresh}")))
        .and(header(
            "content-range",
            format!("bytes {part_size}-{}/{total_size}", total_size - 1).as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "part": {
                "part_id": "NEW-1",
                "offset": part_size,
                "size": part_size,
                "sha1": hex::encode(Sha1::digest(&payload[part_size..]))
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_fresh}/commit"
        )))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-fresh-ok",
                "type": "file",
                "name": "server-parts.bin",
                "size": total_size,
                "etag": "0"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let out_b = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "server-parts.bin",
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            content_modified_at: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    assert!(!out_b.resumed_session);
    assert_eq!(out_b.parts_reused, 0);
    assert_eq!(out_b.parts_uploaded, 2);
    assert!(store.get_transfer_session(sess_dead).unwrap().is_none());
    assert!(store.get_transfer_session(sess_fresh).unwrap().is_none());
}

#[tokio::test]
async fn test_chunked_upload_prefers_authoritative_server_part_ids_and_recovers_commit_400() {
    use chrono::Duration as ChronoDuration;
    use wiremock::matchers::body_string_contains;

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let part_size: usize = 64 * 1024;
    let total_size = part_size * 2;
    let mut payload = vec![0x33u8; part_size];
    payload.extend(vec![0x44u8; part_size]);
    let file_path = sync_dir.join("stale-partid.bin");
    fs::write(&file_path, &payload).unwrap();

    let sha_p0 = hex::encode(Sha1::digest(&payload[..part_size]));
    let sha_p1 = hex::encode(Sha1::digest(&payload[part_size..]));
    let now = Utc::now();

    // Case A: Local SQLite holds a stale `part_id` (`STALE-0`) for offset 0, while Box's
    // `list_parts` returns the authoritative `AUTH-0` and `AUTH-1`. Resume must prefer Box's
    // authoritative IDs and commit with 0 re-uploaded parts!
    let sess_a = "sess-stale-resume";
    let sess_a_url = format!("{}/api/2.0/files/upload_sessions/{sess_a}", server.uri());
    let persisted_a = serde_json::json!({
        "endpoints": {
            "upload_part": sess_a_url,
            "commit": format!("{sess_a_url}/commit"),
            "abort": sess_a_url,
            "list_parts": format!("{sess_a_url}/parts")
        },
        "parts": [
            { "part_id": "STALE-0", "offset": 0, "size": part_size, "sha1": sha_p0 },
            { "part_id": "AUTH-1", "offset": part_size, "size": part_size, "sha1": sha_p1 }
        ]
    });
    store
        .upsert_transfer_session(&TransferSession {
            session_id: sess_a.to_string(),
            sync_root_id: root.id,
            box_item_id: None,
            rel_path: "stale-partid.bin".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: total_size as i64,
            part_size: part_size as i64,
            completed_parts_json: persisted_a.to_string(),
            etag: None,
            expires_at: format_utc(now + ChronoDuration::hours(12)),
            created_at: format_utc(now),
            updated_at: format_utc(now),
        })
        .unwrap();

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_a}/parts"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "part_id": "AUTH-0", "offset": 0, "size": part_size, "sha1": sha_p0 },
                { "part_id": "AUTH-1", "offset": part_size, "size": part_size, "sha1": sha_p1 }
            ],
            "total_count": 2,
            "offset": 0
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_a}/commit"
        )))
        .and(body_string_contains("\"AUTH-0\""))
        .and(body_string_contains("\"AUTH-1\""))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-auth-commit",
                "type": "file",
                "name": "stale-partid.bin",
                "size": total_size,
                "etag": "0"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server);
    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: 1024,
        part_upload_concurrency: 2,
        enable_delta_plan: false,
        ..TransferConfig::default()
    };

    let out_a = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "stale-partid.bin",
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            content_modified_at: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    assert!(out_a.resumed_session);
    assert_eq!(out_a.parts_reused, 2);
    assert_eq!(out_a.parts_uploaded, 0);
    assert_eq!(out_a.entry.id, "f-auth-commit");
    assert!(store.get_transfer_session(sess_a).unwrap().is_none());

    // Case B: Mid-flight commit 400 (`partId ... does not match any part IDs in server parts`)
    // triggers authoritative `list_parts` refresh and retries commit cleanly with 0 re-uploads!
    server.reset().await;
    let sess_b = "sess-commit-400";
    let sess_b_url = format!("{}/api/2.0/files/upload_sessions/{sess_b}", server.uri());
    let persisted_b = serde_json::json!({
        "endpoints": {
            "upload_part": sess_b_url,
            "commit": format!("{sess_b_url}/commit"),
            "abort": sess_b_url,
            "list_parts": format!("{sess_b_url}/parts")
        },
        "parts": [
            { "part_id": "OLD-0", "offset": 0, "size": part_size, "sha1": sha_p0 },
            { "part_id": "OLD-1", "offset": part_size, "size": part_size, "sha1": sha_p1 }
        ]
    });
    store
        .upsert_transfer_session(&TransferSession {
            session_id: sess_b.to_string(),
            sync_root_id: root.id,
            box_item_id: None,
            rel_path: "stale-partid.bin".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: total_size as i64,
            part_size: part_size as i64,
            completed_parts_json: persisted_b.to_string(),
            etag: None,
            expires_at: format_utc(now + ChronoDuration::hours(12)),
            created_at: format_utc(now),
            updated_at: format_utc(now),
        })
        .unwrap();

    // First `list_parts` (on resume) returns OLD-0/OLD-1; second `list_parts` (after commit 400)
    // returns server-updated FRESH-0/OLD-1.
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_b}/parts"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "part_id": "OLD-0", "offset": 0, "size": part_size, "sha1": sha_p0 },
                { "part_id": "OLD-1", "offset": part_size, "size": part_size, "sha1": sha_p1 }
            ],
            "total_count": 2,
            "offset": 0
        })))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_b}/parts"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "part_id": "FRESH-0", "offset": 0, "size": part_size, "sha1": sha_p0 },
                { "part_id": "OLD-1", "offset": part_size, "size": part_size, "sha1": sha_p1 }
            ],
            "total_count": 2,
            "offset": 0
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_b}/commit"
        )))
        .and(body_string_contains("\"OLD-0\""))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "type": "error",
            "status": 400,
            "code": "bad_request",
            "message": "Request part offset=0, partId=PartId(OLD-0) does not match any part IDs in server parts"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!(
            "/api/2.0/files/upload_sessions/{sess_b}/commit"
        )))
        .and(body_string_contains("\"FRESH-0\""))
        .and(body_string_contains("\"OLD-1\""))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-commit-400-recovered",
                "type": "file",
                "name": "stale-partid.bin",
                "size": total_size,
                "etag": "0"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let out_b = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "stale-partid.bin",
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            content_modified_at: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    assert_eq!(out_b.entry.id, "f-commit-400-recovered");
    assert_eq!(out_b.parts_uploaded, 0);
    assert!(store.get_transfer_session(sess_b).unwrap().is_none());
}

#[tokio::test]
async fn test_remote_events_in_excluded_subfolders_skip_full_crawl_and_nested_new_folders_scope_to_anchor(
) {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);

    let dir_a = sync_dir.join("sub_a");
    let dir_b = sync_dir.join("sub_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    for (box_id, rel, dir_path) in [("fld-a", "sub_a", &dir_a), ("fld-b", "sub_b", &dir_b)] {
        let (dev, ino) = dev_ino_for_path(dir_path);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: rel.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: dev,
                local_ino: ino,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }

    // Register top-level and nested selective-sync exclusion rules on root "0".
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "excl-top-id")
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "ExcludedTop")
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "sub_a/ExcludedNested")
        .unwrap();
    store.set_event_stream_position("900").unwrap();

    // 1. Events inside excluded subfolders (with root "0" in `path_collection`) plus structural
    //    folder rename/trash on an excluded top-level folder -> ZERO folder listing calls!
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "900"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "901",
            "entries": [
                {
                    "event_id": "ev-excl-deep-file",
                    "event_type": "ITEM_UPLOAD",
                    "source": {
                        "id": "f-excl-1",
                        "type": "file",
                        "name": "secret.bin",
                        "parent": { "id": "excl-child-1", "type": "folder", "name": "Nested" },
                        "path_collection": {
                            "entries": [
                                { "id": "0", "type": "folder", "name": "All Files" },
                                { "id": "excl-top-id", "type": "folder", "name": "ExcludedTop" },
                                { "id": "excl-child-1", "type": "folder", "name": "Nested" }
                            ]
                        }
                    }
                },
                {
                    "event_id": "ev-excl-top-rename",
                    "event_type": "ITEM_RENAME",
                    "source": {
                        "id": "excl-top-id",
                        "type": "folder",
                        "name": "ExcludedTopRenamed",
                        "parent": { "id": "0", "type": "folder", "name": "All Files" },
                        "path_collection": {
                            "entries": [
                                { "id": "0", "type": "folder", "name": "All Files" }
                            ]
                        }
                    }
                },
                {
                    "event_id": "ev-excl-nested-rel",
                    "event_type": "ITEM_CREATE",
                    "source": {
                        "id": "f-excl-2",
                        "type": "file",
                        "name": "report.pdf",
                        "parent": { "id": "excl-nested-leaf", "type": "folder", "name": "Deep" },
                        "path_collection": {
                            "entries": [
                                { "id": "0", "type": "folder", "name": "All Files" },
                                { "id": "fld-a", "type": "folder", "name": "sub_a" },
                                { "id": "excl-nested-mid", "type": "folder", "name": "ExcludedNested" },
                                { "id": "excl-nested-leaf", "type": "folder", "name": "Deep" }
                            ]
                        }
                    }
                }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "901"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "901",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    for forbidden in ["0", "fld-a", "fld-b"] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/{forbidden}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep1 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(
        rep1.is_empty(),
        "events inside excluded folders must never trigger root or folder sync"
    );
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("901")
    );

    // 2. Event inside a newly created non-excluded nested subfolder under `fld-a` (`sub_a`) ->
    //    scopes strictly to deepest tracked ancestor `fld-a` and fetches ONLY the new subtree
    //    (0 calls to root `0` or sibling `fld-b`)!
    server.reset().await;
    let note_bytes = b"nested-new-folder-note";
    let note_sha1 = hex::encode(Sha1::digest(note_bytes));
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "901"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "902",
            "entries": [{
                "event_id": "ev-new-nested-file",
                "event_type": "ITEM_UPLOAD",
                "source": {
                    "id": "f-nested-note",
                    "type": "file",
                    "name": "note.txt",
                    "parent": { "id": "fld-grandchild", "type": "folder", "name": "grandchild" },
                    "path_collection": {
                        "entries": [
                            { "id": "0", "type": "folder", "name": "All Files" },
                            { "id": "fld-a", "type": "folder", "name": "sub_a" },
                            { "id": "fld-new-child", "type": "folder", "name": "new_child" },
                            { "id": "fld-grandchild", "type": "folder", "name": "grandchild" }
                        ]
                    }
                }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "902"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "902",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    for forbidden in ["0", "fld-b"] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/{forbidden}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-new-child",
                "type": "folder",
                "name": "new_child",
                "etag": "e-nc",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-new-child/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-grandchild",
                "type": "folder",
                "name": "grandchild",
                "etag": "e-gc",
                "parent": { "id": "fld-new-child", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-grandchild/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-nested-note",
                "type": "file",
                "name": "note.txt",
                "size": note_bytes.len(),
                "sha1": note_sha1,
                "etag": "e-note",
                "parent": { "id": "fld-grandchild", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-nested-note/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "e-note")
                .set_body_bytes(note_bytes.to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let rep2 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert_eq!(rep2.len(), 1);
    assert_eq!(
        fs::read(sync_dir.join("sub_a/new_child/grandchild/note.txt")).unwrap(),
        note_bytes
    );
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("902")
    );

    // 3. Non-structural ITEM_MODIFY on already-tracked folder `fld-a` must NOT crawl root `0`
    //    or sibling `fld-b`!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "902"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "903",
            "entries": [{
                "event_id": "ev-tracked-folder-mod",
                "event_type": "ITEM_MODIFY",
                "source": {
                    "id": "fld-a",
                    "type": "folder",
                    "name": "sub_a",
                    "parent": { "id": "0", "type": "folder", "name": "All Files" }
                }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "903"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "903",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    for forbidden in ["0", "fld-b", "fld-new-child", "fld-grandchild"] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/{forbidden}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-new-child",
                "type": "folder",
                "name": "new_child",
                "etag": "e-nc",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let rep3 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert_eq!(rep3.len(), 1);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("903")
    );
}

#[tokio::test]
async fn test_reconcile_subtree_from_box_hydrates_only_target_without_crawling_siblings() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);
    fs::create_dir_all(root_dir.join("UntouchedSibling")).unwrap();

    // Seed an already-tracked sibling folder that MUST NOT be listed during subtree hydration.
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "fld-untouched".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            rel_path: "UntouchedSibling".to_string(),
            name: "UntouchedSibling".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            sha1: None,
            etag: Some("e-u".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();

    // UntouchedSibling must receive ZERO Box API calls!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-untouched/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let doc_bytes = b"scoped-folder-doc";
    let doc_sha1 = hex::encode(Sha1::digest(doc_bytes));
    let single_bytes = b"scoped-single-file";
    let single_sha1 = hex::encode(Sha1::digest(single_bytes));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "fld-untouched",
                    "type": "folder",
                    "name": "UntouchedSibling",
                    "etag": "e-u",
                    "parent": { "id": "0", "type": "folder" }
                },
                {
                    "id": "fld-wanted",
                    "type": "folder",
                    "name": "Wanted",
                    "etag": "e-w",
                    "parent": { "id": "0", "type": "folder" }
                },
                {
                    "id": "file-single",
                    "type": "file",
                    "name": "Single.txt",
                    "size": single_bytes.len(),
                    "sha1": single_sha1,
                    "etag": "e-s",
                    "parent": { "id": "0", "type": "folder" }
                }
            ]
        })))
        .expect(2)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-wanted/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-wanted-doc",
                "type": "file",
                "name": "doc.txt",
                "size": doc_bytes.len(),
                "sha1": doc_sha1,
                "etag": "e-wd",
                "parent": { "id": "fld-wanted", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file-wanted-doc/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(doc_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file-single/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(single_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());

    // 1. Hydrate strictly the `Wanted` subfolder -> downloads `Wanted/doc.txt`, does not download
    //    `Single.txt` or list `UntouchedSibling`!
    let rep_dir = engine
        .reconcile_subtree_from_box(&root, "Wanted", true)
        .await
        .unwrap();
    assert!(matches!(
        rep_dir,
        SyncRunReport::Completed { downloads: 1, .. }
    ));
    assert_eq!(
        fs::read(root_dir.join("Wanted/doc.txt")).unwrap(),
        doc_bytes
    );
    assert!(!root_dir.join("Single.txt").exists());

    // 2. Hydrate strictly the single top-level file `Single.txt` -> downloads ONLY `Single.txt`!
    let rep_file = engine
        .reconcile_subtree_from_box(&root, "Single.txt", true)
        .await
        .unwrap();
    assert!(matches!(
        rep_file,
        SyncRunReport::Completed { downloads: 1, .. }
    ));
    assert_eq!(fs::read(root_dir.join("Single.txt")).unwrap(), single_bytes);
}

#[tokio::test]
async fn test_local_first_delete_and_move_on_non_posix_fuseblk_never_crawls_untouched_folders() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("BoxSync");
    fs::create_dir_all(root_dir.join("UntouchedA")).unwrap();
    fs::create_dir_all(root_dir.join("UntouchedB")).unwrap();
    fs::create_dir_all(root_dir.join("Active")).unwrap();
    fs::create_dir_all(root_dir.join("Dest")).unwrap();

    let untouched_file = root_dir.join("UntouchedA/keep.txt");
    let remove_file = root_dir.join("remove_me.txt");
    let move_src = root_dir.join("Active/big_move.bin");
    let move_payload = b"unique payload for non-posix fuseblk size+sha1 move detection!";
    let move_sha1 = hex::encode(Sha1::digest(move_payload));
    fs::write(&untouched_file, b"untouched").unwrap();
    fs::write(&remove_file, b"delete me").unwrap();
    fs::write(&move_src, move_payload).unwrap();

    // Simulate a VeraCrypt / NTFS `fuseblk` mount where `supports_reliable_posix_inodes() == false`.
    let mount_table = MountTable::from_entries([(tmp.path().to_path_buf(), Some("fuseblk"))]);
    assert!(!mount_table.supports_reliable_posix_inodes(&root_dir));

    let root = initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    let now = format_utc(Utc::now());
    let mtime_of = |p: &std::path::Path| {
        openboxsync_core::transfers::metadata_mtime_ns(&fs::symlink_metadata(p).unwrap())
    };
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-ua".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "UntouchedA".to_string(),
                name: "UntouchedA".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-ua".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-ua-keep".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-ua".to_string()),
                item_type: ItemType::File,
                rel_path: "UntouchedA/keep.txt".to_string(),
                name: "keep.txt".to_string(),
                size: 9,
                sha1: Some(hex::encode(Sha1::digest(b"untouched"))),
                etag: Some("e-keep".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_of(&untouched_file),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-ub".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "UntouchedB".to_string(),
                name: "UntouchedB".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-ub".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-active".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Active".to_string(),
                name: "Active".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-act".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-dest".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Dest".to_string(),
                name: "Dest".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-dest".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-del".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::File,
                rel_path: "remove_me.txt".to_string(),
                name: "remove_me.txt".to_string(),
                size: 9,
                sha1: Some(hex::encode(Sha1::digest(b"delete me"))),
                etag: Some("e-del".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_of(&remove_file),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-move".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-active".to_string()),
                item_type: ItemType::File,
                rel_path: "Active/big_move.bin".to_string(),
                name: "big_move.bin".to_string(),
                size: move_payload.len() as i64,
                sha1: Some(move_sha1.clone()),
                etag: Some("e-mv".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_of(&move_src),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();

    // Perform local delete + cross-folder move on the `fuseblk` volume!
    fs::remove_file(&remove_file).unwrap();
    fs::rename(&move_src, root_dir.join("Dest/big_move.bin")).unwrap();

    let server = MockServer::start().await;

    // Untouched remote folders and root "0" MUST NEVER be crawled!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-ua/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-ub/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Only the 2 changed items + destination parent `fld-dest` are queried!
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-del"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "file-del",
            "type": "file",
            "name": "remove_me.txt",
            "size": 9,
            "sha1": hex::encode(Sha1::digest(b"delete me")),
            "etag": "e-del",
            "item_status": "active",
            "parent": { "id": "0", "type": "folder" }
        })))
        .expect(1..)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file-move"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "file-move",
            "type": "file",
            "name": "big_move.bin",
            "size": move_payload.len(),
            "sha1": move_sha1,
            "etag": "e-mv",
            "item_status": "active",
            "parent": { "id": "fld-active", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-dest/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file-del"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/2.0/files/file-move"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "file-move",
            "type": "file",
            "name": "big_move.bin",
            "size": move_payload.len(),
            "sha1": move_sha1,
            "etag": "e-mv-2",
            "item_status": "active",
            "parent": { "id": "fld-dest", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy()).with_mount_table(mount_table);

    // Calling scoped `reconcile_local_subtrees` for ONLY `remove_me.txt` triggers the `!trust_inodes`
    // fallback -> MUST run `reconcile_local_full_disk_diff` (0 untouched remote folders crawled!),
    // delete `file-del`, and server-side move `file-move` to `Dest/big_move.bin` with 0 re-uploads!
    let report = engine
        .reconcile_local_subtrees(&root, &["remove_me.txt".to_string()])
        .await
        .unwrap();
    assert!(
        matches!(
            report,
            SyncRunReport::Completed {
                remote_deletes: 1,
                remote_moves: 1,
                uploads: 0,
                ..
            }
        ),
        "unexpected report: {report:?}"
    );
    assert!(store
        .get_tracked_item_by_box_id("file-del")
        .unwrap()
        .is_none());
    let moved_item = store
        .get_tracked_item_by_box_id("file-move")
        .unwrap()
        .unwrap();
    assert_eq!(moved_item.rel_path, "Dest/big_move.bin");
}

#[tokio::test]
async fn test_clean_folder_delete_collapses_to_single_recursive_box_delete_and_circuit_breaker_report(
) {
    use openboxsync_core::ipc::load_circuit_breaker_report;

    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let exp_dir = sync_dir.join("Exp-Results");
    let run_dir = exp_dir.join("RunA");
    fs::create_dir_all(&run_dir).unwrap();

    let now = format_utc(Utc::now());
    let mut tracked = vec![
        TrackedItem {
            box_id: "fld-exp".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Exp-Results".to_string(),
            name: "Exp-Results".to_string(),
            size: 0,
            sha1: None,
            etag: Some("e-exp".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "fld-run".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-exp".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Exp-Results/RunA".to_string(),
            name: "RunA".to_string(),
            size: 0,
            sha1: None,
            etag: Some("e-run".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
    ];

    let mut run_entries = Vec::new();
    let mut expected_bytes = 0u64;
    for i in 0..55usize {
        let name = format!("sample_{i:02}.csv");
        let payload = format!("row-{i:02}-payload-data").into_bytes();
        expected_bytes += payload.len() as u64;
        let sha1_hex = hex::encode(Sha1::digest(&payload));
        let fpath = run_dir.join(&name);
        fs::write(&fpath, &payload).unwrap();
        let meta = fs::symlink_metadata(&fpath).unwrap();
        let mtime = openboxsync_core::transfers::metadata_mtime_ns(&meta);
        tracked.push(TrackedItem {
            box_id: format!("file-exp-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("fld-run".to_string()),
            item_type: ItemType::File,
            rel_path: format!("Exp-Results/RunA/{name}"),
            name: name.clone(),
            size: payload.len() as i64,
            sha1: Some(sha1_hex.clone()),
            etag: Some(format!("ef-{i}")),
            remote_modified_at: None,
            local_mtime_ns: mtime,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
        run_entries.push(serde_json::json!({
            "id": format!("file-exp-{i}"),
            "type": "file",
            "name": name,
            "size": payload.len(),
            "sha1": sha1_hex,
            "etag": format!("ef-{i}"),
            "item_status": "active",
            "parent": { "id": "fld-run", "type": "folder" }
        }));
    }
    store.bulk_upsert_tracked_items(&tracked).unwrap();

    // Remove the entire local folder `Exp-Results/` (> 50 files).
    fs::remove_dir_all(&exp_dir).unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-exp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-exp",
            "type": "folder",
            "name": "Exp-Results",
            "etag": "e-exp",
            "item_status": "active",
            "parent": { "id": "0", "type": "folder" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-exp/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-run",
                "type": "folder",
                "name": "RunA",
                "etag": "e-run",
                "item_status": "active",
                "parent": { "id": "fld-exp", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-run/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": run_entries
        })))
        .mount(&server)
        .await;
    // Per-file DELETE must NEVER be called once recursive folder delete runs (nor when tripped)!
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file-exp-0"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());

    // 1. Default 50-file circuit breaker trips and persists rich CircuitBreakerReport in SQLite!
    let rep1 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::CircuitBreakerTripped {
            detected_file_deletes: 55,
            limit: 50,
            ..
        }
    ));
    let cb = load_circuit_breaker_report(&store).expect("persisted circuit breaker report");
    assert_eq!(cb.sync_root_id, root.id);
    assert_eq!(cb.detected_file_deletes, 55);
    assert_eq!(cb.total_bytes, expected_bytes);
    assert_eq!(cb.topmost_missing_prefixes, vec!["Exp-Results".to_string()]);
    assert_eq!(cb.folder_summaries.len(), 1);
    assert_eq!(cb.folder_summaries[0].folder_path, "Exp-Results/RunA");
    assert_eq!(cb.folder_summaries[0].file_count, 55);
    assert_eq!(cb.folder_summaries[0].total_bytes, expected_bytes);
    assert_eq!(cb.sample_paths.len(), 50);

    // 2. One-shot approved delete collapses all 57 items (2 folders + 55 files) into ONE recursive
    //    `DELETE /2.0/folders/fld-exp?recursive=true` Box API call and clears SQLite cleanly!
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-exp"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let mut approved_policy = engine.policy().clone();
    approved_policy.max_local_deletes_per_batch = usize::MAX;
    let approved_engine = engine.with_policy_override(approved_policy);
    let rep2 = approved_engine
        .reconcile_local_full_disk_diff(&root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2,
            SyncRunReport::Completed {
                remote_deletes: 57,
                ..
            }
        ),
        "expected 57 collapsed remote deletes, got {rep2:?}"
    );
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 0);
}

#[tokio::test]
async fn test_untracked_remote_item_trash_without_parent_skips_full_crawl_and_advances_cursor() {
    let tmp = TempDir::new().unwrap();
    let (store, root, _sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);
    store.set_event_stream_position("pos-100").unwrap();

    // Box strips `parent` and `path_collection` from `ITEM_TRASH` events inside a deleted folder.
    // Because none of these `box_id`s are tracked locally, `apply_remote_events` MUST treat them
    // as no-ops (0 folder listings) and advance `event_stream_position` cleanly to `pos-200`.
    let mut entries = Vec::new();
    for i in 0..25 {
        entries.push(serde_json::json!({
            "event_id": format!("ev-folder-{i}"),
            "event_type": "ITEM_TRASH",
            "source": {
                "id": format!("trashed-fld-{i}"),
                "type": "folder",
                "name": format!("DeletedSub_{i}")
            }
        }));
        entries.push(serde_json::json!({
            "event_id": format!("ev-file-{i}"),
            "event_type": "ITEM_TRASH",
            "source": {
                "id": format!("trashed-file-{i}"),
                "type": "file",
                "name": format!("deleted_{i}.csv")
            }
        }));
    }

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "pos-100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "pos-200",
            "entries": entries
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "pos-200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "pos-200",
            "entries": []
        })))
        .mount(&server)
        .await;
    // Full-root Box crawl MUST NOT be triggered!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.apply_remote_events(&root).await.unwrap();
    assert_eq!(rep, SyncRunReport::empty_completed());
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("pos-200")
    );
}

#[tokio::test]
async fn test_event_stream_page_cap_classifies_incrementally_without_full_root_crawl_and_signals_more_pages(
) {
    let tmp = TempDir::new().unwrap();
    let (store, root, _sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Exclude the noisy shared folder generating 55 small pages of Box events.
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "noisy-excl-folder")
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "NoisyShared")
        .unwrap();
    store.set_event_stream_position("p0").unwrap();

    let server = MockServer::start().await;
    for p in 0..55 {
        let cur = format!("p{p}");
        let next = format!("p{}", p + 1);
        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .and(query_param("stream_position", cur.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "next_stream_position": next,
                "entries": [{
                    "event_id": format!("ev-p{p}"),
                    "event_type": "ITEM_UPLOAD",
                    "source": {
                        "id": format!("f-excl-{p}"),
                        "type": "file",
                        "name": format!("batch_{p}.txt"),
                        "parent": { "id": "noisy-excl-folder", "type": "folder", "name": "NoisyShared" },
                        "path_collection": {
                            "entries": [
                                { "id": "0", "type": "folder", "name": "All Files" },
                                { "id": "noisy-excl-folder", "type": "folder", "name": "NoisyShared" }
                            ]
                        }
                    }
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "p55"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "p55",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Must NEVER escalate to a full-root Box folder crawl when hitting MAX_EVENT_PAGES!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());

    // Batch 1 drains pages 0..50, skips excluded events with 0 folder API calls, advances cursor to p50,
    // and sets `has_more_pages = true` without triggering `full_invalidation`.
    let out1 = engine
        .consume_remote_events(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(out1.reports.is_empty());
    assert_eq!(out1.events.len(), 50);
    assert!(!out1.full_invalidation);
    assert!(out1.has_more_pages);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("p50")
    );

    // Batch 2 drains remaining pages 50..55, advances cursor to p55, and settles with `has_more_pages = false`.
    let out2 = engine
        .consume_remote_events(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(out2.reports.is_empty());
    assert_eq!(out2.events.len(), 5);
    assert!(!out2.full_invalidation);
    assert!(!out2.has_more_pages);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("p55")
    );
}

#[tokio::test]
async fn test_folder_rename_with_50_subfolders_and_200_files_on_non_posix_mount_executes_single_put(
) {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join(".AppImage.home");
    let store = Arc::new(StateStore::open(&home.join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("VeraCryptBox");
    fs::create_dir_all(&root_dir).unwrap();

    // Simulate a non-POSIX-inode `fuseblk` mount (`supports_reliable_posix_inodes == false`).
    let mount_table = MountTable::from_entries([(tmp.path().to_path_buf(), Some("fuseblk"))]);
    assert!(!mount_table.supports_reliable_posix_inodes(&root_dir));

    let root = initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    // Populate `FolderA` locally and in SQLite with 50 subfolders and 200 files (4 files per subfolder).
    let folder_a = root_dir.join("FolderA");
    fs::create_dir_all(&folder_a).unwrap();
    let now = format_utc(Utc::now());
    let mut tracked_batch = Vec::with_capacity(251);
    tracked_batch.push(TrackedItem {
        box_id: "fld-a-root".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::Folder,
        rel_path: "FolderA".to_string(),
        name: "FolderA".to_string(),
        size: 0,
        sha1: None,
        etag: Some("stale-etag-0".to_string()),
        remote_modified_at: None,
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    });

    for s in 0..50usize {
        let sub_rel = format!("FolderA/sub_{s:02}");
        let sub_dir = root_dir.join(&sub_rel);
        fs::create_dir_all(&sub_dir).unwrap();
        let sub_box_id = format!("fld-sub-{s:02}");
        tracked_batch.push(TrackedItem {
            box_id: sub_box_id.clone(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-a-root".to_string()),
            item_type: ItemType::Folder,
            rel_path: sub_rel.clone(),
            name: format!("sub_{s:02}"),
            size: 0,
            sha1: None,
            etag: Some("e-sub".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });

        for f in 0..4usize {
            let file_idx = s * 4 + f;
            let file_name = format!("doc_{file_idx:03}.txt");
            let file_rel = format!("{sub_rel}/{file_name}");
            let file_path = root_dir.join(&file_rel);
            let payload = format!("folder-coalesce-payload-{s:02}-{f:02}-unique-bytes");
            fs::write(&file_path, payload.as_bytes()).unwrap();
            let sha1 = hex::encode(Sha1::digest(payload.as_bytes()));
            let mtime_ns = openboxsync_core::transfers::metadata_mtime_ns(
                &fs::symlink_metadata(&file_path).unwrap(),
            );
            tracked_batch.push(TrackedItem {
                box_id: format!("file-{file_idx:03}"),
                sync_root_id: root.id,
                parent_box_id: Some(sub_box_id.clone()),
                item_type: ItemType::File,
                rel_path: file_rel,
                name: file_name,
                size: payload.len() as i64,
                sha1: Some(sha1),
                etag: Some("e-file".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_ns,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            });
        }
    }
    assert_eq!(tracked_batch.len(), 251);
    store.bulk_upsert_tracked_items(&tracked_batch).unwrap();

    // Rename `FolderA` -> `FolderB` locally on the simulated `fuseblk` drive.
    fs::rename(root_dir.join("FolderA"), root_dir.join("FolderB")).unwrap();

    // Also exercise Box's stale-folder-etag `412 Precondition Failed` retry on folder rename:
    // First PUT with `If-Match: stale-etag-0` returns 412 -> `GET /2.0/folders/fld-a-root` returns
    // fresh `etag: fresh-etag-9` (still named `FolderA` under `0`) -> second PUT succeeds!
    let put_calls = Arc::new(AtomicUsize::new(0));
    let put_calls_srv = Arc::clone(&put_calls);
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/fld-a-root"))
        .respond_with(move |req: &Request| {
            let call = put_calls_srv.fetch_add(1, Ordering::SeqCst);
            let if_match = req
                .headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if call == 0 {
                assert_eq!(if_match, "stale-etag-0");
                ResponseTemplate::new(412).set_body_json(serde_json::json!({
                    "type": "error",
                    "status": 412,
                    "code": "precondition_failed",
                    "message": "Folder etag incremented by earlier child uploads"
                }))
            } else {
                assert_eq!(if_match, "fresh-etag-9");
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["name"], "FolderB");
                assert_eq!(body["parent"]["id"], "0");
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "fld-a-root",
                    "type": "folder",
                    "name": "FolderB",
                    "etag": "renamed-etag-10",
                    "parent": { "id": "0", "type": "folder" }
                }))
            }
        })
        .expect(2)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a-root"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-a-root",
            "type": "folder",
            "name": "FolderA",
            "etag": "fresh-etag-9",
            "parent": { "id": "0", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Strict O(1) gate: ZERO folder-items crawls, ZERO folder creates, ZERO file uploads/moves, ZERO deletes!
    for forbidden_method in ["POST", "DELETE"] {
        Mock::given(method(forbidden_method))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy()).with_mount_table(mount_table);
    let report = engine
        .reconcile_local_scoped_with_hooks(
            &root,
            &["FolderA".to_string(), "FolderB".to_string()],
            true,
            None,
            None,
        )
        .await
        .unwrap();

    match report {
        SyncRunReport::Completed {
            remote_moves,
            uploads,
            downloads,
            remote_deletes,
            local_deletes,
            ..
        } => {
            assert_eq!(remote_moves, 1, "must execute a single folder move");
            assert_eq!(uploads, 0);
            assert_eq!(downloads, 0);
            assert_eq!(remote_deletes, 0);
            assert_eq!(local_deletes, 0);
        }
        other => panic!("expected Completed report, got {other:?}"),
    }

    let all_rows = store.list_tracked_items_for_root(root.id).unwrap();
    assert_eq!(all_rows.len(), 251);
    assert!(
        all_rows
            .iter()
            .all(|r| r.rel_path == "FolderB" || r.rel_path.starts_with("FolderB/")),
        "every single tracked subfolder and file must be rewritten under FolderB/*"
    );
    let sample_file = store
        .get_tracked_item_by_box_id("file-199")
        .unwrap()
        .unwrap();
    assert_eq!(sample_file.rel_path, "FolderB/sub_49/doc_199.txt");
}

#[tokio::test]
async fn test_zero_byte_files_never_paired_as_moves_on_non_posix_mount() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join(".AppImage.home");
    let store = Arc::new(StateStore::open(&home.join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("FuseblkBox");
    fs::create_dir_all(root_dir.join("FolderA")).unwrap();
    fs::create_dir_all(root_dir.join("FolderB")).unwrap();

    let mount_table = MountTable::from_entries([(tmp.path().to_path_buf(), Some("fuseblk"))]);
    assert!(!mount_table.supports_reliable_posix_inodes(&root_dir));

    let root = initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "FuseblkBox",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    let now = format_utc(Utc::now());
    let empty_sha1 = hex::encode(Sha1::digest(b""));
    let fld_a_mtime = fs::metadata(root_dir.join("FolderA"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    let fld_b_mtime = fs::metadata(root_dir.join("FolderB"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;

    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-a".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "FolderA".to_string(),
                name: "FolderA".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: Some(fld_a_mtime),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-b".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "FolderB".to_string(),
                name: "FolderB".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: Some(fld_b_mtime),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "empty-old-id".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-a".to_string()),
                item_type: ItemType::File,
                rel_path: "FolderA/old_empty.flag".to_string(),
                name: "old_empty.flag".to_string(),
                size: 0,
                sha1: Some(empty_sha1.clone()),
                etag: Some("etag-empty-1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: Some(fld_a_mtime),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();

    // `FolderA/old_empty.flag` is deleted locally while an unrelated 0-byte `FolderB/new_empty.lock` is created.
    fs::write(root_dir.join("FolderB/new_empty.lock"), b"").unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/empty-old-id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "type": "file",
            "id": "empty-old-id",
            "name": "old_empty.flag",
            "etag": "etag-empty-1",
            "sha1": empty_sha1,
            "size": 0,
            "item_status": "active",
            "parent": { "id": "fld-a", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 0,
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Must NEVER move/rename `empty-old-id` via PUT!
    Mock::given(method("PUT"))
        .and(path("/2.0/files/empty-old-id"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Must delete `empty-old-id` and upload `new_empty.lock` as a brand-new Box file!
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/empty-old-id"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "empty-new-id",
                "name": "new_empty.lock",
                "etag": "etag-new-1",
                "sha1": empty_sha1,
                "size": 0,
                "parent": { "id": "fld-b", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy()).with_mount_table(mount_table);
    let report = engine
        .reconcile_local_scoped_with_shallow_dirs(
            &root,
            &[],
            &["FolderA".to_string(), "FolderB".to_string()],
            false,
            None,
            None,
        )
        .await
        .unwrap();

    match report {
        SyncRunReport::Completed {
            remote_moves,
            remote_deletes,
            uploads,
            ..
        } => {
            assert_eq!(
                remote_moves, 0,
                "0-byte files must never be paired as moves"
            );
            assert_eq!(remote_deletes, 1);
            assert_eq!(uploads, 1);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(store
        .get_tracked_item_by_box_id("empty-old-id")
        .unwrap()
        .is_none());
    let new_item = store
        .get_tracked_item_by_box_id("empty-new-id")
        .unwrap()
        .unwrap();
    assert_eq!(new_item.rel_path, "FolderB/new_empty.lock");
}

#[tokio::test]
async fn test_scoped_sync_with_shallow_dirs_skips_untouched_nested_subfolders() {
    let tmp = TempDir::new().unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let proj_dir = root_dir.join("Project");
    fs::create_dir_all(&proj_dir).unwrap();
    let notes_path = proj_dir.join("notes.md");
    let v1 = b"initial project notes";
    fs::write(&notes_path, v1).unwrap();

    let now = format_utc(Utc::now());
    let mtime_of = |p: &Path| -> i64 {
        fs::metadata(p)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i64
    };

    let mut seeded: Vec<TrackedItem> = vec![
        TrackedItem {
            box_id: "fld-proj".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Project".to_string(),
            name: "Project".to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_of(&proj_dir)),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "file-notes".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-proj".to_string()),
            item_type: ItemType::File,
            rel_path: "Project/notes.md".to_string(),
            name: "notes.md".to_string(),
            size: v1.len() as i64,
            sha1: Some(hex::encode(Sha1::digest(v1))),
            etag: Some("etag-notes-1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_of(&notes_path)),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
    ];

    let mut sub_entries_json = Vec::new();
    for s in 0..8 {
        let sub_name = format!("Sub_{s:02}");
        let sub_rel = format!("Project/{sub_name}");
        let sub_id = format!("fld-sub-{s:02}");
        let sub_dir = root_dir.join(&sub_rel);
        fs::create_dir_all(&sub_dir).unwrap();
        let child_file = sub_dir.join("data.txt");
        let child_bytes = format!("clean-child-{s}").into_bytes();
        fs::write(&child_file, &child_bytes).unwrap();

        sub_entries_json.push(serde_json::json!({
            "type": "folder",
            "id": sub_id,
            "name": sub_name,
            "etag": "1",
            "parent": { "id": "fld-proj", "type": "folder" }
        }));
        seeded.push(TrackedItem {
            box_id: sub_id.clone(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-proj".to_string()),
            item_type: ItemType::Folder,
            rel_path: sub_rel.clone(),
            name: sub_name,
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_of(&sub_dir)),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
        seeded.push(TrackedItem {
            box_id: format!("file-sub-{s:02}"),
            sync_root_id: root.id,
            parent_box_id: Some(sub_id),
            item_type: ItemType::File,
            rel_path: format!("{sub_rel}/data.txt"),
            name: "data.txt".to_string(),
            size: child_bytes.len() as i64,
            sha1: Some(hex::encode(Sha1::digest(&child_bytes))),
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_of(&child_file)),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&seeded).unwrap();

    // Edit `Project/notes.md` while leaving all 8 nested subfolders untouched.
    let v2 = b"updated project notes without touching child trees";
    fs::write(&notes_path, v2).unwrap();
    let v2_sha1 = hex::encode(Sha1::digest(v2));

    let server = MockServer::start().await;
    let mut proj_entries = sub_entries_json;
    proj_entries.push(serde_json::json!({
        "type": "file",
        "id": "file-notes",
        "name": "notes.md",
        "etag": "etag-notes-2",
        "sha1": v2_sha1,
        "size": v2.len(),
        "parent": { "id": "fld-proj", "type": "folder" }
    }));

    // Pass A (`shallow_dirs = ["Project"]`): narrows directly to `Project/notes.md` via O(1)
    // `GET /2.0/files/file-notes` without listing ANY folder!
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-notes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "type": "file",
            "id": "file-notes",
            "name": "notes.md",
            "etag": "etag-notes-1",
            "sha1": hex::encode(Sha1::digest(v1)),
            "size": v1.len(),
            "item_status": "active",
            "parent": { "id": "fld-proj", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Pass B (deep `prefixes = ["Project"]`): lists `fld-proj` once while pruning all 8 clean
    // nested subfolders (`fld-sub-00..07`)!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-proj/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": proj_entries.len(),
            "entries": proj_entries
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Forbid ANY Box API folder-items call to `0` or to ANY untouched child subfolder `fld-sub-00..07`!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    for s in 0..8 {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/fld-sub-{s:02}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }

    let v3 = b"third revision via deep prefix with child subfolder pruning";
    let v3_sha1 = hex::encode(Sha1::digest(v3));
    let upload_calls = Arc::new(AtomicUsize::new(0));
    let upload_calls_srv = Arc::clone(&upload_calls);
    let v2_sha1_srv = v2_sha1.clone();
    let v3_sha1_srv = v3_sha1.clone();
    let v2_len = v2.len();
    let v3_len = v3.len();
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/file-notes/content"))
        .respond_with(move |_req: &Request| {
            let call = upload_calls_srv.fetch_add(1, Ordering::SeqCst);
            let (etag, sha, sz) = if call == 0 {
                ("etag-notes-2", v2_sha1_srv.as_str(), v2_len)
            } else {
                ("etag-notes-3", v3_sha1_srv.as_str(), v3_len)
            };
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": "file-notes",
                    "name": "notes.md",
                    "etag": etag,
                    "sha1": sha,
                    "size": sz,
                    "parent": { "id": "fld-proj", "type": "folder" }
                }]
            }))
        })
        .expect(2)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep_shallow = engine
        .reconcile_local_scoped_with_shallow_dirs(
            &root,
            &[],
            &["Project".to_string()],
            false,
            None,
            None,
        )
        .await
        .unwrap();

    match rep_shallow {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
        other => panic!("expected Completed, got {other:?}"),
    }

    fs::write(&notes_path, v3).unwrap();
    let rep_deep = engine
        .reconcile_local_scoped_with_hooks(&root, &["Project".to_string()], false, None, None)
        .await
        .unwrap();
    match rep_deep {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
        other => panic!("expected Completed, got {other:?}"),
    }
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 18);
}

#[tokio::test]
async fn test_parallel_level_by_level_remote_folder_creation_and_403_descendant_skip() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    // Build 6 top-level folders (depth 0), each with 2 child folders (depth 1) = 18 valid folders,
    // plus 1 read-only top-level folder (`ro_parent`) with 2 children that MUST NOT be POSTed.
    for i in 0..6usize {
        for j in 0..2usize {
            fs::create_dir_all(sync_dir.join(format!("grp_{i}/sub_{j}"))).unwrap();
        }
    }
    fs::create_dir_all(sync_dir.join("ro_parent/child_a")).unwrap();
    fs::create_dir_all(sync_dir.join("ro_parent/child_b")).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .mount(&server)
        .await;

    let seen_calls = Arc::new(AtomicUsize::new(0));
    let seen_calls_srv = Arc::clone(&seen_calls);
    let created_pairs = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let created_pairs_srv = Arc::clone(&created_pairs);

    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(move |req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let name = body["name"].as_str().unwrap().to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap().to_string();
            seen_calls_srv.fetch_add(1, Ordering::SeqCst);
            if name == "ro_parent" {
                return ResponseTemplate::new(403)
                    .set_delay(Duration::from_millis(120))
                    .set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 403,
                        "code": "access_denied_insufficient_permissions",
                        "message": "Read-only parent"
                    }));
            }
            assert_ne!(
                name, "child_a",
                "descendant of 403 folder must be skipped without API call"
            );
            assert_ne!(
                name, "child_b",
                "descendant of 403 folder must be skipped without API call"
            );
            let box_id = if parent_id == "0" {
                format!("box-{name}")
            } else {
                assert!(
                    parent_id.starts_with("box-grp_"),
                    "depth-1 folder '{name}' must reference its created parent ID, got '{parent_id}'"
                );
                format!("{parent_id}-{name}")
            };
            created_pairs_srv
                .lock()
                .unwrap()
                .push((parent_id.clone(), name.clone()));
            ResponseTemplate::new(201)
                .set_delay(Duration::from_millis(120))
                .set_body_json(serde_json::json!({
                    "type": "folder",
                    "id": box_id,
                    "name": name,
                    "etag": "1",
                    "parent": { "id": parent_id, "type": "folder" }
                }))
        })
        .expect(19) // 6 grp + 1 ro_parent + 12 sub = 19 calls (0 calls for child_a / child_b)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let started = std::time::Instant::now();
    let rep = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    let elapsed = started.elapsed();

    // Sequential 19 * 120ms = 2,280ms; parallel depth waves (7 + 12 at conc=8 => 3 waves) ~360ms.
    assert!(
        elapsed < Duration::from_millis(1500),
        "expected parallel level-by-level folder creation (< 1500ms), took {elapsed:?}"
    );
    assert_eq!(seen_calls.load(Ordering::SeqCst), 19);
    match rep {
        SyncRunReport::Completed {
            actions_executed,
            uploads_rejected,
            ..
        } => {
            assert_eq!(actions_executed, 18);
            assert_eq!(uploads_rejected, 1);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 18);
    let rejected = store.list_rejected_uploads_for_root(root.id).unwrap();
    assert_eq!(rejected.len(), 3); // ro_parent + child_a + child_b
}

#[tokio::test]
async fn test_vanished_or_non_regular_local_files_skip_cleanly_without_aborting_sync() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    fs::create_dir_all(root_dir.join("work")).unwrap();
    let vanished_path = root_dir.join("work/ephemeral.tmp");
    let became_dir_path = root_dir.join("work/replaced_with_dir");
    let keeper_path = root_dir.join("work/keeper.txt");
    fs::write(&vanished_path, b"short-lived temp file").unwrap();
    fs::write(&became_dir_path, b"will become a directory").unwrap();
    fs::write(&keeper_path, b"important lab result").unwrap();

    let server = MockServer::start().await;
    // Empty remote root listing so `work/` must be created first before file uploads start.
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;

    // Simulate a live multi-user server mutating files between scan and upload while folder
    // creation runs: `ephemeral.tmp` vanishes (ENOENT) and `replaced_with_dir` becomes a folder.
    let vanished_c = vanished_path.clone();
    let became_dir_c = became_dir_path.clone();
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(move |_req: &wiremock::Request| {
            let _ = fs::remove_file(&vanished_c);
            let _ = fs::remove_file(&became_dir_c);
            let _ = fs::create_dir_all(&became_dir_c);
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "type": "folder",
                "id": "box-work",
                "name": "work",
                "etag": "1",
                "parent": { "id": "0", "type": "folder" }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    // Only `keeper.txt` should be uploaded to Box!
    let uploaded_names = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let uploaded_names_srv = Arc::clone(&uploaded_names);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |req: &wiremock::Request| {
            let body = String::from_utf8_lossy(&req.body);
            assert!(
                body.contains("keeper.txt"),
                "only keeper.txt should upload after vanished/replaced siblings skip, got: {body}"
            );
            uploaded_names_srv
                .lock()
                .unwrap()
                .push("keeper.txt".to_string());
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": "box-keeper",
                    "name": "keeper.txt",
                    "size": 20,
                    "etag": "1",
                    "sha1": hex::encode(Sha1::digest(b"important lab result")),
                    "parent": { "id": "box-work", "type": "folder" }
                }]
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine
        .reconcile_local_full_disk_diff(&root)
        .await
        .expect("vanished or replaced local files must not abort the root sync");
    match rep {
        SyncRunReport::Completed {
            uploads,
            uploads_rejected,
            ..
        } => {
            assert_eq!(uploads, 1);
            assert_eq!(uploads_rejected, 0);
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    assert_eq!(uploaded_names.lock().unwrap().as_slice(), &["keeper.txt"]);
    // Ephemeral/raced local skips must NOT create permanent rejected_uploads rows.
    assert!(store
        .list_rejected_uploads_for_root(root.id)
        .unwrap()
        .is_empty());
    // Both skipped files must be recorded clearly in activity_log.
    let skipped_logs = store
        .recent_activity_by_categories(&["upload_skipped_local"], 10)
        .unwrap();
    assert_eq!(skipped_logs.len(), 2);
}

#[tokio::test]
async fn test_backup_upload_only_resume_skips_parent_folder_get_items_and_uses_single_pass_chunked()
{
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    // Pre-seed two already-tracked Box folders (simulating a resumed million-file backup).
    let dir_a = root_dir.join("student_a");
    let dir_b = root_dir.join("student_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    let now = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "box-dir-a".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "student_a".to_string(),
                name: "student_a".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "box-dir-b".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "student_b".to_string(),
                name: "student_b".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();

    // Place a brand-new small file in student_a and a brand-new chunked file in student_b.
    let small_bytes = b"small lab note";
    let big_bytes: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    let big_sha1_hex = hex::encode(Sha1::digest(&big_bytes));
    let big_sha1_b64 = base64::engine::general_purpose::STANDARD.encode(Sha1::digest(&big_bytes));
    fs::write(dir_a.join("note.txt"), small_bytes).unwrap();
    fs::write(dir_b.join("dataset.bin"), &big_bytes).unwrap();

    let server = MockServer::start().await;
    // STRICT: Resuming `BackupUploadOnly` MUST issue ZERO `GET /folders/*/items` calls!
    for fid in ["0", "box-dir-a", "box-dir-b"] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/{fid}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }
    // Brand-new single-pass chunked upload MUST NOT call `/plan`!
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions/sess-sp/plan"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Small file uploads directly to `box-dir-a`.
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "box-note-1",
                "name": "note.txt",
                "size": small_bytes.len(),
                "etag": "1",
                "sha1": hex::encode(Sha1::digest(small_bytes)),
                "parent": { "id": "box-dir-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Chunked single-pass session for `dataset.bin` (3 x 64 KiB parts).
    let srv_uri = server.uri();
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "sess-sp",
            "part_size": 65536,
            "total_parts": 3,
            "num_parts_processed": 0,
            "session_expires_at": "2099-01-01T00:00:00Z",
            "session_endpoints": {
                "upload_part": format!("{srv_uri}/api/2.0/files/upload_sessions/sess-sp"),
                "commit": format!("{srv_uri}/api/2.0/files/upload_sessions/sess-sp/commit"),
                "abort": format!("{srv_uri}/api/2.0/files/upload_sessions/sess-sp"),
                "list_parts": format!("{srv_uri}/api/2.0/files/upload_sessions/sess-sp/parts"),
                "plan": format!("{srv_uri}/api/2.0/files/upload_sessions/sess-sp/plan")
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let uploaded_ranges = Arc::new(std::sync::Mutex::new(Vec::<(u64, usize)>::new()));
    let uploaded_ranges_srv = Arc::clone(&uploaded_ranges);
    Mock::given(method("PUT"))
        .and(path("/api/2.0/files/upload_sessions/sess-sp"))
        .respond_with(move |req: &wiremock::Request| {
            let cr = req
                .headers
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            // format: bytes start-end/total
            let range_part = cr.trim_start_matches("bytes ").split('/').next().unwrap();
            let (s_str, _) = range_part.split_once('-').unwrap();
            let offset: u64 = s_str.parse().unwrap();
            let size = req.body.len();
            uploaded_ranges_srv.lock().unwrap().push((offset, size));
            let sha1 = hex::encode(Sha1::digest(&req.body));
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "part": {
                    "part_id": format!("p-{offset}"),
                    "offset": offset,
                    "size": size,
                    "sha1": sha1
                }
            }))
        })
        .expect(3)
        .mount(&server)
        .await;

    let expected_digest_hdr = format!("sha={big_sha1_b64}");
    let big_len = big_bytes.len();
    let big_sha1_hex_srv = big_sha1_hex.clone();
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions/sess-sp/commit"))
        .respond_with(move |req: &wiremock::Request| {
            let digest = req.headers.get("digest").unwrap().to_str().unwrap();
            assert_eq!(
                digest, expected_digest_hdr,
                "single-pass streaming upload must commit exact whole-file SHA-1"
            );
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": "box-big-1",
                    "name": "dataset.bin",
                    "size": big_len,
                    "etag": "1",
                    "sha1": big_sha1_hex_srv,
                    "parent": { "id": "box-dir-b", "type": "folder" }
                }]
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: 100 * 1024,
        ..TransferConfig::default()
    };
    let engine = SyncEngine::new(
        make_client(&server),
        store.clone(),
        TwoLaneExecutor::new(QueueConfig::default()),
        transfer_cfg,
        test_policy(),
    );
    let rep = engine
        .reconcile_local_full_disk_diff(&root)
        .await
        .expect("BackupUploadOnly resume should upload directly without parent GET /items crawl");
    match rep {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 2),
        other => panic!("expected Completed, got {other:?}"),
    }

    let mut ranges = uploaded_ranges.lock().unwrap().clone();
    ranges.sort();
    assert_eq!(ranges, vec![(0, 65536), (65536, 65536), (131072, 22528)]);
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 4);
    let tracked_big = store
        .get_tracked_item_by_box_id("box-big-1")
        .unwrap()
        .unwrap();
    assert_eq!(tracked_big.sha1.as_deref(), Some(big_sha1_hex.as_str()));
}

#[tokio::test]
async fn test_backup_upload_only_incremental_subtree_checkpointing_and_resumed_skip() {
    use openboxsync_core::reconciler::{backup_checkpoint_meta_key, CancelSignal};

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    // Build a BackupUploadOnly tree with a root-level file + 3 top-level folders.
    fs::write(root_dir.join("top.txt"), b"root-level file").unwrap();
    fs::create_dir_all(root_dir.join("alpha/sub")).unwrap();
    fs::write(root_dir.join("alpha/a1.txt"), b"alpha one").unwrap();
    fs::write(root_dir.join("alpha/sub/a2.txt"), b"alpha two").unwrap();
    #[cfg(not(windows))]
    {
        fs::write(root_dir.join("alpha/DUP.txt"), b"kept upper").unwrap();
        fs::write(root_dir.join("alpha/dup.txt"), b"skipped lower").unwrap();
    }
    fs::create_dir_all(root_dir.join("beta")).unwrap();
    fs::write(root_dir.join("beta/b1.txt"), b"beta one").unwrap();
    fs::create_dir_all(root_dir.join("gamma")).unwrap();
    fs::write(root_dir.join("gamma/g1.txt"), b"gamma one").unwrap();

    let server = MockServer::start().await;
    let cancel_run1 = CancelSignal::new();
    let cancel_trigger = cancel_run1.clone();
    let cancel_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancel_once_srv = Arc::clone(&cancel_once);
    let next_id = Arc::new(AtomicUsize::new(100));
    let next_id_f = Arc::clone(&next_id);
    let created_folders = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let created_folders_srv = Arc::clone(&created_folders);

    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let name = body["name"].as_str().unwrap().to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap().to_string();
            created_folders_srv.lock().unwrap().push(name.clone());
            // Simulate a daemon restart / cancellation right as top-level folder `beta` starts.
            if name == "beta" && !cancel_once_srv.swap(true, Ordering::SeqCst) {
                cancel_trigger.cancel();
            }
            let id = format!("box-dir-{}", next_id_f.fetch_add(1, Ordering::SeqCst));
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "type": "folder",
                "id": id,
                "name": name,
                "etag": "1",
                "parent": { "id": parent_id, "type": "folder" }
            }))
        })
        .mount(&server)
        .await;

    let uploaded_files = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let uploaded_files_srv = Arc::clone(&uploaded_files);
    let next_id_u = Arc::clone(&next_id);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |req: &wiremock::Request| {
            let body = String::from_utf8_lossy(&req.body);
            let attrs_line = body
                .lines()
                .find(|l| l.trim_start().starts_with('{') && l.contains("\"name\":"))
                .expect("multipart attributes JSON");
            let attrs: serde_json::Value = serde_json::from_str(attrs_line.trim()).unwrap();
            let name = attrs["name"].as_str().unwrap().to_string();
            let parent_id = attrs["parent"]["id"].as_str().unwrap().to_string();
            uploaded_files_srv.lock().unwrap().push(name.clone());
            let size = match name.as_str() {
                "top.txt" => b"root-level file".len(),
                "a1.txt" => b"alpha one".len(),
                "a2.txt" => b"alpha two".len(),
                "DUP.txt" => b"kept upper".len(),
                "b1.txt" => b"beta one".len(),
                "g1.txt" => b"gamma one".len(),
                "after_ckpt.txt" => b"added after alpha done".len(),
                _ => 10,
            };
            let id = format!("box-file-{}", next_id_u.fetch_add(1, Ordering::SeqCst));
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": id,
                    "name": name,
                    "size": size,
                    "etag": "1",
                    "sha1": "0000000000000000000000000000000000000000",
                    "parent": { "id": parent_id, "type": "folder" }
                }]
            }))
        })
        .mount(&server)
        .await;

    // Threshold = 3 engages incremental top-level subtree checkpointing on this tree.
    let engine = SyncEngine::new(
        make_client(&server),
        store.clone(),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        test_policy(),
    )
    .with_backup_subtree_checkpoint_threshold(3);

    // Run 1: finishes `__root_files__` and `alpha`, then gets cancelled inside `beta`.
    let err = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, Some(&cancel_run1), None)
        .await
        .expect_err("run 1 should stop cleanly when cancelled during beta");
    assert!(
        matches!(err, ReconcileError::Cancelled),
        "expected Cancelled, got {err:?}"
    );

    let ckpt_key = backup_checkpoint_meta_key(root.id);
    let ckpt_raw = store
        .get_meta(&ckpt_key)
        .unwrap()
        .expect("checkpoint should persist completed units in app_meta");
    let ckpt_val: serde_json::Value = serde_json::from_str(&ckpt_raw).unwrap();
    let completed: Vec<String> = ckpt_val["completed_units"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(completed, vec!["__root_files__", "alpha"]);
    assert!(
        store
            .get_sync_root(root.id)
            .unwrap()
            .unwrap()
            .last_full_scan_at
            .is_none(),
        "interrupted pass must not set last_full_scan_at yet"
    );
    {
        let uploaded = uploaded_files.lock().unwrap();
        assert!(uploaded.contains(&"top.txt".to_string()));
        assert!(uploaded.contains(&"a1.txt".to_string()));
        assert!(uploaded.contains(&"a2.txt".to_string()));
        assert!(!uploaded.contains(&"g1.txt".to_string()));
    }

    // Add a new file inside already-checkpointed `alpha/` BEFORE resuming to prove Run 2 skips
    // `alpha/` completely (zero disk walk / zero upload for completed checkpointed subtrees).
    fs::write(
        root_dir.join("alpha/after_ckpt.txt"),
        b"added after alpha done",
    )
    .unwrap();
    uploaded_files.lock().unwrap().clear();

    // Run 2: resumes from checkpoint, skips `__root_files__` & `alpha`, finishes `beta` & `gamma`.
    let root_run2 = store.get_sync_root(root.id).unwrap().unwrap();
    let rep2 = engine
        .reconcile_local_full_disk_diff(&root_run2)
        .await
        .expect("resumed pass should finish remaining subtrees");
    match rep2 {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 2),
        other => panic!("expected Completed, got {other:?}"),
    }
    {
        let uploaded = uploaded_files.lock().unwrap();
        assert!(uploaded.contains(&"b1.txt".to_string()));
        assert!(uploaded.contains(&"g1.txt".to_string()));
        assert!(
            !uploaded.contains(&"after_ckpt.txt".to_string()),
            "resumed pass must skip already-checkpointed alpha subtree"
        );
    }
    assert!(
        store.get_meta(&ckpt_key).unwrap().is_none(),
        "checkpoint must be cleared once all top-level subtrees complete"
    );
    let root_after = store.get_sync_root(root.id).unwrap().unwrap();
    assert!(
        root_after.last_full_scan_at.is_some(),
        "completed chunked backup must record last_full_scan_at"
    );

    // On Unix/case-sensitive disks, verify sibling subtree passes preserved `alpha/dup.txt` collision.
    #[cfg(not(windows))]
    {
        let rejected = store.list_rejected_uploads_for_root(root.id).unwrap();
        assert!(
            rejected.iter().any(|r| r.rel_path == "alpha/dup.txt"),
            "beta/gamma passes must not wipe alpha case_collision warnings: {rejected:?}"
        );
    }

    // Run 3: now that `last_full_scan_at` is set and checkpoint is cleared, a regular full-root
    // scan runs and picks up `alpha/after_ckpt.txt`.
    uploaded_files.lock().unwrap().clear();
    let rep3 = engine
        .reconcile_local_full_disk_diff(&root_after)
        .await
        .expect("post-initial regular rescan should pick up new files in alpha");
    match rep3 {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
        other => panic!("expected Completed, got {other:?}"),
    }
    assert_eq!(
        *uploaded_files.lock().unwrap(),
        vec!["after_ckpt.txt".to_string()]
    );

    // Deleting/deselecting the root must clean up any backup checkpoint metadata key cleanly.
    store
        .set_meta(&ckpt_key, "{\"completed_units\":[\"alpha\"]}")
        .unwrap();
    store.deselect_sync_root(root.id).unwrap();
    assert!(store.get_meta(&ckpt_key).unwrap().is_none());
}

#[tokio::test]
async fn test_remote_deleted_and_locally_modified_file_untracks_old_box_id_before_reupload() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let file_path = root_dir.join("notes.txt");
    fs::write(&file_path, b"updated local content after remote delete").unwrap();

    // Seed baseline with an older Box ID and older size.
    let now = format_utc(Utc::now());
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "box-old-gone".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: "notes.txt".to_string(),
            name: "notes.txt".to_string(),
            size: 5,
            sha1: Some("oldsha1".to_string()),
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(123),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now,
            remote_name: None,
        })
        .unwrap();

    let server = MockServer::start().await;
    // Remote file was deleted on Box (404).
    Mock::given(method("GET"))
        .and(path("/2.0/files/box-old-gone"))
        .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "type": "error",
            "status": 404,
            "code": "not_found"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Fresh upload returns a brand-new Box ID for the same `rel_path`.
    let new_len = b"updated local content after remote delete".len();
    let new_sha1 = hex::encode(Sha1::digest(b"updated local content after remote delete"));
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "box-new-fresh",
                "name": "notes.txt",
                "size": new_len,
                "etag": "1",
                "sha1": new_sha1,
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = SyncEngine::new(
        make_client(&server),
        store.clone(),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        test_policy(),
    );
    let rep = engine.reconcile_local_full_disk_diff(&root).await.expect(
        "re-uploading locally modified file after remote delete must not hit UNIQUE constraint",
    );
    match rep {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(store
        .get_tracked_item_by_box_id("box-old-gone")
        .unwrap()
        .is_none());
    let fresh = store
        .get_tracked_item_by_box_id("box-new-fresh")
        .unwrap()
        .expect("new Box ID should now be tracked");
    assert_eq!(fresh.rel_path, "notes.txt");
}

#[tokio::test]
async fn test_post_initial_large_backup_rescan_stays_subtree_checkpointed_and_resumable() {
    use openboxsync_core::reconciler::{backup_checkpoint_meta_key, CancelSignal};

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    fs::create_dir_all(root_dir.join("alpha")).unwrap();
    fs::write(root_dir.join("alpha/a1.txt"), b"alpha initial").unwrap();
    fs::create_dir_all(root_dir.join("beta")).unwrap();
    fs::write(root_dir.join("beta/b1.txt"), b"beta initial").unwrap();
    fs::create_dir_all(root_dir.join("gamma")).unwrap();
    fs::write(root_dir.join("gamma/g1.txt"), b"gamma initial").unwrap();

    let server = MockServer::start().await;
    let next_id = Arc::new(AtomicUsize::new(500));
    let next_id_f = Arc::clone(&next_id);
    let cancel_on_b2 = Arc::new(std::sync::Mutex::new(None::<CancelSignal>));
    let cancel_on_b2_srv = Arc::clone(&cancel_on_b2);
    let uploaded_names = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let uploaded_names_srv = Arc::clone(&uploaded_names);

    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let name = body["name"].as_str().unwrap().to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap().to_string();
            let id = format!("box-dir-{}", next_id_f.fetch_add(1, Ordering::SeqCst));
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "type": "folder",
                "id": id,
                "name": name,
                "etag": "0",
                "parent": { "id": parent_id, "type": "folder" }
            }))
        })
        .mount(&server)
        .await;

    let next_id_u = Arc::clone(&next_id);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |req: &wiremock::Request| {
            let body_str = String::from_utf8_lossy(&req.body);
            let attrs_line = body_str
                .lines()
                .find(|l| l.trim_start().starts_with('{') && l.contains("\"name\":"))
                .expect("multipart attributes JSON");
            let attrs: serde_json::Value = serde_json::from_str(attrs_line.trim()).unwrap();
            let name = attrs["name"].as_str().unwrap().to_string();
            let parent_id = attrs["parent"]["id"].as_str().unwrap().to_string();
            uploaded_names_srv.lock().unwrap().push(name.clone());
            if name == "b2.txt" {
                if let Some(sig) = cancel_on_b2_srv.lock().unwrap().take() {
                    sig.cancel();
                }
            }
            let size = match name.as_str() {
                "a1.txt" => b"alpha initial".len(),
                "b1.txt" => b"beta initial".len(),
                "g1.txt" => b"gamma initial".len(),
                _ => 16,
            };
            let id = format!("box-file-{}", next_id_u.fetch_add(1, Ordering::SeqCst));
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": id,
                    "name": name,
                    "size": size,
                    "etag": "1",
                    "sha1": "0000000000000000000000000000000000000000",
                    "parent": { "id": parent_id, "type": "folder" }
                }]
            }))
        })
        .mount(&server)
        .await;

    let engine = SyncEngine::new(
        make_client(&server),
        store.clone(),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        test_policy(),
    )
    .with_backup_subtree_checkpoint_threshold(3);

    // Initial full backup completes and sets `last_full_scan_at`.
    let rep1 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    assert!(matches!(rep1, SyncRunReport::Completed { uploads: 3, .. }));
    let completed_root = store.get_sync_root(root.id).unwrap().unwrap();
    assert!(completed_root.last_full_scan_at.is_some());

    // Subsequent scheduled rescan adds new files in alpha, beta, gamma and cancels after beta/b2.
    fs::write(root_dir.join("alpha/a2.txt"), b"alpha rescan 222").unwrap();
    fs::write(root_dir.join("beta/b2.txt"), b"beta rescan 2222").unwrap();
    fs::write(root_dir.join("gamma/g2.txt"), b"gamma rescan 222").unwrap();
    let rescan_cancel = CancelSignal::new();
    *cancel_on_b2.lock().unwrap() = Some(rescan_cancel.clone());
    uploaded_names.lock().unwrap().clear();

    let err = engine
        .reconcile_local_full_disk_diff_with_hooks(&completed_root, Some(&rescan_cancel), None)
        .await
        .expect_err("post-initial rescan should stop cleanly when cancelled after beta");
    assert!(matches!(err, ReconcileError::Cancelled));

    // Must have persisted a subtree checkpoint even though `last_full_scan_at` was already set!
    let ckpt_key = backup_checkpoint_meta_key(root.id);
    let ckpt_raw = store
        .get_meta(&ckpt_key)
        .unwrap()
        .expect("post-initial large backup rescan must remain subtree-checkpointed");
    assert!(ckpt_raw.contains("\"alpha\""));
    assert!(
        !uploaded_names
            .lock()
            .unwrap()
            .contains(&"g2.txt".to_string()),
        "gamma should not have uploaded before cancellation"
    );

    // Resuming finishes gamma and clears the checkpoint cleanly.
    let rep_resume = engine
        .reconcile_local_full_disk_diff(&completed_root)
        .await
        .unwrap();
    assert!(matches!(
        rep_resume,
        SyncRunReport::Completed { uploads: 1, .. }
    ));
    assert!(store.get_meta(&ckpt_key).unwrap().is_none());
}

#[tokio::test]
async fn test_transfer_batch_aborts_early_on_consecutive_outage_errors() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    for idx in 0..40usize {
        fs::write(root_dir.join(format!("file_{idx:02}.txt")), b"payload").unwrap();
    }

    let server = MockServer::start().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |_req: &wiremock::Request| {
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(503).set_body_json(serde_json::json!({
                "type": "error",
                "status": 503,
                "message": "upstream outage"
            }))
        })
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(DummyAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let engine = SyncEngine::new(
        client,
        store.clone(),
        TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 1,
            heavy_threshold_bytes: 20 * 1024 * 1024,
        }),
        TransferConfig::default(),
        test_policy(),
    );

    let err = engine
        .reconcile_local_full_disk_diff(&root)
        .await
        .expect_err("persistent 503 outage must fail the batch");
    assert!(
        !matches!(err, ReconcileError::Cancelled),
        "outage abort must return the real API error, not Cancelled: {err:?}"
    );
    let total_attempts = attempts.load(Ordering::SeqCst);
    assert!(
        (5..20).contains(&total_attempts),
        "expected batch to abort early after ~5 consecutive 503 failures instead of hammering all 40 files; got {total_attempts}"
    );
}

#[tokio::test]
async fn test_local_folder_delete_preserves_relpath_excluded_subfolder_and_handles_folder_not_empty(
) {
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let proj_dir = sync_dir.join("Projects");
    let sub_dir = proj_dir.join("Sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let f1 = proj_dir.join("top.txt");
    let f2 = sub_dir.join("a.txt");
    let f3 = sub_dir.join("b.txt");
    fs::write(&f1, b"top-payload").unwrap();
    fs::write(&f2, b"sub-a-payload").unwrap();
    fs::write(&f3, b"sub-b-payload").unwrap();

    let now = format_utc(Utc::now());
    let mk_tracked = |box_id: &str,
                      parent_box_id: &str,
                      item_type: ItemType,
                      rel_path: &str,
                      name: &str,
                      bytes: &[u8],
                      etag: &str| TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some(parent_box_id.to_string()),
        item_type,
        rel_path: rel_path.to_string(),
        name: name.to_string(),
        size: bytes.len() as i64,
        sha1: (item_type == ItemType::File).then(|| hex::encode(Sha1::digest(bytes))),
        etag: Some(etag.to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(100),
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    };

    store
        .bulk_upsert_tracked_items(&[
            mk_tracked(
                "fld-proj",
                "0",
                ItemType::Folder,
                "Projects",
                "Projects",
                b"",
                "e-proj",
            ),
            mk_tracked(
                "fld-sub",
                "fld-proj",
                ItemType::Folder,
                "Projects/Sub",
                "Sub",
                b"",
                "e-sub",
            ),
            mk_tracked(
                "file-top",
                "fld-proj",
                ItemType::File,
                "Projects/top.txt",
                "top.txt",
                b"top-payload",
                "e-top",
            ),
            mk_tracked(
                "file-a",
                "fld-sub",
                ItemType::File,
                "Projects/Sub/a.txt",
                "a.txt",
                b"sub-a-payload",
                "e-a",
            ),
            mk_tracked(
                "file-b",
                "fld-sub",
                ItemType::File,
                "Projects/Sub/b.txt",
                "b.txt",
                b"sub-b-payload",
                "e-b",
            ),
        ])
        .unwrap();

    // Deselect `Projects/Secret` via RelPath exclusion rule (must NEVER be trashed on Box when
    // the user deletes local `Projects/`!).
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "Projects/Secret")
        .unwrap();

    // User deletes local `Projects/` completely.
    fs::remove_dir_all(&proj_dir).unwrap();

    let server = MockServer::start().await;
    // Root listing returns `Projects` -> `top.txt`, `Sub`, `Secret` (excluded).
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-proj", "type": "folder", "name": "Projects",
                "etag": "e-proj", "item_status": "active", "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-proj/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "file-top", "type": "file", "name": "top.txt", "size": 11,
                    "sha1": hex::encode(Sha1::digest(b"top-payload")), "etag": "e-top",
                    "item_status": "active", "parent": { "id": "fld-proj", "type": "folder" }
                },
                {
                    "id": "fld-sub", "type": "folder", "name": "Sub",
                    "etag": "e-sub", "item_status": "active", "parent": { "id": "fld-proj", "type": "folder" }
                },
                {
                    "id": "fld-secret", "type": "folder", "name": "Secret",
                    "etag": "e-secret", "item_status": "active", "parent": { "id": "fld-proj", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "file-a", "type": "file", "name": "a.txt", "size": 13,
                    "sha1": hex::encode(Sha1::digest(b"sub-a-payload")), "etag": "e-a",
                    "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
                },
                {
                    "id": "file-b", "type": "file", "name": "b.txt", "size": 13,
                    "sha1": hex::encode(Sha1::digest(b"sub-b-payload")), "etag": "e-b",
                    "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;

    // `fld-proj` encloses `Projects/Secret`, so DELETE on `fld-proj` MUST NEVER be called!
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-proj"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    // `fld-secret` is excluded, so DELETE on `fld-secret` MUST NEVER be called!
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-secret"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    // Tracked files inside `Projects` and `Projects/Sub` ARE deleted individually.
    for fid in ["file-top", "file-a", "file-b"] {
        Mock::given(method("DELETE"))
            .and(path(format!("/2.0/files/{fid}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
    }
    // `fld-sub` MUST be deleted ONLY with `recursive=false` (never `recursive=true`!), and
    // returning `400 folder_not_empty` (simulating a remote-only untracked child on Box) must be
    // handled cleanly by untracking locally and preserving `fld-sub` on Box.
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-sub"))
        .and(query_param("recursive", "false"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "type": "error",
            "status": 400,
            "code": "folder_not_empty",
            "message": "Folder is not empty"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Any recursive=true delete on `fld-sub` must NEVER happen!
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-sub"))
        .and(query_param("recursive", "true"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Add a `Glob` exclusion rule? No — test pure `RelPath` here, which disables recursive fast
    // path on `Projects`, deletes `Projects/Sub`'s tracked files, and calls `recursive=false` on
    // `Projects/Sub`! (Note: `Projects/Sub` has 2 deleted files, so to exercise the per-item
    // `recursive=false` path on `fld-sub` specifically, add a `BoxItemId` rule or keep only 1
    // deleted file in `Sub` — wait: let's add a `BoxItemId` exclusion rule for `fld-secret` too,
    // just like real selective-sync deselect does, OR verify both!)
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "fld-secret")
        .unwrap();

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(
        matches!(
            rep,
            SyncRunReport::Completed {
                remote_deletes: 3,
                ..
            }
        ),
        "expected only the 3 tracked files to be deleted on Box while both protected/non-empty folders are preserved, got {rep:?}"
    );
    assert_eq!(
        store.count_tracked_items_for_root(root.id).unwrap(),
        0,
        "all locally deleted items must be cleanly untracked after preserving non-empty/protected Box folders"
    );
}

#[tokio::test]
async fn test_remote_rename_same_local_rename_local_delete_and_destination_collision() {
    use openboxsync_core::reconciler::{
        reconcile_three_way, LocalSnapshotEntry, ReconcileOutcome, RemoteSnapshotEntry, SyncAction,
    };

    let policy = test_policy();
    let now = format_utc(Utc::now());
    let sha_a = hex::encode(Sha1::digest(b"file-a-content"));
    let sha_b_diff = hex::encode(Sha1::digest(b"different-local-b-content"));

    // --- Trigger A1: Both sides renamed `dirA -> dirB` (and `dirA/note.txt -> dirB/note.txt`) ---
    let base_a1 = vec![
        TrackedItem {
            box_id: "fld-1".to_string(),
            sync_root_id: 1,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "dirA".to_string(),
            name: "dirA".to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(10),
            local_dev: Some(1),
            local_ino: Some(100),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "file-1".to_string(),
            sync_root_id: 1,
            parent_box_id: Some("fld-1".to_string()),
            item_type: ItemType::File,
            rel_path: "dirA/note.txt".to_string(),
            name: "note.txt".to_string(),
            size: 14,
            sha1: Some(sha_a.clone()),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(20),
            local_dev: Some(1),
            local_ino: Some(101),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
    ];
    let local_a1 = vec![
        LocalSnapshotEntry {
            rel_path: "dirB".to_string(),
            name: "dirB".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns: 10,
            dev: Some(1),
            ino: Some(100),
            sha1: None,
            remote_name: None,
        },
        LocalSnapshotEntry {
            rel_path: "dirB/note.txt".to_string(),
            name: "note.txt".to_string(),
            item_type: ItemType::File,
            size: 14,
            mtime_ns: 20,
            dev: Some(1),
            ino: Some(101),
            sha1: Some(sha_a.clone()),
            remote_name: None,
        },
    ];
    let remote_a1 = vec![
        RemoteSnapshotEntry {
            box_id: "fld-1".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "dirB".to_string(),
            name: "dirB".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            sha1: None,
            etag: Some("2".to_string()),
            modified_at: None,
            content_modified_at: None,
        },
        RemoteSnapshotEntry {
            box_id: "file-1".to_string(),
            parent_box_id: Some("fld-1".to_string()),
            rel_path: "dirB/note.txt".to_string(),
            name: "note.txt".to_string(),
            item_type: ItemType::File,
            size: 14,
            sha1: Some(sha_a.clone()),
            etag: Some("1".to_string()),
            modified_at: None,
            content_modified_at: None,
        },
    ];
    let ReconcileOutcome::Planned { actions: acts_a1 } =
        reconcile_three_way(1, &base_a1, &local_a1, &remote_a1, &policy, |_| None)
    else {
        panic!("expected Planned");
    };
    assert!(
        acts_a1
            .iter()
            .all(|a| matches!(a, SyncAction::AdoptExisting { .. })),
        "both-sides identical rename dirA -> dirB must emit strictly AdoptExisting (zero DeleteRemote / CreateRemoteFolder), got {acts_a1:?}"
    );
    assert_eq!(acts_a1.len(), 2);

    // --- Trigger A2: Remote renamed `dirA -> dirB` + `dirA/note.txt -> dirB/note.txt`, while local deleted `dirA` ---
    let ReconcileOutcome::Planned { actions: acts_a2 } =
        reconcile_three_way(1, &base_a1, &[], &remote_a1, &policy, |_| None)
    else {
        panic!("expected Planned");
    };
    assert!(
        !acts_a2
            .iter()
            .any(|a| matches!(a, SyncAction::DeleteRemote { .. })),
        "remote rename + local delete of old path must NEVER emit DeleteRemote against the moved Box IDs: {acts_a2:?}"
    );
    assert!(acts_a2.iter().any(|a| matches!(
        a,
        SyncAction::CreateLocalFolder { remote } if remote.rel_path == "dirB" && remote.box_id == "fld-1"
    )));
    assert!(acts_a2.iter().any(|a| matches!(
        a,
        SyncAction::DownloadFile { remote } if remote.rel_path == "dirB/note.txt" && remote.box_id == "file-1"
    )));

    // --- Trigger B: Remote renamed `a.txt -> b.txt` while local ALSO has a different `b.txt` ---
    let base_b = vec![TrackedItem {
        box_id: "file-a".to_string(),
        sync_root_id: 1,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::File,
        rel_path: "a.txt".to_string(),
        name: "a.txt".to_string(),
        size: 14,
        sha1: Some(sha_a.clone()),
        etag: Some("1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(20),
        local_dev: Some(1),
        local_ino: Some(200),
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
        remote_name: None,
    }];
    let local_b = vec![LocalSnapshotEntry {
        rel_path: "b.txt".to_string(),
        name: "b.txt".to_string(),
        item_type: ItemType::File,
        size: 25,
        mtime_ns: 30,
        dev: Some(1),
        ino: Some(201),
        sha1: Some(sha_b_diff),
        remote_name: None,
    }];
    let remote_b = vec![RemoteSnapshotEntry {
        box_id: "file-a".to_string(),
        parent_box_id: Some("0".to_string()),
        rel_path: "b.txt".to_string(),
        name: "b.txt".to_string(),
        item_type: ItemType::File,
        size: 14,
        sha1: Some(sha_a),
        etag: Some("2".to_string()),
        modified_at: None,
        content_modified_at: None,
    }];
    let ReconcileOutcome::Planned { actions: acts_b } =
        reconcile_three_way(1, &base_b, &local_b, &remote_b, &policy, |_| None)
    else {
        panic!("expected Planned");
    };
    assert_eq!(
        acts_b.len(),
        1,
        "remote file rename a.txt -> b.txt colliding with local b.txt must emit exactly one conflict action (never DownloadFile + UploadNewFile): {acts_b:?}"
    );
    assert!(matches!(
        &acts_b[0],
        SyncAction::ResolveSmallConflict { box_id, rel_path, .. } if box_id == "file-a" && rel_path == "b.txt"
    ));
}

#[tokio::test]
async fn test_scoped_remote_events_fallback_downloads_remote_changes_and_preserves_warnings() {
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let sub_dir = sync_dir.join("Sub");
    let other_dir = sync_dir.join("Other");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    // Create `Sub/moved.txt`, record its `(dev, ino)` in SQLite, then move it locally to
    // `Other/moved.txt` so scoped reconciliation on `Sub` triggers `should_fallback_for_scoped_deletes`.
    let moved_bytes = b"moved-across-folders-content";
    let moved_sha1 = hex::encode(Sha1::digest(moved_bytes));
    let src_path = sub_dir.join("moved.txt");
    fs::write(&src_path, moved_bytes).unwrap();
    let (m_dev, m_ino) = dev_ino_for_path(&src_path);
    let m_mtime = fs::symlink_metadata(&src_path)
        .ok()
        .and_then(|m| openboxsync_core::transfers::metadata_mtime_ns(&m));
    let dst_path = other_dir.join("moved.txt");
    fs::rename(&src_path, &dst_path).unwrap();

    let now = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-sub".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Sub".to_string(),
                name: "Sub".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(10),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-other".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Other".to_string(),
                name: "Other".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(10),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-moved".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-sub".to_string()),
                item_type: ItemType::File,
                rel_path: "Sub/moved.txt".to_string(),
                name: "moved.txt".to_string(),
                size: moved_bytes.len() as i64,
                sha1: Some(moved_sha1.clone()),
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: m_mtime,
                local_dev: m_dev,
                local_ino: m_ino,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();
    store
        .set_meta("event_stream_position", "pos-initial")
        .unwrap();

    // On POSIX, also create a trailing-space invalid filename inside `Other/` and verify
    // scoped remote events preserve `InvalidName` warnings instead of wiping them.
    #[cfg(not(windows))]
    {
        fs::write(other_dir.join("bad_name "), b"invalid-trailing-space").unwrap();
    }

    let remote_new_bytes = b"brand-new-remote-file-in-sub";
    let remote_new_sha1 = hex::encode(Sha1::digest(remote_new_bytes));

    let server = MockServer::start().await;
    // `/2.0/events` returns a remote ITEM_UPLOAD inside `Sub` (`fld-sub`).
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "pos-after-upload",
            "entries": [{
                "event_id": "evt-new-sub",
                "event_type": "ITEM_UPLOAD",
                "source": {
                    "id": "file-from-box",
                    "type": "file",
                    "name": "from_box.txt",
                    "parent": { "id": "fld-sub", "type": "folder" }
                }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-sub", "type": "folder", "name": "Sub", "etag": "1", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-other", "type": "folder", "name": "Other", "etag": "1", "item_status": "active", "parent": { "id": "0", "type": "folder" } }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "file-moved", "type": "file", "name": "moved.txt",
                    "size": moved_bytes.len(), "sha1": moved_sha1, "etag": "1",
                    "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
                },
                {
                    "id": "file-from-box", "type": "file", "name": "from_box.txt",
                    "size": remote_new_bytes.len(), "sha1": remote_new_sha1, "etag": "1",
                    "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-other/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": []
        })))
        .mount(&server)
        .await;
    // Full reconciliation fallback must move `file-moved` from `fld-sub` -> `fld-other` AND
    // download `file-from-box` into `Sub/from_box.txt`!
    Mock::given(method("PUT"))
        .and(path("/2.0/files/file-moved"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "file-moved", "type": "file", "name": "moved.txt",
            "size": moved_bytes.len(), "sha1": moved_sha1, "etag": "2",
            "item_status": "active", "parent": { "id": "fld-other", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-from-box/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_new_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.apply_remote_events(&root).await.unwrap();
    assert!(matches!(rep, SyncRunReport::Completed { .. }));
    assert_eq!(
        fs::read(sub_dir.join("from_box.txt")).unwrap(),
        remote_new_bytes,
        "scoped event fallback must run full remote+local reconcile so remote file is downloaded, not dropped"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("file-moved")
            .unwrap()
            .unwrap()
            .rel_path,
        "Other/moved.txt"
    );

    // On POSIX, verify a subsequent scoped event on `Other` preserves `InvalidName` warning for
    // `Other/bad_name ` instead of wiping it!
    #[cfg(not(windows))]
    {
        let rej_before = store
            .get_rejected_upload(root.id, "Other/bad_name ")
            .unwrap()
            .expect("full scan should record InvalidName warning for Other/bad_name ");
        assert_eq!(
            rej_before.reason,
            openboxsync_core::db::UploadRejectionReason::InvalidName
        );
        let scoped_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "next_stream_position": "pos-after-other",
                "entries": [{
                    "event_id": "evt-other-touch",
                    "event_type": "ITEM_MODIFY",
                    "source": {
                        "id": "file-moved",
                        "type": "file",
                        "name": "moved.txt",
                        "parent": { "id": "fld-other", "type": "folder" }
                    }
                }]
            })))
            .mount(&scoped_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/fld-other/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{
                    "id": "file-moved", "type": "file", "name": "moved.txt",
                    "size": moved_bytes.len(), "sha1": moved_sha1, "etag": "2",
                    "item_status": "active", "parent": { "id": "fld-other", "type": "folder" }
                }]
            })))
            .mount(&scoped_server)
            .await;
        let scoped_engine = make_engine(&scoped_server, store.clone(), test_policy());
        scoped_engine.apply_remote_events(&root).await.unwrap();
        let rej_after = store
            .get_rejected_upload(root.id, "Other/bad_name ")
            .unwrap()
            .expect("scoped remote event must preserve InvalidName rejection warning");
        assert_eq!(
            rej_after.reason,
            openboxsync_core::db::UploadRejectionReason::InvalidName
        );
    }

    // Verify `reconcile_subtree_from_box` on a readable subtree does NOT wipe a root-wide
    // `unreadable_scan_dirs` alert incident belonging to a sibling folder!
    // (The alert opens when the same folder cannot be read for the second time.)
    for _ in 0..2 {
        let problem = SkipProblem::NotReadable;
        store
            .note_skipped_path(root.id, "LockedSibling", problem, "locked", Utc::now())
            .unwrap();
    }
    let incidents_before = store.list_open_alert_incidents().unwrap();
    assert!(
        incidents_before.iter().any(|i| {
            i.kind == openboxsync_core::alerts::AlertIncidentKind::UnreadableScanDirs
                && i.sync_root_id == Some(root.id)
        }),
        "expected open unreadable_scan_dirs incident before subtree reconcile"
    );
    let subtree_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-sub", "type": "folder", "name": "Sub",
            "etag": "1", "item_status": "active",
            "parent": { "id": "0", "type": "folder" }
        })))
        .mount(&subtree_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-from-box", "type": "file", "name": "from_box.txt",
                "size": remote_new_bytes.len(), "sha1": remote_new_sha1, "etag": "1",
                "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
            }]
        })))
        .mount(&subtree_server)
        .await;
    let subtree_engine = make_engine(&subtree_server, store.clone(), test_policy());
    let _ = subtree_engine
        .reconcile_subtree_from_box(&root, "Sub", true)
        .await
        .unwrap();
    let incidents_after = store.list_open_alert_incidents().unwrap();
    assert!(
        incidents_after.iter().any(|i| {
            i.kind == openboxsync_core::alerts::AlertIncidentKind::UnreadableScanDirs
                && i.sync_root_id == Some(root.id)
        }),
        "scoped reconcile_subtree_from_box must NOT clear root-wide unreadable_scan_dirs alert"
    );
}

#[tokio::test]
async fn test_local_moves_extracted_descendant_vacancy_chain_and_cyclic_swap() {
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Create local state before remote moves:
    // 1. Extracted descendant: `A/sub/child.txt` + `A/keep.txt` -> Box moves `A -> X` and `A/sub -> sub`
    // 2. Vacancy chain: `ChainA/a.txt`, `ChainB/b.txt` -> Box moves `ChainB -> ChainC`, `ChainA -> ChainB`
    // 3. 2-cycle folder swap: `SwapP/p.txt`, `SwapQ/q.txt` -> Box swaps `SwapP <-> SwapQ`
    // 4. 2-cycle file swap: `f1.txt`, `f2.txt` -> Box swaps `f1.txt <-> f2.txt`
    fs::create_dir_all(sync_dir.join("A/sub")).unwrap();
    fs::create_dir_all(sync_dir.join("ChainA")).unwrap();
    fs::create_dir_all(sync_dir.join("ChainB")).unwrap();
    fs::create_dir_all(sync_dir.join("SwapP")).unwrap();
    fs::create_dir_all(sync_dir.join("SwapQ")).unwrap();

    let files = [
        (
            "A/keep.txt",
            "file-a-keep",
            "fld-a",
            b"keep-in-x".as_slice(),
        ),
        (
            "A/sub/child.txt",
            "file-a-child",
            "fld-a-sub",
            b"extracted-sub".as_slice(),
        ),
        ("ChainA/a.txt", "file-ca", "fld-ca", b"chain-a".as_slice()),
        ("ChainB/b.txt", "file-cb", "fld-cb", b"chain-b".as_slice()),
        ("SwapP/p.txt", "file-sp", "fld-sp", b"payload-p".as_slice()),
        ("SwapQ/q.txt", "file-sq", "fld-sq", b"payload-q".as_slice()),
        ("f1.txt", "file-f1", "0", b"file-one".as_slice()),
        ("f2.txt", "file-f2", "0", b"file-two".as_slice()),
    ];
    let now = format_utc(Utc::now());
    let mut tracked = vec![];
    for (rel, fid, pid) in [
        ("A", "fld-a", "0"),
        ("A/sub", "fld-a-sub", "fld-a"),
        ("ChainA", "fld-ca", "0"),
        ("ChainB", "fld-cb", "0"),
        ("SwapP", "fld-sp", "0"),
        ("SwapQ", "fld-sq", "0"),
    ] {
        let name = rel.rsplit('/').next().unwrap();
        tracked.push(TrackedItem {
            box_id: fid.to_string(),
            sync_root_id: root.id,
            parent_box_id: Some(pid.to_string()),
            item_type: ItemType::Folder,
            rel_path: rel.to_string(),
            name: name.to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(10),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    for (rel, fid, pid, bytes) in files {
        let p = sync_dir.join(rel);
        fs::write(&p, bytes).unwrap();
        let mtime = fs::symlink_metadata(&p)
            .ok()
            .and_then(|m| openboxsync_core::transfers::metadata_mtime_ns(&m));
        let (dev, ino) = dev_ino_for_path(&p);
        let name = rel.rsplit('/').next().unwrap();
        tracked.push(TrackedItem {
            box_id: fid.to_string(),
            sync_root_id: root.id,
            parent_box_id: Some(pid.to_string()),
            item_type: ItemType::File,
            rel_path: rel.to_string(),
            name: name.to_string(),
            size: bytes.len() as i64,
            sha1: Some(hex::encode(Sha1::digest(bytes))),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: mtime,
            local_dev: dev,
            local_ino: ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&tracked).unwrap();

    // Mock Box returning the moved/swapped remote tree (0 downloads expected!).
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-a", "type": "folder", "name": "X", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-a-sub", "type": "folder", "name": "sub", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-cb", "type": "folder", "name": "ChainC", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-ca", "type": "folder", "name": "ChainB", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-sp", "type": "folder", "name": "SwapQ", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-sq", "type": "folder", "name": "SwapP", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "file-f1", "type": "file", "name": "f2.txt", "size": 8, "sha1": hex::encode(Sha1::digest(b"file-one")), "etag": "1", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "file-f2", "type": "file", "name": "f1.txt", "size": 8, "sha1": hex::encode(Sha1::digest(b"file-two")), "etag": "1", "item_status": "active", "parent": { "id": "0", "type": "folder" } }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-a-keep", "type": "file", "name": "keep.txt", "size": 9,
                "sha1": hex::encode(Sha1::digest(b"keep-in-x")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-a-child", "type": "file", "name": "child.txt", "size": 13,
                "sha1": hex::encode(Sha1::digest(b"extracted-sub")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-a-sub", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-ca/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-ca", "type": "file", "name": "a.txt", "size": 7,
                "sha1": hex::encode(Sha1::digest(b"chain-a")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-ca", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-cb/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-cb", "type": "file", "name": "b.txt", "size": 7,
                "sha1": hex::encode(Sha1::digest(b"chain-b")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-cb", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sp/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-sp", "type": "file", "name": "p.txt", "size": 9,
                "sha1": hex::encode(Sha1::digest(b"payload-p")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-sp", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sq/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-sq", "type": "file", "name": "q.txt", "size": 9,
                "sha1": hex::encode(Sha1::digest(b"payload-q")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-sq", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(
        matches!(rep, SyncRunReport::Completed { downloads: 0, .. }),
        "all local moves/extractions/chains/swaps must complete with 0 re-downloads, got {rep:?}"
    );

    assert!(!sync_dir.join("A").exists());
    assert!(!sync_dir.join("X/sub").exists());
    assert_eq!(fs::read(sync_dir.join("X/keep.txt")).unwrap(), b"keep-in-x");
    assert_eq!(
        fs::read(sync_dir.join("sub/child.txt")).unwrap(),
        b"extracted-sub"
    );
    assert!(!sync_dir.join("ChainA").exists());
    assert_eq!(fs::read(sync_dir.join("ChainB/a.txt")).unwrap(), b"chain-a");
    assert_eq!(fs::read(sync_dir.join("ChainC/b.txt")).unwrap(), b"chain-b");
    assert_eq!(
        fs::read(sync_dir.join("SwapQ/p.txt")).unwrap(),
        b"payload-p"
    );
    assert_eq!(
        fs::read(sync_dir.join("SwapP/q.txt")).unwrap(),
        b"payload-q"
    );
    assert_eq!(fs::read(sync_dir.join("f2.txt")).unwrap(), b"file-one");
    assert_eq!(fs::read(sync_dir.join("f1.txt")).unwrap(), b"file-two");

    assert_eq!(
        store
            .get_tracked_item_by_box_id("fld-a-sub")
            .unwrap()
            .unwrap()
            .rel_path,
        "sub"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("fld-sp")
            .unwrap()
            .unwrap()
            .rel_path,
        "SwapQ"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("fld-sq")
            .unwrap()
            .unwrap()
            .rel_path,
        "SwapP"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("file-f1")
            .unwrap()
            .unwrap()
            .rel_path,
        "f2.txt"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("file-f2")
            .unwrap()
            .unwrap()
            .rel_path,
        "f1.txt"
    );
}
