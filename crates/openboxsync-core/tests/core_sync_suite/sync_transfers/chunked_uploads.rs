use super::*;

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
