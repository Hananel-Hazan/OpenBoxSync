use super::chunked::{
    build_transfer_session_row, resolve_or_create_upload_session, ChunkedSessionContext,
};
use super::pool::{
    chunk_memory_permits_for_bytes, decode_persisted_upload_state,
    effective_part_upload_concurrency, effective_single_pass_lookahead,
    recycle_chunk_bytes_to_pool, take_chunk_buffer_from_pool, MAX_POOLED_CHUNK_BUFFERS,
    MAX_POOLED_CHUNK_POOL_BYTES,
};
use super::recovery::{handle_commit_upload_error, validate_part_coverage};
use super::*;
use crate::box_api::{BoxApiClient, UploadSessionEndpoints, UploadedPart};
use crate::db::StateStore;
use crate::platform::to_os_fs_path;
use bytes::Bytes;
use chrono::Utc;
use ring::digest::{self as ring_digest, Context as RingDigestContext};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;

#[tokio::test]
async fn test_hash_file_parts_streaming_matches_full_sha1_and_part_hashes() {
    let tmp = TempDir::new().unwrap();
    let file_path = tmp.path().join("sample.bin");
    let payload: Vec<u8> = (0..(2 * 1024 * 1024 + 12345))
        .map(|i| ((i * 31) % 251) as u8)
        .collect();
    {
        let mut f = fs::File::create(&file_path).unwrap();
        f.write_all(&payload).unwrap();
    }

    let part_size = 512 * 1024;
    let manifest = hash_file_parts_streaming(&file_path, part_size, 64 * 1024)
        .await
        .unwrap();

    assert_eq!(manifest.total_size, payload.len() as u64);
    assert_eq!(manifest.parts.len(), 5);
    assert_eq!(manifest.parts[0].offset, 0);
    assert_eq!(manifest.parts[0].size, part_size);
    assert_eq!(manifest.parts[4].offset, 4 * part_size);
    assert_eq!(manifest.parts[4].size, 12345);

    let expected_full = hex::encode(FastSha1::digest(&payload).as_ref());
    assert_eq!(manifest.file_sha1_hex, expected_full);

    let expected_p4_sha512 =
        hex::encode(FastSha512::digest(&payload[(4 * part_size as usize)..]).as_ref());
    assert_eq!(manifest.parts[4].sha512_hex, expected_p4_sha512);
}

struct StaticTransferAuth;

#[async_trait::async_trait]
impl crate::auth::AuthProvider for StaticTransferAuth {
    fn provider_name(&self) -> &'static str {
        "Test"
    }

    async fn access_token(&self) -> Result<String, crate::auth::AuthError> {
        Ok("tok".to_string())
    }

    async fn force_refresh(&self) -> Result<String, crate::auth::AuthError> {
        Ok("tok".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn test_part_coverage_validation_and_boxpart_416_recovery() {
    assert_eq!(
        boxpart_path_for(Path::new("/tmp/dir/file.bin")),
        PathBuf::from("/tmp/dir/.file.bin.boxpart")
    );

    let gap = vec![UploadedPart {
        part_id: "p1".to_string(),
        offset: 10,
        size: 10,
        sha1: None,
        sha512: None,
    }];
    assert!(matches!(
        validate_part_coverage("a.bin", 20, &gap),
        Err(TransferError::InvalidAssembly { .. })
    ));
    let short = vec![UploadedPart {
        part_id: "p0".to_string(),
        offset: 0,
        size: 5,
        sha1: None,
        sha512: None,
    }];
    assert!(matches!(
        validate_part_coverage("a.bin", 20, &short),
        Err(TransferError::InvalidAssembly { .. })
    ));
    assert!(validate_part_coverage("a.bin", 5, &short).is_ok());

    // 416 handling: (1) complete .boxpart matching expected_size finalizes cleanly
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &crate::startup::MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        crate::db::SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    let payload = b"complete-416-payload";
    let sha1 = hex::encode(FastSha1::digest(payload).as_ref());
    let target_ok = sync_dir.join("ok.bin");
    fs::write(boxpart_path_for(&target_ok), payload).unwrap();

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/2.0/files/f416-ok/content"))
        .and(wiremock::matchers::header(
            "range",
            format!("bytes={}-", payload.len()).as_str(),
        ))
        .respond_with(wiremock::ResponseTemplate::new(416))
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticTransferAuth),
        crate::box_api::BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 1,
            base_retry_delay: std::time::Duration::from_millis(5),
            request_timeout: std::time::Duration::from_secs(5),
        },
    )
    .unwrap();

    let dl_ok = download_file_resumable(
        &client,
        &store,
        &DownloadRequest {
            sync_root_id: root.id,
            box_file_id: "f416-ok",
            rel_path: "ok.bin",
            target_path: &target_ok,
            expected_etag: Some("e1"),
            expected_sha1: Some(&sha1),
            expected_size: Some(payload.len() as u64),
            content_modified_at: None,
            replace: ReplacePolicy::AnyFile,
        },
    )
    .await
    .unwrap();
    assert_eq!(dl_ok.resumed_from_bytes, payload.len() as u64);
    assert_eq!(fs::read(&target_ok).unwrap(), payload);

    // (2) Oversized stale .boxpart triggers 416 -> removes stale .boxpart and retries fresh GET
    let target_retry = sync_dir.join("retry.bin");
    fs::write(
        boxpart_path_for(&target_retry),
        vec![9u8; payload.len() + 10],
    )
    .unwrap();
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/2.0/files/f416-retry/content"))
        .and(wiremock::matchers::header(
            "range",
            format!("bytes={}-", payload.len() + 10).as_str(),
        ))
        .respond_with(wiremock::ResponseTemplate::new(416))
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/2.0/files/f416-retry/content"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(payload.as_slice()))
        .mount(&server)
        .await;

    let dl_retry = download_file_resumable(
        &client,
        &store,
        &DownloadRequest {
            sync_root_id: root.id,
            box_file_id: "f416-retry",
            rel_path: "retry.bin",
            target_path: &target_retry,
            expected_etag: Some("e1"),
            expected_sha1: Some(&sha1),
            expected_size: Some(payload.len() as u64),
            content_modified_at: None,
            replace: ReplacePolicy::AnyFile,
        },
    )
    .await
    .unwrap();
    assert_eq!(dl_retry.resumed_from_bytes, 0);
    assert_eq!(fs::read(&target_retry).unwrap(), payload);
}

#[tokio::test]
async fn test_part_of_an_earlier_version_is_not_continued_with_the_new_one() {
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &crate::startup::MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        crate::db::SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    let new_version = b"NEW-NEW-NEW-NEW";
    let sha1 = hex::encode(FastSha1::digest(new_version).as_ref());
    // Box continues with its present version, which is the announced one.
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::header("range", "bytes=7-"))
        .respond_with(wiremock::ResponseTemplate::new(206).set_body_bytes(&new_version[7..]))
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(new_version.as_slice()))
        .mount(&server)
        .await;
    let client = BoxApiClient::new(
        Arc::new(StaticTransferAuth),
        crate::box_api::BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 1,
            base_retry_delay: std::time::Duration::from_millis(5),
            request_timeout: std::time::Duration::from_secs(5),
        },
    )
    .unwrap();

    for (name, expected_sha1) in [("known.bin", Some(sha1.as_str())), ("unknown.bin", None)] {
        let target = sync_dir.join(name);
        fs::write(boxpart_path_for(&target), b"old-old").unwrap();
        let downloaded = download_file_resumable(
            &client,
            &store,
            &DownloadRequest {
                sync_root_id: root.id,
                box_file_id: name,
                rel_path: name,
                target_path: &target,
                expected_etag: Some("e2"),
                expected_sha1,
                expected_size: Some(new_version.len() as u64),
                content_modified_at: None,
                replace: ReplacePolicy::AnyFile,
            },
        )
        .await
        .unwrap();
        assert_eq!(downloaded.resumed_from_bytes, 0, "{name}");
        assert_eq!(fs::read(&target).unwrap(), new_version, "{name}");
        assert!(!boxpart_path_for(&target).exists(), "{name}");
    }
}

#[test]
fn test_parse_rfc3339_to_system_time_edge_cases() {
    let utc = parse_rfc3339_to_system_time("2024-06-15T12:34:56Z").unwrap();
    assert_eq!(
        utc.duration_since(UNIX_EPOCH).unwrap().as_secs(),
        1_718_454_896
    );

    let with_offset = parse_rfc3339_to_system_time("2024-06-15T05:34:56-07:00").unwrap();
    assert_eq!(with_offset, utc);

    let with_nanos = parse_rfc3339_to_system_time("2024-06-15T12:34:56.125Z").unwrap();
    assert_eq!(
        with_nanos
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos(),
        125_000_000
    );

    let pre_epoch = parse_rfc3339_to_system_time("1969-12-31T23:59:50Z").unwrap();
    assert_eq!(UNIX_EPOCH.duration_since(pre_epoch).unwrap().as_secs(), 10);

    assert!(parse_rfc3339_to_system_time("not-a-timestamp").is_none());
    assert!(parse_rfc3339_to_system_time("").is_none());

    // Box upload.box.com rejects fractional seconds in `content_modified_at` with HTTP 400;
    // verify `format_mtime_ns_rfc3339` always emits whole-second `YYYY-MM-DDTHH:MM:SSZ`.
    let formatted = format_mtime_ns_rfc3339(1_718_454_896_789_123_456).unwrap();
    assert_eq!(formatted, "2024-06-15T12:34:56Z");
    assert!(!formatted.contains('.'));
    assert!(format_mtime_ns_rfc3339(0).is_none());
    assert!(format_mtime_ns_rfc3339(-1).is_none());
}

#[tokio::test]
async fn test_download_preserves_remote_content_modified_at_and_matches_disk_mtime() {
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &crate::startup::MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        crate::db::SyncMode::LowFreqClone,
        &sync_dir,
        None,
    )
    .unwrap();

    let payload = b"timestamp-preserved-content";
    let sha1 = hex::encode(FastSha1::digest(payload).as_ref());
    let remote_ts = "2023-03-14T15:09:26-04:00"; // 2023-03-14T19:09:26Z = 1678820966
    let expected_secs = 1_678_820_966u64;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/2.0/files/f-mtime/content"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(payload.as_slice()))
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticTransferAuth),
        crate::box_api::BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 1,
            base_retry_delay: Duration::from_millis(5),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    let target = sync_dir.join("preserved.txt");
    let dl = download_file_resumable(
        &client,
        &store,
        &DownloadRequest {
            sync_root_id: root.id,
            box_file_id: "f-mtime",
            rel_path: "preserved.txt",
            target_path: &target,
            expected_etag: Some("e1"),
            expected_sha1: Some(&sha1),
            expected_size: Some(payload.len() as u64),
            content_modified_at: Some(remote_ts),
            replace: ReplacePolicy::AnyFile,
        },
    )
    .await
    .unwrap();

    let disk_meta = fs::symlink_metadata(&target).unwrap();
    let disk_mtime = disk_meta.modified().unwrap();
    assert_eq!(
        disk_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs(),
        expected_secs
    );
    assert_eq!(dl.local_mtime_ns, metadata_mtime_ns(&disk_meta));
    assert_eq!(
        dl.local_mtime_ns,
        Some((expected_secs as i64) * 1_000_000_000)
    );
}

#[test]
fn test_effective_part_upload_concurrency_respects_in_flight_byte_budget() {
    // Small, 8 MiB, 16 MiB, and 32 MiB parts keep full configured concurrency (<= 128 MiB).
    assert_eq!(effective_part_upload_concurrency(3, 512 * 1024), 3);
    assert_eq!(effective_part_upload_concurrency(2, 512 * 1024), 2);
    assert_eq!(effective_part_upload_concurrency(3, 8 * 1024 * 1024), 3);
    assert_eq!(effective_part_upload_concurrency(3, 16 * 1024 * 1024), 3);
    assert_eq!(effective_part_upload_concurrency(3, 32 * 1024 * 1024), 3);
    // 64 MiB parts on multi-GB files drive 2 parallel PUT streams (128 MiB per file),
    // while >= 128 MiB parts run 1 stream at a time.
    assert_eq!(effective_part_upload_concurrency(3, 64 * 1024 * 1024), 2);
    assert_eq!(effective_part_upload_concurrency(3, 128 * 1024 * 1024), 1);
    // Never returns 0 even for invalid inputs.
    assert_eq!(effective_part_upload_concurrency(0, 64 * 1024 * 1024), 1);
    assert_eq!(effective_part_upload_concurrency(3, 0), 3);

    // Lookahead shrinks from 2 to 1 on >= 16 MiB parts to avoid piling up 64 MiB buffers.
    assert_eq!(effective_single_pass_lookahead(8 * 1024 * 1024), 2);
    assert_eq!(effective_single_pass_lookahead(16 * 1024 * 1024), 1);
    assert_eq!(effective_single_pass_lookahead(64 * 1024 * 1024), 1);

    // Global chunk RAM permits round up to 1 MiB and clamp cleanly to the host-adaptive cap.
    let host_budget_mib = effective_transfer_memory_budgets().heavy_chunk_budget_mib;
    assert_eq!(chunk_memory_permits_for_bytes(1), 1);
    assert_eq!(chunk_memory_permits_for_bytes(8 * 1024 * 1024), 8);
    assert_eq!(chunk_memory_permits_for_bytes(64 * 1024 * 1024), 64);
    assert_eq!(
        chunk_memory_permits_for_bytes(1024 * 1024 * 1024),
        host_budget_mib
    );
    assert!(host_budget_mib <= MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB);
}

#[test]
fn test_boxpart_path_caps_long_filenames_within_filesystem_name_limit() {
    let dir = Path::new("/tmp/sync-root");
    // Short names preserve the readable hidden `.<name>.boxpart` convention.
    let short = boxpart_path_for(&dir.join("report.pdf"));
    assert_eq!(
        short.file_name().unwrap().to_str().unwrap(),
        ".report.pdf.boxpart"
    );

    // Filenames close to or at the 255-byte component limit must NEVER exceed 255 bytes
    // when `.boxpart` is appended, must remain deterministic, and must stay collision-free.
    for len in [245usize, 247, 250, 255] {
        let name_a = format!("{}a", "x".repeat(len - 1));
        let name_b = format!("{}b", "x".repeat(len - 1));
        let part_a = boxpart_path_for(&dir.join(&name_a));
        let part_a2 = boxpart_path_for(&dir.join(&name_a));
        let part_b = boxpart_path_for(&dir.join(&name_b));
        let fname_a = part_a.file_name().unwrap().to_str().unwrap();
        let fname_b = part_b.file_name().unwrap().to_str().unwrap();
        assert!(
            fname_a.len() <= 255,
            "len={len} produced oversized boxpart name ({} bytes): {fname_a}",
            fname_a.len()
        );
        assert!(fname_a.ends_with(".boxpart"));
        assert_eq!(part_a, part_a2);
        assert_ne!(
            fname_a, fname_b,
            "distinct {len}-byte filenames must map to distinct .boxpart names"
        );
    }
}

#[test]
fn test_chunk_buffer_pool_recycles_enforces_byte_cap_and_evicts_when_idle() {
    let _pool_guard = super::lock_chunk_pool_for_test();
    let _ = clear_chunk_buffer_pool();
    let part_len = 8 * 1024 * 1024;
    let mut buf = take_chunk_buffer_from_pool(part_len);
    buf[0] = 0xAA;
    buf[part_len - 1] = 0x55;
    let orig_ptr = buf.as_ptr() as usize;

    let bytes = Bytes::from(buf);
    let recycle_handle = bytes.clone();
    // Simulate HTTP client dropping its request body clone before recycling.
    drop(bytes);
    recycle_chunk_bytes_to_pool(recycle_handle);

    let reused = take_chunk_buffer_from_pool(part_len);
    assert_eq!(reused.len(), part_len);
    assert_eq!(
        reused.as_ptr() as usize,
        orig_ptr,
        "recycled 8 MiB chunk buffer must reuse exact backing allocation without page-faulting a new Vec"
    );
    recycle_chunk_bytes_to_pool(Bytes::from(reused));

    // Pushing more than MAX_POOLED_CHUNK_BUFFERS / MAX_POOLED_CHUNK_POOL_BYTES must cap cleanly.
    for _ in 0..20 {
        recycle_chunk_bytes_to_pool(Bytes::from(vec![0u8; part_len]));
    }
    let (count, cap_bytes) = chunk_buffer_pool_stats();
    assert!(count <= MAX_POOLED_CHUNK_BUFFERS);
    assert!(cap_bytes <= MAX_POOLED_CHUNK_POOL_BYTES);
    assert!(count >= 1);

    // Not yet idle for 1 hour -> must not evict prematurely.
    assert!(!evict_idle_chunk_buffer_pool(Duration::from_secs(3600)));
    assert_eq!(chunk_buffer_pool_stats().0, count);

    // Idle for >= 0s -> must evict all pooled buffers and reset byte accounting to 0.
    assert!(evict_idle_chunk_buffer_pool(Duration::ZERO));
    assert_eq!(chunk_buffer_pool_stats(), (0, 0));

    // Repeated clear on empty pool is a clean no-op.
    assert_eq!(clear_chunk_buffer_pool(), 0);
}

#[tokio::test]
async fn test_upload_fails_fast_against_cached_user_max_upload_size_without_api_calls() {
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &crate::startup::MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        crate::db::SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    let big_file = sync_dir.join("oversize.bin");
    fs::write(&big_file, vec![0xABu8; 2048]).unwrap();

    // Any HTTP call at all must fail this test — preflight must reject before session creation.
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticTransferAuth),
        crate::box_api::BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    client.set_cached_max_upload_size_bytes(Some(1024));

    // Verify both direct (< threshold) and chunked (>= threshold) paths fail fast with 413.
    for threshold in [4096u64, 512u64] {
        let err = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "oversize.bin",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &big_file,
                content_modified_at: None,
            },
            &TransferConfig {
                chunked_threshold_bytes: threshold,
                ..TransferConfig::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                    status: 413,
                    ref code,
                    ..
                }) if code.as_deref() == Some("file_size_limit_exceeded")
            ),
            "expected fast-fail FileSizeLimitExceeded (413), got {err:?}"
        );
    }
}

#[tokio::test]
async fn test_chunked_upload_mid_stream_409_recovers_via_list_parts_reread_and_fresh_session() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &crate::startup::MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        crate::db::SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();

    let part_size = 1024usize;
    let payload: Vec<u8> = (0..(part_size * 3))
        .map(|i| ((i * 17 + 3) % 251) as u8)
        .collect();
    let p0_sha1 = hex::encode(FastSha1::digest(&payload[0..part_size]).as_ref());
    let p1_sha1 = hex::encode(FastSha1::digest(&payload[part_size..part_size * 2]).as_ref());
    let p2_sha1 = hex::encode(FastSha1::digest(&payload[part_size * 2..]).as_ref());
    let full_sha1 = hex::encode(FastSha1::digest(&payload).as_ref());

    let file_path = sync_dir.join("archive.tar");
    fs::write(&file_path, &payload).unwrap();

    let make_client = |uri: String| {
        BoxApiClient::new(
            Arc::new(StaticTransferAuth),
            crate::box_api::BoxApiConfig {
                api_base_url: uri.clone(),
                upload_base_url: uri,
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap()
    };
    let cfg = TransferConfig {
        chunked_threshold_bytes: 512,
        part_upload_concurrency: 1,
        enable_delta_plan: false,
        ..TransferConfig::default()
    };

    // Scenario A: Part 1 returns empty-body HTTP 409, and `list_parts` reveals Box already
    // persisted Part 1 -> adopts cleanly with zero abort and commits successfully.
    {
        let server = wiremock::MockServer::start().await;
        let uri = server.uri();
        let sess_url = format!("{uri}/api/2.0/files/upload_sessions/s-adopt");
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": "s-adopt",
                    "part_size": part_size,
                    "total_parts": 3,
                    "session_expires_at": "2099-01-01T00:00:00Z",
                    "session_endpoints": {
                        "upload_part": sess_url,
                        "commit": format!("{sess_url}/commit"),
                        "abort": sess_url,
                        "list_parts": format!("{sess_url}/parts"),
                    }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-adopt",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                format!("bytes 0-{}/{}", part_size - 1, payload.len()).as_str(),
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "part": { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-adopt",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                format!(
                    "bytes {}-{}/{}",
                    part_size,
                    part_size * 2 - 1,
                    payload.len()
                )
                .as_str(),
            ))
            .respond_with(wiremock::ResponseTemplate::new(409).set_body_string(""))
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-adopt/parts",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({
                    "entries": [
                        { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 },
                        { "part_id": "P1-SERVER", "offset": part_size, "size": part_size, "sha1": p1_sha1 }
                    ],
                    "offset": 0,
                    "total_count": 2
                }),
            ))
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-adopt",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                format!(
                    "bytes {}-{}/{}",
                    part_size * 2,
                    payload.len() - 1,
                    payload.len()
                )
                .as_str(),
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({
                    "part": { "part_id": "P2", "offset": part_size * 2, "size": part_size, "sha1": p2_sha1 }
                }),
            ))
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-adopt/commit",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "id": "file-adopt-ok",
                        "type": "file",
                        "name": "archive.tar",
                        "size": payload.len(),
                        "sha1": full_sha1,
                        "etag": "e1"
                    }]
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = make_client(uri);
        let out = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "archive.tar",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &cfg,
        )
        .await
        .expect("mid-upload 409 must recover cleanly via list_parts adoption");
        assert_eq!(out.entry.id, "file-adopt-ok");
    }

    // Scenario B: Part 1 returns HTTP 409, `list_parts` shows Part 1 is NOT stored ->
    // re-reads only Part 1 from disk and retries PUT once -> commits cleanly!
    {
        let server = wiremock::MockServer::start().await;
        let uri = server.uri();
        let sess_url = format!("{uri}/api/2.0/files/upload_sessions/s-reread");
        let p1_hits = Arc::new(AtomicUsize::new(0));
        let p1_hits_c = Arc::clone(&p1_hits);
        let p1_sha1_c = p1_sha1.clone();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": "s-reread",
                    "part_size": part_size,
                    "total_parts": 3,
                    "session_expires_at": "2099-01-01T00:00:00Z",
                    "session_endpoints": {
                        "upload_part": sess_url,
                        "commit": format!("{sess_url}/commit"),
                        "abort": sess_url,
                        "list_parts": format!("{sess_url}/parts"),
                    }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-reread",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                format!("bytes 0-{}/{}", part_size - 1, payload.len()).as_str(),
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "part": { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-reread",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                format!("bytes {}-{}/{}", part_size, part_size * 2 - 1, payload.len()).as_str(),
            ))
            .respond_with(move |_req: &wiremock::Request| {
                if p1_hits_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    wiremock::ResponseTemplate::new(409).set_body_string("")
                } else {
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "part": { "part_id": "P1-RETRY", "offset": part_size, "size": part_size, "sha1": p1_sha1_c }
                    }))
                }
            })
            .expect(2)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-reread/parts",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "entries": [
                        { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 }
                    ],
                    "offset": 0,
                    "total_count": 1
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-reread",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                format!(
                    "bytes {}-{}/{}",
                    part_size * 2,
                    payload.len() - 1,
                    payload.len()
                )
                .as_str(),
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({
                    "part": { "part_id": "P2", "offset": part_size * 2, "size": part_size, "sha1": p2_sha1 }
                }),
            ))
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-reread/commit",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "id": "file-reread-ok",
                        "type": "file",
                        "name": "archive.tar",
                        "size": payload.len(),
                        "sha1": full_sha1,
                        "etag": "e2"
                    }]
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = make_client(uri);
        let out = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "archive.tar",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &cfg,
        )
        .await
        .expect("mid-upload 409 not in list_parts must re-read and retry cleanly");
        assert_eq!(out.entry.id, "file-reread-ok");
        assert_eq!(p1_hits.load(Ordering::SeqCst), 2);
    }

    // Scenario C: Session 1 returns part 409 and `list_parts` returns 404 (expired session) ->
    // aborts broken session, opens 1 fresh session, and succeeds cleanly.
    {
        let server = wiremock::MockServer::start().await;
        let uri = server.uri();
        let sess_creates = Arc::new(AtomicUsize::new(0));
        let sess_creates_c = Arc::clone(&sess_creates);
        let uri_c = uri.clone();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = sess_creates_c.fetch_add(1, Ordering::SeqCst);
                let sid = if n == 0 { "s-broken" } else { "s-fresh" };
                let base = format!("{uri_c}/api/2.0/files/upload_sessions/{sid}");
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": sid,
                    "part_size": part_size,
                    "total_parts": 3,
                    "session_expires_at": "2099-01-01T00:00:00Z",
                    "session_endpoints": {
                        "upload_part": base,
                        "commit": format!("{base}/commit"),
                        "abort": base,
                        "list_parts": format!("{base}/parts"),
                    }
                }))
            })
            .expect(2)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-broken",
            ))
            .respond_with(wiremock::ResponseTemplate::new(409).set_body_string(""))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-broken/parts",
            ))
            .respond_with(wiremock::ResponseTemplate::new(404).set_body_string("expired"))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-broken",
            ))
            .respond_with(wiremock::ResponseTemplate::new(204))
            .mount(&server)
            .await;
        for (idx, sha) in [
            (0usize, p0_sha1.as_str()),
            (1usize, p1_sha1.as_str()),
            (2usize, p2_sha1.as_str()),
        ] {
            let start = idx * part_size;
            let end = start + part_size - 1;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-fresh",
                ))
                .and(wiremock::matchers::header(
                    "content-range",
                    format!("bytes {start}-{end}/{}", payload.len()).as_str(),
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "part": { "part_id": format!("F{idx}"), "offset": start, "size": part_size, "sha1": sha }
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
        }
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-fresh/commit",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "id": "file-fresh-ok",
                        "type": "file",
                        "name": "archive.tar",
                        "size": payload.len(),
                        "sha1": full_sha1,
                        "etag": "e3"
                    }]
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = make_client(uri);
        let out = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "archive.tar",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &cfg,
        )
        .await
        .expect("broken session part 409 must fall back once to a fresh upload session");
        assert_eq!(out.entry.id, "file-fresh-ok");
        assert_eq!(sess_creates.load(Ordering::SeqCst), 2);
    }

    // Scenario D: Both initial session and the single fresh-session retry persistently return
    // HTTP 409 on part upload -> stops cleanly after <= 2 sessions and returns retryable
    // `BoxApiError::UploadPartConflict` (never `BoxApiError::Conflict`).
    {
        let server = wiremock::MockServer::start().await;
        let uri = server.uri();
        let sess_creates = Arc::new(AtomicUsize::new(0));
        let sess_creates_c = Arc::clone(&sess_creates);
        let uri_c = uri.clone();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = sess_creates_c.fetch_add(1, Ordering::SeqCst);
                let sid = format!("s-fail-{n}");
                let base = format!("{uri_c}/api/2.0/files/upload_sessions/{sid}");
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": sid,
                    "part_size": part_size,
                    "total_parts": 3,
                    "session_expires_at": "2099-01-01T00:00:00Z",
                    "session_endpoints": {
                        "upload_part": base,
                        "commit": format!("{base}/commit"),
                        "abort": base,
                        "list_parts": format!("{base}/parts"),
                    }
                }))
            })
            .expect(2)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(409).set_body_string(""))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "entries": [], "offset": 0, "total_count": 0 }),
                ),
            )
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .respond_with(wiremock::ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let client = make_client(uri);
        let err = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "archive.tar",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                TransferError::Api(BoxApiError::UploadPartConflict { .. })
            ),
            "persistent part 409 must return UploadPartConflict, got {err:?}"
        );
        assert_eq!(sess_creates.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn test_upload_file_range_smart_small_chunked_409_mutation_and_sha256_streaming() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &crate::startup::MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        crate::db::SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();

    // 5 KiB file split into two ranges:
    //   Range 0: [0..2048)       -> small single-shot upload (threshold 2500)
    //   Range 1: [2048..5120)    -> chunked 3-part upload (part_size = 1024)
    let payload: Vec<u8> = (0..5120usize).map(|i| ((i * 29 + 7) % 251) as u8).collect();
    let file_path = sync_dir.join("giant.bin");
    fs::write(&file_path, &payload).unwrap();

    let expected_whole_sha256 =
        hex::encode(ring_digest::digest(&ring_digest::SHA256, &payload).as_ref());
    let (streamed_sha256, streamed_len) = compute_file_sha256_streaming(&file_path, 4096)
        .await
        .unwrap();
    assert_eq!(streamed_len, payload.len() as u64);
    assert_eq!(streamed_sha256, expected_whole_sha256);

    #[cfg(unix)]
    {
        let sym = sync_dir.join("giant_link.bin");
        std::os::unix::fs::symlink(&file_path, &sym).unwrap();
        assert!(compute_file_sha256_streaming(&sym, 4096).await.is_err());
    }

    let (_, snap) = open_regular_std_file_nofollow(&to_os_fs_path(&file_path)).unwrap();
    let r0 = &payload[0..2048];
    let r1 = &payload[2048..5120];
    let r0_sha1 = hex::encode(FastSha1::digest(r0).as_ref());
    let r0_sha256 = hex::encode(ring_digest::digest(&ring_digest::SHA256, r0).as_ref());
    let r1_sha1 = hex::encode(FastSha1::digest(r1).as_ref());
    let r1_sha256 = hex::encode(ring_digest::digest(&ring_digest::SHA256, r1).as_ref());
    let r1_c0_sha1 = hex::encode(FastSha1::digest(&r1[0..1024]).as_ref());
    let r1_c1_sha1 = hex::encode(FastSha1::digest(&r1[1024..2048]).as_ref());
    let r1_c2_sha1 = hex::encode(FastSha1::digest(&r1[2048..3072]).as_ref());

    let server = wiremock::MockServer::start().await;
    let uri = server.uri();

    // Range 0 small upload mock.
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/2.0/files/content"))
        .respond_with(
            wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "entries": [{
                    "id": "part-file-1",
                    "type": "file",
                    "name": "part_0001.bin",
                    "size": r0.len(),
                    "sha1": r0_sha1,
                    "etag": "e1"
                }]
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Range 1 chunked upload with mid-upload 409 on chunk 1 (disk offset 2048+1024=3072,
    // Box Content-Range 1024-2047/3072) recovered via single-chunk re-read from disk_offset!
    let sess_url = format!("{uri}/api/2.0/files/upload_sessions/s-range-1");
    let c1_hits = Arc::new(AtomicUsize::new(0));
    let c1_hits_c = Arc::clone(&c1_hits);
    let r1_c1_expected = r1[1024..2048].to_vec();
    let r1_c1_sha1_c = r1_c1_sha1.clone();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
        .respond_with(
            wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "s-range-1",
                "part_size": 1024,
                "total_parts": 3,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": sess_url,
                    "commit": format!("{sess_url}/commit"),
                    "abort": sess_url,
                    "list_parts": format!("{sess_url}/parts"),
                }
            })),
        )
        .expect(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .and(wiremock::matchers::path(
            "/api/2.0/files/upload_sessions/s-range-1",
        ))
        .and(wiremock::matchers::header(
            "content-range",
            "bytes 0-1023/3072",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "part": { "part_id": "R1C0", "offset": 0, "size": 1024, "sha1": r1_c0_sha1 }
            })),
        )
        .expect(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .and(wiremock::matchers::path(
            "/api/2.0/files/upload_sessions/s-range-1",
        ))
        .and(wiremock::matchers::header(
            "content-range",
            "bytes 1024-2047/3072",
        ))
        .respond_with(move |req: &wiremock::Request| {
            // Verify re-read chunk matches disk offset `range_offset + 1024` byte-for-byte!
            assert_eq!(req.body.as_slice(), r1_c1_expected.as_slice());
            if c1_hits_c.fetch_add(1, Ordering::SeqCst) == 0 {
                wiremock::ResponseTemplate::new(409).set_body_string("")
            } else {
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "part": { "part_id": "R1C1", "offset": 1024, "size": 1024, "sha1": r1_c1_sha1_c }
                }))
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(
            "/api/2.0/files/upload_sessions/s-range-1/parts",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [
                    { "part_id": "R1C0", "offset": 0, "size": 1024, "sha1": r1_c0_sha1 }
                ],
                "offset": 0,
                "total_count": 1
            })),
        )
        .expect(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .and(wiremock::matchers::path(
            "/api/2.0/files/upload_sessions/s-range-1",
        ))
        .and(wiremock::matchers::header(
            "content-range",
            "bytes 2048-3071/3072",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "part": { "part_id": "R1C2", "offset": 2048, "size": 1024, "sha1": r1_c2_sha1 }
            })),
        )
        .expect(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(
            "/api/2.0/files/upload_sessions/s-range-1/commit",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "entries": [{
                    "id": "part-file-2",
                    "type": "file",
                    "name": "part_0002.bin",
                    "size": r1.len(),
                    "sha1": r1_sha1,
                    "etag": "e2"
                }]
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticTransferAuth),
        crate::box_api::BoxApiConfig {
            api_base_url: uri.clone(),
            upload_base_url: uri,
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    // Set cached account cap to 4096 bytes (< 5120 full source file, >= 3072 range_len) to
    // verify range upload checks `range_len` rather than full file size.
    client.set_cached_max_upload_size_bytes(Some(4096));

    let cfg = TransferConfig {
        chunked_threshold_bytes: 2500,
        part_upload_concurrency: 1,
        enable_delta_plan: false,
        ..TransferConfig::default()
    };

    let ctx0 = RingDigestContext::new(&ring_digest::SHA256);
    let out0 = upload_file_range_smart(
        &client,
        store.as_ref(),
        Some(&store),
        &RangeUploadRequest {
            sync_root_id: root.id,
            session_rel_path: "giant.bin#split:part_0001.bin",
            parent_folder_id: "split-dir",
            box_file_name: "part_0001.bin",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            range_offset: 0,
            range_len: 2048,
            expected_source_size: snap.size,
            expected_source_mtime_ns: snap.mtime_ns,
            expected_source_dev: snap.dev,
            expected_source_ino: snap.ino,
            content_modified_at: None,
        },
        &cfg,
        Some(ctx0),
    )
    .await
    .unwrap();
    assert!(!out0.used_chunked);
    assert_eq!(out0.part_sha1_hex, r0_sha1);
    assert_eq!(out0.part_sha256_hex, r0_sha256);
    assert!(out0.whole_sha256_ctx.is_some());

    let out1 = upload_file_range_smart(
        &client,
        store.as_ref(),
        Some(&store),
        &RangeUploadRequest {
            sync_root_id: root.id,
            session_rel_path: "giant.bin#split:part_0002.bin",
            parent_folder_id: "split-dir",
            box_file_name: "part_0002.bin",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            range_offset: 2048,
            range_len: 3072,
            expected_source_size: snap.size,
            expected_source_mtime_ns: snap.mtime_ns,
            expected_source_dev: snap.dev,
            expected_source_ino: snap.ino,
            content_modified_at: None,
        },
        &cfg,
        out0.whole_sha256_ctx,
    )
    .await
    .unwrap();
    assert!(out1.used_chunked);
    assert_eq!(out1.part_sha1_hex, r1_sha1);
    assert_eq!(out1.part_sha256_hex, r1_sha256);
    assert_eq!(c1_hits.load(Ordering::SeqCst), 2);
    let final_whole_sha256 = hex::encode(out1.whole_sha256_ctx.unwrap().finish().as_ref());
    assert_eq!(final_whole_sha256, expected_whole_sha256);

    // Fast-reject if `range_len` itself exceeds cached account cap (0 API calls).
    client.set_cached_max_upload_size_bytes(Some(1024));
    let cap_err = upload_file_range_smart(
        &client,
        store.as_ref(),
        Some(&store),
        &RangeUploadRequest {
            sync_root_id: root.id,
            session_rel_path: "giant.bin#split:too_big",
            parent_folder_id: "split-dir",
            box_file_name: "part_0001.bin",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            range_offset: 0,
            range_len: 2048,
            expected_source_size: snap.size,
            expected_source_mtime_ns: snap.mtime_ns,
            expected_source_dev: snap.dev,
            expected_source_ino: snap.ino,
            content_modified_at: None,
        },
        &cfg,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        cap_err,
        TransferError::Api(BoxApiError::FileSizeLimitExceeded { .. })
    ));

    // Mutation detection: altering the source file causes `LocalFileChangedDuringTransfer`.
    client.set_cached_max_upload_size_bytes(Some(10_000));
    fs::write(&file_path, vec![0xFFu8; payload.len() + 17]).unwrap();
    let mut_err = upload_file_range_smart(
        &client,
        store.as_ref(),
        Some(&store),
        &RangeUploadRequest {
            sync_root_id: root.id,
            session_rel_path: "giant.bin#split:mutated",
            parent_folder_id: "split-dir",
            box_file_name: "part_0001.bin",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            range_offset: 0,
            range_len: 1024,
            expected_source_size: snap.size,
            expected_source_mtime_ns: snap.mtime_ns,
            expected_source_dev: snap.dev,
            expected_source_ino: snap.ino,
            content_modified_at: None,
        },
        &cfg,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        mut_err,
        TransferError::LocalFileChangedDuringTransfer { .. }
    ));
}

#[tokio::test]
async fn test_persisted_upload_session_verifies_parent_folder_and_box_file_name_on_resume() {
    use crate::box_api::BoxApiConfig;
    use crate::db::{NewSyncRoot, SyncMode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Backup".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-resume-target".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let client = BoxApiClient::new(
        Arc::new(StaticTransferAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    let old_endpoints = UploadSessionEndpoints {
        upload_part: format!("{}/api/2.0/files/upload_sessions/sess-old", server.uri()),
        commit: format!(
            "{}/api/2.0/files/upload_sessions/sess-old/commit",
            server.uri()
        ),
        abort: format!("{}/api/2.0/files/upload_sessions/sess-old", server.uri()),
        list_parts: Some(format!(
            "{}/api/2.0/files/upload_sessions/sess-old/parts",
            server.uri()
        )),
        status: None,
        log_event: None,
        plan: None,
    };
    let target_a = ChunkedUploadTarget {
        sync_root_id: root.id,
        session_rel_path: "sub/doc.bin",
        parent_folder_id: "fld-old",
        box_file_name: "doc_safe_a.bin",
        existing_file_id: None,
        if_match_etag: None,
        local_path: tmp.path(),
        range_offset: 0,
        range_len: 1024,
        content_modified_at: None,
        compute_sha256: false,
        durability: DurabilityMode::Full,
    };
    let session_a = ChunkedSessionContext {
        client: &client,
        store: &store,
        store_arc: Some(&store),
        target: &target_a,
        pre_snap: SourceFileSnapshot {
            size: 1024,
            mtime_ns: None,
            dev: None,
            ino: None,
        },
        session_id: "sess-old",
        total_size: 1024,
        part_size: 512,
        total_parts: 2,
        endpoints: &old_endpoints,
        expires_at: "2099-01-01T00:00:00Z",
        effective_concurrency: 1,
        session_started: tokio::time::Instant::now(),
    };
    let row = build_transfer_session_row(&session_a, &BTreeMap::new(), Utc::now()).unwrap();
    store.upsert_transfer_session(&row).unwrap();

    // Changing parent_folder_id or box_file_name for a new-file upload must NOT resume the
    // old session — it must abort the stale session and create a fresh one!
    Mock::given(method("DELETE"))
        .and(path("/api/2.0/files/upload_sessions/sess-old"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "sess-fresh-new-parent",
            "part_size": 512,
            "session_expires_at": "2099-01-01T00:00:00Z",
            "session_endpoints": {
                "upload_part": format!("{}/api/2.0/files/upload_sessions/sess-fresh-new-parent", server.uri()),
                "commit": format!("{}/api/2.0/files/upload_sessions/sess-fresh-new-parent/commit", server.uri()),
                "abort": format!("{}/api/2.0/files/upload_sessions/sess-fresh-new-parent", server.uri()),
                "list_parts": format!("{}/api/2.0/files/upload_sessions/sess-fresh-new-parent/parts", server.uri())
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let target_b = ChunkedUploadTarget {
        parent_folder_id: "fld-recreated",
        ..target_a
    };
    let (sid, _, _, _, _, resumed) =
        resolve_or_create_upload_session(&client, &store, &target_b, 1024, Utc::now())
            .await
            .unwrap();
    assert!(
        !resumed,
        "session targeting old parent_folder_id must not be resumed"
    );
    assert_eq!(sid, "sess-fresh-new-parent");

    // Legacy persisted JSON (without parent_folder_id/box_file_name) still decodes & resumes.
    let legacy_json = serde_json::json!({
        "endpoints": {
            "upload_part": format!("{}/api/2.0/files/upload_sessions/sess-legacy", server.uri()),
            "commit": format!("{}/api/2.0/files/upload_sessions/sess-legacy/commit", server.uri()),
            "abort": format!("{}/api/2.0/files/upload_sessions/sess-legacy", server.uri()),
            "list_parts": format!("{}/api/2.0/files/upload_sessions/sess-legacy/parts", server.uri())
        },
        "parts": []
    })
    .to_string();
    let decoded = decode_persisted_upload_state(&legacy_json, "sess-legacy", &server.uri());
    assert!(decoded.parent_folder_id.is_none());
    assert!(decoded.box_file_name.is_none());
}

#[tokio::test]
async fn test_post_refresh_commit_5xx_reconciles_already_committed_entry() {
    use crate::box_api::BoxApiConfig;
    use crate::db::{NewSyncRoot, SyncMode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Sync".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-commit-reconcile".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let file_path = tmp.path().join("chunked.bin");
    let payload = vec![0x5Au8; 64];
    fs::write(&file_path, &payload).unwrap();
    let expected_sha1 = hex::encode(FastSha1::digest(&payload).as_ref());

    // Simulate commit returning 502 after Box actually committed the file in folder "0".
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "committed-5xx-1",
                "type": "file",
                "name": "chunked.bin",
                "size": payload.len(),
                "sha1": expected_sha1,
                "etag": "0",
                "item_status": "active",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticTransferAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    let target = ChunkedUploadTarget {
        sync_root_id: root.id,
        session_rel_path: "chunked.bin",
        parent_folder_id: "0",
        box_file_name: "chunked.bin",
        existing_file_id: None,
        if_match_etag: None,
        local_path: &file_path,
        range_offset: 0,
        range_len: payload.len() as u64,
        content_modified_at: None,
        compute_sha256: false,
        durability: DurabilityMode::Full,
    };
    let endpoints = UploadSessionEndpoints {
        upload_part: format!("{}/upload", server.uri()),
        commit: format!("{}/commit", server.uri()),
        abort: format!("{}/abort", server.uri()),
        list_parts: None,
        status: None,
        log_event: None,
        plan: None,
    };
    let session = ChunkedSessionContext {
        client: &client,
        store: &store,
        store_arc: Some(&store),
        target: &target,
        pre_snap: SourceFileSnapshot {
            size: payload.len() as u64,
            mtime_ns: None,
            dev: None,
            ino: None,
        },
        session_id: "sess-5xx",
        total_size: payload.len() as u64,
        part_size: 32,
        total_parts: 2,
        endpoints: &endpoints,
        expires_at: "2099-01-01T00:00:00Z",
        effective_concurrency: 1,
        session_started: tokio::time::Instant::now(),
    };
    let reconciled = handle_commit_upload_error(
        &session,
        &expected_sha1,
        &BTreeMap::new(),
        false,
        BoxApiError::Api {
            status: 502,
            code: None,
            message: "bad gateway".to_string(),
            request_id: None,
        },
    )
    .await
    .expect("5xx commit error must reconcile an already-committed Box file");
    assert_eq!(reconciled.id, "committed-5xx-1");
}

#[test]
fn test_adaptive_transfer_memory_budgets_and_linux_parsers() {
    use super::pool::{parse_cgroup_memory_limit_bytes, parse_linux_meminfo_total_bytes};

    // 1. Scale cleanly across SBCs/VMs (2–4 GiB), laptops (8–16 GiB), and servers (24–128 GiB),
    //    always maintaining deadlock-free headroom (>= 64 MiB max Box part, >= 20 MiB fast threshold).
    let b_2g = TransferMemoryBudgets::for_host_memory_bytes(Some(2 * 1024 * 1024 * 1024));
    assert_eq!(b_2g.heavy_chunk_budget_mib, 128);
    assert_eq!(b_2g.fast_medium_budget_mib, 32);
    assert_eq!(b_2g.chunk_pool_max_bytes, 24 * 1024 * 1024);

    let b_4g = TransferMemoryBudgets::for_host_memory_bytes(Some(4 * 1024 * 1024 * 1024));
    assert_eq!(b_4g.heavy_chunk_budget_mib, 128);
    assert_eq!(b_4g.fast_medium_budget_mib, 32);

    let b_8g = TransferMemoryBudgets::for_host_memory_bytes(Some(8 * 1024 * 1024 * 1024));
    assert_eq!(b_8g.heavy_chunk_budget_mib, 256);
    assert_eq!(b_8g.fast_medium_budget_mib, 42);
    assert_eq!(b_8g.chunk_pool_max_bytes, 42 * 1024 * 1024);

    let b_16g = TransferMemoryBudgets::for_host_memory_bytes(Some(16 * 1024 * 1024 * 1024));
    assert_eq!(b_16g.heavy_chunk_budget_mib, 512);
    assert_eq!(b_16g.fast_medium_budget_mib, 85);

    let b_128g = TransferMemoryBudgets::for_host_memory_bytes(Some(128 * 1024 * 1024 * 1024));
    assert_eq!(
        b_128g.heavy_chunk_budget_mib,
        MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB
    );
    assert_eq!(b_128g.fast_medium_budget_mib, 96);
    assert_eq!(b_128g.chunk_pool_max_bytes, 96 * 1024 * 1024);

    // Unknown RAM falls back conservatively to the 8 GiB tier.
    assert_eq!(TransferMemoryBudgets::for_host_memory_bytes(None), b_8g);

    // 2. `/proc/meminfo` and cgroup v1/v2 limit parsers.
    let meminfo = "MemTotal:       16384000 kB\nMemFree:         4000000 kB\n";
    assert_eq!(
        parse_linux_meminfo_total_bytes(meminfo),
        Some(16_384_000 * 1024)
    );
    assert_eq!(parse_linux_meminfo_total_bytes("MemFree: 100 kB\n"), None);
    assert_eq!(parse_cgroup_memory_limit_bytes("max\n"), None);
    assert_eq!(
        parse_cgroup_memory_limit_bytes("9223372036854771712\n"),
        None
    );
    assert_eq!(
        parse_cgroup_memory_limit_bytes("2147483648\n"),
        Some(2 * 1024 * 1024 * 1024)
    );
}

#[tokio::test]
async fn test_fast_medium_upload_acquires_and_releases_bounded_memory_budget() {
    use super::pool::global_fast_medium_upload_mem_semaphore;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open_in_memory().unwrap();
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &crate::startup::MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        crate::db::SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    // 1.25 MiB file exercises `PreparedUploadSource::MediumPending` (>= 1 MiB && < 20 MiB).
    let payload: Vec<u8> = (0..(1280 * 1024)).map(|i| ((i * 17) % 251) as u8).collect();
    let expected_sha1 = hex::encode(FastSha1::digest(&payload).as_ref());
    let file_path = sync_dir.join("medium.bin");
    fs::write(&file_path, &payload).unwrap();

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "med-file-1",
                "type": "file",
                "name": "medium.bin",
                "size": payload.len(),
                "sha1": expected_sha1,
                "etag": "0",
                "item_status": "active",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticTransferAuth),
        crate::box_api::BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap();

    let sem = global_fast_medium_upload_mem_semaphore();
    let permits_before = sem.available_permits();
    let out = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            rel_path: "medium.bin",
            local_path: &file_path,
            content_modified_at: None,
        },
        &TransferConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(out.entry.id, "med-file-1");
    assert!(!out.used_chunked);
    assert_eq!(out.file_sha1_hex, expected_sha1);
    assert_eq!(
        sem.available_permits(),
        permits_before,
        "fast-medium memory semaphore permits must be released immediately after upload"
    );
}
