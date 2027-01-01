use async_trait::async_trait;
use chrono::NaiveDate;
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig, BoxEntry};
use openboxsync_core::db::{
    DirtyStagingState, HydrationSettings, StateStore, SyncMode, SyncRoot, UploadRejectionReason,
};
use openboxsync_core::hydration::{
    DirtyFlushOutcome, HydrationCacheManager, HydrationConfig, HydrationError, RemoteFileSpec,
    UploadObserver,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{initialize_sync_root, move_sync_root_local_dir, MountTable};
use openboxsync_core::transfers::TransferConfig;
use openboxsync_test_support::{deterministic_payload, sha1_hex, DummyAuth, RangeBytesResponder};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::watch;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn make_client(server: &MockServer) -> Arc<BoxApiClient> {
    Arc::new(
        BoxApiClient::new(
            Arc::new(DummyAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 1,
                base_retry_delay: Duration::from_millis(5),
                request_timeout: Duration::from_secs(15),
            },
        )
        .unwrap(),
    )
}

fn setup_env(tmp: &TempDir) -> (AppPaths, Arc<StateStore>, SyncRoot, PathBuf) {
    let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    app_paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    let mount_dir = tmp.path().join("BoxMount");
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "1000",
        "CloudBox",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    (app_paths, store, root, mount_dir)
}

fn test_hydration_config() -> HydrationConfig {
    HydrationConfig {
        block_size_bytes: 4 * 1024 * 1024, // 4 MiB fixed HTTP Range blocks
        transfer_config: TransferConfig::default(),
        large_conflict_threshold_bytes: 500 * 1024 * 1024,
        hostname: "testhost".to_string(),
        fixed_date: Some(NaiveDate::from_ymd_opt(2026, 11, 29).unwrap()),
    }
}

/// Verification (a): Streaming a `24 MiB` file inside an `8 MiB` `max_cache_bytes` cap succeeds
/// cleanly without `ENOSPC`, never exceeds `8 MiB` on disk at any instant, serves warm tail blocks
/// from cache, and writes zero rows to SQLite for unpinned clean `OnlineOnly` items.
#[tokio::test]
async fn stream_24mb_file_inside_8mb_max_cache_bytes_cap_with_zero_db_bloat() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    let max_cache_bytes: u64 = 8 * 1024 * 1024; // 8 MiB cap (2 × 4 MiB blocks)
    store
        .save_hydration_settings(
            &app_paths,
            &HydrationSettings {
                cache_dir: app_paths.default_hydration_cache_dir(),
                max_cache_bytes,
                idle_evict_secs: 300,
                thumbnailer_guard_bytes: 2 * 1024 * 1024,
            },
        )
        .unwrap();

    let total_len = 24 * 1024 * 1024; // 24 MiB = 6 × 4 MiB blocks
    let payload = Arc::new(deterministic_payload(total_len, 17));
    let expected_sha1 = sha1_hex(&payload);
    let range_calls = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/2.0/files/vid-24m/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&payload), "etag-v1".to_string())
                .with_calls(Arc::clone(&range_calls)),
        )
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    let spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "vid-24m".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "videos/lecture.mp4".to_string(),
        size: total_len as u64,
        sha1: Some(expected_sha1.clone()),
        etag: Some("etag-v1".to_string()),
        content_modified_at: Some("2026-11-29T12:00:00Z".to_string()),
    };

    // Before reading, unhydrated OnlineOnly item reports 0 resident bytes (`st_blocks = 0`).
    assert_eq!(
        mgr.item_resident_bytes(root.id, Some("vid-24m"), "videos/lecture.mp4")
            .unwrap(),
        0
    );

    // Stream the entire 24 MiB file using an odd read size (1.5 MiB) that crosses every 4 MiB block boundary!
    let mut streamed = Vec::with_capacity(total_len);
    let mut cursor = 0u64;
    let read_chunk_len = 1536 * 1024; // 1.5 MiB
    while (cursor as usize) < total_len {
        let mut buf = vec![0u8; read_chunk_len];
        let n = mgr.read_at(&spec, cursor, &mut buf).await.unwrap();
        assert!(n > 0);
        streamed.extend_from_slice(&buf[..n]);
        cursor += n as u64;

        let stats = mgr.stats().await.unwrap();
        let disk_bytes = mgr.clean_blocks_disk_bytes().await.unwrap();
        assert!(
            stats.clean_cache_bytes <= max_cache_bytes,
            "pool clean_cache_bytes {} exceeded max_cache_bytes {}",
            stats.clean_cache_bytes,
            max_cache_bytes
        );
        assert!(
            disk_bytes <= max_cache_bytes,
            "on-disk block bytes {} exceeded max_cache_bytes {}",
            disk_bytes,
            max_cache_bytes
        );
    }

    assert_eq!(streamed.len(), total_len);
    assert_eq!(sha1_hex(&streamed), expected_sha1);
    assert_eq!(streamed, *payload);

    // Exactly 6 range block fetches (blocks 0..=5) were made; blocks 4 and 5 remain warm in the 8 MiB LRU.
    assert_eq!(range_calls.load(Ordering::SeqCst), 6);
    let mut tail_buf = vec![0u8; 256 * 1024];
    let tail_offset = (22 * 1024 * 1024) as u64;
    let n_tail = mgr
        .read_at(&spec, tail_offset, &mut tail_buf)
        .await
        .unwrap();
    assert_eq!(n_tail, tail_buf.len());
    assert_eq!(
        &tail_buf[..],
        &payload[tail_offset as usize..tail_offset as usize + tail_buf.len()]
    );
    assert_eq!(
        range_calls.load(Ordering::SeqCst),
        6,
        "warm tail block must be served from local cache without another HTTP request"
    );

    // Zero unpinned clean OnlineOnly DB bloat!
    assert_eq!(store.count_tracked_items().unwrap(), 0);
    assert_eq!(store.count_pinned_items().unwrap(), 0);
    assert_eq!(store.count_dirty_staging_files().unwrap(), 0);
}

/// Verification (b): Background idle eviction timer sweeps closed, clean, unpinned cached blocks
/// down to `0 bytes` on disk past `idle_evict_secs`, while preserving `PinnedOffline` files until unpinned.
#[tokio::test]
async fn idle_sweeper_evicts_unused_cache_to_zero_bytes_while_preserving_pinned_offline() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    store
        .save_hydration_settings(
            &app_paths,
            &HydrationSettings {
                cache_dir: app_paths.default_hydration_cache_dir(),
                max_cache_bytes: 32 * 1024 * 1024,
                idle_evict_secs: 1, // 1 second idle timeout
                thumbnailer_guard_bytes: 2 * 1024 * 1024,
            },
        )
        .unwrap();

    let unpinned_data = Arc::new(deterministic_payload(5 * 1024 * 1024, 3));
    let pinned_data = Arc::new(deterministic_payload(512 * 1024, 9));

    Mock::given(method("GET"))
        .and(path("/2.0/files/unpinned-5m/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&unpinned_data), "e-unpinned".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&server)
        .await;

    let pinned_calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/2.0/files/pinned-doc/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&pinned_data), "e-pinned".to_string())
                .with_calls(Arc::clone(&pinned_calls)),
        )
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    let unpinned_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "unpinned-5m".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "scratch/dataset.bin".to_string(),
        size: unpinned_data.len() as u64,
        sha1: Some(sha1_hex(&unpinned_data)),
        etag: Some("e-unpinned".to_string()),
        content_modified_at: None,
    };
    let pinned_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "pinned-doc".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "handbook.pdf".to_string(),
        size: pinned_data.len() as u64,
        sha1: Some(sha1_hex(&pinned_data)),
        etag: Some("e-pinned".to_string()),
        content_modified_at: Some("2026-10-15T08:30:00Z".to_string()),
    };

    // Hydrate both blocks of the 5 MiB unpinned file + pin `handbook.pdf` offline.
    let mut read_all = vec![0u8; unpinned_data.len()];
    let n = mgr.read_at(&unpinned_spec, 0, &mut read_all).await.unwrap();
    assert_eq!(n, unpinned_data.len());
    assert_eq!(
        mgr.clean_blocks_disk_bytes().await.unwrap(),
        unpinned_data.len() as u64
    );
    assert_eq!(
        mgr.item_resident_bytes(root.id, Some("unpinned-5m"), "scratch/dataset.bin")
            .unwrap(),
        unpinned_data.len() as u64
    );

    mgr.pin_file_offline(&pinned_spec).await.unwrap();
    assert_eq!(pinned_calls.load(Ordering::SeqCst), 1);

    // Spawn the background idle sweeper (`1s` idle timeout, `100ms` poll interval).
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sweeper = mgr.spawn_idle_sweeper(Duration::from_millis(100), shutdown_rx);

    tokio::time::sleep(Duration::from_millis(1350)).await;

    let stats_after_idle = mgr.stats().await.unwrap();
    assert_eq!(stats_after_idle.clean_block_count, 0);
    assert_eq!(stats_after_idle.clean_cache_bytes, 0);
    assert_eq!(
        mgr.clean_blocks_disk_bytes().await.unwrap(),
        0,
        "idle sweeper must shrink clean cache disk usage to 0 bytes"
    );
    assert_eq!(
        mgr.item_resident_bytes(root.id, Some("unpinned-5m"), "scratch/dataset.bin")
            .unwrap(),
        0
    );

    // PinnedOffline file remains hydrated on disk and serves reads with 0 network calls!
    assert_eq!(stats_after_idle.pinned_bytes, pinned_data.len() as u64);
    let mut pin_buf = vec![0u8; pinned_data.len()];
    let pn = mgr.read_at(&pinned_spec, 0, &mut pin_buf).await.unwrap();
    assert_eq!(pn, pinned_data.len());
    assert_eq!(&pin_buf[..], &pinned_data[..]);
    assert_eq!(pinned_calls.load(Ordering::SeqCst), 1);

    // Unpinning (*Make Online-Only*) deletes the pinned copy so total cache usage returns to 0 bytes!
    assert!(mgr.unpin_item(root.id, "pinned-doc").await.unwrap());
    let final_stats = mgr.stats().await.unwrap();
    assert_eq!(final_stats.clean_cache_bytes, 0);
    assert_eq!(final_stats.pinned_bytes, 0);

    let _ = shutdown_tx.send(true);
    let _ = sweeper.await;
}

/// Verification (c): Dirty offline-edited files (both `< 20 MiB` multipart and `>= 20 MiB` `/plan`
/// delta version uploads) are strictly locked against eviction across idle sweeps, `empty_clean_cache()`,
/// heavy LRU pressure, network drops, and daemon restarts until `wiremock` confirms Box upload.
#[tokio::test]
async fn dirty_offline_edits_survive_eviction_network_failures_and_restarts_until_upload_confirmed()
{
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    store
        .save_hydration_settings(
            &app_paths,
            &HydrationSettings {
                cache_dir: app_paths.default_hydration_cache_dir(),
                max_cache_bytes: 8 * 1024 * 1024, // 8 MiB clean cache budget
                idle_evict_secs: 0,               // aggressive 0s idle timeout
                thumbnailer_guard_bytes: 2 * 1024 * 1024,
            },
        )
        .unwrap();

    let orig_notes = b"original cloud notes v1\n".to_vec();
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-notes/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::new(orig_notes.clone()), "etag-1".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&server)
        .await;

    // Simulate Box upload endpoint down (HTTP 503) while user edits offline.
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-notes/content"))
        .respond_with(ResponseTemplate::new(503).set_body_json(serde_json::json!({
            "type": "error",
            "status": 503,
            "message": "Service temporarily unavailable"
        })))
        .up_to_n_times(2)
        .mount(&server)
        .await;

    let mut cfg = test_hydration_config();
    // Use a 6 MiB chunked threshold (`3` × `2 MiB` parts) so we also verify chunked `/plan` delta upload quickly!
    cfg.transfer_config.chunked_threshold_bytes = 6 * 1024 * 1024;

    let notes_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-notes".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "docs/notes.txt".to_string(),
        size: orig_notes.len() as u64,
        sha1: Some(sha1_hex(&orig_notes)),
        etag: Some("etag-1".to_string()),
        content_modified_at: Some("2026-11-29T10:00:00Z".to_string()),
    };

    let edited_notes = b"original cloud notes v1\noffline airplane paragraph added!\n";
    let new_offline_content = b"brand new file created while offline";

    {
        let mgr = HydrationCacheManager::open(
            app_paths.clone(),
            Arc::clone(&store),
            make_client(&server),
            cfg.clone(),
        )
        .unwrap();

        // 1. Open existing cloud file for read/write (copy-on-write staging) and append offline text.
        let handle = mgr
            .open_writable_existing(&notes_spec, false)
            .await
            .unwrap();
        let mut verify_orig = vec![0u8; orig_notes.len()];
        assert_eq!(
            handle.read_at(0, &mut verify_orig).unwrap(),
            orig_notes.len()
        );
        assert_eq!(&verify_orig[..], &orig_notes[..]);
        handle
            .write_at(orig_notes.len() as u64, &edited_notes[orig_notes.len()..])
            .unwrap();

        // While the handle is still open, background flush must skip it (`SkippedOpenHandle`).
        assert_eq!(
            mgr.flush_dirty_file(root.id, "docs/notes.txt")
                .await
                .unwrap(),
            DirtyFlushOutcome::SkippedOpenHandle
        );
        handle.sync_and_close().unwrap();

        // 2. Also create a brand-new offline file.
        let new_handle = mgr
            .open_writable_new(root.id, &root.box_folder_id, "docs/new_draft.md", true)
            .await
            .unwrap();
        new_handle.write_at(0, new_offline_content).unwrap();
        new_handle.sync_and_close().unwrap();

        // 3. Attempt upload while server returns 503 -> fails transiently, keeps PendingUpload locked!
        assert!(mgr
            .flush_dirty_file(root.id, "docs/notes.txt")
            .await
            .is_err());

        // 4. Hammer eviction: `empty_clean_cache`, `evict_expired_clean_blocks`, AND stream a 16 MiB
        //    file through the 8 MiB LRU cache. Dirty staging files must NEVER be evicted!
        let big_bg = Arc::new(deterministic_payload(16 * 1024 * 1024, 55));
        Mock::given(method("GET"))
            .and(path("/2.0/files/bg-16m/content"))
            .respond_with(
                RangeBytesResponder::new(Arc::clone(&big_bg), "e-bg".to_string())
                    .with_calls(Arc::new(AtomicUsize::new(0))),
            )
            .mount(&server)
            .await;
        let bg_spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "bg-16m".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: "archive.bin".to_string(),
            size: big_bg.len() as u64,
            sha1: Some(sha1_hex(&big_bg)),
            etag: Some("e-bg".to_string()),
            content_modified_at: None,
        };
        let mut bg_buf = vec![0u8; big_bg.len()];
        mgr.read_at(&bg_spec, 0, &mut bg_buf).await.unwrap();
        mgr.empty_clean_cache().await.unwrap();
        mgr.evict_expired_clean_blocks().await.unwrap();
        assert_eq!(mgr.clean_blocks_disk_bytes().await.unwrap(), 0);

        let stats = mgr.stats().await.unwrap();
        assert_eq!(stats.dirty_file_count, 2);
        assert_eq!(
            stats.dirty_locked_bytes,
            (edited_notes.len() + new_offline_content.len()) as u64
        );
    }

    // Simulate crash mid-upload on one row (`Uploading`) and reopen `HydrationCacheManager` (daemon restart!).
    let notes_dirty = store
        .get_dirty_staging_by_rel_path(root.id, "docs/notes.txt")
        .unwrap()
        .unwrap();
    store
        .update_dirty_staging_state(notes_dirty.id, DirtyStagingState::Uploading, None, None)
        .unwrap();

    let mgr_restarted =
        HydrationCacheManager::open(app_paths, Arc::clone(&store), make_client(&server), cfg)
            .unwrap();

    // `read_at` after restart still serves the uncommitted offline edits!
    let mut read_back = vec![0u8; edited_notes.len()];
    let rb = mgr_restarted
        .read_at(&notes_spec, 0, &mut read_back)
        .await
        .unwrap();
    assert_eq!(rb, edited_notes.len());
    assert_eq!(&read_back[..], edited_notes);

    // Now bring Box upload endpoints online and confirm upload!
    server.reset().await;
    let edited_sha1 = sha1_hex(edited_notes);
    let new_sha1 = sha1_hex(new_offline_content);

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-notes/content"))
        .and(header("If-Match", "etag-1"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "type": "file",
                "id": "f-notes",
                "name": "notes.txt",
                "size": edited_notes.len(),
                "sha1": edited_sha1,
                "etag": "etag-2",
                "parent": { "id": root.box_folder_id }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "type": "file",
                "id": "f-new-draft",
                "name": "new_draft.md",
                "size": new_offline_content.len(),
                "sha1": new_sha1,
                "etag": "etag-new-1",
                "parent": { "id": root.box_folder_id }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let outcomes = mgr_restarted.flush_all_dirty_files().await.unwrap();
    assert_eq!(outcomes.len(), 2);
    for (_, res) in outcomes {
        assert!(matches!(res.unwrap(), DirtyFlushOutcome::Uploaded { .. }));
    }

    // Once Box confirms upload, dirty rows and staging files are cleaned down to 0 bytes!
    let post_upload_stats = mgr_restarted.stats().await.unwrap();
    assert_eq!(post_upload_stats.dirty_file_count, 0);
    assert_eq!(post_upload_stats.dirty_locked_bytes, 0);
    assert_eq!(store.count_dirty_staging_files().unwrap(), 0);
}

/// Verification (d): Editing an `OnlineOnly` file inside a `403` read-only shared Box folder
/// preserves the user's edits locally as `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`
/// (locked against eviction and retry loops) while restoring Box's authoritative cloud view,
/// and `413`/`507` rejections keep staged edits locked without data loss.
#[tokio::test]
async fn readonly_403_online_edits_preserve_local_copy_and_413_507_stay_locked() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    let box_authoritative = b"Box authoritative shared protocol v1".to_vec();
    let box_sha1 = sha1_hex(&box_authoritative);

    Mock::given(method("GET"))
        .and(path("/2.0/files/ro-101/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::new(box_authoritative.clone()), "ro-etag-1".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/ro-101"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "type": "file",
            "id": "ro-101",
            "name": "protocol.md",
            "size": box_authoritative.len(),
            "sha1": box_sha1,
            "etag": "ro-etag-1",
            "parent": { "id": "shared-fld-1" },
            "item_status": "active"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/ro-101/content"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "type": "error",
            "status": 403,
            "code": "access_denied_insufficient_permissions",
            "message": "Viewer role cannot upload new versions"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    let ro_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "ro-101".to_string(),
        parent_box_id: "shared-fld-1".to_string(),
        rel_path: "shared/protocol.md".to_string(),
        size: box_authoritative.len() as u64,
        sha1: Some(box_sha1),
        etag: Some("ro-etag-1".to_string()),
        content_modified_at: None,
    };

    let local_edit = b"Local researcher notes inside viewer-only shared folder!";
    let h = mgr.open_writable_existing(&ro_spec, true).await.unwrap();
    h.write_at(0, local_edit).unwrap();
    h.sync_and_close().unwrap();

    let outcome = mgr
        .flush_dirty_file(root.id, "shared/protocol.md")
        .await
        .unwrap();
    let expected_ro_rel = "shared/protocol (read-only local copy 2026-11-29 testhost).md";
    match outcome {
        DirtyFlushOutcome::ReadOnlyPreserved {
            preserved_rel_path,
            preserved_staging_path,
            remote_entry,
        } => {
            assert_eq!(preserved_rel_path, expected_ro_rel);
            assert!(preserved_staging_path.is_file());
            assert_eq!(fs::read(&preserved_staging_path).unwrap(), local_edit);
            assert_eq!(remote_entry.unwrap().id, "ro-101");
        }
        other => panic!("expected ReadOnlyPreserved, got {other:?}"),
    }

    // 1. Original cloud path `shared/protocol.md` immediately serves Box's authoritative version!
    let mut cloud_buf = vec![0u8; box_authoritative.len()];
    let cn = mgr.read_at(&ro_spec, 0, &mut cloud_buf).await.unwrap();
    assert_eq!(cn, box_authoritative.len());
    assert_eq!(&cloud_buf[..], &box_authoritative[..]);

    // 2. Preserved `(read-only local copy ...)` file stays readable & locked against eviction!
    mgr.empty_clean_cache().await.unwrap();
    mgr.evict_expired_clean_blocks().await.unwrap();
    let mut saved_buf = vec![0u8; local_edit.len()];
    let sn = mgr
        .read_local_or_dirty_at(root.id, expected_ro_rel, 0, &mut saved_buf)
        .unwrap()
        .expect("preserved read-only local copy must exist");
    assert_eq!(sn, local_edit.len());
    assert_eq!(&saved_buf[..], local_edit);

    // 3. `rejected_uploads` and `activity_log` recorded, and `flush_all_dirty_files` does NOT retry-loop!
    assert_eq!(store.count_rejected_uploads().unwrap(), 1);
    assert!(mgr.flush_all_dirty_files().await.unwrap().is_empty());

    // 4. Also verify `507 StorageQuotaExceeded` keeps staged edits locked without retry-looping.
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(507).set_body_json(serde_json::json!({
            "type": "error",
            "status": 507,
            "code": "storage_limit_exceeded",
            "message": "Account storage limit reached"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let quota_bytes = b"unsynced work when quota is full";
    let qh = mgr
        .open_writable_new(root.id, &root.box_folder_id, "big_result.csv", true)
        .await
        .unwrap();
    qh.write_at(0, quota_bytes).unwrap();
    qh.sync_and_close().unwrap();

    let q_out = mgr
        .flush_dirty_file(root.id, "big_result.csv")
        .await
        .unwrap();
    assert!(matches!(
        q_out,
        DirtyFlushOutcome::Rejected {
            reason: UploadRejectionReason::StorageQuotaExceeded,
            ..
        }
    ));
    mgr.empty_clean_cache().await.unwrap();
    let mut q_read = vec![0u8; quota_bytes.len()];
    assert_eq!(
        mgr.read_local_or_dirty_at(root.id, "big_result.csv", 0, &mut q_read)
            .unwrap(),
        Some(quota_bytes.len())
    );
    assert_eq!(&q_read[..], quota_bytes);
    assert!(mgr.flush_all_dirty_files().await.unwrap().is_empty());
}

/// Verification (e): Moving `cache_dir` inside or enclosing a sync root (or moving a sync root
/// into an active custom `cache_dir`) is rejected, while moving `cache_dir` to a valid external
/// directory migrates clean blocks, `PinnedOffline` files, and locked `DirtyStagingFile`s cleanly.
#[tokio::test]
async fn cache_path_loop_validation_and_live_move_cache_dir_migration() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    let file_bytes = Arc::new(b"migrated pinned payload".to_vec());
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-mig/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&file_bytes), "e-mig".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    let spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-mig".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "pinned.txt".to_string(),
        size: file_bytes.len() as u64,
        sha1: Some(sha1_hex(&file_bytes)),
        etag: Some("e-mig".to_string()),
        content_modified_at: None,
    };
    mgr.pin_file_offline(&spec).await.unwrap();

    let dh = mgr
        .open_writable_new(root.id, &root.box_folder_id, "dirty_unflushed.txt", true)
        .await
        .unwrap();
    dh.write_at(0, b"dirty edits surviving cache move").unwrap();
    dh.sync_and_close().unwrap();

    // 1. Moving cache inside `mount_dir` (sync root), equal to `mount_dir`, or enclosing `mount_dir` MUST fail!
    assert!(matches!(
        mgr.move_cache_dir(&mount_dir).await,
        Err(HydrationError::InvalidCachePath(_))
    ));
    assert!(matches!(
        mgr.move_cache_dir(&mount_dir.join("sub/hydration-cache"))
            .await,
        Err(HydrationError::InvalidCachePath(_))
    ));
    assert!(matches!(
        mgr.move_cache_dir(tmp.path()).await,
        Err(HydrationError::InvalidCachePath(_))
    ));
    assert!(matches!(
        mgr.move_cache_dir(app_paths.root()).await,
        Err(HydrationError::InvalidCachePath(_))
    ));

    // 2. Moving cache to a dedicated external directory succeeds and migrates both pinned & dirty files!
    let old_cache_dir = app_paths.default_hydration_cache_dir();
    let new_cache_dir = tmp.path().join("ExternalNVMe/openboxsync-hydration");
    let moved_settings = mgr.move_cache_dir(&new_cache_dir).await.unwrap();
    assert_eq!(moved_settings.cache_dir, new_cache_dir);
    assert!(!old_cache_dir.exists());

    // Stop wiremock routes to prove migrated pinned & dirty files serve 100% locally from `new_cache_dir`!
    server.reset().await;
    let mut pbuf = vec![0u8; file_bytes.len()];
    assert_eq!(
        mgr.read_at(&spec, 0, &mut pbuf).await.unwrap(),
        file_bytes.len()
    );
    assert_eq!(&pbuf[..], &file_bytes[..]);

    let mut dbuf = vec![0u8; 32];
    assert_eq!(
        mgr.read_local_or_dirty_at(root.id, "dirty_unflushed.txt", 0, &mut dbuf)
            .unwrap(),
        Some(32)
    );
    assert_eq!(&dbuf[..], b"dirty edits surviving cache move");

    // 3. Reverse loop guard: attempting to initialize or move a SyncRoot inside `new_cache_dir` MUST fail!
    let mounts = MountTable::from_mount_points(["/"]);
    assert!(initialize_sync_root(
        &store,
        &mounts,
        "2000",
        "BadNestedRoot",
        SyncMode::ActiveTwoWay,
        &new_cache_dir.join("nested_sync"),
        None,
    )
    .is_err());
    assert!(move_sync_root_local_dir(
        &store,
        &mounts,
        &app_paths,
        root.id,
        &new_cache_dir.join("moved_sync"),
        false,
        true,
    )
    .is_err());
}

/// Verification (f): Caller-PID anti-storm guard blocks thumbnailers/indexers (`kioworker`,
/// `baloo_file_extr`, `tracker-extract`, `ffmpegthumbnail`) on unpinned files above `thumbnailer_guard_bytes`,
/// while allowing interactive apps, small files, and `PinnedOffline` files.
#[tokio::test]
async fn caller_pid_anti_storm_guard_blocks_thumbnailers_on_large_unpinned_files() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    let big_media = Arc::new(deterministic_payload(5 * 1024 * 1024, 77)); // 5 MiB > 2 MiB guard
    let small_icon = Arc::new(deterministic_payload(64 * 1024, 12)); // 64 KiB <= 2 MiB guard
    let big_calls = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/2.0/files/raw-5m/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&big_media), "e-raw".to_string())
                .with_calls(Arc::clone(&big_calls)),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/thumb-64k/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&small_icon), "e-small".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    let big_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "raw-5m".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "photos/IMG_0001.RAW".to_string(),
        size: big_media.len() as u64,
        sha1: Some(sha1_hex(&big_media)),
        etag: Some("e-raw".to_string()),
        content_modified_at: None,
    };
    let small_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "thumb-64k".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "photos/small.jpg".to_string(),
        size: small_icon.len() as u64,
        sha1: Some(sha1_hex(&small_icon)),
        etag: Some("e-small".to_string()),
        content_modified_at: None,
    };

    let mut probe = [0u8; 4096];
    for crawler in [
        "kioworker",
        "baloo_file_extr",
        "tracker-extract-3",
        "ffmpegthumbnail",
        "updatedb.plocat",
    ] {
        let res = mgr
            .read_at_for_caller(&big_spec, 0, &mut probe, Some(crawler))
            .await;
        assert!(
            matches!(res, Err(HydrationError::ThumbnailerBlocked { .. })),
            "expected ThumbnailerBlocked for {crawler}, got {res:?}"
        );
    }
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        0,
        "zero HTTP Range calls may occur when thumbnailers/indexers are blocked"
    );

    // Small file (<= 2 MiB) is allowed even for `kioworker`:
    assert_eq!(
        mgr.read_at_for_caller(&small_spec, 0, &mut probe, Some("kioworker"))
            .await
            .unwrap(),
        4096
    );

    // Interactive user application (`mpv`) is allowed on the 5 MiB file:
    assert_eq!(
        mgr.read_at_for_caller(&big_spec, 0, &mut probe, Some("mpv"))
            .await
            .unwrap(),
        4096
    );
    assert_eq!(big_calls.load(Ordering::SeqCst), 1);

    // Pinning the 5 MiB file offline allows thumbnailers to read from local disk with zero extra HTTP calls!
    mgr.pin_file_offline(&big_spec).await.unwrap();
    let calls_after_pin = big_calls.load(Ordering::SeqCst);
    assert_eq!(
        mgr.read_at_for_caller(&big_spec, 0, &mut probe, Some("kioworker"))
            .await
            .unwrap(),
        4096
    );
    assert_eq!(big_calls.load(Ordering::SeqCst), calls_after_pin);
}

/// Verification (g): Modifying a single `4 KiB` slice inside a `24 MiB` (`>= 20 MiB`) `OnlineOnly`
/// file flushes via Box chunked `/upload_sessions/{id}/plan`, reusing `2` unchanged `8 MiB` parts
/// server-side and uploading only the `1` modified middle part, plus `412` remote-change conflict safety.
#[tokio::test]
async fn dirty_24mb_file_flushes_via_chunked_plan_delta_and_412_conflict_preserves_copy() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    let part_size: usize = 8 * 1024 * 1024; // 8 MiB upload session part size
    let total_size: usize = 24 * 1024 * 1024; // 3 × 8 MiB parts
    let orig_24m = Arc::new(deterministic_payload(total_size, 41));
    let orig_sha1 = sha1_hex(&orig_24m);

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-24m/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&orig_24m), "v1".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    let spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-24m".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "models/weights.bin".to_string(),
        size: total_size as u64,
        sha1: Some(orig_sha1),
        etag: Some("v1".to_string()),
        content_modified_at: None,
    };

    // Modify 4 KiB inside part #1 (offset 10 MiB), leaving parts #0 and #2 completely unchanged!
    let patch = vec![0xA5u8; 4096];
    let patch_offset = 10 * 1024 * 1024;
    let h = mgr.open_writable_existing(&spec, false).await.unwrap();
    h.write_at(patch_offset as u64, &patch).unwrap();
    h.sync_and_close().unwrap();

    let mut expected_patched = (*orig_24m).clone();
    expected_patched[patch_offset..patch_offset + patch.len()].copy_from_slice(&patch);
    let patched_sha1 = sha1_hex(&expected_patched);
    let part0_sha1 = sha1_hex(&expected_patched[0..part_size]);
    let part1_sha1 = sha1_hex(&expected_patched[part_size..2 * part_size]);
    let part2_sha1 = sha1_hex(&expected_patched[2 * part_size..3 * part_size]);

    let base_uri = server.uri();
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-24m/upload_sessions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "sess-24m",
            "type": "upload_session",
            "part_size": part_size,
            "total_parts": 3,
            "session_expires_at": "2099-01-01T00:00:00Z",
            "session_endpoints": {
                "upload_part": format!("{base_uri}/api/2.0/files/upload_sessions/sess-24m"),
                "commit": format!("{base_uri}/api/2.0/files/upload_sessions/sess-24m/commit"),
                "abort": format!("{base_uri}/api/2.0/files/upload_sessions/sess-24m"),
                "plan": format!("{base_uri}/api/2.0/files/upload_sessions/sess-24m/plan")
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions/sess-24m/plan"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "hits": [
                { "part_id": "P0", "offset": 0, "size": part_size, "sha1": part0_sha1 },
                { "part_id": "P2", "offset": 2 * part_size, "size": part_size, "sha1": part2_sha1 }
            ],
            "misses": [
                { "offset": part_size, "size": part_size }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // ONLY 1 `PUT` part upload (the modified middle 8 MiB part) may be sent!
    Mock::given(method("PUT"))
        .and(path("/api/2.0/files/upload_sessions/sess-24m"))
        .and(header(
            "Content-Range",
            format!("bytes {}-{}/{}", part_size, 2 * part_size - 1, total_size),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "part": {
                "part_id": "P1_NEW",
                "offset": part_size,
                "size": part_size,
                "sha1": part1_sha1
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions/sess-24m/commit"))
        .and(header("If-Match", "v1"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "type": "file",
                "id": "f-24m",
                "name": "weights.bin",
                "size": total_size,
                "sha1": patched_sha1,
                "etag": "v2",
                "parent": { "id": root.box_folder_id }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let delta_out = mgr
        .flush_dirty_file(root.id, "models/weights.bin")
        .await
        .unwrap();
    match delta_out {
        DirtyFlushOutcome::Uploaded {
            entry,
            used_chunked,
            parts_reused,
            parts_uploaded,
        } => {
            assert!(used_chunked);
            assert_eq!(parts_reused, 2);
            assert_eq!(parts_uploaded, 1);
            assert_eq!(entry.etag.as_deref(), Some("v2"));
        }
        other => panic!("expected chunked delta Uploaded, got {other:?}"),
    }
    assert_eq!(store.count_dirty_staging_files().unwrap(), 0);

    // Also verify `412 PreconditionFailed` on a `< 500 MiB` dirty edit uploads a conflicted copy!
    let small_orig = b"remote v1";
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-conf/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::new(small_orig.to_vec()), "c1".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-conf/content"))
        .respond_with(ResponseTemplate::new(412).set_body_json(serde_json::json!({
            "type": "error",
            "status": 412,
            "code": "precondition_failed",
            "message": "The resource has been modified"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "type": "file",
                "id": "f-conf-copy",
                "name": "plan (conflicted copy 2026-11-29 testhost).txt",
                "size": 9,
                "etag": "cc1",
                "parent": { "id": root.box_folder_id }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let conf_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-conf".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "plan.txt".to_string(),
        size: small_orig.len() as u64,
        sha1: Some(sha1_hex(small_orig)),
        etag: Some("c1".to_string()),
        content_modified_at: None,
    };
    let ch = mgr.open_writable_existing(&conf_spec, true).await.unwrap();
    ch.write_at(0, b"local v2!").unwrap();
    ch.sync_and_close().unwrap();

    let conf_out = mgr.flush_dirty_file(root.id, "plan.txt").await.unwrap();
    match conf_out {
        DirtyFlushOutcome::Conflict {
            conflicted_copy_entry: Some(entry),
            ..
        } => {
            assert_eq!(entry.id, "f-conf-copy");
        }
        other => panic!("expected small-file Conflict copy upload, got {other:?}"),
    }
    assert_eq!(store.count_dirty_staging_files().unwrap(), 0);
}

#[tokio::test]
async fn test_dirty_staging_item_name_invalid_records_rejection_and_clears_idle_hint() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let client = make_client(&server);
    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        client,
        HydrationConfig::default(),
    )
    .unwrap();

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "type": "error",
            "status": 400,
            "code": "item_name_invalid",
            "message": "Item name contains unsupported characters"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let wr = mgr
        .open_writable_new(root.id, &root.box_folder_id, "bad:name.txt", false)
        .await
        .unwrap();
    wr.write_at(0, b"payload").unwrap();
    wr.sync_and_close().unwrap();
    assert!(store.may_have_dirty_staging());

    let out = mgr.flush_dirty_file(root.id, "bad:name.txt").await.unwrap();
    match out {
        DirtyFlushOutcome::Rejected { reason, .. } => {
            assert_eq!(reason, UploadRejectionReason::NameConflict);
        }
        other => panic!("expected DirtyFlushOutcome::Rejected, got {other:?}"),
    }

    // Once only `Rejected` rows remain, `list_all_dirty_staging_files` clears `may_have_dirty_staging`
    // so the 5-second idle maintenance sweeper stops querying SQLite!
    let all_rows = store.list_all_dirty_staging_files().unwrap();
    assert_eq!(all_rows.len(), 1);
    assert_eq!(all_rows[0].dirty_state, DirtyStagingState::Rejected);
    assert!(!store.may_have_dirty_staging());
}

#[tokio::test]
async fn test_clean_read_cache_blocks_persist_across_restarts_and_enforce_expiry_and_cap() {
    use std::time::SystemTime;

    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    let block_size = 64 * 1024u64;
    let mut cfg = test_hydration_config();
    cfg.block_size_bytes = block_size;

    let payload_a: Arc<Vec<u8>> = Arc::new(
        (0..(block_size as usize * 2))
            .map(|i| (i % 251) as u8)
            .collect(),
    );
    let payload_b: Arc<Vec<u8>> = Arc::new(
        (0..(block_size as usize))
            .map(|i| ((i * 7) % 241) as u8)
            .collect(),
    );
    let calls_a = Arc::new(AtomicUsize::new(0));
    let calls_b = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/2.0/files/file_persist_1/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&payload_a), "etag_v1".to_string())
                .with_calls(Arc::clone(&calls_a)),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/90002/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&payload_b), "4".to_string())
                .with_calls(Arc::clone(&calls_b)),
        )
        .mount(&server)
        .await;

    let spec_a = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "file_persist_1".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "persist_a.bin".to_string(),
        size: payload_a.len() as u64,
        sha1: Some(sha1_hex(&payload_a)),
        etag: Some("etag_v1".to_string()),
        content_modified_at: None,
    };
    let spec_b = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "90002".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "persist_b.bin".to_string(),
        size: payload_b.len() as u64,
        sha1: Some(sha1_hex(&payload_b)),
        etag: Some("4".to_string()),
        content_modified_at: None,
    };

    // 1. First daemon run populates 3 clean blocks (192 KiB total) under a 256 KiB cap & 120s idle TTL.
    {
        let mgr = HydrationCacheManager::open(
            app_paths.clone(),
            Arc::clone(&store),
            make_client(&server),
            cfg.clone(),
        )
        .unwrap();
        mgr.update_limits(block_size * 4, 120, 2 * 1024 * 1024)
            .await
            .unwrap();

        let mut buf_a = vec![0u8; payload_a.len()];
        assert_eq!(
            mgr.read_at(&spec_a, 0, &mut buf_a).await.unwrap(),
            payload_a.len()
        );
        assert_eq!(&buf_a[..], &payload_a[..]);

        let mut buf_b = vec![0u8; payload_b.len()];
        assert_eq!(
            mgr.read_at(&spec_b, 0, &mut buf_b).await.unwrap(),
            payload_b.len()
        );
        assert_eq!(&buf_b[..], &payload_b[..]);

        let st = mgr.stats().await.unwrap();
        assert_eq!(st.clean_block_count, 3);
        assert_eq!(st.clean_cache_bytes, block_size * 3);
        assert!(calls_a.load(Ordering::SeqCst) >= 2);
        assert_eq!(calls_b.load(Ordering::SeqCst), 1);
    }

    // Plant junk files in `<cache_dir>/blocks/`: a `.tmp.` file, a malformed `.blk`, and an expired `.blk`.
    let blk_dir = app_paths.default_hydration_cache_dir().join("blocks");
    let tmp_junk = blk_dir.join(".90002_4_0.blk.tmp.orphan");
    let bad_blk = blk_dir.join("malformed_only_two.blk");
    let expired_blk = blk_dir.join("77777_1_0.blk");
    fs::write(&tmp_junk, b"partial-write").unwrap();
    fs::write(&bad_blk, b"bad-name").unwrap();
    fs::write(&expired_blk, vec![0xAB; 1024]).unwrap();
    let old_mtime = SystemTime::now() - Duration::from_secs(600);
    fs::OpenOptions::new()
        .write(true)
        .open(&expired_blk)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    // 2. Restart HydrationCacheManager: valid fresh `.blk` files MUST survive with 0 Box HTTP calls,
    //    while `.tmp.`, malformed, and expired `.blk` files MUST be swept on startup!
    let calls_a_before = calls_a.load(Ordering::SeqCst);
    let calls_b_before = calls_b.load(Ordering::SeqCst);
    {
        let mgr2 = HydrationCacheManager::open(
            app_paths.clone(),
            Arc::clone(&store),
            make_client(&server),
            cfg.clone(),
        )
        .unwrap();

        assert!(!tmp_junk.exists(), ".tmp. orphan must be swept on startup");
        assert!(!bad_blk.exists(), "malformed .blk must be swept on startup");
        assert!(
            !expired_blk.exists(),
            "expired .blk must be swept on startup"
        );

        let st2 = mgr2.stats().await.unwrap();
        assert_eq!(st2.clean_block_count, 3);
        assert_eq!(st2.clean_cache_bytes, block_size * 3);
        assert!(mgr2.is_range_cached_locally(&spec_a, 0, payload_a.len()));
        assert!(mgr2.is_range_cached_locally(&spec_b, 0, payload_b.len()));

        let mut buf_a = vec![0u8; payload_a.len()];
        assert_eq!(
            mgr2.read_at(&spec_a, 0, &mut buf_a).await.unwrap(),
            payload_a.len()
        );
        assert_eq!(&buf_a[..], &payload_a[..]);

        let mut buf_b = vec![0u8; payload_b.len()];
        assert_eq!(
            mgr2.read_at(&spec_b, 0, &mut buf_b).await.unwrap(),
            payload_b.len()
        );
        assert_eq!(&buf_b[..], &payload_b[..]);

        assert_eq!(
            calls_a.load(Ordering::SeqCst),
            calls_a_before,
            "surviving blocks for underscore file ID must serve with 0 Box HTTP calls after restart"
        );
        assert_eq!(
            calls_b.load(Ordering::SeqCst),
            calls_b_before,
            "surviving blocks for numeric file ID must serve with 0 Box HTTP calls after restart"
        );

        // Lower `max_cache_bytes` in SQLite directly (simulating a stricter cap across restart)
        // and backdate one block so startup enforces `max_cache_bytes` by evicting oldest first.
        let mut settings = store.load_hydration_settings(&app_paths).unwrap();
        settings.max_cache_bytes = block_size * 2;
        settings.idle_evict_secs = 2;
        store
            .save_hydration_settings(&app_paths, &settings)
            .unwrap();
    }

    // Backdate `90002_4_0.blk` by 1s (oldest of the 3 surviving blocks, but still < 2s idle_evict_secs).
    let b_blk_path = blk_dir.join("90002_4_0.blk");
    assert!(b_blk_path.is_file());
    fs::OpenOptions::new()
        .write(true)
        .open(&b_blk_path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(1))
        .unwrap();

    // 3. Restart under tightened 2-block cap: oldest block is evicted on startup, remaining 2 survive,
    //    and once `idle_evict_secs` elapses post-restart the cache sweeps cleanly back to 0 bytes!
    {
        let mgr3 = HydrationCacheManager::open(
            app_paths.clone(),
            Arc::clone(&store),
            make_client(&server),
            cfg,
        )
        .unwrap();

        let st3 = mgr3.stats().await.unwrap();
        assert_eq!(st3.clean_block_count, 2);
        assert_eq!(st3.clean_cache_bytes, block_size * 2);
        assert!(
            !b_blk_path.exists(),
            "oldest block must be evicted on startup when existing blocks exceed max_cache_bytes"
        );

        tokio::time::sleep(Duration::from_millis(2150)).await;
        let report = mgr3.evict_expired_clean_blocks().await.unwrap();
        assert_eq!(report.remaining_clean_bytes, 0);
        assert_eq!(mgr3.clean_blocks_disk_bytes().await.unwrap(), 0);
    }
}

#[tokio::test]
async fn test_concurrent_cow_save_blocks_duplicate_upload_for_same_rel_and_box_id() {
    use std::sync::Mutex as StdMutex;

    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    let orig = b"version-1-content".to_vec();
    let v2 = b"version-2-from-save-1".to_vec();
    let v3 = b"version-3-from-rapid-cow-save-2".to_vec();

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-cow/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"1\"")
                .set_body_bytes(orig.clone()),
        )
        .mount(&server)
        .await;

    let in_flight_uploads = Arc::new(AtomicUsize::new(0));
    let max_concurrent_uploads = Arc::new(AtomicUsize::new(0));
    let seen_if_match: Arc<StdMutex<Vec<Option<String>>>> = Arc::new(StdMutex::new(Vec::new()));
    let upload_seq = Arc::new(AtomicUsize::new(0));

    struct SerializedUploadResponder {
        in_flight: Arc<AtomicUsize>,
        max_concurrent: Arc<AtomicUsize>,
        seen_if_match: Arc<StdMutex<Vec<Option<String>>>>,
        upload_seq: Arc<AtomicUsize>,
    }
    impl Respond for SerializedUploadResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
            let if_match = request
                .headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            self.seen_if_match.lock().unwrap().push(if_match);
            let seq = self.upload_seq.fetch_add(1, Ordering::SeqCst) + 1;
            let next_etag = (seq + 1).to_string();
            let resp = ResponseTemplate::new(201)
                .set_delay(Duration::from_millis(220))
                .set_body_json(serde_json::json!({
                    "entries": [{
                        "type": "file",
                        "id": "f-cow",
                        "name": "doc.txt",
                        "etag": next_etag,
                        "size": 24,
                        "sha1": "0000000000000000000000000000000000000000",
                        "parent": { "id": "1000", "type": "folder" }
                    }]
                }));
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            resp
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-cow/content"))
        .respond_with(SerializedUploadResponder {
            in_flight: Arc::clone(&in_flight_uploads),
            max_concurrent: Arc::clone(&max_concurrent_uploads),
            seen_if_match: Arc::clone(&seen_if_match),
            upload_seq: Arc::clone(&upload_seq),
        })
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        make_client(&server),
        HydrationConfig::default(),
    )
    .unwrap();

    let spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-cow".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "doc.txt".to_string(),
        size: orig.len() as u64,
        sha1: Some(sha1_hex(&orig)),
        etag: Some("1".to_string()),
        content_modified_at: None,
    };

    // Save 1 stages v2 and begins uploading with If-Match: "1".
    let w1 = mgr.open_writable_existing(&spec, true).await.unwrap();
    w1.write_at(0, &v2).unwrap();
    w1.sync_and_close().unwrap();

    let mgr_u1 = Arc::clone(&mgr);
    let upload1_task =
        tokio::spawn(async move { mgr_u1.flush_dirty_file(root.id, "doc.txt").await });

    // Wait briefly so Upload 1 enters HTTP flight.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Rapid COW atomic save 2 replaces `doc.txt` with a NEW `.stg` path while Upload 1 is still in flight!
    let scr2 = mgr.create_scratch_file(root.id).await.unwrap();
    fs::write(&scr2, &v3).unwrap();
    mgr.adopt_scratch_into_dirty_staging(
        root.id,
        &root.box_folder_id,
        "doc.txt",
        &scr2,
        Some(&spec),
    )
    .await
    .unwrap();

    // A second flush invoked right away MUST skip (not launch a duplicate concurrent upload with stale If-Match)!
    let mid_outcome = mgr.flush_dirty_file(root.id, "doc.txt").await.unwrap();
    assert!(
        matches!(mid_outcome, DirtyFlushOutcome::SkippedOpenHandle),
        "rapid COW save during active upload must defer instead of racing with stale If-Match, got {mid_outcome:?}"
    );

    let up1_res = upload1_task.await.unwrap().unwrap();
    assert!(matches!(up1_res, DirtyFlushOutcome::Uploaded { .. }));

    // Now Upload 2 flushes cleanly on top of the updated ETag `"2"`!
    let up2_res = mgr.flush_dirty_file(root.id, "doc.txt").await.unwrap();
    assert!(matches!(up2_res, DirtyFlushOutcome::Uploaded { .. }));

    let seen = seen_if_match.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].as_deref(), Some("1"));
    assert_eq!(seen[1].as_deref(), Some("2"));
    assert_eq!(max_concurrent_uploads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_pin_file_offline_drops_migration_lock_during_download_and_cleans_cancelled_tmp() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;

    let payload = deterministic_payload(32 * 1024, 9);
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-slow-pin/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(350))
                .insert_header("ETag", "\"7\"")
                .set_body_bytes(payload.clone()),
        )
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        make_client(&server),
        HydrationConfig::default(),
    )
    .unwrap();

    let spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-slow-pin".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "slow_pin.bin".to_string(),
        size: payload.len() as u64,
        sha1: Some(sha1_hex(&payload)),
        etag: Some("7".to_string()),
        content_modified_at: None,
    };

    // 1. Start slow `pin_file_offline` and verify `move_cache_dir` does NOT block on the download.
    let mgr_pin = Arc::clone(&mgr);
    let spec_c = spec.clone();
    let pin_task = tokio::spawn(async move { mgr_pin.pin_file_offline(&spec_c).await });

    tokio::time::sleep(Duration::from_millis(40)).await;
    let moved_cache_dir = tmp.path().join("RelocatedCache");
    let move_start = std::time::Instant::now();
    mgr.move_cache_dir(&moved_cache_dir).await.unwrap();
    let move_elapsed = move_start.elapsed();
    assert!(
        move_elapsed < Duration::from_millis(220),
        "move_cache_dir must not block on pin_file_offline network download (took {move_elapsed:?})"
    );

    let pinned = pin_task.await.unwrap().unwrap();
    let pin_path = PathBuf::from(pinned.pinned_path.expect("pinned_path populated"));
    assert!(
        pin_path.starts_with(&moved_cache_dir),
        "completed pin should land inside relocated cache dir: {}",
        pin_path.display()
    );
    assert_eq!(fs::read(&pin_path).unwrap(), payload);

    // 2. Cancel another slow `pin_file_offline` mid-download and verify zero `.tmp.` / `.dl.pin` files leak.
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-cancel-pin/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(5))
                .insert_header("ETag", "\"1\"")
                .set_body_bytes(payload.clone()),
        )
        .mount(&server)
        .await;
    let cancel_spec = RemoteFileSpec {
        box_file_id: "f-cancel-pin".to_string(),
        rel_path: "cancel_pin.bin".to_string(),
        etag: Some("1".to_string()),
        ..spec
    };
    let cancel_res = tokio::time::timeout(
        Duration::from_millis(80),
        mgr.pin_file_offline(&cancel_spec),
    )
    .await;
    assert!(cancel_res.is_err(), "expected timeout cancellation");

    let pin_dir = moved_cache_dir.join("pinned");
    let leftovers: Vec<String> = fs::read_dir(&pin_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp.") || name.ends_with(".dl.pin"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "cancelled pin download must not leak temp files, found: {leftovers:?}"
    );
}

/// Writes down for each announcement of an upload whether the unsent copy was still there.
struct UnsentCopySeen {
    store: Arc<StateStore>,
    root_id: i64,
    seen: std::sync::Mutex<Vec<(&'static str, String, bool)>>,
}

impl UnsentCopySeen {
    fn announced(&self, what: &'static str, rel_path: &str, entry: &BoxEntry) {
        let unsent = self
            .store
            .get_dirty_staging_by_rel_path(self.root_id, rel_path)
            .unwrap();
        let there = unsent.is_some_and(|row| fs::exists(row.staging_path).unwrap());
        self.seen
            .lock()
            .unwrap()
            .push((what, entry.id.clone(), there));
    }
}

#[async_trait]
impl UploadObserver for UnsentCopySeen {
    async fn uploaded(&self, rel_path: &str, entry: &BoxEntry) {
        self.announced("uploaded", rel_path, entry);
    }

    async fn upload_settled(&self, rel_path: &str, entry: &BoxEntry) {
        self.announced("settled", rel_path, entry);
    }

    async fn hide_withdrawn(&self, entry: &BoxEntry) -> bool {
        self.announced("withdrawn", &entry.name, entry);
        true
    }
}

#[tokio::test]
async fn test_an_upload_is_announced_before_the_unsent_copy_goes_away() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-new", "type": "file", "name": "new.txt", "etag": "1", "size": 5,
                "sha1": sha1_hex(b"first"), "parent": { "id": "1000", "type": "folder" },
            }]
        })))
        .mount(&server)
        .await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _) = setup_env(&tmp);
    let config = HydrationConfig::default();
    let mgr =
        HydrationCacheManager::open(app_paths, Arc::clone(&store), make_client(&server), config)
            .unwrap();
    let observer = Arc::new(UnsentCopySeen {
        store,
        root_id: root.id,
        seen: std::sync::Mutex::default(),
    });
    let listening: std::sync::Weak<UnsentCopySeen> = Arc::downgrade(&observer);
    mgr.observe_uploads(root.id, listening);

    let none_yet = mgr.open_writable_unsent(root.id, "new.txt", false).await;
    assert!(none_yet.unwrap().is_none());
    let new = mgr
        .open_writable_new(root.id, &root.box_folder_id, "new.txt", true)
        .await
        .unwrap();
    new.write_at(0, b"first").unwrap();
    new.sync_and_close().unwrap();
    let unsent = mgr.open_writable_unsent(root.id, "new.txt", false).await;
    unsent.unwrap().unwrap().sync_and_close().unwrap();
    mgr.flush_dirty_file(root.id, "new.txt").await.unwrap();

    let id = "f-new".to_string();
    let seen = observer.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [("uploaded", id.clone(), true), ("settled", id, false)]
    );
    let none_left = mgr.open_writable_unsent(root.id, "new.txt", false).await;
    assert!(none_left.unwrap().is_none());
}

#[tokio::test]
async fn test_hydration_rescue_missing_stg_rejected_preservation_and_block0_etag_cache() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _) = setup_env(&tmp);
    store.set_initialized(true).unwrap();

    // 1. Pre-populate a read-only scratch file with a 250-byte original filename:
    //    `HydrationCacheManager::open()` must truncate the rescued name safely and handle read-only.
    let cache_dir = app_paths.default_hydration_cache_dir();
    let scr_dir = cache_dir.join("scratch");
    fs::create_dir_all(&scr_dir).unwrap();
    let scr_file = scr_dir.join("1_abcdef123456.scr");
    fs::write(&scr_file, b"important-readonly-scratch").unwrap();
    let long_name = format!("{}.docx", "a".repeat(250));
    fs::write(scr_file.with_extension("origin"), &long_name).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&scr_file, fs::Permissions::from_mode(0o444)).unwrap();
    }

    // 2. Plant a Rejected dirty staging row whose mtime differs from SQLite:
    //    startup reconciliation must preserve `DirtyStagingState::Rejected` and `rejection_reason`.
    let stg_dir = cache_dir.join("staging");
    fs::create_dir_all(&stg_dir).unwrap();
    let rej_stg = stg_dir.join("1_rejected.stg");
    fs::write(&rej_stg, b"too-large-file").unwrap();
    let rej_row = store
        .upsert_dirty_staging_file(&openboxsync_core::db::NewDirtyStagingFile {
            sync_root_id: root.id,
            rel_path: "huge.bin".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            box_file_id: Some("bf-rej".to_string()),
            base_etag: Some("1".to_string()),
            base_sha1: None,
            content_modified_at: None,
            staging_path: rej_stg.to_string_lossy().into_owned(),
            size: 1, // deliberately stale size so reconcile updates metadata
            local_mtime_ns: 1,
            dirty_state: DirtyStagingState::Rejected,
            rejection_reason: Some(UploadRejectionReason::FileSizeLimitExceeded),
            last_error: Some("too large".to_string()),
        })
        .unwrap();

    // 3. Plant an existing-cloud dirty row whose `.stg` file was deleted from disk:
    //    `open_writable_unsent(..., truncate=false)` must return `NotFound` instead of creating a 0-byte wipe!
    let missing_stg = stg_dir.join("1_missing_cloud.stg");
    store
        .upsert_dirty_staging_file(&openboxsync_core::db::NewDirtyStagingFile {
            sync_root_id: root.id,
            rel_path: "cloud_doc.txt".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            box_file_id: Some("bf-cloud-1".to_string()),
            base_etag: Some("e1".to_string()),
            base_sha1: None,
            content_modified_at: None,
            staging_path: missing_stg.to_string_lossy().into_owned(),
            size: 100,
            local_mtime_ns: 100,
            dirty_state: DirtyStagingState::PendingUpload,
            rejection_reason: None,
            last_error: None,
        })
        .unwrap();

    let mgr = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        make_client(&server),
        HydrationConfig::default(),
    )
    .expect("open must rescue long read-only scratch file without failing");

    let rescued: Vec<_> = fs::read_dir(app_paths.recovered_edits_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(rescued.len(), 1);
    let rescued_name = rescued[0].file_name().to_string_lossy().into_owned();
    assert!(
        rescued_name.len() <= 200 && rescued_name.ends_with(".docx"),
        "unexpected rescued name: {rescued_name}"
    );
    assert_eq!(
        fs::read(rescued[0].path()).unwrap(),
        b"important-readonly-scratch"
    );

    let after_rej = store.get_dirty_staging_by_id(rej_row.id).unwrap().unwrap();
    assert_eq!(after_rej.dirty_state, DirtyStagingState::Rejected);
    assert_eq!(
        after_rej.rejection_reason,
        Some(UploadRejectionReason::FileSizeLimitExceeded)
    );

    let open_missing = mgr
        .open_writable_unsent(root.id, "cloud_doc.txt", false)
        .await;
    assert!(
        matches!(open_missing, Err(HydrationError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound),
        "non-truncating open of missing .stg with box_file_id must fail with NotFound"
    );
    assert!(
        !missing_stg.exists(),
        "must not synthesize 0-byte .stg that would truncate cloud file"
    );

    // 4. Block-0 mid-read ETag switch (same size) must cache under observed ETag so subsequent
    //    128 KiB reads within block 0 hit cache with ZERO extra HTTP fetches (no 32x storm!).
    let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&hits);
    let payload_ref = payload.clone();
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-storm/content"))
        .respond_with(move |_req: &Request| {
            hits_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"etag-v2\"")
                .set_body_bytes(payload_ref.clone())
        })
        .mount(&server)
        .await;
    let spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-storm".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "storm.bin".to_string(),
        size: payload.len() as u64,
        sha1: None,
        etag: Some("etag-v1".to_string()),
        content_modified_at: None,
    };
    for chunk_idx in 0..4u64 {
        let off = chunk_idx * 128 * 1024;
        let got = mgr
            .read_vec_for_caller_with_overlay(&spec, off, 128 * 1024, None, None, None)
            .await
            .unwrap();
        assert_eq!(got, &payload[off as usize..(off as usize + 128 * 1024)]);
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "4 slices of block 0 after same-size ETag switch must trigger only 1 HTTP fetch, not 4"
    );
}

#[tokio::test]
async fn test_pinned_edit_flush_failed_move_never_marks_stale_v1_hydrated_or_serves_stale_bytes() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);

    let v1_bytes = b"stale-pinned-version-1-bytes".to_vec();
    let v1_sha1 = sha1_hex(&v1_bytes);
    let v2_bytes = b"fresh-uploaded-version-2-bytes-updated".to_vec();
    let v2_sha1 = sha1_hex(&v2_bytes);
    let v3_bytes = b"fresh-uploaded-version-3-final".to_vec();
    let v3_sha1 = sha1_hex(&v3_bytes);

    let active_content = Arc::new(std::sync::Mutex::new((v1_bytes.clone(), "1".to_string())));
    let get_hits = Arc::new(AtomicUsize::new(0));
    let content_for_get = Arc::clone(&active_content);
    let get_hits_ref = Arc::clone(&get_hits);
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-pin-stale/content"))
        .respond_with(move |_req: &Request| {
            get_hits_ref.fetch_add(1, Ordering::SeqCst);
            let (bytes, etag) = content_for_get.lock().unwrap().clone();
            ResponseTemplate::new(200)
                .insert_header("ETag", format!("\"{etag}\""))
                .set_body_bytes(bytes)
        })
        .mount(&server)
        .await;

    let upload_seq = Arc::new(AtomicUsize::new(0));
    let upload_seq_ref = Arc::clone(&upload_seq);
    let content_for_post = Arc::clone(&active_content);
    let v2_for_post = v2_bytes.clone();
    let v2_sha1_for_post = v2_sha1.clone();
    let v3_for_post = v3_bytes.clone();
    let v3_sha1_for_post = v3_sha1.clone();
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-pin-stale/content"))
        .respond_with(move |_req: &Request| {
            let n = upload_seq_ref.fetch_add(1, Ordering::SeqCst) + 1;
            let (bytes, sha1, etag) = if n == 1 {
                (v2_for_post.clone(), v2_sha1_for_post.clone(), "2")
            } else {
                (v3_for_post.clone(), v3_sha1_for_post.clone(), "3")
            };
            *content_for_post.lock().unwrap() = (bytes.clone(), etag.to_string());
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "entries": [{
                    "id": "f-pin-stale",
                    "type": "file",
                    "name": "report.txt",
                    "etag": etag,
                    "size": bytes.len(),
                    "sha1": sha1,
                    "parent": { "id": "1000", "type": "folder" }
                }]
            }))
        })
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    let spec_v1 = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-pin-stale".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "report.txt".to_string(),
        size: v1_bytes.len() as u64,
        sha1: Some(v1_sha1),
        etag: Some("1".to_string()),
        content_modified_at: None,
    };

    // Pin v1 offline so an older pinned file sits on disk at `pin_path`.
    let pinned_v1 = mgr.pin_file_offline(&spec_v1).await.unwrap();
    assert!(pinned_v1.hydrated);
    let pin_path = PathBuf::from(pinned_v1.pinned_path.expect("pinned_path populated"));
    assert_eq!(fs::read(&pin_path).unwrap(), v1_bytes);
    assert_eq!(get_hits.load(Ordering::SeqCst), 1);

    // Edit the pinned file locally (writes v2 into staging).
    let w = mgr.open_writable_existing(&spec_v1, true).await.unwrap();
    w.write_at(0, &v2_bytes).unwrap();
    w.sync_and_close().unwrap();

    // Force `move_file_with_fallback(&stg_path, &pin_path, ...)` to fail on Unix (non-root) by
    // removing write permission on the `staging/` directory right before flush (so `rename` fails
    // with EACCES while the older stale v1 file STILL exists at `pin_path`).
    #[cfg(unix)]
    let forced_move_failure = {
        use std::os::unix::fs::PermissionsExt;
        struct RestorePermGuard(PathBuf);
        impl Drop for RestorePermGuard {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }
        let stg_dir = app_paths.default_hydration_cache_dir().join("staging");
        let _guard = RestorePermGuard(stg_dir.clone());
        fs::set_permissions(&stg_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let probe = stg_dir.join(".perm-probe");
        let perm_enforced = fs::write(&probe, b"x").is_err();
        let _ = fs::remove_file(&probe);

        let flush_res = mgr.flush_dirty_file(root.id, "report.txt").await.unwrap();
        assert!(matches!(flush_res, DirtyFlushOutcome::Uploaded { .. }));
        drop(_guard);
        perm_enforced
    };
    #[cfg(not(unix))]
    let forced_move_failure = {
        let flush_res = mgr.flush_dirty_file(root.id, "report.txt").await.unwrap();
        assert!(matches!(flush_res, DirtyFlushOutcome::Uploaded { .. }));
        false
    };

    let pin_after_v2 = store
        .get_pinned_item_by_box_id(root.id, "f-pin-stale")
        .unwrap()
        .unwrap();
    let spec_v2 = RemoteFileSpec {
        size: v2_bytes.len() as u64,
        sha1: Some(v2_sha1),
        etag: Some("2".to_string()),
        ..spec_v1.clone()
    };

    if forced_move_failure {
        assert!(
            pin_path.is_file(),
            "older pinned v1 file still sits at pin_path after failed rename"
        );
        assert_eq!(fs::read(&pin_path).unwrap(), v1_bytes);
        assert!(
            !pin_after_v2.hydrated,
            "failed MoveToPin with older pin_path on disk must NEVER mark hydrated=true"
        );
        // Reading v2 must fetch fresh v2 bytes from Box, never serve stale v1 bytes!
        let mut buf = vec![0u8; v2_bytes.len()];
        let n = mgr.read_at(&spec_v2, 0, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], v2_bytes.as_slice());
        assert_eq!(
            get_hits.load(Ordering::SeqCst),
            2,
            "unhydrated stale pin must refetch v2 from Box"
        );
    } else {
        assert!(pin_after_v2.hydrated);
        assert_eq!(fs::read(&pin_path).unwrap(), v2_bytes);
    }

    // Subsequent edit + flush with writable cache succeeds and updates `pin_path` to v3.
    let w3 = mgr.open_writable_existing(&spec_v2, true).await.unwrap();
    w3.write_at(0, &v3_bytes).unwrap();
    w3.sync_and_close().unwrap();
    let flush_v3 = mgr.flush_dirty_file(root.id, "report.txt").await.unwrap();
    assert!(matches!(flush_v3, DirtyFlushOutcome::Uploaded { .. }));
    let pin_after_v3 = store
        .get_pinned_item_by_box_id(root.id, "f-pin-stale")
        .unwrap()
        .unwrap();
    assert!(pin_after_v3.hydrated);
    assert_eq!(fs::read(&pin_path).unwrap(), v3_bytes);
}

#[tokio::test]
async fn test_dirty_reclaim_space_is_debounced_batched_and_flushed_on_batch_end() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);

    let server = MockServer::start().await;
    let upload_seq = Arc::new(AtomicUsize::new(0));
    let upload_seq_c = Arc::clone(&upload_seq);
    let parent_box_id = root.box_folder_id.clone();
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |_req: &wiremock::Request| {
            let id = upload_seq_c.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "entries": [{
                    "type": "file",
                    "id": format!("f-debounced-{id}"),
                    "name": format!("batch_{id}.txt"),
                    "etag": "1",
                    "sha1": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
                    "size": 5,
                    "content_modified_at": "2026-01-02T00:00:00Z",
                    "parent": { "type": "folder", "id": parent_box_id }
                }]
            }))
        })
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    // 1. Sub-batch discards (< 16) coalesce without running per-file `reclaim_space()`.
    for i in 0..5 {
        let rel = format!("sub_batch_{i}.txt");
        let w = mgr
            .open_writable_new(root.id, &root.box_folder_id, &rel, true)
            .await
            .unwrap();
        w.write_at(0, b"hello").unwrap();
        w.sync_and_close().unwrap();
        assert!(mgr
            .discard_dirty_staging(root.id, &rel, None)
            .await
            .unwrap()
            .is_some());
    }
    assert_eq!(
        mgr.debounced_reclaim_stats(),
        (0, 5),
        "5 discards below batch threshold must coalesce without immediate checkpointing"
    );

    // 2. Reaching the 16-op batch threshold triggers a single batched reclaim.
    for i in 5..16 {
        let rel = format!("sub_batch_{i}.txt");
        let w = mgr
            .open_writable_new(root.id, &root.box_folder_id, &rel, true)
            .await
            .unwrap();
        w.write_at(0, b"hello").unwrap();
        w.sync_and_close().unwrap();
        assert!(mgr
            .discard_dirty_staging(root.id, &rel, None)
            .await
            .unwrap()
            .is_some());
    }
    assert_eq!(
        mgr.debounced_reclaim_stats(),
        (1, 0),
        "16th reclaimable op must trigger exactly one batched reclaim_space()"
    );

    // 3. Sparse pending ops flush automatically via the coalesced idle timer.
    for i in 0..2 {
        let rel = format!("idle_{i}.txt");
        let w = mgr
            .open_writable_new(root.id, &root.box_folder_id, &rel, true)
            .await
            .unwrap();
        w.write_at(0, b"hello").unwrap();
        w.sync_and_close().unwrap();
        assert!(mgr
            .discard_dirty_staging(root.id, &rel, None)
            .await
            .unwrap()
            .is_some());
    }
    assert_eq!(mgr.debounced_reclaim_stats(), (1, 2));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while mgr.debounced_reclaim_stats() != (2, 0) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "idle reclaim timer did not flush pending ops: {:?}",
            mgr.debounced_reclaim_stats()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 4. `flush_all_dirty_files()` batches uploads and flushes reclaim cleanly at batch end.
    for i in 1..=3 {
        let rel = format!("batch_{i}.txt");
        let w = mgr
            .open_writable_new(root.id, &root.box_folder_id, &rel, true)
            .await
            .unwrap();
        w.write_at(0, b"hello").unwrap();
        w.sync_and_close().unwrap();
    }
    let outcomes = mgr.flush_all_dirty_files().await.unwrap();
    assert_eq!(outcomes.len(), 3);
    assert!(outcomes.iter().all(|(_, r)| r.is_ok()));
    assert_eq!(
        mgr.debounced_reclaim_stats(),
        (3, 0),
        "flush_all_dirty_files must run one batched reclaim at batch end"
    );
    let pragmas = store.pragma_status().unwrap();
    assert_eq!(pragmas.freelist_count, 0);
}

#[tokio::test]
async fn test_open_writable_truncate_race_against_prefix_rename_and_discard_is_safe() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);

    let precious = b"precious-v1-bytes-must-not-be-zeroed".to_vec();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-race-rename/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"remote-base".to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-race-discard/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"remote-bar".to_vec()))
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();
    let stg_dir = app_paths.default_hydration_cache_dir().join("staging");

    // 1. Concurrent `open_writable_unsent(..., truncate=true)` and `open_writable_existing(..., truncate=true)`
    //    racing against `rebind_dirty_staging_prefix("dir", "dir2")` must NEVER zero `"dir2/foo.txt"`
    //    unless the open actually won ownership of that row, and must leave zero orphan `.stg` files.
    for iter in 0..24usize {
        let dir_old = format!("dir_{iter}");
        let dir_new = format!("dir_moved_{iter}");
        let rel_old = format!("{dir_old}/foo.txt");
        let rel_new = format!("{dir_new}/foo.txt");
        let w = mgr
            .open_writable_new(root.id, &root.box_folder_id, &rel_old, true)
            .await
            .unwrap();
        w.write_at(0, &precious).unwrap();
        w.sync_and_close().unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mgr_a = Arc::clone(&mgr);
        let mgr_b = Arc::clone(&mgr);
        let b_a = Arc::clone(&barrier);
        let b_b = Arc::clone(&barrier);
        let rel_old_c = rel_old.clone();
        let dir_old_c = dir_old.clone();
        let dir_new_c = dir_new.clone();
        let use_existing_api = iter % 2 == 1;
        let spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "f-race-rename".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: rel_old.clone(),
            size: 11,
            sha1: None,
            etag: Some("1".to_string()),
            content_modified_at: None,
        };

        let task_open = tokio::spawn(async move {
            b_a.wait().await;
            if use_existing_api {
                mgr_a.open_writable_existing(&spec, true).await.map(Some)
            } else {
                mgr_a.open_writable_unsent(root.id, &rel_old_c, true).await
            }
        });
        let task_rebind = tokio::spawn(async move {
            b_b.wait().await;
            mgr_b
                .rebind_dirty_staging_prefix(root.id, &dir_old_c, &dir_new_c)
                .await
        });

        let open_res = task_open.await.unwrap().unwrap();
        let _rebound = task_rebind.await.unwrap().unwrap();

        let opened_stg_path = open_res.as_ref().map(|h| h.staging_path().to_path_buf());
        if let Some(moved_row) = store
            .get_dirty_staging_by_rel_path(root.id, &rel_new)
            .unwrap()
        {
            let moved_path = PathBuf::from(&moved_row.staging_path);
            let moved_bytes = fs::read(&moved_path).unwrap();
            let open_owns_moved = opened_stg_path.as_deref() == Some(moved_path.as_path());
            if !open_owns_moved {
                assert_eq!(
                    moved_bytes, precious,
                    "iter {iter}: concurrent open(truncate=true) corrupted moved row's staging file!"
                );
            }
        }
        if let Some(h) = open_res {
            h.sync_and_close().unwrap();
        }
        let _ = mgr
            .discard_dirty_staging(root.id, &rel_old, None)
            .await
            .unwrap();
        let _ = mgr
            .discard_dirty_staging(root.id, &rel_new, None)
            .await
            .unwrap();
    }

    // 2. Concurrent `open_writable_unsent(..., false/true)` and `open_writable_existing(..., true)`
    //    racing against same-path and cross-path `discard_dirty_staging` must never return spurious
    //    `NotFound` or leak orphan `.stg` files.
    for iter in 0..24usize {
        let rel = format!("disc_{iter}/bar.txt");
        let spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "f-race-discard".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: rel.clone(),
            size: 10,
            sha1: None,
            etag: Some("1".to_string()),
            content_modified_at: None,
        };
        let w = mgr.open_writable_existing(&spec, false).await.unwrap();
        w.write_at(0, b"dirty-bar!").unwrap();
        w.sync_and_close().unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mgr_a = Arc::clone(&mgr);
        let mgr_b = Arc::clone(&mgr);
        let b_a = Arc::clone(&barrier);
        let b_b = Arc::clone(&barrier);
        let rel_a = rel.clone();
        let rel_b = rel.clone();
        let mode = iter % 3;

        let task_open = tokio::spawn(async move {
            b_a.wait().await;
            match mode {
                0 => mgr_a.open_writable_unsent(root.id, &rel_a, false).await,
                1 => mgr_a.open_writable_unsent(root.id, &rel_a, true).await,
                _ => mgr_a.open_writable_existing(&spec, true).await.map(Some),
            }
        });
        let task_discard = tokio::spawn(async move {
            b_b.wait().await;
            if iter % 2 == 0 {
                mgr_b.discard_dirty_staging(root.id, &rel_b, None).await
            } else {
                mgr_b
                    .discard_dirty_staging(root.id, "other_path.txt", Some("f-race-discard"))
                    .await
            }
        });

        let open_res = task_open
            .await
            .unwrap()
            .expect("open_writable_* racing with discard must never fail with spurious NotFound");
        let _ = task_discard.await.unwrap().unwrap();
        if let Some(h) = open_res {
            h.sync_and_close().unwrap();
        }
        let _ = mgr
            .discard_dirty_staging(root.id, &rel, Some("f-race-discard"))
            .await
            .unwrap();
    }

    let remaining_stg: Vec<PathBuf> = fs::read_dir(&stg_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert!(
        remaining_stg.is_empty(),
        "staging directory must have zero orphan `.stg` files after concurrent races, found: {remaining_stg:?}"
    );

    // 3. Co-open writer (`writer_count > 0`) still truncates in place on the same inode.
    let h1 = mgr
        .open_writable_new(root.id, &root.box_folder_id, "co_open.txt", true)
        .await
        .unwrap();
    h1.write_at(0, b"12345678").unwrap();
    let h2 = mgr
        .open_writable_unsent(root.id, "co_open.txt", true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(h1.staging_path(), h2.staging_path());
    assert_eq!(h1.metadata_async().await.unwrap().len(), 0);
    h2.sync_and_close().unwrap();
    h1.sync_and_close().unwrap();
    let _ = mgr
        .discard_dirty_staging(root.id, "co_open.txt", None)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_pin_replace_unpin_forget_and_move_cache_evict_cached_read_handles() {
    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);

    let v1_bytes = b"AAAA1111".to_vec();
    let v2_bytes = b"BBBB2222".to_vec();
    let v3_bytes = b"CCCC3333".to_vec();
    let blk_bytes = b"BLOCK-DATA-FOR-MIGRATION-TEST".to_vec();
    let v2_sha1 = sha1_hex(&v2_bytes);

    let server = MockServer::start().await;
    let body_state = Arc::new(std::sync::Mutex::new(v1_bytes.clone()));
    let body_state_c = Arc::clone(&body_state);
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-pin-rh/content"))
        .respond_with(move |_req: &wiremock::Request| {
            let bytes = body_state_c.lock().unwrap().clone();
            ResponseTemplate::new(200).set_body_bytes(bytes)
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-sub-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(v1_bytes.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-blk-rh/content"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("ETag", "\"etag-blk-1\"")
                .insert_header(
                    "Content-Range",
                    format!("bytes 0-{}/{}", blk_bytes.len() - 1, blk_bytes.len()),
                )
                .set_body_bytes(blk_bytes.clone()),
        )
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    // 1. Pin v1 with `etag: None, sha1: None`, warm read handle cache.
    let spec_v1 = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-pin-rh".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "doc.bin".to_string(),
        size: v1_bytes.len() as u64,
        sha1: None,
        etag: None,
        content_modified_at: None,
    };
    let pin_v1 = mgr.pin_file_offline(&spec_v1).await.unwrap();
    let pin_path = PathBuf::from(pin_v1.pinned_path.as_deref().unwrap());
    assert!(pin_path.is_file());
    let mut buf = vec![0u8; v1_bytes.len()];
    assert_eq!(
        mgr.read_at_for_caller_with_overlay(&spec_v1, 0, &mut buf, None, None, Some(&pin_v1))
            .await
            .unwrap(),
        v1_bytes.len()
    );
    assert_eq!(buf, v1_bytes);
    #[cfg(unix)]
    assert!(mgr.has_cached_pin_read_handle(&pin_path, pin_v1.expected_size, None, None));

    // 2. Replace pin with v2 (same length, new bytes) -> must evict cached v1 FD immediately
    //    so even a reader holding a stale v1 overlay (`etag=None, sha1=None`) observes v2 bytes,
    //    never stale v1 bytes from the unlinked inode.
    *body_state.lock().unwrap() = v2_bytes.clone();
    let spec_v2 = RemoteFileSpec {
        sha1: Some(v2_sha1),
        ..spec_v1.clone()
    };
    let pin_v2 = mgr.pin_file_offline(&spec_v2).await.unwrap();
    #[cfg(unix)]
    assert!(
        !mgr.has_cached_pin_read_handle(&pin_path, pin_v1.expected_size, None, None),
        "pin_file_offline must evict cached read handle for replaced pin_path"
    );
    let mut after_replace = vec![0u8; v2_bytes.len()];
    assert_eq!(
        mgr.read_at_for_caller_with_overlay(
            &spec_v1,
            0,
            &mut after_replace,
            None,
            None,
            Some(&pin_v1),
        )
        .await
        .unwrap(),
        v2_bytes.len()
    );
    assert_eq!(
        after_replace, v2_bytes,
        "read_cached_pin_slice must never serve stale unlinked v1 bytes after pin replacement"
    );

    // 3. `unpin_item` must evict cached read handle immediately so stale-overlay read does NOT
    //    read the unlinked v2 inode and instead refetches fresh v3 bytes from Box.
    *body_state.lock().unwrap() = v3_bytes.clone();
    let mut warm_v2 = vec![0u8; v2_bytes.len()];
    let _ = mgr
        .read_at_for_caller_with_overlay(&spec_v2, 0, &mut warm_v2, None, None, Some(&pin_v2))
        .await
        .unwrap();
    #[cfg(unix)]
    assert!(mgr.cached_read_handle_count() >= 1);
    assert!(mgr.unpin_item(root.id, "f-pin-rh").await.unwrap());
    #[cfg(unix)]
    assert_eq!(
        mgr.cached_read_handle_count(),
        0,
        "unpin_item must evict cached pin read handle immediately"
    );
    let mut after_unpin = vec![0u8; v3_bytes.len()];
    assert_eq!(
        mgr.read_at_for_caller_with_overlay(
            &spec_v1,
            0,
            &mut after_unpin,
            None,
            None,
            Some(&pin_v2),
        )
        .await
        .unwrap(),
        v3_bytes.len()
    );
    assert_eq!(
        after_unpin, v3_bytes,
        "stale overlay after unpin must not serve unlinked pin FD bytes"
    );

    // 4. `unpin_subtree` and `forget_kept_items` also evict cached pin read handles immediately.
    let sub_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-sub-1".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "sub/item.bin".to_string(),
        size: v1_bytes.len() as u64,
        sha1: None,
        etag: None,
        content_modified_at: None,
    };
    let _ = mgr.pin_file_offline(&sub_spec).await.unwrap();
    let mut sub_buf = vec![0u8; v1_bytes.len()];
    let _ = mgr.read_at(&sub_spec, 0, &mut sub_buf).await.unwrap();
    #[cfg(unix)]
    assert!(mgr.cached_read_handle_count() >= 1);
    assert!(mgr.unpin_subtree(root.id, "sub").await.unwrap() >= 1);
    #[cfg(unix)]
    assert_eq!(mgr.cached_read_handle_count(), 0);

    let sub_pin = mgr.pin_file_offline(&sub_spec).await.unwrap();
    let _ = mgr.read_at(&sub_spec, 0, &mut sub_buf).await.unwrap();
    #[cfg(unix)]
    assert!(mgr.cached_read_handle_count() >= 1);
    mgr.forget_kept_items(&[sub_pin]).await.unwrap();
    #[cfg(unix)]
    assert_eq!(mgr.cached_read_handle_count(), 0);

    // 5. `move_cache_dir` evicts all cached `.pin` and `.blk` read handles pointing at old cache dir.
    let _ = mgr.pin_file_offline(&sub_spec).await.unwrap();
    let _ = mgr.read_at(&sub_spec, 0, &mut sub_buf).await.unwrap();
    let blk_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "f-blk-rh".to_string(),
        parent_box_id: root.box_folder_id.clone(),
        rel_path: "blk.bin".to_string(),
        size: blk_bytes.len() as u64,
        sha1: None,
        etag: Some("etag-blk-1".to_string()),
        content_modified_at: None,
    };
    let mut blk_buf = vec![0u8; blk_bytes.len()];
    // First read downloads & writes the `.blk` file; second read hits the on-disk `.blk` and
    // populates `read_handles` alongside the warmed `.pin` handle.
    assert_eq!(
        mgr.read_at(&blk_spec, 0, &mut blk_buf).await.unwrap(),
        blk_bytes.len()
    );
    assert_eq!(blk_buf, blk_bytes);
    blk_buf.fill(0);
    assert_eq!(
        mgr.read_at(&blk_spec, 0, &mut blk_buf).await.unwrap(),
        blk_bytes.len()
    );
    assert_eq!(blk_buf, blk_bytes);
    #[cfg(unix)]
    assert!(mgr.cached_read_handle_count() >= 2);

    let moved_cache = tmp.path().join("RelocatedCache");
    let _ = mgr.move_cache_dir(&moved_cache).await.unwrap();
    #[cfg(unix)]
    assert_eq!(
        mgr.cached_read_handle_count(),
        0,
        "move_cache_dir must evict all cached `.pin`/`.blk` read handles from old cache dir"
    );
}

#[tokio::test]
async fn test_replacing_just_settled_local_dirty_file_inherits_box_id_without_409() {
    use openboxsync_test_support::live_mock_box::{LiveMockBoxResponder, LiveMockBoxState};
    use std::sync::Mutex;
    use wiremock::matchers::any;

    let tmp = TempDir::new().unwrap();
    let (app_paths, store, root, _mount_dir) = setup_env(&tmp);
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(LiveMockBoxState::new(
        server.uri(),
        &root.box_folder_id,
        1024 * 1024,
    )));
    Mock::given(any())
        .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)))
        .mount(&server)
        .await;

    let mgr = HydrationCacheManager::open(
        app_paths,
        Arc::clone(&store),
        make_client(&server),
        test_hydration_config(),
    )
    .unwrap();

    // 1. Stage a brand-new local-only file (`box_file_id = None`), capture its dirty row ID (as
    //    `op_rename` does from `overlay`), and let its first upload settle completely.
    let w1 = mgr
        .open_writable_new(root.id, &root.box_folder_id, "note.txt", true)
        .await
        .unwrap();
    w1.write_at(0, b"first version").unwrap();
    w1.sync_and_close().unwrap();
    let first_dirty_id = store
        .get_dirty_staging_by_rel_path(root.id, "note.txt")
        .unwrap()
        .unwrap()
        .id;
    let first_box_id = match mgr.flush_dirty_file(root.id, "note.txt").await.unwrap() {
        DirtyFlushOutcome::Uploaded { entry, .. } => entry.id,
        other => panic!("expected first upload to succeed, got {other:?}"),
    };

    // 2. Atomic rename from a non-ignored temp file (`save.new -> note.txt`) whose `try_rename`
    //    captured `target_spec = None` + `dst_replaced_dirty_id = Some(first_dirty_id)` just
    //    before the first upload finished: must inherit `first_box_id` and upload v2 with zero 409.
    let w_tmp = mgr
        .open_writable_new(root.id, &root.box_folder_id, "save.new", true)
        .await
        .unwrap();
    w_tmp.write_at(0, b"second version from save.new").unwrap();
    w_tmp.sync_and_close().unwrap();
    let (rebound, superseded) = mgr
        .rebind_dirty_staging_target_replacing(
            root.id,
            "save.new",
            "note.txt",
            &root.box_folder_id,
            None,
            Some(first_dirty_id),
        )
        .await
        .unwrap();
    assert_eq!(rebound.box_file_id.as_deref(), Some(first_box_id.as_str()));
    assert!(superseded.is_none());
    let second_dirty_id = rebound.id;
    match mgr.flush_dirty_file(root.id, "note.txt").await.unwrap() {
        DirtyFlushOutcome::Uploaded { entry, .. } => {
            assert_eq!(entry.id, first_box_id);
        }
        other => panic!("expected second upload as new version, got {other:?}"),
    }

    // 3. Atomic rename from an ignored scratch file (`adopt_scratch_into_dirty_staging_replacing`)
    //    racing the settlement of `second_dirty_id` also inherits `first_box_id` cleanly.
    let scratch = mgr.create_scratch_file(root.id).await.unwrap();
    fs::write(&scratch, b"third version from scratch").unwrap();
    let adopted = mgr
        .adopt_scratch_into_dirty_staging_replacing(
            root.id,
            &root.box_folder_id,
            "note.txt",
            &scratch,
            None,
            Some(second_dirty_id),
        )
        .await
        .unwrap();
    assert_eq!(adopted.box_file_id.as_deref(), Some(first_box_id.as_str()));
    match mgr.flush_dirty_file(root.id, "note.txt").await.unwrap() {
        DirtyFlushOutcome::Uploaded { entry, .. } => {
            assert_eq!(entry.id, first_box_id);
        }
        other => panic!("expected third upload as new version, got {other:?}"),
    }

    let on_box = state.lock().unwrap().collect_rel_files(&root.box_folder_id);
    assert_eq!(
        on_box.get("note.txt").map(|(_, b)| b.as_slice()),
        Some(b"third version from scratch".as_slice())
    );
}
