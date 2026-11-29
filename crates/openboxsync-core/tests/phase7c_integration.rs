use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{
    format_utc, ActivityLevel, ItemType, StateStore, SyncMode, SyncRoot, SyncState, TrackedItem,
    UploadRejectionReason,
};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ReconcilePolicy, SyncEngine, SyncRunReport};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::transfers::TransferConfig;
use sha1::{Digest as _, Sha1};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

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

fn setup_root(tmp: &TempDir, mode: SyncMode) -> (Arc<StateStore>, SyncRoot, PathBuf) {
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
        today: NaiveDate::from_ymd_opt(2026, 11, 29),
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

fn tracked_file_from_disk(
    root: &SyncRoot,
    box_id: &str,
    parent_box_id: &str,
    rel_path: &str,
    full_path: &Path,
    bytes: &[u8],
    etag: &str,
) -> TrackedItem {
    let meta = fs::metadata(full_path).unwrap();
    let sha1 = hex::encode(Sha1::digest(bytes));
    #[cfg(unix)]
    let (dev, ino) = (Some(meta.dev() as i64), Some(meta.ino() as i64));
    #[cfg(not(unix))]
    let (dev, ino) = (None, None);
    let mtime_ns = meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some(parent_box_id.to_string()),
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
        remote_modified_at: Some("2026-11-29T10:00:00Z".to_string()),
        local_mtime_ns: Some(mtime_ns),
        local_dev: dev,
        local_ino: ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
    }
}

fn tracked_folder_from_disk(
    root: &SyncRoot,
    box_id: &str,
    parent_box_id: &str,
    rel_path: &str,
    full_path: &Path,
) -> TrackedItem {
    let meta = fs::metadata(full_path).unwrap();
    #[cfg(unix)]
    let (dev, ino) = (Some(meta.dev() as i64), Some(meta.ino() as i64));
    #[cfg(not(unix))]
    let (dev, ino) = (None, None);
    let mtime_ns = meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some(parent_box_id.to_string()),
        item_type: ItemType::Folder,
        rel_path: rel_path.to_string(),
        name: Path::new(rel_path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string(),
        size: 0,
        sha1: None,
        etag: Some("ef1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(mtime_ns),
        local_dev: dev,
        local_ino: ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
    }
}

#[tokio::test]
async fn test_403_readonly_edit_saves_local_copy_restores_box_version_and_does_not_retry_loop() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let shared_dir = sync_dir.join("shared");
    fs::create_dir_all(&shared_dir).unwrap();
    let orig_bytes = b"authoritative-box-version-v1";
    let spec_path = shared_dir.join("spec.md");
    fs::write(&spec_path, orig_bytes).unwrap();

    store
        .upsert_tracked_item(&tracked_folder_from_disk(
            &root,
            "fld-shared",
            "0",
            "shared",
            &shared_dir,
        ))
        .unwrap();
    store
        .upsert_tracked_item(&tracked_file_from_disk(
            &root,
            "f-ro-spec",
            "fld-shared",
            "shared/spec.md",
            &spec_path,
            orig_bytes,
            "etag-ro-1",
        ))
        .unwrap();

    // User edits the read-only shared file locally:
    let edited_bytes = b"user-local-edits-must-never-be-lost!";
    fs::write(&spec_path, edited_bytes).unwrap();

    let orig_sha1 = hex::encode(Sha1::digest(orig_bytes));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-shared",
                "type": "folder",
                "name": "shared",
                "etag": "ef1",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-shared/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-ro-spec",
                "type": "file",
                "name": "spec.md",
                "size": orig_bytes.len(),
                "sha1": orig_sha1,
                "etag": "etag-ro-1",
                "content_modified_at": "2026-11-29T10:00:00Z",
                "parent": { "id": "fld-shared", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;

    // Upload version returns 403 Forbidden (Viewer / Previewer shared folder): exact .expect(1)
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-ro-spec/content"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "type": "error",
            "status": 403,
            "code": "access_denied_insufficient_permissions",
            "message": "Viewer role cannot upload new versions"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ro-spec"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-ro-spec",
            "type": "file",
            "name": "spec.md",
            "size": orig_bytes.len(),
            "sha1": orig_sha1,
            "etag": "etag-ro-1",
            "content_modified_at": "2026-11-29T10:00:00Z",
            "parent": { "id": "fld-shared", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ro-spec/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(orig_bytes.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep1 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            read_only_preserved: 1,
            downloads: 1,
            uploads: 0,
            ..
        }
    ));

    // Local edits preserved in `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`!
    let ro_copy_path = shared_dir.join("spec (read-only local copy 2026-11-29 testbox).md");
    assert_eq!(fs::read(&ro_copy_path).unwrap(), edited_bytes);
    // Authoritative Box version restored at `shared/spec.md`!
    assert_eq!(fs::read(&spec_path).unwrap(), orig_bytes);

    let activity = store.recent_activity(10).unwrap();
    assert!(activity.iter().any(|e| {
        e.level == ActivityLevel::Warn
            && e.category == "read_only_preserved"
            && e.message
                .contains("spec (read-only local copy 2026-11-29 testbox).md")
    }));

    // Second scan MUST NOT retry uploading either `shared/spec.md` OR the saved read-only copy!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-shared",
                "type": "folder",
                "name": "shared",
                "etag": "ef1",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-shared/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-ro-spec",
                "type": "file",
                "name": "spec.md",
                "size": orig_bytes.len(),
                "sha1": orig_sha1,
                "etag": "etag-ro-1",
                "content_modified_at": "2026-11-29T10:00:00Z",
                "parent": { "id": "fld-shared", "type": "folder" }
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
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-ro-spec/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let rep2 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            actions_executed: 0,
            uploads: 0,
            downloads: 0,
            ..
        }
    ));
    assert_eq!(fs::read(&ro_copy_path).unwrap(), edited_bytes);
    assert_eq!(fs::read(&spec_path).unwrap(), orig_bytes);
}

#[tokio::test]
async fn test_403_readonly_local_delete_and_move_restore_files_and_folders_from_box() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let ro_dir = sync_dir.join("ro_team");
    let nested_dir = ro_dir.join("sub_locked");
    fs::create_dir_all(&nested_dir).unwrap();

    let keep_bytes = b"must-come-back-after-local-rm";
    let keep_sha1 = hex::encode(Sha1::digest(keep_bytes));
    let keep_path = ro_dir.join("keep.txt");
    fs::write(&keep_path, keep_bytes).unwrap();

    let ren_bytes = b"must-snap-back-after-local-mv";
    let ren_sha1 = hex::encode(Sha1::digest(ren_bytes));
    let ren_path = ro_dir.join("rename_me.txt");
    fs::write(&ren_path, ren_bytes).unwrap();

    store
        .upsert_tracked_item(&tracked_folder_from_disk(
            &root, "fld-ro", "0", "ro_team", &ro_dir,
        ))
        .unwrap();
    store
        .upsert_tracked_item(&tracked_folder_from_disk(
            &root,
            "fld-sub-locked",
            "fld-ro",
            "ro_team/sub_locked",
            &nested_dir,
        ))
        .unwrap();
    store
        .upsert_tracked_item(&tracked_file_from_disk(
            &root,
            "f-keep",
            "fld-ro",
            "ro_team/keep.txt",
            &keep_path,
            keep_bytes,
            "ek1",
        ))
        .unwrap();
    store
        .upsert_tracked_item(&tracked_file_from_disk(
            &root,
            "f-ren",
            "fld-ro",
            "ro_team/rename_me.txt",
            &ren_path,
            ren_bytes,
            "er1",
        ))
        .unwrap();

    // Locally delete `keep.txt`, delete `sub_locked/`, and rename `rename_me.txt` -> `renamed_locally.txt`
    fs::remove_file(&keep_path).unwrap();
    fs::remove_dir_all(&nested_dir).unwrap();
    let moved_local = ro_dir.join("renamed_locally.txt");
    fs::rename(&ren_path, &moved_local).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-ro",
                "type": "folder",
                "name": "ro_team",
                "etag": "ef1",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-ro/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "fld-sub-locked",
                    "type": "folder",
                    "name": "sub_locked",
                    "etag": "ef2",
                    "parent": { "id": "fld-ro", "type": "folder" }
                },
                {
                    "id": "f-keep",
                    "type": "file",
                    "name": "keep.txt",
                    "size": keep_bytes.len(),
                    "sha1": keep_sha1,
                    "etag": "ek1",
                    "content_modified_at": "2026-11-29T10:00:00Z",
                    "parent": { "id": "fld-ro", "type": "folder" }
                },
                {
                    "id": "f-ren",
                    "type": "file",
                    "name": "rename_me.txt",
                    "size": ren_bytes.len(),
                    "sha1": ren_sha1,
                    "etag": "er1",
                    "content_modified_at": "2026-11-29T10:00:00Z",
                    "parent": { "id": "fld-ro", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub-locked/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })))
        .mount(&server)
        .await;

    // Box rejects all mutations inside the read-only shared folder with 403 Forbidden:
    Mock::given(method("PUT"))
        .and(path("/2.0/files/f-ren"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "type": "error",
            "status": 403,
            "code": "access_denied_insufficient_permissions",
            "message": "Read-only shared folder"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-keep"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "type": "error",
            "status": 403,
            "code": "access_denied_insufficient_permissions",
            "message": "Read-only shared folder"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-sub-locked"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "type": "error",
            "status": 403,
            "code": "access_denied_insufficient_permissions",
            "message": "Read-only shared folder"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Authoritative info & download endpoints for restoration:
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ren"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-ren",
            "type": "file",
            "name": "rename_me.txt",
            "size": ren_bytes.len(),
            "sha1": ren_sha1,
            "etag": "er1",
            "content_modified_at": "2026-11-29T10:00:00Z",
            "parent": { "id": "fld-ro", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-keep"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-keep",
            "type": "file",
            "name": "keep.txt",
            "size": keep_bytes.len(),
            "sha1": keep_sha1,
            "etag": "ek1",
            "content_modified_at": "2026-11-29T10:00:00Z",
            "parent": { "id": "fld-ro", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-keep/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(keep_bytes.as_slice()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub-locked"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-sub-locked",
            "type": "folder",
            "name": "sub_locked",
            "etag": "ef2",
            "parent": { "id": "fld-ro", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep,
        SyncRunReport::Completed {
            read_only_restored: 3,
            remote_deletes: 0,
            remote_moves: 0,
            ..
        }
    ));

    // Verify all 3 items were restored on Linux disk:
    assert_eq!(fs::read(&keep_path).unwrap(), keep_bytes);
    assert_eq!(fs::read(&ren_path).unwrap(), ren_bytes);
    assert!(!moved_local.exists());
    assert!(nested_dir.is_dir());

    let logs = store.recent_activity(10).unwrap();
    let restored_warns = logs
        .iter()
        .filter(|e| e.category == "read_only_restored" && e.level == ActivityLevel::Warn)
        .count();
    assert_eq!(restored_warns, 3);
}

#[tokio::test]
async fn test_403_413_and_507_new_uploads_suppress_retries_until_file_changes_and_abort_chunked_507() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Lower chunked threshold to 1 KiB so `quota_chunked.bin` (2 KiB) exercises chunked session 507 + abort!
    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: 1024,
        ..TransferConfig::default()
    };
    let engine = SyncEngine::new(
        make_client(&server),
        store.clone(),
        TwoLaneExecutor::new(QueueConfig::default()),
        transfer_cfg,
        test_policy(),
    );

    let ro_new_path = sync_dir.join("readonly_new.txt");
    fs::write(&ro_new_path, b"forbidden-new").unwrap(); // < 1 KiB -> small upload -> 403

    let oversize_path = sync_dir.join("oversize_free_tier.mp4");
    fs::write(&oversize_path, b"pretend-300mb-personal-free").unwrap(); // < 1 KiB -> small upload -> 413

    let chunked_bytes = vec![0xAB_u8; 2048];
    let quota_chunked_path = sync_dir.join("quota_chunked.bin");
    fs::write(&quota_chunked_path, &chunked_bytes).unwrap(); // >= 1 KiB -> chunked session -> 507 on PUT part -> abort!

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })))
        .mount(&server)
        .await;

    // Small uploads distinguish `readonly_new.txt` (403) vs `oversize_free_tier.mp4` (413) by body substring
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(|req: &wiremock::Request| {
            let body_str = String::from_utf8_lossy(&req.body);
            if body_str.contains("readonly_new.txt") {
                ResponseTemplate::new(403).set_body_json(serde_json::json!({
                    "type": "error",
                    "status": 403,
                    "code": "access_denied_insufficient_permissions",
                    "message": "Read-only Box folder"
                }))
            } else {
                ResponseTemplate::new(413).set_body_json(serde_json::json!({
                    "type": "error",
                    "status": 413,
                    "code": "file_size_limit_exceeded",
                    "message": "Exceeds 250 MB Personal Free file size cap"
                }))
            }
        })
        .expect(2)
        .mount(&server)
        .await;

    let sess_url = format!("{}/api/2.0/files/upload_sessions/sess-507", server.uri());
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "sess-507",
            "type": "upload_session",
            "part_size": 1024,
            "total_parts": 2,
            "session_expires_at": format_utc(Utc::now() + ChronoDuration::hours(24)),
            "session_endpoints": {
                "upload_part": sess_url,
                "commit": format!("{sess_url}/commit"),
                "abort": sess_url,
                "list_parts": format!("{sess_url}/parts")
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // First chunk PUT fails with 507 Insufficient Storage -> must NOT retry and MUST abort remote session!
    Mock::given(method("PUT"))
        .and(path("/api/2.0/files/upload_sessions/sess-507"))
        .respond_with(ResponseTemplate::new(507).set_body_json(serde_json::json!({
            "type": "error",
            "status": 507,
            "code": "storage_limit_exceeded",
            "message": "Box 10 GB account quota full"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/2.0/files/upload_sessions/sess-507"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let rep1 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            uploads_rejected: 3,
            uploads: 0,
            ..
        }
    ));

    // All 3 local files kept untouched, chunked session cleaned from SQLite, and 3 rejections recorded:
    assert_eq!(fs::read(&ro_new_path).unwrap(), b"forbidden-new");
    assert_eq!(
        fs::read(&oversize_path).unwrap(),
        b"pretend-300mb-personal-free"
    );
    assert_eq!(fs::read(&quota_chunked_path).unwrap(), chunked_bytes);
    assert!(store.get_transfer_session("sess-507").unwrap().is_none());
    assert_eq!(store.count_rejected_uploads().unwrap(), 3);

    // Pass 2: unchanged local files -> ZERO upload or session HTTP calls!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let rep2 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            actions_executed: 0,
            uploads: 0,
            uploads_rejected: 0,
            ..
        }
    ));

    // Pass 3: user compresses/shrinks `oversize_free_tier.mp4` locally -> signature changes -> retries & uploads!
    let compressed = b"compressed-10mb";
    let compressed_sha1 = hex::encode(Sha1::digest(compressed));
    fs::write(&oversize_path, compressed).unwrap();

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-now-ok",
                "type": "file",
                "name": "oversize_free_tier.mp4",
                "size": compressed.len(),
                "sha1": compressed_sha1,
                "etag": "eok1",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/upload_sessions"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let rep3 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep3,
        SyncRunReport::Completed {
            uploads: 1,
            uploads_rejected: 0,
            ..
        }
    ));
    // Rejection cleared for `oversize_free_tier.mp4`, while the other 2 unchanged files stay suppressed:
    assert!(store
        .get_rejected_upload(root.id, "oversize_free_tier.mp4")
        .unwrap()
        .is_none());
    assert_eq!(store.count_rejected_uploads().unwrap(), 2);
}

#[tokio::test]
async fn test_case_only_sibling_collisions_skip_newcomer_for_tracked_untracked_and_scoped_scans() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Case A: `report.pdf` (lowercase 'r', 0x72) is already tracked on Box.
    // User creates `Report.pdf` (uppercase 'R', 0x52 — sorts BEFORE 'r' in ASCII!).
    // Scanner MUST keep tracked `report.pdf` (never falsely deleting it on Box) and skip `Report.pdf` locally!
    let rep_bytes = b"tracked-lowercase-report";
    let rep_sha1 = hex::encode(Sha1::digest(rep_bytes));
    let tracked_rep_path = sync_dir.join("report.pdf");
    fs::write(&tracked_rep_path, rep_bytes).unwrap();
    store
        .upsert_tracked_item(&tracked_file_from_disk(
            &root,
            "f-rep-lower",
            "0",
            "report.pdf",
            &tracked_rep_path,
            rep_bytes,
            "er1",
        ))
        .unwrap();

    let newcomer_upper_path = sync_dir.join("Report.pdf");
    fs::write(&newcomer_upper_path, b"colliding-uppercase-newcomer").unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-rep-lower",
                "type": "file",
                "name": "report.pdf",
                "size": rep_bytes.len(),
                "sha1": rep_sha1,
                "etag": "er1",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-rep-lower"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep1 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            case_collisions_skipped: 1,
            uploads: 0,
            remote_deletes: 0,
            ..
        }
    ));
    let col_rej = store
        .get_rejected_upload(root.id, "Report.pdf")
        .unwrap()
        .expect("Report.pdf should be recorded as CaseCollision");
    assert_eq!(col_rej.reason, UploadRejectionReason::CaseCollision);
    assert!(col_rej.message.contains("report.pdf"));

    // Scoped single-file inotify trigger on `Report.pdf` inside a subfolder ALSO detects sibling collision!
    let sub_dir = sync_dir.join("docs");
    fs::create_dir_all(&sub_dir).unwrap();
    store
        .upsert_tracked_item(&tracked_folder_from_disk(
            &root, "fld-docs", "0", "docs", &sub_dir,
        ))
        .unwrap();
    let sub_tracked = sub_dir.join("readme.txt");
    let sub_bytes = b"sub-readme";
    let sub_sha1 = hex::encode(Sha1::digest(sub_bytes));
    fs::write(&sub_tracked, sub_bytes).unwrap();
    store
        .upsert_tracked_item(&tracked_file_from_disk(
            &root,
            "f-sub-readme",
            "fld-docs",
            "docs/readme.txt",
            &sub_tracked,
            sub_bytes,
            "es1",
        ))
        .unwrap();
    fs::write(sub_dir.join("README.txt"), b"colliding-caps").unwrap();

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-docs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-sub-readme",
                "type": "file",
                "name": "readme.txt",
                "size": sub_bytes.len(),
                "sha1": sub_sha1,
                "etag": "es1",
                "parent": { "id": "fld-docs", "type": "folder" }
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

    let rep_scoped = engine
        .reconcile_local_subtrees(&root, &["docs/README.txt".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep_scoped,
        SyncRunReport::Completed {
            case_collisions_skipped: 1,
            uploads: 0,
            ..
        }
    ));

    // Once user renames `docs/README.txt` -> `docs/README_v2.txt`, collision clears and newcomer uploads cleanly!
    fs::rename(sub_dir.join("README.txt"), sub_dir.join("README_v2.txt")).unwrap();
    let v2_sha1 = hex::encode(Sha1::digest(b"colliding-caps"));
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-docs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-sub-readme",
                "type": "file",
                "name": "readme.txt",
                "size": sub_bytes.len(),
                "sha1": sub_sha1,
                "etag": "es1",
                "parent": { "id": "fld-docs", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-v2",
                "type": "file",
                "name": "README_v2.txt",
                "size": 14,
                "sha1": v2_sha1,
                "etag": "ev2",
                "parent": { "id": "fld-docs", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let rep_resolved = engine
        .reconcile_local_subtrees(&root, &["docs".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep_resolved,
        SyncRunReport::Completed {
            case_collisions_skipped: 0,
            uploads: 1,
            ..
        }
    ));
    assert!(store
        .get_rejected_upload(root.id, "docs/README.txt")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_409_item_name_in_use_rejects_remote_case_collision_without_retry_loop() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Local has `draft.txt`, and between folder listing and upload, a collaborator created `Draft.txt` on Box
    let local_draft = sync_dir.join("draft.txt");
    fs::write(&local_draft, b"local-lowercase").unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
            "type": "error",
            "status": 409,
            "code": "item_name_in_use",
            "message": "Item with the same name already exists",
            "context_info": {
                "conflicts": [{
                    "id": "f-remote-upper",
                    "type": "file",
                    "name": "Draft.txt"
                }]
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-remote-upper"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-remote-upper",
            "type": "file",
            "name": "Draft.txt",
            "size": 20,
            "sha1": "b".repeat(40),
            "etag": "er1",
            "parent": { "id": "0", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep1 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            uploads_rejected: 1,
            uploads: 0,
            ..
        }
    ));
    let rej = store
        .get_rejected_upload(root.id, "draft.txt")
        .unwrap()
        .unwrap();
    assert_eq!(rej.reason, UploadRejectionReason::NameConflict);

    // Next scan does not retry-loop while `draft.txt` is unchanged:
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let rep2 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            uploads: 0,
            uploads_rejected: 0,
            ..
        }
    ));
}

#[tokio::test]
async fn test_exfat_mount_disables_synthetic_inode_moves_and_falls_back_safely_on_scoped_move() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join(".AppImage.home");
    let store = Arc::new(StateStore::open(&home.join("state.sqlite")).unwrap());

    let exfat_mount = tmp.path().join("mnt_exfat");
    let sync_dir = exfat_mount.join("BoxData");
    fs::create_dir_all(&exfat_mount).unwrap();

    let mounts = MountTable::from_entries([
        (PathBuf::from("/"), Some("ext4".to_string())),
        (exfat_mount.clone(), Some("exfat".to_string())),
    ]);
    let root =
        initialize_sync_root(&store, &mounts, "0", "BoxData", SyncMode::ActiveTwoWay, &sync_dir, None)
            .unwrap();

    let sub_a = sync_dir.join("sub_a");
    let sub_b = sync_dir.join("sub_b");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();

    let payload = b"important-exfat-cross-folder-move";
    let payload_sha1 = hex::encode(Sha1::digest(payload));
    let src_file = sub_a.join("slide_deck.pptx");
    fs::write(&src_file, payload).unwrap();

    store
        .upsert_tracked_item(&tracked_folder_from_disk(
            &root, "fld-a", "0", "sub_a", &sub_a,
        ))
        .unwrap();
    store
        .upsert_tracked_item(&tracked_folder_from_disk(
            &root, "fld-b", "0", "sub_b", &sub_b,
        ))
        .unwrap();

    // Even when `local_dev`/`local_ino` are `None` (as stored on exFAT), moving `sub_a/slide_deck.pptx`
    // -> `sub_b/slide_deck.pptx` and triggering a scoped scan ONLY on `sub_a` MUST NOT delete the file on Box!
    // Instead `should_fallback_for_scoped_deletes(..., trust_inodes = false)` falls back to full-root scan
    // and executes a server-side `PUT /2.0/files/f-deck` move via `(size, sha1)`!
    let mut tracked_deck = tracked_file_from_disk(
        &root,
        "f-deck",
        "fld-a",
        "sub_a/slide_deck.pptx",
        &src_file,
        payload,
        "edeck1",
    );
    tracked_deck.local_dev = None;
    tracked_deck.local_ino = None;
    store.upsert_tracked_item(&tracked_deck).unwrap();

    let dst_file = sub_b.join("slide_deck.pptx");
    fs::rename(&src_file, &dst_file).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-a", "type": "folder", "name": "sub_a", "etag": "efa" },
                { "id": "fld-b", "type": "folder", "name": "sub_b", "etag": "efb" }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    // 2 calls expected: 1 during initial scoped `sub_a` scan + 1 during full-root fallback!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-deck",
                "type": "file",
                "name": "slide_deck.pptx",
                "size": payload.len(),
                "sha1": payload_sha1,
                "etag": "edeck1",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/f-deck"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-deck",
            "type": "file",
            "name": "slide_deck.pptx",
            "size": payload.len(),
            "sha1": payload_sha1,
            "etag": "edeck2",
            "parent": { "id": "fld-b", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-deck"))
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

    let engine = make_engine(&server, store.clone(), test_policy()).with_mount_table(mounts);
    let rep = engine
        .reconcile_local_subtrees(&root, &["sub_a".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep,
        SyncRunReport::Completed {
            remote_moves: 1,
            remote_deletes: 0,
            uploads: 0,
            ..
        }
    ));

    // Confirm tracked item on exFAT stores `local_dev == None` and `local_ino == None`:
    let updated = store.get_tracked_item_by_box_id("f-deck").unwrap().unwrap();
    assert_eq!(updated.rel_path, "sub_b/slide_deck.pptx");
    assert_eq!(updated.local_dev, None);
    assert_eq!(updated.local_ino, None);
}
