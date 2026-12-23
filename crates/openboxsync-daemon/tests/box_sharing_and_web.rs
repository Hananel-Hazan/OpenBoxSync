use async_trait::async_trait;
use openboxsync_core::auth::{AuthError, AuthModeConfig, AuthProvider, BoxCloudPreset};
use openboxsync_core::db::{ItemType, StateStore, SyncMode, SyncState, TrackedItem};
use openboxsync_core::ipc::{IpcClient, IpcPayload, IpcRequest, IpcResponse, SharedLinkAccess};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_core::transfers::metadata_mtime_ns;
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::notifications::{NotificationUrgency, Notifier};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct StaticTestAuth;

#[async_trait]
impl AuthProvider for StaticTestAuth {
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

#[derive(Clone, Default)]
struct RecordingNotifier {
    events: Arc<Mutex<Vec<(String, String, NotificationUrgency)>>>,
}

impl RecordingNotifier {
    fn snapshot(&self) -> Vec<(String, String, NotificationUrgency)> {
        self.events.lock().unwrap().clone()
    }
}

#[async_trait]
impl Notifier for RecordingNotifier {
    async fn notify(&self, title: &str, body: &str, urgency: NotificationUrgency) {
        self.events
            .lock()
            .unwrap()
            .push((title.to_string(), body.to_string(), urgency));
    }
}

fn make_test_env(paths: AppPaths, real_home: RealUserHome, machine_id: &str) -> StartupEnvironment {
    StartupEnvironment {
        app_paths: paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table: MountTable::from_host().unwrap_or_default(),
        current_exec: None,
        now: chrono::Utc::now(),
        now_system: std::time::SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

fn seed_tracked_file(
    store: &StateStore,
    root_id: i64,
    box_id: &str,
    parent_box_id: &str,
    rel_path: &str,
    local_path: &std::path::Path,
) {
    let meta = fs::metadata(local_path).unwrap();
    let name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_path)
        .to_string();
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: box_id.to_string(),
            parent_box_id: Some(parent_box_id.to_string()),
            sync_root_id: root_id,
            rel_path: rel_path.to_string(),
            name,
            item_type: ItemType::File,
            sha1: Some("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d".to_string()),
            etag: Some("1".to_string()),
            size: meta.len() as i64,
            local_mtime_ns: metadata_mtime_ns(&meta),
            remote_modified_at: Some("2026-12-01T12:00:00Z".to_string()),
            local_ino: None,
            local_dev: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some("2026-12-01T12:00:00Z".to_string()),
            updated_at: "2026-12-01T12:00:00Z".to_string(),
            remote_name: None,
        })
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_mount_capability_probing_link_preservation_policy_fallback_and_root_guard() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("share-policy.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    paths.ensure_dirs().unwrap();

    // Background capability probe on root folder `100` returns organization-restricted policy:
    // `["company", "collaborators"]` (no `open` public links).
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "100",
            "name": "LabWorkspace",
            "permissions": {
                "can_share": true,
                "can_set_share_access": true,
                "can_invite_collaborator": true
            },
            "allowed_shared_link_access_levels": ["company", "collaborators"],
            "allowed_invitee_roles": ["editor", "viewer"]
        })))
        .mount(&server)
        .await;

    // 1. Existing private link (`collaborators` + password) MUST be reused without weakening or PUT.
    Mock::given(method("GET"))
        .and(path("/2.0/files/201"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "201",
            "name": "private-report.pdf",
            "parent": { "id": "100" },
            "shared_link": {
                "url": "https://university.box.com/s/existing-private-201",
                "access": "collaborators",
                "effective_access": "collaborators",
                "is_password_enabled": true
            },
            "permissions": { "can_share": true }
        })))
        .mount(&server)
        .await;

    // 2. File without an existing link (`allowed_shared_link_access_levels` omitted on file object,
    //    as in real Box REST v2.0!): falls back to parent folder `100` policy (`company`, `collaborators`)
    //    and steps down user's default `open` -> `company`!
    Mock::given(method("GET"))
        .and(path("/2.0/files/202"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "202",
            "name": "new-link.pdf",
            "parent": { "id": "100" },
            "shared_link": null,
            "permissions": { "can_share": true, "can_set_share_access": true }
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/202"))
        .and(body_partial_json(
            json!({ "shared_link": { "access": "company" } }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "202",
            "name": "new-link.pdf",
            "parent": { "id": "100" },
            "shared_link": {
                "url": "https://university.box.com/s/company-created-202",
                "access": "company",
                "effective_access": "company",
                "is_password_enabled": false
            },
            "permissions": { "can_share": true }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // 3. Stricter subfolder/file override: `can_share == false` fails cleanly without calling PUT.
    Mock::given(method("GET"))
        .and(path("/2.0/files/203"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "203",
            "name": "readonly-restricted.pdf",
            "parent": { "id": "100" },
            "shared_link": null,
            "permissions": { "can_share": false }
        })))
        .mount(&server)
        .await;

    // 4. Defense-in-depth 403 step-down: item advertises `open` + `company` + `collaborators`,
    //    but Box rejects `PUT` with `open` (403) -> automatically steps down to `company`!
    Mock::given(method("GET"))
        .and(path("/2.0/files/204"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "204",
            "name": "stepdown-403.pdf",
            "parent": { "id": "100" },
            "shared_link": null,
            "permissions": { "can_share": true },
            "allowed_shared_link_access_levels": ["open", "company", "collaborators"]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/204"))
        .and(body_partial_json(
            json!({ "shared_link": { "access": "open" } }),
        ))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "type": "error",
            "status": 403,
            "code": "access_denied_insufficient_permissions",
            "message": "Shared link open access disabled"
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/204"))
        .and(body_partial_json(
            json!({ "shared_link": { "access": "company" } }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "204",
            "name": "stepdown-403.pdf",
            "parent": { "id": "100" },
            "shared_link": {
                "url": "https://university.box.com/s/stepdown-company-204",
                "access": "company",
                "effective_access": "company",
                "is_password_enabled": false
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "10",
            "entries": []
        })))
        .mount(&server)
        .await;

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-share-policy").unwrap();

    let sync_dir = tmp.path().join("LabWorkspace");
    let root_all_dir = tmp.path().join("AllFilesRoot");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&root_all_dir).unwrap();

    let root = initialize_sync_root(
        &store,
        &MountTable::from_host().unwrap_or_default(),
        "100",
        "LabWorkspace",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    let _all_files_root = initialize_sync_root(
        &store,
        &MountTable::from_host().unwrap_or_default(),
        "0",
        "All Files",
        SyncMode::LowFreqClone,
        &root_all_dir,
        None,
    )
    .unwrap();

    let f201 = sync_dir.join("private-report.pdf");
    let f202 = sync_dir.join("new-link.pdf");
    let f203 = sync_dir.join("readonly-restricted.pdf");
    let f204 = sync_dir.join("stepdown-403.pdf");
    for f in [&f201, &f202, &f203, &f204] {
        fs::write(f, b"hello").unwrap();
    }
    seed_tracked_file(&store, root.id, "201", "100", "private-report.pdf", &f201);
    seed_tracked_file(&store, root.id, "202", "100", "new-link.pdf", &f202);
    seed_tracked_file(
        &store,
        root.id,
        "203",
        "100",
        "readonly-restricted.pdf",
        &f203,
    );
    seed_tracked_file(&store, root.id, "204", "100", "stepdown-403.pdf", &f204);
    drop(store);

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home.clone(), "m-share-policy"),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(StaticTestAuth));
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    // Wait briefly for the background mount-time capability probe to populate cache.
    let mut probed = false;
    for _ in 0..40 {
        if let Ok(IpcResponse::Ok(IpcPayload::ShareSettings(dto))) =
            IpcClient::send(&sock, &IpcRequest::GetShareSettings).await
        {
            if dto.probed_roots >= 1 && !dto.cached_allowed_access_levels.is_empty() {
                assert_eq!(dto.default_shared_link_access, SharedLinkAccess::Open);
                assert_eq!(
                    dto.cached_allowed_access_levels,
                    vec![SharedLinkAccess::Company, SharedLinkAccess::Collaborators]
                );
                probed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        probed,
        "background mount-time capability probing must populate allowed access levels"
    );

    // 1. Existing private password-protected link is preserved untouched.
    let resp1 = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![f201.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxLinksResolved(res1)) = resp1 else {
        panic!("expected BoxLinksResolved, got {resp1:?}");
    };
    assert_eq!(res1.items.len(), 1);
    assert_eq!(
        res1.items[0].url,
        "https://university.box.com/s/existing-private-201"
    );
    assert_eq!(res1.items[0].access, SharedLinkAccess::Collaborators);
    assert!(!res1.items[0].created_new);
    assert!(res1.items[0].is_password_enabled);

    // 2. New link steps down `open` -> `company` using parent folder `100` policy.
    let resp2 = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![f202.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxLinksResolved(res2)) = resp2 else {
        panic!("expected BoxLinksResolved, got {resp2:?}");
    };
    assert_eq!(
        res2.items[0].url,
        "https://university.box.com/s/company-created-202"
    );
    assert_eq!(res2.items[0].access, SharedLinkAccess::Company);
    assert!(res2.items[0].created_new);
    assert_eq!(
        res2.items[0].stepped_down_from,
        Some(SharedLinkAccess::Open)
    );

    // 3. Stricter item-level `can_share == false` fails cleanly.
    let resp3 = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![f203.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    match resp3 {
        IpcResponse::Error { code, message } => {
            assert_eq!(code, "share_not_allowed");
            assert!(message.contains("do not have permission"));
        }
        other => panic!("expected share_not_allowed error, got {other:?}"),
    }

    // 4. Defense-in-depth 403 step-down (`open` 403 -> `company` 200).
    let resp4 = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![f204.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxLinksResolved(res4)) = resp4 else {
        panic!("expected BoxLinksResolved on 403 step-down, got {resp4:?}");
    };
    assert_eq!(
        res4.items[0].url,
        "https://university.box.com/s/stepdown-company-204"
    );
    assert_eq!(res4.items[0].access, SharedLinkAccess::Company);
    assert_eq!(
        res4.items[0].stepped_down_from,
        Some(SharedLinkAccess::Open)
    );

    // 5. Top-level Box root `0` ("All Files") fails fast on Copy Box Link,
    //    but succeeds on Open on Box Website!
    let resp_root_link = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![root_all_dir.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    match resp_root_link {
        IpcResponse::Error { code, message } => {
            assert_eq!(code, "root_not_shareable");
            assert!(message.contains("All Files"));
        }
        other => panic!("expected root_not_shareable error, got {other:?}"),
    }

    let resp_root_web = IpcClient::send(
        &sock,
        &IpcRequest::ResolveBoxWebUrls {
            paths: vec![root_all_dir.display().to_string()],
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxWebUrlsResolved(web_root)) = resp_root_web else {
        panic!("expected BoxWebUrlsResolved for root 0, got {resp_root_web:?}");
    };
    assert_eq!(web_root.items[0].web_url, "https://app.box.com/folder/0");

    // 6. Default link access setting round-trips over IPC & AppConfigSnapshot.
    let set_resp = IpcClient::send(
        &sock,
        &IpcRequest::SetDefaultSharedLinkAccess {
            access: SharedLinkAccess::Collaborators,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::ShareSettings(updated_settings)) = set_resp else {
        panic!("expected ShareSettings, got {set_resp:?}");
    };
    assert_eq!(
        updated_settings.default_shared_link_access,
        SharedLinkAccess::Collaborators
    );
    let snap_resp = IpcClient::send(&sock, &IpcRequest::ExportConfigSnapshot)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::ConfigSnapshot(snap)) = snap_resp else {
        panic!("expected ConfigSnapshot, got {snap_resp:?}");
    };
    assert_eq!(
        snap.default_shared_link_access,
        SharedLinkAccess::Collaborators
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_upload_before_share_ignored_fast_reject_govcloud_web_urls_and_tab_bomb_cap() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("share-upload.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    paths.ensure_dirs().unwrap();

    // Configure GovCloud preset in `auth_mode.json` to prove generalized `app.box-gov.com` URLs!
    let gov_cfg = AuthModeConfig::native(
        BoxCloudPreset::GovCloud,
        &BoxCloudPreset::GovCloud.endpoints(),
    );
    gov_cfg.save(&paths.auth_mode_path()).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/300"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "300",
            "name": "Projects",
            "permissions": { "can_share": true },
            "allowed_shared_link_access_levels": ["open", "company", "collaborators"]
        })))
        .mount(&server)
        .await;

    // Missing parent folder `NewSub` created automatically before uploading `draft.txt`.
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .and(body_partial_json(json!({ "name": "NewSub" })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "type": "folder",
            "id": "301",
            "name": "NewSub",
            "etag": "0",
            "parent": { "id": "300" },
            "modified_at": "2026-12-20T12:00:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Upload of brand-new unsynced file `NewSub/draft.txt`.
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "401",
                "name": "draft.txt",
                "size": 17,
                "sha1": "315f5bdb76d078c43b8ac0064e4a0164612b1fce",
                "etag": "1",
                "parent": { "id": "301" },
                "content_modified_at": "2026-12-20T12:00:00Z"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/401"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "401",
            "name": "draft.txt",
            "parent": { "id": "301" },
            "shared_link": null,
            "permissions": { "can_share": true },
            "allowed_shared_link_access_levels": ["open", "company", "collaborators"]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/401"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "401",
            "name": "draft.txt",
            "parent": { "id": "301" },
            "shared_link": {
                "url": "https://app.box-gov.com/s/uploaded-401",
                "access": "open",
                "effective_access": "open",
                "is_password_enabled": false
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/300/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{
                "type": "folder",
                "id": "999",
                "name": "CloudOnlyGovFolder",
                "etag": "1",
                "modified_at": "2026-12-20T12:00:00Z"
            }],
            "offset": 0,
            "limit": 1000,
            "total_count": 1
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "20",
            "entries": []
        })))
        .mount(&server)
        .await;

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-share-upload").unwrap();

    let sync_dir = tmp.path().join("Projects");
    fs::create_dir_all(sync_dir.join("NewSub")).unwrap();
    fs::write(sync_dir.join(".boxignore"), "*.secret\n").unwrap();

    let root = initialize_sync_root(
        &store,
        &MountTable::from_host().unwrap_or_default(),
        "300",
        "Projects",
        SyncMode::LowFreqClone,
        &sync_dir,
        None,
    )
    .unwrap();

    // Create 7 synced files to verify multi-select `open-web` tab-bomb cap (`<= 5`).
    let mut seven_paths = Vec::new();
    for idx in 1..=7 {
        let fname = format!("item-{idx}.txt");
        let fpath = sync_dir.join(&fname);
        fs::write(&fpath, b"abc").unwrap();
        seed_tracked_file(&store, root.id, &format!("50{idx}"), "300", &fname, &fpath);
        seven_paths.push(fpath.display().to_string());
    }
    drop(store);

    let new_file = sync_dir.join("NewSub").join("draft.txt");
    fs::write(&new_file, b"brand new content").unwrap();
    let ignored_file = sync_dir.join("keys.secret");
    fs::write(&ignored_file, b"do not upload").unwrap();
    let outside_file = tmp.path().join("outside.txt");
    fs::write(&outside_file, b"outside").unwrap();

    let notifier = RecordingNotifier::default();
    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home.clone(), "m-share-upload"),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = true;
    cfg.notifier_override = Some(Arc::new(notifier.clone()));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(StaticTestAuth));
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    // 1. Out-of-root path fails fast.
    let out_resp = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![outside_file.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        out_resp,
        IpcResponse::Error { ref code, .. } if code == "not_in_sync_root"
    ));

    // 2. Ignored `.boxignore` file fails fast without uploading.
    let ign_resp = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![ignored_file.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        ign_resp,
        IpcResponse::Error { ref code, .. } if code == "path_ignored"
    ));

    // 3. Brand-new unsynced file inside missing parent folder auto-uploads before sharing!
    let up_resp = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![new_file.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxLinksResolved(up_res)) = up_resp else {
        panic!("expected BoxLinksResolved after auto-upload, got {up_resp:?}");
    };
    assert_eq!(up_res.items[0].box_id, "401");
    assert_eq!(
        up_res.items[0].url,
        "https://app.box-gov.com/s/uploaded-401"
    );
    assert!(up_res.items[0].uploaded_before_share);
    assert!(
        notifier
            .snapshot()
            .iter()
            .any(|(t, _, _)| t.contains("Uploading before sharing")),
        "expected replaceable upload-before-share progress notification"
    );

    // 3b. Brand-new local folder auto-creates on Box and uploads small nested contents inline!
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .and(body_partial_json(json!({ "name": "BrandNewDir" })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "type": "folder",
            "id": "350",
            "name": "BrandNewDir",
            "etag": "0",
            "parent": { "id": "300" },
            "modified_at": "2026-12-20T12:00:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/350"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "350",
            "name": "BrandNewDir",
            "parent": { "id": "300" },
            "shared_link": null,
            "permissions": { "can_share": true },
            "allowed_shared_link_access_levels": ["open", "company", "collaborators"]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/350"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "350",
            "name": "BrandNewDir",
            "parent": { "id": "300" },
            "shared_link": {
                "url": "https://app.box-gov.com/s/new-folder-350",
                "access": "open",
                "effective_access": "open",
                "is_password_enabled": false
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let brand_new_dir = sync_dir.join("BrandNewDir");
    fs::create_dir_all(&brand_new_dir).unwrap();
    let dir_resp = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![brand_new_dir.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxLinksResolved(dir_res)) = dir_resp else {
        panic!("expected BoxLinksResolved for brand-new folder, got {dir_resp:?}");
    };
    assert_eq!(dir_res.items[0].box_id, "350");
    assert_eq!(
        dir_res.items[0].url,
        "https://app.box-gov.com/s/new-folder-350"
    );
    assert!(dir_res.items[0].is_dir);
    assert!(dir_res.items[0].uploaded_before_share);
    assert_eq!(dir_res.items[0].background_upload_files, 0);

    // 4. Multi-select `ResolveBoxWebUrls` (7 items) caps at 5 AND uses GovCloud `app.box-gov.com`!
    let web_resp = IpcClient::send(&sock, &IpcRequest::ResolveBoxWebUrls { paths: seven_paths })
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxWebUrlsResolved(web_res)) = web_resp else {
        panic!("expected BoxWebUrlsResolved, got {web_resp:?}");
    };
    assert_eq!(web_res.items.len(), 5);
    assert_eq!(web_res.truncated_from, Some(7));
    assert_eq!(web_res.items[0].web_url, "https://app.box-gov.com/file/501");

    // 5. `ListUnsyncedRemoteFolders` also uses generalized GovCloud `app.box-gov.com` URL!
    let unsynced_resp = IpcClient::send(
        &sock,
        &IpcRequest::ListUnsyncedRemoteFolders {
            path: sync_dir.display().to_string(),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(unsynced)) = unsynced_resp else {
        panic!("expected UnsyncedRemoteFolders, got {unsynced_resp:?}");
    };
    assert_eq!(unsynced.unsynced_folders.len(), 1);
    assert_eq!(
        unsynced.unsynced_folders[0].web_url,
        "https://app.box-gov.com/folder/999"
    );

    // 6. CLI `share-link --no-clipboard --json`, `open-web --no-browser --json`, and
    //    `share default-access` (live IPC + offline SQLite fallback).
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"));
    let cli_open = Command::new(&bin)
        .args([
            "--home",
            paths.root().to_str().unwrap(),
            "open-web",
            "--no-browser",
            "--json",
            "--",
            new_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_open.status.success(),
        "open-web CLI failed: {}",
        String::from_utf8_lossy(&cli_open.stderr)
    );
    let open_json: serde_json::Value = serde_json::from_slice(&cli_open.stdout).unwrap();
    assert_eq!(
        open_json["items"][0]["web_url"].as_str(),
        Some("https://app.box-gov.com/file/401")
    );

    let cli_set_live = Command::new(&bin)
        .args([
            "--home",
            paths.root().to_str().unwrap(),
            "share",
            "default-access",
            "company",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cli_set_live.status.success());
    let set_live_json: serde_json::Value = serde_json::from_slice(&cli_set_live.stdout).unwrap();
    assert_eq!(
        set_live_json["default_shared_link_access"].as_str(),
        Some("company")
    );

    daemon.shutdown();
    daemon.wait().await;

    // Offline `share default-access` reads and updates SQLite cleanly even when daemon is stopped.
    let cli_set_offline = Command::new(&bin)
        .args([
            "--home",
            paths.root().to_str().unwrap(),
            "share",
            "default-access",
            "collaborators",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cli_set_offline.status.success());
    let set_off_json: serde_json::Value = serde_json::from_slice(&cli_set_offline.stdout).unwrap();
    assert_eq!(
        set_off_json["default_shared_link_access"].as_str(),
        Some("collaborators")
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_online_only_fuse_zero_byte_share_without_hydrating_file_content() {
    use openboxsync_core::startup::{probe_fuse_available, real_seam_tests_required};

    if !probe_fuse_available() {
        assert!(
            !real_seam_tests_required(),
            "OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS=1 requires /dev/fuse + fusermount3"
        );
        return;
    }

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("share-fuse.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    paths.ensure_dirs().unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/700"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "700",
            "name": "CloudBigData",
            "permissions": { "can_share": true },
            "allowed_shared_link_access_levels": ["open", "company", "collaborators"]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/700/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{
                "type": "file",
                "id": "701",
                "name": "huge-dataset.bin",
                "size": 5_000_000_000i64,
                "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "etag": "1",
                "parent": { "id": "700" },
                "content_modified_at": "2026-12-20T12:00:00Z"
            }],
            "offset": 0,
            "limit": 1000,
            "total_count": 1
        })))
        .mount(&server)
        .await;

    // CRITICAL INVARIANT: sharing an Online-Only file MUST download 0 bytes (never hit `/content`)!
    Mock::given(method("GET"))
        .and(path("/2.0/files/701/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/701"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "701",
            "name": "huge-dataset.bin",
            "parent": { "id": "700" },
            "shared_link": null,
            "permissions": { "can_share": true }
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/2.0/files/701"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "701",
            "name": "huge-dataset.bin",
            "parent": { "id": "700" },
            "shared_link": {
                "url": "https://app.box.com/s/zero-byte-701",
                "access": "open",
                "effective_access": "open",
                "is_password_enabled": false
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "30",
            "entries": []
        })))
        .mount(&server)
        .await;

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-share-fuse").unwrap();
    let mount_dir = tmp.path().join("CloudBigData");
    fs::create_dir_all(&mount_dir).unwrap();
    let _root = initialize_sync_root(
        &store,
        &MountTable::from_host().unwrap_or_default(),
        "700",
        "CloudBigData",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home.clone(), "m-share-fuse"),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(StaticTestAuth));
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    // Confirm the FUSE mount came up cleanly.
    let mounted = daemon.mounted_fuse_root_ids().await;
    assert_eq!(mounted.len(), 1);

    let virtual_file = mount_dir.join("huge-dataset.bin");
    let link_resp = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![virtual_file.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxLinksResolved(res)) = link_resp else {
        panic!("expected BoxLinksResolved on OnlineOnly FUSE file, got {link_resp:?}");
    };
    assert_eq!(res.items[0].box_id, "701");
    assert_eq!(res.items[0].url, "https://app.box.com/s/zero-byte-701");
    assert!(!res.items[0].uploaded_before_share);

    let web_resp = IpcClient::send(
        &sock,
        &IpcRequest::ResolveBoxWebUrls {
            paths: vec![virtual_file.display().to_string()],
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxWebUrlsResolved(web_res)) = web_resp else {
        panic!("expected BoxWebUrlsResolved on OnlineOnly FUSE file, got {web_resp:?}");
    };
    assert_eq!(web_res.items[0].web_url, "https://app.box.com/file/701");

    // Verify 0 bytes hydrated into the hydration cache!
    let hyd_resp = IpcClient::send(&sock, &IpcRequest::GetHydrationStatus)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::HydrationStatus(hyd)) = hyd_resp else {
        panic!("expected HydrationStatus, got {hyd_resp:?}");
    };
    assert_eq!(
        hyd.clean_cache_bytes, 0,
        "sharing Online-Only file must hydrate 0 bytes"
    );

    // Now write a brand-new local file inside the OnlineOnly FUSE mount and immediately call
    // `CopyBoxLinks`: the daemon must wait/flush the dirty upload to Box first and then create
    // and return its Box shared link seamlessly!
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "702",
                "name": "new-cloud-note.txt",
                "size": 18,
                "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "etag": "1",
                "parent": { "id": "700" },
                "content_modified_at": "2026-12-20T12:05:00Z"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/702"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "702",
            "name": "new-cloud-note.txt",
            "parent": { "id": "700" },
            "shared_link": null,
            "permissions": { "can_share": true }
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/702"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "702",
            "name": "new-cloud-note.txt",
            "parent": { "id": "700" },
            "shared_link": {
                "url": "https://app.box.com/s/flushed-702",
                "access": "open",
                "effective_access": "open",
                "is_password_enabled": false
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dirty_virtual_file = mount_dir.join("new-cloud-note.txt");
    let dirty_path_for_write = dirty_virtual_file.clone();
    tokio::task::spawn_blocking(move || fs::write(&dirty_path_for_write, b"fresh online note!"))
        .await
        .unwrap()
        .unwrap();

    let dirty_link_resp = IpcClient::send(
        &sock,
        &IpcRequest::CopyBoxLinks {
            paths: vec![dirty_virtual_file.display().to_string()],
            access_override: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::BoxLinksResolved(dirty_res)) = dirty_link_resp else {
        panic!("expected BoxLinksResolved after OnlineOnly dirty flush, got {dirty_link_resp:?}");
    };
    assert_eq!(dirty_res.items[0].box_id, "702");
    assert_eq!(dirty_res.items[0].url, "https://app.box.com/s/flushed-702");

    daemon.shutdown();
    daemon.wait().await;
}
