use super::*;
use crate::auth::{AuthError, AuthProvider};
use crate::box_api::BoxApiConfig;
use crate::queue::QueueConfig;
use crate::reconciler::*;
use async_trait::async_trait;
use tempfile::TempDir;

struct StaticExecAuth;

#[async_trait]
impl AuthProvider for StaticExecAuth {
    fn provider_name(&self) -> &'static str {
        "StaticExecAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("tok".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("tok".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn make_local_folder(rel_path: &str) -> LocalSnapshotEntry {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
    LocalSnapshotEntry {
        rel_path: rel_path.to_string(),
        name,
        item_type: ItemType::Folder,
        size: 0,
        mtime_ns: 1_700_000_000_000_000_000,
        dev: None,
        ino: None,
        sha1: None,
        remote_name: None,
    }
}

fn make_local_file(rel_path: &str, size: u64) -> LocalSnapshotEntry {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
    LocalSnapshotEntry {
        rel_path: rel_path.to_string(),
        name,
        item_type: ItemType::File,
        size,
        mtime_ns: 1_700_000_000_000_000_000,
        dev: None,
        ino: None,
        sha1: None,
        remote_name: None,
    }
}

fn make_engine(server_uri: String, store: Arc<StateStore>) -> SyncEngine {
    let client = BoxApiClient::new(
        Arc::new(StaticExecAuth),
        BoxApiConfig {
            api_base_url: server_uri.clone(),
            upload_base_url: server_uri,
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    SyncEngine::new(
        client,
        store,
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    )
}

#[test]
fn test_is_equal_or_under_any_prefix_ci() {
    let prefixes: HashSet<String> = ["docs/archive".to_string(), "alpha".to_string()]
        .into_iter()
        .collect();
    assert!(is_equal_or_under_any_prefix_ci("Docs/Archive", &prefixes));
    assert!(is_equal_or_under_any_prefix_ci(
        "DOCS/ARCHIVE/2026/report.pdf",
        &prefixes
    ));
    assert!(is_equal_or_under_any_prefix_ci("ALPHA/sub", &prefixes));
    assert!(!is_equal_or_under_any_prefix_ci("docs/archive2", &prefixes));
    assert!(!is_equal_or_under_any_prefix_ci(
        "alphabet/file.txt",
        &prefixes
    ));
    assert!(!is_equal_or_under_any_prefix_ci("", &prefixes));
}

#[tokio::test]
async fn test_topological_folder_move_and_subfolder_create_interleaving() {
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    // Seed two tracked folders `A` (id: f-a) and `C` (id: f-c) at root.
    let now = format_utc(Utc::now());
    for (id, rel) in [("f-a", "A"), ("f-c", "C")] {
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: rel.to_string(),
                size: 0,
                sha1: None,
                etag: Some("0".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            })
            .unwrap();
    }

    // Local filesystem reflects the post-rename/post-create layout:
    // 1) `A -> B` (depth 1) + `B/new_sub` (depth 2) + `B/new_sub/note.txt`
    // 2) `create X` (depth 1) -> `C -> X/D` (depth 2) -> `create X/D/E` (depth 3) + `X/D/E/f.txt`
    fs::create_dir_all(sync_dir.join("B/new_sub")).unwrap();
    fs::write(sync_dir.join("B/new_sub/note.txt"), b"hello").unwrap();
    fs::create_dir_all(sync_dir.join("X/D/E")).unwrap();
    fs::write(sync_dir.join("X/D/E/f.txt"), b"world").unwrap();

    // Depth 1 move: A -> B
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .and(wiremock::matchers::path("/2.0/folders/f-a"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "f-a", "type": "folder", "name": "B", "etag": "1",
                "parent": { "id": "0" }
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Depth 1 create: X under root "0"
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/2.0/folders"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "name": "X",
            "parent": { "id": "0" }
        })))
        .respond_with(
            wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "f-x", "type": "folder", "name": "X", "etag": "0",
                "parent": { "id": "0" }
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Depth 2 move: C -> X/D (parent must be "f-x")
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .and(wiremock::matchers::path("/2.0/folders/f-c"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "name": "D",
            "parent": { "id": "f-x" }
        })))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "f-c", "type": "folder", "name": "D", "etag": "1",
                "parent": { "id": "f-x" }
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Depth 2 create: B/new_sub (parent must be "f-a")
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/2.0/folders"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "name": "new_sub",
            "parent": { "id": "f-a" }
        })))
        .respond_with(
            wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "f-b-sub", "type": "folder", "name": "new_sub", "etag": "0",
                "parent": { "id": "f-a" }
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Depth 3 create: X/D/E (parent must be "f-c")
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/2.0/folders"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "name": "E",
            "parent": { "id": "f-c" }
        })))
        .respond_with(
            wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "f-x-d-e", "type": "folder", "name": "E", "etag": "0",
                "parent": { "id": "f-c" }
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Direct uploads for both files
    let up_seq = Arc::new(AtomicUsize::new(0));
    let up_seq_c = Arc::clone(&up_seq);
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/2.0/files/content"))
        .respond_with(move |_req: &wiremock::Request| {
            let n = up_seq_c.fetch_add(1, Ordering::SeqCst);
            wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "entries": [{
                    "id": format!("file-up-{n}"),
                    "type": "file",
                    "name": if n == 0 { "note.txt" } else { "f.txt" },
                    "size": 5,
                    "etag": "0"
                }]
            }))
        })
        .expect(2)
        .mount(&server)
        .await;

    let engine = make_engine(server.uri(), Arc::clone(&store));
    let actions = vec![
        SyncAction::CreateRemoteFolder {
            local: Box::new(make_local_folder("B/new_sub")),
        },
        SyncAction::CreateRemoteFolder {
            local: Box::new(make_local_folder("X")),
        },
        SyncAction::CreateRemoteFolder {
            local: Box::new(make_local_folder("X/D/E")),
        },
        SyncAction::RemoteMoveRename {
            box_id: "f-a".to_string(),
            from_rel_path: "A".to_string(),
            to_rel_path: "B".to_string(),
            new_name: "B".to_string(),
            item_type: ItemType::Folder,
            etag: Some("0".to_string()),
        },
        SyncAction::RemoteMoveRename {
            box_id: "f-c".to_string(),
            from_rel_path: "C".to_string(),
            to_rel_path: "X/D".to_string(),
            new_name: "D".to_string(),
            item_type: ItemType::Folder,
            etag: Some("0".to_string()),
        },
        SyncAction::UploadNewFile {
            local: Box::new(make_local_file("B/new_sub/note.txt", 5)),
        },
        SyncAction::UploadNewFile {
            local: Box::new(make_local_file("X/D/E/f.txt", 5)),
        },
    ];

    let report = engine
        .execute_plan(&root, &sync_dir, false, 0, actions)
        .await
        .expect("interleaved folder moves and creates must succeed without MissingParentFolder");
    match report {
        SyncRunReport::Completed {
            uploads,
            remote_moves,
            ..
        } => {
            assert_eq!(remote_moves, 2);
            assert_eq!(uploads, 2);
        }
        other => panic!("unexpected report: {other:?}"),
    }
}

#[tokio::test]
async fn test_empty_body_409_upload_without_sibling_is_retryable_not_name_conflict() {
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();

    fs::write(sync_dir.join("edge.bin"), b"payload").unwrap();

    // Box returns empty-body HTTP 409 on upload and parent listing shows NO conflicting item.
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/2.0/files/content"))
        .respond_with(wiremock::ResponseTemplate::new(409).set_body_string(""))
        .expect(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/2.0/folders/0/items"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [],
                "total_count": 0
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(server.uri(), Arc::clone(&store));
    let err = engine
        .execute_plan(
            &root,
            &sync_dir,
            false,
            0,
            vec![SyncAction::UploadNewFile {
                local: Box::new(make_local_file("edge.bin", 7)),
            }],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ReconcileError::Transfer(TransferError::Api(BoxApiError::Conflict { .. }))
        ),
        "empty-body 409 without sibling must return retryable Conflict error, got {err:?}"
    );
    assert!(
        store
            .list_rejected_uploads_for_root(root.id)
            .unwrap()
            .is_empty(),
        "empty-body 409 without conflicting sibling must NOT quarantine file as NameConflict"
    );
}

#[tokio::test]
async fn test_vanished_local_folder_and_move_destination_skip_cleanly() {
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    // Zero HTTP requests should be made when all local targets vanished before execution.
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(server.uri(), Arc::clone(&store));
    let actions = vec![
        SyncAction::CreateRemoteFolder {
            local: Box::new(make_local_folder("gone/sub")),
        },
        SyncAction::RemoteMoveRename {
            box_id: "f-old".to_string(),
            from_rel_path: "old".to_string(),
            to_rel_path: "vanished_dst".to_string(),
            new_name: "vanished_dst".to_string(),
            item_type: ItemType::Folder,
            etag: Some("0".to_string()),
        },
        SyncAction::UploadNewFile {
            local: Box::new(make_local_file("gone/sub/file.txt", 12)),
        },
    ];

    let report = engine
        .execute_plan(&root, &sync_dir, false, 0, actions)
        .await
        .expect("vanished local paths must skip cleanly instead of MissingParentFolder");
    assert!(matches!(
        report,
        SyncRunReport::Completed {
            actions_executed: 0,
            uploads: 0,
            remote_moves: 0,
            ..
        }
    ));
}

#[cfg(not(windows))]
mod safe_namemap_reconciler_tests {
    use super::*;
    use crate::db::BackupDeletePolicy;
    use crate::safe_namemap::{
        load_pending_namemap_parents, BackupNameMapManifest, IncompatibleNamePolicy,
        BACKUP_NAMEMAP_FILENAME,
    };
    use crate::split_backup::{
        split_folder_name_for, OversizedFilePolicy, SplitBackupManifest, SPLIT_BACKUP_MANIFEST_NAME,
    };
    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    struct MockItem {
        id: String,
        parent_id: String,
        item_type: String,
        name: String,
        etag: u64,
        content: Vec<u8>,
        trashed: bool,
    }

    struct MockBoxState {
        next_id: u64,
        items: HashMap<String, MockItem>,
        max_upload_size: Option<u64>,
        request_count: usize,
    }

    impl MockBoxState {
        fn new(max_upload_size: Option<u64>) -> Self {
            let mut items = HashMap::new();
            items.insert(
                "0".to_string(),
                MockItem {
                    id: "0".to_string(),
                    parent_id: String::new(),
                    item_type: "folder".to_string(),
                    name: "All Files".to_string(),
                    etag: 0,
                    content: Vec::new(),
                    trashed: false,
                },
            );
            Self {
                next_id: 100,
                items,
                max_upload_size,
                request_count: 0,
            }
        }

        fn alloc_id(&mut self, prefix: &str) -> String {
            self.next_id += 1;
            format!("{prefix}-{}", self.next_id)
        }

        fn find_active_child_ci(&self, parent_id: &str, name: &str) -> Option<&MockItem> {
            self.items.values().find(|it| {
                !it.trashed && it.parent_id == parent_id && it.name.eq_ignore_ascii_case(name)
            })
        }

        fn active_children(&self, parent_id: &str) -> Vec<MockItem> {
            let mut out: Vec<MockItem> = self
                .items
                .values()
                .filter(|it| !it.trashed && it.parent_id == parent_id)
                .cloned()
                .collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            out
        }

        fn item_json(it: &MockItem) -> serde_json::Value {
            let mut obj = serde_json::json!({
                "id": it.id,
                "type": it.item_type,
                "name": it.name,
                "etag": it.etag.to_string(),
                "item_status": if it.trashed { "trashed" } else { "active" },
            });
            if !it.parent_id.is_empty() {
                obj["parent"] = serde_json::json!({ "id": it.parent_id });
            }
            if it.item_type == "file" {
                let sha1 = hex::encode(FastSha1::digest(&it.content));
                obj["size"] = serde_json::json!(it.content.len() as u64);
                obj["sha1"] = serde_json::json!(sha1);
            }
            obj
        }

        fn trash_subtree(&mut self, id: &str) {
            let mut stack = vec![id.to_string()];
            while let Some(cur) = stack.pop() {
                if let Some(it) = self.items.get_mut(&cur) {
                    it.trashed = true;
                }
                let children: Vec<String> = self
                    .items
                    .values()
                    .filter(|it| !it.trashed && it.parent_id == cur)
                    .map(|it| it.id.clone())
                    .collect();
                stack.extend(children);
            }
        }
    }

    fn parse_multipart(req: &wiremock::Request) -> (Option<serde_json::Value>, Vec<u8>) {
        let ct = req
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let boundary = ct
            .split(';')
            .find_map(|p| p.trim().strip_prefix("boundary="))
            .map(|b| b.trim_matches('"'))
            .expect("multipart content-type must include boundary");
        let delim = format!("--{boundary}").into_bytes();
        let body = &req.body;
        let mut attrs: Option<serde_json::Value> = None;
        let mut file_bytes: Vec<u8> = Vec::new();

        let mut pos = 0usize;
        let mut positions = Vec::new();
        while pos + delim.len() <= body.len() {
            if &body[pos..pos + delim.len()] == delim.as_slice() {
                positions.push(pos);
                pos += delim.len();
            } else {
                pos += 1;
            }
        }
        for win in positions.windows(2) {
            let mut part = &body[win[0] + delim.len()..win[1]];
            if let Some(rest) = part.strip_prefix(b"\r\n") {
                part = rest;
            }
            if let Some(rest) = part.strip_suffix(b"\r\n") {
                part = rest;
            }
            let Some(sep) = part.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let headers = String::from_utf8_lossy(&part[..sep]);
            let payload = &part[sep + 4..];
            if headers.contains("name=\"attributes\"") {
                attrs = serde_json::from_slice(payload).ok();
            } else if headers.contains("name=\"file\"") {
                file_bytes = payload.to_vec();
            }
        }
        (attrs, file_bytes)
    }

    async fn mount_stateful_box_mock(
        server: &wiremock::MockServer,
        state: Arc<Mutex<MockBoxState>>,
    ) {
        let st = Arc::clone(&state);
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(move |req: &wiremock::Request| {
                let mut guard = st.lock().unwrap();
                guard.request_count += 1;
                let method = req.method.as_str();
                let path = req.url.path();

                if method == "GET" && path == "/2.0/users/me" {
                    return wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "id": "u-1",
                        "name": "Test User",
                        "login": "test@example.com",
                        "max_upload_size": guard.max_upload_size.unwrap_or(5_000_000_000u64)
                    }));
                }

                // POST /2.0/folders (create folder)
                if method == "POST" && path == "/2.0/folders" {
                    let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let name = body["name"].as_str().unwrap().to_string();
                    let parent_id = body["parent"]["id"].as_str().unwrap().to_string();
                    if validate_box_item_name(&name).is_err() {
                        return wiremock::ResponseTemplate::new(400).set_body_json(
                            serde_json::json!({
                                "type": "error",
                                "status": 400,
                                "code": "bad_request",
                                "message": format!("Invalid Box folder name: {name}")
                            }),
                        );
                    }
                    if let Some(existing) = guard.find_active_child_ci(&parent_id, &name) {
                        let conflict_id = existing.id.clone();
                        let conflict_type = existing.item_type.clone();
                        return wiremock::ResponseTemplate::new(409).set_body_json(
                            serde_json::json!({
                                "type": "error",
                                "status": 409,
                                "code": "item_name_in_use",
                                "message": "Item with the same name already exists",
                                "context_info": {
                                    "conflicts": [{
                                        "id": conflict_id,
                                        "type": conflict_type,
                                        "name": existing.name
                                    }]
                                }
                            }),
                        );
                    }
                    let id = guard.alloc_id("folder");
                    let item = MockItem {
                        id: id.clone(),
                        parent_id,
                        item_type: "folder".to_string(),
                        name,
                        etag: 0,
                        content: Vec::new(),
                        trashed: false,
                    };
                    let json = MockBoxState::item_json(&item);
                    guard.items.insert(id, item);
                    return wiremock::ResponseTemplate::new(201).set_body_json(json);
                }

                // GET /2.0/folders/{id}/items
                if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items")
                {
                    let fid = &path["/2.0/folders/".len()..path.len() - "/items".len()];
                    if !guard.items.get(fid).is_some_and(|f| !f.trashed) {
                        return wiremock::ResponseTemplate::new(404);
                    }
                    let children: Vec<serde_json::Value> = guard
                        .active_children(fid)
                        .iter()
                        .map(MockBoxState::item_json)
                        .collect();
                    let count = children.len();
                    return wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "entries": children,
                        "total_count": count
                    }));
                }

                // GET /2.0/folders/{id}
                if method == "GET" && path.starts_with("/2.0/folders/") {
                    let fid = &path["/2.0/folders/".len()..];
                    return match guard.items.get(fid) {
                        Some(it) if !it.trashed => wiremock::ResponseTemplate::new(200)
                            .set_body_json(MockBoxState::item_json(it)),
                        _ => wiremock::ResponseTemplate::new(404),
                    };
                }

                // PUT /2.0/folders/{id}
                if method == "PUT" && path.starts_with("/2.0/folders/") {
                    let fid = &path["/2.0/folders/".len()..];
                    let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let Some(cur) = guard.items.get(fid).cloned() else {
                        return wiremock::ResponseTemplate::new(404);
                    };
                    let new_name = body["name"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or(cur.name);
                    let new_parent = body["parent"]["id"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or(cur.parent_id);
                    if validate_box_item_name(&new_name).is_err() {
                        return wiremock::ResponseTemplate::new(400);
                    }
                    if let Some(ex) = guard.find_active_child_ci(&new_parent, &new_name) {
                        if ex.id != fid {
                            return wiremock::ResponseTemplate::new(409).set_body_json(
                                serde_json::json!({
                                    "type": "error",
                                    "status": 409,
                                    "code": "item_name_in_use",
                                    "message": "Conflict"
                                }),
                            );
                        }
                    }
                    let it = guard.items.get_mut(fid).unwrap();
                    it.name = new_name;
                    it.parent_id = new_parent;
                    it.etag += 1;
                    let json = MockBoxState::item_json(it);
                    return wiremock::ResponseTemplate::new(200).set_body_json(json);
                }

                // DELETE /2.0/folders/{id}
                if method == "DELETE" && path.starts_with("/2.0/folders/") {
                    let fid = &path["/2.0/folders/".len()..];
                    if !guard.items.get(fid).is_some_and(|i| !i.trashed) {
                        return wiremock::ResponseTemplate::new(404);
                    }
                    guard.trash_subtree(fid);
                    return wiremock::ResponseTemplate::new(204);
                }

                // POST /api/2.0/files/content (upload new file)
                if method == "POST" && path == "/api/2.0/files/content" {
                    let (attrs_opt, content) = parse_multipart(req);
                    let attrs = attrs_opt.expect("upload attributes part");
                    let name = attrs["name"].as_str().unwrap().to_string();
                    let parent_id = attrs["parent"]["id"].as_str().unwrap().to_string();
                    if validate_box_item_name(&name).is_err() {
                        return wiremock::ResponseTemplate::new(400).set_body_json(
                            serde_json::json!({
                                "type": "error",
                                "status": 400,
                                "code": "bad_request",
                                "message": format!("Invalid Box file name: {name}")
                            }),
                        );
                    }
                    if let Some(limit) = guard.max_upload_size {
                        if content.len() as u64 > limit {
                            return wiremock::ResponseTemplate::new(413).set_body_json(
                                serde_json::json!({
                                    "type": "error",
                                    "status": 413,
                                    "code": "file_size_limit_exceeded",
                                    "message": "File size limit exceeded"
                                }),
                            );
                        }
                    }
                    if let Some(existing) = guard.find_active_child_ci(&parent_id, &name) {
                        return wiremock::ResponseTemplate::new(409).set_body_json(
                            serde_json::json!({
                                "type": "error",
                                "status": 409,
                                "code": "item_name_in_use",
                                "message": "Item with the same name already exists",
                                "context_info": {
                                    "conflicts": [{
                                        "id": existing.id,
                                        "type": existing.item_type,
                                        "name": existing.name
                                    }]
                                }
                            }),
                        );
                    }
                    let id = guard.alloc_id("file");
                    let item = MockItem {
                        id: id.clone(),
                        parent_id,
                        item_type: "file".to_string(),
                        name,
                        etag: 0,
                        content,
                        trashed: false,
                    };
                    let json = MockBoxState::item_json(&item);
                    guard.items.insert(id, item);
                    return wiremock::ResponseTemplate::new(201)
                        .set_body_json(serde_json::json!({ "entries": [json] }));
                }

                // POST /api/2.0/files/{id}/content (upload new version)
                if method == "POST"
                    && path.starts_with("/api/2.0/files/")
                    && path.ends_with("/content")
                {
                    let fid = &path["/api/2.0/files/".len()..path.len() - "/content".len()];
                    let (attrs_opt, content) = parse_multipart(req);
                    if let Some(limit) = guard.max_upload_size {
                        if content.len() as u64 > limit {
                            return wiremock::ResponseTemplate::new(413).set_body_json(
                                serde_json::json!({
                                    "type": "error",
                                    "status": 413,
                                    "code": "file_size_limit_exceeded",
                                    "message": "File size limit exceeded"
                                }),
                            );
                        }
                    }
                    let Some(it) = guard.items.get_mut(fid) else {
                        return wiremock::ResponseTemplate::new(404);
                    };
                    if it.trashed {
                        return wiremock::ResponseTemplate::new(404);
                    }
                    if let Some(new_name) = attrs_opt
                        .as_ref()
                        .and_then(|a| a.get("name"))
                        .and_then(|n| n.as_str())
                    {
                        if validate_box_item_name(new_name).is_err() {
                            return wiremock::ResponseTemplate::new(400);
                        }
                        it.name = new_name.to_string();
                    }
                    it.content = content;
                    it.etag += 1;
                    let json = MockBoxState::item_json(it);
                    return wiremock::ResponseTemplate::new(201)
                        .set_body_json(serde_json::json!({ "entries": [json] }));
                }

                // GET /2.0/files/{id}/content
                if method == "GET" && path.starts_with("/2.0/files/") && path.ends_with("/content")
                {
                    let fid = &path["/2.0/files/".len()..path.len() - "/content".len()];
                    return match guard.items.get(fid) {
                        Some(it) if !it.trashed => {
                            wiremock::ResponseTemplate::new(200).set_body_bytes(it.content.clone())
                        }
                        _ => wiremock::ResponseTemplate::new(404),
                    };
                }

                // GET /2.0/files/{id}
                if method == "GET" && path.starts_with("/2.0/files/") {
                    let fid = &path["/2.0/files/".len()..];
                    return match guard.items.get(fid) {
                        Some(it) if !it.trashed => wiremock::ResponseTemplate::new(200)
                            .set_body_json(MockBoxState::item_json(it)),
                        _ => wiremock::ResponseTemplate::new(404),
                    };
                }

                // PUT /2.0/files/{id}
                if method == "PUT" && path.starts_with("/2.0/files/") {
                    let fid = &path["/2.0/files/".len()..];
                    let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let Some(cur) = guard.items.get(fid).cloned() else {
                        return wiremock::ResponseTemplate::new(404);
                    };
                    let new_name = body["name"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or(cur.name);
                    let new_parent = body["parent"]["id"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or(cur.parent_id);
                    if validate_box_item_name(&new_name).is_err() {
                        return wiremock::ResponseTemplate::new(400);
                    }
                    let it = guard.items.get_mut(fid).unwrap();
                    it.name = new_name;
                    it.parent_id = new_parent;
                    it.etag += 1;
                    let json = MockBoxState::item_json(it);
                    return wiremock::ResponseTemplate::new(200).set_body_json(json);
                }

                // DELETE /2.0/files/{id}
                if method == "DELETE" && path.starts_with("/2.0/files/") {
                    let fid = &path["/2.0/files/".len()..];
                    let Some(it) = guard.items.get_mut(fid) else {
                        return wiremock::ResponseTemplate::new(404);
                    };
                    if it.trashed {
                        return wiremock::ResponseTemplate::new(404);
                    }
                    it.trashed = true;
                    return wiremock::ResponseTemplate::new(204);
                }

                wiremock::ResponseTemplate::new(501)
                    .set_body_string(format!("unhandled {method} {path}"))
            })
            .mount(server)
            .await;
    }

    fn read_box_namemap(
        state: &Arc<Mutex<MockBoxState>>,
        parent_id: &str,
    ) -> Option<BackupNameMapManifest> {
        let guard = state.lock().unwrap();
        let item = guard
            .active_children(parent_id)
            .into_iter()
            .find(|it| it.item_type == "file" && it.name == BACKUP_NAMEMAP_FILENAME)?;
        Some(serde_json::from_slice(&item.content).expect("valid sidecar json"))
    }

    #[tokio::test]
    async fn test_safe_map_backup_end_to_end_lifecycle_steady_state_edit_rename_delete() {
        let server = wiremock::MockServer::start().await;
        let state = Arc::new(Mutex::new(MockBoxState::new(None)));
        mount_stateful_box_mock(&server, Arc::clone(&state)).await;

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let sync_dir = tmp.path().join("BackupRoot");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &MountTable::from_mount_points(["/"]),
            "0",
            "BackupRoot",
            SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();
        store
            .set_root_incompatible_name_policy(root.id, IncompatibleNamePolicy::SafeMap)
            .unwrap();
        store
            .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorWithLimit(50))
            .unwrap();

        // Clean folder + trailing-space folder (with clean & literal-backslash children) + root case collision.
        fs::create_dir_all(sync_dir.join("clean_dir")).unwrap();
        fs::write(sync_dir.join("clean_dir/ok.txt"), b"clean-ok").unwrap();
        let stitched_dir = sync_dir.join("Image Series Stitched ");
        fs::create_dir_all(&stitched_dir).unwrap();
        fs::write(stitched_dir.join("img_001.tif"), b"tiff-1").unwrap();
        fs::write(stitched_dir.join("a\\b.txt"), b"v1-backslash").unwrap();
        fs::write(sync_dir.join("svd_v11_V1.mat"), b"winner-v1").unwrap();
        fs::write(sync_dir.join("svd_v11_v1.mat"), b"loser-v1").unwrap();

        let engine = make_engine(server.uri(), Arc::clone(&store));

        // Pass 1: Initial full backup.
        let rep1 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(matches!(
            rep1,
            SyncRunReport::Completed {
                uploads: 5,
                uploads_rejected: 0,
                case_collisions_skipped: 0,
                ..
            }
        ));

        // Verify tracked rows preserve exact local names & store mapped remote names.
        let stitched_row = store
            .get_tracked_item_by_rel_path(root.id, "Image Series Stitched ")
            .unwrap()
            .expect("trailing-space folder tracked");
        assert_eq!(stitched_row.name, "Image Series Stitched ");
        let stitched_box_name = stitched_row
            .remote_name
            .clone()
            .expect("trailing-space folder must have remote_name");
        assert!(validate_box_item_name(&stitched_box_name).is_ok());

        let clean_dir_row = store
            .get_tracked_item_by_rel_path(root.id, "clean_dir")
            .unwrap()
            .unwrap();
        assert_eq!(clean_dir_row.remote_name, None);
        assert!(
            read_box_namemap(&state, &clean_dir_row.box_id).is_none(),
            "clean folder must have ZERO .openboxsync-namemap.json sidecar"
        );

        let bs_row = store
            .get_tracked_item_by_rel_path(root.id, "Image Series Stitched /a\\b.txt")
            .unwrap()
            .expect("literal-backslash file tracked");
        assert_eq!(bs_row.name, "a\\b.txt");
        let bs_box_name = bs_row.remote_name.clone().unwrap();

        // Root sidecar maps trailing-space folder AND whichever case-collision sibling lost.
        let root_map = read_box_namemap(&state, "0").expect("root sidecar must exist");
        assert_eq!(root_map.entries.len(), 2);
        assert_eq!(
            root_map
                .entries
                .get(&stitched_box_name)
                .map(|e| e.original_name.as_str()),
            Some("Image Series Stitched ")
        );
        let mapped_case_row = [
            store
                .get_tracked_item_by_rel_path(root.id, "svd_v11_V1.mat")
                .unwrap()
                .unwrap(),
            store
                .get_tracked_item_by_rel_path(root.id, "svd_v11_v1.mat")
                .unwrap()
                .unwrap(),
        ]
        .into_iter()
        .find(|t| t.remote_name.is_some())
        .expect("one case-collision sibling must be mapped");
        let clean_case_row = store
            .get_tracked_item_by_rel_path(
                root.id,
                if mapped_case_row.rel_path == "svd_v11_V1.mat" {
                    "svd_v11_v1.mat"
                } else {
                    "svd_v11_V1.mat"
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(clean_case_row.remote_name, None);

        // Stitched folder sidecar maps ONLY `a\b.txt` (not clean `img_001.tif`).
        let stitched_map =
            read_box_namemap(&state, &stitched_row.box_id).expect("stitched sidecar must exist");
        assert_eq!(stitched_map.entries.len(), 1);
        assert_eq!(
            stitched_map
                .entries
                .get(&bs_box_name)
                .map(|e| e.original_name.as_str()),
            Some("a\\b.txt")
        );

        // Pass 2: Steady-state rescan MUST make ZERO Box HTTP requests!
        let reqs_before_steady = state.lock().unwrap().request_count;
        let rep2 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(matches!(
            rep2,
            SyncRunReport::Completed {
                actions_executed: 0,
                uploads: 0,
                ..
            }
        ));
        assert_eq!(
            state.lock().unwrap().request_count,
            reqs_before_steady,
            "steady-state SafeMap backup scan must make 0 Box API calls"
        );

        // Pass 3: Edit mapped file `Image Series Stitched /a\b.txt` -> preserves box_id & remote_name.
        fs::write(
            stitched_dir.join("a\\b.txt"),
            b"v2-updated-backslash-content",
        )
        .unwrap();
        let rep3 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(matches!(rep3, SyncRunReport::Completed { uploads: 1, .. }));
        let bs_after_edit = store
            .get_tracked_item_by_rel_path(root.id, "Image Series Stitched /a\\b.txt")
            .unwrap()
            .unwrap();
        assert_eq!(bs_after_edit.box_id, bs_row.box_id);
        assert_eq!(
            bs_after_edit.remote_name.as_deref(),
            Some(bs_box_name.as_str())
        );

        // Pass 4: Scoped single-file backup of `Image Series Stitched /new\file.txt`.
        fs::write(stitched_dir.join("new\\file.txt"), b"scoped-bs").unwrap();
        let rep4 = engine
            .reconcile_backup_upload_only_scoped_with_hooks(
                &root,
                &["Image Series Stitched /new\\file.txt".to_string()],
                &[],
                false,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(matches!(rep4, SyncRunReport::Completed { uploads: 1, .. }));
        let stitched_map4 = read_box_namemap(&state, &stitched_row.box_id).unwrap();
        assert_eq!(stitched_map4.entries.len(), 2);

        // Pass 5: Rename `a\b.txt` -> clean `clean_ab.txt` & delete `new\file.txt`
        // -> renames in place on Box, clears remote_name, and auto-trashes empty sidecar!
        fs::rename(
            stitched_dir.join("a\\b.txt"),
            stitched_dir.join("clean_ab.txt"),
        )
        .unwrap();
        fs::remove_file(stitched_dir.join("new\\file.txt")).unwrap();
        let rep5 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(matches!(
            rep5,
            SyncRunReport::Completed {
                remote_moves: 1,
                remote_deletes: 1,
                ..
            }
        ));
        let renamed_row = store
            .get_tracked_item_by_rel_path(root.id, "Image Series Stitched /clean_ab.txt")
            .unwrap()
            .unwrap();
        assert_eq!(renamed_row.box_id, bs_row.box_id);
        assert_eq!(renamed_row.remote_name, None);
        assert!(
            read_box_namemap(&state, &stitched_row.box_id).is_none(),
            "emptied .openboxsync-namemap.json sidecar must be auto-trashed on Box"
        );

        // Pass 6: Toggle SafeMap -> Skip, add untracked invalid file `new\bad.txt`, and delete
        // clean case-collision winner -> tracked mapped items preserved, new invalid skipped!
        store
            .set_root_incompatible_name_policy(root.id, IncompatibleNamePolicy::Skip)
            .unwrap();
        fs::write(sync_dir.join("new\\bad.txt"), b"skip-me").unwrap();
        fs::remove_file(sync_dir.join(&clean_case_row.rel_path)).unwrap();
        let rep6 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(
            matches!(
                rep6,
                SyncRunReport::Completed {
                    remote_deletes: 1,
                    ..
                }
            ),
            "unexpected rep6: {rep6:?}"
        );
        let skipped_new = store
            .get_rejected_upload(root.id, "new\\bad.txt")
            .unwrap()
            .expect("new untracked invalid file must be recorded as InvalidName under Skip");
        assert_eq!(skipped_new.reason, UploadRejectionReason::InvalidName);
        // Previously-mapped folder & surviving mapped case-collision sibling MUST remain intact!
        assert!(store
            .get_tracked_item_by_rel_path(root.id, "Image Series Stitched ")
            .unwrap()
            .is_some());
        let surviving_mapped = store
            .get_tracked_item_by_rel_path(root.id, &mapped_case_row.rel_path)
            .unwrap()
            .unwrap();
        assert_eq!(surviving_mapped.remote_name, mapped_case_row.remote_name);

        // Pass 7: Delete remaining mapped items while still on Skip -> sidecar auto-trashes!
        fs::remove_dir_all(&stitched_dir).unwrap();
        fs::remove_file(sync_dir.join(&mapped_case_row.rel_path)).unwrap();
        let rep7 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(matches!(rep7, SyncRunReport::Completed { .. }));
        assert!(
            read_box_namemap(&state, "0").is_none(),
            "root sidecar must auto-trash once last mapped item is deleted even after Skip toggle"
        );
        assert!(
            !store.has_mapped_names_for_root(root.id).unwrap(),
            "root returns to zero-overhead Skip once all mapped rows are gone"
        );
    }

    #[tokio::test]
    async fn test_safe_map_local_and_remote_sidecar_collision_guards_and_recovery() {
        let server = wiremock::MockServer::start().await;
        let state = Arc::new(Mutex::new(MockBoxState::new(None)));
        mount_stateful_box_mock(&server, Arc::clone(&state)).await;

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let sync_dir = tmp.path().join("BackupRoot");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &MountTable::from_mount_points(["/"]),
            "0",
            "BackupRoot",
            SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();
        store
            .set_root_incompatible_name_policy(root.id, IncompatibleNamePolicy::SafeMap)
            .unwrap();

        // Direction 1: Local `.openboxsync-namemap.json` collides with sidecar write.
        fs::write(sync_dir.join(BACKUP_NAMEMAP_FILENAME), b"user-local-file").unwrap();
        fs::write(sync_dir.join("bad\\file.txt"), b"mapped-payload").unwrap();

        let engine = make_engine(server.uri(), Arc::clone(&store));
        let rep1 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        match rep1 {
            SyncRunReport::Completed {
                uploads,
                uploads_rejected,
                ..
            } => {
                assert_eq!(uploads, 1, "bad\\file.txt still uploads cleanly");
                assert!(
                    uploads_rejected >= 1,
                    "local .openboxsync-namemap.json must trigger NameConflict rejection"
                );
            }
            other => panic!("unexpected report: {other:?}"),
        }
        let rej = store
            .get_rejected_upload(root.id, BACKUP_NAMEMAP_FILENAME)
            .unwrap()
            .expect("NameConflict rejection must be persisted for .openboxsync-namemap.json");
        assert_eq!(rej.reason, UploadRejectionReason::NameConflict);
        assert!(
            !load_pending_namemap_parents(&store, root.id)
                .unwrap()
                .is_empty(),
            "parent must remain queued in pending_namemap_parents until collision clears"
        );
        assert!(
            read_box_namemap(&state, "0").is_none(),
            "must NOT upload user's local .openboxsync-namemap.json or overwrite Box"
        );

        // Remove the colliding local file -> Pass 2 self-heals pending sidecar & clears rejection!
        fs::remove_file(sync_dir.join(BACKUP_NAMEMAP_FILENAME)).unwrap();
        let rep2 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(matches!(
            rep2,
            SyncRunReport::Completed {
                uploads_rejected: 0,
                ..
            }
        ));
        assert!(load_pending_namemap_parents(&store, root.id)
            .unwrap()
            .is_empty());
        assert!(
            store
                .get_rejected_upload(root.id, BACKUP_NAMEMAP_FILENAME)
                .unwrap()
                .is_none(),
            "stale NameConflict rejection must clear once sidecar flushes cleanly"
        );
        let root_map = read_box_namemap(&state, "0").expect("recovered sidecar on Box");
        assert_eq!(root_map.entries.len(), 1);

        // Direction 2: Pre-existing Box `.openboxsync-namemap.json` is NOT a valid manifest.
        fs::create_dir_all(sync_dir.join("sub")).unwrap();
        fs::write(sync_dir.join("sub/x\\y.txt"), b"sub-mapped").unwrap();
        // Seed Box folder `sub` with a non-sidecar `.openboxsync-namemap.json`.
        {
            let mut g = state.lock().unwrap();
            let sub_id = g.alloc_id("folder");
            g.items.insert(
                sub_id.clone(),
                MockItem {
                    id: sub_id.clone(),
                    parent_id: "0".to_string(),
                    item_type: "folder".to_string(),
                    name: "sub".to_string(),
                    etag: 0,
                    content: Vec::new(),
                    trashed: false,
                },
            );
            let user_id = g.alloc_id("file");
            g.items.insert(
                user_id.clone(),
                MockItem {
                    id: user_id,
                    parent_id: sub_id,
                    item_type: "file".to_string(),
                    name: BACKUP_NAMEMAP_FILENAME.to_string(),
                    etag: 0,
                    content: b"NOT-A-VALID-MANIFEST".to_vec(),
                    trashed: false,
                },
            );
        }
        let rep3 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        match rep3 {
            SyncRunReport::Completed {
                uploads,
                uploads_rejected,
                ..
            } => {
                assert_eq!(uploads, 1);
                assert_eq!(uploads_rejected, 1);
            }
            other => panic!("unexpected report: {other:?}"),
        }
        let sub_rej = store
            .get_rejected_upload(root.id, "sub/.openboxsync-namemap.json")
            .unwrap()
            .expect("remote non-sidecar collision must record NameConflict");
        assert_eq!(sub_rej.reason, UploadRejectionReason::NameConflict);
        // Verify Box's existing non-sidecar file was NOT overwritten!
        let sub_box_id = store
            .get_tracked_item_by_rel_path(root.id, "sub")
            .unwrap()
            .unwrap()
            .box_id;
        let remote_raw = state
            .lock()
            .unwrap()
            .active_children(&sub_box_id)
            .into_iter()
            .find(|i| i.name == BACKUP_NAMEMAP_FILENAME)
            .unwrap()
            .content;
        assert_eq!(remote_raw, b"NOT-A-VALID-MANIFEST");
    }

    #[tokio::test]
    async fn test_safe_map_split_backup_composition_and_chunked_streaming() {
        let server = wiremock::MockServer::start().await;
        // Enforce 8 KiB single-file cap so a 10 KiB mapped file splits into 4 KiB parts
        // while MANIFEST.json (~1 KiB) fits comfortably under the mock cap.
        let state = Arc::new(Mutex::new(MockBoxState::new(Some(8_192))));
        mount_stateful_box_mock(&server, Arc::clone(&state)).await;

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let sync_dir = tmp.path().join("BackupRoot");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &MountTable::from_mount_points(["/"]),
            "0",
            "BackupRoot",
            SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();
        store
            .set_root_incompatible_name_policy(root.id, IncompatibleNamePolicy::SafeMap)
            .unwrap();
        store
            .set_root_oversized_file_policy(
                root.id,
                OversizedFilePolicy::Split {
                    part_size_bytes: Some(4_096),
                },
            )
            .unwrap();

        let stitched = sync_dir.join("Image Series Stitched ");
        fs::create_dir_all(&stitched).unwrap();
        fs::write(stitched.join("big\\scan.tif"), vec![b'Z'; 10_000]).unwrap();
        for i in 0..4 {
            fs::write(stitched.join(format!("f_{i}.txt")), format!("ok-{i}")).unwrap();
        }

        let mut engine = make_engine(server.uri(), Arc::clone(&store));
        // Prime live account max_upload_size cache (1,024 B) & force chunked streaming window.
        let _ = engine.client.get_current_user_limits().await.unwrap();
        engine.backup_streaming_window_size = 2;

        let rep1 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(
            matches!(
                rep1,
                SyncRunReport::Completed {
                    uploads: 5,
                    uploads_rejected: 0,
                    ..
                }
            ),
            "unexpected split+chunked rep1: {rep1:?}"
        );

        let stitched_row = store
            .get_tracked_item_by_rel_path(root.id, "Image Series Stitched ")
            .unwrap()
            .unwrap();
        let big_row = store
            .get_tracked_item_by_rel_path(root.id, "Image Series Stitched /big\\scan.tif")
            .unwrap()
            .unwrap();
        let big_mapped_name = big_row
            .remote_name
            .clone()
            .expect("oversized invalid file must preserve remote_name");
        let expected_split_folder_name = split_folder_name_for(&big_mapped_name);

        // Verify sidecar inside mapped folder maps `<mapped>.openboxsync-split` cleanly.
        let stitched_map = read_box_namemap(&state, &stitched_row.box_id)
            .expect("stitched folder sidecar must record split+mapped entry");
        let map_entry = stitched_map
            .entries
            .get(&expected_split_folder_name)
            .expect("sidecar key for split+mapped file must end with .openboxsync-split");
        assert_eq!(map_entry.original_name, "big\\scan.tif");
        assert_eq!(map_entry.item_type, ItemType::File);

        // Verify MANIFEST.json inside the split folder stores exact original_name ("big\scan.tif").
        let manifest_bytes = state
            .lock()
            .unwrap()
            .active_children(&big_row.box_id)
            .into_iter()
            .find(|i| i.name == SPLIT_BACKUP_MANIFEST_NAME)
            .expect("split folder must contain MANIFEST.json")
            .content;
        let manifest: SplitBackupManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(manifest.original_name, "big\\scan.tif");

        // Rename `big\scan.tif` -> clean `big_clean.tif` -> split folder renames in place,
        // MANIFEST.json updates, remote_name clears, and empty sidecar auto-trashes!
        fs::rename(
            stitched.join("big\\scan.tif"),
            stitched.join("big_clean.tif"),
        )
        .unwrap();
        let rep2 = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(
            matches!(
                rep2,
                SyncRunReport::Completed {
                    remote_moves: 1,
                    uploads_rejected: 0,
                    ..
                }
            ),
            "unexpected split rename rep2: {rep2:?}"
        );
        let renamed_big = store
            .get_tracked_item_by_rel_path(root.id, "Image Series Stitched /big_clean.tif")
            .unwrap()
            .unwrap();
        assert_eq!(renamed_big.box_id, big_row.box_id);
        assert_eq!(renamed_big.remote_name, None);
        let box_split_folder = state
            .lock()
            .unwrap()
            .items
            .get(&big_row.box_id)
            .unwrap()
            .clone();
        assert_eq!(box_split_folder.name, "big_clean.tif.openboxsync-split");
        assert!(
            read_box_namemap(&state, &stitched_row.box_id).is_none(),
            "emptied sidecar inside stitched folder must auto-trash after renaming split file to clean name"
        );
    }
}

/// If the record went first and the power was cut, the file could come back untracked and be
/// uploaded again as new, undoing the deletion on Box.
#[cfg(unix)]
#[tokio::test]
async fn test_local_deletion_reaches_the_disk_before_its_record_is_dropped() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("Box");
    let docs = sync_dir.join("docs");
    fs::create_dir_all(&docs).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    fs::write(docs.join("a.txt"), b"a").unwrap();
    let now = format_utc(Utc::now());
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "a".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("docs".to_string()),
            item_type: ItemType::File,
            rel_path: "docs/a.txt".to_string(),
            name: "a.txt".to_string(),
            size: 1,
            sha1: Some("86f7e437faa5a7fce15d1ddcb9eaeaea377667b8".to_string()),
            etag: Some("0".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now,
            remote_name: None,
        })
        .unwrap();
    let engine = make_engine("http://127.0.0.1:9".to_string(), Arc::clone(&store));
    let synced = || crate::platform::fs_safety::synced_dirs::count(&docs);
    assert_eq!(synced(), 0);
    let delete = SyncAction::DeleteLocal {
        box_id: "a".to_string(),
        rel_path: "docs/a.txt".to_string(),
        item_type: ItemType::File,
    };
    engine
        .execute_plan(&root, &sync_dir, false, 0, vec![delete])
        .await
        .unwrap();
    assert!(!docs.join("a.txt").exists());
    assert_eq!(synced(), 1);
    assert!(store.get_tracked_item_by_box_id("a").unwrap().is_none());
}

#[test]
fn test_protected_delete_rules_distinguishes_disjoint_anchored_globs_from_overlapping_and_unanchored(
) {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("BackupRoot");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "BackupRoot",
        SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();

    // Anchored path glob on `git_repo/project_a/runs/` and a negation rule `!keep.log` must NOT
    // block recursive deletion of unrelated folders like `alice/project_alpha`.
    store
        .add_exclusion_rule(
            root.id,
            ExclusionRuleType::Glob,
            "/git_repo/project_a/runs/",
        )
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::Glob, "!keep.log")
        .unwrap();

    let engine = make_engine("http://127.0.0.1:9".to_string(), Arc::clone(&store));
    let rules = engine
        .collect_protected_delete_rules(&root, &sync_dir)
        .unwrap();
    assert!(!rules.has_unanchored_glob_exclusions);
    assert!(!rules.blocks_recursive_delete_for("alice/project_alpha", "fld-1"));
    assert!(!rules.blocks_recursive_delete_for("git_repo/project_b", "fld-2"));
    assert!(!rules.blocks_recursive_delete_for("git_repo/project_a/runs_extra", "fld-3"));
    // Ancestor, exact match, and descendant of the anchored glob prefix MUST remain protected.
    assert!(rules.blocks_recursive_delete_for("git_repo", "fld-4"));
    assert!(rules.blocks_recursive_delete_for("git_repo/project_a", "fld-5"));
    assert!(rules.blocks_recursive_delete_for("git_repo/project_a/runs", "fld-6"));
    assert!(rules.blocks_recursive_delete_for("git_repo/project_a/runs/sub", "fld-7"));

    // Adding an unanchored glob (`*.secret`) must protect every folder conservatively.
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::Glob, "*.secret")
        .unwrap();
    let rules_unanchored = engine
        .collect_protected_delete_rules(&root, &sync_dir)
        .unwrap();
    assert!(rules_unanchored.has_unanchored_glob_exclusions);
    assert!(rules_unanchored.blocks_recursive_delete_for("alice/project_alpha", "fld-1"));
}

#[test]
fn test_protected_delete_rules_includes_global_rules_presets_and_boxignore() {
    use crate::ignore::IgnorePresetId;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("BackupRoot");
    fs::create_dir_all(sync_dir.join("projects")).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "BackupRoot",
        SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();
    let engine = make_engine("http://127.0.0.1:9".to_string(), Arc::clone(&store));

    // 1. Anchored global ignore rule blocks overlapping folders only; disabled global rule is ignored.
    let g_anchored = store.add_global_ignore_rule("/archive/keep/").unwrap();
    let g_disabled = store.add_global_ignore_rule("*.disabled").unwrap();
    store
        .set_global_ignore_rule_enabled(g_disabled.id, false)
        .unwrap();
    let rules = engine
        .collect_protected_delete_rules(&root, &sync_dir)
        .unwrap();
    assert!(!rules.has_unanchored_glob_exclusions);
    assert!(rules.blocks_recursive_delete_for("archive", "fld-1"));
    assert!(rules.blocks_recursive_delete_for("archive/keep", "fld-2"));
    assert!(rules.blocks_recursive_delete_for("archive/keep/sub", "fld-3"));
    assert!(!rules.blocks_recursive_delete_for("other/dir", "fld-4"));
    store.remove_global_ignore_rule(g_anchored.id).unwrap();
    store.remove_global_ignore_rule(g_disabled.id).unwrap();

    // 2. Unanchored global ignore rule protects all folders.
    let g_unanchored = store.add_global_ignore_rule("*.secret").unwrap();
    let rules = engine
        .collect_protected_delete_rules(&root, &sync_dir)
        .unwrap();
    assert!(rules.has_unanchored_glob_exclusions);
    assert!(rules.blocks_recursive_delete_for("other/dir", "fld-4"));
    store.remove_global_ignore_rule(g_unanchored.id).unwrap();

    // 3. Enabled global preset protects all folders.
    store
        .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, true)
        .unwrap();
    let rules = engine
        .collect_protected_delete_rules(&root, &sync_dir)
        .unwrap();
    assert!(rules.has_unanchored_glob_exclusions);
    assert!(rules.blocks_recursive_delete_for("other/dir", "fld-4"));
    store
        .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, false)
        .unwrap();

    // 4. Root `.boxignore` anchored vs unanchored patterns.
    fs::write(
        sync_dir.join(BOXIGNORE_FILENAME),
        "# comment\n/docs/private/\n!docs/private/ok.txt\n",
    )
    .unwrap();
    let rules = engine
        .collect_protected_delete_rules(&root, &sync_dir)
        .unwrap();
    assert!(!rules.has_unanchored_glob_exclusions);
    assert!(rules.blocks_recursive_delete_for("docs", "fld-5"));
    assert!(rules.blocks_recursive_delete_for("docs/private", "fld-6"));
    assert!(!rules.blocks_recursive_delete_for("other/dir", "fld-7"));

    fs::write(sync_dir.join(BOXIGNORE_FILENAME), "*.bak\n").unwrap();
    let rules = engine
        .collect_protected_delete_rules(&root, &sync_dir)
        .unwrap();
    assert!(rules.has_unanchored_glob_exclusions);
    assert!(rules.blocks_recursive_delete_for("other/dir", "fld-7"));
    fs::remove_file(sync_dir.join(BOXIGNORE_FILENAME)).unwrap();

    // 5. Subdirectory ancestor `.boxignore` protects descendants of `projects/` while keeping
    //    disjoint folders outside `projects/` unblocked.
    fs::write(
        sync_dir.join("projects").join(BOXIGNORE_FILENAME),
        "*.keep\n",
    )
    .unwrap();
    let rules_proj = engine
        .collect_protected_delete_rules_for_prefix(&root, &sync_dir, "projects/sub")
        .unwrap();
    assert!(rules_proj.blocks_recursive_delete_for("projects/sub", "fld-8"));
    let rules_other = engine
        .collect_protected_delete_rules_for_prefix(&root, &sync_dir, "other/sub")
        .unwrap();
    assert!(!rules_other.blocks_recursive_delete_for("other/sub", "fld-9"));
}

#[tokio::test]
async fn test_execute_remote_deletes_protects_global_preset_boxignore_files_and_folders_and_checks_box_contents(
) {
    use crate::ignore::IgnorePresetId;
    use std::sync::Mutex;

    struct DeleteGuardMockState {
        folders: HashMap<String, (String, String)>, // id -> (parent_id, name)
        files: HashMap<String, (String, String)>,   // id -> (parent_id, name)
        recursive_folder_deletes: Vec<String>,
        deleted_file_ids: Vec<String>,
    }

    impl DeleteGuardMockState {
        fn has_children(&self, fid: &str) -> bool {
            self.files.values().any(|(p, _)| p == fid)
                || self.folders.values().any(|(p, _)| p == fid)
        }

        fn remove_subtree(&mut self, root_fid: &str) {
            let mut dirs = HashSet::new();
            let mut q = VecDeque::from([root_fid.to_string()]);
            while let Some(cur) = q.pop_front() {
                if !dirs.insert(cur.clone()) {
                    continue;
                }
                for (cid, (pid, _)) in &self.folders {
                    if pid == &cur {
                        q.push_back(cid.clone());
                    }
                }
            }
            self.folders.retain(|id, _| !dirs.contains(id));
            self.files.retain(|_, (pid, _)| !dirs.contains(pid));
        }
    }

    struct DeleteGuardResponder {
        state: Arc<Mutex<DeleteGuardMockState>>,
    }

    impl wiremock::Respond for DeleteGuardResponder {
        fn respond(&self, req: &wiremock::Request) -> wiremock::ResponseTemplate {
            let method = req.method.as_str();
            let path = req.url.path();
            let mut st = self.state.lock().unwrap();
            if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
                let fid = path
                    .trim_start_matches("/2.0/folders/")
                    .trim_end_matches("/items");
                if fid != "0" && !st.folders.contains_key(fid) {
                    return wiremock::ResponseTemplate::new(404);
                }
                let mut entries = Vec::new();
                for (id, (pid, name)) in &st.folders {
                    if pid == fid {
                        entries.push(serde_json::json!({
                            "id": id, "type": "folder", "name": name, "etag": "1",
                            "item_status": "active", "parent": { "id": pid }
                        }));
                    }
                }
                for (id, (pid, name)) in &st.files {
                    if pid == fid {
                        entries.push(serde_json::json!({
                            "id": id, "type": "file", "name": name, "size": 10, "etag": "1",
                            "item_status": "active", "parent": { "id": pid }
                        }));
                    }
                }
                return wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "total_count": entries.len(),
                    "offset": 0,
                    "entries": entries
                }));
            }
            if method == "DELETE" && path.starts_with("/2.0/folders/") {
                let fid = path.trim_start_matches("/2.0/folders/");
                let recursive = req
                    .url
                    .query_pairs()
                    .any(|(k, v)| k == "recursive" && v == "true");
                if !st.folders.contains_key(fid) {
                    return wiremock::ResponseTemplate::new(404);
                }
                if !recursive && st.has_children(fid) {
                    return wiremock::ResponseTemplate::new(400).set_body_json(serde_json::json!({
                        "type": "error", "status": 400, "code": "folder_not_empty",
                        "message": "Folder is not empty"
                    }));
                }
                if recursive {
                    st.recursive_folder_deletes.push(fid.to_string());
                }
                st.remove_subtree(fid);
                return wiremock::ResponseTemplate::new(204);
            }
            if method == "DELETE" && path.starts_with("/2.0/files/") {
                let fid = path.trim_start_matches("/2.0/files/");
                if st.files.remove(fid).is_some() {
                    st.deleted_file_ids.push(fid.to_string());
                    return wiremock::ResponseTemplate::new(204);
                }
                return wiremock::ResponseTemplate::new(404);
            }
            wiremock::ResponseTemplate::new(404)
        }
    }

    let server = wiremock::MockServer::start().await;
    let state = Arc::new(Mutex::new(DeleteGuardMockState {
        folders: HashMap::from([
            (
                "fld-proj".to_string(),
                ("0".to_string(), "projects".to_string()),
            ),
            (
                "fld-work".to_string(),
                ("fld-proj".to_string(), "work".to_string()),
            ),
            (
                "fld-pyc".to_string(),
                ("fld-work".to_string(), "__pycache__".to_string()),
            ),
            (
                "fld-clean".to_string(),
                ("0".to_string(), "clean_dir".to_string()),
            ),
        ]),
        files: HashMap::from([
            (
                "f-a".to_string(),
                ("fld-work".to_string(), "a.txt".to_string()),
            ),
            (
                "f-b".to_string(),
                ("fld-work".to_string(), "b.txt".to_string()),
            ),
            (
                "f-c".to_string(),
                ("fld-work".to_string(), "c.txt".to_string()),
            ),
            (
                "f-pyc".to_string(),
                ("fld-work".to_string(), "mod.pyc".to_string()),
            ),
            (
                "f-sec".to_string(),
                ("fld-work".to_string(), "cred.secret".to_string()),
            ),
            (
                "f-keep".to_string(),
                ("fld-work".to_string(), "local.keep".to_string()),
            ),
            (
                "f-in-pyc".to_string(),
                ("fld-pyc".to_string(), "x.bin".to_string()),
            ),
            (
                "f-c1".to_string(),
                ("fld-clean".to_string(), "c1.txt".to_string()),
            ),
            (
                "f-c2".to_string(),
                ("fld-clean".to_string(), "c2.txt".to_string()),
            ),
            (
                "f-c3".to_string(),
                ("fld-clean".to_string(), "c3.txt".to_string()),
            ),
            // Untracked remote-only `.boxnote` inside `clean_dir` (even with 0 user rules!).
            (
                "f-note".to_string(),
                ("fld-clean".to_string(), "notes.boxnote".to_string()),
            ),
        ]),
        recursive_folder_deletes: Vec::new(),
        deleted_file_ids: Vec::new(),
    }));
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(DeleteGuardResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("SyncRoot");
    fs::create_dir_all(sync_dir.join("projects")).unwrap();
    fs::write(
        sync_dir.join("projects").join(BOXIGNORE_FILENAME),
        "*.keep\n",
    )
    .unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "SyncRoot",
        SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();
    store
        .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, true)
        .unwrap();
    store.add_global_ignore_rule("*.secret").unwrap();

    let now = format_utc(Utc::now());
    let seed_tracked = [
        ("fld-work", "fld-proj", ItemType::Folder, "projects/work"),
        (
            "fld-pyc",
            "fld-work",
            ItemType::Folder,
            "projects/work/__pycache__",
        ),
        ("f-a", "fld-work", ItemType::File, "projects/work/a.txt"),
        ("f-b", "fld-work", ItemType::File, "projects/work/b.txt"),
        ("f-c", "fld-work", ItemType::File, "projects/work/c.txt"),
        ("f-pyc", "fld-work", ItemType::File, "projects/work/mod.pyc"),
        (
            "f-sec",
            "fld-work",
            ItemType::File,
            "projects/work/cred.secret",
        ),
        (
            "f-keep",
            "fld-work",
            ItemType::File,
            "projects/work/local.keep",
        ),
        (
            "f-in-pyc",
            "fld-pyc",
            ItemType::File,
            "projects/work/__pycache__/x.bin",
        ),
    ];
    let mut actions = Vec::new();
    for (id, pid, itype, rel) in seed_tracked {
        let name = rel.rsplit('/').next().unwrap().to_string();
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some(pid.to_string()),
                item_type: itype,
                rel_path: rel.to_string(),
                name,
                size: 10,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(100),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            })
            .unwrap();
        actions.push(SyncAction::DeleteRemote {
            box_id: id.to_string(),
            rel_path: rel.to_string(),
            item_type: itype,
            etag: Some("1".to_string()),
        });
    }

    let engine = make_engine(server.uri(), Arc::clone(&store));
    let rep1 = engine
        .execute_plan(&root, &sync_dir, true, 0, actions)
        .await
        .unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            remote_deletes: 3,
            ..
        }
    ));
    {
        let st = state.lock().unwrap();
        assert!(
            st.recursive_folder_deletes.is_empty(),
            "recursive delete must never run when global/preset/.boxignore rules protect subtree"
        );
        // Normal files deleted; ignored files & folders preserved on Box!
        assert!(!st.files.contains_key("f-a"));
        assert!(!st.files.contains_key("f-b"));
        assert!(!st.files.contains_key("f-c"));
        assert!(
            st.files.contains_key("f-pyc"),
            "preset-ignored file must survive on Box"
        );
        assert!(
            st.files.contains_key("f-sec"),
            "global-ignored file must survive on Box"
        );
        assert!(
            st.files.contains_key("f-keep"),
            "ancestor .boxignore file must survive on Box"
        );
        assert!(
            st.files.contains_key("f-in-pyc"),
            "file inside preset-ignored folder must survive"
        );
        assert!(
            st.folders.contains_key("fld-pyc"),
            "preset-ignored folder must survive on Box"
        );
        assert!(
            st.folders.contains_key("fld-work"),
            "enclosing parent folder must survive on Box"
        );
    }
    assert!(store
        .list_tracked_items_for_root(root.id)
        .unwrap()
        .is_empty());

    // Part 2: Remove ALL global rules, presets, and `.boxignore`. Even with zero user rules,
    // Box content verification before recursive fast path must detect untracked `notes.boxnote`
    // inside `clean_dir` and fall back to per-item deletes so `notes.boxnote` and `clean_dir` survive!
    store
        .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, false)
        .unwrap();
    store
        .remove_global_ignore_rule_by_pattern("*.secret")
        .unwrap();
    fs::remove_file(sync_dir.join("projects").join(BOXIGNORE_FILENAME)).unwrap();

    let clean_seed = [
        ("fld-clean", "0", ItemType::Folder, "clean_dir"),
        ("f-c1", "fld-clean", ItemType::File, "clean_dir/c1.txt"),
        ("f-c2", "fld-clean", ItemType::File, "clean_dir/c2.txt"),
        ("f-c3", "fld-clean", ItemType::File, "clean_dir/c3.txt"),
    ];
    let mut clean_actions = Vec::new();
    for (id, pid, itype, rel) in clean_seed {
        let name = rel.rsplit('/').next().unwrap().to_string();
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some(pid.to_string()),
                item_type: itype,
                rel_path: rel.to_string(),
                name,
                size: 10,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(100),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            })
            .unwrap();
        clean_actions.push(SyncAction::DeleteRemote {
            box_id: id.to_string(),
            rel_path: rel.to_string(),
            item_type: itype,
            etag: Some("1".to_string()),
        });
    }

    let rep2 = engine
        .execute_plan(&root, &sync_dir, true, 0, clean_actions)
        .await
        .unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            remote_deletes: 3,
            ..
        }
    ));
    {
        let st = state.lock().unwrap();
        assert!(
            st.recursive_folder_deletes.is_empty(),
            "Box content check must refuse recursive=true when untracked .boxnote exists on Box"
        );
        assert!(!st.files.contains_key("f-c1"));
        assert!(!st.files.contains_key("f-c2"));
        assert!(!st.files.contains_key("f-c3"));
        assert!(
            st.files.contains_key("f-note"),
            "untracked .boxnote must survive on Box"
        );
        assert!(
            st.folders.contains_key("fld-clean"),
            "non-empty clean_dir must survive on Box"
        );
    }
    assert!(store
        .list_tracked_items_for_root(root.id)
        .unwrap()
        .is_empty());
}
