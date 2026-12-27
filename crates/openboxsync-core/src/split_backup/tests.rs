use super::*;
use crate::auth::{AuthError, AuthProvider};
use crate::box_api::BoxApiConfig;
use crate::db::{NewSyncRoot, SyncMode};
use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tempfile::TempDir;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct StaticSplitAuth;

#[async_trait]
impl AuthProvider for StaticSplitAuth {
    fn provider_name(&self) -> &'static str {
        "static-split-test"
    }

    async fn is_authenticated(&self) -> bool {
        true
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("tok".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("tok".to_string())
    }
}

#[derive(Clone)]
struct MockItem {
    id: String,
    item_type: String,
    name: String,
    parent_id: String,
    bytes: Vec<u8>,
    etag: u32,
    trashed: bool,
}

struct MockBoxState {
    next_id: usize,
    items: HashMap<String, MockItem>,
    max_upload_bytes: Option<usize>,
    force_200_on_range: bool,
    events: Vec<String>,
    part_content_downloads: usize,
}

impl MockBoxState {
    fn new() -> Self {
        let mut items = HashMap::new();
        items.insert(
            "0".to_string(),
            MockItem {
                id: "0".to_string(),
                item_type: "folder".to_string(),
                name: "All Files".to_string(),
                parent_id: String::new(),
                bytes: Vec::new(),
                etag: 0,
                trashed: false,
            },
        );
        Self {
            next_id: 1,
            items,
            max_upload_bytes: None,
            force_200_on_range: false,
            events: Vec::new(),
            part_content_downloads: 0,
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        let id = format!("{prefix}-{}", self.next_id);
        self.next_id += 1;
        id
    }

    fn active_children(&self, parent_id: &str) -> Vec<&MockItem> {
        let mut out: Vec<&MockItem> = self
            .items
            .values()
            .filter(|it| !it.trashed && it.parent_id == parent_id)
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    fn entry_json(item: &MockItem) -> serde_json::Value {
        if item.item_type == "folder" {
            serde_json::json!({
                "id": item.id,
                "type": "folder",
                "name": item.name,
                "etag": item.etag.to_string(),
                "parent": { "id": item.parent_id, "type": "folder" },
                "item_status": if item.trashed { "trashed" } else { "active" }
            })
        } else {
            let sha1 = hex::encode(FastSha1::digest(&item.bytes).as_ref());
            serde_json::json!({
                "id": item.id,
                "type": "file",
                "name": item.name,
                "size": item.bytes.len(),
                "sha1": sha1,
                "etag": item.etag.to_string(),
                "parent": { "id": item.parent_id, "type": "folder" },
                "modified_at": "2026-06-15T12:00:00Z",
                "item_status": if item.trashed { "trashed" } else { "active" }
            })
        }
    }
}

fn parse_multipart_upload(req: &Request) -> (serde_json::Value, Vec<u8>) {
    let ct = req
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .expect("missing content-type");
    let boundary = ct
        .split("boundary=")
        .nth(1)
        .expect("missing boundary")
        .trim()
        .trim_matches('"');
    let delim = format!("--{boundary}").into_bytes();
    let body = req.body.as_slice();
    let mut positions = Vec::new();
    let mut i = 0usize;
    while i + delim.len() <= body.len() {
        if &body[i..i + delim.len()] == delim.as_slice() {
            positions.push(i);
            i += delim.len();
        } else {
            i += 1;
        }
    }
    let mut attrs: Option<serde_json::Value> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    for w in positions.windows(2) {
        let start = w[0] + delim.len();
        let end = w[1];
        let part = &body[start..end];
        let part = part.strip_prefix(b"\r\n").unwrap_or(part);
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);
        let Some(hdr_end) = part.windows(4).position(|x| x == b"\r\n\r\n") else {
            continue;
        };
        let hdrs = String::from_utf8_lossy(&part[..hdr_end]);
        let payload = &part[hdr_end + 4..];
        if hdrs.contains("name=\"attributes\"") {
            attrs = Some(serde_json::from_slice(payload).expect("valid attributes JSON"));
        } else if hdrs.contains("name=\"file\"") {
            file_bytes = Some(payload.to_vec());
        }
    }
    (
        attrs.expect("attributes part"),
        file_bytes.expect("file part"),
    )
}

struct StatefulBoxResponder {
    state: Arc<Mutex<MockBoxState>>,
}

impl Respond for StatefulBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let p = req.url.path();
        let mut st = self.state.lock().unwrap();

        // Create folder: POST /2.0/folders
        if method == "POST" && p == "/2.0/folders" {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let name = body["name"].as_str().unwrap().to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap().to_string();
            if let Some(existing) = st
                .active_children(&parent_id)
                .into_iter()
                .find(|it| it.name.eq_ignore_ascii_case(&name))
            {
                return ResponseTemplate::new(409).set_body_json(serde_json::json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item with the same name already exists",
                    "context_info": {
                        "conflicts": [{
                            "type": existing.item_type,
                            "id": existing.id,
                            "name": existing.name
                        }]
                    }
                }));
            }
            let id = st.alloc_id("dir");
            let item = MockItem {
                id: id.clone(),
                item_type: "folder".to_string(),
                name: name.clone(),
                parent_id,
                bytes: Vec::new(),
                etag: 0,
                trashed: false,
            };
            let json = MockBoxState::entry_json(&item);
            st.items.insert(id, item);
            st.events.push(format!("create_folder:{name}"));
            return ResponseTemplate::new(201).set_body_json(json);
        }

        // List folder items: GET /2.0/folders/{id}/items
        if method == "GET" && p.starts_with("/2.0/folders/") && p.ends_with("/items") {
            let fid = p
                .trim_start_matches("/2.0/folders/")
                .trim_end_matches("/items");
            if st.items.get(fid).is_none_or(|f| f.trashed) {
                return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "not found"
                }));
            }
            let entries: Vec<serde_json::Value> = st
                .active_children(fid)
                .into_iter()
                .map(MockBoxState::entry_json)
                .collect();
            return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": entries.len(),
                "entries": entries
            }));
        }

        // Get folder info: GET /2.0/folders/{id}
        if method == "GET" && p.starts_with("/2.0/folders/") {
            let fid = p.trim_start_matches("/2.0/folders/");
            return match st.items.get(fid) {
                Some(item) if !item.trashed && item.item_type == "folder" => {
                    ResponseTemplate::new(200).set_body_json(MockBoxState::entry_json(item))
                }
                _ => ResponseTemplate::new(404).set_body_json(serde_json::json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "not found"
                })),
            };
        }

        // Upload new file: POST /api/2.0/files/content
        if method == "POST" && p == "/api/2.0/files/content" {
            let (attrs, bytes) = parse_multipart_upload(req);
            let name = attrs["name"].as_str().unwrap().to_string();
            let parent_id = attrs["parent"]["id"].as_str().unwrap().to_string();
            if let Some(limit) = st.max_upload_bytes {
                if bytes.len() > limit {
                    st.events.push(format!("reject_413:{name}:{}", bytes.len()));
                    return ResponseTemplate::new(413).set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 413,
                        "code": "file_size_limit_exceeded",
                        "message": "File size exceeds shared folder owner limit"
                    }));
                }
            }
            if let Some(existing) = st
                .active_children(&parent_id)
                .into_iter()
                .find(|it| it.name.eq_ignore_ascii_case(&name))
            {
                return ResponseTemplate::new(409).set_body_json(serde_json::json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item already exists",
                    "context_info": {
                        "conflicts": [{
                            "type": existing.item_type,
                            "id": existing.id,
                            "name": existing.name
                        }]
                    }
                }));
            }
            let id = st.alloc_id("file");
            let item = MockItem {
                id: id.clone(),
                item_type: "file".to_string(),
                name: name.clone(),
                parent_id,
                bytes,
                etag: 0,
                trashed: false,
            };
            let json = MockBoxState::entry_json(&item);
            st.items.insert(id, item);
            st.events.push(format!("upload_new:{name}"));
            return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "entries": [json]
            }));
        }

        // Upload file version: POST /api/2.0/files/{id}/content
        if method == "POST" && p.starts_with("/api/2.0/files/") && p.ends_with("/content") {
            let fid = p
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/content");
            let (attrs, bytes) = parse_multipart_upload(req);
            let name = attrs["name"].as_str().unwrap_or("").to_string();
            if let Some(limit) = st.max_upload_bytes {
                if bytes.len() > limit {
                    st.events.push(format!("reject_413:{name}:{}", bytes.len()));
                    return ResponseTemplate::new(413).set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 413,
                        "code": "file_size_limit_exceeded",
                        "message": "File size exceeds shared folder owner limit"
                    }));
                }
            }
            let Some(item) = st.items.get_mut(fid) else {
                return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "not found"
                }));
            };
            if item.trashed {
                return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "trashed"
                }));
            }
            item.bytes = bytes;
            item.etag += 1;
            if !name.is_empty() {
                item.name = name.clone();
            }
            let nm = item.name.clone();
            let json = MockBoxState::entry_json(item);
            st.events.push(format!("upload_ver:{nm}"));
            return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "entries": [json]
            }));
        }

        // Delete file: DELETE /2.0/files/{id}
        if method == "DELETE" && p.starts_with("/2.0/files/") {
            let fid = p.trim_start_matches("/2.0/files/");
            let Some(item) = st.items.get_mut(fid) else {
                return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "not found"
                }));
            };
            let nm = item.name.clone();
            item.trashed = true;
            st.events.push(format!("delete_file:{nm}"));
            return ResponseTemplate::new(204);
        }

        // Download file content: GET /2.0/files/{id}/content
        if method == "GET" && p.starts_with("/2.0/files/") && p.ends_with("/content") {
            let fid = p
                .trim_start_matches("/2.0/files/")
                .trim_end_matches("/content");
            let Some(item) = st.items.get(fid).cloned() else {
                return ResponseTemplate::new(404);
            };
            if item.trashed {
                return ResponseTemplate::new(404);
            }
            if is_split_part_filename(&item.name) {
                st.part_content_downloads += 1;
            }
            if !st.force_200_on_range {
                if let Some(range_hdr) = req.headers.get("range").and_then(|v| v.to_str().ok()) {
                    if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                        let parts: Vec<&str> = spec.split('-').collect();
                        let start: usize = parts[0].parse().unwrap_or(0);
                        let end_incl: usize = if parts.len() > 1 && !parts[1].is_empty() {
                            parts[1]
                                .parse()
                                .unwrap_or(item.bytes.len().saturating_sub(1))
                        } else {
                            item.bytes.len().saturating_sub(1)
                        };
                        if start >= item.bytes.len() {
                            return ResponseTemplate::new(416);
                        }
                        let clamped_end = end_incl.min(item.bytes.len() - 1);
                        let slice = item.bytes[start..=clamped_end].to_vec();
                        return ResponseTemplate::new(206)
                            .insert_header(
                                "content-range",
                                format!("bytes {start}-{clamped_end}/{}", item.bytes.len())
                                    .as_str(),
                            )
                            .set_body_bytes(slice);
                    }
                }
            }
            return ResponseTemplate::new(200).set_body_bytes(item.bytes);
        }

        ResponseTemplate::new(404)
    }
}

async fn start_stateful_mock_box() -> (MockServer, Arc<Mutex<MockBoxState>>, BoxApiClient) {
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(MockBoxState::new()));
    Mock::given(any())
        .respond_with(StatefulBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;
    let client = BoxApiClient::new(
        Arc::new(StaticSplitAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 1,
            base_retry_delay: Duration::from_millis(2),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    (server, state, client)
}

fn make_backup_store_and_root(tmp: &TempDir) -> (Arc<StateStore>, i64) {
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Backup".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-split-unit".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    (store, root.id)
}

#[test]
fn test_effective_split_part_size_across_plans_overrides_clamping_and_part_limits() {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    // 250 MB Personal Free cap -> 50% = 125 MB -> aligned down to whole MiB (>= 64 MiB).
    let p_250mb = effective_split_part_size(250_000_000, 10 * GIB, None).unwrap();
    assert_eq!(p_250mb, 119 * MIB);
    assert!(p_250mb * 2 <= 250_000_000);

    // 5 GiB Business cap -> 2.5 GiB (2560 MiB).
    assert_eq!(
        effective_split_part_size(5 * GIB, 80 * GIB, None).unwrap(),
        2560 * MIB
    );

    // 15 GiB Business Plus cap -> 7.5 GiB (7680 MiB).
    assert_eq!(
        effective_split_part_size(15 * GIB, 80 * GIB, None).unwrap(),
        7680 * MIB
    );

    // 50 GiB Enterprise cap -> 25 GiB.
    assert_eq!(
        effective_split_part_size(50 * GIB, 150 * GIB, None).unwrap(),
        25 * GIB
    );

    // 150 GiB Enterprise Plus cap -> capped at 25 GiB default upper bound!
    assert_eq!(
        effective_split_part_size(150 * GIB, 500 * GIB, None).unwrap(),
        DEFAULT_MAX_SPLIT_PART_SIZE_BYTES
    );

    // Custom override <= 80% is honored verbatim.
    assert_eq!(
        effective_split_part_size(50 * GIB, 150 * GIB, Some(10 * GIB)).unwrap(),
        10 * GIB
    );

    // Custom override > 80% is strictly clamped to 80% of cap.
    assert_eq!(
        effective_split_part_size(50 * GIB, 150 * GIB, Some(49 * GIB)).unwrap(),
        40 * GIB
    );

    // Zero override rejected.
    assert!(matches!(
        effective_split_part_size(50 * GIB, 150 * GIB, Some(0)),
        Err(SplitBackupError::InvalidPartSize(_))
    ));

    // File requiring > MAX_SPLIT_PARTS at adaptive default auto-bumps up to 80% ceiling.
    let tiny_cap = 1000u64;
    let bumped = effective_split_part_size(tiny_cap, 7_000_000, None).unwrap();
    assert_eq!(bumped, 700);
    assert!(7_000_000u64.div_ceil(bumped) <= MAX_SPLIT_PARTS as u64);

    // File exceeding 80% ceiling * MAX_SPLIT_PARTS fails cleanly.
    assert!(matches!(
        effective_split_part_size(tiny_cap, 9_000_000, None),
        Err(SplitBackupError::InvalidPartSize(_))
    ));

    // Long filename truncation strictly fits Box's 255 UTF-8 char limit.
    let long_name = format!("{}.tar.zst", "α".repeat(250));
    let split_name = split_folder_name_for(&long_name);
    assert!(split_name.chars().count() <= 255);
    assert!(is_split_backup_folder_name(&split_name));

    // Manifest path-traversal validation.
    assert!(validate_manifest_original_name("../evil.bin").is_err());
    assert!(validate_manifest_original_name("a/b.bin").is_err());
    assert!(validate_manifest_original_name(".").is_err());
    assert!(validate_manifest_original_name("..").is_err());
    assert!(validate_manifest_original_name("").is_err());
    assert!(validate_manifest_original_name("ok\0bad").is_err());
    assert!(validate_manifest_original_name("BETSE_sim.zip").is_ok());
}

#[tokio::test]
async fn test_upload_split_backup_fresh_incremental_edit_shrink_and_rename() {
    let (_server, state, client) = start_stateful_mock_box().await;
    let tmp = TempDir::new().unwrap();
    let (store, root_id) = make_backup_store_and_root(&tmp);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    // 4-part file (4 * 1024 = 4096 bytes, part_size = 1024 via override).
    let mut payload: Vec<u8> = (0..4096usize).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    let file_path = data_dir.join("sim.zip");
    fs::write(&file_path, &payload).unwrap();

    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: 1024 * 1024,
        ..TransferConfig::default()
    };

    // 1. Fresh upload: parts uploaded in order, RESTORE.txt next, MANIFEST.json LAST.
    let out1 = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "data/sim.zip",
            parent_folder_id: "0",
            effective_box_name: "sim.zip",
            original_name: "sim.zip",
            local_path: &file_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(1024),
            },
            effective_max_upload_size: Some(2048),
            content_modified_at: Some("2026-06-15T12:00:00Z"),
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    let split_folder_id = match out1 {
        SplitBackupUploadOutcome::Committed {
            tracked,
            activity,
            split_folder_box_id,
            part_size,
            total_parts,
            parts_uploaded,
            parts_reused,
        } => {
            assert_eq!(tracked.item_type, ItemType::File);
            assert_eq!(tracked.box_id, split_folder_box_id);
            assert_eq!(tracked.size, 4096);
            assert!(tracked.sha1.is_some());
            assert!(activity.message.contains("4 parts"));
            assert_eq!(part_size, 1024);
            assert_eq!(total_parts, 4);
            assert_eq!(parts_uploaded, 4);
            assert_eq!(parts_reused, 0);
            split_folder_box_id
        }
        other => panic!("expected Committed, got {other:?}"),
    };
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.events,
            vec![
                "create_folder:sim.zip.openboxsync-split",
                "upload_new:part_0001.bin",
                "upload_new:part_0002.bin",
                "upload_new:part_0003.bin",
                "upload_new:part_0004.bin",
                "upload_new:RESTORE.txt",
                "upload_new:MANIFEST.json",
            ]
        );
    }

    // 2. 1-byte edit in part 2 -> parts 1, 3, 4 reused (0 B uploaded!), ONLY part 2 uploaded!
    payload[1500] ^= 0xFF;
    fs::write(&file_path, &payload).unwrap();
    state.lock().unwrap().events.clear();
    let out2 = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "data/sim.zip",
            parent_folder_id: "0",
            effective_box_name: "sim.zip",
            original_name: "sim.zip",
            local_path: &file_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(1024),
            },
            effective_max_upload_size: Some(2048),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    match out2 {
        SplitBackupUploadOutcome::Committed {
            total_parts,
            parts_uploaded,
            parts_reused,
            ..
        } => {
            assert_eq!(total_parts, 4);
            assert_eq!(parts_uploaded, 1);
            assert_eq!(parts_reused, 3);
        }
        other => panic!("expected Committed, got {other:?}"),
    }
    assert_eq!(
        state.lock().unwrap().events,
        vec![
            "upload_ver:part_0002.bin",
            "upload_ver:RESTORE.txt",
            "upload_ver:MANIFEST.json",
        ]
    );

    // 3. Shrink file from 4 parts to 2 parts (part 1 unchanged, part 2 modified) ->
    //    obsolete `part_0003.bin` and `part_0004.bin` deleted STRICTLY AFTER MANIFEST.json!
    let shrunk = &payload[..1800];
    fs::write(&file_path, shrunk).unwrap();
    state.lock().unwrap().events.clear();
    let out3 = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "data/sim.zip",
            parent_folder_id: "0",
            effective_box_name: "sim.zip",
            original_name: "sim.zip",
            local_path: &file_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(1024),
            },
            effective_max_upload_size: Some(2048),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    match out3 {
        SplitBackupUploadOutcome::Committed {
            total_parts,
            parts_uploaded,
            parts_reused,
            ..
        } => {
            assert_eq!(total_parts, 2);
            assert_eq!(parts_uploaded, 1);
            assert_eq!(parts_reused, 1);
        }
        other => panic!("expected Committed, got {other:?}"),
    }
    {
        let st = state.lock().unwrap();
        let manifest_pos = st
            .events
            .iter()
            .position(|e| e == "upload_ver:MANIFEST.json")
            .unwrap();
        let del3_pos = st
            .events
            .iter()
            .position(|e| e == "delete_file:part_0003.bin")
            .unwrap();
        let del4_pos = st
            .events
            .iter()
            .position(|e| e == "delete_file:part_0004.bin")
            .unwrap();
        assert!(del3_pos > manifest_pos && del4_pos > manifest_pos);
    }

    // 4. Rename updates MANIFEST.json + RESTORE.txt and migrates SQLite row cleanly.
    update_split_backup_manifest_after_rename(
        &client,
        store.as_ref(),
        &split_folder_id,
        "data/sim_v2.zip",
        "0",
        "sim_v2.zip.openboxsync-split",
        "sim_v2.zip",
    )
    .await
    .unwrap();
    assert!(store
        .get_split_backup_by_rel_path(root_id, "data/sim.zip")
        .unwrap()
        .is_none());
    let renamed_rec = store
        .get_split_backup_by_rel_path(root_id, "data/sim_v2.zip")
        .unwrap()
        .unwrap();
    assert_eq!(
        renamed_rec.split_folder_name,
        "sim_v2.zip.openboxsync-split"
    );

    // 5. Standalone Box restore verifies the renamed split backup restores byte-for-byte!
    let restored_path = tmp.path().join("out/sim_v2.zip");
    let rep = restore_split_backup(
        Some(&client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id,
            },
            output_path: Some(restored_path.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(rep.original_name, "sim_v2.zip");
    assert!(rep.verified_ok);
    assert_eq!(rep.bytes_restored, shrunk.len() as u64);
    assert_eq!(fs::read(&restored_path).unwrap(), shrunk);
}

#[tokio::test]
async fn test_upload_split_backup_yield_crash_resume_413_stepdown_and_collision_guard() {
    let (_server, state, client) = start_stateful_mock_box().await;
    let tmp = TempDir::new().unwrap();
    let (store, root_id) = make_backup_store_and_root(&tmp);
    let dir = tmp.path().join("work");
    fs::create_dir_all(&dir).unwrap();

    let payload: Vec<u8> = (0..4096usize)
        .map(|i| ((i * 37 + 11) % 251) as u8)
        .collect();
    let file_path = dir.join("dataset.tar");
    fs::write(&file_path, &payload).unwrap();
    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: 1024 * 1024,
        ..TransferConfig::default()
    };

    // 1. Local sibling collision guard (case-insensitive) -> NameConflict with 0 Box calls!
    let colliding_local = dir.join("DATASET.TAR.OPENBOXSYNC-SPLIT");
    fs::write(&colliding_local, b"user-file").unwrap();
    let conflict = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "work/dataset.tar",
            parent_folder_id: "0",
            effective_box_name: "dataset.tar",
            original_name: "dataset.tar",
            local_path: &file_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(1024),
            },
            effective_max_upload_size: Some(2048),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    assert!(matches!(
        conflict,
        SplitBackupUploadOutcome::NameConflict { .. }
    ));
    assert!(state.lock().unwrap().events.is_empty());
    fs::remove_file(&colliding_local).unwrap();

    // 2. Cooperative yield after part 1 -> checkpoints SQLite `Uploading` and resumes cleanly!
    let should_yield = Arc::new(AtomicBool::new(true));
    let should_yield_c = Arc::clone(&should_yield);
    let probe = BackupYieldProbe::new(move || should_yield_c.load(Ordering::SeqCst));
    let yielded = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "work/dataset.tar",
            parent_folder_id: "0",
            effective_box_name: "dataset.tar",
            original_name: "dataset.tar",
            local_path: &file_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(1024),
            },
            effective_max_upload_size: Some(2048),
            content_modified_at: None,
            cancel: None,
            yield_probe: Some(&probe),
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    assert!(matches!(
        yielded,
        SplitBackupUploadOutcome::YieldedBetweenParts {
            completed_parts: 1,
            total_parts: 4
        }
    ));
    assert!(probe.did_yield());
    let partial_rec = store
        .get_split_backup_by_rel_path(root_id, "work/dataset.tar")
        .unwrap()
        .unwrap();
    assert_eq!(partial_rec.state, SplitBackupState::Uploading);
    assert_eq!(partial_rec.parts.len(), 1);

    // Resume after yield/crash -> skips part 1, uploads parts 2..4, verifies & commits!
    state.lock().unwrap().events.clear();
    let resumed = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "work/dataset.tar",
            parent_folder_id: "0",
            effective_box_name: "dataset.tar",
            original_name: "dataset.tar",
            local_path: &file_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(1024),
            },
            effective_max_upload_size: Some(2048),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    match resumed {
        SplitBackupUploadOutcome::Committed {
            total_parts,
            parts_uploaded,
            parts_reused,
            ..
        } => {
            assert_eq!(total_parts, 4);
            assert_eq!(parts_uploaded, 3);
            assert_eq!(parts_reused, 1);
        }
        other => panic!("expected Committed after resume, got {other:?}"),
    }
    assert_eq!(
        state.lock().unwrap().events,
        vec![
            "upload_new:part_0002.bin",
            "upload_new:part_0003.bin",
            "upload_new:part_0004.bin",
            "upload_new:RESTORE.txt",
            "upload_new:MANIFEST.json",
        ]
    );

    // 3. Tighter shared-folder owner 413 step-down: account thinks cap is 16384 (initial
    //    part_size = 8192), shared folder owner enforces 2048 -> steps down 8192 -> 4096 -> 2048!
    let big_payload: Vec<u8> = (0..8192usize).map(|i| ((i * 23 + 9) % 251) as u8).collect();
    let step_file = dir.join("shared_owner.bin");
    fs::write(&step_file, &big_payload).unwrap();
    {
        let mut st = state.lock().unwrap();
        st.max_upload_bytes = Some(2048);
        st.events.clear();
    }
    let stepped = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "work/shared_owner.bin",
            parent_folder_id: "0",
            effective_box_name: "shared_owner.bin",
            original_name: "shared_owner.bin",
            local_path: &step_file,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
            effective_max_upload_size: Some(16384),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    match stepped {
        SplitBackupUploadOutcome::Committed {
            part_size,
            total_parts,
            ..
        } => {
            assert_eq!(part_size, 2048);
            assert_eq!(total_parts, 4);
        }
        other => panic!("expected Committed after 413 step-down, got {other:?}"),
    }
    {
        let st = state.lock().unwrap();
        assert!(st
            .events
            .iter()
            .any(|e| e == "reject_413:part_0001.bin:8192"));
        assert!(st
            .events
            .iter()
            .any(|e| e == "reject_413:part_0001.bin:4096"));
    }

    // 4. Exhausting step-downs (owner cap smaller than even MAX_SPLIT_PARTS allows) returns 413!
    let huge_payload = vec![0xCDu8; 25_000];
    let impossible_file = dir.join("too_tight.bin");
    fs::write(&impossible_file, &huge_payload).unwrap();
    {
        let mut st = state.lock().unwrap();
        st.max_upload_bytes = Some(1);
        st.events.clear();
    }
    let err = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "work/too_tight.bin",
            parent_folder_id: "0",
            effective_box_name: "too_tight.bin",
            original_name: "too_tight.bin",
            local_path: &impossible_file,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(8192),
            },
            effective_max_upload_size: Some(16384),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        SplitBackupError::Api(BoxApiError::FileSizeLimitExceeded { .. })
    ));

    // 5. Box 409 conflict: non-split folder returns NameConflict; empty/split-only folder is adopted!
    {
        let mut st = state.lock().unwrap();
        st.max_upload_bytes = None;
        let user_dir_id = st.alloc_id("dir");
        st.items.insert(
            user_dir_id.clone(),
            MockItem {
                id: user_dir_id.clone(),
                item_type: "folder".to_string(),
                name: "busy.bin.openboxsync-split".to_string(),
                parent_id: "0".to_string(),
                bytes: Vec::new(),
                etag: 0,
                trashed: false,
            },
        );
        let user_file_id = st.alloc_id("file");
        st.items.insert(
            user_file_id.clone(),
            MockItem {
                id: user_file_id,
                item_type: "file".to_string(),
                name: "important_notes.txt".to_string(),
                parent_id: user_dir_id,
                bytes: b"do-not-touch".to_vec(),
                etag: 0,
                trashed: false,
            },
        );
        let orphan_dir_id = st.alloc_id("dir");
        st.items.insert(
            orphan_dir_id.clone(),
            MockItem {
                id: orphan_dir_id,
                item_type: "folder".to_string(),
                name: "adoptable.bin.openboxsync-split".to_string(),
                parent_id: "0".to_string(),
                bytes: Vec::new(),
                etag: 0,
                trashed: false,
            },
        );
    }
    let busy_path = dir.join("busy.bin");
    fs::write(&busy_path, &payload).unwrap();
    let box_conflict = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "work/busy.bin",
            parent_folder_id: "0",
            effective_box_name: "busy.bin",
            original_name: "busy.bin",
            local_path: &busy_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(2048),
            },
            effective_max_upload_size: Some(4096),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    assert!(matches!(
        box_conflict,
        SplitBackupUploadOutcome::NameConflict { .. }
    ));

    let adopt_path = dir.join("adoptable.bin");
    fs::write(&adopt_path, &payload).unwrap();
    let adopted = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "work/adoptable.bin",
            parent_folder_id: "0",
            effective_box_name: "adoptable.bin",
            original_name: "adoptable.bin",
            local_path: &adopt_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(2048),
            },
            effective_max_upload_size: Some(4096),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &transfer_cfg,
    )
    .await
    .unwrap();
    assert!(matches!(
        adopted,
        SplitBackupUploadOutcome::Committed { .. }
    ));
}

#[tokio::test]
async fn test_restore_split_backup_local_and_box_verify_only_corruption_and_traversal() {
    let (_server, state, client) = start_stateful_mock_box().await;
    let tmp = TempDir::new().unwrap();
    let (store, root_id) = make_backup_store_and_root(&tmp);

    let payload: Vec<u8> = (0..5000usize)
        .map(|i| ((i * 41 + 19) % 251) as u8)
        .collect();
    let src_file = tmp.path().join("model.ckpt");
    fs::write(&src_file, &payload).unwrap();

    let out = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "model.ckpt",
            parent_folder_id: "0",
            effective_box_name: "model.ckpt",
            original_name: "model.ckpt",
            local_path: &src_file,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(2000),
            },
            effective_max_upload_size: Some(4000),
            content_modified_at: Some("2025-11-10T09:30:00Z"),
            cancel: None,
            yield_probe: None,
        },
        &TransferConfig {
            chunked_threshold_bytes: 1024 * 1024,
            ..TransferConfig::default()
        },
    )
    .await
    .unwrap();
    let split_folder_id = match out {
        SplitBackupUploadOutcome::Committed {
            split_folder_box_id,
            ..
        } => split_folder_box_id,
        other => panic!("expected Committed, got {other:?}"),
    };

    // 1. Box `--verify-only` without `--output`: downloads 0 B of part content!
    state.lock().unwrap().part_content_downloads = 0;
    let box_verify = restore_split_backup(
        Some(&client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id.clone(),
            },
            output_path: None,
            verify_only: true,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(box_verify.verified_ok);
    assert_eq!(box_verify.part_count, 3);
    assert_eq!(state.lock().unwrap().part_content_downloads, 0);

    // 2. Box full restore into directory (auto-appends `original_name`), preserves mtime.
    let restore_dir = tmp.path().join("restored_box");
    fs::create_dir_all(&restore_dir).unwrap();
    let box_restored = restore_split_backup(
        Some(&client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id.clone(),
            },
            output_path: Some(restore_dir.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    let out_file = restore_dir.join("model.ckpt");
    assert!(box_restored.verified_ok);
    assert_eq!(box_restored.bytes_restored, 5000);
    assert_eq!(fs::read(&out_file).unwrap(), payload);

    // 3. Box `--verify-only` WITH `--output`: verifies existing file with 0 part downloads!
    state.lock().unwrap().part_content_downloads = 0;
    let box_verify_out = restore_split_backup(
        Some(&client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id.clone(),
            },
            output_path: Some(out_file.clone()),
            verify_only: true,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(box_verify_out.verified_ok);
    assert!(box_verify_out.skipped_already_verified);
    assert_eq!(state.lock().unwrap().part_content_downloads, 0);

    // 4. Local directory export -> full restore, verify-only, corrupted part rejection, traversal rejection.
    let local_split_dir = tmp.path().join("model.ckpt.openboxsync-split");
    fs::create_dir_all(&local_split_dir).unwrap();
    {
        let st = state.lock().unwrap();
        for item in st.active_children(&split_folder_id) {
            fs::write(local_split_dir.join(&item.name), &item.bytes).unwrap();
        }
    }

    // Local verify-only without output.
    let local_v = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
            output_path: None,
            verify_only: true,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(local_v.verified_ok);

    // Local full restore + idempotent skip on re-run.
    let local_out = tmp.path().join("local_restored.ckpt");
    let local_r1 = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
            output_path: Some(local_out.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(local_r1.bytes_restored, 5000);
    assert_eq!(fs::read(&local_out).unwrap(), payload);

    let local_r2 = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
            output_path: Some(local_out.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(local_r2.skipped_already_verified);
    assert_eq!(local_r2.bytes_restored, 0);

    // Corrupted part SHA-256 rejected and `.boxpart` cleaned up!
    let p2_path = local_split_dir.join("part_0002.bin");
    let mut bad_p2 = fs::read(&p2_path).unwrap();
    bad_p2[0] ^= 0x55;
    fs::write(&p2_path, &bad_p2).unwrap();
    let corrupt_out = tmp.path().join("corrupt_target.ckpt");
    let corrupt_err = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
            output_path: Some(corrupt_out.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(corrupt_err, SplitBackupError::ChecksumMismatch(_)));
    assert!(!corrupt_out.exists());
    assert!(!boxpart_path_for(&corrupt_out).exists());

    // Also corrupt part on Box -> Box restore rejects and deletes `.boxpart`!
    {
        let mut st = state.lock().unwrap();
        for item in st.items.values_mut() {
            if item.parent_id == split_folder_id && item.name == "part_0002.bin" {
                item.bytes[0] ^= 0x55;
            }
        }
        st.force_200_on_range = true;
    }
    let box_corrupt_out = tmp.path().join("box_corrupt.ckpt");
    let box_corrupt_err = restore_split_backup(
        Some(&client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id,
            },
            output_path: Some(box_corrupt_out.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        box_corrupt_err,
        SplitBackupError::ChecksumMismatch(_)
    ));
    assert!(!box_corrupt_out.exists());
    assert!(!boxpart_path_for(&box_corrupt_out).exists());

    // Path-traversal manifest rejected cleanly!
    let manifest_path = local_split_dir.join(SPLIT_BACKUP_MANIFEST_NAME);
    let mut bad_manifest: SplitBackupManifest =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    bad_manifest.original_name = "../pwned.bin".to_string();
    fs::write(&manifest_path, serde_json::to_vec(&bad_manifest).unwrap()).unwrap();
    let trav_err = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir),
            output_path: Some(tmp.path().join("safe_dir")),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(trav_err, SplitBackupError::InvalidManifest(_)));
}

#[tokio::test]
async fn test_upload_split_backup_with_mapped_effective_box_name_and_namemap_composition() {
    let (_server, _state, client) = start_stateful_mock_box().await;
    let tmp = TempDir::new().unwrap();
    let (store, root_id) = make_backup_store_and_root(&tmp);

    // 1. Validate that SplitBackupManifest and RESTORE.txt accept valid Linux original names
    //    with trailing spaces, newlines, and backslashes while sanitizing RESTORE.txt control chars.
    for special in [
        "big archive.tar ",
        "An epilepsy mutation channel\nexcitability.tar",
        "snap-foo\\x2dbar.tar",
    ] {
        assert!(
            validate_manifest_original_name(special).is_ok(),
            "expected validate_manifest_original_name to allow {special:?}"
        );
        let m = SplitBackupManifest {
            schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
            app_version: crate::APP_VERSION.to_string(),
            original_name: special.to_string(),
            total_size: 100,
            part_size: 100,
            whole_file_sha256: "a".repeat(64),
            whole_file_sha1: None,
            content_modified_at: None,
            created_at: "2026-06-15T00:00:00Z".to_string(),
            parts: vec![SplitBackupPartEntry {
                index: 1,
                name: "part_0001.bin".to_string(),
                offset: 0,
                size: 100,
                sha256: "b".repeat(64),
                box_file_id: None,
                sha1: None,
            }],
        };
        assert!(m.validate().is_ok());
        let readme = format_split_restore_readme(&m);
        assert!(readme.contains("Original file : "));
        assert!(!readme.contains("channel\nexcitability"));
    }

    // 2. Cross-platform mapped split upload (e.g. case-collision mapped effective_box_name):
    //    TrackedItem carries exact `name == original_name` and `remote_name == Some(effective_box_name)`.
    let payload: Vec<u8> = (0..3000usize).map(|i| ((i * 29 + 7) % 251) as u8).collect();
    let file_path = tmp.path().join("dataset_v1.zip");
    fs::write(&file_path, &payload).unwrap();
    let mapped_box_name = crate::safe_namemap::encode_safe_box_name(
        "dataset_v1.zip",
        ItemType::File,
        &HashSet::new(),
    );

    let out = upload_split_backup(
        &client,
        &store,
        &SplitBackupUploadRequest {
            sync_root_id: root_id,
            rel_path: "dataset_v1.zip",
            parent_folder_id: "0",
            effective_box_name: &mapped_box_name,
            original_name: "dataset_v1.zip",
            local_path: &file_path,
            trust_inodes: true,
            policy: OversizedFilePolicy::Split {
                part_size_bytes: Some(1024),
            },
            effective_max_upload_size: Some(2048),
            content_modified_at: None,
            cancel: None,
            yield_probe: None,
        },
        &TransferConfig {
            chunked_threshold_bytes: 1024 * 1024,
            ..TransferConfig::default()
        },
    )
    .await
    .unwrap();

    let tracked = match out {
        SplitBackupUploadOutcome::Committed { tracked, .. } => *tracked,
        other => panic!("expected Committed, got {other:?}"),
    };
    assert_eq!(tracked.name, "dataset_v1.zip");
    assert_eq!(
        tracked.remote_name.as_deref(),
        Some(mapped_box_name.as_str())
    );
    store.upsert_tracked_item(&tracked).unwrap();

    let expected_nm =
        crate::safe_namemap::build_expected_namemap_entries(store.as_ref(), root_id, "0").unwrap();
    let expected_key = split_folder_name_for(&mapped_box_name);
    let nm_entry = expected_nm
        .get(&expected_key)
        .expect("split folder key present in expected namemap entries");
    assert_eq!(nm_entry.original_name, "dataset_v1.zip");
    assert_eq!(nm_entry.item_type, ItemType::File);

    // 3. On Unix, also exercise literal trailing-space + newline filename on disk end-to-end.
    #[cfg(not(windows))]
    {
        let weird_orig = "big archive\nv1 .tar";
        let weird_box =
            crate::safe_namemap::encode_safe_box_name(weird_orig, ItemType::File, &HashSet::new());
        let weird_path = tmp.path().join(weird_orig);
        fs::write(&weird_path, &payload).unwrap();

        let weird_out = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: weird_orig,
                parent_folder_id: "0",
                effective_box_name: &weird_box,
                original_name: weird_orig,
                local_path: &weird_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(1024),
                },
                effective_max_upload_size: Some(2048),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &TransferConfig {
                chunked_threshold_bytes: 1024 * 1024,
                ..TransferConfig::default()
            },
        )
        .await
        .unwrap();

        let (weird_tracked, weird_folder_id) = match weird_out {
            SplitBackupUploadOutcome::Committed {
                tracked,
                split_folder_box_id,
                ..
            } => (*tracked, split_folder_box_id),
            other => panic!("expected Committed, got {other:?}"),
        };
        assert_eq!(weird_tracked.name, weird_orig);
        assert_eq!(
            weird_tracked.remote_name.as_deref(),
            Some(weird_box.as_str())
        );
        store.upsert_tracked_item(&weird_tracked).unwrap();

        let out_dir = tmp.path().join("weird_restored_dir");
        fs::create_dir_all(&out_dir).unwrap();
        let rep = restore_split_backup(
            Some(&client),
            &SplitRestoreOptions {
                source: SplitRestoreSource::BoxFolder {
                    folder_id: weird_folder_id,
                },
                output_path: Some(out_dir.clone()),
                verify_only: false,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert!(rep.verified_ok);
        assert_eq!(fs::read(out_dir.join(weird_orig)).unwrap(), payload);
    }
}
