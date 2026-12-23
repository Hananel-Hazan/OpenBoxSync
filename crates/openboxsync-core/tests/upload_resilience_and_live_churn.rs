use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::NaiveDate;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{
    load_cached_user_account_limits, BoxApiClient, BoxApiConfig, BoxApiError,
};
use openboxsync_core::db::{StateStore, SyncMode, UploadRejectionReason};
use openboxsync_core::ignore::{
    GlobalIgnoreConfig, IgnoreFilter, IgnorePresetId, CURRENT_IGNORE_PRESET_GENERATION,
};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    scan_local_tree, ReconcileError, ReconcilePolicy, SyncEngine, SyncRunReport,
};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::transfers::{
    upload_file_smart, TransferConfig, TransferError, UploadRequest,
};
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{any, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct StaticBearerAuth;

#[async_trait]
impl AuthProvider for StaticBearerAuth {
    fn provider_name(&self) -> &'static str {
        "FaultInjectionTestAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("fault-test-access-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("fault-test-access-token-refreshed".to_string())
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

fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

fn bump_mtime_forward(path: &Path, secs: u64) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let target = std::time::SystemTime::now() + Duration::from_secs(secs);
        let _ = f.set_modified(target);
    }
}

fn parse_content_range_offset(req: &Request) -> Option<(u64, u64)> {
    let raw = req.headers.get("content-range")?.to_str().ok()?;
    let bytes_part = raw.strip_prefix("bytes ")?;
    let (range_part, _total) = bytes_part.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let start: u64 = start_s.parse().ok()?;
    let end: u64 = end_s.parse().ok()?;
    Some((start, end.saturating_sub(start).saturating_add(1)))
}

fn parse_multipart_upload(req: &Request) -> Option<(Value, Vec<u8>)> {
    let ct = req.headers.get("content-type")?.to_str().ok()?;
    let boundary = ct.split("boundary=").nth(1)?.trim().trim_matches('"');
    let delim = format!("--{boundary}").into_bytes();
    let body = &req.body;

    let mut positions = Vec::new();
    let mut i = 0;
    while i + delim.len() <= body.len() {
        if &body[i..i + delim.len()] == delim.as_slice() {
            positions.push(i);
            i += delim.len();
        } else {
            i += 1;
        }
    }

    let mut attrs: Option<Value> = None;
    let mut file_bytes: Option<Vec<u8>> = None;

    for pair in positions.windows(2) {
        let mut start = pair[0] + delim.len();
        if body[start..].starts_with(b"\r\n") {
            start += 2;
        }
        let mut end = pair[1];
        if end >= 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        }
        if start >= end {
            continue;
        }
        let part = &body[start..end];
        let sep = part.windows(4).position(|w| w == b"\r\n\r\n")?;
        let headers = String::from_utf8_lossy(&part[..sep]);
        let payload = &part[sep + 4..];
        if headers.contains("name=\"attributes\"") {
            attrs = serde_json::from_slice(payload).ok();
        } else if headers.contains("name=\"file\"") {
            file_bytes = Some(payload.to_vec());
        }
    }

    Some((attrs?, file_bytes?))
}

fn make_api_client(server_uri: &str, max_retries: usize) -> BoxApiClient {
    BoxApiClient::new(
        Arc::new(StaticBearerAuth),
        BoxApiConfig {
            api_base_url: server_uri.to_string(),
            upload_base_url: server_uri.to_string(),
            max_retries,
            base_retry_delay: Duration::from_millis(5),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap()
}

fn setup_test_root_and_engine(
    tmp: &TempDir,
    server: &MockServer,
    mode: SyncMode,
    chunked_threshold: u64,
    part_size: u64,
) -> (
    Arc<StateStore>,
    openboxsync_core::db::SyncRoot,
    PathBuf,
    SyncEngine,
) {
    let db_path = tmp.path().join("state.sqlite");
    let store = Arc::new(StateStore::open(&db_path).unwrap());
    let sync_dir = tmp.path().join("BoxRoot");
    fs::create_dir_all(&sync_dir).unwrap();
    let mt = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let root = initialize_sync_root(&store, &mt, "0", "BoxRoot", mode, &sync_dir, None).unwrap();

    let client = make_api_client(&server.uri(), 0);
    let policy = ReconcilePolicy {
        hostname: "stress-host".to_string(),
        today: Some(NaiveDate::from_ymd_opt(2026, 12, 20).unwrap()),
        ..ReconcilePolicy::default()
    };
    let executor = TwoLaneExecutor::new(QueueConfig {
        fast_lane_workers: 4,
        heavy_lane_workers: 2,
        heavy_threshold_bytes: chunked_threshold,
    });
    let transfer_config = TransferConfig {
        chunked_threshold_bytes: chunked_threshold,
        part_upload_concurrency: 1,
        hash_buffer_bytes: part_size as usize,
        enable_delta_plan: false,
    };
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        executor,
        transfer_config,
        policy,
    )
    .with_mount_table(mt);
    (store, root, sync_dir, engine)
}

#[derive(Clone)]
struct StrictFolder {
    id: String,
    name: String,
    parent_id: Option<String>,
    etag: u64,
}

#[derive(Clone)]
struct StrictFile {
    id: String,
    name: String,
    parent_id: String,
    bytes: Arc<Vec<u8>>,
    sha1: String,
    etag: u64,
}

type StrictHook = Arc<dyn Fn(&str, &str, Option<&str>) + Send + Sync>;

struct StrictBoxState {
    next_id: u64,
    folders: HashMap<String, StrictFolder>,
    files: HashMap<String, StrictFile>,
    op_log: Vec<String>,
    forbidden_delete_file_ids: HashSet<String>,
    reject_upload_413_names: HashSet<String>,
    upload_post_hits: HashMap<String, usize>,
}

impl StrictBoxState {
    fn new(root_id: &str) -> Self {
        let mut folders = HashMap::new();
        folders.insert(
            root_id.to_string(),
            StrictFolder {
                id: root_id.to_string(),
                name: "BoxRoot".to_string(),
                parent_id: None,
                etag: 1,
            },
        );
        Self {
            next_id: 50_000,
            folders,
            files: HashMap::new(),
            op_log: Vec::new(),
            forbidden_delete_file_ids: HashSet::new(),
            reject_upload_413_names: HashSet::new(),
            upload_post_hits: HashMap::new(),
        }
    }

    fn alloc_id(&mut self) -> String {
        self.next_id += 1;
        self.next_id.to_string()
    }

    fn folder_json(&self, f: &StrictFolder) -> Value {
        let parent = f
            .parent_id
            .as_ref()
            .map(|pid| json!({ "id": pid, "type": "folder" }));
        json!({
            "id": f.id,
            "type": "folder",
            "name": f.name,
            "etag": f.etag.to_string(),
            "parent": parent,
            "item_status": "active",
            "modified_at": "2026-12-01T12:00:00Z",
        })
    }

    fn file_json(&self, f: &StrictFile) -> Value {
        json!({
            "id": f.id,
            "type": "file",
            "name": f.name,
            "size": f.bytes.len(),
            "sha1": f.sha1,
            "etag": f.etag.to_string(),
            "parent": { "id": f.parent_id, "type": "folder" },
            "item_status": "active",
            "modified_at": "2026-12-01T12:00:00Z",
            "content_modified_at": "2026-12-01T12:00:00Z",
        })
    }

    fn find_child_folder_ci(
        &self,
        parent_id: &str,
        name: &str,
        exclude_id: Option<&str>,
    ) -> Option<&StrictFolder> {
        self.folders.values().find(|f| {
            f.parent_id.as_deref() == Some(parent_id)
                && exclude_id != Some(f.id.as_str())
                && f.name.eq_ignore_ascii_case(name)
        })
    }

    fn find_child_file_ci(
        &self,
        parent_id: &str,
        name: &str,
        exclude_id: Option<&str>,
    ) -> Option<&StrictFile> {
        self.files.values().find(|f| {
            f.parent_id == parent_id
                && exclude_id != Some(f.id.as_str())
                && f.name.eq_ignore_ascii_case(name)
        })
    }

    fn find_folder_id_by_rel(&self, root_id: &str, rel_path: &str) -> Option<String> {
        let mut cur = root_id.to_string();
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            let child = self.find_child_folder_ci(&cur, seg, None)?;
            cur = child.id.clone();
        }
        Some(cur)
    }

    fn collect_rel_files(&self, root_id: &str) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![(root_id.to_string(), String::new())];
        while let Some((fid, prefix)) = stack.pop() {
            for f in self.files.values().filter(|f| f.parent_id == fid) {
                let rel = if prefix.is_empty() {
                    f.name.clone()
                } else {
                    format!("{prefix}/{}", f.name)
                };
                out.insert(rel, f.bytes.as_ref().clone());
            }
            for d in self
                .folders
                .values()
                .filter(|d| d.parent_id.as_deref() == Some(fid.as_str()))
            {
                let rel = if prefix.is_empty() {
                    d.name.clone()
                } else {
                    format!("{prefix}/{}", d.name)
                };
                stack.push((d.id.clone(), rel));
            }
        }
        out
    }

    fn collect_rel_folders(&self, root_id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![(root_id.to_string(), String::new())];
        while let Some((fid, prefix)) = stack.pop() {
            for d in self
                .folders
                .values()
                .filter(|d| d.parent_id.as_deref() == Some(fid.as_str()))
            {
                let rel = if prefix.is_empty() {
                    d.name.clone()
                } else {
                    format!("{prefix}/{}", d.name)
                };
                out.push(rel.clone());
                stack.push((d.id.clone(), rel));
            }
        }
        out.sort();
        out
    }
}

struct StrictBoxResponder {
    state: Arc<Mutex<StrictBoxState>>,
    hook: Option<StrictHook>,
}

impl StrictBoxResponder {
    fn new(state: Arc<Mutex<StrictBoxState>>) -> Self {
        Self { state, hook: None }
    }

    fn with_hook(mut self, hook: StrictHook) -> Self {
        self.hook = Some(hook);
        self
    }
}

impl Respond for StrictBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let path = req.url.path().to_string();

        // Folder items listing: GET /2.0/folders/{id}/items
        if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
            let folder_id = path
                .trim_start_matches("/2.0/folders/")
                .trim_end_matches("/items");
            if let Some(ref h) = self.hook {
                h(method, &path, Some(folder_id));
            }
            let st = self.state.lock().unwrap();
            if !st.folders.contains_key(folder_id) {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Not Found"
                }));
            }
            let mut entries = Vec::new();
            for f in st.folders.values() {
                if f.parent_id.as_deref() == Some(folder_id) {
                    entries.push(st.folder_json(f));
                }
            }
            for f in st.files.values() {
                if f.parent_id == folder_id {
                    entries.push(st.file_json(f));
                }
            }
            return ResponseTemplate::new(200).set_body_json(json!({
                "entries": entries,
                "total_count": entries.len(),
                "limit": 1000,
                "offset": 0,
            }));
        }

        // Create folder: POST /2.0/folders (enforces parent existence + case-insensitive uniqueness)
        if method == "POST" && path == "/2.0/folders" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let name = body["name"].as_str().unwrap_or_default().to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap_or("0").to_string();
            if let Some(ref h) = self.hook {
                h(method, &path, Some(&name));
            }
            let mut st = self.state.lock().unwrap();
            if !st.folders.contains_key(&parent_id) {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Parent folder missing"
                }));
            }
            if let Some(existing) = st.find_child_folder_ci(&parent_id, &name, None).cloned() {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item with the same name already exists",
                    "context_info": {
                        "conflicts": [{ "id": existing.id, "type": "folder", "name": existing.name }]
                    }
                }));
            }
            if let Some(existing) = st.find_child_file_ci(&parent_id, &name, None).cloned() {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "File with the same name already exists",
                    "context_info": {
                        "conflicts": [{ "id": existing.id, "type": "file", "name": existing.name }]
                    }
                }));
            }
            let id = st.alloc_id();
            let folder = StrictFolder {
                id: id.clone(),
                name: name.clone(),
                parent_id: Some(parent_id.clone()),
                etag: 1,
            };
            st.folders.insert(id.clone(), folder.clone());
            st.op_log
                .push(format!("POST_FOLDER:{name}:parent={parent_id}:id={id}"));
            return ResponseTemplate::new(201).set_body_json(st.folder_json(&folder));
        }

        // Folder info / move / delete: /2.0/folders/{id}
        if path.starts_with("/2.0/folders/") && !path.ends_with("/items") {
            let fid = path.trim_start_matches("/2.0/folders/");
            if let Some(ref h) = self.hook {
                h(method, &path, Some(fid));
            }
            let mut st = self.state.lock().unwrap();
            match method {
                "GET" => {
                    return match st.folders.get(fid) {
                        Some(f) => ResponseTemplate::new(200).set_body_json(st.folder_json(f)),
                        None => ResponseTemplate::new(404).set_body_json(json!({
                            "type": "error", "status": 404, "code": "not_found", "message": "Not Found"
                        })),
                    };
                }
                "PUT" => {
                    let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
                    let Some(mut f) = st.folders.get(fid).cloned() else {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "type": "error", "status": 404, "code": "not_found", "message": "Folder missing"
                        }));
                    };
                    let new_name = body["name"].as_str().unwrap_or(&f.name).to_string();
                    let new_parent = body["parent"]["id"]
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| f.parent_id.clone())
                        .unwrap_or_else(|| "0".to_string());
                    if !st.folders.contains_key(&new_parent) {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "type": "error", "status": 404, "code": "not_found", "message": "Destination parent missing"
                        }));
                    }
                    if let Some(existing) =
                        st.find_child_folder_ci(&new_parent, &new_name, Some(fid))
                    {
                        return ResponseTemplate::new(409).set_body_json(json!({
                            "type": "error",
                            "status": 409,
                            "code": "item_name_in_use",
                            "message": "Target folder name already exists",
                            "context_info": {
                                "conflicts": [{ "id": existing.id, "type": "folder", "name": existing.name }]
                            }
                        }));
                    }
                    f.name = new_name.clone();
                    f.parent_id = Some(new_parent.clone());
                    f.etag += 1;
                    st.folders.insert(fid.to_string(), f.clone());
                    st.op_log.push(format!(
                        "PUT_FOLDER:{fid}:name={new_name}:parent={new_parent}"
                    ));
                    return ResponseTemplate::new(200).set_body_json(st.folder_json(&f));
                }
                "DELETE" => {
                    if st.folders.remove(fid).is_some() {
                        st.files.retain(|_, f| f.parent_id != fid);
                        st.op_log.push(format!("DELETE_FOLDER:{fid}"));
                        return ResponseTemplate::new(204);
                    }
                    return ResponseTemplate::new(404);
                }
                _ => {}
            }
        }

        // File metadata / move / delete: /2.0/files/{id}
        if path.starts_with("/2.0/files/") && !path.ends_with("/content") {
            let fid = path.trim_start_matches("/2.0/files/");
            if let Some(ref h) = self.hook {
                h(method, &path, Some(fid));
            }
            let mut st = self.state.lock().unwrap();
            match method {
                "GET" => {
                    return match st.files.get(fid) {
                        Some(f) => ResponseTemplate::new(200).set_body_json(st.file_json(f)),
                        None => ResponseTemplate::new(404).set_body_json(json!({
                            "type": "error", "status": 404, "code": "not_found", "message": "Not Found"
                        })),
                    };
                }
                "PUT" => {
                    let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
                    let Some(mut f) = st.files.get(fid).cloned() else {
                        return ResponseTemplate::new(404);
                    };
                    let new_name = body["name"].as_str().unwrap_or(&f.name).to_string();
                    let new_parent = body["parent"]["id"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| f.parent_id.clone());
                    if !st.folders.contains_key(&new_parent) {
                        return ResponseTemplate::new(404);
                    }
                    f.name = new_name.clone();
                    f.parent_id = new_parent.clone();
                    f.etag += 1;
                    st.files.insert(fid.to_string(), f.clone());
                    st.op_log.push(format!(
                        "PUT_FILE:{fid}:name={new_name}:parent={new_parent}"
                    ));
                    return ResponseTemplate::new(200).set_body_json(st.file_json(&f));
                }
                "DELETE" => {
                    if st.forbidden_delete_file_ids.contains(fid) {
                        return ResponseTemplate::new(403).set_body_json(json!({
                            "type": "error",
                            "status": 403,
                            "code": "access_denied_insufficient_permissions",
                            "message": "Read-only collaborator cannot delete this Box item"
                        }));
                    }
                    if st.files.remove(fid).is_some() {
                        st.op_log.push(format!("DELETE_FILE:{fid}"));
                        return ResponseTemplate::new(204);
                    }
                    return ResponseTemplate::new(404);
                }
                _ => {}
            }
        }

        // Upload new file: POST /api/2.0/files/content
        if method == "POST" && path == "/api/2.0/files/content" {
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let name = attrs["name"].as_str().unwrap_or_default().to_string();
            let parent_id = attrs["parent"]["id"].as_str().unwrap_or("0").to_string();
            if let Some(ref h) = self.hook {
                h(method, &path, Some(&name));
            }
            let mut st = self.state.lock().unwrap();
            *st.upload_post_hits.entry(name.clone()).or_insert(0) += 1;
            if st.reject_upload_413_names.contains(&name) {
                return ResponseTemplate::new(413).set_body_json(json!({
                    "type": "error",
                    "status": 413,
                    "code": "file_size_limit_exceeded",
                    "message": "File size exceeds the folder owner's upload size limit"
                }));
            }
            if !st.folders.contains_key(&parent_id) {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Parent folder missing"
                }));
            }
            if let Some(existing) = st.find_child_file_ci(&parent_id, &name, None).cloned() {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "File exists",
                    "context_info": {
                        "conflicts": [{ "id": existing.id, "type": "file", "name": existing.name }]
                    }
                }));
            }
            let id = st.alloc_id();
            let sha1 = sha1_hex(&bytes);
            let f = StrictFile {
                id: id.clone(),
                name: name.clone(),
                parent_id: parent_id.clone(),
                bytes: Arc::new(bytes),
                sha1,
                etag: 1,
            };
            st.files.insert(id.clone(), f.clone());
            st.op_log
                .push(format!("POST_FILE:{name}:parent={parent_id}:id={id}"));
            return ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [st.file_json(&f)]
            }));
        }

        // Upload new version: POST /api/2.0/files/{id}/content
        if method == "POST"
            && path.starts_with("/api/2.0/files/")
            && path.ends_with("/content")
            && !path.contains("upload_sessions")
        {
            let fid = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/content");
            let Some((_attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            if let Some(ref h) = self.hook {
                h(method, &path, Some(fid));
            }
            let mut st = self.state.lock().unwrap();
            let Some(mut f) = st.files.get(fid).cloned() else {
                return ResponseTemplate::new(404);
            };
            f.sha1 = sha1_hex(&bytes);
            f.bytes = Arc::new(bytes);
            f.etag += 1;
            st.files.insert(fid.to_string(), f.clone());
            st.op_log.push(format!("POST_VERSION:{fid}"));
            return ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [st.file_json(&f)]
            }));
        }

        ResponseTemplate::new(404).set_body_json(json!({
            "type": "error", "status": 404, "code": "not_found",
            "message": format!("unhandled {method} {path}")
        }))
    }
}

/// 1. Mid-Upload Chunked HTTP 409 Fault Injection (Full Lifecycle: Cases A, B, C, and D + SyncEngine).
#[tokio::test]
async fn test_mid_upload_chunked_409_fault_injection_full_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("chunk409.sqlite")).unwrap());
    let sync_dir = tmp.path().join("BoxSync");
    fs::create_dir_all(&sync_dir).unwrap();
    let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "BoxSync",
        SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();

    let part_size: u64 = 32 * 1024;
    let payload = deterministic_bytes((part_size * 3) as usize, 101);
    let p0_sha1 = sha1_hex(&payload[..part_size as usize]);
    let p1_sha1 = sha1_hex(&payload[part_size as usize..(part_size * 2) as usize]);
    let p2_sha1 = sha1_hex(&payload[(part_size * 2) as usize..]);
    let full_sha1_hex = sha1_hex(&payload);
    let full_sha1_b64 = sha1_b64(&payload);

    let file_path = sync_dir.join("dataset.bin");
    fs::write(&file_path, &payload).unwrap();

    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: part_size,
        hash_buffer_bytes: 16 * 1024,
        part_upload_concurrency: 1,
        enable_delta_plan: false,
    };

    // Case A: Part 1 fails with empty-body HTTP 409 after Part 0 succeeded; `list_parts` reveals
    // Part 0 AND Part 1 are already stored on Box -> adopts Part 1 without re-uploading Part 0
    // or Part 1, uploads Part 2, and commits full SHA-1 intact.
    {
        let server = MockServer::start().await;
        let uri = server.uri();
        let base = format!("{uri}/api/2.0/files/upload_sessions/sess-case-a");
        let put_counts: Arc<Mutex<HashMap<u64, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let committed_digest: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let committed_part_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "sess-case-a",
                "part_size": part_size,
                "total_parts": 3,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": base,
                    "commit": format!("{base}/commit"),
                    "abort": base,
                    "list_parts": format!("{base}/parts"),
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let put_counts_c = Arc::clone(&put_counts);
        let p0_sha_c = p0_sha1.clone();
        let p2_sha_c = p2_sha1.clone();
        Mock::given(method("PUT"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-a"))
            .respond_with(move |req: &Request| {
                let (offset, size) = parse_content_range_offset(req).expect("content-range");
                *put_counts_c.lock().unwrap().entry(offset).or_insert(0) += 1;
                if offset == part_size {
                    return ResponseTemplate::new(409)
                        .insert_header("box-request-id", "req-case-a-409")
                        .set_body_string("");
                }
                let (pid, sha) = if offset == 0 {
                    ("P0", p0_sha_c.clone())
                } else {
                    ("P2", p2_sha_c.clone())
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "part": {
                        "part_id": pid,
                        "offset": offset,
                        "size": size,
                        "sha1": sha
                    }
                }))
            })
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-a/parts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "entries": [
                    { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 },
                    { "part_id": "P1-ADOPTED", "offset": part_size, "size": part_size, "sha1": p1_sha1 }
                ],
                "offset": 0,
                "total_count": 2
            })))
            .expect(1)
            .mount(&server)
            .await;

        let digest_c = Arc::clone(&committed_digest);
        let pids_c = Arc::clone(&committed_part_ids);
        let full_sha_c = full_sha1_hex.clone();
        let payload_len = payload.len();
        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-a/commit"))
            .respond_with(move |req: &Request| {
                let dig = req
                    .headers
                    .get("digest")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                *digest_c.lock().unwrap() = dig;
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let ids: Vec<String> = body["parts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p["part_id"].as_str().unwrap().to_string())
                    .collect();
                *pids_c.lock().unwrap() = ids;
                ResponseTemplate::new(201).set_body_json(json!({
                    "entries": [{
                        "id": "file-case-a",
                        "type": "file",
                        "name": "dataset.bin",
                        "size": payload_len,
                        "sha1": full_sha_c,
                        "etag": "1"
                    }]
                }))
            })
            .expect(1)
            .mount(&server)
            .await;

        let client = make_api_client(&uri, 0);
        let out = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "dataset.bin",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &transfer_cfg,
        )
        .await
        .expect("Case A must adopt already-stored part cleanly");
        assert_eq!(out.entry.id, "file-case-a");
        assert!(out.used_chunked);
        let counts = put_counts.lock().unwrap().clone();
        assert_eq!(
            counts.get(&0).copied(),
            Some(1),
            "Part 0 must NOT re-upload"
        );
        assert_eq!(
            counts.get(&part_size).copied(),
            Some(1),
            "Part 1 must be adopted from list_parts without a second PUT"
        );
        assert_eq!(counts.get(&(part_size * 2)).copied(), Some(1));
        assert_eq!(
            committed_digest.lock().unwrap().as_deref(),
            Some(format!("sha={full_sha1_b64}").as_str())
        );
        assert_eq!(
            *committed_part_ids.lock().unwrap(),
            vec!["P0", "P1-ADOPTED", "P2"]
        );
    }

    // Case B: Part 1 fails with empty-body HTTP 409; `list_parts` shows Part 0 stored and Part 1
    // missing -> re-reads ONLY Part 1 slice from disk, retries PUT once, preserves Part 0, commits cleanly.
    {
        let server = MockServer::start().await;
        let uri = server.uri();
        let base = format!("{uri}/api/2.0/files/upload_sessions/sess-case-b");
        let put_counts: Arc<Mutex<HashMap<u64, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let expected_p1_bytes = payload[part_size as usize..(part_size * 2) as usize].to_vec();

        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "sess-case-b",
                "part_size": part_size,
                "total_parts": 3,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": base,
                    "commit": format!("{base}/commit"),
                    "abort": base,
                    "list_parts": format!("{base}/parts"),
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let put_counts_c = Arc::clone(&put_counts);
        let p0_sha_c = p0_sha1.clone();
        let p1_sha_c = p1_sha1.clone();
        let p2_sha_c = p2_sha1.clone();
        Mock::given(method("PUT"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-b"))
            .respond_with(move |req: &Request| {
                let (offset, size) = parse_content_range_offset(req).expect("content-range");
                let attempt = {
                    let mut map = put_counts_c.lock().unwrap();
                    let entry = map.entry(offset).or_insert(0);
                    *entry += 1;
                    *entry
                };
                if offset == part_size && attempt == 1 {
                    return ResponseTemplate::new(409).set_body_string("");
                }
                if offset == part_size {
                    assert_eq!(
                        req.body, expected_p1_bytes,
                        "re-read Part 1 retry slice must match exact disk bytes"
                    );
                }
                let (pid, sha) = if offset == 0 {
                    ("P0", p0_sha_c.clone())
                } else if offset == part_size {
                    ("P1-RETRIED", p1_sha_c.clone())
                } else {
                    ("P2", p2_sha_c.clone())
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "part": {
                        "part_id": pid,
                        "offset": offset,
                        "size": size,
                        "sha1": sha
                    }
                }))
            })
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-b/parts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "entries": [
                    { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 }
                ],
                "offset": 0,
                "total_count": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-b/commit"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "entries": [{
                    "id": "file-case-b",
                    "type": "file",
                    "name": "dataset.bin",
                    "size": payload.len(),
                    "sha1": full_sha1_hex,
                    "etag": "1"
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = make_api_client(&uri, 0);
        let out = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "dataset.bin",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &transfer_cfg,
        )
        .await
        .expect("Case B must retry only missing part 1 and commit cleanly");
        assert_eq!(out.entry.id, "file-case-b");
        let counts = put_counts.lock().unwrap().clone();
        assert_eq!(
            counts.get(&0).copied(),
            Some(1),
            "Part 0 must stay untouched"
        );
        assert_eq!(
            counts.get(&part_size).copied(),
            Some(2),
            "Part 1 must retry exactly once"
        );
        assert_eq!(counts.get(&(part_size * 2)).copied(), Some(1));
    }

    // Case C: `list_parts` returns 404 (expired/invalidated edge session) -> aborts old session,
    // opens at most 1 fresh session, succeeds cleanly.
    {
        let server = MockServer::start().await;
        let uri = server.uri();
        let sess_creates = Arc::new(AtomicUsize::new(0));
        let sess_creates_c = Arc::clone(&sess_creates);
        let uri_c = uri.clone();

        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions"))
            .respond_with(move |_req: &Request| {
                let n = sess_creates_c.fetch_add(1, Ordering::SeqCst);
                let sid = format!("sess-case-c-{n}");
                let base = format!("{uri_c}/api/2.0/files/upload_sessions/{sid}");
                ResponseTemplate::new(201).set_body_json(json!({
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

        let p0_sha_c = p0_sha1.clone();
        Mock::given(method("PUT"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-c-0"))
            .respond_with(move |req: &Request| {
                let (offset, size) = parse_content_range_offset(req).expect("content-range");
                if offset == 0 {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "part": { "part_id": "S0P0", "offset": 0, "size": size, "sha1": p0_sha_c }
                    }))
                } else {
                    ResponseTemplate::new(409).set_body_string("")
                }
            })
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-c-0/parts"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "type": "error",
                "status": 404,
                "code": "not_found",
                "message": "upload session expired"
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-c-0"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        let p0_s1 = p0_sha1.clone();
        let p1_s1 = p1_sha1.clone();
        let p2_s1 = p2_sha1.clone();
        Mock::given(method("PUT"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-c-1"))
            .respond_with(move |req: &Request| {
                let (offset, size) = parse_content_range_offset(req).expect("content-range");
                let (pid, sha) = if offset == 0 {
                    ("S1P0", p0_s1.clone())
                } else if offset == part_size {
                    ("S1P1", p1_s1.clone())
                } else {
                    ("S1P2", p2_s1.clone())
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "part": { "part_id": pid, "offset": offset, "size": size, "sha1": sha }
                }))
            })
            .expect(3)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-c-1/commit"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "entries": [{
                    "id": "file-case-c",
                    "type": "file",
                    "name": "dataset.bin",
                    "size": payload.len(),
                    "sha1": full_sha1_hex,
                    "etag": "1"
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = make_api_client(&uri, 0);
        let out = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "dataset.bin",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &transfer_cfg,
        )
        .await
        .expect("Case C must abort expired session and succeed on 1 fresh session");
        assert_eq!(out.entry.id, "file-case-c");
        assert_eq!(sess_creates.load(Ordering::SeqCst), 2);
    }

    // Case D: Persistent empty-body 409 across BOTH initial and fresh session ->
    // returns `TransferError::Api(BoxApiError::UploadPartConflict { .. })` (NOT `Conflict`),
    // and when executed through `SyncEngine`, NEVER writes `[409 Name Conflict]` to `rejected_uploads`.
    {
        let server = MockServer::start().await;
        let uri = server.uri();
        let sess_creates = Arc::new(AtomicUsize::new(0));
        let sess_creates_c = Arc::clone(&sess_creates);
        let uri_c = uri.clone();

        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions"))
            .respond_with(move |_req: &Request| {
                let n = sess_creates_c.fetch_add(1, Ordering::SeqCst);
                let sid = format!("sess-case-d-{n}");
                let base = format!("{uri_c}/api/2.0/files/upload_sessions/{sid}");
                ResponseTemplate::new(201).set_body_json(json!({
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
            .mount(&server)
            .await;

        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(409).set_body_string(""))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "entries": [],
                "offset": 0,
                "total_count": 0
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        // 1) Direct `upload_file_smart` assertion.
        let client = make_api_client(&uri, 0);
        let direct_err = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "dataset.bin",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                direct_err,
                TransferError::Api(BoxApiError::UploadPartConflict { .. })
            ),
            "persistent empty-body 409 must yield UploadPartConflict (never Conflict), got {direct_err:?}"
        );
        assert_eq!(sess_creates.load(Ordering::SeqCst), 2);

        // 2) Full `SyncEngine` execution assertion: NEVER quarantines into `rejected_uploads`!
        let eng_tmp = TempDir::new().unwrap();
        let (eng_store, eng_root, eng_sync_dir, engine) = setup_test_root_and_engine(
            &eng_tmp,
            &server,
            SyncMode::BackupUploadOnly,
            part_size,
            part_size,
        );
        fs::write(eng_sync_dir.join("persistent_409.bin"), &payload).unwrap();

        let eng_err = engine
            .reconcile_local_full_disk_diff(&eng_root)
            .await
            .unwrap_err();
        assert!(
            matches!(
                eng_err,
                ReconcileError::Transfer(TransferError::Api(
                    BoxApiError::UploadPartConflict { .. }
                ))
            ),
            "SyncEngine must surface retryable UploadPartConflict, got {eng_err:?}"
        );
        assert!(
            eng_store
                .list_rejected_uploads_for_root(eng_root.id)
                .unwrap()
                .is_empty(),
            "persistent chunk part 409 must NEVER write a NameConflict row into rejected_uploads"
        );
    }

    // Case E: Transient empty-body HTTP 409 on `POST /commit` (after all parts uploaded) must NOT
    // abort the Box upload session or discard SQLite part progress; a follow-up retry resumes and
    // commits with 0 re-uploaded parts!
    {
        let server = MockServer::start().await;
        let uri = server.uri();
        let base = format!("{uri}/api/2.0/files/upload_sessions/sess-case-e");
        let abort_calls = Arc::new(AtomicUsize::new(0));
        let commit_calls = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "sess-case-e",
                "part_size": part_size,
                "total_parts": 3,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": base,
                    "commit": format!("{base}/commit"),
                    "abort": base,
                    "list_parts": format!("{base}/parts"),
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let p0_sha_c = p0_sha1.clone();
        let p1_sha_c = p1_sha1.clone();
        let p2_sha_c = p2_sha1.clone();
        Mock::given(method("PUT"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-e"))
            .respond_with(move |req: &Request| {
                let (offset, size) = parse_content_range_offset(req).expect("content-range");
                let (pid, sha) = if offset == 0 {
                    ("PE0", p0_sha_c.as_str())
                } else if offset == part_size {
                    ("PE1", p1_sha_c.as_str())
                } else {
                    ("PE2", p2_sha_c.as_str())
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "part": { "part_id": pid, "offset": offset, "size": size, "sha1": sha }
                }))
            })
            .expect(3)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/0/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "entries": [],
                "total_count": 0
            })))
            .mount(&server)
            .await;

        let commit_calls_c = Arc::clone(&commit_calls);
        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-e/commit"))
            .respond_with(move |_req: &Request| {
                commit_calls_c.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(409).set_body_string("")
            })
            .expect(1)
            .mount(&server)
            .await;

        let abort_calls_c = Arc::clone(&abort_calls);
        Mock::given(method("DELETE"))
            .and(path("/api/2.0/files/upload_sessions/sess-case-e"))
            .respond_with(move |_req: &Request| {
                abort_calls_c.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(204)
            })
            .mount(&server)
            .await;

        let client = make_api_client(&uri, 0);
        let err = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "commit_409.bin",
                parent_folder_id: "0",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                content_modified_at: None,
            },
            &transfer_cfg,
        )
        .await
        .expect_err("empty-body commit 409 must surface retryable Conflict");
        assert!(
            matches!(err, TransferError::Api(BoxApiError::Conflict { .. })),
            "expected Conflict, got {err:?}"
        );
        assert_eq!(
            abort_calls.load(Ordering::SeqCst),
            0,
            "empty-body commit 409 must NOT abort the upload session and throw away uploaded parts"
        );
        let saved = store
            .find_active_transfer_session(
                root.id,
                "commit_409.bin",
                openboxsync_core::db::TransferDirection::Upload,
                chrono::Utc::now(),
            )
            .unwrap()
            .expect("uploaded parts session must remain persisted in SQLite for resume");
        assert_eq!(saved.session_id, "sess-case-e");
        let _ = store.delete_transfer_session("sess-case-e");
    }
}

/// 2. Multi-Tier Dynamic `max_upload_size` Preflight + 24h Cache TTL + Shared-Folder Tighter 413.
#[tokio::test]
async fn test_multi_tier_dynamic_max_upload_size_preflight_and_shared_folder_413() {
    // Test three distinct dynamic account limits (`1024 B`, `4096 B`, `10 MiB`), proving zero
    // hardcoded limits and verifying warm 24h cache hits make 0 extra `/2.0/users/me` API calls.
    let tiers: &[(u64, usize, usize)] = &[
        (1024, 1025, 1024),
        (4096, 4097, 4096),
        (10 * 1024 * 1024, 10 * 1024 * 1024 + 1, 8192),
    ];

    for (tier_idx, &(cap_bytes, oversize_len, ok_len)) in tiers.iter().enumerate() {
        let server = MockServer::start().await;
        let users_me_hits = Arc::new(AtomicUsize::new(0));
        let users_me_hits_c = Arc::clone(&users_me_hits);

        Mock::given(method("GET"))
            .and(path("/2.0/users/me"))
            .and(query_param(
                "fields",
                "id,name,login,max_upload_size,space_amount,space_used",
            ))
            .respond_with(move |_req: &Request| {
                users_me_hits_c.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": format!("user-tier-{tier_idx}"),
                    "name": "Tier User",
                    "login": "tier@example.org",
                    "max_upload_size": cap_bytes,
                    "space_amount": -1_i64,
                    "space_used": 1024_u64
                }))
            })
            .expect(1)
            .mount(&server)
            .await;

        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let (store, root, sync_dir, engine) = setup_test_root_and_engine(
            &tmp,
            &server,
            SyncMode::BackupUploadOnly,
            64 * 1024 * 1024,
            32 * 1024,
        );

        // First call populates SQLite + in-memory cache via 1 GET /2.0/users/me request.
        let limits = engine
            .client
            .ensure_user_limits_cached(&store)
            .await
            .expect("should fetch user limits");
        assert_eq!(limits.max_upload_size_bytes, Some(cap_bytes));
        assert_eq!(users_me_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            load_cached_user_account_limits(&store).and_then(|l| l.max_upload_size_bytes),
            Some(cap_bytes)
        );

        // Second fresh client reading warm 24h SQLite cache MUST make 0 additional API calls.
        let warm_client = make_api_client(&server.uri(), 0);
        let warm_limits = warm_client
            .ensure_user_limits_cached(&store)
            .await
            .expect("warm cache hit");
        assert_eq!(warm_limits.max_upload_size_bytes, Some(cap_bytes));
        assert_eq!(
            users_me_hits.load(Ordering::SeqCst),
            1,
            "warm 24h SQLite cache must NOT re-query /2.0/users/me"
        );

        let ok_name = format!("within_limit_{tier_idx}.bin");
        fs::write(sync_dir.join(&ok_name), vec![0x55u8; ok_len]).unwrap();

        // Create `oversize_len` bytes via `set_len` so even the 10 MiB + 1 B tier runs in < 1 ms
        // and verifies preflight fails fast BEFORE reading bytes or sending upload/session calls.
        let oversize_name = format!("over_limit_{tier_idx}.bin");
        let over_file = fs::File::create(sync_dir.join(&oversize_name)).unwrap();
        over_file.set_len(oversize_len as u64).unwrap();
        drop(over_file);

        let rep = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        match rep {
            SyncRunReport::Completed {
                uploads,
                uploads_rejected,
                ..
            } => {
                assert_eq!(uploads, 1, "file <= cap must upload cleanly");
                assert_eq!(uploads_rejected, 1, "file > cap must fail fast preflight");
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        let st = state.lock().unwrap();
        assert_eq!(st.upload_post_hits.get(&ok_name).copied(), Some(1));
        assert_eq!(
            st.upload_post_hits
                .get(&oversize_name)
                .copied()
                .unwrap_or(0),
            0,
            "preflight FileSizeLimitExceeded must make 0 upload/session HTTP requests"
        );
        let rej = store
            .get_rejected_upload(root.id, &oversize_name)
            .unwrap()
            .expect("oversize file must be recorded in rejected_uploads");
        assert_eq!(rej.reason, UploadRejectionReason::FileSizeLimitExceeded);
    }

    // Shared-folder tighter owner cap: user cap is 10 MiB, file is 2048 B (<= 10 MiB so preflight
    // allows it), server returns HTTP 413 `file_size_limit_exceeded` -> caught on first attempt
    // (0 retries!) and recorded as `FileSizeLimitExceeded` while sibling file uploads cleanly.
    {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/users/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "u-shared",
                "name": "Collaborator",
                "login": "collab@example.org",
                "max_upload_size": 10_485_760_u64,
                "space_amount": -1_i64,
                "space_used": 0_u64
            })))
            .expect(1)
            .mount(&server)
            .await;

        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        state
            .lock()
            .unwrap()
            .reject_upload_413_names
            .insert("tight_owner_cap.bin".to_string());
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let (store, root, sync_dir, engine) = setup_test_root_and_engine(
            &tmp,
            &server,
            SyncMode::BackupUploadOnly,
            64 * 1024 * 1024,
            32 * 1024,
        );
        engine.client.ensure_user_limits_cached(&store).await;

        fs::write(sync_dir.join("tight_owner_cap.bin"), vec![0x33u8; 2048]).unwrap();
        fs::write(sync_dir.join("sibling_ok.txt"), b"ok-content").unwrap();

        let rep = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        match rep {
            SyncRunReport::Completed {
                uploads,
                uploads_rejected,
                ..
            } => {
                assert_eq!(uploads, 1);
                assert_eq!(uploads_rejected, 1);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        let st = state.lock().unwrap();
        assert_eq!(
            st.upload_post_hits.get("tight_owner_cap.bin").copied(),
            Some(1),
            "HTTP 413 from shared folder owner cap must NOT retry in a loop"
        );
        let rej = store
            .get_rejected_upload(root.id, "tight_owner_cap.bin")
            .unwrap()
            .expect("413 shared folder rejection must be persisted");
        assert_eq!(rej.reason, UploadRejectionReason::FileSizeLimitExceeded);
    }
}

/// 3. Topological Folder-Move + Subfolder-Create Chains (Scenarios A, B, C, and D).
#[tokio::test]
async fn test_topological_folder_move_and_subfolder_create_chains() {
    // Scenario A: synced folder `A` moved to `B` + new subfolder `B/new_sub` + file `B/new_sub/data.txt`
    // in the same batch -> 0 `MissingParentFolder`, PUT move A->B strictly BEFORE POST create B/new_sub
    // strictly BEFORE file upload.
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let (_store, root, sync_dir, engine) =
            setup_test_root_and_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);
        fs::create_dir_all(sync_dir.join("A")).unwrap();
        fs::write(sync_dir.join("A/anchor_a.txt"), b"unique-anchor-a-bytes").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        let id_a = state
            .lock()
            .unwrap()
            .find_folder_id_by_rel("0", "A")
            .unwrap();
        state.lock().unwrap().op_log.clear();

        fs::rename(sync_dir.join("A"), sync_dir.join("B")).unwrap();
        fs::create_dir_all(sync_dir.join("B/new_sub")).unwrap();
        fs::write(sync_dir.join("B/new_sub/data.txt"), b"scenario-a-data").unwrap();

        let rep = engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("Scenario A must succeed with 0 MissingParentFolder");
        match rep {
            SyncRunReport::Completed {
                remote_moves,
                uploads,
                ..
            } => {
                assert!(remote_moves >= 1);
                assert_eq!(uploads, 1);
            }
            other => panic!("unexpected report: {other:?}"),
        }

        let st = state.lock().unwrap();
        let id_new_sub = st.find_folder_id_by_rel("0", "B/new_sub").unwrap();
        let move_idx = st
            .op_log
            .iter()
            .position(|e| e == &format!("PUT_FOLDER:{id_a}:name=B:parent=0"))
            .expect("PUT move A->B must be logged");
        let sub_idx = st
            .op_log
            .iter()
            .position(|e| e.starts_with(&format!("POST_FOLDER:new_sub:parent={id_a}:")))
            .expect("POST create B/new_sub must be logged");
        let file_idx = st
            .op_log
            .iter()
            .position(|e| e.starts_with(&format!("POST_FILE:data.txt:parent={id_new_sub}:")))
            .expect("POST upload B/new_sub/data.txt must be logged");
        assert!(move_idx < sub_idx && sub_idx < file_idx);
        let remote_files = st.collect_rel_files("0");
        assert_eq!(remote_files["B/new_sub/data.txt"], b"scenario-a-data");
        assert_eq!(remote_files["B/anchor_a.txt"], b"unique-anchor-a-bytes");
    }

    // Scenario B (deep multi-level chain):
    // create X (depth 1) + move A -> X/B (depth 2) + create X/B/C (depth 3) + move D -> X/B/C/E (depth 4)
    // + upload X/B/C/E/leaf.txt -> strictly valid topological order with 0 errors.
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let (_store, root, sync_dir, engine) =
            setup_test_root_and_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);
        fs::create_dir_all(sync_dir.join("A")).unwrap();
        fs::write(sync_dir.join("A/anchor_a.txt"), b"deep-chain-anchor-a").unwrap();
        fs::create_dir_all(sync_dir.join("D")).unwrap();
        fs::write(sync_dir.join("D/anchor_d.txt"), b"deep-chain-anchor-d").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        let (id_a, id_d) = {
            let mut st = state.lock().unwrap();
            let a = st.find_folder_id_by_rel("0", "A").unwrap();
            let d = st.find_folder_id_by_rel("0", "D").unwrap();
            st.op_log.clear();
            (a, d)
        };

        fs::create_dir_all(sync_dir.join("X")).unwrap();
        fs::rename(sync_dir.join("A"), sync_dir.join("X/B")).unwrap();
        fs::create_dir_all(sync_dir.join("X/B/C")).unwrap();
        fs::rename(sync_dir.join("D"), sync_dir.join("X/B/C/E")).unwrap();
        fs::write(sync_dir.join("X/B/C/E/leaf.txt"), b"deep-leaf-payload").unwrap();

        let rep = engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("Scenario B deep multi-level chain must succeed cleanly");
        match rep {
            SyncRunReport::Completed {
                remote_moves,
                uploads,
                ..
            } => {
                assert!(remote_moves >= 2);
                assert_eq!(uploads, 1);
            }
            other => panic!("unexpected report: {other:?}"),
        }

        let st = state.lock().unwrap();
        let id_x = st.find_folder_id_by_rel("0", "X").unwrap();
        let id_c = st.find_folder_id_by_rel("0", "X/B/C").unwrap();
        let i_x = st
            .op_log
            .iter()
            .position(|e| e.starts_with("POST_FOLDER:X:parent=0:"))
            .unwrap();
        let i_ab = st
            .op_log
            .iter()
            .position(|e| e == &format!("PUT_FOLDER:{id_a}:name=B:parent={id_x}"))
            .unwrap();
        let i_c = st
            .op_log
            .iter()
            .position(|e| e.starts_with(&format!("POST_FOLDER:C:parent={id_a}:")))
            .unwrap();
        let i_de = st
            .op_log
            .iter()
            .position(|e| e == &format!("PUT_FOLDER:{id_d}:name=E:parent={id_c}"))
            .unwrap();
        let i_leaf = st
            .op_log
            .iter()
            .position(|e| e.starts_with(&format!("POST_FILE:leaf.txt:parent={id_d}:")))
            .unwrap();
        assert!(i_x < i_ab && i_ab < i_c && i_c < i_de && i_de < i_leaf);
        let remote_files = st.collect_rel_files("0");
        assert_eq!(remote_files["X/B/C/E/leaf.txt"], b"deep-leaf-payload");
        assert_eq!(remote_files["X/B/C/E/anchor_d.txt"], b"deep-chain-anchor-d");
        assert_eq!(remote_files["X/B/anchor_a.txt"], b"deep-chain-anchor-a");
    }

    // Scenario C (same-depth rename + reuse):
    // move `old -> old_bak` + create `OLD` (case-collides with `old` on Box!) + create `OLD/child`.
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let (_store, root, sync_dir, engine) = setup_test_root_and_engine(
            &tmp,
            &server,
            SyncMode::BackupUploadOnly,
            64 * 1024,
            32 * 1024,
        );
        fs::create_dir_all(sync_dir.join("old")).unwrap();
        fs::write(sync_dir.join("old/anchor_old.txt"), b"old-folder-anchor").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        let id_old = {
            let mut st = state.lock().unwrap();
            let id = st.find_folder_id_by_rel("0", "old").unwrap();
            st.op_log.clear();
            id
        };

        fs::rename(sync_dir.join("old"), sync_dir.join("old_bak")).unwrap();
        fs::create_dir_all(sync_dir.join("OLD/child")).unwrap();
        fs::write(sync_dir.join("OLD/child/new.txt"), b"fresh-reused").unwrap();

        let rep = engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("Scenario C same-depth rename+reuse must succeed cleanly");
        match rep {
            SyncRunReport::Completed {
                remote_moves,
                uploads,
                ..
            } => {
                assert!(remote_moves >= 1);
                assert_eq!(uploads, 1);
            }
            other => panic!("unexpected report: {other:?}"),
        }

        let st = state.lock().unwrap();
        let id_new_old = st.find_folder_id_by_rel("0", "OLD").unwrap();
        assert_ne!(id_new_old, id_old);
        let i_mv = st
            .op_log
            .iter()
            .position(|e| e == &format!("PUT_FOLDER:{id_old}:name=old_bak:parent=0"))
            .unwrap();
        let i_new = st
            .op_log
            .iter()
            .position(|e| e.starts_with("POST_FOLDER:OLD:parent=0:"))
            .unwrap();
        let i_child = st
            .op_log
            .iter()
            .position(|e| e.starts_with(&format!("POST_FOLDER:child:parent={id_new_old}:")))
            .unwrap();
        assert!(i_mv < i_new && i_new < i_child);
        let remote_files = st.collect_rel_files("0");
        assert_eq!(remote_files["old_bak/anchor_old.txt"], b"old-folder-anchor");
        assert_eq!(remote_files["OLD/child/new.txt"], b"fresh-reused");
    }

    // Scenario D (cross-depth vacate):
    // create `parent_new` (depth 1) + move `slot -> parent_new/slot` (depth 2) + create `SLOT` (depth 1)
    // -> `parent_new` created, `slot` vacated into `parent_new/slot`, then new `SLOT` created cleanly.
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let (_store, root, sync_dir, engine) = setup_test_root_and_engine(
            &tmp,
            &server,
            SyncMode::BackupUploadOnly,
            64 * 1024,
            32 * 1024,
        );
        fs::create_dir_all(sync_dir.join("slot")).unwrap();
        fs::write(sync_dir.join("slot/anchor_slot.txt"), b"slot-anchor-data").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        let id_slot = {
            let mut st = state.lock().unwrap();
            let id = st.find_folder_id_by_rel("0", "slot").unwrap();
            st.op_log.clear();
            id
        };

        fs::create_dir_all(sync_dir.join("parent_new")).unwrap();
        fs::rename(sync_dir.join("slot"), sync_dir.join("parent_new/slot")).unwrap();
        fs::create_dir_all(sync_dir.join("SLOT")).unwrap();
        fs::write(sync_dir.join("SLOT/fresh.txt"), b"vacated-slot-file").unwrap();

        let rep = engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("Scenario D cross-depth vacate must succeed cleanly");
        match rep {
            SyncRunReport::Completed {
                remote_moves,
                uploads,
                ..
            } => {
                assert!(remote_moves >= 1);
                assert_eq!(uploads, 1);
            }
            other => panic!("unexpected report: {other:?}"),
        }

        let st = state.lock().unwrap();
        let id_parent_new = st.find_folder_id_by_rel("0", "parent_new").unwrap();
        let id_new_slot = st.find_folder_id_by_rel("0", "SLOT").unwrap();
        assert_ne!(id_new_slot, id_slot);
        let i_pnew = st
            .op_log
            .iter()
            .position(|e| e.starts_with("POST_FOLDER:parent_new:parent=0:"))
            .unwrap();
        let i_vacate = st
            .op_log
            .iter()
            .position(|e| e == &format!("PUT_FOLDER:{id_slot}:name=slot:parent={id_parent_new}"))
            .unwrap();
        let i_slot_create = st
            .op_log
            .iter()
            .position(|e| e.starts_with("POST_FOLDER:SLOT:parent=0:"))
            .unwrap();
        let i_fresh = st
            .op_log
            .iter()
            .position(|e| e.starts_with(&format!("POST_FILE:fresh.txt:parent={id_new_slot}:")))
            .unwrap();
        assert!(i_pnew < i_vacate && i_vacate < i_slot_create && i_slot_create < i_fresh);
        let remote_files = st.collect_rel_files("0");
        assert_eq!(
            remote_files["parent_new/slot/anchor_slot.txt"],
            b"slot-anchor-data"
        );
        assert_eq!(remote_files["SLOT/fresh.txt"], b"vacated-slot-file");
    }

    // Scenario E (multi-level deep vacate + recreate + nested subfolder):
    // Tracked folder `a` (`f_a`) + `mkdir -p x/y && mv a x/y/a && mkdir -p A/new_sub` (case-only
    // name collision on Box where `"a"` and `"A"` occupy the same slot on Box!).
    // Must create `x`, create `x/y`, vacate `f_a` into `x/y/a`, THEN create brand-new `A` and
    // `A/new_sub` inside the NEW `A` (never prematurely adopting `f_a` or relocating `new_sub`!).
    {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;
        let tmp = TempDir::new().unwrap();
        let (_store, root, sync_dir, engine) =
            setup_test_root_and_engine(&tmp, &server, SyncMode::ActiveTwoWay, 1024 * 1024, 1024);

        fs::create_dir_all(sync_dir.join("a")).unwrap();
        fs::write(sync_dir.join("a/orig.txt"), b"original-a-content").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        let id_a_orig = {
            let mut st = state.lock().unwrap();
            let id = st.find_folder_id_by_rel("0", "a").unwrap();
            st.op_log.clear();
            id
        };

        fs::create_dir_all(sync_dir.join("x/y")).unwrap();
        fs::rename(sync_dir.join("a"), sync_dir.join("x/y/a")).unwrap();
        fs::create_dir_all(sync_dir.join("A/new_sub")).unwrap();
        fs::write(sync_dir.join("A/new_sub/fresh.txt"), b"fresh-inside-new-a").unwrap();

        engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("Scenario E multi-level vacate + recreate must succeed without corruption");

        let st = state.lock().unwrap();
        let id_xy = st.find_folder_id_by_rel("0", "x/y").unwrap();
        let id_a_moved = st.find_folder_id_by_rel("0", "x/y/a").unwrap();
        let id_a_new = st.find_folder_id_by_rel("0", "A").unwrap();
        assert_eq!(id_a_moved, id_a_orig);
        assert_ne!(
            id_a_new, id_a_orig,
            "new `A` must be a fresh Box folder, never prematurely adopted from unmoved `f_a`"
        );
        let i_xy = st
            .op_log
            .iter()
            .position(|e| e.starts_with("POST_FOLDER:y:parent="))
            .unwrap();
        let i_move_a = st
            .op_log
            .iter()
            .position(|e| e == &format!("PUT_FOLDER:{id_a_orig}:name=a:parent={id_xy}"))
            .unwrap();
        let i_create_new_a = st
            .op_log
            .iter()
            .position(|e| e.starts_with("POST_FOLDER:A:parent=0:"))
            .unwrap();
        assert!(
            i_xy < i_move_a && i_move_a < i_create_new_a,
            "expected x/y create < vacate move a->x/y/a < fresh create A; log={:?}",
            st.op_log
        );
        let remote_files = st.collect_rel_files("0");
        assert_eq!(remote_files["x/y/a/orig.txt"], b"original-a-content");
        assert_eq!(remote_files["A/new_sub/fresh.txt"], b"fresh-inside-new-a");
        assert!(
            !remote_files.contains_key("x/y/a/new_sub/fresh.txt"),
            "new_sub must NEVER be silently relocated under x/y/a"
        );
    }

    // Scenario F (multi-level deep vacate feeding another folder move):
    // Tracked folders `a` (`f_a`) and `b` (`f_b`) + `mkdir -p x/y && mv a x/y/a && mv b A`.
    {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;
        let tmp = TempDir::new().unwrap();
        let (_store, root, sync_dir, engine) =
            setup_test_root_and_engine(&tmp, &server, SyncMode::ActiveTwoWay, 1024 * 1024, 1024);

        fs::create_dir_all(sync_dir.join("a")).unwrap();
        fs::write(sync_dir.join("a/a.txt"), b"from-a").unwrap();
        fs::create_dir_all(sync_dir.join("b")).unwrap();
        fs::write(sync_dir.join("b/b.txt"), b"from-b").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        let (id_a, id_b) = {
            let mut st = state.lock().unwrap();
            let ia = st.find_folder_id_by_rel("0", "a").unwrap();
            let ib = st.find_folder_id_by_rel("0", "b").unwrap();
            st.op_log.clear();
            (ia, ib)
        };

        fs::create_dir_all(sync_dir.join("x/y")).unwrap();
        fs::rename(sync_dir.join("a"), sync_dir.join("x/y/a")).unwrap();
        fs::rename(sync_dir.join("b"), sync_dir.join("A")).unwrap();

        engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("Scenario F deep vacate + shallow move into vacated slot must succeed");

        let st = state.lock().unwrap();
        assert_eq!(
            st.find_folder_id_by_rel("0", "x/y/a").as_deref(),
            Some(id_a.as_str())
        );
        assert_eq!(
            st.find_folder_id_by_rel("0", "A").as_deref(),
            Some(id_b.as_str())
        );
        let remote_files = st.collect_rel_files("0");
        assert_eq!(remote_files["x/y/a/a.txt"], b"from-a");
        assert_eq!(remote_files["A/b.txt"], b"from-b");
    }
}

/// 4. Live-Churn Vanished Parents, Blocked Replacements & Lazy Existing-Ancestor Healing.
#[tokio::test]
async fn test_live_churn_vanished_parents_blocked_replacements_and_lazy_ancestor_healing() {
    // Part A: Ephemeral dirs/files vanishing between scan and execution across CreateRemoteFolder,
    // RemoteMoveRename (folder & file), UploadNewFile, and UploadFileVersion -> ALL skip gracefully
    // with 0 MissingParentFolder crashes and 0 zombie remote folders.
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        let (_store, root, sync_dir, engine) =
            setup_test_root_and_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);

        let armed = Arc::new(AtomicBool::new(false));
        let vanished = Arc::new(AtomicBool::new(false));
        let armed_c = Arc::clone(&armed);
        let vanished_c = Arc::clone(&vanished);
        let sync_dir_c = sync_dir.clone();

        // When Step 3c fetches `GET /2.0/folders/0/items` (strictly after local scan finishes and
        // strictly before execution begins), delete all ephemeral targets from disk.
        let hook: StrictHook = Arc::new(move |method, path, _tag| {
            if method == "GET"
                && path == "/2.0/folders/0/items"
                && armed_c.load(Ordering::SeqCst)
                && !vanished_c.swap(true, Ordering::SeqCst)
            {
                let _ = fs::remove_dir_all(sync_dir_c.join("ephem_tree"));
                let _ = fs::remove_dir_all(sync_dir_c.join("mv_folder_gone"));
                let _ = fs::remove_file(sync_dir_c.join("mv_file_gone.txt"));
                let _ = fs::remove_dir_all(sync_dir_c.join("edit_vanish_dir"));
            }
        });

        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)).with_hook(hook))
            .mount(&server)
            .await;

        // Pass 1: seed baseline folders & files.
        fs::create_dir_all(sync_dir.join("mv_folder")).unwrap();
        fs::write(sync_dir.join("mv_folder/keep.txt"), b"mv-folder-anchor").unwrap();
        fs::write(sync_dir.join("mv_file.txt"), b"mv-file-anchor").unwrap();
        fs::create_dir_all(sync_dir.join("edit_vanish_dir")).unwrap();
        fs::write(sync_dir.join("edit_vanish_dir/doc.txt"), b"v1-original").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();

        // Pass 2 setup: queue CreateRemoteFolder + UploadNewFile, folder move, file move,
        // UploadFileVersion, AND a steady healthy file that MUST still upload cleanly.
        fs::create_dir_all(sync_dir.join("ephem_tree/nested")).unwrap();
        fs::write(sync_dir.join("ephem_tree/nested/temp.txt"), b"ephemeral").unwrap();
        fs::rename(sync_dir.join("mv_folder"), sync_dir.join("mv_folder_gone")).unwrap();
        fs::rename(
            sync_dir.join("mv_file.txt"),
            sync_dir.join("mv_file_gone.txt"),
        )
        .unwrap();
        let edit_path = sync_dir.join("edit_vanish_dir/doc.txt");
        fs::write(&edit_path, b"v2-modified-before-vanish").unwrap();
        bump_mtime_forward(&edit_path, 5);
        fs::create_dir_all(sync_dir.join("steady_dir")).unwrap();
        fs::write(sync_dir.join("steady_dir/ok.txt"), b"steady-bytes").unwrap();

        armed.store(true, Ordering::SeqCst);
        let rep = engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("vanished local parents/targets must skip cleanly without MissingParentFolder");
        assert!(vanished.load(Ordering::SeqCst));
        match rep {
            SyncRunReport::Completed {
                uploads,
                remote_moves,
                ..
            } => {
                assert_eq!(uploads, 1, "only steady_dir/ok.txt should upload");
                assert_eq!(remote_moves, 0, "vanished move targets must skip cleanly");
            }
            other => panic!("unexpected report: {other:?}"),
        }

        let st = state.lock().unwrap();
        let remote_folders = st.collect_rel_folders("0");
        assert!(
            !remote_folders.iter().any(|f| f.starts_with("ephem_tree")),
            "zero zombie remote folders should be created for vanished ephem_tree: {remote_folders:?}"
        );
        assert!(remote_folders.contains(&"steady_dir".to_string()));
        assert_eq!(
            st.collect_rel_files("0")["steady_dir/ok.txt"],
            b"steady-bytes"
        );
    }

    // Part B: `blocked_replacement_paths_lower` descendants when replacing a read-only (403)
    // Box file with a local directory tree -> skips cleanly without MissingParentFolder or crash.
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let (store, root, sync_dir, engine) =
            setup_test_root_and_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);
        fs::write(sync_dir.join("locked_slot"), b"readonly-box-file").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();

        let locked_id = store
            .get_tracked_item_by_rel_path(root.id, "locked_slot")
            .unwrap()
            .unwrap()
            .box_id;
        state
            .lock()
            .unwrap()
            .forbidden_delete_file_ids
            .insert(locked_id);

        // Replace local file `locked_slot` with a directory tree + sibling healthy file.
        fs::remove_file(sync_dir.join("locked_slot")).unwrap();
        fs::create_dir_all(sync_dir.join("locked_slot/deep_sub")).unwrap();
        fs::write(
            sync_dir.join("locked_slot/deep_sub/descendant.txt"),
            b"blocked",
        )
        .unwrap();
        fs::write(sync_dir.join("healthy_sibling.txt"), b"still-syncs").unwrap();

        let rep = engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("blocked 403 replacement + descendants must complete cleanly");
        match rep {
            SyncRunReport::Completed {
                uploads,
                uploads_rejected,
                ..
            } => {
                assert_eq!(uploads, 1);
                assert!(uploads_rejected >= 1);
            }
            other => panic!("unexpected report: {other:?}"),
        }

        let st = state.lock().unwrap();
        assert!(!st
            .collect_rel_folders("0")
            .iter()
            .any(|f| f.starts_with("locked_slot")));
        assert_eq!(
            st.collect_rel_files("0")["healthy_sibling.txt"],
            b"still-syncs"
        );
    }

    // Part C: Lazy existing-ancestor healing when local parent directories exist on disk but are
    // absent from `folder_id_map` / SQLite tracked folders (simulated stale map/race).
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let (store, root, sync_dir, engine) =
            setup_test_root_and_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);

        fs::create_dir_all(sync_dir.join("stale_parent/sub_dir")).unwrap();
        fs::write(
            sync_dir.join("stale_parent/sub_dir/healed.txt"),
            b"healed-via-lazy-ancestors",
        )
        .unwrap();

        // Scoped subtree sync pointing directly at the file (omits `CreateRemoteFolder` for
        // `stale_parent` and `stale_parent/sub_dir`) forces lazy ancestor healing via Box API!
        let rep = engine
            .reconcile_local_subtrees(&root, &["stale_parent/sub_dir/healed.txt".to_string()])
            .await
            .expect("existing local ancestors missing from folder_id_map must heal lazily");
        match rep {
            SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
            other => panic!("unexpected report: {other:?}"),
        }

        {
            let st = state.lock().unwrap();
            assert!(st.find_folder_id_by_rel("0", "stale_parent").is_some());
            assert!(st
                .find_folder_id_by_rel("0", "stale_parent/sub_dir")
                .is_some());
            assert_eq!(
                st.collect_rel_files("0")["stale_parent/sub_dir/healed.txt"],
                b"healed-via-lazy-ancestors"
            );
        }
        assert!(store
            .get_tracked_item_by_rel_path(root.id, "stale_parent/sub_dir")
            .unwrap()
            .is_some());

        // Also simulate a stale `folder_id_map` on `UploadFileVersion`: remove tracked folder rows
        // while keeping the tracked file row, edit the file on disk, and verify lazy ancestor
        // resolution/healing allows the version upload to succeed cleanly.
        for folder_rel in ["stale_parent/sub_dir", "stale_parent"] {
            if let Some(row) = store
                .get_tracked_item_by_rel_path(root.id, folder_rel)
                .unwrap()
            {
                store.delete_tracked_item(&row.box_id).unwrap();
            }
        }
        let healed_path = sync_dir.join("stale_parent/sub_dir/healed.txt");
        fs::write(&healed_path, b"healed-v2-after-stale-folder-map").unwrap();
        bump_mtime_forward(&healed_path, 5);
        let rep_v2 = engine
            .reconcile_local_subtrees(&root, &["stale_parent/sub_dir/healed.txt".to_string()])
            .await
            .expect("UploadFileVersion with stale folder_id_map must lazily heal ancestors");
        match rep_v2 {
            SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
            other => panic!("unexpected report: {other:?}"),
        }
        assert_eq!(
            state.lock().unwrap().collect_rel_files("0")["stale_parent/sub_dir/healed.txt"],
            b"healed-v2-after-stale-folder-map"
        );
    }
}

/// 5. Ignore Preset `v13` (`.claude/remote/run/`) vs Preserved Claude Config/Skills/Memory.
#[test]
fn test_ignore_preset_v13_claude_remote_run_and_preserved_claude_files() {
    assert_eq!(CURRENT_IGNORE_PRESET_GENERATION, "v13");

    let ignored_paths = [
        ("alice/.claude/remote/run", true),
        (
            "alice/.claude/remote/run/1ccf6fab/git-shadow/host-1/0bf3bc87/objects/pack",
            true,
        ),
        (
            "alice/.claude/remote/run/1ccf6fab/git-shadow/host-1/0bf3bc87/objects/pack/pack-abc.pack",
            false,
        ),
    ];
    let synced_paths = [
        "alice/.claude/settings.json",
        "alice/.claude/CLAUDE.md",
        "alice/.claude/skills/my-skill/SKILL.md",
        "alice/.claude/projects/repo/memory/MEMORY.md",
    ];

    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("home");
    fs::create_dir_all(
        root_dir.join("alice/.claude/remote/run/1ccf6fab/git-shadow/host-1/0bf3bc87/objects/pack"),
    )
    .unwrap();
    fs::write(
        root_dir.join(
            "alice/.claude/remote/run/1ccf6fab/git-shadow/host-1/0bf3bc87/objects/pack/pack-abc.pack",
        ),
        b"ephemeral-git-shadow-pack",
    )
    .unwrap();
    for rel in synced_paths {
        let full = root_dir.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, b"keep-me").unwrap();
    }

    for preset in [
        IgnorePresetId::EnvAndSystemCaches,
        IgnorePresetId::AiCodingAgents,
    ] {
        let filter = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: vec![preset],
                custom_rules: Vec::new(),
            },
            &[],
        );

        for (rel, is_dir) in ignored_paths {
            assert!(
                filter.should_ignore_local(rel, is_dir),
                "preset {preset:?} must ignore '{rel}'"
            );
        }
        for rel in synced_paths {
            assert!(
                !filter.should_ignore_local(rel, false),
                "preset {preset:?} must strictly sync '{rel}'"
            );
        }

        // End-to-end local directory scan must prune `.claude/remote/run/` and include all 4 kept files.
        let scanned = scan_local_tree(&root_dir, &filter).unwrap();
        let scanned_rels: HashSet<String> = scanned.into_iter().map(|e| e.rel_path).collect();
        assert!(
            !scanned_rels
                .iter()
                .any(|p| p.contains(".claude/remote/run")),
            "scanner with {preset:?} must skip all .claude/remote/run entries: {scanned_rels:?}"
        );
        for rel in synced_paths {
            assert!(
                scanned_rels.contains(rel),
                "scanner with {preset:?} must include '{rel}': {scanned_rels:?}"
            );
        }
    }
}

/// 6. Remote Cyclic Swap (`A <-> B` folders and `x.txt <-> y.txt` files) + Non-Aborting
///    `409`/`400`/`404` Remote-Move Error Alignment.
#[tokio::test]
async fn test_remote_moves_cyclic_swap_and_409_400_404_alignment() {
    // Part A: Local 2-cycle folder swap (`SwapA <-> SwapB`) + file swap (`alpha.txt <-> beta.txt`)
    // against strict Box mock enforcing 409 on duplicate sibling names.
    {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(StrictBoxState::new("0")));
        Mock::given(any())
            .respond_with(StrictBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let (store, root, sync_dir, engine) = setup_test_root_and_engine(
            &tmp,
            &server,
            SyncMode::ActiveTwoWay,
            64 * 1024 * 1024,
            32 * 1024,
        );

        fs::create_dir_all(sync_dir.join("SwapA")).unwrap();
        fs::create_dir_all(sync_dir.join("SwapB")).unwrap();
        fs::write(sync_dir.join("SwapA/only_a.txt"), b"from-a").unwrap();
        fs::write(sync_dir.join("SwapB/only_b.txt"), b"from-b").unwrap();
        fs::write(sync_dir.join("alpha.txt"), b"alpha-body").unwrap();
        fs::write(sync_dir.join("beta.txt"), b"beta-body").unwrap();

        let rep1 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
        assert!(matches!(rep1, SyncRunReport::Completed { uploads: 4, .. }));

        let id_swap_a = store
            .get_tracked_item_by_rel_path(root.id, "SwapA")
            .unwrap()
            .unwrap()
            .box_id;
        let id_swap_b = store
            .get_tracked_item_by_rel_path(root.id, "SwapB")
            .unwrap()
            .unwrap()
            .box_id;
        let id_alpha = store
            .get_tracked_item_by_rel_path(root.id, "alpha.txt")
            .unwrap()
            .unwrap()
            .box_id;
        let id_beta = store
            .get_tracked_item_by_rel_path(root.id, "beta.txt")
            .unwrap()
            .unwrap()
            .box_id;

        // Swap `SwapA <-> SwapB` and `alpha.txt <-> beta.txt` locally.
        fs::rename(sync_dir.join("SwapA"), sync_dir.join("SwapTmp")).unwrap();
        fs::rename(sync_dir.join("SwapB"), sync_dir.join("SwapA")).unwrap();
        fs::rename(sync_dir.join("SwapTmp"), sync_dir.join("SwapB")).unwrap();
        fs::rename(sync_dir.join("alpha.txt"), sync_dir.join("tmp_swap.txt")).unwrap();
        fs::rename(sync_dir.join("beta.txt"), sync_dir.join("alpha.txt")).unwrap();
        fs::rename(sync_dir.join("tmp_swap.txt"), sync_dir.join("beta.txt")).unwrap();

        state.lock().unwrap().op_log.clear();
        let rep2 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
        assert!(
            matches!(
                rep2,
                SyncRunReport::Completed {
                    uploads: 0,
                    uploads_rejected: 0,
                    ..
                }
            ),
            "cyclic folder and file swaps must succeed via temporary Box renames with 0 re-uploads and 0 rejections, got {rep2:?}"
        );

        let st = state.lock().unwrap();
        assert!(
            st.op_log
                .iter()
                .any(|entry| entry.contains("PUT_FOLDER:") && entry.contains(".openboxsync-swap-")),
            "folder 2-cycle must use a temporary .openboxsync-swap-* rename: {:?}",
            st.op_log
        );
        assert!(
            st.op_log
                .iter()
                .any(|entry| entry.contains("PUT_FILE:") && entry.contains(".openboxsync-swap-")),
            "file 2-cycle must use a temporary .openboxsync-swap-* rename: {:?}",
            st.op_log
        );
        let box_files = st.collect_rel_files("0");
        assert_eq!(
            box_files.get("SwapB/only_a.txt").map(Vec::as_slice),
            Some(b"from-a".as_slice())
        );
        assert_eq!(
            box_files.get("SwapA/only_b.txt").map(Vec::as_slice),
            Some(b"from-b".as_slice())
        );
        assert_eq!(
            box_files.get("beta.txt").map(Vec::as_slice),
            Some(b"alpha-body".as_slice())
        );
        assert_eq!(
            box_files.get("alpha.txt").map(Vec::as_slice),
            Some(b"beta-body".as_slice())
        );
        drop(st);

        assert_eq!(
            store
                .get_tracked_item_by_box_id(&id_swap_a)
                .unwrap()
                .unwrap()
                .rel_path,
            "SwapB"
        );
        assert_eq!(
            store
                .get_tracked_item_by_box_id(&id_swap_b)
                .unwrap()
                .unwrap()
                .rel_path,
            "SwapA"
        );
        assert_eq!(
            store
                .get_tracked_item_by_box_id(&id_alpha)
                .unwrap()
                .unwrap()
                .rel_path,
            "beta.txt"
        );
        assert_eq!(
            store
                .get_tracked_item_by_box_id(&id_beta)
                .unwrap()
                .unwrap()
                .rel_path,
            "alpha.txt"
        );
    }

    // Part B: `execute_remote_move_action` handles 409 `item_name_in_use`, 400 `item_name_invalid`,
    // and 404 `not_found` cleanly without aborting the sync batch.
    {
        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let (store, root, sync_dir, engine) = setup_test_root_and_engine(
            &tmp,
            &server,
            SyncMode::ActiveTwoWay,
            64 * 1024 * 1024,
            32 * 1024,
        );

        let now = openboxsync_core::db::format_utc(chrono::Utc::now());
        let seed_file = |rel_old: &str, rel_new: &str, box_id: &str, bytes: &[u8]| {
            let p_old = sync_dir.join(rel_old);
            fs::write(&p_old, bytes).unwrap();
            let meta = fs::symlink_metadata(&p_old).unwrap();
            let id = openboxsync_core::platform::file_identity_for_path(&p_old, Some(&meta));
            let mtime = openboxsync_core::transfers::metadata_mtime_ns(&meta);
            let item = openboxsync_core::db::TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: openboxsync_core::db::ItemType::File,
                rel_path: rel_old.to_string(),
                name: rel_old.to_string(),
                size: bytes.len() as i64,
                sha1: Some(sha1_hex(bytes)),
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime,
                local_dev: id.map(|x| x.dev),
                local_ino: id.map(|x| x.ino),
                sync_state: openboxsync_core::db::SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            };
            store.upsert_tracked_item(&item).unwrap();
            fs::rename(&p_old, sync_dir.join(rel_new)).unwrap();
        };

        seed_file("old_409.txt", "new_409.txt", "fid-409", b"payload-409");
        seed_file("old_400.txt", "new_400.txt", "fid-400", b"payload-400");
        seed_file("old_404.txt", "new_404.txt", "fid-404", b"payload-404");

        Mock::given(method("GET"))
            .and(path("/2.0/folders/0/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "entries": [
                    {
                        "id": "fid-409", "type": "file", "name": "old_409.txt",
                        "size": 11, "sha1": sha1_hex(b"payload-409"), "etag": "1",
                        "item_status": "active", "parent": { "id": "0", "type": "folder" }
                    },
                    {
                        "id": "fid-400", "type": "file", "name": "old_400.txt",
                        "size": 11, "sha1": sha1_hex(b"payload-400"), "etag": "1",
                        "item_status": "active", "parent": { "id": "0", "type": "folder" }
                    },
                    {
                        "id": "fid-404", "type": "file", "name": "old_404.txt",
                        "size": 11, "sha1": sha1_hex(b"payload-404"), "etag": "1",
                        "item_status": "active", "parent": { "id": "0", "type": "folder" }
                    }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("PUT"))
            .and(path("/2.0/files/fid-409"))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "type": "error", "status": 409, "code": "item_name_in_use",
                "message": "Item with the same name already exists"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/2.0/files/fid-400"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "type": "error", "status": 400, "code": "item_name_invalid",
                "message": "Invalid item name"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/2.0/files/fid-404"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "type": "error", "status": 404, "code": "not_found",
                "message": "File vanished"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let rep = engine
            .reconcile_local_full_disk_diff(&root)
            .await
            .expect("409/400/404 during remote move must NOT abort the sync pass");
        assert!(
            matches!(
                rep,
                SyncRunReport::Completed {
                    uploads_rejected: 2,
                    ..
                }
            ),
            "expected 2 recorded rejections (409 + 400) and clean untrack on 404, got {rep:?}"
        );
        assert_eq!(
            store
                .get_rejected_upload(root.id, "new_409.txt")
                .unwrap()
                .unwrap()
                .reason,
            UploadRejectionReason::NameConflict
        );
        assert_eq!(
            store
                .get_rejected_upload(root.id, "new_400.txt")
                .unwrap()
                .unwrap()
                .reason,
            UploadRejectionReason::NameConflict
        );
        assert!(
            store
                .get_tracked_item_by_box_id("fid-404")
                .unwrap()
                .is_none(),
            "404 on remote move must untrack the vanished Box ID cleanly"
        );
    }
}
