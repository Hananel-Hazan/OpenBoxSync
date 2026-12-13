use async_trait::async_trait;
use chrono::NaiveDate;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
#[cfg(not(windows))]
use openboxsync_core::db::UploadRejectionReason;
use openboxsync_core::db::{ItemType, StateStore, SyncMode};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ReconcilePolicy, SyncEngine, SyncRunReport};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::transfers::TransferConfig;
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct StaticAuth;

#[async_trait]
impl AuthProvider for StaticAuth {
    fn provider_name(&self) -> &'static str {
        "LiveChurnTestAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("live-churn-test-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("live-churn-test-token-refreshed".to_string())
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

fn try_decrement(counter: &AtomicUsize) -> bool {
    let mut cur = counter.load(Ordering::SeqCst);
    while cur > 0 {
        match counter.compare_exchange_weak(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn count_open_fds_under(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return 0;
    };
    entries
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .filter(|target| target.starts_with(dir))
        .count()
}

#[cfg(not(target_os = "linux"))]
fn count_open_fds_under(_dir: &Path) -> usize {
    0
}

fn bump_mtime_forward(path: &Path, secs: u64) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let target = std::time::SystemTime::now() + Duration::from_secs(secs);
        let _ = f.set_modified(target);
    }
}

#[derive(Clone)]
struct MockFolder {
    id: String,
    name: String,
    parent_id: Option<String>,
    etag: u64,
}

#[derive(Clone)]
struct MockFile {
    id: String,
    name: String,
    parent_id: String,
    bytes: Arc<Vec<u8>>,
    sha1: String,
    etag: u64,
    content_modified_at: String,
}

struct MockUploadSession {
    id: String,
    folder_id: Option<String>,
    existing_file_id: Option<String>,
    file_name: String,
    file_size: u64,
    parts: BTreeMap<u64, (String, Vec<u8>)>,
}

type RequestHook = Arc<dyn Fn(&str, &str, Option<&str>) + Send + Sync>;

struct LiveMockBoxState {
    base_url: String,
    next_id: u64,
    part_size: u64,
    folders: HashMap<String, MockFolder>,
    files: HashMap<String, MockFile>,
    sessions: HashMap<String, MockUploadSession>,
    empty_409_conflicts: bool,
    sessions_aborted: usize,
    chunked_commits: usize,
    get_file_info_calls: usize,
    delete_file_calls: usize,
    delete_folder_calls: usize,
}

impl LiveMockBoxState {
    fn new(base_url: String, root_id: &str, part_size: u64) -> Self {
        let mut folders = HashMap::new();
        folders.insert(
            root_id.to_string(),
            MockFolder {
                id: root_id.to_string(),
                name: "BoxRoot".to_string(),
                parent_id: None,
                etag: 1,
            },
        );
        Self {
            base_url,
            next_id: 20_000,
            part_size,
            folders,
            files: HashMap::new(),
            sessions: HashMap::new(),
            empty_409_conflicts: false,
            sessions_aborted: 0,
            chunked_commits: 0,
            get_file_info_calls: 0,
            delete_file_calls: 0,
            delete_folder_calls: 0,
        }
    }

    fn alloc_id(&mut self) -> String {
        self.next_id += 1;
        self.next_id.to_string()
    }

    fn seed_folder(&mut self, parent_id: &str, name: &str) -> MockFolder {
        let id = self.alloc_id();
        let f = MockFolder {
            id: id.clone(),
            name: name.to_string(),
            parent_id: Some(parent_id.to_string()),
            etag: 1,
        };
        self.folders.insert(id, f.clone());
        f
    }

    fn seed_file(&mut self, parent_id: &str, name: &str, data: Vec<u8>) -> MockFile {
        let id = self.alloc_id();
        let sha1 = sha1_hex(&data);
        let f = MockFile {
            id: id.clone(),
            name: name.to_string(),
            parent_id: parent_id.to_string(),
            bytes: Arc::new(data),
            sha1,
            etag: 1,
            content_modified_at: "2026-06-01T12:00:00Z".to_string(),
        };
        self.files.insert(id, f.clone());
        f
    }

    fn folder_json(&self, f: &MockFolder) -> Value {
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
            "modified_at": "2026-06-01T12:00:00Z",
        })
    }

    fn file_json(&self, f: &MockFile) -> Value {
        json!({
            "id": f.id,
            "type": "file",
            "name": f.name,
            "size": f.bytes.len(),
            "sha1": f.sha1,
            "etag": f.etag.to_string(),
            "parent": { "id": f.parent_id, "type": "folder" },
            "item_status": "active",
            "modified_at": f.content_modified_at,
            "content_modified_at": f.content_modified_at,
        })
    }

    /// Case-insensitive name collision check matching Box's real folder semantics.
    fn find_child_folder_ci(&self, parent_id: &str, name: &str) -> Option<&MockFolder> {
        self.folders.values().find(|f| {
            f.parent_id.as_deref() == Some(parent_id) && f.name.eq_ignore_ascii_case(name)
        })
    }

    fn find_child_file_ci(&self, parent_id: &str, name: &str) -> Option<&MockFile> {
        self.files
            .values()
            .find(|f| f.parent_id == parent_id && f.name.eq_ignore_ascii_case(name))
    }

    fn delete_folder_recursive(&mut self, folder_id: &str) -> bool {
        if !self.folders.contains_key(folder_id) {
            return false;
        }
        let mut to_remove = vec![folder_id.to_string()];
        let mut idx = 0;
        while idx < to_remove.len() {
            let cur = to_remove[idx].clone();
            idx += 1;
            let children: Vec<String> = self
                .folders
                .values()
                .filter(|f| f.parent_id.as_deref() == Some(cur.as_str()))
                .map(|f| f.id.clone())
                .collect();
            to_remove.extend(children);
        }
        for fid in &to_remove {
            self.folders.remove(fid);
            self.files.retain(|_, f| f.parent_id != *fid);
        }
        true
    }

    fn collect_rel_files(&self, root_id: &str) -> HashMap<String, (String, Vec<u8>)> {
        let mut out = HashMap::new();
        let mut stack = vec![(root_id.to_string(), String::new())];
        while let Some((fid, prefix)) = stack.pop() {
            for f in self.files.values().filter(|f| f.parent_id == fid) {
                let rel = if prefix.is_empty() {
                    f.name.clone()
                } else {
                    format!("{prefix}/{}", f.name)
                };
                out.insert(rel, (f.sha1.clone(), f.bytes.as_ref().clone()));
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

struct LiveMockBoxResponder {
    state: Arc<Mutex<LiveMockBoxState>>,
    transient_503_budget: Arc<AtomicUsize>,
    transient_429_budget: Arc<AtomicUsize>,
    fault_counter: Arc<AtomicUsize>,
    hook: Option<RequestHook>,
}

impl LiveMockBoxResponder {
    fn new(state: Arc<Mutex<LiveMockBoxState>>) -> Self {
        Self {
            state,
            transient_503_budget: Arc::new(AtomicUsize::new(0)),
            transient_429_budget: Arc::new(AtomicUsize::new(0)),
            fault_counter: Arc::new(AtomicUsize::new(0)),
            hook: None,
        }
    }

    fn with_hook(mut self, hook: RequestHook) -> Self {
        self.hook = Some(hook);
        self
    }

    fn maybe_inject_fault(&self, method: &str, path: &str) -> Option<ResponseTemplate> {
        let idempotent = method == "GET"
            || (method == "PUT" && path.starts_with("/api/2.0/files/upload_sessions/"));
        if !idempotent {
            return None;
        }
        let n = self.fault_counter.fetch_add(1, Ordering::Relaxed);
        if !n.is_multiple_of(13) {
            return None;
        }
        if try_decrement(&self.transient_503_budget) {
            return Some(ResponseTemplate::new(503).set_body_json(json!({
                "type": "error",
                "status": 503,
                "code": "unavailable",
                "message": "Simulated transient 503"
            })));
        }
        if try_decrement(&self.transient_429_budget) {
            return Some(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "0")
                    .set_body_json(json!({
                        "type": "error",
                        "status": 429,
                        "code": "rate_limit_exceeded",
                        "message": "Simulated transient 429"
                    })),
            );
        }
        None
    }
}

impl Respond for LiveMockBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let path = req.url.path().to_string();

        if let Some(fault) = self.maybe_inject_fault(method, &path) {
            return fault;
        }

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

        // Create folder: POST /2.0/folders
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
                    "type": "error", "status": 404, "code": "not_found", "message": "Parent missing"
                }));
            }
            if let Some(existing) = st.find_child_folder_ci(&parent_id, &name).cloned() {
                let conflicts = if st.empty_409_conflicts {
                    json!([])
                } else {
                    json!([{ "id": existing.id, "type": "folder", "name": existing.name }])
                };
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item with the same name already exists",
                    "context_info": { "conflicts": conflicts }
                }));
            }
            if let Some(existing) = st.find_child_file_ci(&parent_id, &name).cloned() {
                let conflicts = if st.empty_409_conflicts {
                    json!([])
                } else {
                    json!([{ "id": existing.id, "type": "file", "name": existing.name }])
                };
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "File with the same name already exists",
                    "context_info": { "conflicts": conflicts }
                }));
            }
            let folder = st.seed_folder(&parent_id, &name);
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
                        return ResponseTemplate::new(404);
                    };
                    if let Some(new_name) = body["name"].as_str() {
                        f.name = new_name.to_string();
                    }
                    if let Some(new_parent) = body["parent"]["id"].as_str() {
                        f.parent_id = Some(new_parent.to_string());
                    }
                    f.etag += 1;
                    st.folders.insert(fid.to_string(), f.clone());
                    return ResponseTemplate::new(200).set_body_json(st.folder_json(&f));
                }
                "DELETE" => {
                    st.delete_folder_calls += 1;
                    if st.delete_folder_recursive(fid) {
                        return ResponseTemplate::new(204);
                    }
                    return ResponseTemplate::new(404);
                }
                _ => {}
            }
        }

        // File download: GET /2.0/files/{id}/content
        if method == "GET" && path.starts_with("/2.0/files/") && path.ends_with("/content") {
            let fid = path
                .trim_start_matches("/2.0/files/")
                .trim_end_matches("/content");
            let st = self.state.lock().unwrap();
            let Some(f) = st.files.get(fid) else {
                return ResponseTemplate::new(404);
            };
            return ResponseTemplate::new(200)
                .insert_header("etag", f.etag.to_string())
                .set_body_bytes(f.bytes.as_ref().clone());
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
                    st.get_file_info_calls += 1;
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
                    if let Some(new_name) = body["name"].as_str() {
                        f.name = new_name.to_string();
                    }
                    if let Some(new_parent) = body["parent"]["id"].as_str() {
                        f.parent_id = new_parent.to_string();
                    }
                    f.etag += 1;
                    st.files.insert(fid.to_string(), f.clone());
                    return ResponseTemplate::new(200).set_body_json(st.file_json(&f));
                }
                "DELETE" => {
                    st.delete_file_calls += 1;
                    if st.files.remove(fid).is_some() {
                        return ResponseTemplate::new(204);
                    }
                    return ResponseTemplate::new(404);
                }
                _ => {}
            }
        }

        // Small upload new file: POST /api/2.0/files/content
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
            if !st.folders.contains_key(&parent_id) {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Parent missing"
                }));
            }
            if let Some(existing) = st.find_child_file_ci(&parent_id, &name).cloned() {
                let conflicts = if st.empty_409_conflicts {
                    json!([])
                } else {
                    json!([{ "id": existing.id, "type": "file", "name": existing.name }])
                };
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item with the same name already exists",
                    "context_info": { "conflicts": conflicts }
                }));
            }
            if let Some(existing) = st.find_child_folder_ci(&parent_id, &name).cloned() {
                let conflicts = if st.empty_409_conflicts {
                    json!([])
                } else {
                    json!([{ "id": existing.id, "type": "folder", "name": existing.name }])
                };
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Folder with the same name already exists",
                    "context_info": { "conflicts": conflicts }
                }));
            }
            let mut f = st.seed_file(&parent_id, &name, bytes);
            if let Some(cma) = attrs["content_modified_at"].as_str() {
                f.content_modified_at = cma.to_string();
                st.files.insert(f.id.clone(), f.clone());
            }
            return ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [st.file_json(&f)]
            }));
        }

        // Small upload new version: POST /api/2.0/files/{id}/content
        if method == "POST"
            && path.starts_with("/api/2.0/files/")
            && path.ends_with("/content")
            && !path.contains("upload_sessions")
        {
            let fid = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/content");
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let if_match = req
                .headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            if let Some(ref h) = self.hook {
                h(method, &path, Some(fid));
            }
            let mut st = self.state.lock().unwrap();
            let Some(mut f) = st.files.get(fid).cloned() else {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "File missing"
                }));
            };
            if let Some(expected) = if_match {
                if expected != f.etag.to_string() {
                    return ResponseTemplate::new(412).set_body_json(json!({
                        "type": "error",
                        "status": 412,
                        "code": "precondition_failed",
                        "message": "If-Match etag mismatch"
                    }));
                }
            }
            f.sha1 = sha1_hex(&bytes);
            f.bytes = Arc::new(bytes);
            f.etag += 1;
            if let Some(cma) = attrs["content_modified_at"].as_str() {
                f.content_modified_at = cma.to_string();
            }
            st.files.insert(fid.to_string(), f.clone());
            return ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [st.file_json(&f)]
            }));
        }

        // Chunked create upload session (new file): POST /api/2.0/files/upload_sessions
        if method == "POST" && path == "/api/2.0/files/upload_sessions" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let folder_id = body["folder_id"].as_str().unwrap_or("0").to_string();
            let file_name = body["file_name"].as_str().unwrap_or_default().to_string();
            let file_size = body["file_size"].as_u64().unwrap_or(0);
            if let Some(ref h) = self.hook {
                h(method, &path, Some(&file_name));
            }
            let mut st = self.state.lock().unwrap();
            if let Some(existing) = st.find_child_file_ci(&folder_id, &file_name).cloned() {
                let conflicts = if st.empty_409_conflicts {
                    json!([])
                } else {
                    json!([{ "id": existing.id, "type": "file", "name": existing.name }])
                };
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "File exists",
                    "context_info": { "conflicts": conflicts }
                }));
            }
            let sid = format!("sess-{}", st.alloc_id());
            let part_size = st.part_size;
            let total_parts = file_size.div_ceil(part_size).max(1);
            let endpoints = json!({
                "upload_part": format!("{}/api/2.0/files/upload_sessions/{sid}", st.base_url),
                "commit": format!("{}/api/2.0/files/upload_sessions/{sid}/commit", st.base_url),
                "abort": format!("{}/api/2.0/files/upload_sessions/{sid}", st.base_url),
                "list_parts": format!("{}/api/2.0/files/upload_sessions/{sid}/parts", st.base_url),
                "status": format!("{}/api/2.0/files/upload_sessions/{sid}", st.base_url),
            });
            st.sessions.insert(
                sid.clone(),
                MockUploadSession {
                    id: sid.clone(),
                    folder_id: Some(folder_id),
                    existing_file_id: None,
                    file_name,
                    file_size,
                    parts: BTreeMap::new(),
                },
            );
            return ResponseTemplate::new(201).set_body_json(json!({
                "id": sid,
                "type": "upload_session",
                "part_size": part_size,
                "total_parts": total_parts,
                "num_parts_processed": 0,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": endpoints,
            }));
        }

        // Chunked create upload session (version): POST /api/2.0/files/{id}/upload_sessions
        if method == "POST"
            && path.starts_with("/api/2.0/files/")
            && path.ends_with("/upload_sessions")
        {
            let fid = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/upload_sessions");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let file_size = body["file_size"].as_u64().unwrap_or(0);
            if let Some(ref h) = self.hook {
                h(method, &path, Some(fid));
            }
            let mut st = self.state.lock().unwrap();
            let Some(existing) = st.files.get(fid).cloned() else {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Not Found"
                }));
            };
            let sid = format!("sess-{}", st.alloc_id());
            let part_size = st.part_size;
            let total_parts = file_size.div_ceil(part_size).max(1);
            let endpoints = json!({
                "upload_part": format!("{}/api/2.0/files/upload_sessions/{sid}", st.base_url),
                "commit": format!("{}/api/2.0/files/upload_sessions/{sid}/commit", st.base_url),
                "abort": format!("{}/api/2.0/files/upload_sessions/{sid}", st.base_url),
                "list_parts": format!("{}/api/2.0/files/upload_sessions/{sid}/parts", st.base_url),
                "status": format!("{}/api/2.0/files/upload_sessions/{sid}", st.base_url),
            });
            st.sessions.insert(
                sid.clone(),
                MockUploadSession {
                    id: sid.clone(),
                    folder_id: Some(existing.parent_id.clone()),
                    existing_file_id: Some(existing.id.clone()),
                    file_name: existing.name.clone(),
                    file_size,
                    parts: BTreeMap::new(),
                },
            );
            return ResponseTemplate::new(201).set_body_json(json!({
                "id": sid,
                "type": "upload_session",
                "part_size": part_size,
                "total_parts": total_parts,
                "num_parts_processed": 0,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": endpoints,
            }));
        }

        // Chunked delta plan probe: POST /api/2.0/files/upload_sessions/{sid}/plan
        if method == "POST"
            && path.starts_with("/api/2.0/files/upload_sessions/")
            && path.ends_with("/plan")
        {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .trim_end_matches("/plan");
            if let Some(ref h) = self.hook {
                h(method, &path, Some(sid));
            }
            return ResponseTemplate::new(404).set_body_json(json!({
                "type": "error", "status": 404, "code": "not_found", "message": "delta plan unsupported in mock"
            }));
        }

        // Chunked commit: POST /api/2.0/files/upload_sessions/{sid}/commit
        if method == "POST"
            && path.starts_with("/api/2.0/files/upload_sessions/")
            && path.ends_with("/commit")
        {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .trim_end_matches("/commit");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let if_match = req
                .headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let mut st = self.state.lock().unwrap();
            let Some(sess) = st.sessions.remove(sid) else {
                return ResponseTemplate::new(404);
            };
            let mut assembled = Vec::with_capacity(sess.file_size as usize);
            for (_, (_, part_bytes)) in sess.parts {
                assembled.extend_from_slice(&part_bytes);
            }
            if assembled.len() as u64 != sess.file_size {
                return ResponseTemplate::new(400).set_body_json(json!({
                    "type": "error", "status": 400, "code": "bad_request", "message": "Assembled size mismatch"
                }));
            }
            let sha = sha1_hex(&assembled);
            // Verify client digest header matches assembled bytes!
            if let Some(digest_hdr) = req.headers.get("digest").and_then(|v| v.to_str().ok()) {
                use base64::Engine as _;
                let expected = format!(
                    "sha={}",
                    base64::engine::general_purpose::STANDARD.encode(Sha1::digest(&assembled))
                );
                if digest_hdr != expected {
                    return ResponseTemplate::new(400).set_body_json(json!({
                        "type": "error", "status": 400, "code": "bad_digest", "message": "Digest mismatch"
                    }));
                }
            }
            st.chunked_commits += 1;
            if let Some(existing_id) = sess.existing_file_id {
                let Some(mut f) = st.files.get(&existing_id).cloned() else {
                    return ResponseTemplate::new(404);
                };
                if let Some(expected) = if_match {
                    if expected != f.etag.to_string() {
                        return ResponseTemplate::new(412).set_body_json(json!({
                            "type": "error", "status": 412, "code": "precondition_failed", "message": "etag mismatch"
                        }));
                    }
                }
                f.bytes = Arc::new(assembled);
                f.sha1 = sha;
                f.etag += 1;
                if let Some(cma) = body["attributes"]["content_modified_at"].as_str() {
                    f.content_modified_at = cma.to_string();
                }
                st.files.insert(existing_id, f.clone());
                return ResponseTemplate::new(201).set_body_json(json!({
                    "total_count": 1,
                    "entries": [st.file_json(&f)]
                }));
            } else {
                let parent_id = sess.folder_id.unwrap_or_else(|| "0".to_string());
                let mut f = st.seed_file(&parent_id, &sess.file_name, assembled);
                if let Some(cma) = body["attributes"]["content_modified_at"].as_str() {
                    f.content_modified_at = cma.to_string();
                    st.files.insert(f.id.clone(), f.clone());
                }
                return ResponseTemplate::new(201).set_body_json(json!({
                    "total_count": 1,
                    "entries": [st.file_json(&f)]
                }));
            }
        }

        // Chunked list parts: GET /api/2.0/files/upload_sessions/{sid}/parts
        if method == "GET"
            && path.starts_with("/api/2.0/files/upload_sessions/")
            && path.ends_with("/parts")
        {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .trim_end_matches("/parts");
            let st = self.state.lock().unwrap();
            let Some(sess) = st.sessions.get(sid) else {
                return ResponseTemplate::new(404);
            };
            let entries: Vec<Value> = sess
                .parts
                .iter()
                .map(|(offset, (part_id, bytes))| {
                    json!({
                        "part_id": part_id,
                        "offset": offset,
                        "size": bytes.len(),
                        "sha1": sha1_hex(bytes),
                    })
                })
                .collect();
            return ResponseTemplate::new(200).set_body_json(json!({
                "entries": entries,
                "total_count": entries.len(),
                "limit": 1000,
                "offset": 0,
            }));
        }

        // Chunked upload part / abort: PUT or DELETE /api/2.0/files/upload_sessions/{sid}
        if path.starts_with("/api/2.0/files/upload_sessions/")
            && !path.ends_with("/commit")
            && !path.ends_with("/parts")
        {
            let sid = path.trim_start_matches("/api/2.0/files/upload_sessions/");
            if method == "DELETE" {
                let mut st = self.state.lock().unwrap();
                st.sessions.remove(sid);
                st.sessions_aborted += 1;
                return ResponseTemplate::new(204);
            }
            if method == "PUT" {
                let cr = req
                    .headers
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                let offset: u64 = cr
                    .trim_start_matches("bytes ")
                    .split('-')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let file_name_opt = {
                    let st = self.state.lock().unwrap();
                    st.sessions.get(sid).map(|s| s.file_name.clone())
                };
                if let Some(ref h) = self.hook {
                    let tag = format!("{}:{offset}", file_name_opt.as_deref().unwrap_or(sid));
                    h(method, &path, Some(&tag));
                }
                let mut st = self.state.lock().unwrap();
                let Some(sess) = st.sessions.get_mut(sid) else {
                    return ResponseTemplate::new(404);
                };
                let part_id = format!("p-{}-{offset}", sess.id);
                let sha = sha1_hex(&req.body);
                let len = req.body.len();
                sess.parts
                    .insert(offset, (part_id.clone(), req.body.clone()));
                return ResponseTemplate::new(200).set_body_json(json!({
                    "part": {
                        "part_id": part_id,
                        "offset": offset,
                        "size": len,
                        "sha1": sha,
                    }
                }));
            }
        }

        ResponseTemplate::new(404).set_body_json(json!({
            "type": "error", "status": 404, "code": "not_found", "message": format!("unhandled {method} {path}")
        }))
    }
}

fn setup_engine(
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
    let db_path = tmp.path().join("state.db");
    let store = Arc::new(StateStore::open(&db_path).unwrap());
    let sync_dir = tmp.path().join("BoxRoot");
    fs::create_dir_all(&sync_dir).unwrap();
    let mt = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let root = initialize_sync_root(&store, &mt, "0", "BoxRoot", mode, &sync_dir, None).unwrap();

    let cfg = BoxApiConfig {
        api_base_url: server.uri(),
        upload_base_url: server.uri(),
        max_retries: 4,
        ..BoxApiConfig::default()
    };
    let client = BoxApiClient::new(Arc::new(StaticAuth), cfg).unwrap();
    let policy = ReconcilePolicy {
        hostname: "test-host".to_string(),
        today: Some(NaiveDate::from_ymd_opt(2026, 12, 12).unwrap()),
        ..ReconcilePolicy::default()
    };
    let executor = TwoLaneExecutor::new(QueueConfig {
        fast_lane_workers: 4,
        heavy_lane_workers: 2,
        heavy_threshold_bytes: chunked_threshold,
    });
    let transfer_config = TransferConfig {
        chunked_threshold_bytes: chunked_threshold,
        part_upload_concurrency: 2,
        hash_buffer_bytes: part_size as usize,
        enable_delta_plan: true,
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

#[tokio::test]
async fn test_small_file_edited_same_size_and_atomically_replaced_during_upload_never_loses_v2() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(LiveMockBoxState::new(
        server.uri(),
        "0",
        32 * 1024,
    )));
    let (store, root, sync_dir, engine) =
        setup_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);

    let note_path = sync_dir.join("note.txt");
    let atomic_path = sync_dir.join("atomic.txt");
    fs::write(&note_path, b"version-1-aaaaaa").unwrap();
    fs::write(&atomic_path, b"atomic-v1-111111").unwrap();

    // Mutate BOTH files right while their HTTP POST is executing on the server (same byte size!).
    let mutated_note = Arc::new(AtomicBool::new(false));
    let mutated_atomic = Arc::new(AtomicBool::new(false));
    let note_c = note_path.clone();
    let atomic_c = atomic_path.clone();
    let mutated_note_c = Arc::clone(&mutated_note);
    let mutated_atomic_c = Arc::clone(&mutated_atomic);
    let hook: RequestHook = Arc::new(move |method, path, tag| {
        if method == "POST" && path == "/api/2.0/files/content" {
            if tag == Some("note.txt") && !mutated_note_c.swap(true, Ordering::SeqCst) {
                fs::write(&note_c, b"version-2-bbbbbb").unwrap();
                bump_mtime_forward(&note_c, 5);
            } else if tag == Some("atomic.txt") && !mutated_atomic_c.swap(true, Ordering::SeqCst) {
                let tmp_f = atomic_c.with_extension("tmp");
                fs::write(&tmp_f, b"atomic-v2-222222").unwrap();
                bump_mtime_forward(&tmp_f, 5);
                fs::rename(&tmp_f, &atomic_c).unwrap();
            }
        }
    });

    Mock::given(any())
        .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)).with_hook(hook))
        .mount(&server)
        .await;

    // Pass 1 uploads v1, and MUST record pre-read metadata so v2 is NOT silently swallowed.
    let rep1 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep1 {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 2),
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(mutated_note.load(Ordering::SeqCst));
    assert!(mutated_atomic.load(Ordering::SeqCst));

    {
        let st = state.lock().unwrap();
        let remote = st.collect_rel_files("0");
        assert_eq!(remote["note.txt"].1, b"version-1-aaaaaa");
        assert_eq!(remote["atomic.txt"].1, b"atomic-v1-111111");
    }

    // Pass 2 MUST detect BOTH same-size edits and upload v2 to Box!
    let rep2 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep2 {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 2),
        other => panic!("expected Completed, got {other:?}"),
    }
    {
        let st = state.lock().unwrap();
        let remote = st.collect_rel_files("0");
        assert_eq!(remote["note.txt"].1, b"version-2-bbbbbb");
        assert_eq!(remote["atomic.txt"].1, b"atomic-v2-222222");
    }
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 2);
}

#[tokio::test]
async fn test_chunked_single_pass_and_two_pass_abort_cleanly_on_mid_upload_mutation_and_truncation()
{
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let part_size = 32 * 1024;
    let threshold = 64 * 1024;
    let state = Arc::new(Mutex::new(LiveMockBoxState::new(
        server.uri(),
        "0",
        part_size,
    )));
    let (store, root, sync_dir, engine) = setup_engine(
        &tmp,
        &server,
        SyncMode::BackupUploadOnly,
        threshold,
        part_size,
    );

    let live_path = sync_dir.join("live_single.bin");
    let trunc_path = sync_dir.join("truncated.bin");
    let healthy_path = sync_dir.join("healthy.bin");
    let delta_path = sync_dir.join("delta_target.bin");

    let live_v1 = deterministic_bytes(128 * 1024, 1);
    let live_v2 = deterministic_bytes(128 * 1024, 2);
    let trunc_v1 = deterministic_bytes(128 * 1024, 3);
    let trunc_v2 = deterministic_bytes(10 * 1024, 4);
    let healthy_bytes = deterministic_bytes(96 * 1024, 5);
    let delta_v1 = deterministic_bytes(128 * 1024, 6);

    fs::write(&live_path, &live_v1).unwrap();
    fs::write(&trunc_path, &trunc_v1).unwrap();
    fs::write(&healthy_path, &healthy_bytes).unwrap();
    fs::write(&delta_path, &delta_v1).unwrap();

    // Hook: while Part 0 of `live_single.bin` and `truncated.bin` are being PUT, mutate & truncate them!
    let live_mutated = Arc::new(AtomicBool::new(false));
    let trunc_mutated = Arc::new(AtomicBool::new(false));
    let delta_mutated = Arc::new(AtomicBool::new(false));

    let live_p = live_path.clone();
    let trunc_p = trunc_path.clone();
    let delta_p = delta_path.clone();
    let live_v2_c = live_v2.clone();
    let trunc_v2_c = trunc_v2.clone();
    let live_flag = Arc::clone(&live_mutated);
    let trunc_flag = Arc::clone(&trunc_mutated);
    let delta_flag = Arc::clone(&delta_mutated);
    let delta_arm = Arc::new(AtomicBool::new(false));
    let delta_arm_c = Arc::clone(&delta_arm);

    let hook: RequestHook = Arc::new(move |method, path, tag| {
        if method == "PUT" && path.starts_with("/api/2.0/files/upload_sessions/") {
            if tag == Some("live_single.bin:0") && !live_flag.swap(true, Ordering::SeqCst) {
                fs::write(&live_p, &live_v2_c).unwrap();
                bump_mtime_forward(&live_p, 10);
            } else if tag == Some("truncated.bin:0") && !trunc_flag.swap(true, Ordering::SeqCst) {
                fs::write(&trunc_p, &trunc_v2_c).unwrap();
                bump_mtime_forward(&trunc_p, 10);
            }
        }
        // For Pass 3 (delta two-pass version upload): mutate delta_target.bin right when the
        // `/plan` endpoint is called (strictly after Pass 1 hashing and before Pass 2 range read!).
        if method == "POST"
            && path.ends_with("/plan")
            && delta_arm_c.load(Ordering::SeqCst)
            && !delta_flag.swap(true, Ordering::SeqCst)
        {
            let mut corrupted = fs::read(&delta_p).unwrap();
            corrupted[80 * 1024] ^= 0xFF;
            fs::write(&delta_p, &corrupted).unwrap();
            bump_mtime_forward(&delta_p, 20);
        }
    });

    Mock::given(any())
        .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)).with_hook(hook))
        .mount(&server)
        .await;

    // Pass 1: live_single.bin & truncated.bin mutate mid-streaming -> abort cleanly, 0 torn commits;
    // healthy.bin & delta_target.bin upload cleanly in the same pass!
    let rep1 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep1 {
        SyncRunReport::Completed {
            uploads,
            uploads_rejected,
            ..
        } => {
            assert_eq!(uploads, 2, "healthy.bin + delta_target.bin must finish");
            assert_eq!(
                uploads_rejected, 0,
                "transient local mutations must not permanently reject"
            );
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(live_mutated.load(Ordering::SeqCst));
    assert!(trunc_mutated.load(Ordering::SeqCst));
    {
        let st = state.lock().unwrap();
        assert!(
            st.sessions_aborted >= 2,
            "mutated & truncated chunked sessions must issue DELETE abort, got {}",
            st.sessions_aborted
        );
        assert!(
            st.sessions.is_empty(),
            "no orphaned upload sessions should remain on Box"
        );
        let remote = st.collect_rel_files("0");
        assert!(!remote.contains_key("live_single.bin"));
        assert!(!remote.contains_key("truncated.bin"));
        assert_eq!(remote["healthy.bin"].0, sha1_hex(&healthy_bytes));
        assert_eq!(remote["delta_target.bin"].0, sha1_hex(&delta_v1));
    }
    assert!(store
        .list_active_transfer_sessions(chrono::Utc::now())
        .unwrap()
        .is_empty());
    assert!(store
        .list_rejected_uploads_for_root(root.id)
        .unwrap()
        .is_empty());

    // Pass 2: live_single.bin & truncated.bin are now stable -> both upload cleanly with exact final SHA-1s!
    let rep2 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep2 {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 2),
        other => panic!("expected Completed, got {other:?}"),
    }
    {
        let st = state.lock().unwrap();
        let remote = st.collect_rel_files("0");
        assert_eq!(remote["live_single.bin"].0, sha1_hex(&live_v2));
        assert_eq!(remote["truncated.bin"].0, sha1_hex(&trunc_v2));
    }

    // Pass 3 (Two-pass delta version upload): edit delta_target.bin and arm mid-transfer mutation!
    let mut delta_v2 = delta_v1.clone();
    delta_v2[70 * 1024] ^= 0x5A;
    fs::write(&delta_path, &delta_v2).unwrap();
    bump_mtime_forward(&delta_path, 15);
    delta_arm.store(true, Ordering::SeqCst);

    let aborts_before = state.lock().unwrap().sessions_aborted;
    let rep3 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep3 {
        SyncRunReport::Completed { uploads, .. } => {
            assert_eq!(
                uploads, 0,
                "mid-delta mutation must skip without committing torn bytes"
            );
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(delta_mutated.load(Ordering::SeqCst));
    {
        let st = state.lock().unwrap();
        assert!(
            st.sessions_aborted > aborts_before,
            "two-pass delta mutation must abort Box upload session"
        );
        // Box must still hold untouched v1 bytes (never torn v2/v3 mix!).
        assert_eq!(
            st.collect_rel_files("0")["delta_target.bin"].0,
            sha1_hex(&delta_v1)
        );
    }
    assert!(store
        .list_active_transfer_sessions(chrono::Utc::now())
        .unwrap()
        .is_empty());

    // Pass 4: delta_target.bin is now stable -> uploads cleanly and matches disk SHA-1 100%!
    let final_disk_delta = fs::read(&delta_path).unwrap();
    let rep4 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep4 {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
        other => panic!("expected Completed, got {other:?}"),
    }
    assert_eq!(
        state.lock().unwrap().collect_rel_files("0")["delta_target.bin"].0,
        sha1_hex(&final_disk_delta)
    );
}

#[cfg(unix)]
struct ChmodRestoreGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for ChmodRestoreGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

#[tokio::test]
async fn test_scan_tolerates_unreadable_and_vanished_dirs_without_remote_deletes() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(LiveMockBoxState::new(
        server.uri(),
        "0",
        32 * 1024,
    )));
    let (store, root, sync_dir, engine) =
        setup_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);

    // Seed initial synced files including a directory that will later become unreadable.
    fs::create_dir_all(sync_dir.join("locked_dir")).unwrap();
    fs::write(sync_dir.join("locked_dir/secret.txt"), b"top-secret-data").unwrap();
    fs::write(sync_dir.join("keep.txt"), b"steady-file").unwrap();

    // Hook to delete depth-1 `a_trigger_dir/ephem_sub` right when depth-0 `a_trigger_dir` is
    // created on Box (deterministically testing vanished subfolder between scan & depth-1 creation!).
    let ephemeral_dir = sync_dir.join("a_trigger_dir/ephem_sub");
    let ephem_c = ephemeral_dir.clone();
    let hook: RequestHook = Arc::new(move |method, path, tag| {
        if method == "POST" && path == "/2.0/folders" && tag == Some("a_trigger_dir") {
            let _ = fs::remove_dir_all(&ephem_c);
        }
    });

    Mock::given(any())
        .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)).with_hook(hook))
        .mount(&server)
        .await;

    engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    assert!(state
        .lock()
        .unwrap()
        .collect_rel_files("0")
        .contains_key("locked_dir/secret.txt"));

    // Create trigger dir (depth 0) + ephemeral child dir (depth 1) + grandchild (depth 2), plus healthy file.
    fs::create_dir_all(ephemeral_dir.join("nested")).unwrap();
    fs::write(ephemeral_dir.join("nested/shortlived.txt"), b"gone-soon").unwrap();
    fs::write(sync_dir.join("fresh.txt"), b"brand-new-sibling").unwrap();

    // On Unix (when not running as root), chmod 000 `locked_dir` to test EACCES scan resilience.
    #[cfg(unix)]
    let _guard = {
        use std::os::unix::fs::PermissionsExt;
        let locked_path = sync_dir.join("locked_dir");
        fs::set_permissions(&locked_path, fs::Permissions::from_mode(0o000)).unwrap();
        ChmodRestoreGuard {
            path: locked_path,
            mode: 0o755,
        }
    };

    let rep = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep {
        SyncRunReport::Completed { remote_deletes, .. } => {
            assert_eq!(
                remote_deletes, 0,
                "unreadable directory must NEVER cause DeleteRemote on Box"
            );
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    let st = state.lock().unwrap();
    let remote_files = st.collect_rel_files("0");
    let remote_folders = st.collect_rel_folders("0");
    assert_eq!(remote_files["locked_dir/secret.txt"].1, b"top-secret-data");
    assert_eq!(remote_files["fresh.txt"].1, b"brand-new-sibling");
    assert!(
        !remote_files.contains_key("a_trigger_dir/ephem_sub/nested/shortlived.txt"),
        "vanished child file must not upload"
    );
    assert!(
        !remote_folders
            .iter()
            .any(|f| f.starts_with("a_trigger_dir/ephem_sub")),
        "vanished directory must NOT leave zombie folders on Box: {remote_folders:?}"
    );
    assert_eq!(st.delete_file_calls, 0);
    assert_eq!(st.delete_folder_calls, 0);
    assert!(
        store
            .get_tracked_item_by_rel_path(root.id, "locked_dir/secret.txt")
            .unwrap()
            .is_some(),
        "tracked item inside unreadable directory must stay preserved in SQLite"
    );
}

#[tokio::test]
async fn test_file_folder_type_swap_both_directions_converges_in_single_pass() {
    for mode in [SyncMode::ActiveTwoWay, SyncMode::BackupUploadOnly] {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(LiveMockBoxState::new(
            server.uri(),
            "0",
            32 * 1024,
        )));
        let (store, root, sync_dir, engine) =
            setup_engine(&tmp, &server, mode, 64 * 1024, 32 * 1024);

        Mock::given(any())
            .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        // Initial state: `swap_f2d` is a File; `swap_d2f` is a Folder containing `old.txt`.
        fs::write(sync_dir.join("swap_f2d"), b"original-file").unwrap();
        fs::create_dir_all(sync_dir.join("swap_d2f")).unwrap();
        fs::write(sync_dir.join("swap_d2f/old.txt"), b"old-folder-child").unwrap();

        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        {
            let st = state.lock().unwrap();
            let rf = st.collect_rel_files("0");
            assert_eq!(rf["swap_f2d"].1, b"original-file");
            assert_eq!(rf["swap_d2f/old.txt"].1, b"old-folder-child");
        }

        // Perform simultaneous File -> Folder and Folder -> File type-swaps locally!
        fs::remove_file(sync_dir.join("swap_f2d")).unwrap();
        fs::create_dir_all(sync_dir.join("swap_f2d")).unwrap();
        fs::write(sync_dir.join("swap_f2d/child.txt"), b"new-folder-child").unwrap();

        fs::remove_dir_all(sync_dir.join("swap_d2f")).unwrap();
        fs::write(sync_dir.join("swap_d2f"), b"now-a-regular-file").unwrap();

        let rep = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        match rep {
            SyncRunReport::Completed { .. } => {}
            other => panic!("mode={mode:?} expected Completed, got {other:?}"),
        }

        // Both ActiveTwoWay and BackupUploadOnly delete old Box items first and replace cleanly
        // in 1 single pass (zero MissingParentFolder, zero stale tracked rows)!
        {
            let st = state.lock().unwrap();
            let rf = st.collect_rel_files("0");
            assert_eq!(
                rf.get("swap_f2d/child.txt").map(|v| v.1.as_slice()),
                Some(b"new-folder-child".as_slice()),
                "mode={mode:?} File->Folder replacement must converge in 1 pass"
            );
            assert_eq!(
                rf.get("swap_d2f").map(|v| v.1.as_slice()),
                Some(b"now-a-regular-file".as_slice()),
                "mode={mode:?} Folder->File replacement must converge in 1 pass"
            );
            assert!(!rf.contains_key("swap_f2d"));
            assert!(!rf.contains_key("swap_d2f/old.txt"));
        }

        // Second pass must be a clean 0-action no-op in both modes.
        let rep2 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        match rep2 {
            SyncRunReport::Completed {
                actions_executed, ..
            } => assert_eq!(actions_executed, 0),
            other => panic!("mode={mode:?} expected clean no-op, got {other:?}"),
        }
        assert_eq!(
            store
                .get_tracked_item_by_rel_path(root.id, "swap_f2d")
                .unwrap()
                .unwrap()
                .item_type,
            ItemType::Folder
        );
        assert_eq!(
            store
                .get_tracked_item_by_rel_path(root.id, "swap_d2f")
                .unwrap()
                .unwrap()
                .item_type,
            ItemType::File
        );
    }
}

#[tokio::test]
async fn test_checkpointed_backup_catches_new_top_level_folder_created_mid_pass() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(LiveMockBoxState::new(
        server.uri(),
        "0",
        32 * 1024,
    )));
    let (_store, root, sync_dir, engine) = setup_engine(
        &tmp,
        &server,
        SyncMode::BackupUploadOnly,
        64 * 1024,
        32 * 1024,
    );
    let engine = engine.with_backup_subtree_checkpoint_threshold(2);

    fs::create_dir_all(sync_dir.join("unit_a")).unwrap();
    fs::write(sync_dir.join("unit_a/a.txt"), b"alpha-data").unwrap();
    fs::create_dir_all(sync_dir.join("unit_b")).unwrap();
    fs::write(sync_dir.join("unit_b/b.txt"), b"beta-data").unwrap();

    // While `unit_a/a.txt` is uploading, create a brand-new top-level folder `unit_c_late/`!
    let created_late = Arc::new(AtomicBool::new(false));
    let sync_c = sync_dir.clone();
    let created_c = Arc::clone(&created_late);
    let hook: RequestHook = Arc::new(move |method, path, tag| {
        if method == "POST"
            && path == "/api/2.0/files/content"
            && tag == Some("a.txt")
            && !created_c.swap(true, Ordering::SeqCst)
        {
            fs::create_dir_all(sync_c.join("unit_c_late")).unwrap();
            fs::write(sync_c.join("unit_c_late/late.txt"), b"created-mid-pass").unwrap();
        }
    });

    Mock::given(any())
        .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)).with_hook(hook))
        .mount(&server)
        .await;

    let rep = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 3),
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(created_late.load(Ordering::SeqCst));
    let remote = state.lock().unwrap().collect_rel_files("0");
    assert_eq!(remote["unit_a/a.txt"].1, b"alpha-data");
    assert_eq!(remote["unit_b/b.txt"].1, b"beta-data");
    assert_eq!(remote["unit_c_late/late.txt"].1, b"created-mid-pass");
}

#[cfg(not(windows))]
#[tokio::test]
async fn test_case_collision_appear_resolve_and_remote_vs_local_case_collision() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(LiveMockBoxState::new(
        server.uri(),
        "0",
        32 * 1024,
    )));
    let (store, root, sync_dir, engine) =
        setup_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);

    // Seed remote Box folder `shared/Readme.md` BEFORE local scan creates `shared/readme.md`.
    {
        let mut st = state.lock().unwrap();
        let sh = st.seed_folder("0", "shared");
        st.seed_file(&sh.id, "Readme.md", b"remote-readme-box".to_vec());
    }

    Mock::given(any())
        .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)))
        .mount(&server)
        .await;

    fs::create_dir_all(sync_dir.join("docs")).unwrap();
    fs::write(sync_dir.join("docs/report.pdf"), b"winner-lower").unwrap();
    fs::write(sync_dir.join("docs/other.txt"), b"healthy-sibling").unwrap();
    fs::create_dir_all(sync_dir.join("shared")).unwrap();
    fs::write(sync_dir.join("shared/readme.md"), b"local-case-clash").unwrap();

    // Pass 1: full reconcile syncs `docs/report.pdf`, downloads `shared/Readme.md`, and detects
    // case conflict on `shared/readme.md` cleanly without aborting.
    engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert_eq!(
        fs::read(sync_dir.join("shared/Readme.md")).unwrap(),
        b"remote-readme-box"
    );
    assert_eq!(
        fs::read(sync_dir.join("shared/readme.md")).unwrap(),
        b"local-case-clash"
    );

    // Now create a local-vs-local case collision `docs/Report.pdf` next to tracked `docs/report.pdf`!
    fs::write(sync_dir.join("docs/Report.pdf"), b"loser-upper").unwrap();
    let rep2 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    match rep2 {
        SyncRunReport::Completed {
            case_collisions_skipped,
            ..
        } => assert!(case_collisions_skipped >= 1),
        other => panic!("expected Completed, got {other:?}"),
    }
    let rej = store.list_rejected_uploads_for_root(root.id).unwrap();
    assert!(
        rej.iter()
            .any(|r| r.rel_path == "docs/Report.pdf"
                && r.reason == UploadRejectionReason::CaseCollision),
        "docs/Report.pdf must be recorded as CaseCollision: {rej:?}"
    );

    // Resolve the collision by removing the tracked winner `docs/report.pdf` -> a SINGLE pass
    // deletes `docs/report.pdf` on Box first (case-insensitive pre-replacement delete!), clears
    // CaseCollision, and uploads `docs/Report.pdf` cleanly with zero 409s!
    fs::remove_file(sync_dir.join("docs/report.pdf")).unwrap();
    engine.reconcile_local_full_disk_diff(&root).await.unwrap();

    let remote = state.lock().unwrap().collect_rel_files("0");
    assert_eq!(
        remote.get("docs/Report.pdf").map(|v| v.1.as_slice()),
        Some(b"loser-upper".as_slice()),
        "resolved case-collision loser must upload cleanly once sibling is removed: {remote:?}"
    );
    assert!(
        !store
            .list_rejected_uploads_for_root(root.id)
            .unwrap()
            .iter()
            .any(|r| r.rel_path == "docs/Report.pdf"),
        "resolved CaseCollision row must be cleaned up from rejected_uploads"
    );
}

#[tokio::test]
async fn test_409_empty_conflicts_404_vanished_version_and_412_conflict_copy_collision() {
    // Part A: BackupUploadOnly — empty 409 conflicts fallback + skipped pre-flight GET + 404/412 self-heal.
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(LiveMockBoxState::new(
            server.uri(),
            "0",
            32 * 1024,
        )));
        {
            let mut st = state.lock().unwrap();
            st.empty_409_conflicts = true;
            st.seed_file("0", "preexisting.txt", b"old-box-data".to_vec());
        }
        let (store, root, sync_dir, engine) = setup_engine(
            &tmp,
            &server,
            SyncMode::BackupUploadOnly,
            64 * 1024,
            32 * 1024,
        );

        Mock::given(any())
            .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        fs::write(sync_dir.join("preexisting.txt"), b"fresh-local-backup").unwrap();
        fs::write(sync_dir.join("fast_edit.txt"), b"fast-v1").unwrap();
        fs::write(sync_dir.join("remote_deleted.txt"), b"del-v1").unwrap();
        fs::write(sync_dir.join("remote_edited.txt"), b"edit-v1").unwrap();

        // Pass 1: preexisting.txt hits 409 with EMPTY `context_info.conflicts` -> falls back to
        // folder listing and overwrites with fresh local bytes!
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.collect_rel_files("0")["preexisting.txt"].1,
                b"fresh-local-backup"
            );
        }

        // Now modify all 3 locally, delete `remote_deleted.txt` on Box, and bump `remote_edited.txt` etag on Box!
        fs::write(sync_dir.join("fast_edit.txt"), b"fast-v2-updated").unwrap();
        bump_mtime_forward(&sync_dir.join("fast_edit.txt"), 5);
        fs::write(sync_dir.join("remote_deleted.txt"), b"del-v2-recreated").unwrap();
        bump_mtime_forward(&sync_dir.join("remote_deleted.txt"), 5);
        fs::write(sync_dir.join("remote_edited.txt"), b"edit-v2-local-wins").unwrap();
        bump_mtime_forward(&sync_dir.join("remote_edited.txt"), 5);

        let del_box_id = store
            .get_tracked_item_by_rel_path(root.id, "remote_deleted.txt")
            .unwrap()
            .unwrap()
            .box_id;
        let edit_box_id = store
            .get_tracked_item_by_rel_path(root.id, "remote_edited.txt")
            .unwrap()
            .unwrap()
            .box_id;
        {
            let mut st = state.lock().unwrap();
            st.files.remove(&del_box_id);
            if let Some(f) = st.files.get_mut(&edit_box_id) {
                f.bytes = Arc::new(b"concurrent-remote-edit".to_vec());
                f.sha1 = sha1_hex(&f.bytes);
                f.etag += 1;
            }
            st.get_file_info_calls = 0;
        }

        // Pass 2: `fast_edit.txt` uploads with ZERO pre-flight GET; `remote_deleted.txt` recovers
        // from 404 by untracking + fresh POST; `remote_edited.txt` recovers from 412 with 1 GET!
        let rep2 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        match rep2 {
            SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 3),
            other => panic!("expected Completed, got {other:?}"),
        }
        let st = state.lock().unwrap();
        assert_eq!(
            st.get_file_info_calls, 1,
            "BackupUploadOnly must skip pre-flight GET on modified files (only 1 GET for 412 recovery)"
        );
        let remote = st.collect_rel_files("0");
        assert_eq!(remote["fast_edit.txt"].1, b"fast-v2-updated");
        assert_eq!(remote["remote_deleted.txt"].1, b"del-v2-recreated");
        assert_eq!(remote["remote_edited.txt"].1, b"edit-v2-local-wins");
    }

    // Part B: ActiveTwoWay 412 conflict-copy collision numbering when base conflict name exists!
    {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(LiveMockBoxState::new(
            server.uri(),
            "0",
            32 * 1024,
        )));
        let (store, root, sync_dir, engine) =
            setup_engine(&tmp, &server, SyncMode::ActiveTwoWay, 64 * 1024, 32 * 1024);

        Mock::given(any())
            .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        fs::write(sync_dir.join("report.txt"), b"base-v1").unwrap();
        // Pre-occupy the first conflict-copy name so the resolver MUST number it `... 2.txt`!
        let first_conflict = "report (conflicted copy 2026-12-12 test-host).txt";
        fs::write(sync_dir.join(first_conflict), b"already-here").unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();

        // Concurrently edit local AND remote `report.txt`.
        fs::write(sync_dir.join("report.txt"), b"local-conflict-edit").unwrap();
        bump_mtime_forward(&sync_dir.join("report.txt"), 5);
        let rep_box_id = store
            .get_tracked_item_by_rel_path(root.id, "report.txt")
            .unwrap()
            .unwrap()
            .box_id;
        {
            let mut st = state.lock().unwrap();
            let f = st.files.get_mut(&rep_box_id).unwrap();
            f.bytes = Arc::new(b"remote-conflict-edit".to_vec());
            f.sha1 = sha1_hex(&f.bytes);
            f.etag += 1;
        }

        let rep = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        match rep {
            SyncRunReport::Completed {
                small_conflicts_resolved,
                ..
            } => assert_eq!(small_conflicts_resolved, 1),
            other => panic!("expected Completed, got {other:?}"),
        }

        assert_eq!(
            fs::read(sync_dir.join("report.txt")).unwrap(),
            b"remote-conflict-edit"
        );
        assert_eq!(
            fs::read(sync_dir.join(first_conflict)).unwrap(),
            b"already-here"
        );
        let second_conflict = "report (conflicted copy 2026-12-12 test-host 2).txt";
        assert_eq!(
            fs::read(sync_dir.join(second_conflict)).unwrap(),
            b"local-conflict-edit"
        );
        let remote = state.lock().unwrap().collect_rel_files("0");
        assert_eq!(remote[second_conflict].1, b"local-conflict-edit");
    }
}

#[tokio::test]
async fn test_stress_live_os_mutator_concurrent_with_backup_and_twoway_sync_under_faults() {
    for mode in [SyncMode::BackupUploadOnly, SyncMode::ActiveTwoWay] {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let part_size = 32 * 1024;
        let threshold = 64 * 1024;
        let state = Arc::new(Mutex::new(LiveMockBoxState::new(
            server.uri(),
            "0",
            part_size,
        )));
        let responder = LiveMockBoxResponder::new(Arc::clone(&state));
        responder.transient_503_budget.store(8, Ordering::SeqCst);
        responder.transient_429_budget.store(6, Ordering::SeqCst);

        Mock::given(any())
            .respond_with(responder)
            .mount(&server)
            .await;

        let (store, root, sync_dir, engine) =
            setup_engine(&tmp, &server, mode, threshold, part_size);
        let engine = engine.with_backup_subtree_checkpoint_threshold(2);

        // Seed 4 top-level folders so checkpointed BackupUploadOnly exercises subtree slicing.
        let units = ["alpha", "beta", "gamma", "delta"];
        for u in units {
            fs::create_dir_all(sync_dir.join(u)).unwrap();
            for i in 0..6 {
                fs::write(
                    sync_dir.join(format!("{u}/seed_{i}.txt")),
                    deterministic_bytes(1024 + i * 256, (i as u64) + 10),
                )
                .unwrap();
            }
            // One chunked file per unit (> 64 KiB).
            fs::write(
                sync_dir.join(format!("{u}/big.bin")),
                deterministic_bytes(80 * 1024, 99),
            )
            .unwrap();
        }

        // Launch a background OS mutator thread actively churning files & directories concurrently
        // while `SyncEngine` executes repeated sync passes!
        let stop_mutator = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop_mutator);
        let dir_c = sync_dir.clone();
        let mutator_handle = std::thread::spawn(move || {
            let mut step: u64 = 0;
            while !stop_c.load(Ordering::Relaxed) {
                step += 1;
                let unit = units[(step as usize) % units.len()];
                let udir = dir_c.join(unit);

                // 1. Overwrite / grow / truncate a mutable file in-place.
                let mut_file = udir.join("churn_small.txt");
                let sz = ((step * 137) % 4096 + 16) as usize;
                let _ = fs::write(&mut_file, deterministic_bytes(sz, step));

                // 2. Periodically mutate the chunked file in-place (growth / shrink / content flip).
                if step.is_multiple_of(5) {
                    let big = udir.join("big.bin");
                    let big_sz = if step.is_multiple_of(10) {
                        72 * 1024
                    } else {
                        96 * 1024
                    };
                    let _ = fs::write(&big, deterministic_bytes(big_sz, step));
                }

                // 3. Atomic temp+rename replacement.
                let tmp_f = udir.join(format!(".atomic_tmp_{step}"));
                let dst_f = udir.join("atomic_target.txt");
                if fs::write(&tmp_f, deterministic_bytes(512, step + 500)).is_ok() {
                    let _ = fs::rename(&tmp_f, &dst_f);
                }

                // 4. Create & quickly delete an ephemeral subfolder + file.
                let ephem = udir.join(format!("ephem_{}", step % 3));
                let _ = fs::create_dir_all(&ephem);
                let _ = fs::write(ephem.join("flash.tmp"), b"ephemeral");
                if step.is_multiple_of(2) {
                    let _ = fs::remove_dir_all(&ephem);
                }

                // 5. Create & resolve a case-only sibling collision on case-sensitive Unix FS.
                #[cfg(not(windows))]
                {
                    let lower = udir.join("clash.txt");
                    let upper = udir.join("CLASH.txt");
                    let _ = fs::write(&lower, b"lower-copy");
                    if step.is_multiple_of(3) {
                        let _ = fs::write(&upper, b"upper-copy");
                    } else {
                        let _ = fs::remove_file(&upper);
                    }
                }

                std::thread::sleep(Duration::from_millis(6));
            }
            // Leave no leftover hidden temp files or case collisions after churn stops.
            for u in units {
                let udir = dir_c.join(u);
                #[cfg(not(windows))]
                let _ = fs::remove_file(udir.join("CLASH.txt"));
                if let Ok(rd) = fs::read_dir(&udir) {
                    for ent in rd.flatten() {
                        if ent
                            .file_name()
                            .to_string_lossy()
                            .starts_with(".atomic_tmp_")
                        {
                            let _ = fs::remove_file(ent.path());
                        }
                    }
                }
            }
        });

        // Run 4 full sync passes concurrently with live filesystem churn!
        for _ in 0..4 {
            let rep = engine
                .reconcile_local_full_disk_diff(&root)
                .await
                .expect("live OS churn must never fatally abort sync");
            assert!(matches!(rep, SyncRunReport::Completed { .. }));

            // Invariant: EVERY file stored on Box has an exact SHA-1 matching its bytes (zero torn blobs).
            {
                let st = state.lock().unwrap();
                for f in st.files.values() {
                    assert_eq!(
                        f.sha1,
                        sha1_hex(&f.bytes),
                        "torn/corrupt file committed on Box for '{}'",
                        f.name
                    );
                }
            }
            assert!(
                store
                    .list_active_transfer_sessions(chrono::Utc::now())
                    .unwrap()
                    .is_empty(),
                "zero leaked upload sessions in SQLite after sync pass"
            );
        }

        // Stop mutator, run settling passes, and verify 100% SHA-1 convergence!
        stop_mutator.store(true, Ordering::SeqCst);
        mutator_handle.join().unwrap();

        // Clear any transient collisions/ephemeral state and converge.
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();
        engine.reconcile_local_full_disk_diff(&root).await.unwrap();

        // Collect all regular non-hidden local files and compare SHA-1s with Box!
        let mut local_files: HashMap<String, String> = HashMap::new();
        let mut stack = vec![(sync_dir.clone(), String::new())];
        while let Some((dir, prefix)) = stack.pop() {
            for ent in fs::read_dir(&dir).unwrap().flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let p = ent.path();
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                if p.is_dir() {
                    stack.push((p, rel));
                } else if p.is_file() {
                    local_files.insert(rel, sha1_hex(&fs::read(&p).unwrap()));
                }
            }
        }

        let remote_files = state.lock().unwrap().collect_rel_files("0");
        for (rel, local_sha) in &local_files {
            let (remote_sha, _) = remote_files.get(rel).unwrap_or_else(|| {
                panic!("mode={mode:?} missing converged local file '{rel}' on Box")
            });
            assert_eq!(
                remote_sha, local_sha,
                "mode={mode:?} SHA-1 mismatch after settling for '{rel}'"
            );
        }
        if mode == SyncMode::ActiveTwoWay {
            assert_eq!(
                remote_files.len(),
                local_files.len(),
                "ActiveTwoWay must converge to exact same file set after settling"
            );
        }
        assert_eq!(
            count_open_fds_under(&sync_dir),
            0,
            "zero leaked file descriptors under sync_dir"
        );
    }
}
