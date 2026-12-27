use async_trait::async_trait;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{HydrationSettings, StateStore, SyncMode};
use openboxsync_core::hydration::{
    DirtyFlushOutcome, HydrationCacheManager, HydrationConfig, RemoteFileSpec,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::platform::to_os_fs_path;
use openboxsync_core::queue::{CancelSignal, QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ReconcileError, ReconcilePolicy, SyncEngine, SyncRunReport};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::transfers::TransferConfig;
use ring::digest as ring_digest;
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct StaticAuth;

#[async_trait]
impl AuthProvider for StaticAuth {
    fn provider_name(&self) -> &'static str {
        "StressTestAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("stress-test-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("stress-test-token-refreshed".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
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

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn sha512_hex(bytes: &[u8]) -> String {
    hex::encode(ring_digest::digest(&ring_digest::SHA512, bytes).as_ref())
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

#[cfg(target_os = "linux")]
fn current_open_fd_count() -> Option<usize> {
    fs::read_dir("/proc/self/fd").ok().map(|it| it.count())
}

#[cfg(not(target_os = "linux"))]
fn current_open_fd_count() -> Option<usize> {
    None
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

#[cfg(target_os = "linux")]
fn current_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn current_rss_kib() -> Option<u64> {
    None
}

fn sqlite_bundle_bytes(db_path: &Path) -> u64 {
    let base = db_path.to_string_lossy();
    [
        db_path.to_path_buf(),
        std::path::PathBuf::from(format!("{base}-wal")),
        std::path::PathBuf::from(format!("{base}-shm")),
    ]
    .into_iter()
    .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
    .sum()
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

struct MockBoxState {
    base_url: String,
    next_id: u64,
    part_size: u64,
    folders: HashMap<String, MockFolder>,
    files: HashMap<String, MockFile>,
    sessions: HashMap<String, MockUploadSession>,
    plan_hits_served: usize,
    chunked_commits: usize,
    folder_moves: usize,
    range_downloads: usize,
}

impl MockBoxState {
    fn new(base_url: String, root_id: &str, root_name: &str, part_size: u64) -> Self {
        let mut folders = HashMap::new();
        folders.insert(
            root_id.to_string(),
            MockFolder {
                id: root_id.to_string(),
                name: root_name.to_string(),
                parent_id: None,
                etag: 1,
            },
        );
        Self {
            base_url,
            next_id: 10_000,
            part_size,
            folders,
            files: HashMap::new(),
            sessions: HashMap::new(),
            plan_hits_served: 0,
            chunked_commits: 0,
            folder_moves: 0,
            range_downloads: 0,
        }
    }

    fn alloc_id(&mut self) -> String {
        self.next_id += 1;
        self.next_id.to_string()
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
            content_modified_at: "2026-01-15T12:00:00Z".to_string(),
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
            "modified_at": "2026-01-15T12:00:00Z",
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

    fn find_child_folder(&self, parent_id: &str, name: &str) -> Option<&MockFolder> {
        self.folders
            .values()
            .find(|f| f.parent_id.as_deref() == Some(parent_id) && f.name == name)
    }

    fn find_child_file(&self, parent_id: &str, name: &str) -> Option<&MockFile> {
        self.files
            .values()
            .find(|f| f.parent_id == parent_id && f.name == name)
    }

    fn collect_rel_files(&self, root_id: &str) -> HashMap<String, (String, usize)> {
        let mut out = HashMap::new();
        let mut stack = vec![(root_id.to_string(), String::new())];
        while let Some((fid, prefix)) = stack.pop() {
            for f in self.files.values().filter(|f| f.parent_id == fid) {
                let rel = if prefix.is_empty() {
                    f.name.clone()
                } else {
                    format!("{prefix}/{}", f.name)
                };
                out.insert(rel, (f.sha1.clone(), f.bytes.len()));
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

struct StatefulBoxResponder {
    state: Arc<Mutex<MockBoxState>>,
    transient_503_budget: Arc<AtomicUsize>,
    transient_429_budget: Arc<AtomicUsize>,
    fault_counter: Arc<AtomicUsize>,
    faults_injected: Arc<AtomicUsize>,
    upload_delay_ms: Arc<AtomicU64>,
    download_delay_ms: Arc<AtomicU64>,
    upload_started_notify: Option<Arc<tokio::sync::Notify>>,
    upload_release_notify: Option<Arc<tokio::sync::Notify>>,
}

impl StatefulBoxResponder {
    fn new(state: Arc<Mutex<MockBoxState>>) -> Self {
        Self {
            state,
            transient_503_budget: Arc::new(AtomicUsize::new(0)),
            transient_429_budget: Arc::new(AtomicUsize::new(0)),
            fault_counter: Arc::new(AtomicUsize::new(0)),
            faults_injected: Arc::new(AtomicUsize::new(0)),
            upload_delay_ms: Arc::new(AtomicU64::new(0)),
            download_delay_ms: Arc::new(AtomicU64::new(0)),
            upload_started_notify: None,
            upload_release_notify: None,
        }
    }

    fn maybe_inject_transient_fault(&self, method: &str, path: &str) -> Option<ResponseTemplate> {
        let idempotent_target = method == "GET"
            || (method == "PUT" && path.starts_with("/api/2.0/files/upload_sessions/"));
        if !idempotent_target {
            return None;
        }
        let n = self.fault_counter.fetch_add(1, Ordering::Relaxed);
        if !n.is_multiple_of(37) {
            return None;
        }
        if try_decrement(&self.transient_503_budget) {
            self.faults_injected.fetch_add(1, Ordering::SeqCst);
            return Some(ResponseTemplate::new(503).set_body_json(json!({
                "type": "error",
                "status": 503,
                "code": "unavailable",
                "message": "transient mock 503"
            })));
        }
        if try_decrement(&self.transient_429_budget) {
            self.faults_injected.fetch_add(1, Ordering::SeqCst);
            return Some(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "0")
                    .set_body_json(json!({
                        "type": "error",
                        "status": 429,
                        "code": "rate_limit_exceeded",
                        "message": "transient mock 429"
                    })),
            );
        }
        None
    }
}

impl Respond for StatefulBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let path = req.url.path();

        if let Some(fault) = self.maybe_inject_transient_fault(method, path) {
            return fault;
        }

        // GET /2.0/users/me
        if method == "GET" && path == "/2.0/users/me" {
            return ResponseTemplate::new(200).set_body_json(json!({
                "id": "u-stress",
                "name": "Stress User",
                "login": "stress@example.test",
                "space_amount": 100_000_000_000u64,
                "space_used": 1_000_000u64,
                "max_upload_size": 5_000_000_000u64
            }));
        }

        // GET /2.0/folders/{id}/items
        if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
            let folder_id = path
                .trim_start_matches("/2.0/folders/")
                .trim_end_matches("/items");
            let offset: usize = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "offset")
                .and_then(|(_, v)| v.parse().ok())
                .unwrap_or(0);
            let limit: usize = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "limit")
                .and_then(|(_, v)| v.parse().ok())
                .unwrap_or(1000);

            let st = self.state.lock().unwrap();
            if !st.folders.contains_key(folder_id) {
                return ResponseTemplate::new(404);
            }
            let mut entries = Vec::new();
            let mut child_folders: Vec<&MockFolder> = st
                .folders
                .values()
                .filter(|f| f.parent_id.as_deref() == Some(folder_id))
                .collect();
            child_folders.sort_by(|a, b| a.name.cmp(&b.name));
            for d in child_folders {
                entries.push(st.folder_json(d));
            }
            let mut child_files: Vec<&MockFile> = st
                .files
                .values()
                .filter(|f| f.parent_id == folder_id)
                .collect();
            child_files.sort_by(|a, b| a.name.cmp(&b.name));
            for f in child_files {
                entries.push(st.file_json(f));
            }
            let total = entries.len();
            let page: Vec<Value> = entries.into_iter().skip(offset).take(limit).collect();
            return ResponseTemplate::new(200).set_body_json(json!({
                "total_count": total,
                "offset": offset,
                "limit": limit,
                "entries": page
            }));
        }

        // GET /2.0/folders/{id}
        if method == "GET" && path.starts_with("/2.0/folders/") {
            let folder_id = path.trim_start_matches("/2.0/folders/");
            let st = self.state.lock().unwrap();
            return match st.folders.get(folder_id) {
                Some(d) => ResponseTemplate::new(200).set_body_json(st.folder_json(d)),
                None => ResponseTemplate::new(404),
            };
        }

        // POST /2.0/folders
        if method == "POST" && path == "/2.0/folders" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let name = body["name"].as_str().unwrap_or_default().to_string();
            let parent_id = body["parent"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let mut st = self.state.lock().unwrap();
            if let Some(existing) = st.find_child_folder(&parent_id, &name) {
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
            let id = st.alloc_id();
            let folder = MockFolder {
                id: id.clone(),
                name,
                parent_id: Some(parent_id),
                etag: 1,
            };
            let resp_json = st.folder_json(&folder);
            st.folders.insert(id, folder);
            return ResponseTemplate::new(201).set_body_json(resp_json);
        }

        // PUT /2.0/folders/{id}
        if method == "PUT" && path.starts_with("/2.0/folders/") {
            let folder_id = path.trim_start_matches("/2.0/folders/");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let mut st = self.state.lock().unwrap();
            let Some(mut folder) = st.folders.get(folder_id).cloned() else {
                return ResponseTemplate::new(404);
            };
            if let Some(new_name) = body.get("name").and_then(Value::as_str) {
                folder.name = new_name.to_string();
            }
            if let Some(new_parent) = body
                .get("parent")
                .and_then(|p| p.get("id"))
                .and_then(Value::as_str)
            {
                folder.parent_id = Some(new_parent.to_string());
            }
            folder.etag += 1;
            st.folder_moves += 1;
            let resp_json = st.folder_json(&folder);
            st.folders.insert(folder_id.to_string(), folder);
            return ResponseTemplate::new(200).set_body_json(resp_json);
        }

        // DELETE /2.0/folders/{id}
        if method == "DELETE" && path.starts_with("/2.0/folders/") {
            let folder_id = path.trim_start_matches("/2.0/folders/");
            let mut st = self.state.lock().unwrap();
            let mut to_remove = vec![folder_id.to_string()];
            let mut idx = 0;
            while idx < to_remove.len() {
                let cur = to_remove[idx].clone();
                let children: Vec<String> = st
                    .folders
                    .values()
                    .filter(|d| d.parent_id.as_deref() == Some(cur.as_str()))
                    .map(|d| d.id.clone())
                    .collect();
                to_remove.extend(children);
                idx += 1;
            }
            for did in &to_remove {
                st.folders.remove(did);
                st.files.retain(|_, f| f.parent_id != *did);
            }
            return ResponseTemplate::new(204);
        }

        // GET /2.0/files/{id}/content
        if method == "GET" && path.starts_with("/2.0/files/") && path.ends_with("/content") {
            let delay = self.download_delay_ms.load(Ordering::Relaxed);
            let file_id = path
                .trim_start_matches("/2.0/files/")
                .trim_end_matches("/content");
            let (data, etag) = {
                let mut st = self.state.lock().unwrap();
                let Some(file) = st.files.get(file_id).cloned() else {
                    return ResponseTemplate::new(404);
                };
                if req.headers.get("range").is_some() {
                    st.range_downloads += 1;
                }
                (file.bytes, file.etag.to_string())
            };
            let total = data.len();
            let mut resp =
                if let Some(range_hdr) = req.headers.get("range").and_then(|v| v.to_str().ok()) {
                    if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                        if let Some((start_s, end_s)) = spec.split_once('-') {
                            if let Ok(start) = start_s.trim().parse::<usize>() {
                                if start >= total {
                                    ResponseTemplate::new(416)
                                        .insert_header("Content-Range", format!("bytes */{total}"))
                                } else {
                                    let end_incl = if end_s.trim().is_empty() {
                                        total - 1
                                    } else {
                                        end_s
                                            .trim()
                                            .parse::<usize>()
                                            .unwrap_or(total - 1)
                                            .min(total - 1)
                                    };
                                    ResponseTemplate::new(206)
                                        .insert_header("ETag", format!("\"{etag}\""))
                                        .insert_header(
                                            "Content-Range",
                                            format!("bytes {start}-{end_incl}/{total}"),
                                        )
                                        .set_body_bytes(data[start..=end_incl].to_vec())
                                }
                            } else {
                                ResponseTemplate::new(200)
                                    .insert_header("ETag", format!("\"{etag}\""))
                                    .set_body_bytes(data.as_slice().to_vec())
                            }
                        } else {
                            ResponseTemplate::new(200)
                                .insert_header("ETag", format!("\"{etag}\""))
                                .set_body_bytes(data.as_slice().to_vec())
                        }
                    } else {
                        ResponseTemplate::new(200)
                            .insert_header("ETag", format!("\"{etag}\""))
                            .set_body_bytes(data.as_slice().to_vec())
                    }
                } else {
                    ResponseTemplate::new(200)
                        .insert_header("ETag", format!("\"{etag}\""))
                        .set_body_bytes(data.as_slice().to_vec())
                };
            if delay > 0 {
                resp = resp.set_delay(Duration::from_millis(delay));
            }
            return resp;
        }

        // GET /2.0/files/{id}
        if method == "GET" && path.starts_with("/2.0/files/") {
            let file_id = path.trim_start_matches("/2.0/files/");
            let st = self.state.lock().unwrap();
            return match st.files.get(file_id) {
                Some(f) => ResponseTemplate::new(200).set_body_json(st.file_json(f)),
                None => ResponseTemplate::new(404),
            };
        }

        // PUT /2.0/files/{id}
        if method == "PUT" && path.starts_with("/2.0/files/") {
            let file_id = path.trim_start_matches("/2.0/files/");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let mut st = self.state.lock().unwrap();
            let Some(mut file) = st.files.get(file_id).cloned() else {
                return ResponseTemplate::new(404);
            };
            if let Some(new_name) = body.get("name").and_then(Value::as_str) {
                file.name = new_name.to_string();
            }
            if let Some(new_parent) = body
                .get("parent")
                .and_then(|p| p.get("id"))
                .and_then(Value::as_str)
            {
                file.parent_id = new_parent.to_string();
            }
            file.etag += 1;
            let resp_json = st.file_json(&file);
            st.files.insert(file_id.to_string(), file);
            return ResponseTemplate::new(200).set_body_json(resp_json);
        }

        // DELETE /2.0/files/{id}
        if method == "DELETE" && path.starts_with("/2.0/files/") {
            let file_id = path.trim_start_matches("/2.0/files/");
            self.state.lock().unwrap().files.remove(file_id);
            return ResponseTemplate::new(204);
        }

        // POST /api/2.0/files/content (small new upload)
        if method == "POST" && path == "/api/2.0/files/content" {
            if let Some(ref notify) = self.upload_started_notify {
                notify.notify_waiters();
            }
            let delay = self.upload_delay_ms.load(Ordering::Relaxed);
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let name = attrs["name"].as_str().unwrap_or_default().to_string();
            let parent_id = attrs["parent"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let mtime = attrs
                .get("content_modified_at")
                .and_then(Value::as_str)
                .unwrap_or("2026-01-15T12:00:00Z")
                .to_string();
            let mut st = self.state.lock().unwrap();
            if let Some(existing) = st.find_child_file(&parent_id, &name) {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item with the same name already exists",
                    "context_info": {
                        "conflicts": { "id": existing.id, "type": "file", "name": existing.name }
                    }
                }));
            }
            let id = st.alloc_id();
            let sha1 = sha1_hex(&bytes);
            let file = MockFile {
                id: id.clone(),
                name,
                parent_id,
                bytes: Arc::new(bytes),
                sha1,
                etag: 1,
                content_modified_at: mtime,
            };
            let entry_json = st.file_json(&file);
            st.files.insert(id, file);
            let mut resp = ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [entry_json]
            }));
            if delay > 0 {
                resp = resp.set_delay(Duration::from_millis(delay));
            }
            return resp;
        }

        // POST /api/2.0/files/{id}/content (small version upload)
        if method == "POST"
            && path.starts_with("/api/2.0/files/")
            && path.ends_with("/content")
            && !path.contains("upload_sessions")
        {
            if let Some(ref notify) = self.upload_started_notify {
                notify.notify_waiters();
            }
            let delay = self.upload_delay_ms.load(Ordering::Relaxed);
            let file_id = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/content");
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let if_match = req
                .headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim_matches('"').to_string());
            let mut st = self.state.lock().unwrap();
            let Some(mut file) = st.files.get(file_id).cloned() else {
                return ResponseTemplate::new(404);
            };
            if let Some(expected) = if_match {
                if expected != file.etag.to_string() {
                    return ResponseTemplate::new(412).set_body_json(json!({
                        "type": "error",
                        "status": 412,
                        "code": "precondition_failed",
                        "message": "ETag mismatch"
                    }));
                }
            }
            if let Some(new_name) = attrs.get("name").and_then(Value::as_str) {
                file.name = new_name.to_string();
            }
            if let Some(ts) = attrs.get("content_modified_at").and_then(Value::as_str) {
                file.content_modified_at = ts.to_string();
            }
            file.sha1 = sha1_hex(&bytes);
            file.bytes = Arc::new(bytes);
            file.etag += 1;
            let entry_json = st.file_json(&file);
            st.files.insert(file_id.to_string(), file);
            let mut resp = ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [entry_json]
            }));
            if delay > 0 {
                resp = resp.set_delay(Duration::from_millis(delay));
            }
            return resp;
        }

        // POST /api/2.0/files/upload_sessions (new chunked session)
        if method == "POST" && path == "/api/2.0/files/upload_sessions" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let folder_id = body["folder_id"].as_str().unwrap_or_default().to_string();
            let file_name = body["file_name"].as_str().unwrap_or_default().to_string();
            let file_size = body["file_size"].as_u64().unwrap_or(0);
            let mut st = self.state.lock().unwrap();
            let sid = format!("sess-{}", st.alloc_id());
            let part_size = st.part_size;
            let total_parts = file_size.div_ceil(part_size).max(1);
            let base = st.base_url.clone();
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
                "num_parts_processed": 0,
                "part_size": part_size,
                "total_parts": total_parts,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": format!("{base}/api/2.0/files/upload_sessions/{sid}"),
                    "commit": format!("{base}/api/2.0/files/upload_sessions/{sid}/commit"),
                    "abort": format!("{base}/api/2.0/files/upload_sessions/{sid}"),
                    "list_parts": format!("{base}/api/2.0/files/upload_sessions/{sid}/parts"),
                    "plan": format!("{base}/api/2.0/files/upload_sessions/{sid}/plan")
                }
            }));
        }

        // POST /api/2.0/files/{id}/upload_sessions (version chunked session)
        if method == "POST"
            && path.starts_with("/api/2.0/files/")
            && path.ends_with("/upload_sessions")
        {
            let file_id = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/upload_sessions");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let file_size = body["file_size"].as_u64().unwrap_or(0);
            let mut st = self.state.lock().unwrap();
            let Some(existing) = st.files.get(file_id).cloned() else {
                return ResponseTemplate::new(404);
            };
            let file_name = body
                .get("file_name")
                .and_then(Value::as_str)
                .unwrap_or(&existing.name)
                .to_string();
            let sid = format!("sess-{}", st.alloc_id());
            let part_size = st.part_size;
            let total_parts = file_size.div_ceil(part_size).max(1);
            let base = st.base_url.clone();
            st.sessions.insert(
                sid.clone(),
                MockUploadSession {
                    id: sid.clone(),
                    folder_id: Some(existing.parent_id),
                    existing_file_id: Some(file_id.to_string()),
                    file_name,
                    file_size,
                    parts: BTreeMap::new(),
                },
            );
            return ResponseTemplate::new(201).set_body_json(json!({
                "id": sid,
                "type": "upload_session",
                "num_parts_processed": 0,
                "part_size": part_size,
                "total_parts": total_parts,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": format!("{base}/api/2.0/files/upload_sessions/{sid}"),
                    "commit": format!("{base}/api/2.0/files/upload_sessions/{sid}/commit"),
                    "abort": format!("{base}/api/2.0/files/upload_sessions/{sid}"),
                    "list_parts": format!("{base}/api/2.0/files/upload_sessions/{sid}/parts"),
                    "plan": format!("{base}/api/2.0/files/upload_sessions/{sid}/plan")
                }
            }));
        }

        // POST /api/2.0/files/upload_sessions/{sid}/plan
        if method == "POST"
            && path.starts_with("/api/2.0/files/upload_sessions/")
            && path.ends_with("/plan")
        {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .trim_end_matches("/plan");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let mut st = self.state.lock().unwrap();
            let existing_bytes = st
                .sessions
                .get(sid)
                .and_then(|s| s.existing_file_id.as_ref())
                .and_then(|fid| st.files.get(fid))
                .map(|f| Arc::clone(&f.bytes));
            let Some(sess) = st.sessions.get_mut(sid) else {
                return ResponseTemplate::new(404);
            };
            let mut hits = Vec::new();
            let mut misses = Vec::new();
            let mut hit_count = 0usize;
            if let Some(parts) = body["parts"].as_array() {
                for p in parts {
                    let offset = p["offset"].as_u64().unwrap_or(0);
                    let size = p["size"].as_u64().unwrap_or(0);
                    let req_sha512 = p["sha512"].as_str().unwrap_or_default();
                    let matched_slice = existing_bytes.as_ref().and_then(|eb| {
                        let s = offset as usize;
                        let e = s.checked_add(size as usize)?;
                        if e <= eb.len() && sha512_hex(&eb[s..e]) == req_sha512 {
                            Some(eb[s..e].to_vec())
                        } else {
                            None
                        }
                    });
                    if let Some(reused) = matched_slice {
                        let part_id = format!("hit-{offset}");
                        let part_sha1 = sha1_hex(&reused);
                        sess.parts.insert(offset, (part_id.clone(), reused));
                        hits.push(json!({
                            "part_id": part_id,
                            "offset": offset,
                            "size": size,
                            "sha1": part_sha1,
                            "sha512": req_sha512
                        }));
                        hit_count += 1;
                    } else {
                        misses.push(json!({ "offset": offset, "size": size }));
                    }
                }
            }
            st.plan_hits_served += hit_count;
            return ResponseTemplate::new(200).set_body_json(json!({
                "hits": hits,
                "misses": misses
            }));
        }

        // POST /api/2.0/files/upload_sessions/{sid}/commit
        if method == "POST"
            && path.starts_with("/api/2.0/files/upload_sessions/")
            && path.ends_with("/commit")
        {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .trim_end_matches("/commit");
            let mut st = self.state.lock().unwrap();
            let Some(sess) = st.sessions.remove(sid) else {
                return ResponseTemplate::new(404);
            };
            let mut assembled = Vec::with_capacity(sess.file_size as usize);
            for (_offset, (_pid, chunk)) in sess.parts {
                assembled.extend_from_slice(&chunk);
            }
            let sha1 = sha1_hex(&assembled);
            st.chunked_commits += 1;
            let file = if let Some(fid) = sess.existing_file_id {
                let mut f = st.files.get(&fid).cloned().unwrap();
                f.name = sess.file_name;
                f.bytes = Arc::new(assembled);
                f.sha1 = sha1;
                f.etag += 1;
                st.files.insert(fid, f.clone());
                f
            } else {
                let id = st.alloc_id();
                let f = MockFile {
                    id: id.clone(),
                    name: sess.file_name,
                    parent_id: sess.folder_id.unwrap_or_else(|| "0".to_string()),
                    bytes: Arc::new(assembled),
                    sha1,
                    etag: 1,
                    content_modified_at: "2026-01-15T12:00:00Z".to_string(),
                };
                st.files.insert(id, f.clone());
                f
            };
            let entry_json = st.file_json(&file);
            return ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [entry_json]
            }));
        }

        // GET /api/2.0/files/upload_sessions/{sid}/parts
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
                .map(|(offset, (pid, data))| {
                    json!({
                        "part_id": pid,
                        "offset": offset,
                        "size": data.len(),
                        "sha1": sha1_hex(data)
                    })
                })
                .collect();
            return ResponseTemplate::new(200).set_body_json(json!({
                "total_count": entries.len(),
                "offset": 0,
                "entries": entries
            }));
        }

        // PUT /api/2.0/files/upload_sessions/{sid}
        if method == "PUT" && path.starts_with("/api/2.0/files/upload_sessions/") {
            let sid = path.trim_start_matches("/api/2.0/files/upload_sessions/");
            let range_hdr = req
                .headers
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            let offset = range_hdr
                .strip_prefix("bytes ")
                .and_then(|s| s.split('-').next())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let part_sha1 = sha1_hex(&req.body);
            let mut st = self.state.lock().unwrap();
            let Some(sess) = st.sessions.get_mut(sid) else {
                return ResponseTemplate::new(404);
            };
            let part_id = format!("part-{}-{offset}", sess.id);
            let size = req.body.len();
            sess.parts
                .insert(offset, (part_id.clone(), req.body.clone()));
            return ResponseTemplate::new(200).set_body_json(json!({
                "part": {
                    "part_id": part_id,
                    "offset": offset,
                    "size": size,
                    "sha1": part_sha1
                }
            }));
        }

        // DELETE /api/2.0/files/upload_sessions/{sid}
        if method == "DELETE" && path.starts_with("/api/2.0/files/upload_sessions/") {
            let sid = path.trim_start_matches("/api/2.0/files/upload_sessions/");
            self.state.lock().unwrap().sessions.remove(sid);
            return ResponseTemplate::new(204);
        }

        let _ = &self.upload_release_notify;
        ResponseTemplate::new(404)
    }
}

/// Transparent local TCP proxy that forwards traffic to `upstream` while optionally injecting
/// real abrupt mid-stream TCP disconnects on idempotent downloads/part-uploads so `reqwest`
/// retries and `.boxpart` HTTP Range resume execute end-to-end.
struct TcpFaultProxy {
    addr: SocketAddr,
    drops_remaining: Arc<AtomicUsize>,
    drops_executed: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl TcpFaultProxy {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let drops_remaining = Arc::new(AtomicUsize::new(0));
        let drops_executed = Arc::new(AtomicUsize::new(0));
        let rem_bg = Arc::clone(&drops_remaining);
        let exec_bg = Arc::clone(&drops_executed);
        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let rem = Arc::clone(&rem_bg);
                let exec = Arc::clone(&exec_bg);
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let (mut cr, mut cw) = client.into_split();
                    let (mut sr, mut sw) = server.into_split();
                    let c2s = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut cr, &mut sw).await;
                    });
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        match sr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(k) => {
                                let should_drop = if rem.load(Ordering::Relaxed) > 0 {
                                    let head = String::from_utf8_lossy(&buf[..k.min(2048)])
                                        .to_ascii_lowercase();
                                    let large_200 = head.starts_with("http/1.1 200")
                                        && head.lines().any(|l| {
                                            l.strip_prefix("content-length:")
                                                .and_then(|v| v.trim().parse::<usize>().ok())
                                                .is_some_and(|cl| cl >= 256 * 1024)
                                        });
                                    large_200 && try_decrement(&rem)
                                } else {
                                    false
                                };
                                if cw.write_all(&buf[..k]).await.is_err() {
                                    break;
                                }
                                if should_drop {
                                    exec.fetch_add(1, Ordering::SeqCst);
                                    break;
                                }
                            }
                        }
                    }
                    c2s.abort();
                });
            }
        });

        Self {
            addr,
            drops_remaining,
            drops_executed,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for TcpFaultProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_heavy_upload_download_burst_with_chunked_bandwidth_faults_and_renames() {
    let wall_start = Instant::now();
    let fd_before = current_open_fd_count();
    let rss_before = current_rss_kib();

    let server = MockServer::start().await;
    let proxy = TcpFaultProxy::start(*server.address()).await;
    let base_url = proxy.base_url();

    let state = Arc::new(Mutex::new(MockBoxState::new(
        base_url.clone(),
        "root-stress",
        "StressRoot",
        256 * 1024, // 256 KiB chunked part size -> 5 parts per 1.25 MiB file
    )));
    let responder = StatefulBoxResponder::new(Arc::clone(&state));
    let budget_503 = Arc::clone(&responder.transient_503_budget);
    let budget_429 = Arc::clone(&responder.transient_429_budget);
    let faults_injected = Arc::clone(&responder.faults_injected);
    budget_503.store(8, Ordering::SeqCst);
    budget_429.store(6, Ordering::SeqCst);

    Mock::given(any())
        .respond_with(responder)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    app_paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    let local_upload_dir = tmp.path().join("UploadRoot");
    let mounts = MountTable::from_mount_points(["/"]);
    let upload_root = initialize_sync_root(
        &store,
        &mounts,
        "root-stress",
        "StressRoot",
        SyncMode::ActiveTwoWay,
        &local_upload_dir,
        None,
    )
    .unwrap();

    // Create 1,000 small files across 25 folders + 6 large multi-part files (1.25 MiB each)
    // + 1 near-255-byte filename file (testing safe `.boxpart` component truncation on download).
    let mut expected_files: HashMap<String, String> = HashMap::new();
    for d in 0..25usize {
        let dir_rel = format!("dir_{d:02}");
        fs::create_dir_all(local_upload_dir.join(&dir_rel)).unwrap();
        for f in 0..40usize {
            let rel = format!("{dir_rel}/small_{f:03}.bin");
            let len = 256 + ((d * 40 + f) % 7) * 256;
            let data = deterministic_bytes(len, (d * 1000 + f) as u64 + 1);
            expected_files.insert(rel.clone(), sha1_hex(&data));
            fs::write(local_upload_dir.join(&rel), &data).unwrap();
        }
    }
    fs::create_dir_all(local_upload_dir.join("large")).unwrap();
    for idx in 0..6usize {
        let rel = format!("large/archive_{idx}.bin");
        let data = deterministic_bytes(1_280 * 1024, 900_000 + idx as u64);
        expected_files.insert(rel.clone(), sha1_hex(&data));
        fs::write(local_upload_dir.join(&rel), &data).unwrap();
    }
    let long_name = format!("{}.bin", "a".repeat(246)); // 250 bytes -> `.boxpart` would be 258 bytes without cap!
    let long_bytes = deterministic_bytes(4096, 777_777);
    expected_files.insert(long_name.clone(), sha1_hex(&long_bytes));
    fs::write(
        to_os_fs_path(&local_upload_dir.join(&long_name)),
        &long_bytes,
    )
    .unwrap();
    assert_eq!(expected_files.len(), 1_007);

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: base_url.clone(),
            upload_base_url: base_url.clone(),
            max_retries: 5,
            base_retry_delay: Duration::from_millis(5),
            request_timeout: Duration::from_secs(30),
        },
    )
    .unwrap();
    // Start with a bandwidth cap, then raise/clear dynamically mid-burst to verify
    // `BandwidthLimiter::set_limits_kbps` wakes sleeping tasks immediately.
    client.set_bandwidth_limits_kbps(4_096, 8_192);
    let client_unthrottle = client.clone();
    let unthrottle_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        client_unthrottle.set_bandwidth_limits_kbps(0, 0);
    });

    let executor = TwoLaneExecutor::new(QueueConfig {
        fast_lane_workers: 8,
        heavy_lane_workers: 2,
        heavy_threshold_bytes: 256 * 1024,
    });
    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: 256 * 1024,
        hash_buffer_bytes: 64 * 1024,
        part_upload_concurrency: 3,
        enable_delta_plan: true,
    };
    let engine = SyncEngine::new(
        client.clone(),
        Arc::clone(&store),
        executor.clone(),
        transfer_cfg.clone(),
        ReconcilePolicy::default(),
    )
    .with_mount_table(mounts.clone());

    let upload_start = Instant::now();
    let report = engine
        .reconcile_and_sync_root(&upload_root, true)
        .await
        .expect("initial heavy upload burst must succeed cleanly");
    let _ = unthrottle_task.await;
    let upload_elapsed = upload_start.elapsed();

    match report {
        SyncRunReport::Completed { uploads, .. } => {
            assert_eq!(uploads, 1_007, "expected all 1,007 files uploaded");
        }
        other => panic!("unexpected upload report: {other:?}"),
    }

    {
        let st = state.lock().unwrap();
        let remote_files = st.collect_rel_files("root-stress");
        assert_eq!(remote_files.len(), 1_007);
        for (rel, exp_sha1) in &expected_files {
            let (got_sha1, _) = remote_files
                .get(rel)
                .unwrap_or_else(|| panic!("missing uploaded file on Box: {rel}"));
            assert_eq!(got_sha1, exp_sha1, "SHA-1 mismatch on Box for {rel}");
        }
        assert!(
            st.chunked_commits >= 6,
            "expected all 6 large files committed via chunked upload sessions, got {}",
            st.chunked_commits
        );
    }

    // Phase 2: Rapid folder renames + small edits + partial edit of a large chunked file (delta /plan hit!).
    for d in 0..5usize {
        let old_dir = format!("dir_{d:02}");
        let new_dir = format!("dir_{d:02}_renamed");
        fs::rename(
            local_upload_dir.join(&old_dir),
            local_upload_dir.join(&new_dir),
        )
        .unwrap();
        for f in 0..40usize {
            let old_rel = format!("{old_dir}/small_{f:03}.bin");
            let new_rel = format!("{new_dir}/small_{f:03}.bin");
            let sha = expected_files.remove(&old_rel).unwrap();
            expected_files.insert(new_rel, sha);
        }
    }
    for f in 0..40usize {
        let rel = format!("dir_05/small_{f:03}.bin");
        let new_bytes = deterministic_bytes(1024 + f * 17, 500_000 + f as u64);
        expected_files.insert(rel.clone(), sha1_hex(&new_bytes));
        fs::write(local_upload_dir.join(&rel), &new_bytes).unwrap();
    }
    // Mutate only the final 256 KiB chunk of `large/archive_0.bin` so the first 4 parts hit `/plan`!
    let mut mutated_large = deterministic_bytes(1_280 * 1024, 900_000);
    for b in &mut mutated_large[1_024 * 1024..] {
        *b ^= 0xA5;
    }
    expected_files.insert("large/archive_0.bin".to_string(), sha1_hex(&mutated_large));
    fs::write(local_upload_dir.join("large/archive_0.bin"), &mutated_large).unwrap();

    let delta_report = engine
        .reconcile_and_sync_root(&upload_root, true)
        .await
        .expect("rapid folder rename + delta edit pass must succeed");
    match delta_report {
        SyncRunReport::Completed {
            uploads,
            remote_moves,
            ..
        } => {
            assert_eq!(
                uploads, 41,
                "only 40 small + 1 large edited files should upload"
            );
            assert!(
                remote_moves >= 5,
                "expected >= 5 server-side folder renames instead of delete+reupload, got {remote_moves}"
            );
        }
        other => panic!("unexpected delta report: {other:?}"),
    }
    {
        let st = state.lock().unwrap();
        assert!(
            st.plan_hits_served >= 4,
            "expected >= 4 delta /plan chunk reuse hits on large/archive_0.bin, got {}",
            st.plan_hits_served
        );
        assert!(st.folder_moves >= 5);
    }

    // Phase 3: Heavy download burst into a fresh isolated root with mid-stream TCP drops + 503/429
    // exercising `.boxpart` HTTP Range resume and long-filename `.boxpart` capping.
    proxy.drops_remaining.store(4, Ordering::SeqCst);
    budget_503.store(6, Ordering::SeqCst);
    budget_429.store(4, Ordering::SeqCst);

    let dl_app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home.dl"));
    dl_app_paths.ensure_dirs().unwrap();
    let dl_store = Arc::new(StateStore::open_in_app_paths(&dl_app_paths).unwrap());
    let local_dl_dir = tmp.path().join("DownloadRoot");
    let dl_root = initialize_sync_root(
        &dl_store,
        &mounts,
        "root-stress",
        "StressRoot",
        SyncMode::ActiveTwoWay,
        &local_dl_dir,
        None,
    )
    .unwrap();
    let dl_client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: base_url.clone(),
            upload_base_url: base_url.clone(),
            max_retries: 5,
            base_retry_delay: Duration::from_millis(5),
            request_timeout: Duration::from_secs(30),
        },
    )
    .unwrap();
    let dl_engine = SyncEngine::new(
        dl_client,
        Arc::clone(&dl_store),
        executor.clone(),
        transfer_cfg,
        ReconcilePolicy::default(),
    )
    .with_mount_table(mounts);

    let dl_start = Instant::now();
    let dl_report = dl_engine
        .reconcile_and_sync_root(&dl_root, true)
        .await
        .expect("heavy download burst with TCP drops + 503/429 must succeed");
    let dl_elapsed = dl_start.elapsed();

    match dl_report {
        SyncRunReport::Completed { downloads, .. } => {
            assert_eq!(downloads, 1_007, "expected all 1,007 files downloaded");
        }
        other => panic!("unexpected download report: {other:?}"),
    }

    // Verify 100% SHA-1 integrity of every downloaded file and zero leftover `.boxpart` files.
    for (rel, exp_sha1) in &expected_files {
        let local_file = to_os_fs_path(&local_dl_dir.join(rel));
        let bytes = fs::read(&local_file)
            .unwrap_or_else(|e| panic!("failed reading downloaded file {rel}: {e}"));
        assert_eq!(
            sha1_hex(&bytes),
            *exp_sha1,
            "SHA-1 mismatch after download for {rel}"
        );
    }
    let mut stack = vec![local_dl_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(to_os_fs_path(&dir)).unwrap() {
            let p = entry.unwrap().path();
            if to_os_fs_path(&p).is_dir() {
                stack.push(p);
            } else {
                let name = p.file_name().unwrap().to_string_lossy();
                assert!(
                    !name.ends_with(".boxpart"),
                    "orphan .boxpart file left behind: {}",
                    p.display()
                );
            }
        }
    }

    let drops_hit = proxy.drops_executed.load(Ordering::SeqCst);
    let http_faults_hit = faults_injected.load(Ordering::SeqCst);
    let range_resumes = state.lock().unwrap().range_downloads;
    assert!(
        http_faults_hit >= 5,
        "expected transient 503/429 faults to actually trigger, got {http_faults_hit}"
    );
    assert!(
        drops_hit >= 1 && range_resumes >= 1,
        "expected mid-stream TCP drops ({drops_hit}) + HTTP Range resumes ({range_resumes})"
    );

    let db_bytes = sqlite_bundle_bytes(&app_paths.db_path());
    let dl_db_bytes = sqlite_bundle_bytes(&dl_app_paths.db_path());
    assert!(
        db_bytes < 16 * 1024 * 1024 && dl_db_bytes < 16 * 1024 * 1024,
        "SQLite DB+WAL size exceeded 16 MiB cap: upload={db_bytes}B download={dl_db_bytes}B"
    );

    let leaked_upload_fds = count_open_fds_under(&local_upload_dir);
    let leaked_dl_fds = count_open_fds_under(&local_dl_dir);
    assert_eq!(
        leaked_upload_fds, 0,
        "regular file handles leaked in upload sync root"
    );
    assert_eq!(
        leaked_dl_fds, 0,
        "regular file handles leaked in download sync root"
    );

    let fd_peak = current_open_fd_count();
    let rss_after = current_rss_kib();
    drop(engine);
    drop(dl_engine);
    drop(client);
    drop(store);
    drop(dl_store);
    drop(proxy);
    drop(server);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        count_open_fds_under(tmp.path()),
        0,
        "regular/SQLite file descriptors leaked inside TempDir after teardown"
    );
    let fd_after_drop = current_open_fd_count();
    if let (Some(b), Some(a)) = (fd_before, fd_after_drop) {
        assert!(
            a <= b + 48,
            "open FD leak after teardown: before={b} peak={fd_peak:?} after_drop={a}"
        );
    }
    eprintln!(
        "[STRESS transfers] 1,007 files (6x1.25MiB chunked + 1,000 small + 250B filename): \
         upload={:.2}s ({:.0} files/s), download={:.2}s ({:.0} files/s), total={:.2}s | \
         faults: http_503_429={http_faults_hit}, tcp_drops={drops_hit}, range_resumes={range_resumes} | \
         sqlite_upload={}KiB, sqlite_dl={}KiB, fd={:?}->peak:{:?}->drop:{:?}, rss_kib={:?}->{:?}",
        upload_elapsed.as_secs_f64(),
        1007.0 / upload_elapsed.as_secs_f64().max(0.001),
        dl_elapsed.as_secs_f64(),
        1007.0 / dl_elapsed.as_secs_f64().max(0.001),
        wall_start.elapsed().as_secs_f64(),
        db_bytes / 1024,
        dl_db_bytes / 1024,
        fd_before,
        fd_peak,
        fd_after_drop,
        rss_before,
        rss_after,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_backup_mode_409_conflict_on_readonly_source_and_rapid_pause_resume() {
    let server = MockServer::start().await;
    let base_url = server.uri();
    let state = Arc::new(Mutex::new(MockBoxState::new(
        base_url.clone(),
        "root-backup",
        "BackupRoot",
        256 * 1024,
    )));
    // Pre-seed remote file with same name so `POST /api/2.0/files/content` triggers HTTP 409!
    state.lock().unwrap().seed_file(
        "root-backup",
        "existing_report.txt",
        b"older-remote-content".to_vec(),
    );

    let responder = StatefulBoxResponder::new(Arc::clone(&state));
    Mock::given(any())
        .respond_with(responder)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    app_paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    let backup_dir = tmp.path().join("BackupSource");
    fs::create_dir_all(&backup_dir).unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let backup_root = initialize_sync_root(
        &store,
        &mounts,
        "root-backup",
        "BackupRoot",
        SyncMode::BackupUploadOnly,
        &backup_dir,
        None,
    )
    .unwrap();

    let new_local_bytes = b"authoritative-local-backup-v2-content".to_vec();
    fs::write(backup_dir.join("existing_report.txt"), &new_local_bytes).unwrap();
    // Create 120 more small files for rapid pause/resume/cancel stress.
    fs::create_dir_all(backup_dir.join("batch")).unwrap();
    for i in 0..120usize {
        fs::write(
            backup_dir.join(format!("batch/item_{i:03}.txt")),
            deterministic_bytes(1024, 300 + i as u64),
        )
        .unwrap();
    }

    // Make the backup root directory read-only on Unix so ANY attempted local conflict-copy
    // creation or disk mutation fails loudly!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o555)).unwrap();
    }

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: base_url.clone(),
            upload_base_url: base_url.clone(),
            max_retries: 3,
            base_retry_delay: Duration::from_millis(5),
            request_timeout: Duration::from_secs(15),
        },
    )
    .unwrap();
    let executor = TwoLaneExecutor::new(QueueConfig {
        fast_lane_workers: 4,
        heavy_lane_workers: 1,
        heavy_threshold_bytes: 512 * 1024,
    });
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        executor.clone(),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    )
    .with_mount_table(mounts);

    // 1. Rapid pause / resume toggling while syncing, then verify cancelling while paused unblocks cleanly.
    let exec_hammer = executor.clone();
    let stop_hammer = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_hammer);
    let hammer_task = tokio::spawn(async move {
        let mut paused = false;
        while !stop_flag.load(Ordering::Relaxed) {
            if paused {
                exec_hammer.resume();
            } else {
                exec_hammer.pause();
            }
            paused = !paused;
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
        exec_hammer.resume();
    });

    let report = engine
        .reconcile_and_sync_root(&backup_root, true)
        .await
        .expect("BackupUploadOnly 409 overwrite + rapid pause/resume must succeed");
    stop_hammer.store(true, Ordering::SeqCst);
    let _ = hammer_task.await;

    // Restore write permissions before TempDir drop on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }

    match report {
        SyncRunReport::Completed {
            uploads,
            small_conflicts_resolved,
            ..
        } => {
            assert_eq!(uploads, 121, "all 121 backup files must upload");
            assert_eq!(
                small_conflicts_resolved, 0,
                "BackupUploadOnly must overwrite Box on 409 without creating local conflict copies"
            );
        }
        other => panic!("unexpected backup report: {other:?}"),
    }

    // Verify Box has the exact local bytes and local dir has zero conflict copy files.
    {
        let st = state.lock().unwrap();
        let remote = st.collect_rel_files("root-backup");
        let (sha, len) = remote
            .get("existing_report.txt")
            .expect("existing_report.txt missing on Box");
        assert_eq!(*sha, sha1_hex(&new_local_bytes));
        assert_eq!(*len, new_local_bytes.len());
    }
    let root_entries: Vec<String> = fs::read_dir(&backup_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !root_entries.iter().any(|n| n.contains("conflicted copy")),
        "BackupUploadOnly must never write local conflict copies: {root_entries:?}"
    );

    // 2. Verify cancelling a sync while paused returns `ReconcileError::Cancelled` immediately.
    fs::write(backup_dir.join("paused_cancel.txt"), b"pending").unwrap();
    executor.pause();
    let cancel = CancelSignal::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_trigger.cancel();
    });
    let cancel_res = tokio::time::timeout(
        Duration::from_secs(3),
        engine.reconcile_and_sync_root_with_hooks(&backup_root, true, Some(&cancel), None),
    )
    .await
    .expect("cancel while paused must never hang");
    assert!(matches!(cancel_res, Err(ReconcileError::Cancelled)));
    executor.resume();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_hydration_cache_pressure_pinning_offline_edits_and_flush_race() {
    let server = MockServer::start().await;
    let base_url = server.uri();
    let state = Arc::new(Mutex::new(MockBoxState::new(
        base_url.clone(),
        "root-online",
        "OnlineBox",
        256 * 1024,
    )));

    // Seed 6 remote files of 512 KiB each (3 MiB total = 6x the 512 KiB clean cache cap!).
    let mut specs = Vec::new();
    let mut payloads: HashMap<String, Vec<u8>> = HashMap::new();
    for i in 0..6usize {
        let name = format!("video_{i}.bin");
        let data = deterministic_bytes(512 * 1024, 42_000 + i as u64);
        let f = state
            .lock()
            .unwrap()
            .seed_file("root-online", &name, data.clone());
        payloads.insert(f.id.clone(), data);
        specs.push(RemoteFileSpec {
            sync_root_id: 0, // populated after root init
            box_file_id: f.id,
            parent_box_id: "root-online".to_string(),
            rel_path: name,
            size: 512 * 1024,
            sha1: Some(f.sha1),
            etag: Some(f.etag.to_string()),
            content_modified_at: Some(f.content_modified_at),
        });
    }

    let upload_started = Arc::new(tokio::sync::Notify::new());
    let mut responder = StatefulBoxResponder::new(Arc::clone(&state));
    let upload_delay = Arc::clone(&responder.upload_delay_ms);
    let download_delay = Arc::clone(&responder.download_delay_ms);
    responder.transient_503_budget.store(4, Ordering::SeqCst);
    responder.upload_started_notify = Some(Arc::clone(&upload_started));
    download_delay.store(2, Ordering::SeqCst);

    Mock::given(any())
        .respond_with(responder)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    app_paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    let mount_dir = tmp.path().join("OnlineMount");
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "root-online",
        "OnlineBox",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    for s in &mut specs {
        s.sync_root_id = root.id;
    }

    let max_cache_bytes = 512 * 1024u64; // 512 KiB clean LRU cap (1/6 of total 3 MiB streamed!)
    let settings = HydrationSettings {
        cache_dir: app_paths.default_hydration_cache_dir(),
        max_cache_bytes,
        idle_evict_secs: 60,
        thumbnailer_guard_bytes: 5 * 1024 * 1024,
    };
    store
        .save_hydration_settings(&app_paths, &settings)
        .unwrap();

    let client = Arc::new(
        BoxApiClient::new(
            Arc::new(StaticAuth),
            BoxApiConfig {
                api_base_url: base_url.clone(),
                upload_base_url: base_url.clone(),
                max_retries: 4,
                base_retry_delay: Duration::from_millis(5),
                request_timeout: Duration::from_secs(15),
            },
        )
        .unwrap(),
    );
    let manager = Arc::new(
        HydrationCacheManager::open(
            app_paths.clone(),
            Arc::clone(&store),
            Arc::clone(&client),
            HydrationConfig {
                block_size_bytes: 64 * 1024, // 64 KiB blocks -> 8 blocks per file, 48 blocks total
                transfer_config: TransferConfig::default(),
                ..HydrationConfig::default()
            },
        )
        .unwrap(),
    );

    // Part A: 24 concurrent readers streaming 6x cache cap + mid-flight reader cancellation +
    // concurrent pin/unpin toggling.
    let mut reader_handles = Vec::new();
    for worker in 0..24usize {
        let mgr = Arc::clone(&manager);
        let spec = specs[worker % specs.len()].clone();
        let expected = payloads[&spec.box_file_id].clone();
        let handle = tokio::spawn(async move {
            let mut offset = ((worker * 19_301) % (512 * 1024 - 96 * 1024)) as u64;
            for step in 0..6usize {
                let len = 48 * 1024 + (step * 4096);
                let mut buf = vec![0u8; len];
                let n = mgr.read_at(&spec, offset, &mut buf).await.unwrap();
                let end = (offset as usize + len).min(expected.len());
                assert_eq!(n, end - offset as usize);
                assert_eq!(
                    &buf[..n],
                    &expected[offset as usize..end],
                    "byte mismatch on worker={worker} step={step}"
                );
                offset = (offset + 65_537) % (512 * 1024 - 64 * 1024) as u64;
            }
        });
        reader_handles.push(handle);
    }

    // Abort 6 readers mid-flight to verify `watch::Sender` + RAII guards never deadlock or leak!
    tokio::time::sleep(Duration::from_millis(12)).await;
    for h in reader_handles.iter().take(6) {
        h.abort();
    }

    // Concurrently pin & unpin files 0 and 1 while remaining 18 readers hammer the cache.
    let mgr_pin = Arc::clone(&manager);
    let spec0 = specs[0].clone();
    let spec1 = specs[1].clone();
    let pin_task = tokio::spawn(async move {
        for _ in 0..3 {
            mgr_pin.pin_file_offline(&spec0).await.unwrap();
            mgr_pin.pin_file_offline(&spec1).await.unwrap();
            mgr_pin
                .unpin_item(spec0.sync_root_id, &spec0.box_file_id)
                .await
                .unwrap();
        }
    });

    for (idx, h) in reader_handles.into_iter().enumerate() {
        let joined = tokio::time::timeout(Duration::from_secs(20), h)
            .await
            .expect("concurrent hydration reader deadlocked under cache pressure");
        if idx >= 6 {
            joined.unwrap();
        }
    }
    pin_task.await.unwrap();

    let stats_after_reads = manager.stats().await.unwrap();
    assert_eq!(
        stats_after_reads.active_read_blocks, 0,
        "active_read_blocks leaked after concurrent reads + cancellations"
    );
    assert!(
        stats_after_reads.clean_cache_bytes <= max_cache_bytes,
        "clean cache exceeded cap: {} > {max_cache_bytes}",
        stats_after_reads.clean_cache_bytes
    );
    assert_eq!(
        stats_after_reads.pinned_file_count, 1,
        "video_1.bin should remain pinned offline"
    );

    // Part B: Stage 8 offline dirty files, blast cache eviction + empty_clean_cache ->
    // verify clean cache drops to 0 bytes while ALL 8 dirty files stay intact.
    let mut dirty_expected: HashMap<String, Vec<u8>> = HashMap::new();
    for i in 0..8usize {
        let rel = format!("offline_edit_{i}.txt");
        let data = deterministic_bytes(32 * 1024 + i * 4096, 8800 + i as u64);
        let handle = manager
            .open_writable_new(root.id, "root-online", &rel, true)
            .await
            .unwrap();
        handle.write_at(0, &data).unwrap();
        handle.sync_and_close().unwrap();
        dirty_expected.insert(rel, data);
    }

    let evict = manager.empty_clean_cache().await.unwrap();
    assert_eq!(evict.remaining_clean_bytes, 0);
    assert_eq!(manager.clean_blocks_disk_bytes().await.unwrap(), 0);
    let stats_dirty = manager.stats().await.unwrap();
    assert_eq!(stats_dirty.clean_cache_bytes, 0);
    assert_eq!(stats_dirty.dirty_file_count, 8);
    assert!(stats_dirty.dirty_locked_bytes >= 8 * 32 * 1024);

    for (rel, exp) in &dirty_expected {
        let row = store
            .get_dirty_staging_by_rel_path(root.id, rel)
            .unwrap()
            .expect("dirty file must never be evicted");
        assert_eq!(fs::read(&row.staging_path).unwrap(), *exp);
    }

    // Part C: Race `flush_dirty_file` against atomic-save replacement (`adopt_scratch_into_dirty_staging`)
    // AND against in-place `open_writable_existing(..., truncate=true)`!
    upload_delay.store(250, Ordering::SeqCst);
    download_delay.store(0, Ordering::SeqCst);

    // Case C1: Atomic save during in-flight flush on `offline_edit_0.txt`.
    let race_rel_atomic = "offline_edit_0.txt";
    let v2_atomic = b"atomic-save-v2-must-never-be-lost-during-flush".to_vec();
    let started_c1 = upload_started.notified();
    tokio::pin!(started_c1);
    started_c1.as_mut().enable();
    let flush_mgr = Arc::clone(&manager);
    let flush_fut =
        tokio::spawn(async move { flush_mgr.flush_dirty_file(root.id, race_rel_atomic).await });
    tokio::time::timeout(Duration::from_secs(5), started_c1)
        .await
        .expect("upload should start promptly");
    let scratch = manager.create_scratch_file(root.id).await.unwrap();
    fs::write(&scratch, &v2_atomic).unwrap();
    manager
        .adopt_scratch_into_dirty_staging(root.id, "root-online", race_rel_atomic, &scratch, None)
        .await
        .unwrap();

    let first_outcome = flush_fut.await.unwrap().unwrap();
    assert!(matches!(first_outcome, DirtyFlushOutcome::Uploaded { .. }));

    // The newer atomic-save row MUST still be present in SQLite and on disk!
    let surviving = store
        .get_dirty_staging_by_rel_path(root.id, race_rel_atomic)
        .unwrap()
        .expect("atomic save during flush must NOT be deleted when earlier upload completes");
    assert_eq!(fs::read(&surviving.staging_path).unwrap(), v2_atomic);
    assert!(
        surviving.box_file_id.is_some(),
        "surviving row must be rebound to the newly created Box file ID"
    );

    // Second flush uploads v2 cleanly as a version on top of v1!
    upload_delay.store(0, Ordering::SeqCst);
    let second_outcome = manager
        .flush_dirty_file(root.id, race_rel_atomic)
        .await
        .unwrap();
    assert!(matches!(second_outcome, DirtyFlushOutcome::Uploaded { .. }));
    assert!(store
        .get_dirty_staging_by_rel_path(root.id, race_rel_atomic)
        .unwrap()
        .is_none());
    {
        let st = state.lock().unwrap();
        let remote = st.collect_rel_files("root-online");
        assert_eq!(remote[race_rel_atomic].0, sha1_hex(&v2_atomic));
    }

    // Case C2: In-place O_TRUNC edit during in-flight flush on `offline_edit_1.txt`.
    upload_delay.store(250, Ordering::SeqCst);
    let race_rel_trunc = "offline_edit_1.txt";
    let v2_trunc = b"inplace-truncate-v2-preserved".to_vec();
    let started_c2 = upload_started.notified();
    tokio::pin!(started_c2);
    started_c2.as_mut().enable();
    let flush_mgr2 = Arc::clone(&manager);
    let flush_fut2 =
        tokio::spawn(async move { flush_mgr2.flush_dirty_file(root.id, race_rel_trunc).await });
    tokio::time::timeout(Duration::from_secs(5), started_c2)
        .await
        .expect("second upload should start promptly");
    let h = manager
        .open_writable_new(root.id, "root-online", race_rel_trunc, true)
        .await
        .unwrap();
    h.write_at(0, &v2_trunc).unwrap();
    h.sync_and_close().unwrap();

    let first_trunc_outcome = flush_fut2.await.unwrap().unwrap();
    assert!(matches!(
        first_trunc_outcome,
        DirtyFlushOutcome::Uploaded { .. }
    ));
    let surviving_trunc = store
        .get_dirty_staging_by_rel_path(root.id, race_rel_trunc)
        .unwrap()
        .expect("in-place edit during flush must NOT be deleted when earlier upload completes");
    assert_eq!(fs::read(&surviving_trunc.staging_path).unwrap(), v2_trunc);

    upload_delay.store(0, Ordering::SeqCst);
    let second_trunc_outcome = manager
        .flush_dirty_file(root.id, race_rel_trunc)
        .await
        .unwrap();
    assert!(matches!(
        second_trunc_outcome,
        DirtyFlushOutcome::Uploaded { .. }
    ));
    {
        let st = state.lock().unwrap();
        let remote = st.collect_rel_files("root-online");
        assert_eq!(remote[race_rel_trunc].0, sha1_hex(&v2_trunc));
    }

    eprintln!(
        "[STRESS hydration cache] 24 concurrent readers (6 aborted mid-flight) over 3MiB (6x 512KiB cap) + \
         pin/unpin + 8 offline dirty files + atomic-save & O_TRUNC flush races: PASS | \
         clean_after_evict=0B, dirty_preserved=100%"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_hydration_concurrent_rename_conflict_cow_readonly_cache_and_seq_gc() {
    let server = MockServer::start().await;
    let base_url = server.uri();
    let state = Arc::new(Mutex::new(MockBoxState::new(
        base_url.clone(),
        "root-online",
        "OnlineBox",
        256 * 1024,
    )));

    let seeded_read = state.lock().unwrap().seed_file(
        "root-online",
        "readonly_probe.bin",
        deterministic_bytes(64 * 1024, 9901),
    );
    let seeded_conflict =
        state
            .lock()
            .unwrap()
            .seed_file("root-online", "conflict_race.txt", b"remote-v1".to_vec());

    let upload_started = Arc::new(tokio::sync::Notify::new());
    let mut responder = StatefulBoxResponder::new(Arc::clone(&state));
    let upload_delay = Arc::clone(&responder.upload_delay_ms);
    let transient_503 = Arc::clone(&responder.transient_503_budget);
    responder.upload_started_notify = Some(Arc::clone(&upload_started));

    Mock::given(any())
        .respond_with(responder)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    app_paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    let mount_dir = tmp.path().join("OnlineMount");
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "root-online",
        "OnlineBox",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();

    let client = Arc::new(
        BoxApiClient::new(
            Arc::new(StaticAuth),
            BoxApiConfig {
                api_base_url: base_url.clone(),
                upload_base_url: base_url.clone(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(5),
                request_timeout: Duration::from_secs(10),
            },
        )
        .unwrap(),
    );
    let manager = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        Arc::clone(&client),
        HydrationConfig {
            block_size_bytes: 32 * 1024,
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Concurrent file rename (`rename_src.txt` -> `rename_dst.txt`) while `flush_dirty_file`
    //    is actively uploading: `flush_dirty_file` MUST NOT unlink the rebound row's staging file
    //    (on either success OR transient failure)!
    let rename_bytes = b"must-survive-concurrent-rename-during-flush".to_vec();
    {
        let h = manager
            .open_writable_new(root.id, "root-online", "rename_src.txt", true)
            .await
            .unwrap();
        h.write_at(0, &rename_bytes).unwrap();
        h.sync_and_close().unwrap();
    }
    upload_delay.store(250, Ordering::SeqCst);
    let started_rename = upload_started.notified();
    tokio::pin!(started_rename);
    started_rename.as_mut().enable();
    let mgr_c = Arc::clone(&manager);
    let flush_task =
        tokio::spawn(async move { mgr_c.flush_dirty_file(root.id, "rename_src.txt").await });
    tokio::time::timeout(Duration::from_secs(5), started_rename)
        .await
        .expect("upload for rename_src.txt should start promptly");

    // Duplicate concurrent flush on the exact same path must be deduplicated immediately!
    let dup_res = manager
        .flush_dirty_file(root.id, "rename_src.txt")
        .await
        .unwrap();
    assert_eq!(
        dup_res,
        DirtyFlushOutcome::SkippedOpenHandle,
        "concurrent duplicate flush_dirty_file must skip instead of racing a second upload"
    );

    // Rename the file while upload is still in flight!
    let (rebound, _) = manager
        .rebind_dirty_staging_target(
            root.id,
            "rename_src.txt",
            "rename_dst.txt",
            "root-online",
            None,
        )
        .await
        .unwrap();
    let _ = flush_task.await.unwrap().unwrap();

    // CRITICAL: `rename_dst.txt`'s staging file MUST still exist on disk with exact bytes!
    let dst_row = store
        .get_dirty_staging_by_rel_path(root.id, "rename_dst.txt")
        .unwrap()
        .expect("rebound dirty row must remain in SQLite");
    assert_eq!(dst_row.id, rebound.id);
    assert!(
        std::path::Path::new(&dst_row.staging_path).is_file(),
        "flush_dirty_file must NEVER unlink a staging file still owned by a rebound row!"
    );
    assert_eq!(fs::read(&dst_row.staging_path).unwrap(), rename_bytes);

    // Now test the SAME concurrent rename when the in-flight upload FAILS with HTTP 503!
    transient_503.store(1, Ordering::SeqCst);
    upload_delay.store(140, Ordering::SeqCst);
    let mgr_fail = Arc::clone(&manager);
    let fail_task =
        tokio::spawn(async move { mgr_fail.flush_dirty_file(root.id, "rename_dst.txt").await });
    // Even if 503 returns immediately before delay, test rebind safety after fail or concurrently:
    let _ = manager
        .rebind_dirty_staging_target(
            root.id,
            "rename_dst.txt",
            "rename_dst_after_err.txt",
            "root-online",
            None,
        )
        .await
        .unwrap();
    let _ = fail_task.await.unwrap();
    let err_row = store
        .get_dirty_staging_by_rel_path(root.id, "rename_dst_after_err.txt")
        .unwrap()
        .expect("rebound dirty row must survive failed in-flight flush");
    assert!(
        std::path::Path::new(&err_row.staging_path).is_file(),
        "failed flush_dirty_file must NEVER unlink a rebound staging file"
    );
    assert_eq!(fs::read(&err_row.staging_path).unwrap(), rename_bytes);
    transient_503.store(0, Ordering::SeqCst);
    upload_delay.store(0, Ordering::SeqCst);
    let final_rebound_flush = manager
        .flush_dirty_file(root.id, "rename_dst_after_err.txt")
        .await
        .unwrap();
    assert!(matches!(
        final_rebound_flush,
        DirtyFlushOutcome::Uploaded { .. }
    ));

    // 2. Copy-on-write fork on O_TRUNC while upload is actively reading `stg_path`:
    //    the in-flight upload MUST send 100% intact v1 bytes (never torn/empty!) while the new
    //    writer writes v2 into a separate `.stg` file, and the old `.stg` file is cleaned up!
    let cow_v1 = b"cow-immutable-snapshot-version-one-payload".to_vec();
    let cow_v2 = b"cow-forked-version-two-payload".to_vec();
    let old_stg_path = {
        let h = manager
            .open_writable_new(root.id, "root-online", "cow_file.txt", true)
            .await
            .unwrap();
        h.write_at(0, &cow_v1).unwrap();
        let row = h.sync_and_close().unwrap();
        row.staging_path
    };
    upload_delay.store(250, Ordering::SeqCst);
    let started_cow = upload_started.notified();
    tokio::pin!(started_cow);
    started_cow.as_mut().enable();
    let mgr_cow = Arc::clone(&manager);
    let cow_flush =
        tokio::spawn(async move { mgr_cow.flush_dirty_file(root.id, "cow_file.txt").await });
    tokio::time::timeout(Duration::from_secs(5), started_cow)
        .await
        .expect("cow upload should start promptly");

    let new_stg_path = {
        let h = manager
            .open_writable_new(root.id, "root-online", "cow_file.txt", true)
            .await
            .unwrap();
        h.write_at(0, &cow_v2).unwrap();
        let row = h.sync_and_close().unwrap();
        row.staging_path
    };
    assert_ne!(
        old_stg_path, new_stg_path,
        "opening a file for write while actively uploading must copy-on-write fork to a new .stg file"
    );
    let cow_first = cow_flush.await.unwrap().unwrap();
    assert!(matches!(cow_first, DirtyFlushOutcome::Uploaded { .. }));
    assert!(
        !std::path::Path::new(&old_stg_path).exists(),
        "superseded immutable snapshot .stg must be cleaned up once v1 upload finishes"
    );
    assert_eq!(fs::read(&new_stg_path).unwrap(), cow_v2);
    upload_delay.store(0, Ordering::SeqCst);
    let cow_second = manager
        .flush_dirty_file(root.id, "cow_file.txt")
        .await
        .unwrap();
    assert!(matches!(cow_second, DirtyFlushOutcome::Uploaded { .. }));
    {
        let st = state.lock().unwrap();
        let remote = st.collect_rel_files("root-online");
        assert_eq!(remote["cow_file.txt"].0, sha1_hex(&cow_v2));
    }

    // 3. Concurrent edit during `412 PreconditionFailed` conflict-copy upload:
    //    newer edits MUST survive and stay `PendingUpload` (never unlinked when conflict copy finishes)!
    let conflict_spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: seeded_conflict.id.clone(),
        parent_box_id: "root-online".to_string(),
        rel_path: "conflict_race.txt".to_string(),
        size: seeded_conflict.bytes.len() as u64,
        sha1: Some(seeded_conflict.sha1.clone()),
        etag: Some(seeded_conflict.etag.to_string()),
        content_modified_at: Some(seeded_conflict.content_modified_at.clone()),
    };
    {
        let h = manager
            .open_writable_existing(&conflict_spec, true)
            .await
            .unwrap();
        h.write_at(0, b"local-conflict-v1").unwrap();
        h.sync_and_close().unwrap();
    }
    // Bump remote etag so the next version upload gets 412 PreconditionFailed and uploads a conflict copy!
    {
        let mut st = state.lock().unwrap();
        let f = st.files.get_mut(&seeded_conflict.id).unwrap();
        f.etag += 1;
        f.bytes = Arc::new(b"remote-v2-changed-concurrently".to_vec());
        f.sha1 = sha1_hex(&f.bytes);
    }
    upload_delay.store(250, Ordering::SeqCst);
    let started_conf = upload_started.notified();
    tokio::pin!(started_conf);
    started_conf.as_mut().enable();
    let mgr_conf = Arc::clone(&manager);
    let conf_flush = tokio::spawn(async move {
        mgr_conf
            .flush_dirty_file(root.id, "conflict_race.txt")
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), started_conf)
        .await
        .expect("412 version attempt should start");

    let newer_v2_during_412 = b"newer-edit-written-during-412-conflict-upload".to_vec();
    {
        let h = manager
            .open_writable_existing(&conflict_spec, true)
            .await
            .unwrap();
        h.write_at(0, &newer_v2_during_412).unwrap();
        h.sync_and_close().unwrap();
    }
    let conf_outcome = conf_flush.await.unwrap().unwrap();
    assert!(matches!(conf_outcome, DirtyFlushOutcome::Conflict { .. }));
    let surviving_after_412 = store
        .get_dirty_staging_by_rel_path(root.id, "conflict_race.txt")
        .unwrap()
        .expect("newer edit written during 412 conflict upload MUST NOT be deleted!");
    assert_eq!(
        fs::read(&surviving_after_412.staging_path).unwrap(),
        newer_v2_during_412
    );
    // Clean up conflict_race dirty row via discard helper (verifying discard_dirty_staging too).
    let discarded = manager
        .discard_dirty_staging(root.id, "conflict_race.txt", None)
        .await
        .unwrap();
    assert!(discarded.is_some());
    assert!(!std::path::Path::new(&surviving_after_412.staging_path).exists());

    // 4. Unwritable/faulted blocks cache directory (simulating ENOSPC / EROFS / write failure
    //    mid-hydration): replace empty `blocks/` with a regular file so atomic block writes fail
    //    genuinely on every OS; streaming reads must still return exact bytes without leaking
    //    cache reservations or touching dirty staging files!
    {
        let blocks_dir = app_paths.default_hydration_cache_dir().join("blocks");
        let _ = fs::remove_dir_all(&blocks_dir);
        fs::write(&blocks_dir, b"blocks-write-fault-sentinel").unwrap();

        struct RestoreBlocksDir(std::path::PathBuf);
        impl Drop for RestoreBlocksDir {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
                let _ = fs::create_dir_all(&self.0);
            }
        }
        let _restore = RestoreBlocksDir(blocks_dir.clone());

        let probe_spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: seeded_read.id.clone(),
            parent_box_id: "root-online".to_string(),
            rel_path: "readonly_probe.bin".to_string(),
            size: seeded_read.bytes.len() as u64,
            sha1: Some(seeded_read.sha1.clone()),
            etag: Some(seeded_read.etag.to_string()),
            content_modified_at: Some(seeded_read.content_modified_at.clone()),
        };
        let mut buf = vec![0u8; seeded_read.bytes.len()];
        let n = manager.read_at(&probe_spec, 0, &mut buf).await.unwrap();
        assert_eq!(n, seeded_read.bytes.len());
        assert_eq!(buf, *seeded_read.bytes);
        let st = manager.stats().await.unwrap();
        assert_eq!(
            st.clean_cache_bytes, 0,
            "failed cache block writes must leave 0 clean bytes and 0 leaked reservations"
        );
        assert_eq!(st.active_read_blocks, 0);
    }

    // 5. `dirty_mutation_seq` memory-leak regression check across 150 distinct files:
    upload_delay.store(0, Ordering::SeqCst);
    for i in 0..150usize {
        let rel = format!("seq_gc_{i:03}.txt");
        let h = manager
            .open_writable_new(root.id, "root-online", &rel, true)
            .await
            .unwrap();
        h.write_at(0, format!("payload-{i}").as_bytes()).unwrap();
        h.sync_and_close().unwrap();
        let out = manager.flush_dirty_file(root.id, &rel).await.unwrap();
        assert!(matches!(out, DirtyFlushOutcome::Uploaded { .. }));
    }
    assert_eq!(
        manager.tracked_dirty_seq_entries(),
        0,
        "dirty_mutation_seq must be garbage-collected to 0 entries after dirty files flush"
    );
}

#[tokio::test]
async fn test_redirect_url_cache_api_call_budget_and_zero_idle_cache_and_fd_budget() {
    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));
    app_paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    let host_mt = MountTable::from_proc_mountinfo()
        .unwrap_or_else(|_| MountTable::from_mount_points([tmp.path().to_path_buf()]));
    let root_dir = tmp.path().join("OnlineBudget");
    fs::create_dir_all(&root_dir).unwrap();
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "root-budget",
        "OnlineBudget",
        SyncMode::OnlineOnly,
        &root_dir,
        None,
    )
    .unwrap();

    // 256 KiB payload across 8 blocks of 32 KiB each.
    let payload = Arc::new(deterministic_bytes(256 * 1024, 0xB0D6_E701));
    let payload_sha1 = sha1_hex(&payload);

    // Separate mock CDN server simulating `dl.boxcloud.com` pre-signed redirect target.
    let cdn_server = MockServer::start().await;
    let cdn_hits = Arc::new(AtomicUsize::new(0));
    let quoted_if_range_hits = Arc::new(AtomicUsize::new(0));
    struct CdnRangeResponder {
        data: Arc<Vec<u8>>,
        hits: Arc<AtomicUsize>,
        quoted_if_range: Arc<AtomicUsize>,
    }
    impl Respond for CdnRangeResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            self.hits.fetch_add(1, Ordering::SeqCst);
            if let Some(ir) = req.headers.get("if-range").and_then(|v| v.to_str().ok()) {
                if ir == "\"etag-budget-1\"" {
                    self.quoted_if_range.fetch_add(1, Ordering::SeqCst);
                }
            }
            let total = self.data.len();
            if let Some(range) = req.headers.get("range").and_then(|v| v.to_str().ok()) {
                if let Some((s, e)) = range.strip_prefix("bytes=").and_then(|v| v.split_once('-')) {
                    let start: usize = s.parse().unwrap_or(0);
                    let end_incl = e.parse::<usize>().unwrap_or(total - 1).min(total - 1);
                    return ResponseTemplate::new(206)
                        .insert_header("ETag", "\"etag-budget-1\"")
                        .insert_header("Content-Range", format!("bytes {start}-{end_incl}/{total}"))
                        .set_body_bytes(self.data[start..=end_incl].to_vec());
                }
            }
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"etag-budget-1\"")
                .set_body_bytes((*self.data).clone())
        }
    }
    Mock::given(any())
        .respond_with(CdnRangeResponder {
            data: Arc::clone(&payload),
            hits: Arc::clone(&cdn_hits),
            quoted_if_range: Arc::clone(&quoted_if_range_hits),
        })
        .mount(&cdn_server)
        .await;

    // Mock Box API server returning `302 Found -> <cdn_server>/signed-blob`.
    let api_server = MockServer::start().await;
    let api_download_hits = Arc::new(AtomicUsize::new(0));
    let cdn_signed_url = format!("{}/signed-blob?sig=budget", cdn_server.uri());
    struct ApiRedirectResponder {
        target: String,
        hits: Arc<AtomicUsize>,
    }
    impl Respond for ApiRedirectResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.hits.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(302).insert_header("Location", self.target.as_str())
        }
    }
    Mock::given(any())
        .respond_with(ApiRedirectResponder {
            target: cdn_signed_url,
            hits: Arc::clone(&api_download_hits),
        })
        .mount(&api_server)
        .await;

    let client = Arc::new(
        BoxApiClient::new(
            Arc::new(StaticAuth),
            BoxApiConfig {
                api_base_url: api_server.uri(),
                upload_base_url: api_server.uri(),
                max_retries: 2,
                base_retry_delay: Duration::from_millis(5),
                request_timeout: Duration::from_secs(10),
            },
        )
        .unwrap(),
    );
    let cache_dir = app_paths.default_hydration_cache_dir();
    let settings = HydrationSettings {
        cache_dir: cache_dir.clone(),
        max_cache_bytes: 2 * 1024 * 1024,
        idle_evict_secs: 2,
        thumbnailer_guard_bytes: 1024 * 1024,
    };
    store
        .save_hydration_settings(&app_paths, &settings)
        .unwrap();

    let hyd_cfg = HydrationConfig {
        block_size_bytes: 32 * 1024,
        transfer_config: TransferConfig::default(),
        ..HydrationConfig::default()
    };
    let manager = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        Arc::clone(&client),
        hyd_cfg.clone(),
    )
    .unwrap();

    let spec = RemoteFileSpec {
        sync_root_id: root.id,
        box_file_id: "987654321".to_string(),
        parent_box_id: "root-budget".to_string(),
        rel_path: "streamed_dataset.bin".to_string(),
        size: payload.len() as u64,
        sha1: Some(payload_sha1),
        etag: Some("etag-budget-1".to_string()),
        content_modified_at: None,
    };

    // 1. Stream all 8 blocks sequentially: redirect cache must cut `api.box.com` hits from 8 -> 1!
    let mut read_back = vec![0u8; payload.len()];
    for blk in 0..8usize {
        let off = blk * 32 * 1024;
        let n = manager
            .read_at(&spec, off as u64, &mut read_back[off..off + 32 * 1024])
            .await
            .unwrap();
        assert_eq!(n, 32 * 1024);
    }
    assert_eq!(read_back, *payload);
    assert_eq!(
        api_download_hits.load(Ordering::SeqCst),
        1,
        "standing API-call budget: 8-block sequential hydration must hit api.box.com exactly ONCE via cached redirect URL"
    );
    assert_eq!(
        cdn_hits.load(Ordering::SeqCst),
        8,
        "all 8 range chunks must stream directly from cached CDN URL"
    );
    assert_eq!(
        quoted_if_range_hits.load(Ordering::SeqCst),
        8,
        "every range request must send RFC-quoted If-Range"
    );
    assert_eq!(
        client.telemetry_snapshot().rate_limited_total,
        0,
        "zero 429 retry storms"
    );
    assert_eq!(
        count_open_fds_under(&cache_dir),
        0,
        "standing FD budget: 0 leaked FDs under hydration cache dir after reads"
    );

    // 2. Restart `HydrationCacheManager` within TTL: all 8 clean blocks persist on disk (0 network hits!).
    drop(manager);
    let restarted = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        Arc::clone(&client),
        hyd_cfg,
    )
    .unwrap();
    let mut after_restart = vec![0u8; payload.len()];
    for blk in 0..8usize {
        let off = blk * 32 * 1024;
        let n = restarted
            .read_at(&spec, off as u64, &mut after_restart[off..off + 32 * 1024])
            .await
            .unwrap();
        assert_eq!(n, 32 * 1024);
    }
    assert_eq!(after_restart, *payload);
    assert_eq!(
        api_download_hits.load(Ordering::SeqCst),
        1,
        "warm restart read must make 0 additional Box API calls"
    );
    assert_eq!(
        cdn_hits.load(Ordering::SeqCst),
        8,
        "warm restart read must make 0 additional CDN calls"
    );

    // 3. Standing idle storage & FD budget: after `idle_evict_secs`, clean cache sweeps to 0 B!
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let evicted = restarted.evict_expired_clean_blocks().await.unwrap();
    assert_eq!(evicted.evicted_blocks, 8);
    let st = restarted.stats().await.unwrap();
    assert_eq!(
        st.clean_cache_bytes, 0,
        "idle clean cache must sweep to 0 B"
    );
    assert_eq!(st.clean_block_count, 0);
    assert_eq!(
        count_open_fds_under(&cache_dir),
        0,
        "0 leaked FDs after idle sweep"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_continuous_churn_soak_flat_rss_fds_and_bounded_sqlite_wal() {
    use openboxsync_core::db::{ActivityLevel, NewActivityEntry};

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));
    app_paths.ensure_dirs().unwrap();
    let db_path = app_paths.db_path();
    let wal_path = std::path::PathBuf::from(format!("{}-wal", db_path.display()));
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    let host_mt = MountTable::from_proc_mountinfo()
        .unwrap_or_else(|_| MountTable::from_mount_points([tmp.path().to_path_buf()]));

    let sync_dir = tmp.path().join("SoakTwoWay");
    let online_dir = tmp.path().join("SoakOnline");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&online_dir).unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(MockBoxState::new(
        server.uri(),
        "0",
        "SoakBox",
        64 * 1024,
    )));
    // Seed a dedicated subfolder for the OnlineOnly hydration churn files + one for ActiveTwoWay.
    let (twoway_box_id, online_box_id, online_specs) = {
        let mut st = state.lock().unwrap();
        let tw_id = st.alloc_id();
        st.folders.insert(
            tw_id.clone(),
            MockFolder {
                id: tw_id.clone(),
                name: "SoakTwoWay".to_string(),
                parent_id: Some("0".to_string()),
                etag: 1,
            },
        );
        let on_id = st.alloc_id();
        st.folders.insert(
            on_id.clone(),
            MockFolder {
                id: on_id.clone(),
                name: "SoakOnline".to_string(),
                parent_id: Some("0".to_string()),
                etag: 1,
            },
        );
        let mut specs = Vec::new();
        for idx in 0..12usize {
            let name = format!("blob_{idx:02}.bin");
            let data = deterministic_bytes(96 * 1024, 0x50A4_0000 + idx as u64);
            let f = st.seed_file(&on_id, &name, data);
            specs.push((f.id, name, f.sha1, f.etag.to_string(), f.bytes.len() as u64));
        }
        (tw_id, on_id, specs)
    };

    Mock::given(any())
        .respond_with(StatefulBoxResponder::new(Arc::clone(&state)))
        .mount(&server)
        .await;

    let twoway_root = initialize_sync_root(
        &store,
        &host_mt,
        &twoway_box_id,
        "SoakTwoWay",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    let online_root = initialize_sync_root(
        &store,
        &host_mt,
        &online_box_id,
        "SoakOnline",
        SyncMode::OnlineOnly,
        &online_dir,
        None,
    )
    .unwrap();

    let remote_specs: Vec<RemoteFileSpec> = online_specs
        .into_iter()
        .map(|(box_file_id, rel_path, sha1, etag, size)| RemoteFileSpec {
            sync_root_id: online_root.id,
            box_file_id,
            parent_box_id: online_box_id.clone(),
            rel_path,
            size,
            sha1: Some(sha1),
            etag: Some(etag),
            content_modified_at: None,
        })
        .collect();

    let client = Arc::new(
        BoxApiClient::new(
            Arc::new(StaticAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 2,
                base_retry_delay: Duration::from_millis(2),
                request_timeout: Duration::from_secs(10),
            },
        )
        .unwrap(),
    );

    let cache_dir = app_paths.default_hydration_cache_dir();
    store
        .save_hydration_settings(
            &app_paths,
            &HydrationSettings {
                cache_dir: cache_dir.clone(),
                max_cache_bytes: 256 * 1024,
                idle_evict_secs: 0,
                thumbnailer_guard_bytes: 2 * 1024 * 1024,
            },
        )
        .unwrap();
    let manager = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        Arc::clone(&client),
        HydrationConfig {
            block_size_bytes: 32 * 1024,
            transfer_config: TransferConfig::default(),
            ..HydrationConfig::default()
        },
    )
    .unwrap();

    let engine = SyncEngine::new(
        (*client).clone(),
        Arc::clone(&store),
        TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 1,
            heavy_threshold_bytes: 512 * 1024,
        }),
        TransferConfig {
            chunked_threshold_bytes: 512 * 1024,
            part_upload_concurrency: 1,
            hash_buffer_bytes: 32 * 1024,
            enable_delta_plan: false,
        },
        ReconcilePolicy::default(),
    )
    .with_mount_table(host_mt);

    const WARMUP_ITERS: usize = 30;
    const SOAK_ITERS: usize = 240;
    let total_iters = WARMUP_ITERS + SOAK_ITERS;
    let mut read_buf = vec![0u8; 32 * 1024];

    let mut rss_warmup_kib: Option<u64> = None;
    let mut fds_warmup: Option<usize> = None;
    let mut tmp_fds_warmup: usize = 0;

    let started = Instant::now();
    for iter in 0..total_iters {
        let slot = iter % 8;
        let path_a = sync_dir.join(format!("churn_{slot:02}_a.txt"));
        let path_b = sync_dir.join(format!("churn_{slot:02}_b.txt"));
        let payload = format!("soak-iter-{iter:04}-slot-{slot:02}-{}", "x".repeat(512));

        // 1. Local create / modify / rename / delete churn in ActiveTwoWay root.
        match iter % 4 {
            0 => {
                fs::write(&path_a, payload.as_bytes()).unwrap();
            }
            1 => {
                fs::write(&path_a, payload.as_bytes()).unwrap();
                if path_b.exists() {
                    let _ = fs::remove_file(&path_b);
                }
            }
            2 => {
                if path_a.exists() {
                    fs::rename(&path_a, &path_b).unwrap();
                } else {
                    fs::write(&path_b, payload.as_bytes()).unwrap();
                }
            }
            _ => {
                let _ = fs::remove_file(&path_a);
                let _ = fs::remove_file(&path_b);
            }
        }

        // Reconcile every 8 iterations (33 full ActiveTwoWay passes across the soak).
        if iter % 8 == 7 {
            let rep = engine
                .reconcile_and_sync_root_with_hooks(&twoway_root, true, None, None)
                .await
                .unwrap();
            assert!(
                matches!(rep, SyncRunReport::Completed { .. }),
                "unexpected soak reconcile report at iter {iter}: {rep:?}"
            );
        }

        // 2. Hydration cache populate + read + LRU eviction churn (12 * 96 KiB > 256 KiB cap).
        let spec = &remote_specs[iter % remote_specs.len()];
        let block_off = ((iter % 3) * 32 * 1024) as u64;
        let n = manager
            .read_at(spec, block_off, &mut read_buf)
            .await
            .unwrap();
        assert_eq!(n, 32 * 1024);

        // Periodic dirty staging write + close + discard + clean cache eviction cycle.
        if iter % 15 == 0 {
            let dirty_rel = format!("scratch_dirty_{}.txt", iter % 4);
            let handle = manager
                .open_writable_new(online_root.id, &online_box_id, &dirty_rel, true)
                .await
                .unwrap();
            let dirty_bytes = format!("dirty-soak-{iter}").into_bytes();
            handle.write_at(0, &dirty_bytes).unwrap();
            handle.sync_and_close().unwrap();
            if let Some(dirty_row) = store
                .get_dirty_staging_by_rel_path(online_root.id, &dirty_rel)
                .unwrap()
            {
                let _ = store.discard_dirty_staging_file(dirty_row.id).unwrap();
                let _ = fs::remove_file(&dirty_row.staging_path);
            }
            let _ = manager.evict_expired_clean_blocks().await.unwrap();
        }

        // 3. SQLite activity log ring-buffer churn (270 * 5 = 1,350 rows > 1,000-row cap).
        for sub in 0..5usize {
            store
                .log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "soak".to_string(),
                    sync_root_id: Some(twoway_root.id),
                    box_id: None,
                    rel_path: Some(format!("churn_{slot:02}_a.txt")),
                    message: format!("soak cycle {iter}.{sub}"),
                    details_json: None,
                })
                .unwrap();
        }

        if iter % 40 == 39 {
            let _ = store.reclaim_space().unwrap();
        }

        if iter + 1 == WARMUP_ITERS {
            let _ = manager.evict_expired_clean_blocks().await.unwrap();
            let _ = store.reclaim_space().unwrap();
            rss_warmup_kib = current_rss_kib();
            fds_warmup = current_open_fd_count();
            tmp_fds_warmup = count_open_fds_under(tmp.path());
        }
    }

    // Final settle: finish last sync, sweep all clean cache blocks, and truncate SQLite WAL.
    let final_rep = engine
        .reconcile_and_sync_root_with_hooks(&twoway_root, true, None, None)
        .await
        .unwrap();
    assert!(matches!(final_rep, SyncRunReport::Completed { .. }));
    let _ = manager.empty_clean_cache().await.unwrap();
    let cache_stats = manager.stats().await.unwrap();
    assert_eq!(
        cache_stats.clean_cache_bytes, 0,
        "clean hydration cache must sweep back to 0 bytes after idle eviction"
    );
    let _ = store.reclaim_space().unwrap();
    store.integrity_check().unwrap();

    // 1. Bounded SQLite WAL + activity_log ring-buffer cap (all platforms).
    let wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert!(
        wal_bytes <= 512 * 1024,
        "SQLite WAL must remain strictly bounded after checkpoint/reclaim (got {wal_bytes} B)"
    );
    let recent_activity = store.recent_activity(2000).unwrap();
    assert!(
        recent_activity.len() <= 1000,
        "activity_log ring buffer must remain capped at 1000 rows (got {})",
        recent_activity.len()
    );

    // 2. Linux RSS & open-FD leak bounds (gated cleanly for Windows compatibility).
    #[cfg(target_os = "linux")]
    {
        let rss_start = rss_warmup_kib.expect("Linux /proc/self/status VmRSS must be readable");
        let rss_end = current_rss_kib().expect("Linux /proc/self/status VmRSS must be readable");
        let rss_growth_kib = rss_end.saturating_sub(rss_start);
        assert!(
            rss_growth_kib <= 64 * 1024,
            "VmRSS grew by {rss_growth_kib} KiB over {SOAK_ITERS} churn iterations (warmup={rss_start} KiB, end={rss_end} KiB, elapsed={:?})",
            started.elapsed()
        );

        assert_eq!(
            count_open_fds_under(&cache_dir),
            0,
            "0 open FDs may remain under hydration cache dir after soak"
        );
        assert_eq!(
            count_open_fds_under(&sync_dir),
            0,
            "0 open FDs may remain under sync dir after soak"
        );
        let tmp_fds_end = count_open_fds_under(tmp.path());
        assert!(
            tmp_fds_end <= tmp_fds_warmup + 2,
            "open FDs under soak tempdir leaked: warmup={tmp_fds_warmup}, end={tmp_fds_end}"
        );
        let fds_start = fds_warmup.expect("Linux /proc/self/fd must be readable");
        let fds_end = current_open_fd_count().expect("Linux /proc/self/fd must be readable");
        assert!(
            fds_end <= fds_start + 64,
            "process-wide open FD count grew excessively during soak: warmup={fds_start}, end={fds_end}"
        );
    }

    #[cfg(not(target_os = "linux"))]
    let _ = (rss_warmup_kib, fds_warmup, tmp_fds_warmup, started);
}
