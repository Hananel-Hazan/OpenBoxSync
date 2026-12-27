use async_trait::async_trait;
use chrono::{NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{
    format_utc, ActivityLevel, BackupDeletePolicy, ItemType, NewActivityEntry, NewRejectedUpload,
    NewSyncRoot, StateStore, SyncMode, SyncState, TrackedItem, UploadRejectionReason,
};
use openboxsync_core::ignore::IgnorePresetId;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    backup_checkpoint_meta_key, CancelSignal, ReconcileError, ReconcilePolicy, SyncEngine,
    SyncRunReport,
};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::transfers::{upload_file_smart, TransferConfig, UploadRequest};
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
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
    folder_id: Option<String>,
    existing_file_id: Option<String>,
    file_name: String,
    file_size: u64,
    parts: BTreeMap<u64, (String, Vec<u8>)>,
}

type UploadHook = Arc<dyn Fn(usize, &str) + Send + Sync>;

struct StressMockBoxState {
    base_url: String,
    next_id: u64,
    part_size: u64,
    folders: HashMap<String, MockFolder>,
    files: HashMap<String, MockFile>,
    sessions: HashMap<String, MockUploadSession>,
    upload_calls: usize,
    folder_items_list_calls: usize,
    deleted_file_ids: Vec<String>,
    direct_file_delete_calls: Vec<String>,
    deleted_folder_ids: Vec<String>,
    recursive_deleted_folder_ids: Vec<String>,
    sessions_aborted: usize,
    part_429_remaining: HashMap<u64, usize>,
    part_503_remaining: HashMap<u64, usize>,
    on_upload: Option<UploadHook>,
    on_part_put: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    part_put_delay: Option<Duration>,
    forbid_create_folder_names: HashSet<String>,
}

impl StressMockBoxState {
    fn new(base_url: String, part_size: u64) -> Self {
        let mut folders = HashMap::new();
        folders.insert(
            "0".to_string(),
            MockFolder {
                id: "0".to_string(),
                name: "All Files".to_string(),
                parent_id: None,
                etag: 1,
            },
        );
        Self {
            base_url,
            next_id: 100,
            part_size,
            folders,
            files: HashMap::new(),
            sessions: HashMap::new(),
            upload_calls: 0,
            folder_items_list_calls: 0,
            deleted_file_ids: Vec::new(),
            direct_file_delete_calls: Vec::new(),
            deleted_folder_ids: Vec::new(),
            recursive_deleted_folder_ids: Vec::new(),
            sessions_aborted: 0,
            part_429_remaining: HashMap::new(),
            part_503_remaining: HashMap::new(),
            on_upload: None,
            on_part_put: None,
            part_put_delay: None,
            forbid_create_folder_names: HashSet::new(),
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}_{}", self.next_id)
    }

    fn folder_json(f: &MockFolder) -> Value {
        let mut v = json!({
            "type": "folder",
            "id": f.id,
            "name": f.name,
            "etag": f.etag.to_string(),
            "item_status": "active",
            "modified_at": "2026-12-12T12:00:00Z",
            "content_modified_at": "2026-12-12T12:00:00Z",
        });
        if let Some(ref pid) = f.parent_id {
            v["parent"] = json!({"type": "folder", "id": pid, "name": "parent"});
        }
        v
    }

    fn file_json(f: &MockFile) -> Value {
        json!({
            "type": "file",
            "id": f.id,
            "name": f.name,
            "size": f.bytes.len(),
            "sha1": f.sha1,
            "etag": f.etag.to_string(),
            "item_status": "active",
            "modified_at": f.content_modified_at,
            "content_modified_at": f.content_modified_at,
            "parent": {"type": "folder", "id": f.parent_id, "name": "parent"},
        })
    }

    fn find_child_ci(&self, parent_id: &str, name: &str) -> Option<(String, &'static str)> {
        let lower = name.to_lowercase();
        for f in self.folders.values() {
            if f.parent_id.as_deref() == Some(parent_id) && f.name.to_lowercase() == lower {
                return Some((f.id.clone(), "folder"));
            }
        }
        for f in self.files.values() {
            if f.parent_id == parent_id && f.name.to_lowercase() == lower {
                return Some((f.id.clone(), "file"));
            }
        }
        None
    }

    fn remove_folder_recursive(&mut self, folder_id: &str) {
        let child_folders: Vec<String> = self
            .folders
            .values()
            .filter(|f| f.parent_id.as_deref() == Some(folder_id))
            .map(|f| f.id.clone())
            .collect();
        for cf in child_folders {
            self.remove_folder_recursive(&cf);
        }
        let child_files: Vec<String> = self
            .files
            .values()
            .filter(|f| f.parent_id == folder_id)
            .map(|f| f.id.clone())
            .collect();
        for fid in child_files {
            self.files.remove(&fid);
            self.deleted_file_ids.push(fid);
        }
        self.folders.remove(folder_id);
        self.deleted_folder_ids.push(folder_id.to_string());
    }

    fn rel_path_for_folder(&self, folder_id: &str) -> Option<String> {
        if folder_id == "0" {
            return Some(String::new());
        }
        let mut parts = Vec::new();
        let mut cur = folder_id.to_string();
        for _ in 0..128 {
            let f = self.folders.get(&cur)?;
            if f.id == "0" {
                break;
            }
            parts.push(f.name.clone());
            cur = f.parent_id.clone()?;
            if cur == "0" {
                break;
            }
        }
        parts.reverse();
        Some(parts.join("/"))
    }

    fn snapshot_files_by_rel(&self) -> BTreeMap<String, (String, usize)> {
        let mut out = BTreeMap::new();
        for f in self.files.values() {
            if let Some(parent_rel) = self.rel_path_for_folder(&f.parent_id) {
                let rel = if parent_rel.is_empty() {
                    f.name.clone()
                } else {
                    format!("{parent_rel}/{}", f.name)
                };
                out.insert(rel, (f.sha1.clone(), f.bytes.len()));
            }
        }
        out
    }
}

fn parse_multipart_upload(req: &Request) -> Option<(Value, Vec<u8>)> {
    let ct = req.headers.get("content-type")?.to_str().ok()?;
    let boundary = ct
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))?
        .trim_matches('"');
    let delim = format!("--{boundary}").into_bytes();
    let body = &req.body;
    let mut positions = Vec::new();
    let mut idx = 0;
    while idx + delim.len() <= body.len() {
        if &body[idx..idx + delim.len()] == delim.as_slice() {
            positions.push(idx);
            idx += delim.len();
        } else {
            idx += 1;
        }
    }
    let mut attrs: Option<Value> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    for w in positions.windows(2) {
        let part = &body[w[0] + delim.len()..w[1]];
        let part = part.strip_prefix(b"\r\n").unwrap_or(part);
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);
        let sep = part.windows(4).position(|s| s == b"\r\n\r\n")?;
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

struct StressMockBoxResponder {
    state: Arc<Mutex<StressMockBoxState>>,
}

impl Respond for StressMockBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let path = req.url.path();
        let mut st = self.state.lock().unwrap();

        // POST /2.0/folders
        if method == "POST" && path == "/2.0/folders" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let name = body["name"].as_str().unwrap_or("").to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap_or("0").to_string();
            if st.forbid_create_folder_names.contains(&name) {
                return ResponseTemplate::new(403).set_body_json(json!({
                    "code": "access_denied_insufficient_permissions",
                    "message": "Read-only folder"
                }));
            }
            if !st.folders.contains_key(&parent_id) {
                return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
            }
            if let Some((cid, ctype)) = st.find_child_ci(&parent_id, &name) {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "code": "item_name_in_use",
                    "context_info": {
                        "conflicts": [{ "type": ctype, "id": cid, "name": name }]
                    }
                }));
            }
            let id = st.alloc_id("dir");
            let folder = MockFolder {
                id: id.clone(),
                name,
                parent_id: Some(parent_id),
                etag: 1,
            };
            let j = StressMockBoxState::folder_json(&folder);
            st.folders.insert(id, folder);
            return ResponseTemplate::new(201).set_body_json(j);
        }

        // GET /2.0/folders/{id}/items
        if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
            let fid = path
                .trim_start_matches("/2.0/folders/")
                .trim_end_matches("/items");
            st.folder_items_list_calls += 1;
            if !st.folders.contains_key(fid) {
                return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
            }
            let mut entries = Vec::new();
            for f in st.folders.values() {
                if f.parent_id.as_deref() == Some(fid) {
                    entries.push(StressMockBoxState::folder_json(f));
                }
            }
            for f in st.files.values() {
                if f.parent_id == fid {
                    entries.push(StressMockBoxState::file_json(f));
                }
            }
            return ResponseTemplate::new(200).set_body_json(json!({
                "entries": entries,
                "total_count": entries.len(),
                "limit": 1000,
                "offset": 0,
            }));
        }

        // GET /2.0/folders/{id}
        if method == "GET" && path.starts_with("/2.0/folders/") {
            let fid = path.trim_start_matches("/2.0/folders/");
            if let Some(f) = st.folders.get(fid) {
                return ResponseTemplate::new(200)
                    .set_body_json(StressMockBoxState::folder_json(f));
            }
            return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
        }

        // DELETE /2.0/folders/{id}
        if method == "DELETE" && path.starts_with("/2.0/folders/") {
            let fid = path.trim_start_matches("/2.0/folders/").to_string();
            if !st.folders.contains_key(&fid) {
                return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
            }
            let recursive = req
                .url
                .query_pairs()
                .any(|(k, v)| k == "recursive" && v == "true");
            if !recursive {
                let has_children = st
                    .folders
                    .values()
                    .any(|f| f.parent_id.as_deref() == Some(fid.as_str()))
                    || st.files.values().any(|f| f.parent_id == fid);
                if has_children {
                    return ResponseTemplate::new(400).set_body_json(json!({
                        "type": "error",
                        "status": 400,
                        "code": "folder_not_empty",
                        "message": "Folder is not empty"
                    }));
                }
            } else {
                st.recursive_deleted_folder_ids.push(fid.clone());
            }
            st.remove_folder_recursive(&fid);
            return ResponseTemplate::new(204);
        }

        // POST /api/2.0/files/content (small upload new file)
        if method == "POST" && path == "/api/2.0/files/content" {
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400).set_body_json(json!({"code": "bad_request"}));
            };
            let name = attrs["name"].as_str().unwrap_or("").to_string();
            let parent_id = attrs["parent"]["id"].as_str().unwrap_or("0").to_string();
            let cmod = attrs["content_modified_at"]
                .as_str()
                .unwrap_or("2026-12-12T12:00:00Z")
                .to_string();
            if !st.folders.contains_key(&parent_id) {
                return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
            }
            if let Some((cid, ctype)) = st.find_child_ci(&parent_id, &name) {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "code": "item_name_in_use",
                    "context_info": {
                        "conflicts": [{ "type": ctype, "id": cid, "name": name }]
                    }
                }));
            }
            let id = st.alloc_id("file");
            let sha1 = sha1_hex(&bytes);
            let file = MockFile {
                id: id.clone(),
                name: name.clone(),
                parent_id,
                bytes: Arc::new(bytes),
                sha1,
                etag: 1,
                content_modified_at: cmod,
            };
            let j = StressMockBoxState::file_json(&file);
            st.files.insert(id, file);
            st.upload_calls += 1;
            let count = st.upload_calls;
            let hook = st.on_upload.clone();
            drop(st);
            if let Some(cb) = hook {
                cb(count, &name);
            }
            return ResponseTemplate::new(201).set_body_json(json!({"entries": [j]}));
        }

        // POST /api/2.0/files/{id}/content (small upload new version)
        if method == "POST" && path.starts_with("/api/2.0/files/") && path.ends_with("/content") {
            let fid = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/content")
                .to_string();
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400).set_body_json(json!({"code": "bad_request"}));
            };
            let cmod = attrs["content_modified_at"]
                .as_str()
                .unwrap_or("2026-12-12T12:00:00Z")
                .to_string();
            let Some(existing) = st.files.get_mut(&fid) else {
                return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
            };
            existing.bytes = Arc::new(bytes);
            existing.sha1 = sha1_hex(&existing.bytes);
            existing.etag += 1;
            existing.content_modified_at = cmod;
            let name = existing.name.clone();
            let j = StressMockBoxState::file_json(existing);
            st.upload_calls += 1;
            let count = st.upload_calls;
            let hook = st.on_upload.clone();
            drop(st);
            if let Some(cb) = hook {
                cb(count, &name);
            }
            return ResponseTemplate::new(201).set_body_json(json!({"entries": [j]}));
        }

        // GET /2.0/files/{id}
        if method == "GET" && path.starts_with("/2.0/files/") {
            let fid = path.trim_start_matches("/2.0/files/");
            if let Some(f) = st.files.get(fid) {
                return ResponseTemplate::new(200).set_body_json(StressMockBoxState::file_json(f));
            }
            return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
        }

        // DELETE /2.0/files/{id}
        if method == "DELETE" && path.starts_with("/2.0/files/") {
            let fid = path.trim_start_matches("/2.0/files/").to_string();
            if st.files.remove(&fid).is_some() {
                st.deleted_file_ids.push(fid.clone());
                st.direct_file_delete_calls.push(fid);
                return ResponseTemplate::new(204);
            }
            return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
        }

        // POST /api/2.0/files/upload_sessions (create new upload session)
        if method == "POST" && path == "/api/2.0/files/upload_sessions" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let folder_id = body["folder_id"].as_str().unwrap_or("0").to_string();
            let file_name = body["file_name"].as_str().unwrap_or("").to_string();
            let file_size = body["file_size"].as_u64().unwrap_or(0);
            let sid = st.alloc_id("sess");
            let part_size = st.part_size;
            let total_parts = file_size.div_ceil(part_size);
            let base = st.base_url.clone();
            st.sessions.insert(
                sid.clone(),
                MockUploadSession {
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
                    "status": format!("{base}/api/2.0/files/upload_sessions/{sid}"),
                }
            }));
        }

        // POST /api/2.0/files/upload_sessions/{sid}/commit
        if method == "POST"
            && path.starts_with("/api/2.0/files/upload_sessions/")
            && path.ends_with("/commit")
        {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .trim_end_matches("/commit")
                .to_string();
            let Some(sess) = st.sessions.remove(&sid) else {
                return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
            };
            let mut full = Vec::with_capacity(sess.file_size as usize);
            for (_, (_, part_bytes)) in sess.parts {
                full.extend_from_slice(&part_bytes);
            }
            let sha1 = sha1_hex(&full);
            let fid = sess
                .existing_file_id
                .unwrap_or_else(|| st.alloc_id("cfile"));
            let parent_id = sess.folder_id.unwrap_or_else(|| "0".to_string());
            let file = MockFile {
                id: fid.clone(),
                name: sess.file_name,
                parent_id,
                bytes: Arc::new(full),
                sha1,
                etag: 1,
                content_modified_at: "2026-12-12T12:00:00Z".to_string(),
            };
            let j = StressMockBoxState::file_json(&file);
            st.files.insert(fid, file);
            st.upload_calls += 1;
            return ResponseTemplate::new(201).set_body_json(json!({"entries": [j]}));
        }

        // PUT /api/2.0/files/upload_sessions/{sid} (upload part)
        if method == "PUT" && path.starts_with("/api/2.0/files/upload_sessions/") {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .to_string();
            let cr = req
                .headers
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let offset: u64 = cr
                .strip_prefix("bytes ")
                .and_then(|s| s.split('-').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if let Some(rem) = st.part_429_remaining.get_mut(&offset) {
                if *rem > 0 {
                    *rem -= 1;
                    return ResponseTemplate::new(429)
                        .insert_header("Retry-After", "0")
                        .set_body_json(json!({"code": "rate_limit_exceeded"}));
                }
            }
            if let Some(rem) = st.part_503_remaining.get_mut(&offset) {
                if *rem > 0 {
                    *rem -= 1;
                    return ResponseTemplate::new(503)
                        .set_body_json(json!({"code": "unavailable"}));
                }
            }
            let part_hook = st.on_part_put.clone();
            let Some(sess) = st.sessions.get_mut(&sid) else {
                return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
            };
            let part_sha1 = sha1_hex(&req.body);
            let part_id = format!("part_{offset}");
            let size = req.body.len() as u64;
            sess.parts
                .insert(offset, (part_id.clone(), req.body.clone()));
            let delay = st.part_put_delay;
            drop(st);
            if let Some(cb) = part_hook {
                cb(offset);
            }
            let resp = ResponseTemplate::new(200).set_body_json(json!({
                "part": {
                    "part_id": part_id,
                    "offset": offset,
                    "size": size,
                    "sha1": part_sha1,
                }
            }));
            return match delay {
                Some(d) => resp.set_delay(d),
                None => resp,
            };
        }

        // GET /api/2.0/files/upload_sessions/{sid}/parts
        if method == "GET"
            && path.starts_with("/api/2.0/files/upload_sessions/")
            && path.ends_with("/parts")
        {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .trim_end_matches("/parts");
            let Some(sess) = st.sessions.get(sid) else {
                return ResponseTemplate::new(404).set_body_json(json!({"code": "not_found"}));
            };
            let entries: Vec<Value> = sess
                .parts
                .iter()
                .map(|(offset, (pid, bytes))| {
                    json!({
                        "part_id": pid,
                        "offset": *offset,
                        "size": bytes.len(),
                        "sha1": sha1_hex(bytes),
                    })
                })
                .collect();
            let count = entries.len();
            return ResponseTemplate::new(200).set_body_json(json!({
                "entries": entries,
                "total_count": count,
                "offset": 0,
            }));
        }

        // DELETE /api/2.0/files/upload_sessions/{sid} (abort session)
        if method == "DELETE" && path.starts_with("/api/2.0/files/upload_sessions/") {
            let sid = path
                .trim_start_matches("/api/2.0/files/upload_sessions/")
                .to_string();
            st.sessions.remove(&sid);
            st.sessions_aborted += 1;
            return ResponseTemplate::new(204);
        }

        ResponseTemplate::new(404).set_body_json(json!({"code": "unhandled", "path": path}))
    }
}

fn make_engine(
    server_url: &str,
    store: Arc<StateStore>,
    policy: ReconcilePolicy,
    large_file_threshold_bytes: u64,
) -> SyncEngine {
    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: server_url.to_string(),
            upload_base_url: server_url.to_string(),
            max_retries: 5,
            base_retry_delay: Duration::from_millis(5),
            ..Default::default()
        },
    )
    .unwrap();
    let executor = TwoLaneExecutor::new(QueueConfig {
        fast_lane_workers: 4,
        heavy_lane_workers: 2,
        ..Default::default()
    });
    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: large_file_threshold_bytes,
        part_upload_concurrency: 4,
        ..Default::default()
    };
    SyncEngine::new(client, store, executor, transfer_cfg, policy)
        .with_mount_table(MountTable::default())
}

#[tokio::test]
async fn test_streaming_rolling_window_backup_recursive_split_crash_resume_and_mutations() {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("server_backup");
    fs::create_dir_all(&root_dir).unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "ServerBackup",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    // Build a realistic tree that triggers:
    //  - multi-window `__root_files__` (35 files > window 17)
    //  - split `big_user` (42 direct files > 17)
    //  - small child `big_user/a` (5 files <= 17)
    //  - nested giant split dir `big_user/a_deep/flat` (55 files > 17 + nested `.boxignore` with `!negation`)
    //  - dash-ordered sibling `big_user/a-extra` (`'-' < '/'` regression guard!)
    //  - second split branch `big_user/z_branch` (24 files > 17)
    //  - second top-level unit `small_user` (6 files <= 17)
    let mut expected_sha1s: BTreeMap<String, String> = BTreeMap::new();
    let mut write_tracked = |rel: &str, content: &[u8]| {
        let p = root_dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        expected_sha1s.insert(rel.to_string(), sha1_hex(content));
    };

    for i in 0..35usize {
        let rel = format!("root_{i:03}.dat");
        write_tracked(&rel, format!("root-payload-{i}").as_bytes());
    }
    for i in 0..42usize {
        let rel = format!("big_user/direct_{i:03}.dat");
        write_tracked(&rel, format!("direct-payload-{i}").as_bytes());
    }
    for i in 0..5usize {
        let rel = format!("big_user/a/small_{i:02}.txt");
        write_tracked(&rel, format!("small-a-{i}").as_bytes());
    }
    for i in 0..6usize {
        let rel = format!("big_user/a-extra/dash_{i:02}.txt");
        write_tracked(&rel, format!("dash-sibling-{i}").as_bytes());
    }
    // Nested `.boxignore` with `!keep.tmp` negation inside a giant split flat dir
    let boxignore_rel = "big_user/a_deep/flat/.boxignore";
    write_tracked(boxignore_rel, b"*.tmp\n!keep.tmp\n");
    write_tracked("big_user/a_deep/flat/keep.tmp", b"must-be-kept-by-negation");
    for i in 0..5usize {
        // Should be ignored and NEVER uploaded!
        let p = root_dir.join(format!("big_user/a_deep/flat/ignored_{i:02}.tmp"));
        fs::write(&p, format!("ignored-{i}")).unwrap();
    }
    for i in 0..55usize {
        let rel = format!("big_user/a_deep/flat/item_{i:03}.bin");
        write_tracked(&rel, format!("flat-item-{i}").as_bytes());
    }
    // Tail sentinel file to test post-last-file deletion later
    write_tracked("big_user/a_deep/flat/zzz_tail.bin", b"tail-file-v1");
    for i in 0..24usize {
        let rel = format!("big_user/z_branch/z_{i:03}.txt");
        write_tracked(&rel, format!("z-branch-{i}").as_bytes());
    }
    for i in 0..6usize {
        let rel = format!("small_user/s_{i:02}.txt");
        write_tracked(&rel, format!("small-user-{i}").as_bytes());
    }
    // Pre-create swap targets inside `big_user` for Phase D type-swap tests
    write_tracked("big_user/swap_file_to_dir", b"i-am-a-file-first");
    write_tracked("big_user/swap_dir_to_file/inside.txt", b"i-am-a-dir-first");

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy {
            hostname: "stress-host".to_string(),
            today: Some(NaiveDate::from_ymd_opt(2026, 12, 12).unwrap()),
            ..Default::default()
        },
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(10)
    .with_backup_streaming_window_size(17);

    // Phase A: Cancel mid-stream after 55 uploads (after `__root_files__` completes and mid-way
    // through `big_user`'s direct-file rolling windows).
    let cancel_a = CancelSignal::new();
    let cancel_a_clone = cancel_a.clone();
    state.lock().unwrap().on_upload = Some(Arc::new(move |count, _name| {
        if count >= 55 {
            cancel_a_clone.cancel();
        }
    }));
    let err_a = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, Some(&cancel_a), None)
        .await
        .expect_err("Phase A should unwind cleanly on cancel");
    assert!(matches!(err_a, ReconcileError::Cancelled));

    // Verify durable batched DB flush on cancel AND mid-unit checkpoint cursor persisted!
    let ckpt_key = backup_checkpoint_meta_key(root.id);
    let ckpt_a_raw = store
        .get_meta(&ckpt_key)
        .unwrap()
        .expect("checkpoint must exist after mid-stream cancel");
    let ckpt_a: Value = serde_json::from_str(&ckpt_a_raw).unwrap();
    assert!(
        ckpt_a["completed_units"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "__root_files__"),
        "expected __root_files__ completed in Phase A checkpoint: {ckpt_a}"
    );
    assert_eq!(
        ckpt_a["active_unit"].as_str(),
        Some("big_user"),
        "expected active_unit=big_user in Phase A checkpoint: {ckpt_a}"
    );
    let uploaded_after_a = state.lock().unwrap().files.len();
    let tracked_files_after_a = store
        .list_tracked_items_for_root(root.id)
        .unwrap()
        .into_iter()
        .filter(|t| t.item_type == ItemType::File)
        .count();
    assert_eq!(
        tracked_files_after_a, uploaded_after_a,
        "batched DB writer must flush 100% of completed uploads on cancel"
    );

    // Phase B: Resume and cancel a SECOND time deep inside `big_user/a_deep/flat` (after +55 uploads).
    let cancel_b = CancelSignal::new();
    let cancel_b_clone = cancel_b.clone();
    let target_b = state.lock().unwrap().upload_calls + 55;
    state.lock().unwrap().on_upload = Some(Arc::new(move |count, _name| {
        if count >= target_b {
            cancel_b_clone.cancel();
        }
    }));
    let err_b = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, Some(&cancel_b), None)
        .await
        .expect_err("Phase B should unwind cleanly on cancel");
    assert!(matches!(err_b, ReconcileError::Cancelled));

    let ckpt_b_raw = store
        .get_meta(&ckpt_key)
        .unwrap()
        .expect("checkpoint must still exist after Phase B cancel");
    let ckpt_b: Value = serde_json::from_str(&ckpt_b_raw).unwrap();
    assert_eq!(ckpt_b["active_unit"].as_str(), Some("big_user"));
    assert!(
        ckpt_b["active_unit_dir_cursor"].is_string(),
        "expected active_unit_dir_cursor persisted after nested progress: {ckpt_b}"
    );

    // Phase C: Resume to 100% completion without cancellation.
    state.lock().unwrap().on_upload = None;
    let rep_c = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep_c, SyncRunReport::Completed { .. }));
    assert!(
        store.get_meta(&ckpt_key).unwrap().is_none(),
        "checkpoint must be cleared once full pass completes"
    );

    // Verify 100% exact file & SHA-1 parity on mock Box (including `a-extra` dash sibling and
    // `!keep.tmp`, and excluding `ignored_*.tmp`), with ZERO redundant re-uploads!
    {
        let st = state.lock().unwrap();
        let remote_snap = st.snapshot_files_by_rel();
        assert_eq!(
            remote_snap.len(),
            expected_sha1s.len(),
            "remote file count mismatch! missing={:?} extra={:?}",
            expected_sha1s
                .keys()
                .filter(|k| !remote_snap.contains_key(*k))
                .collect::<Vec<_>>(),
            remote_snap
                .keys()
                .filter(|k| !expected_sha1s.contains_key(*k))
                .collect::<Vec<_>>()
        );
        for (rel, exp_sha) in &expected_sha1s {
            let (got_sha, _) = remote_snap
                .get(rel)
                .unwrap_or_else(|| panic!("missing remote file {rel}"));
            assert_eq!(got_sha, exp_sha, "SHA-1 mismatch for {rel}");
        }
        assert_eq!(
            st.upload_calls,
            expected_sha1s.len(),
            "expected zero duplicate re-uploads across two mid-stream crash-resumes"
        );
    }

    // Phase D: Incremental rescan with edits, head/middle/tail deletions, bidirectional type swaps,
    // and newly-added ignore rule inside a split dir.
    let uploads_before_d = state.lock().unwrap().upload_calls;

    // 1. Edit 2 files inside split flat dir
    let edited1 = root_dir.join("big_user/a_deep/flat/item_010.bin");
    fs::write(&edited1, b"flat-item-10-updated-v2").unwrap();
    bump_mtime_forward(&edited1, 10);
    expected_sha1s.insert(
        "big_user/a_deep/flat/item_010.bin".to_string(),
        sha1_hex(b"flat-item-10-updated-v2"),
    );

    let edited2 = root_dir.join("big_user/direct_020.dat");
    fs::write(&edited2, b"direct-20-updated-v2").unwrap();
    bump_mtime_forward(&edited2, 10);
    expected_sha1s.insert(
        "big_user/direct_020.dat".to_string(),
        sha1_hex(b"direct-20-updated-v2"),
    );

    // 2. Delete head, middle, and post-last-file tail inside `big_user/a_deep/flat`
    for gone in [
        "big_user/a_deep/flat/item_000.bin",
        "big_user/a_deep/flat/item_030.bin",
        "big_user/a_deep/flat/zzz_tail.bin",
    ] {
        fs::remove_file(root_dir.join(gone)).unwrap();
        expected_sha1s.remove(gone);
    }

    // 3. Bidirectional type-swaps inside split dir `big_user`
    fs::remove_file(root_dir.join("big_user/swap_file_to_dir")).unwrap();
    fs::create_dir_all(root_dir.join("big_user/swap_file_to_dir")).unwrap();
    fs::write(
        root_dir.join("big_user/swap_file_to_dir/nested.txt"),
        b"now-inside-folder",
    )
    .unwrap();
    expected_sha1s.remove("big_user/swap_file_to_dir");
    expected_sha1s.insert(
        "big_user/swap_file_to_dir/nested.txt".to_string(),
        sha1_hex(b"now-inside-folder"),
    );

    fs::remove_dir_all(root_dir.join("big_user/swap_dir_to_file")).unwrap();
    fs::write(
        root_dir.join("big_user/swap_dir_to_file"),
        b"now-a-regular-file",
    )
    .unwrap();
    expected_sha1s.remove("big_user/swap_dir_to_file/inside.txt");
    expected_sha1s.insert(
        "big_user/swap_dir_to_file".to_string(),
        sha1_hex(b"now-a-regular-file"),
    );

    // 4. Add a `.boxignore` inside `big_user` ignoring `direct_000.dat` -> must untrack from SQLite
    //    WITHOUT deleting `direct_000.dat` from Box!
    fs::write(root_dir.join("big_user/.boxignore"), b"direct_000.dat\n").unwrap();
    expected_sha1s.insert(
        "big_user/.boxignore".to_string(),
        sha1_hex(b"direct_000.dat\n"),
    );

    let rep_d = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep_d, SyncRunReport::Completed { .. }));

    // Verify `big_user/direct_000.dat` was untracked in SQLite but STILL preserved on Box!
    assert!(
        store
            .get_tracked_item_by_rel_path(root.id, "big_user/direct_000.dat")
            .unwrap()
            .is_none(),
        "newly ignored file inside split dir must be untracked in SQLite"
    );
    {
        let st = state.lock().unwrap();
        let remote_snap = st.snapshot_files_by_rel();
        assert_eq!(remote_snap.len(), expected_sha1s.len());
        for (rel, exp_sha) in &expected_sha1s {
            let (got_sha, _) = remote_snap
                .get(rel)
                .unwrap_or_else(|| panic!("Phase D missing remote file {rel}"));
            assert_eq!(got_sha, exp_sha, "Phase D SHA-1 mismatch for {rel}");
        }
        // Only the 5 changed/new files should have been uploaded in Phase D (zero churn on unchanged files).
        assert_eq!(
            st.upload_calls - uploads_before_d,
            5,
            "expected exactly 5 uploads in Phase D (2 edits + 2 swap files + .boxignore)"
        );
    }
}

#[tokio::test]
async fn test_streaming_backup_cumulative_circuit_breaker_across_windows_and_large_missing_folder()
{
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("breaker_root");
    fs::create_dir_all(&root_dir).unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "BreakerBackup",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    fs::create_dir_all(root_dir.join("flat_data")).unwrap();
    fs::create_dir_all(root_dir.join("big_folder")).unwrap();
    for i in 0..100usize {
        fs::write(
            root_dir.join(format!("flat_data/f_{i:03}.dat")),
            format!("flat-{i}"),
        )
        .unwrap();
    }
    for i in 0..75usize {
        fs::write(
            root_dir.join(format!("big_folder/g_{i:03}.dat")),
            format!("big-{i}"),
        )
        .unwrap();
    }

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy {
            max_local_deletes_per_batch: 50,
            hostname: "breaker-host".to_string(),
            today: Some(NaiveDate::from_ymd_opt(2026, 12, 12).unwrap()),
            ..Default::default()
        },
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(10)
    .with_backup_streaming_window_size(15);

    // Initial full backup
    let init_rep = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(init_rep, SyncRunReport::Completed { .. }));
    assert_eq!(state.lock().unwrap().files.len(), 175);

    // Subtest A: Delete the entire `big_folder` (75 files > window_size=15 and > limit=50).
    // Must trip circuit breaker IMMEDIATELY via single `GET /folders/{id}` + indexed SQLite summary,
    // with ZERO `GET /folders/*/items` crawls and ZERO remote deletions!
    fs::remove_dir_all(root_dir.join("big_folder")).unwrap();
    state.lock().unwrap().folder_items_list_calls = 0;

    let rep_a = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    match rep_a {
        SyncRunReport::CircuitBreakerTripped {
            detected_file_deletes,
            limit,
            ..
        } => {
            assert_eq!(limit, 50);
            assert_eq!(detected_file_deletes, 75);
        }
        other => panic!("expected CircuitBreakerTripped for deleted big_folder, got {other:?}"),
    }
    assert_eq!(
        state.lock().unwrap().folder_items_list_calls,
        0,
        "large missing folder circuit breaker must NOT crawl remote Box folder items"
    );
    assert_eq!(state.lock().unwrap().deleted_file_ids.len(), 0);

    // Restore `big_folder` cleanly with matching tracked files (skip deleting it) and instead delete
    // 60 files scattered across `flat_data` (15 per rolling window, each window <= 50, total 60 > 50).
    // Clear checkpoint so the new pass starts fresh at `flat_data`.
    let _ = store.delete_meta(&backup_checkpoint_meta_key(root.id));
    fs::create_dir_all(root_dir.join("big_folder")).unwrap();
    for i in 0..75usize {
        fs::write(
            root_dir.join(format!("big_folder/g_{i:03}.dat")),
            format!("big-{i}"),
        )
        .unwrap();
    }
    // Delete 60 files across indices 0..60 in `flat_data` (window size 15 -> 4 windows of 15 deletes!).
    for i in 0..60usize {
        fs::remove_file(root_dir.join(format!("flat_data/f_{i:03}.dat"))).unwrap();
    }

    let rep_b = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    match rep_b {
        SyncRunReport::CircuitBreakerTripped {
            detected_file_deletes,
            limit,
            ..
        } => {
            assert_eq!(limit, 50);
            assert!(
                detected_file_deletes > 50,
                "expected cumulative detected deletes > 50, got {detected_file_deletes}"
            );
        }
        other => panic!(
            "expected cumulative CircuitBreakerTripped across rolling windows, got {other:?}"
        ),
    }
    assert!(
        state.lock().unwrap().deleted_file_ids.len() <= 50,
        "cumulative remote deletes must NEVER exceed circuit breaker cap of 50 (deleted {})",
        state.lock().unwrap().deleted_file_ids.len()
    );
}

#[test]
fn test_sqlite_v2_to_v3_lean_index_migration_and_keyset_window_correctness() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy_v2.sqlite");

    // 1. Seed a real v2 SQLite DB with all 6 legacy redundant/full indexes + 2,500 rows.
    let root_id: i64 = {
        let store = StateStore::open(&db_path).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "MigRoot".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("MigRoot").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-mig-v2-v3".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();
        let now_s = format_utc(Utc::now());
        let mut items = Vec::with_capacity(2_520);
        // Folder `alpha` (box_id = "dir_alpha") with 200 direct files + 2 child folders
        items.push(TrackedItem {
            box_id: "dir_alpha".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "alpha".to_string(),
            name: "alpha".to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: Some(now_s.clone()),
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        });
        for i in 0..200usize {
            let name = format!("file_{i:04}.txt");
            // Make every 25th row a legacy `parent_box_id = None` row to test hybrid keyset fallback!
            let parent = if i % 25 == 0 {
                None
            } else {
                Some("dir_alpha".to_string())
            };
            items.push(TrackedItem {
                box_id: format!("af_{i:04}"),
                sync_root_id: root.id,
                parent_box_id: parent,
                item_type: ItemType::File,
                rel_path: format!("alpha/{name}"),
                name,
                size: 1024,
                sha1: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: Some(1_700_000_000_000_000_000),
                local_dev: Some(1),
                local_ino: Some((i + 10) as i64),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
        }
        // Two direct subfolders of `alpha` (`alpha/sub_b` and `alpha/sub_c`) containing 2,000 nested files
        // whose names lexicographically interleave with `alpha/file_*`!
        for sub in ["sub_b", "sub_c"] {
            let sub_id = format!("dir_{sub}");
            items.push(TrackedItem {
                box_id: sub_id.clone(),
                sync_root_id: root.id,
                parent_box_id: Some("dir_alpha".to_string()),
                item_type: ItemType::Folder,
                rel_path: format!("alpha/{sub}"),
                name: sub.to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
            // Grandchild folder `alpha/sub_b/grandchild` (must NOT appear in `list_direct_tracked_subfolders("alpha")`)
            items.push(TrackedItem {
                box_id: format!("dir_{sub}_gc"),
                sync_root_id: root.id,
                parent_box_id: Some(sub_id.clone()),
                item_type: ItemType::Folder,
                rel_path: format!("alpha/{sub}/grandchild"),
                name: "grandchild".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
            for j in 0..1_000usize {
                let name = format!("nested_{j:04}.dat");
                items.push(TrackedItem {
                    box_id: format!("nf_{sub}_{j:04}"),
                    sync_root_id: root.id,
                    parent_box_id: Some(sub_id.clone()),
                    item_type: ItemType::File,
                    rel_path: format!("alpha/{sub}/{name}"),
                    name,
                    size: 2048,
                    sha1: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
                    etag: Some("1".to_string()),
                    remote_modified_at: Some(now_s.clone()),
                    local_mtime_ns: Some(1_700_000_000_000_000_000),
                    local_dev: Some(1),
                    local_ino: Some((10_000 + j) as i64),
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now_s.clone()),
                    updated_at: now_s.clone(),
                    remote_name: None,
                });
            }
        }
        store.bulk_upsert_tracked_items(&items).unwrap();
        root.id
    };

    // Simulate legacy v2 indexes using rusqlite directly, then re-open with StateStore::open.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "
            CREATE INDEX IF NOT EXISTS idx_tracked_items_root ON tracked_items(sync_root_id);
            CREATE INDEX IF NOT EXISTS idx_tracked_items_parent ON tracked_items(parent_box_id);
            CREATE INDEX IF NOT EXISTS idx_tracked_items_state ON tracked_items(sync_state);
            CREATE INDEX IF NOT EXISTS idx_tracked_items_root_type ON tracked_items(sync_root_id, item_type);
            CREATE INDEX IF NOT EXISTS idx_tracked_items_dev_ino ON tracked_items(local_dev, local_ino);
            CREATE INDEX IF NOT EXISTS idx_tracked_items_root_size ON tracked_items(sync_root_id, size);
            UPDATE meta SET value = '2' WHERE key = 'schema_version';
            ",
        )
        .unwrap();
    }

    let store = StateStore::open(&db_path).unwrap();
    assert_eq!(
        store.get_meta("schema_version").unwrap().as_deref(),
        Some("3")
    );
    store.integrity_check().unwrap();

    // Verify all 6 legacy indexes are gone.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let legacy_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index'
                   AND name IN (
                       'idx_tracked_items_root',
                       'idx_tracked_items_parent',
                       'idx_tracked_items_state',
                       'idx_tracked_items_root_type',
                       'idx_tracked_items_dev_ino',
                       'idx_tracked_items_root_size'
                   );",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(legacy_left, 0, "all 6 legacy v2 indexes must be dropped");
    }

    // Verify `list_direct_tracked_subfolders` returns ONLY direct subfolders (`alpha/sub_b`, `alpha/sub_c`).
    let direct_subs = store
        .list_direct_tracked_subfolders(root_id, "alpha")
        .unwrap();
    let direct_sub_rels: Vec<&str> = direct_subs.iter().map(|s| s.rel_path.as_str()).collect();
    assert_eq!(direct_sub_rels, vec!["alpha/sub_b", "alpha/sub_c"]);

    // Verify `list_direct_tracked_files_in_name_range` streams ALL 200 direct files (including
    // legacy `parent_box_id = None` rows) in 30-item pages with ZERO child-folder leakage!
    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut page = store
            .list_direct_tracked_files_in_name_range(
                root_id,
                "dir_alpha",
                "alpha",
                cursor.as_deref(),
                None,
                Some(31),
            )
            .unwrap();
        let has_more = page.len() > 30;
        if has_more {
            page.truncate(30);
        }
        if page.is_empty() {
            break;
        }
        cursor = Some(page.last().unwrap().name.clone());
        collected.extend(page.into_iter().map(|i| i.rel_path));
        if !has_more {
            break;
        }
    }
    assert_eq!(collected.len(), 200);
    assert_eq!(collected.first().unwrap(), "alpha/file_0000.txt");
    assert_eq!(collected.last().unwrap(), "alpha/file_0199.txt");

    // Verify `bulk_record_uploaded_items` commits items + activities atomically and maintains counts.
    let count_before = store.count_tracked_items_for_root(root_id).unwrap();
    let now_s = format_utc(Utc::now());
    let mut batch_items = Vec::new();
    let mut batch_acts = Vec::new();
    for k in 0..50usize {
        batch_items.push(TrackedItem {
            box_id: format!("batched_{k:03}"),
            sync_root_id: root_id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: format!("batched_{k:03}.bin"),
            name: format!("batched_{k:03}.bin"),
            size: 512,
            sha1: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            etag: Some("1".to_string()),
            remote_modified_at: Some(now_s.clone()),
            local_mtime_ns: Some(1_700_000_000_000_000_000),
            local_dev: Some(1),
            local_ino: Some((50_000 + k) as i64),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        });
        batch_acts.push(NewActivityEntry {
            level: ActivityLevel::Info,
            category: "upload".to_string(),
            sync_root_id: Some(root_id),
            box_id: Some(format!("batched_{k:03}")),
            rel_path: Some(format!("batched_{k:03}.bin")),
            message: format!("Uploaded batched_{k:03}.bin"),
            details_json: None,
        });
    }
    store
        .bulk_record_uploaded_items(&batch_items, &batch_acts)
        .unwrap();
    assert_eq!(
        store.count_tracked_items_for_root(root_id).unwrap(),
        count_before + 50
    );
}

#[tokio::test]
async fn test_overlapped_streaming_chunked_upload_under_faults_and_hardware_sha1_verification() {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("chunk_root");
    fs::create_dir_all(&root_dir).unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "ChunkRoot",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    // 8 parts * 256 KiB = 2 MiB file
    let part_size: u64 = 256 * 1024;
    let payload = deterministic_bytes((part_size * 8) as usize, 42);
    let expected_sha1 = sha1_hex(&payload);
    let big_path = root_dir.join("dataset.tar");
    fs::write(&big_path, &payload).unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(server.uri(), part_size)));
    // Inject transient 429 on part 2 and 503 on part 5.
    state
        .lock()
        .unwrap()
        .part_429_remaining
        .insert(part_size * 2, 1);
    state
        .lock()
        .unwrap()
        .part_503_remaining
        .insert(part_size * 5, 1);
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 5,
            base_retry_delay: Duration::from_millis(5),
            ..Default::default()
        },
    )
    .unwrap();
    let cfg = TransferConfig {
        chunked_threshold_bytes: 512 * 1024,
        part_upload_concurrency: 4,
        ..Default::default()
    };

    let outcome = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "dataset.tar",
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &big_path,
            content_modified_at: None,
        },
        &cfg,
    )
    .await
    .unwrap();

    assert!(outcome.used_chunked);
    assert_eq!(outcome.entry.sha1.as_deref(), Some(expected_sha1.as_str()));
    {
        let st = state.lock().unwrap();
        let remote = st
            .files
            .values()
            .find(|f| f.name == "dataset.tar")
            .expect("chunked dataset.tar missing on mock Box");
        assert_eq!(remote.sha1, expected_sha1);
        assert_eq!(remote.bytes.as_slice(), payload.as_slice());
    }

    // Subtest B: Mutate a second large file mid-upload -> overlapped producer must detect
    // mutation, abort the Box upload session cleanly, and never commit corrupted bytes.
    let mut_path = root_dir.join("mutating.bin");
    fs::write(&mut_path, deterministic_bytes((part_size * 8) as usize, 99)).unwrap();
    let mutated = Arc::new(AtomicBool::new(false));
    let mut_path_hook = mut_path.clone();
    let mutated_hook = Arc::clone(&mutated);
    state.lock().unwrap().on_part_put = Some(Arc::new(move |_offset| {
        if !mutated_hook.swap(true, Ordering::SeqCst) {
            let _ = fs::write(&mut_path_hook, b"truncated-mid-stream");
        }
    }));

    let err = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root.id,
            rel_path: "mutating.bin",
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &mut_path,
            content_modified_at: None,
        },
        &cfg,
    )
    .await
    .expect_err("mutating file mid-stream must abort chunked upload");
    assert!(
        err.is_skippable_local_source_error(),
        "expected skippable local mutation error, got {err:?}"
    );
    assert!(
        state.lock().unwrap().sessions_aborted >= 1,
        "aborted chunked upload must invoke DELETE on Box upload session"
    );
    assert!(
        !state
            .lock()
            .unwrap()
            .files
            .values()
            .any(|f| f.name == "mutating.bin"),
        "corrupted mutating.bin must never be committed to Box"
    );
}

#[tokio::test]
async fn test_parallel_directory_scanner_determinism_nested_boxignore_and_cancellation() {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("parallel_scan");
    fs::create_dir_all(&root_dir).unwrap();

    // Create 60 branches * 3 nested dirs = 180 directories and ~900 files with nested `.boxignore`.
    let mut expected_kept = HashSet::new();
    for b in 0..60usize {
        let b_dir = format!("branch_{b:02}");
        fs::create_dir_all(root_dir.join(&b_dir)).unwrap();
        if b % 10 == 0 {
            let bi_rel = format!("{b_dir}/.boxignore");
            fs::write(root_dir.join(&bi_rel), b"*.bak\n!keep.bak\n").unwrap();
            expected_kept.insert(bi_rel);
            let keep_rel = format!("{b_dir}/keep.bak");
            fs::write(root_dir.join(&keep_rel), b"kept").unwrap();
            expected_kept.insert(keep_rel);
            fs::write(root_dir.join(format!("{b_dir}/drop.bak")), b"ignored").unwrap();
        }
        for sub in 0..3usize {
            let sub_dir = format!("{b_dir}/sub_{sub}");
            fs::create_dir_all(root_dir.join(&sub_dir)).unwrap();
            for f in 0..4usize {
                let rel = format!("{sub_dir}/f_{f}.txt");
                fs::write(root_dir.join(&rel), format!("{b}-{sub}-{f}")).unwrap();
                expected_kept.insert(rel);
            }
        }
    }

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    // Run full non-chunked backup (exercises parallel `scan_local_subtree_checked_with_progress`)
    // twice into two independent stores and confirm 100% deterministic parity.
    let mut snapshots = Vec::new();
    for run_idx in 0..2usize {
        let store =
            Arc::new(StateStore::open(&tmp.path().join(format!("det_{run_idx}.sqlite"))).unwrap());
        let root = initialize_sync_root(
            &store,
            &MountTable::default(),
            "0",
            "DetRoot",
            SyncMode::BackupUploadOnly,
            &root_dir,
            None,
        )
        .unwrap();
        let engine = make_engine(
            &server.uri(),
            Arc::clone(&store),
            ReconcilePolicy::default(),
            50 * 1024 * 1024,
        )
        .with_backup_subtree_checkpoint_threshold(0); // Force single parallel scan of full tree

        // Reset mock Box state for clean second run
        if run_idx > 0 {
            let mut st = state.lock().unwrap();
            st.files.clear();
            st.folders.retain(|k, _| k == "0");
        }

        let rep = engine
            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
            .await
            .unwrap();
        assert!(matches!(rep, SyncRunReport::Completed { .. }));
        let tracked_files: Vec<String> = store
            .list_tracked_items_for_root(root.id)
            .unwrap()
            .into_iter()
            .filter(|i| i.item_type == ItemType::File)
            .map(|i| i.rel_path)
            .collect();
        snapshots.push(tracked_files);
    }

    assert_eq!(
        snapshots[0], snapshots[1],
        "parallel directory scanner must be 100% deterministic across runs"
    );
    let got_set: HashSet<String> = snapshots[0].iter().cloned().collect();
    assert_eq!(
        got_set, expected_kept,
        "parallel scanner must honor nested .boxignore + !negation overrides exactly"
    );

    // Pre-cancelled signal must abort immediately without deadlock or panic.
    let store_cancel = Arc::new(StateStore::open(&tmp.path().join("cancel.sqlite")).unwrap());
    let root_cancel = initialize_sync_root(
        &store_cancel,
        &MountTable::default(),
        "0",
        "CancelRoot",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();
    let engine_cancel = make_engine(
        &server.uri(),
        Arc::clone(&store_cancel),
        ReconcilePolicy::default(),
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(0);
    let cancel = CancelSignal::new();
    let seen_progress = Arc::new(AtomicUsize::new(0));
    let cancel_cb = cancel.clone();
    let seen_cb = Arc::clone(&seen_progress);
    let cb: openboxsync_core::reconciler::SyncProgressCallback = Arc::new(move |_| {
        if seen_cb.fetch_add(1, Ordering::SeqCst) >= 1 {
            cancel_cb.cancel();
        }
    });
    let res = engine_cancel
        .reconcile_local_full_disk_diff_with_hooks(&root_cancel, Some(&cancel), Some(&cb))
        .await;
    assert!(
        matches!(res, Err(ReconcileError::Cancelled)),
        "expected Cancelled when cancelled mid-parallel-scan, got {res:?}"
    );
}

#[tokio::test]
async fn test_flat_zero_subdir_root_mid_window_resume_and_403_split_folder_guard() {
    // Part 1: Flat root with ZERO subdirectories and 120 loose root files -> must enter
    // rolling-window mode, persist `active_flat_dir = ""` on mid-run cancel, resume with zero
    // duplicate uploads, and resolve a root-level Folder -> File type swap cleanly.
    let tmp = TempDir::new().unwrap();
    let flat_root_dir = tmp.path().join("flat_only_root");
    fs::create_dir_all(&flat_root_dir).unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("flat_state.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "FlatOnlyRoot",
        SyncMode::BackupUploadOnly,
        &flat_root_dir,
        None,
    )
    .unwrap();

    for i in 0..120usize {
        fs::write(
            flat_root_dir.join(format!("photo_{i:04}.jpg")),
            format!("jpeg-bytes-{i}"),
        )
        .unwrap();
    }

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy::default(),
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(20)
    .with_backup_streaming_window_size(25);

    // Cancel after 55 uploads (after window 2 finishes at photo_0049.jpg, mid-way through window 3).
    let cancel = CancelSignal::new();
    let cancel_hook = cancel.clone();
    state.lock().unwrap().on_upload = Some(Arc::new(move |count, _| {
        if count >= 55 {
            cancel_hook.cancel();
        }
    }));

    let err = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, Some(&cancel), None)
        .await
        .expect_err("flat root should cancel mid-window");
    assert!(matches!(err, ReconcileError::Cancelled));

    let ckpt_key = backup_checkpoint_meta_key(root.id);
    let ckpt: Value = serde_json::from_str(&store.get_meta(&ckpt_key).unwrap().unwrap()).unwrap();
    assert_eq!(ckpt["active_flat_dir"].as_str(), Some(""));
    assert!(ckpt["active_flat_file_cursor"].is_string());

    // Resume to completion -> 0 duplicate uploads!
    state.lock().unwrap().on_upload = None;
    let rep = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep, SyncRunReport::Completed { .. }));
    assert!(store.get_meta(&ckpt_key).unwrap().is_none());
    assert_eq!(state.lock().unwrap().files.len(), 120);
    assert_eq!(
        state.lock().unwrap().upload_calls,
        120,
        "flat root mid-window resume must have zero duplicate uploads"
    );

    // Part 2: Split folder whose remote creation returns 403 -> must skip descending into its
    // 40 files & nested subdirs, record rejection, skip retrying on rescan, and still upload siblings!
    let ro_dir = tmp.path().join("ro_split_root");
    fs::create_dir_all(ro_dir.join("parent_big/locked_split/deep")).unwrap();
    fs::create_dir_all(ro_dir.join("parent_big/ok_split")).unwrap();
    for i in 0..35usize {
        fs::write(
            ro_dir.join(format!("parent_big/locked_split/nope_{i:02}.dat")),
            format!("locked-{i}"),
        )
        .unwrap();
    }
    fs::write(
        ro_dir.join("parent_big/locked_split/deep/never.dat"),
        b"never-uploaded",
    )
    .unwrap();
    for i in 0..30usize {
        fs::write(
            ro_dir.join(format!("parent_big/ok_split/good_{i:02}.dat")),
            format!("ok-{i}"),
        )
        .unwrap();
    }

    let ro_store = Arc::new(StateStore::open(&tmp.path().join("ro_state.sqlite")).unwrap());
    let ro_root = initialize_sync_root(
        &ro_store,
        &MountTable::default(),
        "0",
        "RoSplitRoot",
        SyncMode::BackupUploadOnly,
        &ro_dir,
        None,
    )
    .unwrap();
    {
        let mut st = state.lock().unwrap();
        st.files.clear();
        st.folders.retain(|k, _| k == "0");
        st.upload_calls = 0;
        st.forbid_create_folder_names
            .insert("locked_split".to_string());
    }
    let ro_engine = make_engine(
        &server.uri(),
        Arc::clone(&ro_store),
        ReconcilePolicy::default(),
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(10)
    .with_backup_streaming_window_size(15);

    let rep1 = ro_engine
        .reconcile_local_full_disk_diff_with_hooks(&ro_root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep1, SyncRunReport::Completed { .. }));
    {
        let st = state.lock().unwrap();
        assert_eq!(st.files.len(), 30, "only ok_split files should upload");
        assert!(
            !st.files
                .values()
                .any(|f| f.name.starts_with("nope_") || f.name == "never.dat"),
            "must never attempt uploading children of a 403-rejected split folder"
        );
    }
    assert!(
        ro_store
            .get_rejected_upload(ro_root.id, "parent_big/locked_split")
            .unwrap()
            .is_some(),
        "403 split folder must be recorded in rejected_uploads"
    );

    // Rescan must make ZERO upload calls (unchanged 403 folder skipped cleanly).
    let calls_before = state.lock().unwrap().upload_calls;
    let rep2 = ro_engine
        .reconcile_local_full_disk_diff_with_hooks(&ro_root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep2, SyncRunReport::Completed { .. }));
    assert_eq!(state.lock().unwrap().upload_calls, calls_before);
}

#[tokio::test]
async fn test_2500_file_high_scale_streaming_backup_stress_and_rescan_noop() {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("scale_2500");
    fs::create_dir_all(&root_dir).unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("scale_2500.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "Scale2500",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    // 5 top-level users * 500 files each (mix of flat dirs + nested dirs) = 2,500 files total.
    for u in 0..5usize {
        let user_dir = root_dir.join(format!("user_{u:02}"));
        let flat_dir = user_dir.join("flat_250");
        fs::create_dir_all(&flat_dir).unwrap();
        for f in 0..250usize {
            fs::write(
                flat_dir.join(format!("img_{f:04}.dat")),
                format!("u{u}-flat-{f}"),
            )
            .unwrap();
        }
        for sub in 0..5usize {
            let sub_dir = user_dir.join(format!("proj_{sub:02}"));
            fs::create_dir_all(&sub_dir).unwrap();
            for f in 0..50usize {
                fs::write(
                    sub_dir.join(format!("rec_{f:03}.txt")),
                    format!("u{u}-p{sub}-r{f}"),
                )
                .unwrap();
            }
        }
    }

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy::default(),
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(100)
    .with_backup_streaming_window_size(64);

    let rep1 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    match rep1 {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 2_500),
        other => panic!("expected Completed with 2500 uploads, got {other:?}"),
    }
    assert_eq!(state.lock().unwrap().files.len(), 2_500);
    store.integrity_check().unwrap();

    // Rescan with zero local changes must issue ZERO uploads and ZERO Box folder listings!
    let uploads_before = state.lock().unwrap().upload_calls;
    state.lock().unwrap().folder_items_list_calls = 0;
    let rep2 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    match rep2 {
        SyncRunReport::Completed {
            uploads,
            actions_executed,
            ..
        } => {
            assert_eq!(uploads, 0);
            assert_eq!(actions_executed, 0);
        }
        other => panic!("expected 0-op Completed on clean rescan, got {other:?}"),
    }
    assert_eq!(state.lock().unwrap().upload_calls, uploads_before);
    assert_eq!(state.lock().unwrap().folder_items_list_calls, 0);
}

#[cfg(not(windows))]
#[tokio::test]
async fn test_box_invalid_backslash_filenames_skipped_cleanly_without_failing_root() {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("etc_root");
    fs::create_dir_all(root_dir.join("systemd/system")).unwrap();
    fs::create_dir_all(root_dir.join("ssh")).unwrap();

    // Real Ubuntu systemd mount files containing literal POSIX backslashes (`\x2d`), plus a
    // trailing-space file, alongside normal valid config files.
    fs::write(
        root_dir.join(r"systemd/system/snap-canonical\x2dlivepatch-425.mount"),
        b"[Mount]\nWhat=/var/lib/snapd/snaps/canonical-livepatch_425.snap\n",
    )
    .unwrap();
    fs::write(
        root_dir.join(r"systemd/system/snap-gnome\x2d42\x2d2204-263.mount"),
        b"[Mount]\n",
    )
    .unwrap();
    fs::write(root_dir.join("systemd/system/trailing "), b"space").unwrap();
    fs::write(root_dir.join("systemd/system/sshd.service"), b"[Unit]\n").unwrap();
    fs::write(root_dir.join("ssh/sshd_config"), b"Port 22\n").unwrap();

    let store = Arc::new(StateStore::open(&tmp.path().join("etc_state.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "etc",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy::default(),
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(2);

    let rep = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .expect("backslash filenames must be skipped cleanly instead of failing root");
    assert!(matches!(rep, SyncRunReport::Completed { uploads: 2, .. }));

    let remote_snap = state.lock().unwrap().snapshot_files_by_rel();
    assert!(remote_snap.contains_key("systemd/system/sshd.service"));
    assert!(remote_snap.contains_key("ssh/sshd_config"));
    assert_eq!(remote_snap.len(), 2);

    let rejected = store.list_rejected_uploads_for_root(root.id).unwrap();
    assert_eq!(rejected.len(), 3);
    assert!(rejected
        .iter()
        .all(|r| r.reason == UploadRejectionReason::InvalidName));

    // Removing the invalid files clears their `InvalidName` warnings automatically on rescan.
    fs::remove_file(root_dir.join(r"systemd/system/snap-canonical\x2dlivepatch-425.mount"))
        .unwrap();
    fs::remove_file(root_dir.join(r"systemd/system/snap-gnome\x2d42\x2d2204-263.mount")).unwrap();
    fs::remove_file(root_dir.join("systemd/system/trailing ")).unwrap();
    let rep2 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep2, SyncRunReport::Completed { .. }));
    assert!(store
        .list_rejected_uploads_for_root(root.id)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn test_backup_delete_policy_keep_on_box_and_custom_limit_and_stale_warning_cleanup() {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("policy_root");
    fs::create_dir_all(root_dir.join("student_a/ephemeral")).unwrap();
    fs::create_dir_all(root_dir.join("student_b")).unwrap();
    for i in 0..80usize {
        fs::write(
            root_dir.join(format!("student_a/ephemeral/f_{i:03}.dat")),
            format!("ephemeral-{i}"),
        )
        .unwrap();
    }
    for i in 0..70usize {
        fs::write(
            root_dir.join(format!("student_b/g_{i:03}.dat")),
            format!("student-b-{i}"),
        )
        .unwrap();
    }

    let store = Arc::new(StateStore::open(&tmp.path().join("policy.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "LabHome",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy {
            max_local_deletes_per_batch: 50,
            ..Default::default()
        },
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(10)
    .with_backup_streaming_window_size(20);

    // 1. Initial backup uploads all 150 files.
    let rep1 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed { uploads: 150, .. }
    ));

    // 2. Enable `KeepOnBox` archival policy, delete all 80 files in `student_a/ephemeral` (>50!).
    //    Must NOT trip circuit breaker, must issue ZERO Box deletes (all 150 files stay safe on Box),
    //    and must untrack those 80 files locally in SQLite.
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::KeepOnBox)
        .unwrap();
    fs::remove_dir_all(root_dir.join("student_a/ephemeral")).unwrap();

    let rep2 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            remote_deletes: 0,
            ..
        }
    ));
    assert_eq!(state.lock().unwrap().deleted_file_ids.len(), 0);
    assert_eq!(state.lock().unwrap().files.len(), 150);
    assert!(store
        .list_tracked_items_by_prefix(root.id, "student_a/ephemeral")
        .unwrap()
        .is_empty());

    // 3. Switch to `MirrorWithLimit(65)`: deleting 60 files in `student_b` (>50 default, <=65 limit)
    //    succeeds cleanly; deleting 10 more later or 70 at once would trip with limit=65.
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorWithLimit(65))
        .unwrap();
    for i in 0..60usize {
        fs::remove_file(root_dir.join(format!("student_b/g_{i:03}.dat"))).unwrap();
    }
    let rep3 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep3,
        SyncRunReport::Completed {
            remote_deletes: 60,
            ..
        }
    ));
    assert_eq!(state.lock().unwrap().deleted_file_ids.len(), 60);

    // 4. Stale `rejected_uploads` warning (not in `tracked_items`) inside newly ignored folder
    //    must be swept cleanly when `EnvAndSystemCaches` preset is enabled.
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "subhangi/miniconda3/share/terminfo/x".to_string(),
            item_type: ItemType::File,
            size: 100,
            mtime_ns: 12345,
            reason: UploadRejectionReason::CaseCollision,
            message: "stale warning".to_string(),
        })
        .unwrap();
    store
        .set_ignore_preset_enabled(IgnorePresetId::EnvAndSystemCaches, true)
        .unwrap();
    store
        .untrack_ignored_items_for_root(root.id, &root_dir, &[])
        .unwrap();
    assert!(store
        .get_rejected_upload(root.id, "subhangi/miniconda3/share/terminfo/x")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_backup_upload_only_scoped_approve_zero_local_writes_checkpoint_invalidation_and_prefix_cleanup(
) {
    use openboxsync_core::db::{
        BackupDeletePolicy, ItemType, NewRejectedUpload, TransferDirection, TransferSession,
        UploadRejectionReason,
    };
    use openboxsync_core::reconciler::{
        clear_backup_scan_checkpoint, invalidate_backup_checkpoint_for_prefixes,
    };

    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("scoped_backup_root");
    fs::create_dir_all(root_dir.join("alice/old_batch")).unwrap();
    fs::create_dir_all(root_dir.join("bob")).unwrap();
    for i in 0..55usize {
        fs::write(
            root_dir.join(format!("alice/old_batch/f_{i:03}.txt")),
            format!("old-{i}"),
        )
        .unwrap();
    }
    fs::write(root_dir.join("bob/stay.txt"), b"bob-stays").unwrap();

    let store = Arc::new(StateStore::open(&tmp.path().join("scoped_backup.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "ScopedBackup",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;
    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy::default(),
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(10)
    .with_backup_streaming_window_size(20);

    // 1. Initial upload of 56 files across `alice/old_batch` and `bob`.
    let rep1 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep1, SyncRunReport::Completed { uploads: 56, .. }));

    // Add a remote-only file inside `bob` on Box — scoped BackupUploadOnly MUST NEVER download it!
    {
        let mut st = state.lock().unwrap();
        let bob_id = st
            .folders
            .values()
            .find(|f| f.name == "bob")
            .unwrap()
            .id
            .clone();
        st.files.insert(
            "remote-only-bob".to_string(),
            MockFile {
                id: "remote-only-bob".to_string(),
                parent_id: bob_id,
                name: "cloud_secret.txt".to_string(),
                bytes: Arc::new(b"must-never-download".to_vec()),
                sha1: sha1_hex(b"must-never-download"),
                etag: 1,
                content_modified_at: "2026-12-12T00:00:00Z".to_string(),
            },
        );
    }

    // Seed a rejected warning + transfer session under `alice/old_batch` and a main checkpoint
    // marking `bob` completed so we can verify both prefix cleanup AND checkpoint preservation.
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "alice/old_batch/bad_warning.txt".to_string(),
            item_type: ItemType::File,
            size: 10,
            mtime_ns: 1,
            reason: UploadRejectionReason::InvalidName,
            message: "bad name".to_string(),
        })
        .unwrap();
    let now_str = openboxsync_core::db::format_utc(chrono::Utc::now());
    store
        .upsert_transfer_session(&TransferSession {
            session_id: "sess-old-batch".to_string(),
            sync_root_id: root.id,
            box_item_id: None,
            rel_path: "alice/old_batch/f_000.txt".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: 100,
            part_size: 8_388_608,
            completed_parts_json: "[]".to_string(),
            etag: None,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            created_at: now_str.clone(),
            updated_at: now_str,
        })
        .unwrap();
    let ckpt_key = backup_checkpoint_meta_key(root.id);
    let initial_ckpt = serde_json::json!({
        "completed_units": ["__root_files__", "bob", "charlie"],
        "started_at": "2026-12-12T00:00:00Z"
    })
    .to_string();
    store.set_meta(&ckpt_key, &initial_ckpt).unwrap();

    // Delete `alice/old_batch` locally (55 files > limit 50) and run scoped approval with `usize::MAX`.
    fs::remove_dir_all(root_dir.join("alice/old_batch")).unwrap();
    let approved_policy = ReconcilePolicy {
        max_local_deletes_per_batch: usize::MAX,
        ..Default::default()
    };
    let approved_engine = engine.with_policy_override(approved_policy);

    let rep_approve = approved_engine
        .reconcile_local_subtrees_with_hooks(&root, &["alice/old_batch".to_string()], None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_approve,
        SyncRunReport::Completed {
            remote_deletes: 1,
            downloads: 0,
            local_deletes: 0,
            ..
        }
    ));
    // Verify zero local writes occurred (remote-only `bob/cloud_secret.txt` never downloaded).
    assert!(!root_dir.join("bob/cloud_secret.txt").exists());
    // Verify SQLite cleaned tracked items, rejected_uploads, AND transfer_sessions under `alice/old_batch`.
    assert!(store
        .list_tracked_items_by_prefix(root.id, "alice/old_batch")
        .unwrap()
        .is_empty());
    assert!(store
        .get_rejected_upload(root.id, "alice/old_batch/bad_warning.txt")
        .unwrap()
        .is_none());
    assert!(store
        .list_active_transfer_sessions(chrono::Utc::now())
        .unwrap()
        .is_empty());
    // Main backup checkpoint must remain completely untouched by scoped run!
    assert_eq!(
        store.get_meta(&ckpt_key).unwrap().as_deref(),
        Some(initial_ckpt.as_str())
    );

    // 2. Selective checkpoint invalidation: invalidating `bob/newly_unignored` removes ONLY `bob`
    //    from `completed_units` while preserving `__root_files__` and `charlie`!
    invalidate_backup_checkpoint_for_prefixes(
        &store,
        root.id,
        &["bob/newly_unignored".to_string()],
    );
    let updated_ckpt: Value =
        serde_json::from_str(&store.get_meta(&ckpt_key).unwrap().unwrap()).unwrap();
    let completed: Vec<&str> = updated_ckpt["completed_units"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(completed, vec!["__root_files__", "charlie"]);

    clear_backup_scan_checkpoint(&store, root.id);
    assert!(store.get_meta(&ckpt_key).unwrap().is_none());

    // 3. Full `reconcile_and_sync_root_with_hooks` must ALSO honor `BackupDeletePolicy::KeepOnBox`
    //    without tripping the circuit breaker or deleting files on Box!
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::KeepOnBox)
        .unwrap();
    fs::remove_file(root_dir.join("bob/stay.txt")).unwrap();
    let deletes_before = state.lock().unwrap().deleted_file_ids.len();
    let rep_keep = engine
        .reconcile_and_sync_root_with_hooks(&root, true, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_keep,
        SyncRunReport::Completed {
            remote_deletes: 0,
            downloads: 0,
            ..
        }
    ));
    assert_eq!(state.lock().unwrap().deleted_file_ids.len(), deletes_before);
    assert!(!root_dir.join("bob/cloud_secret.txt").exists());
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "bob/stay.txt")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_coalesced_small_sibling_subtrees_crash_resume_telemetry_and_progress_retry_reset() {
    use openboxsync_core::db::NewPendingOperation;
    use openboxsync_core::reconciler::SyncProgressCallback;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("backup_coalesced");
    fs::create_dir_all(&root_dir).unwrap();

    // Build a large top-level unit (`dataset`) containing 18 small sibling subdirectories of 6
    // files each (108 files + 19 folders = 127 items) plus a second unit (`small_unit`).
    // With `window_size = 30`, multiple sibling folders coalesce into each rolling batch instead
    // of draining workers every 6 files.
    for d in 0..18usize {
        let sub = root_dir.join(format!("dataset/batch_{d:02}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..6usize {
            fs::write(sub.join(format!("item_{f:02}.dat")), format!("d{d}-f{f}")).unwrap();
        }
    }
    fs::create_dir_all(root_dir.join("small_unit")).unwrap();
    fs::write(root_dir.join("small_unit/readme.txt"), b"ok").unwrap();

    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "backup_coalesced",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy::default(),
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(10)
    .with_backup_streaming_window_size(30);

    // 1. Mid-unit cancel after ~18 uploads must persist checkpoint progress and resume cleanly.
    let cancel = CancelSignal::new();
    let cancel_cb = cancel.clone();
    let saw_coalesced_batch = Arc::new(AtomicBool::new(false));
    let saw_coalesced_cb = Arc::clone(&saw_coalesced_batch);
    let progress_cb: SyncProgressCallback = Arc::new(move |u| {
        if let Some(tot) = u.total {
            if tot > 12 {
                // Single sibling folder has only 6 files; seeing total > 12 proves sibling
                // small subtrees were coalesced into one rolling upload batch!
                saw_coalesced_cb.store(true, Ordering::SeqCst);
            }
        }
        if u.detail.starts_with("Uploading ") && u.completed.unwrap_or(0) >= 18 {
            cancel_cb.cancel();
        }
    });

    let first_res = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, Some(&cancel), Some(&progress_cb))
        .await;
    assert!(
        matches!(first_res, Err(ReconcileError::Cancelled)),
        "expected mid-pass cancellation, got {first_res:?}"
    );
    assert!(
        saw_coalesced_batch.load(Ordering::SeqCst),
        "expected consecutive small sibling subtrees to coalesce into a batch > 12 files"
    );

    // Check path-free checkpoint unit progress telemetry (`read_backup_checkpoint_unit_progress`).
    let unit_prog =
        openboxsync_core::reconciler::read_backup_checkpoint_unit_progress(&store, root.id);
    assert_eq!(
        unit_prog,
        Some((1, Some(3))),
        "expected __root_files__ done (1 of 3 total units)"
    );

    // 2. Resume to completion: every remaining file uploads with zero duplicates and clears checkpoint.
    let rep_resume = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep_resume, SyncRunReport::Completed { .. }));
    assert!(
        openboxsync_core::reconciler::read_backup_checkpoint_unit_progress(&store, root.id)
            .is_none(),
        "completed pass must clear scan checkpoint"
    );
    // 108 files in dataset + 19 dataset folders + 1 file + 1 folder in small_unit = 129 items.
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 129);

    // 3. Subsequent clean rescan must perform ZERO Box API calls.
    let uploads_before = state.lock().unwrap().upload_calls;
    let rep_clean = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_clean,
        SyncRunReport::Completed {
            uploads: 0,
            actions_executed: 0,
            ..
        }
    ));
    assert_eq!(state.lock().unwrap().upload_calls, uploads_before);

    // 4. Verify `count_rejected_uploads_by_reason` and progress-aware op attempt reset.
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "bad\\name.txt".to_string(),
            item_type: ItemType::File,
            size: 10,
            mtime_ns: 1,
            reason: UploadRejectionReason::InvalidName,
            message: "invalid".to_string(),
        })
        .unwrap();
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "huge.bin".to_string(),
            item_type: ItemType::File,
            size: 999_999_999,
            mtime_ns: 1,
            reason: UploadRejectionReason::FileSizeLimitExceeded,
            message: "too large".to_string(),
        })
        .unwrap();
    let by_reason = store.count_rejected_uploads_by_reason().unwrap();
    assert_eq!(by_reason.get("invalid_name"), Some(&1));
    assert_eq!(by_reason.get("file_size_limit_exceeded"), Some(&1));

    let op = store
        .enqueue_pending_operation(&NewPendingOperation {
            priority: 3,
            op_kind: "low_freq_scan".to_string(),
            dedup_key: "low_freq:coalesced".to_string(),
            sync_root_id: Some(root.id),
            label: "Scan backup_coalesced".to_string(),
            payload_json: "{}".to_string(),
        })
        .unwrap();
    let claimed = store
        .claim_next_pending_operation(5, chrono::Utc::now())
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, op.id);
    assert_eq!(claimed.attempts, 1);
    store
        .requeue_pending_operation_with_backoff_options(
            op.id,
            "transient 429 after progress",
            chrono::Utc::now() - chrono::Duration::seconds(1),
            true,
        )
        .unwrap();
    let reclaimed = store
        .claim_next_pending_operation(5, chrono::Utc::now())
        .unwrap()
        .unwrap();
    assert_eq!(
        reclaimed.attempts, 1,
        "reset_attempts=true must reset prior attempt count before next claim increments to 1"
    );
}

#[tokio::test]
async fn test_pipelined_mixed_lanes_preset_upgrade_custom_envs_yield_rotation_and_deferred_sessions(
) {
    use openboxsync_core::db::{NewPendingOperation, OP_PRIORITY_BACKGROUND_MAX};
    use openboxsync_core::reconciler::BackupYieldProbe;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    store
        .set_ignore_preset_enabled(IgnorePresetId::EnvAndSystemCaches, true)
        .unwrap();

    let root1_dir = tmp.path().join("backup_pipelined");
    let root2_dir = tmp.path().join("backup_sibling");
    fs::create_dir_all(&root1_dir).unwrap();
    fs::create_dir_all(&root2_dir).unwrap();

    let root1 = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "data1",
        SyncMode::BackupUploadOnly,
        &root1_dir,
        None,
    )
    .unwrap();
    let root2 = initialize_sync_root(
        &store,
        &MountTable::default(),
        "root2_box",
        "home",
        SyncMode::BackupUploadOnly,
        &root2_dir,
        None,
    )
    .unwrap();

    // 1. Pre-populate `alice` as an ALREADY-CHECKPOINTED top-level unit under an older preset
    //    generation (`v2`) with tracked rows inside a custom Python venv (`pyvenv.cfg`), a custom
    //    Conda env (`conda-meta/history`), `.nimby`, and `.cellpose/models` alongside real user code.
    let alice_proj = root1_dir.join("alice/project_alpha");
    fs::create_dir_all(alice_proj.join("venv0241/lib")).unwrap();
    fs::write(alice_proj.join("venv0241/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    fs::write(alice_proj.join("venv0241/lib/site.py"), "x = 1\n").unwrap();
    fs::write(alice_proj.join("train.py"), "print('train')\n").unwrap();

    let alice_conda = root1_dir.join("alice/dhh_env/env");
    fs::create_dir_all(alice_conda.join("conda-meta")).unwrap();
    fs::create_dir_all(alice_conda.join("lib")).unwrap();
    fs::write(alice_conda.join("conda-meta/history"), "conda\n").unwrap();
    fs::write(root1_dir.join("alice/dhh_env/spec.yml"), "name: dhh\n").unwrap();

    fs::create_dir_all(root1_dir.join("alice/.nimby/pkgs")).unwrap();
    fs::write(root1_dir.join("alice/.nimby/pkgs/p1"), "nim\n").unwrap();
    fs::create_dir_all(root1_dir.join("alice/.cellpose/models")).unwrap();
    fs::write(root1_dir.join("alice/.cellpose/models/cyto3"), "weights\n").unwrap();
    fs::create_dir_all(root1_dir.join("alice/.vscode/extensions/ms-python.python")).unwrap();
    fs::write(
        root1_dir.join("alice/.vscode/extensions/ms-python.python/ext.js"),
        "module.exports={};\n",
    )
    .unwrap();
    fs::create_dir_all(root1_dir.join("alice/.config/Code/Cache")).unwrap();
    fs::write(root1_dir.join("alice/.config/Code/Cache/data_0"), "cache\n").unwrap();
    fs::create_dir_all(root1_dir.join("alice/.config/Code/User")).unwrap();
    fs::write(
        root1_dir.join("alice/.config/Code/User/settings.json"),
        "{\"editor.fontSize\":14}\n",
    )
    .unwrap();
    let alice_docker = root1_dir.join("alice/docker_data");
    fs::create_dir_all(alice_docker.join("buildkit")).unwrap();
    fs::create_dir_all(alice_docker.join("containerd")).unwrap();
    fs::create_dir_all(alice_docker.join("containers")).unwrap();
    fs::create_dir_all(alice_docker.join("image")).unwrap();
    fs::write(alice_docker.join("engine-id"), "docker-engine-id\n").unwrap();
    fs::write(alice_docker.join("buildkit/cache.db"), "layer\n").unwrap();

    let now_str = format_utc(Utc::now());
    let seed_tracked = |box_id: &str, rel: &str, item_type: ItemType| {
        let p = root1_dir.join(rel);
        let meta = fs::symlink_metadata(&p).unwrap();
        let mtime_ns = openboxsync_core::transfers::metadata_mtime_ns(&meta).unwrap_or(1);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root1.id,
                parent_box_id: Some("0".to_string()),
                item_type,
                rel_path: rel.to_string(),
                name: p.file_name().unwrap().to_str().unwrap().to_string(),
                size: if item_type == ItemType::Folder {
                    0
                } else {
                    meta.len() as i64
                },
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_str.clone()),
                local_mtime_ns: Some(mtime_ns),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_str.clone()),
                updated_at: now_str.clone(),
                remote_name: None,
            })
            .unwrap();
    };
    seed_tracked("b_alice", "alice", ItemType::Folder);
    seed_tracked("b_cog", "alice/project_alpha", ItemType::Folder);
    seed_tracked("b_train", "alice/project_alpha/train.py", ItemType::File);
    seed_tracked("b_venv", "alice/project_alpha/venv0241", ItemType::Folder);
    seed_tracked(
        "b_pyvenv",
        "alice/project_alpha/venv0241/pyvenv.cfg",
        ItemType::File,
    );
    seed_tracked(
        "b_site",
        "alice/project_alpha/venv0241/lib/site.py",
        ItemType::File,
    );
    seed_tracked("b_dhh", "alice/dhh_env", ItemType::Folder);
    seed_tracked("b_spec", "alice/dhh_env/spec.yml", ItemType::File);
    seed_tracked("b_cenv", "alice/dhh_env/env", ItemType::Folder);
    seed_tracked("b_cm", "alice/dhh_env/env/conda-meta", ItemType::Folder);
    seed_tracked(
        "b_chist",
        "alice/dhh_env/env/conda-meta/history",
        ItemType::File,
    );
    seed_tracked("b_nimby", "alice/.nimby/pkgs/p1", ItemType::File);
    seed_tracked("b_cell", "alice/.cellpose/models/cyto3", ItemType::File);
    seed_tracked(
        "b_vsext",
        "alice/.vscode/extensions/ms-python.python/ext.js",
        ItemType::File,
    );
    seed_tracked(
        "b_codecache",
        "alice/.config/Code/Cache/data_0",
        ItemType::File,
    );
    seed_tracked("b_docker", "alice/docker_data", ItemType::Folder);
    seed_tracked(
        "b_docker_eid",
        "alice/docker_data/engine-id",
        ItemType::File,
    );
    seed_tracked(
        "b_docker_bk",
        "alice/docker_data/buildkit/cache.db",
        ItemType::File,
    );
    seed_tracked(
        "b_codeuser",
        "alice/.config/Code/User/settings.json",
        ItemType::File,
    );

    let ckpt_key = backup_checkpoint_meta_key(root1.id);
    store
        .set_meta(
            &ckpt_key,
            &serde_json::to_string(&json!({
                "completed_units": ["__root_files__", "alice"],
                "started_at": now_str,
                "total_units": 4
            }))
            .unwrap(),
        )
        .unwrap();
    store
        .set_meta(&format!("ignore_preset_gen:{}", root1.id), "v3")
        .unwrap();

    // 2. Build streaming unit `calcium` with slow heavy files in `dir_01` and fast small files in
    //    `dir_02` and `dir_03`, plus a custom uv venv in `dir_02/custom_uv` that must be skipped,
    //    plus another top-level unit `zeta` so cooperative `BackupYieldProbe` can yield after `calcium`.
    fs::create_dir_all(root1_dir.join("calcium/dir_01")).unwrap();
    let heavy_0 = deterministic_bytes(128 * 1024, 101);
    let heavy_1 = deterministic_bytes(128 * 1024, 202);
    fs::write(root1_dir.join("calcium/dir_01/arr_0.npy"), &heavy_0).unwrap();
    fs::write(root1_dir.join("calcium/dir_01/arr_1.npy"), &heavy_1).unwrap();

    fs::create_dir_all(root1_dir.join("calcium/dir_02/custom_uv/bin")).unwrap();
    fs::write(
        root1_dir.join("calcium/dir_02/custom_uv/pyvenv.cfg"),
        "uv = 0.5\n",
    )
    .unwrap();
    fs::write(
        root1_dir.join("calcium/dir_02/custom_uv/bin/python"),
        b"bin",
    )
    .unwrap();
    for i in 0..3usize {
        fs::write(
            root1_dir.join(format!("calcium/dir_02/fast2_{i}.json")),
            format!("{{\"idx\":{i}}}"),
        )
        .unwrap();
    }
    fs::create_dir_all(root1_dir.join("calcium/dir_03")).unwrap();
    for i in 0..3usize {
        fs::write(
            root1_dir.join(format!("calcium/dir_03/fast3_{i}.json")),
            format!("{{\"later\":{i}}}"),
        )
        .unwrap();
    }
    fs::create_dir_all(root1_dir.join("zeta/split_a/sub")).unwrap();
    fs::write(root1_dir.join("zeta/split_a/f1.txt"), b"z-a1").unwrap();
    fs::write(root1_dir.join("zeta/split_a/f2.txt"), b"z-a2").unwrap();
    fs::write(root1_dir.join("zeta/split_a/sub/s1.txt"), b"z-sub1").unwrap();
    fs::write(root1_dir.join("zeta/split_a/sub/s2.txt"), b"z-sub2").unwrap();
    fs::create_dir_all(root1_dir.join("zeta/split_b")).unwrap();
    fs::write(root1_dir.join("zeta/split_b/final.txt"), b"zeta-ok").unwrap();

    fs::write(root2_dir.join("notes.md"), b"home-fast").unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(server.uri(), 32 * 1024)));
    // Slow down chunk PUTs by 80ms so `dir_01`'s 4-part heavy files take ~320ms while `dir_02`
    // and `dir_03` small files complete immediately across the fast lane without stalling!
    let fast_finished_while_heavy_active = Arc::new(AtomicBool::new(false));
    {
        let mut st = state.lock().unwrap();
        st.folders.insert(
            "root2_box".to_string(),
            MockFolder {
                id: "root2_box".to_string(),
                name: "home".to_string(),
                parent_id: Some("0".to_string()),
                etag: 1,
            },
        );
        st.part_put_delay = Some(Duration::from_millis(80));
        let state_for_hook = Arc::clone(&state);
        let overlap_flag = Arc::clone(&fast_finished_while_heavy_active);
        st.on_upload = Some(Arc::new(move |_, fname| {
            if fname.starts_with("fast3_") {
                let guard = state_for_hook.lock().unwrap();
                let arr_committed = guard
                    .files
                    .values()
                    .filter(|f| f.name.ends_with(".npy"))
                    .count();
                if !guard.sessions.is_empty() || arr_committed < 2 {
                    overlap_flag.store(true, Ordering::SeqCst);
                }
            }
        }));
    }
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 2,
            base_retry_delay: Duration::from_millis(5),
            ..Default::default()
        },
    )
    .unwrap();
    let executor = TwoLaneExecutor::new(QueueConfig {
        fast_lane_workers: 4,
        heavy_lane_workers: 4,
        heavy_threshold_bytes: 64 * 1024,
    });
    let transfer_cfg = TransferConfig {
        chunked_threshold_bytes: 64 * 1024,
        part_upload_concurrency: 2,
        ..Default::default()
    };
    let engine = SyncEngine::new(
        client.clone(),
        Arc::clone(&store),
        executor,
        transfer_cfg.clone(),
        ReconcilePolicy::default(),
    )
    .with_mount_table(MountTable::default())
    .with_backup_subtree_checkpoint_threshold(3)
    .with_backup_streaming_window_size(3);

    // Enqueue both `root1` and `root2` in `pending_operations`, claim `root1`, and arm
    // `BackupYieldProbe` once `calcium` finishes so `root1` yields before `zeta` to let `root2` run!
    let op1 = store
        .enqueue_pending_operation(&NewPendingOperation {
            priority: 4,
            op_kind: "low_freq_scan".to_string(),
            dedup_key: format!("low_freq_scan:root={}", root1.id),
            sync_root_id: Some(root1.id),
            label: "Scan data1".to_string(),
            payload_json: "{}".to_string(),
        })
        .unwrap();
    let op2 = store
        .enqueue_pending_operation(&NewPendingOperation {
            priority: 4,
            op_kind: "low_freq_scan".to_string(),
            dedup_key: format!("low_freq_scan:root={}", root2.id),
            sync_root_id: Some(root2.id),
            label: "Scan home".to_string(),
            payload_json: "{}".to_string(),
        })
        .unwrap();
    let claimed1 = store
        .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
        .unwrap()
        .unwrap();
    assert_eq!(claimed1.id, op1.id);

    let store_for_probe = Arc::clone(&store);
    let root1_id = root1.id;
    let ckpt_key_for_probe = ckpt_key.clone();
    let yield_probe = BackupYieldProbe::new(move || {
        let calcium_done = store_for_probe
            .get_meta(&ckpt_key_for_probe)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| {
                v["completed_units"]
                    .as_array()
                    .map(|arr| arr.iter().any(|u| u.as_str() == Some("calcium")))
            })
            .unwrap_or(false);
        calcium_done
            && store_for_probe
                .has_other_runnable_pending_operation(
                    op1.id,
                    OP_PRIORITY_BACKGROUND_MAX,
                    Utc::now(),
                )
                .unwrap_or(false)
            && root1_id > 0
    });

    assert!(store.load_persisted_last_sync_at().unwrap().is_none());
    let saw_heavy_progress_done = Arc::new(AtomicBool::new(false));
    let saw_heavy_progress_done_c = Arc::clone(&saw_heavy_progress_done);
    let progress_cb: openboxsync_core::reconciler::SyncProgressCallback = Arc::new(move |upd| {
        if upd.detail.contains("arr_") && upd.completed == Some(2) && upd.total == Some(2) {
            saw_heavy_progress_done_c.store(true, Ordering::SeqCst);
        }
    });
    let rep_slice1 = engine
        .reconcile_local_full_disk_diff_with_yield_hooks(
            &root1,
            Some(&yield_probe),
            None,
            Some(&progress_cb),
        )
        .await
        .unwrap();
    assert!(matches!(rep_slice1, SyncRunReport::Completed { .. }));
    assert!(
        saw_heavy_progress_done.load(Ordering::SeqCst),
        "heavy transfer pipeline must emit completed/total batch progress counters"
    );
    assert!(
        yield_probe.did_yield(),
        "expected BackupYieldProbe to yield cleanly after checkpointing calcium"
    );
    assert!(
        store.load_persisted_last_sync_at().unwrap().is_some(),
        "checkpointed backup progress must refresh persisted last_sync_at mid-root before root completion"
    );
    assert!(
        fast_finished_while_heavy_active.load(Ordering::SeqCst),
        "fast-lane files in dir_03 must upload without stalling on dir_01 heavy chunked uploads"
    );

    // Preset-generation upgrade sweep must have untracked custom venv, Conda env, `.nimby`, and
    // `.cellpose/models` inside already-checkpointed `alice` while preserving real code/spec files,
    // and `calcium/dir_02/custom_uv` must never have been uploaded!
    for untracked_rel in [
        "alice/project_alpha/venv0241",
        "alice/project_alpha/venv0241/pyvenv.cfg",
        "alice/project_alpha/venv0241/lib/site.py",
        "alice/dhh_env/env",
        "alice/dhh_env/env/conda-meta/history",
        "alice/.nimby/pkgs/p1",
        "alice/.cellpose/models/cyto3",
        "alice/.vscode/extensions/ms-python.python/ext.js",
        "alice/.config/Code/Cache/data_0",
        "alice/docker_data",
        "alice/docker_data/engine-id",
        "alice/docker_data/buildkit/cache.db",
        "calcium/dir_02/custom_uv",
        "calcium/dir_02/custom_uv/pyvenv.cfg",
    ] {
        assert!(
            store
                .get_tracked_item_by_rel_path(root1.id, untracked_rel)
                .unwrap()
                .is_none(),
            "expected `{untracked_rel}` to be skipped/untracked"
        );
    }
    assert!(store
        .get_tracked_item_by_rel_path(root1.id, "alice/.config/Code/User/settings.json")
        .unwrap()
        .is_some());
    assert!(store
        .get_tracked_item_by_rel_path(root1.id, "alice/project_alpha/train.py")
        .unwrap()
        .is_some());
    assert!(store
        .get_tracked_item_by_rel_path(root1.id, "alice/dhh_env/spec.yml")
        .unwrap()
        .is_some());
    assert!(store.get_meta(&ckpt_key).unwrap().is_some());

    // Rotate `op1` to tail: `op2` (`home`) must be claimed next ahead of `op1` (`data1`)!
    assert!(store.rotate_pending_operation_to_tail(op1.id).unwrap());
    let claimed_next = store
        .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
        .unwrap()
        .unwrap();
    assert_eq!(claimed_next.id, op2.id);
    let rep_root2 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root2, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_root2,
        SyncRunReport::Completed { uploads: 1, .. }
    ));
    store.complete_pending_operation(op2.id).unwrap();

    // Now claim rotated `op1`: first verify single-window split-directory yield inside `zeta`
    // (`zeta/split_a` has 2 direct files <= window_size 3, so it runs in a single final window
    // and must still yield promptly after `planned_ckpt = post_dir_files_ckpt`), then finish `zeta`!
    let claimed_resumed = store
        .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
        .unwrap()
        .unwrap();
    assert_eq!(claimed_resumed.sync_root_id, Some(root1.id));
    let store_for_split_yield = Arc::clone(&store);
    let ckpt_key_for_split = ckpt_key.clone();
    let split_dir_yield_probe = BackupYieldProbe::new(move || {
        store_for_split_yield
            .get_meta(&ckpt_key_for_split)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .is_some_and(|v| v["active_unit_dir_cursor"].as_str() == Some("zeta/split_a"))
    });
    let rep_split_yield = engine
        .reconcile_local_full_disk_diff_with_yield_hooks(
            &root1,
            Some(&split_dir_yield_probe),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        rep_split_yield,
        SyncRunReport::Completed { uploads: 2, .. }
    ));
    assert!(
        split_dir_yield_probe.did_yield(),
        "single-window split directory must check BackupYieldProbe right after its final window"
    );
    assert!(store
        .get_tracked_item_by_rel_path(root1.id, "zeta/split_b/final.txt")
        .unwrap()
        .is_none());
    let ckpt_after_split_yield: Value =
        serde_json::from_str(&store.get_meta(&ckpt_key).unwrap().unwrap()).unwrap();
    assert_eq!(
        ckpt_after_split_yield["active_unit_uploads"].as_u64(),
        Some(2),
        "streaming unit upload counter must persist monotonically across cooperative yields"
    );
    assert_eq!(
        openboxsync_core::transfers::chunk_buffer_pool_stats(),
        (0, 0),
        "chunk buffer pool must be empty after heavy pipeline drains/yields"
    );

    let rep_finish = engine
        .reconcile_local_full_disk_diff_with_hooks(&root1, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_finish,
        SyncRunReport::Completed { uploads: 3, .. }
    ));
    assert!(store.get_meta(&ckpt_key).unwrap().is_none());
    store
        .complete_pending_operation(claimed_resumed.id)
        .unwrap();

    // Verify zero-change top-level subtree checkpoint batching: create 8 top-level folders in
    // `root2`, sync once, then re-scan with 0 local changes and confirm 0 uploads, 0 actions,
    // and clean checkpoint completion.
    for i in 0..8 {
        let dir = root2_dir.join(format!("etc_unit_{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("conf.ini"), format!("k={i}\n")).unwrap();
    }
    let rep_root2_seed = engine
        .reconcile_local_full_disk_diff_with_hooks(&root2, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_root2_seed,
        SyncRunReport::Completed { uploads: 8, .. }
    ));
    let rep_unchanged = engine
        .reconcile_local_full_disk_diff_with_hooks(&root2, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_unchanged,
        SyncRunReport::Completed {
            uploads: 0,
            actions_executed: 0,
            ..
        }
    ));
    assert!(store
        .get_meta(&backup_checkpoint_meta_key(root2.id))
        .unwrap()
        .is_none());

    // 3. Verify deferred `transfer_sessions` persistence:
    //    - Short chunked uploads leave 0 rows in `transfer_sessions`.
    //    - A chunked upload interrupted on part offset `64 KiB` (after part 0 & part 1 succeeded)
    //      persists its completed parts to `transfer_sessions` and resumes on retry!
    assert!(store
        .list_active_transfer_sessions(Utc::now())
        .unwrap()
        .is_empty());
    let resume_file = root2_dir.join("interrupted_large.bin");
    let resume_bytes = deterministic_bytes(128 * 1024, 999);
    fs::write(&resume_file, &resume_bytes).unwrap();
    {
        let mut st = state.lock().unwrap();
        st.part_put_delay = None;
        // More 503s than `max_retries` (2) on offset 64 KiB so upload fails after parts 0 & 32 KiB succeed!
        st.part_503_remaining.insert(64 * 1024, 10);
    }
    let fail_res = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root2.id,
            rel_path: "interrupted_large.bin",
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &resume_file,
            content_modified_at: None,
        },
        &TransferConfig {
            chunked_threshold_bytes: 64 * 1024,
            part_upload_concurrency: 1,
            enable_delta_plan: false,
            ..Default::default()
        },
    )
    .await;
    assert!(fail_res.is_err());
    let saved_sessions = store.list_active_transfer_sessions(Utc::now()).unwrap();
    assert_eq!(
        saved_sessions.len(),
        1,
        "interrupted chunked upload with >= 1 completed part must persist session to SQLite"
    );

    state.lock().unwrap().part_503_remaining.clear();
    let resumed_out = upload_file_smart(
        &client,
        &store,
        &UploadRequest {
            sync_root_id: root2.id,
            rel_path: "interrupted_large.bin",
            parent_folder_id: "0",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &resume_file,
            content_modified_at: None,
        },
        &TransferConfig {
            chunked_threshold_bytes: 64 * 1024,
            part_upload_concurrency: 1,
            enable_delta_plan: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(resumed_out.resumed_session);
    assert_eq!(resumed_out.parts_reused, 2);
    assert_eq!(resumed_out.parts_uploaded, 2);
    assert!(store
        .list_active_transfer_sessions(Utc::now())
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn test_streaming_backup_cumulative_folder_summaries_delete_activity_and_unlimited_policy_with_mount_safety(
) {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("dev_home");
    fs::create_dir_all(root_dir.join("user_a/cleanup_dir")).unwrap();
    fs::create_dir_all(root_dir.join("user_b/work_dir")).unwrap();
    fs::create_dir_all(root_dir.join("user_c/keep_dir")).unwrap();

    // Seed 30 files in user_a/cleanup_dir, 35 files in user_b/work_dir, and 5 files in user_c/keep_dir.
    for i in 0..30usize {
        fs::write(
            root_dir.join(format!("user_a/cleanup_dir/a_{i:03}.dat")),
            format!("cleanup-payload-{i:04}"),
        )
        .unwrap();
    }
    for i in 0..35usize {
        fs::write(
            root_dir.join(format!("user_b/work_dir/b_{i:03}.dat")),
            format!("work-payload-{i:04}"),
        )
        .unwrap();
    }
    for i in 0..5usize {
        fs::write(
            root_dir.join(format!("user_c/keep_dir/c_{i:03}.dat")),
            format!("keep-payload-{i:04}"),
        )
        .unwrap();
    }

    let store = Arc::new(StateStore::open(&tmp.path().join("cumul.sqlite")).unwrap());
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "DevHome",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(
        server.uri(),
        256 * 1024,
    )));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy {
            max_local_deletes_per_batch: 50,
            ..Default::default()
        },
        50 * 1024 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(10)
    .with_backup_streaming_window_size(25);

    // 1. Initial upload syncs all 70 files cleanly.
    let rep1 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep1, SyncRunReport::Completed { uploads: 70, .. }));

    // 2. Delete BOTH `user_a/cleanup_dir` (30 files -> within 50 budget in slice 1!) AND
    //    `user_b/work_dir` (35 files -> exceeds remaining 20 budget in slice 2 -> trips at 65 > 50!).
    fs::remove_dir_all(root_dir.join("user_a/cleanup_dir")).unwrap();
    fs::remove_dir_all(root_dir.join("user_b/work_dir")).unwrap();

    let rep2 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2,
            SyncRunReport::CircuitBreakerTripped {
                detected_file_deletes: 65,
                limit: 50,
                ..
            }
        ),
        "expected cumulative breaker trip 65 > 50, got {rep2:?}"
    );

    // Persisted report MUST include BOTH the tripping folder (`user_b/work_dir`, 35) AND the
    // earlier slice's already-deleted folder (`user_a/cleanup_dir`, 30)!
    let cb = openboxsync_core::ipc::load_circuit_breaker_report_for_root(&store, root.id)
        .expect("circuit breaker report should be persisted");
    assert_eq!(cb.detected_file_deletes, 65);
    assert_eq!(cb.already_deleted_before_trip, 30);
    assert!(
        cb.folder_summaries
            .iter()
            .any(|f| f.folder_path == "user_b/work_dir" && f.file_count == 35),
        "expected tripping folder user_b/work_dir (35) in {:?}",
        cb.folder_summaries
    );
    assert!(
        cb.folder_summaries
            .iter()
            .any(|f| f.folder_path == "user_a/cleanup_dir" && f.file_count == 30),
        "expected prior-slice folder user_a/cleanup_dir (30) in {:?}",
        cb.folder_summaries
    );

    // Whole-folder recursive Box delete of `user_a/cleanup_dir` MUST also be logged in activity_log.
    let acts = store.recent_activity(50).unwrap();
    assert!(
        acts.iter().any(|a| {
            a.category == "delete"
                && a.rel_path.as_deref() == Some("user_a/cleanup_dir")
                && a.message.contains("Box Trash")
        }),
        "expected delete activity entry for user_a/cleanup_dir, got {:?}",
        acts.iter()
            .map(|a| (&a.category, &a.rel_path, &a.message))
            .collect::<Vec<_>>()
    );

    // 3. Switch to `MirrorUnlimited`: persisted breaker immediately evaluates Stale with clean
    //    wording, and mirroring a >50-file bulk deletion completes without pausing!
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();
    match openboxsync_core::ipc::evaluate_persisted_circuit_breaker(&store, 50) {
        openboxsync_core::ipc::CircuitBreakerValidity::Stale { reason, .. } => {
            assert!(
                reason.contains("unlimited") && !reason.contains("18446744073709551615"),
                "unexpected stale reason: {reason}"
            );
        }
        other => panic!("expected Stale under MirrorUnlimited, got {other:?}"),
    }
    openboxsync_core::ipc::clear_circuit_breaker_report_for_root(&store, root.id).unwrap();

    // Create and upload 60 more files in `user_b/ephemeral_dev`, then delete them all (> 50 limit).
    fs::create_dir_all(root_dir.join("user_b/ephemeral_dev")).unwrap();
    for i in 0..60usize {
        fs::write(
            root_dir.join(format!("user_b/ephemeral_dev/dev_{i:03}.dat")),
            format!("dev-{i}"),
        )
        .unwrap();
    }
    let rep3 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(
        matches!(rep3, SyncRunReport::Completed { .. }),
        "expected Completed under MirrorUnlimited, got {rep3:?}"
    );
    assert!(store
        .list_tracked_items_by_prefix(root.id, "user_b/work_dir")
        .unwrap()
        .is_empty());

    fs::remove_dir_all(root_dir.join("user_b/ephemeral_dev")).unwrap();
    let rep4 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(
        matches!(
            rep4,
            SyncRunReport::Completed {
                remote_deletes,
                ..
            } if remote_deletes >= 1
        ),
        "expected MirrorUnlimited to mirror 60-file folder delete without pausing, got {rep4:?}"
    );
    assert!(store
        .list_tracked_items_by_prefix(root.id, "user_b/ephemeral_dev")
        .unwrap()
        .is_empty());

    // 4. Safety invariant: even under `MirrorUnlimited`, a missing/unmounted root directory MUST
    //    still fail closed with `RootSafetyFailed` and issue ZERO Box deletes!
    let deletes_before_unmount = {
        let st = state.lock().unwrap();
        st.deleted_folder_ids.len() + st.deleted_file_ids.len()
    };
    fs::remove_dir_all(&root_dir).unwrap();
    let unmount_res = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await;
    assert!(
        matches!(
            unmount_res,
            Err(openboxsync_core::reconciler::ReconcileError::RootSafetyFailed { .. })
        ),
        "MirrorUnlimited must still fail closed when root directory is unmounted/missing, got {unmount_res:?}"
    );
    let deletes_after_unmount = {
        let st = state.lock().unwrap();
        st.deleted_folder_ids.len() + st.deleted_file_ids.len()
    };
    assert_eq!(deletes_before_unmount, deletes_after_unmount);
}

#[tokio::test]
async fn test_missing_backup_folder_anchored_glob_disjoint_recursive_and_verified_leaf_fast_path() {
    use openboxsync_core::db::ExclusionRuleType;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("server_backup");
    fs::create_dir_all(&root_dir).unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "server_backup",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();

    // Anchored glob on an unrelated path (`other_project/runs/`) must NOT block single-call
    // recursive deletion of `user_a/disjoint_big`.
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::Glob, "/other_project/runs/")
        .unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(server.uri(), 64 * 1024)));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy::default(),
        256 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(4)
    .with_backup_streaming_window_size(4);

    // Seed `user_a/disjoint_big` (> window_size=4) + `user_a/keep.txt` so `user_a` stays split.
    fs::create_dir_all(root_dir.join("user_a/disjoint_big")).unwrap();
    for i in 0..8usize {
        fs::write(
            root_dir.join(format!("user_a/disjoint_big/f_{i:02}.dat")),
            format!("disjoint-{i}"),
        )
        .unwrap();
    }
    fs::write(root_dir.join("user_a/keep.txt"), b"stay").unwrap();

    let rep_seed = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_seed,
        SyncRunReport::Completed { uploads: 9, .. }
    ));
    let disjoint_box_id = store
        .get_tracked_item_by_rel_path(root.id, "user_a/disjoint_big")
        .unwrap()
        .unwrap()
        .box_id;

    // Delete `user_a/disjoint_big` locally: must use 1 single recursive folder delete (0 per-file
    // deletes!) because `/other_project/runs/` cannot match inside `user_a/disjoint_big`.
    fs::remove_dir_all(root_dir.join("user_a/disjoint_big")).unwrap();
    let rep_disjoint = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep_disjoint, SyncRunReport::Completed { .. }));
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.direct_file_delete_calls.len(),
            0,
            "disjoint anchored glob must allow single recursive folder delete with 0 per-file HTTP DELETE calls"
        );
        assert!(
            st.recursive_deleted_folder_ids.contains(&disjoint_box_id),
            "expected recursive=true delete on disjoint_big"
        );
        assert!(!st.folders.contains_key(&disjoint_box_id));
    }
    assert!(store
        .list_tracked_items_by_prefix(root.id, "user_a/disjoint_big")
        .unwrap()
        .is_empty());

    // Part 2: Add an unanchored glob (`*.secret`) so top-level recursive delete is blocked, then
    // delete a multi-leaf subtree containing 2 clean leaf folders + 1 mixed leaf folder that holds
    // an untracked remote-only `keep.secret` file on Box.
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::Glob, "*.secret")
        .unwrap();
    for leaf in ["clean_leaf_a", "clean_leaf_b", "mixed_leaf_c"] {
        let leaf_dir = root_dir.join("user_a/mixed_tree").join(leaf);
        fs::create_dir_all(&leaf_dir).unwrap();
        for i in 0..6usize {
            fs::write(
                leaf_dir.join(format!("item_{i:02}.txt")),
                format!("{leaf}-{i}"),
            )
            .unwrap();
        }
    }
    let rep_seed2 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_seed2,
        SyncRunReport::Completed { uploads: 18, .. }
    ));

    let clean_a_id = store
        .get_tracked_item_by_rel_path(root.id, "user_a/mixed_tree/clean_leaf_a")
        .unwrap()
        .unwrap()
        .box_id;
    let clean_b_id = store
        .get_tracked_item_by_rel_path(root.id, "user_a/mixed_tree/clean_leaf_b")
        .unwrap()
        .unwrap()
        .box_id;
    let mixed_c_id = store
        .get_tracked_item_by_rel_path(root.id, "user_a/mixed_tree/mixed_leaf_c")
        .unwrap()
        .unwrap()
        .box_id;
    let mixed_tree_id = store
        .get_tracked_item_by_rel_path(root.id, "user_a/mixed_tree")
        .unwrap()
        .unwrap()
        .box_id;

    // Inject an untracked remote-only `keep.secret` directly into `mixed_leaf_c` on mock Box.
    let remote_secret_id = {
        let mut st = state.lock().unwrap();
        let id = st.alloc_id("file");
        let bytes = Arc::new(b"keep-me-on-box".to_vec());
        st.files.insert(
            id.clone(),
            MockFile {
                id: id.clone(),
                name: "keep.secret".to_string(),
                parent_id: mixed_c_id.clone(),
                sha1: sha1_hex(&bytes),
                bytes,
                etag: 1,
                content_modified_at: "2026-12-26T00:00:00Z".to_string(),
            },
        );
        st.deleted_file_ids.clear();
        st.direct_file_delete_calls.clear();
        st.recursive_deleted_folder_ids.clear();
        id
    };

    fs::remove_dir_all(root_dir.join("user_a/mixed_tree")).unwrap();
    let rep_mixed = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(rep_mixed, SyncRunReport::Completed { .. }));

    {
        let st = state.lock().unwrap();
        // Both clean leaves must have been verified & recursively deleted in 1 call each (0
        // individual file HTTP DELETE calls for their 12 files!).
        assert!(st.recursive_deleted_folder_ids.contains(&clean_a_id));
        assert!(st.recursive_deleted_folder_ids.contains(&clean_b_id));
        assert!(
            !st.recursive_deleted_folder_ids.contains(&mixed_c_id),
            "mixed_leaf_c holds an untracked Box file and must NEVER be recursively deleted"
        );
        assert!(
            !st.recursive_deleted_folder_ids.contains(&mixed_tree_id),
            "mixed_tree must NEVER be recursively deleted under unanchored glob"
        );
        // Only the 6 tracked files inside `mixed_leaf_c` should have had individual file DELETEs.
        assert_eq!(
            st.direct_file_delete_calls.len(),
            6,
            "only mixed_leaf_c's 6 tracked files should be individually deleted, got {:?}",
            st.direct_file_delete_calls
        );
        // `keep.secret`, `mixed_leaf_c`, and `mixed_tree` must ALL remain alive on Box!
        assert!(st.files.contains_key(&remote_secret_id));
        assert!(st.folders.contains_key(&mixed_c_id));
        assert!(st.folders.contains_key(&mixed_tree_id));
        assert!(!st.folders.contains_key(&clean_a_id));
        assert!(!st.folders.contains_key(&clean_b_id));
    }
    assert!(
        store
            .list_tracked_items_by_prefix(root.id, "user_a/mixed_tree")
            .unwrap()
            .is_empty(),
        "all locally deleted items under mixed_tree must be cleanly untracked"
    );
}

#[tokio::test]
async fn test_protected_missing_backup_folder_yields_cooperatively_emits_progress_and_resumes_cleanly(
) {
    use openboxsync_core::db::ExclusionRuleType;
    use openboxsync_core::reconciler::BackupYieldProbe;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("students_home");
    fs::create_dir_all(&root_dir).unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "0",
        "home",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::Glob, "*.secret")
        .unwrap();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(StressMockBoxState::new(server.uri(), 64 * 1024)));
    Mock::given(any())
        .respond_with(StressMockBoxResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let engine = make_engine(
        &server.uri(),
        Arc::clone(&store),
        ReconcilePolicy::default(),
        256 * 1024,
    )
    .with_backup_subtree_checkpoint_threshold(8)
    .with_backup_streaming_window_size(8);

    // Create a large split-streamed user folder `alice` containing `project_deleted` (90 files,
    // spanning 2 concurrent delete waves of 64 + 26) and a sibling folder `zeta_keep` after it.
    let project_dir = root_dir.join("alice/project_deleted");
    let keep_dir = root_dir.join("alice/zeta_keep");
    fs::create_dir_all(&project_dir).unwrap();
    fs::create_dir_all(&keep_dir).unwrap();
    for i in 0..90usize {
        fs::write(
            project_dir.join(format!("bundle_{i:03}.dat")),
            format!("d-{i}"),
        )
        .unwrap();
    }
    fs::write(keep_dir.join("notes.txt"), b"keep-notes").unwrap();

    let rep_seed = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_seed,
        SyncRunReport::Completed { uploads: 91, .. }
    ));

    let project_box_id = store
        .get_tracked_item_by_rel_path(root.id, "alice/project_deleted")
        .unwrap()
        .unwrap()
        .box_id;

    // Add an untracked remote-only `keep.secret` inside `project_deleted` so leaf verification
    // falls back to multi-wave per-item deletion (90 files across wave 1 = 64, wave 2 = 26).
    let remote_secret_id = {
        let mut st = state.lock().unwrap();
        let id = st.alloc_id("file");
        let bytes = Arc::new(b"untracked-remote-secret".to_vec());
        st.files.insert(
            id.clone(),
            MockFile {
                id: id.clone(),
                name: "keep.secret".to_string(),
                parent_id: project_box_id.clone(),
                sha1: sha1_hex(&bytes),
                bytes,
                etag: 1,
                content_modified_at: "2026-12-26T00:00:00Z".to_string(),
            },
        );
        st.deleted_file_ids.clear();
        id
    };

    // Delete `alice/project_deleted` locally and add a new file in `alice/zeta_keep` to prove
    // pass 1 yields before advancing past `alice`.
    fs::remove_dir_all(&project_dir).unwrap();
    fs::write(keep_dir.join("after_yield.txt"), b"uploaded-after-resume").unwrap();

    // Yield as soon as wave 1 commits any tracked deletes under `alice/project_deleted`.
    let store_probe = Arc::clone(&store);
    let root_id = root.id;
    let yield_probe = BackupYieldProbe::new(move || {
        store_probe
            .count_tracked_items_under_prefix_capped(root_id, "alice/project_deleted", 100)
            .unwrap_or(100)
            < 91
    });

    let saw_delete_progress = Arc::new(AtomicBool::new(false));
    let saw_delete_progress_c = Arc::clone(&saw_delete_progress);
    let progress_cb: openboxsync_core::reconciler::SyncProgressCallback = Arc::new(move |upd| {
        if upd.detail.starts_with("Deleting on Box (")
            && upd.completed.is_some_and(|c| c > 0)
            && upd.total.is_some_and(|t| t >= 91)
        {
            saw_delete_progress_c.store(true, Ordering::SeqCst);
        }
    });

    let rep_pass1 = engine
        .reconcile_local_full_disk_diff_with_yield_hooks(
            &root,
            Some(&yield_probe),
            None,
            Some(&progress_cb),
        )
        .await
        .unwrap();
    assert!(matches!(rep_pass1, SyncRunReport::Completed { .. }));
    assert!(
        yield_probe.did_yield(),
        "large protected missing-folder delete must yield cooperatively between waves"
    );
    assert!(
        saw_delete_progress.load(Ordering::SeqCst),
        "protected missing-folder delete must emit live Deleting on Box progress updates"
    );
    let remaining_after_pass1 = store
        .list_tracked_items_by_prefix(root.id, "alice/project_deleted")
        .unwrap();
    assert!(
        remaining_after_pass1.len() > 1 && remaining_after_pass1.len() < 91,
        "expected partial progress persisted in SQLite after mid-delete yield, got {} remaining",
        remaining_after_pass1.len()
    );
    assert!(
        store
            .get_tracked_item_by_rel_path(root.id, "alice/project_deleted")
            .unwrap()
            .is_some(),
        "parent folder row must remain tracked until all its children finish deleting"
    );
    assert!(
        store
            .get_tracked_item_by_rel_path(root.id, "alice/zeta_keep/after_yield.txt")
            .unwrap()
            .is_none(),
        "yielding mid-delete must NOT skip ahead to later sibling folders"
    );

    // Pass 2 resumes cleanly without duplicating wave-1 deletes, preserves `keep.secret` via
    // `400 folder_not_empty`, untracks `project_deleted`, and uploads `after_yield.txt`!
    let rep_pass2 = engine
        .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
        .await
        .unwrap();
    assert!(matches!(
        rep_pass2,
        SyncRunReport::Completed { uploads: 1, .. }
    ));
    assert!(
        store
            .list_tracked_items_by_prefix(root.id, "alice/project_deleted")
            .unwrap()
            .is_empty(),
        "resume must finish untracking all remaining deleted items"
    );
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "alice/zeta_keep/after_yield.txt")
        .unwrap()
        .is_some());
    {
        let st = state.lock().unwrap();
        let unique_deleted: HashSet<&String> = st.deleted_file_ids.iter().collect();
        assert_eq!(
            st.deleted_file_ids.len(),
            90,
            "expected exactly 90 total file deletes across yield+resume (0 duplicates)"
        );
        assert_eq!(unique_deleted.len(), 90);
        assert!(
            st.files.contains_key(&remote_secret_id),
            "untracked remote-only file must remain preserved on Box"
        );
        assert!(
            st.folders.contains_key(&project_box_id),
            "non-empty folder must remain preserved on Box after 400 folder_not_empty"
        );
    }
}
