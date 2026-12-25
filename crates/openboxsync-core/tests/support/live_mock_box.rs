//! A stateful in-memory Box server shared by integration tests: folders, files, uploads (small and
//! chunked), moves, and deletes behave like the real API, including name conflicts and etag checks.
#![allow(dead_code)]

use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use wiremock::{Request, Respond, ResponseTemplate};

pub fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn try_decrement(counter: &AtomicUsize) -> bool {
    let mut cur = counter.load(Ordering::SeqCst);
    while cur > 0 {
        match counter.compare_exchange_weak(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

#[derive(Clone)]
pub struct MockFolder {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub etag: u64,
}

#[derive(Clone)]
pub struct MockFile {
    pub id: String,
    pub name: String,
    pub parent_id: String,
    pub bytes: Arc<Vec<u8>>,
    pub sha1: String,
    pub etag: u64,
    pub content_modified_at: String,
}

pub struct MockUploadSession {
    pub id: String,
    pub folder_id: Option<String>,
    pub existing_file_id: Option<String>,
    pub file_name: String,
    pub file_size: u64,
    pub parts: BTreeMap<u64, (String, Vec<u8>)>,
}

pub type RequestHook = Arc<dyn Fn(&str, &str, Option<&str>) + Send + Sync>;

pub struct LiveMockBoxState {
    pub base_url: String,
    pub next_id: u64,
    pub part_size: u64,
    pub folders: HashMap<String, MockFolder>,
    pub files: HashMap<String, MockFile>,
    pub trashed_files: HashMap<String, MockFile>,
    pub sessions: HashMap<String, MockUploadSession>,
    pub empty_409_conflicts: bool,
    pub sessions_aborted: usize,
    pub chunked_commits: usize,
    pub get_file_info_calls: usize,
    pub delete_file_calls: usize,
    pub delete_folder_calls: usize,
    /// Serve what a running program needs beyond plain file calls: the change feed, byte ranges,
    /// and the current user. Off by default.
    pub full_service: bool,
    /// Answer every request as a Box outage.
    pub offline: bool,
    /// Calls (method and path) that Box refuses, each with the status it answers.
    pub refused: HashMap<(String, String), u16>,
    /// Announce nothing on the realtime channel, as Box does while nothing new happens.
    pub nothing_new: bool,
    /// How long Box takes to answer after it created a folder.
    pub create_folder_delay: std::time::Duration,
    /// How long the list of files in a folder is on its way. It is as old as the question.
    pub list_folder_delay: std::time::Duration,
    /// Box has the new file at once, its answer takes this long.
    pub upload_delay: std::time::Duration,
    pub download_delay: std::time::Duration,
    /// Of the 1 TiB of the account.
    pub space_used: u64,
    pub change_feed: Vec<Value>,
    /// Box dropped the changes before this one, and refuses older positions or says nothing.
    pub dropped_changes: usize,
    pub refuses_old_positions: bool,
    reported_items: HashMap<String, Value>,
}

impl LiveMockBoxState {
    pub fn new(base_url: String, root_id: &str, part_size: u64) -> Self {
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
            trashed_files: HashMap::new(),
            sessions: HashMap::new(),
            empty_409_conflicts: false,
            sessions_aborted: 0,
            chunked_commits: 0,
            get_file_info_calls: 0,
            delete_file_calls: 0,
            delete_folder_calls: 0,
            full_service: false,
            offline: false,
            refused: HashMap::new(),
            nothing_new: false,
            create_folder_delay: std::time::Duration::ZERO,
            list_folder_delay: std::time::Duration::ZERO,
            upload_delay: std::time::Duration::ZERO,
            download_delay: std::time::Duration::ZERO,
            space_used: 0,
            change_feed: Vec::new(),
            dropped_changes: 0,
            refuses_old_positions: false,
            reported_items: HashMap::new(),
        }
    }

    pub fn alloc_id(&mut self) -> String {
        self.next_id += 1;
        self.next_id.to_string()
    }

    pub fn seed_folder(&mut self, parent_id: &str, name: &str) -> MockFolder {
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

    pub fn seed_file(&mut self, parent_id: &str, name: &str, data: Vec<u8>) -> MockFile {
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

    pub fn folder_json(&self, f: &MockFolder) -> Value {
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

    pub fn file_json(&self, f: &MockFile) -> Value {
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

    /// Adds everything that changed since the last call to the change feed, like Box does for the
    /// program's own changes as well as for changes made elsewhere.
    pub fn report_changes(&mut self) {
        let mut now: HashMap<String, Value> = HashMap::new();
        for f in self.folders.values().filter(|f| f.parent_id.is_some()) {
            now.insert(f.id.clone(), self.folder_json(f));
        }
        for f in self.files.values() {
            now.insert(f.id.clone(), self.file_json(f));
        }
        let mut changes: Vec<(&str, Value)> = Vec::new();
        for (id, item) in &now {
            let event_type = match self.reported_items.get(id) {
                None if item["type"] == "folder" => "ITEM_CREATE",
                None => "ITEM_UPLOAD",
                Some(old) if old["parent"] != item["parent"] => "ITEM_MOVE",
                Some(old) if old["name"] != item["name"] => "ITEM_RENAME",
                Some(old) if old["etag"] != item["etag"] => "ITEM_UPLOAD",
                Some(_) => continue,
            };
            changes.push((event_type, item.clone()));
        }
        for (id, old) in &self.reported_items {
            if !now.contains_key(id) {
                let mut item = old.clone();
                item["item_status"] = json!("trashed");
                changes.push(("ITEM_TRASH", item));
            }
        }
        for (event_type, source) in changes {
            let event_id = format!("ev-{}", self.change_feed.len() + 1);
            self.change_feed.push(json!({
                "event_id": event_id,
                "event_type": event_type,
                "created_at": "2026-06-01T12:00:00Z",
                "source": source,
            }));
        }
        self.reported_items = now;
    }

    fn full_service_response(&mut self, req: &Request) -> Option<ResponseTemplate> {
        let (method, path) = (req.method.as_str(), req.url.path());
        let query = |name: &str| {
            req.url
                .query_pairs()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.into_owned())
        };
        match (method, path) {
            ("GET", "/2.0/users/me") => Some(ResponseTemplate::new(200).set_body_json(json!({
                "type": "user", "id": "1", "name": "Test User", "login": "test@example.org",
                "space_amount": 1u64 << 40, "space_used": self.space_used, "max_upload_size": 1u64 << 34,
            }))),
            ("OPTIONS", "/2.0/events") => Some(ResponseTemplate::new(200).set_body_json(json!({
                "chunk_size": 1,
                "entries": [{
                    "type": "realtime_server",
                    "url": format!("{}/realtime", self.base_url),
                    "max_retries": "10",
                    "retry_timeout": 610,
                }],
            }))),
            ("GET", "/realtime") => Some(
                ResponseTemplate::new(200)
                    .set_delay(if self.nothing_new {
                        std::time::Duration::from_secs(600)
                    } else {
                        std::time::Duration::from_millis(300)
                    })
                    .set_body_json(json!({ "version": 1, "message": "new_change" })),
            ),
            ("GET", "/2.0/events") => {
                self.report_changes();
                let end = self.change_feed.len();
                let from = query("stream_position")
                    .and_then(|p| p.parse::<usize>().ok())
                    .unwrap_or(end)
                    .min(end);
                if from < self.dropped_changes && self.refuses_old_positions {
                    return Some(ResponseTemplate::new(400).set_body_json(json!({
                        "type": "error",
                        "status": 400,
                        "code": "bad_request",
                        "message": "Bad request: stream_position",
                    })));
                }
                let from = from.max(self.dropped_changes);
                Some(ResponseTemplate::new(200).set_body_json(json!({
                    "chunk_size": end - from,
                    "next_stream_position": end.to_string(),
                    "entries": self.change_feed[from..],
                })))
            }
            ("GET", _) if path.starts_with("/2.0/files/") && path.ends_with("/content") => {
                let id = path
                    .trim_start_matches("/2.0/files/")
                    .trim_end_matches("/content");
                let file = self.files.get(id)?;
                let header = |name: &str| req.headers.get(name).and_then(|v| v.to_str().ok());
                let etag = file.etag.to_string();
                if header("if-range").is_some_and(|v| v.trim_matches('"') != etag) {
                    return None;
                }
                let (start, end) = header("range")?.strip_prefix("bytes=")?.split_once('-')?;
                let total = file.bytes.len();
                let start: usize = start.trim().parse().ok()?;
                if start >= total {
                    return Some(
                        ResponseTemplate::new(416)
                            .insert_header("content-range", format!("bytes */{total}")),
                    );
                }
                let end = end.trim().parse().unwrap_or(total - 1).min(total - 1);
                Some(
                    ResponseTemplate::new(206)
                        .insert_header("etag", format!("\"{etag}\""))
                        .insert_header("content-range", format!("bytes {start}-{end}/{total}"))
                        .set_body_bytes(file.bytes[start..=end].to_vec()),
                )
            }
            _ => None,
        }
    }

    /// Case-insensitive name collision check matching Box's real folder semantics.
    pub fn find_child_folder_ci(&self, parent_id: &str, name: &str) -> Option<&MockFolder> {
        self.folders.values().find(|f| {
            f.parent_id.as_deref() == Some(parent_id) && f.name.eq_ignore_ascii_case(name)
        })
    }

    pub fn find_child_file_ci(&self, parent_id: &str, name: &str) -> Option<&MockFile> {
        self.files
            .values()
            .find(|f| f.parent_id == parent_id && f.name.eq_ignore_ascii_case(name))
    }

    pub fn delete_folder_recursive(&mut self, folder_id: &str) -> bool {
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

    pub fn collect_rel_files(&self, root_id: &str) -> HashMap<String, (String, Vec<u8>)> {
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

    pub fn collect_rel_folders(&self, root_id: &str) -> Vec<String> {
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

pub fn parse_multipart_upload(req: &Request) -> Option<(Value, Vec<u8>)> {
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

pub struct LiveMockBoxResponder {
    pub state: Arc<Mutex<LiveMockBoxState>>,
    pub transient_503_budget: Arc<AtomicUsize>,
    pub transient_429_budget: Arc<AtomicUsize>,
    pub fault_counter: Arc<AtomicUsize>,
    pub hook: Option<RequestHook>,
}

impl LiveMockBoxResponder {
    pub fn new(state: Arc<Mutex<LiveMockBoxState>>) -> Self {
        Self {
            state,
            transient_503_budget: Arc::new(AtomicUsize::new(0)),
            transient_429_budget: Arc::new(AtomicUsize::new(0)),
            fault_counter: Arc::new(AtomicUsize::new(0)),
            hook: None,
        }
    }

    pub fn with_hook(mut self, hook: RequestHook) -> Self {
        self.hook = Some(hook);
        self
    }

    pub fn maybe_inject_fault(&self, method: &str, path: &str) -> Option<ResponseTemplate> {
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

        {
            let mut st = self.state.lock().unwrap();
            if st.offline {
                return ResponseTemplate::new(503).set_body_json(json!({
                    "type": "error", "status": 503, "code": "unavailable", "message": "Box is down"
                }));
            }
            if let Some(status) = st.refused.get(&(method.to_string(), path.clone())) {
                return ResponseTemplate::new(*status).set_body_json(json!({
                    "type": "error", "status": status, "code": "refused", "message": "Refused"
                }));
            }
            if st.full_service {
                if let Some(resp) = st.full_service_response(req) {
                    return resp;
                }
            }
        }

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
            return ResponseTemplate::new(200)
                .set_delay(st.list_folder_delay)
                .set_body_json(json!({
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
            return ResponseTemplate::new(201)
                .set_delay(st.create_folder_delay)
                .set_body_json(st.folder_json(&folder));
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
            if let Some(ref h) = self.hook {
                h(method, &path, Some(fid));
            }
            let st = self.state.lock().unwrap();
            let Some(f) = st.files.get(fid) else {
                return ResponseTemplate::new(404);
            };
            return ResponseTemplate::new(200)
                .set_delay(st.download_delay)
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
                    let Some(file) = st.files.remove(fid) else {
                        return ResponseTemplate::new(404);
                    };
                    st.trashed_files.insert(fid.to_string(), file);
                    return ResponseTemplate::new(204);
                }
                // Out of the trash.
                "POST" => {
                    let Some(mut file) = st.trashed_files.remove(fid) else {
                        return ResponseTemplate::new(404);
                    };
                    file.etag += 1;
                    st.files.insert(fid.to_string(), file.clone());
                    return ResponseTemplate::new(201).set_body_json(st.file_json(&file));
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
            return ResponseTemplate::new(201)
                .set_delay(st.upload_delay)
                .set_body_json(json!({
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
            if let Some(ref h) = self.hook {
                h(method, &path, Some(sid));
            }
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
