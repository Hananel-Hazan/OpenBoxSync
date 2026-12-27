use async_trait::async_trait;
use chrono::NaiveDate;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{
    is_waf_upload_rejection_after_wrap_message, is_waf_upload_rejection_message, BoxApiClient,
    BoxApiConfig, BOX_EDGE_WAF_BLOCKED_MESSAGE,
};
use openboxsync_core::db::{
    format_utc, BackupDeletePolicy, ItemType, NewRejectedUpload, StateStore, SyncMode, SyncRoot,
    SyncState, TrackedItem, UploadRejectionReason,
};
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::platform::{validate_box_item_name, validate_windows_component_name};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    scan_local_tree_checked, ReconcilePolicy, SyncEngine, SyncRunReport,
};
use openboxsync_core::restore::{
    execute_verified_restore, execute_verified_restore_with_decoder, RestoreConflictPolicy,
    RestoreOptions,
};
use openboxsync_core::safe_namemap::{
    encode_safe_box_name, encode_safe_waf_gzip_box_name, is_reserved_namemap_filename,
    load_pending_namemap_parents, sha256_name_tag, BackupNameMapEntry, BackupNameMapFolderDecoder,
    BackupNameMapManifest, IncompatibleNamePolicy, NameMapReason, BACKUP_NAMEMAP_FILENAME,
};
use openboxsync_core::split_backup::{
    is_split_backup_folder_name, split_folder_name_for, SplitBackupManifest, SplitBackupPartEntry,
    SPLIT_BACKUP_MANIFEST_NAME, SPLIT_BACKUP_SCHEMA_VERSION,
};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::transfers::TransferConfig;
use ring::digest as ring_digest;
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

#[cfg(not(windows))]
use openboxsync_core::db::SplitBackupState;
#[cfg(not(windows))]
use openboxsync_core::safe_namemap::BackupContentEncoding;
#[cfg(not(windows))]
use openboxsync_core::split_backup::{
    OversizedFilePolicy, SPLIT_BACKUP_FOLDER_SUFFIX, SPLIT_BACKUP_RESTORE_README_NAME,
};
#[cfg(not(windows))]
use std::collections::BTreeSet;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

struct StaticNameMapAuth;

#[async_trait]
impl AuthProvider for StaticNameMapAuth {
    fn provider_name(&self) -> &'static str {
        "SafeNameMapStressTestAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("safe-namemap-stress-access-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("safe-namemap-stress-access-token-refreshed".to_string())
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

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(ring_digest::digest(&ring_digest::SHA256, bytes).as_ref())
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

fn parse_content_range(req: &Request) -> Option<(u64, u64, u64)> {
    let raw = req.headers.get("content-range")?.to_str().ok()?;
    let bytes_part = raw.strip_prefix("bytes ")?;
    let (range_part, total_s) = bytes_part.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let start: u64 = start_s.parse().ok()?;
    let end: u64 = end_s.parse().ok()?;
    let total: u64 = total_s.parse().ok()?;
    Some((start, end.saturating_sub(start).saturating_add(1), total))
}

fn parse_multipart_upload(req: &Request) -> Option<(Value, Vec<u8>)> {
    let ct = req.headers.get("content-type")?.to_str().ok()?;
    let boundary = ct.split("boundary=").nth(1)?.trim().trim_matches('"');
    let delim = format!("--{boundary}").into_bytes();
    let body = &req.body;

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

fn waf_403_html_response() -> ResponseTemplate {
    ResponseTemplate::new(403).set_body_string(
        "<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body>403 Forbidden</body></html>",
    )
}

#[derive(Clone)]
struct MockBoxFolder {
    id: String,
    name: String,
    parent_id: Option<String>,
    etag: u64,
}

#[derive(Clone)]
struct MockBoxFile {
    id: String,
    name: String,
    parent_id: String,
    bytes: Arc<Vec<u8>>,
    sha1: String,
    etag: u64,
}

#[derive(Clone)]
struct MockUploadSession {
    id: String,
    folder_id: String,
    existing_file_id: Option<String>,
    file_name: String,
    file_size: u64,
    parts: BTreeMap<u64, (String, Vec<u8>, String)>,
}

#[cfg_attr(windows, allow(dead_code))]
struct SafeNameMapBoxState {
    next_id: u64,
    account_max_upload_size: Option<u64>,
    enforced_max_upload_size: Option<u64>,
    chunk_session_part_size: u64,
    folders: HashMap<String, MockBoxFolder>,
    files: HashMap<String, MockBoxFile>,
    sessions: HashMap<String, MockUploadSession>,
    waf_blocked_names: HashSet<String>,
    waf_blocked_payload_substrings: Vec<Vec<u8>>,
    server_invalid_names: HashSet<String>,
    inject_500_on_namemap_writes_or_deletes: bool,
    total_requests: usize,
    namemap_api_hits: usize,
    invalid_box_name_api_hits: usize,
    upload_counts_by_name: HashMap<String, usize>,
    folder_list_calls: Vec<String>,
    folder_create_calls: Vec<(String, String)>,
    folder_rename_calls: Vec<(String, String)>,
    file_rename_calls: Vec<(String, String)>,
    file_delete_calls: Vec<(String, String)>,
    folder_delete_calls: Vec<(String, String, bool)>,
    op_log: Vec<String>,
}

impl SafeNameMapBoxState {
    fn new(
        root_id: &str,
        account_max_upload_size: Option<u64>,
        enforced_max_upload_size: Option<u64>,
    ) -> Self {
        let mut folders = HashMap::new();
        folders.insert(
            root_id.to_string(),
            MockBoxFolder {
                id: root_id.to_string(),
                name: "BoxRoot".to_string(),
                parent_id: None,
                etag: 1,
            },
        );
        Self {
            next_id: 200_000,
            account_max_upload_size,
            enforced_max_upload_size,
            chunk_session_part_size: 64 * KIB,
            folders,
            files: HashMap::new(),
            sessions: HashMap::new(),
            waf_blocked_names: HashSet::new(),
            waf_blocked_payload_substrings: Vec::new(),
            server_invalid_names: HashSet::new(),
            inject_500_on_namemap_writes_or_deletes: false,
            total_requests: 0,
            namemap_api_hits: 0,
            invalid_box_name_api_hits: 0,
            upload_counts_by_name: HashMap::new(),
            folder_list_calls: Vec::new(),
            folder_create_calls: Vec::new(),
            folder_rename_calls: Vec::new(),
            file_rename_calls: Vec::new(),
            file_delete_calls: Vec::new(),
            folder_delete_calls: Vec::new(),
            op_log: Vec::new(),
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}-{}", self.next_id)
    }

    fn reset_counters(&mut self) {
        self.total_requests = 0;
        self.namemap_api_hits = 0;
        self.invalid_box_name_api_hits = 0;
        self.upload_counts_by_name.clear();
        self.folder_list_calls.clear();
        self.folder_create_calls.clear();
        self.folder_rename_calls.clear();
        self.file_rename_calls.clear();
        self.file_delete_calls.clear();
        self.folder_delete_calls.clear();
        self.op_log.clear();
    }

    fn seed_folder(&mut self, parent_id: &str, name: &str) -> String {
        let id = self.alloc_id("dir");
        self.folders.insert(
            id.clone(),
            MockBoxFolder {
                id: id.clone(),
                name: name.to_string(),
                parent_id: Some(parent_id.to_string()),
                etag: 1,
            },
        );
        id
    }

    fn seed_file(&mut self, parent_id: &str, name: &str, bytes: Vec<u8>) -> String {
        let id = self.alloc_id("file");
        let sha1 = sha1_hex(&bytes);
        self.files.insert(
            id.clone(),
            MockBoxFile {
                id: id.clone(),
                name: name.to_string(),
                parent_id: parent_id.to_string(),
                bytes: Arc::new(bytes),
                sha1,
                etag: 1,
            },
        );
        id
    }

    fn folder_json(&self, f: &MockBoxFolder) -> Value {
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
            "modified_at": "2026-12-20T12:00:00Z",
        })
    }

    fn file_json(&self, f: &MockBoxFile) -> Value {
        json!({
            "id": f.id,
            "type": "file",
            "name": f.name,
            "size": f.bytes.len(),
            "sha1": f.sha1,
            "etag": f.etag.to_string(),
            "parent": { "id": f.parent_id, "type": "folder" },
            "item_status": "active",
            "modified_at": "2026-12-20T12:00:00Z",
            "content_modified_at": "2026-12-20T12:00:00Z",
        })
    }

    fn find_child_folder_ci(
        &self,
        parent_id: &str,
        name: &str,
        exclude_id: Option<&str>,
    ) -> Option<&MockBoxFolder> {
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
    ) -> Option<&MockBoxFile> {
        self.files.values().find(|f| {
            f.parent_id == parent_id
                && exclude_id != Some(f.id.as_str())
                && f.name.eq_ignore_ascii_case(name)
        })
    }

    fn folder_has_any_children(&self, folder_id: &str) -> bool {
        self.files.values().any(|f| f.parent_id == folder_id)
            || self
                .folders
                .values()
                .any(|d| d.parent_id.as_deref() == Some(folder_id))
    }

    fn delete_folder_recursive(&mut self, root_fid: &str) -> bool {
        if !self.folders.contains_key(root_fid) {
            return false;
        }
        let mut to_remove_dirs = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(root_fid.to_string());
        while let Some(cur) = queue.pop_front() {
            if !to_remove_dirs.insert(cur.clone()) {
                continue;
            }
            for child in self.folders.values() {
                if child.parent_id.as_deref() == Some(cur.as_str()) {
                    queue.push_back(child.id.clone());
                }
            }
        }
        self.folders.retain(|id, _| !to_remove_dirs.contains(id));
        self.files
            .retain(|_, f| !to_remove_dirs.contains(&f.parent_id));
        true
    }

    fn read_namemap_in_folder(&self, folder_id: &str) -> Option<BackupNameMapManifest> {
        let raw = self.read_raw_file_in_folder(folder_id, BACKUP_NAMEMAP_FILENAME)?;
        Some(BackupNameMapManifest::parse_bytes(&raw).expect("valid sidecar manifest JSON"))
    }

    fn read_raw_file_in_folder(&self, folder_id: &str, name: &str) -> Option<Vec<u8>> {
        self.files
            .values()
            .find(|f| f.parent_id == folder_id && f.name == name)
            .map(|f| f.bytes.as_ref().clone())
    }

    #[cfg(not(windows))]
    fn active_file_names_in_folder(&self, folder_id: &str) -> BTreeSet<String> {
        self.files
            .values()
            .filter(|f| f.parent_id == folder_id)
            .map(|f| f.name.clone())
            .collect()
    }

    #[cfg(not(windows))]
    fn active_folder_names_in_folder(&self, folder_id: &str) -> BTreeSet<String> {
        self.folders
            .values()
            .filter(|f| f.parent_id.as_deref() == Some(folder_id))
            .map(|f| f.name.clone())
            .collect()
    }

    #[cfg(not(windows))]
    fn upload_count_for_name(&self, name: &str) -> usize {
        self.upload_counts_by_name.get(name).copied().unwrap_or(0)
    }

    fn record_successful_upload(&mut self, name: &str) {
        *self
            .upload_counts_by_name
            .entry(name.to_string())
            .or_insert(0) += 1;
    }

    fn payload_triggers_waf(&self, bytes: &[u8]) -> bool {
        self.waf_blocked_payload_substrings.iter().any(|needle| {
            !needle.is_empty() && bytes.windows(needle.len()).any(|w| w == needle.as_slice())
        })
    }

    fn reject_if_invalid_box_name(&mut self, name: &str) -> Option<ResponseTemplate> {
        if self.server_invalid_names.contains(name) {
            self.invalid_box_name_api_hits += 1;
            self.op_log
                .push(format!("REJECT_400_SERVER_INVALID_NAME:{name:?}"));
            return Some(ResponseTemplate::new(400).set_body_json(json!({
                "type": "error",
                "status": 400,
                "code": "item_name_invalid",
                "message": "Simulated Box server-side invalid item name"
            })));
        }
        if let Err(reason) = validate_box_item_name(name) {
            self.invalid_box_name_api_hits += 1;
            self.op_log
                .push(format!("REJECT_400_INVALID_NAME:{name:?}:{reason}"));
            return Some(ResponseTemplate::new(400).set_body_json(json!({
                "type": "error",
                "status": 400,
                "code": "item_name_invalid",
                "message": format!("Invalid Box item name: {reason}")
            })));
        }
        None
    }
}

struct SafeNameMapBoxResponder {
    state: Arc<Mutex<SafeNameMapBoxState>>,
    server_uri: String,
}

impl SafeNameMapBoxResponder {
    fn new(state: Arc<Mutex<SafeNameMapBoxState>>, server_uri: String) -> Self {
        Self { state, server_uri }
    }
}

impl Respond for SafeNameMapBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let path = req.url.path().to_string();

        {
            let mut st = self.state.lock().unwrap();
            st.total_requests += 1;
        }

        // GET /2.0/users/me
        if method == "GET" && path == "/2.0/users/me" {
            let st = self.state.lock().unwrap();
            return ResponseTemplate::new(200).set_body_json(json!({
                "id": "namemap-stress-user",
                "name": "Stress User",
                "login": "stress@example.test",
                "max_upload_size": st.account_max_upload_size,
                "space_amount": 10_995_116_277_760_u64,
                "space_used": 1024_u64,
            }));
        }

        // Folder items listing: GET /2.0/folders/{id}/items
        if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
            let folder_id = path
                .trim_start_matches("/2.0/folders/")
                .trim_end_matches("/items");
            let mut st = self.state.lock().unwrap();
            st.folder_list_calls.push(folder_id.to_string());
            if !st.folders.contains_key(folder_id) {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Folder not found"
                }));
            }
            let mut all_entries: Vec<Value> = Vec::new();
            let mut child_dirs: Vec<&MockBoxFolder> = st
                .folders
                .values()
                .filter(|f| f.parent_id.as_deref() == Some(folder_id))
                .collect();
            child_dirs.sort_by(|a, b| a.name.cmp(&b.name));
            for f in child_dirs {
                all_entries.push(st.folder_json(f));
            }
            let mut child_files: Vec<&MockBoxFile> = st
                .files
                .values()
                .filter(|f| f.parent_id == folder_id)
                .collect();
            child_files.sort_by(|a, b| a.name.cmp(&b.name));
            for f in child_files {
                all_entries.push(st.file_json(f));
            }

            let mut offset = 0usize;
            let mut limit = 1000usize;
            for (k, v) in req.url.query_pairs() {
                if k == "offset" {
                    if let Ok(parsed) = v.parse::<usize>() {
                        offset = parsed;
                    }
                } else if k == "limit" {
                    if let Ok(parsed) = v.parse::<usize>() {
                        limit = parsed.max(1);
                    }
                }
            }
            let total_count = all_entries.len();
            let page: Vec<Value> = all_entries.into_iter().skip(offset).take(limit).collect();
            return ResponseTemplate::new(200).set_body_json(json!({
                "entries": page,
                "total_count": total_count,
                "limit": limit,
                "offset": offset,
            }));
        }

        // Create folder: POST /2.0/folders
        if method == "POST" && path == "/2.0/folders" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let name = body["name"].as_str().unwrap_or_default().to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap_or("0").to_string();
            let mut st = self.state.lock().unwrap();
            if is_reserved_namemap_filename(&name) {
                st.namemap_api_hits += 1;
                if st.inject_500_on_namemap_writes_or_deletes {
                    st.op_log
                        .push(format!("INJECT_500_NAMEMAP_POST_FILE:parent={parent_id}"));
                    return ResponseTemplate::new(500).set_body_json(json!({
                        "type": "error", "status": 500, "code": "internal_server_error",
                        "message": "Simulated crash while creating name-map sidecar"
                    }));
                }
            }
            if let Some(err_resp) = st.reject_if_invalid_box_name(&name) {
                return err_resp;
            }
            if !st.folders.contains_key(&parent_id) {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Parent missing"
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
            let id = st.alloc_id("dir");
            let folder = MockBoxFolder {
                id: id.clone(),
                name: name.clone(),
                parent_id: Some(parent_id.clone()),
                etag: 1,
            };
            st.folders.insert(id.clone(), folder.clone());
            st.folder_create_calls
                .push((parent_id.clone(), name.clone()));
            st.op_log
                .push(format!("POST_FOLDER:{name}:parent={parent_id}:id={id}"));
            return ResponseTemplate::new(201).set_body_json(st.folder_json(&folder));
        }

        // Folder metadata / move / delete: /2.0/folders/{id}
        if path.starts_with("/2.0/folders/") && !path.ends_with("/items") {
            let fid = path.trim_start_matches("/2.0/folders/");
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
                    if let Some(err_resp) = st.reject_if_invalid_box_name(&new_name) {
                        return err_resp;
                    }
                    let new_parent = body["parent"]["id"]
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| f.parent_id.clone())
                        .unwrap_or_else(|| "0".to_string());
                    if !st.folders.contains_key(&new_parent) {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "type": "error", "status": 404, "code": "not_found", "message": "Parent missing"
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
                    if let Some(existing) = st.find_child_file_ci(&new_parent, &new_name, None) {
                        return ResponseTemplate::new(409).set_body_json(json!({
                            "type": "error",
                            "status": 409,
                            "code": "item_name_in_use",
                            "message": "Target name collides with existing file",
                            "context_info": {
                                "conflicts": [{ "id": existing.id, "type": "file", "name": existing.name }]
                            }
                        }));
                    }
                    f.name = new_name.clone();
                    f.parent_id = Some(new_parent.clone());
                    f.etag += 1;
                    st.folders.insert(fid.to_string(), f.clone());
                    st.folder_rename_calls
                        .push((fid.to_string(), new_name.clone()));
                    st.op_log.push(format!(
                        "PUT_FOLDER:{fid}:name={new_name}:parent={new_parent}"
                    ));
                    return ResponseTemplate::new(200).set_body_json(st.folder_json(&f));
                }
                "DELETE" => {
                    let recursive = req
                        .url
                        .query_pairs()
                        .any(|(k, v)| k == "recursive" && v == "true");
                    if !st.folders.contains_key(fid) {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "type": "error", "status": 404, "code": "not_found", "message": "Not Found"
                        }));
                    }
                    if !recursive && st.folder_has_any_children(fid) {
                        st.op_log.push(format!("DELETE_FOLDER_400_NOT_EMPTY:{fid}"));
                        return ResponseTemplate::new(400).set_body_json(json!({
                            "type": "error",
                            "status": 400,
                            "code": "folder_not_empty",
                            "message": "Folder is not empty"
                        }));
                    }
                    let name = st
                        .folders
                        .get(fid)
                        .map(|f| f.name.clone())
                        .unwrap_or_default();
                    if st.delete_folder_recursive(fid) {
                        st.folder_delete_calls
                            .push((fid.to_string(), name.clone(), recursive));
                        st.op_log.push(format!(
                            "DELETE_FOLDER:{fid}:name={name}:recursive={recursive}"
                        ));
                        return ResponseTemplate::new(204);
                    }
                    return ResponseTemplate::new(404).set_body_json(json!({
                        "type": "error", "status": 404, "code": "not_found", "message": "Not Found"
                    }));
                }
                _ => {}
            }
        }

        // Download file content: GET /2.0/files/{id}/content
        if method == "GET" && path.starts_with("/2.0/files/") && path.ends_with("/content") {
            let fid = path
                .trim_start_matches("/2.0/files/")
                .trim_end_matches("/content");
            let mut st = self.state.lock().unwrap();
            let Some(item) = st.files.get(fid).cloned() else {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "File missing"
                }));
            };
            if is_reserved_namemap_filename(&item.name) {
                st.namemap_api_hits += 1;
            }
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
                            format!("bytes {start}-{clamped_end}/{}", item.bytes.len()).as_str(),
                        )
                        .set_body_bytes(slice);
                }
            }
            return ResponseTemplate::new(200).set_body_bytes(item.bytes.as_ref().clone());
        }

        // File metadata / move / delete: /2.0/files/{id}
        if path.starts_with("/2.0/files/") && !path.ends_with("/content") {
            let fid = path.trim_start_matches("/2.0/files/");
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
                    if is_reserved_namemap_filename(&new_name) {
                        st.namemap_api_hits += 1;
                    }
                    if let Some(err_resp) = st.reject_if_invalid_box_name(&new_name) {
                        return err_resp;
                    }
                    let new_parent = body["parent"]["id"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| f.parent_id.clone());
                    if !st.folders.contains_key(&new_parent) {
                        return ResponseTemplate::new(404);
                    }
                    if let Some(existing) = st.find_child_file_ci(&new_parent, &new_name, Some(fid))
                    {
                        return ResponseTemplate::new(409).set_body_json(json!({
                            "type": "error",
                            "status": 409,
                            "code": "item_name_in_use",
                            "message": "Target file name already exists",
                            "context_info": {
                                "conflicts": [{ "id": existing.id, "type": "file", "name": existing.name }]
                            }
                        }));
                    }
                    if let Some(existing) = st.find_child_folder_ci(&new_parent, &new_name, None) {
                        return ResponseTemplate::new(409).set_body_json(json!({
                            "type": "error",
                            "status": 409,
                            "code": "item_name_in_use",
                            "message": "Target name collides with existing folder",
                            "context_info": {
                                "conflicts": [{ "id": existing.id, "type": "folder", "name": existing.name }]
                            }
                        }));
                    }
                    f.name = new_name.clone();
                    f.parent_id = new_parent.clone();
                    f.etag += 1;
                    st.files.insert(fid.to_string(), f.clone());
                    st.file_rename_calls
                        .push((fid.to_string(), new_name.clone()));
                    st.op_log.push(format!(
                        "PUT_FILE:{fid}:name={new_name}:parent={new_parent}"
                    ));
                    return ResponseTemplate::new(200).set_body_json(st.file_json(&f));
                }
                "DELETE" => {
                    if st.inject_500_on_namemap_writes_or_deletes
                        && st
                            .files
                            .get(fid)
                            .is_some_and(|f| is_reserved_namemap_filename(&f.name))
                    {
                        st.namemap_api_hits += 1;
                        st.op_log.push(format!("INJECT_500_NAMEMAP_DELETE:{fid}"));
                        return ResponseTemplate::new(500).set_body_json(json!({
                            "type": "error", "status": 500, "code": "internal_server_error",
                            "message": "Simulated crash while deleting name-map sidecar"
                        }));
                    }
                    if let Some(removed) = st.files.remove(fid) {
                        if is_reserved_namemap_filename(&removed.name) {
                            st.namemap_api_hits += 1;
                        }
                        st.file_delete_calls
                            .push((fid.to_string(), removed.name.clone()));
                        st.op_log
                            .push(format!("DELETE_FILE:{fid}:name={}", removed.name));
                        return ResponseTemplate::new(204);
                    }
                    return ResponseTemplate::new(404);
                }
                _ => {}
            }
        }

        // Single-shot upload new file: POST /api/2.0/files/content
        if method == "POST" && path == "/api/2.0/files/content" {
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let name = attrs["name"].as_str().unwrap_or_default().to_string();
            let parent_id = attrs["parent"]["id"].as_str().unwrap_or("0").to_string();
            let mut st = self.state.lock().unwrap();
            if is_reserved_namemap_filename(&name) {
                st.namemap_api_hits += 1;
                if st.inject_500_on_namemap_writes_or_deletes {
                    st.op_log
                        .push(format!("INJECT_500_NAMEMAP_POST_FILE:parent={parent_id}"));
                    return ResponseTemplate::new(500).set_body_json(json!({
                        "type": "error", "status": 500, "code": "internal_server_error",
                        "message": "Simulated crash while creating name-map sidecar"
                    }));
                }
            }
            if st.waf_blocked_names.contains(&name) || st.payload_triggers_waf(&bytes) {
                st.op_log
                    .push(format!("WAF_403_POST_FILE:{name}:parent={parent_id}"));
                return waf_403_html_response();
            }
            if let Some(err_resp) = st.reject_if_invalid_box_name(&name) {
                return err_resp;
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if (bytes.len() as u64) > limit {
                    return ResponseTemplate::new(413).set_body_json(json!({
                        "type": "error",
                        "status": 413,
                        "code": "file_size_limit_exceeded",
                        "message": "File size exceeds folder owner's upload size limit"
                    }));
                }
            }
            if !st.folders.contains_key(&parent_id) {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Parent missing"
                }));
            }
            if let Some(existing) = st.find_child_file_ci(&parent_id, &name, None).cloned() {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "File already exists",
                    "context_info": {
                        "conflicts": [{ "id": existing.id, "type": "file", "name": existing.name }]
                    }
                }));
            }
            if let Some(existing) = st.find_child_folder_ci(&parent_id, &name, None).cloned() {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Folder already exists with same name",
                    "context_info": {
                        "conflicts": [{ "id": existing.id, "type": "folder", "name": existing.name }]
                    }
                }));
            }
            let id = st.alloc_id("file");
            let len = bytes.len();
            let sha1 = sha1_hex(&bytes);
            let f = MockBoxFile {
                id: id.clone(),
                name: name.clone(),
                parent_id: parent_id.clone(),
                bytes: Arc::new(bytes),
                sha1,
                etag: 1,
            };
            st.files.insert(id.clone(), f.clone());
            st.record_successful_upload(&name);
            st.op_log.push(format!(
                "POST_FILE:{name}:parent={parent_id}:id={id}:size={len}"
            ));
            return ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [st.file_json(&f)]
            }));
        }

        // Single-shot upload new version: POST /api/2.0/files/{id}/content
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
            let req_name = attrs["name"].as_str().unwrap_or_default().to_string();
            let mut st = self.state.lock().unwrap();
            let Some(mut f) = st.files.get(fid).cloned() else {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "File missing"
                }));
            };
            let effective_name = if req_name.is_empty() {
                f.name.clone()
            } else {
                req_name
            };
            if is_reserved_namemap_filename(&effective_name) {
                st.namemap_api_hits += 1;
                if st.inject_500_on_namemap_writes_or_deletes {
                    st.op_log
                        .push(format!("INJECT_500_NAMEMAP_POST_VERSION:id={fid}"));
                    return ResponseTemplate::new(500).set_body_json(json!({
                        "type": "error", "status": 500, "code": "internal_server_error",
                        "message": "Simulated crash while updating name-map sidecar"
                    }));
                }
            }
            if st.waf_blocked_names.contains(&effective_name) || st.payload_triggers_waf(&bytes) {
                st.op_log
                    .push(format!("WAF_403_POST_VERSION:{effective_name}:id={fid}"));
                return waf_403_html_response();
            }
            if let Some(err_resp) = st.reject_if_invalid_box_name(&effective_name) {
                return err_resp;
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if (bytes.len() as u64) > limit {
                    return ResponseTemplate::new(413).set_body_json(json!({
                        "type": "error",
                        "status": 413,
                        "code": "file_size_limit_exceeded",
                        "message": "File size exceeds folder owner's upload size limit"
                    }));
                }
            }
            let len = bytes.len();
            f.name = effective_name.clone();
            f.sha1 = sha1_hex(&bytes);
            f.bytes = Arc::new(bytes);
            f.etag += 1;
            let parent_id = f.parent_id.clone();
            st.files.insert(fid.to_string(), f.clone());
            st.record_successful_upload(&effective_name);
            st.op_log.push(format!(
                "POST_VERSION:{effective_name}:parent={parent_id}:id={fid}:size={len}"
            ));
            return ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [st.file_json(&f)]
            }));
        }

        // Create chunked upload session (new file): POST /api/2.0/files/upload_sessions
        if method == "POST" && path == "/api/2.0/files/upload_sessions" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let folder_id = body["folder_id"].as_str().unwrap_or("0").to_string();
            let file_name = body["file_name"].as_str().unwrap_or_default().to_string();
            let file_size = body["file_size"].as_u64().unwrap_or(0);
            let mut st = self.state.lock().unwrap();
            if is_reserved_namemap_filename(&file_name) {
                st.namemap_api_hits += 1;
            }
            if st.waf_blocked_names.contains(&file_name) {
                return waf_403_html_response();
            }
            if let Some(err_resp) = st.reject_if_invalid_box_name(&file_name) {
                return err_resp;
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if file_size > limit {
                    return ResponseTemplate::new(413).set_body_json(json!({
                        "type": "error",
                        "status": 413,
                        "code": "file_size_limit_exceeded",
                        "message": "File size exceeds folder owner's upload size limit"
                    }));
                }
            }
            if !st.folders.contains_key(&folder_id) {
                return ResponseTemplate::new(404);
            }
            if let Some(existing) = st.find_child_file_ci(&folder_id, &file_name, None).cloned() {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "File already exists",
                    "context_info": {
                        "conflicts": [{ "id": existing.id, "type": "file", "name": existing.name }]
                    }
                }));
            }
            let sid = st.alloc_id("sess");
            let part_size = st.chunk_session_part_size.max(16 * KIB);
            let total_parts = file_size.div_ceil(part_size).max(1);
            st.sessions.insert(
                sid.clone(),
                MockUploadSession {
                    id: sid.clone(),
                    folder_id,
                    existing_file_id: None,
                    file_name,
                    file_size,
                    parts: BTreeMap::new(),
                },
            );
            let base = format!("{}/api/2.0/files/upload_sessions/{sid}", self.server_uri);
            return ResponseTemplate::new(201).set_body_json(json!({
                "id": sid,
                "part_size": part_size,
                "total_parts": total_parts,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": base,
                    "commit": format!("{base}/commit"),
                    "abort": base,
                    "list_parts": format!("{base}/parts"),
                }
            }));
        }

        // Create chunked upload session (new file version): POST /api/2.0/files/{id}/upload_sessions
        if method == "POST"
            && path.starts_with("/api/2.0/files/")
            && path.ends_with("/upload_sessions")
            && !path.starts_with("/api/2.0/files/upload_sessions")
        {
            let fid = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/upload_sessions");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let file_size = body["file_size"].as_u64().unwrap_or(0);
            let req_name = body["file_name"].as_str().map(str::to_string);
            let mut st = self.state.lock().unwrap();
            let Some(existing) = st.files.get(fid).cloned() else {
                return ResponseTemplate::new(404);
            };
            let file_name = req_name.unwrap_or_else(|| existing.name.clone());
            if let Some(err_resp) = st.reject_if_invalid_box_name(&file_name) {
                return err_resp;
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if file_size > limit {
                    return ResponseTemplate::new(413).set_body_json(json!({
                        "type": "error",
                        "status": 413,
                        "code": "file_size_limit_exceeded",
                        "message": "File size exceeds folder owner's upload size limit"
                    }));
                }
            }
            let sid = st.alloc_id("sess");
            let part_size = st.chunk_session_part_size.max(16 * KIB);
            let total_parts = file_size.div_ceil(part_size).max(1);
            st.sessions.insert(
                sid.clone(),
                MockUploadSession {
                    id: sid.clone(),
                    folder_id: existing.parent_id.clone(),
                    existing_file_id: Some(fid.to_string()),
                    file_name,
                    file_size,
                    parts: BTreeMap::new(),
                },
            );
            let base = format!("{}/api/2.0/files/upload_sessions/{sid}", self.server_uri);
            return ResponseTemplate::new(201).set_body_json(json!({
                "id": sid,
                "part_size": part_size,
                "total_parts": total_parts,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": base,
                    "commit": format!("{base}/commit"),
                    "abort": base,
                    "list_parts": format!("{base}/parts"),
                }
            }));
        }

        // Chunked upload session operations: /api/2.0/files/upload_sessions/{sid}[/parts|/commit]
        if let Some(rest) = path.strip_prefix("/api/2.0/files/upload_sessions/") {
            if let Some(sid) = rest.strip_suffix("/parts") {
                if method == "GET" {
                    let st = self.state.lock().unwrap();
                    let Some(sess) = st.sessions.get(sid) else {
                        return ResponseTemplate::new(404);
                    };
                    let entries: Vec<Value> = sess
                        .parts
                        .iter()
                        .map(|(&offset, (pid, bytes, sha))| {
                            json!({
                                "part_id": pid,
                                "offset": offset,
                                "size": bytes.len(),
                                "sha1": sha,
                            })
                        })
                        .collect();
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "entries": entries,
                        "offset": 0,
                        "total_count": entries.len(),
                    }));
                }
            } else if let Some(sid) = rest.strip_suffix("/commit") {
                if method == "POST" {
                    let mut st = self.state.lock().unwrap();
                    let Some(sess) = st.sessions.remove(sid) else {
                        return ResponseTemplate::new(404);
                    };
                    let mut assembled = Vec::with_capacity(sess.file_size as usize);
                    for (_, (_, chunk, _)) in sess.parts {
                        assembled.extend_from_slice(&chunk);
                    }
                    if assembled.len() as u64 != sess.file_size {
                        return ResponseTemplate::new(400).set_body_json(json!({
                            "type": "error", "status": 400, "code": "invalid_part_size",
                            "message": format!("expected {} bytes, got {}", sess.file_size, assembled.len())
                        }));
                    }
                    let sha1 = sha1_hex(&assembled);
                    let len = assembled.len();
                    let file_entry = if let Some(existing_id) = sess.existing_file_id {
                        let Some(mut f) = st.files.get(&existing_id).cloned() else {
                            return ResponseTemplate::new(404);
                        };
                        f.name = sess.file_name.clone();
                        f.bytes = Arc::new(assembled);
                        f.sha1 = sha1;
                        f.etag += 1;
                        st.files.insert(existing_id.clone(), f.clone());
                        st.record_successful_upload(&f.name);
                        st.op_log.push(format!(
                            "COMMIT_VERSION_SESSION:{}:parent={}:id={existing_id}:size={len}",
                            f.name, f.parent_id
                        ));
                        st.file_json(&f)
                    } else {
                        let id = st.alloc_id("file");
                        let f = MockBoxFile {
                            id: id.clone(),
                            name: sess.file_name.clone(),
                            parent_id: sess.folder_id.clone(),
                            bytes: Arc::new(assembled),
                            sha1,
                            etag: 1,
                        };
                        st.files.insert(id.clone(), f.clone());
                        st.record_successful_upload(&f.name);
                        st.op_log.push(format!(
                            "COMMIT_SESSION:{}:parent={}:id={id}:size={len}",
                            f.name, f.parent_id
                        ));
                        st.file_json(&f)
                    };
                    return ResponseTemplate::new(201).set_body_json(json!({
                        "total_count": 1,
                        "entries": [file_entry]
                    }));
                }
            } else {
                let sid = rest;
                if method == "PUT" {
                    let Some((offset, size, _total)) = parse_content_range(req) else {
                        return ResponseTemplate::new(400);
                    };
                    let mut st = self.state.lock().unwrap();
                    let Some(sess) = st.sessions.get_mut(sid) else {
                        return ResponseTemplate::new(404);
                    };
                    let bytes = req.body.clone();
                    if bytes.len() as u64 != size {
                        return ResponseTemplate::new(400);
                    }
                    let sha = sha1_hex(&bytes);
                    let pid = format!("P-{}-{offset}", sess.id);
                    sess.parts.insert(offset, (pid.clone(), bytes, sha.clone()));
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "part": {
                            "part_id": pid,
                            "offset": offset,
                            "size": size,
                            "sha1": sha,
                        }
                    }));
                } else if method == "DELETE" {
                    let mut st = self.state.lock().unwrap();
                    st.sessions.remove(sid);
                    return ResponseTemplate::new(204);
                }
            }
        }

        ResponseTemplate::new(404).set_body_json(json!({
            "type": "error", "status": 404, "code": "not_found",
            "message": format!("unhandled {method} {path}")
        }))
    }
}

fn make_api_client(server_uri: &str, max_retries: usize) -> BoxApiClient {
    BoxApiClient::new(
        Arc::new(StaticNameMapAuth),
        BoxApiConfig {
            api_base_url: server_uri.to_string(),
            upload_base_url: server_uri.to_string(),
            max_retries,
            base_retry_delay: Duration::from_millis(2),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap()
}

struct NameMapStressHarness {
    _server: MockServer,
    server_uri: String,
    state: Arc<Mutex<SafeNameMapBoxState>>,
    store: Arc<StateStore>,
    root: SyncRoot,
    sync_dir: PathBuf,
    engine: SyncEngine,
    mount_table: MountTable,
}

async fn setup_namemap_harness(
    tmp: &TempDir,
    account_cap: Option<u64>,
    enforced_cap: Option<u64>,
    chunked_threshold_bytes: u64,
) -> NameMapStressHarness {
    let server = MockServer::start().await;
    let server_uri = server.uri();
    let state = Arc::new(Mutex::new(SafeNameMapBoxState::new(
        "0",
        account_cap,
        enforced_cap,
    )));
    Mock::given(any())
        .respond_with(SafeNameMapBoxResponder::new(
            Arc::clone(&state),
            server_uri.clone(),
        ))
        .mount(&server)
        .await;

    let db_path = tmp.path().join("state.sqlite");
    let store = Arc::new(StateStore::open(&db_path).unwrap());
    let sync_dir = tmp.path().join("BackupRoot");
    fs::create_dir_all(&sync_dir).unwrap();
    let mount_table = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let root = initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "BackupRoot",
        SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();

    let client = make_api_client(&server_uri, 0);
    if account_cap.is_some() {
        let fetched = client.get_current_user_limits().await.unwrap();
        assert_eq!(fetched.max_upload_size_bytes, account_cap);
        assert_eq!(client.cached_max_upload_size_bytes(), account_cap);
    }

    let policy = ReconcilePolicy {
        hostname: "namemap-stress-host".to_string(),
        today: Some(NaiveDate::from_ymd_opt(2026, 12, 22).unwrap()),
        ..ReconcilePolicy::default()
    };
    let executor = TwoLaneExecutor::new(QueueConfig {
        fast_lane_workers: 4,
        heavy_lane_workers: 2,
        heavy_threshold_bytes: chunked_threshold_bytes,
    });
    let transfer_config = TransferConfig {
        chunked_threshold_bytes,
        part_upload_concurrency: 1,
        hash_buffer_bytes: 64 * KIB as usize,
        enable_delta_plan: false,
    };
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        executor,
        transfer_config,
        policy,
    )
    .with_mount_table(mount_table.clone());

    NameMapStressHarness {
        _server: server,
        server_uri,
        state,
        store,
        root,
        sync_dir,
        engine,
        mount_table,
    }
}

/// 1. Trailing-space folder (`"Image Series Stitched "`) with 207 clean children:
///    - Exactly one `.openboxsync-namemap.json` in the parent folder; none inside the mapped folder.
///    - All 207 child rows have `remote_name == None` in SQLite.
///    - Steady-state second backup scan makes 0 Box API calls.
///    - SQLite-free `execute_verified_restore` (`--verify-only`, `--prefix`, and full restore)
///      reconstructs the exact trailing-space folder and all 207 files byte-for-byte.
#[cfg(not(windows))]
#[tokio::test]
async fn test_trailing_space_folder_207_children_steady_state_and_restore() {
    const CHILD_COUNT: usize = 207;
    const DIR_NAME: &str = "Image Series Stitched ";

    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();

    let stitched_dir = h.sync_dir.join(DIR_NAME);
    fs::create_dir_all(&stitched_dir).unwrap();
    let mut expected_payloads: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for i in 1..=CHILD_COUNT {
        let fname = format!("tile_{i:04}.tif");
        let payload = deterministic_bytes(512 + (i % 73) * 11, 10_000 + i as u64);
        fs::write(stitched_dir.join(&fname), &payload).unwrap();
        expected_payloads.insert(fname, payload);
    }

    // Pass 1: Initial full backup under SafeMap.
    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep1,
            SyncRunReport::Completed {
                uploads: CHILD_COUNT,
                uploads_rejected: 0,
                case_collisions_skipped: 0,
                ..
            }
        ),
        "unexpected Pass 1 report: {rep1:?}"
    );

    // Verify SQLite metadata: only the trailing-space folder carries `remote_name`;
    // all 207 clean child files have `remote_name == None`.
    let stitched_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, DIR_NAME)
        .unwrap()
        .expect("trailing-space folder must be tracked");
    assert_eq!(stitched_row.name, DIR_NAME);
    let mapped_dir_name = stitched_row
        .remote_name
        .clone()
        .expect("trailing-space folder must store mapped remote_name");
    assert!(validate_box_item_name(&mapped_dir_name).is_ok());
    assert!(validate_windows_component_name(&mapped_dir_name).is_ok());
    assert!(mapped_dir_name.contains(&format!(".obs-name-{}", sha256_name_tag(DIR_NAME))));

    let mapped_rows = h
        .store
        .list_mapped_tracked_items_in_parent(h.root.id, "0")
        .unwrap();
    assert_eq!(mapped_rows.len(), 1);
    assert_eq!(mapped_rows[0].rel_path, DIR_NAME);
    assert!(
        h.store
            .list_mapped_tracked_items_in_parent(h.root.id, &stitched_row.box_id)
            .unwrap()
            .is_empty(),
        "no child inside trailing-space folder should be mapped"
    );

    for fname in expected_payloads.keys() {
        let rel = format!("{DIR_NAME}/{fname}");
        let child_row = h
            .store
            .get_tracked_item_by_rel_path(h.root.id, &rel)
            .unwrap()
            .unwrap_or_else(|| panic!("missing tracked row for {rel}"));
        assert_eq!(
            child_row.remote_name, None,
            "clean child {rel} must have remote_name == None"
        );
    }

    // Verify Box cloud layout: exactly 1 `.openboxsync-namemap.json` in root `"0"`,
    // 0 sidecar inside `"Image Series Stitched "`, and 0 invalid-name Box API calls.
    {
        let st = h.state.lock().unwrap();
        assert_eq!(st.invalid_box_name_api_hits, 0);
        let root_map = st
            .read_namemap_in_folder("0")
            .expect("parent folder must have .openboxsync-namemap.json");
        assert_eq!(root_map.entries.len(), 1);
        let entry = root_map
            .entries
            .get(&mapped_dir_name)
            .expect("root sidecar must contain mapped trailing-space folder");
        assert_eq!(entry.original_name, DIR_NAME);
        assert_eq!(entry.item_type, ItemType::Folder);
        assert_eq!(entry.reason, NameMapReason::InvalidName);

        assert!(
            st.read_raw_file_in_folder(&stitched_row.box_id, BACKUP_NAMEMAP_FILENAME)
                .is_none(),
            "mapped folder with only clean children must NOT contain .openboxsync-namemap.json"
        );
        let box_children = st.active_file_names_in_folder(&stitched_row.box_id);
        assert_eq!(box_children.len(), CHILD_COUNT);
        for fname in expected_payloads.keys() {
            assert!(box_children.contains(fname));
        }
    }

    // Pass 2: Steady-state second backup scan MUST make 0 Box API calls!
    h.state.lock().unwrap().reset_counters();
    let rep2 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2,
            SyncRunReport::Completed {
                actions_executed: 0,
                uploads: 0,
                remote_deletes: 0,
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected steady-state report: {rep2:?}"
    );
    {
        let st = h.state.lock().unwrap();
        assert_eq!(
            st.total_requests, 0,
            "steady-state scan must make 0 Box API calls, ops: {:?}",
            st.op_log
        );
        assert_eq!(st.namemap_api_hits, 0);
    }

    // SQLite-free restore tests using an isolated fresh BoxApiClient (no StateStore).
    let restore_client = make_api_client(&h.server_uri, 0);

    // (a) `--verify-only` against the original source sync directory.
    let verify_src = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: h.sync_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: true,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 4,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(verify_src.files_discovered, CHILD_COUNT);
    assert_eq!(verify_src.files_skipped_verified, CHILD_COUNT);
    assert_eq!(verify_src.files_missing, 0);
    assert_eq!(verify_src.files_mismatched, 0);
    assert_eq!(verify_src.files_failed, 0);
    assert!(verify_src.warnings.is_empty());

    // (b) `--prefix "Image Series Stitched "` into fresh empty directory.
    let prefix_dir = tmp.path().join("restore_prefix");
    let prefix_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: prefix_dir.clone(),
            prefix: Some(DIR_NAME.to_string()),
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 4,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(prefix_rep.files_downloaded, CHILD_COUNT);
    assert_eq!(prefix_rep.files_failed, 0);
    assert!(prefix_rep.warnings.is_empty());
    assert!(!prefix_dir.join(BACKUP_NAMEMAP_FILENAME).exists());
    for (fname, expected) in &expected_payloads {
        assert_eq!(
            fs::read(prefix_dir.join(DIR_NAME).join(fname)).unwrap(),
            *expected
        );
    }

    // (c) Full SQLite-free restore into fresh empty directory + byte-for-byte check + `--verify-only`.
    let full_dir = tmp.path().join("restore_full");
    let full_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: full_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 4,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(full_rep.files_discovered, CHILD_COUNT);
    assert_eq!(full_rep.files_downloaded, CHILD_COUNT);
    assert_eq!(full_rep.files_failed, 0);
    assert!(full_rep.warnings.is_empty());
    assert!(!full_dir.join(BACKUP_NAMEMAP_FILENAME).exists());
    assert!(full_dir.join(DIR_NAME).is_dir());
    for (fname, expected) in &expected_payloads {
        assert_eq!(
            fs::read(full_dir.join(DIR_NAME).join(fname)).unwrap(),
            *expected
        );
    }

    let verify_restored = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: full_dir,
            prefix: None,
            dry_run: false,
            verify_only: true,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 4,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(verify_restored.files_skipped_verified, CHILD_COUNT);
    assert_eq!(verify_restored.files_missing, 0);
    assert_eq!(verify_restored.files_mismatched, 0);
}

/// 2. Newline PDF filename (`"An epilepsy mutation affecting channel\nexcitability.pdf"`):
///    - Box receives a safe `*.obs-name-<8hex>.pdf` name preserving `.pdf` extension.
///    - Parent has `.openboxsync-namemap.json`; zero `invalid_name` rejections.
///    - SQLite-free restore + `--verify-only` restores exact newline filename and SHA-1.
#[cfg(not(windows))]
#[tokio::test]
async fn test_newline_pdf_filename_safe_map_backup_and_verified_restore() {
    const PDF_NAME: &str = "An epilepsy mutation affecting channel\nexcitability.pdf";

    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();

    let mut pdf_bytes = b"%PDF-1.7\n%SafeNameMap test payload\n".to_vec();
    pdf_bytes.extend_from_slice(&deterministic_bytes(16 * KIB as usize, 20_002));
    let expected_sha1 = sha1_hex(&pdf_bytes);
    fs::write(h.sync_dir.join(PDF_NAME), &pdf_bytes).unwrap();

    let rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep,
            SyncRunReport::Completed {
                uploads: 1,
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected report: {rep:?}"
    );
    assert!(h
        .store
        .list_rejected_uploads_for_root(h.root.id)
        .unwrap()
        .is_empty());

    let tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, PDF_NAME)
        .unwrap()
        .expect("newline PDF must be tracked");
    assert_eq!(tracked.name, PDF_NAME);
    let box_name = tracked
        .remote_name
        .clone()
        .expect("newline PDF must carry mapped remote_name");
    let expected_tag = sha256_name_tag(PDF_NAME);
    assert!(
        box_name.ends_with(&format!(".obs-name-{expected_tag}.pdf")),
        "expected *.obs-name-{expected_tag}.pdf, got {box_name}"
    );
    assert!(!box_name.contains('\n'));
    assert!(validate_box_item_name(&box_name).is_ok());
    assert!(validate_windows_component_name(&box_name).is_ok());

    {
        let st = h.state.lock().unwrap();
        assert_eq!(st.invalid_box_name_api_hits, 0);
        let root_map = st
            .read_namemap_in_folder("0")
            .expect("parent folder must contain .openboxsync-namemap.json");
        assert_eq!(root_map.entries.len(), 1);
        let entry = root_map
            .entries
            .get(&box_name)
            .expect("sidecar must map safe Box PDF name");
        assert_eq!(entry.original_name, PDF_NAME);
        assert_eq!(entry.item_type, ItemType::File);
        assert_eq!(entry.reason, NameMapReason::InvalidName);
        assert_eq!(entry.sha256_tag, expected_tag);
        assert_eq!(
            st.read_raw_file_in_folder("0", &box_name).as_deref(),
            Some(pdf_bytes.as_slice())
        );
    }

    // Steady-state rescan makes 0 Box API calls.
    h.state.lock().unwrap().reset_counters();
    let rep_steady = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_steady,
        SyncRunReport::Completed {
            actions_executed: 0,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(h.state.lock().unwrap().total_requests, 0);

    // SQLite-free full restore + `--verify-only`.
    let restore_client = make_api_client(&h.server_uri, 0);
    let restore_dir = tmp.path().join("pdf_restore");
    let restore_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(restore_rep.files_downloaded, 1);
    assert_eq!(restore_rep.files_failed, 0);
    assert!(restore_rep.warnings.is_empty());
    assert!(!restore_dir.join(BACKUP_NAMEMAP_FILENAME).exists());

    let restored_bytes = fs::read(restore_dir.join(PDF_NAME)).unwrap();
    assert_eq!(restored_bytes, pdf_bytes);
    assert_eq!(sha1_hex(&restored_bytes), expected_sha1);

    for audit_dir in [&restore_dir, &h.sync_dir] {
        let audit = execute_verified_restore(
            &restore_client,
            &RestoreOptions {
                box_folder_id: "0".to_string(),
                target_dir: audit_dir.clone(),
                prefix: None,
                dry_run: false,
                verify_only: true,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(audit.files_skipped_verified, 1);
        assert_eq!(audit.files_missing, 0);
        assert_eq!(audit.files_mismatched, 0);
    }
}

/// 3. Mixed-case sibling folders (`"svd_v11_V1"` + `"svd_v11_v1"`) & winner-deletion stability:
///    - Under `Skip`: `"svd_v11_V1"` syncs cleanly; `"svd_v11_v1"` is recorded as `CaseCollision`.
///    - Toggle `Skip -> SafeMap`: `"svd_v11_V1"` gets 0 re-uploads; `"svd_v11_v1"` and children
///      upload under mapped folder name + parent `.openboxsync-namemap.json`.
///    - Delete clean winner `"svd_v11_V1"` locally and resync: `"svd_v11_V1"` is deleted on Box,
///      while `"svd_v11_v1"` keeps its exact `box_id` and `remote_name` with 0 re-uploads and 0 renames.
///    - SQLite-free restore reconstructs `"svd_v11_v1"` cleanly.
#[cfg(not(windows))]
#[tokio::test]
async fn test_mixed_case_sibling_folders_skip_to_safemap_and_winner_deletion_stability() {
    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorWithLimit(50))
        .unwrap();

    // Create `"svd_v11_V1"` first with a deterministic timestamp lead so it wins under Skip.
    let winner_dir = h.sync_dir.join("svd_v11_V1");
    let winner_bytes = deterministic_bytes(4096, 30_001);
    fs::create_dir_all(&winner_dir).unwrap();
    fs::write(winner_dir.join("matrix_v1.bin"), &winner_bytes).unwrap();
    std::thread::sleep(Duration::from_millis(25));

    let loser_dir = h.sync_dir.join("svd_v11_v1");
    let loser_a = deterministic_bytes(3072, 30_002);
    let loser_b = deterministic_bytes(5120, 30_003);
    fs::create_dir_all(&loser_dir).unwrap();
    fs::write(loser_dir.join("alpha.bin"), &loser_a).unwrap();
    fs::write(loser_dir.join("beta.bin"), &loser_b).unwrap();

    // Pass 1 (Skip): `"svd_v11_V1"` syncs cleanly; `"svd_v11_v1"` records CaseCollision.
    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep1,
            SyncRunReport::Completed {
                uploads: 1,
                case_collisions_skipped: 1,
                ..
            }
        ),
        "unexpected Skip pass report: {rep1:?}"
    );
    let winner_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "svd_v11_V1")
        .unwrap()
        .expect("svd_v11_V1 must be tracked cleanly");
    assert_eq!(winner_row.remote_name, None);
    let winner_file_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "svd_v11_V1/matrix_v1.bin")
        .unwrap()
        .unwrap();
    assert_eq!(winner_file_row.remote_name, None);

    let collision_rej = h
        .store
        .get_rejected_upload(h.root.id, "svd_v11_v1")
        .unwrap()
        .expect("svd_v11_v1 must be recorded in rejected_uploads under Skip");
    assert_eq!(collision_rej.reason, UploadRejectionReason::CaseCollision);
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "svd_v11_v1")
        .unwrap()
        .is_none());

    // Pass 2: Toggle Skip -> SafeMap and clear CaseCollision rejections.
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    let cleared = h
        .store
        .delete_rejected_uploads_by_reason(h.root.id, UploadRejectionReason::CaseCollision)
        .unwrap();
    assert_eq!(cleared, vec!["svd_v11_v1".to_string()]);
    h.state.lock().unwrap().reset_counters();

    let rep2 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2,
            SyncRunReport::Completed {
                uploads: 2,
                uploads_rejected: 0,
                case_collisions_skipped: 0,
                ..
            }
        ),
        "unexpected SafeMap pass report: {rep2:?}"
    );

    // Winner received 0 re-uploads / 0 re-creates; loser uploaded under mapped folder name.
    let loser_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "svd_v11_v1")
        .unwrap()
        .expect("svd_v11_v1 must be tracked after SafeMap toggle");
    let loser_box_id = loser_row.box_id.clone();
    let loser_remote_name = loser_row
        .remote_name
        .clone()
        .expect("svd_v11_v1 must have mapped remote_name");
    assert!(loser_remote_name.contains(&format!(".obs-name-{}", sha256_name_tag("svd_v11_v1"))));
    assert_eq!(
        h.store
            .get_tracked_item_by_rel_path(h.root.id, "svd_v11_v1/alpha.bin")
            .unwrap()
            .unwrap()
            .remote_name,
        None
    );
    assert_eq!(
        h.store
            .get_tracked_item_by_rel_path(h.root.id, "svd_v11_v1/beta.bin")
            .unwrap()
            .unwrap()
            .remote_name,
        None
    );
    {
        let st = h.state.lock().unwrap();
        assert_eq!(st.invalid_box_name_api_hits, 0);
        assert_eq!(
            st.upload_count_for_name("matrix_v1.bin"),
            0,
            "clean winner svd_v11_V1 must receive 0 re-uploads"
        );
        assert_eq!(st.upload_count_for_name("alpha.bin"), 1);
        assert_eq!(st.upload_count_for_name("beta.bin"), 1);
        let root_map = st
            .read_namemap_in_folder("0")
            .expect("root sidecar must exist for mapped svd_v11_v1");
        assert_eq!(root_map.entries.len(), 1);
        let ent = root_map.entries.get(&loser_remote_name).unwrap();
        assert_eq!(ent.original_name, "svd_v11_v1");
        assert_eq!(ent.item_type, ItemType::Folder);
        assert_eq!(ent.reason, NameMapReason::CaseCollision);
        assert!(st
            .read_raw_file_in_folder(&loser_box_id, BACKUP_NAMEMAP_FILENAME)
            .is_none());
    }

    // Pass 3: Delete clean winner `"svd_v11_V1"` locally -> deleted on Box;
    // `"svd_v11_v1"` keeps its exact box_id & remote_name with 0 re-uploads and 0 renames!
    fs::remove_dir_all(&winner_dir).unwrap();
    h.state.lock().unwrap().reset_counters();

    let rep3 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep3,
            SyncRunReport::Completed {
                uploads: 0,
                remote_moves: 0,
                remote_deletes,
                ..
            } if remote_deletes >= 1
        ),
        "unexpected winner-delete pass report: {rep3:?}"
    );
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "svd_v11_V1")
        .unwrap()
        .is_none());
    let surviving_loser = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "svd_v11_v1")
        .unwrap()
        .expect("svd_v11_v1 must remain tracked after winner deletion");
    assert_eq!(surviving_loser.box_id, loser_box_id);
    assert_eq!(
        surviving_loser.remote_name.as_deref(),
        Some(loser_remote_name.as_str())
    );
    {
        let st = h.state.lock().unwrap();
        assert!(
            !st.folders.contains_key(&winner_row.box_id),
            "deleted winner svd_v11_V1 must be removed on Box"
        );
        assert!(
            st.folders.contains_key(&loser_box_id),
            "surviving mapped svd_v11_v1 must remain intact on Box"
        );
        assert!(
            st.upload_counts_by_name.is_empty(),
            "winner deletion must trigger 0 re-uploads, got {:?}",
            st.upload_counts_by_name
        );
        assert!(
            st.folder_rename_calls.is_empty(),
            "winner deletion must trigger 0 Box folder renames, got {:?}",
            st.folder_rename_calls
        );
        assert!(
            st.file_rename_calls.is_empty(),
            "winner deletion must trigger 0 Box file renames, got {:?}",
            st.file_rename_calls
        );
        let root_map = st
            .read_namemap_in_folder("0")
            .expect("root sidecar must still map svd_v11_v1");
        assert_eq!(
            root_map
                .entries
                .get(&loser_remote_name)
                .map(|e| e.original_name.as_str()),
            Some("svd_v11_v1")
        );
    }

    // Pass 4: SQLite-free restore reconstructs `"svd_v11_v1"` and its children cleanly!
    let restore_client = make_api_client(&h.server_uri, 0);
    let restore_dir = tmp.path().join("svd_restore");
    let restore_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(restore_rep.files_downloaded, 2);
    assert_eq!(restore_rep.files_failed, 0);
    assert!(restore_rep.warnings.is_empty());
    assert!(!restore_dir.join("svd_v11_V1").exists());
    assert!(!restore_dir.join(BACKUP_NAMEMAP_FILENAME).exists());
    assert_eq!(
        fs::read(restore_dir.join("svd_v11_v1/alpha.bin")).unwrap(),
        loser_a
    );
    assert_eq!(
        fs::read(restore_dir.join("svd_v11_v1/beta.bin")).unwrap(),
        loser_b
    );
}

/// 4A (Cross-Platform). Encoder stress over `> 255`-char multi-byte UTF-8 names (ASCII, Hebrew,
///     CJK, 4-byte emoji), literal backslashes, newlines, Windows reserved stems, and 150-way
///     collision disambiguation: strictly `<= 255` chars AND `<= 255` UTF-8 bytes on Box.
#[test]
fn test_encoder_bounds_multibyte_utf8_and_collision_stress() {
    let empty = HashSet::new();

    let stress_inputs = [
        ("snap-foo\\x2dbar.mount".to_string(), ItemType::File),
        ("dir\\sub".to_string(), ItemType::Folder),
        (format!("{}.pdf", "a".repeat(340)), ItemType::File),
        (format!("{}.txt ", "ש".repeat(260)), ItemType::File),
        (format!("{}.tar", "漢".repeat(260)), ItemType::File),
        (format!("{}\n.bin", "🚀".repeat(140)), ItemType::File),
        (format!("{} ", "α".repeat(300)), ItemType::Folder),
        ("CON.txt".to_string(), ItemType::File),
        ("LPT9 .log".to_string(), ItemType::File),
        ("   \t\r\n   ".to_string(), ItemType::File),
    ];

    for (raw, kind) in &stress_inputs {
        let encoded = encode_safe_box_name(raw, *kind, &empty);
        let encoded_again = encode_safe_box_name(raw, *kind, &empty);
        assert_eq!(encoded, encoded_again, "encoder must be deterministic");
        assert!(
            encoded.chars().count() <= 255,
            "exceeded 255 Unicode chars for {raw:?}: {}",
            encoded.chars().count()
        );
        assert!(
            encoded.len() <= 255,
            "exceeded 255 UTF-8 bytes for {raw:?}: {}",
            encoded.len()
        );
        assert!(
            validate_box_item_name(&encoded).is_ok(),
            "encoded name failed Box validation: {encoded:?}"
        );
        assert!(
            validate_windows_component_name(&encoded).is_ok(),
            "encoded name failed Windows validation: {encoded:?}"
        );
        assert!(!is_reserved_namemap_filename(&encoded));
        assert!(!is_split_backup_folder_name(&encoded));
        assert!(!encoded.contains('\\'));
        assert!(!encoded.contains('\n'));
    }

    // 150-way collision disambiguation on an already oversized 4-byte emoji filename.
    let long_emoji = format!("{}.parquet", "🧪".repeat(100));
    let mut taken = HashSet::new();
    for i in 1..=150usize {
        let candidate = encode_safe_box_name(&long_emoji, ItemType::File, &taken);
        assert!(candidate.chars().count() <= 255);
        assert!(candidate.len() <= 255);
        assert!(candidate.ends_with(".parquet"));
        assert!(validate_box_item_name(&candidate).is_ok());
        assert!(validate_windows_component_name(&candidate).is_ok());
        assert!(
            taken.insert(candidate.to_lowercase()),
            "duplicate disambiguated candidate at iteration {i}: {candidate}"
        );
    }
}

/// 4B (POSIX). Literal POSIX backslash files & folders (`"snap-foo\\x2dbar.mount"`,
///     `"dir\\sub/inside.txt"`) + near-255-byte on-disk multi-byte UTF-8 filename with trailing
///     space: never split `\` into fake folders, stay strictly `<= 255` chars & bytes on Box,
///     and round-trip cleanly on SQLite-free restore.
#[cfg(not(windows))]
#[tokio::test]
async fn test_literal_backslash_and_near_max_multibyte_utf8_backup_and_restore() {
    const BS_FILE: &str = "snap-foo\\x2dbar.mount";
    const BS_DIR: &str = "dir\\sub";
    const BS_CHILD: &str = "inside.txt";

    // 80 * 3 bytes (CJK) + 5 bytes (".txt ") = 245 UTF-8 bytes (< 255 ext4 limit) + trailing space.
    let long_utf8_name = format!("{}.txt ", "漢".repeat(80));
    assert!(long_utf8_name.len() > 240 && long_utf8_name.len() < 255);
    assert!(validate_box_item_name(&long_utf8_name).is_err());

    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();

    let bs_file_bytes = b"[Mount]\nWhat=/var/lib/snapd/snaps/foo.snap\n".to_vec();
    let bs_child_bytes = b"nested inside literal-backslash folder".to_vec();
    let utf8_bytes = deterministic_bytes(4096, 40_004);

    fs::write(h.sync_dir.join(BS_FILE), &bs_file_bytes).unwrap();
    fs::create_dir_all(h.sync_dir.join(BS_DIR)).unwrap();
    fs::write(h.sync_dir.join(BS_DIR).join(BS_CHILD), &bs_child_bytes).unwrap();
    fs::write(h.sync_dir.join(&long_utf8_name), &utf8_bytes).unwrap();

    let rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep,
            SyncRunReport::Completed {
                uploads: 3,
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected report: {rep:?}"
    );

    let bs_file_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, BS_FILE)
        .unwrap()
        .expect("backslash file tracked");
    let bs_dir_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, BS_DIR)
        .unwrap()
        .expect("backslash folder tracked");
    let bs_child_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, &format!("{BS_DIR}/{BS_CHILD}"))
        .unwrap()
        .expect("child inside backslash folder tracked");
    let utf8_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, &long_utf8_name)
        .unwrap()
        .expect("near-max multi-byte UTF-8 file tracked");

    let bs_file_box = bs_file_row.remote_name.clone().unwrap();
    let bs_dir_box = bs_dir_row.remote_name.clone().unwrap();
    let utf8_box = utf8_row.remote_name.clone().unwrap();
    assert_eq!(bs_child_row.remote_name, None);
    assert!(bs_file_box.ends_with(".mount"));
    assert!(!bs_file_box.contains('\\'));
    assert!(!bs_dir_box.contains('\\'));
    assert!(utf8_box.chars().count() <= 255);
    assert!(utf8_box.len() <= 255);
    assert!(validate_box_item_name(&utf8_box).is_ok());
    assert!(validate_windows_component_name(&utf8_box).is_ok());

    {
        let st = h.state.lock().unwrap();
        assert_eq!(st.invalid_box_name_api_hits, 0);
        // Must NOT create fake `dir` or `snap-foo` folders by splitting on `\`.
        let root_folders = st.active_folder_names_in_folder("0");
        assert_eq!(
            root_folders,
            BTreeSet::from([bs_dir_box.clone()]),
            "backslash must never be split into nested Box folders"
        );
        assert!(st
            .read_raw_file_in_folder(&bs_dir_row.box_id, BACKUP_NAMEMAP_FILENAME)
            .is_none());
        assert_eq!(
            st.read_raw_file_in_folder(&bs_dir_row.box_id, BS_CHILD)
                .as_deref(),
            Some(bs_child_bytes.as_slice())
        );

        let root_map = st.read_namemap_in_folder("0").unwrap();
        assert_eq!(root_map.entries.len(), 3);
        assert_eq!(root_map.entries[&bs_file_box].original_name, BS_FILE);
        assert_eq!(root_map.entries[&bs_dir_box].original_name, BS_DIR);
        assert_eq!(root_map.entries[&utf8_box].original_name, long_utf8_name);
    }

    // Steady-state rescan makes 0 Box API calls.
    h.state.lock().unwrap().reset_counters();
    let rep_steady = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_steady,
        SyncRunReport::Completed {
            actions_executed: 0,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(h.state.lock().unwrap().total_requests, 0);

    // SQLite-free restore:
    // - Near-max multi-byte UTF-8 trailing-space file restores to its EXACT original name byte-for-byte.
    // - Literal backslash items fall back deterministically to their safe Box names with explicit
    //   warnings (never splitting `\` into fake nested directories) and exact content/SHA-1!
    let restore_client = make_api_client(&h.server_uri, 0);
    let restore_dir = tmp.path().join("bs_utf8_restore");
    let restore_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(restore_rep.files_downloaded, 3);
    assert_eq!(restore_rep.files_failed, 0);
    assert!(!restore_dir.join("dir").exists());
    assert!(!restore_dir.join("snap-foo").exists());
    assert_eq!(
        fs::read(restore_dir.join(&long_utf8_name)).unwrap(),
        utf8_bytes
    );
    assert_eq!(
        fs::read(restore_dir.join(&bs_file_box)).unwrap(),
        bs_file_bytes
    );
    assert_eq!(
        fs::read(restore_dir.join(&bs_dir_box).join(BS_CHILD)).unwrap(),
        bs_child_bytes
    );
    assert!(restore_rep
        .warnings
        .iter()
        .any(|w| w.contains(&bs_file_box)));
    assert!(restore_rep.warnings.iter().any(|w| w.contains(&bs_dir_box)));
}

/// 5. Combined Oversized + Invalid-Name File (Split Backup + Safe NameMap Composition):
///    - 300 KiB `"big dataset\nv2 .tar"` with 128 KiB Box cap, both `OversizedFilePolicy::Split`
///      and `IncompatibleNamePolicy::SafeMap` enabled.
///    - Box stores `<mapped>.openboxsync-split/` with parts, `RESTORE.txt`, `MANIFEST.json`
///      (`original_name == "big dataset\nv2 .tar"`), and parent `.openboxsync-namemap.json` maps
///      `<mapped>.openboxsync-split` -> `"big dataset\nv2 .tar"`.
///    - SQLite-free full restore, `--verify-only`, and `--prefix "big dataset\nv2 .tar"` all rejoin
///      exact original name & SHA-256.
///    - Shrinking below cap transitions cleanly to a normal mapped single Box file and updates
///      `.openboxsync-namemap.json`.
#[cfg(not(windows))]
#[tokio::test]
async fn test_combined_oversized_split_backup_and_safe_namemap_composition_and_shrink() {
    const ORIG_NAME: &str = "big dataset\nv2 .tar";

    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(128 * KIB), Some(128 * KIB), 64 * KIB).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();

    let big_payload = deterministic_bytes((300 * KIB) as usize, 50_005);
    let big_sha256 = sha256_hex(&big_payload);
    let file_path = h.sync_dir.join(ORIG_NAME);
    fs::write(&file_path, &big_payload).unwrap();

    // Pass 1: Initial split + safe-mapped backup.
    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep1,
            SyncRunReport::Completed {
                uploads: 1,
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected split+safemap Pass 1 report: {rep1:?}"
    );

    let tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, ORIG_NAME)
        .unwrap()
        .expect("split+mapped file must be tracked");
    assert_eq!(tracked.name, ORIG_NAME);
    let mapped_base = tracked
        .remote_name
        .clone()
        .expect("split+mapped file must retain remote_name");
    let expected_split_folder_name = split_folder_name_for(&mapped_base);
    assert!(expected_split_folder_name.ends_with(SPLIT_BACKUP_FOLDER_SUFFIX));
    assert!(validate_box_item_name(&expected_split_folder_name).is_ok());

    let split_rec = h
        .store
        .get_split_backup_by_rel_path(h.root.id, ORIG_NAME)
        .unwrap()
        .expect("split_backups record must exist");
    assert_eq!(split_rec.state, SplitBackupState::Committed);
    assert_eq!(split_rec.split_folder_name, expected_split_folder_name);
    assert_eq!(split_rec.split_folder_box_id, tracked.box_id);
    assert_eq!(split_rec.parts.len(), 5);

    {
        let st = h.state.lock().unwrap();
        assert_eq!(st.invalid_box_name_api_hits, 0);

        let split_files = st.active_file_names_in_folder(&split_rec.split_folder_box_id);
        for idx in 1..=5 {
            assert!(split_files.contains(&format!("part_{idx:04}.bin")));
        }
        assert!(split_files.contains(SPLIT_BACKUP_RESTORE_README_NAME));
        assert!(split_files.contains(SPLIT_BACKUP_MANIFEST_NAME));

        let manifest_raw = st
            .read_raw_file_in_folder(&split_rec.split_folder_box_id, SPLIT_BACKUP_MANIFEST_NAME)
            .expect("MANIFEST.json must exist inside split folder");
        let manifest: SplitBackupManifest = serde_json::from_slice(&manifest_raw).unwrap();
        assert_eq!(manifest.original_name, ORIG_NAME);
        assert_eq!(manifest.total_size, 300 * KIB);
        assert_eq!(manifest.whole_file_sha256, big_sha256);

        let root_map = st
            .read_namemap_in_folder("0")
            .expect("parent folder must have .openboxsync-namemap.json");
        assert_eq!(root_map.entries.len(), 1);
        let nm_ent = root_map
            .entries
            .get(&expected_split_folder_name)
            .expect("sidecar must key split+mapped file by `<mapped>.openboxsync-split`");
        assert_eq!(nm_ent.original_name, ORIG_NAME);
        assert_eq!(nm_ent.item_type, ItemType::File);
        assert_eq!(nm_ent.reason, NameMapReason::InvalidName);
    }

    // Steady-state rescan makes 0 Box API calls.
    h.state.lock().unwrap().reset_counters();
    let rep_steady = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_steady,
        SyncRunReport::Completed {
            actions_executed: 0,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(h.state.lock().unwrap().total_requests, 0);

    // SQLite-free restore: full restore, `--verify-only`, and `--prefix "big dataset\nv2 .tar"`.
    let restore_client = make_api_client(&h.server_uri, 0);

    let full_dir = tmp.path().join("split_full_restore");
    let full_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: full_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(full_rep.files_downloaded, 1);
    assert_eq!(full_rep.split_backups_restored, 1);
    assert_eq!(full_rep.files_failed, 0);
    assert!(full_rep.warnings.is_empty());
    let restored_full = fs::read(full_dir.join(ORIG_NAME)).unwrap();
    assert_eq!(restored_full, big_payload);
    assert_eq!(sha256_hex(&restored_full), big_sha256);

    let audit_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: h.sync_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: true,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(audit_rep.files_skipped_verified, 1);
    assert_eq!(audit_rep.files_missing, 0);
    assert_eq!(audit_rep.files_mismatched, 0);

    let prefix_dir = tmp.path().join("split_prefix_restore");
    let prefix_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: prefix_dir.clone(),
            prefix: Some(ORIG_NAME.to_string()),
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(prefix_rep.files_downloaded, 1);
    assert_eq!(prefix_rep.split_backups_restored, 1);
    assert_eq!(prefix_rep.files_failed, 0);
    assert_eq!(
        sha256_hex(&fs::read(prefix_dir.join(ORIG_NAME)).unwrap()),
        big_sha256
    );

    // Shrink below 128 KiB cap (40 KiB) and resync -> transitions cleanly to normal mapped single
    // Box file and updates `.openboxsync-namemap.json` from `<mapped>.openboxsync-split` -> `<mapped>`.
    let small_payload = deterministic_bytes((40 * KIB) as usize, 50_006);
    let small_sha256 = sha256_hex(&small_payload);
    fs::write(&file_path, &small_payload).unwrap();
    bump_mtime_forward(&file_path, 5);

    let rep_shrink = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep_shrink,
            SyncRunReport::Completed {
                uploads: 1,
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected shrink report: {rep_shrink:?}"
    );
    assert!(
        h.store
            .get_split_backup_by_rel_path(h.root.id, ORIG_NAME)
            .unwrap()
            .is_none(),
        "split_backups row must be removed after shrinking below cap"
    );
    let shrunk_tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, ORIG_NAME)
        .unwrap()
        .expect("shrunk mapped file must stay tracked");
    assert_ne!(shrunk_tracked.box_id, split_rec.split_folder_box_id);
    assert_eq!(
        shrunk_tracked.remote_name.as_deref(),
        Some(mapped_base.as_str())
    );

    {
        let st = h.state.lock().unwrap();
        assert_eq!(st.invalid_box_name_api_hits, 0);
        assert!(
            !st.folders.contains_key(&split_rec.split_folder_box_id),
            "old split folder must be trashed after shrinking below cap"
        );
        assert_eq!(
            st.read_raw_file_in_folder("0", &mapped_base).as_deref(),
            Some(small_payload.as_slice())
        );
        let root_map = st
            .read_namemap_in_folder("0")
            .expect("sidecar must still exist after shrinking to normal mapped file");
        assert_eq!(root_map.entries.len(), 1);
        assert!(
            !root_map.entries.contains_key(&expected_split_folder_name),
            "old split folder key must be removed from .openboxsync-namemap.json"
        );
        let updated_ent = root_map.entries.get(&mapped_base).expect(
            "normal mapped file key must replace split folder key in .openboxsync-namemap.json",
        );
        assert_eq!(updated_ent.original_name, ORIG_NAME);
        assert_eq!(updated_ent.item_type, ItemType::File);
    }

    let shrunk_restore_dir = tmp.path().join("shrunk_restore");
    let shrunk_restore = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: shrunk_restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(shrunk_restore.files_downloaded, 1);
    assert_eq!(shrunk_restore.split_backups_restored, 0);
    assert_eq!(shrunk_restore.files_failed, 0);
    assert_eq!(
        sha256_hex(&fs::read(shrunk_restore_dir.join(ORIG_NAME)).unwrap()),
        small_sha256
    );
}

/// 6. Local & Remote `.openboxsync-namemap.json` Anti-Clobber Collision Guard:
///    - Local user `.openboxsync-namemap.json` is never uploaded or overwritten (`NameConflict`),
///      while sibling normal and mapped files upload cleanly; removing it self-heals the sidecar.
///    - Pre-existing Box `.openboxsync-namemap.json` containing arbitrary non-namemap user content
///      is never overwritten OR trashed (`NameConflict`).
#[cfg(not(windows))]
#[tokio::test]
async fn test_local_and_remote_namemap_sidecar_anti_clobber_collision_guards() {
    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorWithLimit(50))
        .unwrap();

    // Part A: Local user `.openboxsync-namemap.json` alongside invalid-named and clean siblings.
    let local_user_bytes = b"USER-OWNED LOCAL SIDECAR CONTENT - DO NOT CLOBBER".to_vec();
    fs::write(h.sync_dir.join(BACKUP_NAMEMAP_FILENAME), &local_user_bytes).unwrap();
    fs::write(h.sync_dir.join("healthy_sibling.txt"), b"clean-ok").unwrap();
    fs::write(h.sync_dir.join("needs_map "), b"mapped-sibling").unwrap();

    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    match rep1 {
        SyncRunReport::Completed {
            uploads,
            uploads_rejected,
            ..
        } => {
            assert_eq!(
                uploads, 2,
                "sibling clean and mapped files must upload cleanly"
            );
            assert!(
                uploads_rejected >= 1,
                "local .openboxsync-namemap.json must be rejected with NameConflict"
            );
        }
        other => panic!("unexpected Pass 1 report: {other:?}"),
    }
    let local_rej = h
        .store
        .get_rejected_upload(h.root.id, BACKUP_NAMEMAP_FILENAME)
        .unwrap()
        .expect("NameConflict rejection must be persisted for local .openboxsync-namemap.json");
    assert_eq!(local_rej.reason, UploadRejectionReason::NameConflict);
    assert_eq!(
        fs::read(h.sync_dir.join(BACKUP_NAMEMAP_FILENAME)).unwrap(),
        local_user_bytes
    );
    assert!(
        !load_pending_namemap_parents(&h.store, h.root.id)
            .unwrap()
            .is_empty(),
        "root parent must remain queued in pending_namemap_parents until local conflict clears"
    );
    assert!(
        h.state
            .lock()
            .unwrap()
            .read_raw_file_in_folder("0", BACKUP_NAMEMAP_FILENAME)
            .is_none(),
        "must not upload user's local .openboxsync-namemap.json to Box"
    );

    // Removing the local conflicting file self-heals the sidecar and clears the rejection.
    fs::remove_file(h.sync_dir.join(BACKUP_NAMEMAP_FILENAME)).unwrap();
    let rep2 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            uploads_rejected: 0,
            ..
        }
    ));
    assert!(h
        .store
        .get_rejected_upload(h.root.id, BACKUP_NAMEMAP_FILENAME)
        .unwrap()
        .is_none());
    assert!(load_pending_namemap_parents(&h.store, h.root.id)
        .unwrap()
        .is_empty());
    assert_eq!(
        h.state
            .lock()
            .unwrap()
            .read_namemap_in_folder("0")
            .unwrap()
            .entries
            .len(),
        1
    );

    // Part B: Pre-existing Box `.openboxsync-namemap.json` with arbitrary non-namemap user bytes
    // must NEVER be overwritten OR trashed!
    let remote_user_bytes = br#"{"custom_user_config": true, "keep": "forever"}"#.to_vec();
    let (remote_sub_id, remote_user_file_id) = {
        let mut st = h.state.lock().unwrap();
        let sub_id = st.seed_folder("0", "remote_guard_sub");
        let file_id = st.seed_file(&sub_id, BACKUP_NAMEMAP_FILENAME, remote_user_bytes.clone());
        (sub_id, file_id)
    };

    let sub_dir = h.sync_dir.join("remote_guard_sub");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(sub_dir.join("normal_inside.txt"), b"normal-child").unwrap();
    fs::write(sub_dir.join("weird\ninside.txt"), b"mapped-child").unwrap();

    let rep3 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    match rep3 {
        SyncRunReport::Completed {
            uploads,
            uploads_rejected,
            ..
        } => {
            assert_eq!(uploads, 2, "normal and mapped children must upload cleanly");
            assert_eq!(
                uploads_rejected, 1,
                "remote non-namemap collision must record NameConflict"
            );
        }
        other => panic!("unexpected Pass 3 report: {other:?}"),
    }
    let remote_rej = h
        .store
        .get_rejected_upload(h.root.id, "remote_guard_sub/.openboxsync-namemap.json")
        .unwrap()
        .expect("remote non-sidecar collision must record NameConflict");
    assert_eq!(remote_rej.reason, UploadRejectionReason::NameConflict);
    {
        let st = h.state.lock().unwrap();
        let existing = st.files.get(&remote_user_file_id).unwrap();
        assert_eq!(existing.bytes.as_ref(), &remote_user_bytes);
        assert_eq!(existing.etag, 1, "remote user file must NOT be overwritten");
    }

    // Deleting the mapped child makes expected entries empty -> must STILL refuse to trash Box's user file!
    fs::remove_file(sub_dir.join("weird\ninside.txt")).unwrap();
    h.state.lock().unwrap().reset_counters();
    let rep4 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep4,
            SyncRunReport::Completed {
                remote_deletes: 1,
                uploads_rejected,
                ..
            } if uploads_rejected >= 1
        ),
        "unexpected Pass 4 report: {rep4:?}"
    );
    {
        let st = h.state.lock().unwrap();
        let existing = st
            .files
            .get(&remote_user_file_id)
            .expect("pre-existing Box non-namemap file must NOT be trashed");
        assert_eq!(existing.parent_id, remote_sub_id);
        assert_eq!(existing.bytes.as_ref(), &remote_user_bytes);
        assert!(
            !st.file_delete_calls
                .iter()
                .any(|(fid, _)| fid == &remote_user_file_id),
            "must never call DELETE on non-namemap user file"
        );
    }
}

/// 7 (Cross-Platform). Tampered Box `.openboxsync-namemap.json` path-traversal rejection AND
///    Windows NTFS / case-insensitive decoder fallback simulation (`case_insensitive_fs: true,
///    windows_rules: true`).
#[tokio::test]
async fn test_tampered_namemap_traversal_rejection_and_windows_ntfs_fallback() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(SafeNameMapBoxState::new("0", None, None)));
    Mock::given(any())
        .respond_with(SafeNameMapBoxResponder::new(
            Arc::clone(&state),
            server.uri(),
        ))
        .mount(&server)
        .await;
    let client = make_api_client(&server.uri(), 0);

    // --- Part A: Tampered Box `.openboxsync-namemap.json` path-traversal rejection ---
    let evil_root_id = {
        let mut st = state.lock().unwrap();
        st.seed_folder("0", "tampered_root")
    };
    let legit_unmapped_bytes = b"clean unmapped sibling".to_vec();
    let legit_mapped_orig = "valid_restored.txt";
    let legit_mapped_box = encode_safe_box_name(legit_mapped_orig, ItemType::File, &HashSet::new());
    let legit_mapped_bytes = b"legitimate mapped sibling".to_vec();

    let tampered_cases = [
        ("escape_up.obs-name-11111111.txt", "../escape.txt", false),
        ("escape_sub.obs-name-22222222.txt", "sub/escape.txt", false),
        ("escape_dot.obs-name-33333333.txt", ".", false),
        ("escape_dotdot.obs-name-44444444.txt", "..", false),
        ("escape_nul.obs-name-55555555.txt", "bad\0name", false),
        (
            "escape_split.obs-name-66666666.openboxsync-split",
            "../escape_split.bin",
            true,
        ),
    ];

    let mut evil_entries = BTreeMap::new();
    evil_entries.insert(
        legit_mapped_box.clone(),
        BackupNameMapEntry {
            original_name: legit_mapped_orig.to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::CaseCollision,
            sha256_tag: sha256_name_tag(legit_mapped_orig),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );
    let mut evil_split_folder_id = String::new();
    {
        let mut st = state.lock().unwrap();
        st.seed_file(&evil_root_id, "legit.txt", legit_unmapped_bytes.clone());
        st.seed_file(&evil_root_id, &legit_mapped_box, legit_mapped_bytes.clone());
        for (box_name, orig, is_split_dir) in tampered_cases {
            evil_entries.insert(
                box_name.to_string(),
                BackupNameMapEntry {
                    original_name: orig.to_string(),
                    item_type: ItemType::File,
                    reason: NameMapReason::InvalidName,
                    sha256_tag: "deadbeef".to_string(),
                    content_encoding: None,
                    original_size: None,
                    original_sha256: None,
                    original_sha1: None,
                },
            );
            if is_split_dir {
                evil_split_folder_id = st.seed_folder(&evil_root_id, box_name);
                st.seed_file(
                    &evil_split_folder_id,
                    "part_0001.bin",
                    b"evil-split".to_vec(),
                );
            } else {
                st.seed_file(&evil_root_id, box_name, b"evil-payload".to_vec());
            }
        }
        let tampered_manifest_bytes =
            serde_json::to_vec(&BackupNameMapManifest::new(evil_entries)).unwrap();
        st.seed_file(
            &evil_root_id,
            BACKUP_NAMEMAP_FILENAME,
            tampered_manifest_bytes,
        );
        st.reset_counters();
    }

    let sandbox_parent = tmp.path().join("traversal_sandbox");
    fs::create_dir_all(&sandbox_parent).unwrap();
    let sandbox_target = sandbox_parent.join("target");

    let tampered_rep = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: evil_root_id.clone(),
            target_dir: sandbox_target.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        tampered_rep.files_skipped_unsafe_path, 6,
        "all 6 traversal entries (including tampered split folder) must be rejected"
    );
    assert_eq!(tampered_rep.files_downloaded, 2);
    assert_eq!(tampered_rep.files_failed, 0);
    assert_eq!(
        fs::read(sandbox_target.join("legit.txt")).unwrap(),
        legit_unmapped_bytes
    );
    assert_eq!(
        fs::read(sandbox_target.join(legit_mapped_orig)).unwrap(),
        legit_mapped_bytes
    );
    assert!(!sandbox_target.join("sub").exists());
    assert!(!sandbox_parent.join("escape.txt").exists());
    assert!(!sandbox_parent.join("escape_split.bin").exists());
    let parent_entries: Vec<String> = fs::read_dir(&sandbox_parent)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        parent_entries,
        vec!["target".to_string()],
        "0 bytes may be written outside target_dir"
    );
    assert!(
        !state
            .lock()
            .unwrap()
            .folder_list_calls
            .contains(&evil_split_folder_id),
        "tampered split folder must never even be crawled"
    );

    // --- Part B: Windows NTFS / Case-Insensitive Fallback Simulation ---
    let win_root_id = {
        let mut st = state.lock().unwrap();
        st.seed_folder("0", "win_fallback_root")
    };

    let dir_trail_orig = "Image Series Stitched ";
    let dir_trail_box = encode_safe_box_name(dir_trail_orig, ItemType::Folder, &HashSet::new());
    let nl_orig = "An epilepsy mutation\nexcitability.pdf";
    let nl_box = encode_safe_box_name(nl_orig, ItemType::File, &HashSet::new());
    let bs_orig = "snap-foo\\x2dbar.mount";
    let bs_box = encode_safe_box_name(bs_orig, ItemType::File, &HashSet::new());
    let svd_file_orig = "svd_v11_v1";
    let svd_file_box = encode_safe_box_name(svd_file_orig, ItemType::File, &HashSet::new());
    let svd_dir_orig = "svd_dir_v1";
    let svd_dir_box = encode_safe_box_name(svd_dir_orig, ItemType::Folder, &HashSet::new());
    let split_orig = "big dataset\nv2 .tar";
    let split_base_box = encode_safe_box_name(split_orig, ItemType::File, &HashSet::new());
    let split_folder_box = split_folder_name_for(&split_base_box);

    let frame_bytes = b"stitched-frame-payload".to_vec();
    let nl_bytes = b"newline-pdf-payload".to_vec();
    let bs_bytes = b"backslash-mount-payload".to_vec();
    let svd_u_bytes = b"SVD-UPPER-FILE".to_vec();
    let svd_l_bytes = b"svd-lower-file".to_vec();
    let svd_dir_u_bytes = b"SVD-UPPER-DIR-CHILD".to_vec();
    let svd_dir_l_bytes = b"svd-lower-dir-child".to_vec();
    let split_part1 = deterministic_bytes(2048, 70_001);
    let split_part2 = deterministic_bytes(1536, 70_002);
    let mut split_joined = Vec::with_capacity(split_part1.len() + split_part2.len());
    split_joined.extend_from_slice(&split_part1);
    split_joined.extend_from_slice(&split_part2);

    let mut win_nm = BTreeMap::new();
    for (k, orig, kind, reason) in [
        (
            &dir_trail_box,
            dir_trail_orig,
            ItemType::Folder,
            NameMapReason::InvalidName,
        ),
        (&nl_box, nl_orig, ItemType::File, NameMapReason::InvalidName),
        (&bs_box, bs_orig, ItemType::File, NameMapReason::InvalidName),
        (
            &svd_file_box,
            svd_file_orig,
            ItemType::File,
            NameMapReason::CaseCollision,
        ),
        (
            &svd_dir_box,
            svd_dir_orig,
            ItemType::Folder,
            NameMapReason::CaseCollision,
        ),
        (
            &split_folder_box,
            split_orig,
            ItemType::File,
            NameMapReason::InvalidName,
        ),
    ] {
        win_nm.insert(
            k.clone(),
            BackupNameMapEntry {
                original_name: orig.to_string(),
                item_type: kind,
                reason,
                sha256_tag: sha256_name_tag(orig),
                content_encoding: None,
                original_size: None,
                original_sha256: None,
                original_sha1: None,
            },
        );
    }

    {
        let mut st = state.lock().unwrap();
        let nm_bytes = serde_json::to_vec(&BackupNameMapManifest::new(win_nm)).unwrap();
        st.seed_file(&win_root_id, BACKUP_NAMEMAP_FILENAME, nm_bytes);

        let d_trail = st.seed_folder(&win_root_id, &dir_trail_box);
        st.seed_file(&d_trail, "frame_01.tif", frame_bytes.clone());

        st.seed_file(&win_root_id, &nl_box, nl_bytes.clone());
        st.seed_file(&win_root_id, &bs_box, bs_bytes.clone());
        st.seed_file(&win_root_id, "svd_v11_V1", svd_u_bytes.clone());
        st.seed_file(&win_root_id, &svd_file_box, svd_l_bytes.clone());

        let d_svd_u = st.seed_folder(&win_root_id, "svd_dir_V1");
        st.seed_file(&d_svd_u, "u.txt", svd_dir_u_bytes.clone());
        let d_svd_l = st.seed_folder(&win_root_id, &svd_dir_box);
        st.seed_file(&d_svd_l, "l.txt", svd_dir_l_bytes.clone());

        let d_split = st.seed_folder(&win_root_id, &split_folder_box);
        let p1_id = st.seed_file(&d_split, "part_0001.bin", split_part1.clone());
        let p2_id = st.seed_file(&d_split, "part_0002.bin", split_part2.clone());
        let split_manifest = SplitBackupManifest {
            schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
            app_version: openboxsync_core::APP_VERSION.to_string(),
            original_name: split_orig.to_string(),
            total_size: split_joined.len() as u64,
            part_size: split_part1.len() as u64,
            whole_file_sha256: sha256_hex(&split_joined),
            whole_file_sha1: Some(sha1_hex(&split_joined)),
            content_modified_at: None,
            created_at: "2026-12-20T12:00:00Z".to_string(),
            parts: vec![
                SplitBackupPartEntry {
                    index: 1,
                    name: "part_0001.bin".to_string(),
                    offset: 0,
                    size: split_part1.len() as u64,
                    sha256: sha256_hex(&split_part1),
                    box_file_id: Some(p1_id),
                    sha1: Some(sha1_hex(&split_part1)),
                },
                SplitBackupPartEntry {
                    index: 2,
                    name: "part_0002.bin".to_string(),
                    offset: split_part1.len() as u64,
                    size: split_part2.len() as u64,
                    sha256: sha256_hex(&split_part2),
                    box_file_id: Some(p2_id),
                    sha1: Some(sha1_hex(&split_part2)),
                },
            ],
        };
        let split_manifest_bytes = serde_json::to_vec(&split_manifest).unwrap();
        st.seed_file(&d_split, SPLIT_BACKUP_MANIFEST_NAME, split_manifest_bytes);
    }

    let win_target = tmp.path().join("win_fallback_target");
    let win_decoder = BackupNameMapFolderDecoder {
        case_insensitive_fs: true,
        windows_rules: true,
    };
    let win_rep = execute_verified_restore_with_decoder(
        &client,
        &RestoreOptions {
            box_folder_id: win_root_id,
            target_dir: win_target.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
        &win_decoder,
    )
    .await
    .unwrap();

    assert_eq!(win_rep.files_failed, 0);
    assert_eq!(win_rep.files_downloaded, 8);
    assert_eq!(win_rep.split_backups_restored, 1);
    assert_eq!(
        fs::read(win_target.join(&dir_trail_box).join("frame_01.tif")).unwrap(),
        frame_bytes
    );
    assert_eq!(fs::read(win_target.join(&nl_box)).unwrap(), nl_bytes);
    assert_eq!(fs::read(win_target.join(&bs_box)).unwrap(), bs_bytes);
    assert_eq!(
        fs::read(win_target.join("svd_v11_V1")).unwrap(),
        svd_u_bytes
    );
    assert_eq!(
        fs::read(win_target.join(&svd_file_box)).unwrap(),
        svd_l_bytes
    );
    assert_eq!(
        fs::read(win_target.join("svd_dir_V1").join("u.txt")).unwrap(),
        svd_dir_u_bytes
    );
    assert_eq!(
        fs::read(win_target.join(&svd_dir_box).join("l.txt")).unwrap(),
        svd_dir_l_bytes
    );
    assert_eq!(
        fs::read(win_target.join(&split_base_box)).unwrap(),
        split_joined
    );

    // Every fallback emitted an explicit warning.
    for expected_token in [
        dir_trail_box.as_str(),
        nl_box.as_str(),
        bs_box.as_str(),
        svd_file_box.as_str(),
        svd_dir_box.as_str(),
        split_base_box.as_str(),
    ] {
        assert!(
            win_rep.warnings.iter().any(|w| w.contains(expected_token)),
            "missing explicit fallback warning mentioning '{expected_token}'; warnings: {:?}",
            win_rep.warnings
        );
    }
}

/// 8. Move/Rename & Empty-Sidecar Auto-Trash Lifecycle (Zero Delete-Budget Count):
///    - Renaming an invalid-named file/folder to clean names and moving a mapped file `dir_a` ->
///      `dir_b` auto-trashes emptied `.openboxsync-namemap.json` sidecars with 0 delete-budget cost.
///    - Deleting the last mapped file in a folder under `MirrorWithLimit(1)` (both full and
///      chunked/streaming `StreamingDeleteBudget` passes) auto-trashes its empty sidecar without
///      counting the sidecar against the delete limit; deleting 2 mapped files trips the limit
///      reporting `planned_deletes == 2` (never 4).
#[cfg(not(windows))]
#[tokio::test]
async fn test_move_rename_and_empty_sidecar_auto_trash_zero_delete_budget_count() {
    let tmp = TempDir::new().unwrap();
    let mut h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorWithLimit(1))
        .unwrap();

    fs::write(h.sync_dir.join("rename_me "), b"rename-file-payload").unwrap();
    fs::create_dir_all(h.sync_dir.join("Folder Trail ")).unwrap();
    fs::write(h.sync_dir.join("Folder Trail /child.txt"), b"folder-child").unwrap();
    fs::create_dir_all(h.sync_dir.join("dir_a")).unwrap();
    fs::write(h.sync_dir.join("dir_a/move\nme.txt"), b"movable-mapped").unwrap();
    fs::create_dir_all(h.sync_dir.join("dir_b")).unwrap();
    fs::write(h.sync_dir.join("dir_b/keep.txt"), b"clean-b").unwrap();
    fs::create_dir_all(h.sync_dir.join("dir_c")).unwrap();
    fs::write(h.sync_dir.join("dir_c/delete\nme.txt"), b"deletable-mapped").unwrap();

    // Pass 1: Initial full backup.
    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            uploads: 5,
            uploads_rejected: 0,
            ..
        }
    ));

    let rename_file_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "rename_me ")
        .unwrap()
        .unwrap();
    let rename_dir_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "Folder Trail ")
        .unwrap()
        .unwrap();
    let dir_a_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "dir_a")
        .unwrap()
        .unwrap();
    let dir_b_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "dir_b")
        .unwrap()
        .unwrap();
    let dir_c_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "dir_c")
        .unwrap()
        .unwrap();
    let move_file_row = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "dir_a/move\nme.txt")
        .unwrap()
        .unwrap();
    let move_file_remote = move_file_row.remote_name.clone().unwrap();

    {
        let st = h.state.lock().unwrap();
        assert!(st.read_namemap_in_folder("0").is_some());
        assert!(st.read_namemap_in_folder(&dir_a_row.box_id).is_some());
        assert!(st.read_namemap_in_folder(&dir_b_row.box_id).is_none());
        assert!(st.read_namemap_in_folder(&dir_c_row.box_id).is_some());
    }

    // Pass 2: Rename invalid file + invalid folder to clean names AND move mapped file `dir_a` -> `dir_b`.
    // Empties BOTH root `"0"` and `dir_a` sidecars (= 2 Box sidecar deletes) while `MirrorWithLimit(1)`
    // is active and 0 user files are deleted -> MUST succeed!
    fs::rename(
        h.sync_dir.join("rename_me "),
        h.sync_dir.join("renamed_clean.txt"),
    )
    .unwrap();
    fs::rename(
        h.sync_dir.join("Folder Trail "),
        h.sync_dir.join("FolderClean"),
    )
    .unwrap();
    fs::rename(
        h.sync_dir.join("dir_a/move\nme.txt"),
        h.sync_dir.join("dir_b/move\nme.txt"),
    )
    .unwrap();
    h.state.lock().unwrap().reset_counters();

    let rep2 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2,
            SyncRunReport::Completed {
                remote_moves: 3,
                remote_deletes: 0,
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected rename/move Pass 2 report: {rep2:?}"
    );

    let renamed_file = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "renamed_clean.txt")
        .unwrap()
        .unwrap();
    assert_eq!(renamed_file.box_id, rename_file_row.box_id);
    assert_eq!(renamed_file.remote_name, None);

    let renamed_dir = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "FolderClean")
        .unwrap()
        .unwrap();
    assert_eq!(renamed_dir.box_id, rename_dir_row.box_id);
    assert_eq!(renamed_dir.remote_name, None);

    let moved_file = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "dir_b/move\nme.txt")
        .unwrap()
        .unwrap();
    assert_eq!(moved_file.box_id, move_file_row.box_id);
    assert_eq!(
        moved_file.parent_box_id.as_deref(),
        Some(dir_b_row.box_id.as_str())
    );
    assert_eq!(
        moved_file.remote_name.as_deref(),
        Some(move_file_remote.as_str())
    );

    {
        let st = h.state.lock().unwrap();
        assert!(
            st.read_namemap_in_folder("0").is_none(),
            "root sidecar must auto-trash once emptied by renames"
        );
        assert!(
            st.read_namemap_in_folder(&dir_a_row.box_id).is_none(),
            "old parent dir_a sidecar must auto-trash once mapped file moved out"
        );
        let dir_b_map = st
            .read_namemap_in_folder(&dir_b_row.box_id)
            .expect("destination dir_b must receive .openboxsync-namemap.json");
        assert_eq!(dir_b_map.entries.len(), 1);
        assert_eq!(
            dir_b_map.entries[&move_file_remote].original_name,
            "move\nme.txt"
        );
        let sidecar_deletes = st
            .file_delete_calls
            .iter()
            .filter(|(_, name)| is_reserved_namemap_filename(name))
            .count();
        assert_eq!(
            sidecar_deletes, 2,
            "both root and dir_a emptied sidecars must be auto-trashed on Box"
        );
    }

    // Pass 3: Delete last mapped file in `dir_c` under `MirrorWithLimit(1)`:
    // 1 user file DELETE + 1 sidecar auto-trash DELETE = 2 Box DELETEs, yet delete budget sees 1!
    fs::remove_file(h.sync_dir.join("dir_c/delete\nme.txt")).unwrap();
    h.state.lock().unwrap().reset_counters();

    let rep3 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep3,
            SyncRunReport::Completed {
                remote_deletes: 1,
                uploads_rejected: 0,
                ..
            }
        ),
        "deleting 1 mapped file + auto-trashing its sidecar must NOT trip MirrorWithLimit(1); got {rep3:?}"
    );
    {
        let st = h.state.lock().unwrap();
        assert!(st.read_namemap_in_folder(&dir_c_row.box_id).is_none());
        assert_eq!(
            st.file_delete_calls.len(),
            2,
            "expected 1 mapped file delete + 1 sidecar auto-trash delete on Box"
        );
    }

    // Pass 4: Exercise chunked streaming `StreamingDeleteBudget` (`backup_subtree_checkpoint_threshold = 1`,
    // `backup_streaming_window_size = 2`) under `MirrorWithLimit(1)`.
    h.engine.backup_subtree_checkpoint_threshold = 1;
    h.engine.backup_streaming_window_size = 2;

    fs::create_dir_all(h.sync_dir.join("stream_a")).unwrap();
    fs::create_dir_all(h.sync_dir.join("stream_b")).unwrap();
    fs::write(h.sync_dir.join("stream_a/x\n1.txt"), b"s1").unwrap();
    fs::write(h.sync_dir.join("stream_b/x\n2.txt"), b"s2").unwrap();
    let rep_seed_stream = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_seed_stream,
        SyncRunReport::Completed { uploads: 2, .. }
    ));

    let stream_a_id = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "stream_a")
        .unwrap()
        .unwrap()
        .box_id;
    let stream_b_id = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "stream_b")
        .unwrap()
        .unwrap()
        .box_id;

    // 4A: Delete 1 mapped file across streaming pass -> 1 user delete + 1 sidecar auto-trash MUST pass MirrorWithLimit(1)!
    fs::remove_file(h.sync_dir.join("stream_a/x\n1.txt")).unwrap();
    let rep_stream_one = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep_stream_one,
            SyncRunReport::Completed {
                remote_deletes: 1,
                ..
            }
        ),
        "streaming pass deleting 1 mapped file + sidecar must pass MirrorWithLimit(1); got {rep_stream_one:?}"
    );
    assert!(h
        .state
        .lock()
        .unwrap()
        .read_namemap_in_folder(&stream_a_id)
        .is_none());

    // 4B: Re-add `stream_a/x\n1.txt`, sync, then delete BOTH `stream_a/x\n1.txt` AND `stream_b/x\n2.txt`.
    // Must trip `CircuitBreakerTripped` with `planned_deletes == 2` (NOT 4 including sidecars!).
    fs::write(h.sync_dir.join("stream_a/x\n1.txt"), b"s1-again").unwrap();
    let rep_readd = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_readd,
        SyncRunReport::Completed { uploads: 1, .. }
    ));

    fs::remove_file(h.sync_dir.join("stream_a/x\n1.txt")).unwrap();
    fs::remove_file(h.sync_dir.join("stream_b/x\n2.txt")).unwrap();
    let rep_trip = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    match rep_trip {
        SyncRunReport::CircuitBreakerTripped {
            detected_file_deletes,
            limit,
            ..
        } => {
            assert_eq!(limit, 1);
            assert_eq!(
                detected_file_deletes, 2,
                "circuit breaker must count only 2 user files (never auto-trashed sidecars)"
            );
        }
        other => panic!("expected CircuitBreakerTripped under MirrorWithLimit(1), got {other:?}"),
    }
    assert!(
        h.state
            .lock()
            .unwrap()
            .read_namemap_in_folder(&stream_b_id)
            .is_some(),
        "tripped streaming breaker must leave unexecuted stream_b sidecar intact on Box"
    );
}

/// 9A (Cross-Platform). Policy toggle DB & ConfigSnapshot contract:
///    - Clearing `InvalidName` + `CaseCollision` on `Skip -> SafeMap` leaves `Forbidden` (WAF 403)
///      and `FileSizeLimitExceeded` untouched.
///    - `AppConfigSnapshot` export/import round-trips `SafeMap` on `BackupUploadOnly` and rejects
///      `SafeMap` on non-backup roots.
#[test]
fn test_policy_toggle_clears_name_rejections_preserves_waf_forbidden_and_snapshot() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("toggle.sqlite")).unwrap();
    let backup_dir = tmp.path().join("BackupDir");
    let tw_dir = tmp.path().join("TwoWayDir");
    fs::create_dir_all(&backup_dir).unwrap();
    fs::create_dir_all(&tw_dir).unwrap();
    let mt = MountTable::from_mount_points(std::iter::empty::<PathBuf>());

    let backup_root = initialize_sync_root(
        &store,
        &mt,
        "100",
        "BackupDir",
        SyncMode::BackupUploadOnly,
        &backup_dir,
        None,
    )
    .unwrap();
    let tw_root = initialize_sync_root(
        &store,
        &mt,
        "200",
        "TwoWayDir",
        SyncMode::ActiveTwoWay,
        &tw_dir,
        None,
    )
    .unwrap();

    // Seed all four rejection categories on backup_root.
    store
        .bulk_upsert_rejected_uploads(&[
            NewRejectedUpload {
                sync_root_id: backup_root.id,
                rel_path: "trailing_space ".to_string(),
                item_type: ItemType::File,
                size: 12,
                mtime_ns: 100,
                reason: UploadRejectionReason::InvalidName,
                message: "trailing space rejected".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: backup_root.id,
                rel_path: "svd_v11_v1".to_string(),
                item_type: ItemType::Folder,
                size: 0,
                mtime_ns: 100,
                reason: UploadRejectionReason::CaseCollision,
                message: "case collision rejected".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: backup_root.id,
                rel_path: "waf_payload.php".to_string(),
                item_type: ItemType::File,
                size: 256,
                mtime_ns: 100,
                reason: UploadRejectionReason::Forbidden,
                message: BOX_EDGE_WAF_BLOCKED_MESSAGE.to_string(),
            },
            NewRejectedUpload {
                sync_root_id: backup_root.id,
                rel_path: "oversized.bin".to_string(),
                item_type: ItemType::File,
                size: 10 * GIB,
                mtime_ns: 100,
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                message: "exceeds limit".to_string(),
            },
        ])
        .unwrap();

    // Toggle Skip -> SafeMap: clear ONLY InvalidName + CaseCollision.
    store
        .set_root_incompatible_name_policy(backup_root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    let mut cleared = store
        .delete_rejected_uploads_by_reason(backup_root.id, UploadRejectionReason::InvalidName)
        .unwrap();
    cleared.extend(
        store
            .delete_rejected_uploads_by_reason(backup_root.id, UploadRejectionReason::CaseCollision)
            .unwrap(),
    );
    cleared.sort();
    assert_eq!(
        cleared,
        vec!["svd_v11_v1".to_string(), "trailing_space ".to_string()]
    );

    let remaining = store
        .list_rejected_uploads_for_root(backup_root.id)
        .unwrap();
    assert_eq!(remaining.len(), 2);
    let waf_row = remaining
        .iter()
        .find(|r| r.rel_path == "waf_payload.php")
        .expect("WAF Forbidden rejection must remain completely untouched");
    assert_eq!(waf_row.reason, UploadRejectionReason::Forbidden);
    assert!(is_waf_upload_rejection_message(&waf_row.message));
    assert!(remaining.iter().any(|r| r.rel_path == "oversized.bin"
        && r.reason == UploadRejectionReason::FileSizeLimitExceeded));

    // ConfigSnapshot export preserves SafeMap for backup root and Skip for two-way root.
    let paths = AppPaths::from_root(tmp.path().join("state_root"));
    paths.ensure_dirs().unwrap();
    let mut snapshot = store.export_config_snapshot(&paths).unwrap();
    let snap_backup = snapshot
        .roots
        .iter()
        .find(|r| r.box_folder_id == "100")
        .unwrap();
    assert_eq!(
        snap_backup.incompatible_name_policy,
        IncompatibleNamePolicy::SafeMap
    );
    let snap_tw = snapshot
        .roots
        .iter()
        .find(|r| r.box_folder_id == "200")
        .unwrap();
    assert_eq!(
        snap_tw.incompatible_name_policy,
        IncompatibleNamePolicy::Skip
    );

    // Setting SafeMap on the ActiveTwoWay root in a snapshot fails validation cleanly.
    snapshot
        .roots
        .iter_mut()
        .find(|r| r.box_folder_id == "200")
        .unwrap()
        .incompatible_name_policy = IncompatibleNamePolicy::SafeMap;
    let validation = store
        .validate_and_import_config_snapshot(&paths, &snapshot, true, true)
        .unwrap();
    assert!(!validation.valid);
    assert!(
        validation
            .issues
            .iter()
            .any(|issue| issue.code == "unsupported_incompatible_name_policy"),
        "SafeMap on ActiveTwoWay root must fail snapshot validation: {:?}",
        validation.issues
    );
    assert_eq!(
        store.get_root_incompatible_name_policy(tw_root.id).unwrap(),
        IncompatibleNamePolicy::Skip
    );
}

/// 9B (POSIX). End-to-end `Skip <-> SafeMap` toggle & WAF `403` scope boundary:
///    - Enabling `SafeMap` clears `InvalidName` + `CaseCollision` while leaving WAF `Forbidden`
///      completely untouched (and never mapping WAF-blocked files).
///    - Toggling `SafeMap -> Skip` preserves all already-mapped tracked Box items intact across
///      subsequent rescans (0 deletions!) while skipping brand-new invalid/colliding files into
///      `rejected_uploads`.
#[cfg(not(windows))]
#[tokio::test]
async fn test_toggle_skip_safemap_waf_scope_boundary_and_preserve_tracked_items() {
    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorWithLimit(50))
        .unwrap();

    // Configure Box mock to return edge WAF HTML 403 for `waf_trigger.php`.
    h.state
        .lock()
        .unwrap()
        .waf_blocked_names
        .insert("waf_trigger.php".to_string());

    fs::write(h.sync_dir.join("plain.txt"), b"plain-ok").unwrap();
    fs::write(h.sync_dir.join("waf_trigger.php"), b"<?php echo 'waf'; ?>").unwrap();
    fs::write(h.sync_dir.join("bad trail "), b"trailing-space-file").unwrap();
    fs::write(h.sync_dir.join("dup_A.txt"), b"dup-winner").unwrap();
    std::thread::sleep(Duration::from_millis(25));
    fs::write(h.sync_dir.join("dup_a.txt"), b"dup-loser").unwrap();

    // Pass 1 under Skip: plain + dup_A upload; waf_trigger -> Forbidden, bad trail -> InvalidName, dup_a -> CaseCollision.
    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep1,
            SyncRunReport::Completed {
                uploads: 2,
                case_collisions_skipped: 1,
                ..
            }
        ),
        "unexpected Pass 1 report: {rep1:?}"
    );
    let waf_rej1 = h
        .store
        .get_rejected_upload(h.root.id, "waf_trigger.php")
        .unwrap()
        .expect("waf_trigger.php must be rejected as Forbidden");
    assert_eq!(waf_rej1.reason, UploadRejectionReason::Forbidden);
    assert!(is_waf_upload_rejection_message(&waf_rej1.message));
    assert_eq!(
        h.store
            .get_rejected_upload(h.root.id, "bad trail ")
            .unwrap()
            .unwrap()
            .reason,
        UploadRejectionReason::InvalidName
    );
    assert_eq!(
        h.store
            .get_rejected_upload(h.root.id, "dup_a.txt")
            .unwrap()
            .unwrap()
            .reason,
        UploadRejectionReason::CaseCollision
    );

    // Toggle Skip -> SafeMap and clear InvalidName + CaseCollision only (WAF Forbidden stays untouched).
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    h.store
        .delete_rejected_uploads_by_reason(h.root.id, UploadRejectionReason::InvalidName)
        .unwrap();
    h.store
        .delete_rejected_uploads_by_reason(h.root.id, UploadRejectionReason::CaseCollision)
        .unwrap();

    // Pass 2 under SafeMap: bad trail + dup_a upload via SafeMap; waf_trigger.php remains Forbidden untouched!
    let rep2 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2,
            SyncRunReport::Completed {
                uploads: 2,
                uploads_rejected: 0,
                case_collisions_skipped: 0,
                ..
            }
        ),
        "unexpected Pass 2 SafeMap report: {rep2:?}"
    );
    let bad_tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "bad trail ")
        .unwrap()
        .expect("bad trail must be uploaded under SafeMap");
    let dup_tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "dup_a.txt")
        .unwrap()
        .expect("dup_a.txt must be uploaded under SafeMap");
    assert!(bad_tracked.remote_name.is_some());
    assert!(dup_tracked.remote_name.is_some());
    let waf_rej2 = h
        .store
        .get_rejected_upload(h.root.id, "waf_trigger.php")
        .unwrap()
        .expect("WAF Forbidden rejection must remain untouched after SafeMap enable");
    assert_eq!(waf_rej2.reason, UploadRejectionReason::Forbidden);
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "waf_trigger.php")
        .unwrap()
        .is_none());

    // Editing waf_trigger.php under SafeMap triggers reactive gzip backup wrapping (`uploads: 1`)
    // into `<name>.obs-waf-<8hex>.gz` with metadata persisted in `wrapped_backup_items` and `.openboxsync-namemap.json`!
    fs::write(
        h.sync_dir.join("waf_trigger.php"),
        b"<?php echo 'waf-v2'; ?>",
    )
    .unwrap();
    bump_mtime_forward(&h.sync_dir.join("waf_trigger.php"), 5);
    let rep2b = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2b,
            SyncRunReport::Completed {
                uploads: 1,
                uploads_rejected: 0,
                ..
            }
        ),
        "expected SafeMap to gzip-wrap WAF-blocked file on upload, got {rep2b:?}"
    );
    assert!(h
        .store
        .get_rejected_upload(h.root.id, "waf_trigger.php")
        .unwrap()
        .is_none());
    let waf_tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "waf_trigger.php")
        .unwrap()
        .expect("waf_trigger.php must now be tracked as gzip-wrapped");
    let waf_rn = waf_tracked
        .remote_name
        .as_deref()
        .expect("wrapped WAF file must carry remote_name");
    assert!(waf_rn.contains(".obs-waf-") && waf_rn.ends_with(".gz"));
    assert!(h
        .store
        .get_wrapped_backup_by_box_id(&waf_tracked.box_id)
        .unwrap()
        .is_some());

    // Toggle SafeMap -> Skip and add brand-new invalid & case-colliding files.
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::Skip)
        .unwrap();
    fs::write(h.sync_dir.join("brand_new\ninvalid.pdf"), b"new-bad").unwrap();
    fs::write(h.sync_dir.join("fresh_X.txt"), b"fresh-winner").unwrap();
    std::thread::sleep(Duration::from_millis(25));
    fs::write(h.sync_dir.join("fresh_x.txt"), b"fresh-loser").unwrap();

    // Pass 3 & Pass 4 (two consecutive rescans under Skip):
    // - 0 remote deletions! Previously tracked mapped items stay intact in SQLite, Box, and sidecar.
    // - Brand-new invalid & colliding files are skipped into rejected_uploads.
    let rep3 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep3,
            SyncRunReport::Completed {
                uploads: 1,
                remote_deletes: 0,
                case_collisions_skipped: 1,
                ..
            }
        ),
        "unexpected Pass 3 SafeMap->Skip report: {rep3:?}"
    );
    let rep4 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep4,
            SyncRunReport::Completed {
                uploads: 0,
                remote_deletes: 0,
                ..
            }
        ),
        "unexpected Pass 4 SafeMap->Skip report: {rep4:?}"
    );

    // Previously mapped items preserved untouched!
    let bad_after = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "bad trail ")
        .unwrap()
        .expect("previously mapped bad trail must stay tracked after SafeMap->Skip");
    let dup_after = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "dup_a.txt")
        .unwrap()
        .expect("previously mapped dup_a.txt must stay tracked after SafeMap->Skip");
    assert_eq!(bad_after.box_id, bad_tracked.box_id);
    assert_eq!(bad_after.remote_name, bad_tracked.remote_name);
    assert_eq!(dup_after.box_id, dup_tracked.box_id);
    assert_eq!(dup_after.remote_name, dup_tracked.remote_name);

    {
        let st = h.state.lock().unwrap();
        assert!(st.files.contains_key(&bad_tracked.box_id));
        assert!(st.files.contains_key(&dup_tracked.box_id));
        let root_map = st
            .read_namemap_in_folder("0")
            .expect("root sidecar must stay intact after SafeMap->Skip");
        assert_eq!(root_map.entries.len(), 3);
        let waf_entry = root_map
            .entries
            .get(waf_rn)
            .expect("wrapped WAF entry must stay in sidecar after SafeMap->Skip");
        assert_eq!(waf_entry.reason, NameMapReason::SecurityFilter);
        assert_eq!(
            waf_entry.content_encoding,
            Some(BackupContentEncoding::Gzip)
        );
    }

    // Brand-new invalid/colliding files rejected cleanly under Skip.
    assert_eq!(
        h.store
            .get_rejected_upload(h.root.id, "brand_new\ninvalid.pdf")
            .unwrap()
            .unwrap()
            .reason,
        UploadRejectionReason::InvalidName
    );
    assert_eq!(
        h.store
            .get_rejected_upload(h.root.id, "fresh_x.txt")
            .unwrap()
            .unwrap()
            .reason,
        UploadRejectionReason::CaseCollision
    );
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "fresh_X.txt")
        .unwrap()
        .is_some());
}

/// 10 (Cross-Platform). `10,000`-File `IncompatibleNamePolicy::Skip` Zero-Regression Benchmark:
///    - 100 directories x 100 clean files = 10,000 files on a `BackupUploadOnly` `Skip` root.
///    - Verifies `has_mapped_names_for_root == false`, 0 `.openboxsync-namemap.json` API calls,
///      exact upload of 5 modified files while skipping 9,995 unchanged files, 0 Box calls on a
///      pure steady-state rescan, 0 sidecar probes on clean-folder restore, and fast completion.
#[tokio::test]
async fn test_ten_thousand_file_skip_namemap_zero_regression_benchmark() {
    const NUM_DIRS: usize = 100;
    const FILES_PER_DIR: usize = 100;
    const TOTAL_FILES: usize = NUM_DIRS * FILES_PER_DIR;

    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    assert_eq!(
        h.store
            .get_root_incompatible_name_policy(h.root.id)
            .unwrap(),
        IncompatibleNamePolicy::Skip
    );
    assert!(!h.store.has_mapped_names_for_root(h.root.id).unwrap());

    // 1. Create 100 dirs x 100 clean files = 10,000 files on disk.
    let setup_start = Instant::now();
    for d in 0..NUM_DIRS {
        let dir_path = h.sync_dir.join(format!("dir_{d:03}"));
        fs::create_dir(&dir_path).unwrap();
        for f in 0..FILES_PER_DIR {
            let content = format!("clean-d{d:03}-f{f:03}\n");
            fs::write(
                dir_path.join(format!("file_{f:03}.txt")),
                content.as_bytes(),
            )
            .unwrap();
        }
    }

    // 2. Scan real disk metadata once and seed SQLite `tracked_items` + mock Box state as baseline.
    let trust_inodes = h.mount_table.supports_reliable_posix_inodes(&h.sync_dir);
    let scan_out =
        scan_local_tree_checked(&h.sync_dir, &IgnoreFilter::default(), None, trust_inodes).unwrap();
    assert_eq!(scan_out.entries.len(), NUM_DIRS + TOTAL_FILES);

    let now_str = format_utc(chrono::Utc::now());
    let mut tracked_batch: Vec<TrackedItem> = Vec::with_capacity(scan_out.entries.len());
    let mut folder_ids_by_rel: HashMap<String, String> = HashMap::new();
    {
        let mut st = h.state.lock().unwrap();
        for entry in scan_out
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::Folder)
        {
            let fid = st.alloc_id("dir");
            st.folders.insert(
                fid.clone(),
                MockBoxFolder {
                    id: fid.clone(),
                    name: entry.name.clone(),
                    parent_id: Some("0".to_string()),
                    etag: 1,
                },
            );
            folder_ids_by_rel.insert(entry.rel_path.clone(), fid.clone());
            tracked_batch.push(TrackedItem {
                box_id: fid,
                sync_root_id: h.root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: entry.rel_path.clone(),
                name: entry.name.clone(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some("2026-12-20T12:00:00Z".to_string()),
                local_mtime_ns: Some(entry.mtime_ns),
                local_dev: entry.dev,
                local_ino: entry.ino,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_str.clone()),
                updated_at: now_str.clone(),
                remote_name: None,
            });
        }
        for entry in scan_out
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::File)
        {
            let (parent_rel, _) = entry.rel_path.rsplit_once('/').unwrap();
            let parent_id = folder_ids_by_rel.get(parent_rel).unwrap().clone();
            let fid = st.alloc_id("file");
            let content = format!(
                "clean-d{}-f{}\n",
                parent_rel.trim_start_matches("dir_"),
                entry
                    .name
                    .trim_start_matches("file_")
                    .trim_end_matches(".txt")
            )
            .into_bytes();
            let sha = sha1_hex(&content);
            st.files.insert(
                fid.clone(),
                MockBoxFile {
                    id: fid.clone(),
                    name: entry.name.clone(),
                    parent_id: parent_id.clone(),
                    bytes: Arc::new(content),
                    sha1: sha.clone(),
                    etag: 1,
                },
            );
            tracked_batch.push(TrackedItem {
                box_id: fid,
                sync_root_id: h.root.id,
                parent_box_id: Some(parent_id),
                item_type: ItemType::File,
                rel_path: entry.rel_path.clone(),
                name: entry.name.clone(),
                size: entry.size as i64,
                sha1: Some(sha),
                etag: Some("1".to_string()),
                remote_modified_at: Some("2026-12-20T12:00:00Z".to_string()),
                local_mtime_ns: Some(entry.mtime_ns),
                local_dev: entry.dev,
                local_ino: entry.ino,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_str.clone()),
                updated_at: now_str.clone(),
                remote_name: None,
            });
        }
    }
    h.store.bulk_upsert_tracked_items(&tracked_batch).unwrap();
    let setup_ms = setup_start.elapsed().as_millis();

    // 3. Modify 5 files across 5 subdirectories and benchmark delta reconciliation.
    let modified_rels = [
        "dir_000/file_000.txt",
        "dir_025/file_050.txt",
        "dir_050/file_025.txt",
        "dir_075/file_099.txt",
        "dir_099/file_001.txt",
    ];
    for (idx, rel) in modified_rels.iter().enumerate() {
        let p = h.sync_dir.join(rel);
        let new_bytes = format!("modified-namemap-bench-{idx}-{rel}\n").into_bytes();
        fs::write(&p, &new_bytes).unwrap();
        bump_mtime_forward(&p, 5);
    }
    h.state.lock().unwrap().reset_counters();

    let delta_start = Instant::now();
    let rep_delta = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    let delta_ms = delta_start.elapsed().as_millis();

    assert!(
        matches!(
            rep_delta,
            SyncRunReport::Completed {
                uploads: 5,
                remote_deletes: 0,
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected delta benchmark report: {rep_delta:?}"
    );
    assert!(!h.store.has_mapped_names_for_root(h.root.id).unwrap());
    {
        let st = h.state.lock().unwrap();
        assert_eq!(
            st.namemap_api_hits, 0,
            "Skip root must make 0 .openboxsync-namemap.json Box API calls"
        );
        assert_eq!(st.invalid_box_name_api_hits, 0);
        assert!(
            st.total_requests <= 10,
            "expected only 5 file version uploads on Skip delta pass, got {} requests",
            st.total_requests
        );
    }

    // 4. Pure steady-state reconciliation over 10,000 unchanged files: 0 Box API calls!
    h.state.lock().unwrap().reset_counters();
    let steady_start = Instant::now();
    let rep_steady = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    let steady_ms = steady_start.elapsed().as_millis();
    eprintln!(
        "[bench] 10,000-file Skip namemap zero-regression: setup={setup_ms} ms, \
         delta_5_edits={delta_ms} ms, steady_0_edits={steady_ms} ms"
    );

    assert!(
        matches!(
            rep_steady,
            SyncRunReport::Completed {
                actions_executed: 0,
                uploads: 0,
                remote_deletes: 0,
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected steady-state report: {rep_steady:?}"
    );
    {
        let st = h.state.lock().unwrap();
        assert_eq!(st.total_requests, 0);
        assert_eq!(st.namemap_api_hits, 0);
    }
    assert!(
        steady_ms < 30_000,
        "10,000-file Skip steady-state scan took too long ({steady_ms} ms)"
    );

    // 5. Restore on a clean folder without `.openboxsync-namemap.json` incurs 0 sidecar downloads.
    let restore_client = make_api_client(&h.server_uri, 0);
    let restore_audit = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: h.sync_dir.clone(),
            prefix: Some("dir_000".to_string()),
            dry_run: false,
            verify_only: true,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 4,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(restore_audit.files_skipped_verified, FILES_PER_DIR);
    assert_eq!(restore_audit.files_missing, 0);
    assert_eq!(restore_audit.files_mismatched, 0);
    assert_eq!(h.state.lock().unwrap().namemap_api_hits, 0);
}

/// 11 (POSIX). `BackupDeletePolicy::KeepOnBox` + `SafeMap` archived sidecar preservation:
///    - Upload `"alpha.txt "` and `"beta\n.pdf"` under `KeepOnBox` + `SafeMap`.
///    - Delete `"alpha.txt "` locally (Box retains archived file; SQLite drops tracked row) and
///      add `"gamma.txt "` -> `.openboxsync-namemap.json` MUST preserve `"alpha.txt "` alongside
///      `"beta\n.pdf"` and `"gamma.txt "`.
///    - Delete remaining local files too (0 local mapped rows in SQLite) -> sidecar is NOT trashed
///      and preserves all 3 archived Box entries so SQLite-free `execute_verified_restore` restores
///      all 3 archived files with their exact original Linux names!
#[cfg(not(windows))]
#[tokio::test]
async fn test_keep_on_box_preserves_archived_namemap_entries_for_sqlite_free_restore() {
    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::KeepOnBox)
        .unwrap();
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();

    let alpha_bytes = b"archived-alpha-payload";
    let beta_bytes = b"archived-beta-payload";
    let gamma_bytes = b"archived-gamma-payload";
    fs::write(h.sync_dir.join("alpha.txt "), alpha_bytes).unwrap();
    fs::write(h.sync_dir.join("beta\n.pdf"), beta_bytes).unwrap();

    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            uploads: 2,
            uploads_rejected: 0,
            ..
        }
    ));

    // Delete `alpha .txt` locally and add `gamma .txt`: `KeepOnBox` archives `alpha .txt` on Box
    // and drops its SQLite tracked row; rewriting `.openboxsync-namemap.json` for `gamma .txt`
    // must preserve `alpha .txt`'s active Box mapping!
    fs::remove_file(h.sync_dir.join("alpha.txt ")).unwrap();
    fs::write(h.sync_dir.join("gamma.txt "), gamma_bytes).unwrap();
    let rep2 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            uploads: 1,
            remote_deletes: 0,
            ..
        }
    ));
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "alpha.txt ")
        .unwrap()
        .is_none());
    {
        let st = h.state.lock().unwrap();
        let nm = st
            .read_namemap_in_folder("0")
            .expect("sidecar must remain present");
        assert_eq!(
            nm.entries.len(),
            3,
            "archived alpha + live beta + live gamma must all stay in sidecar: {:?}",
            nm.entries
        );
    }

    // Delete the remaining two local files too (`0` mapped rows in SQLite).
    // Even with a fresh non-empty trigger or explicit dirty flush, Box still holds all 3 archived
    // files, so the sidecar MUST stay intact and never be trashed!
    fs::remove_file(h.sync_dir.join("beta\n.pdf")).unwrap();
    fs::remove_file(h.sync_dir.join("gamma.txt ")).unwrap();
    let rep3 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep3,
        SyncRunReport::Completed {
            remote_deletes: 0,
            ..
        }
    ));
    assert!(!h.store.has_mapped_names_for_root(h.root.id).unwrap());

    // SQLite-free restore reconstructs ALL 3 archived files with exact original filenames & bytes!
    let restore_client = make_api_client(&h.server_uri, 0);
    let restore_dir = tmp.path().join("keep_on_box_restore");
    let restore_rep = execute_verified_restore(
        &restore_client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(restore_rep.files_downloaded, 3);
    assert_eq!(restore_rep.files_failed, 0);
    assert!(restore_rep.warnings.is_empty());
    assert_eq!(
        fs::read(restore_dir.join("alpha.txt ")).unwrap(),
        alpha_bytes
    );
    assert_eq!(
        fs::read(restore_dir.join("beta\n.pdf")).unwrap(),
        beta_bytes
    );
    assert_eq!(
        fs::read(restore_dir.join("gamma.txt ")).unwrap(),
        gamma_bytes
    );
}

/// 12 (POSIX). Remote non-sidecar collision cleanup when last mapped child is deleted:
///    - Pre-seed a non-OpenBoxSync user file named `.openboxsync-namemap.json` on Box.
///    - Upload `"bad.txt "` under `SafeMap` -> hits `RemoteNonSidecarCollision`, records
///      `NameConflict` rejection (`size == 0 && mtime_ns == 0`), preserves Box's user file, and
///      leaves `pending_namemap_parents` dirty.
///    - Delete `"bad.txt "` locally (`MirrorWithLimit(50)`) and reconcile -> now `expected` is
///      empty; `pending_namemap_parents` AND the stale `NameConflict` rejection MUST clear cleanly
///      while Box's user file remains untouched, and the next steady-state rescan makes 0 API calls!
#[cfg(not(windows))]
#[tokio::test]
async fn test_remote_non_sidecar_collision_empty_expected_clears_pending_and_rejection() {
    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorWithLimit(50))
        .unwrap();
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();

    let user_box_bytes = b"pre-existing non-openboxsync user json notes".to_vec();
    {
        let mut st = h.state.lock().unwrap();
        let fid = st.alloc_id("user-nm");
        st.files.insert(
            fid.clone(),
            MockBoxFile {
                id: fid,
                name: BACKUP_NAMEMAP_FILENAME.to_string(),
                parent_id: "0".to_string(),
                bytes: Arc::new(user_box_bytes.clone()),
                sha1: sha1_hex(&user_box_bytes),
                etag: 1,
            },
        );
    }

    fs::write(h.sync_dir.join("bad.txt "), b"mapped-child").unwrap();
    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(rep1, SyncRunReport::Completed { uploads: 1, .. }));
    let rej1 = h
        .store
        .get_rejected_upload(h.root.id, BACKUP_NAMEMAP_FILENAME)
        .unwrap()
        .expect("RemoteNonSidecarCollision must record NameConflict rejection");
    assert_eq!(rej1.reason, UploadRejectionReason::NameConflict);
    assert_eq!(rej1.size, 0);
    assert_eq!(rej1.mtime_ns, 0);
    assert!(!load_pending_namemap_parents(&h.store, h.root.id)
        .unwrap()
        .is_empty());
    assert_eq!(
        h.state
            .lock()
            .unwrap()
            .read_raw_file_in_folder("0", BACKUP_NAMEMAP_FILENAME)
            .as_deref(),
        Some(user_box_bytes.as_slice())
    );

    // Delete the mapped file locally and reconcile: expected entries are now empty!
    fs::remove_file(h.sync_dir.join("bad.txt ")).unwrap();
    let rep2 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            remote_deletes: 1,
            ..
        }
    ));
    assert!(
        load_pending_namemap_parents(&h.store, h.root.id)
            .unwrap()
            .is_empty(),
        "pending_namemap_parents must clear once expected entries are empty"
    );
    assert!(
        h.store
            .get_rejected_upload(h.root.id, BACKUP_NAMEMAP_FILENAME)
            .unwrap()
            .is_none(),
        "stale remote non-sidecar collision rejection must clear once no mapped items remain"
    );
    assert_eq!(
        h.state
            .lock()
            .unwrap()
            .read_raw_file_in_folder("0", BACKUP_NAMEMAP_FILENAME)
            .as_deref(),
        Some(user_box_bytes.as_slice()),
        "user-owned Box .openboxsync-namemap.json must remain 100% untouched"
    );

    // Next rescan must make 0 Box API calls (zero retry loop!).
    h.state.lock().unwrap().reset_counters();
    let rep3 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep3,
        SyncRunReport::Completed {
            actions_executed: 0,
            ..
        }
    ));
    assert_eq!(h.state.lock().unwrap().total_requests, 0);
}

/// 13. HTTP `412 PreconditionFailed` concurrent sidecar race protection (both update and trash):
///    - Update 412 race: re-lists folder, re-downloads & validates the newer sidecar, re-merges
///      both hosts' entries, and retries strictly with the fresh `If-Match` ETag (NEVER `None`!).
///    - Trash 412 race: when another host concurrently adds an active entry before our `DELETE`,
///      re-lists & re-merges and aborts the stale trash instead of deleting with `etag = None`!
#[tokio::test]
async fn test_namemap_sidecar_412_race_remerges_update_and_aborts_stale_trash() {
    use openboxsync_core::safe_namemap::{sync_box_folder_namemap, SidecarSyncOutcome};

    struct RaceSidecarState {
        etag: u64,
        sidecar_bytes: Vec<u8>,
        active_children: Vec<String>,
        inject_412_on_update: bool,
        inject_412_on_delete: bool,
        update_if_matches: Vec<Option<String>>,
        delete_if_matches: Vec<Option<String>>,
        trashed: bool,
    }

    struct RaceSidecarResponder(Arc<Mutex<RaceSidecarState>>);

    impl Respond for RaceSidecarResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let path = req.url.path();
            let method = req.method.as_str();
            let mut st = self.0.lock().unwrap();

            if method == "GET" && path == "/2.0/folders/fld-race/items" {
                let mut entries = Vec::new();
                if !st.trashed {
                    entries.push(json!({
                        "id": "nm-race-1",
                        "type": "file",
                        "name": BACKUP_NAMEMAP_FILENAME,
                        "size": st.sidecar_bytes.len(),
                        "sha1": sha1_hex(&st.sidecar_bytes),
                        "etag": st.etag.to_string(),
                        "item_status": "active",
                        "parent": { "id": "fld-race", "type": "folder" }
                    }));
                }
                for (i, child_name) in st.active_children.iter().enumerate() {
                    entries.push(json!({
                        "id": format!("child-{i}"),
                        "type": "file",
                        "name": child_name,
                        "size": 10,
                        "sha1": sha1_hex(b"0123456789"),
                        "etag": "1",
                        "item_status": "active",
                        "parent": { "id": "fld-race", "type": "folder" }
                    }));
                }
                return ResponseTemplate::new(200).set_body_json(json!({ "entries": entries }));
            }

            if method == "GET" && path == "/2.0/files/nm-race-1/content" {
                return ResponseTemplate::new(200).set_body_bytes(st.sidecar_bytes.clone());
            }

            if method == "POST" && path == "/api/2.0/files/nm-race-1/content" {
                let if_match = req
                    .headers
                    .get("if-match")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                st.update_if_matches.push(if_match.clone());
                if st.inject_412_on_update {
                    st.inject_412_on_update = false;
                    // Simulate sibling host concurrently adding active child `host_c__obx_cccccccc.txt`.
                    st.active_children
                        .push("host_c__obx_cccccccc.txt".to_string());
                    let mut m: BackupNameMapManifest =
                        serde_json::from_slice(&st.sidecar_bytes).unwrap();
                    m.entries.insert(
                        "host_c__obx_cccccccc.txt".to_string(),
                        BackupNameMapEntry {
                            original_name: "host_c ".to_string(),
                            item_type: ItemType::File,
                            reason: NameMapReason::InvalidName,
                            sha256_tag: "cccccccc".to_string(),
                            content_encoding: None,
                            original_size: None,
                            original_sha256: None,
                            original_sha1: None,
                        },
                    );
                    st.sidecar_bytes = serde_json::to_vec_pretty(&m).unwrap();
                    st.etag += 1;
                    return ResponseTemplate::new(412).set_body_json(json!({
                        "type": "error", "status": 412, "code": "precondition_failed",
                        "message": "ETag mismatch"
                    }));
                }
                if if_match.as_deref() != Some(&st.etag.to_string()) {
                    return ResponseTemplate::new(412).set_body_json(json!({
                        "type": "error", "status": 412, "code": "precondition_failed",
                        "message": "Stale or missing If-Match ETag"
                    }));
                }
                // Extract the uploaded manifest JSON from the multipart body.
                let body_str = String::from_utf8_lossy(&req.body);
                let json_start = body_str.find("\"schema_version\"").unwrap();
                let open_brace = body_str[..json_start].rfind('{').unwrap();
                let close_brace = body_str.rfind('}').unwrap();
                let uploaded_json = body_str[open_brace..=close_brace].as_bytes().to_vec();
                st.sidecar_bytes = uploaded_json;
                st.etag += 1;
                return ResponseTemplate::new(201).set_body_json(json!({
                    "entries": [{
                        "id": "nm-race-1",
                        "type": "file",
                        "name": BACKUP_NAMEMAP_FILENAME,
                        "size": st.sidecar_bytes.len(),
                        "sha1": sha1_hex(&st.sidecar_bytes),
                        "etag": st.etag.to_string(),
                        "item_status": "active",
                        "parent": { "id": "fld-race", "type": "folder" }
                    }]
                }));
            }

            if method == "DELETE" && path == "/2.0/files/nm-race-1" {
                let if_match = req
                    .headers
                    .get("if-match")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                st.delete_if_matches.push(if_match.clone());
                if st.inject_412_on_delete {
                    st.inject_412_on_delete = false;
                    // Simulate another host concurrently adding active child `host_d__obx_dddddddd.txt`
                    // right before our trash request landed!
                    st.active_children
                        .push("host_d__obx_dddddddd.txt".to_string());
                    let mut entries = BTreeMap::new();
                    entries.insert(
                        "host_d__obx_dddddddd.txt".to_string(),
                        BackupNameMapEntry {
                            original_name: "host_d ".to_string(),
                            item_type: ItemType::File,
                            reason: NameMapReason::InvalidName,
                            sha256_tag: "dddddddd".to_string(),
                            content_encoding: None,
                            original_size: None,
                            original_sha256: None,
                            original_sha1: None,
                        },
                    );
                    let m = BackupNameMapManifest::new(entries);
                    st.sidecar_bytes = serde_json::to_vec_pretty(&m).unwrap();
                    st.etag += 1;
                    return ResponseTemplate::new(412).set_body_json(json!({
                        "type": "error", "status": 412, "code": "precondition_failed",
                        "message": "ETag mismatch before delete"
                    }));
                }
                if if_match.as_deref() != Some(&st.etag.to_string()) {
                    return ResponseTemplate::new(412).set_body_json(json!({
                        "type": "error", "status": 412, "code": "precondition_failed",
                        "message": "Stale or missing If-Match ETag on delete"
                    }));
                }
                st.trashed = true;
                return ResponseTemplate::new(204);
            }

            ResponseTemplate::new(404)
        }
    }

    // --- Part A: Update 412 race re-merges concurrent sibling entry with fresh ETag ---
    let mut initial_entries = BTreeMap::new();
    initial_entries.insert(
        "host_a__obx_aaaaaaaa.txt".to_string(),
        BackupNameMapEntry {
            original_name: "host_a ".to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::InvalidName,
            sha256_tag: "aaaaaaaa".to_string(),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );
    let state = Arc::new(Mutex::new(RaceSidecarState {
        etag: 1,
        sidecar_bytes: serde_json::to_vec_pretty(&BackupNameMapManifest::new(initial_entries))
            .unwrap(),
        active_children: vec![
            "host_a__obx_aaaaaaaa.txt".to_string(),
            "host_b__obx_bbbbbbbb.txt".to_string(),
        ],
        inject_412_on_update: true,
        inject_412_on_delete: false,
        update_if_matches: Vec::new(),
        delete_if_matches: Vec::new(),
        trashed: false,
    }));

    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(RaceSidecarResponder(Arc::clone(&state)))
        .mount(&server)
        .await;
    let client = BoxApiClient::new(
        Arc::new(StaticNameMapAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap();

    let mut expected = BTreeMap::new();
    expected.insert(
        "host_b__obx_bbbbbbbb.txt".to_string(),
        BackupNameMapEntry {
            original_name: "host_b ".to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::InvalidName,
            sha256_tag: "bbbbbbbb".to_string(),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );

    let out = sync_box_folder_namemap(&client, "fld-race", None, "", &expected, None)
        .await
        .expect("412 update race must re-list, re-merge, and succeed with fresh ETag");
    assert!(matches!(
        out,
        SidecarSyncOutcome::Uploaded { entries: 3, .. }
    ));
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.update_if_matches,
            vec![Some("1".to_string()), Some("2".to_string())],
            "update retry must NEVER drop If-Match to None"
        );
        let final_m: BackupNameMapManifest = serde_json::from_slice(&st.sidecar_bytes).unwrap();
        assert!(final_m.entries.contains_key("host_a__obx_aaaaaaaa.txt"));
        assert!(final_m.entries.contains_key("host_b__obx_bbbbbbbb.txt"));
        assert!(
            final_m.entries.contains_key("host_c__obx_cccccccc.txt"),
            "concurrently added sibling host entry must be preserved across 412 retry"
        );
    }

    // --- Part B: Trash 412 race aborts stale trash when concurrent host adds a live entry ---
    {
        let mut st = state.lock().unwrap();
        st.active_children.clear(); // makes current sidecar entries appear stale -> attempts trash
        st.inject_412_on_delete = true;
        st.delete_if_matches.clear();
    }
    let out_trash = sync_box_folder_namemap(&client, "fld-race", None, "", &BTreeMap::new(), None)
        .await
        .expect("412 trash race must re-list and preserve newly added active entry");
    assert_eq!(
        out_trash,
        SidecarSyncOutcome::Unchanged,
        "re-merged sidecar now has live host_d entry so stale trash must abort cleanly"
    );
    {
        let st = state.lock().unwrap();
        assert!(
            !st.trashed,
            "sidecar must NOT be trashed after concurrent host added live entry"
        );
        assert_eq!(
            st.delete_if_matches,
            vec![Some("3".to_string())],
            "trash must NEVER retry DELETE with etag = None"
        );
    }
}

/// 15 (Cross-Platform). End-to-End Box Edge WAF `403` HTML Gzip Backup Wrapping Lifecycle:
///    - Simulates real Google Cloud Armor WAF blocking raw `<?php` payloads regardless of filename
///      while accepting deterministic gzip-compressed `.obs-waf-<8hex>.gz` uploads.
///    - Verifies:
///      1. `Skip` mode rejects as `403 Security Filter` (never wraps).
///      2. `SafeMap` + startup/policy sweep clears unwrapped WAF skip and transparently wraps
///         `hack/licenseok/main.go` into `main.go.obs-waf-<8hex>.gz` with `.openboxsync-namemap.json`
///         + `wrapped_backup_items`, followed by a 0-upload steady-state rescan.
///      3. Existing normal file edited to contain `<?php` promotes cleanly to `.obs-waf-*.gz`
///         and trashes the old unwrapped Box file.
///      4. Local edit of an already-wrapped file uploads a new gzipped version directly to the same
///         Box file ID (even after `SafeMap -> Skip`!) and updates sidecar hashes/size.
///      5. Local move/rename of a wrapped file preserves `.obs-waf-*.gz` naming, uncompressed
///         `tracked_items.size`/`sha1`, `wrapped_backup_items`, and updates both sidecars.
///      6. Full SQLite-free `execute_verified_restore`, `--verify-only` (match & tamper), and
///         `--prefix` restore exact byte-for-byte plaintext.
///      7. Anti-loop guard: when even `.gz` triggers WAF `403`, records
///         `BOX_EDGE_WAF_BLOCKED_AFTER_WRAP_MESSAGE` and startup sweep never retries it.
///      8. Mirror-delete removes Box `.gz`, cascades `wrapped_backup_items` + atomic hint, and
///         auto-trashes the empty sidecar.
#[tokio::test]
async fn test_waf_gzip_backup_full_lifecycle_edit_promote_move_delete_antiloop_and_restore() {
    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorWithLimit(50))
        .unwrap();

    // Real Cloud Armor behavior: block ANY upload whose raw body contains `<?php`.
    {
        let mut st = h.state.lock().unwrap();
        st.waf_blocked_payload_substrings.push(b"<?php".to_vec());
    }

    let hack_dir = h.sync_dir.join("hack").join("licenseok");
    fs::create_dir_all(&hack_dir).unwrap();
    let main_v1 = b"package main\nfunc addLicense() {\n\t// case \".php\": prefix(\"<?php\", \"// \", \"?>\")\n}\n";
    let normal_v1 = b"package normal\nfunc hello() {}\n";
    let anchor_bytes = b"keep-root-non-empty\n";
    fs::write(hack_dir.join("main.go"), main_v1).unwrap();
    fs::write(h.sync_dir.join("normal.go"), normal_v1).unwrap();
    fs::write(h.sync_dir.join("anchor.txt"), anchor_bytes).unwrap();

    // 1. Under Skip: `normal.go` + `anchor.txt` upload; `hack/licenseok/main.go` hits 403 Security Filter.
    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep1,
            SyncRunReport::Completed {
                uploads: 2,
                uploads_rejected: 1,
                ..
            }
        ),
        "unexpected Skip pass report: {rep1:?}"
    );
    let rej1 = h
        .store
        .get_rejected_upload(h.root.id, "hack/licenseok/main.go")
        .unwrap()
        .expect("Skip mode must record WAF Forbidden rejection");
    assert_eq!(rej1.reason, UploadRejectionReason::Forbidden);
    assert!(is_waf_upload_rejection_message(&rej1.message));
    assert!(!is_waf_upload_rejection_after_wrap_message(&rej1.message));

    // 2. Enable SafeMap and run startup/policy legacy WAF sweep.
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    let swept = h
        .store
        .clear_legacy_waf_rejections_for_safemap_roots()
        .unwrap();
    assert_eq!(
        swept,
        vec![(h.root.id, vec!["hack/licenseok/main.go".to_string()])]
    );

    let rep2 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2,
            SyncRunReport::Completed {
                uploads: 1,
                uploads_rejected: 0,
                ..
            }
        ),
        "expected SafeMap to gzip-wrap licenseok/main.go cleanly, got {rep2:?}; rej={:?}; op_log={:?}",
        h.store.list_rejected_uploads_for_root(h.root.id).unwrap(),
        h.state.lock().unwrap().op_log
    );
    let main_tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "hack/licenseok/main.go")
        .unwrap()
        .expect("main.go must be tracked after gzip wrap");
    assert_eq!(main_tracked.size, main_v1.len() as i64);
    let main_box_name = main_tracked
        .remote_name
        .clone()
        .expect("wrapped file must set remote_name");
    assert!(main_box_name.starts_with("main.go.obs-waf-") && main_box_name.ends_with(".gz"));
    assert!(h.store.has_wrapped_backups_for_root(h.root.id).unwrap());

    // Steady-state rescan: 0 uploads, 0 rejections!
    let rep2_idle = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2_idle,
            SyncRunReport::Completed {
                uploads: 0,
                uploads_rejected: 0,
                remote_deletes: 0,
                ..
            }
        ),
        "steady-state rescan must do 0 uploads, got {rep2_idle:?}"
    );

    // 3. Edit previously NORMAL `normal.go` so v2 now contains `<?php` -> promotes to `.obs-waf-*.gz`
    //    and trashes the old unwrapped Box file!
    let old_normal_box_id = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "normal.go")
        .unwrap()
        .unwrap()
        .box_id;
    let normal_v2 = b"package normal\nconst phpHeader = \"<?php // generated ?>\"\n";
    fs::write(h.sync_dir.join("normal.go"), normal_v2).unwrap();
    bump_mtime_forward(&h.sync_dir.join("normal.go"), 5);

    let rep3 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep3,
            SyncRunReport::Completed {
                uploads: 1,
                uploads_rejected: 0,
                ..
            }
        ),
        "expected normal.go v2 to promote to gzip-wrapped backup, got {rep3:?}"
    );
    let normal_tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "normal.go")
        .unwrap()
        .unwrap();
    assert_ne!(normal_tracked.box_id, old_normal_box_id);
    assert_eq!(normal_tracked.size, normal_v2.len() as i64);
    assert!(normal_tracked
        .remote_name
        .as_deref()
        .is_some_and(|n| n.starts_with("normal.go.obs-waf-") && n.ends_with(".gz")));
    assert!(
        !h.state
            .lock()
            .unwrap()
            .files
            .contains_key(&old_normal_box_id),
        "old unwrapped Box file must be trashed when promoted to gzip-wrapped backup"
    );

    // 4. Edit already-wrapped `hack/licenseok/main.go` EVEN AFTER toggling SafeMap -> Skip!
    //    Must still upload a new gzipped version to the SAME Box file ID (never raw plaintext under .gz!).
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::Skip)
        .unwrap();
    let main_v2 = b"package main\n// updated v2 with <?php tag and extra license header bytes!\n";
    fs::write(hack_dir.join("main.go"), main_v2).unwrap();
    bump_mtime_forward(&hack_dir.join("main.go"), 10);

    let rep4 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep4,
            SyncRunReport::Completed {
                uploads: 1,
                uploads_rejected: 0,
                ..
            }
        ),
        "editing an existing wrapped file must still upload gzipped version after SafeMap->Skip, got {rep4:?}"
    );
    let main_after_v2 = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "hack/licenseok/main.go")
        .unwrap()
        .unwrap();
    assert_eq!(main_after_v2.box_id, main_tracked.box_id);
    assert_eq!(main_after_v2.size, main_v2.len() as i64);
    let wrapped_rec_v2 = h
        .store
        .get_wrapped_backup_by_box_id(&main_after_v2.box_id)
        .unwrap()
        .unwrap();
    assert_eq!(wrapped_rec_v2.original_size, main_v2.len() as u64);

    // 5. Move/rename wrapped file `hack/licenseok/main.go` -> `moved/helper.go`!
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    let moved_dir = h.sync_dir.join("moved");
    fs::create_dir_all(&moved_dir).unwrap();
    fs::rename(hack_dir.join("main.go"), moved_dir.join("helper.go")).unwrap();

    let rep5 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep5,
            SyncRunReport::Completed {
                uploads_rejected: 0,
                ..
            }
        ),
        "unexpected move pass report: {rep5:?}"
    );
    let helper_tracked = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "moved/helper.go")
        .unwrap()
        .expect("moved wrapped file must be tracked at moved/helper.go");
    assert_eq!(helper_tracked.box_id, main_tracked.box_id);
    assert_eq!(helper_tracked.size, main_v2.len() as i64);
    let helper_box_name = helper_tracked.remote_name.clone().unwrap();
    assert!(
        helper_box_name.starts_with("helper.go.obs-waf-") && helper_box_name.ends_with(".gz"),
        "moved wrapped file must keep .obs-waf-*.gz naming, got {helper_box_name}"
    );
    // Steady-state rescan after move: 0 uploads!
    let rep5_idle = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep5_idle,
        SyncRunReport::Completed {
            uploads: 0,
            uploads_rejected: 0,
            ..
        }
    ));

    // 6. Full SQLite-free `execute_verified_restore`, `--verify-only`, and `--prefix`!
    let restore_dir = tmp.path().join("waf_restored");
    let rest_rep = execute_verified_restore(
        &h.engine.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(rest_rep.files_failed, 0);
    assert_eq!(rest_rep.wrapped_files_restored, 2);
    assert_eq!(
        fs::read(restore_dir.join("moved").join("helper.go")).unwrap(),
        main_v2
    );
    assert_eq!(fs::read(restore_dir.join("normal.go")).unwrap(), normal_v2);

    // `--verify-only` against intact restored tree -> 0 missing, 0 mismatched!
    let ver_ok = execute_verified_restore(
        &h.engine.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: true,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(ver_ok.files_missing, 0);
    assert_eq!(ver_ok.files_mismatched, 0);
    assert_eq!(ver_ok.files_skipped_verified, 3);

    // Corrupt 1 byte locally -> `--verify-only` detects mismatch via SHA-256!
    let mut bad_copy = normal_v2.to_vec();
    bad_copy[0] ^= 0xFF;
    fs::write(restore_dir.join("normal.go"), &bad_copy).unwrap();
    let ver_bad = execute_verified_restore(
        &h.engine.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: true,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(ver_bad.files_mismatched, 1);
    assert_eq!(ver_bad.mismatched_paths, vec!["normal.go".to_string()]);

    // Targeted `--prefix` restore of a single wrapped file!
    let prefix_dir = tmp.path().join("waf_prefix_restore");
    let pfx_rep = execute_verified_restore(
        &h.engine.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: prefix_dir.clone(),
            prefix: Some("moved/helper.go".to_string()),
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(pfx_rep.files_failed, 0);
    assert_eq!(pfx_rep.wrapped_files_restored, 1);
    assert_eq!(
        fs::read(prefix_dir.join("moved").join("helper.go")).unwrap(),
        main_v2
    );

    // 7. Anti-loop guard: block BOTH raw AND wrapped `.gz` name -> records AFTER_WRAP permanent skip.
    let stubborn_box = encode_safe_waf_gzip_box_name("stubborn.php", &HashSet::new());
    {
        let mut st = h.state.lock().unwrap();
        st.waf_blocked_names.insert("stubborn.php".to_string());
        st.waf_blocked_names.insert(stubborn_box);
    }
    fs::write(h.sync_dir.join("stubborn.php"), b"<?php stubborn ?>").unwrap();
    let rep7 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep7,
        SyncRunReport::Completed {
            uploads_rejected: 1,
            ..
        }
    ));
    let stubborn_rej = h
        .store
        .get_rejected_upload(h.root.id, "stubborn.php")
        .unwrap()
        .expect("stubborn.php must be rejected after wrap attempt");
    assert!(is_waf_upload_rejection_after_wrap_message(
        &stubborn_rej.message
    ));
    assert!(
        h.store
            .clear_legacy_waf_rejections_for_safemap_roots()
            .unwrap()
            .is_empty(),
        "startup sweep must NEVER clear already-failed-after-wrap WAF rejections"
    );

    // 8. Mirror-delete both wrapped files -> deletes Box `.gz`, cascades wrapped_backup_items,
    //    clears atomic hint, and auto-trashes empty sidecars!
    fs::remove_file(moved_dir.join("helper.go")).unwrap();
    fs::remove_file(h.sync_dir.join("normal.go")).unwrap();
    let rep8 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep8,
            SyncRunReport::Completed {
                remote_deletes: 2,
                ..
            }
        ),
        "expected 2 wrapped remote deletes, got {rep8:?}; tracked={:?}; op_log={:?}",
        h.store.list_tracked_items_for_root(h.root.id).unwrap(),
        h.state.lock().unwrap().op_log
    );
    assert!(!h.store.has_wrapped_backups_for_root(h.root.id).unwrap());
    assert!(h
        .state
        .lock()
        .unwrap()
        .read_namemap_in_folder("0")
        .is_none());
}

/// 16 (Cross-Platform). Non-BMP Emoji Proactive Validation + Reactive `HTTP 400 item_name_invalid`
///    SafeMap Fallback (for both files and folders) & Round-Trip Restore:
///    - Non-BMP 4-byte emoji file (`report_🧪.pdf`) and folder (`lab_🧪`) are rejected proactively
///      under `Skip` as `InvalidName`, and mapped to BMP-safe Box names under `SafeMap`.
///    - Server-side `HTTP 400 item_name_invalid` on names that pass local `validate_box_item_name`
///      (simulating e.g. Box folder leading-space or future Box naming rules) is recorded as
///      `InvalidName` (NOT `NameConflict`) under `Skip`, and reactively mapped via `SafeMap` on
///      both folder creation and file upload when `SafeMap` is enabled.
#[tokio::test]
async fn test_non_bmp_emoji_proactive_and_reactive_400_safemap_fallback_and_restore() {
    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;

    // Simulate Box rejecting `" leading_dir"` and `" leading_file.txt"` server-side with 400.
    {
        let mut st = h.state.lock().unwrap();
        st.server_invalid_names.insert(" leading_dir".to_string());
        st.server_invalid_names
            .insert(" leading_file.txt".to_string());
    }

    let emoji_dir = h.sync_dir.join("lab_\u{1F9EA}");
    let lead_dir = h.sync_dir.join(" leading_dir");
    fs::create_dir_all(&emoji_dir).unwrap();
    fs::create_dir_all(&lead_dir).unwrap();
    let emoji_payload = b"emoji-experiment-data";
    let lead_payload = b"leading-space-file-data";
    let nested_payload = b"inside-leading-dir";
    fs::write(emoji_dir.join("report_\u{1F9EA}.pdf"), emoji_payload).unwrap();
    fs::write(h.sync_dir.join(" leading_file.txt"), lead_payload).unwrap();
    fs::write(lead_dir.join("ok.txt"), nested_payload).unwrap();

    // 1. Under Skip: emoji folder + reactive-400 folder + reactive-400 file all record `InvalidName` (NOT NameConflict!).
    let _rep_skip = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert_eq!(
        h.store
            .get_rejected_upload(h.root.id, "lab_\u{1F9EA}")
            .unwrap()
            .expect("emoji folder rejected under Skip")
            .reason,
        UploadRejectionReason::InvalidName
    );
    assert_eq!(
        h.store
            .get_rejected_upload(h.root.id, " leading_dir")
            .unwrap()
            .expect("reactive 400 folder must record InvalidName, not NameConflict")
            .reason,
        UploadRejectionReason::InvalidName
    );
    assert_eq!(
        h.store
            .get_rejected_upload(h.root.id, " leading_file.txt")
            .unwrap()
            .expect("reactive 400 file must record InvalidName, not NameConflict")
            .reason,
        UploadRejectionReason::InvalidName
    );

    // 2. Enable SafeMap and clear `InvalidName` rejections -> ALL upload cleanly!
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    let cleared = h
        .store
        .delete_rejected_uploads_by_reason(h.root.id, UploadRejectionReason::InvalidName)
        .unwrap();
    // 4 rows: `lab_🧪`, ` leading_dir`, its child ` leading_dir/ok.txt`, and ` leading_file.txt`.
    assert_eq!(cleared.len(), 4);

    let rep_sm = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep_sm,
            SyncRunReport::Completed {
                uploads: 3,
                uploads_rejected: 0,
                ..
            }
        ),
        "expected all 3 files (emoji + reactive-400 file + child under reactive-400 dir) to upload under SafeMap, got {rep_sm:?}"
    );

    // Verify zero non-BMP Box names exist on mock Box!
    {
        let st = h.state.lock().unwrap();
        for f in st.files.values() {
            assert!(
                !f.name.chars().any(|c| (c as u32) > 0xFFFF),
                "Box file '{}' contains non-BMP character",
                f.name
            );
        }
        for d in st.folders.values() {
            assert!(
                !d.name.chars().any(|c| (c as u32) > 0xFFFF),
                "Box folder '{}' contains non-BMP character",
                d.name
            );
        }
    }

    // 3. SQLite-free restore reconstructs exact original emoji & leading-space paths!
    let restore_dir = tmp.path().join("emoji_and_400_restored");
    let rest = execute_verified_restore(
        &h.engine.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(rest.files_failed, 0);
    assert_eq!(rest.files_downloaded, 3);
    assert_eq!(
        fs::read(
            restore_dir
                .join("lab_\u{1F9EA}")
                .join("report_\u{1F9EA}.pdf")
        )
        .unwrap(),
        emoji_payload
    );
    assert_eq!(
        fs::read(restore_dir.join(" leading_file.txt")).unwrap(),
        lead_payload
    );
    assert_eq!(
        fs::read(restore_dir.join(" leading_dir").join("ok.txt")).unwrap(),
        nested_payload
    );
}

/// 17 (Cross-Platform). SafeMap + WAF Non-Recursive Folder Delete Sidecar Ordering (No Zombies):
///    Proves both the small-folder executor path (`delete_ops.rs`) AND the large missing-folder
///    chunked path (`missing_folder_delete.rs`) flush `.openboxsync-namemap.json` sidecars BEFORE
///    deleting parent folders (`recursive=false`), leaving zero `400 folder_not_empty` zombie
///    folders and zero orphaned sidecars on Box.
#[tokio::test]
async fn test_safemap_and_waf_non_recursive_folder_delete_flushes_sidecar_before_parent_delete_no_zombies(
) {
    use openboxsync_core::db::ExclusionRuleType;

    let tmp = TempDir::new().unwrap();
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();
    // Unanchored exclusion rule forces non-recursive per-item / verified-leaf folder deletes.
    h.store
        .add_exclusion_rule(h.root.id, ExclusionRuleType::Glob, "*.keep")
        .unwrap();

    // Trigger WAF gzip wrapping on `<?php` payloads as well as SafeMap emoji renaming.
    {
        let mut st = h.state.lock().unwrap();
        st.waf_blocked_payload_substrings.push(b"<?php".to_vec());
    }

    // 1. Small nested mapped folder (`<= window_size`, exercises `delete_ops.rs`):
    //    `small_outer/lab_🧪` holds a mapped emoji file AND a WAF-wrapped file so BOTH
    //    `small_outer` and `small_outer/lab_🧪` carry `.openboxsync-namemap.json` sidecars.
    let small_outer = h.sync_dir.join("small_outer");
    let small_inner = small_outer.join("lab_\u{1F9EA}");
    fs::create_dir_all(&small_inner).unwrap();
    fs::write(small_inner.join("report_\u{1F9EA}.pdf"), b"emoji-small").unwrap();
    fs::write(small_inner.join("payload.php"), b"<?php echo 1; ?>").unwrap();

    // 2. Large nested mapped folder (`> window_size=2`, exercises `missing_folder_delete.rs`):
    //    `large_outer/sub_🧪` holds 5 files (emoji + WAF + 3 normal) so Phase A sees the sidecar,
    //    falls back to Phase B/C, and MUST flush sidecars before deleting `sub_🧪` and `large_outer`.
    let large_outer = h.sync_dir.join("large_outer");
    let large_inner = large_outer.join("sub_\u{1F9EA}");
    fs::create_dir_all(&large_inner).unwrap();
    fs::write(large_inner.join("data_\u{1F9EA}.csv"), b"emoji-large").unwrap();
    fs::write(large_inner.join("script.php"), b"<?php echo 2; ?>").unwrap();
    for i in 1..=3usize {
        fs::write(large_inner.join(format!("n{i}.txt")), format!("plain-{i}")).unwrap();
    }

    let rep_up = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep_up,
            SyncRunReport::Completed {
                uploads: 7,
                uploads_rejected: 0,
                ..
            }
        ),
        "expected all 7 mapped/WAF/normal files uploaded, got {rep_up:?}"
    );

    let small_outer_id = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "small_outer")
        .unwrap()
        .unwrap()
        .box_id;
    let small_inner_id = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "small_outer/lab_\u{1F9EA}")
        .unwrap()
        .unwrap()
        .box_id;
    let large_outer_id = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "large_outer")
        .unwrap()
        .unwrap()
        .box_id;
    let large_inner_id = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "large_outer/sub_\u{1F9EA}")
        .unwrap()
        .unwrap()
        .box_id;
    {
        let st = h.state.lock().unwrap();
        assert!(st.read_namemap_in_folder(&small_outer_id).is_some());
        assert!(st.read_namemap_in_folder(&small_inner_id).is_some());
        assert!(st.read_namemap_in_folder(&large_outer_id).is_some());
        assert!(st.read_namemap_in_folder(&large_inner_id).is_some());
    }

    // Delete `small_outer` via standard executor window (`delete_ops.rs`) first!
    h.state.lock().unwrap().reset_counters();
    fs::remove_dir_all(&small_outer).unwrap();
    let rep_del_small = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(rep_del_small, SyncRunReport::Completed { .. }));
    {
        let st = h.state.lock().unwrap();
        assert!(
            !st.folders.contains_key(&small_inner_id) && !st.folders.contains_key(&small_outer_id),
            "small mapped folders must be completely deleted (no 400 zombie); op_log={:?}",
            st.op_log
        );
        assert!(
            !st.op_log
                .iter()
                .any(|e| e.starts_with("DELETE_FOLDER_400_NOT_EMPTY:")),
            "delete_ops must flush sidecar before non-recursive parent delete; op_log={:?}",
            st.op_log
        );
    }

    // Now delete `large_outer` with `window_size = 2` so `missing_folder_delete.rs` handles it!
    h.state.lock().unwrap().reset_counters();
    fs::remove_dir_all(&large_outer).unwrap();
    let chunked_engine = SyncEngine::new(
        h.engine.client.clone(),
        Arc::clone(&h.store),
        h.engine.executor.clone(),
        h.engine.transfer_config.clone(),
        h.engine.policy().clone(),
    )
    .with_backup_streaming_window_size(2)
    .with_backup_subtree_checkpoint_threshold(2);
    let rep_del_large = chunked_engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(rep_del_large, SyncRunReport::Completed { .. }));
    {
        let st = h.state.lock().unwrap();
        assert_eq!(
            st.folders.len(),
            1,
            "only Box root folder '0' should remain after deleting both subtrees (zero zombies); remaining={:?}; op_log={:?}",
            st.folders.keys().collect::<Vec<_>>(),
            st.op_log
        );
        assert!(
            st.files.is_empty(),
            "zero files or orphaned sidecars should remain on Box; remaining={:?}",
            st.files.values().map(|f| &f.name).collect::<Vec<_>>()
        );
        assert!(
            !st.op_log
                .iter()
                .any(|e| e.starts_with("DELETE_FOLDER_400_NOT_EMPTY:")),
            "missing_folder_delete must flush sidecar before non-recursive parent delete; op_log={:?}",
            st.op_log
        );
    }
    assert!(h
        .store
        .list_tracked_items_for_root(h.root.id)
        .unwrap()
        .is_empty());
    assert!(load_pending_namemap_parents(&h.store, h.root.id)
        .unwrap()
        .is_empty());
}

/// 19. Mid-SafeNameMap-sidecar crash-resume across a cold `StateStore`/`SyncEngine` reopen:
///     - Sub-case A (upload crash): Mapped emoji folder/file and WAF gzip-wrapped PHP file upload
///       and persist `pending_namemap_parents:<root_id>` in SQLite, then fail before writing
///       `.openboxsync-namemap.json`. Reopening a fresh `StateStore` + `SyncEngine` against the
///       same DB and running the next pass flushes both sidecars with 0 data re-uploads and
///       converges to a byte-exact SQLite-free verified restore.
///     - Sub-case B (mapped-child delete crash): Deleting the mapped/WAF files inside the folder
///       persists `pending_namemap_parents` then fails on sidecar delete; cold reopen cleanly
///       removes the obsolete sidecar while keeping plain siblings intact.
///     - Sub-case C (non-recursive folder delete crash): Deleting the enclosing folder with a glob
///       exclusion fails on parent sidecar delete; cold reopen cleans the sidecar BEFORE deleting
///       the parent folder with zero `400 folder_not_empty`, zero zombie folders, and empty state.
#[tokio::test]
async fn test_mid_safemap_sidecar_crash_resume_upload_and_delete_convergence() {
    use openboxsync_core::db::ExclusionRuleType;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.sqlite");
    let h = setup_namemap_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB).await;
    h.store
        .set_root_incompatible_name_policy(h.root.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();
    // Unanchored exclusion rule ensures folder deletion exercises non-recursive per-item cleanup.
    h.store
        .add_exclusion_rule(h.root.id, ExclusionRuleType::Glob, "*.keep")
        .unwrap();

    let server_uri = h.server_uri.clone();
    let sync_dir = h.sync_dir.clone();
    let mount_table = h.mount_table.clone();
    let root_id = h.root.id;
    let state = Arc::clone(&h.state);

    let reopen_fresh = || {
        let store = Arc::new(StateStore::open(&db_path).unwrap());
        let root = store
            .list_sync_roots()
            .unwrap()
            .into_iter()
            .find(|r| r.id == root_id)
            .expect("reopened sync root must exist");
        let client = make_api_client(&server_uri, 0);
        let policy = ReconcilePolicy {
            hostname: "namemap-stress-host".to_string(),
            today: Some(NaiveDate::from_ymd_opt(2026, 12, 22).unwrap()),
            ..ReconcilePolicy::default()
        };
        let executor = TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 2,
            heavy_threshold_bytes: 20 * MIB,
        });
        let transfer_config = TransferConfig {
            chunked_threshold_bytes: 20 * MIB,
            part_upload_concurrency: 1,
            hash_buffer_bytes: 64 * KIB as usize,
            enable_delta_plan: false,
        };
        let engine = SyncEngine::new(
            client.clone(),
            Arc::clone(&store),
            executor,
            transfer_config,
            policy,
        )
        .with_mount_table(mount_table.clone());
        (store, root, client, engine)
    };

    {
        let mut st = state.lock().unwrap();
        st.waf_blocked_payload_substrings.push(b"<?php".to_vec());
        st.inject_500_on_namemap_writes_or_deletes = true;
    }

    let proj_dir = sync_dir.join("proj");
    let inner_dir = proj_dir.join("notes_\u{1F9EA}");
    fs::create_dir_all(&inner_dir).unwrap();
    let pdf_bytes = b"mapped-emoji-report-payload".to_vec();
    let php_bytes = b"<?php echo 'hello-safemap'; ?>".to_vec();
    let plain_bytes = b"plain-sibling-stays".to_vec();
    fs::write(inner_dir.join("report_\u{1F9EA}.pdf"), &pdf_bytes).unwrap();
    fs::write(inner_dir.join("handler.php"), &php_bytes).unwrap();
    fs::write(inner_dir.join("plain.txt"), &plain_bytes).unwrap();

    // --- Sub-case A: Crash mid-sidecar flush right after mapped/WAF files upload ---
    let err_a = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .expect_err("expected injected HTTP 500 during sidecar flush");
    assert!(
        err_a.to_string().contains("500") || err_a.to_string().contains("sidecar"),
        "unexpected error on sidecar crash: {err_a}"
    );

    let proj_box_id = h
        .store
        .get_tracked_item_by_rel_path(root_id, "proj")
        .unwrap()
        .expect("proj folder must be tracked")
        .box_id;
    let inner_box_id = h
        .store
        .get_tracked_item_by_rel_path(root_id, "proj/notes_\u{1F9EA}")
        .unwrap()
        .expect("mapped subfolder must be tracked")
        .box_id;
    let pending_after_upload_crash: HashMap<String, String> =
        load_pending_namemap_parents(&h.store, root_id)
            .unwrap()
            .into_iter()
            .collect();
    assert_eq!(
        pending_after_upload_crash
            .get(&proj_box_id)
            .map(String::as_str),
        Some("proj"),
        "proj must stay durably queued in pending_namemap_parents after sidecar crash"
    );
    assert_eq!(
        pending_after_upload_crash
            .get(&inner_box_id)
            .map(String::as_str),
        Some("proj/notes_\u{1F9EA}"),
        "mapped subfolder must stay durably queued in pending_namemap_parents after sidecar crash"
    );
    {
        let st = state.lock().unwrap();
        assert!(
            st.read_namemap_in_folder(&proj_box_id).is_none()
                && st.read_namemap_in_folder(&inner_box_id).is_none(),
            "neither sidecar should exist on Box before crash recovery"
        );
        assert_eq!(
            st.files.len(),
            3,
            "all 3 uploaded data files must already be present on Box"
        );
    }

    // Simulate process death & cold reopen against the same SQLite file and mock Box server.
    let NameMapStressHarness {
        _server,
        store: old_store,
        engine: old_engine,
        ..
    } = h;
    drop(old_engine);
    drop(old_store);
    {
        let mut st = state.lock().unwrap();
        st.inject_500_on_namemap_writes_or_deletes = false;
        st.reset_counters();
    }

    let (store_a, root_a, client_a, engine_a) = reopen_fresh();
    let rep_a = engine_a
        .reconcile_local_full_disk_diff(&root_a)
        .await
        .unwrap();
    assert!(
        matches!(
            rep_a,
            SyncRunReport::Completed {
                uploads: 0,
                uploads_rejected: 0,
                ..
            }
        ),
        "cold reopen recovery should flush sidecars with zero data re-uploads, got {rep_a:?}"
    );
    assert!(
        load_pending_namemap_parents(&store_a, root_id)
            .unwrap()
            .is_empty(),
        "pending_namemap_parents must be empty after upload sidecar recovery"
    );
    {
        let st = state.lock().unwrap();
        let proj_manifest = st
            .read_namemap_in_folder(&proj_box_id)
            .expect("proj sidecar must be flushed after cold reopen");
        assert!(proj_manifest
            .entries
            .values()
            .any(|e| e.original_name == "notes_\u{1F9EA}" && e.item_type == ItemType::Folder));
        let inner_manifest = st
            .read_namemap_in_folder(&inner_box_id)
            .expect("inner sidecar must be flushed after cold reopen");
        assert!(inner_manifest
            .entries
            .values()
            .any(|e| e.original_name == "report_\u{1F9EA}.pdf"));
        assert!(inner_manifest
            .entries
            .values()
            .any(|e| e.original_name == "handler.php"));
        assert_eq!(
            st.upload_counts_by_name
                .keys()
                .cloned()
                .collect::<HashSet<_>>(),
            HashSet::from([BACKUP_NAMEMAP_FILENAME.to_string()]),
            "only sidecar JSONs may upload during crash recovery: {:?}",
            st.upload_counts_by_name
        );
    }

    // Verify SQLite-free restore reconstructs every mapped & WAF-unwrapped file byte-for-byte.
    let restore_dir = tmp.path().join("restore_after_sidecar_recovery");
    let restore_rep = execute_verified_restore_with_decoder(
        &client_a,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::Overwrite,
            concurrency: 2,
            cancel: None,
        },
        &BackupNameMapFolderDecoder::default(),
    )
    .await
    .unwrap();
    assert_eq!(restore_rep.files_downloaded, 3);
    assert_eq!(
        fs::read(restore_dir.join("proj/notes_\u{1F9EA}/report_\u{1F9EA}.pdf")).unwrap(),
        pdf_bytes
    );
    assert_eq!(
        fs::read(restore_dir.join("proj/notes_\u{1F9EA}/handler.php")).unwrap(),
        php_bytes
    );
    assert_eq!(
        fs::read(restore_dir.join("proj/notes_\u{1F9EA}/plain.txt")).unwrap(),
        plain_bytes
    );

    // --- Sub-case B: Crash mid-sidecar delete after deleting all mapped/WAF files in subfolder ---
    {
        let mut st = state.lock().unwrap();
        st.inject_500_on_namemap_writes_or_deletes = true;
        st.reset_counters();
    }
    fs::remove_file(inner_dir.join("report_\u{1F9EA}.pdf")).unwrap();
    fs::remove_file(inner_dir.join("handler.php")).unwrap();
    let err_b = engine_a
        .reconcile_local_full_disk_diff(&root_a)
        .await
        .expect_err("expected HTTP 500 when deleting obsolete inner sidecar");
    assert!(
        err_b.to_string().contains("500") || err_b.to_string().contains("sidecar"),
        "unexpected error on sidecar delete crash: {err_b}"
    );
    let pending_after_del_crash: HashMap<String, String> =
        load_pending_namemap_parents(&store_a, root_id)
            .unwrap()
            .into_iter()
            .collect();
    assert_eq!(
        pending_after_del_crash
            .get(&inner_box_id)
            .map(String::as_str),
        Some("proj/notes_\u{1F9EA}"),
        "inner folder must remain pending in SQLite when sidecar deletion crashes"
    );
    assert!(
        state
            .lock()
            .unwrap()
            .read_namemap_in_folder(&inner_box_id)
            .is_some(),
        "stale inner sidecar must still exist on Box prior to recovery"
    );

    drop(engine_a);
    drop(client_a);
    drop(store_a);
    {
        let mut st = state.lock().unwrap();
        st.inject_500_on_namemap_writes_or_deletes = false;
        st.reset_counters();
    }

    let (store_b, root_b, client_b, engine_b) = reopen_fresh();
    let rep_b = engine_b
        .reconcile_local_full_disk_diff(&root_b)
        .await
        .unwrap();
    assert!(matches!(rep_b, SyncRunReport::Completed { .. }));
    assert!(
        load_pending_namemap_parents(&store_b, root_id)
            .unwrap()
            .is_empty(),
        "pending_namemap_parents must clear after sidecar deletion recovery"
    );
    {
        let st = state.lock().unwrap();
        assert!(
            st.read_namemap_in_folder(&inner_box_id).is_none(),
            "obsolete inner sidecar must be removed on Box once zero mapped children remain"
        );
        assert!(
            st.files
                .values()
                .any(|f| f.parent_id == inner_box_id && f.name == "plain.txt"),
            "plain sibling file must remain intact on Box"
        );
    }

    // --- Sub-case C: Crash mid-sidecar delete during non-recursive deletion of `proj` ---
    {
        let mut st = state.lock().unwrap();
        st.inject_500_on_namemap_writes_or_deletes = true;
        st.reset_counters();
    }
    fs::remove_dir_all(&proj_dir).unwrap();
    let err_c = engine_b
        .reconcile_local_full_disk_diff(&root_b)
        .await
        .expect_err("expected HTTP 500 when flushing proj sidecar before parent folder delete");
    assert!(
        err_c.to_string().contains("500") || err_c.to_string().contains("sidecar"),
        "unexpected error on folder-delete sidecar crash: {err_c}"
    );
    let pending_after_folder_crash: HashMap<String, String> =
        load_pending_namemap_parents(&store_b, root_id)
            .unwrap()
            .into_iter()
            .collect();
    assert_eq!(
        pending_after_folder_crash
            .get(&proj_box_id)
            .map(String::as_str),
        Some("proj"),
        "proj must remain durably queued in SQLite after folder-delete sidecar crash"
    );
    assert!(
        !state
            .lock()
            .unwrap()
            .op_log
            .iter()
            .any(|e| e.starts_with("DELETE_FOLDER_400_NOT_EMPTY:")),
        "sidecar flush failure must abort BEFORE attempting non-recursive parent delete"
    );

    drop(engine_b);
    drop(client_b);
    drop(store_b);
    {
        let mut st = state.lock().unwrap();
        st.inject_500_on_namemap_writes_or_deletes = false;
        st.reset_counters();
    }

    let (store_c, root_c, _client_c, engine_c) = reopen_fresh();
    let rep_c = engine_c
        .reconcile_local_full_disk_diff(&root_c)
        .await
        .unwrap();
    assert!(matches!(rep_c, SyncRunReport::Completed { .. }));
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.folders.len(),
            1,
            "only Box root '0' should remain after crash-resumed delete (zero zombies): {:?}",
            st.folders.keys().collect::<Vec<_>>()
        );
        assert!(
            st.files.is_empty(),
            "zero files or orphaned sidecars should remain on Box: {:?}",
            st.files.values().map(|f| &f.name).collect::<Vec<_>>()
        );
        assert!(
            !st.op_log
                .iter()
                .any(|e| e.starts_with("DELETE_FOLDER_400_NOT_EMPTY:")),
            "crash-resumed folder delete must flush sidecar BEFORE parent delete; op_log={:?}",
            st.op_log
        );
    }
    assert!(store_c
        .list_tracked_items_for_root(root_id)
        .unwrap()
        .is_empty());
    assert!(load_pending_namemap_parents(&store_c, root_id)
        .unwrap()
        .is_empty());
    drop(_server);
}
