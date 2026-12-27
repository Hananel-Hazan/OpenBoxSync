use async_trait::async_trait;
use chrono::NaiveDate;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{
    format_utc, BackupDeletePolicy, ItemType, SplitBackupState, StateStore, SyncMode, SyncRoot,
    SyncState, TrackedItem, UploadRejectionReason,
};
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    backup_checkpoint_meta_key, scan_local_tree_checked, BackupYieldProbe, ReconcilePolicy,
    SyncEngine, SyncRunReport,
};
use openboxsync_core::restore::{execute_verified_restore, RestoreConflictPolicy, RestoreOptions};
use openboxsync_core::split_backup::{
    effective_split_part_size, is_split_part_filename, restore_split_backup, OversizedFilePolicy,
    SplitBackupError, SplitBackupManifest, SplitRestoreOptions, SplitRestoreSource,
    DEFAULT_MAX_SPLIT_PART_SIZE_BYTES, DEFAULT_MIN_SPLIT_PART_SIZE_BYTES, MAX_SPLIT_PARTS,
    SPLIT_BACKUP_FOLDER_SUFFIX, SPLIT_BACKUP_MANIFEST_NAME, SPLIT_BACKUP_RESTORE_README_NAME,
};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::transfers::{boxpart_path_for, TransferConfig};
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

struct StaticStressAuth;

#[async_trait]
impl AuthProvider for StaticStressAuth {
    fn provider_name(&self) -> &'static str {
        "SplitStressTestAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("split-stress-access-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("split-stress-access-token-refreshed".to_string())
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

fn collect_all_rel_entries(root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let path = entry.path();
            if path.is_dir() {
                out.insert(format!("{rel}/"));
                stack.push((path, rel));
            } else {
                out.insert(rel);
            }
        }
    }
    out
}

fn assert_no_temp_artifacts_in_dir(root: &Path, expected_user_entries: &[&str]) {
    let actual = collect_all_rel_entries(root);
    let allowed: BTreeSet<String> = expected_user_entries
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(
        actual, allowed,
        "unexpected temp/sidecar files found inside backup root"
    );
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

struct SplitBoxState {
    next_id: u64,
    account_max_upload_size: Option<u64>,
    enforced_max_upload_size: Option<u64>,
    chunk_session_part_size: u64,
    folders: HashMap<String, MockBoxFolder>,
    files: HashMap<String, MockBoxFile>,
    sessions: HashMap<String, MockUploadSession>,
    op_log: Vec<String>,
    upload_counts_by_name: HashMap<String, usize>,
    upload_counts_by_folder_and_name: HashMap<(String, String), usize>,
    single_shot_part_uploads: usize,
    chunked_part_commits: usize,
    rejected_413_events: Vec<(String, u64)>,
    part_content_downloads: usize,
    split_suffix_api_hits: usize,
    version_upload_on_folder_hits: usize,
    folder_delete_calls: Vec<(String, bool)>,
    file_delete_calls: Vec<String>,
    inject_500_on_upload_names: HashSet<String>,
    tighten_cap_after_upload: Option<(String, u64)>,
}

impl SplitBoxState {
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
            next_id: 100_000,
            account_max_upload_size,
            enforced_max_upload_size,
            chunk_session_part_size: 64 * KIB,
            folders,
            files: HashMap::new(),
            sessions: HashMap::new(),
            op_log: Vec::new(),
            upload_counts_by_name: HashMap::new(),
            upload_counts_by_folder_and_name: HashMap::new(),
            single_shot_part_uploads: 0,
            chunked_part_commits: 0,
            rejected_413_events: Vec::new(),
            part_content_downloads: 0,
            split_suffix_api_hits: 0,
            version_upload_on_folder_hits: 0,
            folder_delete_calls: Vec::new(),
            file_delete_calls: Vec::new(),
            inject_500_on_upload_names: HashSet::new(),
            tighten_cap_after_upload: None,
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}-{}", self.next_id)
    }

    fn reset_counters(&mut self) {
        self.op_log.clear();
        self.upload_counts_by_name.clear();
        self.upload_counts_by_folder_and_name.clear();
        self.single_shot_part_uploads = 0;
        self.chunked_part_commits = 0;
        self.rejected_413_events.clear();
        self.part_content_downloads = 0;
        self.split_suffix_api_hits = 0;
        self.version_upload_on_folder_hits = 0;
        self.folder_delete_calls.clear();
        self.file_delete_calls.clear();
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

    fn active_file_names_in_folder(&self, folder_id: &str) -> BTreeSet<String> {
        self.files
            .values()
            .filter(|f| f.parent_id == folder_id)
            .map(|f| f.name.clone())
            .collect()
    }

    fn read_file_in_folder(&self, folder_id: &str, name: &str) -> Option<Vec<u8>> {
        self.files
            .values()
            .find(|f| f.parent_id == folder_id && f.name == name)
            .map(|f| f.bytes.as_ref().clone())
    }

    fn upload_count_for_name(&self, name: &str) -> usize {
        self.upload_counts_by_name.get(name).copied().unwrap_or(0)
    }

    fn upload_count_for_folder_and_name(&self, folder_id: &str, name: &str) -> usize {
        self.upload_counts_by_folder_and_name
            .get(&(folder_id.to_string(), name.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn record_successful_upload(&mut self, parent_id: &str, name: &str, was_chunked: bool) {
        *self
            .upload_counts_by_name
            .entry(name.to_string())
            .or_insert(0) += 1;
        *self
            .upload_counts_by_folder_and_name
            .entry((parent_id.to_string(), name.to_string()))
            .or_insert(0) += 1;
        if is_split_part_filename(name) {
            if was_chunked {
                self.chunked_part_commits += 1;
            } else {
                self.single_shot_part_uploads += 1;
            }
        }
        if let Some((trigger_name, new_cap)) = self.tighten_cap_after_upload.clone() {
            if trigger_name == name {
                self.enforced_max_upload_size = Some(new_cap);
                self.tighten_cap_after_upload = None;
            }
        }
    }
}

struct SplitBoxResponder {
    state: Arc<Mutex<SplitBoxState>>,
    server_uri: String,
}

impl SplitBoxResponder {
    fn new(state: Arc<Mutex<SplitBoxState>>, server_uri: String) -> Self {
        Self { state, server_uri }
    }
}

impl Respond for SplitBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let path = req.url.path().to_string();

        // Check if request URL or UTF-8 JSON body mentions `.openboxsync-split`
        if path.contains(SPLIT_BACKUP_FOLDER_SUFFIX)
            || req
                .url
                .query()
                .is_some_and(|q| q.contains(SPLIT_BACKUP_FOLDER_SUFFIX))
        {
            self.state.lock().unwrap().split_suffix_api_hits += 1;
        }

        // GET /2.0/users/me
        if method == "GET" && path == "/2.0/users/me" {
            let st = self.state.lock().unwrap();
            return ResponseTemplate::new(200).set_body_json(json!({
                "id": "stress-user-1",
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
            let st = self.state.lock().unwrap();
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
            if name.contains(SPLIT_BACKUP_FOLDER_SUFFIX) {
                st.split_suffix_api_hits += 1;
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
                    if new_name.contains(SPLIT_BACKUP_FOLDER_SUFFIX) {
                        st.split_suffix_api_hits += 1;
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
                    let recursive = req
                        .url
                        .query_pairs()
                        .any(|(k, v)| k == "recursive" && v == "true");
                    let name = st
                        .folders
                        .get(fid)
                        .map(|f| f.name.clone())
                        .unwrap_or_default();
                    if name.contains(SPLIT_BACKUP_FOLDER_SUFFIX) {
                        st.split_suffix_api_hits += 1;
                    }
                    if st.delete_folder_recursive(fid) {
                        st.folder_delete_calls.push((fid.to_string(), recursive));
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
            if is_split_part_filename(&item.name) {
                st.part_content_downloads += 1;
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
                    if let Some(removed) = st.files.remove(fid) {
                        st.file_delete_calls.push(fid.to_string());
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
            if name.contains(SPLIT_BACKUP_FOLDER_SUFFIX) {
                st.split_suffix_api_hits += 1;
            }
            if st.inject_500_on_upload_names.contains(&name) {
                st.op_log
                    .push(format!("INJECT_500_POST_FILE:{name}:parent={parent_id}"));
                return ResponseTemplate::new(500).set_body_json(json!({
                    "type": "error", "status": 500, "code": "internal_server_error",
                    "message": format!("Injected crash fault on {name}")
                }));
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if (bytes.len() as u64) > limit {
                    st.rejected_413_events
                        .push((name.clone(), bytes.len() as u64));
                    st.op_log
                        .push(format!("REJECT_413_FILE:{name}:size={}", bytes.len()));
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
            st.record_successful_upload(&parent_id, &name, false);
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
            if st.folders.contains_key(fid) {
                st.version_upload_on_folder_hits += 1;
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found",
                    "message": "Cannot upload file version to a folder ID"
                }));
            }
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
            if st.inject_500_on_upload_names.contains(&effective_name) {
                st.op_log
                    .push(format!("INJECT_500_POST_VERSION:{effective_name}:id={fid}"));
                return ResponseTemplate::new(500).set_body_json(json!({
                    "type": "error", "status": 500, "code": "internal_server_error",
                    "message": format!("Injected crash fault on version {effective_name}")
                }));
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if (bytes.len() as u64) > limit {
                    st.rejected_413_events
                        .push((effective_name.clone(), bytes.len() as u64));
                    st.op_log.push(format!(
                        "REJECT_413_VERSION:{effective_name}:size={}",
                        bytes.len()
                    ));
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
            st.record_successful_upload(&parent_id, &effective_name, false);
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
            if st.inject_500_on_upload_names.contains(&file_name) {
                st.op_log
                    .push(format!("INJECT_500_SESSION:{file_name}:parent={folder_id}"));
                return ResponseTemplate::new(500).set_body_json(json!({
                    "type": "error", "status": 500, "code": "internal_server_error",
                    "message": format!("Injected crash fault creating upload session for {file_name}")
                }));
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if file_size > limit {
                    st.rejected_413_events.push((file_name.clone(), file_size));
                    st.op_log
                        .push(format!("REJECT_413_SESSION:{file_name}:size={file_size}"));
                    return ResponseTemplate::new(413).set_body_json(json!({
                        "type": "error",
                        "status": 413,
                        "code": "file_size_limit_exceeded",
                        "message": "File size exceeds folder owner's upload size limit"
                    }));
                }
            }
            if !st.folders.contains_key(&folder_id) {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "Parent missing"
                }));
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
            if st.folders.contains_key(fid) {
                st.version_upload_on_folder_hits += 1;
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found",
                    "message": "Cannot create file version upload session on a folder ID"
                }));
            }
            let Some(existing) = st.files.get(fid).cloned() else {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "type": "error", "status": 404, "code": "not_found", "message": "File missing"
                }));
            };
            let file_name = req_name.unwrap_or_else(|| existing.name.clone());
            if st.inject_500_on_upload_names.contains(&file_name) {
                st.op_log
                    .push(format!("INJECT_500_VERSION_SESSION:{file_name}:id={fid}"));
                return ResponseTemplate::new(500).set_body_json(json!({
                    "type": "error", "status": 500, "code": "internal_server_error",
                    "message": format!("Injected crash fault on version session {file_name}")
                }));
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if file_size > limit {
                    st.rejected_413_events.push((file_name.clone(), file_size));
                    st.op_log.push(format!(
                        "REJECT_413_VERSION_SESSION:{file_name}:size={file_size}"
                    ));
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
                        st.record_successful_upload(&f.parent_id, &f.name, true);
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
                        st.record_successful_upload(&f.parent_id, &f.name, true);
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
        Arc::new(StaticStressAuth),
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

struct StressHarness {
    _server: MockServer,
    state: Arc<Mutex<SplitBoxState>>,
    store: Arc<StateStore>,
    root: SyncRoot,
    sync_dir: PathBuf,
    client: BoxApiClient,
    engine: SyncEngine,
    mount_table: MountTable,
}

async fn setup_backup_harness(
    tmp: &TempDir,
    account_cap: Option<u64>,
    enforced_cap: Option<u64>,
    chunked_threshold_bytes: u64,
    max_retries: usize,
) -> StressHarness {
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(SplitBoxState::new(
        "0",
        account_cap,
        enforced_cap,
    )));
    Mock::given(any())
        .respond_with(SplitBoxResponder::new(Arc::clone(&state), server.uri()))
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

    let client = make_api_client(&server.uri(), max_retries);
    if account_cap.is_some() {
        let fetched = client.get_current_user_limits().await.unwrap();
        assert_eq!(fetched.max_upload_size_bytes, account_cap);
        assert_eq!(client.cached_max_upload_size_bytes(), account_cap);
    }

    let policy = ReconcilePolicy {
        hostname: "stress-host".to_string(),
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
        client.clone(),
        Arc::clone(&store),
        executor,
        transfer_config,
        policy,
    )
    .with_mount_table(mount_table.clone());

    StressHarness {
        _server: server,
        state,
        store,
        root,
        sync_dir,
        client,
        engine,
        mount_table,
    }
}

/// 1. Multi-tier live `GET /2.0/users/me` adaptive part sizing, per-root `<= 80%` override
///    clamping, and `MAX_SPLIT_PARTS` bump/reject bounds across every Box account tier.
#[tokio::test]
async fn test_multi_tier_adaptive_and_custom_split_part_sizing() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(SplitBoxState::new("0", None, None)));
    Mock::given(any())
        .respond_with(SplitBoxResponder::new(Arc::clone(&state), server.uri()))
        .mount(&server)
        .await;

    let store = StateStore::open(&tmp.path().join("tiers.sqlite")).unwrap();
    let sync_dir = tmp.path().join("BackupTiers");
    fs::create_dir_all(&sync_dir).unwrap();
    let mt = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let root = initialize_sync_root(
        &store,
        &mt,
        "0",
        "BackupTiers",
        SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();
    let client = make_api_client(&server.uri(), 0);

    let tiers: &[(&str, u64, u64)] = &[
        ("Personal Free (250 MB)", 250_000_000, 119 * MIB),
        ("Business (5 GiB)", 5 * GIB, 2560 * MIB),
        ("Business Plus (15 GiB)", 15 * GIB, 7680 * MIB),
        ("Enterprise (50 GiB)", 50 * GIB, 25 * GIB),
        ("Enterprise Plus (150 GiB)", 150 * GIB, 25 * GIB),
    ];

    for &(label, tier_cap, expected_adaptive) in tiers {
        state.lock().unwrap().account_max_upload_size = Some(tier_cap);
        let fetched = client.get_current_user_limits().await.unwrap();
        assert_eq!(
            fetched.max_upload_size_bytes,
            Some(tier_cap),
            "{label}: live users/me max_upload_size mismatch"
        );
        let cached_cap = client.cached_max_upload_size_bytes().unwrap();
        assert_eq!(cached_cap, tier_cap);

        // Adaptive default: strictly <= 50% of cap and bounded to [64 MiB, 25 GiB].
        let sample_file = tier_cap.saturating_mul(3);
        let adaptive = effective_split_part_size(cached_cap, sample_file, None).unwrap();
        assert_eq!(
            adaptive, expected_adaptive,
            "{label}: unexpected adaptive part size"
        );
        assert!(
            adaptive <= cached_cap / 2,
            "{label}: adaptive part size {adaptive} exceeded 50% of {cached_cap}"
        );
        assert!(
            (DEFAULT_MIN_SPLIT_PART_SIZE_BYTES..=DEFAULT_MAX_SPLIT_PART_SIZE_BYTES)
                .contains(&adaptive),
            "{label}: adaptive part size {adaptive} outside [64 MiB, 25 GiB]"
        );

        // Per-root custom override within <= 80% persists via SQLite and is honored verbatim.
        let safe_override = (cached_cap * 60) / 100;
        let policy_safe = OversizedFilePolicy::Split {
            part_size_bytes: Some(safe_override),
        };
        store
            .set_root_oversized_file_policy(root.id, policy_safe)
            .unwrap();
        let loaded_safe = store.get_root_oversized_file_policy(root.id).unwrap();
        assert_eq!(loaded_safe, policy_safe);
        assert_eq!(
            effective_split_part_size(
                cached_cap,
                sample_file,
                loaded_safe.override_part_size_bytes()
            )
            .unwrap(),
            safe_override,
            "{label}: safe override <= 80% should be honored verbatim"
        );

        // Per-root custom override > 80% clamps strictly to <= 80% of live cap.
        let aggressive_override = (cached_cap * 95) / 100;
        store
            .set_root_oversized_file_policy(
                root.id,
                OversizedFilePolicy::Split {
                    part_size_bytes: Some(aggressive_override),
                },
            )
            .unwrap();
        let loaded_agg = store.get_root_oversized_file_policy(root.id).unwrap();
        let clamped = effective_split_part_size(
            cached_cap,
            sample_file,
            loaded_agg.override_part_size_bytes(),
        )
        .unwrap();
        let hard_80 = (cached_cap * 80) / 100;
        assert_eq!(
            clamped, hard_80,
            "{label}: override above 80% must clamp to 80% ceiling"
        );
        assert!(clamped < cached_cap);

        // MAX_SPLIT_PARTS bump: file requiring > 10,000 parts at adaptive size auto-bumps <= 80%.
        let bump_file_size = (hard_80.saturating_mul(MAX_SPLIT_PARTS as u64) * 9) / 10;
        assert!(
            bump_file_size.div_ceil(adaptive) > MAX_SPLIT_PARTS as u64,
            "{label}: test fixture must force MAX_SPLIT_PARTS bump above adaptive part size"
        );
        let bumped = effective_split_part_size(cached_cap, bump_file_size, None).unwrap();
        assert!(
            bumped > adaptive && bumped <= hard_80,
            "{label}: expected bump into (adaptive, 80%], got {bumped}"
        );
        assert!(
            bump_file_size.div_ceil(bumped) <= MAX_SPLIT_PARTS as u64,
            "{label}: bumped part size must satisfy MAX_SPLIT_PARTS"
        );

        // MAX_SPLIT_PARTS reject: file impossible even at 80% ceiling * MAX_SPLIT_PARTS fails cleanly.
        let impossible_size = hard_80
            .saturating_mul(MAX_SPLIT_PARTS as u64)
            .saturating_add(1);
        let rej = effective_split_part_size(cached_cap, impossible_size, None);
        assert!(
            matches!(rej, Err(SplitBackupError::InvalidPartSize(_))),
            "{label}: file exceeding 80% * MAX_SPLIT_PARTS must fail with InvalidPartSize, got {rej:?}"
        );
    }

    // Zero override must be rejected cleanly.
    assert!(matches!(
        effective_split_part_size(5 * GIB, 20 * GIB, Some(0)),
        Err(SplitBackupError::InvalidPartSize(_))
    ));
}

/// 2. Mid-split crash recovery across chunked + single-shot range uploads, SQLite-free restore
///    skipping incomplete split folders, zero temp disk footprint, and between-part cooperative
///    `BackupYieldProbe` yielding without advancing backup scan checkpoints.
#[tokio::test]
async fn test_split_backup_crash_mid_split_resume_between_part_yield_and_zero_temp_disk() {
    let tmp = TempDir::new().unwrap();
    // 512 KiB Box cap -> adaptive part size = 256 KiB; chunked_threshold = 128 KiB so 256 KiB
    // parts exercise chunked upload sessions while a 64 KiB tail part exercises single-shot upload!
    let mut h = setup_backup_harness(&tmp, Some(512 * KIB), Some(512 * KIB), 128 * KIB, 0).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();

    // 7 * 256 KiB + 64 KiB = 1.8125 MiB (8 parts: Parts 1..7 chunked 256 KiB, Part 8 single-shot 64 KiB).
    fs::create_dir_all(h.sync_dir.join("unit_a")).unwrap();
    let payload1 = deterministic_bytes((7 * 256 * KIB + 64 * KIB) as usize, 202_601);
    let file1_path = h.sync_dir.join("unit_a/sim_large.bin");
    fs::write(&file1_path, &payload1).unwrap();

    // Step 1 (Crash mid-split): Inject HTTP 500 on Part 3 -> sync fails cleanly after Parts 1..2.
    h.state
        .lock()
        .unwrap()
        .inject_500_on_upload_names
        .insert("part_0003.bin".to_string());

    let err_res = h.engine.reconcile_local_full_disk_diff(&h.root).await;
    assert!(
        err_res.is_err(),
        "expected mid-split HTTP 500 on part_0003.bin to fail sync pass"
    );

    // Verify MANIFEST.json was NOT uploaded yet on Box.
    let partial_rec = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "unit_a/sim_large.bin")
        .unwrap()
        .expect("split_backups must checkpoint completed parts durably on crash");
    assert_eq!(partial_rec.state, SplitBackupState::Uploading);
    assert_eq!(
        partial_rec.parts.len(),
        2,
        "expected exactly Parts 1..2 checkpointed before Part 3 HTTP 500"
    );
    assert_eq!(partial_rec.parts[0].index, 1);
    assert_eq!(partial_rec.parts[1].index, 2);
    assert!(partial_rec.manifest_box_id.is_none());
    {
        let st = h.state.lock().unwrap();
        let remote_names = st.active_file_names_in_folder(&partial_rec.split_folder_box_id);
        assert!(remote_names.contains("part_0001.bin"));
        assert!(remote_names.contains("part_0002.bin"));
        assert!(!remote_names.contains(SPLIT_BACKUP_MANIFEST_NAME));
        assert_eq!(
            st.upload_count_for_folder_and_name(&partial_rec.split_folder_box_id, "part_0001.bin"),
            1
        );
        assert_eq!(
            st.upload_count_for_folder_and_name(&partial_rec.split_folder_box_id, "part_0002.bin"),
            1
        );
    }

    // Zero temp files inside backup root!
    assert_no_temp_artifacts_in_dir(&h.sync_dir, &["unit_a/", "unit_a/sim_large.bin"]);

    // SQLite-free restore must skip the incomplete `.openboxsync-split/` folder cleanly with zero raw parts written!
    let incomplete_restore_dir = tmp.path().join("restore_during_crash");
    let inc_rep = execute_verified_restore(
        &h.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: incomplete_restore_dir.clone(),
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
    assert_eq!(inc_rep.split_backups_skipped_incomplete, 1);
    assert_eq!(inc_rep.split_backups_restored, 0);
    assert!(
        !inc_rep.warnings.is_empty(),
        "incomplete split folder must produce a clear restore warning"
    );
    let restored_entries = collect_all_rel_entries(&incomplete_restore_dir);
    assert!(
        !restored_entries
            .iter()
            .any(|p| p.contains("part_") || p.contains(SPLIT_BACKUP_FOLDER_SUFFIX)),
        "incomplete split folder must never write raw part_*.bin files to restore target: {restored_entries:?}"
    );

    // Step 2 (Resume): Clear injected 500 fault and re-run sync.
    {
        let mut st = h.state.lock().unwrap();
        st.inject_500_on_upload_names.clear();
        st.op_log.clear();
    }
    let resume_rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        resume_rep,
        SyncRunReport::Completed { uploads: 1, .. }
    ));

    let committed_rec = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "unit_a/sim_large.bin")
        .unwrap()
        .unwrap();
    assert_eq!(committed_rec.state, SplitBackupState::Committed);
    assert_eq!(committed_rec.parts.len(), 8);
    assert!(committed_rec.manifest_box_id.is_some());
    assert!(committed_rec.readme_box_id.is_some());

    // Exact Box API counts: Parts 1 & 2 MUST NOT be re-uploaded; Parts 3..7 used chunked sessions,
    // Part 8 used single-shot range upload, and MANIFEST.json committed STRICTLY LAST!
    {
        let st = h.state.lock().unwrap();
        let fid = &committed_rec.split_folder_box_id;
        for part_idx in 1..=8u32 {
            let pname = format!("part_{part_idx:04}.bin");
            assert_eq!(
                st.upload_count_for_folder_and_name(fid, &pname),
                1,
                "expected {pname} to be uploaded exactly once across crash + resume"
            );
        }
        assert!(
            st.chunked_part_commits >= 7,
            "expected Parts 1..7 (256 KiB >= 128 KiB threshold) to use chunked upload sessions, got {}",
            st.chunked_part_commits
        );
        assert!(
            st.single_shot_part_uploads >= 1,
            "expected Part 8 (64 KiB < 128 KiB threshold) to use single-shot range upload, got {}",
            st.single_shot_part_uploads
        );
        let manifest_pos = st
            .op_log
            .iter()
            .position(|e| e.contains(SPLIT_BACKUP_MANIFEST_NAME))
            .expect("MANIFEST.json upload missing from op_log");
        let readme_pos = st
            .op_log
            .iter()
            .position(|e| e.contains(SPLIT_BACKUP_RESTORE_README_NAME))
            .expect("RESTORE.txt upload missing from op_log");
        let last_part_pos = st
            .op_log
            .iter()
            .rposition(|e| e.contains("part_0008.bin"))
            .expect("part_0008.bin upload missing from op_log");
        assert!(
            last_part_pos < readme_pos && readme_pos < manifest_pos,
            "commit ordering violated: parts ({last_part_pos}) < RESTORE.txt ({readme_pos}) < MANIFEST.json ({manifest_pos}); ops={:?}",
            st.op_log
        );
        assert_eq!(
            manifest_pos,
            st.op_log.len() - 1,
            "MANIFEST.json must be the final Box upload in the commit sequence"
        );
    }

    // Tracked item holds 1 logical file row with original size and Synced state.
    let tracked1 = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "unit_a/sim_large.bin")
        .unwrap()
        .expect("committed split file must be tracked as 1 logical file");
    assert_eq!(tracked1.item_type, ItemType::File);
    assert_eq!(tracked1.size, payload1.len() as i64);
    assert_eq!(tracked1.sync_state, SyncState::Synced);
    assert_eq!(tracked1.box_id, committed_rec.split_folder_box_id);
    assert_no_temp_artifacts_in_dir(&h.sync_dir, &["unit_a/", "unit_a/sim_large.bin"]);

    // Step 3 (Between-part cooperative BackupYieldProbe yield under chunked backup sync):
    // Add a small file in `unit_a` (so `unit_a` checkpoints durably), a 4-part oversized file in
    // `unit_b`, and a trailing folder `unit_c` so we can prove the checkpoint never advances past `unit_b`.
    fs::write(h.sync_dir.join("unit_a/marker.txt"), b"unit-a-done").unwrap();
    fs::create_dir_all(h.sync_dir.join("unit_b")).unwrap();
    let payload2 = deterministic_bytes((3 * 256 * KIB + 64 * KIB) as usize, 202_602);
    fs::write(h.sync_dir.join("unit_b/second_huge.bin"), &payload2).unwrap();
    fs::create_dir_all(h.sync_dir.join("unit_c")).unwrap();
    fs::write(h.sync_dir.join("unit_c/after_yield.txt"), b"after-yield").unwrap();

    h.engine = h.engine.with_backup_subtree_checkpoint_threshold(1);

    let store_probe = Arc::clone(&h.store);
    let root_id = h.root.id;
    let yield_probe = BackupYieldProbe::new(move || {
        store_probe
            .get_split_backup_by_rel_path(root_id, "unit_b/second_huge.bin")
            .ok()
            .flatten()
            .is_some_and(|rec| !rec.parts.is_empty())
    });

    let yield_rep = h
        .engine
        .reconcile_local_full_disk_diff_with_yield_hooks(&h.root, Some(&yield_probe), None, None)
        .await
        .unwrap();
    assert!(matches!(yield_rep, SyncRunReport::Completed { .. }));
    assert!(
        yield_probe.did_yield(),
        "BackupYieldProbe must trigger cooperatively right after Part 1 of unit_b/second_huge.bin"
    );

    let yielded_split = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "unit_b/second_huge.bin")
        .unwrap()
        .expect("Part 1 must be durably persisted in split_backups before yielding");
    assert_eq!(yielded_split.state, SplitBackupState::Uploading);
    assert_eq!(yielded_split.parts.len(), 1);
    assert_eq!(yielded_split.parts[0].index, 1);

    // Backup scan checkpoint MUST NOT advance past unfinished `unit_b`!
    let ckpt_key = backup_checkpoint_meta_key(h.root.id);
    let ckpt_raw = h
        .store
        .get_meta(&ckpt_key)
        .unwrap()
        .expect("chunked backup scan checkpoint must remain persisted after mid-split yield");
    let ckpt_val: Value = serde_json::from_str(&ckpt_raw).unwrap();
    let completed_units: Vec<&str> = ckpt_val["completed_units"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        completed_units.contains(&"unit_a"),
        "expected completed unit_a in checkpoint, got {completed_units:?}"
    );
    assert!(
        !completed_units.contains(&"unit_b"),
        "backup checkpoint must NOT advance past yielded split file in unit_b: {completed_units:?}"
    );
    assert!(
        h.store
            .get_tracked_item_by_rel_path(h.root.id, "unit_c/after_yield.txt")
            .unwrap()
            .is_none(),
        "trailing unit_c should wait until after yield resumes"
    );

    // Clear yield and re-run: Part 1 MUST NOT be re-uploaded; Parts 2..4 + MANIFEST.json commit cleanly!
    let finish_rep = h
        .engine
        .reconcile_local_full_disk_diff_with_yield_hooks(&h.root, None, None, None)
        .await
        .unwrap();
    assert!(matches!(finish_rep, SyncRunReport::Completed { .. }));

    let split2 = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "unit_b/second_huge.bin")
        .unwrap()
        .unwrap();
    assert_eq!(split2.state, SplitBackupState::Committed);
    assert_eq!(split2.parts.len(), 4);
    {
        let st = h.state.lock().unwrap();
        let fid2 = &split2.split_folder_box_id;
        for part_idx in 1..=4u32 {
            let pname = format!("part_{part_idx:04}.bin");
            assert_eq!(
                st.upload_count_for_folder_and_name(fid2, &pname),
                1,
                "expected {pname} of second_huge.bin to upload exactly once across yield + resume"
            );
        }
    }
    assert!(
        h.store.get_meta(&ckpt_key).unwrap().is_none(),
        "backup checkpoint must clear once full pass completes"
    );
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "unit_c/after_yield.txt")
        .unwrap()
        .is_some());
    assert_no_temp_artifacts_in_dir(
        &h.sync_dir,
        &[
            "unit_a/",
            "unit_a/sim_large.bin",
            "unit_a/marker.txt",
            "unit_b/",
            "unit_b/second_huge.bin",
            "unit_c/",
            "unit_c/after_yield.txt",
        ],
    );

    // End-to-end SQLite-free restore verifies both split files + normal files byte-for-byte!
    let final_restore = tmp.path().join("final_restore");
    let final_rep = execute_verified_restore(
        &h.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: final_restore.clone(),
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
    assert_eq!(final_rep.split_backups_restored, 2);
    assert_eq!(final_rep.split_backups_skipped_incomplete, 0);
    assert_eq!(final_rep.files_failed, 0);
    assert_eq!(
        fs::read(final_restore.join("unit_a/sim_large.bin")).unwrap(),
        payload1
    );
    assert_eq!(
        fs::read(final_restore.join("unit_b/second_huge.bin")).unwrap(),
        payload2
    );
}

/// 3. 1-byte incremental edit (only dirty part re-uploaded), shrink below cap (normal file uploaded
///    before old split folder trashed), grow above cap (new split commits before old normal file
///    trashed), and file + parent folder renames with 0 part re-uploads.
#[tokio::test]
async fn test_split_backup_one_byte_incremental_edit_grow_shrink_and_rename() {
    let tmp = TempDir::new().unwrap();
    // 512 KiB cap -> adaptive part size = 256 KiB.
    let h = setup_backup_harness(&tmp, Some(512 * KIB), Some(512 * KIB), 512 * KIB, 0).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();

    fs::create_dir_all(h.sync_dir.join("data")).unwrap();
    let mut payload = deterministic_bytes((4 * 256 * KIB - 2048) as usize, 3030);
    let big_path = h.sync_dir.join("data/big.bin");
    fs::write(&big_path, &payload).unwrap();

    // Initial commit (4 parts).
    let rep0 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(rep0, SyncRunReport::Completed { uploads: 1, .. }));
    let initial_split = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "data/big.bin")
        .unwrap()
        .unwrap();
    assert_eq!(initial_split.state, SplitBackupState::Committed);
    assert_eq!(initial_split.parts.len(), 4);

    // 3A. 1-byte edit in Part 3 (index 2 * 256 KiB + 777) + mtime bump.
    payload[(2 * 256 * KIB + 777) as usize] ^= 0x5A;
    fs::write(&big_path, &payload).unwrap();
    bump_mtime_forward(&big_path, 5);
    h.state.lock().unwrap().reset_counters();

    let rep_edit = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_edit,
        SyncRunReport::Completed { uploads: 1, .. }
    ));
    {
        let st = h.state.lock().unwrap();
        assert_eq!(
            st.upload_count_for_name("part_0001.bin"),
            0,
            "Part 1 unchanged -> must not re-upload"
        );
        assert_eq!(
            st.upload_count_for_name("part_0002.bin"),
            0,
            "Part 2 unchanged -> must not re-upload"
        );
        assert_eq!(
            st.upload_count_for_name("part_0003.bin"),
            1,
            "ONLY Part 3 must be re-uploaded"
        );
        assert_eq!(
            st.upload_count_for_name("part_0004.bin"),
            0,
            "Part 4 unchanged -> must not re-upload"
        );
        assert_eq!(st.upload_count_for_name(SPLIT_BACKUP_MANIFEST_NAME), 1);
    }

    // Verify SQLite-free restore matches edited file byte-for-byte!
    let edit_restore = tmp.path().join("restore_after_edit");
    let edit_restore_rep = execute_verified_restore(
        &h.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: edit_restore.clone(),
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
    assert_eq!(edit_restore_rep.split_backups_restored, 1);
    assert_eq!(
        fs::read(edit_restore.join("data/big.bin")).unwrap(),
        payload
    );

    // 3B. Shrink below cap (128 KiB <= 512 KiB): new normal file uploads STRICTLY BEFORE old split folder trashed!
    let old_split_folder_id = initial_split.split_folder_box_id.clone();
    let shrunk_payload = deterministic_bytes((128 * KIB) as usize, 3031);
    fs::write(&big_path, &shrunk_payload).unwrap();
    bump_mtime_forward(&big_path, 10);
    h.state.lock().unwrap().reset_counters();

    let rep_shrink = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_shrink,
        SyncRunReport::Completed { uploads: 1, .. }
    ));
    {
        let st = h.state.lock().unwrap();
        let upload_pos = st
            .op_log
            .iter()
            .position(|e| e.starts_with("POST_FILE:big.bin:"))
            .expect("shrunk normal file upload missing from op_log");
        let delete_split_pos = st
            .op_log
            .iter()
            .position(|e| e.starts_with(&format!("DELETE_FOLDER:{old_split_folder_id}:")))
            .expect("old split folder delete missing from op_log");
        assert!(
            upload_pos < delete_split_pos,
            "shrunk normal file MUST upload BEFORE old split folder is trashed: {:?}",
            st.op_log
        );
        assert!(!st.folders.contains_key(&old_split_folder_id));
    }
    assert!(
        h.store
            .get_split_backup_by_rel_path(h.root.id, "data/big.bin")
            .unwrap()
            .is_none(),
        "split_backups row must be deleted after shrinking below cap"
    );
    let tracked_normal = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "data/big.bin")
        .unwrap()
        .unwrap();
    assert_ne!(tracked_normal.box_id, old_split_folder_id);
    assert_eq!(tracked_normal.size, shrunk_payload.len() as i64);
    let old_normal_box_id = tracked_normal.box_id.clone();

    // 3C. Grow back above cap (900 KiB > 512 KiB): new `.openboxsync-split/` commits STRICTLY BEFORE old normal file trashed!
    let grown_payload = deterministic_bytes((900 * KIB) as usize, 3032);
    fs::write(&big_path, &grown_payload).unwrap();
    bump_mtime_forward(&big_path, 15);
    h.state.lock().unwrap().reset_counters();

    let rep_grow = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_grow,
        SyncRunReport::Completed { uploads: 1, .. }
    ));
    {
        let st = h.state.lock().unwrap();
        let manifest_pos = st
            .op_log
            .iter()
            .position(|e| e.contains(SPLIT_BACKUP_MANIFEST_NAME))
            .expect("new split MANIFEST.json commit missing from op_log");
        let delete_old_normal_pos = st
            .op_log
            .iter()
            .position(|e| e.starts_with(&format!("DELETE_FILE:{old_normal_box_id}:")))
            .expect("old normal file trash missing from op_log");
        assert!(
            manifest_pos < delete_old_normal_pos,
            "new split backup MUST commit MANIFEST.json BEFORE old normal file is trashed: {:?}",
            st.op_log
        );
        assert!(!st.files.contains_key(&old_normal_box_id));
    }
    let regrown_split = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "data/big.bin")
        .unwrap()
        .unwrap();
    assert_eq!(regrown_split.state, SplitBackupState::Committed);
    let regrown_folder_id = regrown_split.split_folder_box_id.clone();

    // 3D. Rename committed split file (`data/big.bin` -> `data/big_v2.bin`): 0 part re-uploads, MANIFEST updated!
    fs::rename(
        h.sync_dir.join("data/big.bin"),
        h.sync_dir.join("data/big_v2.bin"),
    )
    .unwrap();
    h.state.lock().unwrap().reset_counters();

    let rep_file_rename = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_file_rename,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            ..
        }
    ));
    {
        let st = h.state.lock().unwrap();
        for idx in 1..=4u32 {
            assert_eq!(
                st.upload_count_for_name(&format!("part_{idx:04}.bin")),
                0,
                "file rename must re-upload 0 split parts"
            );
        }
        assert!(
            st.op_log.iter().any(|e| e.starts_with(&format!(
                "PUT_FOLDER:{regrown_folder_id}:name=big_v2.bin.openboxsync-split:"
            ))),
            "expected Box folder rename in op_log: {:?}",
            st.op_log
        );
        let manifest_raw = st
            .read_file_in_folder(&regrown_folder_id, SPLIT_BACKUP_MANIFEST_NAME)
            .expect("MANIFEST.json missing after rename");
        let manifest: SplitBackupManifest = serde_json::from_slice(&manifest_raw).unwrap();
        assert_eq!(manifest.original_name, "big_v2.bin");
    }
    assert!(h
        .store
        .get_split_backup_by_rel_path(h.root.id, "data/big.bin")
        .unwrap()
        .is_none());
    let renamed_split = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "data/big_v2.bin")
        .unwrap()
        .unwrap();
    assert_eq!(
        renamed_split.split_folder_name,
        "big_v2.bin.openboxsync-split"
    );

    // 3E. Rename parent folder (`data` -> `archive_data`): 0 part re-uploads, `split_backups.rel_path` updated!
    fs::rename(h.sync_dir.join("data"), h.sync_dir.join("archive_data")).unwrap();
    h.state.lock().unwrap().reset_counters();

    let rep_dir_rename = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_dir_rename,
        SyncRunReport::Completed { uploads: 0, .. }
    ));
    {
        let st = h.state.lock().unwrap();
        for idx in 1..=4u32 {
            assert_eq!(
                st.upload_count_for_name(&format!("part_{idx:04}.bin")),
                0,
                "parent folder rename must re-upload 0 split parts"
            );
        }
    }
    assert!(h
        .store
        .get_split_backup_by_rel_path(h.root.id, "data/big_v2.bin")
        .unwrap()
        .is_none());
    let moved_split = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "archive_data/big_v2.bin")
        .unwrap()
        .expect("parent folder rename must update split_backups.rel_path");
    assert_eq!(moved_split.split_folder_box_id, regrown_folder_id);

    // SQLite-free restore reconstructs `archive_data/big_v2.bin` byte-for-byte!
    let rename_restore = tmp.path().join("restore_after_rename");
    let rename_rep = execute_verified_restore(
        &h.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: rename_restore.clone(),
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
    assert_eq!(rename_rep.split_backups_restored, 1);
    assert_eq!(rename_rep.files_failed, 0);
    assert_eq!(
        fs::read(rename_restore.join("archive_data/big_v2.bin")).unwrap(),
        grown_payload
    );
}

/// 4. Shared folder owner enforces a tighter 300 KiB upload limit than the authenticated user's
///    2 MiB `users/me` cap -> reactive HTTP 413 enters split mode, steps down part size dynamically,
///    cleans up uncommitted oversized part attempts, commits valid `MANIFEST.json`, and restores cleanly.
#[tokio::test]
async fn test_shared_folder_tighter_owner_413_dynamic_step_down() {
    let tmp = TempDir::new().unwrap();
    // Account cap = 2 MiB; shared folder owner enforces 300 KiB!
    let h = setup_backup_harness(&tmp, Some(2 * MIB), Some(300 * KIB), 256 * KIB, 0).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();

    // 900 KiB file: below account's 2 MiB cap, above shared folder's 300 KiB cap!
    let payload_a = deterministic_bytes((900 * KIB) as usize, 4040);
    fs::write(h.sync_dir.join("shared_900k.bin"), &payload_a).unwrap();

    let rep_a = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_a,
        SyncRunReport::Completed {
            uploads: 1,
            uploads_rejected: 0,
            ..
        }
    ));

    let split_a = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "shared_900k.bin")
        .unwrap()
        .expect("reactive 413 must commit split backup");
    assert_eq!(split_a.state, SplitBackupState::Committed);
    assert!(
        split_a.part_size <= 300 * KIB,
        "stepped-down part_size ({}) must be <= 300 KiB owner limit",
        split_a.part_size
    );
    assert_eq!(
        split_a.parts.iter().map(|p| p.size).sum::<u64>(),
        payload_a.len() as u64
    );
    {
        let st = h.state.lock().unwrap();
        assert!(
            st.rejected_413_events
                .iter()
                .any(|(name, sz)| name == "shared_900k.bin" && *sz == 900 * KIB),
            "expected initial normal upload 413 for shared_900k.bin: {:?}",
            st.rejected_413_events
        );
        assert!(
            st.rejected_413_events
                .iter()
                .any(|(name, sz)| name == "part_0001.bin" && *sz > 300 * KIB),
            "expected initial oversized split part 413 before step-down: {:?}",
            st.rejected_413_events
        );
        assert!(
            st.sessions.is_empty(),
            "zero dangling upload sessions may remain after 413 step-down"
        );
        // Active Box files inside split folder match ONLY final parts + RESTORE.txt + MANIFEST.json.
        let mut expected_names: BTreeSet<String> =
            split_a.parts.iter().map(|p| p.name.clone()).collect();
        expected_names.insert(SPLIT_BACKUP_RESTORE_README_NAME.to_string());
        expected_names.insert(SPLIT_BACKUP_MANIFEST_NAME.to_string());
        assert_eq!(
            st.active_file_names_in_folder(&split_a.split_folder_box_id),
            expected_names
        );
    }

    // Second check: cap tightens mid-split right after Part 1 succeeds at 448 KiB -> uncommitted
    // oversized Part 1 must be deleted on Box before re-uploading at stepped-down <= 300 KiB!
    {
        let mut st = h.state.lock().unwrap();
        st.reset_counters();
        st.enforced_max_upload_size = Some(500 * KIB);
        st.tighten_cap_after_upload = Some(("part_0001.bin".to_string(), 300 * KIB));
    }
    let payload_b = deterministic_bytes((900 * KIB) as usize, 4041);
    fs::write(h.sync_dir.join("tighten_mid_split.bin"), &payload_b).unwrap();

    let rep_b = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_b,
        SyncRunReport::Completed {
            uploads: 1,
            uploads_rejected: 0,
            ..
        }
    ));
    let split_b = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "tighten_mid_split.bin")
        .unwrap()
        .unwrap();
    assert_eq!(split_b.state, SplitBackupState::Committed);
    assert!(split_b.part_size <= 300 * KIB);
    {
        let st = h.state.lock().unwrap();
        assert!(
            !st.file_delete_calls.is_empty(),
            "uncommitted oversized Part 1 must be deleted on Box during step-down cleanup"
        );
        let mut expected_names: BTreeSet<String> =
            split_b.parts.iter().map(|p| p.name.clone()).collect();
        expected_names.insert(SPLIT_BACKUP_RESTORE_README_NAME.to_string());
        expected_names.insert(SPLIT_BACKUP_MANIFEST_NAME.to_string());
        assert_eq!(
            st.active_file_names_in_folder(&split_b.split_folder_box_id),
            expected_names
        );
    }

    // SQLite-free restore reproduces both 900 KiB files byte-for-byte!
    let restore_dir = tmp.path().join("restore_413");
    let restore_rep = execute_verified_restore(
        &h.client,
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
    assert_eq!(restore_rep.split_backups_restored, 2);
    assert_eq!(restore_rep.files_failed, 0);
    assert_eq!(
        fs::read(restore_dir.join("shared_900k.bin")).unwrap(),
        payload_a
    );
    assert_eq!(
        fs::read(restore_dir.join("tighten_mid_split.bin")).unwrap(),
        payload_b
    );
}

/// 5. Mirror delete counts a 5-part split backup as 1 logical file against `MirrorWithLimit(1)`,
///    trashes the `.openboxsync-split/` folder in a single recursive `DELETE`, trips accurately at
///    2 deleted split files (not 10+ parts), and `KeepOnBox` performs 0 Box `DELETE` calls.
#[tokio::test]
async fn test_split_backup_mirror_delete_single_file_budget_and_keep_on_box() {
    let tmp = TempDir::new().unwrap();
    // 128 KiB cap -> adaptive part_size = 64 KiB; 5-part file = 319 KiB (4 * 64 KiB + 63 KiB).
    let h = setup_backup_harness(&tmp, Some(128 * KIB), Some(128 * KIB), 256 * KIB, 0).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();

    let five_part_size = (5 * 64 * KIB - 1024) as usize;
    for (idx, name) in ["split_one.bin", "split_two.bin", "split_three.bin"]
        .iter()
        .enumerate()
    {
        let data = deterministic_bytes(five_part_size, 5050 + idx as u64);
        fs::write(h.sync_dir.join(name), &data).unwrap();
    }

    let initial = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        initial,
        SyncRunReport::Completed { uploads: 3, .. }
    ));

    let rec1 = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "split_one.bin")
        .unwrap()
        .unwrap();
    let rec2 = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "split_two.bin")
        .unwrap()
        .unwrap();
    let rec3 = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "split_three.bin")
        .unwrap()
        .unwrap();
    assert_eq!(rec1.parts.len(), 5);
    assert_eq!(rec2.parts.len(), 5);
    assert_eq!(rec3.parts.len(), 5);

    // 5A. MirrorWithLimit(1): deleting 1 five-part split file counts as 1 logical file!
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::MirrorWithLimit(1))
        .unwrap();
    fs::remove_file(h.sync_dir.join("split_one.bin")).unwrap();
    h.state.lock().unwrap().reset_counters();

    let del1_rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            del1_rep,
            SyncRunReport::Completed {
                remote_deletes: 1,
                ..
            }
        ),
        "deleting 1 five-part split file must NOT trip MirrorWithLimit(1); got {del1_rep:?}"
    );
    {
        let st = h.state.lock().unwrap();
        assert_eq!(
            st.folder_delete_calls,
            vec![(rec1.split_folder_box_id.clone(), true)],
            "must trash split folder via single recursive DELETE /2.0/folders/{{id}}?recursive=true"
        );
        assert!(
            st.file_delete_calls.is_empty(),
            "must NOT issue individual per-part file DELETE calls"
        );
        assert!(!st.folders.contains_key(&rec1.split_folder_box_id));
    }
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "split_one.bin")
        .unwrap()
        .is_none());
    assert!(h
        .store
        .get_split_backup_by_rel_path(h.root.id, "split_one.bin")
        .unwrap()
        .is_none());

    // 5B. MirrorWithLimit(1): deleting TWO 5-part split files trips breaker reporting 2 files (NOT 10+ parts)!
    fs::remove_file(h.sync_dir.join("split_two.bin")).unwrap();
    fs::remove_file(h.sync_dir.join("split_three.bin")).unwrap();
    h.state.lock().unwrap().reset_counters();

    let del2_rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    match del2_rep {
        SyncRunReport::CircuitBreakerTripped {
            detected_file_deletes,
            limit,
            ..
        } => {
            assert_eq!(
                detected_file_deletes, 2,
                "circuit breaker must report 2 logical split files, NOT 10+ parts"
            );
            assert_eq!(limit, 1);
        }
        other => panic!("expected CircuitBreakerTripped, got {other:?}"),
    }
    {
        let st = h.state.lock().unwrap();
        assert!(st.folder_delete_calls.is_empty());
        assert!(st.file_delete_calls.is_empty());
        assert!(st.folders.contains_key(&rec2.split_folder_box_id));
        assert!(st.folders.contains_key(&rec3.split_folder_box_id));
    }

    // 5C. BackupDeletePolicy::KeepOnBox: deleted split files untrack locally with 0 Box DELETE calls!
    h.store
        .set_root_backup_delete_policy(h.root.id, BackupDeletePolicy::KeepOnBox)
        .unwrap();
    h.state.lock().unwrap().reset_counters();

    let keep_rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        keep_rep,
        SyncRunReport::Completed {
            remote_deletes: 0,
            ..
        }
    ));
    {
        let st = h.state.lock().unwrap();
        assert!(
            st.folder_delete_calls.is_empty() && st.file_delete_calls.is_empty(),
            "KeepOnBox must perform 0 Box DELETE calls"
        );
        assert!(st.folders.contains_key(&rec2.split_folder_box_id));
        assert!(st.folders.contains_key(&rec3.split_folder_box_id));
    }
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "split_two.bin")
        .unwrap()
        .is_none());
    assert!(h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "split_three.bin")
        .unwrap()
        .is_none());
    assert!(h
        .store
        .get_split_backup_by_rel_path(h.root.id, "split_two.bin")
        .unwrap()
        .is_none());
    assert!(h
        .store
        .get_split_backup_by_rel_path(h.root.id, "split_three.bin")
        .unwrap()
        .is_none());
    assert!(!h.store.has_split_backups_for_root(h.root.id).unwrap());
}

/// 6. Local sibling collision guard (`archive.bin.openboxsync-split`) and pre-existing Box
///    non-split folder safety (`existing.bin.openboxsync-split/notes.txt`).
#[tokio::test]
async fn test_split_backup_local_collision_guard_and_box_non_split_folder_safety() {
    let tmp = TempDir::new().unwrap();
    let h = setup_backup_harness(&tmp, Some(128 * KIB), Some(128 * KIB), 256 * KIB, 0).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();

    // 6A. Real local sibling directory `archive.bin.openboxsync-split` alongside oversized `archive.bin`.
    let archive_bytes = deterministic_bytes((300 * KIB) as usize, 6060);
    let archive_path = h.sync_dir.join("archive.bin");
    fs::write(&archive_path, &archive_bytes).unwrap();
    let local_sib_dir = h.sync_dir.join("archive.bin.openboxsync-split");
    fs::create_dir_all(&local_sib_dir).unwrap();
    fs::write(local_sib_dir.join("keep_local.txt"), b"real-sibling-data").unwrap();

    // 6B. Pre-existing Box folder `existing.bin.openboxsync-split` with unrelated user file `notes.txt`.
    let pre_box_dir_id = {
        let mut st = h.state.lock().unwrap();
        let dir_id = st.alloc_id("dir");
        st.folders.insert(
            dir_id.clone(),
            MockBoxFolder {
                id: dir_id.clone(),
                name: "existing.bin.openboxsync-split".to_string(),
                parent_id: Some("0".to_string()),
                etag: 1,
            },
        );
        let note_id = st.alloc_id("file");
        let note_bytes = b"precious-user-notes".to_vec();
        let note_sha1 = sha1_hex(&note_bytes);
        st.files.insert(
            note_id.clone(),
            MockBoxFile {
                id: note_id,
                name: "notes.txt".to_string(),
                parent_id: dir_id.clone(),
                bytes: Arc::new(note_bytes),
                sha1: note_sha1,
                etag: 1,
            },
        );
        dir_id
    };
    let existing_bytes = deterministic_bytes((300 * KIB) as usize, 6061);
    let existing_path = h.sync_dir.join("existing.bin");
    fs::write(&existing_path, &existing_bytes).unwrap();

    let rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep,
        SyncRunReport::Completed {
            uploads_rejected: 2,
            ..
        }
    ));

    let rejected = h.store.list_rejected_uploads_for_root(h.root.id).unwrap();
    let rej_archive = rejected
        .iter()
        .find(|r| r.rel_path == "archive.bin")
        .expect("archive.bin must record NameConflict");
    assert_eq!(rej_archive.reason, UploadRejectionReason::NameConflict);

    let rej_existing = rejected
        .iter()
        .find(|r| r.rel_path == "existing.bin")
        .expect("existing.bin must record NameConflict");
    assert_eq!(rej_existing.reason, UploadRejectionReason::NameConflict);

    // Neither file created a split_backups record, and both local files stay completely untouched!
    assert!(!h.store.has_split_backups_for_root(h.root.id).unwrap());
    assert_eq!(fs::read(&archive_path).unwrap(), archive_bytes);
    assert_eq!(fs::read(&existing_path).unwrap(), existing_bytes);
    assert_eq!(
        fs::read(local_sib_dir.join("keep_local.txt")).unwrap(),
        b"real-sibling-data"
    );

    // Zero split artifacts written into either Box folder, and `notes.txt` is preserved verbatim!
    {
        let st = h.state.lock().unwrap();
        assert_eq!(
            st.active_file_names_in_folder(&pre_box_dir_id),
            BTreeSet::from(["notes.txt".to_string()])
        );
        assert_eq!(
            st.read_file_in_folder(&pre_box_dir_id, "notes.txt")
                .unwrap(),
            b"precious-user-notes"
        );
        if let Some(sib_box_dir) =
            st.find_child_folder_ci("0", "archive.bin.openboxsync-split", None)
        {
            assert_eq!(
                st.active_file_names_in_folder(&sib_box_dir.id),
                BTreeSet::from(["keep_local.txt".to_string()])
            );
        }
        assert!(st.folder_delete_calls.is_empty());
        assert!(st.file_delete_calls.is_empty());
    }
}

/// 7. Unified SQLite-free `execute_verified_restore` (full, `--prefix`, `--verify-only` with 0
///    part downloads, incomplete split skip) + standalone `restore_split_backup` for both
///    `BoxFolder` and `LocalDir` (full, verify-only, corruption `.boxpart` cleanup, traversal rejection).
#[tokio::test]
async fn test_unified_restore_and_standalone_restore_split_verify_corruption_and_traversal() {
    let tmp = TempDir::new().unwrap();
    let h = setup_backup_harness(&tmp, Some(128 * KIB), Some(128 * KIB), 256 * KIB, 0).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();

    fs::create_dir_all(h.sync_dir.join("docs")).unwrap();
    fs::create_dir_all(h.sync_dir.join("sub")).unwrap();
    let normal_bytes = b"regular-backup-readme-v1".to_vec();
    let huge_bytes = deterministic_bytes((300 * KIB) as usize, 7070);
    fs::write(h.sync_dir.join("docs/notes.txt"), &normal_bytes).unwrap();
    fs::write(h.sync_dir.join("sub/huge.bin"), &huge_bytes).unwrap();

    let sync_rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        sync_rep,
        SyncRunReport::Completed { uploads: 2, .. }
    ));
    let split_rec = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "sub/huge.bin")
        .unwrap()
        .unwrap();
    assert_eq!(split_rec.state, SplitBackupState::Committed);
    let split_folder_id = split_rec.split_folder_box_id.clone();

    // Inject an incomplete split folder (part_0001.bin + RESTORE.txt, missing MANIFEST.json) on Box.
    {
        let mut st = h.state.lock().unwrap();
        let inc_dir = st.alloc_id("dir");
        st.folders.insert(
            inc_dir.clone(),
            MockBoxFolder {
                id: inc_dir.clone(),
                name: "incomplete.bin.openboxsync-split".to_string(),
                parent_id: Some("0".to_string()),
                etag: 1,
            },
        );
        let p1_id = st.alloc_id("file");
        let p1_bytes = vec![0xABu8; 2048];
        st.files.insert(
            p1_id.clone(),
            MockBoxFile {
                id: p1_id,
                name: "part_0001.bin".to_string(),
                parent_id: inc_dir.clone(),
                sha1: sha1_hex(&p1_bytes),
                bytes: Arc::new(p1_bytes),
                etag: 1,
            },
        );
        let readme_id = st.alloc_id("file");
        let readme_bytes = b"incomplete".to_vec();
        st.files.insert(
            readme_id.clone(),
            MockBoxFile {
                id: readme_id,
                name: SPLIT_BACKUP_RESTORE_README_NAME.to_string(),
                parent_id: inc_dir,
                sha1: sha1_hex(&readme_bytes),
                bytes: Arc::new(readme_bytes),
                etag: 1,
            },
        );
    }

    // 7A. Full unified SQLite-free restore.
    let full_dir = tmp.path().join("full_restore");
    let full_rep = execute_verified_restore(
        &h.client,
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
    assert_eq!(full_rep.files_discovered, 2);
    assert_eq!(full_rep.files_downloaded, 2);
    assert_eq!(full_rep.split_backups_restored, 1);
    assert_eq!(full_rep.split_backups_skipped_incomplete, 1);
    assert_eq!(full_rep.files_failed, 0);
    assert!(full_rep
        .warnings
        .iter()
        .any(|w| w.contains("incomplete.bin.openboxsync-split")));
    assert_eq!(
        fs::read(full_dir.join("docs/notes.txt")).unwrap(),
        normal_bytes
    );
    assert_eq!(fs::read(full_dir.join("sub/huge.bin")).unwrap(), huge_bytes);
    assert!(!full_dir.join("incomplete.bin.openboxsync-split").exists());

    // 7B. Targeted `--prefix "sub/huge.bin"` restores ONLY that split file!
    let pfx_dir = tmp.path().join("prefix_restore");
    let pfx_rep = execute_verified_restore(
        &h.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: pfx_dir.clone(),
            prefix: Some("sub/huge.bin".to_string()),
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(pfx_rep.files_discovered, 1);
    assert_eq!(pfx_rep.files_downloaded, 1);
    assert_eq!(pfx_rep.split_backups_restored, 1);
    assert_eq!(fs::read(pfx_dir.join("sub/huge.bin")).unwrap(), huge_bytes);
    assert!(!pfx_dir.join("docs/notes.txt").exists());

    // 7C. `--verify-only` against restored dir verifies 100% with ZERO Box part download calls!
    h.state.lock().unwrap().part_content_downloads = 0;
    let verify_rep = execute_verified_restore(
        &h.client,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: full_dir.clone(),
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
    assert_eq!(verify_rep.files_skipped_verified, 2);
    assert_eq!(verify_rep.files_missing, 0);
    assert_eq!(verify_rep.files_mismatched, 0);
    assert_eq!(verify_rep.files_failed, 0);
    assert_eq!(
        h.state.lock().unwrap().part_content_downloads,
        0,
        "verify-only must issue 0 GET /files/{{part_id}}/content downloads"
    );

    // Export a valid local copy of the split folder BEFORE mutating Box state for corruption tests.
    let local_split_dir = tmp.path().join("local_downloaded_split");
    fs::create_dir_all(&local_split_dir).unwrap();
    {
        let st = h.state.lock().unwrap();
        for f in st.files.values().filter(|f| f.parent_id == split_folder_id) {
            fs::write(local_split_dir.join(&f.name), f.bytes.as_ref()).unwrap();
        }
    }

    // 7D. Standalone `restore_split_backup` on `SplitRestoreSource::BoxFolder`:
    //     full restore, verify-only (zero downloads), corruption cleanup, and traversal rejection!
    let box_standalone_out = tmp.path().join("standalone_box/huge_rejoined.bin");
    let box_rep = restore_split_backup(
        Some(&h.client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id.clone(),
            },
            output_path: Some(box_standalone_out.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(box_rep.verified_ok);
    assert_eq!(box_rep.bytes_restored, huge_bytes.len() as u64);
    assert_eq!(fs::read(&box_standalone_out).unwrap(), huge_bytes);

    h.state.lock().unwrap().part_content_downloads = 0;
    let box_verify_meta = restore_split_backup(
        Some(&h.client),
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
    assert!(box_verify_meta.verified_ok);
    assert_eq!(h.state.lock().unwrap().part_content_downloads, 0);

    let box_verify_out = restore_split_backup(
        Some(&h.client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id.clone(),
            },
            output_path: Some(box_standalone_out.clone()),
            verify_only: true,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(box_verify_out.verified_ok);
    assert!(box_verify_out.skipped_already_verified);
    assert_eq!(h.state.lock().unwrap().part_content_downloads, 0);

    // Corrupt 1 byte of part_0002.bin on Box -> ChecksumMismatch + `.boxpart` cleaned up!
    {
        let mut st = h.state.lock().unwrap();
        let part2 = st
            .files
            .values_mut()
            .find(|f| f.parent_id == split_folder_id && f.name == "part_0002.bin")
            .unwrap();
        let mut bad = part2.bytes.as_ref().clone();
        bad[100] ^= 0xFF;
        part2.sha1 = sha1_hex(&bad);
        part2.bytes = Arc::new(bad);
    }
    let corrupt_box_out = tmp.path().join("corrupt_box/out.bin");
    let corrupt_box_err = restore_split_backup(
        Some(&h.client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id.clone(),
            },
            output_path: Some(corrupt_box_out.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(corrupt_box_err, SplitBackupError::ChecksumMismatch(_)),
        "expected ChecksumMismatch on corrupted Box part, got {corrupt_box_err:?}"
    );
    assert!(!corrupt_box_out.exists());
    assert!(
        !boxpart_path_for(&corrupt_box_out).exists(),
        "corrupted Box restore must delete its .boxpart temp file"
    );

    // Tamper MANIFEST.json on Box with `original_name: "../evil.bin"` -> InvalidManifest + 0 writes!
    {
        let mut st = h.state.lock().unwrap();
        let manifest_file = st
            .files
            .values_mut()
            .find(|f| f.parent_id == split_folder_id && f.name == SPLIT_BACKUP_MANIFEST_NAME)
            .unwrap();
        let mut val: Value = serde_json::from_slice(manifest_file.bytes.as_ref()).unwrap();
        val["original_name"] = json!("../evil.bin");
        let tampered = serde_json::to_vec(&val).unwrap();
        manifest_file.sha1 = sha1_hex(&tampered);
        manifest_file.bytes = Arc::new(tampered);
    }
    let box_trav_parent = tmp.path().join("box_trav_guard");
    let box_trav_target = box_trav_parent.join("inner");
    fs::create_dir_all(&box_trav_target).unwrap();
    let box_trav_err = restore_split_backup(
        Some(&h.client),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_id,
            },
            output_path: Some(box_trav_target.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(box_trav_err, SplitBackupError::InvalidManifest(_)),
        "expected InvalidManifest on traversal Box manifest, got {box_trav_err:?}"
    );
    assert!(!box_trav_parent.join("evil.bin").exists());
    assert!(collect_all_rel_entries(&box_trav_target).is_empty());

    // 7E. Standalone `restore_split_backup` on `SplitRestoreSource::LocalDir` (offline, client: None):
    let local_out_dir = tmp.path().join("standalone_local");
    fs::create_dir_all(&local_out_dir).unwrap();
    let local_rep = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
            output_path: Some(local_out_dir.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(local_rep.verified_ok);
    assert_eq!(local_rep.original_name, "huge.bin");
    assert_eq!(
        fs::read(local_out_dir.join("huge.bin")).unwrap(),
        huge_bytes
    );

    // Offline `--verify-only` (both part scan and output verification).
    let local_verify_parts = restore_split_backup(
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
    assert!(local_verify_parts.verified_ok);

    let local_verify_out = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
            output_path: Some(local_out_dir.join("huge.bin")),
            verify_only: true,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(local_verify_out.verified_ok);
    assert!(local_verify_out.skipped_already_verified);

    // Corrupt local part byte -> ChecksumMismatch + `.boxpart` cleaned up!
    let local_part2_path = local_split_dir.join("part_0002.bin");
    let mut bad_local_part2 = fs::read(&local_part2_path).unwrap();
    bad_local_part2[42] ^= 0xAA;
    fs::write(&local_part2_path, &bad_local_part2).unwrap();

    let corrupt_local_out = tmp.path().join("corrupt_local/out.bin");
    let corrupt_local_err = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
            output_path: Some(corrupt_local_out.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(corrupt_local_err, SplitBackupError::ChecksumMismatch(_)),
        "expected ChecksumMismatch on corrupted local part, got {corrupt_local_err:?}"
    );
    assert!(!corrupt_local_out.exists());
    assert!(
        !boxpart_path_for(&corrupt_local_out).exists(),
        "corrupted local restore must delete its .boxpart temp file"
    );

    // Tamper local MANIFEST.json with `original_name: "../evil.bin"` -> InvalidManifest + 0 writes!
    let local_manifest_path = local_split_dir.join(SPLIT_BACKUP_MANIFEST_NAME);
    let mut local_manifest_val: Value =
        serde_json::from_slice(&fs::read(&local_manifest_path).unwrap()).unwrap();
    local_manifest_val["original_name"] = json!("../evil.bin");
    fs::write(
        &local_manifest_path,
        serde_json::to_vec(&local_manifest_val).unwrap(),
    )
    .unwrap();

    let local_trav_parent = tmp.path().join("local_trav_guard");
    let local_trav_target = local_trav_parent.join("inner");
    fs::create_dir_all(&local_trav_target).unwrap();
    let local_trav_err = restore_split_backup(
        None,
        &SplitRestoreOptions {
            source: SplitRestoreSource::LocalDir(local_split_dir),
            output_path: Some(local_trav_target.clone()),
            verify_only: false,
            overwrite: false,
            cancel: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(local_trav_err, SplitBackupError::InvalidManifest(_)),
        "expected InvalidManifest on traversal local manifest, got {local_trav_err:?}"
    );
    assert!(!local_trav_parent.join("evil.bin").exists());
    assert!(collect_all_rel_entries(&local_trav_target).is_empty());
}

/// 8. Policy toggles (`Skip` -> `Split` -> `Skip`), editing a previously split file while `Skip`
///    is re-enabled (0 version upload attempts on the folder ID), and `deselect_sync_root` cascade.
#[tokio::test]
async fn test_toggle_skip_split_and_root_deselect_cascade() {
    let tmp = TempDir::new().unwrap();
    let h = setup_backup_harness(&tmp, Some(256 * KIB), Some(256 * KIB), 512 * KIB, 0).await;

    // Default policy is Skip.
    assert_eq!(
        h.store.get_root_oversized_file_policy(h.root.id).unwrap(),
        OversizedFilePolicy::Skip
    );

    let alpha_path = h.sync_dir.join("alpha.bin");
    let mut alpha_bytes = deterministic_bytes((700 * KIB) as usize, 8080);
    fs::write(&alpha_path, &alpha_bytes).unwrap();

    // Step 1: Under Skip, oversized file records FileSizeLimitExceeded.
    let rep_skip = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_skip,
        SyncRunReport::Completed {
            uploads: 0,
            uploads_rejected: 1,
            ..
        }
    ));
    let rej1 = h.store.list_rejected_uploads_for_root(h.root.id).unwrap();
    assert_eq!(rej1.len(), 1);
    assert_eq!(rej1[0].rel_path, "alpha.bin");
    assert_eq!(rej1[0].reason, UploadRejectionReason::FileSizeLimitExceeded);
    assert!(!h.store.has_split_backups_for_root(h.root.id).unwrap());

    // Step 2: Toggle Skip -> Split and clear prior FileSizeLimitExceeded rejections.
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();
    let cleared = h
        .store
        .delete_rejected_uploads_by_reason(h.root.id, UploadRejectionReason::FileSizeLimitExceeded)
        .unwrap();
    assert_eq!(cleared, vec!["alpha.bin".to_string()]);

    let rep_split = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_split,
        SyncRunReport::Completed {
            uploads: 1,
            uploads_rejected: 0,
            ..
        }
    ));
    let alpha_split = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "alpha.bin")
        .unwrap()
        .unwrap();
    assert_eq!(alpha_split.state, SplitBackupState::Committed);
    assert!(h
        .store
        .list_rejected_uploads_for_root(h.root.id)
        .unwrap()
        .is_empty());

    // Step 3: Toggle Split -> Skip.
    // - Existing split backup stays intact on Box.
    // - New oversized file `beta.bin` is skipped with FileSizeLimitExceeded.
    // - Editing still-oversized `alpha.bin` records FileSizeLimitExceeded with 0 `upload_file_version` calls on folder ID!
    h.store
        .set_root_oversized_file_policy(h.root.id, OversizedFilePolicy::Skip)
        .unwrap();
    let beta_bytes = deterministic_bytes((700 * KIB) as usize, 8081);
    fs::write(h.sync_dir.join("beta.bin"), &beta_bytes).unwrap();
    alpha_bytes[1234] ^= 0xFF;
    fs::write(&alpha_path, &alpha_bytes).unwrap();
    bump_mtime_forward(&alpha_path, 5);
    h.state.lock().unwrap().reset_counters();

    let rep_back_to_skip = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_back_to_skip,
        SyncRunReport::Completed {
            uploads: 0,
            uploads_rejected: 2,
            ..
        }
    ));
    {
        let st = h.state.lock().unwrap();
        assert_eq!(
            st.version_upload_on_folder_hits, 0,
            "editing previously split file under Skip must NEVER call upload_file_version on split folder ID"
        );
        assert!(
            st.folders.contains_key(&alpha_split.split_folder_box_id),
            "existing split backup folder for alpha.bin must stay intact on Box"
        );
        assert!(st
            .read_file_in_folder(&alpha_split.split_folder_box_id, SPLIT_BACKUP_MANIFEST_NAME)
            .is_some());
    }
    let rej2 = h.store.list_rejected_uploads_for_root(h.root.id).unwrap();
    assert_eq!(rej2.len(), 2);
    for expected_rel in ["alpha.bin", "beta.bin"] {
        let row = rej2
            .iter()
            .find(|r| r.rel_path == expected_rel)
            .unwrap_or_else(|| panic!("expected rejection for {expected_rel}"));
        assert_eq!(row.reason, UploadRejectionReason::FileSizeLimitExceeded);
    }

    // Step 4: Re-store a non-default oversized policy meta key so we prove `deselect_sync_root`
    // deletes both `split_backups` rows (via cascade) AND the `oversized_file_policy:<root_id>` meta key!
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: Some(2 * MIB),
            },
        )
        .unwrap();
    let policy_meta_key = format!("oversized_file_policy:{}", h.root.id);
    assert!(h.store.get_meta(&policy_meta_key).unwrap().is_some());
    assert!(h.store.has_split_backups_for_root(h.root.id).unwrap());

    h.store.deselect_sync_root(h.root.id).unwrap();
    assert!(!h.store.has_split_backups_for_root(h.root.id).unwrap());
    assert!(h
        .store
        .list_split_backups_for_root(h.root.id)
        .unwrap()
        .is_empty());
    assert!(
        h.store.get_meta(&policy_meta_key).unwrap().is_none(),
        "deselect_sync_root must delete oversized_file_policy meta key"
    );
    assert_eq!(
        h.store.get_root_oversized_file_policy(h.root.id).unwrap(),
        OversizedFilePolicy::Skip
    );
}

/// 9. 10,000-file `OversizedFilePolicy::Skip` steady-state hot-path benchmark: verifies zero
///    split-backup overhead (`has_split_backups_for_root == false`, 0 `.openboxsync-split` Box API
///    calls), exact upload of 5 modified files while skipping 9,995 unchanged files, and fast runtime.
#[tokio::test]
async fn test_ten_thousand_file_skip_zero_regression_benchmark() {
    const NUM_DIRS: usize = 100;
    const FILES_PER_DIR: usize = 100;
    const TOTAL_FILES: usize = NUM_DIRS * FILES_PER_DIR;

    let tmp = TempDir::new().unwrap();
    let h = setup_backup_harness(&tmp, Some(5 * GIB), Some(5 * GIB), 20 * MIB, 0).await;
    assert_eq!(
        h.store.get_root_oversized_file_policy(h.root.id).unwrap(),
        OversizedFilePolicy::Skip
    );

    // 1. Create 100 dirs x 100 files = 10,000 files on disk.
    let setup_start = Instant::now();
    for d in 0..NUM_DIRS {
        let dir_path = h.sync_dir.join(format!("dir_{d:03}"));
        fs::create_dir(&dir_path).unwrap();
        for f in 0..FILES_PER_DIR {
            let content = format!("baseline-d{d:03}-f{f:03}\n");
            fs::write(
                dir_path.join(format!("file_{f:03}.txt")),
                content.as_bytes(),
            )
            .unwrap();
        }
    }

    // 2. Scan real disk metadata once and seed SQLite `tracked_items` + mock Box state as synced baseline.
    let trust_inodes = h.mount_table.supports_reliable_posix_inodes(&h.sync_dir);
    let scan_out =
        scan_local_tree_checked(&h.sync_dir, &IgnoreFilter::default(), None, trust_inodes).unwrap();
    assert_eq!(scan_out.entries.len(), NUM_DIRS + TOTAL_FILES);

    let now_str = format_utc(chrono::Utc::now());
    let mut tracked_batch: Vec<TrackedItem> = Vec::with_capacity(scan_out.entries.len());
    let mut folder_ids_by_rel: HashMap<String, String> = HashMap::new();
    {
        let mut st = h.state.lock().unwrap();
        // Insert folders first so parent IDs exist.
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
        // Insert all 10,000 files.
        for entry in scan_out
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::File)
        {
            let (parent_rel, _) = entry.rel_path.rsplit_once('/').unwrap();
            let parent_id = folder_ids_by_rel.get(parent_rel).unwrap().clone();
            let fid = st.alloc_id("file");
            let content = format!(
                "baseline-d{}-f{}\n",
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

    // 3. Modify exactly 5 files across 5 different subdirectories.
    let modified_rels = [
        "dir_000/file_000.txt",
        "dir_025/file_050.txt",
        "dir_050/file_025.txt",
        "dir_075/file_099.txt",
        "dir_099/file_001.txt",
    ];
    let mut expected_new_bytes: HashMap<&str, Vec<u8>> = HashMap::new();
    for (idx, rel) in modified_rels.iter().enumerate() {
        let p = h.sync_dir.join(rel);
        let new_bytes = format!("modified-benchmark-payload-{idx}-{rel}-updated\n").into_bytes();
        fs::write(&p, &new_bytes).unwrap();
        bump_mtime_forward(&p, 5);
        expected_new_bytes.insert(*rel, new_bytes);
    }
    h.state.lock().unwrap().reset_counters();

    // 4. Time the steady-state full backup reconciliation over 10,000 files!
    let bench_start = Instant::now();
    let rep = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    let elapsed = bench_start.elapsed();
    let elapsed_ms = elapsed.as_millis();
    eprintln!(
        "[bench] 10,000-file Skip steady-state backup scan (5 modified, 9,995 unchanged): \
         scan_and_sync={elapsed_ms} ms (fixture_setup={setup_ms} ms)"
    );

    assert!(
        matches!(
            rep,
            SyncRunReport::Completed {
                uploads: 5,
                remote_deletes: 0,
                uploads_rejected: 0,
                ..
            }
        ),
        "expected exactly 5 uploads and 0 deletes/rejections, got {rep:?}"
    );
    assert!(!h.store.has_split_backups_for_root(h.root.id).unwrap());
    assert!(h
        .store
        .list_split_backups_for_root(h.root.id)
        .unwrap()
        .is_empty());

    {
        let st = h.state.lock().unwrap();
        assert_eq!(
            st.split_suffix_api_hits, 0,
            "Skip mode must issue 0 `.openboxsync-split` Box API calls"
        );
        let total_uploads: usize = st.upload_counts_by_name.values().sum();
        assert_eq!(
            total_uploads, 5,
            "expected exactly 5 Box uploads for the 5 modified files (9,995 unchanged skipped)"
        );
        for (rel, expected) in &expected_new_bytes {
            let tracked = h
                .store
                .get_tracked_item_by_rel_path(h.root.id, rel)
                .unwrap()
                .unwrap();
            let remote_file = st.files.get(&tracked.box_id).unwrap();
            assert_eq!(remote_file.bytes.as_ref(), expected);
        }
    }

    assert!(
        elapsed < Duration::from_secs(30),
        "10,000-file Skip steady-state backup scan took too long: {elapsed:?}"
    );
}

/// 10. Adversarial regression coverage for mode-switch safety, reverse `.openboxsync-split`
///     collision protection, tampered manifest part-name / cross-folder ID security, shrink
///     409 crash-recovery (including `cached_max_upload_size == None`), and `.boxignore` split cleanup.
#[tokio::test]
async fn test_split_backup_mode_switch_reverse_collision_manifest_security_and_shrink_recovery() {
    use openboxsync_core::db::{ExclusionRuleType, TransferDirection, TransferSession};
    use openboxsync_core::split_backup::{
        restore_split_backup_from_box_manifest, SplitBackupPartEntry, SPLIT_BACKUP_SCHEMA_VERSION,
    };
    let sha256_hex =
        |data: &[u8]| hex::encode(ring::digest::digest(&ring::digest::SHA256, data).as_ref());

    let tmp = TempDir::new().unwrap();
    let h = setup_backup_harness(&tmp, Some(512 * KIB), Some(512 * KIB), 512 * KIB, 0).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();

    // 1. Commit a split backup for `sim.zip` (700 KiB -> 3 parts).
    let sim_payload = deterministic_bytes(700 * KIB as usize, 910);
    let sim_path = h.sync_dir.join("sim.zip");
    fs::write(&sim_path, &sim_payload).unwrap();
    let rep1 = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(rep1, SyncRunReport::Completed { uploads: 1, .. }));
    let split_rec = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "sim.zip")
        .unwrap()
        .expect("sim.zip split backup should be committed");
    assert_eq!(split_rec.state, SplitBackupState::Committed);

    // 2. Reverse `.openboxsync-split` collision: creating a local folder `sim.zip.openboxsync-split`
    //    AFTER `sim.zip` is already split-backed-up must NOT hijack `split_folder_box_id`!
    let rev_dir = h.sync_dir.join("sim.zip.openboxsync-split");
    fs::create_dir_all(&rev_dir).unwrap();
    fs::write(rev_dir.join("intruder.txt"), b"must-not-pollute-split").unwrap();
    let rep_rev = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep_rev,
            SyncRunReport::Completed {
                uploads_rejected,
                ..
            } if uploads_rejected >= 1
        ),
        "expected reverse collision folder to be rejected, got {rep_rev:?}"
    );
    let rej_rev = h
        .store
        .list_rejected_uploads_for_root(h.root.id)
        .unwrap()
        .into_iter()
        .find(|r| r.rel_path == "sim.zip.openboxsync-split")
        .expect("reverse collision should record NameConflict");
    assert_eq!(rej_rev.reason, UploadRejectionReason::NameConflict);
    // Split tracking for `sim.zip` must remain intact (ItemType::File) and `intruder.txt` absent on Box!
    let tracked_sim = h
        .store
        .get_tracked_item_by_rel_path(h.root.id, "sim.zip")
        .unwrap()
        .expect("sim.zip tracked item must survive reverse collision");
    assert_eq!(tracked_sim.box_id, split_rec.split_folder_box_id);
    assert_eq!(tracked_sim.item_type, openboxsync_core::db::ItemType::File);
    {
        let st = h.state.lock().unwrap();
        assert!(
            !st.files
                .values()
                .any(|f| f.parent_id == split_rec.split_folder_box_id && f.name == "intruder.txt"),
            "intruder.txt must never be uploaded inside split backup folder"
        );
    }
    fs::remove_dir_all(&rev_dir).unwrap();

    // 3. Manifest security: reject Windows drive-relative `C:evil.bin`, reserved `CON`, and duplicates.
    let valid_sha = sha256_hex(b"abc");
    let mut bad_manifest = SplitBackupManifest {
        schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
        app_version: "0.7.0".to_string(),
        original_name: "ok.bin".to_string(),
        total_size: 3,
        part_size: 3,
        whole_file_sha256: valid_sha.clone(),
        whole_file_sha1: None,
        content_modified_at: None,
        created_at: "2026-12-22T00:00:00Z".to_string(),
        parts: vec![SplitBackupPartEntry {
            index: 1,
            name: "C:evil.bin".to_string(),
            offset: 0,
            size: 3,
            sha256: valid_sha.clone(),
            box_file_id: None,
            sha1: None,
        }],
    };
    assert!(
        matches!(
            bad_manifest.validate(),
            Err(SplitBackupError::InvalidManifest(_))
        ),
        "drive-relative part.name must be rejected"
    );
    bad_manifest.parts[0].name = "CON".to_string();
    assert!(
        matches!(
            bad_manifest.validate(),
            Err(SplitBackupError::InvalidManifest(_))
        ),
        "Windows reserved device part.name must be rejected"
    );
    bad_manifest.total_size = 6;
    bad_manifest.parts = vec![
        SplitBackupPartEntry {
            index: 1,
            name: "part_0001.bin".to_string(),
            offset: 0,
            size: 3,
            sha256: valid_sha.clone(),
            box_file_id: None,
            sha1: None,
        },
        SplitBackupPartEntry {
            index: 2,
            name: "part_0001.bin".to_string(),
            offset: 3,
            size: 3,
            sha256: valid_sha.clone(),
            box_file_id: None,
            sha1: None,
        },
    ];
    assert!(
        matches!(
            bad_manifest.validate(),
            Err(SplitBackupError::InvalidManifest(_))
        ),
        "duplicate part.name must be rejected"
    );

    // 4. Cross-folder Box file ID redirection must be rejected when `part.name` is missing from folder.
    let secret_file_id = {
        let mut st = h.state.lock().unwrap();
        let id = st.alloc_id("file");
        let bytes = b"top-secret".to_vec();
        let sha1 = sha1_hex(&bytes);
        st.files.insert(
            id.clone(),
            MockBoxFile {
                id: id.clone(),
                name: "unrelated_secret.txt".to_string(),
                parent_id: "0".to_string(),
                bytes: Arc::new(bytes),
                sha1,
                etag: 1,
            },
        );
        id
    };
    let redirect_manifest = SplitBackupManifest {
        schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
        app_version: "0.7.0".to_string(),
        original_name: "redirected.bin".to_string(),
        total_size: 10,
        part_size: 10,
        whole_file_sha256: sha256_hex(b"top-secret"),
        whole_file_sha1: None,
        content_modified_at: None,
        created_at: "2026-12-22T00:00:00Z".to_string(),
        parts: vec![SplitBackupPartEntry {
            index: 1,
            name: "part_0001.bin".to_string(),
            offset: 0,
            size: 10,
            sha256: sha256_hex(b"top-secret"),
            box_file_id: Some(secret_file_id),
            sha1: None,
        }],
    };
    let empty_folder_map = HashMap::new();
    let redir_target = tmp.path().join("redirected.bin");
    let redir_res = restore_split_backup_from_box_manifest(
        &h.client,
        &split_rec.split_folder_box_id,
        &redirect_manifest,
        &empty_folder_map,
        &redir_target,
        None,
    )
    .await;
    assert!(
        matches!(redir_res, Err(SplitBackupError::InvalidManifest(_))),
        "must reject cross-folder box_file_id fallback, got {redir_res:?}"
    );
    assert!(!redir_target.exists());

    // 5. Shrink-below-cap recovery when `cached_max_upload_size == None` AND a prior replacement
    //    file already landed on Box before the old split folder could be trashed (409 recovery).
    let shrunk_bytes = b"shrunk-after-crash-replacement".to_vec();
    fs::write(&sim_path, &shrunk_bytes).unwrap();
    bump_mtime_forward(&sim_path, 10);
    {
        let mut st = h.state.lock().unwrap();
        let id = st.alloc_id("file");
        let sha1 = sha1_hex(&shrunk_bytes);
        // Simulate normal replacement already uploaded on Box before crash.
        st.files.insert(
            id.clone(),
            MockBoxFile {
                id,
                name: "sim.zip".to_string(),
                parent_id: "0".to_string(),
                bytes: Arc::new(shrunk_bytes.clone()),
                sha1,
                etag: 1,
            },
        );
    }
    h.client.set_cached_max_upload_size_bytes(None);
    let rep_shrink = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep_shrink,
            SyncRunReport::Completed {
                uploads_rejected: 0,
                ..
            }
        ),
        "shrink 409 recovery should succeed with 0 rejections, got {rep_shrink:?}"
    );
    assert!(
        h.store
            .get_split_backup_by_rel_path(h.root.id, "sim.zip")
            .unwrap()
            .is_none(),
        "old split backup row must be cleared after shrink 409 recovery"
    );
    {
        let st = h.state.lock().unwrap();
        assert!(
            !st.folders.contains_key(&split_rec.split_folder_box_id),
            "old split backup folder must be trashed after shrink 409 recovery"
        );
    }

    // Restore cap and create two committed split backups to test `.boxignore` & mode-switch safety.
    h.client.set_cached_max_upload_size_bytes(Some(512 * KIB));
    let keep_big = deterministic_bytes(600 * KIB as usize, 920);
    let ign_big = deterministic_bytes(600 * KIB as usize, 921);
    fs::write(h.sync_dir.join("keep_big.bin"), &keep_big).unwrap();
    fs::write(h.sync_dir.join("ignored_big.bin"), &ign_big).unwrap();
    let rep_two = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .unwrap();
    assert!(matches!(
        rep_two,
        SyncRunReport::Completed { uploads: 2, .. }
    ));

    // Seed a `#split:` transfer session to verify `.boxignore` untracking purges it too.
    h.store
        .upsert_transfer_session(&TransferSession {
            session_id: "sess-split-ign-1".to_string(),
            sync_root_id: h.root.id,
            box_item_id: None,
            rel_path: "ignored_big.bin#split:part_0001.bin".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: 256 * KIB as i64,
            part_size: 64 * KIB as i64,
            completed_parts_json: "[]".to_string(),
            etag: None,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            created_at: "2026-12-22T00:00:00Z".to_string(),
            updated_at: "2026-12-22T00:00:00Z".to_string(),
        })
        .unwrap();
    h.store
        .add_exclusion_rule(h.root.id, ExclusionRuleType::Glob, "ignored_big.bin")
        .unwrap();
    let untrack_rep = h
        .store
        .untrack_ignored_items_for_root_prefix(h.root.id, &h.sync_dir, None, &[])
        .unwrap();
    assert_eq!(untrack_rep.untracked_files, 1);
    assert!(h
        .store
        .get_split_backup_by_rel_path(h.root.id, "ignored_big.bin")
        .unwrap()
        .is_none());
    assert!(h
        .store
        .get_transfer_session("sess-split-ign-1")
        .unwrap()
        .is_none());

    // 6. Mode switch `BackupUploadOnly -> ActiveTwoWay`: must reset oversized policy, clean
    //    `split_backups` & synthetic `tracked_items`, and add a `BoxItemId` exclusion so two-way
    //    sync never renames the local oversized file to `.openboxsync-split`.
    let keep_split = h
        .store
        .get_split_backup_by_rel_path(h.root.id, "keep_big.bin")
        .unwrap()
        .expect("keep_big.bin split backup should exist before mode switch");
    h.store
        .update_sync_root_mode(h.root.id, SyncMode::ActiveTwoWay)
        .unwrap();
    assert_eq!(
        h.store.get_root_oversized_file_policy(h.root.id).unwrap(),
        OversizedFilePolicy::Skip
    );
    assert!(!h.store.has_split_backups_for_root(h.root.id).unwrap());
    assert!(h
        .store
        .get_tracked_item_by_box_id(&keep_split.split_folder_box_id)
        .unwrap()
        .is_none());
    let rules = h.store.list_exclusion_rules(h.root.id).unwrap();
    assert!(
        rules.iter().any(|r| {
            r.rule_type == ExclusionRuleType::BoxItemId
                && r.pattern == keep_split.split_folder_box_id
        }),
        "mode switch must exclude split folder box_id from two-way sync: {rules:?}"
    );
}

/// 11. Split-backup cancel responsiveness + fallback whole-file hash part verification:
///    - Cancelling `CancelSignal` while a multi-part upload is blocked mid-part aborts promptly
///      with `SplitBackupError::Cancelled` instead of hanging until the HTTP request completes.
///    - When the streaming whole-file digest context is unavailable (`whole_sha256_ctx.is_none()`,
///      e.g. after a dynamic part-size step-down) and a part's bytes change silently in-place
///      (preserving exact size & mtime) before `MANIFEST.json` commit, the fallback whole-file
///      hash pass detects the per-part SHA-256 mismatch and re-uploads the mismatched part so
///      Box parts and `MANIFEST.json` stay 100% consistent!
#[tokio::test]
async fn test_split_backup_cancel_responsiveness_and_fallback_whole_hash_part_verification() {
    use openboxsync_core::queue::CancelSignal;
    use openboxsync_core::split_backup::{upload_split_backup, SplitBackupUploadRequest};
    use wiremock::matchers::{method, path};

    // --- Part A: Cancel aborts in-flight split part promptly ---
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/2.0/folders"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "fld-split-slow",
                "type": "folder",
                "name": "slow.bin.openboxsync-split",
                "etag": "0",
                "item_status": "active",
                "parent": { "id": "0", "type": "folder" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/fld-split-slow/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "entries": [] })))
            .mount(&server)
            .await;
        // Delay the part upload by 10 seconds to simulate a slow multi-GB part transfer.
        Mock::given(method("POST"))
            .and(path("/api/2.0/files/content"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_delay(Duration::from_secs(10))
                    .set_body_json(json!({ "entries": [] })),
            )
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open_in_memory().unwrap());
        let sync_dir = tmp.path().join("BackupSlow");
        fs::create_dir_all(&sync_dir).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);
        let root = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "Slow",
            SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();
        let file_path = sync_dir.join("slow.bin");
        fs::write(&file_path, deterministic_bytes(300 * KIB as usize, 1001)).unwrap();

        let client = BoxApiClient::new(
            Arc::new(StaticStressAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(15),
            },
        )
        .unwrap();
        let cancel = CancelSignal::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            cancel_trigger.cancel();
        });

        let started = Instant::now();
        let res = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root.id,
                rel_path: "slow.bin",
                parent_folder_id: "0",
                original_name: "slow.bin",
                effective_box_name: "slow.bin",
                local_path: &file_path,
                trust_inodes: true,
                content_modified_at: None,
                effective_max_upload_size: Some(200 * KIB),
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(128 * KIB),
                },
                cancel: Some(&cancel),
                yield_probe: None,
            },
            &TransferConfig::default(),
        )
        .await;
        assert!(
            matches!(res, Err(SplitBackupError::Cancelled)),
            "in-flight split part must abort with Cancelled, got {res:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "split part cancel took {:?}; expected prompt abort well under 10s server delay",
            started.elapsed()
        );
    }

    // --- Part B: Fallback whole-file hash verifies every part SHA-256 before MANIFEST commit ---
    {
        struct InPlaceMutateResponder {
            inner: SplitBoxResponder,
            local_file: PathBuf,
            mutated_once: std::sync::atomic::AtomicBool,
            new_first_part_bytes: Vec<u8>,
        }

        impl Respond for InPlaceMutateResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let resp = self.inner.respond(req);
                // Right after `part_0002.bin` commits (while `whole_sha256_ctx` is None because
                // `part_0001.bin` went through chunked version upload / `/plan` on a pre-existing
                // stale part file with NO `MANIFEST.json` and NO SQLite `split_backups` row ->
                // `!needs_resume_verify && whole_sha256_ctx.is_none()`!), silently mutate the
                // first bytes of `local_file` in-place while restoring its exact original mtime.
                if req.method.as_str() == "POST" && req.url.path().ends_with("/commit") {
                    let mut should_mutate = false;
                    {
                        let st = self.inner.state.lock().unwrap();
                        if st.files.values().any(|f| f.name == "part_0002.bin") {
                            should_mutate = true;
                        }
                    }
                    if should_mutate
                        && !self
                            .mutated_once
                            .swap(true, std::sync::atomic::Ordering::SeqCst)
                    {
                        let orig_mtime =
                            fs::metadata(&self.local_file).unwrap().modified().unwrap();
                        let mut full = fs::read(&self.local_file).unwrap();
                        let n = self.new_first_part_bytes.len().min(full.len());
                        full[..n].copy_from_slice(&self.new_first_part_bytes[..n]);
                        fs::write(&self.local_file, &full).unwrap();
                        let f = fs::OpenOptions::new()
                            .write(true)
                            .open(&self.local_file)
                            .unwrap();
                        f.set_modified(orig_mtime).unwrap();
                    }
                }
                resp
            }
        }

        let tmp = TempDir::new().unwrap();
        let sync_dir = tmp.path().join("BackupVerify");
        fs::create_dir_all(&sync_dir).unwrap();
        let file_path = sync_dir.join("mutated_fallback.bin");
        let original_bytes = deterministic_bytes(200 * KIB as usize, 2002);
        fs::write(&file_path, &original_bytes).unwrap();

        let state = Arc::new(Mutex::new(SplitBoxState::new(
            "0",
            Some(256 * KIB),
            Some(256 * KIB),
        )));
        // Pre-seed the split folder with an older `part_0001.bin` (and NO `MANIFEST.json`, NO
        // SQLite `split_backups` row) so `upload_split_backup` runs with `needs_resume_verify == false`
        // AND uploads `part_0001.bin` via chunked version upload (`/plan`), dropping
        // `whole_sha256_ctx` to `None`!
        {
            let mut st = state.lock().unwrap();
            st.folders.insert(
                "fld-pre-split".to_string(),
                MockBoxFolder {
                    id: "fld-pre-split".to_string(),
                    name: format!("mutated_fallback.bin{SPLIT_BACKUP_FOLDER_SUFFIX}"),
                    parent_id: Some("0".to_string()),
                    etag: 1,
                },
            );
            let old_part1 = vec![0x11u8; 128 * KIB as usize];
            st.files.insert(
                "file-old-p1".to_string(),
                MockBoxFile {
                    id: "file-old-p1".to_string(),
                    name: "part_0001.bin".to_string(),
                    parent_id: "fld-pre-split".to_string(),
                    bytes: Arc::new(old_part1.clone()),
                    sha1: sha1_hex(&old_part1),
                    etag: 1,
                },
            );
        }

        let server = MockServer::start().await;
        let inner = SplitBoxResponder::new(Arc::clone(&state), server.uri());
        let patched_head = vec![0xA5u8; 4096];
        Mock::given(any())
            .respond_with(InPlaceMutateResponder {
                inner,
                local_file: file_path.clone(),
                mutated_once: std::sync::atomic::AtomicBool::new(false),
                new_first_part_bytes: patched_head,
            })
            .mount(&server)
            .await;

        let store = Arc::new(StateStore::open_in_memory().unwrap());
        let mounts = MountTable::from_mount_points(["/"]);
        let root = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "Verify",
            SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();
        let client = BoxApiClient::new(
            Arc::new(StaticStressAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(10),
            },
        )
        .unwrap();

        let tcfg = TransferConfig {
            chunked_threshold_bytes: 64 * KIB,
            ..TransferConfig::default()
        };

        let out = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root.id,
                rel_path: "mutated_fallback.bin",
                parent_folder_id: "0",
                original_name: "mutated_fallback.bin",
                effective_box_name: "mutated_fallback.bin",
                local_path: &file_path,
                trust_inodes: true,
                content_modified_at: None,
                effective_max_upload_size: Some(256 * KIB),
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(128 * KIB),
                },
                cancel: None,
                yield_probe: None,
            },
            &tcfg,
        )
        .await
        .expect("fallback whole-hash verification must detect & repair mismatched part before MANIFEST commit");

        let split_folder_box_id = match out {
            openboxsync_core::split_backup::SplitBackupUploadOutcome::Committed {
                split_folder_box_id,
                ..
            } => split_folder_box_id,
            other => panic!("expected Committed split backup outcome, got {other:?}"),
        };

        // Restore from Box into a fresh path: if `part_0001.bin` had NOT been re-uploaded after
        // the silent in-place mutation, `restore_split_backup` would fail SHA-256 verification!
        let restored_path = tmp.path().join("restored_mutated_fallback.bin");
        let restore_rep = restore_split_backup(
            Some(&client),
            &SplitRestoreOptions {
                source: SplitRestoreSource::BoxFolder {
                    folder_id: split_folder_box_id,
                },
                output_path: Some(restored_path.clone()),
                verify_only: false,
                overwrite: true,
                cancel: None,
            },
        )
        .await
        .expect("restored file must match committed MANIFEST.json with 100% SHA-256 integrity");
        assert!(restore_rep.verified_ok);
        let expected_final = fs::read(&file_path).unwrap();
        assert_eq!(
            fs::read(&restored_path).unwrap(),
            expected_final,
            "re-uploaded part_0001 must match the final bytes committed in MANIFEST.json"
        );
    }
}

/// 12. Mid-split-manifest crash-resume across cold `StateStore` + `SyncEngine` reopens:
///     - Case A: Crash after Parts 1..2 of 5 are durably checkpointed in SQLite `split_backups`
///       (before `MANIFEST.json`); reopen a fresh `StateStore` + `SyncEngine` from disk, assert
///       resume skips already-uploaded Parts 1..2 (verified via mock upload counts), uploads ONLY
///       Parts 3..5 + `RESTORE.txt` + `MANIFEST.json` strictly last, and passes verified restore
///       with bit-identical SHA-256.
///     - Case B: Crash right after ALL 4 data parts are uploaded, specifically on `MANIFEST.json`
///       upload; reopen fresh `StateStore` + `SyncEngine`, assert resume uploads 0 data parts and
///       converges cleanly by uploading `MANIFEST.json`, followed by verified SHA-256 restore.
#[tokio::test]
async fn test_mid_split_manifest_crash_resume_cold_reopen_parts_and_manifest_only() {
    use ring::digest as ring_digest;

    let sha256_hex =
        |bytes: &[u8]| hex::encode(ring_digest::digest(&ring_digest::SHA256, bytes).as_ref());

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.sqlite");
    let account_cap = Some(512 * KIB); // adaptive part size = 256 KiB
    let chunked_threshold = 128 * KIB;
    let h = setup_backup_harness(&tmp, account_cap, account_cap, chunked_threshold, 0).await;
    h.store
        .set_root_oversized_file_policy(
            h.root.id,
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
        )
        .unwrap();

    let server_uri = h._server.uri();
    let sync_dir = h.sync_dir.clone();
    let mount_table = h.mount_table.clone();
    let root_id = h.root.id;
    let state = Arc::clone(&h.state);

    let reopen_fresh = || async {
        let store = Arc::new(StateStore::open(&db_path).unwrap());
        let root = store
            .list_sync_roots()
            .unwrap()
            .into_iter()
            .find(|r| r.id == root_id)
            .expect("reopened backup root must exist");
        let client = make_api_client(&server_uri, 0);
        let fetched = client.get_current_user_limits().await.unwrap();
        assert_eq!(fetched.max_upload_size_bytes, account_cap);
        let policy = ReconcilePolicy {
            hostname: "stress-host".to_string(),
            today: Some(NaiveDate::from_ymd_opt(2026, 12, 22).unwrap()),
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

    // ================= Case A: Crash after Parts 1..2 of 5 before MANIFEST.json =================
    fs::create_dir_all(sync_dir.join("datasets")).unwrap();
    let payload_a = deterministic_bytes((4 * 256 * KIB + 32 * KIB) as usize, 903_001);
    let sha256_a = sha256_hex(&payload_a);
    fs::write(sync_dir.join("datasets/case_a.bin"), &payload_a).unwrap();

    state
        .lock()
        .unwrap()
        .inject_500_on_upload_names
        .insert("part_0003.bin".to_string());

    let err_a = h
        .engine
        .reconcile_local_full_disk_diff(&h.root)
        .await
        .expect_err("expected injected 500 on part_0003.bin");
    assert!(err_a.to_string().contains("500"));

    let partial_a = h
        .store
        .get_split_backup_by_rel_path(root_id, "datasets/case_a.bin")
        .unwrap()
        .expect("split_backups row must checkpoint Parts 1..2 before crash");
    assert_eq!(partial_a.state, SplitBackupState::Uploading);
    assert_eq!(partial_a.parts.len(), 2);
    assert!(partial_a.manifest_box_id.is_none());
    let split_folder_a = partial_a.split_folder_box_id.clone();

    // Cold crash & reopen fresh StateStore + BoxApiClient + SyncEngine against same SQLite DB.
    let StressHarness {
        _server,
        store: old_store,
        client: old_client,
        engine: old_engine,
        ..
    } = h;
    drop(old_engine);
    drop(old_client);
    drop(old_store);

    {
        let mut st = state.lock().unwrap();
        st.inject_500_on_upload_names.clear();
        st.op_log.clear();
    }

    let (store_a, root_a, client_a, engine_a) = reopen_fresh().await;
    let rep_a = engine_a
        .reconcile_local_full_disk_diff(&root_a)
        .await
        .unwrap();
    assert!(matches!(rep_a, SyncRunReport::Completed { uploads: 1, .. }));

    let committed_a = store_a
        .get_split_backup_by_rel_path(root_id, "datasets/case_a.bin")
        .unwrap()
        .unwrap();
    assert_eq!(committed_a.state, SplitBackupState::Committed);
    assert_eq!(committed_a.parts.len(), 5);
    assert!(committed_a.manifest_box_id.is_some());
    assert_eq!(
        committed_a.whole_file_sha256.as_deref(),
        Some(sha256_a.as_str())
    );
    {
        let st = state.lock().unwrap();
        for idx in 1..=5u32 {
            let pname = format!("part_{idx:04}.bin");
            assert_eq!(
                st.upload_count_for_folder_and_name(&split_folder_a, &pname),
                1,
                "Case A: {pname} must have exactly 1 upload total (Parts 1..2 never re-uploaded)"
            );
        }
        assert!(
            !st.op_log
                .iter()
                .any(|e| e.contains("part_0001.bin") || e.contains("part_0002.bin")),
            "Case A resume op_log must not re-upload Parts 1..2: {:?}",
            st.op_log
        );
        let manifest_pos = st
            .op_log
            .iter()
            .position(|e| e.contains(SPLIT_BACKUP_MANIFEST_NAME))
            .expect("MANIFEST.json missing from Case A resume op_log");
        let last_part_pos = st
            .op_log
            .iter()
            .rposition(|e| e.contains("part_0005.bin"))
            .expect("part_0005.bin missing from Case A resume op_log");
        assert!(last_part_pos < manifest_pos);
        assert_eq!(manifest_pos, st.op_log.len() - 1);
    }

    // Verified restore of Case A proves bit-identical SHA-256.
    let restore_a_dir = tmp.path().join("restore_case_a");
    let restore_a_rep = execute_verified_restore(
        &client_a,
        &RestoreOptions {
            box_folder_id: "0".to_string(),
            target_dir: restore_a_dir.clone(),
            prefix: Some("datasets/case_a.bin".to_string()),
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::Overwrite,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(restore_a_rep.split_backups_restored, 1);
    let restored_a_bytes = fs::read(restore_a_dir.join("datasets/case_a.bin")).unwrap();
    assert_eq!(sha256_hex(&restored_a_bytes), sha256_a);
    assert_eq!(restored_a_bytes, payload_a);

    // ================= Case B: Crash specifically on MANIFEST.json after all 4 parts =================
    let payload_b = deterministic_bytes((3 * 256 * KIB + 48 * KIB) as usize, 903_002);
    let sha256_b = sha256_hex(&payload_b);
    fs::write(sync_dir.join("datasets/case_b.bin"), &payload_b).unwrap();

    {
        let mut st = state.lock().unwrap();
        st.op_log.clear();
        st.inject_500_on_upload_names
            .insert(SPLIT_BACKUP_MANIFEST_NAME.to_string());
    }

    let err_b = engine_a
        .reconcile_local_full_disk_diff(&root_a)
        .await
        .expect_err("expected injected 500 specifically on MANIFEST.json");
    assert!(err_b.to_string().contains("500"));

    let partial_b = store_a
        .get_split_backup_by_rel_path(root_id, "datasets/case_b.bin")
        .unwrap()
        .expect("split_backups row must checkpoint all 4 data parts before MANIFEST crash");
    assert_eq!(partial_b.state, SplitBackupState::Uploading);
    assert_eq!(
        partial_b.parts.len(),
        4,
        "all 4 data parts must already be checkpointed before MANIFEST.json fails"
    );
    assert!(partial_b.manifest_box_id.is_none());
    let split_folder_b = partial_b.split_folder_box_id.clone();
    {
        let st = state.lock().unwrap();
        assert!(
            st.op_log.iter().any(|e| e.contains(&format!(
                "INJECT_500_POST_FILE:{SPLIT_BACKUP_MANIFEST_NAME}"
            ))),
            "expected injected 500 specifically on MANIFEST.json; op_log={:?}",
            st.op_log
        );
        let remote_names = st.active_file_names_in_folder(&split_folder_b);
        for idx in 1..=4u32 {
            assert!(remote_names.contains(&format!("part_{idx:04}.bin")));
        }
        assert!(!remote_names.contains(SPLIT_BACKUP_MANIFEST_NAME));
    }

    // Cold crash & reopen fresh StateStore + BoxApiClient + SyncEngine.
    drop(engine_a);
    drop(client_a);
    drop(store_a);
    {
        let mut st = state.lock().unwrap();
        st.inject_500_on_upload_names.clear();
        st.op_log.clear();
    }

    let (store_b, root_b, client_b, engine_b) = reopen_fresh().await;
    let rep_b = engine_b
        .reconcile_local_full_disk_diff(&root_b)
        .await
        .unwrap();
    assert!(matches!(rep_b, SyncRunReport::Completed { uploads: 1, .. }));

    let committed_b = store_b
        .get_split_backup_by_rel_path(root_id, "datasets/case_b.bin")
        .unwrap()
        .unwrap();
    assert_eq!(committed_b.state, SplitBackupState::Committed);
    assert_eq!(committed_b.parts.len(), 4);
    assert!(committed_b.manifest_box_id.is_some());
    assert_eq!(
        committed_b.whole_file_sha256.as_deref(),
        Some(sha256_b.as_str())
    );
    {
        let st = state.lock().unwrap();
        for idx in 1..=4u32 {
            let pname = format!("part_{idx:04}.bin");
            assert_eq!(
                st.upload_count_for_folder_and_name(&split_folder_b, &pname),
                1,
                "Case B: {pname} must NOT be re-uploaded on MANIFEST-only resume"
            );
        }
        assert!(
            !st.op_log.iter().any(|e| e.contains("part_")),
            "Case B resume must perform 0 data part uploads; op_log={:?}",
            st.op_log
        );
        assert_eq!(
            st.upload_count_for_folder_and_name(&split_folder_b, SPLIT_BACKUP_MANIFEST_NAME),
            1,
            "Case B: MANIFEST.json must be uploaded once on resume"
        );
    }

    // Steady-state pass after convergence must make 0 uploads.
    state.lock().unwrap().op_log.clear();
    let noop_rep = engine_b
        .reconcile_local_full_disk_diff(&root_b)
        .await
        .unwrap();
    assert!(matches!(
        noop_rep,
        SyncRunReport::Completed {
            actions_executed: 0,
            uploads: 0,
            ..
        }
    ));

    // Standalone split restore of Case B verifies bit-identical SHA-256.
    let restored_b_path = tmp.path().join("restored_case_b.bin");
    let restore_b_rep = restore_split_backup(
        Some(&client_b),
        &SplitRestoreOptions {
            source: SplitRestoreSource::BoxFolder {
                folder_id: split_folder_b,
            },
            output_path: Some(restored_b_path.clone()),
            verify_only: false,
            overwrite: true,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert!(restore_b_rep.verified_ok);
    let restored_b_bytes = fs::read(&restored_b_path).unwrap();
    assert_eq!(sha256_hex(&restored_b_bytes), sha256_b);
    assert_eq!(restored_b_bytes, payload_b);
    drop(_server);
}
