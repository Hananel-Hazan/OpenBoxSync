//! Unified, configurable in-memory Mock Box v2 REST server for integration and stress tests.
//!
//! Replaces near-duplicate per-file mock Box servers across backup, split-backup, SafeNameMap,
//! resilience, and transfer stress suites with a single cohesive engine supporting opt-in:
//! - Account upload caps & dynamic `413` cap tightening
//! - Box item name validation (`400 item_name_invalid`) & HTML `403` WAF injection
//! - `.openboxsync-namemap.json` & `.openboxsync-split` API hit tracking and `500` crash injection
//! - Non-empty folder `400 folder_not_empty` enforcement & `403` forbidden deletes/creates
//! - Chunked upload sessions, `GET /parts`, `POST /plan` SHA-512 delta reuse, and per-offset `429`/`503`
//! - RFC 9110 byte-range `206` downloads, `If-Match` `412` version guards, and transient fault budgets

use crate::live_mock_box::{parse_multipart_upload, sha1_hex, try_decrement};
use crate::stubs::{parse_content_range_offset, waf_403_html_response};
use openboxsync_core::platform::validate_box_item_name;
use openboxsync_core::safe_namemap::{
    is_reserved_namemap_filename, BackupNameMapManifest, BACKUP_NAMEMAP_FILENAME,
};
use openboxsync_core::split_backup::{is_split_part_filename, SPLIT_BACKUP_FOLDER_SUFFIX};
use ring::digest as ring_digest;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wiremock::{Request, Respond, ResponseTemplate};

const MIN_CHUNK_PART_SIZE: u64 = 16 * 1024;

pub type MockBoxRequestHook = Arc<dyn Fn(&str, &str, Option<&str>) + Send + Sync>;
pub type MockBoxUploadHook = Arc<dyn Fn(usize, &str) + Send + Sync>;
pub type MockBoxPartPutHook = Arc<dyn Fn(u64) + Send + Sync>;

fn sha512_hex(bytes: &[u8]) -> String {
    let digest = ring_digest::digest(&ring_digest::SHA512, bytes);
    hex::encode(digest.as_ref())
}

#[derive(Debug, Clone)]
pub struct MockBoxFolder {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub etag: u64,
}

#[derive(Debug, Clone)]
pub struct MockBoxFile {
    pub id: String,
    pub name: String,
    pub parent_id: String,
    pub bytes: Arc<Vec<u8>>,
    pub sha1: String,
    pub etag: u64,
    pub content_modified_at: String,
}

#[derive(Debug, Clone)]
pub struct MockBoxSession {
    pub id: String,
    pub folder_id: String,
    pub existing_file_id: Option<String>,
    pub file_name: String,
    pub file_size: u64,
    pub parts: BTreeMap<u64, (String, Vec<u8>, String)>,
}

pub struct MockBoxState {
    pub base_url: String,
    pub root_id: String,
    pub next_id: u64,
    pub part_size: u64,
    pub folders: HashMap<String, MockBoxFolder>,
    pub files: HashMap<String, MockBoxFile>,
    pub sessions: HashMap<String, MockBoxSession>,

    // Opt-in policy & fault injection knobs
    pub account_max_upload_size: Option<u64>,
    pub enforced_max_upload_size: Option<u64>,
    pub tighten_cap_after_upload: Option<(String, u64)>,
    pub enforce_box_item_names: bool,
    pub enforce_non_empty_folder_delete: bool,
    pub enforce_if_match_on_version: bool,
    pub enable_delta_plan: bool,
    pub waf_blocked_names: HashSet<String>,
    pub waf_blocked_payload_substrings: Vec<Vec<u8>>,
    pub server_invalid_names: HashSet<String>,
    pub inject_500_on_namemap_writes_or_deletes: bool,
    pub inject_500_on_upload_names: HashSet<String>,
    pub forbid_create_folder_names: HashSet<String>,
    pub forbidden_delete_file_ids: HashSet<String>,
    pub reject_upload_413_names: HashSet<String>,
    pub part_429_remaining: HashMap<u64, usize>,
    pub part_503_remaining: HashMap<u64, usize>,
    pub part_put_delay: Option<Duration>,
    pub on_upload: Option<MockBoxUploadHook>,
    pub on_part_put: Option<MockBoxPartPutHook>,

    // Counters & logs
    pub total_requests: usize,
    pub upload_calls: usize,
    pub folder_items_list_calls: usize,
    pub folder_list_calls: Vec<String>,
    pub folder_create_calls: Vec<(String, String)>,
    pub folder_rename_calls: Vec<(String, String)>,
    pub file_rename_calls: Vec<(String, String)>,
    pub file_delete_calls: Vec<(String, String)>,
    pub deleted_file_ids: Vec<String>,
    pub direct_file_delete_calls: Vec<String>,
    pub deleted_folder_ids: Vec<String>,
    pub recursive_deleted_folder_ids: Vec<String>,
    pub folder_delete_calls: Vec<(String, String, bool)>,
    pub sessions_aborted: usize,
    pub plan_hits_served: usize,
    pub chunked_commits: usize,
    pub folder_moves: usize,
    pub range_downloads: usize,
    pub namemap_api_hits: usize,
    pub invalid_box_name_api_hits: usize,
    pub upload_counts_by_name: HashMap<String, usize>,
    pub upload_counts_by_folder_and_name: HashMap<(String, String), usize>,
    pub upload_post_hits: HashMap<String, usize>,
    pub single_shot_part_uploads: usize,
    pub chunked_part_commits: usize,
    pub rejected_413_events: Vec<(String, u64)>,
    pub part_content_downloads: usize,
    pub split_suffix_api_hits: usize,
    pub version_upload_on_folder_hits: usize,
    pub op_log: Vec<String>,
}

impl MockBoxState {
    pub fn new(base_url: String, root_id: &str, part_size: u64) -> Self {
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
            base_url,
            root_id: root_id.to_string(),
            next_id: 100_000,
            part_size: part_size.max(MIN_CHUNK_PART_SIZE),
            folders,
            files: HashMap::new(),
            sessions: HashMap::new(),
            account_max_upload_size: Some(5_000_000_000),
            enforced_max_upload_size: None,
            tighten_cap_after_upload: None,
            enforce_box_item_names: false,
            enforce_non_empty_folder_delete: false,
            enforce_if_match_on_version: false,
            enable_delta_plan: false,
            waf_blocked_names: HashSet::new(),
            waf_blocked_payload_substrings: Vec::new(),
            server_invalid_names: HashSet::new(),
            inject_500_on_namemap_writes_or_deletes: false,
            inject_500_on_upload_names: HashSet::new(),
            forbid_create_folder_names: HashSet::new(),
            forbidden_delete_file_ids: HashSet::new(),
            reject_upload_413_names: HashSet::new(),
            part_429_remaining: HashMap::new(),
            part_503_remaining: HashMap::new(),
            part_put_delay: None,
            on_upload: None,
            on_part_put: None,
            total_requests: 0,
            upload_calls: 0,
            folder_items_list_calls: 0,
            folder_list_calls: Vec::new(),
            folder_create_calls: Vec::new(),
            folder_rename_calls: Vec::new(),
            file_rename_calls: Vec::new(),
            file_delete_calls: Vec::new(),
            deleted_file_ids: Vec::new(),
            direct_file_delete_calls: Vec::new(),
            deleted_folder_ids: Vec::new(),
            recursive_deleted_folder_ids: Vec::new(),
            folder_delete_calls: Vec::new(),
            sessions_aborted: 0,
            plan_hits_served: 0,
            chunked_commits: 0,
            folder_moves: 0,
            range_downloads: 0,
            namemap_api_hits: 0,
            invalid_box_name_api_hits: 0,
            upload_counts_by_name: HashMap::new(),
            upload_counts_by_folder_and_name: HashMap::new(),
            upload_post_hits: HashMap::new(),
            single_shot_part_uploads: 0,
            chunked_part_commits: 0,
            rejected_413_events: Vec::new(),
            part_content_downloads: 0,
            split_suffix_api_hits: 0,
            version_upload_on_folder_hits: 0,
            op_log: Vec::new(),
        }
    }

    pub fn with_root_name(mut self, name: &str) -> Self {
        if let Some(root) = self.folders.get_mut(&self.root_id) {
            root.name = name.to_string();
        }
        self
    }

    pub fn with_upload_limits(
        mut self,
        account_cap: Option<u64>,
        enforced_cap: Option<u64>,
    ) -> Self {
        self.account_max_upload_size = account_cap;
        self.enforced_max_upload_size = enforced_cap;
        self
    }

    pub fn alloc_id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}-{}", self.next_id)
    }

    pub fn reset_counters(&mut self) {
        self.total_requests = 0;
        self.upload_calls = 0;
        self.folder_items_list_calls = 0;
        self.folder_list_calls.clear();
        self.folder_create_calls.clear();
        self.folder_rename_calls.clear();
        self.file_rename_calls.clear();
        self.file_delete_calls.clear();
        self.deleted_file_ids.clear();
        self.direct_file_delete_calls.clear();
        self.deleted_folder_ids.clear();
        self.recursive_deleted_folder_ids.clear();
        self.folder_delete_calls.clear();
        self.sessions_aborted = 0;
        self.plan_hits_served = 0;
        self.chunked_commits = 0;
        self.folder_moves = 0;
        self.range_downloads = 0;
        self.namemap_api_hits = 0;
        self.invalid_box_name_api_hits = 0;
        self.upload_counts_by_name.clear();
        self.upload_counts_by_folder_and_name.clear();
        self.upload_post_hits.clear();
        self.single_shot_part_uploads = 0;
        self.chunked_part_commits = 0;
        self.rejected_413_events.clear();
        self.part_content_downloads = 0;
        self.split_suffix_api_hits = 0;
        self.version_upload_on_folder_hits = 0;
        self.op_log.clear();
    }

    pub fn seed_folder(&mut self, parent_id: &str, name: &str) -> MockBoxFolder {
        let id = self.alloc_id("dir");
        let f = MockBoxFolder {
            id: id.clone(),
            name: name.to_string(),
            parent_id: Some(parent_id.to_string()),
            etag: 1,
        };
        self.folders.insert(id, f.clone());
        f
    }

    pub fn seed_file(&mut self, parent_id: &str, name: &str, bytes: Vec<u8>) -> MockBoxFile {
        let id = self.alloc_id("file");
        let sha1 = sha1_hex(&bytes);
        let f = MockBoxFile {
            id: id.clone(),
            name: name.to_string(),
            parent_id: parent_id.to_string(),
            bytes: Arc::new(bytes),
            sha1,
            etag: 1,
            content_modified_at: "2026-12-20T12:00:00Z".to_string(),
        };
        self.files.insert(id, f.clone());
        f
    }

    pub fn folder_json(&self, f: &MockBoxFolder) -> Value {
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
            "content_modified_at": "2026-12-20T12:00:00Z",
        })
    }

    pub fn file_json(&self, f: &MockBoxFile) -> Value {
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

    pub fn find_child_folder_ci(
        &self,
        parent_id: &str,
        name: &str,
        exclude_id: Option<&str>,
    ) -> Option<&MockBoxFolder> {
        let lower = name.to_lowercase();
        self.folders.values().find(|f| {
            f.parent_id.as_deref() == Some(parent_id)
                && exclude_id != Some(f.id.as_str())
                && f.name.to_lowercase() == lower
        })
    }

    pub fn find_child_file_ci(
        &self,
        parent_id: &str,
        name: &str,
        exclude_id: Option<&str>,
    ) -> Option<&MockBoxFile> {
        let lower = name.to_lowercase();
        self.files.values().find(|f| {
            f.parent_id == parent_id
                && exclude_id != Some(f.id.as_str())
                && f.name.to_lowercase() == lower
        })
    }

    pub fn find_folder_id_by_rel(&self, root_id: &str, rel_path: &str) -> Option<String> {
        let mut cur = root_id.to_string();
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            let child = self.find_child_folder_ci(&cur, seg, None)?;
            cur = child.id.clone();
        }
        Some(cur)
    }

    pub fn folder_has_any_children(&self, folder_id: &str) -> bool {
        self.files.values().any(|f| f.parent_id == folder_id)
            || self
                .folders
                .values()
                .any(|d| d.parent_id.as_deref() == Some(folder_id))
    }

    pub fn delete_folder_recursive(&mut self, root_fid: &str) -> bool {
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
        let removed_file_ids: Vec<String> = self
            .files
            .values()
            .filter(|f| to_remove_dirs.contains(&f.parent_id))
            .map(|f| f.id.clone())
            .collect();
        for fid in &removed_file_ids {
            self.files.remove(fid);
            self.deleted_file_ids.push(fid.clone());
        }
        for did in &to_remove_dirs {
            self.folders.remove(did);
            self.deleted_folder_ids.push(did.clone());
        }
        true
    }

    pub fn rel_path_for_folder(&self, root_id: &str, folder_id: &str) -> Option<String> {
        if folder_id == root_id {
            return Some(String::new());
        }
        let mut parts = Vec::new();
        let mut cur = folder_id.to_string();
        for _ in 0..128 {
            let f = self.folders.get(&cur)?;
            if f.id == root_id {
                break;
            }
            parts.push(f.name.clone());
            cur = f.parent_id.clone()?;
            if cur == root_id {
                break;
            }
        }
        parts.reverse();
        Some(parts.join("/"))
    }

    pub fn collect_rel_files(&self, root_id: &str) -> BTreeMap<String, (String, Vec<u8>)> {
        let mut out = BTreeMap::new();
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

    pub fn collect_rel_bytes(&self, root_id: &str) -> BTreeMap<String, Vec<u8>> {
        self.collect_rel_files(root_id)
            .into_iter()
            .map(|(k, (_, bytes))| (k, bytes))
            .collect()
    }

    pub fn collect_rel_folders(&self, root_id: &str) -> Vec<String> {
        let mut out = BTreeSet::new();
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
                out.insert(rel.clone());
                stack.push((d.id.clone(), rel));
            }
        }
        out.into_iter().collect()
    }

    pub fn snapshot_files_by_rel(&self, root_id: &str) -> BTreeMap<String, (String, usize)> {
        let mut out = BTreeMap::new();
        for f in self.files.values() {
            if let Some(parent_rel) = self.rel_path_for_folder(root_id, &f.parent_id) {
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

    pub fn active_file_names_in_folder(&self, folder_id: &str) -> BTreeSet<String> {
        self.files
            .values()
            .filter(|f| f.parent_id == folder_id)
            .map(|f| f.name.clone())
            .collect()
    }

    pub fn active_folder_names_in_folder(&self, folder_id: &str) -> BTreeSet<String> {
        self.folders
            .values()
            .filter(|f| f.parent_id.as_deref() == Some(folder_id))
            .map(|f| f.name.clone())
            .collect()
    }

    pub fn read_raw_file_in_folder(&self, folder_id: &str, name: &str) -> Option<Vec<u8>> {
        self.files
            .values()
            .find(|f| f.parent_id == folder_id && f.name == name)
            .map(|f| f.bytes.as_ref().clone())
    }

    pub fn read_namemap_in_folder(&self, folder_id: &str) -> Option<BackupNameMapManifest> {
        let raw = self.read_raw_file_in_folder(folder_id, BACKUP_NAMEMAP_FILENAME)?;
        Some(BackupNameMapManifest::parse_bytes(&raw).expect("valid sidecar manifest JSON"))
    }

    pub fn upload_count_for_name(&self, name: &str) -> usize {
        self.upload_counts_by_name.get(name).copied().unwrap_or(0)
    }

    pub fn upload_count_for_folder_and_name(&self, folder_id: &str, name: &str) -> usize {
        self.upload_counts_by_folder_and_name
            .get(&(folder_id.to_string(), name.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn record_successful_upload(&mut self, parent_id: &str, name: &str, was_chunked: bool) {
        self.upload_calls += 1;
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

    fn payload_triggers_waf(&self, bytes: &[u8]) -> bool {
        self.waf_blocked_payload_substrings.iter().any(|needle| {
            !needle.is_empty() && bytes.windows(needle.len()).any(|w| w == needle.as_slice())
        })
    }

    fn reject_if_invalid_box_name(&mut self, name: &str) -> Option<ResponseTemplate> {
        if !self.enforce_box_item_names {
            return None;
        }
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

pub struct MockBoxResponder {
    pub state: Arc<Mutex<MockBoxState>>,
    pub transient_503_budget: Arc<AtomicUsize>,
    pub transient_429_budget: Arc<AtomicUsize>,
    pub fault_counter: Arc<AtomicUsize>,
    pub faults_injected: Arc<AtomicUsize>,
    pub upload_delay_ms: Arc<AtomicU64>,
    pub download_delay_ms: Arc<AtomicU64>,
    pub upload_started_notify: Option<Arc<tokio::sync::Notify>>,
    pub hook: Option<MockBoxRequestHook>,
}

impl MockBoxResponder {
    pub fn new(state: Arc<Mutex<MockBoxState>>) -> Self {
        Self {
            state,
            transient_503_budget: Arc::new(AtomicUsize::new(0)),
            transient_429_budget: Arc::new(AtomicUsize::new(0)),
            fault_counter: Arc::new(AtomicUsize::new(0)),
            faults_injected: Arc::new(AtomicUsize::new(0)),
            upload_delay_ms: Arc::new(AtomicU64::new(0)),
            download_delay_ms: Arc::new(AtomicU64::new(0)),
            upload_started_notify: None,
            hook: None,
        }
    }

    pub fn with_hook(mut self, hook: MockBoxRequestHook) -> Self {
        self.hook = Some(hook);
        self
    }

    pub fn with_upload_started_notify(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
        self.upload_started_notify = Some(notify);
        self
    }

    fn maybe_inject_transient_fault(&self, method: &str, path: &str) -> Option<ResponseTemplate> {
        let idempotent = method == "GET"
            || (method == "PUT" && path.starts_with("/api/2.0/files/upload_sessions/"));
        if !idempotent {
            return None;
        }
        let n = self.fault_counter.fetch_add(1, Ordering::Relaxed);
        if !n.is_multiple_of(7) {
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

fn conflict_409(item_type: &str, id: &str, name: &str, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(409).set_body_json(json!({
        "type": "error",
        "status": 409,
        "code": "item_name_in_use",
        "message": message,
        "context_info": {
            "conflicts": [{ "id": id, "type": item_type, "name": name }]
        }
    }))
}

fn err_404(message: &str) -> ResponseTemplate {
    ResponseTemplate::new(404).set_body_json(json!({
        "type": "error",
        "status": 404,
        "code": "not_found",
        "message": message
    }))
}

fn err_413() -> ResponseTemplate {
    ResponseTemplate::new(413).set_body_json(json!({
        "type": "error",
        "status": 413,
        "code": "file_size_limit_exceeded",
        "message": "File size exceeds folder owner's upload size limit"
    }))
}

impl Respond for MockBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let path = req.url.path().to_string();

        {
            let mut st = self.state.lock().unwrap();
            st.total_requests += 1;
            if path.contains(SPLIT_BACKUP_FOLDER_SUFFIX)
                || req
                    .url
                    .query()
                    .is_some_and(|q| q.contains(SPLIT_BACKUP_FOLDER_SUFFIX))
            {
                st.split_suffix_api_hits += 1;
            }
        }

        if let Some(fault) = self.maybe_inject_transient_fault(method, &path) {
            return fault;
        }

        // GET /2.0/users/me
        if method == "GET" && path == "/2.0/users/me" {
            let st = self.state.lock().unwrap();
            return ResponseTemplate::new(200).set_body_json(json!({
                "id": "mock-stress-user",
                "name": "Stress User",
                "login": "stress@example.test",
                "max_upload_size": st.account_max_upload_size,
                "space_amount": 10_995_116_277_760_u64,
                "space_used": 1_000_000_u64,
            }));
        }

        // GET /2.0/folders/{id}/items
        if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
            let folder_id = path
                .trim_start_matches("/2.0/folders/")
                .trim_end_matches("/items");
            if let Some(ref h) = self.hook {
                h(method, &path, Some(folder_id));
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
            let mut st = self.state.lock().unwrap();
            st.folder_items_list_calls += 1;
            st.folder_list_calls.push(folder_id.to_string());
            if !st.folders.contains_key(folder_id) {
                return err_404("Folder not found");
            }
            let mut entries = Vec::new();
            let mut child_dirs: Vec<&MockBoxFolder> = st
                .folders
                .values()
                .filter(|f| f.parent_id.as_deref() == Some(folder_id))
                .collect();
            child_dirs.sort_by(|a, b| a.name.cmp(&b.name));
            for d in child_dirs {
                entries.push(st.folder_json(d));
            }
            let mut child_files: Vec<&MockBoxFile> = st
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

        // POST /2.0/folders
        if method == "POST" && path == "/2.0/folders" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let name = body["name"].as_str().unwrap_or_default().to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap_or("0").to_string();
            if let Some(ref h) = self.hook {
                h(method, &path, Some(&name));
            }
            let mut st = self.state.lock().unwrap();
            if name.contains(SPLIT_BACKUP_FOLDER_SUFFIX) {
                st.split_suffix_api_hits += 1;
            }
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
            if st.forbid_create_folder_names.contains(&name) {
                return ResponseTemplate::new(403).set_body_json(json!({
                    "type": "error",
                    "status": 403,
                    "code": "access_denied_insufficient_permissions",
                    "message": "Read-only folder"
                }));
            }
            if let Some(err_resp) = st.reject_if_invalid_box_name(&name) {
                return err_resp;
            }
            if !st.folders.contains_key(&parent_id) {
                return err_404("Parent folder missing");
            }
            if let Some(existing) = st.find_child_folder_ci(&parent_id, &name, None).cloned() {
                return conflict_409(
                    "folder",
                    &existing.id,
                    &existing.name,
                    "Item with the same name already exists",
                );
            }
            if let Some(existing) = st.find_child_file_ci(&parent_id, &name, None).cloned() {
                return conflict_409(
                    "file",
                    &existing.id,
                    &existing.name,
                    "File with the same name already exists",
                );
            }
            let id = st.alloc_id("dir");
            let folder = MockBoxFolder {
                id: id.clone(),
                name: name.clone(),
                parent_id: Some(parent_id.clone()),
                etag: 1,
            };
            let j = st.folder_json(&folder);
            st.folders.insert(id.clone(), folder);
            st.folder_create_calls
                .push((parent_id.clone(), name.clone()));
            st.op_log
                .push(format!("POST_FOLDER:{name}:parent={parent_id}:id={id}"));
            return ResponseTemplate::new(201).set_body_json(j);
        }

        // GET / PUT / DELETE /2.0/folders/{id}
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
                        None => err_404("Not Found"),
                    };
                }
                "PUT" => {
                    let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
                    let Some(mut f) = st.folders.get(fid).cloned() else {
                        return err_404("Folder missing");
                    };
                    let new_name = body["name"].as_str().unwrap_or(&f.name).to_string();
                    if new_name.contains(SPLIT_BACKUP_FOLDER_SUFFIX) {
                        st.split_suffix_api_hits += 1;
                    }
                    if let Some(err_resp) = st.reject_if_invalid_box_name(&new_name) {
                        return err_resp;
                    }
                    let new_parent = body["parent"]["id"]
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| f.parent_id.clone())
                        .unwrap_or_else(|| "0".to_string());
                    if !st.folders.contains_key(&new_parent) {
                        return err_404("Destination parent missing");
                    }
                    if let Some(existing) =
                        st.find_child_folder_ci(&new_parent, &new_name, Some(fid))
                    {
                        return conflict_409(
                            "folder",
                            &existing.id,
                            &existing.name,
                            "Target folder name already exists",
                        );
                    }
                    if let Some(existing) = st.find_child_file_ci(&new_parent, &new_name, None) {
                        return conflict_409(
                            "file",
                            &existing.id,
                            &existing.name,
                            "Target name collides with existing file",
                        );
                    }
                    f.name = new_name.clone();
                    f.parent_id = Some(new_parent.clone());
                    f.etag += 1;
                    st.folder_moves += 1;
                    let j = st.folder_json(&f);
                    st.folders.insert(fid.to_string(), f);
                    st.folder_rename_calls
                        .push((fid.to_string(), new_name.clone()));
                    st.op_log.push(format!(
                        "PUT_FOLDER:{fid}:name={new_name}:parent={new_parent}"
                    ));
                    return ResponseTemplate::new(200).set_body_json(j);
                }
                "DELETE" => {
                    let recursive = req
                        .url
                        .query_pairs()
                        .any(|(k, v)| k == "recursive" && v == "true");
                    let Some(name) = st.folders.get(fid).map(|f| f.name.clone()) else {
                        return err_404("Not Found");
                    };
                    if name.contains(SPLIT_BACKUP_FOLDER_SUFFIX) {
                        st.split_suffix_api_hits += 1;
                    }
                    if st.enforce_non_empty_folder_delete
                        && !recursive
                        && st.folder_has_any_children(fid)
                    {
                        st.op_log.push(format!("DELETE_FOLDER_400_NOT_EMPTY:{fid}"));
                        return ResponseTemplate::new(400).set_body_json(json!({
                            "type": "error",
                            "status": 400,
                            "code": "folder_not_empty",
                            "message": "Folder is not empty"
                        }));
                    }
                    if recursive {
                        st.recursive_deleted_folder_ids.push(fid.to_string());
                    }
                    st.delete_folder_recursive(fid);
                    st.folder_delete_calls
                        .push((fid.to_string(), name.clone(), recursive));
                    st.op_log.push(format!(
                        "DELETE_FOLDER:{fid}:name={name}:recursive={recursive}"
                    ));
                    return ResponseTemplate::new(204);
                }
                _ => {}
            }
        }

        // GET /2.0/files/{id}/content (supports HTTP Range 206 + 416 + optional delay)
        if method == "GET" && path.starts_with("/2.0/files/") && path.ends_with("/content") {
            let delay = self.download_delay_ms.load(Ordering::Relaxed);
            let fid = path
                .trim_start_matches("/2.0/files/")
                .trim_end_matches("/content");
            let (data, etag) = {
                let mut st = self.state.lock().unwrap();
                let Some(item) = st.files.get(fid).cloned() else {
                    return err_404("File missing");
                };
                if is_reserved_namemap_filename(&item.name) {
                    st.namemap_api_hits += 1;
                }
                if is_split_part_filename(&item.name) {
                    st.part_content_downloads += 1;
                }
                if req.headers.get("range").is_some() {
                    st.range_downloads += 1;
                }
                (item.bytes, item.etag.to_string())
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

        // GET / PUT / DELETE /2.0/files/{id}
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
                        None => err_404("Not Found"),
                    };
                }
                "PUT" => {
                    let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
                    let Some(mut f) = st.files.get(fid).cloned() else {
                        return err_404("Not Found");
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
                        return err_404("Parent missing");
                    }
                    if let Some(existing) = st.find_child_file_ci(&new_parent, &new_name, Some(fid))
                    {
                        return conflict_409(
                            "file",
                            &existing.id,
                            &existing.name,
                            "Target file name already exists",
                        );
                    }
                    if let Some(existing) = st.find_child_folder_ci(&new_parent, &new_name, None) {
                        return conflict_409(
                            "folder",
                            &existing.id,
                            &existing.name,
                            "Target name collides with existing folder",
                        );
                    }
                    f.name = new_name.clone();
                    f.parent_id = new_parent.clone();
                    f.etag += 1;
                    let j = st.file_json(&f);
                    st.files.insert(fid.to_string(), f);
                    st.file_rename_calls
                        .push((fid.to_string(), new_name.clone()));
                    st.op_log.push(format!(
                        "PUT_FILE:{fid}:name={new_name}:parent={new_parent}"
                    ));
                    return ResponseTemplate::new(200).set_body_json(j);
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
                        st.deleted_file_ids.push(fid.to_string());
                        st.direct_file_delete_calls.push(fid.to_string());
                        st.file_delete_calls
                            .push((fid.to_string(), removed.name.clone()));
                        st.op_log
                            .push(format!("DELETE_FILE:{fid}:name={}", removed.name));
                        return ResponseTemplate::new(204);
                    }
                    return err_404("Not Found");
                }
                _ => {}
            }
        }

        // POST /api/2.0/files/content (single-shot new file upload)
        if method == "POST" && path == "/api/2.0/files/content" {
            if let Some(ref notify) = self.upload_started_notify {
                notify.notify_waiters();
            }
            let delay = self.upload_delay_ms.load(Ordering::Relaxed);
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let name = attrs["name"].as_str().unwrap_or_default().to_string();
            let parent_id = attrs["parent"]["id"].as_str().unwrap_or("0").to_string();
            let cmod = attrs
                .get("content_modified_at")
                .and_then(Value::as_str)
                .unwrap_or("2026-12-20T12:00:00Z")
                .to_string();
            if let Some(ref h) = self.hook {
                h(method, &path, Some(&name));
            }
            let (entry_json, upload_count, upload_hook) = {
                let mut st = self.state.lock().unwrap();
                *st.upload_post_hits.entry(name.clone()).or_insert(0) += 1;
                if name.contains(SPLIT_BACKUP_FOLDER_SUFFIX) {
                    st.split_suffix_api_hits += 1;
                }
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
                if st.inject_500_on_upload_names.contains(&name) {
                    st.op_log
                        .push(format!("INJECT_500_POST_FILE:{name}:parent={parent_id}"));
                    return ResponseTemplate::new(500).set_body_json(json!({
                        "type": "error", "status": 500, "code": "internal_server_error",
                        "message": format!("Injected crash fault on {name}")
                    }));
                }
                if st.waf_blocked_names.contains(&name) || st.payload_triggers_waf(&bytes) {
                    st.op_log
                        .push(format!("WAF_403_POST_FILE:{name}:parent={parent_id}"));
                    return waf_403_html_response();
                }
                if let Some(err_resp) = st.reject_if_invalid_box_name(&name) {
                    return err_resp;
                }
                if st.reject_upload_413_names.contains(&name) {
                    st.rejected_413_events
                        .push((name.clone(), bytes.len() as u64));
                    return err_413();
                }
                if let Some(limit) = st.enforced_max_upload_size {
                    if (bytes.len() as u64) > limit {
                        st.rejected_413_events
                            .push((name.clone(), bytes.len() as u64));
                        st.op_log
                            .push(format!("REJECT_413_FILE:{name}:size={}", bytes.len()));
                        return err_413();
                    }
                }
                if !st.folders.contains_key(&parent_id) {
                    return err_404("Parent folder missing");
                }
                if let Some(existing) = st.find_child_file_ci(&parent_id, &name, None).cloned() {
                    return conflict_409(
                        "file",
                        &existing.id,
                        &existing.name,
                        "File already exists",
                    );
                }
                if let Some(existing) = st.find_child_folder_ci(&parent_id, &name, None).cloned() {
                    return conflict_409(
                        "folder",
                        &existing.id,
                        &existing.name,
                        "Folder already exists with same name",
                    );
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
                    content_modified_at: cmod,
                };
                let entry_json = st.file_json(&f);
                st.files.insert(id.clone(), f);
                st.record_successful_upload(&parent_id, &name, false);
                st.op_log.push(format!(
                    "POST_FILE:{name}:parent={parent_id}:id={id}:size={len}"
                ));
                (entry_json, st.upload_calls, st.on_upload.clone())
            };
            if let Some(cb) = upload_hook {
                cb(upload_count, &name);
            }
            let mut resp = ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [entry_json]
            }));
            if delay > 0 {
                resp = resp.set_delay(Duration::from_millis(delay));
            }
            return resp;
        }

        // POST /api/2.0/files/{id}/content (single-shot file version upload)
        if method == "POST"
            && path.starts_with("/api/2.0/files/")
            && path.ends_with("/content")
            && !path.contains("upload_sessions")
        {
            if let Some(ref notify) = self.upload_started_notify {
                notify.notify_waiters();
            }
            let delay = self.upload_delay_ms.load(Ordering::Relaxed);
            let fid = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/content");
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let req_name = attrs["name"].as_str().unwrap_or_default().to_string();
            let if_match = req
                .headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim_matches('"').to_string());
            if let Some(ref h) = self.hook {
                h(method, &path, Some(fid));
            }
            let (entry_json, effective_name, upload_count, upload_hook) = {
                let mut st = self.state.lock().unwrap();
                if st.folders.contains_key(fid) {
                    st.version_upload_on_folder_hits += 1;
                    return err_404("Cannot upload file version to a folder ID");
                }
                let Some(mut f) = st.files.get(fid).cloned() else {
                    return err_404("File missing");
                };
                if st.enforce_if_match_on_version {
                    if let Some(expected) = if_match {
                        if expected != f.etag.to_string() {
                            return ResponseTemplate::new(412).set_body_json(json!({
                                "type": "error",
                                "status": 412,
                                "code": "precondition_failed",
                                "message": "ETag mismatch"
                            }));
                        }
                    }
                }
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
                if st.inject_500_on_upload_names.contains(&effective_name) {
                    st.op_log
                        .push(format!("INJECT_500_POST_VERSION:{effective_name}:id={fid}"));
                    return ResponseTemplate::new(500).set_body_json(json!({
                        "type": "error", "status": 500, "code": "internal_server_error",
                        "message": format!("Injected crash fault on version {effective_name}")
                    }));
                }
                if st.waf_blocked_names.contains(&effective_name) || st.payload_triggers_waf(&bytes)
                {
                    st.op_log
                        .push(format!("WAF_403_POST_VERSION:{effective_name}:id={fid}"));
                    return waf_403_html_response();
                }
                if let Some(err_resp) = st.reject_if_invalid_box_name(&effective_name) {
                    return err_resp;
                }
                if let Some(limit) = st.enforced_max_upload_size {
                    if (bytes.len() as u64) > limit {
                        st.rejected_413_events
                            .push((effective_name.clone(), bytes.len() as u64));
                        st.op_log.push(format!(
                            "REJECT_413_VERSION:{effective_name}:size={}",
                            bytes.len()
                        ));
                        return err_413();
                    }
                }
                if let Some(ts) = attrs.get("content_modified_at").and_then(Value::as_str) {
                    f.content_modified_at = ts.to_string();
                }
                let len = bytes.len();
                f.name = effective_name.clone();
                f.sha1 = sha1_hex(&bytes);
                f.bytes = Arc::new(bytes);
                f.etag += 1;
                let parent_id = f.parent_id.clone();
                let entry_json = st.file_json(&f);
                st.files.insert(fid.to_string(), f);
                st.record_successful_upload(&parent_id, &effective_name, false);
                st.op_log.push(format!(
                    "POST_VERSION:{effective_name}:parent={parent_id}:id={fid}:size={len}"
                ));
                (
                    entry_json,
                    effective_name,
                    st.upload_calls,
                    st.on_upload.clone(),
                )
            };
            if let Some(cb) = upload_hook {
                cb(upload_count, &effective_name);
            }
            let mut resp = ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [entry_json]
            }));
            if delay > 0 {
                resp = resp.set_delay(Duration::from_millis(delay));
            }
            return resp;
        }

        // POST /api/2.0/files/upload_sessions (new file chunked upload session)
        if method == "POST" && path == "/api/2.0/files/upload_sessions" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let folder_id = body["folder_id"].as_str().unwrap_or("0").to_string();
            let file_name = body["file_name"].as_str().unwrap_or_default().to_string();
            let file_size = body["file_size"].as_u64().unwrap_or(0);
            let mut st = self.state.lock().unwrap();
            if is_reserved_namemap_filename(&file_name) {
                st.namemap_api_hits += 1;
            }
            if st.inject_500_on_upload_names.contains(&file_name) {
                st.op_log
                    .push(format!("INJECT_500_SESSION:{file_name}:parent={folder_id}"));
                return ResponseTemplate::new(500).set_body_json(json!({
                    "type": "error", "status": 500, "code": "internal_server_error",
                    "message": format!("Injected crash fault creating upload session for {file_name}")
                }));
            }
            if st.waf_blocked_names.contains(&file_name) {
                return waf_403_html_response();
            }
            if let Some(err_resp) = st.reject_if_invalid_box_name(&file_name) {
                return err_resp;
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if file_size > limit {
                    st.rejected_413_events.push((file_name.clone(), file_size));
                    st.op_log
                        .push(format!("REJECT_413_SESSION:{file_name}:size={file_size}"));
                    return err_413();
                }
            }
            if !st.folders.contains_key(&folder_id) {
                return err_404("Parent missing");
            }
            if let Some(existing) = st.find_child_file_ci(&folder_id, &file_name, None).cloned() {
                return conflict_409("file", &existing.id, &existing.name, "File already exists");
            }
            let sid = st.alloc_id("sess");
            let part_size = st.part_size.max(MIN_CHUNK_PART_SIZE);
            let total_parts = file_size.div_ceil(part_size).max(1);
            let base = format!("{}/api/2.0/files/upload_sessions/{sid}", st.base_url);
            let enable_plan = st.enable_delta_plan;
            st.sessions.insert(
                sid.clone(),
                MockBoxSession {
                    id: sid.clone(),
                    folder_id,
                    existing_file_id: None,
                    file_name,
                    file_size,
                    parts: BTreeMap::new(),
                },
            );
            let mut endpoints = json!({
                "upload_part": base,
                "commit": format!("{base}/commit"),
                "abort": base,
                "list_parts": format!("{base}/parts"),
                "status": base,
            });
            if enable_plan {
                endpoints["plan"] = json!(format!("{base}/plan"));
            }
            return ResponseTemplate::new(201).set_body_json(json!({
                "id": sid,
                "type": "upload_session",
                "num_parts_processed": 0,
                "part_size": part_size,
                "total_parts": total_parts,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": endpoints
            }));
        }

        // POST /api/2.0/files/{id}/upload_sessions (new version chunked upload session)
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
                return err_404("Cannot create file version upload session on a folder ID");
            }
            let Some(existing) = st.files.get(fid).cloned() else {
                return err_404("File missing");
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
            if let Some(err_resp) = st.reject_if_invalid_box_name(&file_name) {
                return err_resp;
            }
            if let Some(limit) = st.enforced_max_upload_size {
                if file_size > limit {
                    st.rejected_413_events.push((file_name.clone(), file_size));
                    st.op_log.push(format!(
                        "REJECT_413_VERSION_SESSION:{file_name}:size={file_size}"
                    ));
                    return err_413();
                }
            }
            let sid = st.alloc_id("sess");
            let part_size = st.part_size.max(MIN_CHUNK_PART_SIZE);
            let total_parts = file_size.div_ceil(part_size).max(1);
            let base = format!("{}/api/2.0/files/upload_sessions/{sid}", st.base_url);
            let enable_plan = st.enable_delta_plan;
            st.sessions.insert(
                sid.clone(),
                MockBoxSession {
                    id: sid.clone(),
                    folder_id: existing.parent_id,
                    existing_file_id: Some(fid.to_string()),
                    file_name,
                    file_size,
                    parts: BTreeMap::new(),
                },
            );
            let mut endpoints = json!({
                "upload_part": base,
                "commit": format!("{base}/commit"),
                "abort": base,
                "list_parts": format!("{base}/parts"),
                "status": base,
            });
            if enable_plan {
                endpoints["plan"] = json!(format!("{base}/plan"));
            }
            return ResponseTemplate::new(201).set_body_json(json!({
                "id": sid,
                "type": "upload_session",
                "num_parts_processed": 0,
                "part_size": part_size,
                "total_parts": total_parts,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": endpoints
            }));
        }

        // Chunked upload session operations: /api/2.0/files/upload_sessions/{sid}[/plan|/parts|/commit]
        if let Some(rest) = path.strip_prefix("/api/2.0/files/upload_sessions/") {
            if let Some(sid) = rest.strip_suffix("/plan") {
                if method == "POST" {
                    let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                    let mut st = self.state.lock().unwrap();
                    let existing_bytes = st
                        .sessions
                        .get(sid)
                        .and_then(|s| s.existing_file_id.as_ref())
                        .and_then(|fid| st.files.get(fid))
                        .map(|f| Arc::clone(&f.bytes));
                    let Some(sess) = st.sessions.get_mut(sid) else {
                        return err_404("Session not found");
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
                                sess.parts
                                    .insert(offset, (part_id.clone(), reused, part_sha1.clone()));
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
            } else if let Some(sid) = rest.strip_suffix("/parts") {
                if method == "GET" {
                    let st = self.state.lock().unwrap();
                    let Some(sess) = st.sessions.get(sid) else {
                        return err_404("Session not found");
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
                        return err_404("Session not found");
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
                    st.chunked_commits += 1;
                    let file_entry = if let Some(existing_id) = sess.existing_file_id {
                        let Some(mut f) = st.files.get(&existing_id).cloned() else {
                            return err_404("File missing");
                        };
                        f.name = sess.file_name.clone();
                        f.bytes = Arc::new(assembled);
                        f.sha1 = sha1;
                        f.etag += 1;
                        let parent_id = f.parent_id.clone();
                        let fname = f.name.clone();
                        let j = st.file_json(&f);
                        st.files.insert(existing_id.clone(), f);
                        st.record_successful_upload(&parent_id, &fname, true);
                        st.op_log.push(format!(
                            "COMMIT_VERSION_SESSION:{fname}:parent={parent_id}:id={existing_id}:size={len}"
                        ));
                        j
                    } else {
                        let id = st.alloc_id("file");
                        let f = MockBoxFile {
                            id: id.clone(),
                            name: sess.file_name.clone(),
                            parent_id: sess.folder_id.clone(),
                            bytes: Arc::new(assembled),
                            sha1,
                            etag: 1,
                            content_modified_at: "2026-12-20T12:00:00Z".to_string(),
                        };
                        let parent_id = f.parent_id.clone();
                        let fname = f.name.clone();
                        let j = st.file_json(&f);
                        st.files.insert(id.clone(), f);
                        st.record_successful_upload(&parent_id, &fname, true);
                        st.op_log.push(format!(
                            "COMMIT_SESSION:{fname}:parent={parent_id}:id={id}:size={len}"
                        ));
                        j
                    };
                    return ResponseTemplate::new(201).set_body_json(json!({
                        "total_count": 1,
                        "entries": [file_entry]
                    }));
                }
            } else {
                let sid = rest;
                if method == "PUT" {
                    let (offset, expected_size) =
                        parse_content_range_offset(req).unwrap_or((0, req.body.len() as u64));
                    if req.body.len() as u64 != expected_size {
                        return ResponseTemplate::new(400);
                    }
                    let (part_id, part_sha1, size, part_hook, delay) = {
                        let mut st = self.state.lock().unwrap();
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
                        let delay = st.part_put_delay;
                        let Some(sess) = st.sessions.get_mut(sid) else {
                            return err_404("Session not found");
                        };
                        let bytes = req.body.clone();
                        let sha = sha1_hex(&bytes);
                        let pid = format!("P-{}-{offset}", sess.id);
                        let size = bytes.len() as u64;
                        sess.parts.insert(offset, (pid.clone(), bytes, sha.clone()));
                        (pid, sha, size, part_hook, delay)
                    };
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
                } else if method == "DELETE" {
                    let mut st = self.state.lock().unwrap();
                    st.sessions.remove(sid);
                    st.sessions_aborted += 1;
                    return ResponseTemplate::new(204);
                }
            }
        }

        err_404(&format!("unhandled {method} {path}"))
    }
}
