use async_trait::async_trait;
use chrono::{NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::platform::connect_ipc_stream;
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

#[cfg(target_os = "linux")]
use openboxsync_core::db::HydrationSettings;
#[cfg(target_os = "linux")]
use openboxsync_core::hydration::HydrationConfig;
#[cfg(target_os = "linux")]
use openboxsync_core::ipc::XATTR_OPENBOXSYNC_PIN;
#[cfg(target_os = "linux")]
use openboxsync_core::startup::{require_or_probe_fuse_for_tests, unmount_fuse_mountpoint};
#[cfg(target_os = "linux")]
use openboxsync_daemon::fuse_mount::OnlineOnlyMountConfig;
#[cfg(target_os = "linux")]
use std::io::Write as _;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;

struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "DaemonStressAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("daemon-stress-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("daemon-stress-token-refreshed".to_string())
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
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(3);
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
fn current_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn list_open_fds_under(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .filter(|target| target.starts_with(dir))
        .collect()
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
}

struct MockBoxState {
    server_uri: String,
    next_id: u64,
    folders: HashMap<String, MockFolder>,
    files: HashMap<String, MockFile>,
}

impl MockBoxState {
    fn new(server_uri: String) -> Self {
        Self {
            server_uri,
            next_id: 20_000,
            folders: HashMap::new(),
            files: HashMap::new(),
        }
    }

    fn alloc_id(&mut self) -> String {
        self.next_id += 1;
        self.next_id.to_string()
    }

    fn add_folder(&mut self, id: &str, name: &str, parent_id: Option<&str>) {
        self.folders.insert(
            id.to_string(),
            MockFolder {
                id: id.to_string(),
                name: name.to_string(),
                parent_id: parent_id.map(str::to_string),
                etag: 1,
            },
        );
    }

    fn add_file(&mut self, parent_id: &str, name: &str, data: Vec<u8>) -> MockFile {
        let id = self.alloc_id();
        let sha1 = sha1_hex(&data);
        let f = MockFile {
            id: id.clone(),
            name: name.to_string(),
            parent_id: parent_id.to_string(),
            bytes: Arc::new(data),
            sha1,
            etag: 1,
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
            "modified_at": "2026-12-06T12:00:00Z",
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
            "modified_at": "2026-12-06T12:00:00Z",
            "content_modified_at": "2026-12-06T12:00:00Z",
        })
    }

    #[cfg(target_os = "linux")]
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
                out.insert(rel, (f.sha1.clone(), (*f.bytes).clone()));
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

struct DaemonBoxResponder {
    state: Arc<Mutex<MockBoxState>>,
    upload_delay_ms: Arc<AtomicU64>,
}

impl Respond for DaemonBoxResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let method = req.method.as_str();
        let path = req.url.path();

        if method == "GET" && path == "/2.0/users/me" {
            return ResponseTemplate::new(200).set_body_json(json!({
                "id": "u-daemon-stress",
                "name": "Stress User",
                "login": "stress@example.test",
                "space_amount": 100_000_000_000u64,
                "space_used": 1_000_000u64,
                "max_upload_size": 5_000_000_000u64
            }));
        }

        if method == "OPTIONS" && path == "/2.0/events" {
            let uri = self.state.lock().unwrap().server_uri.clone();
            return ResponseTemplate::new(200).set_body_json(json!({
                "entries": [{ "url": format!("{uri}/realtime") }]
            }));
        }

        if method == "GET" && path == "/realtime" {
            return ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" }));
        }

        if method == "GET" && path == "/2.0/events" {
            return ResponseTemplate::new(200).set_body_json(json!({
                "chunk_size": 0,
                "next_stream_position": "100",
                "entries": []
            }));
        }

        if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
            let folder_id = path
                .trim_start_matches("/2.0/folders/")
                .trim_end_matches("/items");
            let st = self.state.lock().unwrap();
            if !st.folders.contains_key(folder_id) {
                return ResponseTemplate::new(404);
            }
            let mut entries = Vec::new();
            let mut dirs: Vec<&MockFolder> = st
                .folders
                .values()
                .filter(|d| d.parent_id.as_deref() == Some(folder_id))
                .collect();
            dirs.sort_by(|a, b| a.name.cmp(&b.name));
            for d in dirs {
                entries.push(st.folder_json(d));
            }
            let mut files: Vec<&MockFile> = st
                .files
                .values()
                .filter(|f| f.parent_id == folder_id)
                .collect();
            files.sort_by(|a, b| a.name.cmp(&b.name));
            for f in files {
                entries.push(st.file_json(f));
            }
            return ResponseTemplate::new(200).set_body_json(json!({
                "total_count": entries.len(),
                "offset": 0,
                "limit": 1000,
                "entries": entries
            }));
        }

        if method == "GET" && path.starts_with("/2.0/folders/") {
            let folder_id = path.trim_start_matches("/2.0/folders/");
            let st = self.state.lock().unwrap();
            return match st.folders.get(folder_id) {
                Some(d) => ResponseTemplate::new(200).set_body_json(st.folder_json(d)),
                None => ResponseTemplate::new(404),
            };
        }

        if method == "POST" && path == "/2.0/folders" {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let name = body["name"].as_str().unwrap_or_default().to_string();
            let parent_id = body["parent"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let mut st = self.state.lock().unwrap();
            if let Some(existing) = st
                .folders
                .values()
                .find(|d| d.parent_id.as_deref() == Some(parent_id.as_str()) && d.name == name)
            {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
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
            let j = st.folder_json(&folder);
            st.folders.insert(id, folder);
            return ResponseTemplate::new(201).set_body_json(j);
        }

        if method == "PUT" && path.starts_with("/2.0/folders/") {
            let folder_id = path.trim_start_matches("/2.0/folders/");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let mut st = self.state.lock().unwrap();
            let Some(mut d) = st.folders.get(folder_id).cloned() else {
                return ResponseTemplate::new(404);
            };
            if let Some(new_name) = body.get("name").and_then(Value::as_str) {
                d.name = new_name.to_string();
            }
            if let Some(new_parent) = body
                .get("parent")
                .and_then(|p| p.get("id"))
                .and_then(Value::as_str)
            {
                d.parent_id = Some(new_parent.to_string());
            }
            d.etag += 1;
            let j = st.folder_json(&d);
            st.folders.insert(folder_id.to_string(), d);
            return ResponseTemplate::new(200).set_body_json(j);
        }

        if method == "DELETE" && path.starts_with("/2.0/folders/") {
            let folder_id = path.trim_start_matches("/2.0/folders/");
            let mut st = self.state.lock().unwrap();
            st.folders.remove(folder_id);
            st.files.retain(|_, f| f.parent_id != folder_id);
            return ResponseTemplate::new(204);
        }

        if method == "GET" && path.starts_with("/2.0/files/") && path.ends_with("/content") {
            let file_id = path
                .trim_start_matches("/2.0/files/")
                .trim_end_matches("/content");
            let (data, etag) = {
                let st = self.state.lock().unwrap();
                let Some(f) = st.files.get(file_id).cloned() else {
                    return ResponseTemplate::new(404);
                };
                (f.bytes, f.etag.to_string())
            };
            let total = data.len();
            if let Some(range_hdr) = req.headers.get("range").and_then(|v| v.to_str().ok()) {
                if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                    if let Some((start_s, end_s)) = spec.split_once('-') {
                        if let Ok(start) = start_s.trim().parse::<usize>() {
                            if start >= total {
                                return ResponseTemplate::new(416)
                                    .insert_header("Content-Range", format!("bytes */{total}"));
                            }
                            let end_incl = if end_s.trim().is_empty() {
                                total - 1
                            } else {
                                end_s
                                    .trim()
                                    .parse::<usize>()
                                    .unwrap_or(total - 1)
                                    .min(total - 1)
                            };
                            return ResponseTemplate::new(206)
                                .insert_header("ETag", format!("\"{etag}\""))
                                .insert_header(
                                    "Content-Range",
                                    format!("bytes {start}-{end_incl}/{total}"),
                                )
                                .set_body_bytes(data[start..=end_incl].to_vec());
                        }
                    }
                }
            }
            return ResponseTemplate::new(200)
                .insert_header("ETag", format!("\"{etag}\""))
                .set_body_bytes(data.as_slice().to_vec());
        }

        if method == "GET" && path.starts_with("/2.0/files/") {
            let file_id = path.trim_start_matches("/2.0/files/");
            let st = self.state.lock().unwrap();
            return match st.files.get(file_id) {
                Some(f) => ResponseTemplate::new(200).set_body_json(st.file_json(f)),
                None => ResponseTemplate::new(404),
            };
        }

        if method == "PUT" && path.starts_with("/2.0/files/") {
            let file_id = path.trim_start_matches("/2.0/files/");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let mut st = self.state.lock().unwrap();
            let Some(mut f) = st.files.get(file_id).cloned() else {
                return ResponseTemplate::new(404);
            };
            if let Some(new_name) = body.get("name").and_then(Value::as_str) {
                f.name = new_name.to_string();
            }
            if let Some(new_parent) = body
                .get("parent")
                .and_then(|p| p.get("id"))
                .and_then(Value::as_str)
            {
                f.parent_id = new_parent.to_string();
            }
            f.etag += 1;
            let j = st.file_json(&f);
            st.files.insert(file_id.to_string(), f);
            return ResponseTemplate::new(200).set_body_json(j);
        }

        if method == "DELETE" && path.starts_with("/2.0/files/") {
            let file_id = path.trim_start_matches("/2.0/files/");
            self.state.lock().unwrap().files.remove(file_id);
            return ResponseTemplate::new(204);
        }

        if method == "POST" && path == "/api/2.0/files/content" {
            let delay = self.upload_delay_ms.load(Ordering::Relaxed);
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let name = attrs["name"].as_str().unwrap_or_default().to_string();
            let parent_id = attrs["parent"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let mut st = self.state.lock().unwrap();
            if let Some(existing) = st
                .files
                .values()
                .find(|f| f.parent_id == parent_id && f.name == name)
            {
                return ResponseTemplate::new(409).set_body_json(json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "context_info": {
                        "conflicts": { "id": existing.id, "type": "file", "name": existing.name }
                    }
                }));
            }
            let file = st.add_file(&parent_id, &name, bytes);
            let j = st.file_json(&file);
            let mut resp = ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [j]
            }));
            if delay > 0 {
                resp = resp.set_delay(Duration::from_millis(delay));
            }
            return resp;
        }

        if method == "POST" && path.starts_with("/api/2.0/files/") && path.ends_with("/content") {
            let delay = self.upload_delay_ms.load(Ordering::Relaxed);
            let file_id = path
                .trim_start_matches("/api/2.0/files/")
                .trim_end_matches("/content");
            let Some((attrs, bytes)) = parse_multipart_upload(req) else {
                return ResponseTemplate::new(400);
            };
            let mut st = self.state.lock().unwrap();
            let Some(mut f) = st.files.get(file_id).cloned() else {
                return ResponseTemplate::new(404);
            };
            if let Some(new_name) = attrs.get("name").and_then(Value::as_str) {
                f.name = new_name.to_string();
            }
            f.sha1 = sha1_hex(&bytes);
            f.bytes = Arc::new(bytes);
            f.etag += 1;
            let j = st.file_json(&f);
            st.files.insert(file_id.to_string(), f);
            let mut resp = ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [j]
            }));
            if delay > 0 {
                resp = resp.set_delay(Duration::from_millis(delay));
            }
            return resp;
        }

        ResponseTemplate::new(404)
    }
}

fn make_test_env(paths: AppPaths, real_home: RealUserHome, machine_id: &str) -> StartupEnvironment {
    StartupEnvironment {
        app_paths: paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table: MountTable::from_mount_points(["/"]),
        current_exec: None,
        now: Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

fn make_test_policy() -> ReconcilePolicy {
    ReconcilePolicy {
        large_conflict_threshold_bytes: 500 * 1024 * 1024,
        max_local_deletes_per_batch: 50,
        low_freq_scan_interval: Duration::from_secs(24 * 60 * 60),
        hostname: "stress-host".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 12, 6),
    }
}

/// Cross-platform stress test: rapid Pause / Resume / Status IPC bursts under active sync load,
/// hung silent IPC clients (verifying non-starvation of healthy clients), and shutdown while
/// paused mid-sync (verifying zero deadlock and `unclean_shutdown == false`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_daemon_rapid_pause_resume_and_shutdown_while_paused_under_load() {
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(MockBoxState::new(server.uri())));
    state
        .lock()
        .unwrap()
        .add_folder("root_live", "LiveSync", None);
    let upload_delay_ms = Arc::new(AtomicU64::new(35));
    Mock::given(any())
        .respond_with(DaemonBoxResponder {
            state: Arc::clone(&state),
            upload_delay_ms: Arc::clone(&upload_delay_ms),
        })
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let local_root_dir = tmp.path().join("LiveSync");
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("stress-machine").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    initialize_sync_root(
        &store,
        &mounts,
        "root_live",
        "LiveSync",
        SyncMode::ActiveTwoWay,
        &local_root_dir,
        None,
    )
    .unwrap();
    drop(store);

    // Seed 60 local files so syncing stays actively busy during pause/resume/shutdown hammering.
    for i in 0..60usize {
        fs::write(
            local_root_dir.join(format!("doc_{i:03}.bin")),
            deterministic_bytes(4096, 100 + i as u64),
        )
        .unwrap();
    }

    let env = make_test_env(paths.clone(), real_home, "stress-machine");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();
    cfg.settle_debounce = Duration::from_millis(50);

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // Open 4 silent/hung IPC connections (never send a newline) to ensure healthy clients
    // remain completely unaffected and responsive under concurrent load.
    let mut silent_conns = Vec::new();
    for _ in 0..4 {
        if let Ok(conn) = connect_ipc_stream(&sock).await {
            silent_conns.push(conn);
        }
    }

    // Trigger sync in background and rapidly hammer Pause / Resume / Status from concurrent tasks.
    let sock_sync = sock.clone();
    let sync_task = tokio::spawn(async move {
        let _ = IpcClient::send(&sock_sync, &IpcRequest::SyncNow { root_id: None }).await;
    });

    tokio::time::sleep(Duration::from_millis(40)).await;
    for round in 0..10usize {
        let req = if round.is_multiple_of(2) {
            IpcRequest::Pause
        } else {
            IpcRequest::Resume
        };
        let resp = tokio::time::timeout(Duration::from_secs(3), IpcClient::send(&sock, &req))
            .await
            .expect("Pause/Resume IPC must not stall under load")
            .expect("IPC send failed");
        assert!(matches!(resp, IpcResponse::Ok(_)));

        let status_resp = tokio::time::timeout(
            Duration::from_secs(3),
            IpcClient::send(&sock, &IpcRequest::Status),
        )
        .await
        .expect("Status IPC must not stall behind sync or silent clients")
        .expect("Status IPC failed");
        assert!(matches!(
            status_resp,
            IpcResponse::Ok(IpcPayload::Status(_))
        ));
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Now PAUSE while sync is actively running, verify phase is Paused, and invoke shutdown()
    // WITHOUT resuming — must exit cleanly within 5s with zero deadlock!
    let pause_resp = IpcClient::send(&sock, &IpcRequest::Pause).await.unwrap();
    assert!(matches!(pause_resp, IpcResponse::Ok(_)));
    let paused_status = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
    if let IpcResponse::Ok(IpcPayload::Status(s)) = paused_status {
        assert_eq!(s.phase, DaemonPhase::Paused);
    } else {
        panic!("expected Status payload");
    }

    let shutdown_start = Instant::now();
    daemon.shutdown();
    tokio::time::timeout(Duration::from_secs(5), daemon.wait())
        .await
        .expect("daemon shutdown while PAUSED mid-sync deadlocked!");
    let shutdown_elapsed = shutdown_start.elapsed();

    drop(silent_conns);
    let _ = sync_task.await;

    let store_after = StateStore::open_in_app_paths(&paths).unwrap();
    let prev_run = store_after.inspect_previous_daemon_run().unwrap();
    assert!(
        !prev_run.unclean_shutdown,
        "shutdown while paused must still mark clean shutdown in SQLite"
    );

    eprintln!(
        "[STRESS daemon pause/shutdown] 10 rapid Pause/Resume/Status cycles + 4 silent IPC clients + \
         shutdown-while-paused: clean exit in {:.0}ms, sqlite={}KiB",
        shutdown_elapsed.as_millis(),
        sqlite_bundle_bytes(&paths.db_path()) / 1024
    );
}

#[cfg(target_os = "linux")]
struct MountCleanupGuard(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for MountCleanupGuard {
    fn drop(&mut self) {
        let _ = unmount_fuse_mountpoint(&self.0);
    }
}

/// Child-process entrypoint invoked by `test_stress_multiprocess_online_only_fuse_and_watched_local_sync`.
/// Returns immediately as a no-op during normal `cargo test` runs when `OPENBOXSYNC_STRESS_WORKER_ID` is unset.
#[cfg(target_os = "linux")]
#[test]
fn stress_multiprocess_fuse_worker_entrypoint() {
    let Ok(worker_id_str) = std::env::var("OPENBOXSYNC_STRESS_WORKER_ID") else {
        return;
    };
    let worker_id: usize = worker_id_str.parse().unwrap();
    let fuse_root = PathBuf::from(std::env::var("OPENBOXSYNC_STRESS_FUSE_DIR").unwrap());
    let local_root = PathBuf::from(std::env::var("OPENBOXSYNC_STRESS_LOCAL_DIR").unwrap());

    // 1. Concurrently open, read, and verify SHA-1 of shared Online-Only FUSE files
    //    (driving concurrent multi-process hydration & LRU cache pressure!).
    for idx in 0..16usize {
        let file_idx = (worker_id * 5 + idx) % 16;
        let folder_idx = file_idx % 4;
        let path = fuse_root
            .join(format!("folder_{folder_idx}"))
            .join(format!("shared_{file_idx:02}.bin"));
        let data = fs::read(&path).unwrap_or_else(|e| {
            panic!("worker {worker_id} failed reading {}: {e}", path.display())
        });
        let expected_len = if file_idx < 4 { 256 * 1024 } else { 32 * 1024 };
        let expected = deterministic_bytes(expected_len, 50_000 + file_idx as u64);
        assert_eq!(
            data,
            expected,
            "worker {worker_id} read corrupted bytes from FUSE file {}",
            path.display()
        );
    }

    // 2. Test `dup()` + `close(dup_fd)` + continued writes on an Online-Only FUSE file
    //    (regression test for `op_flush` closing staging handles prematurely on `dup()`!).
    let dup_target = fuse_root.join(format!("dup_edit_w{worker_id}.txt"));
    {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&dup_target)
            .unwrap_or_else(|e| panic!("worker {worker_id} open dup target failed: {e}"));
        let first_part = format!("worker-{worker_id}-before-dup-close\n");
        f.write_all(first_part.as_bytes()).unwrap();
        let dup_fd = unsafe { libc::dup(f.as_raw_fd()) };
        assert!(dup_fd >= 0, "dup() failed");
        let close_rc = unsafe { libc::close(dup_fd) };
        assert_eq!(close_rc, 0, "close(dup_fd) failed");
        // Original fd MUST still write cleanly after `dup_fd` triggered FUSE `FLUSH`!
        let second_part = format!("worker-{worker_id}-after-dup-close-survives!\n");
        f.write_all(second_part.as_bytes()).unwrap();
        f.sync_data().unwrap();
    }

    // 3. Test real atomic editor save (`tmp -> rename(target)`) on an Online-Only FUSE file.
    let tmp_save = fuse_root.join(format!(".atomic_save_w{worker_id}.tmp"));
    let atomic_target = fuse_root.join(format!("atomic_doc_w{worker_id}.txt"));
    let atomic_payload = format!(
        "atomic-editor-payload-from-pid-{}-worker-{worker_id}",
        std::process::id()
    );
    fs::write(&tmp_save, atomic_payload.as_bytes()).unwrap();
    fs::rename(&tmp_save, &atomic_target).unwrap();
    assert_eq!(fs::read_to_string(&atomic_target).unwrap(), atomic_payload);

    // 4. Simultaneously edit, create, and rename files in the local watched `ActiveTwoWay` folder!
    let sub = local_root.join(format!("proc_{worker_id}"));
    fs::create_dir_all(&sub).unwrap();
    for k in 0..6usize {
        let p = sub.join(format!("note_{k}.txt"));
        fs::write(&p, format!("local-w{worker_id}-item-{k}-v1")).unwrap();
        fs::write(&p, format!("local-w{worker_id}-item-{k}-v2-final")).unwrap();
    }
    let ren_src = sub.join("temp_name.txt");
    let ren_dst = sub.join("renamed_final.txt");
    fs::write(&ren_src, format!("renamed-payload-w{worker_id}")).unwrap();
    fs::rename(&ren_src, &ren_dst).unwrap();
}

/// Linux multi-process stress test: spawns 6 independent OS child processes simultaneously reading
/// and editing dozens of Online-Only `/dev/fuse` files (with tight cache cap forcing live LRU
/// eviction, `dup()`+close writes, atomic saves, and remote-folder rename) AND local watched
/// `ActiveTwoWay` files, measuring convergence, RSS, DB size, open FD leaks, and clean unmount.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_multiprocess_online_only_fuse_and_watched_local_sync() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping multi-process FUSE stress test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let wall_start = Instant::now();
    let rss_before = current_rss_kib();

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(MockBoxState::new(server.uri())));
    {
        let mut st = state.lock().unwrap();
        st.add_folder("root_online", "OnlineBox", None);
        st.add_folder("root_local", "LocalWatched", None);
        for d in 0..4usize {
            let fid = format!("sub_folder_{d}");
            st.add_folder(&fid, &format!("folder_{d}"), Some("root_online"));
        }
        // Seed 16 remote files inside OnlineBox: 4x 256 KiB + 12x 32 KiB (~1.4 MiB total > 384 KiB cap!).
        for idx in 0..16usize {
            let folder_id = format!("sub_folder_{}", idx % 4);
            let len = if idx < 4 { 256 * 1024 } else { 32 * 1024 };
            let data = deterministic_bytes(len, 50_000 + idx as u64);
            st.add_file(&folder_id, &format!("shared_{idx:02}.bin"), data);
        }
        // Pre-seed target files for atomic overwrite tests (`atomic_doc_w0..w5.txt`).
        for w in 0..6usize {
            st.add_file(
                "root_online",
                &format!("atomic_doc_w{w}.txt"),
                format!("original-remote-doc-{w}").into_bytes(),
            );
        }
    }

    Mock::given(any())
        .respond_with(DaemonBoxResponder {
            state: Arc::clone(&state),
            upload_delay_ms: Arc::new(AtomicU64::new(0)),
        })
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let fuse_dir = tmp.path().join("OnlineBoxMount");
    let local_dir = tmp.path().join("LocalWatched");
    let _mount_guard = MountCleanupGuard(fuse_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("fuse-stress-machine").unwrap();
    let mounts =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let online_root = initialize_sync_root(
        &store,
        &mounts,
        "root_online",
        "OnlineBox",
        SyncMode::OnlineOnly,
        &fuse_dir,
        None,
    )
    .unwrap();
    let local_root = initialize_sync_root(
        &store,
        &mounts,
        "root_local",
        "LocalWatched",
        SyncMode::ActiveTwoWay,
        &local_dir,
        None,
    )
    .unwrap();
    // Tight 384 KiB hydration cache cap -> forces continuous LRU eviction under 6-process reads!
    let hyd_settings = HydrationSettings {
        cache_dir: paths.default_hydration_cache_dir(),
        max_cache_bytes: 384 * 1024,
        idle_evict_secs: 60,
        thumbnailer_guard_bytes: 5 * 1024 * 1024,
    };
    store
        .save_hydration_settings(&paths, &hyd_settings)
        .unwrap();
    drop(store);

    let mut env = make_test_env(paths.clone(), real_home, "fuse-stress-machine");
    env.mount_table = mounts.clone();
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();
    cfg.use_live_mount_table = true;
    cfg.settle_debounce = Duration::from_millis(80);
    cfg.hydration_config = HydrationConfig {
        block_size_bytes: 64 * 1024,
        ..HydrationConfig::default()
    };

    let daemon = start_daemon(cfg).await.unwrap();
    assert_eq!(daemon.mounted_fuse_root_ids().await, vec![online_root.id]);
    assert_eq!(daemon.watched_root_ids(), vec![local_root.id]);
    let sock = daemon.socket_path.clone();

    // Wait briefly until the FUSE mount is active and listing root entries.
    let mut mount_ready = false;
    for _ in 0..50 {
        if fuse_dir.join("folder_0").is_dir() {
            mount_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        mount_ready,
        "Online-Only FUSE mount did not become ready in time"
    );

    // Spawn 6 real independent OS child processes simultaneously hammering FUSE + local watched folder!
    let exe = std::env::current_exe().unwrap();
    let mut children = Vec::new();
    for worker_id in 0..6usize {
        let child = Command::new(&exe)
            .arg("--exact")
            .arg("stress_multiprocess_fuse_worker_entrypoint")
            .arg("--nocapture")
            .env("OPENBOXSYNC_STRESS_WORKER_ID", worker_id.to_string())
            .env("OPENBOXSYNC_STRESS_FUSE_DIR", &fuse_dir)
            .env("OPENBOXSYNC_STRESS_LOCAL_DIR", &local_dir)
            .spawn()
            .unwrap();
        children.push((worker_id, child));
    }

    // Simultaneously query live file-manager badges over IPC while all 6 child processes hammer FUSE!
    let badge_resp = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![
                fuse_dir
                    .join("folder_0/shared_00.bin")
                    .to_string_lossy()
                    .into_owned(),
                fuse_dir
                    .join("atomic_doc_w0.txt")
                    .to_string_lossy()
                    .into_owned(),
            ],
        },
    )
    .await
    .unwrap();
    assert!(matches!(badge_resp, IpcResponse::Ok(_)));

    for (worker_id, mut child) in children {
        let status = tokio::task::spawn_blocking(move || child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(
            status.success(),
            "OS child worker {worker_id} failed with {status}"
        );
    }

    // Test RemoteFolder rename inside the live FUSE mount (`folder_3` -> `folder_3_renamed`)
    // and verify descendant lookup + read returns exact bytes (`rewrite_descendant_paths`!).
    let old_folder = fuse_dir.join("folder_3");
    let renamed_folder = fuse_dir.join("folder_3_renamed");
    tokio::task::spawn_blocking(move || {
        fs::rename(&old_folder, &renamed_folder).unwrap();
        let bytes = fs::read(renamed_folder.join("shared_03.bin")).unwrap();
        assert_eq!(bytes, deterministic_bytes(256 * 1024, 50_003));
    })
    .await
    .unwrap();

    // Trigger full sync + dirty staging flush via IPC and verify 100% convergence on mock Box!
    let sync_resp = tokio::time::timeout(
        Duration::from_secs(20),
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None }),
    )
    .await
    .expect("SyncNow timed out after multi-process FUSE stress")
    .unwrap();
    assert!(matches!(sync_resp, IpcResponse::Ok(_)));

    // Poll until all 6 workers' FUSE dirty files + local watched files converge on mock Box.
    let mut converged = false;
    for _ in 0..60 {
        let ok = {
            let st = state.lock().unwrap();
            let online = st.collect_rel_files("root_online");
            let local = st.collect_rel_files("root_local");
            let online_ok = (0..6usize).all(|w| {
                let dup_ok = online
                    .get(&format!("dup_edit_w{w}.txt"))
                    .is_some_and(|(_, b)| {
                        let s = String::from_utf8_lossy(b);
                        s.contains(&format!("worker-{w}-before-dup-close"))
                            && s.contains(&format!("worker-{w}-after-dup-close-survives!"))
                    });
                let atomic_ok =
                    online
                        .get(&format!("atomic_doc_w{w}.txt"))
                        .is_some_and(|(_, b)| {
                            String::from_utf8_lossy(b).contains("atomic-editor-payload-from-pid-")
                                && String::from_utf8_lossy(b).ends_with(&format!("-worker-{w}"))
                        });
                dup_ok && atomic_ok
            });
            let local_ok = (0..6usize).all(|w| {
                local
                    .get(&format!("proc_{w}/renamed_final.txt"))
                    .is_some_and(|(_, b)| b == format!("renamed-payload-w{w}").as_bytes())
                    && (0..6usize).all(|k| {
                        local
                            .get(&format!("proc_{w}/note_{k}.txt"))
                            .is_some_and(|(_, b)| {
                                b == format!("local-w{w}-item-{k}-v2-final").as_bytes()
                            })
                    })
            });
            online_ok && local_ok
        };
        if ok {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        converged,
        "multi-process FUSE edits and local watched edits did not fully converge to Box"
    );

    // Verify clean hydration cache stats stay within cap and dirty count reached 0.
    let hyd_resp = IpcClient::send(&sock, &IpcRequest::GetHydrationStatus)
        .await
        .unwrap();
    if let IpcResponse::Ok(IpcPayload::HydrationStatus(hs)) = hyd_resp {
        assert_eq!(
            hs.dirty_file_count, 0,
            "all FUSE dirty files must be flushed"
        );
        assert!(
            hs.clean_cache_bytes <= 384 * 1024,
            "FUSE clean cache exceeded 384 KiB cap: {}",
            hs.clean_cache_bytes
        );
    } else {
        panic!("expected HydrationStatus payload, got {hyd_resp:?}");
    }

    // Clean shutdown and verify 0 orphaned mounts + clean SQLite marker + zero leaked FDs!
    daemon.shutdown();
    tokio::time::timeout(Duration::from_secs(10), daemon.wait())
        .await
        .expect("daemon shutdown after FUSE stress timed out");

    let post_mounts = MountTable::from_proc_mountinfo().unwrap();
    let fuse_canonical = fs::canonicalize(&fuse_dir).unwrap_or_else(|_| fuse_dir.clone());
    assert!(
        !post_mounts
            .virtual_fuse_mount_points()
            .iter()
            .any(|mp| *mp == fuse_dir || *mp == fuse_canonical),
        "orphaned FUSE mount left in /proc/self/mountinfo at {}",
        fuse_dir.display()
    );

    let store_after = StateStore::open_in_app_paths(&paths).unwrap();
    let prev = store_after.inspect_previous_daemon_run().unwrap();
    assert!(!prev.unclean_shutdown);
    drop(store_after);

    let db_bytes = sqlite_bundle_bytes(&paths.db_path());
    assert!(
        db_bytes < 8 * 1024 * 1024,
        "SQLite DB+WAL grew unexpectedly large: {db_bytes}B"
    );
    let leaked_fds = list_open_fds_under(tmp.path());
    assert!(
        leaked_fds.is_empty(),
        "open file descriptors leaked inside TempDir after daemon shutdown: {leaked_fds:?}"
    );
    let rss_after = current_rss_kib();
    eprintln!(
        "[STRESS multi-process FUSE + watcher] 6 OS child processes x (16 FUSE reads + dup-write + \
         atomic-save + 7 local watched writes/renames) + live FUSE folder rename: PASS in {:.2}s | \
         sqlite={}KiB, leaked_fds={}, rss_kib={:?}->{:?}",
        wall_start.elapsed().as_secs_f64(),
        db_bytes / 1024,
        leaked_fds.len(),
        rss_before,
        rss_after,
    );
}

/// Regression test verifying live `OnlineOnly` `/dev/fuse` folder rename (`ProjectAlpha -> ProjectBeta`)
/// while child files inside `ProjectAlpha` have:
/// 1) an actively delayed in-flight upload (`uploading_child.txt`),
/// 2) an open writable handle (`live_open.txt`) that continues writing AFTER the folder rename, and
/// 3) an offline-created dirty file (`draft_child.txt`).
/// Proves SQLite `dirty_staging_files` rebinds cleanly, in-flight uploads never unlink live staging
/// files or resurrect ghost inodes under root/`ProjectAlpha`, and all child files converge on Box.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_fuse_folder_rename_with_dirty_and_uploading_child_files() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE dirty-folder-rename stress test: /dev/fuse unavailable");
        return;
    }

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(MockBoxState::new(server.uri())));
    {
        let mut st = state.lock().unwrap();
        st.add_folder("root_online", "OnlineBox", None);
        st.add_folder("proj_alpha", "ProjectAlpha", Some("root_online"));
        st.add_file(
            "proj_alpha",
            "existing_notes.txt",
            b"original-remote-notes".to_vec(),
        );
    }

    let upload_delay = Arc::new(AtomicU64::new(0));
    Mock::given(any())
        .respond_with(DaemonBoxResponder {
            state: Arc::clone(&state),
            upload_delay_ms: Arc::clone(&upload_delay),
        })
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let fuse_dir = tmp.path().join("OnlineBoxRenameMount");
    let _mount_guard = MountCleanupGuard(fuse_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("fuse-rename-dirty-machine").unwrap();
    let mounts =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let online_root = initialize_sync_root(
        &store,
        &mounts,
        "root_online",
        "OnlineBox",
        SyncMode::OnlineOnly,
        &fuse_dir,
        None,
    )
    .unwrap();
    drop(store);

    let mut env = make_test_env(paths.clone(), real_home, "fuse-rename-dirty-machine");
    env.mount_table = mounts.clone();
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.headless_mode = true;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();
    cfg.use_live_mount_table = true;
    cfg.settle_debounce = Duration::from_millis(40);
    cfg.hydration_config = HydrationConfig {
        block_size_bytes: 64 * 1024,
        ..HydrationConfig::default()
    };

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // Wait for FUSE mount to expose `ProjectAlpha/existing_notes.txt`.
    let alpha_dir = fuse_dir.join("ProjectAlpha");
    let beta_dir = fuse_dir.join("ProjectBeta");
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_deadline {
        if alpha_dir.join("existing_notes.txt").is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        alpha_dir.join("existing_notes.txt").is_file(),
        "FUSE mount did not expose ProjectAlpha/existing_notes.txt"
    );

    // Hold uploads for 300ms so `existing_notes.txt` is actively uploading when we rename the folder!
    upload_delay.store(300, Ordering::SeqCst);

    // 1. Open `live_open.txt` and keep its writable fd OPEN across the folder rename!
    let mut live_open_fd = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(alpha_dir.join("live_open.txt"))
        .unwrap();
    live_open_fd.write_all(b"part-before-rename|").unwrap();

    // 2. Create `draft_child.txt` (brand-new file; enters coalesced new-file flush window).
    fs::write(
        alpha_dir.join("draft_child.txt"),
        b"draft-created-before-rename",
    )
    .unwrap();

    // 3. Edit `existing_notes.txt` in a background thread (its close triggers a 300ms Box upload!).
    let notes_path = alpha_dir.join("existing_notes.txt");
    let notes_writer = std::thread::spawn(move || {
        fs::write(&notes_path, b"edited-notes-mid-upload-during-rename").unwrap();
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 4. Rename `ProjectAlpha -> ProjectBeta` right while `existing_notes.txt` is uploading,
    //    `draft_child.txt` is staged, and `live_open.txt` has an open writable handle!
    fs::rename(&alpha_dir, &beta_dir).unwrap();

    // Write the second half into the STILL-OPEN handle (which was opened under `ProjectAlpha`) and close!
    live_open_fd.write_all(b"part-after-rename").unwrap();
    live_open_fd.flush().unwrap();
    drop(live_open_fd);

    notes_writer.join().unwrap();

    // Immediately verify reading all three children under `ProjectBeta` returns exact local edits!
    assert_eq!(
        fs::read(beta_dir.join("existing_notes.txt")).unwrap(),
        b"edited-notes-mid-upload-during-rename"
    );
    assert_eq!(
        fs::read(beta_dir.join("draft_child.txt")).unwrap(),
        b"draft-created-before-rename"
    );
    assert_eq!(
        fs::read(beta_dir.join("live_open.txt")).unwrap(),
        b"part-before-rename|part-after-rename"
    );
    // And verify no ghost `ProjectAlpha` or root-level `existing_notes.txt` was resurrected!
    assert!(!alpha_dir.exists(), "old ProjectAlpha must not reappear");
    assert!(
        !fuse_dir.join("existing_notes.txt").exists(),
        "in-flight upload must NEVER resurrect a ghost inode at root"
    );

    // Allow remaining uploads to finish quickly and verify 100% convergence on Box + SQLite!
    upload_delay.store(0, Ordering::SeqCst);
    let _ = IpcClient::send(
        &sock,
        &IpcRequest::SyncNow {
            root_id: Some(online_root.id),
        },
    )
    .await;

    let conv_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let converged = {
            let st = state.lock().unwrap();
            let remote = st.collect_rel_files("root_online");
            remote
                .get("ProjectBeta/existing_notes.txt")
                .is_some_and(|(_, b)| b == b"edited-notes-mid-upload-during-rename")
                && remote
                    .get("ProjectBeta/draft_child.txt")
                    .is_some_and(|(_, b)| b == b"draft-created-before-rename")
                && remote
                    .get("ProjectBeta/live_open.txt")
                    .is_some_and(|(_, b)| b == b"part-before-rename|part-after-rename")
        };
        if converged {
            break;
        }
        assert!(
            Instant::now() < conv_deadline,
            "renamed folder children did not converge on Box: {:?}",
            state
                .lock()
                .unwrap()
                .collect_rel_files("root_online")
                .keys()
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Verify SQLite has zero stranded dirty rows under `ProjectAlpha/...` or `ProjectBeta/...`.
    let db_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let store_chk = StateStore::open_in_app_paths(&paths).unwrap();
        let remaining = store_chk
            .list_dirty_staging_for_root(online_root.id)
            .unwrap();
        if remaining.is_empty() {
            break;
        }
        assert!(
            Instant::now() < db_deadline,
            "expected 0 stranded dirty staging rows after folder rename convergence, got: {remaining:?}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    daemon.shutdown();
    tokio::time::timeout(Duration::from_secs(10), daemon.wait())
        .await
        .expect("daemon shutdown after FUSE dirty-folder-rename timed out");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_standing_multi_mount_idle_rss_fd_wal_and_api_budgets() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync.AppImage.home");
    let real_home = tmp.path().join("real-home");
    let paths = AppPaths::from_root(state_root.clone());
    paths.ensure_dirs().unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-standing-budgets").unwrap();
    store.set_event_stream_position("cursor-budget-1").unwrap();
    store
        .save_hydration_settings(
            &paths,
            &HydrationSettings {
                cache_dir: paths.default_hydration_cache_dir(),
                max_cache_bytes: 8 * 1024 * 1024,
                idle_evict_secs: 1,
                thumbnailer_guard_bytes: 1024 * 1024,
            },
        )
        .unwrap();

    const MOUNT_COUNT: usize = 6;
    let mut mount_dirs = Vec::with_capacity(MOUNT_COUNT);
    for idx in 0..MOUNT_COUNT {
        let dir = real_home.join(format!("Box/Online_{idx}"));
        fs::create_dir_all(&dir).unwrap();
        initialize_sync_root(
            &store,
            &host_mt,
            &format!("fld_{idx}"),
            &format!("Online_{idx}"),
            SyncMode::OnlineOnly,
            &dir,
            None,
        )
        .unwrap();
        mount_dirs.push(dir);
    }
    drop(store);

    let in_flight_listings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let peak_concurrent_listings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let total_api_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sample_payload = Arc::new(deterministic_bytes(64 * 1024, 0xCAFE_1234));
    let sample_sha1 = sha1_hex(&sample_payload);

    let server = MockServer::start().await;
    let realtime_url = format!("{}/realtime", server.uri());

    struct MultiMountBudgetResponder {
        in_flight: Arc<std::sync::atomic::AtomicUsize>,
        peak: Arc<std::sync::atomic::AtomicUsize>,
        total_calls: Arc<std::sync::atomic::AtomicUsize>,
        payload: Arc<Vec<u8>>,
        sha1: String,
        realtime_url: String,
    }
    impl Respond for MultiMountBudgetResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let p = req.url.path();
            if p == "/realtime" {
                // Realistic Box realtime long-poll endpoint: stays quietly open without returning
                // until a change arrives (cancelled immediately on daemon shutdown).
                return ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(30))
                    .set_body_json(json!({ "message": "reconnect" }));
            }
            self.total_calls.fetch_add(1, Ordering::SeqCst);
            if p == "/2.0/events" {
                if req.method.as_str() == "OPTIONS" {
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "chunk_size": 1,
                        "entries": [{
                            "type": "realtime_server",
                            "url": self.realtime_url,
                            "ttl": "10",
                            "max_retries": "10",
                            "retry_timeout": 610
                        }]
                    }));
                }
                return ResponseTemplate::new(200).set_body_json(json!({
                    "chunk_size": 0,
                    "next_stream_position": "cursor-budget-1",
                    "entries": []
                }));
            }
            if p.starts_with("/2.0/folders/") && p.ends_with("/items") {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(40));
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                let fid = p
                    .trim_start_matches("/2.0/folders/")
                    .trim_end_matches("/items");
                return ResponseTemplate::new(200).set_body_json(json!({
                    "total_count": 1,
                    "entries": [{
                        "type": "file",
                        "id": format!("file_{fid}"),
                        "name": "readme.bin",
                        "size": self.payload.len(),
                        "sha1": self.sha1,
                        "etag": "1",
                        "modified_at": "2026-12-14T12:00:00Z",
                        "content_modified_at": "2026-12-14T12:00:00Z",
                        "parent": { "id": fid, "type": "folder" }
                    }]
                }));
            }
            if p.starts_with("/2.0/files/") && p.ends_with("/content") {
                let total = self.payload.len();
                if let Some(range) = req.headers.get("range").and_then(|v| v.to_str().ok()) {
                    if let Some((s, e)) =
                        range.strip_prefix("bytes=").and_then(|v| v.split_once('-'))
                    {
                        let start: usize = s.parse().unwrap_or(0);
                        let end_incl = e.parse::<usize>().unwrap_or(total - 1).min(total - 1);
                        return ResponseTemplate::new(206)
                            .insert_header("ETag", "\"1\"")
                            .insert_header(
                                "Content-Range",
                                format!("bytes {start}-{end_incl}/{total}"),
                            )
                            .set_body_bytes(self.payload[start..=end_incl].to_vec());
                    }
                }
                return ResponseTemplate::new(200)
                    .insert_header("ETag", "\"1\"")
                    .set_body_bytes((*self.payload).clone());
            }
            ResponseTemplate::new(404)
        }
    }

    Mock::given(any())
        .respond_with(MultiMountBudgetResponder {
            in_flight: Arc::clone(&in_flight_listings),
            peak: Arc::clone(&peak_concurrent_listings),
            total_calls: Arc::clone(&total_api_calls),
            payload: Arc::clone(&sample_payload),
            sha1: sample_sha1,
            realtime_url,
        })
        .mount(&server)
        .await;

    let env = StartupEnvironment {
        app_paths: paths.clone(),
        real_user_home: RealUserHome::from_path(real_home),
        machine_id: "machine-standing-budgets".to_string(),
        mount_table: host_mt,
        current_exec: Some(tmp.path().join("openboxsync")),
        now: Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    };
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.hydration_sweep_interval = Duration::from_millis(300);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.hydration_config = HydrationConfig {
        block_size_bytes: 32 * 1024,
        ..HydrationConfig::default()
    };
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    struct MultiMountCleanupGuard {
        shutdown: tokio::sync::watch::Sender<bool>,
        mount_dirs: Vec<PathBuf>,
    }
    impl Drop for MultiMountCleanupGuard {
        fn drop(&mut self) {
            let _ = self.shutdown.send(true);
            for d in &self.mount_dirs {
                let _ = unmount_fuse_mountpoint(d);
            }
        }
    }
    let _cleanup_guard = MultiMountCleanupGuard {
        shutdown: daemon.shutdown_sender(),
        mount_dirs: mount_dirs.clone(),
    };

    // Wait for all 6 OnlineOnly mounts to be mounted and responsive.
    let mount_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(IpcResponse::Ok(IpcPayload::HydrationStatus(h))) =
            IpcClient::send(&sock, &IpcRequest::GetHydrationStatus).await
        {
            if h.mounted_online_only_roots == MOUNT_COUNT {
                break;
            }
        }
        assert!(
            Instant::now() < mount_deadline,
            "6 OnlineOnly mounts did not come ready"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Read a file through mount #0 and probe `.Trash-1000` across all 6 mounts.
    let read_bytes = tokio::task::spawn_blocking({
        let p = mount_dirs[0].join("readme.bin");
        move || fs::read(p).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(read_bytes, *sample_payload);

    let trash_probe_elapsed = tokio::task::spawn_blocking({
        let dirs = mount_dirs.clone();
        move || {
            let t0 = Instant::now();
            for _ in 0..5 {
                for d in &dirs {
                    assert!(!d.join(".Trash-1000").exists());
                }
            }
            t0.elapsed()
        }
    })
    .await
    .unwrap();
    assert!(
        trash_probe_elapsed < Duration::from_millis(500),
        "30 .Trash negative probes across 6 mounts took {trash_probe_elapsed:?}"
    );

    // Wait for warm root prefetches to settle and idle cache sweep (`idle_evict_secs = 1`) to run.
    let sweep_deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(IpcResponse::Ok(IpcPayload::HydrationStatus(h))) =
            IpcClient::send(&sock, &IpcRequest::GetHydrationStatus).await
        {
            if h.clean_cache_bytes == 0 && h.clean_block_count == 0 {
                break;
            }
        }
        assert!(
            Instant::now() < sweep_deadline,
            "idle hydration cache did not sweep to 0 B within budget"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // 1. Standing warm-prefetch burst cap: never exceed 4 concurrent startup folder listings!
    let peak = peak_concurrent_listings.load(Ordering::SeqCst);
    assert!(
        peak <= 4,
        "warm root prefetch concurrency peaked at {peak}, exceeding standing 4-permit burst budget"
    );

    // 2. Standing idle API call budget: 0 Box API calls during a 1.2s quiet idle window!
    tokio::time::sleep(Duration::from_millis(300)).await;
    let calls_before_idle = total_api_calls.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let calls_after_idle = total_api_calls.load(Ordering::SeqCst);
    assert_eq!(
        calls_after_idle, calls_before_idle,
        "expected 0 idle Box API polling spikes across 6 mounts during quiet idle window"
    );

    // 3. Standing SQLite anti-bloat, FD leak, and RSS budgets:
    let store_chk = StateStore::open_in_app_paths(&paths).unwrap();
    assert_eq!(
        store_chk.count_tracked_items().unwrap(),
        0,
        "unpinned OnlineOnly items must NEVER bloat SQLite tracked_items"
    );
    drop(store_chk);
    let sqlite_bytes = sqlite_bundle_bytes(&paths.db_path());
    assert!(
        sqlite_bytes < 2 * 1024 * 1024,
        "idle OnlineOnly SQLite+WAL bundle grew to {sqlite_bytes} bytes (budget: < 2 MiB)"
    );
    let leaked_fds = list_open_fds_under(&paths.default_hydration_cache_dir());
    assert!(
        leaked_fds.is_empty(),
        "standing FD budget violated: leaked hydration cache FDs: {leaked_fds:?}"
    );
    if let Some(rss_kib) = current_rss_kib() {
        // Test binary hosts wiremock + tokio + 6 mounts; keep generous debug ceiling while catching multi-hundred-MB regressions.
        assert!(
            rss_kib < 512 * 1024,
            "multi-mount test process RSS {rss_kib} KiB exceeded 512 MiB sanity ceiling"
        );
    }

    daemon.shutdown();
    tokio::time::timeout(Duration::from_secs(10), daemon.wait())
        .await
        .expect("daemon shutdown after 6-mount budget test timed out");

    // Verify all 6 mountpoints unmounted cleanly.
    for d in &mount_dirs {
        let _ = unmount_fuse_mountpoint(d);
    }
}

/// Lists `dir` recursively through ordinary path-based reads, returning every file path relative to
/// `base` plus every error met on the way (a partial listing must never look like a success).
#[cfg(target_os = "linux")]
fn walk_files_and_errors(
    base: &Path,
    dir: &Path,
) -> (std::collections::BTreeSet<String>, Vec<String>) {
    let mut files = std::collections::BTreeSet::new();
    let mut errors = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries = match fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(err) => {
                errors.push(format!("read_dir {}: {err}", cur.display()));
                continue;
            }
        };
        for entry in entries {
            let path = match entry {
                Ok(e) => e.path(),
                Err(err) => {
                    errors.push(format!("entry in {}: {err}", cur.display()));
                    continue;
                }
            };
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => stack.push(path),
                Ok(_) => {
                    let rel = path.strip_prefix(base).unwrap().to_string_lossy();
                    if rel != ".noindex" {
                        files.insert(rel.into_owned());
                    }
                }
                Err(err) => errors.push(format!("stat {}: {err}", path.display())),
            }
        }
    }
    (files, errors)
}

#[cfg(target_os = "linux")]
fn assert_complete_walk(
    label: &str,
    expected: &std::collections::BTreeSet<String>,
    got: (std::collections::BTreeSet<String>, Vec<String>),
) {
    let (files, errors) = got;
    let missing: Vec<&String> = expected.difference(&files).take(5).collect();
    let extra: Vec<&String> = files.difference(expected).take(5).collect();
    assert!(
        errors.is_empty() && missing.is_empty() && extra.is_empty(),
        "{label}: saw {} of {} files, {} errors; first missing {missing:?}, extra {extra:?}, errors {:?}",
        files.len(),
        expected.len(),
        errors.len(),
        errors.iter().take(5).collect::<Vec<_>>()
    );
}

/// An online-only folder tree far larger than the in-memory metadata cap must still list completely:
/// 1) a sequential walk, a repeated walk, an fd-relative `find` walk and four concurrent walks each
///    see every remote file without errors, including one folder that alone exceeds the cap;
/// 2) a name that exists on Box is still found (and refuses exclusive creation) after its folder
///    was evicted; and
/// 3) keeping a folder offline covers every file below it, not just the entries still in memory.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_online_only_tree_larger_than_metadata_cap_lists_completely() {
    const METADATA_CAP: usize = 256;
    const WIDE_FILES: usize = 300;
    const PROJECTS: usize = 20;
    const SUBFOLDERS: usize = 8;
    const FILES_PER_SUBFOLDER: usize = 10;

    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping large online-only tree test: /dev/fuse unavailable");
        return;
    }

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(MockBoxState::new(server.uri())));
    let mut expected = std::collections::BTreeSet::new();
    let mut folder_count = 1usize;
    {
        let mut st = state.lock().unwrap();
        st.add_folder("root_online", "OnlineBox", None);
        st.add_folder("wide", "Wide", Some("root_online"));
        folder_count += 1;
        for i in 0..WIDE_FILES {
            let name = format!("wide_{i:04}.txt");
            st.add_file("wide", &name, format!("wide-{i}").into_bytes());
            expected.insert(format!("Wide/{name}"));
        }
        for p in 0..PROJECTS {
            let pid = format!("proj_{p}");
            let pname = format!("Project{p:02}");
            st.add_folder(&pid, &pname, Some("root_online"));
            folder_count += 1;
            for s in 0..SUBFOLDERS {
                let sid = format!("proj_{p}_{s}");
                let sname = format!("run{s}");
                st.add_folder(&sid, &sname, Some(&pid));
                folder_count += 1;
                for f in 0..FILES_PER_SUBFOLDER {
                    let name = format!("result_{f}.csv");
                    st.add_file(&sid, &name, format!("{p}-{s}-{f}").into_bytes());
                    expected.insert(format!("{pname}/{sname}/{name}"));
                }
            }
        }
    }
    let expected = Arc::new(expected);
    assert!(expected.len() > METADATA_CAP * 5);

    Mock::given(any())
        .respond_with(DaemonBoxResponder {
            state: Arc::clone(&state),
            upload_delay_ms: Arc::new(AtomicU64::new(0)),
        })
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let fuse_dir = tmp.path().join("LargeTreeMount");
    let _mount_guard = MountCleanupGuard(fuse_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("fuse-large-tree-machine").unwrap();
    let mounts =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &mounts,
        "root_online",
        "OnlineBox",
        SyncMode::OnlineOnly,
        &fuse_dir,
        None,
    )
    .unwrap();
    drop(store);

    let mut env = make_test_env(paths.clone(), real_home, "fuse-large-tree-machine");
    env.mount_table = mounts.clone();
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.headless_mode = true;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();
    cfg.use_live_mount_table = true;
    cfg.mount_config = OnlineOnlyMountConfig {
        max_metadata_entries: METADATA_CAP,
        dir_cache_ttl: Duration::from_secs(600),
        ..OnlineOnlyMountConfig::default()
    };
    let daemon = start_daemon(cfg).await.unwrap();

    let walk = |label: &'static str| {
        let (dir, expected) = (fuse_dir.clone(), Arc::clone(&expected));
        tokio::task::spawn_blocking(move || {
            assert_complete_walk(label, &expected, walk_files_and_errors(&dir, &dir));
        })
    };

    // 1a. Sequential and repeated walks.
    walk("first walk").await.unwrap();
    let listing_calls = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().ends_with("/items"))
        .count();
    eprintln!("first walk: {listing_calls} folder listings for {folder_count} folders");
    assert!(
        listing_calls <= folder_count * 2,
        "a walk larger than the cap must not re-list folders in a storm: {listing_calls} listings for {folder_count} folders"
    );
    walk("second walk").await.unwrap();

    // 1b. `find` walks through directory descriptors rather than full paths.
    let find_dir = fuse_dir.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new("find")
            .arg(&find_dir)
            .args(["-type", "f", "-size", "+0", "-printf", "%P\\n"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let find_files = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    let find_errors = String::from_utf8_lossy(&out.stderr)
        .lines()
        .map(str::to_string)
        .collect();
    assert_complete_walk("find", &expected, (find_files, find_errors));

    // 1c. Concurrent walks compete for the same small cache.
    let walks: Vec<_> = (0..4).map(|_| walk("concurrent walk")).collect();
    for w in walks {
        w.await.unwrap();
    }

    // 2. Existing names stay visible, readable and protected from exclusive creation.
    let (dir, names) = (fuse_dir.clone(), Arc::clone(&expected));
    tokio::task::spawn_blocking(move || {
        for rel in names.iter().step_by(37) {
            let path = dir.join(rel);
            assert!(
                path.is_file(),
                "{rel} exists on Box but was reported missing"
            );
            let err = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .expect_err("exclusive create must fail for a name that exists on Box");
            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{rel}");
        }
    })
    .await
    .unwrap();

    // 3. Keeping folders offline covers every file below them.
    let resp = IpcClient::send(&daemon.socket_path, &IpcRequest::SyncNow { root_id: None }).await;
    assert!(resp.is_ok());
    for (folder, count) in [
        ("Project03", SUBFOLDERS * FILES_PER_SUBFOLDER),
        ("Wide", WIDE_FILES),
    ] {
        let dir = fuse_dir.join(folder);
        tokio::task::spawn_blocking(move || {
            let c_path = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
            let c_name = std::ffi::CString::new(XATTR_OPENBOXSYNC_PIN).unwrap();
            let rc = unsafe {
                libc::lsetxattr(c_path.as_ptr(), c_name.as_ptr(), b"1".as_ptr().cast(), 1, 0)
            };
            assert_eq!(rc, 0, "pin failed: {}", std::io::Error::last_os_error());
        })
        .await
        .unwrap();
        let prefix = format!("{folder}/");
        let pinned = StateStore::open_in_app_paths(&paths)
            .unwrap()
            .list_pinned_items_for_root(root.id)
            .unwrap()
            .into_iter()
            .filter(|p| p.rel_path.starts_with(&prefix) && p.rel_path.contains('.'))
            .count();
        assert_eq!(pinned, count, "files kept offline under {folder}");
    }

    daemon.shutdown();
    tokio::time::timeout(Duration::from_secs(10), daemon.wait())
        .await
        .expect("daemon shutdown after large online-only tree test timed out");
}

/// High-fan-out single-directory FUSE stress test: 25,000 files in ONE flat folder mounted with
/// a `MetadataTable` cap 12x smaller than the folder (`2,048`), exercising real marker-paginated
/// Box listings (25 pages of 1,000), kernel `FUSE_READDIRPLUS` pagination, LRU eviction under cap,
/// random-access `LOOKUP`/`GETATTR` on evicted entries, and distributed unlinks across start,
/// middle, and end of the flat folder.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stress_25k_flat_folder_fuse_readdirplus_eviction_and_unlink() {
    use std::collections::HashSet;

    const FILE_COUNT: usize = 25_000;
    const METADATA_CAP: usize = 2_048;
    const BOX_PAGE_LIMIT: usize = 1_000;

    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping 25K flat-folder FUSE stress test: /dev/fuse unavailable");
        return;
    }

    struct Flat25kState {
        server_uri: String,
        preencoded_items: Vec<String>,
        deleted_ids: HashSet<String>,
        flat_items_calls: usize,
    }

    struct Flat25kResponder {
        state: Arc<Mutex<Flat25kState>>,
    }

    impl Respond for Flat25kResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let method = req.method.as_str();
            let path = req.url.path();

            if method == "GET" && path == "/2.0/users/me" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "id": "u-flat25k",
                    "name": "Flat25K User",
                    "login": "flat25k@example.test",
                    "space_amount": 100_000_000_000u64,
                    "space_used": 1_000_000u64,
                    "max_upload_size": 5_000_000_000u64
                }));
            }
            if method == "OPTIONS" && path == "/2.0/events" {
                let uri = self.state.lock().unwrap().server_uri.clone();
                return ResponseTemplate::new(200).set_body_json(json!({
                    "entries": [{ "url": format!("{uri}/realtime") }]
                }));
            }
            if method == "GET" && path == "/realtime" {
                return ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(30))
                    .set_body_json(json!({ "message": "reconnect" }));
            }
            if method == "GET" && path == "/2.0/events" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "chunk_size": 0,
                    "next_stream_position": "25000",
                    "entries": []
                }));
            }
            if method == "GET" && path == "/2.0/folders/root_25k/items" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "total_count": 1,
                    "limit": BOX_PAGE_LIMIT,
                    "entries": [{
                        "id": "flat_25k",
                        "type": "folder",
                        "name": "Flat25K",
                        "etag": "1",
                        "parent": { "id": "root_25k", "type": "folder" },
                        "item_status": "active",
                        "modified_at": "2026-12-06T12:00:00Z"
                    }]
                }));
            }
            if method == "GET" && path == "/2.0/folders/flat_25k/items" {
                let mut start = 0usize;
                let mut limit = BOX_PAGE_LIMIT;
                for (k, v) in req.url.query_pairs() {
                    if k == "marker" || k == "offset" {
                        if let Ok(parsed) = v.parse::<usize>() {
                            start = parsed;
                        }
                    } else if k == "limit" {
                        if let Ok(parsed) = v.parse::<usize>() {
                            limit = parsed.clamp(1, BOX_PAGE_LIMIT);
                        }
                    }
                }
                let (body, count_written) = {
                    let mut st = self.state.lock().unwrap();
                    st.flat_items_calls += 1;
                    let mut json_buf = String::with_capacity(limit * 240 + 96);
                    json_buf.push_str("{\"limit\":");
                    json_buf.push_str(&limit.to_string());
                    json_buf.push_str(",\"entries\":[");
                    let mut written = 0usize;
                    let mut cursor = start;
                    while cursor < FILE_COUNT && written < limit {
                        let id = format!("f25k_{cursor:05}");
                        if !st.deleted_ids.contains(&id) {
                            if written > 0 {
                                json_buf.push(',');
                            }
                            json_buf.push_str(&st.preencoded_items[cursor]);
                            written += 1;
                        }
                        cursor += 1;
                    }
                    json_buf.push(']');
                    if cursor < FILE_COUNT {
                        json_buf.push_str(",\"next_marker\":\"");
                        json_buf.push_str(&cursor.to_string());
                        json_buf.push('"');
                    }
                    json_buf.push('}');
                    (json_buf, written)
                };
                let _ = count_written;
                return ResponseTemplate::new(200).set_body_raw(body, "application/json");
            }
            if method == "GET" && path == "/2.0/folders/root_25k" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "id": "root_25k",
                    "type": "folder",
                    "name": "Online25K",
                    "etag": "1",
                    "item_status": "active",
                    "modified_at": "2026-12-06T12:00:00Z"
                }));
            }
            if method == "GET" && path == "/2.0/folders/flat_25k" {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "id": "flat_25k",
                    "type": "folder",
                    "name": "Flat25K",
                    "etag": "1",
                    "parent": { "id": "root_25k", "type": "folder" },
                    "item_status": "active",
                    "modified_at": "2026-12-06T12:00:00Z"
                }));
            }
            if method == "DELETE" && path.starts_with("/2.0/files/") {
                let file_id = path.trim_start_matches("/2.0/files/");
                let mut st = self.state.lock().unwrap();
                if st.deleted_ids.insert(file_id.to_string()) {
                    return ResponseTemplate::new(204);
                }
                return ResponseTemplate::new(404);
            }
            ResponseTemplate::new(404)
        }
    }

    let t_start = Instant::now();
    let server = MockServer::start().await;
    let preencoded_items: Vec<String> = (0..FILE_COUNT)
        .map(|cursor| {
            format!(
                "{{\"id\":\"f25k_{cursor:05}\",\"type\":\"file\",\"name\":\"item_{cursor:05}.txt\",\"size\":{},\"sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\",\"etag\":\"1\",\"parent\":{{\"id\":\"flat_25k\",\"type\":\"folder\"}},\"item_status\":\"active\",\"modified_at\":\"2026-12-06T12:00:00Z\",\"content_modified_at\":\"2026-12-06T12:00:00Z\"}}",
                100 + (cursor % 900)
            )
        })
        .collect();
    let state = Arc::new(Mutex::new(Flat25kState {
        server_uri: server.uri(),
        preencoded_items,
        deleted_ids: HashSet::new(),
        flat_items_calls: 0,
    }));
    Mock::given(any())
        .respond_with(Flat25kResponder {
            state: Arc::clone(&state),
        })
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let fuse_dir = tmp.path().join("Flat25KMount");
    let _mount_guard = MountCleanupGuard(fuse_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("fuse-flat25k-machine").unwrap();
    let mounts =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let _root = initialize_sync_root(
        &store,
        &mounts,
        "root_25k",
        "Online25K",
        SyncMode::OnlineOnly,
        &fuse_dir,
        None,
    )
    .unwrap();
    drop(store);

    let mut env = make_test_env(paths.clone(), real_home, "fuse-flat25k-machine");
    env.mount_table = mounts.clone();
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.headless_mode = true;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();
    cfg.use_live_mount_table = true;
    cfg.mount_config = OnlineOnlyMountConfig {
        max_metadata_entries: METADATA_CAP,
        dir_cache_ttl: Duration::from_secs(600),
        ..OnlineOnlyMountConfig::default()
    };
    let daemon = start_daemon(cfg).await.unwrap();
    let flat_dir = fuse_dir.join("Flat25K");

    let read_flat_dir_names = |dir: PathBuf| {
        tokio::task::spawn_blocking(move || -> (Vec<String>, Vec<String>) {
            let mut names = Vec::with_capacity(FILE_COUNT);
            let mut errs = Vec::new();
            let rd = fs::read_dir(&dir).expect("read_dir on 25K flat folder");
            for entry in rd {
                match entry {
                    Ok(e) => names.push(e.file_name().to_string_lossy().into_owned()),
                    Err(err) => errs.push(err.to_string()),
                }
            }
            (names, errs)
        })
    };

    // 1. First full READDIRPLUS pagination pass over all 25,000 files in ONE flat folder.
    let (names_pass1, errs_pass1) = read_flat_dir_names(flat_dir.clone()).await.unwrap();
    assert!(
        errs_pass1.is_empty(),
        "unexpected read_dir errors on 25K flat folder: {errs_pass1:?}"
    );
    assert_eq!(
        names_pass1.len(),
        FILE_COUNT,
        "first pass must paginate all 25,000 entries without skips or duplicates"
    );
    let unique_pass1: HashSet<String> = names_pass1.into_iter().collect();
    assert_eq!(
        unique_pass1.len(),
        FILE_COUNT,
        "first pass contained duplicate filenames"
    );
    assert!(unique_pass1.contains("item_00000.txt"));
    assert!(unique_pass1.contains("item_12500.txt"));
    assert!(unique_pass1.contains("item_24999.txt"));

    // 2. Second full pass verifies repeated pagination stays exact under the 2,048 metadata cap.
    let (names_pass2, errs_pass2) = read_flat_dir_names(flat_dir.clone()).await.unwrap();
    assert!(errs_pass2.is_empty());
    assert_eq!(names_pass2.len(), FILE_COUNT);
    let unique_pass2: HashSet<String> = names_pass2.into_iter().collect();
    assert_eq!(unique_pass2, unique_pass1);

    // 3. Random-access LOOKUP/GETATTR across evicted early entries, middle entries, and tail entries,
    //    plus exclusive-create protection on an evicted existing file.
    let flat_probe = flat_dir.clone();
    tokio::task::spawn_blocking(move || {
        for idx in [0usize, 12_500, 24_999] {
            let path = flat_probe.join(format!("item_{idx:05}.txt"));
            let meta = fs::metadata(&path)
                .unwrap_or_else(|e| panic!("metadata failed for item_{idx:05}.txt: {e}"));
            assert_eq!(meta.len(), (100 + (idx % 900)) as u64);
        }
        let err = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(flat_probe.join("item_00000.txt"))
            .expect_err("O_EXCL create must fail on evicted existing file");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    })
    .await
    .unwrap();

    // 4. Unlink files spanning start (evicted), middle, and end (resident) of the 25K folder.
    let delete_indices: Vec<usize> = vec![0, 1, 12_500, 12_501, 24_998, 24_999];
    let delete_names: HashSet<String> = delete_indices
        .iter()
        .map(|i| format!("item_{i:05}.txt"))
        .collect();
    let flat_del = flat_dir.clone();
    let delete_indices_c = delete_indices.clone();
    tokio::task::spawn_blocking(move || {
        for idx in delete_indices_c {
            let p = flat_del.join(format!("item_{idx:05}.txt"));
            fs::remove_file(&p)
                .unwrap_or_else(|e| panic!("unlink failed for item_{idx:05}.txt: {e}"));
            let err =
                fs::metadata(&p).expect_err("unlinked file must immediately return ENOENT on stat");
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        }
    })
    .await
    .unwrap();

    // Confirm mock Box received every exact deletion.
    {
        let st = state.lock().unwrap();
        assert_eq!(st.deleted_ids.len(), delete_indices.len());
        for idx in &delete_indices {
            assert!(
                st.deleted_ids.contains(&format!("f25k_{idx:05}")),
                "missing remote DELETE for f25k_{idx:05}"
            );
        }
    }

    // 5. Final full pagination pass after unlinks: exact 24,940 remaining entries, zero deleted.
    let (names_after, errs_after) = read_flat_dir_names(flat_dir.clone()).await.unwrap();
    assert!(errs_after.is_empty());
    assert_eq!(names_after.len(), FILE_COUNT - delete_indices.len());
    let unique_after: HashSet<String> = names_after.into_iter().collect();
    assert_eq!(unique_after.len(), FILE_COUNT - delete_indices.len());
    for del_name in &delete_names {
        assert!(
            !unique_after.contains(del_name),
            "unlinked entry {del_name} must not reappear in READDIRPLUS"
        );
    }

    let elapsed = t_start.elapsed();
    eprintln!(
        "25K flat-folder FUSE stress (2x 25K READDIRPLUS + evicted lookups + {} unlinks + final walk) finished in {:?}",
        delete_indices.len(),
        elapsed
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "25K flat-folder FUSE stress exceeded latency ceiling: {elapsed:?}"
    );

    daemon.shutdown();
    tokio::time::timeout(Duration::from_secs(10), daemon.wait())
        .await
        .expect("daemon shutdown after 25K flat-folder stress test timed out");
}
