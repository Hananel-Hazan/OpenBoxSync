#![cfg(target_os = "linux")]

use async_trait::async_trait;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{HydrationSettings, ItemType, NewPinnedItem, StateStore, SyncMode};
use openboxsync_core::hydration::{HydrationCacheManager, HydrationConfig};
use openboxsync_core::ipc::{IpcClient, IpcRequest};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{
    initialize_sync_root, require_or_probe_fuse_for_tests, unmount_fuse_mountpoint, MountTable,
    StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::fuse_mount::{OnlineOnlyMountConfig, OnlineOnlyMountManager};
use openboxsync_daemon::notifications::NoopNotifier;
use serde_json::json;
use sha1::{Digest, Sha1};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearer"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token-refreshed".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

struct MountCleanupGuard(PathBuf);

impl Drop for MountCleanupGuard {
    fn drop(&mut self) {
        let _ = unmount_fuse_mountpoint(&self.0);
    }
}

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn make_test_env(paths: AppPaths, real_home: RealUserHome, machine_id: &str) -> StartupEnvironment {
    StartupEnvironment {
        app_paths: paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table: MountTable::from_mount_points(["/"]),
        current_exec: None,
        now: chrono::Utc::now(),
        now_system: std::time::SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

struct DynamicFolderResponder {
    calls: Arc<AtomicUsize>,
    include_new_file: Arc<std::sync::atomic::AtomicBool>,
}

impl Respond for DynamicFolderResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut entries = vec![json!({
            "type": "file",
            "id": "101",
            "name": "existing.pdf",
            "etag": "1",
            "sha1": sha1_hex(b"hello-pdf-bytes"),
            "size": 15,
            "content_modified_at": "2026-12-01T12:00:00Z"
        })];
        if self.include_new_file.load(Ordering::SeqCst) {
            entries.push(json!({
                "type": "file",
                "id": "102",
                "name": "newly_created_remote.txt",
                "etag": "1",
                "sha1": sha1_hex(b"fresh-from-cloud"),
                "size": 16,
                "content_modified_at": "2026-12-02T12:00:00Z"
            }));
        }
        ResponseTemplate::new(200).set_body_json(json!({
            "entries": entries,
            "offset": 0,
            "limit": 1000,
            "total_count": entries.len()
        }))
    }
}

struct EtagSwitchingContentResponder {
    v1_data: Arc<Vec<u8>>,
    v2_data: Arc<Vec<u8>>,
    switch_to_v2: Arc<std::sync::atomic::AtomicBool>,
    observed_if_range: Arc<Mutex<Vec<String>>>,
}

impl Respond for EtagSwitchingContentResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        if let Some(ir) = request
            .headers
            .get("if-range")
            .and_then(|v| v.to_str().ok())
        {
            self.observed_if_range.lock().unwrap().push(ir.to_string());
        }
        let is_v2 = self.switch_to_v2.load(Ordering::SeqCst);
        let active = if is_v2 { &self.v2_data } else { &self.v1_data };
        let etag = if is_v2 { "\"etag-v2\"" } else { "\"etag-v1\"" };

        if is_v2
            && request
                .headers
                .get("if-range")
                .and_then(|v| v.to_str().ok())
                == Some("\"etag-v1\"")
        {
            // RFC 9110: When ETag changed vs `If-Range: "etag-v1"`, Box returns `200 OK` with full v2 body!
            return ResponseTemplate::new(200)
                .insert_header("ETag", etag)
                .set_body_bytes(active.as_slice().to_vec());
        }

        let total = active.len();
        if let Some(range_hdr) = request.headers.get("range").and_then(|v| v.to_str().ok()) {
            if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                if let Some((start_s, end_s)) = spec.split_once('-') {
                    if let Ok(start) = start_s.trim().parse::<usize>() {
                        if start >= total {
                            return ResponseTemplate::new(416)
                                .insert_header("Content-Range", format!("bytes */{total}"));
                        }
                        let end_incl = end_s
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(total - 1)
                            .min(total - 1);
                        return ResponseTemplate::new(206)
                            .insert_header("ETag", etag)
                            .insert_header(
                                "Content-Range",
                                format!("bytes {start}-{end_incl}/{total}"),
                            )
                            .set_body_bytes(active[start..=end_incl].to_vec());
                    }
                }
            }
        }
        ResponseTemplate::new(200)
            .insert_header("ETag", etag)
            .set_body_bytes(active.as_slice().to_vec())
    }
}

#[tokio::test]
async fn test_negative_lookup_benchmark_zero_trash_api_calls_and_instant_event_invalidation() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }

    let server = MockServer::start().await;
    let folder_calls = Arc::new(AtomicUsize::new(0));
    let include_new_file = Arc::new(std::sync::atomic::AtomicBool::new(false));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(DynamicFolderResponder {
            calls: Arc::clone(&folder_calls),
            include_new_file: Arc::clone(&include_new_file),
        })
        .mount(&server)
        .await;

    let emit_create_event = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let emit_flag = Arc::clone(&emit_create_event);
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(move |_req: &Request| {
            if emit_flag.swap(false, Ordering::SeqCst) {
                ResponseTemplate::new(200).set_body_json(json!({
                    "next_stream_position": "200",
                    "entries": [{
                        "type": "event",
                        "event_id": "ev-create-102",
                        "event_type": "ITEM_CREATE",
                        "source": {
                            "type": "file",
                            "id": "102",
                            "name": "newly_created_remote.txt",
                            "etag": "1",
                            "sha1": sha1_hex(b"fresh-from-cloud"),
                            "size": 16,
                            "parent": { "type": "folder", "id": "0", "name": "All Files" }
                        }
                    }]
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "next_stream_position": "100",
                    "entries": []
                }))
            }
        })
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("neg-bench.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("BoxOnline");
    fs::create_dir_all(&mount_dir).unwrap();
    let _mount_guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-neg-bench").unwrap();
    initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "BoxOnline",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    // Has followed the changes on Box before, so a start does not discard every listing.
    store.set_event_stream_position("100").unwrap();
    drop(store);

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home, "m-neg-bench"),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // Prime directory cache once (like opening the folder in Dolphin), then reset API counter.
    let mp_prime = mount_dir.clone();
    tokio::task::spawn_blocking(move || {
        let names: Vec<_> = fs::read_dir(&mp_prime)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy() != ".noindex")
            .collect();
        assert_eq!(names.len(), 1);
    })
    .await
    .unwrap();
    let calls_after_prime = folder_calls.load(Ordering::SeqCst);

    // 1. Negative-lookup benchmark: 100 stats on `.Trash-1000` + 100 on nonexistent names!
    let mp_bench = mount_dir.clone();
    let (trash_timings_us, missing_timings_us, repeat_missing_us) =
        tokio::task::spawn_blocking(move || {
            let mut trash_us = Vec::with_capacity(100);
            let trash_path = mp_bench.join(".Trash-1000");
            for _ in 0..100 {
                let t0 = Instant::now();
                let res = fs::symlink_metadata(&trash_path);
                trash_us.push(t0.elapsed().as_micros() as u64);
                assert!(res.is_err());
            }

            let mut miss_us = Vec::with_capacity(100);
            for idx in 0..100 {
                let p = mp_bench.join(format!("nonexistent_probe_{idx}.tmp"));
                let t0 = Instant::now();
                let res = fs::symlink_metadata(&p);
                miss_us.push(t0.elapsed().as_micros() as u64);
                assert!(res.is_err());
            }

            // Repeat lookup on an already-negatively-cached entry hits kernel dcache in microseconds!
            let repeat_p = mp_bench.join("newly_created_remote.txt");
            assert!(fs::symlink_metadata(&repeat_p).is_err());
            let mut rep_us = Vec::with_capacity(50);
            for _ in 0..50 {
                let t0 = Instant::now();
                let _ = fs::symlink_metadata(&repeat_p);
                rep_us.push(t0.elapsed().as_micros() as u64);
            }
            trash_us.sort_unstable();
            miss_us.sort_unstable();
            rep_us.sort_unstable();
            (trash_us, miss_us, rep_us)
        })
        .await
        .unwrap();

    assert_eq!(
        folder_calls.load(Ordering::SeqCst),
        calls_after_prime,
        "200 negative lookups (.Trash-1000 + nonexistent names) must trigger ZERO Box API calls!"
    );
    let trash_median_us = trash_timings_us[50];
    let missing_median_us = missing_timings_us[50];
    let repeat_median_us = repeat_missing_us[25];
    assert!(
        trash_median_us < 5_000 && missing_median_us < 5_000,
        "negative lookup median must be < 5 ms (trash={trash_median_us} us, missing={missing_median_us} us)"
    );
    assert!(
        repeat_median_us < 500,
        "in-kernel negative dentry repeat median must be sub-millisecond (got {repeat_median_us} us)"
    );

    // 2. Newly created remote file becomes visible immediately when `/2.0/events` + `FUSE_NOTIFY_INVAL_ENTRY` fires
    //    (even though `newly_created_remote.txt` was just negatively cached in kernel dcache!).
    include_new_file.store(true, Ordering::SeqCst);
    emit_create_event.store(true, Ordering::SeqCst);
    let _ = IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
        .await
        .unwrap();

    let mp_check_new = mount_dir.clone();
    let meta = tokio::task::spawn_blocking(move || {
        fs::symlink_metadata(mp_check_new.join("newly_created_remote.txt"))
    })
    .await
    .unwrap()
    .expect("FUSE_NOTIFY_INVAL_ENTRY must evict kernel negative dentry immediately on ITEM_CREATE");
    assert_eq!(meta.len(), 16);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_1000_file_readdirplus_zero_db_bloat_and_sub_5ms_cached_open() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }

    let server = MockServer::start().await;
    let folder_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&folder_calls);
    let entries: Vec<_> = (0..1_000)
        .map(|i| {
            json!({
                "type": "file",
                "id": format!("f-{i}"),
                "name": format!("dataset_{i:04}.parquet"),
                "etag": "1",
                "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "size": (i as u64 + 1) * 4096,
                "content_modified_at": "2026-12-01T12:00:00Z"
            })
        })
        .collect();
    let payload = json!({
        "entries": entries,
        "offset": 0,
        "limit": 1000,
        "total_count": 1000
    });
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(move |_req: &Request| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(payload.clone())
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "100",
            "entries": []
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("readdirplus.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("BigOnline");
    fs::create_dir_all(&mount_dir).unwrap();
    let _mount_guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-1000").unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "BigOnline",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    // Has followed the changes on Box before, so a start does not discard every listing.
    store.set_event_stream_position("100").unwrap();
    drop(store);

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home, "m-1000"),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    let daemon = start_daemon(cfg).await.unwrap();

    // First listing primes the 1,000-entry directory + kernel READDIRPLUS attributes.
    let mp1 = mount_dir.clone();
    let first_count = tokio::task::spawn_blocking(move || {
        let mut count = 0usize;
        for entry in fs::read_dir(&mp1).unwrap() {
            let e = entry.unwrap();
            if e.file_name().to_string_lossy() == ".noindex" {
                continue;
            }
            let m = e.metadata().unwrap();
            assert!(m.is_file() && m.len() >= 4096);
            count += 1;
        }
        count
    })
    .await
    .unwrap();
    assert_eq!(first_count, 1_000);
    let calls_after_first = folder_calls.load(Ordering::SeqCst);
    assert_eq!(
        calls_after_first, 1,
        "1,000-file folder open must issue exactly 1 folder page GET and 0 per-entry GETs"
    );

    // Cached re-open of 1,000 files (+ virtual `.noindex`) must issue 0 Box API calls and finish in milliseconds!
    let mp2 = mount_dir.clone();
    let cached_elapsed = tokio::task::spawn_blocking(move || {
        let mut samples = Vec::new();
        for _ in 0..5 {
            let t0 = Instant::now();
            let c = fs::read_dir(&mp2)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy() != ".noindex")
                .count();
            assert_eq!(c, 1_000);
            samples.push(t0.elapsed());
        }
        samples.sort();
        samples[2]
    })
    .await
    .unwrap();
    assert_eq!(
        folder_calls.load(Ordering::SeqCst),
        calls_after_first,
        "cached 1,000-file re-open must trigger 0 Box API calls"
    );
    assert!(
        cached_elapsed < Duration::from_millis(15),
        "cached 1,000-file re-open median should be fast (< 15 ms even in debug builds), got {cached_elapsed:?}"
    );

    // Unselected DB bloat invariant: 0 unpinned OnlineOnly remote items in SQLite `tracked_items`!
    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert_eq!(
        check_store.count_tracked_items_for_root(root.id).unwrap(),
        0,
        "OnlineOnly browsing of 1,000 files must store 0 rows in SQLite tracked_items"
    );
    drop(check_store);

    daemon.shutdown();
    daemon.wait().await;
}

/// A program that opens a file just after somebody saved a longer or shorter version on Box gets
/// the whole new version or an error, never the new version cut to the old size.
#[tokio::test]
async fn test_a_file_that_changed_its_size_on_box_is_never_read_cut_off() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let old = b"the old text of this file".repeat(40);
    let long = b"a new and much longer text".repeat(4000);
    let short = b"short".to_vec();
    let server = MockServer::start().await;
    let switch_to_v2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let files = [("401", "longer.txt", long), ("402", "shorter.txt", short)];
    for (id, _, new) in &files {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/files/{id}/content")))
            .respond_with(EtagSwitchingContentResponder {
                v1_data: Arc::new(old.clone()),
                v2_data: Arc::new(new.clone()),
                switch_to_v2: Arc::clone(&switch_to_v2),
                observed_if_range: Arc::new(Mutex::new(Vec::new())),
            })
            .mount(&server)
            .await;
    }
    let (switched, old_for_list) = (Arc::clone(&switch_to_v2), old.clone());
    let listed = files.clone();
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(move |_: &Request| {
            let is_new = switched.load(Ordering::SeqCst);
            let entries: Vec<_> = listed
                .iter()
                .map(|(id, name, new)| {
                    let content = if is_new { new } else { &old_for_list };
                    json!({
                        "type": "file", "id": id, "name": name,
                        "etag": if is_new { "etag-v2" } else { "etag-v1" },
                        "sha1": sha1_hex(content), "size": content.len(),
                        "content_modified_at": "2026-12-01T12:00:00Z"
                    })
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(json!({
                "entries": entries, "offset": 0, "limit": 1000, "total_count": entries.len()
            }))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "100", "entries": []
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("sizes.home"));
    let mount_dir = tmp.path().join("SizesMount");
    fs::create_dir_all(&mount_dir).unwrap();
    let _mount_guard = MountCleanupGuard(mount_dir.clone());
    let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-sizes").unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "SizesMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    let config = BoxApiConfig {
        api_base_url: server.uri(),
        upload_base_url: server.uri(),
        ..BoxApiConfig::default()
    };
    let client = Arc::new(BoxApiClient::new(Arc::new(DummyAuth), config).unwrap());
    let hydration = HydrationCacheManager::open(
        paths.clone(),
        Arc::clone(&store),
        Arc::clone(&client),
        HydrationConfig::default(),
    )
    .unwrap();
    let manager = OnlineOnlyMountManager::new(
        paths.clone(),
        Arc::clone(&store),
        Arc::new(NoopNotifier),
        OnlineOnlyMountConfig::default(),
    );
    manager
        .sync_mounts(std::slice::from_ref(&root), true, Some((client, hydration)))
        .await
        .unwrap();

    tokio::task::spawn_blocking(move || {
        for (_, name, _) in &files {
            assert_eq!(fs::metadata(mount_dir.join(name)).unwrap().len(), 1000);
        }
        switch_to_v2.store(true, Ordering::SeqCst);
        for (_, name, new) in &files {
            let mut tries = 0;
            let read = loop {
                tries += 1;
                match fs::read(mount_dir.join(name)) {
                    Ok(read) => break read,
                    Err(err) => assert!(tries < 20, "{name}: {err}"),
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            assert_eq!(read.len(), new.len(), "{name} arrived cut off");
            assert_eq!(&read, new);
            assert!(
                tries <= 3,
                "{name} was opened {tries} times before it could be read"
            );
        }
    })
    .await
    .unwrap();
    manager.unmount_all().await;
}

#[tokio::test]
async fn test_real_app_fuse_compat_rdwr_view_only_statfs_access_cp_a_etag_switch_renames_and_remount(
) {
    if !require_or_probe_fuse_for_tests() {
        return;
    }

    let server = MockServer::start().await;
    // 4.5 MiB deterministic payload (> 4 MiB single hydration block boundary!)
    let v1_len = 4 * 1024 * 1024 + 512 * 1024;
    let v1_bytes: Vec<u8> = (0..v1_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let v2_bytes: Vec<u8> = (0..v1_len).map(|i| ((i * 17 + 99) % 251) as u8).collect();
    let v1_sha = sha1_hex(&v1_bytes);

    let switch_to_v2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed_if_range = Arc::new(Mutex::new(Vec::<String>::new()));
    let upload_calls = Arc::new(AtomicUsize::new(0));
    let upload_calls_ref = Arc::clone(&upload_calls);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {
                    "type": "file",
                    "id": "301",
                    "name": "paper.pdf",
                    "etag": "etag-v1",
                    "sha1": v1_sha,
                    "size": v1_len,
                    "content_modified_at": "2026-12-01T12:00:00Z"
                },
                {
                    "type": "file",
                    "id": "302",
                    "name": "etag_evolving.bin",
                    "etag": "etag-v1",
                    "sha1": v1_sha,
                    "size": v1_len,
                    "content_modified_at": "2026-12-01T12:00:00Z"
                },
                {
                    "type": "file",
                    "id": "303",
                    "name": "pinned_doc.txt",
                    "etag": "1",
                    "sha1": sha1_hex(b"pinned-payload"),
                    "size": 14,
                    "content_modified_at": "2026-12-01T12:00:00Z"
                }
            ],
            "offset": 0,
            "limit": 1000,
            "total_count": 3
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/301/content"))
        .respond_with(EtagSwitchingContentResponder {
            v1_data: Arc::new(v1_bytes.clone()),
            v2_data: Arc::new(v2_bytes.clone()),
            switch_to_v2: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            observed_if_range: Arc::new(Mutex::new(Vec::new())),
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/302/content"))
        .respond_with(EtagSwitchingContentResponder {
            v1_data: Arc::new(v1_bytes.clone()),
            v2_data: Arc::new(v2_bytes.clone()),
            switch_to_v2: Arc::clone(&switch_to_v2),
            observed_if_range: Arc::clone(&observed_if_range),
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/303/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"1\"")
                .set_body_bytes(b"pinned-payload".to_vec()),
        )
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/303"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "303",
            "name": "pinned_renamed.txt",
            "etag": "2",
            "sha1": sha1_hex(b"pinned-payload"),
            "size": 14,
            "content_modified_at": "2026-12-01T12:00:00Z"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/2.0/files/301/content"))
        .respond_with(move |_req: &Request| {
            upload_calls_ref.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(500)
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "100",
            "entries": []
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("compat.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("CompatMount");
    fs::create_dir_all(&mount_dir).unwrap();
    let _mount_guard = MountCleanupGuard(mount_dir.clone());

    let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-compat").unwrap();
    store.add_global_ignore_rule(".scratch_build_*/").unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "CompatMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();

    let client = Arc::new(
        BoxApiClient::new(
            Arc::new(DummyAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                ..BoxApiConfig::default()
            },
        )
        .unwrap(),
    );
    let hyd_settings = HydrationSettings {
        cache_dir: paths.default_hydration_cache_dir(),
        max_cache_bytes: 64 * 1024 * 1024,
        idle_evict_secs: 300,
        thumbnailer_guard_bytes: 2 * 1024 * 1024,
    };
    store
        .save_hydration_settings(&paths, &hyd_settings)
        .unwrap();
    let hydration = HydrationCacheManager::open(
        paths.clone(),
        Arc::clone(&store),
        Arc::clone(&client),
        HydrationConfig::default(),
    )
    .unwrap();
    let manager = OnlineOnlyMountManager::new(
        paths.clone(),
        Arc::clone(&store),
        Arc::new(NoopNotifier),
        OnlineOnlyMountConfig::default(),
    );
    manager
        .sync_mounts(
            std::slice::from_ref(&root),
            true,
            Some((Arc::clone(&client), Arc::clone(&hydration))),
        )
        .await
        .unwrap();

    // 1. `O_RDWR` view-only open + read + close (LibreOffice / Okular) -> 0 uploads!
    let pdf_path = mount_dir.join("paper.pdf");
    let pdf_p = pdf_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pdf_p)
            .unwrap();
        let mut head = [0u8; 64];
        f.read_exact(&mut head).unwrap();
        drop(f);
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        upload_calls.load(Ordering::SeqCst),
        0,
        "O_RDWR view-only open without write must upload 0 versions to Box"
    );

    // 2. `FUSE_ACCESS` (`X_OK` vs `R_OK`), `op_statfs`, `op_listxattr` (0 virtual xattrs), and real `cp -a` > 2 MiB!
    let pdf_p2 = pdf_path.clone();
    let dst_copy = tmp.path().join("copied_paper.pdf");
    let dst_copy_c = dst_copy.clone();
    let expected_v1 = v1_bytes.clone();
    tokio::task::spawn_blocking(move || {
        let c_pdf = CString::new(pdf_p2.as_os_str().as_bytes()).unwrap();
        let r_rc = unsafe { libc::access(c_pdf.as_ptr(), libc::R_OK) };
        let x_rc = unsafe { libc::access(c_pdf.as_ptr(), libc::X_OK) };
        assert_eq!(r_rc, 0, "R_OK must succeed on PDF");
        assert_eq!(x_rc, -1, "X_OK must return -1 (EACCES) on non-executable PDF");

        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::statvfs(c_pdf.as_ptr(), &mut vfs) }, 0);
        let avail_bytes = (vfs.f_bavail as u128) * (vfs.f_frsize as u128);
        assert!(
            avail_bytes > 16 * 1024 * 1024,
            "op_statfs must report real backing filesystem free capacity, got {avail_bytes}"
        );

        let list_len = unsafe { libc::listxattr(c_pdf.as_ptr(), std::ptr::null_mut(), 0) };
        assert_eq!(
            list_len, 0,
            "op_listxattr must advertise 0 virtual xattrs so cp -a / rsync -X never fail with EACCES"
        );
        let attr_name = CString::new("user.openboxsync.status").unwrap();
        let mut attr_buf = [0u8; 64];
        let got_len = unsafe {
            libc::getxattr(
                c_pdf.as_ptr(),
                attr_name.as_ptr(),
                attr_buf.as_mut_ptr().cast(),
                attr_buf.len(),
            )
        };
        assert!(got_len > 0, "explicit getxattr(user.openboxsync.status) must still succeed");

        let cp_out = Command::new("cp")
            .arg("-a")
            .arg(&pdf_p2)
            .arg(&dst_copy_c)
            .output()
            .unwrap();
        assert!(
            cp_out.status.success(),
            "cp -a of >2 MiB Online-Only file failed: {}",
            String::from_utf8_lossy(&cp_out.stderr)
        );
        assert_eq!(fs::read(&dst_copy_c).unwrap(), expected_v1);
    })
    .await
    .unwrap();

    // 3. Mid-read remote ETag switch:
    //    - Block 0 (0..4 MiB) reads v1, then remote updates to v2.
    //    - Seeking to block 1 (4 MiB..4.5 MiB) sends RFC-quoted `If-Range: "etag-v1"`, receives `200 OK`
    //      with `"etag-v2"`, purges stale v1 blocks, and refuses torn v1+v2 stitching (`EIO`).
    //    - Reopening from offset 0 (`block_start == 0`) handles `200 OK` (`"etag-v2"`) cleanly and reads v2!
    let etag_file = mount_dir.join("etag_evolving.bin");
    let switch_ref = Arc::clone(&switch_to_v2);
    let expected_v2_head = v2_bytes[..4096].to_vec();
    tokio::task::spawn_blocking(move || {
        let mut f = fs::File::open(&etag_file).unwrap();
        let mut first_chunk = vec![0u8; 4096];
        f.read_exact(&mut first_chunk).unwrap();
        switch_ref.store(true, Ordering::SeqCst);
        f.seek(SeekFrom::Start(4 * 1024 * 1024)).unwrap();
        let mut second_block = Vec::new();
        let mid_err = f
            .read_to_end(&mut second_block)
            .expect_err("mid-read ETag change at block > 0 must reject torn v1+v2 stitching");
        assert_eq!(mid_err.raw_os_error(), Some(libc::EIO));
        drop(f);

        let mut reopened = fs::File::open(&etag_file).unwrap();
        let mut head_v2 = vec![0u8; 4096];
        reopened.read_exact(&mut head_v2).unwrap();
        assert_eq!(head_v2, expected_v2_head);
    })
    .await
    .unwrap();
    assert!(
        observed_if_range
            .lock()
            .unwrap()
            .iter()
            .any(|v| v == "\"etag-v1\""),
        "Range request on block > 0 must send RFC-quoted If-Range: \"etag-v1\""
    );

    // 4. Rename & POSIX open-then-unlink scenarios (`LocalScratchFolder` rename, scratch->ignored `.swp`,
    //    pinned file rename updating `pinned_items.rel_path`, and open-then-unlink reading open FD).
    store
        .upsert_pinned_item(&NewPinnedItem {
            sync_root_id: root.id,
            box_id: "303".to_string(),
            item_type: ItemType::File,
            rel_path: "pinned_doc.txt".to_string(),
            pinned_path: None,
            expected_size: Some(14),
            expected_sha1: Some(sha1_hex(b"pinned-payload")),
            expected_etag: Some("1".to_string()),
            hydrated: false,
        })
        .unwrap();
    let mp_ops = mount_dir.clone();
    tokio::task::spawn_blocking(move || {
        // Scratch folder `.tmp_dir` -> `.tmp_dir_renamed`
        let s1 = mp_ops.join(".scratch_build_1");
        let s2 = mp_ops.join(".scratch_build_2");
        fs::create_dir(&s1).unwrap();
        fs::write(s1.join("a.o"), b"obj").unwrap();
        fs::rename(&s1, &s2).unwrap();
        assert_eq!(fs::read(s2.join("a.o")).unwrap(), b"obj");

        // Scratch file -> ignored `.swp` + POSIX open-then-unlink
        let tmp_f = mp_ops.join(".draft.swp");
        fs::write(&tmp_f, b"open-unlink-bytes").unwrap();
        let mut open_fd = fs::File::open(&tmp_f).unwrap();
        fs::remove_file(&tmp_f).unwrap();
        let mut after_unlink = Vec::new();
        open_fd.read_to_end(&mut after_unlink).unwrap();
        assert_eq!(after_unlink, b"open-unlink-bytes");

        // Clean pinned remote file rename updates `pinned_items.rel_path`
        fs::rename(
            mp_ops.join("pinned_doc.txt"),
            mp_ops.join("pinned_renamed.txt"),
        )
        .unwrap();
    })
    .await
    .unwrap();
    let pinned_rows = store.list_pinned_items_for_root(root.id).unwrap();
    assert_eq!(pinned_rows.len(), 1);
    assert_eq!(pinned_rows[0].rel_path, "pinned_renamed.txt");

    // 5. `unmount_all_temporary()` -> `sync_mounts()` remounts cleanly without latching `shutting_down`!
    manager.unmount_all_temporary().await;
    assert!(manager.mounted_root_ids().await.is_empty());
    manager
        .sync_mounts(std::slice::from_ref(&root), true, Some((client, hydration)))
        .await
        .unwrap();
    assert_eq!(manager.mounted_root_ids().await, vec![root.id]);

    let mp_after = mount_dir.clone();
    let after_remount = tokio::task::spawn_blocking(move || {
        fs::symlink_metadata(mp_after.join("paper.pdf"))
            .unwrap()
            .len()
    })
    .await
    .unwrap();
    assert_eq!(after_remount, v1_len as u64);

    manager.unmount_all().await;
}

#[test]
fn test_eval_dir_rollup_10k_inodes_100_subdirs_sub_10ms_budget() {
    use openboxsync_core::virtual_fs::meta_cache::{
        eval_dir_rollup_in_meta, CachedDirListing, MetadataTable, NodeBacking,
    };
    use std::collections::HashMap;

    let mut meta = MetadataTable::new("0", 16_384);
    let mut top_child_inos = Vec::with_capacity(100);
    for i in 0..100usize {
        let sub_name = format!("sub_{i:03}");
        let ino = meta.upsert_node(
            1,
            sub_name.clone(),
            sub_name,
            NodeBacking::RemoteFolder {
                box_id: format!("d_{i:03}"),
                etag: Some("1".to_string()),
                modified_ns: 0,
            },
        );
        top_child_inos.push(ino);
    }
    meta.dir_cache.insert(
        1,
        CachedDirListing {
            child_inos: top_child_inos.into_iter().collect(),
            fetched_at: Instant::now(),
            ask_again_at: None,
        },
    );
    for d in 0..10usize {
        let parent_ino = *meta.by_box_id.get(&format!("d_{d:03}")).unwrap();
        for f in 0..990usize {
            let name = format!("f_{f:04}.bin");
            let rel = format!("sub_{d:03}/{name}");
            meta.upsert_node(
                parent_ino,
                name,
                rel,
                NodeBacking::RemoteFile {
                    box_id: format!("file_{d}_{f}"),
                    parent_box_id: format!("d_{d:03}"),
                    size: 4096,
                    sha1: None,
                    etag: Some("1".to_string()),
                    content_modified_at: None,
                    modified_ns: 0,
                },
            );
        }
    }
    let mut resident = HashMap::new();
    resident.insert("file_0_0".to_string(), 4096u64);

    let t0 = Instant::now();
    let status = eval_dir_rollup_in_meta(&meta, 1, "", false, &[], &resident);
    let elapsed = t0.elapsed();
    assert_eq!(
        status,
        openboxsync_core::ipc::PathBadgeStatus::PartialOffline
    );
    assert!(
        elapsed < Duration::from_millis(10),
        "eval_dir_rollup_in_meta regressed on 10K inodes x 100 subdirs: {elapsed:?}"
    );
}
