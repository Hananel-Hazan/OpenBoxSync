use openboxsync_core::db::{
    ExclusionRuleType, ItemType, NewRejectedUpload, StateStore, SyncMode, SyncState, TrackedItem,
    TransferDirection, TransferSession, UploadRejectionReason,
};
#[cfg(target_os = "linux")]
use openboxsync_core::ipc::{BadgesStatusDto, XATTR_OPENBOXSYNC_PIN, XATTR_OPENBOXSYNC_STATUS};
use openboxsync_core::ipc::{
    DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse, PathBadgeEntry, PathBadgeStatus,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
#[cfg(target_os = "linux")]
use openboxsync_core::startup::{require_or_probe_fuse_for_tests, unmount_fuse_mountpoint};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_test_support::DummyAuth;
#[cfg(target_os = "linux")]
use openboxsync_test_support::RangeBytesResponder;
use serde_json::json;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs;
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
#[cfg(target_os = "linux")]
use wiremock::{Request, Respond};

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
        mount_table: MountTable::from_proc_mountinfo()
            .unwrap_or_else(|_| MountTable::from_mount_points(["/"])),
        current_exec: Some(PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"))),
        now: chrono::Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

#[cfg(target_os = "linux")]
struct MountCleanupGuard(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for MountCleanupGuard {
    fn drop(&mut self) {
        let _ = unmount_fuse_mountpoint(&self.0);
    }
}

async fn mount_idle_events_mock(server: &MockServer) {
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "cursor_badges_1"
        })))
        .mount(server)
        .await;
}

#[cfg(target_os = "linux")]
fn lgetxattr_string(path: &Path, name: &str) -> io::Result<String> {
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let c_name = CString::new(name).unwrap();
    let mut buf = vec![0u8; 256];
    let rc = unsafe {
        libc::lgetxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(rc as usize);
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(target_os = "linux")]
fn llistxattr_names(path: &Path) -> io::Result<Vec<String>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut buf = vec![0u8; 1024];
    let rc = unsafe { libc::llistxattr(c_path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(rc as usize);
    Ok(buf
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect())
}

#[cfg(target_os = "linux")]
fn lsetxattr_bytes(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let c_name = CString::new(name).unwrap();
    let rc = unsafe {
        libc::lsetxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn lremovexattr_name(path: &Path, name: &str) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let c_name = CString::new(name).unwrap();
    let rc = unsafe { libc::lremovexattr(c_path.as_ptr(), c_name.as_ptr()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn badge_map(entries: Vec<PathBadgeEntry>) -> HashMap<String, PathBadgeEntry> {
    entries.into_iter().map(|e| (e.path.clone(), e)).collect()
}

#[cfg(target_os = "linux")]
fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let dest = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &dest);
        } else {
            fs::copy(&path, &dest).unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_hydration_cache_ipc_settings_move_empty_and_pin_unpin() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping hydration cache IPC + FUSE test: /dev/fuse unavailable");
        return;
    }

    let server = MockServer::start().await;
    mount_idle_events_mock(&server).await;

    let alpha_bytes = vec![0x41u8; 64 * 1024];
    let alpha_sha1 = sha1_hex(&alpha_bytes);
    let beta_bytes = b"pinned offline project roadmap".to_vec();
    let beta_sha1 = sha1_hex(&beta_bytes);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_hyd/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "file",
                    "id": "f_alpha",
                    "name": "alpha.bin",
                    "size": alpha_bytes.len(),
                    "sha1": alpha_sha1,
                    "etag": "1",
                    "content_modified_at": "2026-11-29T12:00:00Z",
                    "parent": { "type": "folder", "id": "folder_hyd" },
                    "item_status": "active"
                },
                {
                    "type": "folder",
                    "id": "sub_hyd",
                    "name": "Sub",
                    "etag": "1",
                    "parent": { "type": "folder", "id": "folder_hyd" },
                    "item_status": "active"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/sub_hyd/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [
                {
                    "type": "file",
                    "id": "f_beta",
                    "name": "beta.txt",
                    "size": beta_bytes.len(),
                    "sha1": beta_sha1,
                    "etag": "1",
                    "content_modified_at": "2026-11-29T12:00:00Z",
                    "parent": { "type": "folder", "id": "sub_hyd" },
                    "item_status": "active"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f_alpha/content"))
        .respond_with(RangeBytesResponder::new(
            Arc::new(alpha_bytes.clone()),
            "1".to_string(),
        ))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f_beta/content"))
        .respond_with(RangeBytesResponder::new(
            Arc::new(beta_bytes.clone()),
            "1".to_string(),
        ))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("OnlineMount");
    let _guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-hyd-1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    initialize_sync_root(
        &store,
        &host_mt,
        "folder_hyd",
        "OnlineMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-hyd-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    // 1. Read `alpha.bin` through FUSE to warm 1 clean block in default `<state_root>/hydration-cache`
    let m_read = mount_dir.clone();
    let read_alpha = tokio::task::spawn_blocking(move || fs::read(m_read.join("alpha.bin")))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read_alpha, alpha_bytes);

    let IpcResponse::Ok(IpcPayload::HydrationStatus(st0)) =
        IpcClient::send(&sock, &IpcRequest::GetHydrationStatus)
            .await
            .unwrap()
    else {
        panic!("expected HydrationStatus");
    };
    assert!(st0.is_default_cache_dir);
    assert_eq!(
        Path::new(&st0.cache_dir),
        paths.default_hydration_cache_dir()
    );
    assert_eq!(st0.clean_block_count, 1);
    assert_eq!(st0.clean_cache_bytes, alpha_bytes.len() as u64);

    // 2. `UpdateHydrationSettings` updates limits live
    let new_max = 512 * 1024 * 1024u64;
    let IpcResponse::Ok(IpcPayload::HydrationStatus(st1)) = IpcClient::send(
        &sock,
        &IpcRequest::UpdateHydrationSettings {
            max_cache_bytes: new_max,
            idle_evict_secs: 120,
            thumbnailer_guard_bytes: Some(8 * 1024 * 1024),
        },
    )
    .await
    .unwrap() else {
        panic!("expected updated HydrationStatus");
    };
    assert_eq!(st1.max_cache_bytes, new_max);
    assert_eq!(st1.idle_evict_secs, 120);
    assert_eq!(st1.thumbnailer_guard_bytes, 8 * 1024 * 1024);

    // 3. Pin `Sub/beta.txt` via `SetPathPinned`
    let beta_path = mount_dir.join("Sub/beta.txt");
    let IpcResponse::Ok(IpcPayload::PathPinUpdated {
        entry: pin_entry, ..
    }) = IpcClient::send(
        &sock,
        &IpcRequest::SetPathPinned {
            path: beta_path.to_string_lossy().into_owned(),
            pinned: true,
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected PathPinUpdated");
    };
    assert!(pin_entry.pinned);
    assert_eq!(pin_entry.status, PathBadgeStatus::Offline);

    // 4. `EmptyHydrationCache` purges clean blocks to 0 B while preserving pinned `Sub/beta.txt`!
    let IpcResponse::Ok(IpcPayload::HydrationCacheEmptied {
        evicted_blocks,
        evicted_bytes,
        hydration: st_empty,
    }) = IpcClient::send(&sock, &IpcRequest::EmptyHydrationCache)
        .await
        .unwrap()
    else {
        panic!("expected HydrationCacheEmptied");
    };
    assert_eq!(evicted_blocks, 1);
    assert_eq!(evicted_bytes, alpha_bytes.len() as u64);
    assert_eq!(st_empty.clean_cache_bytes, 0);
    assert_eq!(st_empty.clean_block_count, 0);
    assert_eq!(st_empty.pinned_file_count, 1);
    assert_eq!(st_empty.pinned_bytes, beta_bytes.len() as u64);

    // Verify root rolls up to `PartialOffline` (`alpha.bin` is OnlineOnly, `Sub/beta.txt` is Offline)
    let root_str = mount_dir.to_string_lossy().into_owned();
    let sub_str = mount_dir.join("Sub").to_string_lossy().into_owned();
    let alpha_str = mount_dir.join("alpha.bin").to_string_lossy().into_owned();
    let beta_str = beta_path.to_string_lossy().into_owned();
    let IpcResponse::Ok(IpcPayload::PathBadges(badges_vec)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![
                root_str.clone(),
                sub_str.clone(),
                alpha_str.clone(),
                beta_str.clone(),
            ],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    let bm = badge_map(badges_vec);
    assert_eq!(bm[&alpha_str].status, PathBadgeStatus::OnlineOnly);
    assert_eq!(bm[&beta_str].status, PathBadgeStatus::Offline);
    assert_eq!(bm[&sub_str].status, PathBadgeStatus::Offline);
    assert_eq!(bm[&root_str].status, PathBadgeStatus::PartialOffline);

    // 5. `MoveHydrationCache` rejects sync-root overlap and state_root itself, then relocates live
    let bad_inside_sync = IpcClient::send(
        &sock,
        &IpcRequest::MoveHydrationCache {
            new_cache_dir: mount_dir.join("bad-cache").to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(bad_inside_sync, IpcResponse::Error { .. }));

    let bad_state_root = IpcClient::send(
        &sock,
        &IpcRequest::MoveHydrationCache {
            new_cache_dir: paths.root().to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(bad_state_root, IpcResponse::Error { .. }));

    let custom_cache = tmp.path().join("nvme-hydration-cache");
    let IpcResponse::Ok(IpcPayload::HydrationStatus(st_moved)) = IpcClient::send(
        &sock,
        &IpcRequest::MoveHydrationCache {
            new_cache_dir: custom_cache.to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected moved HydrationStatus");
    };
    assert!(!st_moved.is_default_cache_dir);
    assert_eq!(Path::new(&st_moved.cache_dir), custom_cache);
    assert_eq!(st_moved.pinned_file_count, 1);

    // Reading pinned `Sub/beta.txt` after relocation still succeeds seamlessly
    let beta_for_read = beta_path.clone();
    let read_beta = tokio::task::spawn_blocking(move || fs::read(beta_for_read))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read_beta, beta_bytes);

    // Move back to portable default `<state_root>/hydration-cache`
    let IpcResponse::Ok(IpcPayload::HydrationStatus(st_restored)) = IpcClient::send(
        &sock,
        &IpcRequest::MoveHydrationCache {
            new_cache_dir: paths
                .default_hydration_cache_dir()
                .to_string_lossy()
                .into_owned(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected restored HydrationStatus");
    };
    assert!(st_restored.is_default_cache_dir);

    // 6. Unpin `Sub/beta.txt` -> `pinned_file_count == 0` and root returns to `OnlineOnly`
    let IpcResponse::Ok(IpcPayload::PathPinUpdated {
        entry: unpin_entry, ..
    }) = IpcClient::send(
        &sock,
        &IpcRequest::SetPathPinned {
            path: beta_str.clone(),
            pinned: false,
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected PathPinUpdated unpin");
    };
    assert!(!unpin_entry.pinned);
    assert_eq!(unpin_entry.status, PathBadgeStatus::OnlineOnly);

    let IpcResponse::Ok(IpcPayload::PathBadges(after_unpin)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![root_str.clone()],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    assert_eq!(after_unpin[0].status, PathBadgeStatus::OnlineOnly);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_query_path_badges_recursive_rollup_across_disk_roots_precedence() {
    let server = MockServer::start().await;
    mount_idle_events_mock(&server).await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let disk_root = tmp.path().join("CloneArchive");

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-rollup-1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "folder_clone",
        "CloneArchive",
        SyncMode::LowFreqClone,
        &disk_root,
        None,
    )
    .unwrap();

    // Seed clean synced files `SubA/spec.txt` and `SubB/data.txt`
    fs::create_dir_all(disk_root.join("SubA")).unwrap();
    fs::create_dir_all(disk_root.join("SubB")).unwrap();
    let spec_file = disk_root.join("SubA/spec.txt");
    let data_file = disk_root.join("SubB/data.txt");
    fs::write(&spec_file, b"v1 clean").unwrap();
    fs::write(&data_file, b"v1 data").unwrap();

    let spec_meta = fs::metadata(&spec_file).unwrap();
    let data_meta = fs::metadata(&data_file).unwrap();
    let spec_mtime = openboxsync_core::transfers::metadata_mtime_ns(&spec_meta).unwrap();
    let data_mtime = openboxsync_core::transfers::metadata_mtime_ns(&data_meta).unwrap();
    let now_iso = "2026-11-29T12:00:00Z".to_string();

    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "dir_suba".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("folder_clone".to_string()),
                item_type: ItemType::Folder,
                rel_path: "SubA".to_string(),
                name: "SubA".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_iso.clone()),
                updated_at: now_iso.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "dir_subb".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("folder_clone".to_string()),
                item_type: ItemType::Folder,
                rel_path: "SubB".to_string(),
                name: "SubB".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_iso.clone()),
                updated_at: now_iso.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "f_spec".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("dir_suba".to_string()),
                item_type: ItemType::File,
                rel_path: "SubA/spec.txt".to_string(),
                name: "spec.txt".to_string(),
                size: 8,
                sha1: Some(sha1_hex(b"v1 clean")),
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(spec_mtime),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_iso.clone()),
                updated_at: now_iso.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "f_data".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("dir_subb".to_string()),
                item_type: ItemType::File,
                rel_path: "SubB/data.txt".to_string(),
                name: "data.txt".to_string(),
                size: 7,
                sha1: Some(sha1_hex(b"v1 data")),
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(data_mtime),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_iso.clone()),
                updated_at: now_iso,
                remote_name: None,
            },
        ])
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-rollup-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    let root_s = disk_root.to_string_lossy().into_owned();
    let suba_s = disk_root.join("SubA").to_string_lossy().into_owned();
    let subb_s = disk_root.join("SubB").to_string_lossy().into_owned();
    let spec_s = spec_file.to_string_lossy().into_owned();
    let ignored_s = disk_root.join(".DS_Store").to_string_lossy().into_owned();
    let outside_s = tmp
        .path()
        .join("untracked.txt")
        .to_string_lossy()
        .into_owned();

    // 1. Clean baseline: everything inside `CloneArchive` is `Offline`, `.DS_Store` is `Ignored`, outside is `Untracked`.
    let IpcResponse::Ok(IpcPayload::PathBadges(b0)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![
                root_s.clone(),
                suba_s.clone(),
                subb_s.clone(),
                spec_s.clone(),
                ignored_s.clone(),
                outside_s.clone(),
            ],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    let m0 = badge_map(b0);
    assert_eq!(m0[&root_s].status, PathBadgeStatus::Offline);
    assert_eq!(m0[&suba_s].status, PathBadgeStatus::Offline);
    assert_eq!(m0[&subb_s].status, PathBadgeStatus::Offline);
    assert_eq!(m0[&spec_s].status, PathBadgeStatus::Offline);
    assert_eq!(m0[&ignored_s].status, PathBadgeStatus::Ignored);
    assert_eq!(m0[&outside_s].status, PathBadgeStatus::Untracked);

    // 2. Record a rejected upload (`Error`) on `SubA/spec.txt` -> `SubA` and `CloneArchive` roll up to `Error`!
    {
        let st = StateStore::open_in_app_paths(&paths).unwrap();
        st.upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "SubA/spec.txt".to_string(),
            item_type: ItemType::File,
            size: 8,
            mtime_ns: spec_mtime,
            reason: UploadRejectionReason::Forbidden,
            message: "403 Forbidden: viewer permission only".to_string(),
        })
        .unwrap();
    }
    let IpcResponse::Ok(IpcPayload::PathBadges(b1)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![
                root_s.clone(),
                suba_s.clone(),
                subb_s.clone(),
                spec_s.clone(),
            ],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    let m1 = badge_map(b1);
    assert_eq!(m1[&spec_s].status, PathBadgeStatus::Error);
    assert_eq!(m1[&suba_s].status, PathBadgeStatus::Error);
    assert_eq!(m1[&subb_s].status, PathBadgeStatus::Offline);
    assert_eq!(m1[&root_s].status, PathBadgeStatus::Error);

    // 3. Modify `SubB/data.txt` locally on disk (unreconciled dirty edit -> `Syncing`) while `SubA` is `Error`:
    //    `CloneArchive` MUST roll up to `Syncing` (`Syncing > Error` strict precedence!).
    fs::write(&data_file, b"v2 locally modified longer payload").unwrap();
    let IpcResponse::Ok(IpcPayload::PathBadges(b2)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![root_s.clone(), suba_s.clone(), subb_s.clone()],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    let m2 = badge_map(b2);
    assert_eq!(m2[&suba_s].status, PathBadgeStatus::Error);
    assert_eq!(m2[&subb_s].status, PathBadgeStatus::Syncing);
    assert_eq!(m2[&root_s].status, PathBadgeStatus::Syncing);

    // Also verify an active transfer session (`transfer_sessions`) marks a path `Syncing`
    {
        let st = StateStore::open_in_app_paths(&paths).unwrap();
        st.upsert_transfer_session(&TransferSession {
            session_id: "sess_upload_1".to_string(),
            sync_root_id: root.id,
            box_item_id: Some("f_spec".to_string()),
            rel_path: "SubA/spec.txt".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: 64 * 1024 * 1024,
            part_size: 8 * 1024 * 1024,
            completed_parts_json: "[]".to_string(),
            etag: Some("1".to_string()),
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            created_at: "2026-11-29T12:00:00Z".to_string(),
            updated_at: "2026-11-29T12:00:00Z".to_string(),
        })
        .unwrap();
    }
    let IpcResponse::Ok(IpcPayload::PathBadges(b3)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![suba_s.clone()],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    assert_eq!(b3[0].status, PathBadgeStatus::Syncing);

    daemon.shutdown();
    daemon.wait().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fuse_xattr_status_and_pin_read_write_remove_and_rollup() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE xattr test: /dev/fuse unavailable");
        return;
    }

    let server = MockServer::start().await;
    mount_idle_events_mock(&server).await;

    let doc1 = b"first cloud document".to_vec();
    let doc2 = b"second cloud document".to_vec();
    let doc1_meta = json!({
        "type": "file",
        "id": "fx_1",
        "name": "doc1.txt",
        "size": doc1.len(),
        "sha1": sha1_hex(&doc1),
        "etag": "1",
        "content_modified_at": "2026-11-29T12:00:00Z",
        "parent": { "type": "folder", "id": "folder_xattr" },
        "item_status": "active"
    });
    let doc2_meta = json!({
        "type": "file",
        "id": "fx_2",
        "name": "doc2.txt",
        "size": doc2.len(),
        "sha1": sha1_hex(&doc2),
        "etag": "1",
        "content_modified_at": "2026-11-29T12:00:00Z",
        "parent": { "type": "folder", "id": "folder_xattr" },
        "item_status": "active"
    });

    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_xattr/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [doc1_meta.clone(), doc2_meta.clone()]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/fx_1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(doc1_meta))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/fx_2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(doc2_meta))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/fx_1/content"))
        .respond_with(RangeBytesResponder::new(
            Arc::new(doc1.clone()),
            "1".to_string(),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/fx_2/content"))
        .respond_with(RangeBytesResponder::new(
            Arc::new(doc2.clone()),
            "1".to_string(),
        ))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("XattrMount");
    let _guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-xattr-1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    initialize_sync_root(
        &store,
        &host_mt,
        "folder_xattr",
        "XattrMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-xattr-1");
    let mut cfg = DaemonConfig::new(paths, env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;

    let daemon = start_daemon(cfg).await.unwrap();

    let mdir = mount_dir.clone();
    tokio::task::spawn_blocking(move || {
        let p_doc1 = mdir.join("doc1.txt");
        let p_doc2 = mdir.join("doc2.txt");

        // 1. `llistxattr` hides virtual read-only `user.openboxsync.*` xattrs so `cp -a` / `mv` / `rsync -X`
        //    never fail copying virtual status xattrs, while explicit `lgetxattr` / `lsetxattr` stay active.
        let names = llistxattr_names(&p_doc1).unwrap();
        assert!(names.is_empty());

        // 2. Initial state: `online_only` + `pin="0"`
        assert_eq!(
            lgetxattr_string(&p_doc1, XATTR_OPENBOXSYNC_STATUS).unwrap(),
            "online_only"
        );
        assert_eq!(
            lgetxattr_string(&p_doc1, XATTR_OPENBOXSYNC_PIN).unwrap(),
            "0"
        );
        assert_eq!(
            lgetxattr_string(&mdir, XATTR_OPENBOXSYNC_STATUS).unwrap(),
            "online_only"
        );

        // 3. Pin `doc1.txt` via `setxattr("user.openboxsync.pin", "1")` -> parent rolls up to `partial_offline`
        lsetxattr_bytes(&p_doc1, XATTR_OPENBOXSYNC_PIN, b"1").unwrap();
        assert_eq!(
            lgetxattr_string(&p_doc1, XATTR_OPENBOXSYNC_PIN).unwrap(),
            "1"
        );
        assert_eq!(
            lgetxattr_string(&p_doc1, XATTR_OPENBOXSYNC_STATUS).unwrap(),
            "offline"
        );
        assert_eq!(
            lgetxattr_string(&p_doc2, XATTR_OPENBOXSYNC_STATUS).unwrap(),
            "online_only"
        );
        assert_eq!(
            lgetxattr_string(&mdir, XATTR_OPENBOXSYNC_STATUS).unwrap(),
            "partial_offline"
        );

        // 4. Pin parent directory via `setxattr` -> both files & folder become `offline` (`pin="1"`)
        lsetxattr_bytes(&mdir, XATTR_OPENBOXSYNC_PIN, b"true").unwrap();
        assert_eq!(lgetxattr_string(&mdir, XATTR_OPENBOXSYNC_PIN).unwrap(), "1");
        assert_eq!(
            lgetxattr_string(&p_doc2, XATTR_OPENBOXSYNC_PIN).unwrap(),
            "1"
        );
        assert_eq!(
            lgetxattr_string(&mdir, XATTR_OPENBOXSYNC_STATUS).unwrap(),
            "offline"
        );

        // 5. `removexattr("user.openboxsync.pin")` on `doc1.txt` unpins `doc1.txt` AND clears ancestor folder pin!
        lremovexattr_name(&p_doc1, XATTR_OPENBOXSYNC_PIN).unwrap();
        assert_eq!(
            lgetxattr_string(&p_doc1, XATTR_OPENBOXSYNC_PIN).unwrap(),
            "0"
        );
        assert_eq!(
            lgetxattr_string(&p_doc1, XATTR_OPENBOXSYNC_STATUS).unwrap(),
            "online_only"
        );
        assert_eq!(lgetxattr_string(&mdir, XATTR_OPENBOXSYNC_PIN).unwrap(), "0");
        assert_eq!(
            lgetxattr_string(&mdir, XATTR_OPENBOXSYNC_STATUS).unwrap(),
            "partial_offline"
        );

        // 6. Reject invalid pin payloads (`EINVAL`) and writes to read-only `status` (`EACCES`)
        let bad_val = lsetxattr_bytes(&p_doc1, XATTR_OPENBOXSYNC_PIN, b"maybe").unwrap_err();
        assert_eq!(bad_val.raw_os_error(), Some(libc::EINVAL));
        let ro_err = lsetxattr_bytes(&p_doc1, XATTR_OPENBOXSYNC_STATUS, b"offline").unwrap_err();
        assert!(matches!(
            ro_err.raw_os_error(),
            Some(libc::EACCES) | Some(libc::EPERM)
        ));
    })
    .await
    .unwrap();

    daemon.shutdown();
    daemon.wait().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_python_filemanager_extension_ipc_and_gio_emblems() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping Python badge integration test: /dev/fuse unavailable");
        return;
    }

    let server = MockServer::start().await;
    mount_idle_events_mock(&server).await;

    let report_bytes = b"quarterly financial summary".to_vec();
    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_py/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [
                {
                    "type": "file",
                    "id": "f_report",
                    "name": "report.pdf",
                    "size": report_bytes.len(),
                    "sha1": sha1_hex(&report_bytes),
                    "etag": "1",
                    "content_modified_at": "2026-11-29T12:00:00Z",
                    "parent": { "type": "folder", "id": "folder_py" },
                    "item_status": "active"
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f_report/content"))
        .respond_with(RangeBytesResponder::new(
            Arc::new(report_bytes),
            "1".to_string(),
        ))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("PyMount");
    let _guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-py-1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    initialize_sync_root(
        &store,
        &host_mt,
        "folder_py",
        "PyMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-py-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations/filemanager-python/openboxsync_badges.py");
    assert!(script_path.is_file());

    // Create a mock `gio` executable in `mock-bin` to verify `--apply-gio-emblems` and `--clear-gio-emblems`
    let mock_bin = tmp.path().join("mock-bin");
    fs::create_dir_all(&mock_bin).unwrap();
    let gio_log = tmp.path().join("gio-calls.log");
    let mock_gio = mock_bin.join("gio");
    fs::write(
        &mock_gio,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
            gio_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_gio, fs::Permissions::from_mode(0o755)).unwrap();

    let report_path = mount_dir.join("report.pdf");
    let host_path = std::env::var("PATH").unwrap_or_default();
    let combined_path = format!("{}:{host_path}", mock_bin.display());

    // 1. `--query` returns `online_only`
    let out_q1 = Command::new("python3")
        .arg(&script_path)
        .arg("--socket")
        .arg(&sock)
        .arg("--query")
        .arg(&report_path)
        .env("PATH", &combined_path)
        .output()
        .unwrap();
    assert!(out_q1.status.success());
    let parsed_q1: serde_json::Value = serde_json::from_slice(&out_q1.stdout).unwrap();
    assert_eq!(parsed_q1[0]["status"], "online_only");
    assert_eq!(parsed_q1[0]["pinned"], false);

    // 2. `--pin` pins `report.pdf` offline and `--apply-gio-emblems` sets `emblem-openboxsync-offline`
    let out_pin = Command::new("python3")
        .arg(&script_path)
        .arg("--socket")
        .arg(&sock)
        .arg("--pin")
        .arg(&report_path)
        .env("PATH", &combined_path)
        .output()
        .unwrap();
    assert!(out_pin.status.success());

    let out_emblem = Command::new("python3")
        .arg(&script_path)
        .arg("--socket")
        .arg(&sock)
        .arg("--apply-gio-emblems")
        .arg(&report_path)
        .env("PATH", &combined_path)
        .output()
        .unwrap();
    assert!(out_emblem.status.success());

    let out_clear = Command::new("python3")
        .arg(&script_path)
        .arg("--socket")
        .arg(&sock)
        .arg("--clear-gio-emblems")
        .arg(&report_path)
        .env("PATH", &combined_path)
        .output()
        .unwrap();
    assert!(out_clear.status.success());

    let logged = fs::read_to_string(&gio_log).unwrap();
    assert!(
        logged.contains("emblem-openboxsync-offline"),
        "expected offline emblem in gio log: {logged}"
    );
    assert!(
        logged.contains("set -t unset"),
        "expected unset call in gio log: {logged}"
    );

    // 3. `--unpin` restores `online_only`
    let out_unpin = Command::new("python3")
        .arg(&script_path)
        .arg("--socket")
        .arg(&sock)
        .arg("--unpin")
        .arg(&report_path)
        .env("PATH", &combined_path)
        .output()
        .unwrap();
    assert!(out_unpin.status.success());

    let out_q2 = Command::new("python3")
        .arg(&script_path)
        .arg("--socket")
        .arg(&sock)
        .arg("--query")
        .arg(&report_path)
        .env("PATH", &combined_path)
        .output()
        .unwrap();
    let parsed_q2: serde_json::Value = serde_json::from_slice(&out_q2.stdout).unwrap();
    assert_eq!(parsed_q2[0]["status"], "online_only");

    daemon.shutdown();
    daemon.wait().await;
}

#[cfg(target_os = "linux")]
#[test]
fn test_cli_badges_install_status_uninstall_zero_leftovers_and_thunar_uca_preservation() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
    let fake_home_existing = tmp.path().join("home-with-thunar");
    let bin = env!("CARGO_BIN_EXE_openboxsync");

    // Case A: Pre-existing Thunar `uca.xml` with a custom user action is preserved intact on uninstall!
    let thunar_dir = fake_home_existing.join(".config/Thunar");
    fs::create_dir_all(&thunar_dir).unwrap();
    let user_uca = r#"<?xml version="1.0" encoding="UTF-8"?>
<actions>
<action>
	<icon>utilities-terminal</icon>
	<name>Open Terminal Here</name>
	<unique-id>1700000000000000-1</unique-id>
	<command>exo-open --working-directory %f --launch TerminalEmulator</command>
	<description>Example custom action</description>
	<patterns>*</patterns>
	<directories/>
</action>
</actions>
"#;
    fs::write(thunar_dir.join("uca.xml"), user_uca).unwrap();

    let install_out = Command::new(bin)
        .arg("--home")
        .arg(&state_root)
        .args([
            "badges",
            "install",
            "--all",
            "--no-refresh-caches",
            "--json",
        ])
        .arg("--real-home-override")
        .arg(&fake_home_existing)
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    let installed_dto: BadgesStatusDto = serde_json::from_slice(&install_out.stdout).unwrap();
    assert!(installed_dto.enabled);
    assert!(fake_home_existing
        .join(".local/share/kio/servicemenus/openboxsync.desktop")
        .is_file());
    assert!(fake_home_existing
        .join(".local/share/nautilus-python/extensions/openboxsync_badges.py")
        .is_file());
    assert!(fake_home_existing
        .join(".local/share/nemo-python/extensions/openboxsync_badges.py")
        .is_file());
    assert!(fake_home_existing
        .join(".local/share/caja-python/extensions/openboxsync_badges.py")
        .is_file());
    let uca_during = fs::read_to_string(thunar_dir.join("uca.xml")).unwrap();
    assert!(uca_during.contains("Open Terminal Here"));
    assert!(uca_during.contains("openboxsync-keep-offline"));

    // Status command reflects `enabled: true`
    let status_out = Command::new(bin)
        .arg("--home")
        .arg(&state_root)
        .args(["badges", "status", "--json"])
        .arg("--real-home-override")
        .arg(&fake_home_existing)
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_dto: BadgesStatusDto = serde_json::from_slice(&status_out.stdout).unwrap();
    assert!(status_dto.enabled);

    // Uninstall strips OpenBoxSync actions while preserving user's `Open Terminal Here`
    let uninstall_out = Command::new(bin)
        .arg("--home")
        .arg(&state_root)
        .args(["badges", "uninstall", "--no-refresh-caches", "--json"])
        .arg("--real-home-override")
        .arg(&fake_home_existing)
        .output()
        .unwrap();
    assert!(uninstall_out.status.success());
    let uninstalled_dto: BadgesStatusDto = serde_json::from_slice(&uninstall_out.stdout).unwrap();
    assert!(!uninstalled_dto.enabled);
    assert!(!fake_home_existing.join(".local").exists());
    assert!(!fake_home_existing.join(".config/openboxsync").exists());
    let uca_after = fs::read_to_string(thunar_dir.join("uca.xml")).unwrap();
    assert!(uca_after.contains("Open Terminal Here"));
    assert!(!uca_after.contains("openboxsync"));

    // Case B: Fresh `RealUserHome` with zero pre-existing files -> install + uninstall leaves 0 files/dirs!
    let fake_home_clean = tmp.path().join("home-clean");
    fs::create_dir_all(&fake_home_clean).unwrap();
    assert!(Command::new(bin)
        .arg("--home")
        .arg(&state_root)
        .args(["badges", "install", "--no-refresh-caches"])
        .arg("--real-home-override")
        .arg(&fake_home_clean)
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin)
        .arg("--home")
        .arg(&state_root)
        .args(["badges", "uninstall", "--no-refresh-caches"])
        .arg("--real-home-override")
        .arg(&fake_home_clean)
        .status()
        .unwrap()
        .success());
    let remaining: Vec<_> = fs::read_dir(&fake_home_clean).unwrap().collect();
    assert!(
        remaining.is_empty(),
        "expected zero leftovers in clean home after badges uninstall, found: {remaining:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_dolphin_kf6_overlay_plugin_cmake_build_and_exported_symbols() {
    let kf6_header = Path::new("/usr/include/KF6/KIOCore/KOverlayIconPlugin");
    let kf6_header_alt = Path::new("/usr/include/KF6/KIOCore/koverlayiconplugin.h");
    if !kf6_header.exists() && !kf6_header_alt.exists() {
        eprintln!("skipping Dolphin KF6 CMake build test: KF6KIOCore headers not installed");
        return;
    }
    if Command::new("cmake").arg("--version").output().is_err() {
        eprintln!("skipping Dolphin KF6 CMake build test: cmake not installed");
        return;
    }

    // Stage CMake source inside a `#`-free TempDir so GNU Make handles all generated rules cleanly.
    let tmp = TempDir::new().unwrap();
    let staged_src = tmp.path().join("dolphin-badges-src");
    let build_dir = tmp.path().join("dolphin-badges-build");
    let repo_plugin_src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/dolphin-badges");
    copy_dir_recursive(&repo_plugin_src, &staged_src);

    let cfg_out = Command::new("cmake")
        .arg("-S")
        .arg(&staged_src)
        .arg("-B")
        .arg(&build_dir)
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .output()
        .unwrap();
    assert!(
        cfg_out.status.success(),
        "cmake configure failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cfg_out.stdout),
        String::from_utf8_lossy(&cfg_out.stderr)
    );

    let build_out = Command::new("cmake")
        .arg("--build")
        .arg(&build_dir)
        .arg("--parallel")
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "cmake build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );

    let so_path = build_dir.join("bin/kf6/overlayicon/openboxsync-dolphin-badges.so");
    assert!(
        so_path.is_file(),
        "expected compiled KF6 KOverlayIconPlugin at {}",
        so_path.display()
    );

    let nm_out = Command::new("nm").arg("-D").arg(&so_path).output().unwrap();
    assert!(nm_out.status.success());
    let syms = String::from_utf8_lossy(&nm_out.stdout);
    assert!(
        syms.contains("qt_plugin_instance") && syms.contains("qt_plugin_query_metadata_v2"),
        "expected Qt6 plugin entrypoints in {syms}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_active_two_way_256_path_badge_batch_fast_and_tracks_debounced_edits() {
    let server = MockServer::start().await;
    mount_idle_events_mock(&server).await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let disk_root = tmp.path().join("FastBox");

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-fast-badges").unwrap();
    store.set_event_stream_position("cursor_badges_1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "0",
        "FastBox",
        SyncMode::ActiveTwoWay,
        &disk_root,
        None,
    )
    .unwrap();

    let now_s = "2026-12-03T12:00:00Z".to_string();
    let mut seed_items = Vec::new();
    let mut query_paths = Vec::with_capacity(256);
    for d in 0..32 {
        let dir_rel = format!("Folder_{d:02}");
        let dir_full = disk_root.join(&dir_rel);
        fs::create_dir_all(&dir_full).unwrap();
        if query_paths.len() < 256 {
            query_paths.push(dir_full.display().to_string());
        }
        seed_items.push(TrackedItem {
            box_id: format!("fld_{d}"),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: dir_rel.clone(),
            name: dir_rel.clone(),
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
        for f in 0..7 {
            let file_rel = format!("{dir_rel}/file_{f}.txt");
            let file_full = disk_root.join(&file_rel);
            fs::write(&file_full, b"clean-synced-local-copy").unwrap();
            let meta = fs::symlink_metadata(&file_full).unwrap();
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|dur| dur.as_nanos() as i64);
            if query_paths.len() < 256 {
                query_paths.push(file_full.display().to_string());
            }
            seed_items.push(TrackedItem {
                box_id: format!("file_{d}_{f}"),
                sync_root_id: root.id,
                parent_box_id: Some(format!("fld_{d}")),
                item_type: ItemType::File,
                rel_path: file_rel,
                name: format!("file_{f}.txt"),
                size: 23,
                sha1: Some(sha1_hex(b"clean-synced-local-copy")),
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: mtime_ns,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
        }
    }
    seed_items.push(TrackedItem {
        box_id: "fld_archive".to_string(),
        rel_path: "Archive".to_string(),
        name: "Archive".to_string(),
        ..seed_items[0].clone()
    });
    store.bulk_upsert_tracked_items(&seed_items).unwrap();
    for m in 0..20 {
        let oo_dir = disk_root.join(format!("Archive/Mount_{m:02}"));
        let _ = initialize_sync_root(
            &store,
            &host_mt,
            &format!("oo_fld_{m}"),
            &format!("Mount_{m:02}"),
            SyncMode::OnlineOnly,
            &oo_dir,
            None,
        )
        .unwrap();
        // As the program does when it makes a subfolder online-only.
        store
            .add_exclusion_rule(
                root.id,
                ExclusionRuleType::BoxItemId,
                &format!("oo_fld_{m}"),
            )
            .unwrap();
        store
            .add_exclusion_rule(
                root.id,
                ExclusionRuleType::RelPath,
                &format!("Archive/Mount_{m:02}"),
            )
            .unwrap();
    }
    // Synced completely before: only then is a start a comparison with the known state.
    store
        .update_sync_root_last_full_scan(root.id, chrono::Utc::now())
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-fast-badges");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.settle_debounce = Duration::from_secs(10);

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    let t0 = std::time::Instant::now();
    let IpcResponse::Ok(IpcPayload::PathBadges(b0)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: query_paths.clone(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(b0.len(), 256);
    assert!(
        elapsed_ms < 450,
        "256-path ActiveTwoWay badge batch must finish well under Dolphin's timeout (took {elapsed_ms} ms)"
    );
    // Folders count as unconfirmed until the comparison every start begins with is over.
    let mut confirmed = b0;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !confirmed
        .iter()
        .all(|e| e.status == PathBadgeStatus::Offline)
    {
        assert!(
            std::time::Instant::now() < deadline,
            "not all Offline: {confirmed:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
        let IpcResponse::Ok(IpcPayload::PathBadges(again)) = IpcClient::send(
            &sock,
            &IpcRequest::QueryPathBadges {
                paths: query_paths.clone(),
            },
        )
        .await
        .unwrap() else {
            panic!("expected PathBadges");
        };
        assert_eq!(again.len(), 256);
        confirmed = again;
    }

    // Modify `Folder_00/file_0.txt` locally: within the 10s `inotify` settle window, both the
    // modified file's parent folder and root roll up to `Syncing` while `Folder_01` stays `Offline`!
    let target_edit = disk_root.join("Folder_00/file_0.txt");
    fs::write(&target_edit, b"updated-locally-debouncing").unwrap();
    let fld0_s = disk_root.join("Folder_00").display().to_string();
    let fld1_s = disk_root.join("Folder_01").display().to_string();
    let file0_s = target_edit.display().to_string();

    let mut saw_syncing = false;
    for _ in 0..20 {
        let IpcResponse::Ok(IpcPayload::PathBadges(check)) = IpcClient::send(
            &sock,
            &IpcRequest::QueryPathBadges {
                paths: vec![file0_s.clone(), fld0_s.clone(), fld1_s.clone()],
            },
        )
        .await
        .unwrap() else {
            panic!("expected PathBadges");
        };
        let cm = badge_map(check);
        if cm[&fld0_s].status == PathBadgeStatus::Syncing
            && cm[&file0_s].status == PathBadgeStatus::Syncing
        {
            assert_eq!(cm[&fld1_s].status, PathBadgeStatus::Offline);
            saw_syncing = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_syncing,
        "expected debouncing inotify edit to mark Folder_00 and file_0.txt Syncing"
    );

    // Simulate 16 abruptly timed-out/disconnected socket clients (e.g. file manager closing a tab
    // mid-request) followed immediately by a full 500-path batch mixing tracked paths, nested
    // Online-Only carve-outs, and outside paths: zero `daemon_busy` semaphore starvation!
    let mut big_batch = query_paths.clone();
    for extra in 0..(500 - big_batch.len()) {
        big_batch.push(
            tmp.path()
                .join(format!("OutsideDir/untracked_{extra:03}.dat"))
                .display()
                .to_string(),
        );
    }
    let mut raw_frame = serde_json::to_vec(&IpcRequest::QueryPathBadges {
        paths: big_batch.clone(),
    })
    .unwrap();
    raw_frame.push(b'\n');

    for _ in 0..16 {
        if let Ok(mut s) = openboxsync_core::platform::connect_ipc_stream(&sock).await {
            let _ = tokio::io::AsyncWriteExt::write_all(&mut s, &raw_frame).await;
            drop(s);
        }
    }

    let t_stress = std::time::Instant::now();
    let IpcResponse::Ok(IpcPayload::PathBadges(b500)) =
        IpcClient::send(&sock, &IpcRequest::QueryPathBadges { paths: big_batch })
            .await
            .unwrap()
    else {
        panic!("expected PathBadges after abrupt disconnect storm");
    };
    let stress_ms = t_stress.elapsed().as_millis();
    assert_eq!(b500.len(), 500);
    assert!(
        stress_ms < 450,
        "500-path mixed badge batch after disconnect storm must finish well under timeout (took {stress_ms} ms)"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_badge_stays_syncing_across_queued_watch_op_and_smart_sync_now_skips_cloud_crawl() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync.AppImage.home");
    let real_home = tmp.path().join("real-home");
    let disk_root = real_home.join("BoxSync");
    fs::create_dir_all(disk_root.join("FolderA")).unwrap();

    let edited_path = disk_root.join("FolderA/edited.txt");
    let clean_path = disk_root.join("FolderA/sibling_clean.txt");
    fs::write(&edited_path, b"v1-original").unwrap();
    fs::write(&clean_path, b"clean-untouched").unwrap();

    let paths = AppPaths::from_root(state_root);
    paths.ensure_dirs().unwrap();
    let host_mt = MountTable::from_proc_mountinfo()
        .unwrap_or_else(|_| MountTable::from_mount_points([tmp.path().to_path_buf()]));

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-badge-handoff").unwrap();
    store.set_event_stream_position("cursor-ready-1").unwrap();
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "0",
        "BoxSync",
        SyncMode::ActiveTwoWay,
        &disk_root,
        None,
    )
    .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, chrono::Utc::now())
        .unwrap();

    let now_s = openboxsync_core::db::format_utc(chrono::Utc::now());
    let mtime_of = |p: &Path| -> i64 {
        fs::metadata(p)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i64
    };
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld_a".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "FolderA".to_string(),
                name: "FolderA".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: Some(mtime_of(&disk_root.join("FolderA"))),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file_edited".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld_a".to_string()),
                item_type: ItemType::File,
                rel_path: "FolderA/edited.txt".to_string(),
                name: "edited.txt".to_string(),
                size: 11,
                sha1: Some(sha1_hex(b"v1-original")),
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: Some(mtime_of(&edited_path)),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file_clean".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld_a".to_string()),
                item_type: ItemType::File,
                rel_path: "FolderA/sibling_clean.txt".to_string(),
                name: "sibling_clean.txt".to_string(),
                size: 15,
                sha1: Some(sha1_hex(b"clean-untouched")),
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: Some(mtime_of(&clean_path)),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s,
                remote_name: None,
            },
        ])
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": "cursor-ready-2",
            "entries": []
        })))
        .mount(&server)
        .await;
    // Strict gate: `SyncNow` with valid event cursor and 0 remote events must NEVER crawl `/2.0/folders/0/items`!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld_a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "file",
                    "id": "file_edited",
                    "name": "edited.txt",
                    "etag": "1",
                    "sha1": sha1_hex(b"v1-original"),
                    "size": 11,
                    "parent": { "id": "fld_a", "type": "folder" }
                },
                {
                    "type": "file",
                    "id": "file_clean",
                    "name": "sibling_clean.txt",
                    "etag": "1",
                    "sha1": sha1_hex(b"clean-untouched"),
                    "size": 15,
                    "parent": { "id": "fld_a", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/file_edited"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(350))
                .set_body_json(json!({
                    "type": "file",
                    "id": "file_edited",
                    "name": "edited.txt",
                    "etag": "1",
                    "sha1": sha1_hex(b"v1-original"),
                    "size": 11,
                    "item_status": "active",
                    "parent": { "id": "fld_a", "type": "folder" }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/file_edited/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "file_edited",
                "name": "edited.txt",
                "etag": "2",
                "sha1": sha1_hex(b"v2-updated-content"),
                "size": 18,
                "parent": { "id": "fld_a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let env = make_test_env(
        paths.clone(),
        RealUserHome::from_path(real_home),
        "machine-badge-handoff",
    );
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.settle_debounce = Duration::from_millis(60);

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    fs::write(&edited_path, b"v2-updated-content").unwrap();
    // Wait past the 60ms `inotify` settle debounce (`150ms`) so `ActiveFolderWatcher` has drained
    // `pending_dirty` and handed off to `LocalWatchSync` (which is mid-flight during the 350ms
    // `GET /2.0/files/file_edited` call inside `OperationCoordinator`).
    tokio::time::sleep(Duration::from_millis(150)).await;

    let root_s = disk_root.display().to_string();
    let flda_s = disk_root.join("FolderA").display().to_string();
    let edited_s = edited_path.display().to_string();
    let clean_s = clean_path.display().to_string();

    let IpcResponse::Ok(IpcPayload::PathBadges(queued_badges)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![
                root_s.clone(),
                flda_s.clone(),
                edited_s.clone(),
                clean_s.clone(),
            ],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    let qm = badge_map(queued_badges);
    assert_eq!(qm[&root_s].status, PathBadgeStatus::Syncing);
    assert_eq!(qm[&flda_s].status, PathBadgeStatus::Syncing);
    assert_eq!(qm[&edited_s].status, PathBadgeStatus::Syncing);
    assert_eq!(
        qm[&clean_s].status,
        PathBadgeStatus::Offline,
        "untouched sibling file inside a dirty directory must stay Offline"
    );

    // Wait for `LocalWatchSync` to finish uploading `edited.txt`, then call `SyncNow { root_id: None }`:
    // completes with ZERO calls to `GET /2.0/folders/0/items`!
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    let IpcResponse::Ok(IpcPayload::PathBadges(after_badges)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![
                root_s.clone(),
                flda_s.clone(),
                edited_s.clone(),
                clean_s.clone(),
            ],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges after sync");
    };
    assert!(after_badges
        .iter()
        .all(|b| b.status == PathBadgeStatus::Offline));

    daemon.shutdown();
    daemon.wait().await;
}

#[cfg(target_os = "linux")]
#[test]
fn test_python_badge_cache_negative_entries_and_config_cache() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let cfg_dir = fake_home.join(".config/openboxsync");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("badges.json"),
        r#"{"socket_path":"/tmp/custom-obs.sock","exec_path":"/opt/obs"}"#,
    )
    .unwrap();

    let script_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/filemanager-python");
    let py_code = format!(
        r#"
import sys
sys.path.insert(0, {script_dir:?})
import openboxsync_badges as b

cfg1 = b.resolve_runtime_config(real_home={home:?})
cfg2 = b.resolve_runtime_config(real_home={home:?})
assert cfg1["socket_path"] == "/tmp/custom-obs.sock"
assert cfg2 == cfg1

cache = b.BadgeCache(max_entries=128, ttl_secs=15.0, syncing_ttl_secs=2.0)
cache.put_many(
    {{"/box/synced.txt": {{"path": "/box/synced.txt", "status": "offline", "pinned": True}}}},
    requested_paths=["/box/synced.txt", "/downloads/outside.zip"],
)
assert cache.get("/box/synced.txt")["status"] == "offline"
neg = cache.get("/downloads/outside.zip")
assert neg is not None and neg["status"] == "untracked", f"expected cached negative entry, got {{neg}}"

# Descendant invalidation when invalidating a folder path:
cache.put_many({{
    "/box/folder": {{"path": "/box/folder", "status": "offline", "pinned": True}},
    "/box/folder/child.txt": {{"path": "/box/folder/child.txt", "status": "offline", "pinned": True}},
}})
cache.invalidate("/box/folder")
assert cache.get("/box/folder") is None
assert cache.get("/box/folder/child.txt") is None, "invalidating folder must evict descendant keys"

# Daemon-down / missing socket must return ipc_ok == False and NEVER poison cache as untracked:
items_down, ipc_ok = b.query_path_badges_with_status("/tmp/nonexistent-openboxsync-test.sock", ["/box/new.txt"], timeout=0.05)
assert ipc_ok is False
cache.put_many(items_down, requested_paths=["/box/new.txt"] if ipc_ok else None)
assert cache.get("/box/new.txt") is None, "daemon-down failure must not negative-cache path as untracked"
"#,
        script_dir = script_dir.display().to_string(),
        home = fake_home.display().to_string(),
    );

    let out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("-c")
        .arg(&py_code)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "python badge cache test failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn test_query_path_badges_p99_latency_budget_on_200k_tracked_items_under_active_writes() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync.AppImage.home");
    let real_home = tmp.path().join("real-home");
    let disk_root = real_home.join("Box200k");
    // The files really exist: the comparison every start begins with must find nothing missing.
    std::thread::scope(|scope| {
        for worker in 0..8usize {
            let disk_root = &disk_root;
            scope.spawn(move || {
                for folder_idx in (worker..200).step_by(8) {
                    let dir = disk_root.join(format!("Folder_{folder_idx:03}"));
                    fs::create_dir_all(&dir).unwrap();
                    for i in (folder_idx * 1_000)..((folder_idx + 1) * 1_000) {
                        fs::File::create(dir.join(format!("file_{i:06}.dat"))).unwrap();
                    }
                }
            });
        }
    });
    fs::write(disk_root.join("Folder_000/file_000000.dat"), b"seed").unwrap();
    fs::write(disk_root.join("Folder_100/file_100000.dat"), b"seed").unwrap();
    fs::write(disk_root.join("Folder_199/file_199999.dat"), b"seed").unwrap();

    let paths = AppPaths::from_root(state_root);
    paths.ensure_dirs().unwrap();
    let host_mt = MountTable::from_proc_mountinfo()
        .unwrap_or_else(|_| MountTable::from_mount_points([tmp.path().to_path_buf()]));

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-badge-200k").unwrap();
    store.set_event_stream_position("cursor-200k").unwrap();
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "0",
        "Box200k",
        SyncMode::ActiveTwoWay,
        &disk_root,
        None,
    )
    .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, chrono::Utc::now())
        .unwrap();

    // Seed 200,000 tracked items via batched `StateStore::bulk_upsert_tracked_items` transactions
    // so the real SQLite B-tree indexes and count triggers have 200K-scale depth before timing.
    let now_s = openboxsync_core::db::format_utc(chrono::Utc::now());
    {
        let mut folders = Vec::with_capacity(200);
        for folder_idx in 0..200usize {
            let fid = format!("fld_{folder_idx:03}");
            let frel = format!("Folder_{folder_idx:03}");
            folders.push(TrackedItem {
                box_id: fid,
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: frel.clone(),
                name: frel,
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
        }
        store.bulk_upsert_tracked_items(&folders).unwrap();

        let sha1_stub = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        let etag_stub = Some("1".to_string());
        for chunk_start in (0..200_000usize).step_by(10_000) {
            let mut batch = Vec::with_capacity(10_000);
            for i in chunk_start..(chunk_start + 10_000) {
                let folder_idx = i / 1_000;
                let fid = format!("fld_{folder_idx:03}");
                let bid = format!("f_{i:06}");
                let name = format!("file_{i:06}.dat");
                let rel = format!("Folder_{folder_idx:03}/{name}");
                let on_disk = fs::symlink_metadata(disk_root.join(&rel)).unwrap();
                batch.push(TrackedItem {
                    box_id: bid,
                    sync_root_id: root.id,
                    parent_box_id: Some(fid),
                    item_type: ItemType::File,
                    rel_path: rel,
                    name,
                    size: on_disk.len() as i64,
                    sha1: sha1_stub.clone(),
                    etag: etag_stub.clone(),
                    remote_modified_at: None,
                    local_mtime_ns: openboxsync_core::transfers::metadata_mtime_ns(&on_disk),
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: None,
                    updated_at: now_s.clone(),
                    remote_name: None,
                });
            }
            store.bulk_upsert_tracked_items(&batch).unwrap();
        }
    }
    assert!(store.count_tracked_items_for_root(root.id).unwrap() >= 200_000);
    drop(store);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": "cursor-200k",
            "entries": []
        })))
        .mount(&server)
        .await;

    let env = StartupEnvironment {
        app_paths: paths.clone(),
        real_user_home: RealUserHome::from_path(real_home.clone()),
        machine_id: "machine-badge-200k".to_string(),
        mount_table: host_mt,
        current_exec: Some(tmp.path().join("openboxsync")),
        now: chrono::Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    };
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let st = daemon.status().await;
        if st.phase == DaemonPhase::Idle && st.queued_operations_total == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "start did not settle: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Concurrently hammer the daemon's SQLite write connection with metadata writes while
    // measuring badge IPC round-trips to prove dedicated read-only WAL connections never stall.
    let stop_writer = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_w_c = Arc::clone(&stop_writer);
    let paths_w = paths.clone();
    let writer_handle = tokio::task::spawn_blocking(move || {
        let writer_store = StateStore::open_in_app_paths(&paths_w).unwrap();
        let mut seq = 0u64;
        while !stop_w_c.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = writer_store.set_meta("perf_probe_seq", &seq.to_string());
            seq += 1;
            std::thread::sleep(Duration::from_millis(2));
        }
    });

    let probe_paths = vec![
        disk_root
            .join("Folder_000/file_000000.dat")
            .display()
            .to_string(),
        disk_root
            .join("Folder_100/file_100000.dat")
            .display()
            .to_string(),
        disk_root
            .join("Folder_199/file_199999.dat")
            .display()
            .to_string(),
        disk_root.join("Folder_100").display().to_string(),
        real_home
            .join("outside_untracked.txt")
            .display()
            .to_string(),
    ];

    // Warm up 2 queries before collecting P99 latency samples.
    for _ in 0..2 {
        let _ = IpcClient::send(
            &sock,
            &IpcRequest::QueryPathBadges {
                paths: probe_paths.clone(),
            },
        )
        .await
        .unwrap();
    }

    let mut samples_us: Vec<u128> = Vec::with_capacity(40);
    for _ in 0..40 {
        let t0 = std::time::Instant::now();
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::QueryPathBadges {
                paths: probe_paths.clone(),
            },
        )
        .await
        .unwrap();
        let elapsed_us = t0.elapsed().as_micros();
        samples_us.push(elapsed_us);
        let IpcResponse::Ok(IpcPayload::PathBadges(entries)) = resp else {
            panic!("expected PathBadges, got {resp:?}");
        };
        assert_eq!(entries.len(), probe_paths.len());
        assert_eq!(entries[0].status, PathBadgeStatus::Offline);
        assert_eq!(entries[1].status, PathBadgeStatus::Offline);
        assert_eq!(entries[2].status, PathBadgeStatus::Offline);
        assert_eq!(entries[3].status, PathBadgeStatus::Offline);
        assert_eq!(entries[4].status, PathBadgeStatus::Untracked);
    }

    stop_writer.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = writer_handle.await;

    samples_us.sort_unstable();
    let p50_ms = samples_us[samples_us.len() / 2] as f64 / 1000.0;
    let p99_idx = ((samples_us.len() * 99) / 100).min(samples_us.len() - 1);
    let p99_ms = samples_us[p99_idx] as f64 / 1000.0;

    // Standing badge P99 latency budget across 200K tracked items under concurrent WAL writes
    // (catches any O(N) table scan or reader-behind-writer lock regression immediately).
    let max_p99_ms = if cfg!(windows) && cfg!(debug_assertions) {
        120.0
    } else if cfg!(debug_assertions) {
        60.0
    } else {
        15.0
    };
    assert!(
        p99_ms < max_p99_ms,
        "200K-item QueryPathBadges P99 latency {p99_ms:.2} ms (P50={p50_ms:.2} ms) exceeded standing budget (< {max_p99_ms:.1} ms)"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[cfg(target_os = "linux")]
#[test]
fn test_python_gtk_extension_epoch_race_handle_equality_stderr_and_nonblocking_stat() {
    let tmp = TempDir::new().unwrap();
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations/filemanager-python/openboxsync_badges.py");
    assert!(script_path.is_file());

    let py_test = r#"
import importlib.util
import os
import queue
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.parse

ext_path = sys.argv[1]
work_dir = sys.argv[2]

idle_queue = queue.Queue()
timeout_calls = []
callbacks_fired = []
next_source_id = 1

fake_gi = types.ModuleType("gi")
fake_gi.require_version = lambda *_a, **_kw: None
fake_repo = types.ModuleType("gi.repository")
fake_gobject = types.ModuleType("gi.repository.GObject")
class _BaseGObject:
    pass
fake_gobject.GObject = _BaseGObject

fake_glib = types.ModuleType("gi.repository.GLib")
def _idle_add(fn, *args):
    global next_source_id
    sid = next_source_id
    next_source_id += 1
    idle_queue.put((fn, args))
    return sid

def _timeout_add(ms, fn, *args):
    global next_source_id
    sid = next_source_id
    next_source_id += 1
    timeout_calls.append(("ms", ms, fn, args))
    return sid

def _timeout_add_seconds(secs, fn, *args):
    global next_source_id
    sid = next_source_id
    next_source_id += 1
    timeout_calls.append(("secs", secs, fn, args))
    return sid

fake_glib.idle_add = _idle_add
fake_glib.timeout_add = _timeout_add
fake_glib.timeout_add_seconds = _timeout_add_seconds
fake_glib.source_remove = lambda _sid: True

fake_nautilus = types.ModuleType("gi.repository.Nautilus")
class _InfoProvider:
    pass
class _MenuProvider:
    pass
class _Menu:
    def __init__(self):
        self.items = []
    def append_item(self, item):
        self.items.append(item)
class _MenuItem:
    def __init__(self, name="", label="", tip="", icon=""):
        self.name = name
        self.label = label
        self.tip = tip
        self.icon = icon
        self.submenu = None
    def set_submenu(self, sub):
        self.submenu = sub
    def connect(self, *_a):
        pass
class _OpRes:
    COMPLETE = 0
    IN_PROGRESS = 1

fake_nautilus.InfoProvider = _InfoProvider
fake_nautilus.MenuProvider = _MenuProvider
fake_nautilus.Menu = _Menu
fake_nautilus.MenuItem = _MenuItem
fake_nautilus.OperationResult = _OpRes
fake_nautilus.info_provider_update_complete_invoke = lambda *a: callbacks_fired.append(a)

fake_repo.GObject = fake_gobject
fake_repo.GLib = fake_glib
fake_repo.Nautilus = fake_nautilus
fake_gi.repository = fake_repo

sys.modules["gi"] = fake_gi
sys.modules["gi.repository"] = fake_repo
sys.modules["gi.repository.GObject"] = fake_gobject
sys.modules["gi.repository.GLib"] = fake_glib
sys.modules["gi.repository.Nautilus"] = fake_nautilus
sys.modules.pop("gi.repository.Gio", None)

spec = importlib.util.spec_from_file_location("obs_gtk_ext_test", ext_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def drain_idle(expected_min=1, timeout_secs=2.0):
    ran = 0
    deadline = time.monotonic() + timeout_secs
    while ran < expected_min and time.monotonic() < deadline:
        rem = max(0.01, deadline - time.monotonic())
        try:
            fn, args = idle_queue.get(timeout=rem)
        except queue.Empty:
            break
        fn(*args)
        ran += 1
    while True:
        try:
            fn, args = idle_queue.get_nowait()
        except queue.Empty:
            break
        fn(*args)
        ran += 1
    return ran


class _FakeFileInfo:
    def __init__(self, path):
        self._path = path
        self.emblems = []
        self.invalidated = 0
        self.invalidated_threads = []
    def get_uri(self):
        return "file://" + urllib.parse.quote(self._path)
    def add_emblem(self, e):
        self.emblems.append(e)
    def invalidate_extension_info(self):
        self.invalidated += 1
        self.invalidated_threads.append(threading.get_ident())


class _HashableHandle:
    def __init__(self, ptr):
        self.ptr = ptr
    def __eq__(self, other):
        return isinstance(other, _HashableHandle) and self.ptr == other.ptr
    def __hash__(self):
        return hash(self.ptr)


class _UnhashableHandle:
    __hash__ = None
    def __init__(self, ptr):
        self.ptr = ptr
    def __eq__(self, other):
        return isinstance(other, _UnhashableHandle) and self.ptr == other.ptr


class _MismatchedHashHandle:
    """Simulates a C-extension wrapper whose __eq__ compares C pointers while __hash__ hashes id(self)."""
    def __init__(self, ptr):
        self.ptr = ptr
    def __eq__(self, other):
        return isinstance(other, _MismatchedHashHandle) and self.ptr == other.ptr
    def __hash__(self):
        return id(self)


class GtkBadgeExtensionFixesTest(unittest.TestCase):
    def setUp(self):
        while not idle_queue.empty():
            idle_queue.get_nowait()
        timeout_calls.clear()
        callbacks_fired.clear()
        mod._VISIBLE_ROOT_REFS.clear()
        mod._SYNCING_REFS.clear()
        mod._SYNCING_TIMER_ACTIVE = False
        mod._CACHE.invalidate(None)
        with mod._BADGE_EPOCH_LOCK:
            mod._LAST_BADGE_EPOCH = None
            mod._LAST_VISIBLE_BADGE_EPOCH = None

    def test_epoch_lock_and_visible_invalidation_race(self):
        existing = os.path.join(work_dir, "visible_epoch.txt")
        with open(existing, "w", encoding="utf-8") as fh:
            fh.write("v1")
        fi = _FakeFileInfo(existing)
        mod._remember_visible_root_ref(existing, fi)
        mod._CACHE.put_many({existing: {"path": existing, "status": "offline", "sync_root_id": 1}})

        # Initial observation of epoch "0" sets baseline without spuriously invalidating.
        self.assertEqual(mod._sync_cache_epoch({"badge_epoch": "0"}), "0")
        self.assertEqual(fi.invalidated, 0)

        # Transition "0" -> "1" must also be treated as a real change (no "0" sentinel blind spot).
        self.assertTrue(mod._handle_badge_epoch_change({"badge_epoch": "1"}, invalidate_visible=True))
        drain_idle(1)
        self.assertEqual(fi.invalidated, 1)

        # Now test the exact race: worker sees epoch "2" via _sync_cache_epoch (invalidate_visible=False)
        # BEFORE the debounced main-loop _handle_badge_epoch_change(..., invalidate_visible=True) runs.
        mod._CACHE.put_many({existing: {"path": existing, "status": "offline", "sync_root_id": 1}})
        self.assertEqual(mod._sync_cache_epoch({"badge_epoch": "2"}), "2")
        self.assertIsNone(mod._CACHE.get(existing), "worker epoch bump must invalidate cache")
        self.assertEqual(fi.invalidated, 1, "worker must not touch visible refs directly")

        # Debounced main-loop flush runs for epoch "2" and MUST still invalidate visible refs!
        self.assertTrue(mod._handle_badge_epoch_change({"badge_epoch": "2"}, invalidate_visible=True))
        drain_idle(1)
        self.assertEqual(fi.invalidated, 2, "visible ref invalidation must not be stolen by _sync_cache_epoch")

        # Repeat flush for the same epoch "2" is a no-op.
        self.assertFalse(mod._handle_badge_epoch_change({"badge_epoch": "2"}, invalidate_visible=True))
        self.assertEqual(fi.invalidated, 2)

        # Concurrent stress across 8 worker threads + main-thread visible flushes.
        errors = []
        def _worker(tid):
            try:
                for ep in range(3, 21):
                    mod._sync_cache_epoch({"badge_epoch": str(ep)})
            except Exception as exc:
                errors.append(exc)
        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertTrue(mod._handle_badge_epoch_change({"badge_epoch": "20"}, invalidate_visible=True))
        drain_idle(1)
        self.assertGreaterEqual(fi.invalidated, 3)

        # Stale in-flight worker completion must complete handle without applying stale emblem
        # and schedule a main-loop invalidation for re-query.
        fi_stale = _FakeFileInfo(existing)
        mod._CACHE.put_many({existing: {"path": existing, "status": "offline", "sync_root_id": 1}})
        batch = [(existing, object(), _HashableHandle(99), object(), fi_stale)]
        mod._BATCHER._complete_on_main_loop(batch, True, stale_epoch=True)
        self.assertEqual(fi_stale.emblems, [], "stale batch must not apply stale emblem")
        self.assertEqual(len(callbacks_fired), 1, "stale batch must still complete async handle")
        drain_idle(1)
        self.assertEqual(fi_stale.invalidated, 1, "stale batch must schedule main-loop re-invalidation")

        # Worker-to-main-loop epoch bump TOCTOU: worker fetches under epoch "20" for a brand-new
        # item NOT yet in _VISIBLE_ROOT_REFS, caches it, and queues _complete_on_main_loop(..., "20");
        # BEFORE the idle callback runs on the GTK main loop, epoch bumps to "21" and wipes _CACHE.
        # _complete_on_main_loop must recompute staleness on the main loop and re-invalidate the
        # item instead of completing silently with zero emblem and zero _VISIBLE_ROOT_REFS tracking.
        fresh_path = os.path.join(work_dir, "newly_opened_epoch_race.txt")
        with open(fresh_path, "w", encoding="utf-8") as fh:
            fh.write("fresh")
        fi_fresh = _FakeFileInfo(fresh_path)
        self.assertNotIn(fresh_path, mod._VISIBLE_ROOT_REFS)
        mod._CACHE.put_many({fresh_path: {"path": fresh_path, "status": "offline", "sync_root_id": 1}})
        fresh_batch = [(fresh_path, object(), _HashableHandle(101), object(), fi_fresh)]

        # Simulate epoch bump "20" -> "21" occurring BEFORE _complete_on_main_loop runs.
        self.assertTrue(mod._handle_badge_epoch_change({"badge_epoch": "21"}, invalidate_visible=True))
        drain_idle(1)
        self.assertEqual(fi_fresh.invalidated, 0, "untracked new item was not yet in _VISIBLE_ROOT_REFS")
        self.assertIsNone(mod._CACHE.get(fresh_path), "epoch bump wiped cache before main-loop completion")

        cb_before = len(callbacks_fired)
        mod._BATCHER._complete_on_main_loop(fresh_batch, True, "20")
        self.assertEqual(fi_fresh.emblems, [], "interleaved stale batch must not apply stale emblem")
        self.assertEqual(len(callbacks_fired), cb_before + 1, "must still complete async handle")
        drain_idle(1)
        self.assertEqual(
            fi_fresh.invalidated,
            1,
            "main-loop epoch check must schedule re-invalidation for newly opened item",
        )

        # Even if the epoch string matches ("21"), an evicted/missing cache entry when ipc_ok=True
        # (e.g. concurrent invalidation between put_many and idle_add) must trigger re-invalidation
        # rather than silently leaving the item unbadged.
        fi_evicted = _FakeFileInfo(fresh_path)
        self.assertIsNone(mod._CACHE.get(fresh_path))
        cb_before2 = len(callbacks_fired)
        mod._BATCHER._complete_on_main_loop(
            [(fresh_path, object(), _HashableHandle(102), object(), fi_evicted)],
            True,
            "21",
        )
        self.assertEqual(fi_evicted.emblems, [])
        self.assertEqual(len(callbacks_fired), cb_before2 + 1)
        drain_idle(1)
        self.assertEqual(
            fi_evicted.invalidated,
            1,
            "ipc_ok=True with missing cache entry must re-invalidate file_info instead of dropping badge",
        )

    def test_handle_value_equality_for_recreated_wrappers(self):
        batcher = mod._BATCHER
        self.assertIsNotNone(batcher)
        p = os.path.join(work_dir, "handle_item.txt")
        fi = _FakeFileInfo(p)

        for cls, ptr in (
            (_HashableHandle, 0x1001),
            (_UnhashableHandle, 0x2002),
            (_MismatchedHashHandle, 0x3003),
        ):
            w1 = cls(ptr)
            w2 = cls(ptr)
            self.assertIsNot(w1, w2)
            self.assertNotEqual(id(w1), id(w2))
            self.assertEqual(w1, w2)

            # Cancel via recreated wrapper w2 while w1 is in-flight: must match by value equality!
            batcher.cancel(w2)
            self.assertTrue(batcher.is_cancelled(w1), f"{cls.__name__} failed is_cancelled match")
            self.assertFalse(batcher.is_cancelled(cls(ptr + 1)))

            before_cb = len(callbacks_fired)
            batcher._complete_on_main_loop([(p, object(), w1, object(), fi)], True)
            self.assertEqual(
                len(callbacks_fired),
                before_cb,
                f"{cls.__name__} cancelled handle must not invoke completion callback",
            )
            self.assertFalse(
                batcher.is_cancelled(w1),
                f"{cls.__name__} cancelled handle should be consumed on completion",
            )

            # Re-enqueuing a reused pointer value clears any stale cancelled record via sequence order.
            batcher.cancel(w1)
            self.assertTrue(batcher.is_cancelled(w2))
            with batcher._cond:
                batcher._op_seq += 1
                new_seq = batcher._op_seq
                batcher._record_enqueue_locked(w2, new_seq)
            self.assertFalse(batcher.is_cancelled(w1))
            batcher._complete_on_main_loop([(p, object(), w2, object(), fi, new_seq)], True)
            self.assertEqual(len(callbacks_fired), before_cb + 1)

        # Pending queue cancellation also matches by value equality across recreated
        # mismatched-hash C-extension wrappers.
        with batcher._cond:
            batcher._pending.clear()
            batcher._cancelled_hashable.clear()
            batcher._cancelled_unhashable.clear()
            batcher._reenqueued_hashable.clear()
            batcher._reenqueued_unhashable.clear()
            batcher._live_ops_hashable.clear()
            batcher._live_ops_unhashable.clear()
            p1 = _MismatchedHashHandle(0x4004)
            p2 = _MismatchedHashHandle(0x4004)
            batcher._op_seq += 1
            p_seq = batcher._op_seq
            batcher._record_enqueue_locked(p1, p_seq)
            batcher._pending.append((p, object(), p1, object(), fi, p_seq))
        batcher.cancel(p2)
        with batcher._cond:
            drained_mismatch = batcher._drain_batch_locked()
            self.assertEqual(
                drained_mismatch,
                [],
                "cancel(p2) must drop matching _MismatchedHashHandle p1 on drain",
            )
            self.assertEqual(len(batcher._cancelled_unhashable), 0)
            self.assertEqual(len(batcher._live_ops_unhashable), 0)

        # Interleaved stale completion must NOT wipe a newer cancellation for a later queued op,
        # re-enqueuing while an older cancelled op is in-flight must still suppress the older op,
        # and a single cancel must drop multiple queued ops for the same handle.
        for cls, ptr in (
            (_HashableHandle, 0x5005),
            (_MismatchedHashHandle, 0x6006),
        ):
            # Case A: enqueue(1) -> drain -> cancel(2) -> enqueue(3) -> cancel(4) -> complete(1) -> drain(3)
            with batcher._cond:
                h_op1 = cls(ptr)
                batcher._op_seq += 1
                seq1 = batcher._op_seq
                batcher._record_enqueue_locked(h_op1, seq1)
                batcher._pending.append((p, object(), h_op1, object(), fi, seq1))
                in_flight = batcher._drain_batch_locked()
                self.assertEqual(len(in_flight), 1)
            batcher.cancel(cls(ptr))
            with batcher._cond:
                h_op2 = cls(ptr)
                batcher._op_seq += 1
                seq2 = batcher._op_seq
                batcher._record_enqueue_locked(h_op2, seq2)
                batcher._pending.append((p, object(), h_op2, object(), fi, seq2))
            batcher.cancel(cls(ptr))

            before_cb = len(callbacks_fired)
            batcher._complete_on_main_loop(in_flight, True)
            self.assertEqual(len(callbacks_fired), before_cb)
            self.assertTrue(
                batcher.is_cancelled(cls(ptr)),
                f"{cls.__name__} completion of stale op1 must not wipe newer cancel for op2",
            )
            with batcher._cond:
                self.assertEqual(
                    batcher._drain_batch_locked(),
                    [],
                    f"{cls.__name__} cancelled op2 must still be dropped on drain",
                )
                self.assertFalse(batcher._is_cancelled_locked(cls(ptr)))

            # Case B: enqueue(1) -> drain -> cancel(2) -> enqueue(3) -> drain(3) -> complete(1) suppressed, complete(3) runs
            with batcher._cond:
                h_old = cls(ptr + 0x10)
                batcher._op_seq += 1
                s_old = batcher._op_seq
                batcher._record_enqueue_locked(h_old, s_old)
                batcher._pending.append((p, object(), h_old, object(), fi, s_old))
                batch_old = batcher._drain_batch_locked()
            batcher.cancel(cls(ptr + 0x10))
            with batcher._cond:
                h_new = cls(ptr + 0x10)
                batcher._op_seq += 1
                s_new = batcher._op_seq
                batcher._record_enqueue_locked(h_new, s_new)
                batcher._pending.append((p, object(), h_new, object(), fi, s_new))
                self.assertFalse(batcher._is_cancelled_locked(cls(ptr + 0x10)))
                batch_new = batcher._drain_batch_locked()
                self.assertEqual(len(batch_new), 1)
            before_cb = len(callbacks_fired)
            batcher._complete_on_main_loop(batch_old, True)
            self.assertEqual(len(callbacks_fired), before_cb, "stale cancelled op must stay suppressed after re-enqueue")
            batcher._complete_on_main_loop(batch_new, True)
            self.assertEqual(len(callbacks_fired), before_cb + 1, "fresh re-enqueued op must complete")
            with batcher._cond:
                self.assertFalse(batcher._is_cancelled_locked(cls(ptr + 0x10)))

            # Case C: two queued ops + one cancel must drop BOTH ops and clean up afterwards.
            with batcher._cond:
                for _ in range(2):
                    h_dup = cls(ptr)
                    batcher._op_seq += 1
                    s_dup = batcher._op_seq
                    batcher._record_enqueue_locked(h_dup, s_dup)
                    batcher._pending.append((p, object(), h_dup, object(), fi, s_dup))
            batcher.cancel(cls(ptr))
            with batcher._cond:
                self.assertEqual(
                    batcher._drain_batch_locked(),
                    [],
                    f"{cls.__name__} single cancel must drop all earlier queued ops",
                )
                self.assertFalse(batcher._is_cancelled_locked(cls(ptr)))

        # Deque + O(1) lazy cancel: cancelling 2,000 queued items does NOT O(N^2)-scan _pending,
        # drops all cancelled handles on drain, and keeps uncancelled handles intact!
        with batcher._cond:
            batcher._pending.clear()
            batcher._cancelled_hashable.clear()
            batcher._cancelled_unhashable.clear()
            batcher._reenqueued_hashable.clear()
            batcher._reenqueued_unhashable.clear()
            batcher._live_ops_hashable.clear()
            batcher._live_ops_unhashable.clear()

            cancelled_pairs = []
            for i in range(2000):
                batcher._op_seq += 1
                seq = batcher._op_seq
                h_enq = _HashableHandle(0x10000 + i)
                h_can = _HashableHandle(0x10000 + i)
                batcher._record_enqueue_locked(h_enq, seq)
                batcher._pending.append((p, object(), h_enq, object(), fi, seq))
                cancelled_pairs.append((h_enq, h_can))
            # Also enqueue one live item + one unhashable cancelled item.
            batcher._op_seq += 1
            live_handle = _HashableHandle(0x99999)
            live_seq = batcher._op_seq
            batcher._record_enqueue_locked(live_handle, live_seq)
            batcher._pending.append((p, object(), live_handle, object(), fi, live_seq))
            batcher._op_seq += 1
            unhash_enq = _UnhashableHandle(0x88888)
            unhash_can = _UnhashableHandle(0x88888)
            unhash_seq = batcher._op_seq
            batcher._record_enqueue_locked(unhash_enq, unhash_seq)
            batcher._pending.append((p, object(), unhash_enq, object(), fi, unhash_seq))

        t0 = time.monotonic()
        for _, h_can in cancelled_pairs:
            batcher.cancel(h_can)
        batcher.cancel(unhash_can)
        cancel_elapsed = time.monotonic() - t0
        self.assertLess(
            cancel_elapsed,
            0.5,
            f"2,000 O(1) cancels should finish far faster than O(N^2) (took {cancel_elapsed:.3f}s)",
        )
        with batcher._cond:
            drained = batcher._drain_batch_locked()
            self.assertEqual(len(drained), 1, f"expected only 1 live item after drain, got {len(drained)}")
            self.assertEqual(drained[0][2], live_handle)
            self.assertEqual(len(batcher._pending), 0)
            self.assertEqual(len(batcher._cancelled_hashable), 0)
            self.assertEqual(len(batcher._cancelled_unhashable), 0)
            self.assertEqual(len(batcher._live_ops_hashable), 1)
            self.assertEqual(len(batcher._live_ops_unhashable), 0)
        batcher._complete_on_main_loop(drained, True)
        with batcher._cond:
            self.assertEqual(len(batcher._live_ops_hashable), 0)

    def test_empty_and_whitespace_stderr_guard(self):
        self.assertIsNone(mod._extract_first_error_line(None))
        self.assertIsNone(mod._extract_first_error_line(""))
        self.assertIsNone(mod._extract_first_error_line("   \n\t\r\n  "))
        self.assertEqual(
            mod._extract_first_error_line("\n  First error message  \nSecond line\n"),
            "First error message",
        )
        self.assertEqual(len(mod._extract_first_error_line("x" * 350)), 200)

        ext = mod.OpenBoxSyncExtension()
        fi = _FakeFileInfo(os.path.join(work_dir, "stderr_item.txt"))
        notifications = []
        orig_notify = mod._notify_desktop
        orig_run = mod.subprocess.run
        orig_cfg = mod.resolve_runtime_config
        try:
            mod._notify_desktop = lambda title, body, is_error=False: notifications.append(
                (title, body, is_error)
            )
            mod.resolve_runtime_config = lambda **_kw: {
                "real_home": work_dir,
                "socket_path": os.path.join(work_dir, "run.sock"),
                "exec_path": "/bin/true",
                "state_root": "",
                "badge_epoch": "1",
            }

            class _FakeRes:
                def __init__(self, rc, stderr):
                    self.returncode = rc
                    self.stderr = stderr

            # Case 1: returncode == 2 with whitespace-only stderr must NOT raise IndexError!
            mod.subprocess.run = lambda *_a, **_kw: _FakeRes(2, "   \n\n\t  ")
            ext._spawn_cli_action(None, ["pin", "--notify"], [fi._path], [fi], True)
            drain_idle(1)
            self.assertEqual(notifications, [], "whitespace-only stderr must not trigger error notification or IndexError")
            self.assertEqual(fi.invalidated, 1)

            # Case 2: returncode == 2 with real stderr notifies first non-empty line.
            mod.subprocess.run = lambda *_a, **_kw: _FakeRes(2, "\n  Permission denied  \nignored")
            ext._spawn_cli_action(None, ["pin", "--notify"], [fi._path], [fi], True)
            drain_idle(1)
            self.assertEqual(notifications, [("OpenBoxSync Error", "Permission denied", True)])
            self.assertEqual(fi.invalidated, 2)
        finally:
            mod._notify_desktop = orig_notify
            mod.subprocess.run = orig_run
            mod.resolve_runtime_config = orig_cfg

    def test_blocking_path_exists_runs_off_gtk_main_thread(self):
        alive_path = os.path.join(work_dir, "still_here.txt")
        gone_path = os.path.join(work_dir, "already_deleted.txt")
        with open(alive_path, "w", encoding="utf-8") as fh:
            fh.write("ok")

        main_tid = threading.get_ident()
        probe_threads = []
        real_exists = os.path.exists

        def _slow_exists(path):
            if path in (alive_path, gone_path):
                probe_threads.append((path, threading.get_ident()))
                time.sleep(0.15)
            return real_exists(path)

        orig_exists = os.path.exists
        os.path.exists = _slow_exists
        try:
            # 1. Visible invalidation must NOT block main thread on os.path.exists.
            fi_alive = _FakeFileInfo(alive_path)
            fi_gone = _FakeFileInfo(gone_path)
            mod._remember_visible_root_ref(alive_path, fi_alive)
            mod._remember_visible_root_ref(gone_path, fi_gone)

            t0 = time.monotonic()
            mod._invalidate_tracked_visible_refs()
            dt = time.monotonic() - t0
            self.assertLess(dt, 0.08, f"_invalidate_tracked_visible_refs blocked main thread ({dt:.3f}s)")

            drain_idle(1, timeout_secs=2.0)
            self.assertEqual(fi_alive.invalidated, 1)
            self.assertEqual(fi_alive.invalidated_threads, [main_tid])
            self.assertEqual(fi_gone.invalidated, 0)
            self.assertNotIn(gone_path, mod._VISIBLE_ROOT_REFS)
            self.assertIn(alive_path, mod._VISIBLE_ROOT_REFS)
            self.assertTrue(probe_threads, "expected os.path.exists probes to run")
            for probed_path, tid in probe_threads:
                self.assertNotEqual(
                    tid,
                    main_tid,
                    f"os.path.exists({probed_path}) ran on GTK main thread!",
                )

            # 2. Syncing poll must also run os.path.exists off the GTK main thread.
            probe_threads.clear()
            timeout_calls.clear()
            fi_sync = _FakeFileInfo(alive_path)
            fi_sync_gone = _FakeFileInfo(gone_path)
            mod._SYNCING_REFS[alive_path] = (mod._make_file_ref(fi_sync), 0)
            mod._SYNCING_REFS[gone_path] = (mod._make_file_ref(fi_sync_gone), 0)
            mod._SYNCING_TIMER_ACTIVE = True

            t1 = time.monotonic()
            mod._poll_syncing_refs()
            dt2 = time.monotonic() - t1
            self.assertLess(dt2, 0.08, f"_poll_syncing_refs blocked main thread ({dt2:.3f}s)")

            drain_idle(1, timeout_secs=2.0)
            self.assertEqual(fi_sync.invalidated, 1)
            self.assertEqual(fi_sync.invalidated_threads, [main_tid])
            self.assertEqual(fi_sync_gone.invalidated, 0)
            self.assertNotIn(gone_path, mod._SYNCING_REFS)
            self.assertIn(alive_path, mod._SYNCING_REFS)
            self.assertEqual(mod._SYNCING_REFS[alive_path][1], 1)
            self.assertTrue(timeout_calls, "syncing poll must reschedule timer for active syncing ref")
            for probed_path, tid in probe_threads:
                self.assertNotEqual(
                    tid,
                    main_tid,
                    f"syncing poll os.path.exists({probed_path}) ran on GTK main thread!",
                )
        finally:
            os.path.exists = orig_exists


suite = unittest.defaultTestLoader.loadTestsFromTestCase(GtkBadgeExtensionFixesTest)
res = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if res.wasSuccessful() else 1)
"#;

    let out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("-c")
        .arg(py_test)
        .arg(&script_path)
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "python GTK extension unit tests failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_dolphin_kf6_overlay_plugin_event_driven_watch_and_partial_eviction() {
    let kf6_header = Path::new("/usr/include/KF6/KIOCore/KOverlayIconPlugin");
    let kf6_header_alt = Path::new("/usr/include/KF6/KIOCore/koverlayiconplugin.h");
    if !kf6_header.exists() && !kf6_header_alt.exists() {
        eprintln!("skipping Dolphin KF6 runtime test: KF6KIOCore headers not installed");
        return;
    }
    if Command::new("cmake").arg("--version").output().is_err() {
        eprintln!("skipping Dolphin KF6 runtime test: cmake not installed");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let staged_src = tmp.path().join("dolphin-test-src");
    let build_dir = tmp.path().join("dolphin-test-build");
    let repo_plugin_src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/dolphin-badges");
    fs::create_dir_all(&staged_src).unwrap();
    for fname in [
        "openboxsync_dolphin_badges.h",
        "openboxsync_dolphin_badges.cpp",
        "openboxsync_dolphin_badges.json",
    ] {
        fs::copy(repo_plugin_src.join(fname), staged_src.join(fname)).unwrap();
    }

    let test_cmake = r#"cmake_minimum_required(VERSION 3.16)
project(openboxsync-dolphin-badges-test LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)
find_package(Qt6 REQUIRED COMPONENTS Core)
find_package(KF6CoreAddons REQUIRED)
find_package(KF6KIO REQUIRED)
add_executable(dolphin_badges_test
    test_main.cpp
    openboxsync_dolphin_badges.cpp
    openboxsync_dolphin_badges.h
)
target_link_libraries(dolphin_badges_test
    PRIVATE
        Qt6::Core
        KF6::CoreAddons
        KF6::KIOCore
)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(dolphin_badges_test PRIVATE -Wall -Wextra -Werror)
endif()
"#;
    fs::write(staged_src.join("CMakeLists.txt"), test_cmake).unwrap();

    let test_cpp = r#"#include "openboxsync_dolphin_badges.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

namespace {

class MockBadgeServer
{
public:
    explicit MockBadgeServer(const QString &socketPath)
        : m_socketPath(socketPath)
    {
        m_listenFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (m_listenFd < 0) {
            return;
        }
        const QByteArray encoded = QFile::encodeName(socketPath);
        ::unlink(encoded.constData());
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, encoded.constData(), static_cast<size_t>(encoded.size()));
        if (::bind(m_listenFd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0
            || ::listen(m_listenFd, 16) != 0) {
            ::close(m_listenFd);
            m_listenFd = -1;
            return;
        }
        m_thread = std::thread(&MockBadgeServer::run, this);
    }

    ~MockBadgeServer()
    {
        m_stop.store(true);
        if (m_thread.joinable()) {
            m_thread.join();
        }
        if (m_listenFd >= 0) {
            ::close(m_listenFd);
        }
        const QByteArray encoded = QFile::encodeName(m_socketPath);
        ::unlink(encoded.constData());
    }

    bool isListening() const { return m_listenFd >= 0; }

    void setDefaultStatus(const QString &status)
    {
        std::lock_guard<std::mutex> lk(m_statusMutex);
        m_defaultStatus = status;
    }

private:
    void run()
    {
        while (!m_stop.load()) {
            struct pollfd pfd { m_listenFd, POLLIN, 0 };
            const int rc = ::poll(&pfd, 1, 25);
            if (rc <= 0) {
                continue;
            }
            const int clientFd = ::accept4(m_listenFd, nullptr, nullptr, SOCK_CLOEXEC);
            if (clientFd < 0) {
                continue;
            }
            handleClient(clientFd);
            ::close(clientFd);
        }
    }

    void handleClient(int fd)
    {
        QByteArray reqBytes;
        char buf[4096];
        for (;;) {
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) {
                break;
            }
            reqBytes.append(buf, static_cast<qsizetype>(n));
            if (reqBytes.contains('\n')) {
                break;
            }
        }
        const qsizetype nl = reqBytes.indexOf('\n');
        if (nl >= 0) {
            reqBytes.truncate(nl);
        }
        const QJsonDocument reqDoc = QJsonDocument::fromJson(reqBytes);
        const QJsonArray paths = reqDoc.object().value(QStringLiteral("paths")).toArray();

        QString statusNow;
        {
            std::lock_guard<std::mutex> lk(m_statusMutex);
            statusNow = m_defaultStatus;
        }

        QJsonArray dataArr;
        for (const QJsonValue &v : paths) {
            QJsonObject entry;
            entry.insert(QStringLiteral("path"), v.toString());
            entry.insert(QStringLiteral("status"), statusNow);
            entry.insert(QStringLiteral("sync_root_id"), 1);
            dataArr.append(entry);
        }
        QJsonObject resp;
        resp.insert(QStringLiteral("status"), QStringLiteral("ok"));
        resp.insert(QStringLiteral("kind"), QStringLiteral("path_badges"));
        resp.insert(QStringLiteral("data"), dataArr);
        QByteArray payload = QJsonDocument(resp).toJson(QJsonDocument::Compact);
        payload.append('\n');

        ssize_t sent = 0;
        while (sent < payload.size()) {
            const ssize_t n = ::send(
                fd,
                payload.constData() + sent,
                static_cast<size_t>(payload.size() - sent),
                MSG_NOSIGNAL);
            if (n <= 0) {
                break;
            }
            sent += n;
        }
    }

    QString m_socketPath;
    int m_listenFd = -1;
    std::atomic<bool> m_stop{false};
    std::mutex m_statusMutex;
    QString m_defaultStatus = QStringLiteral("online_only");
    std::thread m_thread;
};

bool writeBadgesJsonAtomic(const QString &cfgDir, const QString &socketPath, quint64 epoch)
{
    QDir().mkpath(cfgDir);
    const QString finalPath = cfgDir + QStringLiteral("/badges.json");
    const QString tmpPath = finalPath + QStringLiteral(".tmp");
    QJsonObject obj;
    obj.insert(QStringLiteral("socket_path"), socketPath);
    obj.insert(QStringLiteral("badge_epoch"), static_cast<qint64>(epoch));
    QFile f(tmpPath);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }
    f.write(QJsonDocument(obj).toJson(QJsonDocument::Compact));
    f.close();
    const QByteArray src = QFile::encodeName(tmpPath);
    const QByteArray dst = QFile::encodeName(finalPath);
    return ::rename(src.constData(), dst.constData()) == 0;
}

bool waitUntil(int timeoutMs, const std::function<bool()> &pred)
{
    QElapsedTimer timer;
    timer.start();
    while (!pred()) {
        if (timer.elapsed() >= timeoutMs) {
            return false;
        }
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        ::usleep(10000);
    }
    return true;
}

} // namespace

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);

    QTemporaryDir tempDir;
    if (!tempDir.isValid()) {
        std::fprintf(stderr, "failed to create temp dir\n");
        return 1;
    }

    const QString fakeHome = tempDir.path() + QStringLiteral("/home");
    const QString cfgDir = fakeHome + QStringLiteral("/.config/openboxsync");
    const QString sockPath = tempDir.path() + QStringLiteral("/run.sock");
    QDir().mkpath(cfgDir);

    MockBadgeServer server(sockPath);
    if (!server.isListening()) {
        std::fprintf(stderr, "mock badge server failed to listen\n");
        return 1;
    }
    if (!writeBadgesJsonAtomic(cfgDir, sockPath, 1)) {
        std::fprintf(stderr, "failed to write initial badges.json\n");
        return 1;
    }

    OpenBoxSyncOverlayPlugin plugin(nullptr, fakeHome);
    QHash<QUrl, QStringList> lastEmitted;
    QHash<QUrl, int> emptyEmitCount;
    QObject::connect(
        &plugin,
        &KOverlayIconPlugin::overlaysChanged,
        &app,
        [&lastEmitted, &emptyEmitCount](const QUrl &url, const QStringList &overlays) {
            lastEmitted.insert(url, overlays);
            if (overlays.isEmpty()) {
                emptyEmitCount[url] = emptyEmitCount.value(url, 0) + 1;
            }
        });

    // Part 1: Event-driven QFileSystemWatcher on atomic rename + watcher re-arming.
    const QUrl watchedUrl = QUrl::fromLocalFile(tempDir.path() + QStringLiteral("/box/doc.txt"));
    plugin.getOverlays(watchedUrl);
    if (!waitUntil(3000, [&] {
            return lastEmitted.value(watchedUrl) == QStringList{QStringLiteral("cloud-download")};
        })) {
        std::fprintf(stderr, "initial online_only overlay was not emitted\n");
        return 1;
    }

    // Idle with 0 syncing entries: bump badges.json via atomic rename -> must auto-refresh
    // with ZERO additional getOverlays() calls!
    server.setDefaultStatus(QStringLiteral("offline"));
    if (!writeBadgesJsonAtomic(cfgDir, sockPath, 2)) {
        std::fprintf(stderr, "failed atomic rename #1\n");
        return 1;
    }
    if (!waitUntil(3000, [&] {
            return lastEmitted.value(watchedUrl) == QStringList{QStringLiteral("emblem-checked")};
        })) {
        std::fprintf(stderr, "event-driven watch did not refresh overlay after atomic rename #1\n");
        return 1;
    }

    // Second atomic rename: proves QFileSystemWatcher cleanly re-added badges.json after rename #1!
    server.setDefaultStatus(QStringLiteral("error"));
    if (!writeBadgesJsonAtomic(cfgDir, sockPath, 3)) {
        std::fprintf(stderr, "failed atomic rename #2\n");
        return 1;
    }
    if (!waitUntil(3000, [&] {
            return lastEmitted.value(watchedUrl) == QStringList{QStringLiteral("emblem-error")};
        })) {
        std::fprintf(stderr, "event-driven watch did not re-arm after atomic rename #1\n");
        return 1;
    }

    // Part 2: Bounded partial LRU eviction preserves hot entries instead of wiping all 8,192 entries.
    server.setDefaultStatus(QStringLiteral("offline"));
    const int kColdCount = 8100;
    const int kHotCount = 80;
    const int kOverflowCount = 250;

    for (int start = 0; start < kColdCount; start += 450) {
        const int end = qMin(kColdCount, start + 450);
        QUrl lastUrl;
        for (int i = start; i < end; ++i) {
            lastUrl = QUrl::fromLocalFile(
                tempDir.path() + QStringLiteral("/box/cold_%1.dat").arg(i));
            plugin.getOverlays(lastUrl);
        }
        if (!waitUntil(5000, [&] { return lastEmitted.contains(lastUrl); })) {
            std::fprintf(stderr, "timed out populating cold cache chunk ending at %d\n", end);
            return 1;
        }
    }

    QList<QUrl> hotUrls;
    hotUrls.reserve(kHotCount);
    for (int i = 0; i < kHotCount; ++i) {
        const QUrl u = QUrl::fromLocalFile(
            tempDir.path() + QStringLiteral("/box/hot_%1.dat").arg(i));
        hotUrls.append(u);
        plugin.getOverlays(u);
    }
    if (!waitUntil(5000, [&] { return lastEmitted.contains(hotUrls.last()); })) {
        std::fprintf(stderr, "timed out populating hot entries\n");
        return 1;
    }

    // Touch all hot entries again so they hold the highest lastAccessSeq.
    for (const QUrl &u : hotUrls) {
        if (plugin.getOverlays(u).isEmpty()) {
            std::fprintf(stderr, "expected hot entry to be cached before overflow\n");
            return 1;
        }
    }

    // Trigger cache overflow (> 8,192 entries) -> bounded partial eviction must run.
    QUrl lastOverflowUrl;
    for (int i = 0; i < kOverflowCount; ++i) {
        lastOverflowUrl = QUrl::fromLocalFile(
            tempDir.path() + QStringLiteral("/box/overflow_%1.dat").arg(i));
        plugin.getOverlays(lastOverflowUrl);
    }
    if (!waitUntil(5000, [&] { return lastEmitted.contains(lastOverflowUrl); })) {
        std::fprintf(stderr, "timed out populating overflow entries\n");
        return 1;
    }

    // All 80 hot entries must remain cached (partial eviction, NOT a full-cache wipe!).
    int hotHits = 0;
    for (const QUrl &u : hotUrls) {
        if (!plugin.getOverlays(u).isEmpty()) {
            ++hotHits;
        }
    }
    if (hotHits != kHotCount) {
        std::fprintf(
            stderr,
            "expected all %d hot entries to survive partial eviction, got %d\n",
            kHotCount,
            hotHits);
        return 1;
    }

    // Earliest cold entries must have been evicted to keep cache bounded.
    int coldEvicted = 0;
    for (int i = 0; i < 100; ++i) {
        const QUrl coldUrl = QUrl::fromLocalFile(
            tempDir.path() + QStringLiteral("/box/cold_%1.dat").arg(i));
        if (plugin.getOverlays(coldUrl).isEmpty()) {
            ++coldEvicted;
        }
    }
    if (coldEvicted < 90) {
        std::fprintf(
            stderr,
            "expected earliest cold entries to be evicted (bounded cache), only %d/100 evicted\n",
            coldEvicted);
        return 1;
    }

    // Part 3: At the 8,192 cache cap + epoch bump (which marks all cached entries expiresAtMs=0),
    // transitioning a badged item to "ignored" (empty overlays) must STILL emit
    // overlaysChanged(url, {}) rather than losing prevEntry.overlays to pre-loop eviction!
    server.setDefaultStatus(QStringLiteral("offline"));
    const QUrl ignoreTargetUrl =
        QUrl::fromLocalFile(tempDir.path() + QStringLiteral("/box/cap_ignore_target.dat"));
    plugin.getOverlays(ignoreTargetUrl);
    if (!waitUntil(3000, [&] {
            return lastEmitted.value(ignoreTargetUrl) == QStringList{QStringLiteral("emblem-checked")};
        })) {
        std::fprintf(stderr, "timed out caching cap_ignore_target.dat as offline\n");
        return 1;
    }
    // Refill cache into [7,944..8,045] (below 8,192 so no eviction happens yet, while
    // m_cache.size() + kMaxLiveWatchPaths(512) > 8,192 is guaranteed on the epoch bump below!).
    for (int start = 0; start < 1800; start += 450) {
        const int end = qMin(1800, start + 450);
        QUrl lastFill;
        for (int i = start; i < end; ++i) {
            lastFill = QUrl::fromLocalFile(
                tempDir.path() + QStringLiteral("/box/capfill_%1.dat").arg(i));
            plugin.getOverlays(lastFill);
        }
        if (!waitUntil(5000, [&] { return lastEmitted.contains(lastFill); })) {
            std::fprintf(stderr, "timed out refilling cache at %d\n", end);
            return 1;
        }
    }
    // Keep ignoreTargetUrl among the most-recently-accessed entries so epoch bump refreshes it.
    if (plugin.getOverlays(ignoreTargetUrl) != QStringList{QStringLiteral("emblem-checked")}) {
        std::fprintf(stderr, "expected cap_ignore_target.dat to stay cached before epoch bump\n");
        return 1;
    }

    const int emptyBefore = emptyEmitCount.value(ignoreTargetUrl, 0);
    server.setDefaultStatus(QStringLiteral("ignored"));
    if (!writeBadgesJsonAtomic(cfgDir, sockPath, 4)) {
        std::fprintf(stderr, "failed atomic rename #3 for cap+epoch ignore test\n");
        return 1;
    }
    if (!waitUntil(4000, [&] {
            return emptyEmitCount.value(ignoreTargetUrl, 0) > emptyBefore
                && lastEmitted.value(ignoreTargetUrl).isEmpty();
        })) {
        std::fprintf(
            stderr,
            "overlaysChanged(url, {}) did NOT fire for badged->ignored transition at 8192 cap + epoch bump (emptyCount=%d, lastLen=%lld)\n",
            emptyEmitCount.value(ignoreTargetUrl, 0),
            static_cast<long long>(lastEmitted.value(ignoreTargetUrl).size()));
        return 1;
    }

    return 0;
}
"#;
    fs::write(staged_src.join("test_main.cpp"), test_cpp).unwrap();

    let cfg_out = Command::new("cmake")
        .arg("-S")
        .arg(&staged_src)
        .arg("-B")
        .arg(&build_dir)
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .output()
        .unwrap();
    assert!(
        cfg_out.status.success(),
        "cmake configure for Dolphin runtime test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cfg_out.stdout),
        String::from_utf8_lossy(&cfg_out.stderr)
    );

    let build_out = Command::new("cmake")
        .arg("--build")
        .arg(&build_dir)
        .arg("--parallel")
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "cmake build for Dolphin runtime test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );

    let test_bin = build_dir.join("dolphin_badges_test");
    assert!(test_bin.is_file());
    let run_out = Command::new(&test_bin).output().unwrap();
    assert!(
        run_out.status.success(),
        "Dolphin runtime test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}

/// High-fan-out single-directory badge query stress test (25,000 files in ONE flat folder):
/// - Part A: 25,000-file flat `ActiveTwoWay` folder queried via full 2,048-path `QueryPathBadges`
///   IPC batches (asserting exact `Offline`/`Error`/`Ignored`/`Untracked` statuses + folder roll-up
///   and non-quadratic latency with cached ignore compilation).
/// - Part B: 25,000-file flat `OnlineOnly` `MetadataTable` + `DirRollupIndex` batch roll-up.
/// - Part C (Linux `/dev/fuse`): live 25,000-file flat `OnlineOnly` FUSE mount queried via batched
///   1,024-path `QueryPathBadges` IPC exercising `OnlineOnlyFs::query_rel_path_badges` end-to-end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_single_flat_folder_25k_badge_query_scaling_disk_and_online_only() {
    use openboxsync_core::db::PinnedItem;
    use openboxsync_core::ipc::MAX_BADGE_QUERY_PATHS;
    use openboxsync_core::virtual_fs::meta_cache::{
        eval_dir_rollup_with_index, DirRollupIndex, MetadataTable, VIRTUAL_ROOT_NODE_ID,
    };
    use openboxsync_core::virtual_fs::NodeBacking;
    use std::time::Instant;

    const TOTAL_FILES: usize = 25_000;
    const ERROR_INDICES: [usize; 4] = [10, 5_000, 12_500, 24_990];

    // --- Part A: 25,000-file ONE-flat-folder `ActiveTwoWay` disk root via daemon IPC ---
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync.AppImage.home");
    let real_home = tmp.path().join("real-home");
    let disk_root = real_home.join("BoxFlat25k");
    let flat_dir = disk_root.join("Flat25k");
    fs::create_dir_all(&flat_dir).unwrap();

    // Create 25,000 real files in ONE single flat directory in parallel.
    let flat_dir_ref = &flat_dir;
    let mtimes: Vec<Option<i64>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(8);
        let chunk = TOTAL_FILES.div_ceil(8);
        for worker in 0..8usize {
            let start = worker * chunk;
            let end = ((worker + 1) * chunk).min(TOTAL_FILES);
            handles.push(scope.spawn(move || {
                let mut out = Vec::with_capacity(end.saturating_sub(start));
                for i in start..end {
                    let p = flat_dir_ref.join(format!("item_{i:05}.dat"));
                    fs::File::create(&p).unwrap();
                    let meta = fs::symlink_metadata(&p).unwrap();
                    out.push(openboxsync_core::transfers::metadata_mtime_ns(&meta));
                }
                out
            }));
        }
        let mut all = Vec::with_capacity(TOTAL_FILES);
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all
    });
    fs::write(disk_root.join(".boxignore"), "*.ignored_probe\n").unwrap();
    let boxignore_meta = fs::symlink_metadata(disk_root.join(".boxignore")).unwrap();
    let ignored_1 = flat_dir.join("skip_a.ignored_probe");
    let ignored_2 = flat_dir.join("skip_b.ignored_probe");
    fs::write(&ignored_1, b"ignored").unwrap();
    fs::write(&ignored_2, b"ignored").unwrap();

    let paths = AppPaths::from_root(state_root);
    paths.ensure_dirs().unwrap();
    let host_mt = MountTable::from_proc_mountinfo()
        .unwrap_or_else(|_| MountTable::from_mount_points([tmp.path().to_path_buf()]));

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-flat-25k").unwrap();
    store.set_event_stream_position("cursor-flat-25k").unwrap();
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "0",
        "BoxFlat25k",
        SyncMode::ActiveTwoWay,
        &disk_root,
        None,
    )
    .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, chrono::Utc::now())
        .unwrap();

    let now_s = openboxsync_core::db::format_utc(chrono::Utc::now());
    let sha1_empty = Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string());
    let etag_one = Some("1".to_string());
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld_flat25k".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Flat25k".to_string(),
                name: "Flat25k".to_string(),
                size: 0,
                sha1: None,
                etag: etag_one.clone(),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file_boxignore_flat25k".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::File,
                rel_path: ".boxignore".to_string(),
                name: ".boxignore".to_string(),
                size: boxignore_meta.len() as i64,
                sha1: Some(sha1_hex(b"*.ignored_probe\n")),
                etag: etag_one.clone(),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: openboxsync_core::transfers::metadata_mtime_ns(&boxignore_meta),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            },
        ])
        .unwrap();

    for chunk_start in (0..TOTAL_FILES).step_by(5_000) {
        let chunk_end = (chunk_start + 5_000).min(TOTAL_FILES);
        let mut batch = Vec::with_capacity(chunk_end - chunk_start);
        for (idx, mtime_opt) in mtimes.iter().enumerate().take(chunk_end).skip(chunk_start) {
            let name = format!("item_{idx:05}.dat");
            batch.push(TrackedItem {
                box_id: format!("f25k_{idx:05}"),
                sync_root_id: root.id,
                parent_box_id: Some("fld_flat25k".to_string()),
                item_type: ItemType::File,
                rel_path: format!("Flat25k/{name}"),
                name,
                size: 0,
                sha1: sha1_empty.clone(),
                etag: etag_one.clone(),
                remote_modified_at: None,
                local_mtime_ns: *mtime_opt,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: now_s.clone(),
                remote_name: None,
            });
        }
        store.bulk_upsert_tracked_items(&batch).unwrap();
    }
    assert_eq!(
        store.count_tracked_items_for_root(root.id).unwrap() as usize,
        TOTAL_FILES + 2
    );
    drop(store);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": "cursor-flat-25k",
            "entries": []
        })))
        .mount(&server)
        .await;

    let env = StartupEnvironment {
        app_paths: paths.clone(),
        real_user_home: RealUserHome::from_path(real_home.clone()),
        machine_id: "machine-flat-25k".to_string(),
        mount_table: host_mt,
        current_exec: Some(tmp.path().join("openboxsync")),
        now: chrono::Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    };
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();
    let settle_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let st = daemon.status().await;
        if st.phase == DaemonPhase::Idle
            && st.active_operation.is_none()
            && st.queued_operations_total == 0
            && st.last_sync_at.is_some()
        {
            break;
        }
        assert!(
            Instant::now() < settle_deadline,
            "25K flat-folder daemon did not settle: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Record 4 rejected uploads inside `Flat25k` after startup settles so `item_{idx}` and the
    // enclosing `Flat25k` folder evaluate to `Error` alongside 24,996 `Offline` siblings.
    {
        let st = StateStore::open_in_app_paths(&paths).unwrap();
        for idx in ERROR_INDICES {
            st.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: format!("Flat25k/item_{idx:05}.dat"),
                item_type: ItemType::File,
                reason: UploadRejectionReason::Forbidden,
                message: format!("rejected probe {idx}"),
                size: 0,
                mtime_ns: mtimes[idx].unwrap_or(0),
            })
            .unwrap();
        }
    }

    // Assemble a full MAX_BADGE_QUERY_PATHS (2,048) query spanning the entire 25K flat folder.
    let mut query_paths: Vec<String> = Vec::with_capacity(MAX_BADGE_QUERY_PATHS);
    let mut expected_statuses: Vec<PathBadgeStatus> = Vec::with_capacity(MAX_BADGE_QUERY_PATHS);

    query_paths.push(flat_dir.display().to_string());
    expected_statuses.push(PathBadgeStatus::Error); // folder rolls up the 4 rejected files
    for idx in ERROR_INDICES {
        query_paths.push(
            flat_dir
                .join(format!("item_{idx:05}.dat"))
                .display()
                .to_string(),
        );
        expected_statuses.push(PathBadgeStatus::Error);
    }
    query_paths.push(ignored_1.display().to_string());
    expected_statuses.push(PathBadgeStatus::Ignored);
    query_paths.push(ignored_2.display().to_string());
    expected_statuses.push(PathBadgeStatus::Ignored);
    query_paths.push(real_home.join("outside_flat25k.txt").display().to_string());
    expected_statuses.push(PathBadgeStatus::Untracked);
    query_paths.push(
        flat_dir
            .join("missing_in_flat25k.dat")
            .display()
            .to_string(),
    );
    expected_statuses.push(PathBadgeStatus::Untracked);

    let mut stride_idx = 0usize;
    while query_paths.len() < MAX_BADGE_QUERY_PATHS {
        let file_idx = (stride_idx * 12) % TOTAL_FILES;
        stride_idx += 1;
        if ERROR_INDICES.contains(&file_idx) {
            continue;
        }
        query_paths.push(
            flat_dir
                .join(format!("item_{file_idx:05}.dat"))
                .display()
                .to_string(),
        );
        expected_statuses.push(PathBadgeStatus::Offline);
    }
    assert_eq!(query_paths.len(), MAX_BADGE_QUERY_PATHS);

    // Warm up ignore cache with 1 batch, then time 3 consecutive 2,048-path batches (6,144 paths).
    let _ = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: query_paths.clone(),
        },
    )
    .await
    .unwrap();

    let mut batch_ms: Vec<f64> = Vec::with_capacity(3);
    for _ in 0..3 {
        let t0 = Instant::now();
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::QueryPathBadges {
                paths: query_paths.clone(),
            },
        )
        .await
        .unwrap();
        batch_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

        let IpcResponse::Ok(IpcPayload::PathBadges(entries)) = resp else {
            panic!("expected PathBadges, got {resp:?}");
        };
        assert_eq!(entries.len(), MAX_BADGE_QUERY_PATHS);
        for (pos, (entry, &want)) in entries.iter().zip(expected_statuses.iter()).enumerate() {
            assert_eq!(
                entry.status, want,
                "disk 25K flat-folder badge mismatch at slot {pos} ({})",
                entry.path
            );
        }
    }
    let worst_disk_batch_ms = batch_ms.into_iter().fold(0.0f64, f64::max);
    let max_disk_batch_ms = if cfg!(windows) && cfg!(debug_assertions) {
        3000.0
    } else if cfg!(debug_assertions) {
        1500.0
    } else {
        350.0
    };
    assert!(
        worst_disk_batch_ms < max_disk_batch_ms,
        "2,048-path batch over 25K flat disk folder took {worst_disk_batch_ms:.1} ms (budget < {max_disk_batch_ms:.1} ms)"
    );

    daemon.shutdown();
    daemon.wait().await;

    // --- Part B: Cross-platform 25,000-file ONE-flat-folder `MetadataTable` + `DirRollupIndex` ---
    let mut meta = MetadataTable::new("flat_online_root", 30_000);
    let mut child_inos = Vec::with_capacity(TOTAL_FILES);
    for i in 0..TOTAL_FILES {
        let name = format!("cloud_{i:05}.dat");
        let ino = meta.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            name.clone(),
            name,
            NodeBacking::RemoteFile {
                box_id: format!("ol_{i:05}"),
                parent_box_id: "flat_online_root".to_string(),
                size: 4096,
                sha1: None,
                etag: Some("1".to_string()),
                content_modified_at: None,
                modified_ns: 1,
            },
        );
        child_inos.push(ino);
    }
    let _ = meta.commit_folder_listing(VIRTUAL_ROOT_NODE_ID, child_inos);
    assert_eq!(
        meta.dir_cache[&VIRTUAL_ROOT_NODE_ID].child_inos.len(),
        TOTAL_FILES
    );

    let mut pinned_rows: Vec<PinnedItem> = Vec::with_capacity(100);
    for i in (0..TOTAL_FILES).step_by(250) {
        pinned_rows.push(PinnedItem {
            id: i as i64 + 1,
            sync_root_id: 1,
            box_id: format!("ol_{i:05}"),
            item_type: ItemType::File,
            rel_path: format!("cloud_{i:05}.dat"),
            pinned_path: None,
            expected_size: Some(4096),
            expected_sha1: None,
            expected_etag: Some("1".to_string()),
            hydrated: true,
            created_at: now_s.clone(),
            updated_at: now_s.clone(),
        });
    }
    let mut resident_map: HashMap<String, u64> = HashMap::new();
    for i in (5..TOTAL_FILES).step_by(500) {
        resident_map.insert(format!("ol_{i:05}"), 1024);
    }

    let rollup_t0 = Instant::now();
    let idx = DirRollupIndex::build(&meta, &pinned_rows, &resident_map);
    let rolled_partial =
        eval_dir_rollup_with_index(&meta, VIRTUAL_ROOT_NODE_ID, "", false, &idx, &resident_map);
    let empty_resident = HashMap::new();
    let idx_cold = DirRollupIndex::build(&meta, &[], &empty_resident);
    let rolled_cold = eval_dir_rollup_with_index(
        &meta,
        VIRTUAL_ROOT_NODE_ID,
        "",
        false,
        &idx_cold,
        &empty_resident,
    );
    let rollup_ms = rollup_t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(rolled_partial, PathBadgeStatus::PartialOffline);
    assert_eq!(rolled_cold, PathBadgeStatus::OnlineOnly);
    let max_rollup_ms = if cfg!(debug_assertions) { 250.0 } else { 50.0 };
    assert!(
        rollup_ms < max_rollup_ms,
        "25K flat-folder DirRollupIndex evaluation took {rollup_ms:.2} ms (budget < {max_rollup_ms:.1} ms)"
    );

    // --- Part C (Linux `/dev/fuse`): Live 25,000-file ONE-flat-folder `OnlineOnly` FUSE batch ---
    #[cfg(target_os = "linux")]
    {
        use openboxsync_core::db::NewPinnedItem;

        if !require_or_probe_fuse_for_tests() {
            eprintln!(
                "skipping Part C (25K live FUSE flat-folder badge batch): /dev/fuse unavailable"
            );
            return;
        }

        struct Flat25kFolderResponder {
            entries: Arc<Vec<serde_json::Value>>,
        }
        impl Respond for Flat25kFolderResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                let mut offset = 0usize;
                let mut limit = 1000usize;
                for (k, v) in request.url.query_pairs() {
                    if k == "offset" {
                        if let Ok(n) = v.parse::<usize>() {
                            offset = n;
                        }
                    } else if k == "limit" {
                        if let Ok(n) = v.parse::<usize>() {
                            limit = n.min(1000);
                        }
                    }
                }
                let start = offset.min(self.entries.len());
                let end = (start + limit).min(self.entries.len());
                ResponseTemplate::new(200).set_body_json(json!({
                    "total_count": self.entries.len(),
                    "offset": start,
                    "limit": limit,
                    "entries": &self.entries[start..end],
                }))
            }
        }

        let fuse_server = MockServer::start().await;
        mount_idle_events_mock(&fuse_server).await;

        let pin_payload = b"pinned-25k-payload".to_vec();
        let pin_sha1 = sha1_hex(&pin_payload);
        let mut entries_json = Vec::with_capacity(TOTAL_FILES);
        for i in 0..TOTAL_FILES {
            entries_json.push(json!({
                "type": "file",
                "id": format!("fx25k_{i:05}"),
                "name": format!("cloud_{i:05}.dat"),
                "size": pin_payload.len(),
                "sha1": pin_sha1,
                "etag": "1",
                "content_modified_at": "2026-11-29T12:00:00Z",
                "parent": { "type": "folder", "id": "folder_flat25k_online" },
                "item_status": "active"
            }));
        }
        for (i, entry) in entries_json.iter().take(5).enumerate() {
            Mock::given(method("GET"))
                .and(path(format!("/2.0/files/fx25k_{i:05}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(entry.clone()))
                .mount(&fuse_server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/2.0/folders/folder_flat25k_online/items"))
            .respond_with(Flat25kFolderResponder {
                entries: Arc::new(entries_json),
            })
            .mount(&fuse_server)
            .await;

        let fuse_tmp = TempDir::new().unwrap();
        let fuse_paths = AppPaths::from_root(fuse_tmp.path().join(".AppImage.home"));
        let fuse_real_home = RealUserHome::from_path(fuse_tmp.path().join("real-home"));
        fs::create_dir_all(fuse_real_home.path()).unwrap();
        let mount_dir = fuse_tmp.path().join("OnlineFlat25k");
        let _guard = MountCleanupGuard(mount_dir.clone());

        let fuse_store = StateStore::open_in_app_paths(&fuse_paths).unwrap();
        fuse_store.set_initialized(true).unwrap();
        fuse_store.set_machine_id("machine-fuse-flat25k").unwrap();
        let fuse_mt = MountTable::from_proc_mountinfo()
            .unwrap_or_else(|_| MountTable::from_mount_points([fuse_tmp.path().to_path_buf()]));
        let fuse_root = initialize_sync_root(
            &fuse_store,
            &fuse_mt,
            "folder_flat25k_online",
            "OnlineFlat25k",
            SyncMode::OnlineOnly,
            &mount_dir,
            None,
        )
        .unwrap();

        let pin_dir = fuse_paths.default_hydration_cache_dir().join("pinned");
        fs::create_dir_all(&pin_dir).unwrap();
        for i in 0..5usize {
            let pin_file = pin_dir.join(format!("{}_fx25k_{i:05}.pin", fuse_root.id));
            fs::write(&pin_file, &pin_payload).unwrap();
            fuse_store
                .upsert_pinned_item(&NewPinnedItem {
                    sync_root_id: fuse_root.id,
                    box_id: format!("fx25k_{i:05}"),
                    item_type: ItemType::File,
                    rel_path: format!("cloud_{i:05}.dat"),
                    pinned_path: Some(pin_file.to_string_lossy().into_owned()),
                    expected_size: Some(pin_payload.len() as u64),
                    expected_sha1: Some(pin_sha1.clone()),
                    expected_etag: Some("1".to_string()),
                    hydrated: true,
                })
                .unwrap();
        }
        drop(fuse_store);

        let fuse_env = make_test_env(fuse_paths.clone(), fuse_real_home, "machine-fuse-flat25k");
        let mut fuse_cfg = DaemonConfig::new(fuse_paths, fuse_env);
        fuse_cfg.enable_tray = false;
        fuse_cfg.enable_notifications = false;
        fuse_cfg.auth_override = Some(Arc::new(DummyAuth));
        fuse_cfg.api_base_url = fuse_server.uri();
        fuse_cfg.upload_base_url = fuse_server.uri();
        fuse_cfg.use_live_mount_table = true;

        let fuse_daemon = start_daemon(fuse_cfg).await.unwrap();
        let fuse_sock = fuse_daemon.socket_path.clone();

        // Warm live FUSE MetadataTable with all 25,000 entries via ONE readdir pass.
        let mdir_read = mount_dir.clone();
        let dir_entry_count = tokio::task::spawn_blocking(move || {
            fs::read_dir(&mdir_read).unwrap().flatten().count()
        })
        .await
        .unwrap();
        assert!(
            dir_entry_count >= TOTAL_FILES,
            "expected >= {TOTAL_FILES} entries from 25K flat FUSE readdir, got {dir_entry_count}"
        );

        let mut fuse_query_paths = Vec::with_capacity(1024);
        let mut fuse_expected = Vec::with_capacity(1024);
        fuse_query_paths.push(mount_dir.display().to_string());
        fuse_expected.push(PathBadgeStatus::PartialOffline);
        for i in 0..5usize {
            fuse_query_paths.push(
                mount_dir
                    .join(format!("cloud_{i:05}.dat"))
                    .display()
                    .to_string(),
            );
            fuse_expected.push(PathBadgeStatus::Offline);
        }
        fuse_query_paths.push(mount_dir.join("not_a_cloud_file.dat").display().to_string());
        fuse_expected.push(PathBadgeStatus::Untracked);
        let mut s = 0usize;
        while fuse_query_paths.len() < 1024 {
            let idx = 5 + ((s * 24) % (TOTAL_FILES - 5));
            s += 1;
            fuse_query_paths.push(
                mount_dir
                    .join(format!("cloud_{idx:05}.dat"))
                    .display()
                    .to_string(),
            );
            fuse_expected.push(PathBadgeStatus::OnlineOnly);
        }

        // Time 3 consecutive 1,024-path batched IPC queries against the live 25K FUSE mount.
        let mut fuse_batch_ms: Vec<f64> = Vec::with_capacity(3);
        for _ in 0..3 {
            let t0 = Instant::now();
            let resp = IpcClient::send(
                &fuse_sock,
                &IpcRequest::QueryPathBadges {
                    paths: fuse_query_paths.clone(),
                },
            )
            .await
            .unwrap();
            fuse_batch_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

            let IpcResponse::Ok(IpcPayload::PathBadges(entries)) = resp else {
                panic!("expected PathBadges, got {resp:?}");
            };
            assert_eq!(entries.len(), fuse_query_paths.len());
            for (pos, (entry, &want)) in entries.iter().zip(fuse_expected.iter()).enumerate() {
                assert_eq!(
                    entry.status, want,
                    "live 25K FUSE flat-folder badge mismatch at slot {pos} ({})",
                    entry.path
                );
            }
        }
        let worst_fuse_batch_ms = fuse_batch_ms.into_iter().fold(0.0f64, f64::max);
        let max_fuse_batch_ms = if cfg!(debug_assertions) {
            1000.0
        } else {
            250.0
        };
        assert!(
            worst_fuse_batch_ms < max_fuse_batch_ms,
            "1,024-path batch over live 25K FUSE flat folder took {worst_fuse_batch_ms:.1} ms (budget < {max_fuse_batch_ms:.1} ms)"
        );

        fuse_daemon.shutdown();
        fuse_daemon.wait().await;
    }
}
