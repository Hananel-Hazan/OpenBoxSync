use openboxsync_core::badges_windows::{
    build_windows_explorer_menu_manifest, DEFAULT_WINDOWS_EXPLORER_CLASSES_ROOT,
};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::virtual_fs::{
    plan_cfapi_transfer_slices, reconcile_placeholder_on_startup,
    should_reject_cfapi_fetch_for_caller, ActiveCfFetchRegistry, AtomicSaveTracker, CfFileIdentity,
    CfPlaceholderPinState, PlaceholderDiskSnapshot, PlaceholderReconcileDecision,
};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn test_cfapi_protocol_guardrails_office_swap_unclean_reboot_and_cancel() {
    // 1. Microsoft Office 3-step atomic save (`~WRL*.tmp` swap) preserves `box_file_id` + `etag` + `sha1`.
    let tracker = AtomicSaveTracker::new(Duration::from_secs(30));
    tracker.record_displaced_target(
        "Finance/Q4_Budget.xlsx",
        "box-file-xlsx-77",
        "box-folder-fin",
        Some("etag-v12".to_string()),
        Some("1111111111111111111111111111111111111111".to_string()),
    );
    let swapped = tracker
        .take_preserved_identity_for_swap("Finance/4A3F9B12", "Finance/Q4_Budget.xlsx")
        .expect("Excel 8-hex atomic swap must preserve cloud version identity");
    assert_eq!(swapped.box_file_id, "box-file-xlsx-77");
    assert_eq!(swapped.base_etag.as_deref(), Some("etag-v12"));
    assert_eq!(
        swapped.base_sha1.as_deref(),
        Some("1111111111111111111111111111111111111111")
    );

    // 2. Notepad++ 2-step `.tmp` swap preserves identity too.
    tracker.record_displaced_target(
        "Notes/todo.txt",
        "box-file-txt-5",
        "box-folder-notes",
        Some("etag-v2".to_string()),
        None,
    );
    let npp = tracker
        .take_preserved_identity_for_swap("Notes/todo.txt.tmp", "Notes/todo.txt")
        .expect("Notepad++ .tmp swap must preserve box_file_id");
    assert_eq!(npp.box_file_id, "box-file-txt-5");

    // 3. Unclean-reboot placeholder reconciliation NEVER dehydrates dirty / not-in-sync / regular files.
    let ident = CfFileIdentity::file(
        1,
        "box-file-1",
        "0",
        "Drafts/paper.docx",
        25_000,
        Some("3".to_string()),
        None,
        None,
    );
    let dirty_after_reboot = PlaceholderDiskSnapshot {
        rel_path: "Drafts/paper.docx".to_string(),
        is_dir: false,
        is_placeholder: true,
        in_sync: false,
        pin_state: CfPlaceholderPinState::Unpinned,
        on_disk_data_size: 25_000,
        modified_data_size: 8192,
        identity: Some(ident.clone()),
    };
    assert_eq!(
        reconcile_placeholder_on_startup(&dirty_after_reboot, false, false, true),
        PlaceholderReconcileDecision::PreserveAndQueueDirtyUpload
    );
    let unlinked_regular_after_reboot = PlaceholderDiskSnapshot {
        is_placeholder: false,
        in_sync: false,
        ..dirty_after_reboot.clone()
    };
    assert_eq!(
        reconcile_placeholder_on_startup(&unlinked_regular_after_reboot, false, false, true),
        PlaceholderReconcileDecision::PreserveAndQueueDirtyUpload
    );
    let clean_unpinned_expired = PlaceholderDiskSnapshot {
        is_placeholder: true,
        in_sync: true,
        modified_data_size: 0,
        ..dirty_after_reboot
    };
    assert_eq!(
        reconcile_placeholder_on_startup(&clean_unpinned_expired, false, false, true),
        PlaceholderReconcileDecision::EligibleForIdleDehydration
    );
    assert_eq!(
        reconcile_placeholder_on_startup(&clean_unpinned_expired, false, true, true),
        PlaceholderReconcileDecision::EnsurePinnedHydrated
    );

    // 4. Windows Defender & Windows Search anti-hydration-storm guard.
    let guard_bytes = 20 * 1024 * 1024;
    assert!(should_reject_cfapi_fetch_for_caller(
        Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"),
        false,
        false,
        80 * 1024 * 1024,
        guard_bytes,
    )
    .is_some());
    assert!(should_reject_cfapi_fetch_for_caller(
        Some(r"C:\Windows\System32\SearchIndexer.exe"),
        false,
        false,
        80 * 1024 * 1024,
        guard_bytes,
    )
    .is_some());
    assert!(should_reject_cfapi_fetch_for_caller(
        Some(r"C:\Windows\System32\SearchIndexer.exe"),
        true,
        false,
        80 * 1024 * 1024,
        guard_bytes,
    )
    .is_none());
    assert!(should_reject_cfapi_fetch_for_caller(
        Some(r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"),
        false,
        false,
        80 * 1024 * 1024,
        guard_bytes,
    )
    .is_none());

    // 5. Cooperative `CF_CALLBACK_TYPE_CANCEL_FETCH_DATA` cancellation and 4 KiB chunk planning.
    let reg = ActiveCfFetchRegistry::new();
    let rx = reg.register(7, 9001, "file-stream-1");
    assert!(!*rx.borrow());
    assert!(reg.cancel_by_transfer_key(7, 9001));
    assert!(*rx.borrow());
    reg.unregister(7, 9001);
    assert_eq!(reg.active_count(), 0);

    let slices = plan_cfapi_transfer_slices(0, 10_000, 10_000, 4096);
    assert_eq!(slices, vec![(0, 4096), (4096, 4096), (8192, 1808)]);
}

#[test]
fn test_windows_explorer_six_item_menu_parity_and_cli_unregister_flag() {
    let real_home = RealUserHome::from_path(r"C:\Users\Alex");
    let app_paths = AppPaths::from_root(r"C:\Apps\OpenBoxSync\openboxsync.exe.home");
    let manifest = build_windows_explorer_menu_manifest(
        DEFAULT_WINDOWS_EXPLORER_CLASSES_ROOT,
        Path::new(r"C:\Apps\OpenBoxSync\openboxsync.exe"),
        &app_paths,
        &real_home,
    );
    assert_eq!(manifest.scopes.len(), 3);
    assert_eq!(manifest.version, 2);
    for scope in &manifest.scopes {
        assert_eq!(scope.items.len(), 8);
        let cmds: Vec<&str> = scope.items.iter().map(|i| i.command.as_str()).collect();
        assert!(cmds[0].contains(" share-link --notify -- "));
        assert!(cmds[1].contains(" open-web --notify -- "));
        assert!(cmds[2].contains(" pin --notify -- "));
        assert!(cmds[3].contains(" unpin --notify -- "));
        assert!(cmds[4].contains(" unsync --notify -- "));
        assert!(cmds[5].contains(" --ui --cloud-here -- "));
        assert!(cmds[6].contains(" refresh --notify -- "));
        assert!(cmds[7].contains(" --ui --folders -- "));
    }

    // Exercise the live CLI `--unregister-cloud-roots` flag in an isolated temp home.
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state.home");
    let fake_home = tmp.path().join("fake-real-home");
    let online_dir = tmp.path().join("OnlineCloud");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&online_dir).unwrap();

    let paths = AppPaths::from_root(&state_dir);
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let _ = initialize_sync_root(
        &store,
        &mounts,
        "777",
        "OnlineCloud",
        SyncMode::OnlineOnly,
        &online_dir,
        None,
    )
    .unwrap();
    drop(store);

    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let out = Command::new(bin)
        .args([
            "--home",
            state_dir.to_str().unwrap(),
            "badges",
            "uninstall",
            "--no-refresh-caches",
            "--unregister-cloud-roots",
            "--real-home-override",
            fake_home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "badges uninstall --unregister-cloud-roots failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        fs::read_dir(&fake_home).unwrap().next().is_none(),
        "isolated real-home must remain completely empty after uninstall"
    );
}

#[cfg(windows)]
#[test]
fn test_windows_real_hkcu_explorer_six_item_menu_install_query_and_zero_leftovers() {
    use openboxsync_core::badges_windows::{
        delete_hkcu_test_root, install_windows_explorer_menu_at_root,
        query_windows_explorer_menu_installed_at_root, uninstall_windows_explorer_menu_at_root,
    };

    let tmp = TempDir::new().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("user-home"));
    let app_paths = AppPaths::from_root(tmp.path().join("openboxsync.exe.home"));
    let exec_path = tmp.path().join("openboxsync.exe");

    let unique_id = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let test_root = format!(r"Software\OpenBoxSyncTest\{unique_id}");
    struct RegCleanup(String);
    impl Drop for RegCleanup {
        fn drop(&mut self) {
            let _ = delete_hkcu_test_root(&self.0);
        }
    }
    let _cleanup = RegCleanup(test_root.clone());

    let (before_ok, _) = query_windows_explorer_menu_installed_at_root(&test_root);
    assert!(!before_ok);

    let written = install_windows_explorer_menu_at_root(
        &test_root, &exec_path, &app_paths, &real_home, false,
    )
    .expect("installing HKCU Explorer menu in isolated test key must succeed");
    assert_eq!(written.len(), 3);

    let (after_ok, paths) = query_windows_explorer_menu_installed_at_root(&test_root);
    assert!(
        after_ok,
        "expected all 3 HKCU Explorer scopes installed: {paths:?}"
    );

    let removed = uninstall_windows_explorer_menu_at_root(&test_root, false)
        .expect("uninstalling HKCU Explorer menu must succeed");
    assert_eq!(removed.len(), 3);

    let (final_ok, _) = query_windows_explorer_menu_installed_at_root(&test_root);
    assert!(!final_ok, "expected zero leftover HKCU Explorer menu keys");

    // Idempotent second uninstall succeeds with 0 removed keys.
    let second = uninstall_windows_explorer_menu_at_root(&test_root, false).unwrap();
    assert!(second.is_empty());
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_windows_real_cfapi_placeholder_hydration_pin_dehydrate_and_clean_unregister() {
    use async_trait::async_trait;
    use openboxsync_core::auth::{AuthError, AuthProvider};
    use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
    use openboxsync_core::hydration::{HydrationCacheManager, HydrationConfig};
    use openboxsync_core::ipc::PathBadgeStatus;
    use openboxsync_core::platform::{
        cfapi_platform_info, probe_cfapi_available, unregister_cfapi_sync_root,
    };
    use openboxsync_daemon::fuse_mount::{ffi, OnlineOnlyMountConfig, OnlineOnlyMountManager};
    use openboxsync_daemon::notifications::NoopNotifier;
    use serde_json::json;
    use sha1::{Digest, Sha1};
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct StaticAuth;
    #[async_trait]
    impl AuthProvider for StaticAuth {
        fn provider_name(&self) -> &'static str {
            "TestStatic"
        }
        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("test-token".to_string())
        }
        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("test-token".to_string())
        }
        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    let platform_info = cfapi_platform_info();
    assert!(
        platform_info.is_some_and(|(build, _, _)| build >= 17763),
        "expected Windows Cloud Files platform info >= 17763, got {platform_info:?}"
    );

    if !probe_cfapi_available() {
        eprintln!(
            "Skipping live CfRegisterSyncRoot hydration check: cldflt.sys sync-root registration is disabled on this Windows host (platform_info={platform_info:?})"
        );
        let tmp = TempDir::new().unwrap();
        unregister_cfapi_sync_root(tmp.path()).unwrap();
        return;
    }

    let payload = b"Hello from Box Cloud Files API on Windows! ".repeat(256);
    let payload_sha1 = {
        let mut h = Sha1::new();
        h.update(&payload);
        hex::encode(h.finalize())
    };

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/500/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [
                {
                    "type": "file",
                    "id": "cf-file-1",
                    "name": "report.txt",
                    "etag": "1",
                    "size": payload.len(),
                    "sha1": payload_sha1,
                    "modified_at": "2026-12-14T12:00:00Z"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/cf-file-1/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"1\"")
                .set_body_bytes(payload.clone()),
        )
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("openboxsync.exe.home");
    let sync_root_dir = tmp.path().join("BoxOnlineOnly");
    fs::create_dir_all(&sync_root_dir).unwrap();

    struct UnregGuard(std::path::PathBuf);
    impl Drop for UnregGuard {
        fn drop(&mut self) {
            let _ = unregister_cfapi_sync_root(&self.0);
        }
    }
    let _unreg = UnregGuard(sync_root_dir.clone());

    let app_paths = AppPaths::from_root(&state_dir);
    app_paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "500",
        "BoxOnlineOnly",
        SyncMode::OnlineOnly,
        &sync_root_dir,
        None,
    )
    .unwrap();

    let api_cfg = BoxApiConfig {
        api_base_url: server.uri(),
        upload_base_url: server.uri(),
        ..BoxApiConfig::default()
    };
    let client = Arc::new(BoxApiClient::new(Arc::new(StaticAuth), api_cfg).unwrap());
    let hydration = HydrationCacheManager::open(
        app_paths.clone(),
        Arc::clone(&store),
        Arc::clone(&client),
        HydrationConfig::default(),
    )
    .unwrap();

    let manager = OnlineOnlyMountManager::new(
        app_paths,
        Arc::clone(&store),
        Arc::new(NoopNotifier),
        OnlineOnlyMountConfig::default(),
    );
    manager
        .sync_mounts(std::slice::from_ref(&root), true, Some((client, hydration)))
        .await
        .expect("Windows CfApi sync_mounts must register, connect, and populate root");
    assert!(manager.is_mounted(root.id).await);

    // 1. Verify `0 B` placeholder on disk with exact cloud size and `OnlineOnly` badge.
    let placeholder_path = sync_root_dir.join("report.txt");
    assert!(
        placeholder_path.is_file(),
        "expected placeholder report.txt on disk"
    );
    assert_eq!(
        fs::metadata(&placeholder_path).unwrap().len(),
        payload.len() as u64
    );

    let snap_before = ffi::query_placeholder_snapshot(&placeholder_path, "report.txt").unwrap();
    assert!(snap_before.is_placeholder);
    assert!(snap_before.in_sync);
    assert_eq!(snap_before.on_disk_data_size, 0);

    let (badge_before, pinned_before, is_dir, _) = manager
        .query_rel_path_badge(root.id, "report.txt")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(badge_before, PathBadgeStatus::OnlineOnly);
    assert!(!pinned_before);
    assert!(!is_dir);

    // 2. Pin offline -> hydrates bytes on disk and marks Explorer pin state `Pinned` (`Offline` badge).
    let (badge_pinned, now_pinned, _) = manager
        .set_rel_path_pinned(root.id, "report.txt", true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(badge_pinned, PathBadgeStatus::Offline);
    assert!(now_pinned);

    let disk_bytes = fs::read(&placeholder_path).unwrap();
    assert_eq!(disk_bytes, payload);

    let snap_pinned = ffi::query_placeholder_snapshot(&placeholder_path, "report.txt").unwrap();
    assert_eq!(snap_pinned.pin_state, CfPlaceholderPinState::Pinned);
    assert!(snap_pinned.on_disk_data_size >= payload.len() as u64);

    // 3. Unpin -> dehydrates cleanly back to `0 B` on disk (`OnlineOnly` badge).
    let (badge_unpinned, now_unpinned, _) = manager
        .set_rel_path_pinned(root.id, "report.txt", false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(badge_unpinned, PathBadgeStatus::OnlineOnly);
    assert!(!now_unpinned);

    let snap_after = ffi::query_placeholder_snapshot(&placeholder_path, "report.txt").unwrap();
    assert_eq!(snap_after.pin_state, CfPlaceholderPinState::Unpinned);
    assert_eq!(snap_after.on_disk_data_size, 0);

    // 4. Clean unmount disconnects & calls `CfUnregisterSyncRoot` cleanly.
    assert!(manager.unmount_root(root.id).await.unwrap());
    assert!(!manager.is_mounted(root.id).await);
}

#[test]
fn test_badge_extensions_poll_cap_dead_code_and_dolphin_epoch_cap() {
    let py_src = openboxsync_core::badges::EMBEDDED_PYTHON_BADGES_EXT;
    assert!(
        !py_src.contains("def convert_subtree_mode"),
        "dead convert_subtree_mode helper must be removed from Python extension"
    );
    assert!(
        py_src.contains("prev_polls = existing[1] if existing is not None else 0"),
        "_track_syncing_file_info must preserve existing poll count so the 180-poll cap is reachable"
    );

    let cpp_src = openboxsync_core::badges::EMBEDDED_DOLPHIN_CPP;
    assert!(
        cpp_src.contains("inSyncCandidates.resize(static_cast<size_t>(kMaxLiveWatchPaths))"),
        "Dolphin epochChanged handler must cap eager re-queries at kMaxLiveWatchPaths"
    );
}

#[test]
fn test_cfapi_fallback_identity_and_progress_cleanup_contract() {
    use openboxsync_core::virtual_fs::HydrationProgressTracker;

    // Long relative path forces CfFileIdentity Fallback 2 (clearing `rel_path` to stay <= 4 KiB).
    let deep_rel = format!("{}/report.pdf", "nested_segment".repeat(310));
    let ident = CfFileIdentity::file(
        1,
        "f-deep-1",
        "p-deep-1",
        &deep_rel,
        12_345,
        Some("etag-9".to_string()),
        None,
        None,
    );
    let encoded = ident.encode();
    assert!(encoded.len() <= openboxsync_core::virtual_fs::CF_MAX_FILE_IDENTITY_BYTES);
    let decoded = CfFileIdentity::decode(&encoded).expect("decoded identity");
    assert_eq!(decoded.box_id, "f-deep-1");
    assert!(decoded.rel_path.is_empty());

    // Progress tracker reports `is_in_progress` strictly while `active_reads > 0`, and once
    // Windows CfApi finishes (`finish_read_scope == 0`) and calls `remove`, cancelled entries are
    // cleared so subsequent reads succeed cleanly without permanent cancellation error.
    let tracker = HydrationProgressTracker::new();
    let mut spec = decoded.to_remote_file_spec().unwrap();
    spec.rel_path = "fallback_live/report.pdf".to_string();
    let (_rx, _) = tracker
        .begin_or_join_read(&spec, Duration::from_secs(2))
        .unwrap();
    assert!(tracker.is_in_progress(&spec.box_file_id));
    assert!(tracker.cancel_file(&spec.box_file_id).is_some());
    assert_eq!(tracker.finish_read_scope(&spec.box_file_id), 0);
    tracker.remove(&spec.box_file_id);
    // Subsequent read succeeds cleanly without permanent cancellation error.
    let (_rx2, _) = tracker
        .begin_or_join_read(&spec, Duration::from_secs(2))
        .unwrap();
    assert!(tracker.is_in_progress(&spec.box_file_id));
    assert_eq!(tracker.finish_read_scope(&spec.box_file_id), 0);
    assert!(!tracker.is_in_progress(&spec.box_file_id));
    tracker.remove(&spec.box_file_id);
}
