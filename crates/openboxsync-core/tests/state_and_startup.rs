use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
#[cfg(target_os = "linux")]
use openboxsync_core::db::root_volume_uuid_key;
use openboxsync_core::db::{
    format_utc, ActivityLevel, ItemType, NewActivityEntry, StateStore, SyncMode, SyncState,
    TrackedItem, TransferDirection, TransferSession,
};
use openboxsync_core::logging::RotatingFileWriter;
use openboxsync_core::paths::{AppPaths, RealUserHome};
#[cfg(target_os = "linux")]
use openboxsync_core::platform::volume_uuid;
use openboxsync_core::startup::{
    initialize_sync_root, set_autostart_enabled, set_desktop_shortcut_enabled, write_root_marker,
    AutostartAction, MountTable, RecoveryIssue, RootMarker, StartupEnvironment, StartupMode,
    StartupValidator, UploadSessionAborter, DEFAULT_STALE_BOXPART_AGE, LEGACY_ROOT_MARKER_FILENAME,
    ROOT_MARKER_FILENAME,
};
#[cfg(target_os = "linux")]
use openboxsync_core::startup::{real_seam_tests_required, relink_or_recreate_root_marker};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;

struct MockAborter {
    aborted: Arc<Mutex<Vec<String>>>,
}

impl MockAborter {
    fn new() -> Self {
        Self {
            aborted: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn aborted_ids(&self) -> Vec<String> {
        self.aborted.lock().unwrap().clone()
    }
}

#[async_trait]
impl UploadSessionAborter for MockAborter {
    async fn abort_upload_session(&self, session_id: &str) -> Result<(), String> {
        self.aborted.lock().unwrap().push(session_id.to_string());
        Ok(())
    }
}

fn combined_db_bytes(db_path: &Path) -> u64 {
    let mut total = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal = PathBuf::from(format!("{}-wal", db_path.display()));
    if wal.exists() {
        total += fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    }
    total
}

fn make_env(
    app_paths: AppPaths,
    real_home: RealUserHome,
    machine_id: &str,
    mount_table: MountTable,
    current_exec: Option<PathBuf>,
) -> StartupEnvironment {
    StartupEnvironment {
        app_paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table,
        current_exec,
        now: Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

#[test]
fn test_deselect_10k_rows_shrinks_sqlite_file_on_disk() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let store = StateStore::open_in_app_paths(&paths).unwrap();

    let sync_dir = tmp.path().join("Box/BigDataset");
    let mount_table = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mount_table,
        "9001",
        "BigDataset",
        SyncMode::LowFreqClone,
        &sync_dir,
        None,
    )
    .unwrap();

    let now = format_utc(Utc::now());
    let items: Vec<TrackedItem> = (0..10_000)
        .map(|i| TrackedItem {
            box_id: format!("item-{i:06}"),
            sync_root_id: root.id,
            parent_box_id: Some("9001".to_string()),
            item_type: ItemType::File,
            rel_path: format!("batch_{:02}/sample_{i:06}.parquet", i % 100),
            name: format!("sample_{i:06}.parquet"),
            size: 4096 * (i as i64 + 1),
            sha1: Some(format!("{i:040x}")),
            etag: Some(format!("etag-{i}")),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(1_700_000_000_000_000_000 + i as i64),
            local_dev: Some(42),
            local_ino: Some(10_000 + i as i64),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        })
        .collect();

    store.bulk_upsert_tracked_items(&items).unwrap();
    store.reclaim_space().unwrap();
    assert_eq!(store.count_tracked_items().unwrap(), 10_000);

    let size_before = combined_db_bytes(&paths.db_path());
    let pages_before = store.pragma_status().unwrap().page_count;

    let report = store.deselect_sync_root(root.id).unwrap();
    assert_eq!(report.deleted_items, 10_000);
    assert!(report.reclaimed_pages > 0);
    assert_eq!(store.count_tracked_items().unwrap(), 0);

    let pragmas_after = store.pragma_status().unwrap();
    let size_after = combined_db_bytes(&paths.db_path());
    assert_eq!(pragmas_after.freelist_count, 0);
    assert!(pragmas_after.page_count < pages_before / 5);
    assert!(size_after < size_before / 5);
}

#[tokio::test]
async fn test_new_machine_id_triggers_paused_needs_recovery() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real_home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let mount_table = MountTable::from_mount_points(["/"]);
    let sync_dir = real_home.default_sync_root();
    let root = initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    store.set_machine_id("machine-alpha-1111").unwrap();
    store.set_initialized(true).unwrap();

    // Same machine -> Ready
    let env_same = make_env(
        paths.clone(),
        real_home.clone(),
        "machine-alpha-1111",
        mount_table.clone(),
        None,
    );
    let report_same = StartupValidator::validate(&store, &env_same, None, None)
        .await
        .unwrap();
    assert_eq!(report_same.mode, StartupMode::Ready);
    assert_eq!(report_same.healthy_roots, vec![root.id]);

    // Different machine -> PausedNeedsRecovery with MachineIdChanged
    let env_other = make_env(paths, real_home, "machine-beta-2222", mount_table, None);
    let report_other = StartupValidator::validate(&store, &env_other, None, None)
        .await
        .unwrap();
    assert_eq!(
        report_other.mode,
        StartupMode::PausedNeedsRecovery(vec![RecoveryIssue::MachineIdChanged {
            stored: "machine-alpha-1111".to_string(),
            current: "machine-beta-2222".to_string(),
        }])
    );
}

#[tokio::test]
async fn test_unmounted_root_and_missing_marker_trigger_recovery_lock() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real_home"));
    let store = StateStore::open_in_app_paths(&paths).unwrap();

    // (a) Simulate a separate mount point disappearing while an empty stub dir remains on `/`
    let mounted_dir = tmp.path().join("external_drive/Box");
    fs::create_dir_all(&mounted_dir).unwrap();
    let mount_point = tmp.path().join("external_drive");
    let present_mounts = MountTable::from_mount_points([PathBuf::from("/"), mount_point.clone()]);
    let root = initialize_sync_root(
        &store,
        &present_mounts,
        "0",
        "ExternalBox",
        SyncMode::ActiveTwoWay,
        &mounted_dir,
        None,
    )
    .unwrap();
    store.set_machine_id("host-1").unwrap();
    store.set_initialized(true).unwrap();

    let missing_mounts = MountTable::from_mount_points(["/"]);
    let env_unmounted = make_env(
        paths.clone(),
        real_home.clone(),
        "host-1",
        missing_mounts,
        None,
    );
    let report_unmounted = StartupValidator::validate(&store, &env_unmounted, None, None)
        .await
        .unwrap();
    assert_eq!(
        report_unmounted.mode,
        StartupMode::PausedNeedsRecovery(vec![RecoveryIssue::SyncRootUnmounted {
            root_id: root.id,
            path: mounted_dir.clone(),
            expected_mount_point: Some(mount_point.clone()),
            other_drive: false,
        }])
    );

    // (b) Mount is present, but `.boxsync-root` was deleted -> RootMarkerMissing
    fs::remove_file(mounted_dir.join(ROOT_MARKER_FILENAME)).unwrap();
    let env_present = make_env(
        paths.clone(),
        real_home.clone(),
        "host-1",
        present_mounts.clone(),
        None,
    );
    let report_missing_marker = StartupValidator::validate(&store, &env_present, None, None)
        .await
        .unwrap();
    assert_eq!(
        report_missing_marker.mode,
        StartupMode::PausedNeedsRecovery(vec![RecoveryIssue::RootMarkerMissing {
            root_id: root.id,
            path: mounted_dir.clone(),
            expected_uuid: root.root_marker_uuid.clone(),
        }])
    );

    // (c) Wrong `.boxsync-root` UUID -> RootMarkerMismatch
    let wrong_marker = RootMarker {
        version: 1,
        uuid: "wrong-uuid-9999".to_string(),
        box_folder_id: "0".to_string(),
        created_at: format_utc(Utc::now()),
    };
    write_root_marker(&mounted_dir, &wrong_marker).unwrap();
    let report_mismatch = StartupValidator::validate(&store, &env_present, None, None)
        .await
        .unwrap();
    assert_eq!(
        report_mismatch.mode,
        StartupMode::PausedNeedsRecovery(vec![RecoveryIssue::RootMarkerMismatch {
            root_id: root.id,
            path: mounted_dir,
            expected_uuid: root.root_marker_uuid,
            found_uuid: "wrong-uuid-9999".to_string(),
        }])
    );
}

#[tokio::test]
async fn test_autostart_self_heal_and_zero_host_footprint() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real_home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let mount_table = MountTable::from_mount_points(["/"]);
    let sync_dir = tmp.path().join("sync_root");
    initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    store.set_machine_id("host-1").unwrap();
    store.set_initialized(true).unwrap();

    // 1. Disabled autostart must create zero files in real_home
    let app_v1 = tmp.path().join("bin v1/BoxSync-x86_64.AppImage");
    let env_disabled = make_env(
        paths.clone(),
        real_home.clone(),
        "host-1",
        mount_table.clone(),
        Some(app_v1.clone()),
    );
    let r1 = StartupValidator::validate(&store, &env_disabled, None, None)
        .await
        .unwrap();
    assert_eq!(r1.autostart, AutostartAction::DisabledNoOp);
    assert_eq!(fs::read_dir(real_home.path()).unwrap().count(), 0);

    // 2. Enabling autostart creates OS autostart entry (`.desktop` on Unix, HKCU Run on Windows)
    let created = set_autostart_enabled(&store, &real_home, &app_v1, true).unwrap();
    #[cfg(windows)]
    {
        assert_eq!(
            created,
            AutostartAction::Created(PathBuf::from(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync"
            ))
        );
        let reg_val = openboxsync_core::platform::read_windows_autostart_value()
            .expect("Windows HKCU Run value must exist after enabling autostart");
        assert!(reg_val.contains(&app_v1.display().to_string()));
    }
    #[cfg(not(windows))]
    {
        assert_eq!(
            created,
            AutostartAction::Created(real_home.autostart_desktop_path())
        );
        let desktop_contents = fs::read_to_string(real_home.autostart_desktop_path()).unwrap();
        assert!(desktop_contents.contains(&app_v1.display().to_string()));
    }

    // 3. Moving executable path self-heals autostart on next startup
    let app_v2 = tmp.path().join("Applications/BoxSync-x86_64.AppImage");
    let env_moved = make_env(
        paths.clone(),
        real_home.clone(),
        "host-1",
        mount_table.clone(),
        Some(app_v2.clone()),
    );
    let r2 = StartupValidator::validate(&store, &env_moved, None, None)
        .await
        .unwrap();
    assert!(matches!(r2.autostart, AutostartAction::Updated { .. }));
    #[cfg(windows)]
    {
        let reg_val = openboxsync_core::platform::read_windows_autostart_value()
            .expect("Windows HKCU Run value must exist after self-heal");
        assert!(reg_val.contains(&app_v2.display().to_string()));
    }
    #[cfg(not(windows))]
    {
        let updated_contents = fs::read_to_string(real_home.autostart_desktop_path()).unwrap();
        assert!(updated_contents.contains("Exec=/"));
        assert!(updated_contents.contains(&app_v2.display().to_string()));
    }

    // 4. Disabling autostart removes autostart entry cleanly
    let removed = set_autostart_enabled(&store, &real_home, &app_v2, false).unwrap();
    #[cfg(windows)]
    {
        assert_eq!(
            removed,
            AutostartAction::Removed(PathBuf::from(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync"
            ))
        );
        assert!(openboxsync_core::platform::read_windows_autostart_value().is_none());
    }
    #[cfg(not(windows))]
    {
        assert_eq!(
            removed,
            AutostartAction::Removed(real_home.autostart_desktop_path())
        );
        assert!(!real_home.autostart_desktop_path().exists());
    }
}

#[tokio::test]
async fn test_stale_boxpart_sweeper_and_expired_upload_session_abort() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real_home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let mount_table = MountTable::from_mount_points(["/"]);
    let sync_dir = tmp.path().join("BoxSyncData");
    let root = initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    store.set_machine_id("host-1").unwrap();
    store.set_initialized(true).unwrap();

    let now = Utc::now();
    let stale_time = SystemTime::now() - Duration::from_secs(30 * 60 * 60);
    let fresh_time = SystemTime::now() - Duration::from_secs(60);

    // Stale unreferenced .boxpart in tmp_dir -> should be removed
    let stale_tmp = paths.tmp_dir().join("old-download.boxpart");
    let f1 = File::create(&stale_tmp).unwrap();
    f1.set_modified(stale_time).unwrap();

    // Stale unreferenced .boxpart inside nested sync_dir -> should be removed
    let nested_dir = sync_dir.join("projects/sub");
    fs::create_dir_all(&nested_dir).unwrap();
    let stale_nested = nested_dir.join("big.bin.boxpart");
    let f2 = File::create(&stale_nested).unwrap();
    f2.set_modified(stale_time).unwrap();

    // Fresh .boxpart -> should be retained
    let fresh_part = nested_dir.join("fresh.bin.boxpart");
    let f3 = File::create(&fresh_part).unwrap();
    f3.set_modified(fresh_time).unwrap();

    // Stale-looking .boxpart that belongs to an active (non-expired) transfer session -> retained
    let active_part = paths.tmp_dir().join("active-session.boxpart");
    let f4 = File::create(&active_part).unwrap();
    f4.set_modified(stale_time).unwrap();

    store
        .upsert_transfer_session(&TransferSession {
            session_id: "active-dl-1".to_string(),
            sync_root_id: root.id,
            box_item_id: Some("file-1".to_string()),
            rel_path: "projects/active.bin".to_string(),
            direction: TransferDirection::Download,
            local_temp_path: Some(active_part.to_string_lossy().into_owned()),
            total_size: 10_000,
            part_size: 4_096,
            completed_parts_json: "[]".to_string(),
            etag: Some("e1".to_string()),
            expires_at: format_utc(now + ChronoDuration::hours(12)),
            created_at: format_utc(now),
            updated_at: format_utc(now),
        })
        .unwrap();

    // Expired remote upload session -> should be aborted and removed from SQLite
    store
        .upsert_transfer_session(&TransferSession {
            session_id: "expired-up-99".to_string(),
            sync_root_id: root.id,
            box_item_id: Some("file-2".to_string()),
            rel_path: "projects/huge.bin".to_string(),
            direction: TransferDirection::Upload,
            local_temp_path: None,
            total_size: 8_000_000_000,
            part_size: 8_388_608,
            completed_parts_json: "[0,1]".to_string(),
            etag: Some("e2".to_string()),
            expires_at: format_utc(now - ChronoDuration::hours(2)),
            created_at: format_utc(now - ChronoDuration::days(3)),
            updated_at: format_utc(now - ChronoDuration::days(3)),
        })
        .unwrap();

    let aborter = MockAborter::new();
    let env = make_env(paths.clone(), real_home, "host-1", mount_table, None);
    let report = StartupValidator::validate(&store, &env, None, Some(&aborter))
        .await
        .unwrap();

    assert_eq!(report.mode, StartupMode::Ready);
    assert!(!stale_tmp.exists());
    assert!(!stale_nested.exists());
    assert!(fresh_part.exists());
    assert!(active_part.exists());
    assert_eq!(report.sweep.boxparts_removed.len(), 2);
    assert_eq!(report.sweep.boxparts_skipped_active, 1);
    assert_eq!(
        report.sweep.aborted_upload_sessions,
        vec!["expired-up-99".to_string()]
    );
    assert_eq!(aborter.aborted_ids(), vec!["expired-up-99".to_string()]);
    assert!(store.list_expired_upload_sessions(now).unwrap().is_empty());
}

#[tokio::test]
async fn test_zero_files_written_outside_temp_home_and_sync_root() {
    let tmp = TempDir::new().unwrap();
    let isolated_home = tmp.path().join("BoxSync.AppImage.home");
    let real_home_dir = tmp.path().join("fake_real_home");
    let sync_root_dir = tmp.path().join("fake_sync_root");
    fs::create_dir_all(&real_home_dir).unwrap();

    let paths = AppPaths::from_root(&isolated_home);
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(&real_home_dir);

    let mut logger = RotatingFileWriter::for_app_paths(&paths).unwrap();
    writeln!(logger, "startup test log line").unwrap();
    logger.flush().unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let mount_table = MountTable::from_mount_points(["/"]);
    initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_root_dir,
        None,
    )
    .unwrap();
    store.set_machine_id("isolated-machine").unwrap();
    store.set_initialized(true).unwrap();

    for i in 0..25 {
        store
            .log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "startup".to_string(),
                sync_root_id: None,
                box_id: None,
                rel_path: None,
                message: format!("boot check {i}"),
                details_json: None,
            })
            .unwrap();
    }

    let env = make_env(
        paths.clone(),
        real_home,
        "isolated-machine",
        mount_table,
        Some(PathBuf::from("/opt/BoxSync-x86_64.AppImage")),
    );
    let report = StartupValidator::validate(&store, &env, None, None)
        .await
        .unwrap();
    assert_eq!(report.mode, StartupMode::Ready);

    // Everything lives inside isolated_home and sync_root_dir; fake_real_home stays untouched.
    assert_eq!(fs::read_dir(&real_home_dir).unwrap().count(), 0);
    assert!(paths.db_path().is_file());
    assert!(paths.log_file_path().is_file());
    assert!(sync_root_dir.join(ROOT_MARKER_FILENAME).is_file());
}

#[tokio::test]
async fn test_legacy_boxsync_root_marker_passes_startup_validator_and_opt_in_desktop_shortcut_lifecycle(
) {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real_home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let mount_table = MountTable::from_mount_points(["/"]);

    // Create a sync directory containing ONLY legacy `.boxsync-root`
    let legacy_sync_dir = tmp.path().join("ExistingBoxFolder");
    fs::create_dir_all(&legacy_sync_dir).unwrap();
    let legacy_marker = RootMarker::new("0");
    fs::write(
        legacy_sync_dir.join(LEGACY_ROOT_MARKER_FILENAME),
        serde_json::to_vec_pretty(&legacy_marker).unwrap(),
    )
    .unwrap();

    let root = store
        .insert_sync_root(&openboxsync_core::db::NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: legacy_sync_dir.display().to_string(),
            local_override_path: None,
            root_marker_uuid: legacy_marker.uuid.clone(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    store.set_machine_id("host-7a").unwrap();
    store.set_initialized(true).unwrap();

    let app_v1 = tmp.path().join("Apps v1/OpenBoxSync-x86_64.AppImage");
    let env_v1 = make_env(
        paths.clone(),
        real_home.clone(),
        "host-7a",
        mount_table.clone(),
        Some(app_v1.clone()),
    );

    // 1. Legacy `.boxsync-root` validates Ready; disabled desktop shortcut creates zero files in real_home
    let r1 = StartupValidator::validate(&store, &env_v1, None, None)
        .await
        .unwrap();
    assert_eq!(r1.mode, StartupMode::Ready);
    assert_eq!(r1.healthy_roots, vec![root.id]);
    assert_eq!(r1.desktop_shortcut, AutostartAction::DisabledNoOp);
    assert!(!legacy_sync_dir.join(ROOT_MARKER_FILENAME).exists());
    assert!(legacy_sync_dir.join(LEGACY_ROOT_MARKER_FILENAME).is_file());
    assert_eq!(fs::read_dir(real_home.path()).unwrap().count(), 0);

    // 2. Opting in creates ~/.local/share/applications/openboxsync.desktop
    let created = set_desktop_shortcut_enabled(&store, &real_home, &app_v1, true).unwrap();
    assert_eq!(
        created,
        AutostartAction::Created(real_home.application_desktop_path())
    );
    let shortcut_v1 = fs::read_to_string(real_home.application_desktop_path()).unwrap();
    assert!(shortcut_v1.contains("--ui --folders"));
    let expected_v1 = app_v1.display().to_string();
    assert!(
        shortcut_v1.contains(&expected_v1)
            || shortcut_v1.contains(&expected_v1.replace('\\', "\\\\"))
            || shortcut_v1
                .contains(&openboxsync_core::desktop_args::desktop_format_exec_program(&app_v1))
    );

    // 3. Moving AppImage self-heals ~/.local/share/applications/openboxsync.desktop on startup
    let app_v2 = tmp.path().join("Applications/OpenBoxSync-x86_64.AppImage");
    let env_v2 = make_env(
        paths,
        real_home.clone(),
        "host-7a",
        mount_table,
        Some(app_v2.clone()),
    );
    let r2 = StartupValidator::validate(&store, &env_v2, None, None)
        .await
        .unwrap();
    assert!(matches!(
        r2.desktop_shortcut,
        AutostartAction::Updated { .. }
    ));
    let shortcut_v2 = fs::read_to_string(real_home.application_desktop_path()).unwrap();
    let expected_v2 = app_v2.display().to_string();
    assert!(
        shortcut_v2.contains(&expected_v2)
            || shortcut_v2.contains(&expected_v2.replace('\\', "\\\\"))
            || shortcut_v2
                .contains(&openboxsync_core::desktop_args::desktop_format_exec_program(&app_v2))
    );
    assert!(!shortcut_v2.contains("Apps v1"));

    // 4. Opting out removes ~/.local/share/applications/openboxsync.desktop cleanly
    let removed = set_desktop_shortcut_enabled(&store, &real_home, &app_v2, false).unwrap();
    assert_eq!(
        removed,
        AutostartAction::Removed(real_home.application_desktop_path())
    );
    assert!(!real_home.application_desktop_path().exists());
}

#[tokio::test]
async fn test_unclean_previous_daemon_run_triggers_deep_integrity_check_and_logs_recovery() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();

    let mount_table = MountTable::from_mount_points([tmp.path().to_path_buf()]);
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("host-unclean").unwrap();
    initialize_sync_root(
        &store,
        &mount_table,
        "Box",
        "0",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    let env = make_env(paths, real_home, "host-unclean", mount_table, None);

    // Simulate a previous daemon process that was killed before recording clean shutdown.
    store.mark_daemon_started(42424).unwrap();
    // As long as that process runs, a check is no sign of a crash.
    let during = StartupValidator::validate(&store, &env, None, None)
        .await
        .unwrap();
    assert!(!during.previous_run_unclean);
    drop(store);
    let store = StateStore::open_in_app_paths(&env.app_paths).unwrap();
    let r1 = StartupValidator::validate(&store, &env, None, None)
        .await
        .unwrap();
    assert_eq!(r1.mode, StartupMode::Ready);
    assert!(r1.db_integrity_ok);
    assert!(r1.previous_run_unclean);
    assert!(r1.deep_integrity_check_ran);

    let activity = store.recent_activity(10).unwrap();
    assert!(
        activity
            .iter()
            .any(|a| a.category == "startup_recovery" && a.message.contains("PID 42424")),
        "expected startup_recovery activity log mentioning previous PID, got: {activity:?}"
    );

    // After a clean shutdown, the next start skips the deep integrity check and uses fast quick_check.
    store
        .mark_daemon_clean_shutdown("graceful_shutdown")
        .unwrap();
    let r2 = StartupValidator::validate(&store, &env, None, None)
        .await
        .unwrap();
    assert_eq!(r2.mode, StartupMode::Ready);
    assert!(r2.db_integrity_ok);
    assert!(!r2.previous_run_unclean);
    assert!(!r2.deep_integrity_check_ran);
}

#[tokio::test]
async fn test_startup_boxpart_sweep_skips_boxignore_dirs_and_fast_reclaim_on_clean_db() {
    let tmp = TempDir::new().unwrap();
    let app_home = tmp.path().join("OpenBoxSync.AppImage.home");
    let real_home = tmp.path().join("real-home");
    let sync_dir = real_home.join("Box");
    fs::create_dir_all(&app_home).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();

    let paths = AppPaths::from_root(app_home);
    paths.ensure_dirs().unwrap();
    let mount_table = MountTable::from_mount_points([tmp.path().to_path_buf()]);
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("host-fast-startup").unwrap();
    initialize_sync_root(
        &store,
        &mount_table,
        "Box",
        "0",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    store
        .mark_daemon_clean_shutdown("graceful_shutdown")
        .unwrap();

    // `.boxignore` excludes `build/` and `__pycache__/`.
    fs::write(sync_dir.join(".boxignore"), "build/\n__pycache__/\n").unwrap();
    fs::create_dir_all(sync_dir.join("docs")).unwrap();
    fs::create_dir_all(sync_dir.join("build")).unwrap();
    fs::write(sync_dir.join("docs/report.pdf"), b"clean-pdf").unwrap();
    let active_stale_part = sync_dir.join("docs/report.pdf.boxpart");
    let ignored_part = sync_dir.join("build/artifact.bin.boxpart");
    fs::write(&active_stale_part, b"stale-part").unwrap();
    fs::write(&ignored_part, b"ignored-dir-part").unwrap();

    // Age `active_stale_part` and `ignored_part` well past the 24h stale threshold via `env.now_system`.
    let future_now = std::time::SystemTime::now() + Duration::from_secs(48 * 3600);
    let mut env = make_env(
        paths,
        RealUserHome::from_path(real_home),
        "host-fast-startup",
        mount_table,
        None,
    );
    env.now_system = future_now;

    let report = StartupValidator::validate(&store, &env, None, None)
        .await
        .unwrap();
    assert_eq!(report.mode, StartupMode::Ready);
    assert_eq!(report.sweep.boxparts_removed.len(), 1);
    assert!(!active_stale_part.exists());
    assert!(
        ignored_part.exists(),
        "startup sweep must skip .boxignore-excluded directories completely"
    );

    // Clean database with 0 freelist pages and tiny WAL performs 0-page fast startup reclaim.
    assert_eq!(store.reclaim_space_for_startup().unwrap(), 0);
}

#[tokio::test]
async fn test_backup_upload_only_detached_marker_dev_mismatch_emits_unmounted_without_auto_heal() {
    let tmp = TempDir::new().unwrap();
    let app_home = tmp.path().join("OpenBoxSync.AppImage.home");
    let real_home = tmp.path().join("real-home");
    let backup_dir = tmp.path().join("external-backup");
    fs::create_dir_all(&app_home).unwrap();
    fs::create_dir_all(&real_home).unwrap();
    fs::create_dir_all(&backup_dir).unwrap();

    let paths = AppPaths::from_root(app_home);
    paths.ensure_dirs().unwrap();
    let mount_table = MountTable::from_mount_points([tmp.path().to_path_buf()]);
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("host-backup-mount-safety").unwrap();

    let root = initialize_sync_root(
        &store,
        &mount_table,
        "9001",
        "ExternalBackup",
        SyncMode::BackupUploadOnly,
        &backup_dir,
        None,
    )
    .unwrap();
    // BackupUploadOnly must NEVER write `.openboxsync-root` inside `backup_dir`; it uses a detached marker.
    assert!(!backup_dir.join(".openboxsync-root").exists());

    // Simulate external drive unmounted leaving an empty mountpoint on a different device (`st_dev` changed).
    let actual_dev = root
        .expected_device_id
        .expect("test filesystem must report a device id");
    let original_drive_dev = actual_dev.wrapping_add(4242);
    store
        .update_sync_root_marker(
            root.id,
            &root.root_marker_uuid,
            root.expected_mount_point.as_deref(),
            Some(original_drive_dev),
        )
        .unwrap();

    let env = make_env(
        paths,
        RealUserHome::from_path(real_home),
        "host-backup-mount-safety",
        mount_table,
        None,
    );
    let report = StartupValidator::validate(&store, &env, None, None)
        .await
        .unwrap();
    assert!(
        report.healthy_roots.is_empty(),
        "detached-marker BackupUploadOnly root with dev_mismatch must NOT be marked healthy"
    );
    match report.mode {
        StartupMode::PausedNeedsRecovery(issues) => {
            assert!(
                issues.iter().any(|issue| matches!(
                    issue,
                    RecoveryIssue::SyncRootUnmounted { root_id, .. } if *root_id == root.id
                )),
                "expected RecoveryIssue::SyncRootUnmounted, got: {issues:?}"
            );
        }
        other => panic!("expected PausedNeedsRecovery, got: {other:?}"),
    }

    // Stored `expected_device_id` must NOT have been overwritten with the fallback root filesystem device.
    let after = store.get_sync_root(root.id).unwrap().unwrap();
    assert_eq!(after.expected_device_id, Some(original_drive_dev));
}

/// Drives are numbered in the order the kernel finds them, so a reboot may renumber the same drive
/// and give its old number to another one. Backup sources carry no marker that would tell.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_backup_source_follows_its_drive_after_a_reboot_and_refuses_another_drive() {
    let tmp = TempDir::new().unwrap();
    // Unlike a temporary folder, the build folder is on a real drive.
    let on_drive = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let Some(uuid) = volume_uuid(on_drive.path()) else {
        assert!(!real_seam_tests_required(), "no drive id here");
        return;
    };
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let mount_table = MountTable::from_proc_mountinfo().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("host").unwrap();
    let root = initialize_sync_root(
        &store,
        &mount_table,
        "9001",
        "Backup",
        SyncMode::BackupUploadOnly,
        on_drive.path(),
        None,
    )
    .unwrap();
    let env = make_env(
        paths,
        RealUserHome::from_path(tmp.path().join("home")),
        "host",
        mount_table,
        None,
    );
    let is_healthy = || {
        let result = StartupValidator::validate_roots_and_machine(&store, &env).unwrap();
        let waits_for_drive = result
            .issues
            .iter()
            .any(|issue| matches!(issue, RecoveryIssue::SyncRootUnmounted { .. }));
        assert_eq!(result.healthy_roots.is_empty(), waits_for_drive);
        // The drive is there, but it is another one.
        let is_other = openboxsync_core::startup::is_other_drive_connected(&result.issues);
        assert_eq!(is_other, waits_for_drive);
        !waits_for_drive
    };
    let number = root.expected_device_id.unwrap();
    let key = root_volume_uuid_key(root.id);
    assert!(is_healthy());
    assert_eq!(store.get_meta(&key).unwrap(), Some(uuid.clone()));

    // The same drive under another number: go on, and keep recognising moved files.
    let old_number = number + 1;
    store
        .update_sync_root_marker(
            root.id,
            &root.root_marker_uuid,
            root.expected_mount_point.as_deref(),
            Some(old_number),
        )
        .unwrap();
    let now = format_utc(Utc::now());
    let mut item = TrackedItem {
        box_id: "f1".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("9001".to_string()),
        item_type: ItemType::File,
        rel_path: "deleted by the user.dat".to_string(),
        name: "deleted by the user.dat".to_string(),
        size: 1,
        sha1: None,
        etag: None,
        remote_modified_at: None,
        local_mtime_ns: None,
        local_dev: Some(old_number),
        local_ino: Some(7),
        sync_state: SyncState::Synced,
        last_synced_at: None,
        updated_at: now,
        remote_name: None,
    };
    store.upsert_tracked_item(&item).unwrap();
    assert!(is_healthy());
    let after = store.get_sync_root(root.id).unwrap().unwrap();
    assert_eq!(after.expected_device_id, Some(number));
    item.local_dev = Some(number);
    assert_eq!(
        store.get_tracked_item_by_box_id("f1").unwrap(),
        Some(item.clone())
    );
    // It is the same drive, so what is missing on it was deleted by the user.
    relink_or_recreate_root_marker(&store, &env.mount_table, &env.app_paths, root.id, None)
        .unwrap();
    assert!(store.get_tracked_item_by_box_id("f1").unwrap().is_some());

    // Another drive under the old number: wait and ask.
    store.set_meta(&key, "another drive").unwrap();
    assert!(!is_healthy());
    assert_eq!(
        store.get_meta(&key).unwrap().as_deref(),
        Some("another drive")
    );
    // Told to go on with it: what is missing there is no longer taken for deleted.
    relink_or_recreate_root_marker(&store, &env.mount_table, &env.app_paths, root.id, None)
        .unwrap();
    assert!(store.get_tracked_item_by_box_id("f1").unwrap().is_none());
    assert!(is_healthy());
    assert_eq!(store.get_meta(&key).unwrap(), Some(uuid));
}

#[tokio::test]
async fn test_startup_validator_reports_sqlite_corrupt_error_as_db_integrity_failed() {
    let tmp = TempDir::new().unwrap();
    let app_home = tmp.path().join("OpenBoxSync.AppImage.home");
    let real_home = tmp.path().join("real-home");
    let sync_dir = real_home.join("Box");
    fs::create_dir_all(&app_home).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();

    let paths = AppPaths::from_root(app_home);
    paths.ensure_dirs().unwrap();
    let mount_table = MountTable::from_mount_points([tmp.path().to_path_buf()]);
    let db_path = paths.db_path();

    {
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        store.set_initialized(true).unwrap();
        store.set_machine_id("host-corrupt-test").unwrap();
        let root = initialize_sync_root(
            &store,
            &mount_table,
            "0",
            "Box",
            SyncMode::ActiveTwoWay,
            &sync_dir,
            None,
        )
        .unwrap();
        // Populate enough rows so `tracked_items` spans dedicated pages outside page 1,
        // then checkpoint WAL into the main DB file.
        for idx in 0..80 {
            store
                .upsert_tracked_item(&openboxsync_core::db::TrackedItem {
                    box_id: format!("file-{idx}"),
                    sync_root_id: root.id,
                    parent_box_id: Some("0".to_string()),
                    item_type: openboxsync_core::db::ItemType::File,
                    rel_path: format!("folder/payload_{idx:03}_{}.bin", "x".repeat(120)),
                    name: format!("payload_{idx:03}.bin"),
                    size: 1024,
                    sha1: Some("a".repeat(40)),
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: openboxsync_core::db::SyncState::Synced,
                    last_synced_at: None,
                    updated_at: "2026-12-01T00:00:00Z".to_string(),
                    remote_name: None,
                })
                .unwrap();
        }
        store
            .mark_daemon_clean_shutdown("graceful_shutdown")
            .unwrap();
        let _ = store.reclaim_space().unwrap();
    }

    // Corrupt a high-numbered page in the main SQLite file (leaving page 1 and `meta` intact so
    // `StateStore::open` and `inspect_previous_daemon_run()` succeed while `PRAGMA quick_check;`
    // fails with `SQLITE_CORRUPT` or integrity error lines).
    let mut bytes = fs::read(&db_path).unwrap();
    let page_size = 4096usize;
    assert!(
        bytes.len() >= page_size * 4,
        "expected multi-page sqlite db, got {} bytes",
        bytes.len()
    );
    let corrupt_start = bytes.len() - page_size;
    for b in &mut bytes[corrupt_start..corrupt_start + 256] {
        *b = 0xFF;
    }
    fs::write(&db_path, &bytes).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(
        store.quick_check().is_err(),
        "corrupted page must fail quick_check"
    );

    let env = make_env(
        paths,
        RealUserHome::from_path(real_home),
        "host-corrupt-test",
        mount_table,
        None,
    );
    let report = StartupValidator::validate(&store, &env, None, None)
        .await
        .unwrap();
    assert!(!report.db_integrity_ok);
    match report.mode {
        StartupMode::PausedNeedsRecovery(issues) => {
            assert!(
                issues
                    .iter()
                    .any(|issue| matches!(issue, RecoveryIssue::DbIntegrityFailed(lines) if !lines.is_empty())),
                "expected RecoveryIssue::DbIntegrityFailed, got: {issues:?}"
            );
        }
        other => panic!("expected PausedNeedsRecovery, got: {other:?}"),
    }
}
