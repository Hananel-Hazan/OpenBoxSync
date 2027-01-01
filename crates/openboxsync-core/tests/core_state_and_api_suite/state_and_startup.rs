use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use openboxsync_core::box_api::BoxEntry;
#[cfg(target_os = "linux")]
use openboxsync_core::db::root_volume_uuid_key;
use openboxsync_core::db::{
    format_utc, ActivityLevel, BlockedChange, DirtyStagingState, ExclusionRuleType, ItemType,
    NewActivityEntry, NewDirtyStagingFile, NewRejectedUpload, NewSyncRoot, SkipProblem, StateStore,
    SyncMode, SyncState, TrackedItem, TransferDirection, TransferSession, UploadRejectionReason,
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant, SystemTime};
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

    // Simulate external drive unmounted leaving an empty mountpoint on a different device (`st_dev`
    // changed) with no matching permanent volume UUID (for example, tmpfs/FUSE or an unknown drive
    // UUID fallback; permanent volume-UUID matching is tested separately below).
    let actual_dev = root
        .expected_device_id
        .expect("test filesystem must report a device id");
    let original_drive_dev = actual_dev.wrapping_add(4242);
    store
        .delete_meta(&openboxsync_core::db::root_volume_uuid_key(root.id))
        .unwrap();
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

#[test]
fn test_sqlite_wal_multi_reader_bulk_writer_contention_and_checkpoint_recovery() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("wal_contention.sqlite");
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let store = Arc::new(StateStore::open(&db_path).unwrap());

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "WalBox".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("WalBox").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-wal-contention".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let now = Utc::now();
    let now_s = format_utc(now);

    // Seed 1,500 initial tracked items across 15 folders (including conflict rows) plus
    // rejected uploads, blocked changes, and skipped paths so every reader thread exercises
    // realistic non-empty query paths.
    let mut seed_items = Vec::with_capacity(1_515);
    for d in 0..15 {
        let dir_rel = format!("Bucket_{d:02}");
        seed_items.push(TrackedItem {
            box_id: format!("dir_{d:02}"),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: dir_rel.clone(),
            name: dir_rel,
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
        for f in 0..100 {
            let rel = format!("Bucket_{d:02}/seed_{f:03}.bin");
            let state = if f == 0 {
                SyncState::ConflictPendingUser
            } else {
                SyncState::Synced
            };
            seed_items.push(TrackedItem {
                box_id: format!("seed_{d:02}_{f:03}"),
                sync_root_id: root.id,
                parent_box_id: Some(format!("dir_{d:02}")),
                item_type: ItemType::File,
                rel_path: rel,
                name: format!("seed_{f:03}.bin"),
                size: 4096,
                sha1: Some(format!("{:040x}", d * 1000 + f)),
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: Some(1_700_000_000_000_000_000),
                local_dev: Some(7),
                local_ino: Some((d * 1000 + f + 1) as i64),
                sync_state: state,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
        }
    }
    store.bulk_upsert_tracked_items(&seed_items).unwrap();
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "Bucket_00/rejected.bin".to_string(),
            item_type: ItemType::File,
            size: 512,
            mtime_ns: 100,
            reason: UploadRejectionReason::Forbidden,
            message: "403".to_string(),
        })
        .unwrap();
    store
        .note_blocked_change(&BlockedChange {
            sync_root_id: root.id,
            box_id: "blk-1".to_string(),
            parent_box_id: "0".to_string(),
            item_type: ItemType::File,
            rel_path: "Bucket_01/blocked.bin".to_string(),
            is_deletion: false,
            reason: "locked".to_string(),
        })
        .unwrap();
    store
        .note_skipped_path(
            root.id,
            "Bucket_02/skipped.bin",
            SkipProblem::Changing,
            "file still changing",
            now,
        )
        .unwrap();

    // Part 1: 4 concurrent reader threads (3 sharing the internal read pool + 1 using an
    // independent `StateStore` handle on the same DB file) hammering read queries while the
    // writer runs 5 bulk transactions (5,000 rows total) and a mid-contention WAL checkpoint.
    let stop = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::new();

    // Reader 1: prefix listings, exact lookups, and O(1) root counts.
    {
        let store = Arc::clone(&store);
        let stop = Arc::clone(&stop);
        let barrier = Arc::clone(&start_barrier);
        let root_id = root.id;
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut iters = 0usize;
            let mut max_latency = Duration::ZERO;
            while !stop.load(Ordering::Relaxed) || iters < 25 {
                let bucket = iters % 15;
                let t0 = Instant::now();
                let list = store
                    .list_tracked_items_by_prefix(root_id, &format!("Bucket_{bucket:02}"))
                    .expect("reader1 list_tracked_items_by_prefix must never fail");
                assert!(list.len() >= 101);
                let exact = store
                    .get_tracked_item_by_rel_path(
                        root_id,
                        &format!("Bucket_{bucket:02}/seed_010.bin"),
                    )
                    .expect("reader1 get_tracked_item_by_rel_path must never fail");
                assert!(exact.is_some());
                let cnt = store
                    .count_tracked_items_for_root(root_id)
                    .expect("reader1 count_tracked_items_for_root must never fail");
                assert!(cnt >= 1_515);
                max_latency = max_latency.max(t0.elapsed());
                iters += 1;
                if iters.is_multiple_of(4) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            ("reader1_tracked_lookups", iters, max_latency)
        }));
    }

    // Reader 2: batched badge snapshots and indexed direct subfolder queries.
    {
        let store = Arc::clone(&store);
        let stop = Arc::clone(&stop);
        let barrier = Arc::clone(&start_barrier);
        let root_id = root.id;
        let exact_rels: Vec<String> = (0..64)
            .map(|i| format!("Bucket_{:02}/seed_{:03}.bin", i % 15, i % 100))
            .collect();
        let has_file_pfxs = vec!["Bucket_00".to_string(), "Bucket_14".to_string()];
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut iters = 0usize;
            let mut max_latency = Duration::ZERO;
            while !stop.load(Ordering::Relaxed) || iters < 25 {
                let t0 = Instant::now();
                let snap = store
                    .load_disk_root_badge_batch(
                        root_id,
                        &exact_rels,
                        &has_file_pfxs,
                        &[],
                        64,
                        Utc::now(),
                    )
                    .expect("reader2 load_disk_root_badge_batch must never fail");
                assert_eq!(snap.exact_tracked.len(), 64);
                let subs = store
                    .list_direct_tracked_subfolders_by_parent(root_id, "0", "")
                    .expect("reader2 list_direct_tracked_subfolders_by_parent must never fail");
                assert!(subs.len() >= 15);
                max_latency = max_latency.max(t0.elapsed());
                iters += 1;
                if iters.is_multiple_of(4) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            ("reader2_badges_and_subfolders", iters, max_latency)
        }));
    }

    // Reader 3: retry, rejection, skipped, and conflict queries.
    {
        let store = Arc::clone(&store);
        let stop = Arc::clone(&stop);
        let barrier = Arc::clone(&start_barrier);
        let root_id = root.id;
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut iters = 0usize;
            let mut max_latency = Duration::ZERO;
            while !stop.load(Ordering::Relaxed) || iters < 25 {
                let t0 = Instant::now();
                let rej = store
                    .list_rejected_uploads_for_root(root_id)
                    .expect("reader3 list_rejected_uploads_for_root must never fail");
                assert_eq!(rej.len(), 1);
                let blk = store
                    .list_blocked_changes(root_id)
                    .expect("reader3 list_blocked_changes must never fail");
                assert_eq!(blk.len(), 1);
                let sk = store
                    .list_skipped_paths(root_id)
                    .expect("reader3 list_skipped_paths must never fail");
                assert_eq!(sk.len(), 1);
                let conflicts = store
                    .list_tracked_items_by_state(root_id, SyncState::ConflictPendingUser)
                    .expect("reader3 list_tracked_items_by_state must never fail");
                assert_eq!(conflicts.len(), 15);
                max_latency = max_latency.max(t0.elapsed());
                iters += 1;
                if iters.is_multiple_of(4) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            ("reader3_retry_and_conflicts", iters, max_latency)
        }));
    }

    // Reader 4: independent `StateStore` handle exercising cross-connection WAL snapshots.
    {
        let reader_store = StateStore::open(&db_path).unwrap();
        let stop = Arc::clone(&stop);
        let barrier = Arc::clone(&start_barrier);
        let root_id = root.id;
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut iters = 0usize;
            let mut max_latency = Duration::ZERO;
            while !stop.load(Ordering::Relaxed) || iters < 25 {
                let t0 = Instant::now();
                let cnt = reader_store
                    .count_tracked_items_for_root(root_id)
                    .expect("reader4 count_tracked_items_for_root must never fail");
                assert!(cnt >= 1_515);
                let bucket = iters % 15;
                let sub = reader_store
                    .list_tracked_items_by_prefix(root_id, &format!("Bucket_{bucket:02}"))
                    .expect("reader4 list_tracked_items_by_prefix must never fail");
                assert!(sub.len() >= 101);
                let _ = reader_store
                    .recent_activity(25)
                    .expect("reader4 recent_activity must never fail");
                max_latency = max_latency.max(t0.elapsed());
                iters += 1;
                if iters.is_multiple_of(4) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            ("reader4_independent_handle", iters, max_latency)
        }));
    }

    // Release all 4 readers + bulk writer simultaneously.
    start_barrier.wait();
    let mut wave_total_new = 0usize;
    for wave in 0..5usize {
        let mut batch = Vec::with_capacity(1_000);
        for i in 0..1_000usize {
            let bucket = (wave * 1_000 + i) % 15;
            let idx = wave * 1_000 + i;
            batch.push(TrackedItem {
                box_id: format!("bulk_{idx:05}"),
                sync_root_id: root.id,
                parent_box_id: Some(format!("dir_{bucket:02}")),
                item_type: ItemType::File,
                rel_path: format!("Bucket_{bucket:02}/bulk_{idx:05}_{}.dat", "p".repeat(64)),
                name: format!("bulk_{idx:05}.dat"),
                size: 8192 + idx as i64,
                sha1: Some(format!("{idx:040x}")),
                etag: Some(format!("w{wave}")),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: Some(1_700_000_000_000_000_000 + idx as i64),
                local_dev: Some(7),
                local_ino: Some(100_000 + idx as i64),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
        }
        wave_total_new += batch.len();
        store
            .bulk_upsert_tracked_items(&batch)
            .expect("bulk writer upsert must never fail under reader contention");
        store
            .log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "wal_test".to_string(),
                sync_root_id: Some(root.id),
                box_id: None,
                rel_path: None,
                message: format!("completed bulk wave {wave}"),
                details_json: None,
            })
            .expect("activity write must succeed under contention");
        if wave == 2 {
            // Mid-contention checkpoint/reclaim while readers are actively running must succeed
            // cleanly without SQLITE_BUSY or stalling readers.
            let _ = store
                .reclaim_space()
                .expect("reclaim_space during reader contention must never error");
        }
    }

    stop.store(true, Ordering::Relaxed);
    for handle in handles {
        let (name, iters, max_latency) = handle.join().expect("reader thread must not panic");
        assert!(
            iters >= 25,
            "{name} completed too few iterations ({iters}) — possible reader starvation"
        );
        assert!(
            max_latency < Duration::from_secs(4),
            "{name} hit excessive single-query latency ({max_latency:?}) under WAL contention"
        );
    }

    let expected_total = 1_515 + wave_total_new;
    assert_eq!(
        store.count_tracked_items_for_root(root.id).unwrap() as usize,
        expected_total
    );

    // Part 2: Deterministic WAL checkpoint-starvation & recovery check.
    // Pin an old WAL snapshot on an external reader connection, write large updates so the WAL
    // cannot be truncated while pinned, then release the reader and confirm `reclaim_space()`
    // cleanly checkpoints and truncates the WAL to 0 bytes (zero permanent starvation).
    let pinned_wal_bytes: u64;
    {
        let pinning_reader = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        pinning_reader
            .execute_batch("BEGIN DEFERRED;")
            .expect("start pinning read snapshot");
        let pinned_count: i64 = pinning_reader
            .query_row("SELECT COUNT(*) FROM tracked_items;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(pinned_count as usize, expected_total);

        for churn_round in 0..3usize {
            let mut updates = Vec::with_capacity(1_000);
            for i in 0..1_000usize {
                let bucket = i % 15;
                updates.push(TrackedItem {
                    box_id: format!("bulk_{i:05}"),
                    sync_root_id: root.id,
                    parent_box_id: Some(format!("dir_{bucket:02}")),
                    item_type: ItemType::File,
                    rel_path: format!("Bucket_{bucket:02}/bulk_{i:05}_{}.dat", "p".repeat(64)),
                    name: format!("bulk_{i:05}.dat"),
                    size: 16_384 + churn_round as i64,
                    sha1: Some(format!("{:040x}", 900_000 + churn_round * 10_000 + i)),
                    etag: Some(format!("churn-{churn_round}")),
                    remote_modified_at: Some(now_s.clone()),
                    local_mtime_ns: Some(1_700_000_000_000_000_000 + i as i64),
                    local_dev: Some(7),
                    local_ino: Some(100_000 + i as i64),
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now_s.clone()),
                    updated_at: now_s.clone(),
                    remote_name: None,
                });
            }
            store.bulk_upsert_tracked_items(&updates).unwrap();
        }

        // Probe passive checkpoint while the pinning reader still holds the old snapshot:
        // SQLite cannot advance past the pinned read-mark (`checkpointed < log`), proving
        // genuine checkpoint starvation while the reader snapshot stays open.
        let probe = rusqlite::Connection::open(&db_path).unwrap();
        let (_busy, log_frames, checkpointed_frames): (i64, i64, i64) = probe
            .query_row("PRAGMA wal_checkpoint(PASSIVE);", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert!(
            log_frames > 0 && checkpointed_frames < log_frames,
            "expected pinning reader to block full WAL checkpoint (log={log_frames}, checkpointed={checkpointed_frames})"
        );
        pinned_wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert!(
            pinned_wal_bytes > 0,
            "expected non-empty WAL while pinning reader holds snapshot"
        );

        pinning_reader.execute_batch("COMMIT;").unwrap();
    }

    // Once the pinning reader releases its snapshot, `reclaim_space()` must truncate the WAL to 0 B.
    let _ = store.reclaim_space().unwrap();
    let wal_bytes_after = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        wal_bytes_after, 0,
        "WAL must truncate to 0 bytes once readers finish (was {pinned_wal_bytes} B while pinned)"
    );

    let pragmas = store.pragma_status().unwrap();
    assert_eq!(pragmas.journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(pragmas.freelist_count, 0);
    store.integrity_check().unwrap();
}

#[test]
fn test_populated_multi_hop_v1_to_v7_schema_migration_preserves_data_and_is_idempotent() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy_v1_to_v7.sqlite");
    let root1_path = tmp.path().join("LegacyTwoWay").display().to_string();
    let root2_path = tmp.path().join("LegacyClone").display().to_string();
    let staging_path = tmp
        .path()
        .join("staging/legacy-edit.stg")
        .display()
        .to_string();

    let seeded_listing = vec![
        BoxEntry {
            item_type: "file".to_string(),
            id: "box-f-101".to_string(),
            name: "budget.xlsx".to_string(),
            etag: Some("etag-101".to_string()),
            sha1: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            size: Some(2048),
            modified_at: Some("2025-06-01T12:00:00Z".to_string()),
            content_modified_at: Some("2025-06-01T12:00:00Z".to_string()),
            parent: None,
            path_collection: None,
            item_status: Some("active".to_string()),
        },
        BoxEntry {
            item_type: "folder".to_string(),
            id: "box-d-202".to_string(),
            name: "Archive".to_string(),
            etag: Some("etag-202".to_string()),
            sha1: None,
            size: Some(0),
            modified_at: Some("2025-06-02T12:00:00Z".to_string()),
            content_modified_at: None,
            parent: None,
            path_collection: None,
            item_status: Some("active".to_string()),
        },
    ];
    let seeded_listing_json = serde_json::to_string(&seeded_listing).unwrap();

    // 1. Construct a real file-backed legacy SQLite DB combining pre-migration table/index shapes
    //    across every migration hop (v1 sync_roots, v1/v2 tracked_items without `remote_name` +
    //    6 legacy indexes, pre-v4 rejected_uploads & dirty_staging_files without `'invalid_name'`
    //    or `unsent_move` or `idx_dirty_staging_path`, pre-v5 alert_incidents without
    //    `fingerprint`/`auto_quiet_after_initial`, pre-v6 redundant indexes, pre-v7 WITHOUT ROWID
    //    `folder_listings`, default `auto_vacuum = NONE`, and `schema_version = '1'`).
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "
            PRAGMA auto_vacuum = NONE;
            PRAGMA journal_mode = DELETE;
            PRAGMA foreign_keys = ON;
            PRAGMA user_version = 1;

            CREATE TABLE meta (
                key        TEXT PRIMARY KEY,
                value      TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE sync_roots (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                box_folder_id        TEXT NOT NULL UNIQUE,
                name                 TEXT NOT NULL,
                sync_mode            TEXT NOT NULL CHECK (sync_mode IN ('active_two_way', 'low_freq_clone')),
                local_path           TEXT NOT NULL UNIQUE,
                local_override_path  TEXT,
                root_marker_uuid     TEXT NOT NULL UNIQUE,
                expected_mount_point TEXT,
                expected_device_id   INTEGER,
                enabled              INTEGER NOT NULL DEFAULT 1,
                last_full_scan_at    TEXT,
                created_at           TEXT NOT NULL,
                updated_at           TEXT NOT NULL
            );

            CREATE TABLE exclusion_rules (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                rule_type    TEXT NOT NULL CHECK (rule_type IN ('box_item_id', 'rel_path', 'glob')),
                pattern      TEXT NOT NULL,
                created_at   TEXT NOT NULL,
                UNIQUE(sync_root_id, rule_type, pattern)
            );

            CREATE TABLE tracked_items (
                box_id             TEXT PRIMARY KEY NOT NULL,
                sync_root_id       INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                parent_box_id      TEXT,
                item_type          TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
                rel_path           TEXT NOT NULL,
                name               TEXT NOT NULL,
                size               INTEGER NOT NULL DEFAULT 0,
                sha1               TEXT,
                etag               TEXT,
                remote_modified_at TEXT,
                local_mtime_ns     INTEGER,
                local_dev          INTEGER,
                local_ino          INTEGER,
                sync_state         TEXT NOT NULL DEFAULT 'synced'
                                   CHECK (sync_state IN ('synced', 'pending_upload', 'pending_download', 'conflict_pending_user', 'error')),
                last_synced_at     TEXT,
                updated_at         TEXT NOT NULL,
                UNIQUE(sync_root_id, rel_path)
            );
            CREATE INDEX idx_tracked_items_root ON tracked_items(sync_root_id);
            CREATE INDEX idx_tracked_items_parent ON tracked_items(parent_box_id);
            CREATE INDEX idx_tracked_items_state ON tracked_items(sync_state);
            CREATE INDEX idx_tracked_items_root_type ON tracked_items(sync_root_id, item_type);
            CREATE INDEX idx_tracked_items_dev_ino ON tracked_items(local_dev, local_ino);
            CREATE INDEX idx_tracked_items_root_size ON tracked_items(sync_root_id, size);

            CREATE TABLE transfer_sessions (
                session_id           TEXT PRIMARY KEY NOT NULL,
                sync_root_id         INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                box_item_id          TEXT,
                rel_path             TEXT NOT NULL,
                direction            TEXT NOT NULL CHECK (direction IN ('upload', 'download')),
                local_temp_path      TEXT,
                total_size           INTEGER NOT NULL DEFAULT 0,
                part_size            INTEGER NOT NULL DEFAULT 0,
                completed_parts_json TEXT NOT NULL DEFAULT '[]',
                etag                 TEXT,
                expires_at           TEXT NOT NULL,
                created_at           TEXT NOT NULL,
                updated_at           TEXT NOT NULL
            );
            CREATE INDEX idx_transfer_sessions_root ON transfer_sessions(sync_root_id);

            CREATE TABLE activity_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at   TEXT NOT NULL,
                level        TEXT NOT NULL CHECK (level IN ('debug', 'info', 'warn', 'error')),
                category     TEXT NOT NULL,
                sync_root_id INTEGER REFERENCES sync_roots(id) ON DELETE SET NULL,
                box_id       TEXT,
                rel_path     TEXT,
                message      TEXT NOT NULL,
                details_json TEXT
            );

            CREATE TABLE rejected_uploads (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                rel_path     TEXT NOT NULL,
                item_type    TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
                size         INTEGER NOT NULL DEFAULT 0,
                mtime_ns     INTEGER NOT NULL DEFAULT 0,
                reason       TEXT NOT NULL CHECK (reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision')),
                signature    TEXT NOT NULL,
                message      TEXT NOT NULL,
                created_at   TEXT NOT NULL,
                updated_at   TEXT NOT NULL,
                UNIQUE(sync_root_id, rel_path)
            );
            CREATE INDEX idx_rejected_uploads_root ON rejected_uploads(sync_root_id);

            CREATE TABLE dirty_staging_files (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                sync_root_id        INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                rel_path            TEXT NOT NULL,
                parent_box_id       TEXT NOT NULL,
                box_file_id         TEXT,
                base_etag           TEXT,
                base_sha1           TEXT,
                content_modified_at TEXT,
                staging_path        TEXT NOT NULL,
                size                INTEGER NOT NULL DEFAULT 0,
                local_mtime_ns      INTEGER NOT NULL DEFAULT 0,
                dirty_state         TEXT NOT NULL DEFAULT 'pending_upload'
                                    CHECK (dirty_state IN ('pending_upload', 'uploading', 'rejected', 'conflict')),
                rejection_reason    TEXT CHECK (rejection_reason IS NULL OR rejection_reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision')),
                last_error          TEXT,
                created_at          TEXT NOT NULL,
                updated_at          TEXT NOT NULL,
                UNIQUE(sync_root_id, rel_path)
            );
            CREATE INDEX idx_dirty_staging_root_state ON dirty_staging_files(sync_root_id, dirty_state);
            CREATE INDEX idx_dirty_staging_box_file ON dirty_staging_files(sync_root_id, box_file_id);

            CREATE TABLE alert_incidents (
                incident_key         TEXT PRIMARY KEY NOT NULL,
                kind                 TEXT NOT NULL,
                severity             TEXT NOT NULL CHECK (severity IN ('critical', 'warning')),
                status               TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
                sync_root_id         INTEGER REFERENCES sync_roots(id) ON DELETE SET NULL,
                summary              TEXT NOT NULL,
                details              TEXT NOT NULL DEFAULT '',
                occurrence_count     INTEGER NOT NULL DEFAULT 1,
                first_opened_at      TEXT NOT NULL,
                last_seen_at         TEXT NOT NULL,
                initial_notified_at  TEXT,
                last_notified_at     TEXT,
                next_notify_at       TEXT,
                retry_count          INTEGER NOT NULL DEFAULT 0,
                last_delivery_error  TEXT,
                snoozed_until        TEXT,
                resolved_at          TEXT,
                resolved_notified_at TEXT,
                updated_at           TEXT NOT NULL
            );

            CREATE TABLE split_backups (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                sync_root_id        INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                rel_path            TEXT NOT NULL,
                parent_box_id       TEXT NOT NULL,
                split_folder_box_id TEXT NOT NULL,
                split_folder_name   TEXT NOT NULL,
                manifest_box_id     TEXT,
                readme_box_id       TEXT,
                total_size          INTEGER NOT NULL DEFAULT 0,
                part_size           INTEGER NOT NULL DEFAULT 0,
                whole_file_sha256   TEXT,
                whole_file_sha1     TEXT,
                local_mtime_ns      INTEGER,
                local_dev           INTEGER,
                local_ino           INTEGER,
                state               TEXT NOT NULL DEFAULT 'uploading'
                                    CHECK (state IN ('uploading', 'committed')),
                parts_json          TEXT NOT NULL DEFAULT '[]',
                created_at          TEXT NOT NULL,
                updated_at          TEXT NOT NULL,
                UNIQUE(sync_root_id, rel_path)
            );
            CREATE INDEX idx_split_backups_root ON split_backups(sync_root_id);

            CREATE TABLE folder_listings (
                sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                box_folder_id TEXT NOT NULL,
                listing       TEXT NOT NULL,
                PRIMARY KEY (sync_root_id, box_folder_id)
            ) WITHOUT ROWID;
            ",
        )
        .unwrap();

        let ts = "2025-05-15T08:30:00Z";
        raw.execute(
            "INSERT INTO meta (key, value, updated_at) VALUES ('schema_version', '1', ?1), ('machine_id', 'legacy-host-v1', ?1), ('initialized', 'true', ?1);",
            rusqlite::params![ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO sync_roots (id, box_folder_id, name, sync_mode, local_path, root_marker_uuid, expected_mount_point, enabled, created_at, updated_at)
             VALUES (1, '0', 'MainBox', 'active_two_way', ?1, 'uuid-v1-root-1', '/', 1, ?3, ?3),
                    (2, '500', 'ArchiveClone', 'low_freq_clone', ?2, 'uuid-v1-root-2', '/', 1, ?3, ?3);",
            rusqlite::params![root1_path, root2_path, ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
             VALUES (1, 'box_item_id', 'ex-dir-99', ?1),
                    (1, 'rel_path', 'Private/Secrets', ?1),
                    (2, 'glob', '*.tmp', ?1);",
            rusqlite::params![ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO tracked_items (box_id, sync_root_id, parent_box_id, item_type, rel_path, name, size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino, sync_state, last_synced_at, updated_at)
             VALUES ('d-docs', 1, '0', 'folder', 'Docs', 'Docs', 0, NULL, 'e1', ?1, NULL, NULL, NULL, 'synced', ?1, ?1),
                    ('f-report', 1, 'd-docs', 'file', 'Docs/report.pdf', 'report.pdf', 8192, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'e2', ?1, 1700000000000000000, 10, 1001, 'synced', ?1, ?1),
                    ('d-legacy-null', 1, NULL, 'folder', 'LegacyNullDir', 'LegacyNullDir', 0, NULL, 'e3', ?1, NULL, NULL, NULL, 'synced', ?1, ?1),
                    ('f-clone-1', 2, '500', 'file', 'dataset.csv', 'dataset.csv', 4096, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'e4', ?1, 1700000000000000001, 10, 1002, 'synced', ?1, ?1);",
            rusqlite::params![ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO transfer_sessions (session_id, sync_root_id, box_item_id, rel_path, direction, total_size, part_size, completed_parts_json, etag, expires_at, created_at, updated_at)
             VALUES ('sess-v1', 1, 'f-big', 'Docs/big.tar', 'upload', 104857600, 8388608, '[0,1]', 'e9', '2099-01-01T00:00:00Z', ?1, ?1);",
            rusqlite::params![ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO activity_log (created_at, level, category, sync_root_id, box_id, rel_path, message)
             VALUES (?1, 'info', 'sync', 1, 'f-report', 'Docs/report.pdf', 'initial v1 upload'),
                    (?1, 'warn', 'sync', 2, 'f-clone-1', 'dataset.csv', 'initial v1 clone');",
            rusqlite::params![ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO rejected_uploads (sync_root_id, rel_path, item_type, size, mtime_ns, reason, signature, message, created_at, updated_at)
             VALUES (1, 'Docs/readonly.txt', 'file', 99, 1234, 'forbidden', 'sig-1', '403 Forbidden', ?1, ?1);",
            rusqlite::params![ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO dirty_staging_files (sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, staging_path, size, local_mtime_ns, dirty_state, created_at, updated_at)
             VALUES (1, 'Docs/edit.txt', 'd-docs', 'f-edit', 'e5', ?1, 42, 9999, 'pending_upload', ?2, ?2);",
            rusqlite::params![staging_path, ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO alert_incidents (incident_key, kind, severity, status, sync_root_id, summary, details, occurrence_count, first_opened_at, last_seen_at, updated_at)
             VALUES ('sync_failure_persistent:1', 'sync_failure_persistent', 'warning', 'open', 1, 'Legacy failure', 'details', 2, ?1, ?1, ?1);",
            rusqlite::params![ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO split_backups (sync_root_id, rel_path, parent_box_id, split_folder_box_id, split_folder_name, manifest_box_id, total_size, part_size, state, parts_json, created_at, updated_at)
             VALUES (2, 'archives/huge.iso', '500', 'split-dir-1', 'huge.iso.openboxsync-parts', 'manifest-1', 6000000000, 1000000000, 'committed', '[]', ?1, ?1);",
            rusqlite::params![ts],
        )
        .unwrap();

        raw.execute(
            "INSERT INTO folder_listings (sync_root_id, box_folder_id, listing) VALUES (1, '0', ?1);",
            rusqlite::params![seeded_listing_json],
        )
        .unwrap();
    }

    // 2. Open with `StateStore::open` — exercises every migration hop in sequence.
    let store = StateStore::open(&db_path).unwrap();
    store.integrity_check().unwrap();

    let pragmas = store.pragma_status().unwrap();
    assert_eq!(pragmas.journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(pragmas.auto_vacuum, 2, "must migrate to INCREMENTAL");
    assert_eq!(pragmas.foreign_keys, 1);
    assert_eq!(pragmas.wal_autocheckpoint, 2500);

    // Meta & version upgrade checks.
    assert_eq!(
        store.get_meta("schema_version").unwrap().as_deref(),
        Some("3")
    );
    assert_eq!(
        store.get_meta("machine_id").unwrap().as_deref(),
        Some("legacy-host-v1")
    );
    assert!(store.is_initialized().unwrap());

    // Sync roots preserved + expanded CHECK accepts `online_only` and `backup_upload_only`.
    let roots = store.list_sync_roots().unwrap();
    assert_eq!(roots.len(), 2);
    assert_eq!(roots[0].id, 1);
    assert_eq!(roots[0].sync_mode, SyncMode::ActiveTwoWay);
    assert_eq!(roots[1].id, 2);
    assert_eq!(roots[1].sync_mode, SyncMode::LowFreqClone);

    let online_root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "700".to_string(),
            name: "OnlineAfterUpgrade".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: tmp.path().join("OnlineAfterUpgrade").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-post-v1-online".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let backup_root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "800".to_string(),
            name: "BackupAfterUpgrade".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("BackupAfterUpgrade").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-post-v1-backup".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    assert_eq!(online_root.sync_mode, SyncMode::OnlineOnly);
    assert_eq!(backup_root.sync_mode, SyncMode::BackupUploadOnly);

    // Tracked items + backfilled `tracked_root_counts` + v5 `remote_name` column.
    assert_eq!(store.count_tracked_items_for_root(1).unwrap(), 3);
    assert_eq!(store.count_tracked_items_for_root(2).unwrap(), 1);
    let migrated_report = store
        .get_tracked_item_by_box_id("f-report")
        .unwrap()
        .expect("f-report must survive migration");
    assert_eq!(migrated_report.rel_path, "Docs/report.pdf");
    assert_eq!(migrated_report.remote_name, None);
    let root1_subfolders = store
        .list_direct_tracked_subfolders_by_parent(1, "0", "")
        .unwrap();
    assert_eq!(root1_subfolders.len(), 2);

    // Inserting a tracked item with `remote_name` works and updates `tracked_root_counts` trigger.
    let now_s = format_utc(Utc::now());
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "f-mapped-post".to_string(),
            sync_root_id: backup_root.id,
            parent_box_id: Some("800".to_string()),
            item_type: ItemType::File,
            rel_path: "bad\\name.txt".to_string(),
            name: "bad\\name.txt".to_string(),
            size: 16,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s,
            remote_name: Some("bad_name__obs_1234.txt".to_string()),
        })
        .unwrap();
    assert_eq!(
        store.count_tracked_items_for_root(backup_root.id).unwrap(),
        1
    );

    // Exclusions, transfer sessions, activity log preserved.
    let r1_ex = store.list_exclusion_rules(1).unwrap();
    assert_eq!(r1_ex.len(), 2);
    assert!(r1_ex
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "Private/Secrets"));
    assert_eq!(store.list_exclusion_rules(2).unwrap().len(), 1);
    assert!(store.get_transfer_session("sess-v1").unwrap().is_some());
    assert_eq!(store.recent_activity(10).unwrap().len(), 2);

    // v3/v4 `rejected_uploads` preserved + `'invalid_name'` accepted.
    assert_eq!(store.list_rejected_uploads_for_root(1).unwrap().len(), 1);
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: 1,
            rel_path: "Docs/bad\\slash.txt".to_string(),
            item_type: ItemType::File,
            size: 12,
            mtime_ns: 5,
            reason: UploadRejectionReason::InvalidName,
            message: "invalid name".to_string(),
        })
        .unwrap();
    assert_eq!(store.list_rejected_uploads_for_root(1).unwrap().len(), 2);

    // v3/v4 `dirty_staging_files` preserved + `unsent_move` added + `idx_dirty_staging_path` active
    // + `'invalid_name'` accepted.
    let dirty_rows = store.list_dirty_staging_for_root(1).unwrap();
    assert_eq!(dirty_rows.len(), 1);
    assert_eq!(dirty_rows[0].rel_path, "Docs/edit.txt");
    assert!(store.has_dirty_staging_with_path(&staging_path).unwrap());
    let plan = store
        .explain_query_plan(&format!(
            "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = '{}');",
            staging_path.replace('\'', "''")
        ))
        .unwrap()
        .join(" | ");
    assert!(
        plan.to_ascii_uppercase()
            .contains("COVERING INDEX IDX_DIRTY_STAGING_PATH"),
        "expected covering index idx_dirty_staging_path after migration, got: {plan}"
    );
    store
        .upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id: online_root.id,
            rel_path: "bad\\dirty.txt".to_string(),
            parent_box_id: "700".to_string(),
            box_file_id: None,
            base_etag: None,
            base_sha1: None,
            content_modified_at: None,
            staging_path: tmp
                .path()
                .join("staging/bad-name.stg")
                .display()
                .to_string(),
            size: 7,
            local_mtime_ns: 1,
            dirty_state: DirtyStagingState::Rejected,
            rejection_reason: Some(UploadRejectionReason::InvalidName),
            last_error: Some("invalid name".to_string()),
        })
        .unwrap();

    // v4 `alert_incidents` preserved with new columns.
    let incidents = store.list_alert_incidents(false, 20).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].incident_key, "sync_failure_persistent:1");
    assert_eq!(incidents[0].fingerprint, None);
    assert!(!incidents[0].auto_quiet_after_initial);

    // v6 `split_backups` preserved.
    let splits = store.list_split_backups_for_root(2).unwrap();
    assert_eq!(splits.len(), 1);
    assert_eq!(splits[0].rel_path, "archives/huge.iso");

    // v7 `folder_listings` preserved AND migrated off `WITHOUT ROWID`.
    let loaded_listing = store
        .load_folder_listing(1, "0")
        .unwrap()
        .expect("migrated folder_listings row must load cleanly");
    assert_eq!(loaded_listing.len(), 2);
    assert_eq!(loaded_listing[0].id, "box-f-101");
    assert_eq!(loaded_listing[1].id, "box-d-202");

    // Verify raw schema invariants: PRAGMA foreign_key_check clean, legacy indexes dropped,
    // modern indexes & new tables created, `folder_listings` is no longer `WITHOUT ROWID`.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let mut fk_stmt = raw.prepare("PRAGMA foreign_key_check;").unwrap();
        let fk_violations: Vec<String> = fk_stmt
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            fk_violations.is_empty(),
            "PRAGMA foreign_key_check must report 0 violations, got: {fk_violations:?}"
        );

        let dropped_legacy_indexes: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index'
                   AND name IN (
                       'idx_tracked_items_root',
                       'idx_tracked_items_parent',
                       'idx_tracked_items_state',
                       'idx_tracked_items_root_type',
                       'idx_tracked_items_dev_ino',
                       'idx_tracked_items_root_size',
                       'idx_transfer_sessions_root',
                       'idx_rejected_uploads_root',
                       'idx_split_backups_root'
                   );",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            dropped_legacy_indexes, 0,
            "all legacy v1/v2 and redundant v6 indexes must be dropped"
        );

        for required_index in [
            "idx_tracked_items_parent_v3",
            "idx_tracked_items_dev_ino_v2",
            "idx_tracked_items_non_synced",
            "idx_tracked_items_root_file_size",
            "idx_tracked_items_root_folders",
            "idx_tracked_items_null_parent",
            "idx_tracked_items_remote_name",
            "idx_dirty_staging_path",
            "idx_rejected_uploads_updated",
            "idx_alert_incidents_status_next",
            "idx_split_backups_folder_id",
        ] {
            let exists: bool = raw
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1);",
                    [required_index],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(exists, "required migrated index `{required_index}` missing");
        }

        for required_table in [
            "tracked_root_counts",
            "pinned_items",
            "pending_operations",
            "unconfirmed_transfers",
            "blocked_changes",
            "skipped_paths",
            "wrapped_backup_items",
            "disk_health_state",
            "disk_health_daily",
        ] {
            let exists: bool = raw
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1);",
                    [required_table],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(exists, "required migrated table `{required_table}` missing");
        }

        let unsent_move_default: i64 = raw
            .query_row(
                "SELECT unsent_move FROM dirty_staging_files WHERE sync_root_id = 1 AND rel_path = 'Docs/edit.txt';",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            unsent_move_default, 0,
            "add_unsent_move_mark_if_needed must backfill unsent_move = 0 on migrated rows"
        );

        let listings_ddl: String = raw
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'folder_listings';",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            !listings_ddl.to_ascii_uppercase().contains("WITHOUT ROWID"),
            "folder_listings must be migrated off WITHOUT ROWID: {listings_ddl}"
        );
    }

    // 3. Reopening the migrated DB must be 100% idempotent (zero data loss, zero FK/integrity issues).
    drop(store);
    let reopened = StateStore::open(&db_path).unwrap();
    reopened.integrity_check().unwrap();
    assert_eq!(reopened.list_sync_roots().unwrap().len(), 4);
    assert_eq!(reopened.count_tracked_items_for_root(1).unwrap(), 3);
    assert_eq!(reopened.count_tracked_items_for_root(2).unwrap(), 1);
    assert_eq!(
        reopened
            .count_tracked_items_for_root(backup_root.id)
            .unwrap(),
        1
    );
    assert_eq!(reopened.list_exclusion_rules(1).unwrap().len(), 2);
    assert_eq!(reopened.list_rejected_uploads_for_root(1).unwrap().len(), 2);
    assert_eq!(reopened.list_dirty_staging_for_root(1).unwrap().len(), 1);
    assert_eq!(
        reopened
            .list_dirty_staging_for_root(online_root.id)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(reopened.list_alert_incidents(false, 20).unwrap().len(), 1);
    assert_eq!(reopened.list_split_backups_for_root(2).unwrap().len(), 1);
    assert_eq!(
        reopened.load_folder_listing(1, "0").unwrap().unwrap().len(),
        2
    );
    assert_eq!(
        reopened.get_meta("schema_version").unwrap().as_deref(),
        Some("3")
    );
    drop(reopened);

    // 4. Pure bare v1 database (ONLY the original 6 v1 tables: `meta`, `sync_roots`,
    //    `exclusion_rules`, `tracked_items`, `transfer_sessions`, `activity_log`) must also
    //    upgrade cleanly across all hops, backfill `tracked_root_counts`, create every modern
    //    table/index (including `idx_dirty_staging_path`), and preserve all rows + FK integrity.
    let bare_v1_path = tmp.path().join("bare_v1.sqlite");
    let bare_root_dir = tmp.path().join("BareV1Box").display().to_string();
    {
        let raw = rusqlite::Connection::open(&bare_v1_path).unwrap();
        raw.execute_batch(
            "
            PRAGMA auto_vacuum = NONE;
            PRAGMA journal_mode = DELETE;
            PRAGMA foreign_keys = ON;
            PRAGMA user_version = 1;

            CREATE TABLE meta (
                key        TEXT PRIMARY KEY,
                value      TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE sync_roots (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                box_folder_id        TEXT NOT NULL UNIQUE,
                name                 TEXT NOT NULL,
                sync_mode            TEXT NOT NULL CHECK (sync_mode IN ('active_two_way', 'low_freq_clone')),
                local_path           TEXT NOT NULL UNIQUE,
                local_override_path  TEXT,
                root_marker_uuid     TEXT NOT NULL UNIQUE,
                expected_mount_point TEXT,
                expected_device_id   INTEGER,
                enabled              INTEGER NOT NULL DEFAULT 1,
                last_full_scan_at    TEXT,
                created_at           TEXT NOT NULL,
                updated_at           TEXT NOT NULL
            );
            CREATE TABLE exclusion_rules (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                rule_type    TEXT NOT NULL CHECK (rule_type IN ('box_item_id', 'rel_path', 'glob')),
                pattern      TEXT NOT NULL,
                created_at   TEXT NOT NULL,
                UNIQUE(sync_root_id, rule_type, pattern)
            );
            CREATE TABLE tracked_items (
                box_id             TEXT PRIMARY KEY NOT NULL,
                sync_root_id       INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                parent_box_id      TEXT,
                item_type          TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
                rel_path           TEXT NOT NULL,
                name               TEXT NOT NULL,
                size               INTEGER NOT NULL DEFAULT 0,
                sha1               TEXT,
                etag               TEXT,
                remote_modified_at TEXT,
                local_mtime_ns     INTEGER,
                local_dev          INTEGER,
                local_ino          INTEGER,
                sync_state         TEXT NOT NULL DEFAULT 'synced'
                                   CHECK (sync_state IN ('synced', 'pending_upload', 'pending_download', 'conflict_pending_user', 'error')),
                last_synced_at     TEXT,
                updated_at         TEXT NOT NULL,
                UNIQUE(sync_root_id, rel_path)
            );
            CREATE INDEX idx_tracked_items_root ON tracked_items(sync_root_id);
            CREATE TABLE transfer_sessions (
                session_id           TEXT PRIMARY KEY NOT NULL,
                sync_root_id         INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                box_item_id          TEXT,
                rel_path             TEXT NOT NULL,
                direction            TEXT NOT NULL CHECK (direction IN ('upload', 'download')),
                local_temp_path      TEXT,
                total_size           INTEGER NOT NULL DEFAULT 0,
                part_size            INTEGER NOT NULL DEFAULT 0,
                completed_parts_json TEXT NOT NULL DEFAULT '[]',
                etag                 TEXT,
                expires_at           TEXT NOT NULL,
                created_at           TEXT NOT NULL,
                updated_at           TEXT NOT NULL
            );
            CREATE TABLE activity_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at   TEXT NOT NULL,
                level        TEXT NOT NULL CHECK (level IN ('debug', 'info', 'warn', 'error')),
                category     TEXT NOT NULL,
                sync_root_id INTEGER REFERENCES sync_roots(id) ON DELETE SET NULL,
                box_id       TEXT,
                rel_path     TEXT,
                message      TEXT NOT NULL,
                details_json TEXT
            );
            ",
        )
        .unwrap();
        let ts = "2024-11-01T00:00:00Z";
        raw.execute(
            "INSERT INTO meta (key, value, updated_at) VALUES ('schema_version', '1', ?1), ('machine_id', 'bare-v1-host', ?1);",
            rusqlite::params![ts],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO sync_roots (id, box_folder_id, name, sync_mode, local_path, root_marker_uuid, enabled, created_at, updated_at)
             VALUES (1, '0', 'BareBox', 'active_two_way', ?1, 'uuid-bare-v1', 1, ?2, ?2);",
            rusqlite::params![bare_root_dir, ts],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
             VALUES (1, 'glob', '*.bak', ?1);",
            rusqlite::params![ts],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO tracked_items (box_id, sync_root_id, parent_box_id, item_type, rel_path, name, size, sync_state, updated_at)
             VALUES ('bare-f1', 1, '0', 'file', 'notes.md', 'notes.md', 512, 'synced', ?1);",
            rusqlite::params![ts],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO activity_log (created_at, level, category, sync_root_id, message)
             VALUES (?1, 'info', 'sync', 1, 'bare v1 boot');",
            rusqlite::params![ts],
        )
        .unwrap();
    }

    let bare_migrated = StateStore::open(&bare_v1_path).unwrap();
    bare_migrated.integrity_check().unwrap();
    assert_eq!(bare_migrated.list_sync_roots().unwrap().len(), 1);
    assert_eq!(bare_migrated.count_tracked_items_for_root(1).unwrap(), 1);
    assert_eq!(bare_migrated.list_exclusion_rules(1).unwrap().len(), 1);
    assert_eq!(bare_migrated.recent_activity(10).unwrap().len(), 1);
    assert_eq!(
        bare_migrated.get_meta("schema_version").unwrap().as_deref(),
        Some("3")
    );
    assert_eq!(
        bare_migrated.get_meta("machine_id").unwrap().as_deref(),
        Some("bare-v1-host")
    );
    let bare_plan = bare_migrated
        .explain_query_plan(
            "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = '/tmp/a');",
        )
        .unwrap()
        .join(" | ");
    assert!(
        bare_plan
            .to_ascii_uppercase()
            .contains("COVERING INDEX IDX_DIRTY_STAGING_PATH"),
        "bare v1 migration must create idx_dirty_staging_path: {bare_plan}"
    );
}
