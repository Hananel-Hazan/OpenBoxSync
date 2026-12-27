#[cfg(test)]
use super::*;
use crate::theme::{UiDensity, UiTheme};
use openboxsync_core::adopt::{
    AdoptionAction, AdoptionItem, AdoptionMatchKind, AdoptionPolicyPreset, AdoptionPreview,
    AdoptionScanOptions, RecommendationReason,
};
use openboxsync_core::alerts::{
    AlertEmailStatusDto, ReportWeekday, SmtpProviderPreset, SmtpSecurityMode, WeeklyReportSchedule,
};
use openboxsync_core::auth::oauth2::OAuth2ClientConfig;
use openboxsync_core::auth::{AuthModeConfig, BoxCloudPreset};
use openboxsync_core::db::{ItemType, SyncMode};
use openboxsync_core::ipc::{
    BoxFolderItemDto, BoxFolderListing, DaemonStatus, HydrationStatusDto, IgnoreRulesSnapshotDto,
    PathBadgeEntry, RootStatusSummary, SystemCheckInfo, TransferSettingsDto,
};
use openboxsync_core::pacing::AdaptivePacingPolicy;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{RecoveryIssue, ROOT_MARKER_FILENAME};
use std::path::PathBuf;

#[test]
fn test_validate_sync_path_rejects_state_root_and_relative_paths() {
    #[cfg(windows)]
    let (state_str, ok_path, inside_path) = (
        r"C:\opt\BoxSync.exe.home",
        r"C:\Users\alice\Box",
        r"C:\opt\BoxSync.exe.home\Box",
    );
    #[cfg(not(windows))]
    let (state_str, ok_path, inside_path) = (
        "/opt/BoxSync-x86_64.AppImage.home",
        "/home/alice/Box",
        "/opt/BoxSync-x86_64.AppImage.home/Box",
    );
    let state_root = Path::new(state_str);
    assert!(validate_sync_path_not_in_state_root(ok_path, state_root).is_ok());
    assert!(validate_sync_path_not_in_state_root(inside_path, state_root).is_err());
    assert!(validate_sync_path_not_in_state_root(state_str, state_root).is_err());
    assert!(validate_sync_path_not_in_state_root("Box", state_root).is_err());
    assert!(validate_sync_path_not_in_state_root("", state_root).is_err());
}

#[test]
fn test_folder_node_cache_pagination_and_assignment_sync() {
    let mut cache = FolderNodeCache::default();
    assert!(matches!(
        cache.state_for("0"),
        FolderChildrenState::NotLoaded
    ));

    cache.set_loading("0");
    assert!(matches!(cache.state_for("0"), FolderChildrenState::Loading));

    cache.apply_listing(
        BoxFolderListing {
            folder_id: "0".to_string(),
            entries: vec![BoxFolderItemDto {
                id: "10".to_string(),
                name: "Docs".to_string(),
                item_type: "folder".to_string(),
                size: None,
                modified_at: None,
                selected_root_id: None,
                sync_mode: None,
            }],
            next_marker: Some("m2".to_string()),
            total_count: Some(2),
        },
        false,
    );

    cache.apply_listing(
        BoxFolderListing {
            folder_id: "0".to_string(),
            entries: vec![
                BoxFolderItemDto {
                    id: "10".to_string(),
                    name: "Docs".to_string(),
                    item_type: "folder".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: None,
                    sync_mode: None,
                },
                BoxFolderItemDto {
                    id: "20".to_string(),
                    name: "Datasets".to_string(),
                    item_type: "folder".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: None,
                    sync_mode: None,
                },
            ],
            next_marker: None,
            total_count: Some(2),
        },
        true,
    );

    cache.sync_root_assignments(&[RootStatusSummary {
        id: 7,
        box_folder_id: "20".to_string(),
        name: "Datasets".to_string(),
        sync_mode: SyncMode::LowFreqClone,
        effective_path: "/mnt/data/Datasets".to_string(),
        enabled: true,
        watched_by_inotify: false,
        tracked_items: 0,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        backup_delete_policy: None,
        oversized_file_policy: None,
        incompatible_name_policy: None,
        backup_progress: None,
        excluded_rel_paths: Vec::new(),
        excluded_box_ids: Vec::new(),
    }]);

    let FolderChildrenState::Loaded {
        entries,
        next_marker,
        ..
    } = cache.state_for("0")
    else {
        panic!("expected loaded state");
    };
    assert_eq!(entries.len(), 2);
    assert!(next_marker.is_none());
    assert_eq!(entries[1].selected_root_id, Some(7));
    assert_eq!(entries[1].sync_mode, Some(SyncMode::LowFreqClone));
}

#[test]
fn test_format_bytes_and_describe_recovery_issue() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
    assert_eq!(format_bytes(8 * 1024 * 1024 * 1024), "8.00 GB");

    let (title, detail) = describe_recovery_issue(&RecoveryIssue::SyncRootMissing {
        root_id: 3,
        path: PathBuf::from("/mnt/usb/Box"),
    });
    assert!(title.contains("Missing"));
    assert!(detail.contains("/mnt/usb/Box"));
}

#[test]
fn test_ui_app_state_defaults_and_folder_cache_errors() {
    let paths = AppPaths::from_root("/tmp/ui-test.home");
    let mut app = UiAppState::new(paths, ActiveTab::Setup);
    assert_eq!(app.effective_default_sync_root(), "~/Box");

    app.system_info = Some(SystemCheckInfo {
        state_root: "/tmp/ui-test.home".to_string(),
        real_user_home: "/home/alice".to_string(),
        default_sync_root: "/home/alice/Box".to_string(),
        machine_id: "m1".to_string(),
        inotify_max_user_watches: Some(500_000),
        is_portable_appimage: true,
        appimage_path: None,
        tray_watcher_available: true,
        fuse_available: true,
    });
    assert_eq!(app.effective_default_sync_root(), "/home/alice/Box");

    app.setup.default_root_path = "  /mnt/fast/Box  ".to_string();
    assert_eq!(app.effective_default_sync_root(), "/mnt/fast/Box");

    app.folder_cache.set_error("42", "rate limited".to_string());
    assert!(matches!(
        app.folder_cache.state_for("42"),
        FolderChildrenState::Error(ref msg) if msg == "rate limited"
    ));
    app.folder_cache.clear();
    assert!(matches!(
        app.folder_cache.state_for("42"),
        FolderChildrenState::NotLoaded
    ));

    let modal = DirtyDeselectModal {
        root_id: 1,
        root_name: "Box".to_string(),
        rel_path_prefix: Some("Archive".to_string()),
        dirty_paths: vec!["Archive/draft.txt".to_string()],
    };
    assert_eq!(modal.rel_path_prefix.as_deref(), Some("Archive"));

    assert!(!app.setup.enable_autostart);
    assert!(!app.setup.enable_desktop_shortcut);

    // Verify fallback picker & apply_picked_directory across all 4 targets
    app.move_modal = Some(MoveRootModal {
        root_id: 2,
        box_folder_id: "22".to_string(),
        root_name: "Data".to_string(),
        sync_mode: SyncMode::LowFreqClone,
        current_path: "/old".to_string(),
        new_path: "/old".to_string(),
        as_override: true,
        move_existing_files: true,
    });
    app.custom_select_modal = Some(CustomSelectModal {
        box_folder_id: "55".to_string(),
        name: "Shared".to_string(),
        sync_mode: SyncMode::ActiveTwoWay,
        local_path: "/home/alice/Box/Shared".to_string(),
        override_path: "/home/alice/Box/Shared".to_string(),
        use_override: true,
    });

    app.apply_picked_directory(
        DirPickTarget::SetupDefaultRoot,
        PathBuf::from("/home/alice/BoxNew"),
    );
    app.apply_picked_directory(
        DirPickTarget::MoveRootNewPath,
        PathBuf::from("/mnt/nvme/Data"),
    );
    app.apply_picked_directory(
        DirPickTarget::CustomSelectOverride,
        PathBuf::from("/mnt/ssd/Shared"),
    );
    app.apply_picked_directory(
        DirPickTarget::RecoveryRelink(9),
        PathBuf::from("/mnt/usb/Recovered"),
    );

    assert_eq!(app.setup.default_root_path, "/home/alice/BoxNew");
    assert_eq!(app.move_modal.as_ref().unwrap().new_path, "/mnt/nvme/Data");
    assert_eq!(
        app.custom_select_modal.as_ref().unwrap().override_path,
        "/mnt/ssd/Shared"
    );
    assert_eq!(
        app.relink_inputs.get(&9).map(String::as_str),
        Some("/mnt/usb/Recovered")
    );

    app.open_fallback_dir_picker(
        DirPickTarget::SetupDefaultRoot,
        Path::new("/nonexistent"),
        None,
    );
    assert!(app.dir_picker_modal.is_some());
}

#[test]
fn test_setup_wizard_state_presets_trimming_error_hints_and_disk_reload() {
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();

    let mut setup = SetupWizardState::from_paths(&paths);
    assert_eq!(setup.cloud_preset, BoxCloudPreset::Standard);
    assert!(setup.validate_custom_endpoints().is_ok());

    // Switch Standard -> GovCloud -> Custom (seeds GovCloud URLs)
    setup.apply_preset_selection(BoxCloudPreset::GovCloud);
    assert_eq!(
        setup.effective_endpoints().api_base_url,
        "https://api.box-gov.com"
    );
    setup.apply_preset_selection(BoxCloudPreset::Custom);
    assert_eq!(setup.custom_api_base_url, "https://api.box-gov.com");

    setup.custom_api_base_url = "ftp://bad.example.com".to_string();
    assert!(setup.validate_custom_endpoints().is_err());
    setup.custom_api_base_url = " \"https://api.ent.box.com/\" ".to_string();
    assert!(setup.validate_custom_endpoints().is_ok());

    setup.client_id = "  \"cid-trimmed\" \n".to_string();
    setup.client_secret = " 'sec-trimmed' ".to_string();
    setup.redirect_uri = " `http://127.0.0.1:53682/callback` ".to_string();
    setup.cli_bin = "   ".to_string();
    setup.trim_inputs_in_place();
    assert_eq!(setup.client_id, "cid-trimmed");
    assert_eq!(setup.client_secret, "sec-trimmed");
    assert_eq!(setup.redirect_uri, "http://127.0.0.1:53682/callback");
    assert_eq!(setup.cli_bin, "box");
    assert_eq!(setup.custom_api_base_url, "https://api.ent.box.com");

    // Error hints populate cleanly across all major Box OAuth failure modes
    setup.record_auth_error(
        "OAuth callback error `redirect_uri_mismatch`: Mismatched redirect URI".to_string(),
    );
    assert!(setup
        .last_auth_hint
        .as_ref()
        .is_some_and(|h| h.title.contains("Redirect URI Mismatch")));

    setup.record_auth_error(
        "token refresh failed (HTTP 400): invalid_client: Invalid credentials".to_string(),
    );
    assert!(setup
        .last_auth_hint
        .as_ref()
        .is_some_and(|h| h.title.contains("Invalid Client ID")));

    setup.record_auth_error(
        "OAuth callback error `unauthorized_client`: Disabled by your enterprise administrator"
            .to_string(),
    );
    assert!(setup
        .last_auth_hint
        .as_ref()
        .is_some_and(|h| h.title.contains("Enterprise Administrator")));

    setup.clear_auth_feedback();
    assert!(setup.last_auth_error.is_none());
    assert!(setup.last_auth_hint.is_none());

    // CLI output ring buffer caps at MAX_CLI_OUTPUT_LINES (200)
    for i in 0..210 {
        setup.push_cli_output_line(format!("line-{i}"));
    }
    assert_eq!(setup.cli_output_lines.len(), 200);
    assert_eq!(setup.cli_output_lines[0], "line-10");

    // Reload persisted GovCloud CLI configuration from disk
    OAuth2ClientConfig::with_preset("saved-cid", "saved-sec", None, BoxCloudPreset::GovCloud)
        .save(&paths.oauth_client_path())
        .unwrap();
    AuthModeConfig::cli(
        PathBuf::from("/opt/box/bin/box"),
        BoxCloudPreset::GovCloud,
        &BoxCloudPreset::GovCloud.endpoints(),
    )
    .save(&paths.auth_mode_path())
    .unwrap();

    let reloaded = SetupWizardState::from_paths(&paths);
    assert_eq!(reloaded.auth_tab, AuthMethodTab::BoxCliBridge);
    assert_eq!(reloaded.cloud_preset, BoxCloudPreset::GovCloud);
    assert_eq!(reloaded.client_id, "saved-cid");
    assert_eq!(reloaded.cli_bin, "/opt/box/bin/box");
}

#[test]
fn test_hydration_ui_form_cache_path_validation_and_visible_badge_queries() {
    use openboxsync_core::ipc::PathBadgeStatus;

    #[cfg(windows)]
    let (state_str, state_auth_sub, box_root, box_cache, alice_home, ext_root, ext_sub, nvme_cache) = (
        r"C:\opt\OpenBoxSync.exe.home",
        r"C:\opt\OpenBoxSync.exe.home\auth\sub",
        r"C:\Users\alice\Box",
        r"C:\Users\alice\Box\cache",
        r"C:\Users\alice",
        r"D:\ssd\ExternalArchive",
        r"D:\ssd\ExternalArchive\sub",
        r"D:\nvme\box-cache",
    );
    #[cfg(not(windows))]
    let (state_str, state_auth_sub, box_root, box_cache, alice_home, ext_root, ext_sub, nvme_cache) = (
        "/opt/OpenBoxSync-x86_64.AppImage.home",
        "/opt/OpenBoxSync-x86_64.AppImage.home/auth/sub",
        "/home/alice/Box",
        "/home/alice/Box/cache",
        "/home/alice",
        "/mnt/ssd/ExternalArchive",
        "/mnt/ssd/ExternalArchive/sub",
        "/mnt/nvme/box-cache",
    );

    let paths = AppPaths::from_root(state_str);
    let roots = vec![
        RootStatusSummary {
            id: 1,
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            effective_path: box_root.to_string(),
            enabled: true,
            watched_by_inotify: false,
            tracked_items: 2,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        },
        RootStatusSummary {
            id: 2,
            box_folder_id: "200".to_string(),
            name: "ExternalArchive".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            effective_path: ext_root.to_string(),
            enabled: true,
            watched_by_inotify: false,
            tracked_items: 10,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        },
    ];

    // Portable default `<state_root>/hydration-cache` is explicitly allowed,
    // while `<state_root>` itself, reserved state files/dirs, and sync roots are rejected.
    assert!(validate_hydration_cache_ui_path(
        &paths.default_hydration_cache_dir().display().to_string(),
        &paths,
        &roots
    )
    .is_ok());
    assert!(validate_hydration_cache_ui_path(nvme_cache, &paths, &roots).is_ok());
    assert!(validate_hydration_cache_ui_path(state_str, &paths, &roots).is_err());
    assert!(validate_hydration_cache_ui_path(state_auth_sub, &paths, &roots).is_err());
    assert!(validate_hydration_cache_ui_path(box_cache, &paths, &roots).is_err());
    assert!(validate_hydration_cache_ui_path(alice_home, &paths, &roots).is_err());
    assert!(validate_hydration_cache_ui_path(ext_sub, &paths, &roots).is_err());

    // HydrationUiForm parsing, presets, and dirty-preserving DTO sync
    let mut form = HydrationUiForm::from_paths(&paths);
    assert_eq!(form.parse_limits().unwrap(), (2 * 1024 * 1024 * 1024, 300));
    form.max_cache_mb_input = "8".to_string();
    assert!(form.parse_limits().is_err());
    form.set_preset_max_mb(4096);
    form.set_preset_idle_secs(60);
    assert!(form.limits_dirty);
    assert_eq!(form.parse_limits().unwrap(), (4 * 1024 * 1024 * 1024, 60));

    let dto = HydrationStatusDto {
        cache_dir: "/mnt/nvme/custom-cache".to_string(),
        default_cache_dir: paths.default_hydration_cache_dir().display().to_string(),
        is_default_cache_dir: false,
        max_cache_bytes: 10 * 1024 * 1024 * 1024,
        idle_evict_secs: 900,
        thumbnailer_guard_bytes: 2 * 1024 * 1024,
        clean_block_count: 0,
        clean_cache_bytes: 0,
        active_read_blocks: 0,
        dirty_file_count: 0,
        dirty_locked_bytes: 0,
        pinned_file_count: 1,
        pinned_bytes: 4096,
        mounted_online_only_roots: 1,
    };
    // Non-forced sync preserves dirty limits while updating clean cache_dir
    form.sync_from_dto(&dto, false);
    assert_eq!(form.max_cache_mb_input, "4096");
    assert_eq!(form.cache_dir_input, "/mnt/nvme/custom-cache");
    // Forced sync updates all fields and clears dirty flags
    form.sync_from_dto(&dto, true);
    assert_eq!(form.max_cache_mb_input, "10240");
    assert_eq!(form.idle_evict_secs_input, "900");
    assert!(!form.limits_dirty);

    // Visible badge path collection across roots, mapped folders, subfolders, and files
    let mut app = UiAppState::new(paths, ActiveTab::Folders);
    app.apply_picked_directory(
        DirPickTarget::HydrationCacheDir,
        PathBuf::from("/mnt/nvme/picked-cache"),
    );
    assert_eq!(app.hydration_form.cache_dir_input, "/mnt/nvme/picked-cache");
    assert!(app.hydration_form.cache_dir_dirty);

    app.daemon_status = Some(DaemonStatus {
        pid: 1234,
        version: Some(openboxsync_core::APP_VERSION.to_string()),
        uptime_secs: 30,
        state_root: "/opt/OpenBoxSync-x86_64.AppImage.home".to_string(),
        phase: openboxsync_core::ipc::DaemonPhase::Idle,
        paused: false,
        headless_mode: false,
        system_mode: false,
        autostart_enabled: false,
        desktop_shortcut_enabled: false,
        badges_enabled: true,
        notification_mode: openboxsync_core::ipc::NotificationMode::default(),
        default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
        allowed_shared_link_access_levels: Vec::new(),
        auth_configured: true,
        auth_health: openboxsync_core::startup::AuthHealth::Healthy,
        watched_roots_count: 0,
        roots,
        queue: openboxsync_core::ipc::QueueMetricsDto::default(),
        active_transfers: Vec::new(),
        recent_transfers: Vec::new(),
        active_operation: None,
        queued_operations: Vec::new(),
        queued_operations_total: 0,
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings: Vec::new(),
        recovery_issues: Vec::new(),
        circuit_breaker: None,
        waiting_folders: Vec::new(),
        circuit_breakers: Vec::new(),
        move_rejections: Vec::new(),
        update_status: None,
        transfer_settings: None,
        api_telemetry: None,
        alert_email: None,
        disk_health: None,
        max_upload_size_bytes: None,
        last_sync_at: None,
        last_error: None,
    });
    app.folder_cache.apply_listing(
        BoxFolderListing {
            folder_id: "0".to_string(),
            entries: vec![
                BoxFolderItemDto {
                    id: "100".to_string(),
                    name: "Docs".to_string(),
                    item_type: "folder".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: None,
                    sync_mode: None,
                },
                BoxFolderItemDto {
                    id: "200".to_string(),
                    name: "ExternalArchive".to_string(),
                    item_type: "folder".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: Some(2),
                    sync_mode: Some(SyncMode::LowFreqClone),
                },
                BoxFolderItemDto {
                    id: "300".to_string(),
                    name: "readme.md".to_string(),
                    item_type: "file".to_string(),
                    size: Some(128),
                    modified_at: None,
                    selected_root_id: None,
                    sync_mode: None,
                },
            ],
            next_marker: None,
            total_count: Some(3),
        },
        false,
    );

    let docs_path = Path::new(box_root).join("Docs").display().to_string();
    let readme_path = Path::new(box_root).join("readme.md").display().to_string();
    let paths_to_query = app.collect_visible_badge_query_paths();
    assert_eq!(
        paths_to_query,
        vec![
            box_root.to_string(),
            ext_root.to_string(),
            docs_path,
            readme_path.clone(),
        ]
    );

    app.apply_path_badges(vec![PathBadgeEntry {
        path: readme_path.clone(),
        status: PathBadgeStatus::OnlineOnly,
        pinned: false,
        sync_mode: Some(SyncMode::OnlineOnly),
        sync_root_id: Some(1),
        is_dir: false,
        detail: None,
    }]);
    assert_eq!(
        app.badge_for_path(&readme_path).map(|b| b.status),
        Some(PathBadgeStatus::OnlineOnly)
    );
}

#[test]
fn test_adoption_modal_presets_overrides_mass_delete_guard_and_formatting() {
    use openboxsync_core::adopt::{
        AdoptionLocalMeta, AdoptionRemoteMeta, AdoptionSummary, BulkCopyAnomalyInfo,
        TimestampRelation,
    };

    let mut modal = AdoptionModalState::open(
        "/home/alice/OldBox".to_string(),
        "0".to_string(),
        "Box".to_string(),
        SyncMode::OnlineOnly, // coerces to ActiveTwoWay
    );
    assert_eq!(modal.sync_mode, SyncMode::ActiveTwoWay);
    assert_eq!(modal.step, AdoptionWizardStep::Configure);

    // Build synthetic preview with 1 Modified, 1 LocalOnly, and 51 CloudOnly files + 10 omitted exact matches.
    let mut items = vec![
        AdoptionItem {
            item_key: "notes.txt".to_string(),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::Modified,
            local: Some(AdoptionLocalMeta {
                rel_path: "notes.txt".to_string(),
                name: "notes.txt".to_string(),
                item_type: ItemType::File,
                size: 2048,
                mtime_ns: 1_700_000_500_000_000_000,
                mtime_secs: Some(1_700_000_500),
                dev: None,
                ino: None,
                sha1: None,
            }),
            remote: Some(AdoptionRemoteMeta {
                box_id: "f1".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "notes.txt".to_string(),
                name: "notes.txt".to_string(),
                item_type: ItemType::File,
                size: 1024,
                sha1: None,
                etag: Some("1".to_string()),
                modified_at: None,
                content_modified_at: None,
                effective_mtime_secs: Some(1_700_000_000),
            }),
            delta_time_secs: Some(500),
            delta_size_bytes: Some(1024),
            timestamp_relation: TimestampRelation::LocalNewer,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::UseLocal,
            recommendation_reason: RecommendationReason::LocalNewerTimestamp,
        },
        AdoptionItem {
            item_key: "local_only.txt".to_string(),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::LocalOnly,
            local: Some(AdoptionLocalMeta {
                rel_path: "local_only.txt".to_string(),
                name: "local_only.txt".to_string(),
                item_type: ItemType::File,
                size: 128,
                mtime_ns: 1_700_000_000_000_000_000,
                mtime_secs: Some(1_700_000_000),
                dev: None,
                ino: None,
                sha1: None,
            }),
            remote: None,
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::UploadToBox,
            recommendation_reason: RecommendationReason::LocalOnlyUploadDefault,
        },
        AdoptionItem {
            item_key: "CloudDir".to_string(),
            item_type: ItemType::Folder,
            match_kind: AdoptionMatchKind::CloudOnly,
            local: None,
            remote: Some(AdoptionRemoteMeta {
                box_id: "d1".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "CloudDir".to_string(),
                name: "CloudDir".to_string(),
                item_type: ItemType::Folder,
                size: 0,
                sha1: None,
                etag: Some("0".to_string()),
                modified_at: None,
                content_modified_at: None,
                effective_mtime_secs: None,
            }),
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::DownloadFromBox,
            recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
        },
    ];
    for i in 0..51 {
        items.push(AdoptionItem {
            item_key: format!("CloudDir/c_{i}.txt"),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::CloudOnly,
            local: None,
            remote: Some(AdoptionRemoteMeta {
                box_id: format!("fc_{i}"),
                parent_box_id: Some("d1".to_string()),
                rel_path: format!("CloudDir/c_{i}.txt"),
                name: format!("c_{i}.txt"),
                item_type: ItemType::File,
                size: 64,
                sha1: None,
                etag: Some("0".to_string()),
                modified_at: None,
                content_modified_at: None,
                effective_mtime_secs: None,
            }),
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::DownloadFromBox,
            recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
        });
    }

    let preview = AdoptionPreview {
        local_dir: PathBuf::from("/home/alice/OldBox"),
        box_folder_id: "0".to_string(),
        options: AdoptionScanOptions::default(),
        trust_posix_inodes: true,
        summary: AdoptionSummary::default(),
        bulk_copy_anomaly: BulkCopyAnomalyInfo::default(),
        excluded_absent_top_folders: Vec::new(),
        subfolder_summaries: Vec::new(),
        case_collisions: Vec::new(),
        exact_matches_omitted: 10,
        non_exact_items_omitted: 0,
        items,
    };
    modal.apply_preview(preview);
    assert_eq!(modal.step, AdoptionWizardStep::ReviewDiff);
    assert_eq!(modal.filter, AdoptionDiffFilter::DifferencesOnly);

    // SmartRecommended defaults: 10 omitted links, 2 uploads (notes.txt + local_only.txt), 52 downloads.
    let counts = modal.plan_summary_counts();
    assert_eq!(counts.zero_transfer_links, 10);
    assert_eq!(counts.uploads, 2);
    assert_eq!(counts.downloads, 52);
    assert!(!modal.needs_mass_remote_delete_confirmation());

    // Switching to CloudAuthoritative flips notes.txt -> UseCloud and local_only.txt -> LeaveAlone.
    modal.apply_preset(AdoptionPolicyPreset::CloudAuthoritative);
    let preview_ref = modal.preview.as_ref().unwrap();
    assert_eq!(
        modal.effective_action(&preview_ref.items[0]),
        AdoptionAction::UseCloud
    );
    assert_eq!(
        modal.effective_action(&preview_ref.items[1]),
        AdoptionAction::LeaveAlone
    );

    // Overriding CloudDir to DeleteFromBox cascades to all 51 CloudOnly child files -> triggers >50 guard!
    let cloud_dir_item = preview_ref.items[2].clone();
    modal.set_override(&cloud_dir_item, AdoptionAction::DeleteFromBox);
    assert_eq!(modal.count_planned_remote_file_deletes(), 51);
    assert!(modal.needs_mass_remote_delete_confirmation());
    modal.confirm_mass_remote_delete = true;
    assert!(!modal.needs_mass_remote_delete_confirmation());

    let plan = modal.build_plan();
    assert_eq!(plan.preset, AdoptionPolicyPreset::CloudAuthoritative);
    assert!(plan.confirm_mass_remote_delete);
    assert_eq!(
        plan.overrides.get("CloudDir"),
        Some(&AdoptionAction::DeleteFromBox)
    );

    // Delta formatting & recommendation helpers
    assert_eq!(format_delta_time_secs(None), "—");
    assert_eq!(format_delta_time_secs(Some(2)), "Same (±2s)");
    assert_eq!(format_delta_time_secs(Some(125)), "Local +2m 5s newer");
    assert_eq!(format_delta_time_secs(Some(-90_000)), "Cloud +1d 1h newer");
    assert_eq!(format_delta_size_bytes(Some(0)), "Same size");
    assert_eq!(format_delta_size_bytes(Some(2048)), "+2.00 KB local");
    assert_eq!(format_delta_size_bytes(Some(-512)), "-512 B local");
    assert!(
        describe_recommendation_reason(RecommendationReason::ZeroByteLocalTruncationGuard)
            .contains("0-byte")
    );
    assert_eq!(format_elapsed_duration(42), "42s");
    assert_eq!(format_elapsed_duration(125), "2m 05s");
    assert_eq!(format_elapsed_duration(3665), "1h 01m 05s");

    // Verify `plan_summary_counts` accounts accurately for non-exact items omitted by IPC compaction.
    let mut compacted_preview = modal.preview.clone().unwrap();
    compacted_preview.summary.local_only_items = 101; // 1 shown + 100 omitted
    compacted_preview.summary.cloud_only_items = 252; // 52 shown + 200 omitted
    compacted_preview.summary.modified_items = 1;
    compacted_preview.non_exact_items_omitted = 300;
    modal.apply_preview(compacted_preview);
    let smart_counts = modal.plan_summary_counts();
    assert_eq!(smart_counts.uploads, 102); // 1 modified local newer + 1 shown + 100 omitted local-only
    assert_eq!(smart_counts.downloads, 252); // 52 shown + 200 omitted cloud-only

    modal.apply_preset(AdoptionPolicyPreset::CloudAuthoritative);
    let cloud_counts = modal.plan_summary_counts();
    assert_eq!(cloud_counts.uploads, 0);
    assert_eq!(cloud_counts.left_alone_or_excluded, 101);
    assert_eq!(cloud_counts.downloads, 253); // 1 modified UseCloud + 252 cloud-only
}

#[test]
fn test_overlap_validation_with_nested_online_only_carve_out_and_non_empty_detection() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join("AdoptTarget");
    std::fs::create_dir_all(&dir).unwrap();
    assert!(!dir_has_non_ignored_entries(&dir));

    // Ignored Windows/marker clutter alone does NOT mark a directory as non-empty.
    std::fs::write(dir.join("desktop.ini"), b"ignored").unwrap();
    std::fs::write(dir.join(ROOT_MARKER_FILENAME), b"{}").unwrap();
    assert!(!dir_has_non_ignored_entries(&dir));

    // Adding a real user file marks it non-empty.
    std::fs::write(dir.join("report.docx"), b"real content").unwrap();
    assert!(dir_has_non_ignored_entries(&dir));

    let parent = RootStatusSummary {
        id: 1,
        box_folder_id: "0".to_string(),
        name: "Box".to_string(),
        sync_mode: SyncMode::ActiveTwoWay,
        effective_path: "/home/alice/Box".to_string(),
        enabled: true,
        tracked_items: 50,
        watched_by_inotify: true,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        backup_delete_policy: None,
        oversized_file_policy: None,
        incompatible_name_policy: None,
        backup_progress: None,
        excluded_rel_paths: Vec::new(),
        excluded_box_ids: Vec::new(),
    };
    let nested_oo = RootStatusSummary {
        id: 2,
        box_folder_id: "200".to_string(),
        name: "Archive".to_string(),
        sync_mode: SyncMode::OnlineOnly,
        effective_path: "/home/alice/Box/Archive".to_string(),
        enabled: true,
        tracked_items: 0,
        watched_by_inotify: false,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        backup_delete_policy: None,
        oversized_file_policy: None,
        incompatible_name_policy: None,
        backup_progress: None,
        excluded_rel_paths: Vec::new(),
        excluded_box_ids: Vec::new(),
    };
    let roots = vec![parent.clone(), nested_oo.clone()];

    assert_eq!(
        find_enclosing_disk_root_summary(&roots, &nested_oo).map(|r| r.id),
        Some(1)
    );
    assert!(find_enclosing_disk_root_summary(&roots, &parent).is_none());

    // Moving parent root `Box` is NOT blocked by its own nested `OnlineOnly` child `Archive`!
    assert!(validate_sync_path_no_root_overlap_for_mode(
        "/home/alice/Box",
        SyncMode::ActiveTwoWay,
        &roots,
        Some(1),
        Some("0"),
    )
    .is_ok());

    // Creating a disk-vs-disk nested root inside `Box` IS rejected!
    assert!(validate_sync_path_no_root_overlap_for_mode(
        "/home/alice/Box/Work",
        SyncMode::LowFreqClone,
        &roots,
        None,
        Some("100"),
    )
    .is_err());

    // Test DirPickTarget::AdoptLocalDir and RenameOnlineOnlyParent
    let mut app = UiAppState::new(
        AppPaths::from_root(tmp.path().join("state")),
        ActiveTab::Folders,
    );
    app.adoption_modal = Some(AdoptionModalState::open(
        "/old".to_string(),
        "0".to_string(),
        "Box".to_string(),
        SyncMode::ActiveTwoWay,
    ));
    app.rename_online_only_modal = Some(RenameOnlineOnlyModal::open(&nested_oo));
    app.apply_picked_directory(DirPickTarget::AdoptLocalDir, PathBuf::from("/mnt/old-box"));
    app.apply_picked_directory(
        DirPickTarget::RenameOnlineOnlyParent,
        PathBuf::from("/mnt/ext"),
    );
    assert_eq!(
        app.adoption_modal.as_ref().unwrap().local_dir,
        "/mnt/old-box"
    );
    assert_eq!(
        app.rename_online_only_modal
            .as_ref()
            .unwrap()
            .new_parent_path,
        "/mnt/ext"
    );
    assert!(app.rename_online_only_modal.as_ref().unwrap().move_parent);
}

#[test]
fn test_adoption_modal_folder_cascade_top_folder_toggle_and_exclude_all_cloud_only() {
    use openboxsync_core::adopt::{
        AdoptionLocalMeta, AdoptionRemoteMeta, AdoptionSummary, BulkCopyAnomalyInfo,
        SubfolderDiskSummary, TimestampRelation,
    };

    let make_local = |rel: &str, item_type: ItemType| AdoptionLocalMeta {
        rel_path: rel.to_string(),
        name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
        item_type,
        size: if item_type == ItemType::Folder {
            0
        } else {
            100
        },
        mtime_ns: 1_700_000_500_000_000_000,
        mtime_secs: Some(1_700_000_500),
        dev: None,
        ino: None,
        sha1: None,
    };
    let make_remote = |id: &str, rel: &str, item_type: ItemType| AdoptionRemoteMeta {
        box_id: id.to_string(),
        parent_box_id: Some("0".to_string()),
        rel_path: rel.to_string(),
        name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
        item_type,
        size: if item_type == ItemType::Folder { 0 } else { 50 },
        sha1: None,
        etag: Some("1".to_string()),
        modified_at: None,
        content_modified_at: None,
        effective_mtime_secs: Some(1_700_000_000),
    };

    // Items include:
    // - `CloudDir` (CloudOnly folder) + 2 CloudOnly files underneath
    // - `LocalDir` (LocalOnly folder) + 2 LocalOnly files underneath
    // - `ExactHead` (omitted from `items` as compacted ExactMatch, present in `subfolder_summaries`)
    //   with 3 difference items underneath: Modified, LocalOnly, and CloudOnly!
    let items = vec![
        AdoptionItem {
            item_key: "CloudDir".to_string(),
            item_type: ItemType::Folder,
            match_kind: AdoptionMatchKind::CloudOnly,
            local: None,
            remote: Some(make_remote("d-cloud", "CloudDir", ItemType::Folder)),
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::DownloadFromBox,
            recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
        },
        AdoptionItem {
            item_key: "CloudDir/a.pdf".to_string(),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::CloudOnly,
            local: None,
            remote: Some(make_remote("f-ca", "CloudDir/a.pdf", ItemType::File)),
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::DownloadFromBox,
            recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
        },
        AdoptionItem {
            item_key: "CloudDir/sub/b.pdf".to_string(),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::CloudOnly,
            local: None,
            remote: Some(make_remote("f-cb", "CloudDir/sub/b.pdf", ItemType::File)),
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::DownloadFromBox,
            recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
        },
        AdoptionItem {
            item_key: "LocalDir".to_string(),
            item_type: ItemType::Folder,
            match_kind: AdoptionMatchKind::LocalOnly,
            local: Some(make_local("LocalDir", ItemType::Folder)),
            remote: None,
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::UploadToBox,
            recommendation_reason: RecommendationReason::LocalOnlyUploadDefault,
        },
        AdoptionItem {
            item_key: "LocalDir/x.txt".to_string(),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::LocalOnly,
            local: Some(make_local("LocalDir/x.txt", ItemType::File)),
            remote: None,
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::UploadToBox,
            recommendation_reason: RecommendationReason::LocalOnlyUploadDefault,
        },
        AdoptionItem {
            item_key: "ExactHead/mod.txt".to_string(),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::Modified,
            local: Some(make_local("ExactHead/mod.txt", ItemType::File)),
            remote: Some(make_remote("f-em", "ExactHead/mod.txt", ItemType::File)),
            delta_time_secs: Some(500),
            delta_size_bytes: Some(50),
            timestamp_relation: TimestampRelation::LocalNewer,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::UseLocal,
            recommendation_reason: RecommendationReason::LocalNewerTimestamp,
        },
        AdoptionItem {
            item_key: "ExactHead/loc.txt".to_string(),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::LocalOnly,
            local: Some(make_local("ExactHead/loc.txt", ItemType::File)),
            remote: None,
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::UploadToBox,
            recommendation_reason: RecommendationReason::LocalOnlyUploadDefault,
        },
        AdoptionItem {
            item_key: "ExactHead/cld.txt".to_string(),
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::CloudOnly,
            local: None,
            remote: Some(make_remote("f-ec", "ExactHead/cld.txt", ItemType::File)),
            delta_time_secs: None,
            delta_size_bytes: None,
            timestamp_relation: TimestampRelation::Unknown,
            zero_byte_truncation_guard_triggered: false,
            recommended_action: AdoptionAction::DownloadFromBox,
            recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
        },
    ];

    let preview = AdoptionPreview {
        local_dir: PathBuf::from("/home/alice/BoxSync"),
        box_folder_id: "0".to_string(),
        options: AdoptionScanOptions::default(),
        trust_posix_inodes: true,
        summary: AdoptionSummary::default(),
        bulk_copy_anomaly: BulkCopyAnomalyInfo::default(),
        excluded_absent_top_folders: Vec::new(),
        case_collisions: Vec::new(),
        subfolder_summaries: vec![
            SubfolderDiskSummary {
                rel_path: "ExactHead".to_string(),
                name: "ExactHead".to_string(),
                box_folder_id: Some("d-exact".to_string()),
                local_bytes: 200,
                local_file_count: 2,
                cloud_bytes: 100,
                cloud_file_count: 2,
                exists_locally: true,
            },
            SubfolderDiskSummary {
                rel_path: "CloudDir".to_string(),
                name: "CloudDir".to_string(),
                box_folder_id: Some("d-cloud".to_string()),
                local_bytes: 0,
                local_file_count: 0,
                cloud_bytes: 100,
                cloud_file_count: 2,
                exists_locally: false,
            },
        ],
        exact_matches_omitted: 5,
        non_exact_items_omitted: 0,
        items,
    };

    let mut modal = AdoptionModalState::open(
        "/home/alice/BoxSync".to_string(),
        "0".to_string(),
        "Box".to_string(),
        SyncMode::ActiveTwoWay,
    );
    modal.apply_preview(preview);

    // 1. Overriding `CloudDir` -> `Exclude` cascades to `CloudDir/a.pdf` & `CloudDir/sub/b.pdf`
    //    AND clears any stale child override under `CloudDir`!
    let child_a = modal.preview.as_ref().unwrap().items[1].clone();
    modal.set_override(&child_a, AdoptionAction::DeleteFromBox);
    assert_eq!(modal.count_planned_remote_file_deletes(), 1);

    let cloud_dir = modal.preview.as_ref().unwrap().items[0].clone();
    modal.set_override(&cloud_dir, AdoptionAction::Exclude);
    assert!(!modal.overrides.contains_key("CloudDir/a.pdf"));
    assert_eq!(modal.count_planned_remote_file_deletes(), 0);
    let child_b = modal.preview.as_ref().unwrap().items[2].clone();
    assert_eq!(
        modal.inherited_blocking_ancestor(&child_a),
        Some(("CloudDir".to_string(), AdoptionAction::Exclude))
    );
    assert_eq!(modal.effective_action(&child_a), AdoptionAction::Exclude);
    assert_eq!(modal.effective_action(&child_b), AdoptionAction::Exclude);

    // 2. Overriding `LocalDir` -> `LeaveAlone` cascades to `LocalDir/x.txt` without touching child!
    let local_dir = modal.preview.as_ref().unwrap().items[3].clone();
    let local_x = modal.preview.as_ref().unwrap().items[4].clone();
    modal.set_override(&local_dir, AdoptionAction::LeaveAlone);
    assert_eq!(
        modal.inherited_blocking_ancestor(&local_x),
        Some(("LocalDir".to_string(), AdoptionAction::LeaveAlone))
    );
    assert_eq!(modal.effective_action(&local_x), AdoptionAction::LeaveAlone);

    // 3. Skipping compacted `ExactHead` via top-folder toggle cascades to Modified, LocalOnly, and CloudOnly!
    modal.set_top_folder_skipped("ExactHead", true, true);
    assert!(modal.is_top_folder_skipped("ExactHead", true));
    let eh_mod = &modal.preview.as_ref().unwrap().items[5];
    let eh_loc = &modal.preview.as_ref().unwrap().items[6];
    let eh_cld = &modal.preview.as_ref().unwrap().items[7];
    assert_eq!(modal.effective_action(eh_mod), AdoptionAction::LeaveAlone);
    assert_eq!(modal.effective_action(eh_loc), AdoptionAction::LeaveAlone);
    assert_eq!(modal.effective_action(eh_cld), AdoptionAction::Exclude);

    // Every single item in the diff is now excluded/left-alone -> 0 uploads, 0 downloads!
    let counts = modal.plan_summary_counts();
    assert_eq!(counts.uploads, 0);
    assert_eq!(counts.downloads, 0);
    assert_eq!(counts.left_alone_or_excluded, 8);

    // 4. Reset overrides & test `exclude_all_cloud_only` + explicit parent `DownloadFromBox` cascade!
    modal.overrides.clear();
    modal.set_exclude_all_cloud_only(true);
    assert_eq!(modal.effective_action(&cloud_dir), AdoptionAction::Exclude);
    assert_eq!(modal.effective_action(&child_a), AdoptionAction::Exclude);
    assert_eq!(
        modal.effective_action(&modal.preview.as_ref().unwrap().items[7]),
        AdoptionAction::Exclude
    );
    modal.set_override(&cloud_dir, AdoptionAction::DownloadFromBox);
    assert_eq!(
        modal.effective_action(&child_a),
        AdoptionAction::DownloadFromBox
    );
    assert_eq!(
        modal.effective_action(&child_b),
        AdoptionAction::DownloadFromBox
    );
    assert_eq!(
        modal.effective_action(&modal.preview.as_ref().unwrap().items[7]),
        AdoptionAction::Exclude
    );
    assert!(modal.build_plan().exclude_all_cloud_only);
}

#[test]
fn test_ui_preferences_state_persistence_and_view_filters() {
    use crate::views::folders::folder_item_matches_search;
    use crate::views::overview::format_with_commas;
    use crate::views::recovery::activity_matches_filter;
    use openboxsync_core::db::ActivityLevel;

    let tmp = tempfile::TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));

    let mut app = UiAppState::new(paths.clone(), ActiveTab::Overview);
    assert_eq!(app.prefs.theme, UiTheme::Dark);
    assert_eq!(app.prefs.density, UiDensity::Normal);
    assert!(!app.show_technical());

    app.set_theme(UiTheme::Light);
    app.set_density(UiDensity::Comfortable);
    app.set_show_technical_details(true);
    assert!(!app.prefs_applied);

    // Fresh UI launch reloads persisted preferences from `<state_root>/ui_prefs.json`
    let reloaded = UiAppState::new(paths, ActiveTab::Overview);
    assert_eq!(reloaded.prefs.theme, UiTheme::Light);
    assert_eq!(reloaded.prefs.density, UiDensity::Comfortable);
    assert!(reloaded.show_technical());

    // Folder tree recursive search filter matches both direct names and nested loaded children
    let mut search_app = reloaded;
    let parent_dir = BoxFolderItemDto {
        id: "10".to_string(),
        name: "Projects".to_string(),
        item_type: "folder".to_string(),
        size: None,
        modified_at: None,
        selected_root_id: None,
        sync_mode: None,
    };
    let nested_file = BoxFolderItemDto {
        id: "11".to_string(),
        name: "Quarterly_Report.pdf".to_string(),
        item_type: "file".to_string(),
        size: Some(4096),
        modified_at: None,
        selected_root_id: None,
        sync_mode: None,
    };
    search_app.folder_cache.apply_listing(
        BoxFolderListing {
            folder_id: "10".to_string(),
            entries: vec![nested_file.clone()],
            next_marker: None,
            total_count: Some(1),
        },
        false,
    );
    assert!(folder_item_matches_search(&search_app, &parent_dir, ""));
    assert!(folder_item_matches_search(
        &search_app,
        &parent_dir,
        "quarterly"
    ));
    assert!(!folder_item_matches_search(
        &search_app,
        &parent_dir,
        "photos"
    ));
    assert!(folder_item_matches_search(
        &search_app,
        &nested_file,
        "report"
    ));

    // Activity log category & search filtering
    let upload_entry = ActivityEntry {
        id: 1,
        created_at: "2026-12-01T19:00:00Z".to_string(),
        level: ActivityLevel::Info,
        category: "file_uploaded".to_string(),
        sync_root_id: Some(1),
        box_id: Some("f1".to_string()),
        rel_path: Some("notes.txt".to_string()),
        message: "Uploaded notes.txt (12 KB)".to_string(),
        details_json: None,
    };
    let warn_entry = ActivityEntry {
        id: 2,
        created_at: "2026-12-01T19:01:00Z".to_string(),
        level: ActivityLevel::Warn,
        category: "sync".to_string(),
        sync_root_id: Some(1),
        box_id: None,
        rel_path: None,
        message: "Skipped read-only file".to_string(),
        details_json: None,
    };
    assert!(activity_matches_filter(
        &upload_entry,
        ActivityFilter::All,
        ""
    ));
    assert!(activity_matches_filter(
        &upload_entry,
        ActivityFilter::Transfers,
        "notes"
    ));
    assert!(!activity_matches_filter(
        &upload_entry,
        ActivityFilter::Warnings,
        ""
    ));
    assert!(activity_matches_filter(
        &warn_entry,
        ActivityFilter::Warnings,
        "read-only"
    ));
    assert!(!activity_matches_filter(
        &warn_entry,
        ActivityFilter::Transfers,
        ""
    ));

    // Comma number formatting for summary cards
    assert_eq!(format_with_commas(0), "0");
    assert_eq!(format_with_commas(999), "999");
    assert_eq!(format_with_commas(1_000), "1,000");
    assert_eq!(format_with_commas(190_118), "190,118");

    // Scoped mount-point browse state & badge path collection for non-root synced folders
    search_app.daemon_status = Some(DaemonStatus {
        pid: 42,
        version: Some(openboxsync_core::APP_VERSION.to_string()),
        uptime_secs: 10,
        state_root: search_app.paths.root().display().to_string(),
        phase: openboxsync_core::ipc::DaemonPhase::Idle,
        paused: false,
        headless_mode: false,
        system_mode: false,
        autostart_enabled: false,
        desktop_shortcut_enabled: false,
        badges_enabled: false,
        notification_mode: openboxsync_core::ipc::NotificationMode::default(),
        default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
        allowed_shared_link_access_levels: Vec::new(),
        auth_configured: true,
        auth_health: openboxsync_core::startup::AuthHealth::Healthy,
        watched_roots_count: 1,
        roots: vec![RootStatusSummary {
            id: 7,
            box_folder_id: "10".to_string(),
            name: "Projects".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            effective_path: "/home/alice/Projects".to_string(),
            enabled: true,
            watched_by_inotify: true,
            tracked_items: 1,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        }],
        queue: openboxsync_core::ipc::QueueMetricsDto::default(),
        active_transfers: Vec::new(),
        recent_transfers: Vec::new(),
        active_operation: None,
        queued_operations: Vec::new(),
        queued_operations_total: 0,
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings: Vec::new(),
        recovery_issues: Vec::new(),
        circuit_breaker: None,
        waiting_folders: Vec::new(),
        circuit_breakers: Vec::new(),
        move_rejections: Vec::new(),
        update_status: None,
        transfer_settings: None,
        api_telemetry: None,
        alert_email: None,
        disk_health: None,
        max_upload_size_bytes: None,
        last_sync_at: None,
        last_error: None,
    });
    search_app.open_mount_tree(7, "10", MountTreeFilter::All);
    assert_eq!(search_app.active_tab, ActiveTab::Folders);
    assert!(search_app.expanded_mount_points.contains(&7));
    assert_eq!(search_app.mount_filter_for(7), MountTreeFilter::All);
    assert!(search_app.expanded_folders.contains("10"));
    let scoped_badges = search_app.collect_visible_badge_query_paths();
    assert!(scoped_badges.contains(&"/home/alice/Projects".to_string()));
    let expected_report = Path::new("/home/alice/Projects")
        .join("Quarterly_Report.pdf")
        .display()
        .to_string();
    assert!(scoped_badges.contains(&expected_report));
}

#[test]
fn test_status_action_queue_fifo_dedup_cancel_retry_and_dirty_modal_queue() {
    let mut q = StatusActionQueue::default();
    let k1 = path_action_key("/data/Box/FolderA/");
    let k2 = path_action_key("/data/Box/FolderB");
    let k3 = path_action_key("/data/Box/file.xlsx");

    // Enqueue 3 distinct actions; duplicate click on FolderA while queued is ignored.
    let id1 = q
        .enqueue(
            k1.clone(),
            "FolderA".to_string(),
            "Make Online-Only",
            "Online-Only",
            StatusActionSpec::MakeSubtreeOnlineOnly {
                path: "/data/Box/FolderA".to_string(),
            },
        )
        .expect("first enqueue");
    assert!(
        q.enqueue(
            path_action_key("/data/Box/FolderA"),
            "FolderA".to_string(),
            "Make Online-Only",
            "Online-Only",
            StatusActionSpec::MakeSubtreeOnlineOnly {
                path: "/data/Box/FolderA".to_string(),
            },
        )
        .is_none(),
        "duplicate click for active target_key must be deduplicated"
    );
    let id2 = q
        .enqueue(
            k2.clone(),
            "FolderB".to_string(),
            "Make Online-Only",
            "Online-Only",
            StatusActionSpec::MakeSubtreeOnlineOnly {
                path: "/data/Box/FolderB".to_string(),
            },
        )
        .expect("second enqueue");
    let id3 = q
        .enqueue(
            k3.clone(),
            "file.xlsx".to_string(),
            "Skip on This PC",
            "Skipping",
            StatusActionSpec::DeselectSubtree {
                root_id: 1,
                root_name: "Box".to_string(),
                rel_path_prefix: "file.xlsx".to_string(),
                dirty_policy: openboxsync_core::ipc::DeselectDirtyPolicyDto::AbortIfDirty,
            },
        )
        .expect("third enqueue");

    assert_eq!(q.counts().queued, 3);
    assert!(!q.expanded);

    // Start id1, cancel id2 while queued, fail id3 -> auto-expands details panel.
    q.mark_started(id1);
    assert_eq!(q.current_running().map(|r| r.id), Some(id1));
    assert!(q.cancel_queued(id2));
    assert!(
        !q.cancel_queued(id1),
        "running item cannot be queue-cancelled"
    );

    q.mark_succeeded(id1, "Online-Only (0 B)".to_string());
    q.mark_started(id3);
    q.mark_failed(
        id3,
        friendly_action_error(Some("sync_busy"), "[sync_busy] busy", false),
        "[sync_busy] busy".to_string(),
    );
    assert!(q.expanded, "failures must auto-expand details checklist");
    assert!(q.latest_issue_for_target(&k3).is_some());
    assert!(q.latest_issue_for_target(&k1).is_none());

    // Retrying all failed re-enqueues id3 as a fresh queued job and supersedes the old error.
    let retried = q.retry_all_failed();
    assert_eq!(retried.len(), 1);
    let new_id3 = retried[0].0;
    assert_ne!(new_id3, id3);
    assert_eq!(q.counts().failed, 0);
    assert_eq!(q.counts().queued, 1);
    assert!(q.active_for_target(&k3).is_some());

    // Mark as NeedsDecision, then supersede via follow-up enqueue (simulating dirty modal choice).
    q.mark_started(new_id3);
    q.mark_needs_decision(new_id3, "1 unsynced file".to_string());
    assert_eq!(q.counts().needs_decision, 1);
    let follow_id = q
        .enqueue(
            k3.clone(),
            "file.xlsx".to_string(),
            "Upload & Skip",
            "Uploading & skipping",
            StatusActionSpec::DeselectSubtree {
                root_id: 1,
                root_name: "Box".to_string(),
                rel_path_prefix: "file.xlsx".to_string(),
                dirty_policy: openboxsync_core::ipc::DeselectDirtyPolicyDto::UploadDirtyThenRemove,
            },
        )
        .expect("follow-up enqueue must supersede NeedsDecision");
    assert_eq!(q.counts().needs_decision, 0);
    q.mark_started(follow_id);
    q.mark_succeeded(follow_id, "Skipped".to_string());
    assert!(q.latest_issue_for_target(&k3).is_none());

    q.clear_finished();
    assert!(q.is_empty());

    // FIFO dirty modal queue never overwrites earlier dirty choices.
    let tmp = tempfile::TempDir::new().unwrap();
    let mut app = UiAppState::new(
        AppPaths::from_root(tmp.path().join("st")),
        ActiveTab::Folders,
    );
    app.push_dirty_modal(DirtyDeselectModal {
        root_id: 1,
        root_name: "Box".to_string(),
        rel_path_prefix: Some("Dir1".to_string()),
        dirty_paths: vec!["Dir1/a.txt".to_string()],
    });
    app.push_dirty_modal(DirtyDeselectModal {
        root_id: 1,
        root_name: "Box".to_string(),
        rel_path_prefix: Some("Dir2".to_string()),
        dirty_paths: vec!["Dir2/b.txt".to_string()],
    });
    assert_eq!(
        app.dirty_modal
            .as_ref()
            .and_then(|m| m.rel_path_prefix.as_deref()),
        Some("Dir1")
    );
    assert_eq!(app.dirty_modal_queue.len(), 1);
    app.close_dirty_modal();
    assert_eq!(
        app.dirty_modal
            .as_ref()
            .and_then(|m| m.rel_path_prefix.as_deref()),
        Some("Dir2")
    );
    app.close_dirty_modal();
    assert!(app.dirty_modal.is_none());
}

#[test]
fn test_unified_mount_point_hierarchy_and_auto_expand() {
    let mk_root =
        |id: i64, box_id: &str, name: &str, mode: SyncMode, path: &str| RootStatusSummary {
            id,
            box_folder_id: box_id.to_string(),
            name: name.to_string(),
            sync_mode: mode,
            effective_path: path.to_string(),
            enabled: true,
            watched_by_inotify: mode != SyncMode::OnlineOnly,
            tracked_items: if mode == SyncMode::OnlineOnly { 0 } else { 100 },
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        };

    let box_root = mk_root(1, "0", "Box", SyncMode::ActiveTwoWay, "/data/Box");
    let child_z = mk_root(2, "20", "Papers", SyncMode::OnlineOnly, "/data/Box/Papers");
    let child_a = mk_root(
        3,
        "30",
        "Archive",
        SyncMode::OnlineOnly,
        "/data/Box/Archive",
    );
    let child_nested = mk_root(4, "40", "2025", SyncMode::OnlineOnly, "/data/Box/Work/2025");
    let standalone_online = mk_root(
        5,
        "50",
        "SharedMedia",
        SyncMode::OnlineOnly,
        "/mnt/ext/SharedMedia",
    );
    let all_roots = vec![
        box_root.clone(),
        child_z.clone(),
        child_a.clone(),
        child_nested.clone(),
        standalone_online.clone(),
    ];

    // Top-level mount points exclude carved-out child OnlineOnly mounts, but keep standalone OnlineOnly mounts.
    let top_ids: Vec<i64> = top_level_sync_roots(&all_roots)
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(top_ids, vec![1, 5]);

    // Carved-out children are grouped under their parent disk mount and sorted by path.
    let children = child_online_only_roots(&all_roots, &box_root);
    let child_rels: Vec<String> = children
        .iter()
        .map(|c| relative_display_in_parent(&box_root, c))
        .collect();
    assert_eq!(child_rels, vec!["Archive", "Papers", "Work/2025"]);
    assert!(child_online_only_roots(&all_roots, &standalone_online).is_empty());

    // Auto-expand expands first top-level mount once, preserves manual collapse, and prunes removed roots.
    let tmp = tempfile::TempDir::new().unwrap();
    let mut app = UiAppState::new(
        AppPaths::from_root(tmp.path().join("st")),
        ActiveTab::Overview,
    );
    app.sync_mount_point_tree_state(&all_roots);
    assert!(app.expanded_mount_points.contains(&1));
    assert!(!app.expanded_mount_points.contains(&5));
    assert!(app.expanded_folders.contains("0"));

    // Manual collapse stays collapsed on subsequent daemon status polls.
    app.expanded_mount_points.remove(&1);
    app.sync_mount_point_tree_state(&all_roots);
    assert!(!app.expanded_mount_points.contains(&1));

    // Opening a specific mount filter expands it and activates Folders tab.
    app.open_mount_tree(1, "0", MountTreeFilter::OnlineOnly);
    assert_eq!(app.active_tab, ActiveTab::Folders);
    assert!(app.expanded_mount_points.contains(&1));
    assert_eq!(app.mount_filter_for(1), MountTreeFilter::OnlineOnly);

    // Removing root 1 prunes its filter/expansion state.
    app.sync_mount_point_tree_state(&[standalone_online]);
    assert!(!app.expanded_mount_points.contains(&1));
    assert_eq!(app.mount_filter_for(1), MountTreeFilter::All);

    // Add Mount Point modal resets search, expands root "0", and navigates to Folders.
    app.active_tab = ActiveTab::Overview;
    app.add_mount_search = "stale".to_string();
    app.open_add_mount_modal();
    assert!(app.add_mount_modal_open);
    assert!(app.add_mount_search.is_empty());
    assert_eq!(app.active_tab, ActiveTab::Folders);
    assert!(app.expanded_folders.contains("0"));
}

#[test]
fn test_daemon_starting_state_and_unreachable_error_suppression() {
    assert!(is_daemon_unreachable_error(
        "daemon socket not available at /tmp/run.sock: No such file or directory (os error 2)"
    ));
    assert!(is_daemon_unreachable_error("IPC request timed out"));
    assert!(!is_daemon_unreachable_error(
        "[invalid_cache_dir] cache directory cannot be inside a sync root"
    ));

    let tmp = tempfile::TempDir::new().unwrap();
    let mut app = UiAppState::new(
        AppPaths::from_root(tmp.path().join("st")),
        ActiveTab::Folders,
    );
    // Before connecting, socket errors should not spam the hydration banner.
    assert!(!app.is_daemon_starting());
    assert!(app.should_suppress_hydration_error_banner(
        "daemon socket not available at /tmp/run.sock: No such file or directory (os error 2)"
    ));

    app.last_ipc_error = Some("daemon socket not available".to_string());
    app.mark_daemon_starting(std::time::Duration::from_secs(30));
    assert!(app.is_daemon_starting());
    assert!(app.last_ipc_error.is_none());

    // Once connected, genuine hydration errors are surfaced while socket errors are suppressed.
    app.daemon_status = Some(DaemonStatus {
        version: Some("0.4.3".to_string()),
        pid: 1,
        uptime_secs: 5,
        state_root: tmp.path().display().to_string(),
        phase: openboxsync_core::ipc::DaemonPhase::Idle,
        paused: false,
        headless_mode: false,
        system_mode: false,
        auth_configured: true,
        auth_health: openboxsync_core::startup::AuthHealth::Healthy,
        autostart_enabled: false,
        desktop_shortcut_enabled: true,
        badges_enabled: false,
        notification_mode: openboxsync_core::ipc::NotificationMode::default(),
        default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
        allowed_shared_link_access_levels: Vec::new(),
        watched_roots_count: 0,
        queue: openboxsync_core::ipc::QueueMetricsDto::default(),
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings: Vec::new(),
        recovery_issues: Vec::new(),
        circuit_breaker: None,
        waiting_folders: Vec::new(),
        circuit_breakers: Vec::new(),
        move_rejections: Vec::new(),
        update_status: None,
        transfer_settings: None,
        api_telemetry: None,
        alert_email: None,
        disk_health: None,
        max_upload_size_bytes: None,
        last_sync_at: None,
        last_error: None,
        active_transfers: Vec::new(),
        recent_transfers: Vec::new(),
        active_operation: None,
        queued_operations: Vec::new(),
        queued_operations_total: 0,
        roots: Vec::new(),
    });
    assert!(!app.is_daemon_starting());
    assert!(!app.should_suppress_hydration_error_banner(
        "[invalid_cache_dir] cache directory cannot be inside a sync root"
    ));
    assert!(app.should_suppress_hydration_error_banner(
        "daemon socket not available at /tmp/run.sock: Connection refused"
    ));
}

#[test]
fn test_ignore_pattern_builder_formatting_and_boxignore_editor_sync() {
    assert_eq!(
        format_ignore_builder_pattern(IgnorePatternBuilderKind::Extension, "pyc").as_deref(),
        Some("*.pyc")
    );
    assert_eq!(
        format_ignore_builder_pattern(IgnorePatternBuilderKind::Extension, ".log").as_deref(),
        Some("*.log")
    );
    assert_eq!(
        format_ignore_builder_pattern(IgnorePatternBuilderKind::Extension, "*.tmp").as_deref(),
        Some("*.tmp")
    );
    assert_eq!(
        format_ignore_builder_pattern(IgnorePatternBuilderKind::Extension, "a/b"),
        None
    );
    assert_eq!(
        format_ignore_builder_pattern(IgnorePatternBuilderKind::FolderName, "__pycache__")
            .as_deref(),
        Some("__pycache__/")
    );
    assert_eq!(
        format_ignore_builder_pattern(IgnorePatternBuilderKind::FolderName, "bin/Release/")
            .as_deref(),
        Some("bin/Release/")
    );
    assert_eq!(
        format_ignore_builder_pattern(IgnorePatternBuilderKind::KeepNegation, "important.log")
            .as_deref(),
        Some("!important.log")
    );
    assert_eq!(
        format_ignore_builder_pattern(IgnorePatternBuilderKind::KeepNegation, "!keep.tmp")
            .as_deref(),
        Some("!keep.tmp")
    );

    // Verify draft preview state is isolated from Live Path Tester state and stale roots reset.
    let mut ig = IgnoreRulesUiState {
        scope_root_id: Some(99),
        test_root_id: Some(99),
        advisor_root_id: Some(99),
        boxignore_editor_root_id: Some(99),
        boxignore_editor_text: "stale".to_string(),
        boxignore_editor_dirty: true,
        pattern_input: "pyc".to_string(),
        last_previewed_draft: Some((None, "*.pyc".to_string())),
        draft_preview_error: Some("bad draft".to_string()),
        test_sample_path: "src/app.py".to_string(),
        test_error: Some("tester error".to_string()),
        ..IgnoreRulesUiState::default()
    };
    ig.clear_draft();
    assert!(ig.pattern_input.is_empty());
    assert!(ig.draft_preview_error.is_none());
    assert_eq!(ig.test_sample_path, "src/app.py");
    assert_eq!(ig.test_error.as_deref(), Some("tester error"));

    ig.apply_snapshot(IgnoreRulesSnapshotDto {
        protected_builtin_patterns: Vec::new(),
        presets: Vec::new(),
        profile_bundles: Vec::new(),
        global_rules: Vec::new(),
        per_root_rules: Vec::new(),
    });
    assert!(ig.scope_root_id.is_none());
    assert!(ig.test_root_id.is_none());
    assert!(ig.advisor_root_id.is_none());
    assert!(ig.boxignore_editor_root_id.is_none());
    assert!(ig.boxignore_editor_text.is_empty());
    assert!(!ig.boxignore_editor_dirty);
}

#[test]
fn test_adoption_step1_config_change_invalidates_stale_preview_and_override() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir_a = tmp.path().join("BoxOld");
    let dir_b = tmp.path().join("BoxNew");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    let mut modal = AdoptionModalState::open(
        dir_a.display().to_string(),
        "0".to_string(),
        "Box".to_string(),
        SyncMode::ActiveTwoWay,
    );
    modal.local_override_path = Some(dir_a.display().to_string());
    modal.active_job_id = Some("scan-1".to_string());
    modal.apply_preview(AdoptionPreview {
        local_dir: dir_a.clone(),
        box_folder_id: "0".to_string(),
        options: AdoptionScanOptions::default(),
        trust_posix_inodes: true,
        summary: openboxsync_core::adopt::AdoptionSummary::default(),
        bulk_copy_anomaly: openboxsync_core::adopt::BulkCopyAnomalyInfo::default(),
        items: Vec::new(),
        exact_matches_omitted: 0,
        non_exact_items_omitted: 0,
        excluded_absent_top_folders: Vec::new(),
        subfolder_summaries: Vec::new(),
        case_collisions: Vec::new(),
    });
    assert_eq!(modal.step, AdoptionWizardStep::ReviewDiff);
    assert!(modal.preview_matches_current_inputs());

    // Changing Local Directory via picker or Step 1 input must invalidate stale preview & override.
    let mut app = UiAppState::new(
        AppPaths::from_root(tmp.path().join("ui.home")),
        ActiveTab::Folders,
    );
    app.adoption_modal = Some(modal);
    app.apply_picked_directory(DirPickTarget::AdoptLocalDir, dir_b.clone());

    let updated = app.adoption_modal.as_ref().unwrap();
    assert_eq!(updated.local_dir, dir_b.display().to_string());
    assert!(updated.preview.is_none());
    assert!(updated.local_override_path.is_none());
    assert!(updated.completed_scan_job_id.is_none());
    assert!(!updated.preview_matches_current_inputs());
}

#[test]
fn test_confirm_stop_sync_modal_and_folder_pagination_append_error_preserves_rows() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut app = UiAppState::new(
        AppPaths::from_root(tmp.path().join("ui.home")),
        ActiveTab::Folders,
    );
    let root_path = tmp.path().join("Box").display().to_string();
    app.confirm_stop_sync_modal = Some(ConfirmStopSyncModal {
        root_id: 7,
        root_name: "Box".to_string(),
        effective_path: root_path.clone(),
        sync_mode: SyncMode::ActiveTwoWay,
        target_key: path_action_key(&root_path),
    });
    assert!(app.confirm_stop_sync_modal.is_some());
    assert!(app.action_queue.is_empty());

    // Initial page loads 2 items with a `next_marker`.
    app.folder_cache.apply_listing(
        BoxFolderListing {
            folder_id: "0".to_string(),
            entries: vec![
                openboxsync_core::ipc::BoxFolderItemDto {
                    id: "10".to_string(),
                    item_type: "folder".to_string(),
                    name: "Alpha".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: None,
                    sync_mode: None,
                },
                openboxsync_core::ipc::BoxFolderItemDto {
                    id: "20".to_string(),
                    item_type: "file".to_string(),
                    name: "report.pdf".to_string(),
                    size: Some(1024),
                    modified_at: None,
                    selected_root_id: None,
                    sync_mode: None,
                },
            ],
            next_marker: Some("m-page-2".to_string()),
            total_count: Some(50),
        },
        false,
    );
    app.folder_cache.set_append_loading("0");
    assert!(app.folder_cache.is_append_loading("0"));

    // Failed `Load More...` (`append = true`) must keep loaded rows & marker intact!
    app.folder_cache
        .set_error_for_load("0", "temporary 503".to_string(), true);
    assert!(!app.folder_cache.is_append_loading("0"));
    assert_eq!(
        app.folder_cache.append_error_for("0"),
        Some("temporary 503")
    );
    match app.folder_cache.state_for("0") {
        FolderChildrenState::Loaded {
            entries,
            next_marker,
            ..
        } => {
            assert_eq!(entries.len(), 2);
            assert_eq!(next_marker.as_deref(), Some("m-page-2"));
        }
        other => panic!("expected Loaded rows preserved on append error, got {other:?}"),
    }
}

#[test]
fn test_ignore_rules_load_error_and_dirty_boxignore_preserved_across_preset_updates() {
    let mut ig = IgnoreRulesUiState {
        busy: false,
        load_error: Some("IPC request timed out".to_string()),
        ..IgnoreRulesUiState::default()
    };
    // Non-spin condition: `load_error.is_some()` prevents auto-refetch loop until Retry/Refresh.
    assert!(ig.snapshot.is_none() && !ig.busy && ig.load_error.is_some());

    ig.boxignore_editor_root_id = Some(1);
    ig.boxignore_editor_text = "*.scratch\nunsaved_user_line/\n".to_string();
    ig.boxignore_editor_dirty = true;

    // Applying a snapshot from a preset toggle (where on-disk `.boxignore` is still `*.scratch\n`)
    // must clear `load_error` AND preserve the user's unsaved `.boxignore` edits.
    ig.apply_snapshot(IgnoreRulesSnapshotDto {
        protected_builtin_patterns: Vec::new(),
        presets: Vec::new(),
        profile_bundles: Vec::new(),
        global_rules: Vec::new(),
        per_root_rules: vec![openboxsync_core::ipc::RootIgnoreRulesDto {
            root_id: 1,
            root_name: "Box".to_string(),
            effective_path: "/tmp/Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            glob_rules: Vec::new(),
            has_root_boxignore: true,
            root_boxignore_content: Some("*.scratch\n".to_string()),
        }],
    });
    assert!(ig.load_error.is_none());
    assert!(ig.boxignore_editor_dirty);
    assert_eq!(ig.boxignore_editor_text, "*.scratch\nunsaved_user_line/\n");

    // Once `.boxignore` save completes and snapshot matches editor text, `dirty` clears cleanly.
    ig.apply_snapshot(IgnoreRulesSnapshotDto {
        protected_builtin_patterns: Vec::new(),
        presets: Vec::new(),
        profile_bundles: Vec::new(),
        global_rules: Vec::new(),
        per_root_rules: vec![openboxsync_core::ipc::RootIgnoreRulesDto {
            root_id: 1,
            root_name: "Box".to_string(),
            effective_path: "/tmp/Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            glob_rules: Vec::new(),
            has_root_boxignore: true,
            root_boxignore_content: Some("*.scratch\nunsaved_user_line/\n".to_string()),
        }],
    });
    assert!(!ig.boxignore_editor_dirty);
}

#[test]
fn test_timeout_vs_socket_down_and_move_cache_dirty_preservation() {
    assert!(is_daemon_timeout_error("IPC request timed out after 30s"));
    assert!(!is_daemon_socket_down_error(
        "IPC request timed out after 30s"
    ));
    assert!(is_daemon_socket_down_error(
        "daemon socket not available: Connection refused"
    ));

    let tmp = tempfile::TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("ui.home"));
    let mut form = HydrationUiForm::from_paths(&paths);
    let typed_custom = tmp
        .path()
        .join("custom-fast-ssd-cache")
        .display()
        .to_string();
    form.cache_dir_input = typed_custom.clone();
    form.cache_dir_dirty = true;

    // Periodic `GetHydrationStatus` poll arriving after a failed `MoveHydrationCache`
    // (`cache_dir_dirty == true`) must NOT silently revert `cache_dir_input` back to old path!
    let old_dto = HydrationStatusDto {
        cache_dir: paths.default_hydration_cache_dir().display().to_string(),
        default_cache_dir: paths.default_hydration_cache_dir().display().to_string(),
        is_default_cache_dir: true,
        max_cache_bytes: 10 * 1024 * 1024 * 1024,
        idle_evict_secs: 300,
        thumbnailer_guard_bytes: 8 * 1024 * 1024,
        clean_block_count: 0,
        clean_cache_bytes: 0,
        active_read_blocks: 0,
        dirty_file_count: 0,
        dirty_locked_bytes: 0,
        pinned_file_count: 0,
        pinned_bytes: 0,
        mounted_online_only_roots: 1,
    };
    form.sync_from_dto(&old_dto, false);
    assert_eq!(form.cache_dir_input, typed_custom);
    assert!(form.cache_dir_dirty);

    let raw_sock_err =
        "daemon socket not available at /tmp/secret.home/run.sock: No such file or directory";
    let plain_err = friendly_action_error(None, raw_sock_err, false);
    assert!(
        plain_err.contains("restarting or stopped") && !plain_err.contains("run.sock"),
        "friendly_action_error must hide raw socket paths when show_technical is false: {plain_err}"
    );
    let tech_err = friendly_action_error(None, raw_sock_err, true);
    assert!(
        tech_err.contains("run.sock"),
        "friendly_action_error must retain diagnostic socket path when show_technical is true: {tech_err}"
    );
}

#[test]
fn test_alert_email_ui_state_presets_suggestion_and_validation() {
    let mut ui_state = AlertEmailUiState::default();
    let dto =
        AlertEmailStatusDto::unconfigured(0, 0, false, Some("researcher@example.edu".to_string()));
    ui_state.apply_loaded_status(dto, false);
    assert_eq!(ui_state.recipients_input, "researcher@example.edu");
    assert_eq!(ui_state.from_address_input, "researcher@example.edu");

    ui_state.apply_smtp_preset(SmtpProviderPreset::Microsoft365);
    assert_eq!(ui_state.smtp_host, "smtp.office365.com");
    assert_eq!(ui_state.smtp_port, "587");
    assert_eq!(ui_state.smtp_security, SmtpSecurityMode::StartTls);

    ui_state.digest_hour_input = "25".to_string();
    assert!(ui_state.build_configure_request().is_err());

    ui_state.digest_hour_input = "8".to_string();
    ui_state.smtp_password = "app-password-1234".to_string();
    let req = ui_state.build_configure_request().unwrap();
    assert_eq!(req.preferred_digest_hour_local, Some(8));
    assert_eq!(req.recipients, vec!["researcher@example.edu"]);
    assert_eq!(
        req.weekly_report,
        Some(WeeklyReportSchedule {
            enabled: true,
            weekday: ReportWeekday::Monday,
            hour: 7,
            minute: 0,
        })
    );

    ui_state.weekly_report_time_input = "99:99".to_string();
    assert!(ui_state.build_weekly_report_schedule().is_err());
    ui_state.weekly_report_weekday = ReportWeekday::Friday;
    ui_state.weekly_report_time_input = "08:30".to_string();
    let sched = ui_state.build_weekly_report_schedule().unwrap();
    assert_eq!(sched.weekday, ReportWeekday::Friday);
    assert_eq!(sched.hour, 8);
    assert_eq!(sched.minute, 30);
}

#[test]
fn test_transfer_pacing_ui_state_sync_dirty_presets_and_validation() {
    let mut ui = TransferPacingUiState::default();
    let dto = TransferSettingsDto {
        max_upload_kbps: 1500,
        max_download_kbps: 3000,
        low_freq_scan_interval_secs: 86_400,
        pacing: AdaptivePacingPolicy {
            metered_network_action: openboxsync_core::pacing::PacingConditionAction::Pause,
            on_battery_action: openboxsync_core::pacing::PacingConditionAction::Throttle,
            on_battery_upload_kbps: 800,
            on_battery_download_kbps: 1600,
            low_battery_action: openboxsync_core::pacing::PacingConditionAction::Pause,
            low_battery_threshold_pct: 30,
            ..AdaptivePacingPolicy::default()
        },
        effective_upload_kbps: 1500,
        effective_download_kbps: 3000,
        pacing_auto_paused: false,
        pacing_active_reason: None,
        environment: openboxsync_core::pacing::SystemPacingEnvironment::default(),
    };
    ui.sync_from_dto(&dto, false);
    assert!(ui.initialized);
    assert!(!ui.dirty);
    assert_eq!(ui.base_upload_kbps_input, "1500");
    assert_eq!(ui.on_battery_up_input, "800");
    assert_eq!(ui.on_battery_down_input, "1600");
    assert_eq!(ui.low_battery_pct_input, "30");

    // User edits form -> periodic status poll with `force = false` must NOT clobber draft.
    ui.base_upload_kbps_input = "750".to_string();
    ui.dirty = true;
    ui.sync_from_dto(&dto, false);
    assert_eq!(ui.base_upload_kbps_input, "750");

    // Presets append valid rules and auto-enable schedule.
    ui.add_work_hours_preset();
    ui.add_overnight_unlimited_preset();
    assert!(ui.policy.schedule_enabled);
    assert_eq!(ui.policy.schedule_rules.len(), 2);

    // Invalid HH:MM draft rejected cleanly.
    ui.new_rule_start = "25:99".to_string();
    assert!(ui.add_draft_schedule_rule().is_err());

    // Valid custom overnight pause window accepted.
    ui.new_rule_start = "23:30".to_string();
    ui.new_rule_end = "05:30".to_string();
    ui.new_rule_pause = true;
    ui.new_rule_label = "Quiet night".to_string();
    ui.add_draft_schedule_rule().unwrap();
    assert_eq!(ui.policy.schedule_rules.len(), 3);
    assert!(ui.policy.schedule_rules[2].pause_sync);

    // Out-of-range battery percentage rejected cleanly.
    ui.low_battery_pct_input = "2".to_string();
    assert!(ui.build_update_payload().is_err());

    ui.low_battery_pct_input = "25".to_string();
    ui.on_battery_up_input = "600".to_string();
    let (up, down, pol) = ui.build_update_payload().unwrap();
    assert_eq!(up, 750);
    assert_eq!(down, 3000);
    assert_eq!(pol.on_battery_upload_kbps, 600);
    assert_eq!(pol.low_battery_threshold_pct, 25);
    assert_eq!(pol.schedule_rules.len(), 3);
}

#[test]
fn test_path_validation_cache_memoizes_and_invalidates_on_root_change() {
    let tmp = tempfile::TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync.AppImage.home");
    let cache_dir = tmp.path().join("custom-cache");
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let paths = AppPaths::from_root(&state_root);
    let mut state = UiAppState::new(paths, ActiveTab::Settings);
    let cache_str = cache_dir.display().to_string();

    // Initially valid with no roots -> cached.
    assert!(state
        .validate_hydration_cache_path_cached(&cache_str)
        .is_ok());
    assert_eq!(state.path_validation_cache.entries.len(), 1);
    assert!(state
        .validate_hydration_cache_path_cached(&cache_str)
        .is_ok());
    assert_eq!(state.path_validation_cache.entries.len(), 1);

    // Once a sync root is added at the same directory, the root fingerprint changes and
    // immediately invalidates the cached OK result.
    state.daemon_status = Some(DaemonStatus {
        version: Some(openboxsync_core::APP_VERSION.to_string()),
        pid: 1,
        uptime_secs: 5,
        state_root: state_root.display().to_string(),
        phase: openboxsync_core::ipc::DaemonPhase::Idle,
        paused: false,
        headless_mode: false,
        system_mode: false,
        auth_configured: true,
        auth_health: openboxsync_core::startup::AuthHealth::Healthy,
        autostart_enabled: false,
        desktop_shortcut_enabled: false,
        badges_enabled: false,
        notification_mode: openboxsync_core::ipc::NotificationMode::default(),
        default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
        allowed_shared_link_access_levels: Vec::new(),
        watched_roots_count: 1,
        queue: openboxsync_core::ipc::QueueMetricsDto::default(),
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings: Vec::new(),
        recovery_issues: Vec::new(),
        circuit_breaker: None,
        waiting_folders: Vec::new(),
        circuit_breakers: Vec::new(),
        move_rejections: Vec::new(),
        update_status: None,
        transfer_settings: None,
        api_telemetry: None,
        alert_email: None,
        disk_health: None,
        max_upload_size_bytes: None,
        last_sync_at: None,
        last_error: None,
        active_transfers: Vec::new(),
        recent_transfers: Vec::new(),
        active_operation: None,
        queued_operations: Vec::new(),
        queued_operations_total: 0,
        roots: vec![RootStatusSummary {
            id: 1,
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            effective_path: cache_str.clone(),
            enabled: true,
            watched_by_inotify: true,
            tracked_items: 0,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        }],
    });

    let err = state
        .validate_hydration_cache_path_cached(&cache_str)
        .unwrap_err();
    assert!(err.contains("cannot be inside or enclose synced folder"));
}

#[test]
fn test_friendly_action_error_formats_github_404_and_rate_limit() {
    let raw_404 =
        r#"[update_failed] GitHub Releases API returned HTTP 404: {"message":"Not Found"}"#;
    let plain_404 = friendly_action_error(None, raw_404, false);
    assert!(plain_404.contains("No public release is available on GitHub yet"));
    assert!(!plain_404.contains("{\"message\""));

    let tech_404 = friendly_action_error(None, raw_404, true);
    assert!(tech_404.contains("No public release is available on GitHub yet"));
    assert!(tech_404.contains("HTTP 404"));

    let raw_rl =
        "[update_failed] GitHub Releases API returned HTTP 403: GitHub API rate limit reached";
    let plain_rl = friendly_action_error(None, raw_rl, false);
    assert!(plain_rl.contains("rate-limited"));
}

#[test]
fn test_circuit_breaker_arming_is_scoped_and_unrelated_feedback_preserves_in_flight() {
    use openboxsync_core::ipc::{CircuitBreakerReport, DaemonPhase};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_root = tmp.path().join("state");
    let paths = AppPaths::from_root(&state_root);
    let mut state = UiAppState::new(paths, ActiveTab::Recovery);

    let make_cb = |root_id: i64, deletes: usize| CircuitBreakerReport {
        sync_root_id: root_id,
        root_name: format!("Root {root_id}"),
        local_root_path: tmp.path().join(format!("r{root_id}")).display().to_string(),
        detected_file_deletes: deletes,
        already_deleted_before_trip: 0,
        limit: 50,
        total_bytes: (deletes as u64) * 1024,
        topmost_missing_prefixes: Vec::new(),
        folder_summaries: Vec::new(),
        sample_paths: Vec::new(),
        tripped_at: "2026-12-23T00:00:00Z".to_string(),
    };

    let make_status = |cbs: Vec<CircuitBreakerReport>| DaemonStatus {
        version: Some(openboxsync_core::APP_VERSION.to_string()),
        pid: 1,
        uptime_secs: 10,
        state_root: state_root.display().to_string(),
        phase: DaemonPhase::PausedNeedsRecovery,
        paused: false,
        headless_mode: false,
        system_mode: false,
        auth_configured: true,
        auth_health: openboxsync_core::startup::AuthHealth::Healthy,
        autostart_enabled: false,
        desktop_shortcut_enabled: false,
        badges_enabled: false,
        notification_mode: openboxsync_core::ipc::NotificationMode::default(),
        default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
        allowed_shared_link_access_levels: Vec::new(),
        watched_roots_count: 2,
        queue: openboxsync_core::ipc::QueueMetricsDto::default(),
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings: Vec::new(),
        recovery_issues: Vec::new(),
        circuit_breaker: cbs.first().cloned(),
        waiting_folders: Vec::new(),
        circuit_breakers: cbs,
        move_rejections: Vec::new(),
        update_status: None,
        transfer_settings: None,
        api_telemetry: None,
        alert_email: None,
        disk_health: None,
        max_upload_size_bytes: None,
        last_sync_at: None,
        last_error: None,
        active_transfers: Vec::new(),
        recent_transfers: Vec::new(),
        active_operation: None,
        queued_operations: Vec::new(),
        queued_operations_total: 0,
        roots: Vec::new(),
    };

    // Arming Root 1 (60 deletes) must NOT arm Root 2 (even with the same 60 deletes).
    state.arm_cb_delete_for(1, 60);
    assert!(state.is_cb_delete_armed_for(1, 60));
    assert!(!state.is_cb_delete_armed_for(2, 60));
    assert!(!state.is_cb_delete_armed_for(1, 75));

    // Status poll keeping Root 1 at 60 deletes preserves arming.
    let status_same = make_status(vec![make_cb(1, 60), make_cb(2, 60)]);
    state.reconcile_cb_confirm_delete_armed(&status_same);
    assert!(state.is_cb_delete_armed_for(1, 60));

    // Increasing detected_file_deletes on Root 1 to 75 MUST immediately disarm.
    let status_changed_count = make_status(vec![make_cb(1, 75), make_cb(2, 60)]);
    state.reconcile_cb_confirm_delete_armed(&status_changed_count);
    assert_eq!(state.cb_confirm_delete_armed, None);

    // Re-arm Root 1 at 75; removing Root 1 while Root 2 remains active must also disarm.
    state.arm_cb_delete_for(1, 75);
    let status_root1_cleared = make_status(vec![make_cb(2, 60)]);
    state.reconcile_cb_confirm_delete_armed(&status_root1_cleared);
    assert_eq!(state.cb_confirm_delete_armed, None);

    // Unrelated ActionFeedback (e.g., Pause / Autostart / Dismiss) must NEVER clear
    // cb_action_in_flight_roots, move_copy_in_flight_ids, or badges_action_in_flight.
    state.cb_action_in_flight_roots.insert(1);
    state.cb_action_in_flight_roots.insert(2);
    state.move_copy_in_flight_ids.insert(101);
    state.move_copy_in_flight_ids.insert(202);
    state.badges_action_in_flight = true;

    assert!(state.handle_action_feedback(Ok(("Paused syncing".to_string(), None))));
    assert!(!state.handle_action_feedback(Err("transient warning".to_string())));
    assert!(state.cb_action_in_flight_roots.contains(&1));
    assert!(state.cb_action_in_flight_roots.contains(&2));
    assert!(state.move_copy_in_flight_ids.contains(&101));
    assert!(state.move_copy_in_flight_ids.contains(&202));
    assert!(state.badges_action_in_flight);

    // Non-CB recovery completion (e.g., Revalidate with sync_root_id=None) keeps CB roots in-flight.
    state.handle_recovery_action_finished(None, Ok(("Revalidated".to_string(), None)));
    assert_eq!(state.cb_action_in_flight_roots.len(), 2);

    // Completing Root 1 recovery clears ONLY Root 1.
    state.handle_recovery_action_finished(Some(1), Ok(("Restored".to_string(), None)));
    assert!(!state.cb_action_in_flight_roots.contains(&1));
    assert!(state.cb_action_in_flight_roots.contains(&2));

    // Completing move-copy entry 101 clears ONLY entry 101.
    state.handle_move_copy_action_finished(101, Err("failed".to_string()));
    assert!(!state.move_copy_in_flight_ids.contains(&101));
    assert!(state.move_copy_in_flight_ids.contains(&202));

    // Completing badges toggle clears ONLY badges_action_in_flight.
    assert!(!state.handle_badges_toggled(Err("cancelled".to_string())));
    assert!(!state.badges_action_in_flight);
    assert!(state.cb_action_in_flight_roots.contains(&2));
    assert!(state.move_copy_in_flight_ids.contains(&202));
}

#[test]
fn test_root_nesting_cache_memoizes_and_invalidates_only_on_fingerprint_change() {
    let tmp = tempfile::TempDir::new().unwrap();
    let state_root = tmp.path().join("state");
    let box_dir = tmp.path().join("Box");
    let carved_dir = box_dir.join("Archive");
    let standalone_dir = tmp.path().join("CloudOnly");
    std::fs::create_dir_all(&carved_dir).unwrap();
    std::fs::create_dir_all(&standalone_dir).unwrap();

    let paths = AppPaths::from_root(&state_root);
    let mut state = UiAppState::new(paths, ActiveTab::Folders);

    let make_root = |id: i64, box_id: &str, mode: SyncMode, path: &Path| RootStatusSummary {
        id,
        box_folder_id: box_id.to_string(),
        name: format!("Root {id}"),
        sync_mode: mode,
        effective_path: path.display().to_string(),
        enabled: true,
        watched_by_inotify: mode != SyncMode::OnlineOnly,
        tracked_items: 0,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        backup_delete_policy: None,
        oversized_file_policy: None,
        incompatible_name_policy: None,
        backup_progress: None,
        excluded_rel_paths: Vec::new(),
        excluded_box_ids: Vec::new(),
    };

    let roots = vec![
        make_root(1, "0", SyncMode::ActiveTwoWay, &box_dir),
        make_root(2, "200", SyncMode::OnlineOnly, &carved_dir),
        make_root(3, "300", SyncMode::OnlineOnly, &standalone_dir),
    ];

    let top1 = state.top_level_sync_roots_cached(&roots);
    assert_eq!(top1.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1, 3]);
    assert_eq!(state.root_nesting_cache.recompute_count, 1);

    // Repeated calls with identical roots must reuse cached nesting (zero recomputations).
    let children = state.child_online_only_roots_cached(&roots, 1);
    assert_eq!(children.iter().map(|r| r.id).collect::<Vec<_>>(), vec![2]);
    let _ = state.top_level_sync_roots_cached(&roots);
    assert_eq!(state.root_nesting_cache.recompute_count, 1);
    assert_eq!(
        state
            .root_nesting_cache
            .enclosing_disk_root_by_child_id
            .get(&2),
        Some(&1)
    );
    assert_eq!(
        state
            .root_nesting_cache
            .enclosing_disk_root_by_child_id
            .get(&3),
        None
    );

    // Changing roots invalidates the fingerprint and recomputes exactly once.
    let mut updated_roots = roots;
    updated_roots.pop();
    let top2 = state.top_level_sync_roots_cached(&updated_roots);
    assert_eq!(top2.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1]);
    assert_eq!(state.root_nesting_cache.recompute_count, 2);
}

#[test]
fn test_zero_60fps_animated_progress_bars_in_ui_views() {
    let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src_dir];
    let mut offenders = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                let code_part = text.split("#[cfg(test)]").next().unwrap_or(&text);
                for (idx, line) in code_part.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("//") {
                        continue;
                    }
                    if trimmed.contains(".animate(true)") {
                        offenders.push(format!("{}:{}", p.display(), idx + 1));
                    }
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "found unthrottled 60-FPS `.animate(true)` ProgressBar(s) in UI render code: {offenders:?}"
    );
}
