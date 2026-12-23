use super::*;
use crate::db::{NewSyncRoot, StateStore, SyncMode};
use crate::paths::AppPaths;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

#[test]
fn test_thumbnailer_and_indexer_comm_detection_handles_full_and_15_char_truncated_names() {
    assert!(is_thumbnailer_or_indexer_comm("kioworker"));
    assert!(is_thumbnailer_or_indexer_comm("kio_thumbnail"));
    assert!(is_thumbnailer_or_indexer_comm("baloo_file_extractor"));
    // Linux `/proc/<pid>/comm` truncates to 15 chars (`TASK_COMM_LEN - 1`):
    assert!(is_thumbnailer_or_indexer_comm("baloo_file_extr"));
    assert!(is_thumbnailer_or_indexer_comm("localsearch-ext"));
    assert!(is_thumbnailer_or_indexer_comm("ffmpegthumbnail"));
    assert!(is_thumbnailer_or_indexer_comm("totem-video-thu"));
    assert!(is_thumbnailer_or_indexer_comm("tracker-extract-3"));
    assert!(is_thumbnailer_or_indexer_comm("tracker-extract"));
    assert!(is_thumbnailer_or_indexer_comm("tumblerd"));
    assert!(is_thumbnailer_or_indexer_comm("plocate"));
    assert!(is_thumbnailer_or_indexer_comm("updatedb"));

    // Interactive user apps and shells must never be blocked:
    assert!(!is_thumbnailer_or_indexer_comm("dolphin"));
    assert!(!is_thumbnailer_or_indexer_comm("nautilus"));
    assert!(!is_thumbnailer_or_indexer_comm("kate"));
    assert!(!is_thumbnailer_or_indexer_comm("soffice.bin"));
    assert!(!is_thumbnailer_or_indexer_comm("mpv"));
    assert!(!is_thumbnailer_or_indexer_comm("python3"));
    assert!(!is_thumbnailer_or_indexer_comm(""));
}

#[test]
fn test_validate_cache_path_rejects_sync_roots_and_reserved_state_paths() {
    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    app_paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();

    let sync_dir = tmp.path().join("UserHome/Box");
    let ext_drive = tmp.path().join("mnt/ExternalDrive/Datasets");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&ext_drive).unwrap();

    let r1 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: sync_dir.to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-1".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let r2 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "99".to_string(),
            name: "Datasets".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            local_path: tmp
                .path()
                .join("UserHome/DatasetsBase")
                .to_string_lossy()
                .into_owned(),
            local_override_path: Some(ext_drive.to_string_lossy().into_owned()),
            root_marker_uuid: "uuid-2".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();
    let roots = vec![r1, r2];

    // Default `<state_root>/hydration-cache` and external dedicated cache dirs succeed:
    assert!(validate_cache_path_not_in_sync_roots(
        &app_paths.default_hydration_cache_dir(),
        &app_paths,
        &roots
    )
    .is_ok());
    assert!(validate_cache_path_not_in_sync_roots(
        &tmp.path().join("FastScratch/openboxsync-cache"),
        &app_paths,
        &roots
    )
    .is_ok());

    // Reject relative paths, `<state_root>` itself, and reserved `<state_root>/{auth,logs,tmp}`:
    assert!(
        validate_cache_path_not_in_sync_roots(Path::new("relative/cache"), &app_paths, &roots)
            .is_err()
    );
    assert!(validate_cache_path_not_in_sync_roots(app_paths.root(), &app_paths, &roots).is_err());
    assert!(
        validate_cache_path_not_in_sync_roots(&app_paths.auth_dir(), &app_paths, &roots).is_err()
    );
    assert!(validate_cache_path_not_in_sync_roots(
        &app_paths.logs_dir().join("nested"),
        &app_paths,
        &roots
    )
    .is_err());

    // Reject cache inside sync root, equal to sync root, enclosing sync root, or inside override path:
    assert!(validate_cache_path_not_in_sync_roots(&sync_dir, &app_paths, &roots).is_err());
    assert!(validate_cache_path_not_in_sync_roots(
        &sync_dir.join(".cache/hydration"),
        &app_paths,
        &roots
    )
    .is_err());
    assert!(validate_cache_path_not_in_sync_roots(
        &tmp.path().join("UserHome"),
        &app_paths,
        &roots
    )
    .is_err());
    assert!(
        validate_cache_path_not_in_sync_roots(&ext_drive.join("cache"), &app_paths, &roots)
            .is_err()
    );
}
