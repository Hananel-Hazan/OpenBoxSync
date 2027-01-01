//! Frozen backwards-compatibility & upgrade regression guards.
//!
//! These tests deserialize checked-in legacy formats (config snapshots, disk alert watermarks,
//! `.openboxsync-namemap.json` sidecars, `.openboxsync-split/` restore bundles, and legacy
//! `.boxsync-root` markers) to guarantee no future commit breaks existing users' saved state,
//! settings imports, or offline backup restores.

use openboxsync_core::box_api::BoxEntry;
use openboxsync_core::db::{AppConfigSnapshot, BackupDeletePolicy, StateStore, SyncMode};
use openboxsync_core::disk_health::{DiskAlertWatermark, DiskHealthState};
use openboxsync_core::safe_namemap::{
    decode_folder_children_with_manifest, BackupContentEncoding, BackupNameMapManifest,
    IncompatibleNamePolicy, NameMapReason,
};
use openboxsync_core::sharing::SharedLinkAccess;
use openboxsync_core::split_backup::{
    restore_split_backup, OversizedFilePolicy, SplitRestoreOptions, SplitRestoreSource,
};
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, StartupEnvironment, StartupValidator,
    LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME,
};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compat")
}

fn mock_file_entry(id: &str, name: &str) -> BoxEntry {
    BoxEntry {
        item_type: "file".to_string(),
        id: id.to_string(),
        name: name.to_string(),
        etag: Some("1".to_string()),
        sha1: None,
        size: Some(64),
        modified_at: None,
        content_modified_at: None,
        parent: None,
        path_collection: None,
        item_status: Some("active".to_string()),
    }
}

#[test]
fn test_frozen_legacy_config_snapshot_v1_deserializes_with_safe_defaults() {
    let raw = fs::read_to_string(fixtures_dir().join("legacy_config_snapshot_v1.json")).unwrap();
    let snap: AppConfigSnapshot = serde_json::from_str(&raw)
        .expect("pre-0.7 AppConfigSnapshot v1 fixture must remain backward-compatible");

    assert_eq!(snap.snapshot_version, 1);
    assert_eq!(snap.app_version, "0.5.25");
    assert_eq!(snap.default_shared_link_access, SharedLinkAccess::default());
    assert!(!snap.prometheus_metrics_enabled);
    assert!(snap.prometheus_metrics_path.is_none());
    assert_eq!(snap.transfer_settings.max_upload_kbps, 2048);
    assert_eq!(snap.roots.len(), 1);

    let root = &snap.roots[0];
    assert_eq!(root.name, "Projects");
    assert_eq!(root.sync_mode, SyncMode::ActiveTwoWay);
    assert_eq!(
        root.backup_delete_policy,
        BackupDeletePolicy::MirrorWithGuard
    );
    assert_eq!(root.oversized_file_policy, OversizedFilePolicy::Skip);
    assert_eq!(root.incompatible_name_policy, IncompatibleNamePolicy::Skip);
    assert_eq!(root.exclusion_rules.len(), 1);
}

#[test]
fn test_frozen_legacy_disk_alert_watermark_v080_deserializes_losslessly() {
    let raw = fs::read_to_string(fixtures_dir().join("legacy_disk_watermark_v080.json")).unwrap();
    let wm: DiskAlertWatermark = serde_json::from_str(&raw)
        .expect("v0.8.0 DiskAlertWatermark fixture without unconfirmed_pending fields must load");

    assert_eq!(wm.severity, Some(DiskHealthState::Failing));
    assert_eq!(wm.bad_sectors_max, 690);
    assert_eq!(wm.reason_codes, vec!["bad_sectors_many".to_string()]);
    assert_eq!(wm.unconfirmed_pending_sectors, None);
    assert_eq!(wm.unconfirmed_pending_smart_ts, None);
    assert_eq!(wm.unconfirmed_pending_first_seen_at, None);
}

#[test]
fn test_frozen_legacy_namemap_v1_sidecar_validates_and_decodes_deterministically() {
    let bytes = fs::read(fixtures_dir().join("legacy_namemap_v1.json")).unwrap();
    let manifest = BackupNameMapManifest::parse_bytes(&bytes)
        .expect("frozen schema v1 .openboxsync-namemap.json must parse");
    manifest
        .validate_strict()
        .expect("frozen schema v1 .openboxsync-namemap.json must pass strict validation");

    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.entries.len(), 3);

    let waf = manifest
        .entries
        .get("script.obs-waf-116b4e2b.sh.gz")
        .expect("WAF entry");
    assert_eq!(waf.original_name, "script.sh");
    assert_eq!(waf.reason, NameMapReason::SecurityFilter);
    assert_eq!(waf.content_encoding, Some(BackupContentEncoding::Gzip));
    assert_eq!(waf.original_size, Some(21));

    let box_children = vec![
        mock_file_entry("f1", "trailing space.obs-name-9800ff0d"),
        mock_file_entry("f2", "Report.obs-name-b3f857f6.pdf"),
        mock_file_entry("f3", "script.obs-waf-116b4e2b.sh.gz"),
        mock_file_entry("f4", "plain.txt"),
    ];
    let (decoded, warnings) =
        decode_folder_children_with_manifest(box_children, &manifest, false, false);
    assert!(
        warnings.is_empty(),
        "unexpected decode warnings: {warnings:?}"
    );

    let by_box: HashMap<&str, (&str, Option<BackupContentEncoding>)> = decoded
        .iter()
        .map(|d| {
            (
                d.box_entry.name.as_str(),
                (
                    d.logical_name.as_str(),
                    d.content_wrapper.as_ref().map(|w| w.encoding),
                ),
            )
        })
        .collect();
    assert_eq!(
        by_box.get("trailing space.obs-name-9800ff0d"),
        Some(&("trailing space ", None))
    );
    assert_eq!(
        by_box.get("Report.obs-name-b3f857f6.pdf"),
        Some(&("Report.pdf", None))
    );
    assert_eq!(
        by_box.get("script.obs-waf-116b4e2b.sh.gz"),
        Some(&("script.sh", Some(BackupContentEncoding::Gzip)))
    );
    assert_eq!(by_box.get("plain.txt"), Some(&("plain.txt", None)));
}

#[tokio::test]
async fn test_frozen_legacy_split_backup_v1_restores_offline_without_sqlite_or_auth() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("restored");
    let opts = SplitRestoreOptions {
        source: SplitRestoreSource::LocalDir(fixtures_dir().join("legacy_split_v1")),
        output_path: Some(out_dir.clone()),
        verify_only: false,
        overwrite: false,
        cancel: None,
    };

    let report = restore_split_backup(None, &opts)
        .await
        .expect("frozen v1 split backup must restore offline without SQLite or Box auth");
    assert_eq!(report.original_name, "archive-snapshot.bin");
    assert_eq!(report.part_count, 2);
    assert_eq!(report.bytes_restored, 224);
    assert!(report.verified_ok);

    let restored_file = report
        .output_path
        .expect("restore should write output file");
    let restored_bytes = fs::read(&restored_file).unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(
        &fs::read(fixtures_dir().join("legacy_split_v1/part_0001.bin")).unwrap(),
    );
    expected.extend_from_slice(
        &fs::read(fixtures_dir().join("legacy_split_v1/part_0002.bin")).unwrap(),
    );
    assert_eq!(restored_bytes, expected);
}

#[test]
fn test_legacy_boxsync_root_marker_remains_accepted_by_startup_validator() {
    let tmp = TempDir::new().unwrap();
    let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("compat-machine-001").unwrap();

    let root_dir = tmp.path().join("LegacyRoot");
    fs::create_dir_all(&root_dir).unwrap();
    let mounts = MountTable::from_mount_points([root_dir
        .ancestors()
        .last()
        .unwrap()
        .to_string_lossy()
        .into_owned()]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "777001",
        "LegacyRoot",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    // Simulate a legacy v0.1.x install that only has `.boxsync-root` instead of `.openboxsync-root`.
    let modern_marker = root_dir.join(ROOT_MARKER_FILENAME);
    let legacy_marker = root_dir.join(LEGACY_ROOT_MARKER_FILENAME);
    fs::rename(&modern_marker, &legacy_marker).unwrap();
    assert!(!modern_marker.exists());
    assert!(legacy_marker.exists());

    let mut env = StartupEnvironment::from_host(paths).unwrap();
    env.machine_id = "compat-machine-001".to_string();
    env.mount_table = mounts;
    let check = StartupValidator::validate_roots_and_machine(&store, &env).unwrap();
    assert!(
        check.issues.is_empty() && check.waiting_folders.is_empty(),
        "legacy `.boxsync-root` marker for root {} must keep startup healthy: {check:?}",
        root.id
    );
    assert_eq!(check.healthy_roots, vec![root.id]);
}
