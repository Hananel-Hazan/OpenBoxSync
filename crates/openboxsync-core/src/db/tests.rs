use super::retry_issues::SkipProblem;
use super::*;
use crate::ignore::IgnorePresetId;
use tempfile::TempDir;

fn combined_sqlite_bytes(db_path: &Path) -> u64 {
    let mut total = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
    if wal.exists() {
        total += fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    }
    total
}

fn make_mock_items(sync_root_id: i64, prefix: &str, count: usize) -> Vec<TrackedItem> {
    let now = format_utc(Utc::now());
    (0..count)
        .map(|i| TrackedItem {
            box_id: format!("{prefix}-box-{i:06}"),
            sync_root_id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: format!("{prefix}/sub_{:02}/dataset_file_{i:06}.bin", i % 50),
            name: format!("dataset_file_{i:06}.bin"),
            size: 1024 * (i as i64 + 1),
            sha1: Some(format!("{i:040x}")),
            etag: Some(format!("etag-{i}")),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(1_700_000_000_000_000_000 + i as i64),
            local_dev: Some(2049),
            local_ino: Some(100_000 + i as i64),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        })
        .collect()
}

#[test]
fn test_sqlite_pragmas_and_quick_check_on_fresh_and_reopened_db() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.sqlite");

    {
        let store = StateStore::open(&db_path).unwrap();
        let pragmas = store.pragma_status().unwrap();
        assert_eq!(pragmas.journal_mode.to_lowercase(), "wal");
        assert_eq!(pragmas.auto_vacuum, 2);
        assert_eq!(pragmas.foreign_keys, 1);
        assert_eq!(pragmas.synchronous, 1);
        assert_eq!(pragmas.wal_autocheckpoint, 2500);
        store.quick_check().unwrap();
    }

    let reopened = StateStore::open(&db_path).unwrap();
    let pragmas = reopened.pragma_status().unwrap();
    assert_eq!(pragmas.journal_mode.to_lowercase(), "wal");
    assert_eq!(pragmas.auto_vacuum, 2);
    reopened.quick_check().unwrap();

    #[cfg(unix)]
    {
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn test_activity_log_ring_buffer_trigger_caps_at_1000_rows() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

    for i in 0..1500usize {
        store
            .log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "sync".to_string(),
                sync_root_id: None,
                box_id: None,
                rel_path: None,
                message: format!("event-{i:04}"),
                details_json: None,
            })
            .unwrap();
    }

    assert_eq!(
        store.activity_log_count().unwrap(),
        ACTIVITY_LOG_MAX_ROWS as i64
    );
    let recent = store.recent_activity(1000).unwrap();
    assert_eq!(recent.len(), 1000);
    assert_eq!(recent.first().unwrap().message, "event-1499");
    assert_eq!(recent.last().unwrap().message, "event-0500");
}

#[test]
fn test_deselect_10k_rows_vacuums_and_shrinks_db_file() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.sqlite");
    let store = StateStore::open(&db_path).unwrap();

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "12345".to_string(),
            name: "Research".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("Box/Research").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-research-1".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();

    let items = make_mock_items(root.id, "research", 10_000);
    store.bulk_upsert_tracked_items(&items).unwrap();
    assert_eq!(store.count_tracked_items().unwrap(), 10_000);
    store.reclaim_space().unwrap();

    let before_pragmas = store.pragma_status().unwrap();
    let before_bytes = combined_sqlite_bytes(&db_path);
    assert!(
        before_bytes > 500_000,
        "expected >500 KB, got {before_bytes}"
    );

    let report = store.deselect_sync_root(root.id).unwrap();
    assert_eq!(report.deleted_items, 10_000);
    assert!(report.reclaimed_pages > 0);
    assert_eq!(store.count_tracked_items().unwrap(), 0);

    let after_pragmas = store.pragma_status().unwrap();
    let after_bytes = combined_sqlite_bytes(&db_path);
    assert_eq!(after_pragmas.freelist_count, 0);
    assert!(
        after_pragmas.page_count < before_pragmas.page_count / 5,
        "page_count did not shrink enough: before={}, after={}",
        before_pragmas.page_count,
        after_pragmas.page_count
    );
    assert!(
        after_bytes < before_bytes / 5,
        "db bytes did not shrink by >80%: before={before_bytes}, after={after_bytes}"
    );
}

#[test]
fn test_deselect_subtree_shrinks_only_target_prefix() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.sqlite");
    let store = StateStore::open(&db_path).unwrap();

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            local_path: tmp.path().join("Box").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-root-0".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();

    let mut items = make_mock_items(root.id, "BigFolder", 5_000);
    items.extend(make_mock_items(root.id, "KeepFolder", 100));
    store.bulk_upsert_tracked_items(&items).unwrap();
    store.reclaim_space().unwrap();

    let before_bytes = combined_sqlite_bytes(&db_path);
    let report = store.deselect_subtree(root.id, "BigFolder").unwrap();
    assert_eq!(report.deleted_items, 5_000);
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 100);

    let after_bytes = combined_sqlite_bytes(&db_path);
    assert!(
        after_bytes < before_bytes / 4,
        "subtree deselect did not shrink enough: before={before_bytes}, after={after_bytes}"
    );
}

#[test]
fn test_count_and_list_all_tracked_items_by_state_across_roots() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

    let r1 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "100".to_string(),
            name: "Root1".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("R1").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-r1".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();
    let r2 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "200".to_string(),
            name: "Root2".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            local_path: tmp.path().join("R2").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-r2".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();

    let now = format_utc(Utc::now());
    let mk = |box_id: &str, root_id: i64, rel: &str, state: SyncState| TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root_id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::File,
        rel_path: rel.to_string(),
        name: rel.to_string(),
        size: 1024,
        sha1: None,
        etag: Some("1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: state,
        last_synced_at: None,
        updated_at: now.clone(),
        remote_name: None,
    };

    store
        .bulk_upsert_tracked_items(&[
            mk("b1", r1.id, "a.bin", SyncState::ConflictPendingUser),
            mk("b2", r1.id, "ok.txt", SyncState::Synced),
            mk("b3", r2.id, "b.bin", SyncState::ConflictPendingUser),
        ])
        .unwrap();

    assert_eq!(
        store
            .count_tracked_items_by_state(SyncState::ConflictPendingUser)
            .unwrap(),
        2
    );
    let conflicts = store
        .list_all_tracked_items_by_state(SyncState::ConflictPendingUser)
        .unwrap();
    assert_eq!(conflicts.len(), 2);
    assert_eq!(conflicts[0].box_id, "b1");
    assert_eq!(conflicts[1].box_id, "b3");
}

#[test]
fn test_sync_root_lookup_mode_paths_and_marker_updates() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "777".to_string(),
            name: "Projects".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("Box/Projects").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-old".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(10),
            enabled: true,
        })
        .unwrap();

    let by_box = store
        .get_sync_root_by_box_folder_id("777")
        .unwrap()
        .unwrap();
    assert_eq!(by_box.id, root.id);
    assert!(store
        .get_sync_root_by_box_folder_id("nonexistent")
        .unwrap()
        .is_none());

    let updated_mode = store
        .update_sync_root_mode(root.id, SyncMode::LowFreqClone)
        .unwrap();
    assert_eq!(updated_mode.sync_mode, SyncMode::LowFreqClone);

    let override_dir = tmp.path().join("mnt/drive/Projects");
    let updated_paths = store
        .update_sync_root_paths(
            root.id,
            &root.local_path,
            Some(&override_dir.display().to_string()),
            Some("/mnt/drive"),
            Some(42),
        )
        .unwrap();
    assert_eq!(
        updated_paths.local_override_path.as_deref(),
        Some(override_dir.to_string_lossy().as_ref())
    );
    assert_eq!(
        updated_paths.expected_mount_point.as_deref(),
        Some("/mnt/drive")
    );
    assert_eq!(updated_paths.expected_device_id, Some(42));

    let updated_marker = store
        .update_sync_root_marker(root.id, "uuid-new", Some("/"), Some(99))
        .unwrap();
    assert_eq!(updated_marker.root_marker_uuid, "uuid-new");
    assert_eq!(updated_marker.expected_mount_point.as_deref(), Some("/"));
    assert_eq!(updated_marker.expected_device_id, Some(99));
}

#[test]
fn test_enum_parse_errors_and_meta_exclusion_tracked_helpers() {
    assert!(matches!(
        SyncMode::parse("invalid"),
        Err(DbError::InvalidEnum(_))
    ));
    assert!(matches!(
        ItemType::parse("web_link"),
        Err(DbError::InvalidEnum(_))
    ));
    assert!(matches!(
        SyncState::parse("unknown"),
        Err(DbError::InvalidEnum(_))
    ));
    assert!(matches!(
        TransferDirection::parse("sideways"),
        Err(DbError::InvalidEnum(_))
    ));
    assert!(matches!(
        ActivityLevel::parse("trace"),
        Err(DbError::InvalidEnum(_))
    ));
    assert!(matches!(
        ExclusionRuleType::parse("regex"),
        Err(DbError::InvalidEnum(_))
    ));

    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

    // Meta delete & stream cursor
    store.set_event_stream_position("pos-42").unwrap();
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("pos-42")
    );
    assert!(store.delete_meta("event_stream_position").unwrap());
    assert!(!store.delete_meta("event_stream_position").unwrap());
    assert!(store.event_stream_position().unwrap().is_none());

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "888".to_string(),
            name: "Data".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("Data").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-888".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();

    // Sync root enable/disable & NotFound error
    store.set_sync_root_enabled(root.id, false).unwrap();
    assert!(!store.get_sync_root(root.id).unwrap().unwrap().enabled);
    assert!(matches!(
        store.set_sync_root_enabled(999_999, true),
        Err(DbError::NotFound(_))
    ));

    // Exclusion rule CRUD
    let rule = store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "Archive_100%")
        .unwrap();
    assert_eq!(store.list_exclusion_rules(root.id).unwrap().len(), 1);
    assert!(store.remove_exclusion_rule(rule.id).unwrap());
    assert!(!store.remove_exclusion_rule(rule.id).unwrap());

    // Tracked item helpers + LIKE escaping with `%`, `_`, `\`
    let now = format_utc(Utc::now());
    let item_special = TrackedItem {
        box_id: "item-spec".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("888".to_string()),
        item_type: ItemType::File,
        rel_path: "100%_raw\\dir/data.csv".to_string(),
        name: "data.csv".to_string(),
        size: 128,
        sha1: Some("a".repeat(40)),
        etag: Some("e1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(1000),
        local_dev: Some(77),
        local_ino: Some(9001),
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    };
    let item_other = TrackedItem {
        box_id: "item-other".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("888".to_string()),
        item_type: ItemType::File,
        rel_path: "100X_raw_dir/keep.csv".to_string(),
        name: "keep.csv".to_string(),
        size: 64,
        sha1: Some("b".repeat(40)),
        etag: Some("e2".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(1000),
        local_dev: Some(77),
        local_ino: Some(9002),
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
        remote_name: None,
    };
    store
        .bulk_upsert_tracked_items(&[item_special.clone(), item_other])
        .unwrap();

    assert_eq!(
        store
            .find_tracked_item_by_dev_ino(root.id, 77, 9001)
            .unwrap()
            .unwrap()
            .box_id,
        "item-spec"
    );
    assert_eq!(
        store
            .get_tracked_item_by_rel_path(root.id, "100%_raw\\dir/data.csv")
            .unwrap()
            .unwrap()
            .box_id,
        "item-spec"
    );

    // LIKE metacharacters must only match the literal prefix
    let under = store
        .list_tracked_items_under_prefix(root.id, "100%_raw\\dir")
        .unwrap();
    assert_eq!(under.len(), 1);
    assert_eq!(under[0].box_id, "item-spec");

    store
        .update_tracked_item_state("item-spec", SyncState::Error)
        .unwrap();
    assert_eq!(
        store
            .get_tracked_item_by_box_id("item-spec")
            .unwrap()
            .unwrap()
            .sync_state,
        SyncState::Error
    );
    assert!(matches!(
        store.update_tracked_item_state("missing-box-id", SyncState::Synced),
        Err(DbError::NotFound(_))
    ));

    let rep = store.deselect_subtree(root.id, "100%_raw\\dir").unwrap();
    assert_eq!(rep.deleted_items, 1);
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 1);

    for i in 0..15 {
        store
            .log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "test".to_string(),
                sync_root_id: Some(root.id),
                box_id: None,
                rel_path: None,
                message: format!("row-{i}"),
                details_json: None,
            })
            .unwrap();
    }
    assert_eq!(store.prune_activity_log(5).unwrap(), 10);
    assert_eq!(store.activity_log_count().unwrap(), 5);
}

#[test]
fn test_tracked_prefix_folders_and_direct_children_queries() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: "/tmp/box".to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-direct".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();

    let mk = |box_id: &str, parent: Option<&str>, ty: ItemType, rel: &str| TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: parent.map(str::to_string),
        item_type: ty,
        rel_path: rel.to_string(),
        name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
        size: 10,
        sha1: None,
        etag: Some("e1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: None,
        updated_at: format_utc(Utc::now()),
        remote_name: None,
    };

    store
        .bulk_upsert_tracked_items(&[
            mk("fld-a", Some("0"), ItemType::Folder, "a"),
            mk("fld-a-sub", Some("fld-a"), ItemType::Folder, "a/sub"),
            mk("fil-root-legacy", None, ItemType::File, "top.txt"),
            mk("fil-a-1", Some("fld-a"), ItemType::File, "a/one.txt"),
            mk("fil-a-legacy", None, ItemType::File, "a/legacy.txt"),
            mk(
                "fil-a-deep",
                Some("fld-a-sub"),
                ItemType::File,
                "a/sub/deep.txt",
            ),
            mk(
                "fil-a-deep-legacy",
                None,
                ItemType::File,
                "a/sub/deep_legacy.txt",
            ),
        ])
        .unwrap();

    let folders = store.list_tracked_folders_for_root(root.id).unwrap();
    let folder_ids: Vec<&str> = folders.iter().map(|f| f.box_id.as_str()).collect();
    assert_eq!(folder_ids, vec!["fld-a", "fld-a-sub"]);

    let root_children = store
        .list_direct_tracked_children(root.id, "0", "")
        .unwrap();
    let root_ids: Vec<&str> = root_children.iter().map(|f| f.box_id.as_str()).collect();
    assert_eq!(root_ids, vec!["fld-a", "fil-root-legacy"]);

    let a_children = store
        .list_direct_tracked_children(root.id, "fld-a", "a")
        .unwrap();
    let a_ids: Vec<&str> = a_children.iter().map(|f| f.box_id.as_str()).collect();
    assert_eq!(a_ids, vec!["fil-a-legacy", "fil-a-1", "fld-a-sub"]);

    let prefix_sub = store
        .list_tracked_items_by_prefix(root.id, "a/sub")
        .unwrap();
    assert_eq!(prefix_sub.len(), 3);
}

#[test]
fn test_rejected_uploads_signature_matching_and_deselect_cleanup() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: "/tmp/box".to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-rej".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();

    let r1 = store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "sub/oversize.mp4".to_string(),
            item_type: ItemType::File,
            size: 300_000_000,
            mtime_ns: 1_700_000_000_000,
            reason: UploadRejectionReason::FileSizeLimitExceeded,
            message: "exceeds 250 MB cap".to_string(),
        })
        .unwrap();
    assert!(r1.matches_local(ItemType::File, 300_000_000, 1_700_000_000_000));
    assert!(!r1.matches_local(ItemType::File, 200_000_000, 1_700_000_000_000));
    assert!(!r1.matches_local(ItemType::File, 300_000_000, 1_700_000_000_001));

    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "keep/quota.iso".to_string(),
            item_type: ItemType::File,
            size: 50_000,
            mtime_ns: 999,
            reason: UploadRejectionReason::StorageQuotaExceeded,
            message: "quota full".to_string(),
        })
        .unwrap();

    assert_eq!(store.count_rejected_uploads().unwrap(), 2);
    let sub_only = store
        .list_rejected_uploads_by_prefix(root.id, "sub")
        .unwrap();
    assert_eq!(sub_only.len(), 1);
    assert_eq!(sub_only[0].rel_path, "sub/oversize.mp4");

    // deselect_subtree removes rejected_uploads under `sub` while keeping `keep/quota.iso`
    store.deselect_subtree(root.id, "sub").unwrap();
    assert!(store
        .get_rejected_upload(root.id, "sub/oversize.mp4")
        .unwrap()
        .is_none());
    assert_eq!(store.count_rejected_uploads().unwrap(), 1);

    // deselect_sync_root cascades remaining rejected_uploads and runs incremental_vacuum
    store.deselect_sync_root(root.id).unwrap();
    assert_eq!(store.count_rejected_uploads().unwrap(), 0);
}

#[test]
fn test_sync_mode_online_only_roundtrip_and_v1_schema_migration_preserves_children() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy_v1.sqlite");

    // Build a genuine v0.2.0 (schema_version=1) SQLite file with the two-variant CHECK constraint.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")
            .unwrap();
        conn.execute_batch(
                "
                PRAGMA journal_mode = WAL;
                PRAGMA foreign_keys = ON;
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
                INSERT INTO meta VALUES ('schema_version', '1', '2026-11-01T00:00:00Z');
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
                    sync_state         TEXT NOT NULL DEFAULT 'synced',
                    last_synced_at     TEXT,
                    updated_at         TEXT NOT NULL,
                    UNIQUE(sync_root_id, rel_path)
                );
                INSERT INTO sync_roots (box_folder_id, name, sync_mode, local_path, root_marker_uuid, enabled, created_at, updated_at)
                VALUES ('100', 'ActiveDocs', 'active_two_way', '/tmp/active', 'uuid-v1-100', 1, '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z');
                INSERT INTO tracked_items (box_id, sync_root_id, parent_box_id, item_type, rel_path, name, size, sync_state, updated_at)
                VALUES ('file-1', 1, '100', 'file', 'note.txt', 'note.txt', 42, 'synced', '2026-11-01T00:00:00Z');
                ",
            )
            .unwrap();
    }

    // Reopen with current StateStore::open -> migrates sync_roots CHECK constraint seamlessly.
    let store = StateStore::open(&db_path).unwrap();
    store.quick_check().unwrap();
    assert_eq!(
        store.get_meta("schema_version").unwrap().as_deref(),
        Some("3")
    );

    // Existing root and child tracked_item remain intact.
    let r1 = store.get_sync_root(1).unwrap().unwrap();
    assert_eq!(r1.box_folder_id, "100");
    assert_eq!(r1.sync_mode, SyncMode::ActiveTwoWay);
    assert_eq!(store.count_tracked_items_for_root(1).unwrap(), 1);

    // Switching existing v1 root to OnlineOnly and inserting a new OnlineOnly root both succeed!
    let switched = store
        .update_sync_root_mode(1, SyncMode::OnlineOnly)
        .unwrap();
    assert_eq!(switched.sync_mode, SyncMode::OnlineOnly);

    let r2 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "200".to_string(),
            name: "CloudMount".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: "/tmp/cloud".to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-v2-200".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    assert_eq!(r2.sync_mode, SyncMode::OnlineOnly);

    // Foreign key ON DELETE CASCADE on migrated sync_roots still works cleanly.
    store.deselect_sync_root(1).unwrap();
    assert_eq!(store.count_tracked_items().unwrap(), 0);
}

#[test]
fn test_hydration_settings_portable_default_and_custom_override_persistence() {
    let tmp = TempDir::new().unwrap();
    let paths_a = AppPaths::from_root(tmp.path().join("usb_a/OpenBoxSync.AppImage.home"));
    let store = StateStore::open_in_app_paths(&paths_a).unwrap();

    let defaults = store.load_hydration_settings(&paths_a).unwrap();
    assert_eq!(defaults.cache_dir, paths_a.default_hydration_cache_dir());
    assert_eq!(defaults.max_cache_bytes, DEFAULT_HYDRATION_MAX_CACHE_BYTES);
    assert_eq!(defaults.idle_evict_secs, DEFAULT_HYDRATION_IDLE_EVICT_SECS);
    assert_eq!(
        defaults.thumbnailer_guard_bytes,
        DEFAULT_THUMBNAILER_GUARD_BYTES
    );
    assert!(store.custom_hydration_cache_dir().unwrap().is_none());

    // Saving customized limits with default cache_dir omits `hydration_cache_dir` in meta so
    // relocating a portable `.AppImage.home` resolves `<new_state_root>/hydration-cache` automatically.
    let mut tuned = defaults.clone();
    tuned.max_cache_bytes = 512 * 1024 * 1024;
    tuned.idle_evict_secs = 60;
    store.save_hydration_settings(&paths_a, &tuned).unwrap();
    assert!(store.custom_hydration_cache_dir().unwrap().is_none());

    let paths_relocated = AppPaths::from_root(tmp.path().join("ssd_b/OpenBoxSync.AppImage.home"));
    let loaded_after_move = store.load_hydration_settings(&paths_relocated).unwrap();
    assert_eq!(
        loaded_after_move.cache_dir,
        paths_relocated.default_hydration_cache_dir()
    );
    assert_eq!(loaded_after_move.max_cache_bytes, 512 * 1024 * 1024);
    assert_eq!(loaded_after_move.idle_evict_secs, 60);

    // Explicit custom cache_dir outside state_root is persisted.
    let custom_dir = tmp.path().join("fast_nvme_cache");
    let mut custom = loaded_after_move;
    custom.cache_dir = custom_dir.clone();
    store
        .save_hydration_settings(&paths_relocated, &custom)
        .unwrap();
    assert_eq!(
        store.custom_hydration_cache_dir().unwrap(),
        Some(custom_dir.clone())
    );
    assert_eq!(
        store
            .load_hydration_settings(&paths_relocated)
            .unwrap()
            .cache_dir,
        custom_dir
    );
}

#[test]
fn test_pinned_items_and_dirty_staging_crud_subtree_inheritance_and_deselect_cleanup() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "500".to_string(),
            name: "Datasets".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: "/tmp/datasets".to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-online-500".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    // Pin a subfolder `papers/2026` and an individual file `README.md`.
    store
        .upsert_pinned_item(&NewPinnedItem {
            sync_root_id: root.id,
            box_id: "fld-2026".to_string(),
            item_type: ItemType::Folder,
            rel_path: "papers/2026".to_string(),
            pinned_path: None,
            expected_size: None,
            expected_sha1: None,
            expected_etag: None,
            hydrated: true,
        })
        .unwrap();
    store
        .upsert_pinned_item(&NewPinnedItem {
            sync_root_id: root.id,
            box_id: "file-readme".to_string(),
            item_type: ItemType::File,
            rel_path: "README.md".to_string(),
            pinned_path: Some("/tmp/cache/pinned/readme.pin".to_string()),
            expected_size: Some(128),
            expected_sha1: Some("abcd".to_string()),
            expected_etag: Some("1".to_string()),
            hydrated: true,
        })
        .unwrap();

    assert!(store
        .is_item_pinned(root.id, Some("file-readme"), "README.md")
        .unwrap());
    assert!(store
        .is_item_pinned(root.id, Some("unknown-child"), "papers/2026/deep/draft.pdf")
        .unwrap());
    assert!(!store
        .is_item_pinned(root.id, Some("unpinned-id"), "papers/2025/old.pdf")
        .unwrap());

    // Dirty staging lifecycle including interrupted `uploading` crash recovery.
    let dirty = store
        .upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id: root.id,
            rel_path: "papers/2026/edit.tex".to_string(),
            parent_box_id: "fld-2026".to_string(),
            box_file_id: Some("file-tex".to_string()),
            base_etag: Some("3".to_string()),
            base_sha1: None,
            content_modified_at: None,
            staging_path: "/tmp/cache/staging/edit.stg".to_string(),
            size: 2048,
            local_mtime_ns: 999_000,
            dirty_state: DirtyStagingState::Uploading,
            rejection_reason: None,
            last_error: None,
        })
        .unwrap();
    assert_eq!(dirty.dirty_state, DirtyStagingState::Uploading);
    assert_eq!(store.reset_interrupted_dirty_uploads().unwrap(), 1);
    assert_eq!(
        store
            .get_dirty_staging_by_id(dirty.id)
            .unwrap()
            .unwrap()
            .dirty_state,
        DirtyStagingState::PendingUpload
    );

    // deselect_subtree cleans pinned_items and dirty_staging_files under `papers` while keeping `README.md`.
    store.deselect_subtree(root.id, "papers").unwrap();
    assert_eq!(store.count_dirty_staging_files().unwrap(), 0);
    assert_eq!(store.count_pinned_items().unwrap(), 1);
    assert!(store
        .is_item_pinned(root.id, Some("file-readme"), "README.md")
        .unwrap());

    store.deselect_sync_root(root.id).unwrap();
    assert_eq!(store.count_pinned_items().unwrap(), 0);
}

#[test]
fn test_bounded_prefix_and_state_badge_queries_handle_sibling_prefixes_and_caps() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("badge_queries.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: "/mnt/data/Box".to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-badge".to_string(),
            expected_mount_point: Some("/mnt/data".to_string()),
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let now = format_utc(Utc::now());
    let mut batch = Vec::new();
    // Insert 300 synced items under `proj/` plus sibling prefixes `proj-other/`, `proj0/`, `proj_2/`.
    for i in 0..300usize {
        batch.push(TrackedItem {
            box_id: format!("f-proj-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: format!("proj/file_{i:03}.txt"),
            name: format!("file_{i:03}.txt"),
            size: 16,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(100),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    // Empty folder `only_dirs/sub` (folder row only, no file rows)
    batch.push(TrackedItem {
        box_id: "d-only".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::Folder,
        rel_path: "only_dirs/sub".to_string(),
        name: "sub".to_string(),
        size: 0,
        sha1: None,
        etag: Some("1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    });
    // Sibling prefixes with pending/error states must NOT bleed into `proj`.
    for (id, rel, st) in [
        ("f-sib-dash", "proj-other/a.txt", SyncState::PendingUpload),
        ("f-sib-zero", "proj0/b.txt", SyncState::Error),
        (
            "f-sib-under",
            "proj_2/c.txt",
            SyncState::ConflictPendingUser,
        ),
    ] {
        batch.push(TrackedItem {
            box_id: id.to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: rel.to_string(),
            name: rel.rsplit('/').next().unwrap().to_string(),
            size: 10,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(100),
            local_dev: None,
            local_ino: None,
            sync_state: st,
            last_synced_at: None,
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&batch).unwrap();

    // Bounded prefix query stops at cap (257) rather than loading all 300+ rows.
    assert_eq!(
        store
            .list_tracked_items_by_prefix_bounded(root.id, "", 257)
            .unwrap()
            .len(),
        257
    );
    assert_eq!(
        store
            .list_tracked_items_by_prefix_bounded(root.id, "proj", 257)
            .unwrap()
            .len(),
        257
    );
    assert_eq!(
        store
            .list_tracked_items_by_prefix_bounded(root.id, "proj0", 257)
            .unwrap()
            .len(),
        1
    );

    // State checks: root has both pending and error (from siblings), `proj` has neither!
    assert!(store
        .has_tracked_states_under_prefix(
            root.id,
            "",
            &[SyncState::PendingUpload, SyncState::PendingDownload]
        )
        .unwrap());
    assert!(store
        .has_tracked_states_under_prefix(
            root.id,
            "",
            &[SyncState::ConflictPendingUser, SyncState::Error]
        )
        .unwrap());
    assert!(!store
        .has_tracked_states_under_prefix(
            root.id,
            "proj",
            &[SyncState::PendingUpload, SyncState::PendingDownload]
        )
        .unwrap());
    assert!(!store
        .has_tracked_states_under_prefix(
            root.id,
            "proj",
            &[SyncState::ConflictPendingUser, SyncState::Error]
        )
        .unwrap());
    assert!(store
        .has_tracked_states_under_prefix(root.id, "proj-other", &[SyncState::PendingUpload])
        .unwrap());
    assert!(store
        .has_tracked_states_under_prefix(root.id, "proj0", &[SyncState::Error])
        .unwrap());
    assert!(store
        .has_tracked_states_under_prefix(root.id, "proj_2", &[SyncState::ConflictPendingUser])
        .unwrap());

    // File existence check distinguishes file subtrees from folder-only subtrees.
    assert!(store
        .has_tracked_file_under_prefix(root.id, "proj")
        .unwrap());
    assert!(!store
        .has_tracked_file_under_prefix(root.id, "only_dirs")
        .unwrap());
}

#[test]
fn test_pending_operations_priority_coalescing_preemption_and_crash_recovery() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("Box").display().to_string(),
            local_override_path: None,
            expected_device_id: None,
            expected_mount_point: None,
            root_marker_uuid: "uuid-ops".to_string(),
            enabled: true,
        })
        .unwrap();

    // 1. Coalescing merges queued rows with identical dedup_key.
    let op_bg1 = store
        .enqueue_or_coalesce_pending_operation(
            &NewPendingOperation {
                priority: OP_PRIORITY_INCREMENTAL_SYNC,
                op_kind: "local_watch_sync".to_string(),
                dedup_key: format!("local_watch:root={}", root.id),
                sync_root_id: Some(root.id),
                label: "Sync A".to_string(),
                payload_json: r#"{"dirs":["A"]}"#.to_string(),
            },
            |a, b| (format!("{a}+{b}"), "Merged".to_string()),
        )
        .unwrap();
    let op_bg1_merged = store
        .enqueue_or_coalesce_pending_operation(
            &NewPendingOperation {
                priority: OP_PRIORITY_INCREMENTAL_SYNC,
                op_kind: "local_watch_sync".to_string(),
                dedup_key: format!("local_watch:root={}", root.id),
                sync_root_id: Some(root.id),
                label: "Sync B".to_string(),
                payload_json: r#"{"dirs":["B"]}"#.to_string(),
            },
            |a, b| (format!("{a}+{b}"), "Merged A+B".to_string()),
        )
        .unwrap();
    assert_eq!(op_bg1.id, op_bg1_merged.id);
    assert_eq!(op_bg1_merged.label, "Merged A+B");
    assert_eq!(store.count_queued_pending_operations().unwrap(), 1);

    // 2. Claiming marks row running; new work with same dedup_key creates a SECOND queued row
    //    instead of mutating the currently running row.
    let now = Utc::now();
    let claimed = store
        .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
        .unwrap()
        .expect("should claim bg op");
    assert_eq!(claimed.id, op_bg1.id);
    assert_eq!(claimed.status, PendingOpStatus::Running);
    assert_eq!(claimed.attempts, 1);

    let op_bg2 = store
        .enqueue_or_coalesce_pending_operation(
            &NewPendingOperation {
                priority: OP_PRIORITY_INCREMENTAL_SYNC,
                op_kind: "local_watch_sync".to_string(),
                dedup_key: format!("local_watch:root={}", root.id),
                sync_root_id: Some(root.id),
                label: "Sync C".to_string(),
                payload_json: r#"{"dirs":["C"]}"#.to_string(),
            },
            |a, b| (format!("{a}+{b}"), "Merged".to_string()),
        )
        .unwrap();
    assert_ne!(op_bg2.id, claimed.id);

    // 3. Priority 1 interactive op beats Priority 2 even when enqueued later, and preempted
    //    Priority 2 resumes before newly queued Priority 2.
    let op_p1 = store
        .enqueue_pending_operation(&NewPendingOperation {
            priority: OP_PRIORITY_INTERACTIVE,
            op_kind: "deselect_subtree".to_string(),
            dedup_key: "ipc:deselect:1".to_string(),
            sync_root_id: Some(root.id),
            label: "Skip Archive".to_string(),
            payload_json: "{}".to_string(),
        })
        .unwrap();
    store.mark_pending_operation_preempted(claimed.id).unwrap();

    let next1 = store
        .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
        .unwrap()
        .unwrap();
    assert_eq!(next1.id, op_p1.id);
    store.complete_pending_operation(next1.id).unwrap();

    let next2 = store
        .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
        .unwrap()
        .unwrap();
    assert_eq!(
        next2.id, claimed.id,
        "preempted op must resume before newer queued op"
    );
    assert_eq!(next2.attempts, 1, "preemption must not burn retry attempts");

    // 4. Backoff requeue defers until `not_before`; startup crash recovery resets both
    //    interrupted running/preempted ops AND `uploading` dirty_staging_files rows.
    store
        .requeue_pending_operation_with_backoff(
            op_bg2.id,
            "network down",
            now + chrono::Duration::seconds(30),
        )
        .unwrap();
    assert!(store
        .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
        .unwrap()
        .is_none());

    let dirty = store
        .upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id: root.id,
            rel_path: "Notes/draft.txt".to_string(),
            parent_box_id: "0".to_string(),
            box_file_id: None,
            base_etag: None,
            base_sha1: None,
            content_modified_at: None,
            staging_path: tmp.path().join("stg.tmp").display().to_string(),
            size: 12,
            local_mtime_ns: 1,
            dirty_state: DirtyStagingState::Uploading,
            rejection_reason: None,
            last_error: None,
        })
        .unwrap();
    assert_eq!(dirty.dirty_state, DirtyStagingState::Uploading);

    assert_eq!(
        store
            .reset_interrupted_pending_operations_on_startup()
            .unwrap(),
        1
    );
    assert_eq!(store.reset_interrupted_dirty_uploads().unwrap(), 1);
    let recovered_dirty = store
        .get_dirty_staging_by_rel_path(root.id, "Notes/draft.txt")
        .unwrap()
        .unwrap();
    assert_eq!(
        recovered_dirty.dirty_state,
        DirtyStagingState::PendingUpload
    );

    // Complete all rows -> 0 rows remain (zero DB bloat).
    store.complete_pending_operation(claimed.id).unwrap();
    store.complete_pending_operation(op_bg2.id).unwrap();
    assert_eq!(store.count_queued_pending_operations().unwrap(), 0);
    assert!(store.list_pending_operations(10).unwrap().is_empty());
}

#[test]
fn test_relocate_tracked_folder_subtree_rewrites_unicode_descendants_exclusions_and_rejections() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("Box").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "u-reloc".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let now = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-he".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-parent".to_string()),
                item_type: ItemType::Folder,
                rel_path: "תיקייה/פרויקט".to_string(),
                name: "פרויקט".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: Some(1),
                local_ino: Some(10),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-sub".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-he".to_string()),
                item_type: ItemType::Folder,
                rel_path: "תיקייה/פרויקט/תת".to_string(),
                name: "תת".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-sub".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: Some(1),
                local_ino: Some(11),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "f-he".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-sub".to_string()),
                item_type: ItemType::File,
                rel_path: "תיקייה/פרויקט/תת/מסמך.pdf".to_string(),
                name: "מסמך.pdf".to_string(),
                size: 4096,
                sha1: Some("abcd".to_string()),
                etag: Some("e-file".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(99),
                local_dev: Some(1),
                local_ino: Some(12),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-sibling".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-parent".to_string()),
                item_type: ItemType::Folder,
                rel_path: "תיקייה/פרויקט_אחר".to_string(),
                name: "פרויקט_אחר".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-sib".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: Some(1),
                local_ino: Some(20),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();

    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "תיקייה/פרויקט/ארכיון")
        .unwrap();
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "תיקייה/פרויקט/תת/חסום.txt".to_string(),
            item_type: ItemType::File,
            size: 100,
            mtime_ns: 50,
            reason: UploadRejectionReason::FileSizeLimitExceeded,
            message: "too large".to_string(),
        })
        .unwrap();

    let rewritten = store
        .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
            sync_root_id: root.id,
            folder_box_id: "fld-he",
            new_parent_box_id: "fld-dest",
            new_name: "פרויקט_2026",
            from_rel_path: "תיקייה/פרויקט",
            to_rel_path: "ארכיון_חדש/פרויקט_2026",
            etag: Some("e2"),
            remote_modified_at: Some("2026-12-03T12:00:00Z"),
            local_mtime_ns: Some(12345),
            local_dev: Some(2),
            local_ino: Some(99),
            new_remote_name: None,
        })
        .unwrap();
    assert_eq!(rewritten, 3);

    let moved_fld = store.get_tracked_item_by_box_id("fld-he").unwrap().unwrap();
    assert_eq!(moved_fld.rel_path, "ארכיון_חדש/פרויקט_2026");
    assert_eq!(moved_fld.name, "פרויקט_2026");
    assert_eq!(moved_fld.parent_box_id.as_deref(), Some("fld-dest"));
    assert_eq!(moved_fld.etag.as_deref(), Some("e2"));
    assert_eq!(moved_fld.local_dev, Some(2));
    assert_eq!(moved_fld.local_ino, Some(99));

    let moved_sub = store
        .get_tracked_item_by_box_id("fld-sub")
        .unwrap()
        .unwrap();
    assert_eq!(moved_sub.rel_path, "ארכיון_חדש/פרויקט_2026/תת");
    let moved_file = store.get_tracked_item_by_box_id("f-he").unwrap().unwrap();
    assert_eq!(moved_file.rel_path, "ארכיון_חדש/פרויקט_2026/תת/מסמך.pdf");

    // Prefix-adjacent sibling `תיקייה/פרויקט_אחר` must remain completely untouched.
    let sibling = store
        .get_tracked_item_by_box_id("fld-sibling")
        .unwrap()
        .unwrap();
    assert_eq!(sibling.rel_path, "תיקייה/פרויקט_אחר");

    let rules = store.list_exclusion_rules(root.id).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].pattern, "ארכיון_חדש/פרויקט_2026/ארכיון");

    let rejections = store.list_rejected_uploads_for_root(root.id).unwrap();
    assert_eq!(rejections.len(), 1);
    assert_eq!(rejections[0].rel_path, "ארכיון_חדש/פרויקט_2026/תת/חסום.txt");

    // Self-nested move (`X` -> `X/פנימי`, e.g. `mkdir Temp && mv X Temp/פנימי && mv Temp X`)
    // must NOT double-rewrite `fld-he` itself!
    store
        .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
            sync_root_id: root.id,
            folder_box_id: "fld-he",
            new_parent_box_id: "fld-wrap",
            new_name: "פנימי",
            from_rel_path: "ארכיון_חדש/פרויקט_2026",
            to_rel_path: "ארכיון_חדש/פרויקט_2026/פנימי",
            etag: Some("e3"),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            new_remote_name: None,
        })
        .unwrap();
    let nested_fld = store.get_tracked_item_by_box_id("fld-he").unwrap().unwrap();
    assert_eq!(nested_fld.rel_path, "ארכיון_חדש/פרויקט_2026/פנימי");
    let nested_file = store.get_tracked_item_by_box_id("f-he").unwrap().unwrap();
    assert_eq!(
        nested_file.rel_path,
        "ארכיון_חדש/פרויקט_2026/פנימי/תת/מסמך.pdf"
    );
}

#[test]
fn test_tracked_root_counts_triggers_and_disk_badge_batch_snapshot() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("counts_and_batch.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("Box").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "u-cnt".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 0);

    let now = Utc::now();
    let now_s = format_utc(now);
    let items = vec![
        TrackedItem {
            box_id: "fld-a".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Alpha_100%".to_string(),
            name: "Alpha_100%".to_string(),
            size: 0,
            sha1: None,
            etag: Some("e1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "f-a1".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-a".to_string()),
            item_type: ItemType::File,
            rel_path: "Alpha_100%/doc.txt".to_string(),
            name: "doc.txt".to_string(),
            size: 128,
            sha1: Some("aaaa".to_string()),
            etag: Some("e2".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(42),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "f-b1".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: "Alpha_100X/other.txt".to_string(),
            name: "other.txt".to_string(),
            size: 256,
            sha1: Some("bbbb".to_string()),
            etag: Some("e3".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(99),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::PendingUpload,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        },
    ];
    store.bulk_upsert_tracked_items(&items).unwrap();
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 3);

    // Updating an existing row via ON CONFLICT DO UPDATE must NOT double-increment item_count.
    store.upsert_tracked_item(&items[1]).unwrap();
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 3);

    let snap = store
        .load_disk_root_badge_batch(
            root.id,
            &[
                "Alpha_100%".to_string(),
                "Alpha_100%/doc.txt".to_string(),
                "missing.txt".to_string(),
            ],
            &["Alpha_100%".to_string()],
            &["Alpha_100%".to_string()],
            256,
            now,
        )
        .unwrap();
    assert_eq!(snap.exact_tracked.len(), 2);
    assert_eq!(snap.non_synced_items.len(), 1);
    assert_eq!(snap.non_synced_items[0].0, "Alpha_100X/other.txt");
    assert_eq!(snap.has_file_under.get("Alpha_100%"), Some(&true));
    assert_eq!(
        snap.small_subtrees
            .get("Alpha_100%")
            .and_then(|o| o.as_ref())
            .map(Vec::len),
        Some(2)
    );

    // Deselecting `Alpha_100%` must NOT delete sibling `Alpha_100X/other.txt` and must decrement count to 1.
    let rep = store.deselect_subtree(root.id, "Alpha_100%").unwrap();
    assert_eq!(rep.deleted_items, 2);
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 1);

    store.delete_tracked_item("f-b1").unwrap();
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 0);
}

#[test]
fn test_global_ignores_presets_non_destructive_untrack_and_noisy_folder_advisor() {
    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(sync_dir.join("Project/__pycache__")).unwrap();
    fs::create_dir_all(sync_dir.join("KeepLogs")).unwrap();
    fs::write(sync_dir.join("Project/__pycache__/mod.pyc"), b"pyc-bytes").unwrap();
    fs::write(sync_dir.join("KeepLogs/.boxignore"), "!important.log\n").unwrap();
    fs::write(sync_dir.join("KeepLogs/important.log"), b"must-stay").unwrap();
    fs::write(sync_dir.join("KeepLogs/debug.log"), b"drop-tracking").unwrap();

    let store = StateStore::open(&tmp.path().join("ignore.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: sync_dir.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "u-ig".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let now_s = format_utc(Utc::now());
    let mk_item = |id: &str, it: ItemType, rel: &str, size: i64| TrackedItem {
        box_id: id.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: it,
        rel_path: rel.to_string(),
        name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
        size,
        sha1: None,
        etag: Some("1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(1),
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now_s.clone()),
        updated_at: now_s.clone(),
        remote_name: None,
    };

    store
        .bulk_upsert_tracked_items(&[
            mk_item("d-proj", ItemType::Folder, "Project", 0),
            mk_item("d-pyc", ItemType::Folder, "Project/__pycache__", 0),
            mk_item("f-pyc", ItemType::File, "Project/__pycache__/mod.pyc", 4096),
            mk_item("d-logs", ItemType::Folder, "KeepLogs", 0),
            mk_item("f-bi", ItemType::File, "KeepLogs/.boxignore", 15),
            mk_item("f-imp", ItemType::File, "KeepLogs/important.log", 128),
            mk_item("f-dbg", ItemType::File, "KeepLogs/debug.log", 2048),
            mk_item("d-heavy", ItemType::Folder, "Datasets", 0),
            mk_item(
                "f-heavy",
                ItemType::File,
                "Datasets/big.tar",
                80 * 1024 * 1024,
            ),
        ])
        .unwrap();

    // Advisor detects both `Project/__pycache__` (known cache folder) and `Datasets` (>= 50 MiB).
    let noisy = store.analyze_noisy_folders(Some(root.id), 10).unwrap();
    assert!(noisy.iter().any(|c| c.rel_path == "Project/__pycache__"
        && c.kind == NoisyFolderKind::BuildOrCacheClutter
        && c.suggested_global_pattern.as_deref() == Some("__pycache__/")));
    assert!(noisy.iter().any(|c| c.rel_path == "Datasets"
        && c.kind == NoisyFolderKind::LargeDiskFootprint
        && c.can_make_online_only));

    // Enable Python preset + global `*.log` rule -> untracks `__pycache__`, `mod.pyc`, and
    // `KeepLogs/debug.log`, while preserving `KeepLogs/important.log` (via subdirectory `.boxignore`
    // `!important.log`) AND keeping all local files on disk untouched!
    store
        .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, true)
        .unwrap();
    let added = store.add_global_ignore_rule("*.log").unwrap();
    assert_eq!(added.pattern, "*.log");

    let rep = store
        .untrack_ignored_items_for_root(root.id, &sync_dir, &[])
        .unwrap();
    assert_eq!(rep.untracked_folders, 1); // Project/__pycache__
    assert_eq!(rep.untracked_files, 2); // mod.pyc + debug.log
    assert_eq!(rep.untracked_bytes, 4096 + 2048);

    // Local files were NOT deleted from disk!
    assert!(sync_dir.join("Project/__pycache__/mod.pyc").exists());
    assert!(sync_dir.join("KeepLogs/debug.log").exists());

    // `KeepLogs/important.log` stayed tracked!
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "KeepLogs/important.log")
        .unwrap()
        .is_some());
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "KeepLogs/debug.log")
        .unwrap()
        .is_none());
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "Project/__pycache__/mod.pyc")
        .unwrap()
        .is_none());
}

#[test]
fn test_app_config_snapshot_round_trip_and_zero_secret_export() {
    use crate::ipc::NotificationMode;

    let tmp = TempDir::new().unwrap();
    let src_paths = AppPaths::from_root(tmp.path().join("src.home"));
    let dst_paths = AppPaths::from_root(tmp.path().join("dst.home"));
    let src_store = StateStore::open_in_app_paths(&src_paths).unwrap();
    let dst_store = StateStore::open_in_app_paths(&dst_paths).unwrap();

    src_store.set_machine_id("secret-machine-guid-123").unwrap();
    src_store
        .set_meta("oauth_client_secret", "top-secret-token-xyz")
        .unwrap();
    src_store.set_autostart_enabled_meta(true).unwrap();
    src_store.set_desktop_shortcut_enabled_meta(true).unwrap();
    src_store
        .set_file_manager_badges_enabled_meta(true)
        .unwrap();
    src_store.set_pin_tray_icon_meta(true).unwrap();
    src_store
        .set_notification_mode_meta(NotificationMode::QuietTrayOnly)
        .unwrap();
    src_store.set_systemd_service_enabled_meta(true).unwrap();
    src_store
        .set_transfer_runtime_settings(&TransferRuntimeSettings {
            max_upload_kbps: 2048,
            max_download_kbps: 4096,
            low_freq_scan_interval_secs: 7200,
            pacing: Default::default(),
        })
        .unwrap();
    src_store
        .save_hydration_settings(
            &src_paths,
            &HydrationSettings {
                cache_dir: tmp.path().join("custom-hyd-cache"),
                max_cache_bytes: 8 * 1024 * 1024 * 1024,
                idle_evict_secs: 600,
                thumbnailer_guard_bytes: 16 * 1024 * 1024,
            },
        )
        .unwrap();
    src_store
        .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, true)
        .unwrap();
    src_store.add_global_ignore_rule("*.bak").unwrap();

    let root = src_store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "555".to_string(),
            name: "Archive".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: "/srv/archive".to_string(),
            local_override_path: None,
            root_marker_uuid: "secret-root-marker-uuid".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    src_store
        .set_root_scan_priority(root.id, RootScanPriority::High)
        .unwrap();
    src_store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::KeepOnBox)
        .unwrap();
    src_store
        .add_exclusion_rule(root.id, ExclusionRuleType::Glob, "scratch/**")
        .unwrap();

    let snap = src_store.export_config_snapshot(&src_paths).unwrap();
    assert_eq!(snap.snapshot_version, APP_CONFIG_SNAPSHOT_VERSION);
    let json = serde_json::to_string(&snap).unwrap();
    assert!(
        !json.contains("secret-machine-guid-123")
            && !json.contains("top-secret-token-xyz")
            && !json.contains("secret-root-marker-uuid"),
        "AppConfigSnapshot JSON must never export secrets or machine markers: {json}"
    );
    assert_eq!(snap.roots.len(), 1);
    assert_eq!(snap.roots[0].scan_priority, RootScanPriority::High);
    assert_eq!(
        snap.roots[0].backup_delete_policy,
        BackupDeletePolicy::KeepOnBox
    );
    assert_eq!(snap.roots[0].exclusion_rules.len(), 1);

    dst_store
        .apply_runtime_preferences_from_snapshot(&dst_paths, &snap)
        .unwrap();
    let reexported = dst_store.export_config_snapshot(&dst_paths).unwrap();
    assert!(reexported.autostart_enabled);
    assert!(reexported.desktop_shortcut_enabled);
    assert!(reexported.file_manager_badges_enabled);
    assert!(reexported.pin_tray_icon);
    assert_eq!(
        reexported.notification_mode,
        NotificationMode::QuietTrayOnly
    );
    assert_eq!(reexported.transfer_settings.max_upload_kbps, 2048);
    assert_eq!(reexported.transfer_settings.max_download_kbps, 4096);
    assert_eq!(
        reexported.transfer_settings.low_freq_scan_interval_secs,
        7200
    );
    assert_eq!(reexported.hydration.max_cache_bytes, 8 * 1024 * 1024 * 1024);
    assert_eq!(reexported.hydration.idle_evict_secs, 600);
    assert_eq!(
        reexported.enabled_ignore_presets,
        vec![IgnorePresetId::PythonMlCaches]
    );
    assert_eq!(reexported.global_ignore_patterns, vec!["*.bak".to_string()]);
}

#[test]
fn test_dedicated_readonly_wal_readers_never_block_behind_active_writer_and_hint_is_linearizable() {
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("wal_readers.sqlite")).unwrap());
    assert_eq!(store.read_pool_size(), SQLITE_READ_POOL_SIZE);

    // Confirm reader connections enforce `PRAGMA query_only = ON`.
    {
        let rconn = store.lock_read_conn();
        let query_only: i64 = rconn
            .query_row("PRAGMA query_only;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(query_only, 1);
    }

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("Box").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-wal-ro".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let now_s = format_utc(Utc::now());
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "f-initial".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: "initial.txt".to_string(),
            name: "initial.txt".to_string(),
            size: 100,
            sha1: Some("a".repeat(40)),
            etag: Some("1".to_string()),
            remote_modified_at: Some(now_s.clone()),
            local_mtime_ns: Some(1_000),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        })
        .unwrap();

    // Hold an active write transaction (`BEGIN IMMEDIATE`) on the primary writer connection for
    // 250ms while a second thread executes interactive UI/badge/advisor reads concurrently.
    let writer_locked = Arc::new(Barrier::new(2));
    let reader_done = Arc::new(Barrier::new(2));

    let store_w = Arc::clone(&store);
    let wl_w = Arc::clone(&writer_locked);
    let rd_w = Arc::clone(&reader_done);
    let writer_thread = std::thread::spawn(move || {
        let conn = store_w.lock_conn();
        conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        conn.execute(
            "INSERT INTO meta (key, value, updated_at) VALUES ('in_flight_write', 'yes', '2026-12-14T00:00:00Z');",
            [],
        )
        .unwrap();
        wl_w.wait();
        // Keep holding the writer lock until the reader thread proves it finished without waiting!
        rd_w.wait();
        conn.execute_batch("COMMIT;").unwrap();
    });

    writer_locked.wait();
    let t0 = Instant::now();
    assert_eq!(store.list_sync_roots().unwrap().len(), 1);
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 1);
    let batch = store
        .load_disk_root_badge_batch(
            root.id,
            &["initial.txt".to_string()],
            &[],
            &[],
            32,
            Utc::now(),
        )
        .unwrap();
    assert!(batch.exact_tracked.contains_key("initial.txt"));
    let _ = store.analyze_noisy_folders(Some(root.id), 10).unwrap();
    let _ = store.load_global_ignore_config().unwrap();
    let _ = store.recent_activity(20).unwrap();
    // Uncommitted writer row must not leak into WAL reader snapshot before COMMIT.
    assert_eq!(store.get_meta("in_flight_write").unwrap(), None);
    let read_elapsed = t0.elapsed();
    reader_done.wait();
    writer_thread.join().unwrap();

    assert!(
        read_elapsed < Duration::from_millis(200),
        "WAL read-only queries should complete immediately while writer holds BEGIN IMMEDIATE (took {:?})",
        read_elapsed
    );

    // Immediately after COMMIT, WAL readers see the new value with zero stale cache lag.
    assert_eq!(
        store.get_meta("in_flight_write").unwrap().as_deref(),
        Some("yes")
    );

    // Verify `AtomicTableNonEmptyHint` never clears `may_have` while a writer guard is active.
    let hint = AtomicTableNonEmptyHint::new(true);
    let guard = hint.begin_write_guard();
    let tok_during_write = hint.begin_read();
    hint.clear_if_unchanged(tok_during_write);
    assert!(
        hint.may_have(),
        "reader must not clear hint while writer guard is active"
    );
    drop(guard);
    // Reader snapshot taken before a new write also fails CAS if a writer starts before clear.
    let tok_before_write = hint.begin_read();
    let guard2 = hint.begin_write_guard();
    drop(guard2);
    hint.clear_if_unchanged(tok_before_write);
    assert!(
        hint.may_have(),
        "stale reader snapshot must not clear hint after subsequent write"
    );
    // Clean uncontended empty read clears the hint cleanly.
    let tok_clean = hint.begin_read();
    hint.clear_if_unchanged(tok_clean);
    assert!(!hint.may_have());
}

#[test]
fn test_smart_backup_delete_policy_parsing_scaling_and_meta_prefix_queries() {
    assert_eq!(
        BackupDeletePolicy::parse("smart"),
        Some(BackupDeletePolicy::smart_default())
    );
    assert_eq!(
        BackupDeletePolicy::parse("auto"),
        Some(BackupDeletePolicy::smart_default())
    );
    assert_eq!(
        BackupDeletePolicy::parse("5%"),
        Some(BackupDeletePolicy::MirrorWithSmartGuard {
            max_files: DEFAULT_SMART_DELETE_MAX_FILES,
            max_percent: 5,
        })
    );
    assert_eq!(
        BackupDeletePolicy::parse("percent:10"),
        Some(BackupDeletePolicy::MirrorWithSmartGuard {
            max_files: DEFAULT_SMART_DELETE_MAX_FILES,
            max_percent: 10,
        })
    );
    assert_eq!(
        BackupDeletePolicy::parse("smart:5000:5%"),
        Some(BackupDeletePolicy::MirrorWithSmartGuard {
            max_files: 5000,
            max_percent: 5,
        })
    );
    assert_eq!(
        BackupDeletePolicy::parse("smart:10%:1500"),
        Some(BackupDeletePolicy::MirrorWithSmartGuard {
            max_files: 1500,
            max_percent: 10,
        })
    );
    assert_eq!(BackupDeletePolicy::parse("0%"), None);
    assert_eq!(BackupDeletePolicy::parse("51%"), None);
    assert_eq!(BackupDeletePolicy::parse("smart:0:5%"), None);

    let smart = BackupDeletePolicy::smart_default();
    assert_eq!(smart.effective_delete_limit(50, 0), Some(50));
    assert_eq!(smart.effective_delete_limit(50, 500), Some(50));
    assert_eq!(smart.effective_delete_limit(50, 2_500), Some(125));
    assert_eq!(smart.effective_delete_limit(50, 42_341), Some(2_000));
    assert_eq!(smart.effective_delete_limit(50, 225_477), Some(2_000));

    let tight = BackupDeletePolicy::MirrorWithSmartGuard {
        max_files: 25,
        max_percent: 10,
    };
    assert_eq!(tight.effective_delete_limit(50, 10_000), Some(25));
    assert_eq!(
        BackupDeletePolicy::KeepOnBox.effective_delete_limit(50, 10_000),
        None
    );
    for raw in [
        "unlimited",
        "no-limit",
        "no_limit",
        "mirror-unlimited",
        "mirror_unlimited",
        "UNLIMITED",
    ] {
        assert_eq!(
            BackupDeletePolicy::parse(raw),
            Some(BackupDeletePolicy::MirrorUnlimited),
            "expected `{raw}` to parse as MirrorUnlimited"
        );
    }
    assert_eq!(
        BackupDeletePolicy::MirrorUnlimited.effective_delete_limit(50, 10_000),
        Some(usize::MAX)
    );
    assert_eq!(
        BackupDeletePolicy::MirrorUnlimited.as_meta_string(),
        "unlimited"
    );
    assert_eq!(
        BackupDeletePolicy::MirrorUnlimited.short_label(),
        "mirror (unlimited)"
    );

    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-smart".to_string(),
            name: "home".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("home").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-smart".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let custom_smart = BackupDeletePolicy::MirrorWithSmartGuard {
        max_files: 3_000,
        max_percent: 5,
    };
    store
        .set_root_backup_delete_policy(root.id, custom_smart)
        .unwrap();
    assert_eq!(
        store.get_root_backup_delete_policy(root.id).unwrap(),
        custom_smart
    );
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();
    assert_eq!(
        store.get_root_backup_delete_policy(root.id).unwrap(),
        BackupDeletePolicy::MirrorUnlimited
    );
    let snap_paths = AppPaths::from_root(tmp.path().join("state"));
    let snap = store.export_config_snapshot(&snap_paths).unwrap();
    assert_eq!(
        snap.roots[0].backup_delete_policy,
        BackupDeletePolicy::MirrorUnlimited
    );
    let json = serde_json::to_string(&snap).unwrap();
    let decoded: AppConfigSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(
        decoded.roots[0].backup_delete_policy,
        BackupDeletePolicy::MirrorUnlimited
    );

    store.set_meta("cb_test:1", "one").unwrap();
    store.set_meta("cb_test:2", "two").unwrap();
    store.set_meta("other_key", "keep").unwrap();
    let listed = store.list_meta_by_prefix("cb_test:").unwrap();
    assert_eq!(
        listed,
        vec![
            ("cb_test:1".to_string(), "one".to_string()),
            ("cb_test:2".to_string(), "two".to_string()),
        ]
    );
    assert_eq!(store.delete_meta_by_prefix("cb_test:").unwrap(), 2);
    assert!(store.list_meta_by_prefix("cb_test:").unwrap().is_empty());
    assert_eq!(
        store.get_meta("other_key").unwrap().as_deref(),
        Some("keep")
    );
}

#[test]
fn test_sanitize_legacy_html_rejected_uploads_waf_non_retryable_noop_queue_and_noop_incidents() {
    use crate::alerts::{AlertIncidentKind, AlertIncidentUpdate, ALERT_SNOOZE_UNTIL_CHANGED};
    use crate::box_api::BOX_EDGE_WAF_BLOCKED_MESSAGE;

    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open_in_memory().unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-1".to_string(),
            name: "data0".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("data0").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-1".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    // 1. Legacy pre-v0.6.3 raw-HTML 403 WAF message vs genuine read-only folder 403.
    let legacy_waf = store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "vendor/licenseok/main.go".to_string(),
            item_type: ItemType::File,
            size: 1234,
            mtime_ns: 999,
            reason: UploadRejectionReason::Forbidden,
            message: "Box folder is read-only: <!doctype html><html><title>403</title>403 Forbidden</html>".to_string(),
        })
        .unwrap();
    let real_ro = store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "shared/read_only.txt".to_string(),
            item_type: ItemType::File,
            size: 42,
            mtime_ns: 888,
            reason: UploadRejectionReason::Forbidden,
            message: "Box folder is read-only (access_denied_insufficient_permissions)".to_string(),
        })
        .unwrap();

    assert_eq!(store.sanitize_legacy_html_rejected_uploads().unwrap(), 1);
    assert_eq!(store.sanitize_legacy_html_rejected_uploads().unwrap(), 0);

    let sanitized_waf = store
        .get_rejected_upload(root.id, "vendor/licenseok/main.go")
        .unwrap()
        .unwrap();
    assert_eq!(sanitized_waf.message, BOX_EDGE_WAF_BLOCKED_MESSAGE);
    assert_eq!(sanitized_waf.signature, legacy_waf.signature);
    assert!(sanitized_waf.is_box_waf_block());
    assert!(sanitized_waf.is_non_retryable_permanent_skip());
    assert_eq!(sanitized_waf.display_short_label(), "403 Security Filter");

    let untouched_ro = store
        .get_rejected_upload(root.id, "shared/read_only.txt")
        .unwrap()
        .unwrap();
    assert_eq!(untouched_ro.message, real_ro.message);
    assert!(!untouched_ro.is_box_waf_block());
    assert!(!untouched_ro.is_non_retryable_permanent_skip());
    assert_eq!(untouched_ro.display_short_label(), "403 Read-Only");

    // Activity history classifies WAF block as non-retryable Skipped and keeps real 403 retryable.
    let hist = store
        .query_activity_history(ActivityHistoryFilter::All, None, 50)
        .unwrap();
    let waf_item = hist
        .items
        .iter()
        .find(|i| i.rel_path.as_deref() == Some("vendor/licenseok/main.go"))
        .unwrap();
    assert_eq!(waf_item.filter_bucket, ActivityHistoryFilter::Skipped);
    assert!(!waf_item.retryable);
    assert!(waf_item.message.starts_with("[403 Security Filter] "));
    let ro_item = hist
        .items
        .iter()
        .find(|i| i.rel_path.as_deref() == Some("shared/read_only.txt"))
        .unwrap();
    assert_eq!(ro_item.filter_bucket, ActivityHistoryFilter::Errors);
    assert!(ro_item.retryable);
    assert_eq!(hist.retryable_targets.len(), 1);
    assert_eq!(hist.retryable_targets[0].rel_path, "shared/read_only.txt");

    // 2. Identical pending operation coalesce skips no-op SQLite UPDATE (preserving `updated_at`).
    let op_spec = NewPendingOperation {
        priority: 5,
        op_kind: "low_freq_scan".to_string(),
        dedup_key: format!("low_freq_scan:root={}", root.id),
        sync_root_id: Some(root.id),
        label: "Scheduled local scan of 'data0'".to_string(),
        payload_json: format!(r#"{{"type":"LowFreqScan","root_id":{}}}"#, root.id),
    };
    let first = store
        .enqueue_or_coalesce_pending_operation(&op_spec, |_old, new_p| {
            (new_p.to_string(), op_spec.label.clone())
        })
        .unwrap();
    // Backdate `updated_at` to a sentinel timestamp so any spurious `UPDATE` is immediately caught.
    {
        let conn = store.lock_conn();
        conn.execute(
            "UPDATE pending_operations SET updated_at = '2026-01-01T00:00:00Z' WHERE id = ?1;",
            [first.id],
        )
        .unwrap();
    }
    let second = store
        .enqueue_or_coalesce_pending_operation(&op_spec, |_old, new_p| {
            (new_p.to_string(), op_spec.label.clone())
        })
        .unwrap();
    assert_eq!(second.id, first.id);
    assert_eq!(
        second.updated_at, "2026-01-01T00:00:00Z",
        "no-op queue coalesce must not UPDATE pending_operations when row is identical"
    );

    // 3. No-op `upsert_open_alert_incident` preserves `occurrence_count`, `last_seen_at`, and
    //    `updated_at` when open/acknowledged incident is unchanged, and still wakes on real change.
    let t0 = chrono::DateTime::parse_from_rfc3339("2026-12-20T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let t1 = t0 + chrono::Duration::minutes(15);
    let t2 = t0 + chrono::Duration::minutes(30);
    let key = AlertIncidentKind::RejectedUploads.root_key(root.id);
    let update_same = AlertIncidentUpdate::new(
        key.clone(),
        AlertIncidentKind::RejectedUploads,
        Some(root.id),
        "1 file(s) rejected by Box in 'data0'",
        "Examples: [403 Security Filter] vendor/licenseok/main.go",
    )
    .with_fingerprint("fp-v1");

    let inc0 = store.upsert_open_alert_incident(&update_same, t0).unwrap();
    assert_eq!(inc0.occurrence_count, 1);
    store
        .acknowledge_alert_incident_until_changed(&key, t0)
        .unwrap();

    let inc1 = store.upsert_open_alert_incident(&update_same, t1).unwrap();
    assert_eq!(
        inc1.occurrence_count, 1,
        "unchanged open/acknowledged incident must not bump occurrence_count"
    );
    assert_eq!(
        inc1.last_seen_at, inc0.last_seen_at,
        "unchanged open/acknowledged incident must not bump last_seen_at"
    );
    assert_eq!(
        inc1.snoozed_until.as_deref(),
        Some(ALERT_SNOOZE_UNTIL_CHANGED)
    );

    let update_changed = AlertIncidentUpdate::new(
        key.clone(),
        AlertIncidentKind::RejectedUploads,
        Some(root.id),
        "2 file(s) rejected by Box in 'data0'",
        "Examples: [403 Security Filter] vendor/licenseok/main.go; [Invalid Box Name] bad/name",
    )
    .with_fingerprint("fp-v2");
    let inc2 = store
        .upsert_open_alert_incident(&update_changed, t2)
        .unwrap();
    assert_eq!(inc2.occurrence_count, 2);
    assert_eq!(inc2.last_seen_at, format_utc(t2));
    assert!(inc2.snoozed_until.is_none());
}

#[test]
fn test_alert_no_auto_quiet_legacy_migration_and_reopen_cooldown() {
    use crate::alerts::{AlertIncidentKind, AlertIncidentUpdate, ALERT_SNOOZE_UNTIL_CHANGED};

    let store = StateStore::open_in_memory().unwrap();
    let t0 = chrono::DateTime::parse_from_rfc3339("2026-12-20T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    // 1. Delivering an alert NEVER auto-snoozes; reminders repeat daily until resolved or acked.
    let rej_key = AlertIncidentKind::RejectedUploads.root_key(1);
    let rej_upd = AlertIncidentUpdate::new(
        rej_key.clone(),
        AlertIncidentKind::RejectedUploads,
        None,
        "2 file(s) rejected by Box in 'data0'",
        "Examples: [Case Collision] a; b",
    )
    .with_fingerprint("fp-rej-1");
    let opened = store.upsert_open_alert_incident(&rej_upd, t0).unwrap();
    assert!(!opened.auto_quiet_after_initial);
    store
        .mark_alert_incidents_delivered(
            std::slice::from_ref(&rej_key),
            t0 + chrono::Duration::hours(24),
            t0 + chrono::Duration::minutes(2),
        )
        .unwrap();
    let after_deliv = store.list_open_alert_incidents().unwrap();
    assert_eq!(after_deliv.len(), 1);
    assert_eq!(after_deliv[0].snoozed_until, None);
    assert!(!after_deliv[0].auto_quiet_after_initial);

    // 2. Startup migration clears legacy `auto_quiet_after_initial = 1` + `'until_changed'` rows
    //    while preserving manual user `--until-changed` acks (`auto_quiet_after_initial = 0`) and
    //    timed snoozes.
    let manual_key = AlertIncidentKind::RejectedUploads.root_key(2);
    let timed_key = AlertIncidentKind::RejectedUploads.root_key(3);
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                manual_key.clone(),
                AlertIncidentKind::RejectedUploads,
                None,
                "manual ack",
                "details",
            ),
            t0,
        )
        .unwrap();
    store
        .acknowledge_alert_incident_until_changed(&manual_key, t0)
        .unwrap();
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                timed_key.clone(),
                AlertIncidentKind::RejectedUploads,
                None,
                "timed snooze on legacy row",
                "details",
            ),
            t0,
        )
        .unwrap();
    let timed_until = format_utc(t0 + chrono::Duration::days(7));
    {
        let conn = store.lock_conn();
        conn.execute(
            "UPDATE alert_incidents
             SET auto_quiet_after_initial = 1, snoozed_until = ?2
             WHERE incident_key = ?1;",
            params![rej_key, ALERT_SNOOZE_UNTIL_CHANGED],
        )
        .unwrap();
        conn.execute(
            "UPDATE alert_incidents
             SET auto_quiet_after_initial = 1, snoozed_until = ?2
             WHERE incident_key = ?1;",
            params![timed_key, timed_until],
        )
        .unwrap();
    }

    let t_mig = t0 + chrono::Duration::hours(1);
    let cleared = store.clear_legacy_auto_quiet_incidents(t_mig).unwrap();
    assert_eq!(cleared, 2);
    assert_eq!(store.clear_legacy_auto_quiet_incidents(t_mig).unwrap(), 0);

    let open_after = store.list_open_alert_incidents().unwrap();
    let migrated = open_after
        .iter()
        .find(|i| i.incident_key == rej_key)
        .unwrap();
    assert!(!migrated.auto_quiet_after_initial);
    assert_eq!(migrated.snoozed_until, None);
    assert_eq!(
        migrated.next_notify_at.as_deref(),
        Some(format_utc(t_mig + chrono::Duration::seconds(60)).as_str())
    );
    let manual = open_after
        .iter()
        .find(|i| i.incident_key == manual_key)
        .unwrap();
    assert_eq!(
        manual.snoozed_until.as_deref(),
        Some(ALERT_SNOOZE_UNTIL_CHANGED)
    );
    let timed = open_after
        .iter()
        .find(|i| i.incident_key == timed_key)
        .unwrap();
    assert!(!timed.auto_quiet_after_initial);
    assert_eq!(timed.snoozed_until.as_deref(), Some(timed_until.as_str()));

    // 3. Anti-flapping 24h reopen cooldown: resolving and quickly reopening the same semantic
    //    incident preserves `first_opened_at`, `initial_notified_at`, and `last_notified_at`,
    //    increments `occurrence_count`, and holds `next_notify_at` until `last_notified + 24h`.
    let flap_key = AlertIncidentKind::DaemonError.global_key();
    let flap_upd = AlertIncidentUpdate::new(
        flap_key.clone(),
        AlertIncidentKind::DaemonError,
        None,
        "OpenBoxSync encountered an error state",
        "network reset during upload",
    )
    .with_fingerprint("fp-flap-net");
    let first_open = store.upsert_open_alert_incident(&flap_upd, t0).unwrap();
    let t_sent = t0 + chrono::Duration::seconds(15);
    store
        .mark_alert_incidents_delivered(
            std::slice::from_ref(&flap_key),
            t_sent + chrono::Duration::hours(24),
            t_sent,
        )
        .unwrap();
    assert!(store
        .resolve_alert_incident(&flap_key, t_sent + chrono::Duration::minutes(5))
        .unwrap());

    let t_reopen = t_sent + chrono::Duration::minutes(10);
    let reopened = store
        .upsert_open_alert_incident(&flap_upd, t_reopen)
        .unwrap();
    assert_eq!(reopened.occurrence_count, 2);
    assert_eq!(reopened.first_opened_at, first_open.first_opened_at);
    assert_eq!(
        reopened.initial_notified_at.as_deref(),
        Some(format_utc(t_sent).as_str())
    );
    assert_eq!(
        reopened.last_notified_at.as_deref(),
        Some(format_utc(t_sent).as_str())
    );
    assert_eq!(
        reopened.next_notify_at.as_deref(),
        Some(format_utc(t_sent + chrono::Duration::hours(24)).as_str())
    );
    assert!(!reopened.is_due_at(t_reopen + chrono::Duration::hours(1)));
    assert!(reopened.is_due_at(t_sent + chrono::Duration::hours(24)));

    // Different semantic fingerprint after resolve starts a fresh cycle immediately.
    assert!(store
        .resolve_alert_incident(&flap_key, t_reopen + chrono::Duration::minutes(1))
        .unwrap());
    let new_err_upd = AlertIncidentUpdate::new(
        flap_key.clone(),
        AlertIncidentKind::DaemonError,
        None,
        "OpenBoxSync encountered an error state",
        "disk full on local drive",
    )
    .with_fingerprint("fp-flap-disk");
    let fresh = store
        .upsert_open_alert_incident(&new_err_upd, t_reopen + chrono::Duration::minutes(2))
        .unwrap();
    assert_eq!(fresh.occurrence_count, 1);
    assert_eq!(fresh.initial_notified_at, None);
    assert_eq!(fresh.last_notified_at, None);
    assert!(fresh.is_due_at(t_reopen + chrono::Duration::minutes(3)));

    // Same fingerprint AFTER the 24h cooldown elapses also starts fresh.
    let t_sent2 = t_reopen + chrono::Duration::minutes(3);
    store
        .mark_alert_incidents_delivered(
            std::slice::from_ref(&flap_key),
            t_sent2 + chrono::Duration::hours(24),
            t_sent2,
        )
        .unwrap();
    assert!(store
        .resolve_alert_incident(&flap_key, t_sent2 + chrono::Duration::hours(1))
        .unwrap());
    let t_next_day = t_sent2 + chrono::Duration::hours(25);
    let fresh_next_day = store
        .upsert_open_alert_incident(&new_err_upd, t_next_day)
        .unwrap();
    assert_eq!(fresh_next_day.occurrence_count, 1);
    assert_eq!(fresh_next_day.initial_notified_at, None);
    assert!(fresh_next_day.is_due_at(t_next_day + chrono::Duration::seconds(15)));
}

#[test]
fn test_collect_sqlite_diagnostic_stats_and_empty_prefix_boxignore_rejected_sweep() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();

    // 1. Verify `collect_sqlite_diagnostic_stats` reports `global_ignore_rules` (not legacy
    //    `ignore_rules`) plus `global_ignore_presets`, `pending_operations`, and `split_backups`.
    let stats = store.collect_sqlite_diagnostic_stats(&paths).unwrap();
    assert!(!stats.table_counts.contains_key("ignore_rules"));
    for expected_table in [
        "global_ignore_rules",
        "global_ignore_presets",
        "pending_operations",
        "split_backups",
    ] {
        assert!(
            stats.table_counts.contains_key(expected_table),
            "expected `{expected_table}` in diagnostic table counts: {:?}",
            stats.table_counts
        );
    }

    // 2. Verify `untrack_ignored_items_for_root_prefix` sweeps stale `rejected_uploads` using
    //    `<prefix>/.boxignore` AND `extra_boxignore_dirs` even when zero `tracked_items` exist.
    let root_dir = tmp.path().join("sync_root");
    std::fs::create_dir_all(root_dir.join("proj/nested")).unwrap();
    std::fs::write(root_dir.join("proj/.boxignore"), "*.bad\n").unwrap();
    std::fs::write(root_dir.join("proj/nested/.boxignore"), "*.extra\n").unwrap();

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-empty-prefix-sweep".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    for rel in ["proj/file.bad", "proj/nested/file.extra", "proj/keep.txt"] {
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: rel.to_string(),
                item_type: ItemType::File,
                size: 12,
                mtime_ns: 1,
                reason: UploadRejectionReason::InvalidName,
                message: "[Invalid Box Name] test".to_string(),
            })
            .unwrap();
    }

    let report = store
        .untrack_ignored_items_for_root_prefix(
            root.id,
            &root_dir,
            Some("proj"),
            &["proj/nested".to_string()],
        )
        .unwrap();
    assert_eq!(report.untracked_files, 0);
    assert_eq!(report.untracked_folders, 0);
    let remaining: Vec<String> = store
        .list_rejected_uploads_for_root(root.id)
        .unwrap()
        .into_iter()
        .map(|r| r.rel_path)
        .collect();
    assert_eq!(remaining, vec!["proj/keep.txt".to_string()]);

    // 3. Verify alert hint stays true across open -> resolved pending All Clear and clears once
    //    resolved notification is marked sent.
    let now = Utc::now();
    let key = crate::alerts::AlertIncidentKind::DaemonError.global_key();
    store
        .upsert_open_alert_incident(
            &crate::alerts::AlertIncidentUpdate::new(
                key.clone(),
                crate::alerts::AlertIncidentKind::DaemonError,
                None,
                "Disk full",
                "Details",
            ),
            now,
        )
        .unwrap();
    assert!(store.may_have_pending_alert_work());
    store
        .mark_alert_incidents_delivered(
            std::slice::from_ref(&key),
            now + chrono::Duration::hours(24),
            now,
        )
        .unwrap();
    store
        .mark_alert_incidents_delivery_failed(std::slice::from_ref(&key), "transient", now)
        .unwrap();
    assert!(store.resolve_alert_incident(&key, now).unwrap());
    assert!(store.may_have_pending_alert_work());
    let pending_resolved = store.list_pending_resolved_alert_notifications().unwrap();
    assert_eq!(pending_resolved.len(), 1);
    assert_eq!(pending_resolved[0].retry_count, 0);
    assert_eq!(pending_resolved[0].next_notify_at, None);
    assert!(store.may_have_pending_alert_work());
    store
        .mark_alert_incidents_resolved_notified(std::slice::from_ref(&key), now)
        .unwrap();
    assert!(!store.may_have_pending_alert_work());
}

#[test]
fn test_wrapped_backups_cascade_hint_and_legacy_waf_safemap_sweep() {
    use crate::box_api::{BOX_EDGE_WAF_BLOCKED_AFTER_WRAP_MESSAGE, BOX_EDGE_WAF_BLOCKED_MESSAGE};
    use crate::safe_namemap::IncompatibleNamePolicy;

    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open_in_memory().unwrap();
    let root_safemap = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-sm".to_string(),
            name: "safemap_root".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("safemap_root").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-sm".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let root_skip = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-sk".to_string(),
            name: "skip_root".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("skip_root").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-sk".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    store
        .set_root_incompatible_name_policy(root_safemap.id, IncompatibleNamePolicy::SafeMap)
        .unwrap();

    // 1. Wrapped backup table + atomic hint + ON DELETE CASCADE on tracked_items delete.
    assert!(!store.has_wrapped_backups_for_root(root_safemap.id).unwrap());
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "box-waf-1".to_string(),
            sync_root_id: root_safemap.id,
            parent_box_id: Some("box-sm".to_string()),
            item_type: ItemType::File,
            rel_path: "hack/licenseok/main.go".to_string(),
            name: "main.go".to_string(),
            size: 4263,
            sha1: Some("a".repeat(40)),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(12345),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: "2026-12-23T00:00:00Z".to_string(),
            remote_name: Some("main.go.obs-waf-12345678.gz".to_string()),
        })
        .unwrap();
    store
        .upsert_wrapped_backup(&UpsertWrappedBackup {
            box_id: "box-waf-1",
            sync_root_id: root_safemap.id,
            content_encoding: "gzip",
            original_size: 4263,
            original_sha256: &"b".repeat(64),
            original_sha1: Some(&"a".repeat(40)),
        })
        .unwrap();
    assert!(store.has_wrapped_backups_for_root(root_safemap.id).unwrap());
    let rec = store
        .get_wrapped_backup_by_box_id("box-waf-1")
        .unwrap()
        .expect("wrapped backup row must exist");
    assert_eq!(rec.content_encoding, "gzip");
    assert_eq!(rec.original_size, 4263);

    // Deleting tracked_items row cascades to wrapped_backup_items and clears atomic hint.
    assert!(store.delete_tracked_item("box-waf-1").unwrap());
    assert!(!store.has_wrapped_backups_for_root(root_safemap.id).unwrap());
    assert!(store
        .get_wrapped_backup_by_box_id("box-waf-1")
        .unwrap()
        .is_none());

    // 2. Startup sweep clears unwrapped WAF rejections on SafeMap roots only, preserving:
    //    - real read-only 403 rejections
    //    - already-failed-after-wrap WAF rejections (no retry loops!)
    //    - WAF rejections on Skip roots
    for (rid, rel, msg) in [
        (
            root_safemap.id,
            "go/licenseok/main.go",
            BOX_EDGE_WAF_BLOCKED_MESSAGE,
        ),
        (
            root_safemap.id,
            "go/still_blocked.bin",
            BOX_EDGE_WAF_BLOCKED_AFTER_WRAP_MESSAGE,
        ),
        (
            root_safemap.id,
            "shared/readonly.txt",
            "Box folder is read-only (access_denied_insufficient_permissions)",
        ),
        (
            root_skip.id,
            "skip/licenseok/main.go",
            BOX_EDGE_WAF_BLOCKED_MESSAGE,
        ),
    ] {
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: rid,
                rel_path: rel.to_string(),
                item_type: ItemType::File,
                size: 100,
                mtime_ns: 999,
                reason: UploadRejectionReason::Forbidden,
                message: msg.to_string(),
            })
            .unwrap();
    }

    let swept = store
        .clear_legacy_waf_rejections_for_safemap_roots()
        .unwrap();
    assert_eq!(
        swept,
        vec![(root_safemap.id, vec!["go/licenseok/main.go".to_string()])]
    );
    assert!(store
        .get_rejected_upload(root_safemap.id, "go/licenseok/main.go")
        .unwrap()
        .is_none());
    assert!(store
        .get_rejected_upload(root_safemap.id, "go/still_blocked.bin")
        .unwrap()
        .is_some());
    assert!(store
        .get_rejected_upload(root_safemap.id, "shared/readonly.txt")
        .unwrap()
        .is_some());
    assert!(store
        .get_rejected_upload(root_skip.id, "skip/licenseok/main.go")
        .unwrap()
        .is_some());
}

#[test]
fn test_analyze_noisy_folders_deep_dominance_drilldown_and_deep_flat_dirs() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open_in_memory().unwrap();
    let root_dir = tmp.path().join("backup_disk");
    fs::create_dir_all(&root_dir).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "data0".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-deep-adv".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let now_s = format_utc(Utc::now());
    let mk_item = |id: String, it: ItemType, rel: String, size: i64| TrackedItem {
        box_id: id,
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: it,
        name: rel.rsplit('/').next().unwrap_or(&rel).to_string(),
        rel_path: rel,
        size,
        sha1: None,
        etag: Some("1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(1),
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now_s.clone()),
        updated_at: now_s.clone(),
        remote_name: None,
    };

    let mut items = Vec::new();
    // 1. Deep single-child dominance chain: `git_repo/proj/2025/oi/targets` holds 99% of files & bytes.
    for (idx, rel) in [
        "git_repo",
        "git_repo/proj",
        "git_repo/proj/2025",
        "git_repo/proj/2025/oi",
        "git_repo/proj/2025/oi/targets",
    ]
    .into_iter()
    .enumerate()
    {
        items.push(mk_item(
            format!("d-git-{idx}"),
            ItemType::Folder,
            rel.to_string(),
            0,
        ));
    }
    items.push(mk_item(
        "f-git-readme".to_string(),
        ItemType::File,
        "git_repo/proj/README.md".to_string(),
        200,
    ));
    for i in 0..220usize {
        items.push(mk_item(
            format!("f-tgt-{i}"),
            ItemType::File,
            format!("git_repo/proj/2025/oi/targets/tgt_{i:04}.dat"),
            4096,
        ));
    }

    // 2. Deep custom cache folder (`alice/exp4/seg_cache`) with nested shard subfolders sitting
    //    alongside a heavy video file so dominance drill-down does NOT collapse `alice/exp4`, yet
    //    `seg_cache` still surfaces directly with full subtree counts and `suggested_global_pattern: None`.
    for (idx, rel) in [
        "alice",
        "alice/exp4",
        "alice/exp4/seg_cache",
        "alice/exp4/seg_cache/shard_01",
        "alice/exp4/seg_cache/shard_02",
        "alice/exp4/videos",
    ]
    .into_iter()
    .enumerate()
    {
        items.push(mk_item(
            format!("d-alice-{idx}"),
            ItemType::Folder,
            rel.to_string(),
            0,
        ));
    }
    items.push(mk_item(
        "f-alice-vid".to_string(),
        ItemType::File,
        "alice/exp4/videos/session.mp4".to_string(),
        120 * 1024 * 1024,
    ));
    for i in 0..100usize {
        items.push(mk_item(
            format!("f-seg-a-{i}"),
            ItemType::File,
            format!("alice/exp4/seg_cache/shard_01/mask_{i:04}.png"),
            2048,
        ));
        items.push(mk_item(
            format!("f-seg-b-{i}"),
            ItemType::File,
            format!("alice/exp4/seg_cache/shard_02/mask_{i:04}.png"),
            2048,
        ));
    }

    // 3. Deep flat non-cache folder (`bob/lab/frame_tiles`) with 550 direct files + nested child
    //    subdir (`25` extra files) beside a heavy archive (`bob/lab/raw.tar`) surfaces directly
    //    with full subtree counts (`575` files, `1` subfolder).
    for (idx, rel) in [
        "bob",
        "bob/lab",
        "bob/lab/frame_tiles",
        "bob/lab/frame_tiles/extra",
    ]
    .into_iter()
    .enumerate()
    {
        items.push(mk_item(
            format!("d-bob-{idx}"),
            ItemType::Folder,
            rel.to_string(),
            0,
        ));
    }
    items.push(mk_item(
        "f-bob-raw".to_string(),
        ItemType::File,
        "bob/lab/raw.tar".to_string(),
        90 * 1024 * 1024,
    ));
    for i in 0..550usize {
        items.push(mk_item(
            format!("f-tile-{i}"),
            ItemType::File,
            format!("bob/lab/frame_tiles/t_{i:04}.bin"),
            1024,
        ));
    }
    for i in 0..25usize {
        items.push(mk_item(
            format!("f-tile-sub-{i}"),
            ItemType::File,
            format!("bob/lab/frame_tiles/extra/e_{i:04}.bin"),
            1024,
        ));
    }

    store.bulk_upsert_tracked_items(&items).unwrap();

    let cands = store.analyze_noisy_folders(Some(root.id), 20).unwrap();

    // Deep dominance drilled down all the way to `git_repo/proj/2025/oi/targets` and suppressed
    // redundant parents `git_repo` and `git_repo/proj`.
    assert!(
        cands
            .iter()
            .any(|c| c.rel_path == "git_repo/proj/2025/oi/targets" && c.file_count == 220),
        "expected deep single-child dominance drill-down to git_repo/proj/2025/oi/targets, got: {cands:?}"
    );
    assert!(
        !cands
            .iter()
            .any(|c| c.rel_path == "git_repo" || c.rel_path == "git_repo/proj"),
        "redundant single-child parent buckets should be suppressed once drilled down"
    );

    // Sharded custom cache folder `alice/exp4/seg_cache` surfaced as BuildOrCacheClutter with
    // full nested shard counts (`200` files, `2` subfolders) and NO global wildcard!
    let seg = cands
        .iter()
        .find(|c| c.rel_path == "alice/exp4/seg_cache")
        .expect("expected deep custom cache folder alice/exp4/seg_cache");
    assert_eq!(seg.kind, NoisyFolderKind::BuildOrCacheClutter);
    assert_eq!(seg.file_count, 200);
    assert_eq!(seg.folder_count, 2);
    assert_eq!(seg.suggested_global_pattern, None);
    assert_eq!(seg.suggested_root_pattern, "/alice/exp4/seg_cache/");

    // Deep flat non-cache high-file-count folder `bob/lab/frame_tiles` surfaced with full subtree totals!
    let tiles = cands
        .iter()
        .find(|c| c.rel_path == "bob/lab/frame_tiles")
        .expect("expected deep flat high-file-count folder bob/lab/frame_tiles");
    assert_eq!(tiles.kind, NoisyFolderKind::HighFileCount);
    assert_eq!(tiles.file_count, 575);
    assert_eq!(tiles.folder_count, 1);
    assert!(tiles.reason.contains("Box upload quota"));
}

#[test]
fn test_waiting_operations_run_when_the_clock_was_put_back() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let op = NewPendingOperation {
        priority: OP_PRIORITY_INCREMENTAL_SYNC,
        op_kind: "remote_events_sync".to_string(),
        dedup_key: "remote_events".to_string(),
        sync_root_id: None,
        label: "Sync".to_string(),
        payload_json: "{}".to_string(),
    };
    let id = store.enqueue_pending_operation(&op).unwrap().id;
    let claim = |now| {
        store
            .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
            .unwrap()
            .map(|op| op.id)
    };
    let now = Utc::now();
    let hour_from_now = now + chrono::Duration::hours(1);
    assert_eq!(claim(now), Some(id));

    // An ordinary wait, up to the longest there is, is kept.
    store
        .requeue_pending_operation_with_backoff(id, "offline", hour_from_now)
        .unwrap();
    assert!(store
        .is_operation_waiting_after_failure("remote_events")
        .unwrap());
    assert_eq!(claim(now), None);

    // Seen from a clock put back by a year, the same wait would last a year.
    assert_eq!(claim(now - chrono::Duration::days(365)), Some(id));

    // The end of an outage ends the waits.
    store
        .requeue_pending_operation_with_backoff(id, "offline", hour_from_now)
        .unwrap();
    assert_eq!(store.end_waits_of_pending_operations().unwrap(), 1);
    assert!(!store
        .is_operation_waiting_after_failure("remote_events")
        .unwrap());
    assert_eq!(claim(now), Some(id));
}

#[test]
fn test_paths_that_cannot_be_read_are_tried_again_and_forgotten_when_solved() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let folder = |name: &str| {
        let new = NewSyncRoot {
            box_folder_id: name.to_string(),
            name: name.to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join(name).display().to_string(),
            local_override_path: None,
            root_marker_uuid: name.to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        };
        store.insert_sync_root(&new).unwrap().id
    };
    let (docs, photos) = (folder("docs"), folder("photos"));
    let now = Utc::now();
    let hours = chrono::Duration::hours;
    let note = |id, path: &str, problem, at| {
        store
            .note_skipped_path(id, path, problem, "reason", at)
            .unwrap()
    };
    assert!(note(docs, "a/locked.txt", SkipProblem::NotReadable, now));
    assert!(!note(docs, "a/locked.txt", SkipProblem::NotReadable, now));
    assert!(note(docs, "ab/busy.log", SkipProblem::Changing, now));
    assert!(note(photos, "damaged.jpg", SkipProblem::DiskFault, now));

    let due = |at| store.take_skipped_paths_to_retry(at).unwrap();
    assert!(due(now).is_empty());
    let after_an_hour = due(now + hours(1));
    assert_eq!(after_an_hour.len(), 1);
    assert_eq!(after_an_hour[0].1, ["a/locked.txt", "ab/busy.log"]);
    assert!(due(now + hours(1)).is_empty(), "handed out once");
    store.set_sync_root_enabled(docs, false).unwrap();
    assert_eq!(due(now + hours(24)), [(photos, vec!["damaged.jpg".into()])]);

    // Only what was looked at again counts as solved.
    let later = format_utc(now + hours(2));
    note(
        docs,
        "a/still.txt",
        SkipProblem::NotReadable,
        now + hours(3),
    );
    store
        .forget_solved_skipped_paths(docs, &["a".to_string()], &later)
        .unwrap();
    let left = |id| -> Vec<String> {
        let rows = store.list_skipped_paths(id).unwrap();
        rows.into_iter().map(|(path, _)| path).collect()
    };
    assert_eq!(left(docs), ["a/still.txt", "ab/busy.log"]);
    store
        .forget_solved_skipped_paths(docs, &[], &later)
        .unwrap();
    assert_eq!(left(docs), ["a/still.txt"]);
    assert_eq!(left(photos), ["damaged.jpg"]);
}

#[test]
fn test_only_refused_files_that_fit_into_the_account_are_sent_again() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let new = NewSyncRoot {
        box_folder_id: "1".to_string(),
        name: "online".to_string(),
        sync_mode: SyncMode::OnlineOnly,
        local_path: tmp.path().join("online").display().to_string(),
        local_override_path: None,
        root_marker_uuid: "online".to_string(),
        expected_mount_point: None,
        expected_device_id: None,
        enabled: true,
    };
    let root = store.insert_sync_root(&new).unwrap().id;
    let refuse = |rel_path: &str, size, reason| {
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root,
                rel_path: rel_path.to_string(),
                item_type: ItemType::File,
                size,
                mtime_ns: 0,
                reason,
                message: "refused".to_string(),
            })
            .unwrap();
        store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: root,
                rel_path: rel_path.to_string(),
                parent_box_id: "1".to_string(),
                box_file_id: None,
                base_etag: None,
                base_sha1: None,
                content_modified_at: None,
                staging_path: format!("/{rel_path}"),
                size,
                local_mtime_ns: 0,
                dirty_state: DirtyStagingState::Rejected,
                rejection_reason: Some(reason),
                last_error: None,
            })
            .unwrap();
    };
    assert!(!store.has_refusals_by_account_limits().unwrap());
    refuse("no.txt", 1, UploadRejectionReason::Forbidden);
    assert!(!store.has_refusals_by_account_limits().unwrap());
    refuse("large", 600, UploadRejectionReason::StorageQuotaExceeded);
    refuse("small", 100, UploadRejectionReason::StorageQuotaExceeded);
    refuse("middle", 500, UploadRejectionReason::FileSizeLimitExceeded);
    assert!(store.has_refusals_by_account_limits().unwrap());

    let take = |used, largest| {
        let limits = crate::box_api::BoxUserAccountLimits {
            user_id: "1".to_string(),
            max_upload_size_bytes: Some(largest),
            space_amount_bytes: Some(1000),
            space_used_bytes: Some(used),
            fetched_at: String::new(),
        };
        store.take_refusals_that_fit(&limits).unwrap()
    };
    assert!(take(950, 5000).is_empty());
    assert_eq!(take(0, 499), [(root, vec!["small".to_string()])]);
    assert_eq!(take(0, 5000), [(root, vec!["middle".to_string()])]);
    assert_eq!(take(300, 5000), [(root, vec!["large".to_string()])]);
    let states: Vec<_> = store
        .list_all_dirty_staging_files()
        .unwrap()
        .into_iter()
        .map(|d| (d.rel_path, d.dirty_state == DirtyStagingState::Rejected))
        .collect();
    let expected = [("large", false), ("middle", false), ("no.txt", true)];
    assert_eq!(states[..3], expected.map(|(p, r)| (p.to_string(), r)));
}

#[test]
fn test_prove_writable_writes_zero_wal_frames_and_catches_trigger_error() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.sqlite");
    let store = StateStore::open(&db_path).unwrap();

    // Force WAL truncation checkpoint so WAL starts empty.
    {
        let conn = store.lock_conn();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let wal_path = tmp.path().join("state.sqlite-wal");
    let wal_before = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

    // Calling `prove_writable` repeatedly must succeed without growing the WAL file.
    for _ in 0..5 {
        store.prove_writable().unwrap();
    }
    let wal_after = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        wal_after, wal_before,
        "idle write-capability probe must roll back cleanly without appending WAL frames"
    );

    // A BEFORE INSERT trigger failing on `meta` must still be detected by `prove_writable`.
    {
        let conn = store.lock_conn();
        conn.execute_batch(
            "CREATE TRIGGER fail_meta_write BEFORE INSERT ON meta
             BEGIN SELECT RAISE(ABORT, 'simulated disk fault'); END;",
        )
        .unwrap();
    }
    assert!(
        store.prove_writable().is_err(),
        "prove_writable must surface write errors from SQLite"
    );
}

#[test]
fn test_backup_rescan_db_helpers_capped_range_and_compiled_untrack_parity() {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("BackupRoot");
    fs::create_dir_all(root_dir.join("Dept/sub")).unwrap();
    fs::create_dir_all(root_dir.join("Dept/my_env")).unwrap();
    fs::write(root_dir.join("Dept/my_env/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    fs::write(root_dir.join("Dept/.boxignore"), "*.tmp\n!keep.tmp\n").unwrap();

    let store = StateStore::open_in_memory().unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "root-0".to_string(),
            name: "Backup".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-rescan-db".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let now = format_utc(Utc::now());
    let mk = |box_id: &str, parent: Option<&str>, ty: ItemType, rel: &str| TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: parent.map(str::to_string),
        item_type: ty,
        rel_path: rel.to_string(),
        name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
        size: if ty == ItemType::File { 128 } else { 0 },
        sha1: None,
        etag: Some("1".to_string()),
        remote_modified_at: Some(now.clone()),
        local_mtime_ns: Some(100),
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    };

    store
        .bulk_upsert_tracked_items(&[
            mk("f-root-a", Some("root-0"), ItemType::File, "a.txt"),
            mk("f-root-b", None, ItemType::File, "b.txt"),
            mk("f-root-c", Some("root-0"), ItemType::File, "c.txt"),
            mk("d-dept", Some("root-0"), ItemType::Folder, "Dept"),
            mk("d-uni", Some("root-0"), ItemType::Folder, "תיקייה"),
            mk("d-uni-sub", Some("d-uni"), ItemType::Folder, "תיקייה/בן"),
            mk(
                "d-uni-deep",
                Some("d-uni-sub"),
                ItemType::Folder,
                "תיקייה/בן/עמוק",
            ),
            mk("d-dept-sub", Some("d-dept"), ItemType::Folder, "Dept/sub"),
            mk(
                "d-dept-deep",
                Some("d-dept-sub"),
                ItemType::Folder,
                "Dept/sub/deep",
            ),
            mk(
                "d-dept-env",
                Some("d-dept"),
                ItemType::Folder,
                "Dept/my_env",
            ),
            mk("f-dept-1", Some("d-dept"), ItemType::File, "Dept/a.txt"),
            mk("f-dept-2", None, ItemType::File, "Dept/b.tmp"),
            mk("f-dept-3", Some("d-dept"), ItemType::File, "Dept/keep.tmp"),
            mk("f-dept-4", Some("d-dept"), ItemType::File, "Dept/z.txt"),
            mk(
                "f-dept-sub",
                Some("d-dept-sub"),
                ItemType::File,
                "Dept/sub/nested.txt",
            ),
            mk(
                "f-dept-env-cfg",
                Some("d-dept-env"),
                ItemType::File,
                "Dept/my_env/pyvenv.cfg",
            ),
            mk(
                "f-dept-env-bin",
                Some("d-dept-env"),
                ItemType::File,
                "Dept/my_env/python",
            ),
        ])
        .unwrap();

    // 1. `list_tracked_items_by_prefix_capped` returns exact `Some` / `None` around cap.
    let all_dept = store.list_tracked_items_by_prefix(root.id, "Dept").unwrap();
    assert_eq!(all_dept.len(), 11);
    assert!(store
        .list_tracked_items_by_prefix_capped(root.id, "Dept", 0)
        .unwrap()
        .is_none());
    assert!(store
        .list_tracked_items_by_prefix_capped(root.id, "Dept", 10)
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .list_tracked_items_by_prefix_capped(root.id, "Dept", 11)
            .unwrap()
            .unwrap(),
        all_dept
    );

    // 2. Direct subfolders SQL filtering matches `by_parent` across root, nested, and Unicode.
    assert_eq!(
        store
            .list_direct_tracked_subfolders(root.id, "")
            .unwrap()
            .into_iter()
            .map(|i| i.rel_path)
            .collect::<Vec<_>>(),
        vec!["Dept".to_string(), "תיקייה".to_string()]
    );
    assert_eq!(
        store
            .list_direct_tracked_subfolders_by_parent(root.id, "root-0", "")
            .unwrap(),
        store.list_direct_tracked_subfolders(root.id, "").unwrap()
    );
    assert_eq!(
        store
            .list_direct_tracked_subfolders(root.id, "תיקייה")
            .unwrap()
            .into_iter()
            .map(|i| i.rel_path)
            .collect::<Vec<_>>(),
        vec!["תיקייה/בן".to_string()]
    );
    assert_eq!(
        store
            .list_direct_tracked_subfolders_by_parent(root.id, "d-uni", "תיקייה")
            .unwrap(),
        store
            .list_direct_tracked_subfolders(root.id, "תיקייה")
            .unwrap()
    );

    // 3. Cached `list_direct_tracked_files_in_name_range` merges modern + legacy null-parent files,
    //    excludes folders and nested files, and respects all 4 range-bound combinations + limit.
    let names = |rows: Vec<TrackedItem>| rows.into_iter().map(|i| i.name).collect::<Vec<_>>();
    assert_eq!(
        names(
            store
                .list_direct_tracked_files_in_name_range(root.id, "root-0", "", None, None, None)
                .unwrap()
        ),
        vec!["a.txt", "b.txt", "c.txt"]
    );
    assert_eq!(
        names(
            store
                .list_direct_tracked_files_in_name_range(
                    root.id,
                    "root-0",
                    "",
                    Some("a.txt"),
                    Some("b.txt"),
                    None,
                )
                .unwrap()
        ),
        vec!["b.txt"]
    );
    assert_eq!(
        names(
            store
                .list_direct_tracked_files_in_name_range(
                    root.id,
                    "d-dept",
                    "Dept",
                    Some("a.txt"),
                    Some("keep.tmp"),
                    None,
                )
                .unwrap()
        ),
        vec!["b.tmp", "keep.tmp"]
    );
    assert_eq!(
        names(
            store
                .list_direct_tracked_files_in_name_range(
                    root.id,
                    "d-dept",
                    "Dept",
                    None,
                    Some("keep.tmp"),
                    Some(2),
                )
                .unwrap()
        ),
        vec!["a.txt", "b.tmp"]
    );
    assert_eq!(
        names(
            store
                .list_direct_tracked_files_in_name_range(
                    root.id,
                    "d-dept",
                    "Dept",
                    Some("b.tmp"),
                    None,
                    None,
                )
                .unwrap()
        ),
        vec!["keep.tmp", "z.txt"]
    );

    // 4. `list_direct_rejected_files_in_name_range` matches exact window boundaries & ignores
    //    folders and subfolder rejections.
    let add_rej = |rel: &str, ty: ItemType| {
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: rel.to_string(),
                item_type: ty,
                size: 10,
                mtime_ns: 1,
                reason: UploadRejectionReason::Forbidden,
                message: "403".to_string(),
            })
            .unwrap();
    };
    add_rej("root_a.bin", ItemType::File);
    add_rej("root_b.bin", ItemType::File);
    add_rej("root_dir", ItemType::Folder);
    add_rej("Dept/a.bin", ItemType::File);
    add_rej("Dept/b.tmp", ItemType::File);
    add_rej("Dept/m.bin", ItemType::File);
    add_rej("Dept/z.bin", ItemType::File);
    add_rej("Dept/dir_rej", ItemType::Folder);
    add_rej("Dept/sub/c.bin", ItemType::File);
    add_rej("תיקייה/א.bin", ItemType::File);
    add_rej("תיקייה/בן/ב.bin", ItemType::File);

    let rej_rels =
        |rows: Vec<RejectedUpload>| rows.into_iter().map(|r| r.rel_path).collect::<Vec<_>>();
    assert_eq!(
        rej_rels(
            store
                .list_direct_rejected_files_in_name_range(root.id, "", Some("root_a.bin"), None)
                .unwrap()
        ),
        vec!["root_b.bin"]
    );
    assert_eq!(
        rej_rels(
            store
                .list_direct_rejected_files_in_name_range(
                    root.id,
                    "Dept",
                    Some("a.bin"),
                    Some("m.bin"),
                )
                .unwrap()
        ),
        vec!["Dept/b.tmp", "Dept/m.bin"]
    );
    assert_eq!(
        rej_rels(
            store
                .list_direct_rejected_files_in_name_range(root.id, "Dept", None, Some("b.tmp"))
                .unwrap()
        ),
        vec!["Dept/a.bin", "Dept/b.tmp"]
    );
    assert_eq!(
        rej_rels(
            store
                .list_direct_rejected_files_in_name_range(root.id, "תיקייה", None, None)
                .unwrap()
        ),
        vec!["תיקייה/א.bin"]
    );

    // 5. `untrack_ignored_in_loaded_baseline` reuses compiled `IgnoreFilter`, respects nested
    //    `.boxignore` + `!negation` + detected `pyvenv.cfg` envs, sweeps stale rejections, and
    //    returns the exact remaining baseline.
    store
        .set_ignore_preset_enabled(IgnorePresetId::EnvAndSystemCaches, true)
        .unwrap();
    let compiled_parent = store.load_root_ignore_filter(root.id, &root_dir).unwrap();
    let (kept, rep) = store
        .untrack_ignored_in_loaded_baseline(
            root.id,
            &root_dir,
            "Dept",
            &compiled_parent,
            all_dept,
            true,
        )
        .unwrap();
    assert_eq!(rep.untracked_files, 3); // Dept/b.tmp + Dept/my_env/pyvenv.cfg + Dept/my_env/python
    assert_eq!(rep.untracked_folders, 1); // Dept/my_env
    assert_eq!(
        kept,
        store.list_tracked_items_by_prefix(root.id, "Dept").unwrap()
    );
    assert!(kept.iter().any(|i| i.rel_path == "Dept/keep.tmp"));
    assert!(!kept.iter().any(|i| i.rel_path == "Dept/b.tmp"));
    assert!(!kept.iter().any(|i| i.rel_path.starts_with("Dept/my_env")));
    // Stale rejected `Dept/b.tmp` was swept; non-ignored `Dept/a.bin` remains.
    assert!(store
        .get_rejected_upload(root.id, "Dept/b.tmp")
        .unwrap()
        .is_none());
    assert!(store
        .get_rejected_upload(root.id, "Dept/a.bin")
        .unwrap()
        .is_some());

    // Running a second time is a zero-write no-op returning identical baseline.
    let (kept2, rep2) = store
        .untrack_ignored_in_loaded_baseline(
            root.id,
            &root_dir,
            "Dept",
            &compiled_parent,
            kept.clone(),
            true,
        )
        .unwrap();
    assert_eq!(rep2.untracked_files, 0);
    assert_eq!(rep2.untracked_folders, 0);
    assert_eq!(kept2, kept);
}
