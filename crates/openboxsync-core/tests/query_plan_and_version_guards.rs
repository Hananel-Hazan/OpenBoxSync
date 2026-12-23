use chrono::Utc;
use openboxsync_core::db::{
    format_utc, FolderSubtreeRelocation, ItemType, NewSyncRoot, StateStore, SyncMode, SyncState,
    TrackedItem,
};
use std::fs;
use std::path::Path;
use std::time::Instant;
use tempfile::TempDir;

fn assert_uses_index_without_full_table_scan(store: &StateStore, label: &str, sql: &str) {
    let plan = store
        .explain_query_plan(sql)
        .unwrap_or_else(|e| panic!("EXPLAIN QUERY PLAN failed for `{label}`: {e}"));
    assert!(
        !plan.is_empty(),
        "expected non-empty query plan for `{label}`"
    );
    let joined = plan.join(" | ");
    let upper = joined.to_ascii_uppercase();
    assert!(
        upper.contains("SEARCH "),
        "query `{label}` did not use an indexed SEARCH! Plan: {joined}"
    );
    for forbidden in [
        "SCAN TRACKED_ITEMS",
        "SCAN TRANSFER_SESSIONS",
        "SCAN REJECTED_UPLOADS",
        "SCAN PINNED_ITEMS",
        "SCAN DIRTY_STAGING_FILES",
    ] {
        assert!(
            !upper.contains(forbidden),
            "query `{label}` degraded to a full-table `{forbidden}`! Plan: {joined}"
        );
    }
}

#[test]
fn test_critical_sqlite_queries_never_degrade_to_full_table_scan() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("plan_guard.sqlite")).unwrap();

    let hot_queries: &[(&str, &str)] = &[
        (
            "tracked_exact_rel_path",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = 1 AND rel_path = 'Dept/file.txt';",
        ),
        (
            "tracked_prefix_descendants_ordered",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
             ORDER BY rel_path ASC;",
        ),
        (
            "tracked_prefix_descendants_bounded",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
             ORDER BY rel_path ASC
             LIMIT 257;",
        ),
        (
            "has_tracked_file_under_prefix_range",
            "SELECT 1 FROM tracked_items
             WHERE sync_root_id = 1
               AND item_type = 'file'
               AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
             LIMIT 1;",
        ),
        (
            "direct_children_by_parent_box_id",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE parent_box_id = 'dir_001' AND sync_root_id = 1;",
        ),
        (
            "direct_files_in_name_range_keyset_window",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE parent_box_id = 'dir_001' AND sync_root_id = 1
               AND name > 'a.txt' AND name <= 'm.txt'
             ORDER BY name ASC;",
        ),
        (
            "direct_tracked_subfolders_by_prefix",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = 1
               AND item_type = 'folder'
               AND rel_path >= 'Dept/'
               AND rel_path < 'Dept0'
             ORDER BY rel_path ASC;",
        ),
        (
            "tracked_prefix_count_capped",
            "SELECT COUNT(*) FROM (
                 SELECT 1 FROM tracked_items
                 WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
                 LIMIT 4097
             );",
        ),
        (
            "direct_children_legacy_null_parent_partial_index",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = 1
               AND parent_box_id IS NULL
               AND rel_path >= 'Dept/'
               AND rel_path < 'Dept0';",
        ),
        (
            "tracked_files_by_size",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = 1 AND size = 4096 AND item_type = 'file'
             ORDER BY rel_path ASC;",
        ),
        (
            "tracked_folders_for_root",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = 1 AND item_type = 'folder'
             ORDER BY rel_path ASC;",
        ),
        (
            "non_synced_badge_probe",
            "SELECT rel_path, sync_state
             FROM tracked_items
             WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
               AND +sync_root_id = 1;",
        ),
        (
            "root_count_summary_lookup",
            "SELECT item_count FROM tracked_root_counts WHERE sync_root_id = 1;",
        ),
        (
            "transfer_sessions_prefix_range",
            "SELECT expires_at FROM transfer_sessions
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0';",
        ),
        (
            "rejected_uploads_prefix_range",
            "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason, signature, message, created_at, updated_at
             FROM rejected_uploads
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
             ORDER BY rel_path ASC;",
        ),
        (
            "pinned_items_prefix_range",
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
             ORDER BY rel_path ASC;",
        ),
        (
            "dirty_staging_prefix_range",
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
             ORDER BY rel_path ASC;",
        ),
        (
            "untrack_ignored_items_scan_by_root",
            "SELECT box_id, item_type, rel_path, size
             FROM tracked_items
             WHERE sync_root_id = 1
             ORDER BY rel_path ASC;",
        ),
        (
            "untrack_ignored_delete_by_pk",
            "DELETE FROM tracked_items WHERE box_id = 'f_001' AND sync_root_id = 1;",
        ),
        (
            "noisy_folder_advisor_by_root",
            "SELECT item_type, rel_path, size
             FROM tracked_items
             WHERE sync_root_id = 1;",
        ),
    ];

    for (label, sql) in hot_queries {
        assert_uses_index_without_full_table_scan(&store, label, sql);
    }
}

#[test]
fn test_25k_item_scale_badge_batch_prefix_lookup_and_folder_relocate_budgets() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("scale_guard.sqlite")).unwrap();

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "ScaleBox".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("ScaleBox").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-scale-guard".to_string(),
            expected_mount_point: Some("/".to_string()),
            expected_device_id: Some(1),
            enabled: true,
        })
        .unwrap();

    let now_s = format_utc(Utc::now());
    let mut items = Vec::with_capacity(25_250);
    for d in 0..250 {
        let dir_rel = format!("Dept_{d:03}");
        items.push(TrackedItem {
            box_id: format!("dir_{d:03}"),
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
        for f in 0..100 {
            let file_rel = format!("{dir_rel}/report_{f:03}.csv");
            items.push(TrackedItem {
                box_id: format!("file_{d:03}_{f:03}"),
                sync_root_id: root.id,
                parent_box_id: Some(format!("dir_{d:03}")),
                item_type: ItemType::File,
                rel_path: file_rel,
                name: format!("report_{f:03}.csv"),
                size: 4096,
                sha1: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: Some(1_700_000_000_000_000_000),
                local_dev: Some(1),
                local_ino: Some((d * 1000 + f + 1) as i64),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
        }
    }
    store.bulk_upsert_tracked_items(&items).unwrap();

    // 1. O(1) root count lookup
    let t_count = Instant::now();
    let cnt = store.count_tracked_items_for_root(root.id).unwrap();
    let count_ms = t_count.elapsed().as_millis();
    assert_eq!(cnt, 25_250);
    assert!(
        count_ms < 25,
        "O(1) count_tracked_items_for_root regressed ({count_ms} ms)"
    );

    // 2. Single-folder prefix lookup (101 items out of 25,250)
    let t_pfx = Instant::now();
    let sub = store
        .list_tracked_items_by_prefix(root.id, "Dept_125")
        .unwrap();
    let pfx_ms = t_pfx.elapsed().as_millis();
    assert_eq!(sub.len(), 101);
    assert!(
        pfx_ms < 50,
        "indexed list_tracked_items_by_prefix regressed ({pfx_ms} ms)"
    );

    // 3. 256-path single-lock badge batch snapshot
    let exact_rels: Vec<String> = (0..256)
        .map(|i| format!("Dept_{:03}/report_{:03}.csv", i % 250, i % 100))
        .collect();
    let has_file_pfxs = vec!["Dept_010".to_string(), "Dept_200".to_string()];
    let t_batch = Instant::now();
    let snap = store
        .load_disk_root_badge_batch(root.id, &exact_rels, &has_file_pfxs, &[], 256, Utc::now())
        .unwrap();
    let batch_ms = t_batch.elapsed().as_millis();
    assert_eq!(snap.exact_tracked.len(), 256);
    assert_eq!(snap.has_file_under.get("Dept_010"), Some(&true));
    assert!(
        batch_ms < 100,
        "256-path load_disk_root_badge_batch regressed ({batch_ms} ms)"
    );

    // 4. Atomic O(descendants) folder subtree rename
    let t_reloc = Instant::now();
    let moved = store
        .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
            sync_root_id: root.id,
            folder_box_id: "dir_125",
            new_parent_box_id: "0",
            new_name: "Dept_125_Renamed",
            from_rel_path: "Dept_125",
            to_rel_path: "Dept_125_Renamed",
            etag: Some("2"),
            remote_modified_at: Some(&now_s),
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            new_remote_name: None,
        })
        .unwrap();
    let reloc_ms = t_reloc.elapsed().as_millis();
    assert_eq!(moved, 101);
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 25_250);
    assert!(
        reloc_ms < 100,
        "relocate_tracked_folder_subtree regressed ({reloc_ms} ms)"
    );

    // 5. Noisy/heavy folder advisor over 25,250 items (sub-50 ms target; allow 100 ms under parallel debug test load)
    let t_adv = Instant::now();
    let _cands = store.analyze_noisy_folders(Some(root.id), 20).unwrap();
    let adv_ms = t_adv.elapsed().as_millis();
    assert!(
        adv_ms < 100,
        "analyze_noisy_folders on 25,250 items regressed ({adv_ms} ms)"
    );
}

#[test]
fn test_workspace_version_cmake_and_changelog_stay_in_sync() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let cargo_version = openboxsync_core::APP_VERSION;

    let cmake_txt =
        fs::read_to_string(workspace_root.join("integrations/dolphin-badges/CMakeLists.txt"))
            .expect("read Dolphin CMakeLists.txt");
    let cmake_version = cmake_txt
        .lines()
        .find_map(|ln| {
            let trimmed = ln.trim();
            if trimmed.starts_with("project(openboxsync-dolphin-badges VERSION ") {
                trimmed
                    .strip_prefix("project(openboxsync-dolphin-badges VERSION ")?
                    .split_whitespace()
                    .next()
            } else {
                None
            }
        })
        .expect("extract VERSION from Dolphin CMakeLists.txt");

    assert_eq!(
        cargo_version, cmake_version,
        "Cargo.toml version ({cargo_version}) must match integrations/dolphin-badges/CMakeLists.txt VERSION ({cmake_version})"
    );

    let changelog =
        fs::read_to_string(workspace_root.join("CHANGELOG.md")).expect("read CHANGELOG.md");
    let latest_changelog_ver = changelog
        .lines()
        .find_map(|ln| {
            let rest = ln.trim().strip_prefix("## [")?;
            let end = rest.find(']')?;
            Some(&rest[..end])
        })
        .expect("find latest `## [X.Y.Z]` section in CHANGELOG.md");

    assert_eq!(
        cargo_version, latest_changelog_ver,
        "Cargo.toml version ({cargo_version}) must have a matching top entry in CHANGELOG.md (found `{latest_changelog_ver}`)"
    );
}
