use chrono::{Duration, Utc};
use openboxsync_core::alerts::{AlertIncidentKind, AlertIncidentUpdate};
use openboxsync_core::db::{
    format_utc, DirtyStagingState, FolderSubtreeRelocation, ItemType, NewDirtyStagingFile,
    NewPendingOperation, NewPinnedItem, NewRejectedUpload, NewSyncRoot, StateStore, SyncMode,
    SyncState, TrackedItem, UploadRejectionReason, OP_PRIORITY_INCREMENTAL_SYNC,
};
use openboxsync_core::ignore::IgnoreFilter;
use std::collections::HashSet;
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
        "SCAN META",
        "SCAN TRACKED_ITEMS",
        "SCAN TRANSFER_SESSIONS",
        "SCAN REJECTED_UPLOADS",
        "SCAN PINNED_ITEMS",
        "SCAN DIRTY_STAGING_FILES",
        "SCAN ACTIVITY_LOG",
        "SCAN PENDING_OPERATIONS",
        "SCAN SPLIT_BACKUPS",
        "SCAN ALERT_INCIDENTS",
    ] {
        assert!(
            !upper.contains(forbidden),
            "query `{label}` degraded to a full-table `{forbidden}`! Plan: {joined}"
        );
    }
}

fn assert_query_plan_contains_without_temp_btree(
    store: &StateStore,
    label: &str,
    sql: &str,
    required_substr: &str,
) {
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
        upper.contains(&required_substr.to_ascii_uppercase()),
        "query `{label}` did not contain `{required_substr}`! Plan: {joined}"
    );
    assert!(
        !upper.contains("TEMP B-TREE"),
        "query `{label}` unexpectedly used a TEMP B-TREE! Plan: {joined}"
    );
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
        (
            "list_meta_by_prefix_range_seek",
            "SELECT key, value
             FROM meta
             WHERE key >= 'cb_test:' AND key < 'cb_test;'
             ORDER BY key ASC;",
        ),
        (
            "recent_activity_by_categories_single",
            "SELECT id, created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
             FROM activity_log
             WHERE category IN ('sync')
             ORDER BY id DESC
             LIMIT 50;",
        ),
        (
            "recent_activity_by_categories_multi",
            "SELECT id, created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
             FROM activity_log
             WHERE category IN ('sync', 'file_uploaded')
             ORDER BY id DESC
             LIMIT 50;",
        ),
        (
            "claim_next_pending_op",
            "SELECT id FROM pending_operations
             WHERE priority >= -2147483648
               AND priority <= 5
               AND status IN ('queued', 'preempted')
               AND (not_before IS NULL OR not_before <= '2026-12-23T00:00:00Z')
             ORDER BY priority ASC,
                      CASE status WHEN 'preempted' THEN 0 ELSE 1 END ASC,
                      id ASC
             LIMIT 1;",
        ),
        (
            "transfer_sessions_by_root_after_dropping_redundant_idx",
            "SELECT rel_path, expires_at FROM transfer_sessions WHERE sync_root_id = 1;",
        ),
        (
            "rejected_uploads_by_root_after_dropping_redundant_idx",
            "SELECT rel_path, message
             FROM rejected_uploads
             WHERE sync_root_id = 1
             ORDER BY rel_path ASC;",
        ),
        (
            "split_backups_by_root_after_dropping_redundant_idx",
            "SELECT id, rel_path
             FROM split_backups
             WHERE sync_root_id = 1
             ORDER BY rel_path ASC;",
        ),
        (
            "split_backups_exact_root_rel_path",
            "SELECT id, rel_path
             FROM split_backups
             WHERE sync_root_id = 1 AND rel_path = 'Datasets/big.tar';",
        ),
        (
            "split_backups_by_folder_box_id",
            "SELECT id, rel_path
             FROM split_backups
             WHERE split_folder_box_id = 'split-dir-001';",
        ),
        (
            "tracked_remote_name_partial_index_by_root",
            "SELECT rel_path, remote_name
             FROM tracked_items
             WHERE sync_root_id = 1 AND remote_name IS NOT NULL;",
        ),
        (
            "tracked_remote_name_partial_index_by_parent",
            "SELECT box_id, rel_path, remote_name
             FROM tracked_items
             WHERE sync_root_id = 1 AND parent_box_id = 'dir_001' AND remote_name IS NOT NULL;",
        ),
        (
            "alert_incidents_open_due",
            "SELECT incident_key
             FROM alert_incidents
             WHERE status = 'open' AND next_notify_at <= '2026-12-23T00:00:00Z';",
        ),
        (
            "list_direct_tracked_subfolders_by_parent",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE parent_box_id = 'dir_001' AND sync_root_id = 1 AND item_type = 'folder'
             ORDER BY name ASC;",
        ),
        (
            "list_direct_tracked_subfolders_by_parent_legacy_null_subfolder",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = 1
               AND parent_box_id IS NULL
               AND item_type = 'folder'
               AND rel_path >= 'Dept/'
               AND rel_path < 'Dept0'
               AND instr(substr(rel_path, 6), '/') = 0
             ORDER BY rel_path ASC;",
        ),
        (
            "list_direct_tracked_subfolders_by_parent_legacy_null_root",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = 1
               AND parent_box_id IS NULL
               AND item_type = 'folder'
               AND instr(rel_path, '/') = 0
             ORDER BY rel_path ASC;",
        ),
        (
            "rebind_dirty_staging_exact",
            "SELECT id, rel_path FROM dirty_staging_files
             WHERE sync_root_id = 1 AND rel_path = 'Dept'
             ORDER BY id ASC;",
        ),
        (
            "rebind_dirty_staging_prefix_range",
            "SELECT id, rel_path FROM dirty_staging_files
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
             ORDER BY rel_path ASC, id ASC;",
        ),
        (
            "rebind_pinned_items_exact",
            "SELECT id, rel_path FROM pinned_items
             WHERE sync_root_id = 1 AND rel_path = 'Dept'
             ORDER BY id ASC;",
        ),
        (
            "rebind_pinned_items_prefix_range",
            "SELECT id, rel_path FROM pinned_items
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
             ORDER BY rel_path ASC, id ASC;",
        ),
        (
            "count_queued_pending_operations_covering_index",
            "SELECT COUNT(*) FROM pending_operations WHERE status IN ('queued', 'preempted');",
        ),
        (
            "has_pending_operation_with_priority_lte_covering_index",
            "SELECT 1 FROM pending_operations
             WHERE priority <= 5 AND status IN ('queued', 'preempted')
             LIMIT 1;",
        ),
        (
            "next_pending_operation_not_before_indexed",
            "SELECT MIN(not_before) FROM pending_operations
             WHERE priority <= 5
               AND status IN ('queued', 'preempted')
               AND not_before IS NOT NULL;",
        ),
        (
            "relocate_rejected_uploads_prefix_range",
            "UPDATE OR REPLACE rejected_uploads
             SET rel_path = 'New/' || substr(rel_path, 6), updated_at = '2026-12-23T00:00:00Z'
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0';",
        ),
        (
            "relocate_split_backups_prefix_range",
            "UPDATE OR REPLACE split_backups
             SET rel_path = 'New/' || substr(rel_path, 6), updated_at = '2026-12-23T00:00:00Z'
             WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0';",
        ),
        (
            "relocate_exclusion_rules_prefix_range",
            "UPDATE OR IGNORE exclusion_rules
             SET pattern = 'New/' || substr(pattern, 6)
             WHERE sync_root_id = 1 AND rule_type = 'rel_path' AND pattern >= 'Dept/' AND pattern < 'Dept0';",
        ),
        (
            "has_dirty_staging_with_path_indexed",
            "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = '/tmp/stg/1.bin');",
        ),
        (
            "direct_files_in_name_range_typed_cached",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE parent_box_id = 'dir_001' AND sync_root_id = 1 AND item_type = 'file'
               AND name > 'a.txt' AND name <= 'm.txt'
             ORDER BY name ASC;",
        ),
        (
            "direct_files_in_name_range_legacy_null_parent_cached",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = 1 AND parent_box_id IS NULL AND item_type = 'file'
               AND rel_path > 'Dept/a.txt' AND rel_path <= 'Dept/m.txt'
               AND instr(substr(rel_path, 6), '/') = 0
             ORDER BY rel_path ASC;",
        ),
        (
            "direct_tracked_subfolders_root_sql_filtered",
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = 1
               AND item_type = 'folder'
               AND instr(rel_path, '/') = 0
             ORDER BY rel_path ASC;",
        ),
        (
            "direct_rejected_files_in_name_range_window",
            "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                    signature, message, created_at, updated_at
             FROM rejected_uploads
             WHERE sync_root_id = 1 AND item_type = 'file'
               AND rel_path > 'Dept/a.txt' AND rel_path <= 'Dept/m.txt'
               AND instr(substr(rel_path, 6), '/') = 0
             ORDER BY rel_path ASC;",
        ),
        (
            "list_split_folder_box_ids_for_root",
            "SELECT split_folder_box_id FROM split_backups WHERE sync_root_id = 1;",
        ),
    ];

    for (label, sql) in hot_queries {
        assert_uses_index_without_full_table_scan(&store, label, sql);
    }

    // Order-only queries and no-temp-B-tree guards for specific indexes.
    assert_query_plan_contains_without_temp_btree(
        &store,
        "list_meta_by_prefix_no_temp_btree",
        "SELECT key, value FROM meta WHERE key >= 'cb_test:' AND key < 'cb_test;' ORDER BY key ASC;",
        "SEARCH meta USING INDEX sqlite_autoindex_meta_1",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "recent_activity_by_categories_single_no_temp_btree",
        "SELECT id, created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
         FROM activity_log
         WHERE category IN ('sync')
         ORDER BY id DESC
         LIMIT 50;",
        "idx_activity_log_category_id",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "list_recent_rejected_uploads_uses_updated_index_no_temp_btree",
        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                signature, message, created_at, updated_at
         FROM rejected_uploads
         ORDER BY updated_at DESC, id DESC
         LIMIT 50;",
        "idx_rejected_uploads_updated",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "list_direct_tracked_subfolders_by_parent_no_temp_btree",
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE parent_box_id = 'dir_001' AND sync_root_id = 1 AND item_type = 'folder'
         ORDER BY name ASC;",
        "idx_tracked_items_parent_v3",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "list_direct_tracked_subfolders_by_parent_legacy_null_subfolder_no_temp_btree",
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE sync_root_id = 1
           AND parent_box_id IS NULL
           AND item_type = 'folder'
           AND rel_path >= 'Dept/'
           AND rel_path < 'Dept0'
           AND instr(substr(rel_path, 6), '/') = 0
         ORDER BY rel_path ASC;",
        "idx_tracked_items_null_parent",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "list_direct_tracked_subfolders_by_parent_legacy_null_root_no_temp_btree",
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE sync_root_id = 1
           AND parent_box_id IS NULL
           AND item_type = 'folder'
           AND instr(rel_path, '/') = 0
         ORDER BY rel_path ASC;",
        "idx_tracked_items_null_parent",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "tracked_remote_name_partial_index_used",
        "SELECT rel_path, remote_name FROM tracked_items WHERE sync_root_id = 1 AND remote_name IS NOT NULL;",
        "idx_tracked_items_remote_name",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "alert_incidents_due_uses_status_next_index",
        "SELECT incident_key FROM alert_incidents WHERE status = 'open' AND next_notify_at <= '2026-12-23T00:00:00Z';",
        "idx_alert_incidents_status_next",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "rejected_uploads_by_root_uses_unique_index_no_temp_btree",
        "SELECT rel_path, message FROM rejected_uploads WHERE sync_root_id = 1 ORDER BY rel_path ASC;",
        "sqlite_autoindex_rejected_uploads_1",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "split_backups_by_root_uses_unique_index_no_temp_btree",
        "SELECT id, rel_path FROM split_backups WHERE sync_root_id = 1 ORDER BY rel_path ASC;",
        "sqlite_autoindex_split_backups_1",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "transfer_sessions_by_root_uses_composite_index",
        "SELECT rel_path, expires_at FROM transfer_sessions WHERE sync_root_id = 1;",
        "idx_transfer_sessions_root_rel",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "rebind_dirty_staging_prefix_no_temp_btree",
        "SELECT id, rel_path FROM dirty_staging_files
         WHERE sync_root_id = 1 AND rel_path >= 'Dept/' AND rel_path < 'Dept0'
         ORDER BY rel_path ASC;",
        "sqlite_autoindex_dirty_staging_files_1",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "count_queued_pending_operations_uses_status_sched_index",
        "SELECT COUNT(*) FROM pending_operations WHERE status IN ('queued', 'preempted');",
        "idx_pending_ops_status_sched",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "has_pending_operation_with_priority_lte_uses_status_sched_index",
        "SELECT 1 FROM pending_operations
         WHERE priority <= 5 AND status IN ('queued', 'preempted')
         LIMIT 1;",
        "idx_pending_ops_status_sched",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "has_dirty_staging_with_path_uses_covering_index",
        "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = '/tmp/stg/1.bin');",
        "COVERING INDEX idx_dirty_staging_path",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "direct_files_in_name_range_typed_uses_parent_v3_no_temp_btree",
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE parent_box_id = 'dir_001' AND sync_root_id = 1 AND item_type = 'file'
           AND name > 'a.txt' AND name <= 'm.txt'
         ORDER BY name ASC;",
        "idx_tracked_items_parent_v3",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "direct_files_in_name_range_legacy_uses_null_parent_no_temp_btree",
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE sync_root_id = 1 AND parent_box_id IS NULL AND item_type = 'file'
           AND rel_path > 'Dept/a.txt' AND rel_path <= 'Dept/m.txt'
           AND instr(substr(rel_path, 6), '/') = 0
         ORDER BY rel_path ASC;",
        "idx_tracked_items_null_parent",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "direct_tracked_subfolders_root_filtered_uses_root_folders_no_temp_btree",
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE sync_root_id = 1 AND item_type = 'folder' AND instr(rel_path, '/') = 0
         ORDER BY rel_path ASC;",
        "idx_tracked_items_root_folders",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "direct_rejected_files_in_name_range_uses_unique_index_no_temp_btree",
        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                signature, message, created_at, updated_at
         FROM rejected_uploads
         WHERE sync_root_id = 1 AND item_type = 'file'
           AND rel_path > 'Dept/a.txt' AND rel_path <= 'Dept/m.txt'
           AND instr(substr(rel_path, 6), '/') = 0
         ORDER BY rel_path ASC;",
        "sqlite_autoindex_rejected_uploads_1",
    );
    assert_query_plan_contains_without_temp_btree(
        &store,
        "list_split_folder_box_ids_for_root_uses_unique_index",
        "SELECT split_folder_box_id FROM split_backups WHERE sync_root_id = 1;",
        "sqlite_autoindex_split_backups_1",
    );
}

#[test]
fn test_dirty_staging_path_index_created_on_fresh_upgrade_and_legacy_v3_migration() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("dirty_staging_idx.sqlite");
    let stg_path = tmp.path().join("staging/item-1.stg").display().to_string();

    // 1. Fresh DB creates `idx_dirty_staging_path` and serves `has_dirty_staging_with_path`.
    let store = StateStore::open(&db_path).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Online".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: tmp.path().join("Online").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-dirty-idx".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    store
        .upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id: root.id,
            rel_path: "docs/draft.txt".to_string(),
            parent_box_id: "0".to_string(),
            box_file_id: Some("f-1".to_string()),
            base_etag: Some("1".to_string()),
            base_sha1: None,
            content_modified_at: None,
            staging_path: stg_path.clone(),
            size: 12,
            local_mtime_ns: 100,
            dirty_state: DirtyStagingState::PendingUpload,
            rejection_reason: None,
            last_error: None,
        })
        .unwrap();
    assert!(store.has_dirty_staging_with_path(&stg_path).unwrap());
    assert!(!store
        .has_dirty_staging_with_path("/nonexistent/staging.bin")
        .unwrap());
    assert_query_plan_contains_without_temp_btree(
        &store,
        "fresh_db_dirty_staging_path_index",
        "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = '/tmp/x');",
        "COVERING INDEX idx_dirty_staging_path",
    );
    drop(store);

    // 2. Existing DB missing `idx_dirty_staging_path` automatically creates it on reopen.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch("DROP INDEX idx_dirty_staging_path;")
            .unwrap();
    }
    let upgraded = StateStore::open(&db_path).unwrap();
    upgraded.integrity_check().unwrap();
    assert!(upgraded.has_dirty_staging_with_path(&stg_path).unwrap());
    assert_query_plan_contains_without_temp_btree(
        &upgraded,
        "upgraded_db_dirty_staging_path_index",
        "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = '/tmp/x');",
        "COVERING INDEX idx_dirty_staging_path",
    );
    drop(upgraded);

    // 3. Legacy pre-v4 DB (table recreated by `migrate_v3_rejected_uploads_if_needed` AFTER
    //    `SCHEMA_SQL`) also retains `idx_dirty_staging_path` and preserves existing rows.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TABLE dirty_staging_files;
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
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
        raw.execute(
            "INSERT INTO dirty_staging_files (
                 sync_root_id, rel_path, parent_box_id, box_file_id, staging_path,
                 size, local_mtime_ns, dirty_state, created_at, updated_at
             ) VALUES (?1, 'docs/legacy.txt', '0', 'f-legacy', ?2, 5, 1, 'pending_upload', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');",
            rusqlite::params![root.id, stg_path],
        )
        .unwrap();
    }
    let migrated = StateStore::open(&db_path).unwrap();
    migrated.integrity_check().unwrap();
    assert!(migrated.has_dirty_staging_with_path(&stg_path).unwrap());
    assert_query_plan_contains_without_temp_btree(
        &migrated,
        "legacy_v3_migrated_db_dirty_staging_path_index",
        "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = '/tmp/x');",
        "COVERING INDEX idx_dirty_staging_path",
    );
}

#[test]
fn test_query_plan_guards_populated_analyzed_dirty_staging_path_and_subfolders_by_parent() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("populated_plan_guard.sqlite");
    let store = StateStore::open(&db_path).unwrap();

    let two_way_root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "MainTwoWay".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("MainTwoWay").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-plan-two-way".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let online_root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "900".to_string(),
            name: "OnlineMount".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: tmp.path().join("OnlineMount").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-plan-online".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let now_s = format_utc(Utc::now());
    let mut items = Vec::with_capacity(2_100);
    for d in 0..20 {
        let dept = format!("Dept_{d:02}");
        let dept_id = format!("dir_dept_{d:02}");
        items.push(TrackedItem {
            box_id: dept_id.clone(),
            sync_root_id: two_way_root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: dept.clone(),
            name: dept.clone(),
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
        for s in 0..5 {
            let sub_name = format!("Sub_{s:02}");
            let sub_rel = format!("{dept}/{sub_name}");
            let sub_id = format!("dir_sub_{d:02}_{s:02}");
            items.push(TrackedItem {
                box_id: sub_id.clone(),
                sync_root_id: two_way_root.id,
                parent_box_id: Some(dept_id.clone()),
                item_type: ItemType::Folder,
                rel_path: sub_rel.clone(),
                name: sub_name,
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
            for f in 0..18 {
                let fname = format!("file_{f:02}.dat");
                items.push(TrackedItem {
                    box_id: format!("file_{d:02}_{s:02}_{f:02}"),
                    sync_root_id: two_way_root.id,
                    parent_box_id: Some(sub_id.clone()),
                    item_type: ItemType::File,
                    rel_path: format!("{sub_rel}/{fname}"),
                    name: fname,
                    size: 4096,
                    sha1: Some(format!("{:040x}", d * 1000 + s * 100 + f)),
                    etag: Some("1".to_string()),
                    remote_modified_at: Some(now_s.clone()),
                    local_mtime_ns: Some(1_700_000_000_000_000_000),
                    local_dev: Some(1),
                    local_ino: Some((d * 1000 + s * 100 + f + 1) as i64),
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now_s.clone()),
                    updated_at: now_s.clone(),
                    remote_name: None,
                });
            }
        }
    }
    // Include legacy `parent_box_id IS NULL` folders at root and nested levels so `ANALYZE`
    // builds realistic stats for `idx_tracked_items_null_parent`.
    for idx in 0..3 {
        let root_legacy = format!("LegacyRoot_{idx:02}");
        items.push(TrackedItem {
            box_id: format!("legacy_root_{idx:02}"),
            sync_root_id: two_way_root.id,
            parent_box_id: None,
            item_type: ItemType::Folder,
            rel_path: root_legacy.clone(),
            name: root_legacy,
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
        let sub_legacy_name = format!("LegacySub_{idx:02}");
        items.push(TrackedItem {
            box_id: format!("legacy_sub_{idx:02}"),
            sync_root_id: two_way_root.id,
            parent_box_id: None,
            item_type: ItemType::Folder,
            rel_path: format!("Dept_03/{sub_legacy_name}"),
            name: sub_legacy_name,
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
    store.bulk_upsert_tracked_items(&items).unwrap();

    let mut target_staging_path = String::new();
    for i in 0..200 {
        let stg = tmp
            .path()
            .join(format!("staging/staged_{i:03}.bin"))
            .display()
            .to_string();
        if i == 137 {
            target_staging_path = stg.clone();
        }
        store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: online_root.id,
                rel_path: format!("drafts/doc_{i:03}.txt"),
                parent_box_id: "900".to_string(),
                box_file_id: Some(format!("online_f_{i:03}")),
                base_etag: Some("1".to_string()),
                base_sha1: None,
                content_modified_at: None,
                staging_path: stg,
                size: 128 + i as u64,
                local_mtime_ns: 1_700_000_000_000 + i as i64,
                dirty_state: DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            })
            .unwrap();
    }
    drop(store);

    // Populate `sqlite_stat1` so SQLite's cost-based query planner makes cardinality-aware choices.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch("ANALYZE;").unwrap();
    }
    let analyzed = StateStore::open(&db_path).unwrap();

    // 1. Exact SQL executed by `StateStore::has_dirty_staging_with_path` (`db/hydration.rs`):
    //    must use `idx_dirty_staging_path` (never `SCAN dirty_staging_files`).
    let has_dirty_sql = format!(
        "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = '{}');",
        target_staging_path.replace('\'', "''")
    );
    assert_uses_index_without_full_table_scan(
        &analyzed,
        "populated_has_dirty_staging_with_path",
        &has_dirty_sql,
    );
    assert_query_plan_contains_without_temp_btree(
        &analyzed,
        "populated_has_dirty_staging_with_path_covering_idx",
        &has_dirty_sql,
        "COVERING INDEX idx_dirty_staging_path",
    );
    assert!(analyzed
        .has_dirty_staging_with_path(&target_staging_path)
        .unwrap());
    assert!(!analyzed
        .has_dirty_staging_with_path("/nonexistent/staged_999.bin")
        .unwrap());

    // 2. Exact SQL shapes executed by `StateStore::list_direct_tracked_subfolders_by_parent`
    //    (`db/tracked.rs`): primary query + both legacy `parent_box_id IS NULL` branches.
    let subfolders_primary_sql = format!(
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE parent_box_id = 'dir_dept_03' AND sync_root_id = {} AND item_type = 'folder'
         ORDER BY name ASC;",
        two_way_root.id
    );
    assert_uses_index_without_full_table_scan(
        &analyzed,
        "populated_list_direct_tracked_subfolders_by_parent_primary",
        &subfolders_primary_sql,
    );
    assert_query_plan_contains_without_temp_btree(
        &analyzed,
        "populated_list_direct_tracked_subfolders_by_parent_primary_idx",
        &subfolders_primary_sql,
        "idx_tracked_items_parent_v3",
    );

    let subfolders_legacy_sub_sql = format!(
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE sync_root_id = {}
           AND parent_box_id IS NULL
           AND item_type = 'folder'
           AND rel_path >= 'Dept_03/'
           AND rel_path < 'Dept_030'
           AND instr(substr(rel_path, 9), '/') = 0
         ORDER BY rel_path ASC;",
        two_way_root.id
    );
    assert_uses_index_without_full_table_scan(
        &analyzed,
        "populated_list_direct_tracked_subfolders_by_parent_legacy_sub",
        &subfolders_legacy_sub_sql,
    );
    assert_query_plan_contains_without_temp_btree(
        &analyzed,
        "populated_list_direct_tracked_subfolders_by_parent_legacy_sub_idx",
        &subfolders_legacy_sub_sql,
        "idx_tracked_items_null_parent",
    );

    let subfolders_legacy_root_sql = format!(
        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                sync_state, last_synced_at, updated_at, remote_name
         FROM tracked_items
         WHERE sync_root_id = {}
           AND parent_box_id IS NULL
           AND item_type = 'folder'
           AND instr(rel_path, '/') = 0
         ORDER BY rel_path ASC;",
        two_way_root.id
    );
    assert_uses_index_without_full_table_scan(
        &analyzed,
        "populated_list_direct_tracked_subfolders_by_parent_legacy_root",
        &subfolders_legacy_root_sql,
    );
    assert_query_plan_contains_without_temp_btree(
        &analyzed,
        "populated_list_direct_tracked_subfolders_by_parent_legacy_root_idx",
        &subfolders_legacy_root_sql,
        "idx_tracked_items_null_parent",
    );

    // Runtime parity on the populated DB across root and subfolder (including legacy NULL-parent rows).
    let root_by_parent = analyzed
        .list_direct_tracked_subfolders_by_parent(two_way_root.id, "0", "")
        .unwrap();
    let root_by_prefix = analyzed
        .list_direct_tracked_subfolders(two_way_root.id, "")
        .unwrap();
    assert_eq!(root_by_parent.len(), 23);
    assert_eq!(root_by_parent, root_by_prefix);

    let dept03_by_parent = analyzed
        .list_direct_tracked_subfolders_by_parent(two_way_root.id, "dir_dept_03", "Dept_03")
        .unwrap();
    let dept03_by_prefix = analyzed
        .list_direct_tracked_subfolders(two_way_root.id, "Dept_03")
        .unwrap();
    assert_eq!(dept03_by_parent.len(), 8);
    assert_eq!(dept03_by_parent, dept03_by_prefix);
}

#[test]
fn test_alert_resolve_noop_never_poisons_hint_subfolders_by_parent_parity_and_v6_migration() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("hints_and_migration.sqlite");
    let store = StateStore::open(&db_path).unwrap();
    let now = Utc::now();

    // 1. Fresh empty DB starts with all empty-table hints false; resolve no-ops MUST NEVER poison
    //    `may_have_pending_alert_work()` back to true!
    assert!(!store.may_have_pending_alert_work());
    assert!(!store.may_have_rejected_uploads());
    assert!(!store.may_have_pinned_items());
    assert!(!store.may_have_any_dirty_staging());
    assert!(!store.may_have_dirty_staging());
    assert!(!store.may_have_pending_operations());

    assert!(!store.resolve_alert_incident("daemon_error", now).unwrap());
    assert!(
        !store.may_have_pending_alert_work(),
        "0-row resolve_alert_incident must never poison alert hint to true"
    );
    assert_eq!(
        store
            .resolve_alert_incidents_by_prefix_except("sync_failure:", &HashSet::new(), now)
            .unwrap(),
        0
    );
    assert!(
        !store.may_have_pending_alert_work(),
        "0-row resolve_alert_incidents_by_prefix_except must never poison alert hint to true"
    );

    // Open an un-emailed incident, verify 0-row resolve of another key keeps hint true, then
    // resolve the real incident and verify hint clears cleanly and stays false on repeated no-ops.
    let key = AlertIncidentKind::DaemonError.global_key();
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                key.clone(),
                AlertIncidentKind::DaemonError,
                None,
                "Disk full",
                "Details",
            ),
            now,
        )
        .unwrap();
    assert!(store.may_have_pending_alert_work());
    assert!(!store.resolve_alert_incident("other_key", now).unwrap());
    assert!(store.may_have_pending_alert_work());
    assert_eq!(
        store
            .resolve_alert_incidents_by_prefix_except("unrelated:", &HashSet::new(), now)
            .unwrap(),
        0
    );
    assert!(store.may_have_pending_alert_work());

    assert!(store.resolve_alert_incident(&key, now).unwrap());
    assert!(
        !store.may_have_pending_alert_work(),
        "resolving the sole un-emailed open incident must clear alert hint to false"
    );
    assert!(!store.resolve_alert_incident(&key, now).unwrap());
    assert!(!store.may_have_pending_alert_work());

    // Open + deliver + resolve -> pending All Clear keeps hint true even when prefix resolve sees
    // 0 open rows; once All Clear is marked sent, hint clears and stays false on no-op resolves.
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                key.clone(),
                AlertIncidentKind::DaemonError,
                None,
                "Disk full again",
                "Details 2",
            ),
            now,
        )
        .unwrap();
    store
        .mark_alert_incidents_delivered(std::slice::from_ref(&key), now + Duration::hours(24), now)
        .unwrap();
    assert!(store.resolve_alert_incident(&key, now).unwrap());
    assert!(store.may_have_pending_alert_work());
    assert_eq!(
        store
            .resolve_alert_incidents_by_prefix_except("daemon_error", &HashSet::new(), now)
            .unwrap(),
        0
    );
    assert!(store.may_have_pending_alert_work());
    store
        .mark_alert_incidents_resolved_notified(std::slice::from_ref(&key), now)
        .unwrap();
    assert!(!store.may_have_pending_alert_work());
    assert!(!store.resolve_alert_incident(&key, now).unwrap());
    assert!(!store.may_have_pending_alert_work());

    // 2. Multi-handle same-file hint synchronization (simulates running daemon + test/helper
    //    StateStore opening the same SQLite path in-process) + lifecycle clearing.
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "MainBox".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("MainBox").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-hints-parity".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let store2 = StateStore::open(&db_path).unwrap();
    store2
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "docs/bad.bin".to_string(),
            item_type: ItemType::File,
            size: 123,
            mtime_ns: 456,
            reason: UploadRejectionReason::Forbidden,
            message: "403 Forbidden".to_string(),
        })
        .unwrap();
    assert!(store.may_have_rejected_uploads());
    assert_eq!(store.count_rejected_uploads().unwrap(), 1);
    assert!(store
        .delete_rejected_upload(root.id, "docs/bad.bin")
        .unwrap());
    assert!(!store.may_have_rejected_uploads());
    assert!(!store2.may_have_rejected_uploads());

    store2
        .upsert_pinned_item(&NewPinnedItem {
            sync_root_id: root.id,
            box_id: "pin-1".to_string(),
            item_type: ItemType::File,
            rel_path: "docs/keep.pdf".to_string(),
            pinned_path: None,
            expected_size: Some(42),
            expected_sha1: None,
            expected_etag: Some("1".to_string()),
            hydrated: false,
        })
        .unwrap();
    assert!(store.may_have_pinned_items());
    assert!(store
        .is_item_pinned(root.id, Some("pin-1"), "docs/keep.pdf")
        .unwrap());
    assert!(store
        .delete_pinned_item_by_box_id(root.id, "pin-1")
        .unwrap());
    assert!(!store.may_have_pinned_items());

    let dirty = store2
        .upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id: root.id,
            rel_path: "docs/offline.txt".to_string(),
            parent_box_id: "0".to_string(),
            box_file_id: None,
            base_etag: None,
            base_sha1: None,
            content_modified_at: None,
            staging_path: tmp.path().join("offline.stg").display().to_string(),
            size: 10,
            local_mtime_ns: 100,
            dirty_state: DirtyStagingState::Rejected,
            rejection_reason: Some(UploadRejectionReason::Forbidden),
            last_error: Some("read-only".to_string()),
        })
        .unwrap();
    assert!(store.may_have_any_dirty_staging());
    assert!(!store.may_have_dirty_staging());
    assert_eq!(store.list_dirty_staging_for_root(root.id).unwrap().len(), 1);
    assert!(store.delete_dirty_staging_file(dirty.id).unwrap());
    assert!(!store.may_have_any_dirty_staging());
    assert!(!store.may_have_dirty_staging());

    let op = store2
        .enqueue_pending_operation(&NewPendingOperation {
            priority: OP_PRIORITY_INCREMENTAL_SYNC,
            op_kind: "local_watch_sync".to_string(),
            dedup_key: "watch:1".to_string(),
            sync_root_id: Some(root.id),
            label: "Sync".to_string(),
            payload_json: "{}".to_string(),
        })
        .unwrap();
    assert!(store.may_have_pending_operations());
    let claimed = store
        .claim_next_pending_operation(OP_PRIORITY_INCREMENTAL_SYNC, now)
        .unwrap()
        .expect("should claim enqueued op");
    assert_eq!(claimed.id, op.id);
    // While running, queued count is 0, yet the table is still non-empty so hint stays true!
    assert_eq!(store.count_queued_pending_operations().unwrap(), 0);
    assert!(store.may_have_pending_operations());
    store
        .requeue_pending_operation_with_backoff(op.id, "retry", now + Duration::seconds(60))
        .unwrap();
    assert!(store
        .claim_next_pending_operation(OP_PRIORITY_INCREMENTAL_SYNC, now)
        .unwrap()
        .is_none());
    assert!(
        store.may_have_pending_operations(),
        "deferred backoff op must keep pending_operations hint true"
    );
    assert!(store.complete_pending_operation(op.id).unwrap());
    assert!(!store.may_have_pending_operations());
    drop(store2);

    // 3. `list_meta_by_prefix` / `delete_meta_by_prefix` UTF-8 range bounds (ASCII, Unicode,
    //    surrogate-adjacent `\u{D7FF}`, max scalar `\u{10FFFF}`, empty prefix).
    store.set_meta("pfx:a", "1").unwrap();
    store.set_meta("pfx:b", "2").unwrap();
    store.set_meta("pfx;sibling", "keep").unwrap();
    store.set_meta("תיקייה:1", "he1").unwrap();
    store.set_meta("תיקייה;other", "he_keep").unwrap();
    store.set_meta("\u{D7FF}x", "surr_adj").unwrap();
    store.set_meta("\u{E000}x", "after_surr").unwrap();
    store.set_meta("\u{10FFFF}tail", "max_cp").unwrap();
    assert_eq!(
        store.list_meta_by_prefix("pfx:").unwrap(),
        vec![
            ("pfx:a".to_string(), "1".to_string()),
            ("pfx:b".to_string(), "2".to_string()),
        ]
    );
    assert_eq!(
        store.list_meta_by_prefix("תיקייה:").unwrap(),
        vec![("תיקייה:1".to_string(), "he1".to_string())]
    );
    assert_eq!(
        store.list_meta_by_prefix("\u{D7FF}").unwrap(),
        vec![("\u{D7FF}x".to_string(), "surr_adj".to_string())]
    );
    assert_eq!(
        store.list_meta_by_prefix("\u{10FFFF}").unwrap(),
        vec![("\u{10FFFF}tail".to_string(), "max_cp".to_string())]
    );
    assert_eq!(store.delete_meta_by_prefix("pfx:").unwrap(), 2);
    assert!(store.list_meta_by_prefix("pfx:").unwrap().is_empty());
    assert_eq!(
        store.get_meta("pfx;sibling").unwrap().as_deref(),
        Some("keep")
    );

    // 4. `list_direct_tracked_subfolders_by_parent` 100% parity with `list_direct_tracked_subfolders`
    //    including legacy `parent_box_id IS NULL` rows, nested grandchildren, files, and stale parent_box_id.
    let now_s = format_utc(now);
    let mk = |box_id: &str, parent: Option<&str>, ty: ItemType, rel: &str| TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: parent.map(str::to_string),
        item_type: ty,
        rel_path: rel.to_string(),
        name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
        size: if ty == ItemType::File { 64 } else { 0 },
        sha1: None,
        etag: Some("1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now_s.clone()),
        updated_at: now_s.clone(),
        remote_name: None,
    };
    store
        .bulk_upsert_tracked_items(&[
            mk("dir-alpha", Some("0"), ItemType::Folder, "Alpha"),
            mk("dir-beta-legacy", None, ItemType::Folder, "BetaLegacy"),
            mk("dir-gamma", Some("0"), ItemType::Folder, "Gamma"),
            mk("file-top", Some("0"), ItemType::File, "readme.txt"),
            mk(
                "dir-a-sub1",
                Some("dir-alpha"),
                ItemType::Folder,
                "Alpha/Sub1",
            ),
            mk(
                "dir-a-sub2-legacy",
                None,
                ItemType::Folder,
                "Alpha/Sub2Legacy",
            ),
            mk(
                "file-a-doc",
                Some("dir-alpha"),
                ItemType::File,
                "Alpha/doc.txt",
            ),
            mk(
                "dir-a-deep",
                Some("dir-a-sub1"),
                ItemType::Folder,
                "Alpha/Sub1/Deep",
            ),
            mk(
                "dir-a-deep-legacy",
                None,
                ItemType::Folder,
                "Alpha/Sub1/DeepLegacy",
            ),
            // Stale/synthetic parent_box_id="0" on a nested path must NOT leak into root direct list.
            mk(
                "dir-stale-nested",
                Some("0"),
                ItemType::Folder,
                "Gamma/NestedWithStaleParent",
            ),
        ])
        .unwrap();

    assert_eq!(
        store
            .list_direct_tracked_subfolders_by_parent(root.id, "0", "")
            .unwrap(),
        store.list_direct_tracked_subfolders(root.id, "").unwrap()
    );
    assert_eq!(
        store
            .list_direct_tracked_subfolders_by_parent(root.id, "dir-alpha", "Alpha")
            .unwrap(),
        store
            .list_direct_tracked_subfolders(root.id, "Alpha")
            .unwrap()
    );
    assert_eq!(
        store
            .list_direct_tracked_subfolders_by_parent(root.id, "dir-a-sub1", "Alpha/Sub1")
            .unwrap(),
        store
            .list_direct_tracked_subfolders(root.id, "Alpha/Sub1")
            .unwrap()
    );

    // 5. `preview_matching_tracked_items` with nested `.boxignore` overrides (`HashMap` ancestor walk).
    let root_dir = tmp.path().join("MainBox");
    fs::create_dir_all(root_dir.join("Alpha/Sub1")).unwrap();
    fs::write(root_dir.join("Alpha/.boxignore"), "*.tmp\n").unwrap();
    fs::write(root_dir.join("Alpha/Sub1/.boxignore"), "!keep.log\n").unwrap();
    store
        .bulk_upsert_tracked_items(&[
            mk(
                "f-log-drop",
                Some("dir-a-sub1"),
                ItemType::File,
                "Alpha/Sub1/drop.log",
            ),
            mk(
                "f-log-keep",
                Some("dir-a-sub1"),
                ItemType::File,
                "Alpha/Sub1/keep.log",
            ),
        ])
        .unwrap();
    let mut draft = IgnoreFilter::empty();
    draft.add_boxignore_file("", "*.log\n");
    let preview = store
        .preview_matching_tracked_items(&[(root.id, "MainBox".to_string(), draft)], 10)
        .unwrap();
    assert_eq!(preview.matched_files, 1);
    assert_eq!(
        preview.sample_paths,
        vec!["Alpha/Sub1/drop.log".to_string()]
    );

    // 6. `migrate_v6_drop_redundant_indexes_if_needed` drops legacy redundant single-column indexes
    //    on upgrade while preserving DB integrity and indexed query plans.
    drop(store);
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "
            CREATE INDEX IF NOT EXISTS idx_transfer_sessions_root ON transfer_sessions(sync_root_id);
            CREATE INDEX IF NOT EXISTS idx_rejected_uploads_root ON rejected_uploads(sync_root_id);
            CREATE INDEX IF NOT EXISTS idx_split_backups_root ON split_backups(sync_root_id);
            ",
        )
        .unwrap();
    }
    let reopened = StateStore::open(&db_path).unwrap();
    reopened.integrity_check().unwrap();
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let remaining: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index'
                   AND name IN (
                       'idx_transfer_sessions_root',
                       'idx_rejected_uploads_root',
                       'idx_split_backups_root'
                   );",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            remaining, 0,
            "migrate_v6_drop_redundant_indexes_if_needed must drop all 3 redundant indexes"
        );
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
