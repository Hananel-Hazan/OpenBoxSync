use super::alerts::{NewActivityEntry, RejectedUpload};
use super::crash_journal::confirm_transfers_conn;
use super::ignore::UntrackIgnoredReport;
use super::schema::reclaim_space_conn;
use super::wrapped_backups::UpsertWrappedBackup;
use super::TableHint;
use super::{
    format_utc, root_volume_uuid_key, DbError, DeselectReport, ItemType, StateStore, SyncState,
    TransferDirection, UploadRejectionReason,
};
use crate::ignore::{IgnoreFilter, BOXIGNORE_FILENAME};
use crate::platform::to_os_fs_path;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedItem {
    pub box_id: String,
    pub sync_root_id: i64,
    pub parent_box_id: Option<String>,
    pub item_type: ItemType,
    pub rel_path: String,
    pub name: String,
    pub size: i64,
    pub sha1: Option<String>,
    pub etag: Option<String>,
    pub remote_modified_at: Option<String>,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<i64>,
    pub local_ino: Option<i64>,
    pub sync_state: SyncState,
    pub last_synced_at: Option<String>,
    pub updated_at: String,
    /// Optional Box-safe mapped basename for opt-in `BackupUploadOnly` `SafeMap` items (`NULL` in
    /// SQLite = 0 bytes overhead for 99.999% of normal rows). `rel_path` and `name` always stay
    /// the exact local filesystem path/basename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferSession {
    pub session_id: String,
    pub sync_root_id: i64,
    pub box_item_id: Option<String>,
    pub rel_path: String,
    pub direction: TransferDirection,
    pub local_temp_path: Option<String>,
    pub total_size: i64,
    pub part_size: i64,
    pub completed_parts_json: String,
    pub etag: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Parameters for atomically relocating a moved/renamed tracked folder and rewriting all
/// descendant `rel_path` prefixes in a single SQLite transaction.
#[derive(Debug, Clone)]
pub struct FolderSubtreeRelocation<'a> {
    pub sync_root_id: i64,
    pub folder_box_id: &'a str,
    pub from_rel_path: &'a str,
    pub to_rel_path: &'a str,
    pub new_name: &'a str,
    pub new_parent_box_id: &'a str,
    pub etag: Option<&'a str>,
    pub remote_modified_at: Option<&'a str>,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<i64>,
    pub local_ino: Option<i64>,
    pub new_remote_name: Option<&'a str>,
}

/// Atomic SQLite commit payload for completing a single upload outcome (normal, mapped, or
/// gzip-wrapped): optionally deletes a superseded `box_id`, upserts `tracked_items`, optionally
/// records `wrapped_backup_items`, clears `rejected_uploads`, persists any pending
/// `.openboxsync-namemap.json` parent folder dirty flag, and optionally appends an `activity_log`
/// entry — all inside one WAL transaction so a crash can never leave partial state.
#[derive(Debug, Clone)]
pub struct UploadOutcomeCommit<'a> {
    pub tracked: &'a TrackedItem,
    pub wrapped_backup: Option<&'a UpsertWrappedBackup<'a>>,
    pub delete_old_box_id: Option<&'a str>,
    pub clear_rejected_rel_path: Option<&'a str>,
    pub pending_namemap_parent: Option<(&'a str, &'a str)>,
    pub activity: Option<&'a NewActivityEntry>,
}

/// Pre-fetched SQLite state for evaluating an entire batch of `QueryPathBadges` paths on one
/// `ActiveTwoWay` or `LowFreqClone` sync root inside a single SQLite mutex acquisition.
#[derive(Debug, Default)]
pub struct DiskRootBadgeBatchSnapshot {
    pub active_transfer_rels: Vec<String>,
    pub non_synced_items: Vec<(String, SyncState)>,
    pub rejected_uploads: Vec<(String, String)>,
    pub exact_tracked: std::collections::HashMap<String, TrackedItem>,
    pub has_file_under: std::collections::HashMap<String, bool>,
    pub small_subtrees: std::collections::HashMap<String, Option<Vec<TrackedItem>>>,
}

/// Minimal columns loaded per tracked item by [`StateStore::tracked_box_ids_where`] so
/// large-root filesystem verification pages avoid loading unused metadata strings or holding
/// a SQLite WAL read lock during filesystem `stat()` calls.
#[derive(Debug, Clone)]
pub struct TrackedItemCheck {
    pub box_id: String,
    pub item_type: ItemType,
    pub rel_path: String,
    pub size: i64,
    pub local_mtime_ns: Option<i64>,
    pub sync_state: SyncState,
}

pub(super) enum TrackedCleanup<'a> {
    AllInScope,
    OnlyBoxIds(&'a [String]),
}

pub(super) struct RootScopedCleanupOptions<'a> {
    pub(super) tracked: TrackedCleanup<'a>,
    pub(super) include_hydration: bool,
    pub(super) include_crash_journal: bool,
    pub(super) include_retry_issues: bool,
}

#[derive(Default)]
pub(super) struct RootScopedDeleteCounts {
    pub(super) tracked: usize,
    pub(super) sessions: usize,
    pub(super) rejected: usize,
    pub(super) splits: usize,
    pub(super) pinned: usize,
    pub(super) dirty: usize,
    pub(super) unconfirmed_transfers: usize,
    pub(super) unconfirmed_moves: usize,
    pub(super) withdrawn_uploads: usize,
    pub(super) kept_folders: usize,
    pub(super) blocked_changes: usize,
    pub(super) skipped_paths: usize,
}

impl StateStore {
    // --- tracked_items ---

    pub fn upsert_tracked_item(&self, item: &TrackedItem) -> Result<(), DbError> {
        let mut conn = self.lock_conn();
        let may_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        let _mapped_guard = item
            .remote_name
            .is_some()
            .then(|| self.hint(TableHint::MappedNames).begin_write_guard());
        let tx = conn.transaction()?;
        let confirmed = upsert_tracked_item_conn(&tx, item, may_unconfirmed)?;
        tx.commit()?;
        if confirmed > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(())
    }

    /// Atomically persists a completed upload outcome (`tracked_items`, optional superseded
    /// `box_id` deletion, optional `wrapped_backup_items`, optional `rejected_uploads` clear,
    /// optional `pending_namemap_parents` dirty parent marker, and optional `activity_log` row)
    /// inside a single SQLite WAL transaction.
    pub fn commit_upload_outcome(&self, commit: &UploadOutcomeCommit<'_>) -> Result<(), DbError> {
        let mut conn = self.lock_conn();
        let may_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        let _mapped_guard = commit
            .tracked
            .remote_name
            .is_some()
            .then(|| self.hint(TableHint::MappedNames).begin_write_guard());
        let _wrapped_guard = commit
            .wrapped_backup
            .is_some()
            .then(|| self.hint(TableHint::WrappedBackups).begin_write_guard());
        let tx = conn.transaction()?;

        if let Some(old_box_id) = commit.delete_old_box_id {
            if !old_box_id.is_empty() && old_box_id != commit.tracked.box_id {
                tx.execute("DELETE FROM tracked_items WHERE box_id = ?1;", [old_box_id])?;
            }
        }

        let confirmed = upsert_tracked_item_conn(&tx, commit.tracked, may_unconfirmed)?;

        if let Some(wrapped) = commit.wrapped_backup {
            let now = format_utc(Utc::now());
            tx.execute(
                "INSERT INTO wrapped_backup_items (
                    box_id, sync_root_id, content_encoding, original_size,
                    original_sha256, original_sha1, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(box_id) DO UPDATE SET
                    sync_root_id = excluded.sync_root_id,
                    content_encoding = excluded.content_encoding,
                    original_size = excluded.original_size,
                    original_sha256 = excluded.original_sha256,
                    original_sha1 = excluded.original_sha1,
                    updated_at = excluded.updated_at;",
                params![
                    wrapped.box_id,
                    wrapped.sync_root_id,
                    wrapped.content_encoding,
                    wrapped.original_size as i64,
                    wrapped.original_sha256,
                    wrapped.original_sha1,
                    now,
                ],
            )?;
        }

        let mut cleared_rejected = false;
        if let Some(rel_path) = commit.clear_rejected_rel_path {
            if self.may_have(TableHint::RejectedUploads) {
                cleared_rejected = tx.execute(
                    "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    params![commit.tracked.sync_root_id, rel_path],
                )? > 0;
            }
        }

        if let Some((parent_box_id, parent_rel)) = commit.pending_namemap_parent {
            let key = format!("pending_namemap_parents:{}", commit.tracked.sync_root_id);
            let existing_raw: Option<String> = tx
                .query_row("SELECT value FROM meta WHERE key = ?1;", [&key], |r| {
                    r.get(0)
                })
                .optional()?;
            let mut changed = existing_raw.is_none();
            let mut map: std::collections::BTreeMap<String, String> = existing_raw
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            if map
                .insert(parent_box_id.to_string(), parent_rel.to_string())
                .as_deref()
                != Some(parent_rel)
            {
                changed = true;
            }
            if changed {
                if let Ok(json) = serde_json::to_string(&map) {
                    let now = format_utc(Utc::now());
                    tx.execute(
                        "INSERT INTO meta (key, value, updated_at) VALUES (?1, ?2, ?3)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;",
                        params![key, json, now],
                    )?;
                }
            }
        }

        if let Some(entry) = commit.activity {
            let now = format_utc(Utc::now());
            tx.execute(
                "INSERT INTO activity_log (
                    created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
                params![
                    now,
                    entry.level.as_str(),
                    entry.category,
                    entry.sync_root_id,
                    entry.box_id,
                    entry.rel_path,
                    entry.message,
                    entry.details_json,
                ],
            )?;
        }

        tx.commit()?;
        if cleared_rejected {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        if confirmed > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(())
    }

    pub fn bulk_upsert_tracked_items(&self, items: &[TrackedItem]) -> Result<(), DbError> {
        let mut conn = self.lock_conn();
        let may_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        let _mapped_guard = items
            .iter()
            .any(|i| i.remote_name.is_some())
            .then(|| self.hint(TableHint::MappedNames).begin_write_guard());
        let tx = conn.transaction()?;
        let mut confirmed = 0usize;
        for item in items {
            confirmed += upsert_tracked_item_conn(&tx, item, may_unconfirmed)?;
        }
        tx.commit()?;
        if confirmed > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        if items.len() >= 1_000 {
            // Complete and truncate the multi-megabyte bulk-import WAL immediately so the next
            // small interactive write transaction never stalls on a deferred `walRestart` sync.
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(())
    }

    /// Atomically persists a batch of completed upload `TrackedItem` rows together with their
    /// `activity_log` rows inside **one** SQLite WAL transaction, reducing commit/fsync IOPS by
    /// an order of magnitude during sustained multi-thousand-file uploads.
    pub fn bulk_record_uploaded_items(
        &self,
        items: &[TrackedItem],
        activities: &[NewActivityEntry],
    ) -> Result<(), DbError> {
        self.bulk_record_uploaded_items_with_last_sync(items, activities, None)
    }

    /// Atomically persists a batch of completed upload `TrackedItem` rows, `activity_log` entries,
    /// and (when provided) an updated `meta('last_sync_at')` timestamp inside **one** SQLite WAL
    /// transaction so live `Last Sync` refreshes add zero extra SSD transactions.
    pub fn bulk_record_uploaded_items_with_last_sync(
        &self,
        items: &[TrackedItem],
        activities: &[NewActivityEntry],
        last_sync_at_utc: Option<&str>,
    ) -> Result<(), DbError> {
        if items.is_empty() && activities.is_empty() && last_sync_at_utc.is_none() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let may_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        let _mapped_guard = items
            .iter()
            .any(|i| i.remote_name.is_some())
            .then(|| self.hint(TableHint::MappedNames).begin_write_guard());
        let tx = conn.transaction()?;
        let mut confirmed = 0usize;
        for item in items {
            confirmed += upsert_tracked_item_conn(&tx, item, may_unconfirmed)?;
        }
        if !activities.is_empty() {
            let now = format_utc(Utc::now());
            let mut stmt = tx.prepare_cached(
                "INSERT INTO activity_log (
                    created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            )?;
            for entry in activities {
                stmt.execute(params![
                    &now,
                    entry.level.as_str(),
                    &entry.category,
                    entry.sync_root_id,
                    &entry.box_id,
                    &entry.rel_path,
                    &entry.message,
                    &entry.details_json,
                ])?;
            }
        }
        if let Some(ts) = last_sync_at_utc {
            let now = format_utc(Utc::now());
            tx.execute(
                "INSERT INTO meta (key, value, updated_at) VALUES ('last_sync_at', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;",
                params![ts, now],
            )?;
        }
        tx.commit()?;
        if confirmed > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        if items.len() >= 1_000 {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(())
    }

    /// Streams tracked items in `sync_root_id` inside a lexicographical `rel_path` keyset slice
    /// using the `UNIQUE(sync_root_id, rel_path)` index (O(window) rows, zero full-table loads).
    /// When `direct_children_of_dir` is `Some(dir_rel)`, filters to immediate children of that
    /// directory (`dir_rel` = `""` for root-level items).
    pub fn list_tracked_items_in_rel_range(
        &self,
        sync_root_id: i64,
        lower_bound_exclusive: Option<&str>,
        lower_bound_inclusive: Option<&str>,
        upper_bound_exclusive: Option<&str>,
        upper_bound_inclusive: Option<&str>,
        direct_children_of_dir: Option<&str>,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let mut sql = String::from(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1",
        );
        let mut values: Vec<rusqlite::types::Value> =
            vec![rusqlite::types::Value::Integer(sync_root_id)];
        if let Some(lo_ex) = lower_bound_exclusive {
            let idx = values.len() + 1;
            sql.push_str(&format!(" AND rel_path > ?{idx}"));
            values.push(rusqlite::types::Value::Text(lo_ex.to_string()));
        }
        if let Some(lo_in) = lower_bound_inclusive {
            let idx = values.len() + 1;
            sql.push_str(&format!(" AND rel_path >= ?{idx}"));
            values.push(rusqlite::types::Value::Text(lo_in.to_string()));
        }
        if let Some(hi_ex) = upper_bound_exclusive {
            let idx = values.len() + 1;
            sql.push_str(&format!(" AND rel_path < ?{idx}"));
            values.push(rusqlite::types::Value::Text(hi_ex.to_string()));
        }
        if let Some(hi_in) = upper_bound_inclusive {
            let idx = values.len() + 1;
            sql.push_str(&format!(" AND rel_path <= ?{idx}"));
            values.push(rusqlite::types::Value::Text(hi_in.to_string()));
        }
        sql.push_str(" ORDER BY rel_path ASC;");

        let norm_parent = direct_children_of_dir.map(|d| d.trim_matches('/'));
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let item = row_to_tracked_item(row)?;
            if let Some(parent_dir) = norm_parent {
                let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if item_parent != parent_dir {
                    continue;
                }
            }
            out.push(item);
        }
        Ok(out)
    }

    pub fn count_tracked_items(&self) -> Result<i64, DbError> {
        let conn = self.lock_read_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM tracked_items;", [], |r| r.get(0))?)
    }

    pub fn count_tracked_items_for_root(&self, sync_root_id: i64) -> Result<i64, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT COALESCE(
                 (SELECT item_count FROM tracked_root_counts WHERE sync_root_id = ?1),
                 (SELECT COUNT(*) FROM tracked_items WHERE sync_root_id = ?1)
             );",
        )?;
        Ok(stmt.query_row([sync_root_id], |r| r.get(0))?)
    }

    pub fn list_tracked_items_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    /// Box ids of the items that satisfy `matches`. Pages 512 minimal rows at a time and drops
    /// the SQLite WAL read lock before invoking `matches` so filesystem `stat()` calls never stall
    /// WAL checkpoints or hold unnecessary metadata columns in memory.
    pub fn tracked_box_ids_where(
        &self,
        sync_root_id: i64,
        matches: impl Fn(&TrackedItemCheck) -> bool,
    ) -> Result<Vec<String>, DbError> {
        const PAGE_SIZE: i64 = 512;
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        let mut page: Vec<TrackedItemCheck> = Vec::with_capacity(PAGE_SIZE as usize);
        loop {
            page.clear();
            {
                let conn = self.lock_read_conn();
                if let Some(ref after) = cursor {
                    let mut stmt = conn.prepare_cached(
                        "SELECT box_id, item_type, rel_path, size, local_mtime_ns, sync_state
                         FROM tracked_items
                         WHERE sync_root_id = ?1 AND rel_path > ?2
                         ORDER BY rel_path ASC
                         LIMIT ?3;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, after, PAGE_SIZE])?;
                    while let Some(row) = rows.next()? {
                        let item_type_s: String = row.get(1)?;
                        let sync_state_s: String = row.get(5)?;
                        page.push(TrackedItemCheck {
                            box_id: row.get(0)?,
                            item_type: ItemType::parse(&item_type_s)?,
                            rel_path: row.get(2)?,
                            size: row.get(3)?,
                            local_mtime_ns: row.get(4)?,
                            sync_state: SyncState::parse(&sync_state_s)?,
                        });
                    }
                } else {
                    let mut stmt = conn.prepare_cached(
                        "SELECT box_id, item_type, rel_path, size, local_mtime_ns, sync_state
                         FROM tracked_items
                         WHERE sync_root_id = ?1
                         ORDER BY rel_path ASC
                         LIMIT ?2;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, PAGE_SIZE])?;
                    while let Some(row) = rows.next()? {
                        let item_type_s: String = row.get(1)?;
                        let sync_state_s: String = row.get(5)?;
                        page.push(TrackedItemCheck {
                            box_id: row.get(0)?,
                            item_type: ItemType::parse(&item_type_s)?,
                            rel_path: row.get(2)?,
                            size: row.get(3)?,
                            local_mtime_ns: row.get(4)?,
                            sync_state: SyncState::parse(&sync_state_s)?,
                        });
                    }
                }
            }
            if page.is_empty() {
                break;
            }
            let got = page.len();
            for item in &page {
                if matches(item) {
                    out.push(item.box_id.clone());
                }
            }
            if (got as i64) < PAGE_SIZE {
                break;
            }
            cursor = page.last().map(|i| i.rel_path.clone());
        }
        Ok(out)
    }

    /// Follows a drive that the kernel numbers differently than before. The files on it kept their
    /// inode numbers.
    pub fn renumber_tracked_device(
        &self,
        sync_root_id: i64,
        old_dev: i64,
        new_dev: i64,
    ) -> Result<usize, DbError> {
        Ok(self.lock_conn().execute(
            "UPDATE tracked_items SET local_dev = ?3 WHERE sync_root_id = ?1 AND local_dev = ?2;",
            params![sync_root_id, old_dev, new_dev],
        )?)
    }

    pub fn list_tracked_items_under_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        self.list_tracked_items_by_prefix(sync_root_id, rel_path_prefix)
    }

    /// Queries tracked items matching `rel_path_prefix` or any descendant under `rel_path_prefix/`.
    ///
    /// Uses two separate index seeks on `UNIQUE(sync_root_id, rel_path)` rather than `OR + ORDER BY`
    /// (which would force SQLite to scan all rows of `sync_root_id` linearly).
    pub fn list_tracked_items_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return self.list_tracked_items_for_root(sync_root_id);
        };
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
        Ok(out)
    }

    /// Queries at most `limit` tracked items matching `rel_path_prefix` or any descendant under
    /// `rel_path_prefix/`, avoiding loading 100K+ rows into memory during badge roll-ups.
    pub fn list_tracked_items_by_prefix_bounded(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        limit: usize,
    ) -> Result<Vec<TrackedItem>, DbError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        query_tracked_items_by_prefix_bounded_conn(&conn, sync_root_id, rel_path_prefix, limit)
    }

    /// Returns `true` if any tracked item in `sync_root_id` under `rel_path_prefix` has one of
    /// `states`, using `idx_tracked_items_non_synced` with O(1) memory (`+sync_root_id` forces the
    /// sparse non-synced partial index instead of scanning 100K+ synced rows).
    pub fn has_tracked_states_under_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        states: &[SyncState],
    ) -> Result<bool, DbError> {
        if states.is_empty() {
            return Ok(false);
        }
        let non_synced_only = !states.contains(&SyncState::Synced);
        let non_synced_clause = if non_synced_only {
            " AND sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')"
        } else {
            ""
        };
        let root_pred = if non_synced_only {
            "+sync_root_id = ?1"
        } else {
            "sync_root_id = ?1"
        };
        let placeholders = (0..states.len())
            .map(|i| format!("?{}", i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let conn = self.lock_read_conn();
        if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
            let p_exact = states.len() + 2;
            let p_lower = states.len() + 3;
            let p_upper = states.len() + 4;
            let sql = format!(
                "SELECT 1 FROM tracked_items
                 WHERE sync_state IN ({placeholders}){non_synced_clause}
                   AND {root_pred}
                   AND (rel_path = ?{p_exact} OR (rel_path >= ?{p_lower} AND rel_path < ?{p_upper}))
                 LIMIT 1;"
            );
            let mut values: Vec<rusqlite::types::Value> = Vec::with_capacity(states.len() + 4);
            values.push(rusqlite::types::Value::Integer(sync_root_id));
            for st in states {
                values.push(rusqlite::types::Value::Text(st.as_str().to_string()));
            }
            values.push(rusqlite::types::Value::Text(trimmed.to_string()));
            values.push(rusqlite::types::Value::Text(lower));
            values.push(rusqlite::types::Value::Text(upper));
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            Ok(rows.next()?.is_some())
        } else {
            let sql = format!(
                "SELECT 1 FROM tracked_items
                 WHERE sync_state IN ({placeholders}){non_synced_clause}
                   AND {root_pred}
                 LIMIT 1;"
            );
            let mut values: Vec<rusqlite::types::Value> = Vec::with_capacity(states.len() + 1);
            values.push(rusqlite::types::Value::Integer(sync_root_id));
            for st in states {
                values.push(rusqlite::types::Value::Text(st.as_str().to_string()));
            }
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            Ok(rows.next()?.is_some())
        }
    }

    /// Returns `true` if at least one tracked file exists in `sync_root_id` under `rel_path_prefix`
    /// without materializing all tracked items in memory.
    pub fn has_tracked_file_under_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<bool, DbError> {
        let conn = self.lock_read_conn();
        has_tracked_file_under_prefix_conn(&conn, sync_root_id, rel_path_prefix)
    }

    /// Loads all SQLite metadata needed to evaluate a batch of `QueryPathBadges` paths on
    /// `sync_root_id` inside **one dedicated read-only WAL connection** using cached B-tree
    /// index statements so interactive badge queries never block behind background sync writes.
    pub fn load_disk_root_badge_batch(
        &self,
        sync_root_id: i64,
        exact_rel_paths: &[String],
        has_file_prefixes: &[String],
        small_subtree_prefixes: &[String],
        small_subtree_limit: usize,
        now: DateTime<Utc>,
    ) -> Result<DiskRootBadgeBatchSnapshot, DbError> {
        let conn = self.lock_read_conn();
        let mut snap = DiskRootBadgeBatchSnapshot::default();

        if self.may_have(TableHint::TransferSessions) {
            let mut stmt = conn.prepare_cached(
                "SELECT rel_path, expires_at FROM transfer_sessions WHERE sync_root_id = ?1;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let rel: String = row.get(0)?;
                let exp: String = row.get(1)?;
                let is_active = DateTime::parse_from_rfc3339(&exp)
                    .map(|dt| dt.with_timezone(&Utc) > now)
                    .unwrap_or(false);
                if is_active {
                    snap.active_transfer_rels.push(rel);
                }
            }
        }

        {
            let mut stmt = conn.prepare_cached(
                "SELECT rel_path, sync_state
                 FROM tracked_items
                 WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
                   AND +sync_root_id = ?1;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let rel: String = row.get(0)?;
                let st_raw: String = row.get(1)?;
                snap.non_synced_items
                    .push((rel, SyncState::parse(&st_raw)?));
            }
        }

        if self.may_have(TableHint::RejectedUploads) {
            let mut stmt = conn.prepare_cached(
                "SELECT rel_path, message
                 FROM rejected_uploads
                 WHERE sync_root_id = ?1
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                snap.rejected_uploads.push((row.get(0)?, row.get(1)?));
            }
        }

        if !exact_rel_paths.is_empty() {
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            snap.exact_tracked.reserve(exact_rel_paths.len());
            for rel in exact_rel_paths {
                if rel.is_empty() || snap.exact_tracked.contains_key(rel) {
                    continue;
                }
                let mut rows = stmt.query(params![sync_root_id, rel])?;
                if let Some(row) = rows.next()? {
                    snap.exact_tracked
                        .insert(rel.clone(), row_to_tracked_item(row)?);
                }
            }
        }

        for pfx in has_file_prefixes {
            if snap.has_file_under.contains_key(pfx) {
                continue;
            }
            let has = has_tracked_file_under_prefix_conn(&conn, sync_root_id, pfx)?;
            snap.has_file_under.insert(pfx.clone(), has);
        }

        for pfx in small_subtree_prefixes {
            if snap.small_subtrees.contains_key(pfx) {
                continue;
            }
            let rows = query_tracked_items_by_prefix_bounded_conn(
                &conn,
                sync_root_id,
                pfx,
                small_subtree_limit + 1,
            )?;
            let val = if rows.len() <= small_subtree_limit {
                Some(rows)
            } else {
                None
            };
            snap.small_subtrees.insert(pfx.clone(), val);
        }

        Ok(snap)
    }

    /// Lists only tracked folder rows for `sync_root_id` (used to build parent Box folder maps
    /// without loading 500K+ file rows into memory).
    pub fn list_tracked_folders_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1 AND item_type = 'folder'
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    /// Lists tracked folder rows matching `rel_path_prefix`, its descendants, and its direct
    /// ancestor folders using indexed seeks on `(sync_root_id, rel_path)`.
    pub fn list_tracked_folders_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok(Vec::new());
        };
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND item_type = 'folder';",
            )?;
            let mut accum = String::new();
            for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
                if !accum.is_empty() {
                    accum.push('/');
                }
                accum.push_str(seg);
                let mut rows = exact_stmt.query(params![sync_root_id, accum.as_str()])?;
                while let Some(row) = rows.next()? {
                    out.push(row_to_tracked_item(row)?);
                }
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3 AND item_type = 'folder'
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
        Ok(out)
    }

    /// Lists direct tracked child **folders** of `parent_dir_rel` (`""` for root-level folders)
    /// using the `idx_tracked_items_root_folders` partial index (`WHERE item_type = 'folder'`)
    /// without touching any tracked file rows, filtering out nested descendants inside SQLite
    /// before hydrating full `TrackedItem` rows.
    pub fn list_direct_tracked_subfolders(
        &self,
        sync_root_id: i64,
        parent_dir_rel: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = parent_dir_rel.trim_matches('/');
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        if let Some((_, lower, upper)) = rel_path_prefix_bounds(trimmed) {
            let char_start = (trimmed.chars().count() as i64) + 2;
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND item_type = 'folder'
                   AND rel_path >= ?2
                   AND rel_path < ?3
                   AND instr(substr(rel_path, ?4), '/') = 0
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, lower, upper, char_start])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if item_parent == trimmed {
                    out.push(item);
                }
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND item_type = 'folder'
                   AND instr(rel_path, '/') = 0
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if !item.rel_path.contains('/') {
                    out.push(item);
                }
            }
        }
        Ok(out)
    }

    /// Lists direct tracked child **folders** of `dir_rel` (`""` for root-level folders) using
    /// `idx_tracked_items_parent_v3(parent_box_id, sync_root_id, name)` (`O(direct_children)`
    /// instead of scanning all descendant folders), plus any legacy `parent_box_id IS NULL` rows
    /// via the sparse partial index `idx_tracked_items_null_parent`, sorted by `rel_path ASC`.
    pub fn list_direct_tracked_subfolders_by_parent(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        dir_rel: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = dir_rel.trim_matches('/');
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE parent_box_id = ?1 AND sync_root_id = ?2 AND item_type = 'folder'
                 ORDER BY name ASC;",
            )?;
            let mut rows = stmt.query(params![parent_box_id, sync_root_id])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if item_parent == trimmed {
                    out.push(item);
                }
            }
        }

        // Legacy fallback strictly on the sparse `WHERE parent_box_id IS NULL` partial index.
        let mut merged_legacy = false;
        if let Some((_, lower, upper)) = rel_path_prefix_bounds(trimmed) {
            let char_start = (trimmed.chars().count() as i64) + 2;
            let mut null_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND parent_box_id IS NULL
                   AND item_type = 'folder'
                   AND rel_path >= ?2
                   AND rel_path < ?3
                   AND instr(substr(rel_path, ?4), '/') = 0
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = null_stmt.query(params![sync_root_id, lower, upper, char_start])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if item_parent == trimmed {
                    out.push(item);
                    merged_legacy = true;
                }
            }
        } else {
            let mut null_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND parent_box_id IS NULL
                   AND item_type = 'folder'
                   AND instr(rel_path, '/') = 0
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = null_stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if !item.rel_path.contains('/') {
                    out.push(item);
                    merged_legacy = true;
                }
            }
        }

        if merged_legacy || out.windows(2).any(|w| w[0].rel_path > w[1].rel_path) {
            out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        }
        Ok(out)
    }

    /// Lists only the tracked folder row for `rel_path` itself plus its strict ancestor folders
    /// using `O(depth)` exact indexed seeks on `UNIQUE(sync_root_id, rel_path)` without loading
    /// any child or descendant folders.
    pub fn list_tracked_ancestor_folders(
        &self,
        sync_root_id: i64,
        dir_rel: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = dir_rel.trim_matches('/');
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut exact_stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1 AND rel_path = ?2 AND item_type = 'folder';",
        )?;
        let mut out = Vec::new();
        let mut accum = String::new();
        for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(seg);
            let mut rows = exact_stmt.query(params![sync_root_id, accum.as_str()])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
        Ok(out)
    }

    /// Streams direct tracked **files** inside `parent_dir_rel` (`parent_box_id`) within the
    /// keyset range `(lower_name_exclusive, upper_name_inclusive]` using cached prepared statements
    /// on `idx_tracked_items_parent_v3(parent_box_id, sync_root_id, name)` + sparse
    /// `idx_tracked_items_null_parent`. Never touches descendant rows of child subdirectories.
    pub fn list_direct_tracked_files_in_name_range(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        parent_dir_rel: &str,
        lower_name_exclusive: Option<&str>,
        upper_name_inclusive: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = parent_dir_rel.trim_matches('/');
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        {
            let mut drain_main = |rows: &mut rusqlite::Rows<'_>| -> Result<(), DbError> {
                while let Some(row) = rows.next()? {
                    let item = row_to_tracked_item(row)?;
                    let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                    if item_parent != trimmed {
                        continue;
                    }
                    seen_ids.insert(item.box_id.clone());
                    out.push(item);
                    if limit.is_some_and(|lim| out.len() >= lim) {
                        break;
                    }
                }
                Ok(())
            };

            match (lower_name_exclusive, upper_name_inclusive) {
                (None, None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                sync_state, last_synced_at, updated_at, remote_name
                         FROM tracked_items
                         WHERE parent_box_id = ?1 AND sync_root_id = ?2 AND item_type = 'file'
                         ORDER BY name ASC;",
                    )?;
                    let mut rows = stmt.query(params![parent_box_id, sync_root_id])?;
                    drain_main(&mut rows)?;
                }
                (Some(lo), None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                sync_state, last_synced_at, updated_at, remote_name
                         FROM tracked_items
                         WHERE parent_box_id = ?1 AND sync_root_id = ?2 AND item_type = 'file'
                           AND name > ?3
                         ORDER BY name ASC;",
                    )?;
                    let mut rows = stmt.query(params![parent_box_id, sync_root_id, lo])?;
                    drain_main(&mut rows)?;
                }
                (None, Some(hi)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                sync_state, last_synced_at, updated_at, remote_name
                         FROM tracked_items
                         WHERE parent_box_id = ?1 AND sync_root_id = ?2 AND item_type = 'file'
                           AND name <= ?3
                         ORDER BY name ASC;",
                    )?;
                    let mut rows = stmt.query(params![parent_box_id, sync_root_id, hi])?;
                    drain_main(&mut rows)?;
                }
                (Some(lo), Some(hi)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                sync_state, last_synced_at, updated_at, remote_name
                         FROM tracked_items
                         WHERE parent_box_id = ?1 AND sync_root_id = ?2 AND item_type = 'file'
                           AND name > ?3 AND name <= ?4
                         ORDER BY name ASC;",
                    )?;
                    let mut rows = stmt.query(params![parent_box_id, sync_root_id, lo, hi])?;
                    drain_main(&mut rows)?;
                }
            }
        }

        // Legacy fallback strictly on sparse `WHERE parent_box_id IS NULL` partial index (cached).
        {
            let mut merged_legacy = false;
            let mut drain_legacy = |rows: &mut rusqlite::Rows<'_>| -> Result<(), DbError> {
                while let Some(row) = rows.next()? {
                    let item = row_to_tracked_item(row)?;
                    let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                    if item_parent != trimmed {
                        continue;
                    }
                    if seen_ids.insert(item.box_id.clone()) {
                        out.push(item);
                        merged_legacy = true;
                    }
                }
                Ok(())
            };

            if let Some((_, lower, upper)) = rel_path_prefix_bounds(trimmed) {
                let char_start = (trimmed.chars().count() as i64) + 2;
                match (lower_name_exclusive, upper_name_inclusive) {
                    (None, None) => {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                    sync_state, last_synced_at, updated_at, remote_name
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND parent_box_id IS NULL AND item_type = 'file'
                               AND rel_path >= ?2 AND rel_path < ?3
                               AND instr(substr(rel_path, ?4), '/') = 0
                             ORDER BY rel_path ASC;",
                        )?;
                        let mut rows =
                            stmt.query(params![sync_root_id, lower, upper, char_start])?;
                        drain_legacy(&mut rows)?;
                    }
                    (Some(lo), None) => {
                        let lo_rel = format!("{trimmed}/{lo}");
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                    sync_state, last_synced_at, updated_at, remote_name
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND parent_box_id IS NULL AND item_type = 'file'
                               AND rel_path > ?2 AND rel_path < ?3
                               AND instr(substr(rel_path, ?4), '/') = 0
                             ORDER BY rel_path ASC;",
                        )?;
                        let mut rows =
                            stmt.query(params![sync_root_id, lo_rel, upper, char_start])?;
                        drain_legacy(&mut rows)?;
                    }
                    (None, Some(hi)) => {
                        let hi_rel = format!("{trimmed}/{hi}");
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                    sync_state, last_synced_at, updated_at, remote_name
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND parent_box_id IS NULL AND item_type = 'file'
                               AND rel_path >= ?2 AND rel_path <= ?3
                               AND instr(substr(rel_path, ?4), '/') = 0
                             ORDER BY rel_path ASC;",
                        )?;
                        let mut rows =
                            stmt.query(params![sync_root_id, lower, hi_rel, char_start])?;
                        drain_legacy(&mut rows)?;
                    }
                    (Some(lo), Some(hi)) => {
                        let lo_rel = format!("{trimmed}/{lo}");
                        let hi_rel = format!("{trimmed}/{hi}");
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                    sync_state, last_synced_at, updated_at, remote_name
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND parent_box_id IS NULL AND item_type = 'file'
                               AND rel_path > ?2 AND rel_path <= ?3
                               AND instr(substr(rel_path, ?4), '/') = 0
                             ORDER BY rel_path ASC;",
                        )?;
                        let mut rows =
                            stmt.query(params![sync_root_id, lo_rel, hi_rel, char_start])?;
                        drain_legacy(&mut rows)?;
                    }
                }
            } else {
                match (lower_name_exclusive, upper_name_inclusive) {
                    (None, None) => {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                    sync_state, last_synced_at, updated_at, remote_name
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND parent_box_id IS NULL AND item_type = 'file'
                               AND instr(rel_path, '/') = 0
                             ORDER BY rel_path ASC;",
                        )?;
                        let mut rows = stmt.query([sync_root_id])?;
                        drain_legacy(&mut rows)?;
                    }
                    (Some(lo), None) => {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                    sync_state, last_synced_at, updated_at, remote_name
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND parent_box_id IS NULL AND item_type = 'file'
                               AND rel_path > ?2
                               AND instr(rel_path, '/') = 0
                             ORDER BY rel_path ASC;",
                        )?;
                        let mut rows = stmt.query(params![sync_root_id, lo])?;
                        drain_legacy(&mut rows)?;
                    }
                    (None, Some(hi)) => {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                    sync_state, last_synced_at, updated_at, remote_name
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND parent_box_id IS NULL AND item_type = 'file'
                               AND rel_path <= ?2
                               AND instr(rel_path, '/') = 0
                             ORDER BY rel_path ASC;",
                        )?;
                        let mut rows = stmt.query(params![sync_root_id, hi])?;
                        drain_legacy(&mut rows)?;
                    }
                    (Some(lo), Some(hi)) => {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                                    sync_state, last_synced_at, updated_at, remote_name
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND parent_box_id IS NULL AND item_type = 'file'
                               AND rel_path > ?2 AND rel_path <= ?3
                               AND instr(rel_path, '/') = 0
                             ORDER BY rel_path ASC;",
                        )?;
                        let mut rows = stmt.query(params![sync_root_id, lo, hi])?;
                        drain_legacy(&mut rows)?;
                    }
                }
            }
            if merged_legacy {
                out.sort_by(|a, b| a.name.cmp(&b.name));
                if let Some(lim) = limit {
                    out.truncate(lim);
                }
            }
        }

        Ok(out)
    }

    /// Loads direct rejected **files** inside `dir_rel` whose names lie in the keyset window
    /// `(after, up_to]` using cached range queries on `sqlite_autoindex_rejected_uploads_1(sync_root_id, rel_path)`.
    /// Avoids scanning the entire prefix or nested subdirectories on every flat-directory window.
    pub fn list_direct_rejected_files_in_name_range(
        &self,
        sync_root_id: i64,
        dir_rel: &str,
        after: Option<&str>,
        up_to: Option<&str>,
    ) -> Result<Vec<RejectedUpload>, DbError> {
        if !self.may_have(TableHint::RejectedUploads) {
            return Ok(Vec::new());
        }
        let trimmed = dir_rel.trim_matches('/');
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        let mut drain = |rows: &mut rusqlite::Rows<'_>| -> Result<(), DbError> {
            while let Some(row) = rows.next()? {
                let item_type_s: String = row.get(3)?;
                let reason_s: String = row.get(6)?;
                out.push(RejectedUpload {
                    id: row.get(0)?,
                    sync_root_id: row.get(1)?,
                    rel_path: row.get(2)?,
                    item_type: ItemType::parse(&item_type_s)?,
                    size: row.get(4)?,
                    mtime_ns: row.get(5)?,
                    reason: UploadRejectionReason::parse(&reason_s)?,
                    signature: row.get(7)?,
                    message: row.get(8)?,
                    created_at: row.get(9)?,
                    updated_at: row.get(10)?,
                });
            }
            Ok(())
        };

        if let Some((_, lower, upper)) = rel_path_prefix_bounds(trimmed) {
            let char_start = (trimmed.chars().count() as i64) + 2;
            match (after, up_to) {
                (None, None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path >= ?2 AND rel_path < ?3
                           AND instr(substr(rel_path, ?4), '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lower, upper, char_start])?;
                    drain(&mut rows)?;
                }
                (Some(lo), None) => {
                    let lo_rel = format!("{trimmed}/{lo}");
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path > ?2 AND rel_path < ?3
                           AND instr(substr(rel_path, ?4), '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lo_rel, upper, char_start])?;
                    drain(&mut rows)?;
                }
                (None, Some(hi)) => {
                    let hi_rel = format!("{trimmed}/{hi}");
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path >= ?2 AND rel_path <= ?3
                           AND instr(substr(rel_path, ?4), '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lower, hi_rel, char_start])?;
                    drain(&mut rows)?;
                }
                (Some(lo), Some(hi)) => {
                    let lo_rel = format!("{trimmed}/{lo}");
                    let hi_rel = format!("{trimmed}/{hi}");
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path > ?2 AND rel_path <= ?3
                           AND instr(substr(rel_path, ?4), '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lo_rel, hi_rel, char_start])?;
                    drain(&mut rows)?;
                }
            }
        } else {
            match (after, up_to) {
                (None, None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND instr(rel_path, '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query([sync_root_id])?;
                    drain(&mut rows)?;
                }
                (Some(lo), None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path > ?2
                           AND instr(rel_path, '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lo])?;
                    drain(&mut rows)?;
                }
                (None, Some(hi)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path <= ?2
                           AND instr(rel_path, '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, hi])?;
                    drain(&mut rows)?;
                }
                (Some(lo), Some(hi)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path > ?2 AND rel_path <= ?3
                           AND instr(rel_path, '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lo, hi])?;
                    drain(&mut rows)?;
                }
            }
        }
        Ok(out)
    }

    /// Loads tracked items matching `rel_path_prefix` (exact item + descendants) in a single
    /// indexed pass, returning `Ok(None)` immediately if more than `cap` rows exist.
    /// Allows small-subtree coalescing to check size AND load its baseline in one SQLite read.
    pub fn list_tracked_items_by_prefix_capped(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        cap: usize,
    ) -> Result<Option<Vec<TrackedItem>>, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok(Some(Vec::new()));
        };
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
                if out.len() > cap {
                    return Ok(None);
                }
            }
        }
        let rem_plus_one = (cap - out.len()).saturating_add(1).min(i64::MAX as usize) as i64;
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC
                 LIMIT ?4;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper, rem_plus_one])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
                if out.len() > cap {
                    return Ok(None);
                }
            }
        }
        Ok(Some(out))
    }

    /// Evaluates an already-compiled ancestor [`IgnoreFilter`] against a preloaded `baseline`
    /// slice for `rel_path_prefix`, untracking any newly ignored tracked items, stale
    /// `rejected_uploads`, `transfer_sessions`, and `split_backups` without recompiling global
    /// or ancestor `GlobSet` DFAs or rescanning `tracked_items`.
    ///
    /// Returns `(remaining_non_ignored_baseline, UntrackIgnoredReport)`. When nothing matches
    /// ignore rules, performs zero SQLite writes and zero additional `tracked_items` reads.
    pub fn untrack_ignored_in_loaded_baseline(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        rel_path_prefix: &str,
        compiled_parent_ignore: &IgnoreFilter,
        baseline: Vec<TrackedItem>,
        root_may_have_rejected: bool,
    ) -> Result<(Vec<TrackedItem>, UntrackIgnoredReport), DbError> {
        let trimmed_prefix = rel_path_prefix.trim_matches('/');
        let check_rejected_for_prefix =
            root_may_have_rejected && self.may_have(TableHint::RejectedUploads);
        let check_splits_for_prefix = self.may_have(TableHint::SplitBackups);
        if baseline.is_empty() && !check_rejected_for_prefix && !check_splits_for_prefix {
            return Ok((
                baseline,
                UntrackIgnoredReport {
                    sync_root_id,
                    ..Default::default()
                },
            ));
        }

        // Layer only `.boxignore` files inside `rel_path_prefix` (sharing the already-compiled
        // `Arc<RuleLayer>` DFAs from `compiled_parent_ignore` at O(1) cost).
        let suffix = format!("/{BOXIGNORE_FILENAME}");
        let mut sub_bi_dirs: Vec<String> = Vec::new();
        if !trimmed_prefix.is_empty() {
            sub_bi_dirs.push(trimmed_prefix.to_string());
        }
        for item in &baseline {
            match item.item_type {
                ItemType::File => {
                    if let Some(dir_rel) = item.rel_path.strip_suffix(&suffix) {
                        if !dir_rel.is_empty() {
                            sub_bi_dirs.push(dir_rel.to_string());
                        }
                    }
                }
                ItemType::Folder if !item.rel_path.is_empty() => {
                    sub_bi_dirs.push(item.rel_path.clone());
                }
                _ => {}
            }
        }
        sub_bi_dirs.sort_by(|a, b| {
            a.bytes()
                .filter(|&c| c == b'/')
                .count()
                .cmp(&b.bytes().filter(|&c| c == b'/').count())
                .then_with(|| a.cmp(b))
        });
        sub_bi_dirs.dedup();

        fn lookup_sub_ignore<'a>(
            sub_map: &'a HashMap<String, IgnoreFilter>,
            rel_path: &str,
            base: &'a IgnoreFilter,
        ) -> &'a IgnoreFilter {
            if sub_map.is_empty() {
                return base;
            }
            let mut cur = rel_path;
            while let Some((anc, _)) = cur.rsplit_once('/') {
                if let Some(f) = sub_map.get(anc) {
                    return f;
                }
                cur = anc;
            }
            base
        }

        let mut sub_ignores_by_dir: HashMap<String, IgnoreFilter> = HashMap::new();
        for dir_rel in &sub_bi_dirs {
            let bi_path = to_os_fs_path(&root_dir.join(dir_rel).join(BOXIGNORE_FILENAME));
            if let Ok(content) = fs::read_to_string(&bi_path) {
                let mut inherited =
                    lookup_sub_ignore(&sub_ignores_by_dir, dir_rel, compiled_parent_ignore).clone();
                inherited.add_boxignore_file(dir_rel, &content);
                sub_ignores_by_dir.insert(dir_rel.clone(), inherited);
            }
        }

        let mut detected_env_dirs: HashSet<String> = HashSet::new();
        if compiled_parent_ignore.skips_detected_python_conda_envs() {
            let mut candidate_env_dirs: HashSet<String> = HashSet::new();
            for item in &baseline {
                if item.item_type == ItemType::File {
                    if let Some(env_dir) = item.rel_path.strip_suffix("/pyvenv.cfg") {
                        if !env_dir.is_empty() {
                            candidate_env_dirs.insert(env_dir.to_string());
                        }
                    } else if let Some(env_dir) = item.rel_path.strip_suffix("/conda-meta/history")
                    {
                        if !env_dir.is_empty() {
                            candidate_env_dirs.insert(env_dir.to_string());
                        }
                    } else if let Some(docker_dir) = item.rel_path.strip_suffix("/engine-id") {
                        if !docker_dir.is_empty() {
                            candidate_env_dirs.insert(docker_dir.to_string());
                        }
                    }
                } else if item.item_type == ItemType::Folder {
                    if let Some(env_dir) = item.rel_path.strip_suffix("/conda-meta") {
                        if !env_dir.is_empty() {
                            candidate_env_dirs.insert(env_dir.to_string());
                        }
                    } else if let Some(docker_dir) = item.rel_path.strip_suffix("/overlay2") {
                        if !docker_dir.is_empty() {
                            candidate_env_dirs.insert(docker_dir.to_string());
                        }
                    }
                }
            }
            for cand in candidate_env_dirs {
                let filt = lookup_sub_ignore(&sub_ignores_by_dir, &cand, compiled_parent_ignore);
                if filt.should_ignore_local_dir_on_disk(&cand, &root_dir.join(&cand)) {
                    detected_env_dirs.insert(cand);
                }
            }
        }

        let has_detected_env_ancestor = |rel_path: &str, env_dirs: &HashSet<String>| -> bool {
            if env_dirs.is_empty() {
                return false;
            }
            if env_dirs.contains(rel_path) {
                return true;
            }
            for (idx, byte) in rel_path.bytes().enumerate() {
                if byte == b'/' && env_dirs.contains(&rel_path[..idx]) {
                    return true;
                }
            }
            false
        };

        let mut kept_baseline: Vec<TrackedItem> = Vec::with_capacity(baseline.len());
        let mut to_untrack: Vec<(String, String, ItemType, u64)> = Vec::new();
        for item in baseline {
            let active_filter =
                lookup_sub_ignore(&sub_ignores_by_dir, &item.rel_path, compiled_parent_ignore);
            let is_dir = item.item_type == ItemType::Folder;
            let mut ignored = active_filter.is_box_id_excluded(&item.box_id)
                || active_filter.should_ignore_local(&item.rel_path, is_dir)
                || has_detected_env_ancestor(&item.rel_path, &detected_env_dirs);
            if !ignored
                && is_dir
                && active_filter.skips_detected_python_conda_envs()
                && active_filter
                    .should_ignore_local_dir_on_disk(&item.rel_path, &root_dir.join(&item.rel_path))
            {
                detected_env_dirs.insert(item.rel_path.clone());
                ignored = true;
            }
            if ignored {
                to_untrack.push((
                    item.box_id,
                    item.rel_path,
                    item.item_type,
                    item.size.max(0) as u64,
                ));
            } else {
                kept_baseline.push(item);
            }
        }

        let mut stale_rejected_rels: Vec<String> = Vec::new();
        if check_rejected_for_prefix {
            let rejected = if trimmed_prefix.is_empty() {
                self.list_rejected_uploads_for_root(sync_root_id)?
            } else {
                self.list_rejected_uploads_by_prefix(sync_root_id, trimmed_prefix)?
            };
            for rej in rejected {
                let active_filter =
                    lookup_sub_ignore(&sub_ignores_by_dir, &rej.rel_path, compiled_parent_ignore);
                if active_filter.should_ignore_local_with_disk_root(
                    root_dir,
                    &rej.rel_path,
                    rej.item_type == ItemType::Folder,
                ) || has_detected_env_ancestor(&rej.rel_path, &detected_env_dirs)
                {
                    stale_rejected_rels.push(rej.rel_path);
                }
            }
        }

        let mut stale_split_rels: Vec<String> = Vec::new();
        if check_splits_for_prefix {
            let pfx_opt = (!trimmed_prefix.is_empty()).then_some(trimmed_prefix);
            for split_rec in self.list_split_backups_for_root(sync_root_id)? {
                if let Some(pfx) = pfx_opt {
                    let under = split_rec.rel_path == pfx
                        || split_rec
                            .rel_path
                            .strip_prefix(pfx)
                            .is_some_and(|rest| rest.starts_with('/'));
                    if !under {
                        continue;
                    }
                }
                let active_filter = lookup_sub_ignore(
                    &sub_ignores_by_dir,
                    &split_rec.rel_path,
                    compiled_parent_ignore,
                );
                if active_filter.is_box_id_excluded(&split_rec.split_folder_box_id)
                    || active_filter.should_ignore_local(&split_rec.rel_path, false)
                    || has_detected_env_ancestor(&split_rec.rel_path, &detected_env_dirs)
                {
                    stale_split_rels.push(split_rec.rel_path);
                }
            }
        }

        if to_untrack.is_empty() && stale_rejected_rels.is_empty() && stale_split_rels.is_empty() {
            return Ok((
                kept_baseline,
                UntrackIgnoredReport {
                    sync_root_id,
                    ..Default::default()
                },
            ));
        }

        let mut untracked_files = 0usize;
        let mut untracked_folders = 0usize;
        let mut untracked_bytes = 0u64;
        let mut sample_paths = Vec::with_capacity(to_untrack.len().min(15));
        let mut conn = self.lock_conn();
        let check_splits = self.may_have(TableHint::SplitBackups);
        let check_rejected = self.may_have(TableHint::RejectedUploads);
        let check_sessions = self.may_have(TableHint::TransferSessions);
        let mut split_removed = 0usize;
        let mut rejected_removed = 0usize;
        let mut sessions_removed = 0usize;
        {
            let tx = conn.transaction()?;
            {
                let mut del_item_stmt = tx.prepare_cached(
                    "DELETE FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
                )?;
                let mut del_rej_stmt = if check_rejected {
                    Some(tx.prepare_cached(
                        "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?)
                } else {
                    None
                };
                let mut del_sess_stmt = if check_sessions {
                    Some(tx.prepare_cached(
                        "DELETE FROM transfer_sessions WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?)
                } else {
                    None
                };
                let mut del_split_sess_stmt = if check_sessions && check_splits {
                    Some(tx.prepare_cached(
                        "DELETE FROM transfer_sessions
                         WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                    )?)
                } else {
                    None
                };
                let mut del_split_by_folder_stmt = if check_splits {
                    Some(tx.prepare_cached(
                        "DELETE FROM split_backups WHERE split_folder_box_id = ?1;",
                    )?)
                } else {
                    None
                };
                let mut del_split_by_rel_stmt = if check_splits {
                    Some(tx.prepare_cached(
                        "DELETE FROM split_backups WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?)
                } else {
                    None
                };

                for (box_id, rel_path, item_type, bytes) in &to_untrack {
                    let removed = del_item_stmt.execute(params![box_id, sync_root_id])?;
                    if let Some(ref mut rs) = del_rej_stmt {
                        rejected_removed += rs.execute(params![sync_root_id, rel_path])?;
                    }
                    if let Some(ref mut ss) = del_sess_stmt {
                        sessions_removed += ss.execute(params![sync_root_id, rel_path])?;
                    }
                    if check_splits {
                        if let Some(ref mut sss) = del_split_sess_stmt {
                            let split_lo = format!("{rel_path}#split:");
                            let split_hi = format!("{rel_path}#split;");
                            sessions_removed +=
                                sss.execute(params![sync_root_id, split_lo, split_hi])?;
                        }
                        if let Some(ref mut ss) = del_split_by_folder_stmt {
                            split_removed += ss.execute([box_id])?;
                        }
                    }
                    if removed > 0 {
                        match item_type {
                            ItemType::File => {
                                untracked_files += 1;
                                untracked_bytes = untracked_bytes.saturating_add(*bytes);
                            }
                            ItemType::Folder => {
                                untracked_folders += 1;
                            }
                        }
                        if sample_paths.len() < 15 {
                            sample_paths.push(rel_path.clone());
                        }
                    }
                }
                if let Some(ref mut rs) = del_rej_stmt {
                    for rej_rel in &stale_rejected_rels {
                        rejected_removed += rs.execute(params![sync_root_id, rej_rel])?;
                    }
                }
                for split_rel in &stale_split_rels {
                    if let Some(ref mut sss) = del_split_sess_stmt {
                        let split_lo = format!("{split_rel}#split:");
                        let split_hi = format!("{split_rel}#split;");
                        sessions_removed +=
                            sss.execute(params![sync_root_id, split_lo, split_hi])?;
                    }
                    if let Some(ref mut ss) = del_split_by_rel_stmt {
                        split_removed += ss.execute(params![sync_root_id, split_rel])?;
                    }
                }
            }
            tx.commit()?;
        }
        if split_removed > 0 {
            self.refresh_split_backups_hint_under_writer_lock(&conn);
        }
        if rejected_removed > 0 {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        if sessions_removed > 0 {
            self.refresh_transfer_sessions_hint_under_writer_lock(&conn);
        }
        if (untracked_files + untracked_folders) > 0 {
            if self.may_have(TableHint::MappedNames) {
                self.refresh_mapped_names_hint_under_writer_lock(&conn);
            }
            if self.may_have(TableHint::WrappedBackups) {
                self.refresh_wrapped_backups_hint_under_writer_lock(&conn);
            }
        }

        let reclaimed_pages = if untracked_files + untracked_folders > 0 {
            reclaim_space_conn(&conn)?
        } else {
            0
        };

        Ok((
            kept_baseline,
            UntrackIgnoredReport {
                sync_root_id,
                untracked_files,
                untracked_folders,
                untracked_bytes,
                reclaimed_pages,
                sample_paths,
            },
        ))
    }

    /// Counts tracked items matching `rel_path_prefix` (exact item + descendants), stopping early
    /// once `cap` rows have been observed via `UNIQUE(sync_root_id, rel_path)`.
    pub fn count_tracked_items_under_prefix_capped(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        cap: usize,
    ) -> Result<usize, DbError> {
        if cap == 0 {
            return Ok(0);
        }
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok(0);
        };
        let conn = self.lock_read_conn();
        let exact: i64 = conn
            .prepare_cached(
                "SELECT COUNT(*) FROM tracked_items WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?
            .query_row(params![sync_root_id, trimmed], |r| r.get(0))?;
        let exact_u = exact.max(0) as usize;
        if exact_u >= cap {
            return Ok(cap);
        }
        let rem = (cap - exact_u) as i64;
        let desc: i64 = conn
            .prepare_cached(
                "SELECT COUNT(*) FROM (
                     SELECT 1 FROM tracked_items
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                     LIMIT ?4
                 );",
            )?
            .query_row(params![sync_root_id, lower, upper, rem], |r| r.get(0))?;
        Ok((exact_u + desc.max(0) as usize).min(cap))
    }

    /// Summarizes tracked files under `rel_path_prefix` (`count`, `total_bytes`, up to `sample_limit`
    /// sample paths) using indexed prefix seeks on `UNIQUE(sync_root_id, rel_path)` without loading
    /// full `TrackedItem` rows into memory. Used for fast circuit-breaker reporting on large
    /// missing directories.
    pub fn summarize_tracked_files_under_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        sample_limit: usize,
    ) -> Result<(usize, u64, Vec<String>), DbError> {
        let Some((_, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok((0, 0, Vec::new()));
        };
        let conn = self.lock_read_conn();
        let (file_count, total_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0)
             FROM tracked_items
             WHERE sync_root_id = ?1
               AND rel_path >= ?2
               AND rel_path < ?3
               AND item_type = 'file';",
            params![sync_root_id, lower, upper],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut samples = Vec::new();
        if sample_limit > 0 && file_count > 0 {
            let mut stmt = conn.prepare_cached(
                "SELECT rel_path
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND rel_path >= ?2
                   AND rel_path < ?3
                   AND item_type = 'file'
                 ORDER BY rel_path ASC
                 LIMIT ?4;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, lower, upper, sample_limit as i64])?;
            while let Some(row) = rows.next()? {
                samples.push(row.get::<_, String>(0)?);
            }
        }
        Ok((
            file_count.max(0) as usize,
            total_bytes.max(0) as u64,
            samples,
        ))
    }

    /// Lists direct tracked children of a folder (`parent_box_id` / `parent_rel_path`),
    /// using `idx_tracked_items_parent_v3` + `idx_tracked_items_null_parent` without scanning
    /// unrelated rows in `sync_root_id`.
    pub fn list_direct_tracked_children(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        parent_rel_path: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = parent_rel_path.trim_matches('/');
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE parent_box_id = ?1 AND sync_root_id = ?2;",
            )?;
            let mut rows = stmt.query(params![parent_box_id, sync_root_id])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }

        // Legacy fallback strictly on the sparse `WHERE parent_box_id IS NULL` partial index.
        if let Some((_, lower, upper)) = rel_path_prefix_bounds(trimmed) {
            let mut null_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND parent_box_id IS NULL
                   AND rel_path >= ?2
                   AND rel_path < ?3;",
            )?;
            let mut rows = null_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if let Some(rest) = item.rel_path.strip_prefix(trimmed) {
                    if let Some(child_tail) = rest.strip_prefix('/') {
                        if !child_tail.is_empty() && !child_tail.contains('/') {
                            out.push(item);
                        }
                    }
                }
            }
        } else {
            let mut null_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND parent_box_id IS NULL;",
            )?;
            let mut rows = null_stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if !item.rel_path.contains('/') {
                    out.push(item);
                }
            }
        }

        out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(out)
    }

    pub fn get_tracked_item_by_box_id(&self, box_id: &str) -> Result<Option<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE box_id = ?1;",
        )?;
        let mut rows = stmt.query([box_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_tracked_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_tracked_item_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1 AND rel_path = ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, rel_path])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_tracked_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn find_tracked_item_by_dev_ino(
        &self,
        sync_root_id: i64,
        dev: i64,
        ino: i64,
    ) -> Result<Option<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1
               AND local_dev IS NOT NULL AND local_ino IS NOT NULL
               AND local_dev = ?2 AND local_ino = ?3
             LIMIT 1;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, dev, ino])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_tracked_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_tracked_files_by_size(
        &self,
        sync_root_id: i64,
        size: i64,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1 AND size = ?2 AND item_type = 'file'
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, size])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    pub fn delete_tracked_item(&self, box_id: &str) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM tracked_items WHERE box_id = ?1;", [box_id])?;
        if self.may_have(TableHint::SplitBackups) {
            let split_removed = conn.execute(
                "DELETE FROM split_backups WHERE split_folder_box_id = ?1;",
                [box_id],
            )?;
            if split_removed > 0 {
                self.refresh_split_backups_hint_under_writer_lock(&conn);
            }
        }
        if changed > 0 {
            if self.may_have(TableHint::MappedNames) {
                self.refresh_mapped_names_hint_under_writer_lock(&conn);
            }
            if self.may_have(TableHint::WrappedBackups) {
                self.refresh_wrapped_backups_hint_under_writer_lock(&conn);
            }
        }
        Ok(changed > 0)
    }

    /// Deletes a batch of `tracked_items` by `(box_id, rel_path)` inside a single SQLite
    /// transaction, only deleting rows whose current `rel_path` still matches (used after local
    /// unlinks so a concurrently relocated `box_id` is never deleted).
    pub fn bulk_delete_tracked_items_if_rel_path_matches(
        &self,
        items: &[(String, String)],
    ) -> Result<usize, DbError> {
        if items.is_empty() {
            return Ok(0);
        }
        let check_splits = self.may_have(TableHint::SplitBackups);
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let mut removed = 0usize;
        let mut split_removed = 0usize;
        {
            let mut stmt = tx
                .prepare_cached("DELETE FROM tracked_items WHERE box_id = ?1 AND rel_path = ?2;")?;
            let mut split_stmt = if check_splits {
                Some(tx.prepare_cached(
                    "DELETE FROM split_backups WHERE split_folder_box_id = ?1 AND rel_path = ?2;",
                )?)
            } else {
                None
            };
            for (box_id, rel_path) in items {
                let del = stmt.execute(params![box_id, rel_path])?;
                if del > 0 {
                    removed += del;
                    if let Some(ref mut ss) = split_stmt {
                        split_removed += ss.execute(params![box_id, rel_path])?;
                    }
                }
            }
        }
        tx.commit()?;
        if split_removed > 0 {
            self.refresh_split_backups_hint_under_writer_lock(&conn);
        }
        if removed > 0 {
            if self.may_have(TableHint::MappedNames) {
                self.refresh_mapped_names_hint_under_writer_lock(&conn);
            }
            if self.may_have(TableHint::WrappedBackups) {
                self.refresh_wrapped_backups_hint_under_writer_lock(&conn);
            }
        }
        Ok(removed)
    }

    /// Deletes a batch of `tracked_items` by `box_id` inside a single SQLite transaction.
    pub fn bulk_delete_tracked_items(&self, box_ids: &[String]) -> Result<usize, DbError> {
        if box_ids.is_empty() {
            return Ok(0);
        }
        let check_splits = self.may_have(TableHint::SplitBackups);
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let mut removed = 0usize;
        let mut split_removed = 0usize;
        {
            let mut stmt = tx.prepare_cached("DELETE FROM tracked_items WHERE box_id = ?1;")?;
            let mut split_stmt = if check_splits {
                Some(
                    tx.prepare_cached("DELETE FROM split_backups WHERE split_folder_box_id = ?1;")?,
                )
            } else {
                None
            };
            for box_id in box_ids {
                if stmt.execute([box_id])? > 0 {
                    removed += 1;
                }
                if let Some(ref mut ss) = split_stmt {
                    split_removed += ss.execute([box_id])?;
                }
            }
        }
        tx.commit()?;
        if split_removed > 0 {
            self.refresh_split_backups_hint_under_writer_lock(&conn);
        }
        if removed > 0 {
            if self.may_have(TableHint::MappedNames) {
                self.refresh_mapped_names_hint_under_writer_lock(&conn);
            }
            if self.may_have(TableHint::WrappedBackups) {
                self.refresh_wrapped_backups_hint_under_writer_lock(&conn);
            }
        }
        Ok(removed)
    }

    /// Deletes the tracked item at `rel_path_prefix` plus all tracked descendants, stale
    /// `rejected_uploads`, and `transfer_sessions` under it in one indexed SQLite transaction
    /// without loading descendant rows into Rust memory. Reclaims freed pages passively on large
    /// prefix deletions (`>= 1,000` rows).
    pub fn delete_tracked_items_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<usize, DbError> {
        if rel_path_prefix_bounds(rel_path_prefix).is_none() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let counts = {
            let tx = conn.transaction()?;
            let counts = self.delete_root_scoped_state(
                &tx,
                sync_root_id,
                Some(rel_path_prefix),
                RootScopedCleanupOptions {
                    tracked: TrackedCleanup::AllInScope,
                    include_hydration: false,
                    include_crash_journal: false,
                    include_retry_issues: false,
                },
            )?;
            tx.commit()?;
            counts
        };
        self.refresh_hints_after_root_cleanup(&conn, &counts, false);
        if counts.tracked >= 1_000 {
            let mut stmt = conn.prepare("PRAGMA incremental_vacuum;")?;
            let mut rows = stmt.query([])?;
            while rows.next()?.is_some() {}
        }
        Ok(counts.tracked)
    }

    /// Streams tracked files under `prefixes` (or the whole root when `prefixes` is empty or
    /// contains `""`) in bounded keyset batches (`<= 256` rows per SQLite lock), counting how many
    /// non-ignored tracked files are currently missing on disk and stopping as soon as `stop_at` is
    /// reached (`O(stop_at)` work, `O(1)` memory even on million-file roots).
    pub fn count_missing_non_ignored_tracked_files_capped(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        prefixes: &[String],
        base_ignore: &IgnoreFilter,
        stop_at: usize,
    ) -> Result<usize, DbError> {
        const BATCH_LIMIT: i64 = 256;
        if stop_at == 0 {
            return Ok(0);
        }

        let scan_whole_root =
            prefixes.is_empty() || prefixes.iter().any(|p| p.trim_matches('/').is_empty());
        let target_prefixes: Vec<String> = if scan_whole_root {
            vec![String::new()]
        } else {
            let mut cleaned: Vec<String> = prefixes
                .iter()
                .map(|p| {
                    #[cfg(windows)]
                    {
                        p.trim_matches('/').replace('\\', "/")
                    }
                    #[cfg(not(windows))]
                    {
                        p.trim_matches('/').to_string()
                    }
                })
                .filter(|p| !p.is_empty())
                .collect();
            cleaned.sort();
            cleaned.dedup();
            let mut coalesced: Vec<String> = Vec::with_capacity(cleaned.len());
            for p in cleaned {
                let covered = coalesced.last().is_some_and(|prev| {
                    p == *prev || (p.starts_with(prev.as_str()) && p.as_bytes()[prev.len()] == b'/')
                });
                if !covered {
                    coalesced.push(p);
                }
            }
            coalesced
        };

        let mut missing_count = 0usize;
        let mut dir_ignore_cache: HashMap<String, IgnoreFilter> = HashMap::new();

        for pfx in target_prefixes {
            if missing_count >= stop_at {
                break;
            }
            let mut cursor: Option<String> = None;
            let mut checked_exact = pfx.is_empty();
            let range_bounds = if pfx.is_empty() {
                None
            } else {
                rel_path_prefix_bounds(&pfx)
            };

            loop {
                let batch: Vec<(String, String)> = {
                    let conn = self.lock_read_conn();
                    let mut rows_out = Vec::new();
                    if !checked_exact {
                        checked_exact = true;
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, rel_path
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND item_type = 'file' AND rel_path = ?2;",
                        )?;
                        let mut q = stmt.query(params![sync_root_id, &pfx])?;
                        while let Some(r) = q.next()? {
                            rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                        }
                    }

                    if let Some((_, ref lower, ref upper)) = range_bounds {
                        if let Some(ref cur) = cursor {
                            let mut stmt = conn.prepare_cached(
                                "SELECT box_id, rel_path
                                 FROM tracked_items
                                 WHERE sync_root_id = ?1
                                   AND item_type = 'file'
                                   AND rel_path > ?2
                                   AND rel_path < ?3
                                 ORDER BY rel_path ASC
                                 LIMIT ?4;",
                            )?;
                            let mut q =
                                stmt.query(params![sync_root_id, cur, upper, BATCH_LIMIT])?;
                            while let Some(r) = q.next()? {
                                rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                            }
                        } else {
                            let mut stmt = conn.prepare_cached(
                                "SELECT box_id, rel_path
                                 FROM tracked_items
                                 WHERE sync_root_id = ?1
                                   AND item_type = 'file'
                                   AND rel_path >= ?2
                                   AND rel_path < ?3
                                 ORDER BY rel_path ASC
                                 LIMIT ?4;",
                            )?;
                            let mut q =
                                stmt.query(params![sync_root_id, lower, upper, BATCH_LIMIT])?;
                            while let Some(r) = q.next()? {
                                rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                            }
                        }
                    } else if let Some(ref cur) = cursor {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, rel_path
                             FROM tracked_items
                             WHERE sync_root_id = ?1
                               AND item_type = 'file'
                               AND rel_path > ?2
                             ORDER BY rel_path ASC
                             LIMIT ?3;",
                        )?;
                        let mut q = stmt.query(params![sync_root_id, cur, BATCH_LIMIT])?;
                        while let Some(r) = q.next()? {
                            rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                        }
                    } else {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, rel_path
                             FROM tracked_items
                             WHERE sync_root_id = ?1
                               AND item_type = 'file'
                             ORDER BY rel_path ASC
                             LIMIT ?2;",
                        )?;
                        let mut q = stmt.query(params![sync_root_id, BATCH_LIMIT])?;
                        while let Some(r) = q.next()? {
                            rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                        }
                    }
                    rows_out
                };

                if batch.is_empty() {
                    break;
                }
                let batch_len = batch.len();
                let next_cursor = batch.last().map(|(_, rp)| rp.clone());

                for (box_id, rel_path) in batch {
                    let parent_rel = rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                    let eff_ignore: &IgnoreFilter = if parent_rel.is_empty() {
                        base_ignore
                    } else {
                        dir_ignore_cache
                            .entry(parent_rel.to_string())
                            .or_insert_with(|| {
                                let mut layered = base_ignore.clone();
                                let mut accum = String::new();
                                for seg in parent_rel.split('/').filter(|s| !s.is_empty()) {
                                    if !accum.is_empty() {
                                        accum.push('/');
                                    }
                                    accum.push_str(seg);
                                    if let Ok(content) = fs::read_to_string(to_os_fs_path(
                                        &root_dir.join(&accum).join(BOXIGNORE_FILENAME),
                                    )) {
                                        layered.add_boxignore_file(&accum, &content);
                                    }
                                }
                                layered
                            })
                    };
                    if eff_ignore.is_box_id_excluded(&box_id)
                        || eff_ignore.should_ignore_local(&rel_path, false)
                    {
                        continue;
                    }
                    if fs::symlink_metadata(to_os_fs_path(&root_dir.join(&rel_path))).is_err() {
                        missing_count += 1;
                        if missing_count >= stop_at {
                            return Ok(missing_count);
                        }
                    }
                }

                if (batch_len as i64) < BATCH_LIMIT {
                    break;
                }
                cursor = next_cursor;
            }
        }

        Ok(missing_count)
    }

    /// Atomically updates a moved/renamed folder row and rewrites the `rel_path` prefix of all
    /// tracked descendants, `rejected_uploads`, and `RelPath` `exclusion_rules` inside a single
    /// indexed SQLite transaction (`O(descendants)` in SQLite C engine, `0` per-row roundtrips).
    ///
    /// Uses 1-based Unicode character count (`chars().count() + 2`) for SQLite's UTF-8-aware
    /// `substr()` alongside byte-exact `[from/, from0)` range bounds on `(sync_root_id, rel_path)`.
    pub fn relocate_tracked_folder_subtree(
        &self,
        reloc: &FolderSubtreeRelocation<'_>,
    ) -> Result<usize, DbError> {
        let to_trimmed = reloc.to_rel_path.trim_matches('/');
        if to_trimmed.is_empty() {
            return Err(DbError::InvalidEnum(
                "relocate_tracked_folder_subtree target rel_path cannot be empty".to_string(),
            ));
        }

        let mut conn = self.lock_conn();
        let _mapped_guard = reloc
            .new_remote_name
            .is_some()
            .then(|| self.hint(TableHint::MappedNames).begin_write_guard());
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let existing_rel: Option<String> = {
            let mut stmt = tx.prepare_cached(
                "SELECT rel_path FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
            )?;
            stmt.query_row(params![reloc.folder_box_id, reloc.sync_root_id], |r| {
                r.get(0)
            })
            .optional()?
        };
        let effective_from = existing_rel
            .as_deref()
            .unwrap_or(reloc.from_rel_path)
            .trim_matches('/')
            .to_string();

        // Update or insert the moved folder row itself.
        let folder_item = TrackedItem {
            box_id: reloc.folder_box_id.to_string(),
            sync_root_id: reloc.sync_root_id,
            parent_box_id: Some(reloc.new_parent_box_id.to_string()),
            item_type: ItemType::Folder,
            rel_path: to_trimmed.to_string(),
            name: reloc.new_name.to_string(),
            size: 0,
            sha1: None,
            etag: reloc.etag.map(str::to_string),
            remote_modified_at: reloc.remote_modified_at.map(str::to_string),
            local_mtime_ns: reloc.local_mtime_ns,
            local_dev: reloc.local_dev,
            local_ino: reloc.local_ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: reloc.new_remote_name.map(str::to_string),
        };
        upsert_tracked_item_conn(&tx, &folder_item, false)?;

        let mut total_updated = 1usize;
        if effective_from != to_trimmed {
            if let Some((from_trimmed, from_lower, from_upper)) =
                rel_path_prefix_bounds(&effective_from)
            {
                let to_slash = format!("{to_trimmed}/");
                // SQLite `substr(s, start)` uses 1-based Unicode character indexing (NOT UTF-8 bytes).
                let cut_char_idx = (from_trimmed.chars().count() + 2) as i64;

                let descendants_updated = {
                    let mut stmt = tx.prepare_cached(
                        "UPDATE tracked_items
                         SET rel_path = ?1 || substr(rel_path, ?2),
                             updated_at = ?3
                         WHERE sync_root_id = ?4
                           AND rel_path >= ?5
                           AND rel_path < ?6
                           AND box_id != ?7;",
                    )?;
                    stmt.execute(params![
                        to_slash,
                        cut_char_idx,
                        now,
                        reloc.sync_root_id,
                        from_lower,
                        from_upper,
                        reloc.folder_box_id,
                    ])?
                };
                total_updated += descendants_updated;

                // Keep any `rejected_uploads` rows under the moved folder aligned with the new prefix
                // using split exact + range indexed seeks on `UNIQUE(sync_root_id, rel_path)`.
                let moving_into_own_subtree = to_trimmed.starts_with(&from_lower);
                if self.may_have(TableHint::RejectedUploads) {
                    let exact_id: Option<i64> = tx
                        .prepare_cached(
                            "SELECT id FROM rejected_uploads
                             WHERE sync_root_id = ?1 AND rel_path = ?2;",
                        )?
                        .query_row(params![reloc.sync_root_id, from_trimmed], |r| r.get(0))
                        .optional()?;
                    let update_exact =
                        |tx: &rusqlite::Transaction<'_>, eid: i64| -> Result<(), DbError> {
                            tx.prepare_cached(
                                "UPDATE OR REPLACE rejected_uploads
                             SET rel_path = ?1, updated_at = ?2
                             WHERE id = ?3;",
                            )?
                            .execute(params![to_trimmed, now, eid])?;
                            Ok(())
                        };
                    let update_range = |tx: &rusqlite::Transaction<'_>| -> Result<(), DbError> {
                        if let Some(eid) = exact_id {
                            tx.prepare_cached(
                                "UPDATE OR REPLACE rejected_uploads
                                 SET rel_path = ?1 || substr(rel_path, ?2),
                                     updated_at = ?3
                                 WHERE sync_root_id = ?4
                                   AND rel_path >= ?5
                                   AND rel_path < ?6
                                   AND id != ?7;",
                            )?
                            .execute(params![
                                to_slash,
                                cut_char_idx,
                                now,
                                reloc.sync_root_id,
                                from_lower,
                                from_upper,
                                eid,
                            ])?;
                        } else {
                            tx.prepare_cached(
                                "UPDATE OR REPLACE rejected_uploads
                                 SET rel_path = ?1 || substr(rel_path, ?2),
                                     updated_at = ?3
                                 WHERE sync_root_id = ?4
                                   AND rel_path >= ?5
                                   AND rel_path < ?6;",
                            )?
                            .execute(params![
                                to_slash,
                                cut_char_idx,
                                now,
                                reloc.sync_root_id,
                                from_lower,
                                from_upper,
                            ])?;
                        }
                        Ok(())
                    };
                    if moving_into_own_subtree {
                        update_range(&tx)?;
                        if let Some(eid) = exact_id {
                            update_exact(&tx, eid)?;
                        }
                    } else {
                        if let Some(eid) = exact_id {
                            update_exact(&tx, eid)?;
                        }
                        update_range(&tx)?;
                    }
                }

                // Keep any `split_backups` rows under the moved folder aligned with the new prefix
                // using split exact + range indexed seeks on `UNIQUE(sync_root_id, rel_path)`.
                if self.may_have(TableHint::SplitBackups) {
                    let exact_id: Option<i64> = tx
                        .prepare_cached(
                            "SELECT id FROM split_backups
                             WHERE sync_root_id = ?1 AND rel_path = ?2;",
                        )?
                        .query_row(params![reloc.sync_root_id, from_trimmed], |r| r.get(0))
                        .optional()?;
                    let update_exact =
                        |tx: &rusqlite::Transaction<'_>, eid: i64| -> Result<(), DbError> {
                            tx.prepare_cached(
                                "UPDATE OR REPLACE split_backups
                             SET rel_path = ?1, updated_at = ?2
                             WHERE id = ?3;",
                            )?
                            .execute(params![to_trimmed, now, eid])?;
                            Ok(())
                        };
                    let update_range = |tx: &rusqlite::Transaction<'_>| -> Result<(), DbError> {
                        if let Some(eid) = exact_id {
                            tx.prepare_cached(
                                "UPDATE OR REPLACE split_backups
                                 SET rel_path = ?1 || substr(rel_path, ?2),
                                     updated_at = ?3
                                 WHERE sync_root_id = ?4
                                   AND rel_path >= ?5
                                   AND rel_path < ?6
                                   AND id != ?7;",
                            )?
                            .execute(params![
                                to_slash,
                                cut_char_idx,
                                now,
                                reloc.sync_root_id,
                                from_lower,
                                from_upper,
                                eid,
                            ])?;
                        } else {
                            tx.prepare_cached(
                                "UPDATE OR REPLACE split_backups
                                 SET rel_path = ?1 || substr(rel_path, ?2),
                                     updated_at = ?3
                                 WHERE sync_root_id = ?4
                                   AND rel_path >= ?5
                                   AND rel_path < ?6;",
                            )?
                            .execute(params![
                                to_slash,
                                cut_char_idx,
                                now,
                                reloc.sync_root_id,
                                from_lower,
                                from_upper,
                            ])?;
                        }
                        Ok(())
                    };
                    if moving_into_own_subtree {
                        update_range(&tx)?;
                        if let Some(eid) = exact_id {
                            update_exact(&tx, eid)?;
                        }
                    } else {
                        if let Some(eid) = exact_id {
                            update_exact(&tx, eid)?;
                        }
                        update_range(&tx)?;
                    }
                }

                // Keep any `RelPath` exclusion rules under the moved folder aligned as well using
                // split exact + range indexed seeks on `UNIQUE(sync_root_id, rule_type, pattern)`.
                if let Some((_, to_lower, to_upper)) = rel_path_prefix_bounds(to_trimmed) {
                    tx.prepare_cached(
                        "DELETE FROM exclusion_rules
                         WHERE sync_root_id = ?1
                           AND rule_type = 'rel_path'
                           AND pattern = ?2
                           AND NOT (pattern = ?3 OR (pattern >= ?4 AND pattern < ?5));",
                    )?
                    .execute(params![
                        reloc.sync_root_id,
                        to_trimmed,
                        from_trimmed,
                        from_lower,
                        from_upper,
                    ])?;
                    tx.prepare_cached(
                        "DELETE FROM exclusion_rules
                         WHERE sync_root_id = ?1
                           AND rule_type = 'rel_path'
                           AND pattern >= ?2
                           AND pattern < ?3
                           AND NOT (pattern = ?4 OR (pattern >= ?5 AND pattern < ?6));",
                    )?
                    .execute(params![
                        reloc.sync_root_id,
                        to_lower,
                        to_upper,
                        from_trimmed,
                        from_lower,
                        from_upper,
                    ])?;
                }
                {
                    let exact_id: Option<i64> = tx
                        .prepare_cached(
                            "SELECT id FROM exclusion_rules
                             WHERE sync_root_id = ?1
                               AND rule_type = 'rel_path'
                               AND pattern = ?2;",
                        )?
                        .query_row(params![reloc.sync_root_id, from_trimmed], |r| r.get(0))
                        .optional()?;
                    let update_exact =
                        |tx: &rusqlite::Transaction<'_>, eid: i64| -> Result<(), DbError> {
                            tx.prepare_cached(
                                "UPDATE OR IGNORE exclusion_rules
                             SET pattern = ?1
                             WHERE id = ?2;",
                            )?
                            .execute(params![to_trimmed, eid])?;
                            Ok(())
                        };
                    let update_range = |tx: &rusqlite::Transaction<'_>| -> Result<(), DbError> {
                        if let Some(eid) = exact_id {
                            tx.prepare_cached(
                                "UPDATE OR IGNORE exclusion_rules
                                 SET pattern = ?1 || substr(pattern, ?2)
                                 WHERE sync_root_id = ?3
                                   AND rule_type = 'rel_path'
                                   AND pattern >= ?4
                                   AND pattern < ?5
                                   AND id != ?6;",
                            )?
                            .execute(params![
                                to_slash,
                                cut_char_idx,
                                reloc.sync_root_id,
                                from_lower,
                                from_upper,
                                eid,
                            ])?;
                        } else {
                            tx.prepare_cached(
                                "UPDATE OR IGNORE exclusion_rules
                                 SET pattern = ?1 || substr(pattern, ?2)
                                 WHERE sync_root_id = ?3
                                   AND rule_type = 'rel_path'
                                   AND pattern >= ?4
                                   AND pattern < ?5;",
                            )?
                            .execute(params![
                                to_slash,
                                cut_char_idx,
                                reloc.sync_root_id,
                                from_lower,
                                from_upper,
                            ])?;
                        }
                        Ok(())
                    };
                    if moving_into_own_subtree {
                        update_range(&tx)?;
                        if let Some(eid) = exact_id {
                            update_exact(&tx, eid)?;
                        }
                    } else {
                        if let Some(eid) = exact_id {
                            update_exact(&tx, eid)?;
                        }
                        update_range(&tx)?;
                    }
                }
            }
        }

        tx.commit()?;
        if reloc.new_remote_name.is_none() && self.may_have(TableHint::MappedNames) {
            self.refresh_mapped_names_hint_under_writer_lock(&conn);
        }
        Ok(total_updated)
    }

    pub fn update_tracked_item_state(&self, box_id: &str, state: SyncState) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE tracked_items SET sync_state = ?1, updated_at = ?2 WHERE box_id = ?3;",
            params![state.as_str(), now, box_id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("tracked_item {box_id}")));
        }
        Ok(())
    }

    pub fn list_tracked_items_by_state(
        &self,
        sync_root_id: i64,
        state: SyncState,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let sql = if state == SyncState::Synced {
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1 AND sync_state = ?2
             ORDER BY rel_path ASC;"
        } else {
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
               AND sync_state = ?2
               AND +sync_root_id = ?1
             ORDER BY rel_path ASC;"
        };
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params![sync_root_id, state.as_str()])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    pub fn count_tracked_items_by_state(&self, state: SyncState) -> Result<i64, DbError> {
        let conn = self.lock_read_conn();
        if state == SyncState::Synced {
            let total: i64 = conn.query_row(
                "SELECT COALESCE(SUM(item_count), 0) FROM tracked_root_counts;",
                [],
                |r| r.get(0),
            )?;
            let non_synced: i64 = conn.query_row(
                "SELECT COUNT(*) FROM tracked_items
                 WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error');",
                [],
                |r| r.get(0),
            )?;
            return Ok((total - non_synced).max(0));
        }
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM tracked_items
             WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
               AND sync_state = ?1;",
            [state.as_str()],
            |r| r.get(0),
        )?)
    }

    pub fn list_all_tracked_items_by_state(
        &self,
        state: SyncState,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_read_conn();
        let sql = if state == SyncState::Synced {
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_state = ?1
             ORDER BY sync_root_id ASC, rel_path ASC;"
        } else {
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
               AND sync_state = ?1
             ORDER BY sync_root_id ASC, rel_path ASC;"
        };
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query([state.as_str()])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    // --- transfer_sessions ---

    pub fn upsert_transfer_session(&self, session: &TransferSession) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::TransferSessions).begin_write_guard();
        conn.execute(
            "INSERT INTO transfer_sessions (
                session_id, sync_root_id, box_item_id, rel_path, direction,
                local_temp_path, total_size, part_size, completed_parts_json,
                etag, expires_at, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(session_id) DO UPDATE SET
                sync_root_id = excluded.sync_root_id,
                box_item_id = excluded.box_item_id,
                rel_path = excluded.rel_path,
                direction = excluded.direction,
                local_temp_path = excluded.local_temp_path,
                total_size = excluded.total_size,
                part_size = excluded.part_size,
                completed_parts_json = excluded.completed_parts_json,
                etag = excluded.etag,
                expires_at = excluded.expires_at,
                updated_at = excluded.updated_at;",
            params![
                session.session_id,
                session.sync_root_id,
                session.box_item_id,
                session.rel_path,
                session.direction.as_str(),
                session.local_temp_path,
                session.total_size,
                session.part_size,
                session.completed_parts_json,
                session.etag,
                session.expires_at,
                session.created_at,
                session.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Lists `local_temp_path` entries for transfer sessions that are NOT expired as of `now`.
    pub fn list_active_temp_paths(&self, now: DateTime<Utc>) -> Result<Vec<String>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT local_temp_path, expires_at
             FROM transfer_sessions
             WHERE local_temp_path IS NOT NULL;",
        )?;
        let mut rows = stmt.query([])?;
        let mut paths = Vec::new();
        while let Some(row) = rows.next()? {
            let temp_path: String = row.get(0)?;
            let expires_raw: String = row.get(1)?;
            let is_active = DateTime::parse_from_rfc3339(&expires_raw)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                paths.push(temp_path);
            }
        }
        Ok(paths)
    }

    /// Lists transfer sessions (upload or download) whose `expires_at > now`, newest first.
    pub fn list_active_transfer_sessions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<TransferSession>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(Vec::new());
        }
        let token = self.hint(TableHint::TransferSessions).begin_read();
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             ORDER BY updated_at DESC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut active = Vec::new();
        let mut saw_any = false;
        while let Some(row) = rows.next()? {
            saw_any = true;
            let session = row_to_transfer_session(row)?;
            let is_active = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                active.push(session);
            }
        }
        if !saw_any {
            self.hint(TableHint::TransferSessions)
                .clear_if_unchanged(token);
        }
        Ok(active)
    }

    /// Lists upload sessions whose `expires_at <= now`.
    pub fn list_expired_upload_sessions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<TransferSession>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE direction = 'upload'
             ORDER BY expires_at ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut expired = Vec::new();
        while let Some(row) = rows.next()? {
            let session = row_to_transfer_session(row)?;
            let is_expired = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) <= now)
                .unwrap_or(true);
            if is_expired {
                expired.push(session);
            }
        }
        Ok(expired)
    }

    pub fn delete_transfer_session(&self, session_id: &str) -> Result<bool, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM transfer_sessions WHERE session_id = ?1;",
            [session_id],
        )?;
        if changed > 0 {
            self.refresh_transfer_sessions_hint_under_writer_lock(&conn);
        }
        Ok(changed > 0)
    }

    pub(super) fn refresh_transfer_sessions_hint_under_writer_lock(&self, conn: &Connection) {
        let token = self.hint(TableHint::TransferSessions).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM transfer_sessions LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::TransferSessions)
                .clear_if_unchanged(token);
        }
    }

    pub fn get_transfer_session(
        &self,
        session_id: &str,
    ) -> Result<Option<TransferSession>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE session_id = ?1;",
        )?;
        let mut rows = stmt.query([session_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_transfer_session(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn find_active_transfer_session(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        direction: TransferDirection,
        now: DateTime<Utc>,
    ) -> Result<Option<TransferSession>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = ?3
             ORDER BY updated_at DESC;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, rel_path, direction.as_str()])?;
        while let Some(row) = rows.next()? {
            let session = row_to_transfer_session(row)?;
            let is_active = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                return Ok(Some(session));
            }
        }
        Ok(None)
    }

    /// Returns `true` if any non-expired `transfer_sessions` row exists at `rel_path_prefix`
    /// or inside `rel_path_prefix/...` for `sync_root_id`.
    pub fn has_active_transfer_sessions_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
            {
                let mut stmt = conn.prepare_cached(
                    "SELECT expires_at
                     FROM transfer_sessions
                     WHERE sync_root_id = ?1 AND rel_path = ?2;",
                )?;
                let mut rows = stmt.query(params![sync_root_id, trimmed])?;
                while let Some(row) = rows.next()? {
                    out.push(row.get::<_, String>(0)?);
                }
            }
            {
                let mut stmt = conn.prepare_cached(
                    "SELECT expires_at
                     FROM transfer_sessions
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                )?;
                let mut rows = stmt.query(params![sync_root_id, lower, upper])?;
                while let Some(row) = rows.next()? {
                    out.push(row.get::<_, String>(0)?);
                }
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT expires_at FROM transfer_sessions WHERE sync_root_id = ?1;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                out.push(row.get::<_, String>(0)?);
            }
        }
        Ok(out.into_iter().any(|raw| {
            DateTime::parse_from_rfc3339(&raw)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false)
        }))
    }

    // --- deselect & incremental vacuum ---

    /// Centralized transactional cleanup of all root- or prefix-scoped state tables used across
    /// `delete_tracked_items_by_prefix`, `deselect_sync_root`, `deselect_subtree`, and
    /// `clear_tracked_and_sessions_for_root` / `forget_items_and_sync_anew`.
    pub(super) fn delete_root_scoped_state(
        &self,
        tx: &rusqlite::Transaction<'_>,
        sync_root_id: i64,
        prefix_opt: Option<&str>,
        opts: RootScopedCleanupOptions<'_>,
    ) -> Result<RootScopedDeleteCounts, DbError> {
        let mut counts = RootScopedDeleteCounts::default();
        let bounds = prefix_opt.and_then(rel_path_prefix_bounds);

        let delete_rel_table = |table: &str| -> Result<usize, DbError> {
            match bounds {
                Some((trimmed, ref lower, ref upper)) => {
                    let mut n = tx.execute(
                        &format!("DELETE FROM {table} WHERE sync_root_id = ?1 AND rel_path = ?2;"),
                        params![sync_root_id, trimmed],
                    )?;
                    n += tx.execute(
                        &format!(
                            "DELETE FROM {table}
                             WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;"
                        ),
                        params![sync_root_id, lower, upper],
                    )?;
                    Ok(n)
                }
                None => Ok(tx.execute(
                    &format!("DELETE FROM {table} WHERE sync_root_id = ?1;"),
                    [sync_root_id],
                )?),
            }
        };

        counts.tracked = match opts.tracked {
            TrackedCleanup::AllInScope => delete_rel_table("tracked_items")?,
            TrackedCleanup::OnlyBoxIds(box_ids) => {
                let mut stmt = tx.prepare_cached(
                    "DELETE FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
                )?;
                let mut deleted = 0usize;
                for box_id in box_ids {
                    deleted += stmt.execute(params![box_id, sync_root_id])?;
                }
                deleted
            }
        };

        if self.may_have(TableHint::TransferSessions) {
            counts.sessions = delete_rel_table("transfer_sessions")?;
        }
        if self.may_have(TableHint::RejectedUploads) {
            counts.rejected = delete_rel_table("rejected_uploads")?;
        }
        if self.may_have(TableHint::SplitBackups) {
            if let Some((trimmed, _, _)) = bounds {
                if self.may_have(TableHint::TransferSessions) {
                    let split_sess_lo = format!("{trimmed}#split:");
                    let split_sess_hi = format!("{trimmed}#split;");
                    counts.sessions += tx.execute(
                        "DELETE FROM transfer_sessions
                         WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                        params![sync_root_id, split_sess_lo, split_sess_hi],
                    )?;
                }
            }
            counts.splits = delete_rel_table("split_backups")?;
        }

        if opts.include_hydration {
            if self.may_have(TableHint::PinnedItems) {
                counts.pinned = delete_rel_table("pinned_items")?;
            }
            if self.may_have(TableHint::AnyDirtyStaging) {
                counts.dirty = delete_rel_table("dirty_staging_files")?;
            }
        }

        if opts.include_crash_journal {
            if self.may_have(TableHint::UnconfirmedTransfers) {
                counts.unconfirmed_transfers = delete_rel_table("unconfirmed_transfers")?;
            }
            if self.may_have(TableHint::KeptFolders) {
                counts.kept_folders = delete_rel_table("kept_folders")?;
            }
            if bounds.is_none() {
                if self.may_have(TableHint::UnconfirmedMoves) {
                    counts.unconfirmed_moves = tx.execute(
                        "DELETE FROM unconfirmed_moves WHERE sync_root_id = ?1;",
                        [sync_root_id],
                    )?;
                }
                if self.may_have(TableHint::WithdrawnUploads) {
                    counts.withdrawn_uploads = tx.execute(
                        "DELETE FROM withdrawn_uploads WHERE sync_root_id = ?1;",
                        [sync_root_id],
                    )?;
                }
            }
        }

        if opts.include_retry_issues {
            if self.may_have(TableHint::BlockedChanges) {
                counts.blocked_changes = delete_rel_table("blocked_changes")?;
            }
            if self.may_have(TableHint::SkippedPaths) {
                counts.skipped_paths = delete_rel_table("skipped_paths")?;
            }
        }

        Ok(counts)
    }

    fn refresh_hints_after_root_cleanup(
        &self,
        conn: &Connection,
        counts: &RootScopedDeleteCounts,
        refresh_all_root_hints: bool,
    ) {
        if refresh_all_root_hints {
            for h in [
                TableHint::SplitBackups,
                TableHint::MappedNames,
                TableHint::WrappedBackups,
                TableHint::RejectedUploads,
                TableHint::TransferSessions,
                TableHint::PinnedItems,
                TableHint::PendingOperations,
                TableHint::UnconfirmedTransfers,
                TableHint::UnconfirmedMoves,
                TableHint::WithdrawnUploads,
                TableHint::KeptFolders,
                TableHint::BlockedChanges,
                TableHint::SkippedPaths,
                TableHint::DisksBelowRoots,
                TableHint::FolderListings,
            ] {
                if self.may_have(h) {
                    self.refresh_hint_under_writer_lock(conn, h);
                }
            }
            if self.may_have(TableHint::AnyDirtyStaging) {
                self.refresh_dirty_staging_hints_under_writer_lock(conn);
            }
            return;
        }
        if counts.splits > 0 {
            self.refresh_split_backups_hint_under_writer_lock(conn);
        }
        if counts.rejected > 0 {
            self.refresh_rejected_uploads_hint_under_writer_lock(conn);
        }
        if counts.sessions > 0 {
            self.refresh_transfer_sessions_hint_under_writer_lock(conn);
        }
        if counts.pinned > 0 {
            self.refresh_pinned_items_hint_under_writer_lock(conn);
        }
        if counts.dirty > 0 {
            self.refresh_dirty_staging_hints_under_writer_lock(conn);
        }
        if counts.tracked > 0 {
            if self.may_have(TableHint::MappedNames) {
                self.refresh_mapped_names_hint_under_writer_lock(conn);
            }
            if self.may_have(TableHint::WrappedBackups) {
                self.refresh_wrapped_backups_hint_under_writer_lock(conn);
            }
        }
        for (changed, hint) in [
            (
                counts.unconfirmed_transfers,
                TableHint::UnconfirmedTransfers,
            ),
            (counts.unconfirmed_moves, TableHint::UnconfirmedMoves),
            (counts.withdrawn_uploads, TableHint::WithdrawnUploads),
            (counts.kept_folders, TableHint::KeptFolders),
            (counts.blocked_changes, TableHint::BlockedChanges),
            (counts.skipped_paths, TableHint::SkippedPaths),
        ] {
            if changed > 0 {
                self.refresh_hint_under_writer_lock(conn, hint);
            }
        }
    }

    /// Removes an entire sync root (and cascades its `tracked_items`, `exclusion_rules`,
    /// `transfer_sessions`) then executes `PRAGMA incremental_vacuum` + `wal_checkpoint(TRUNCATE)`.
    pub fn deselect_sync_root(&self, sync_root_id: i64) -> Result<DeselectReport, DbError> {
        let mut conn = self.lock_conn();
        let (deleted_items, deleted_sessions) = {
            let tx = conn.transaction()?;
            let items: usize = tx.query_row(
                "SELECT COUNT(*) FROM tracked_items WHERE sync_root_id = ?1;",
                [sync_root_id],
                |r| r.get::<_, i64>(0).map(|v| v as usize),
            )?;
            let sessions: usize = if self.may_have(TableHint::TransferSessions) {
                tx.query_row(
                    "SELECT COUNT(*) FROM transfer_sessions WHERE sync_root_id = ?1;",
                    [sync_root_id],
                    |r| r.get::<_, i64>(0).map(|v| v as usize),
                )?
            } else {
                0
            };

            let removed = tx.execute("DELETE FROM sync_roots WHERE id = ?1;", [sync_root_id])?;
            if removed == 0 {
                return Err(DbError::NotFound(format!("sync_root {sync_root_id}")));
            }
            tx.execute(
                "DELETE FROM meta WHERE key IN (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
                params![
                    root_volume_uuid_key(sync_root_id),
                    format!("root_scan_priority:{sync_root_id}"),
                    format!("backup_scan_checkpoint:{sync_root_id}"),
                    format!("backup_delete_policy:{sync_root_id}"),
                    format!("oversized_file_policy:{sync_root_id}"),
                    format!("incompatible_name_policy:{sync_root_id}"),
                    format!("pending_namemap_parents:{sync_root_id}"),
                ],
            )?;
            let cb_belongs_to_root = tx
                .query_row(
                    "SELECT value FROM meta WHERE key = 'last_circuit_breaker_report';",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .and_then(|v| v.get("sync_root_id").and_then(|id| id.as_i64()))
                == Some(sync_root_id);
            if cb_belongs_to_root {
                let _ = tx.execute(
                    "DELETE FROM meta WHERE key = 'last_circuit_breaker_report';",
                    [],
                )?;
            }
            tx.commit()?;
            (items, sessions)
        };
        self.refresh_hints_after_root_cleanup(&conn, &RootScopedDeleteCounts::default(), true);

        let freed_pages_before_vacuum: i64 =
            conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let reclaimed_pages = reclaim_space_conn(&conn)?;

        Ok(DeselectReport {
            deleted_items,
            deleted_sessions,
            freed_pages_before_vacuum,
            reclaimed_pages,
        })
    }

    /// Removes all tracked items and transfer sessions under `rel_path_prefix` for a sync root,
    /// then runs `PRAGMA incremental_vacuum` + passive WAL checkpoint (avoiding full-DB blocking
    /// `TRUNCATE` fsync stalls on rapid multi-folder clicks while still freeing SQLite pages).
    pub fn deselect_subtree(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<DeselectReport, DbError> {
        let mut conn = self.lock_conn();
        let prefix_opt = rel_path_prefix_bounds(rel_path_prefix).map(|_| rel_path_prefix);
        let counts = {
            let tx = conn.transaction()?;
            let counts = self.delete_root_scoped_state(
                &tx,
                sync_root_id,
                prefix_opt,
                RootScopedCleanupOptions {
                    tracked: TrackedCleanup::AllInScope,
                    include_hydration: true,
                    include_crash_journal: true,
                    include_retry_issues: true,
                },
            )?;
            tx.commit()?;
            counts
        };
        self.refresh_hints_after_root_cleanup(&conn, &counts, false);

        let freed_pages_before_vacuum: i64 =
            conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let reclaimed_pages =
            if counts.tracked > 0 || counts.sessions > 0 || freed_pages_before_vacuum > 0 {
                reclaim_space_conn(&conn)?
            } else {
                0
            };

        Ok(DeselectReport {
            deleted_items: counts.tracked,
            deleted_sessions: counts.sessions,
            freed_pages_before_vacuum,
            reclaimed_pages,
        })
    }

    /// Clears all `tracked_items`, `transfer_sessions`, and `rejected_uploads` for `sync_root_id`
    /// while keeping the `sync_roots` row and `exclusion_rules` intact, then runs
    /// `PRAGMA incremental_vacuum` + `wal_checkpoint(TRUNCATE)`. Nothing is known about the folder
    /// afterwards, so its next sync is a first sync. Survives a power cut once it returns.
    pub fn clear_tracked_and_sessions_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<DeselectReport, DbError> {
        self.begin_first_sync_again(sync_root_id, None)
    }

    /// Like [`Self::clear_tracked_and_sessions_for_root`], but forgets only the items in `box_ids`.
    /// The next sync still is a first sync, which merges both sides, and knows about the rest which
    /// side changed.
    pub fn forget_items_and_sync_anew(
        &self,
        sync_root_id: i64,
        box_ids: &[String],
    ) -> Result<DeselectReport, DbError> {
        self.begin_first_sync_again(sync_root_id, Some(box_ids))
    }

    fn begin_first_sync_again(
        &self,
        sync_root_id: i64,
        only_forget: Option<&[String]>,
    ) -> Result<DeselectReport, DbError> {
        let counts = {
            let mut conn = self.lock_conn_durable()?;
            let tx = conn.transaction()?;
            let tracked = match only_forget {
                Some(box_ids) => TrackedCleanup::OnlyBoxIds(box_ids),
                None => TrackedCleanup::AllInScope,
            };
            let counts = self.delete_root_scoped_state(
                &tx,
                sync_root_id,
                None,
                RootScopedCleanupOptions {
                    tracked,
                    include_hydration: false,
                    include_crash_journal: true,
                    include_retry_issues: false,
                },
            )?;
            tx.execute(
                "DELETE FROM meta WHERE key = ?1;",
                [format!("pending_namemap_parents:{sync_root_id}")],
            )?;
            tx.execute(
                "UPDATE sync_roots SET last_full_scan_at = NULL WHERE id = ?1;",
                [sync_root_id],
            )?;
            tx.commit()?;
            // Drop `DurableConn` (`PRAGMA synchronous = FULL`) BEFORE refreshing hints and running
            // `reclaim_space_conn` (`incremental_vacuum` + `wal_checkpoint(TRUNCATE)`).
            counts
        };
        let conn = self.lock_conn();
        self.refresh_hints_after_root_cleanup(&conn, &counts, false);

        let freed_pages_before_vacuum: i64 =
            conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let reclaimed_pages = reclaim_space_conn(&conn)?;

        Ok(DeselectReport {
            deleted_items: counts.tracked,
            deleted_sessions: counts.sessions,
            freed_pages_before_vacuum,
            reclaimed_pages,
        })
    }
    /// O(1) lock-free-hint-backed check returning `true` if `sync_root_id` currently has at least
    /// one tracked item with a non-NULL `remote_name` (uses `idx_tracked_items_remote_name`).
    pub fn has_mapped_names_for_root(&self, sync_root_id: i64) -> Result<bool, DbError> {
        if !self.may_have(TableHint::MappedNames) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT EXISTS(
                 SELECT 1 FROM tracked_items
                 WHERE sync_root_id = ?1 AND remote_name IS NOT NULL
                 LIMIT 1
             );",
        )?;
        Ok(stmt.query_row([sync_root_id], |r| r.get(0))?)
    }

    /// Lists all tracked items inside `(sync_root_id, parent_box_id)` whose `remote_name IS NOT NULL`,
    /// using the sparse `idx_tracked_items_remote_name` partial index (`0` rows touched on normal folders).
    pub fn list_mapped_tracked_items_in_parent(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        if !self.may_have(TableHint::MappedNames) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1 AND parent_box_id = ?2 AND remote_name IS NOT NULL
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, parent_box_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    /// Point-lookup returning `Some(remote_name)` if `(sync_root_id, rel_path)` is currently
    /// tracked with a mapped `remote_name`, or `None` otherwise (`O(1)` lock-free skip when no
    /// mapped names exist anywhere in SQLite).
    pub fn get_tracked_item_remote_name_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<String>, DbError> {
        if !self.may_have(TableHint::MappedNames) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1 AND rel_path = ?2 AND remote_name IS NOT NULL;",
        )?;
        Ok(stmt
            .query_row(params![sync_root_id, rel_path], |r| r.get::<_, String>(0))
            .optional()?)
    }

    /// Loads `(rel_path -> remote_name)` for all mapped tracked items in `sync_root_id` using the
    /// sparse `idx_tracked_items_remote_name` partial index (`0` rows touched on normal roots,
    /// avoiding per-file SQLite point lookups during 500K+ streaming backup scans).
    pub fn list_mapped_rel_paths_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<HashMap<String, String>, DbError> {
        if !self.may_have(TableHint::MappedNames) {
            return Ok(HashMap::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1 AND remote_name IS NOT NULL;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = HashMap::new();
        while let Some(row) = rows.next()? {
            out.insert(row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        }
        Ok(out)
    }

    /// Refreshes the in-memory `may_have_mapped_names` hint when a mapped item's `remote_name`
    /// is cleared back to `None` (e.g., renaming an invalid-named file to a clean name).
    pub fn refresh_mapped_names_hint(&self) {
        if !self.may_have(TableHint::MappedNames) {
            return;
        }
        let conn = self.lock_conn();
        self.refresh_mapped_names_hint_under_writer_lock(&conn);
    }

    pub(super) fn refresh_mapped_names_hint_under_writer_lock(&self, conn: &Connection) {
        self.refresh_hint_under_writer_lock(conn, TableHint::MappedNames);
    }
}

pub(super) fn rel_path_prefix_bounds(rel_path_prefix: &str) -> Option<(&str, String, String)> {
    let trimmed = rel_path_prefix.trim_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        // ASCII `'/'` (0x2F) + 1 == `'0'` (0x30), so `[trimmed/, trimmed0)` is the exact UTF-8
        // byte range of all descendants under `trimmed/` and uses the `(sync_root_id, rel_path)` index.
        Some((trimmed, format!("{trimmed}/"), format!("{trimmed}0")))
    }
}

pub(super) fn query_tracked_items_by_prefix_bounded_conn(
    conn: &Connection,
    sync_root_id: i64,
    rel_path_prefix: &str,
    limit: usize,
) -> Result<Vec<TrackedItem>, DbError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(limit.min(512));
    if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while out.len() < limit {
                let Some(row) = rows.next()? else { break };
                out.push(row_to_tracked_item(row)?);
            }
        }
        if out.len() < limit {
            let rem_i64 = (limit - out.len()).min(i64::MAX as usize) as i64;
            let mut range_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at, remote_name
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC
                 LIMIT ?4;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper, rem_i64])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
    } else {
        let limit_i64 = limit.min(i64::MAX as usize) as i64;
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at, remote_name
             FROM tracked_items
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC
             LIMIT ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, limit_i64])?;
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
    }
    Ok(out)
}

pub(super) fn has_tracked_file_under_prefix_conn(
    conn: &Connection,
    sync_root_id: i64,
    rel_path_prefix: &str,
) -> Result<bool, DbError> {
    if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT 1 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND item_type = 'file'
                 LIMIT 1;",
            )?;
            if exact_stmt
                .query(params![sync_root_id, trimmed])?
                .next()?
                .is_some()
            {
                return Ok(true);
            }
        }
        let mut range_stmt = conn.prepare_cached(
            "SELECT 1 FROM tracked_items
             WHERE sync_root_id = ?1
               AND item_type = 'file'
               AND rel_path >= ?2
               AND rel_path < ?3
             LIMIT 1;",
        )?;
        let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
        Ok(rows.next()?.is_some())
    } else {
        let mut stmt = conn.prepare_cached(
            "SELECT 1 FROM tracked_items
             WHERE sync_root_id = ?1 AND item_type = 'file'
             LIMIT 1;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        Ok(rows.next()?.is_some())
    }
}

pub(super) fn upsert_tracked_item_conn(
    conn: &Connection,
    item: &TrackedItem,
    may_have_unconfirmed: bool,
) -> Result<usize, DbError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO tracked_items (
            box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
            size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
            sync_state, last_synced_at, updated_at, remote_name
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
         ON CONFLICT(box_id) DO UPDATE SET
            sync_root_id = excluded.sync_root_id,
            parent_box_id = excluded.parent_box_id,
            item_type = excluded.item_type,
            rel_path = excluded.rel_path,
            name = excluded.name,
            size = excluded.size,
            sha1 = excluded.sha1,
            etag = excluded.etag,
            remote_modified_at = excluded.remote_modified_at,
            local_mtime_ns = excluded.local_mtime_ns,
            local_dev = excluded.local_dev,
            local_ino = excluded.local_ino,
            sync_state = excluded.sync_state,
            last_synced_at = excluded.last_synced_at,
            updated_at = excluded.updated_at,
            remote_name = excluded.remote_name;",
    )?;
    stmt.execute(params![
        item.box_id,
        item.sync_root_id,
        item.parent_box_id,
        item.item_type.as_str(),
        item.rel_path,
        item.name,
        item.size,
        item.sha1,
        item.etag,
        item.remote_modified_at,
        item.local_mtime_ns,
        item.local_dev,
        item.local_ino,
        item.sync_state.as_str(),
        item.last_synced_at,
        item.updated_at,
        item.remote_name,
    ])?;
    let confirmed = if item.item_type == ItemType::File {
        confirm_transfers_conn(
            conn,
            item.sync_root_id,
            &item.rel_path,
            may_have_unconfirmed,
        )?
    } else {
        0
    };
    Ok(confirmed)
}

pub(super) fn row_to_tracked_item(row: &rusqlite::Row<'_>) -> Result<TrackedItem, DbError> {
    let item_type_str: String = row.get(3)?;
    let sync_state_str: String = row.get(13)?;
    Ok(TrackedItem {
        box_id: row.get(0)?,
        sync_root_id: row.get(1)?,
        parent_box_id: row.get(2)?,
        item_type: ItemType::parse(&item_type_str)?,
        rel_path: row.get(4)?,
        name: row.get(5)?,
        size: row.get(6)?,
        sha1: row.get(7)?,
        etag: row.get(8)?,
        remote_modified_at: row.get(9)?,
        local_mtime_ns: row.get(10)?,
        local_dev: row.get(11)?,
        local_ino: row.get(12)?,
        sync_state: SyncState::parse(&sync_state_str)?,
        last_synced_at: row.get(14)?,
        updated_at: row.get(15)?,
        remote_name: row.get(16)?,
    })
}

pub(super) fn row_to_transfer_session(row: &rusqlite::Row<'_>) -> Result<TransferSession, DbError> {
    let dir_str: String = row.get(4)?;
    Ok(TransferSession {
        session_id: row.get(0)?,
        sync_root_id: row.get(1)?,
        box_item_id: row.get(2)?,
        rel_path: row.get(3)?,
        direction: TransferDirection::parse(&dir_str)?,
        local_temp_path: row.get(5)?,
        total_size: row.get(6)?,
        part_size: row.get(7)?,
        completed_parts_json: row.get(8)?,
        etag: row.get(9)?,
        expires_at: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ExclusionRuleType, NewSyncRoot, SyncMode};
    use tempfile::TempDir;

    fn sample_tracked(
        sync_root_id: i64,
        box_id: &str,
        parent_box_id: &str,
        item_type: ItemType,
        rel_path: &str,
        name: &str,
        remote_name: Option<&str>,
    ) -> TrackedItem {
        let now = "2026-06-15T00:00:00Z".to_string();
        TrackedItem {
            box_id: box_id.to_string(),
            sync_root_id,
            parent_box_id: Some(parent_box_id.to_string()),
            item_type,
            rel_path: rel_path.to_string(),
            name: name.to_string(),
            size: if item_type == ItemType::File { 128 } else { 0 },
            sha1: (item_type == ItemType::File).then(|| "a".repeat(40)),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_700_000_000_000_000_000),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now,
            remote_name: remote_name.map(str::to_string),
        }
    }

    fn insert_backup_root(store: &StateStore, suffix: &str) -> i64 {
        store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: format!("root-{suffix}"),
                name: format!("Backup-{suffix}"),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: format!("/backup/{suffix}"),
                local_override_path: None,
                root_marker_uuid: format!("uuid-{suffix}"),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap()
            .id
    }

    #[test]
    fn test_migrate_v5_tracked_remote_name_on_legacy_database() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("legacy_state.sqlite");

        // Build a pre-remote_name legacy SQLite database without the `remote_name` column.
        {
            let raw = Connection::open(&db_path).unwrap();
            raw.execute_batch(
                "
                CREATE TABLE sync_roots (
                    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                    box_folder_id        TEXT NOT NULL UNIQUE,
                    name                 TEXT NOT NULL,
                    sync_mode            TEXT NOT NULL CHECK (sync_mode IN ('active_two_way', 'low_freq_clone', 'online_only', 'backup_upload_only')),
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
                    sync_state         TEXT NOT NULL DEFAULT 'synced'
                                       CHECK (sync_state IN ('synced', 'pending_upload', 'pending_download', 'conflict_pending_user', 'error')),
                    last_synced_at     TEXT,
                    updated_at         TEXT NOT NULL,
                    UNIQUE(sync_root_id, rel_path)
                );
                INSERT INTO sync_roots (
                    id, box_folder_id, name, sync_mode, local_path, root_marker_uuid,
                    enabled, created_at, updated_at
                ) VALUES (1, 'box-root-1', 'LegacyBackup', 'backup_upload_only', '/legacy', 'uuid-legacy', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
                INSERT INTO tracked_items (
                    box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sync_state, updated_at
                ) VALUES ('legacy-file-1', 1, 'box-root-1', 'file', 'notes.txt', 'notes.txt', 42, 'synced', '2026-01-01T00:00:00Z');
                ",
            )
            .unwrap();
        }

        // Opening via `StateStore::open` must idempotently add `remote_name` + sparse partial index.
        let store = StateStore::open(&db_path).unwrap();
        store.quick_check().unwrap();
        store.integrity_check().unwrap();
        {
            let conn = store.lock_read_conn();
            let mut stmt = conn.prepare("PRAGMA table_info(tracked_items);").unwrap();
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(cols.iter().any(|c| c == "remote_name"));

            let idx_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_tracked_items_remote_name');",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(idx_exists);
        }

        let legacy_row = store
            .get_tracked_item_by_box_id("legacy-file-1")
            .unwrap()
            .unwrap();
        assert_eq!(legacy_row.remote_name, None);
        assert!(!store.has_mapped_names_for_root(1).unwrap());
        assert!(!store.may_have(TableHint::MappedNames));

        // Inserting a mapped row round-trips cleanly across close/reopen.
        let mapped = sample_tracked(
            1,
            "mapped-file-1",
            "box-root-1",
            ItemType::File,
            "bad name .txt",
            "bad name .txt",
            Some("bad name.obs-name-a1b2c3d4.txt"),
        );
        store.upsert_tracked_item(&mapped).unwrap();
        drop(store);

        let reopened = StateStore::open(&db_path).unwrap();
        assert!(reopened.may_have(TableHint::MappedNames));
        assert!(reopened.has_mapped_names_for_root(1).unwrap());
        let fetched = reopened
            .get_tracked_item_by_box_id("mapped-file-1")
            .unwrap()
            .unwrap();
        assert_eq!(
            fetched.remote_name.as_deref(),
            Some("bad name.obs-name-a1b2c3d4.txt")
        );
    }

    #[test]
    fn test_mapped_name_queries_hint_clearing_and_sparse_index_plan() {
        let store = StateStore::open_in_memory().unwrap();
        let root_a = insert_backup_root(&store, "a");
        let root_b = insert_backup_root(&store, "b");

        assert!(!store.may_have(TableHint::MappedNames));
        assert!(!store.has_mapped_names_for_root(root_a).unwrap());
        assert!(store
            .list_mapped_tracked_items_in_parent(root_a, "root-a")
            .unwrap()
            .is_empty());
        assert_eq!(
            store
                .get_tracked_item_remote_name_by_rel_path(root_a, "a.txt")
                .unwrap(),
            None
        );

        // Verify query plan uses sparse partial index `idx_tracked_items_remote_name`.
        let plan = store
            .explain_query_plan(
                "SELECT box_id FROM tracked_items
                 WHERE sync_root_id = 1 AND parent_box_id = 'root-a' AND remote_name IS NOT NULL;",
            )
            .unwrap();
        assert!(
            plan.iter()
                .any(|line| line.contains("idx_tracked_items_remote_name")),
            "expected idx_tracked_items_remote_name in query plan: {plan:?}"
        );

        // Unmapped insert keeps hint false.
        store
            .upsert_tracked_item(&sample_tracked(
                root_a,
                "plain-1",
                "root-a",
                ItemType::File,
                "plain.txt",
                "plain.txt",
                None,
            ))
            .unwrap();
        assert!(!store.may_have(TableHint::MappedNames));

        // Mapped insert enables hint & point/parent lookups.
        store
            .upsert_tracked_item(&sample_tracked(
                root_a,
                "map-1",
                "root-a",
                ItemType::File,
                "Image Series Stitched /a.tif",
                "a.tif",
                Some("a.obs-name-11111111.tif"),
            ))
            .unwrap();
        assert!(store.may_have(TableHint::MappedNames));
        assert!(store.has_mapped_names_for_root(root_a).unwrap());
        assert!(!store.has_mapped_names_for_root(root_b).unwrap());
        assert_eq!(
            store
                .get_tracked_item_remote_name_by_rel_path(root_a, "Image Series Stitched /a.tif")
                .unwrap()
                .as_deref(),
            Some("a.obs-name-11111111.tif")
        );
        assert_eq!(
            store
                .get_tracked_item_remote_name_by_rel_path(root_a, "plain.txt")
                .unwrap(),
            None
        );
        let listed = store
            .list_mapped_tracked_items_in_parent(root_a, "root-a")
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].box_id, "map-1");

        // Preloaded root map (`list_mapped_rel_paths_for_root`) returns exact rel_path -> remote_name.
        let preloaded = store.list_mapped_rel_paths_for_root(root_a).unwrap();
        assert_eq!(preloaded.len(), 1);
        assert_eq!(
            preloaded
                .get("Image Series Stitched /a.tif")
                .map(String::as_str),
            Some("a.obs-name-11111111.tif")
        );
        assert!(store
            .list_mapped_rel_paths_for_root(root_b)
            .unwrap()
            .is_empty());

        // Clearing `remote_name` via upsert + `refresh_mapped_names_hint` clears hint cleanly!
        store
            .upsert_tracked_item(&sample_tracked(
                root_a,
                "map-1",
                "root-a",
                ItemType::File,
                "Image Series Stitched /a.tif",
                "a.tif",
                None,
            ))
            .unwrap();
        store.refresh_mapped_names_hint();
        assert!(!store.may_have(TableHint::MappedNames));
        assert!(!store.has_mapped_names_for_root(root_a).unwrap());

        // Re-insert mapped row and verify deleting it clears `may_have_mapped_names` back to false!
        store
            .upsert_tracked_item(&sample_tracked(
                root_a,
                "map-1",
                "root-a",
                ItemType::File,
                "Image Series Stitched /a.tif",
                "a.tif",
                Some("a.obs-name-11111111.tif"),
            ))
            .unwrap();
        assert!(store.may_have(TableHint::MappedNames));
        assert!(store.delete_tracked_item("map-1").unwrap());
        assert!(!store.may_have(TableHint::MappedNames));
        assert!(!store.has_mapped_names_for_root(root_a).unwrap());

        // Verify `clear_tracked_and_sessions_for_root` clears `pending_namemap_parents` + hint!
        store
            .upsert_tracked_item(&sample_tracked(
                root_a,
                "map-clear",
                "root-a",
                ItemType::File,
                "clear .txt",
                "clear .txt",
                Some("clear.obs-name-99999999.txt"),
            ))
            .unwrap();
        store
            .set_meta(
                &format!("pending_namemap_parents:{root_a}"),
                r#"{"root-a":""}"#,
            )
            .unwrap();
        store.clear_tracked_and_sessions_for_root(root_a).unwrap();
        assert!(store
            .get_meta(&format!("pending_namemap_parents:{root_a}"))
            .unwrap()
            .is_none());
        assert!(!store.may_have(TableHint::MappedNames));

        // Verify hint clearing after `deselect_subtree` and `deselect_sync_root`.
        store
            .bulk_upsert_tracked_items(&[
                sample_tracked(
                    root_a,
                    "map-sub",
                    "root-a",
                    ItemType::File,
                    "sub/bad .txt",
                    "bad .txt",
                    Some("bad.obs-name-22222222.txt"),
                ),
                sample_tracked(
                    root_b,
                    "map-b",
                    "root-b",
                    ItemType::File,
                    "other .txt",
                    "other .txt",
                    Some("other.obs-name-33333333.txt"),
                ),
            ])
            .unwrap();
        assert!(store.may_have(TableHint::MappedNames));
        store.deselect_subtree(root_a, "sub").unwrap();
        assert!(!store.has_mapped_names_for_root(root_a).unwrap());
        assert!(
            store.may_have(TableHint::MappedNames),
            "root_b still has mapped item"
        );
        store.deselect_sync_root(root_b).unwrap();
        assert!(!store.may_have(TableHint::MappedNames));

        // Verify hint clearing after `relocate_tracked_folder_subtree` removes mapping.
        store
            .upsert_tracked_item(&sample_tracked(
                root_a,
                "map-dir",
                "root-a",
                ItemType::Folder,
                "Dir ",
                "Dir ",
                Some("Dir.obs-name-44444444"),
            ))
            .unwrap();
        assert!(store.may_have(TableHint::MappedNames));
        store
            .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                sync_root_id: root_a,
                folder_box_id: "map-dir",
                from_rel_path: "Dir ",
                to_rel_path: "DirClean",
                new_name: "DirClean",
                new_parent_box_id: "root-a",
                etag: Some("2"),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                new_remote_name: None,
            })
            .unwrap();
        assert!(!store.may_have(TableHint::MappedNames));
    }

    #[test]
    fn test_update_sync_root_mode_backup_to_two_way_cleans_mapped_rows_meta_and_exclusions() {
        let store = StateStore::open_in_memory().unwrap();
        let root_id = insert_backup_root(&store, "switch");

        store
            .set_meta(&format!("incompatible_name_policy:{root_id}"), "safe_map")
            .unwrap();
        store
            .set_meta(
                &format!("pending_namemap_parents:{root_id}"),
                r#"{"root-switch":""}"#,
            )
            .unwrap();

        store
            .bulk_upsert_tracked_items(&[
                sample_tracked(
                    root_id,
                    "clean-file",
                    "root-switch",
                    ItemType::File,
                    "keep.txt",
                    "keep.txt",
                    None,
                ),
                sample_tracked(
                    root_id,
                    "mapped-file",
                    "root-switch",
                    ItemType::File,
                    "bad\nname.pdf",
                    "bad\nname.pdf",
                    Some("bad_name.obs-name-11111111.pdf"),
                ),
                sample_tracked(
                    root_id,
                    "mapped-dir",
                    "root-switch",
                    ItemType::Folder,
                    "Image Series Stitched ",
                    "Image Series Stitched ",
                    Some("Image Series Stitched.obs-name-22222222"),
                ),
                sample_tracked(
                    root_id,
                    "mapped-dir-child",
                    "mapped-dir",
                    ItemType::File,
                    "Image Series Stitched /frame.tif",
                    "frame.tif",
                    None,
                ),
            ])
            .unwrap();
        assert!(store.may_have(TableHint::MappedNames));

        let updated = store
            .update_sync_root_mode(root_id, SyncMode::ActiveTwoWay)
            .unwrap();
        assert_eq!(updated.sync_mode, SyncMode::ActiveTwoWay);

        // Normal file stays tracked; mapped file, mapped folder, and mapped folder's child are untracked.
        assert!(store
            .get_tracked_item_by_box_id("clean-file")
            .unwrap()
            .is_some());
        assert!(store
            .get_tracked_item_by_box_id("mapped-file")
            .unwrap()
            .is_none());
        assert!(store
            .get_tracked_item_by_box_id("mapped-dir")
            .unwrap()
            .is_none());
        assert!(store
            .get_tracked_item_by_box_id("mapped-dir-child")
            .unwrap()
            .is_none());

        // BoxItemId exclusions added for both mapped items.
        let rules = store.list_exclusion_rules(root_id).unwrap();
        let excluded_ids: HashSet<&str> = rules
            .iter()
            .filter(|r| r.rule_type == ExclusionRuleType::BoxItemId)
            .map(|r| r.pattern.as_str())
            .collect();
        assert!(excluded_ids.contains("mapped-file"));
        assert!(excluded_ids.contains("mapped-dir"));

        // Safe-map meta keys and hint cleared cleanly.
        assert!(store
            .get_meta(&format!("incompatible_name_policy:{root_id}"))
            .unwrap()
            .is_none());
        assert!(store
            .get_meta(&format!("pending_namemap_parents:{root_id}"))
            .unwrap()
            .is_none());
        assert!(!store.has_mapped_names_for_root(root_id).unwrap());
        assert!(!store.may_have(TableHint::MappedNames));
    }

    #[test]
    fn test_tracked_box_ids_where_paginates_across_chunks_and_folder_listings_migrates_rowid() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("state.db");
        let store = StateStore::open(&db_path).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "root-pag".to_string(),
                name: "Pag".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("root").to_string_lossy().to_string(),
                local_override_path: None,
                root_marker_uuid: "m-pag".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Insert 600 tracked items (> 512 page size) and ensure pagination returns all matching items.
        let items: Vec<TrackedItem> = (0..600)
            .map(|i| {
                sample_tracked(
                    root.id,
                    &format!("box-{i:04}"),
                    "root-pag",
                    ItemType::File,
                    &format!("file-{i:04}.txt"),
                    &format!("file-{i:04}.txt"),
                    None,
                )
            })
            .collect();
        store.bulk_upsert_tracked_items(&items).unwrap();

        let evens = store
            .tracked_box_ids_where(root.id, |item| {
                item.box_id
                    .strip_prefix("box-")
                    .and_then(|n| n.parse::<usize>().ok())
                    .is_some_and(|n| n % 2 == 0)
            })
            .unwrap();
        assert_eq!(evens.len(), 300);

        // Verify folder_listings is a rowid table (not WITHOUT ROWID) and partial index exists.
        {
            let conn = store.lock_read_conn();
            let table_sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'folder_listings';",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!table_sql.to_ascii_uppercase().contains("WITHOUT ROWID"));
            let idx_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_pinned_items_folder_box_id');",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(idx_exists);
        }

        // Simulate legacy WITHOUT ROWID folder_listings table and verify reopen migrates preserving data.
        {
            let conn = store.lock_conn();
            conn.execute_batch(
                "DROP TABLE folder_listings;
                 CREATE TABLE folder_listings (
                     sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                     box_folder_id TEXT NOT NULL,
                     listing       TEXT NOT NULL,
                     PRIMARY KEY (sync_root_id, box_folder_id)
                 ) WITHOUT ROWID;",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO folder_listings (sync_root_id, box_folder_id, listing)
                 VALUES (?1, 'f1', '[]');",
                [root.id],
            )
            .unwrap();
        }
        drop(store);

        let reopened = StateStore::open(&db_path).unwrap();
        let conn = reopened.lock_read_conn();
        let table_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'folder_listings';",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!table_sql.to_ascii_uppercase().contains("WITHOUT ROWID"));
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM folder_listings WHERE box_folder_id = 'f1';",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }
}
