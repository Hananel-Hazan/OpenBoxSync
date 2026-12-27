use super::TableHint;
use super::{format_utc, DbError, StateStore};
use crate::db::tracked::rel_path_prefix_bounds;
use chrono::Utc;
use rusqlite::{params, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

/// Lifecycle state of a split oversized-file backup stored in SQLite `split_backups`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitBackupState {
    /// One or more parts have been uploaded; `MANIFEST.json` has not yet been committed.
    Uploading,
    /// All parts, `RESTORE.txt`, and `MANIFEST.json` have been committed atomically on Box.
    Committed,
}

impl SplitBackupState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uploading => "uploading",
            Self::Committed => "committed",
        }
    }

    pub fn from_db(raw: &str) -> Result<Self, DbError> {
        match raw {
            "uploading" => Ok(Self::Uploading),
            "committed" => Ok(Self::Committed),
            other => Err(DbError::InvalidEnum(format!(
                "invalid split_backups.state: {other}"
            ))),
        }
    }
}

/// Persisted metadata for a single uploaded part inside a `.openboxsync-split/` Box folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitBackupPartRecord {
    /// 1-based part index (`1..=N`).
    pub index: u32,
    /// Filename inside the `.openboxsync-split/` Box folder (e.g., `"part_0001.bin"`).
    pub name: String,
    /// Byte offset in the original local file.
    pub offset: u64,
    /// Exact byte size of this part.
    pub size: u64,
    /// Lowercase hex SHA-256 of this part's bytes.
    pub sha256: String,
    /// Lowercase hex SHA-1 of this part's bytes (matches Box's native file SHA-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    /// Box file ID of this uploaded part.
    pub box_file_id: String,
    /// Box ETag of this uploaded part, if returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

/// Persistent SQLite record tracking a single split oversized-file backup on a `BackupUploadOnly`
/// root (`split_backups` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitBackupRecord {
    pub id: i64,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub parent_box_id: String,
    pub split_folder_box_id: String,
    pub split_folder_name: String,
    pub manifest_box_id: Option<String>,
    pub readme_box_id: Option<String>,
    pub total_size: u64,
    pub part_size: u64,
    pub whole_file_sha256: Option<String>,
    pub whole_file_sha1: Option<String>,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<u64>,
    pub local_ino: Option<u64>,
    pub state: SplitBackupState,
    pub parts: Vec<SplitBackupPartRecord>,
    pub created_at: String,
    pub updated_at: String,
}

/// Input payload for creating or updating a [`SplitBackupRecord`].
#[derive(Debug, Clone)]
pub struct UpsertSplitBackup {
    pub sync_root_id: i64,
    pub rel_path: String,
    pub parent_box_id: String,
    pub split_folder_box_id: String,
    pub split_folder_name: String,
    pub manifest_box_id: Option<String>,
    pub readme_box_id: Option<String>,
    pub total_size: u64,
    pub part_size: u64,
    pub whole_file_sha256: Option<String>,
    pub whole_file_sha1: Option<String>,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<u64>,
    pub local_ino: Option<u64>,
    pub state: SplitBackupState,
    pub parts: Vec<SplitBackupPartRecord>,
}

fn row_to_split_backup(row: &Row<'_>) -> Result<SplitBackupRecord, DbError> {
    let state_raw: String = row.get("state")?;
    let parts_raw: String = row.get("parts_json")?;
    let parts: Vec<SplitBackupPartRecord> = serde_json::from_str(&parts_raw).unwrap_or_default();
    let total_size: i64 = row.get("total_size")?;
    let part_size: i64 = row.get("part_size")?;
    let local_dev: Option<i64> = row.get("local_dev")?;
    let local_ino: Option<i64> = row.get("local_ino")?;
    Ok(SplitBackupRecord {
        id: row.get("id")?,
        sync_root_id: row.get("sync_root_id")?,
        rel_path: row.get("rel_path")?,
        parent_box_id: row.get("parent_box_id")?,
        split_folder_box_id: row.get("split_folder_box_id")?,
        split_folder_name: row.get("split_folder_name")?,
        manifest_box_id: row.get("manifest_box_id")?,
        readme_box_id: row.get("readme_box_id")?,
        total_size: total_size.max(0) as u64,
        part_size: part_size.max(0) as u64,
        whole_file_sha256: row.get("whole_file_sha256")?,
        whole_file_sha1: row.get("whole_file_sha1")?,
        local_mtime_ns: row.get("local_mtime_ns")?,
        local_dev: local_dev.map(|v| v as u64),
        local_ino: local_ino.map(|v| v as u64),
        state: SplitBackupState::from_db(&state_raw)?,
        parts,
        created_at: row.get("created_at")?,
        updated_at: row.get("updated_at")?,
    })
}

const SELECT_SPLIT_BACKUP_COLS: &str = "
    id, sync_root_id, rel_path, parent_box_id, split_folder_box_id, split_folder_name,
    manifest_box_id, readme_box_id, total_size, part_size, whole_file_sha256, whole_file_sha1,
    local_mtime_ns, local_dev, local_ino, state, parts_json, created_at, updated_at
";

impl StateStore {
    /// Fast lock-free short-circuit + indexed check returning `true` iff `sync_root_id` has any
    /// row in `split_backups`. Costs 1 atomic load and 0 SQLite queries on roots/installs with
    /// no split backups.
    pub fn has_split_backups_for_root(&self, sync_root_id: i64) -> Result<bool, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(false);
        }
        let token = self.hint(TableHint::SplitBackups).begin_read();
        let conn = self.lock_read_conn();
        let mut stmt =
            conn.prepare_cached("SELECT 1 FROM split_backups WHERE sync_root_id = ?1 LIMIT 1;")?;
        if stmt.query([sync_root_id])?.next()?.is_some() {
            return Ok(true);
        }
        let any_global: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM split_backups LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_global {
            self.hint(TableHint::SplitBackups).clear_if_unchanged(token);
        }
        Ok(false)
    }

    /// Inserts or updates a `split_backups` row for `(sync_root_id, rel_path)`.
    pub fn upsert_split_backup(
        &self,
        input: &UpsertSplitBackup,
    ) -> Result<SplitBackupRecord, DbError> {
        let now = format_utc(Utc::now());
        let parts_json = serde_json::to_string(&input.parts).unwrap_or_else(|_| "[]".to_string());
        let conn = self.lock_conn();
        let _hint_guard = self.hint(TableHint::SplitBackups).begin_write_guard();
        conn.execute(
            "INSERT INTO split_backups (
                sync_root_id, rel_path, parent_box_id, split_folder_box_id, split_folder_name,
                manifest_box_id, readme_box_id, total_size, part_size, whole_file_sha256,
                whole_file_sha1, local_mtime_ns, local_dev, local_ino, state, parts_json,
                created_at, updated_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16,
                ?17, ?17
             )
             ON CONFLICT(sync_root_id, rel_path) DO UPDATE SET
                parent_box_id       = excluded.parent_box_id,
                split_folder_box_id = excluded.split_folder_box_id,
                split_folder_name   = excluded.split_folder_name,
                manifest_box_id     = excluded.manifest_box_id,
                readme_box_id       = excluded.readme_box_id,
                total_size          = excluded.total_size,
                part_size           = excluded.part_size,
                whole_file_sha256   = excluded.whole_file_sha256,
                whole_file_sha1     = excluded.whole_file_sha1,
                local_mtime_ns      = excluded.local_mtime_ns,
                local_dev           = excluded.local_dev,
                local_ino           = excluded.local_ino,
                state               = excluded.state,
                parts_json          = excluded.parts_json,
                updated_at          = excluded.updated_at;",
            params![
                input.sync_root_id,
                input.rel_path,
                input.parent_box_id,
                input.split_folder_box_id,
                input.split_folder_name,
                input.manifest_box_id,
                input.readme_box_id,
                input.total_size as i64,
                input.part_size as i64,
                input.whole_file_sha256,
                input.whole_file_sha1,
                input.local_mtime_ns,
                input.local_dev.map(|v| v as i64),
                input.local_ino.map(|v| v as i64),
                input.state.as_str(),
                parts_json,
                now,
            ],
        )?;
        let query = format!(
            "SELECT {SELECT_SPLIT_BACKUP_COLS}
             FROM split_backups
             WHERE sync_root_id = ?1 AND rel_path = ?2;"
        );
        let rec =
            conn.query_row(&query, params![input.sync_root_id, input.rel_path], |row| {
                Ok(row_to_split_backup(row))
            })??;
        Ok(rec)
    }

    pub fn get_split_backup_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<SplitBackupRecord>, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let query = format!(
            "SELECT {SELECT_SPLIT_BACKUP_COLS}
             FROM split_backups
             WHERE sync_root_id = ?1 AND rel_path = ?2;"
        );
        let mut stmt = conn.prepare_cached(&query)?;
        let opt = stmt
            .query_row(params![sync_root_id, rel_path], |row| {
                Ok(row_to_split_backup(row))
            })
            .optional()?;
        opt.transpose()
    }

    pub fn get_split_backup_by_folder_id(
        &self,
        split_folder_box_id: &str,
    ) -> Result<Option<SplitBackupRecord>, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let query = format!(
            "SELECT {SELECT_SPLIT_BACKUP_COLS}
             FROM split_backups
             WHERE split_folder_box_id = ?1;"
        );
        let mut stmt = conn.prepare_cached(&query)?;
        let opt = stmt
            .query_row([split_folder_box_id], |row| Ok(row_to_split_backup(row)))
            .optional()?;
        opt.transpose()
    }

    pub fn list_split_backups_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<SplitBackupRecord>, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let query = format!(
            "SELECT {SELECT_SPLIT_BACKUP_COLS}
             FROM split_backups
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC;"
        );
        let mut stmt = conn.prepare_cached(&query)?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_split_backup(row)?);
        }
        Ok(out)
    }

    /// Batch-loads all `split_folder_box_id` values for `sync_root_id` in one indexed query
    /// (`sqlite_autoindex_split_backups_1`), avoiding N+1 `get_split_backup_by_folder_id` lookups
    /// during remote folder/file deletion.
    pub fn list_split_folder_box_ids_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<std::collections::HashSet<String>, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(std::collections::HashSet::new());
        }
        let token = self.hint(TableHint::SplitBackups).begin_read();
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT split_folder_box_id
             FROM split_backups
             WHERE sync_root_id = ?1;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = std::collections::HashSet::new();
        while let Some(row) = rows.next()? {
            out.insert(row.get::<_, String>(0)?);
        }
        if out.is_empty() {
            let any_global: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM split_backups LIMIT 1);",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !any_global {
                self.hint(TableHint::SplitBackups).clear_if_unchanged(token);
            }
        }
        Ok(out)
    }

    /// Batch-loads `(split_folder_box_id -> split_folder_name)` for direct children of
    /// `(sync_root_id, parent_box_id)`, avoiding N+1 lookups while building `.openboxsync-namemap.json`.
    pub fn list_split_folder_names_in_parent(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
    ) -> Result<std::collections::HashMap<String, String>, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(std::collections::HashMap::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT split_folder_box_id, split_folder_name
             FROM split_backups
             WHERE sync_root_id = ?1 AND parent_box_id = ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, parent_box_id])?;
        let mut out = std::collections::HashMap::new();
        while let Some(row) = rows.next()? {
            out.insert(row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        }
        Ok(out)
    }

    pub fn delete_split_backup_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM split_backups WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![sync_root_id, rel_path],
        )?;
        if changed > 0 {
            self.refresh_split_backups_hint_under_writer_lock(&conn);
        }
        Ok(changed > 0)
    }

    pub fn delete_split_backup_by_folder_id(
        &self,
        split_folder_box_id: &str,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM split_backups WHERE split_folder_box_id = ?1;",
            [split_folder_box_id],
        )?;
        if changed > 0 {
            self.refresh_split_backups_hint_under_writer_lock(&conn);
        }
        Ok(changed > 0)
    }

    pub fn delete_split_backups_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::SplitBackups) {
            return Ok(0);
        }
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok(0);
        };
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let exact = tx.execute(
            "DELETE FROM split_backups WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![sync_root_id, trimmed],
        )?;
        let desc = tx.execute(
            "DELETE FROM split_backups WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
            params![sync_root_id, lower, upper],
        )?;
        tx.commit()?;
        let total = exact + desc;
        if total > 0 {
            self.refresh_split_backups_hint_under_writer_lock(&conn);
        }
        Ok(total)
    }

    pub(super) fn refresh_split_backups_hint_under_writer_lock(&self, conn: &rusqlite::Connection) {
        let token = self.hint(TableHint::SplitBackups).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM split_backups LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::SplitBackups).clear_if_unchanged(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{NewSyncRoot, SyncMode};
    use crate::split_backup::OversizedFilePolicy;

    fn make_store_and_root() -> (StateStore, i64) {
        let store = StateStore::open_in_memory().unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-root-1".to_string(),
                name: "Backup".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: "/tmp/backup-test".to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-split-test-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        (store, root.id)
    }

    #[test]
    fn test_split_backups_crud_hint_and_root_cascade() {
        let (store, root_id) = make_store_and_root();
        assert!(!store.has_split_backups_for_root(root_id).unwrap());
        assert_eq!(
            store.get_root_oversized_file_policy(root_id).unwrap(),
            OversizedFilePolicy::Skip
        );

        store
            .set_root_oversized_file_policy(
                root_id,
                OversizedFilePolicy::Split {
                    part_size_bytes: Some(2 * 1024 * 1024 * 1024),
                },
            )
            .unwrap();
        assert_eq!(
            store.get_root_oversized_file_policy(root_id).unwrap(),
            OversizedFilePolicy::Split {
                part_size_bytes: Some(2 * 1024 * 1024 * 1024)
            }
        );

        let rec = store
            .upsert_split_backup(&UpsertSplitBackup {
                sync_root_id: root_id,
                rel_path: "Parker/BETSE_sim/BETSE_sim.zip".to_string(),
                parent_box_id: "parent-1".to_string(),
                split_folder_box_id: "split-dir-1".to_string(),
                split_folder_name: "BETSE_sim.zip.openboxsync-split".to_string(),
                manifest_box_id: None,
                readme_box_id: None,
                total_size: 79_000_000_000,
                part_size: 25 * 1024 * 1024 * 1024,
                whole_file_sha256: None,
                whole_file_sha1: None,
                local_mtime_ns: Some(1_700_000_000_000_000_000),
                local_dev: Some(10),
                local_ino: Some(20),
                state: SplitBackupState::Uploading,
                parts: vec![SplitBackupPartRecord {
                    index: 1,
                    name: "part_0001.bin".to_string(),
                    offset: 0,
                    size: 25 * 1024 * 1024 * 1024,
                    sha256: "a".repeat(64),
                    sha1: Some("b".repeat(40)),
                    box_file_id: "part-file-1".to_string(),
                    etag: Some("0".to_string()),
                }],
            })
            .unwrap();
        assert!(store.has_split_backups_for_root(root_id).unwrap());
        assert_eq!(rec.state, SplitBackupState::Uploading);
        assert_eq!(rec.parts.len(), 1);

        let by_folder = store
            .get_split_backup_by_folder_id("split-dir-1")
            .unwrap()
            .unwrap();
        assert_eq!(by_folder.rel_path, "Parker/BETSE_sim/BETSE_sim.zip");

        let by_rel = store
            .get_split_backup_by_rel_path(root_id, "Parker/BETSE_sim/BETSE_sim.zip")
            .unwrap()
            .unwrap();
        assert_eq!(by_rel.id, rec.id);

        let split_ids = store.list_split_folder_box_ids_for_root(root_id).unwrap();
        assert_eq!(split_ids.len(), 1);
        assert!(split_ids.contains("split-dir-1"));
        assert!(store
            .list_split_folder_box_ids_for_root(root_id + 999)
            .unwrap()
            .is_empty());

        // Removing the sync root cascades split_backups and cleans meta policy key.
        store.deselect_sync_root(root_id).unwrap();
        assert!(!store.has_split_backups_for_root(root_id).unwrap());
        assert!(store
            .list_split_folder_box_ids_for_root(root_id)
            .unwrap()
            .is_empty());
        assert_eq!(
            store.get_root_oversized_file_policy(root_id).unwrap(),
            OversizedFilePolicy::Skip
        );
    }
}
