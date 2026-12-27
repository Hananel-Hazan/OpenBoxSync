use super::crash_journal::{
    confirm_transfers_conn, forget_withdrawn_upload_conn, leaf_name, withdraw_upload_conn,
};
use super::schema::normalize_db_path;
use super::tracked::rel_path_prefix_bounds;
use super::TableHint;
use super::{
    format_utc, DbError, ItemType, StateStore, UploadRejectionReason,
    DEFAULT_HYDRATION_IDLE_EVICT_SECS, DEFAULT_HYDRATION_MAX_CACHE_BYTES,
    DEFAULT_THUMBNAILER_GUARD_BYTES,
};
use crate::box_api::BoxEntry;
use crate::paths::AppPaths;
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationSettings {
    pub cache_dir: PathBuf,
    pub max_cache_bytes: u64,
    pub idle_evict_secs: u64,
    pub thumbnailer_guard_bytes: u64,
}

impl HydrationSettings {
    pub fn default_for_paths(paths: &AppPaths) -> Self {
        Self {
            cache_dir: paths.default_hydration_cache_dir(),
            max_cache_bytes: DEFAULT_HYDRATION_MAX_CACHE_BYTES,
            idle_evict_secs: DEFAULT_HYDRATION_IDLE_EVICT_SECS,
            thumbnailer_guard_bytes: DEFAULT_THUMBNAILER_GUARD_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedItem {
    pub id: i64,
    pub sync_root_id: i64,
    pub box_id: String,
    pub item_type: ItemType,
    pub rel_path: String,
    pub pinned_path: Option<String>,
    pub expected_size: Option<i64>,
    pub expected_sha1: Option<String>,
    pub expected_etag: Option<String>,
    pub hydrated: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewPinnedItem {
    pub sync_root_id: i64,
    pub box_id: String,
    pub item_type: ItemType,
    pub rel_path: String,
    pub pinned_path: Option<String>,
    pub expected_size: Option<u64>,
    pub expected_sha1: Option<String>,
    pub expected_etag: Option<String>,
    pub hydrated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirtyStagingState {
    PendingUpload,
    Uploading,
    Rejected,
    Conflict,
}

impl DirtyStagingState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingUpload => "pending_upload",
            Self::Uploading => "uploading",
            Self::Rejected => "rejected",
            Self::Conflict => "conflict",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "pending_upload" => Ok(Self::PendingUpload),
            "uploading" => Ok(Self::Uploading),
            "rejected" => Ok(Self::Rejected),
            "conflict" => Ok(Self::Conflict),
            other => Err(DbError::InvalidEnum(format!("dirty_state `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyStagingFile {
    pub id: i64,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub parent_box_id: String,
    pub box_file_id: Option<String>,
    pub base_etag: Option<String>,
    pub base_sha1: Option<String>,
    pub content_modified_at: Option<String>,
    pub staging_path: String,
    pub size: i64,
    pub local_mtime_ns: i64,
    pub dirty_state: DirtyStagingState,
    pub rejection_reason: Option<UploadRejectionReason>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewDirtyStagingFile {
    pub sync_root_id: i64,
    pub rel_path: String,
    pub parent_box_id: String,
    pub box_file_id: Option<String>,
    pub base_etag: Option<String>,
    pub base_sha1: Option<String>,
    pub content_modified_at: Option<String>,
    pub staging_path: String,
    pub size: u64,
    pub local_mtime_ns: i64,
    pub dirty_state: DirtyStagingState,
    pub rejection_reason: Option<UploadRejectionReason>,
    pub last_error: Option<String>,
}

impl StateStore {
    // --- hydration settings (meta) ---

    /// Returns an explicitly configured custom hydration cache directory, or `None` when using
    /// the portable-safe default `<state_root>/hydration-cache/`.
    pub fn custom_hydration_cache_dir(&self) -> Result<Option<PathBuf>, DbError> {
        Ok(self
            .get_meta("hydration_cache_dir")?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from))
    }

    /// Loads active [`HydrationSettings`], falling back to portable-safe `<state_root>/hydration-cache/`
    /// and standard defaults when unset.
    pub fn load_hydration_settings(&self, paths: &AppPaths) -> Result<HydrationSettings, DbError> {
        let cache_dir = self
            .custom_hydration_cache_dir()?
            .unwrap_or_else(|| paths.default_hydration_cache_dir());
        let max_cache_bytes = self
            .get_meta("hydration_max_cache_bytes")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_HYDRATION_MAX_CACHE_BYTES);
        let idle_evict_secs = self
            .get_meta("hydration_idle_evict_secs")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HYDRATION_IDLE_EVICT_SECS);
        let thumbnailer_guard_bytes = self
            .get_meta("hydration_thumbnailer_guard_bytes")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_THUMBNAILER_GUARD_BYTES);

        Ok(HydrationSettings {
            cache_dir,
            max_cache_bytes,
            idle_evict_secs,
            thumbnailer_guard_bytes,
        })
    }

    /// Persists [`HydrationSettings`] in `meta`. When `settings.cache_dir` matches the default
    /// `<state_root>/hydration-cache/`, `hydration_cache_dir` is cleared from `meta` so portable
    /// `.AppImage.home` directories remain relocatable across folders/drives.
    pub fn save_hydration_settings(
        &self,
        paths: &AppPaths,
        settings: &HydrationSettings,
    ) -> Result<(), DbError> {
        if settings.max_cache_bytes == 0 {
            return Err(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "max_cache_bytes must be greater than 0",
            )));
        }
        let default_dir = normalize_db_path(&paths.default_hydration_cache_dir());
        let chosen_dir = normalize_db_path(&settings.cache_dir);
        if chosen_dir == default_dir {
            let _ = self.delete_meta("hydration_cache_dir")?;
        } else {
            self.set_meta("hydration_cache_dir", &settings.cache_dir.to_string_lossy())?;
        }
        self.set_meta(
            "hydration_max_cache_bytes",
            &settings.max_cache_bytes.to_string(),
        )?;
        self.set_meta(
            "hydration_idle_evict_secs",
            &settings.idle_evict_secs.to_string(),
        )?;
        self.set_meta(
            "hydration_thumbnailer_guard_bytes",
            &settings.thumbnailer_guard_bytes.to_string(),
        )?;
        Ok(())
    }

    // --- pinned_items ---

    pub fn upsert_pinned_item(&self, entry: &NewPinnedItem) -> Result<PinnedItem, DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::PinnedItems).begin_write_guard();
        let now = format_utc(Utc::now());
        let norm_rel = entry.rel_path.trim_matches('/');
        conn.execute(
            "INSERT INTO pinned_items (
                sync_root_id, box_id, item_type, rel_path, pinned_path,
                expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)
             ON CONFLICT(sync_root_id, box_id) DO UPDATE SET
                item_type = excluded.item_type,
                rel_path = excluded.rel_path,
                pinned_path = excluded.pinned_path,
                expected_size = excluded.expected_size,
                expected_sha1 = excluded.expected_sha1,
                expected_etag = excluded.expected_etag,
                hydrated = excluded.hydrated,
                updated_at = excluded.updated_at;",
            params![
                entry.sync_root_id,
                entry.box_id,
                entry.item_type.as_str(),
                norm_rel,
                entry.pinned_path,
                entry.expected_size.map(|v| v as i64),
                entry.expected_sha1,
                entry.expected_etag,
                if entry.hydrated { 1 } else { 0 },
                now,
            ],
        )?;
        conn.query_row(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND box_id = ?2;",
            params![entry.sync_root_id, entry.box_id],
            |row| Ok(row_to_pinned_item(row)),
        )?
    }

    pub fn get_pinned_item_by_box_id(
        &self,
        sync_root_id: i64,
        box_id: &str,
    ) -> Result<Option<PinnedItem>, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND box_id = ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, box_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_pinned_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_pinned_item_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<PinnedItem>, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(None);
        }
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND rel_path = ?2
             ORDER BY id ASC
             LIMIT 1;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, norm_rel])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_pinned_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_pinned_items_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<PinnedItem>, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC, id ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_pinned_item(row)?);
        }
        Ok(out)
    }

    pub fn list_all_pinned_items(&self) -> Result<Vec<PinnedItem>, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(Vec::new());
        }
        let token = self.hint(TableHint::PinnedItems).begin_read();
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             ORDER BY sync_root_id ASC, rel_path ASC, id ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_pinned_item(row)?);
        }
        if out.is_empty() {
            self.hint(TableHint::PinnedItems).clear_if_unchanged(token);
        }
        Ok(out)
    }

    pub fn count_pinned_items(&self) -> Result<i64, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(0);
        }
        let token = self.hint(TableHint::PinnedItems).begin_read();
        let conn = self.lock_read_conn();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM pinned_items;", [], |r| r.get(0))?;
        if n == 0 {
            self.hint(TableHint::PinnedItems).clear_if_unchanged(token);
        }
        Ok(n)
    }

    /// Returns `true` when the item is directly pinned (by `box_id` or `rel_path`) OR lies inside
    /// any pinned ancestor folder (`PinnedOffline` subtree override) for `sync_root_id`.
    pub fn is_item_pinned(
        &self,
        sync_root_id: i64,
        box_id: Option<&str>,
        rel_path: &str,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(false);
        }
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_read_conn();

        if let Some(bid) = box_id.filter(|s| !s.is_empty()) {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM pinned_items WHERE sync_root_id = ?1 AND box_id = ?2 LIMIT 1;",
                    params![sync_root_id, bid],
                    |r| r.get(0),
                )
                .optional()?;
            if found.is_some() {
                return Ok(true);
            }
        }

        let direct: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pinned_items WHERE sync_root_id = ?1 AND rel_path = ?2 LIMIT 1;",
                params![sync_root_id, norm_rel],
                |r| r.get(0),
            )
            .optional()?;
        if direct.is_some() {
            return Ok(true);
        }

        // Check ancestor folders (including "" if the entire root was pinned).
        let mut cur = norm_rel;
        loop {
            let ancestor = match cur.rsplit_once('/') {
                Some((parent, _)) => parent,
                None if !cur.is_empty() => "",
                None => break,
            };
            let anc_found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM pinned_items
                     WHERE sync_root_id = ?1 AND item_type = 'folder' AND rel_path = ?2
                     LIMIT 1;",
                    params![sync_root_id, ancestor],
                    |r| r.get(0),
                )
                .optional()?;
            if anc_found.is_some() {
                return Ok(true);
            }
            if ancestor.is_empty() {
                break;
            }
            cur = ancestor;
        }

        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_pinned_item_hydration(
        &self,
        sync_root_id: i64,
        box_id: &str,
        pinned_path: Option<&str>,
        expected_size: Option<u64>,
        expected_sha1: Option<&str>,
        expected_etag: Option<&str>,
        hydrated: bool,
    ) -> Result<PinnedItem, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE pinned_items
             SET pinned_path = ?1,
                 expected_size = ?2,
                 expected_sha1 = ?3,
                 expected_etag = ?4,
                 hydrated = ?5,
                 updated_at = ?6
             WHERE sync_root_id = ?7 AND box_id = ?8;",
            params![
                pinned_path,
                expected_size.map(|v| v as i64),
                expected_sha1,
                expected_etag,
                if hydrated { 1 } else { 0 },
                now,
                sync_root_id,
                box_id,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!(
                "pinned_item root={sync_root_id} box_id={box_id}"
            )));
        }
        conn.query_row(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND box_id = ?2;",
            params![sync_root_id, box_id],
            |row| Ok(row_to_pinned_item(row)),
        )?
    }

    /// Notes that Box may have news for the folders kept offline with these ids (`None`: all).
    pub fn mark_kept_folders_outdated(&self, box_ids: Option<&[&str]>) -> Result<(), DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(());
        }
        const MARK: &str = "UPDATE pinned_items SET hydrated = 0, updated_at = ?1
                            WHERE item_type = 'folder'";
        let now = format_utc(Utc::now());
        let mut conn = self.lock_conn();
        let Some(box_ids) = box_ids else {
            conn.execute(MARK, [now])?;
            return Ok(());
        };
        if box_ids.is_empty() {
            return Ok(());
        }
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(&format!("{MARK} AND box_id = ?2"))?;
            for box_id in box_ids {
                stmt.execute([now.as_str(), box_id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_outdated_kept_folders(&self, root_id: i64) -> Result<Vec<PinnedItem>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND item_type = 'folder' AND hydrated = 0
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query([root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_pinned_item(row)?);
        }
        Ok(out)
    }

    /// `folder` as it was before it was listed: later news still counts.
    pub fn mark_kept_folder_current(&self, folder: &PinnedItem) -> Result<(), DbError> {
        self.lock_conn().execute(
            "UPDATE pinned_items SET hydrated = 1 WHERE id = ?1 AND updated_at = ?2;",
            params![folder.id, folder.updated_at],
        )?;
        Ok(())
    }

    pub fn delete_pinned_item_by_box_id(
        &self,
        sync_root_id: i64,
        box_id: &str,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM pinned_items WHERE sync_root_id = ?1 AND box_id = ?2;",
            params![sync_root_id, box_id],
        )?;
        if changed > 0 {
            self.refresh_pinned_items_hint_under_writer_lock(&conn);
        }
        Ok(changed > 0)
    }

    pub fn delete_pinned_items_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let changed = if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix)
        {
            let mut n = conn.execute(
                "DELETE FROM pinned_items WHERE sync_root_id = ?1 AND rel_path = ?2;",
                params![sync_root_id, trimmed],
            )?;
            n += conn.execute(
                "DELETE FROM pinned_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                params![sync_root_id, lower, upper],
            )?;
            n
        } else {
            conn.execute(
                "DELETE FROM pinned_items WHERE sync_root_id = ?1;",
                [sync_root_id],
            )?
        };
        if changed > 0 {
            self.refresh_pinned_items_hint_under_writer_lock(&conn);
        }
        Ok(changed)
    }

    pub fn list_pinned_items_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<PinnedItem>, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(Vec::new());
        }
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return self.list_pinned_items_for_root(sync_root_id);
        };
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                        expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
                 FROM pinned_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2
                 ORDER BY id ASC;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_pinned_item(row)?);
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                        expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
                 FROM pinned_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC, id ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_pinned_item(row)?);
            }
        }
        Ok(out)
    }

    /// Removes any `item_type = 'folder'` pin rows on strict ancestor folders of `rel_path`
    /// (including `""` if the root folder was pinned) so unpinning a single child item inside a
    /// previously pinned folder converts the folder cleanly to `PartialOffline` while keeping
    /// sibling file pins intact.
    pub fn delete_ancestor_folder_pins(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<usize, DbError> {
        let norm_rel = rel_path.trim_matches('/');
        if norm_rel.is_empty() || !self.may_have(TableHint::PinnedItems) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let mut total = 0usize;
        let mut cur = norm_rel;
        loop {
            let ancestor = match cur.rsplit_once('/') {
                Some((parent, _)) => parent,
                None if !cur.is_empty() => "",
                None => break,
            };
            total += conn.execute(
                "DELETE FROM pinned_items
                 WHERE sync_root_id = ?1 AND item_type = 'folder' AND rel_path = ?2;",
                params![sync_root_id, ancestor],
            )?;
            if ancestor.is_empty() {
                break;
            }
            cur = ancestor;
        }
        if total > 0 {
            self.refresh_pinned_items_hint_under_writer_lock(&conn);
        }
        Ok(total)
    }

    pub(super) fn refresh_pinned_items_hint_under_writer_lock(&self, conn: &rusqlite::Connection) {
        let token = self.hint(TableHint::PinnedItems).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pinned_items LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::PinnedItems).clear_if_unchanged(token);
        }
    }

    // --- dirty_staging_files ---

    pub fn upsert_dirty_staging_file(
        &self,
        entry: &NewDirtyStagingFile,
    ) -> Result<DirtyStagingFile, DbError> {
        let conn = self.lock_conn_durable()?;
        let _any_hint = self.hint(TableHint::AnyDirtyStaging).begin_write_guard();
        let _act_hint = matches!(
            entry.dirty_state,
            DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
        )
        .then(|| self.hint(TableHint::DirtyStaging).begin_write_guard());
        let now = format_utc(Utc::now());
        let norm_rel = entry.rel_path.trim_matches('/');
        conn.execute(
            "INSERT INTO dirty_staging_files (
                sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                rejection_reason, last_error, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)
             ON CONFLICT(sync_root_id, rel_path) DO UPDATE SET
                parent_box_id = excluded.parent_box_id,
                box_file_id = excluded.box_file_id,
                base_etag = excluded.base_etag,
                base_sha1 = excluded.base_sha1,
                content_modified_at = excluded.content_modified_at,
                staging_path = excluded.staging_path,
                size = excluded.size,
                local_mtime_ns = excluded.local_mtime_ns,
                dirty_state = excluded.dirty_state,
                rejection_reason = excluded.rejection_reason,
                last_error = excluded.last_error,
                unsent_move = 0,
                updated_at = excluded.updated_at;",
            params![
                entry.sync_root_id,
                norm_rel,
                entry.parent_box_id,
                entry.box_file_id,
                entry.base_etag,
                entry.base_sha1,
                entry.content_modified_at,
                entry.staging_path,
                entry.size as i64,
                entry.local_mtime_ns,
                entry.dirty_state.as_str(),
                entry.rejection_reason.map(|r| r.as_str()),
                entry.last_error,
                now,
            ],
        )?;
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![entry.sync_root_id, norm_rel],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    /// Loads `(dirty_staging, pinned_item)` for an `OnlineOnly` file under a single SQLite mutex
    /// acquisition using cached B-tree prepared statements (multi-connection WAL-safe).
    pub fn get_online_file_overlay(
        &self,
        sync_root_id: i64,
        box_file_id: &str,
        rel_path: &str,
    ) -> Result<(Option<DirtyStagingFile>, Option<PinnedItem>), DbError> {
        let check_dirty = self.may_have(TableHint::AnyDirtyStaging);
        let check_pinned = self.may_have(TableHint::PinnedItems);
        if !check_dirty && !check_pinned {
            return Ok((None, None));
        }
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_read_conn();

        let dirty = if check_dirty {
            let mut stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                        content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                        rejection_reason, last_error, created_at, updated_at
                 FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, norm_rel])?;
            if let Some(row) = rows.next()? {
                Some(row_to_dirty_staging_file(row)?)
            } else {
                drop(rows);
                drop(stmt);
                let mut stmt_id = conn.prepare_cached(
                    "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                            content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                            rejection_reason, last_error, created_at, updated_at
                     FROM dirty_staging_files
                     WHERE sync_root_id = ?1 AND box_file_id = ?2
                     ORDER BY id ASC
                     LIMIT 1;",
                )?;
                let mut rows_id = stmt_id.query(params![sync_root_id, box_file_id])?;
                if let Some(row) = rows_id.next()? {
                    Some(row_to_dirty_staging_file(row)?)
                } else {
                    None
                }
            }
        } else {
            None
        };

        let pinned = if dirty.is_some() || !check_pinned {
            None
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                        expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
                 FROM pinned_items
                 WHERE sync_root_id = ?1 AND box_id = ?2;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, box_file_id])?;
            if let Some(row) = rows.next()? {
                Some(row_to_pinned_item(row)?)
            } else {
                None
            }
        };

        Ok((dirty, pinned))
    }

    pub fn get_dirty_staging_by_id(&self, id: i64) -> Result<Option<DirtyStagingFile>, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
        )?;
        let mut rows = stmt.query([id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_dirty_staging_file(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_dirty_staging_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<DirtyStagingFile>, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(None);
        }
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = ?1 AND rel_path = ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, norm_rel])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_dirty_staging_file(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_dirty_staging_by_box_id(
        &self,
        sync_root_id: i64,
        box_file_id: &str,
    ) -> Result<Option<DirtyStagingFile>, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = ?1 AND box_file_id = ?2
             ORDER BY id ASC
             LIMIT 1;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, box_file_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_dirty_staging_file(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_dirty_staging_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<DirtyStagingFile>, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC, id ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_dirty_staging_file(row)?);
        }
        Ok(out)
    }

    pub fn list_all_dirty_staging_files(&self) -> Result<Vec<DirtyStagingFile>, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            let tok_act = self.hint(TableHint::DirtyStaging).begin_read();
            if !self.may_have(TableHint::AnyDirtyStaging) {
                self.hint(TableHint::DirtyStaging)
                    .clear_if_unchanged(tok_act);
            }
            return Ok(Vec::new());
        }
        let token_any = self.hint(TableHint::AnyDirtyStaging).begin_read();
        let token_act = self.hint(TableHint::DirtyStaging).begin_read();
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             ORDER BY sync_root_id ASC, rel_path ASC, id ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_dirty_staging_file(row)?);
        }
        if out.is_empty() {
            self.hint(TableHint::AnyDirtyStaging)
                .clear_if_unchanged(token_any);
            self.hint(TableHint::DirtyStaging)
                .clear_if_unchanged(token_act);
        } else {
            let has_actionable = out.iter().any(|r| {
                matches!(
                    r.dirty_state,
                    DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
                )
            });
            if !has_actionable {
                self.hint(TableHint::DirtyStaging)
                    .clear_if_unchanged(token_act);
            }
        }
        Ok(out)
    }

    pub fn count_dirty_staging_files(&self) -> Result<i64, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(0);
        }
        let token_any = self.hint(TableHint::AnyDirtyStaging).begin_read();
        let token_act = self.hint(TableHint::DirtyStaging).begin_read();
        let conn = self.lock_read_conn();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM dirty_staging_files;", [], |r| {
            r.get(0)
        })?;
        if n == 0 {
            self.hint(TableHint::AnyDirtyStaging)
                .clear_if_unchanged(token_any);
            self.hint(TableHint::DirtyStaging)
                .clear_if_unchanged(token_act);
        }
        Ok(n)
    }

    /// Resets any rows left in `uploading` (e.g. after a crash or power loss) back to `pending_upload`.
    pub fn reset_interrupted_dirty_uploads(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::DirtyStaging) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET dirty_state = 'pending_upload', updated_at = ?1
             WHERE dirty_state = 'uploading';",
            [now],
        )?;
        if changed > 0 {
            self.hint(TableHint::DirtyStaging).mark_non_empty();
        }
        Ok(changed)
    }

    pub fn update_dirty_staging_state(
        &self,
        id: i64,
        dirty_state: DirtyStagingState,
        rejection_reason: Option<UploadRejectionReason>,
        last_error: Option<&str>,
    ) -> Result<DirtyStagingFile, DbError> {
        let conn = self.lock_conn();
        let _act_hint = matches!(
            dirty_state,
            DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
        )
        .then(|| self.hint(TableHint::DirtyStaging).begin_write_guard());
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET dirty_state = ?1,
                 rejection_reason = ?2,
                 last_error = ?3,
                 updated_at = ?4
             WHERE id = ?5;",
            params![
                dirty_state.as_str(),
                rejection_reason.map(|r| r.as_str()),
                last_error,
                now,
                id,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("dirty_staging_file {id}")));
        }
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    pub fn update_dirty_staging_metadata(
        &self,
        id: i64,
        size: u64,
        local_mtime_ns: i64,
        content_modified_at: Option<&str>,
        dirty_state: DirtyStagingState,
    ) -> Result<DirtyStagingFile, DbError> {
        let conn = self.lock_conn();
        let _act_hint = matches!(
            dirty_state,
            DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
        )
        .then(|| self.hint(TableHint::DirtyStaging).begin_write_guard());
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET size = ?1,
                 local_mtime_ns = ?2,
                 content_modified_at = ?3,
                 dirty_state = ?4,
                 rejection_reason = CASE WHEN ?4 IN ('rejected', 'conflict') THEN rejection_reason ELSE NULL END,
                 last_error = CASE WHEN ?4 IN ('rejected', 'conflict') THEN last_error ELSE NULL END,
                 updated_at = ?5
             WHERE id = ?6;",
            params![
                size as i64,
                local_mtime_ns,
                content_modified_at,
                dirty_state.as_str(),
                now,
                id,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("dirty_staging_file {id}")));
        }
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    pub fn update_dirty_staging_path(
        &self,
        id: i64,
        staging_path: &str,
    ) -> Result<DirtyStagingFile, DbError> {
        let conn = self.lock_conn_durable()?;
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET staging_path = ?1, updated_at = ?2
             WHERE id = ?3;",
            params![staging_path, now, id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("dirty_staging_file {id}")));
        }
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    /// Rebinds a dirty staging file to a new `rel_path` without an existing `box_file_id`
    /// (used to preserve `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>` on `403 Forbidden`
    /// while detaching the dirty override from the authoritative remote file).
    pub fn relocate_dirty_staging_as_local_copy(
        &self,
        id: i64,
        new_rel_path: &str,
        dirty_state: DirtyStagingState,
        rejection_reason: Option<UploadRejectionReason>,
        last_error: Option<&str>,
    ) -> Result<DirtyStagingFile, DbError> {
        let norm_rel = new_rel_path.trim_matches('/');
        let conn = self.lock_conn_durable()?;
        let _act_hint = matches!(
            dirty_state,
            DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
        )
        .then(|| self.hint(TableHint::DirtyStaging).begin_write_guard());
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET rel_path = ?1,
                 box_file_id = NULL,
                 base_etag = NULL,
                 base_sha1 = NULL,
                 dirty_state = ?2,
                 rejection_reason = ?3,
                 last_error = ?4,
                 unsent_move = 0,
                 updated_at = ?5
             WHERE id = ?6;",
            params![
                norm_rel,
                dirty_state.as_str(),
                rejection_reason.map(|r| r.as_str()),
                last_error,
                now,
                id,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("dirty_staging_file {id}")));
        }
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    /// Removes the record of a staged file whose content has reached Box, or was refused by it.
    pub fn delete_dirty_staging_file(&self, id: i64) -> Result<bool, DbError> {
        self.remove_dirty_staging_row(id, false)
    }

    /// Removes the record of a staged file that is not wanted any more.
    pub fn discard_dirty_staging_file(&self, id: i64) -> Result<bool, DbError> {
        self.remove_dirty_staging_row(id, true)
    }

    fn remove_dirty_staging_row(&self, id: i64, is_unwanted: bool) -> Result<bool, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(false);
        }
        let conn = self.lock_conn_durable()?;
        let may_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        let may_withdrawn = self.may_have(TableHint::WithdrawnUploads);
        let (changed, withdrawn_added, confirmed_deleted, withdrawn_deleted) = {
            let tx = conn.unchecked_transaction()?;
            let is_withdrawn = is_unwanted && withdraw_upload_conn(&tx, id)?;
            let _w_guard =
                is_withdrawn.then(|| self.hint(TableHint::WithdrawnUploads).begin_write_guard());
            let removed: Option<(i64, String, String)> = tx
                .query_row(
                    "DELETE FROM dirty_staging_files WHERE id = ?1
                     RETURNING sync_root_id, rel_path, parent_box_id;",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            let mut del_u = 0usize;
            let mut del_w = 0usize;
            if let Some((sync_root_id, rel_path, parent_box_id)) = &removed {
                if !is_withdrawn {
                    del_u += confirm_transfers_conn(&tx, *sync_root_id, rel_path, may_unconfirmed)?;
                }
                if !is_unwanted && may_withdrawn {
                    let name = leaf_name(rel_path);
                    del_w += forget_withdrawn_upload_conn(&tx, *sync_root_id, parent_box_id, name)?;
                }
            }
            tx.commit()?;
            (usize::from(removed.is_some()), is_withdrawn, del_u, del_w)
        };
        if changed > 0 {
            self.refresh_dirty_staging_hints_under_writer_lock(&conn);
        }
        if confirmed_deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        if withdrawn_deleted > 0 && !withdrawn_added {
            self.refresh_hint_under_writer_lock(&conn, TableHint::WithdrawnUploads);
        }
        Ok(changed > 0)
    }

    pub fn delete_dirty_staging_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(false);
        }
        let norm_rel = rel_path.trim_matches('/');
        let may_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        let mut conn = self.lock_conn_durable()?;
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "DELETE FROM dirty_staging_files WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![sync_root_id, norm_rel],
        )?;
        let confirmed_deleted = if changed > 0 {
            confirm_transfers_conn(&tx, sync_root_id, norm_rel, may_unconfirmed)?
        } else {
            0
        };
        tx.commit()?;
        if changed > 0 {
            self.refresh_dirty_staging_hints_under_writer_lock(&conn);
        }
        if confirmed_deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(changed > 0)
    }

    pub(super) fn refresh_dirty_staging_hints_under_writer_lock(
        &self,
        conn: &rusqlite::Connection,
    ) {
        let tok_any = self.hint(TableHint::AnyDirtyStaging).begin_read();
        let tok_act = self.hint(TableHint::DirtyStaging).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM dirty_staging_files LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::AnyDirtyStaging)
                .clear_if_unchanged(tok_any);
            self.hint(TableHint::DirtyStaging)
                .clear_if_unchanged(tok_act);
        } else if self.may_have(TableHint::DirtyStaging) {
            let act_left: bool = conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM dirty_staging_files
                        WHERE dirty_state IN ('pending_upload', 'uploading')
                        LIMIT 1
                    );",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !act_left {
                self.hint(TableHint::DirtyStaging)
                    .clear_if_unchanged(tok_act);
            }
        }
    }

    pub fn list_dirty_staging_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<DirtyStagingFile>, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(Vec::new());
        }
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return self.list_dirty_staging_for_root(sync_root_id);
        };
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                        content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                        rejection_reason, last_error, created_at, updated_at
                 FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_dirty_staging_file(row)?);
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                        content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                        rejection_reason, last_error, created_at, updated_at
                 FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC, id ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_dirty_staging_file(row)?);
            }
        }
        Ok(out)
    }

    /// The file was given another name or folder here, and Box has not confirmed that yet.
    pub fn has_unsent_move(&self, dirty_id: i64) -> Result<bool, DbError> {
        let mark = self
            .lock_read_conn()
            .query_row(
                "SELECT unsent_move FROM dirty_staging_files WHERE id = ?1;",
                [dirty_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(mark.unwrap_or(false))
    }

    /// Box has the file under the name and in the folder of `sent`, unless it was moved once more
    /// since then.
    pub fn note_move_sent(&self, sent: &DirtyStagingFile) -> Result<(), DbError> {
        self.lock_conn().execute(
            "UPDATE dirty_staging_files SET unsent_move = 0, base_etag = ?1
             WHERE id = ?2 AND rel_path = ?3 AND parent_box_id = ?4;",
            params![sent.base_etag, sent.id, sent.rel_path, sent.parent_box_id],
        )?;
        Ok(())
    }

    /// Records where the edit in `edit` goes now that its file or folder is no longer on Box.
    /// Returns `false` if the edit has been moved, replaced or discarded meanwhile.
    pub fn retarget_edit(&self, edit: &DirtyStagingFile) -> Result<bool, DbError> {
        let changed = self.lock_conn_durable()?.execute(
            "UPDATE dirty_staging_files
             SET parent_box_id = ?1, box_file_id = ?2, base_etag = ?3, base_sha1 = ?4,
                 unsent_move = 0, updated_at = ?5
             WHERE id = ?6 AND rel_path = ?7 AND staging_path = ?8;",
            params![
                edit.parent_box_id,
                edit.box_file_id,
                edit.base_etag,
                edit.base_sha1,
                format_utc(Utc::now()),
                edit.id,
                edit.rel_path,
                edit.staging_path,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Atomically rebinds an existing `dirty_staging_files` row (`id`) to `new_rel_path`,
    /// `new_parent_box_id`, and optional target `(box_file_id, base_etag, base_sha1)`.
    /// Returns `(updated_row, superseded_staging_path_at_target)`.
    #[allow(clippy::too_many_arguments)]
    pub fn rebind_dirty_staging_row(
        &self,
        id: i64,
        new_rel_path: &str,
        new_parent_box_id: &str,
        new_box_file_id: Option<&str>,
        new_base_etag: Option<&str>,
        new_base_sha1: Option<&str>,
        dirty_state: DirtyStagingState,
    ) -> Result<(DirtyStagingFile, Option<String>), DbError> {
        let norm_rel = new_rel_path.trim_matches('/');
        let mut conn = self.lock_conn_durable()?;
        let _act_hint = matches!(
            dirty_state,
            DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
        )
        .then(|| self.hint(TableHint::DirtyStaging).begin_write_guard());
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let (sync_root_id, own_staging_path): (i64, String) = tx
            .query_row(
                "SELECT sync_root_id, staging_path FROM dirty_staging_files WHERE id = ?1;",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| DbError::NotFound(format!("dirty_staging_file {id}")))?;

        let existing_at_dst: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT id, staging_path, dirty_state FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND id != ?3;",
                params![sync_root_id, norm_rel, id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let src_withdrawn = withdraw_upload_conn(&tx, id)?;

        let mut superseded_staging_path = None;
        let mut other_withdrawn = false;
        if let Some((other_id, other_stg, other_state)) = existing_at_dst {
            other_withdrawn = withdraw_upload_conn(&tx, other_id)?;
            tx.execute("DELETE FROM dirty_staging_files WHERE id = ?1;", [other_id])?;
            if other_stg != own_staging_path && other_state != DirtyStagingState::Uploading.as_str()
            {
                superseded_staging_path = Some(other_stg);
            }
        }
        let withdrawn_added = src_withdrawn || other_withdrawn;
        let _w_guard =
            withdrawn_added.then(|| self.hint(TableHint::WithdrawnUploads).begin_write_guard());
        let withdrawn_deleted = if !other_withdrawn && self.may_have(TableHint::WithdrawnUploads) {
            let new_name = leaf_name(norm_rel);
            forget_withdrawn_upload_conn(&tx, sync_root_id, new_parent_box_id, new_name)?
        } else {
            0
        };

        tx.execute(
            "UPDATE dirty_staging_files
             SET rel_path = ?1,
                 parent_box_id = ?2,
                 box_file_id = ?3,
                 base_etag = ?4,
                 base_sha1 = ?5,
                 dirty_state = ?6,
                 rejection_reason = NULL,
                 last_error = NULL,
                 updated_at = ?7,
                 unsent_move = ?3 IS NOT NULL AND ?3 IS box_file_id
             WHERE id = ?8;",
            params![
                norm_rel,
                new_parent_box_id,
                new_box_file_id,
                new_base_etag,
                new_base_sha1,
                dirty_state.as_str(),
                now,
                id,
            ],
        )?;

        let updated = tx.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )??;

        tx.commit()?;
        drop(_w_guard);
        if withdrawn_deleted > 0 && !withdrawn_added {
            self.refresh_hint_under_writer_lock(&conn, TableHint::WithdrawnUploads);
        }
        Ok((updated, superseded_staging_path))
    }

    /// Returns `true` if any live `dirty_staging_files` row still references `staging_path`
    /// (backed by covering index `idx_dirty_staging_path`).
    pub fn has_dirty_staging_with_path(&self, staging_path: &str) -> Result<bool, DbError> {
        if !self.may_have(TableHint::AnyDirtyStaging) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = ?1);",
        )?;
        let exists: i64 = stmt.query_row([staging_path], |r| r.get(0))?;
        Ok(exists != 0)
    }

    /// Updates an existing dirty staging row's Box target/base metadata after an earlier in-flight
    /// upload of that file completed, preserving `unsent_move` so a concurrent rename/move is still
    /// propagated to Box on the next flush.
    #[allow(clippy::too_many_arguments)]
    pub fn update_dirty_staging_uploaded_base(
        &self,
        id: i64,
        box_file_id: &str,
        base_etag: Option<&str>,
        base_sha1: Option<&str>,
        size: u64,
        local_mtime_ns: i64,
        content_modified_at: Option<&str>,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let _act_hint = self.hint(TableHint::DirtyStaging).begin_write_guard();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET box_file_id = ?1,
                 base_etag = ?2,
                 base_sha1 = ?3,
                 size = ?4,
                 local_mtime_ns = ?5,
                 content_modified_at = ?6,
                 dirty_state = 'pending_upload',
                 rejection_reason = NULL,
                 last_error = NULL,
                 updated_at = ?7
             WHERE id = ?8;",
            params![
                box_file_id,
                base_etag,
                base_sha1,
                size as i64,
                local_mtime_ns,
                content_modified_at,
                now,
                id,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Atomically rewrites `dirty_staging_files`, `rejected_uploads`, and `unconfirmed_transfers`
    /// `rel_path` prefixes when a folder is renamed or moved inside an `OnlineOnly` root, returning
    /// `(old_rel, new_rel)` pairs for every rebound dirty staging row.
    pub fn rebind_dirty_staging_prefix(
        &self,
        sync_root_id: i64,
        old_prefix: &str,
        new_prefix: &str,
    ) -> Result<Vec<(String, String)>, DbError> {
        let Some((old_norm, lower, upper)) = rel_path_prefix_bounds(old_prefix) else {
            return Ok(Vec::new());
        };
        let new_norm = new_prefix.trim_matches('/').to_string();
        if old_norm == new_norm {
            return Ok(Vec::new());
        }
        let check_dirty = self.may_have(TableHint::AnyDirtyStaging);
        let check_rejected = self.may_have(TableHint::RejectedUploads);
        let check_unconfirmed = {
            let rconn = self.lock_read_conn();
            let exists: i64 = rconn
                .prepare_cached(
                    "SELECT EXISTS(
                    SELECT 1 FROM unconfirmed_transfers
                    WHERE sync_root_id = ?1
                      AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4))
                 );",
                )?
                .query_row(params![sync_root_id, old_norm, lower, upper], |r| r.get(0))?;
            exists != 0
        };
        if !check_dirty && !check_rejected && !check_unconfirmed {
            return Ok(Vec::new());
        }

        let mut conn = self.lock_conn_durable()?;
        let check_dirty = self.may_have(TableHint::AnyDirtyStaging);
        let check_rejected = self.may_have(TableHint::RejectedUploads);
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let mut rebound_pairs = Vec::new();
        if check_dirty {
            let mut dirty_matches: Vec<(i64, String)> = Vec::new();
            {
                let mut exact_stmt = tx.prepare_cached(
                    "SELECT id, rel_path FROM dirty_staging_files
                     WHERE sync_root_id = ?1 AND rel_path = ?2
                     ORDER BY id ASC;",
                )?;
                let mut rows = exact_stmt.query(params![sync_root_id, old_norm])?;
                while let Some(row) = rows.next()? {
                    dirty_matches.push((row.get(0)?, row.get(1)?));
                }
            }
            {
                let mut range_stmt = tx.prepare_cached(
                    "SELECT id, rel_path FROM dirty_staging_files
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                     ORDER BY rel_path ASC, id ASC;",
                )?;
                let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
                while let Some(row) = rows.next()? {
                    dirty_matches.push((row.get(0)?, row.get(1)?));
                }
            }

            rebound_pairs.reserve(dirty_matches.len());
            for (row_id, old_rel) in dirty_matches {
                let new_rel = if old_rel == old_norm {
                    new_norm.clone()
                } else {
                    let tail = old_rel
                        .strip_prefix(old_norm)
                        .and_then(|s| s.strip_prefix('/'))
                        .unwrap_or("");
                    if new_norm.is_empty() {
                        tail.to_string()
                    } else {
                        format!("{new_norm}/{tail}")
                    }
                };
                if new_rel.is_empty() || new_rel == old_rel {
                    continue;
                }
                tx.execute(
                    "DELETE FROM dirty_staging_files
                     WHERE sync_root_id = ?1 AND rel_path = ?2 AND id != ?3;",
                    params![sync_root_id, new_rel, row_id],
                )?;
                tx.execute(
                    "UPDATE dirty_staging_files
                     SET rel_path = ?1, updated_at = ?2
                     WHERE id = ?3;",
                    params![new_rel, now, row_id],
                )?;
                rebound_pairs.push((old_rel, new_rel));
            }
        }

        if check_rejected {
            let mut rejected_matches: Vec<(i64, String)> = Vec::new();
            {
                let mut exact_stmt = tx.prepare_cached(
                    "SELECT id, rel_path FROM rejected_uploads
                     WHERE sync_root_id = ?1 AND rel_path = ?2
                     ORDER BY id ASC;",
                )?;
                let mut rows = exact_stmt.query(params![sync_root_id, old_norm])?;
                while let Some(row) = rows.next()? {
                    rejected_matches.push((row.get(0)?, row.get(1)?));
                }
            }
            {
                let mut range_stmt = tx.prepare_cached(
                    "SELECT id, rel_path FROM rejected_uploads
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                     ORDER BY rel_path ASC, id ASC;",
                )?;
                let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
                while let Some(row) = rows.next()? {
                    rejected_matches.push((row.get(0)?, row.get(1)?));
                }
            }
            for (row_id, old_rel) in rejected_matches {
                let new_rel = if old_rel == old_norm {
                    new_norm.clone()
                } else {
                    let tail = old_rel
                        .strip_prefix(old_norm)
                        .and_then(|s| s.strip_prefix('/'))
                        .unwrap_or("");
                    if new_norm.is_empty() {
                        tail.to_string()
                    } else {
                        format!("{new_norm}/{tail}")
                    }
                };
                if new_rel.is_empty() || new_rel == old_rel {
                    continue;
                }
                tx.execute(
                    "DELETE FROM rejected_uploads
                     WHERE sync_root_id = ?1 AND rel_path = ?2 AND id != ?3;",
                    params![sync_root_id, new_rel, row_id],
                )?;
                tx.execute(
                    "UPDATE rejected_uploads
                     SET rel_path = ?1, updated_at = ?2
                     WHERE id = ?3;",
                    params![new_rel, now, row_id],
                )?;
            }
        }

        if check_unconfirmed {
            let mut unconfirmed_matches: Vec<(String, String, String)> = Vec::new();
            {
                let mut stmt = tx.prepare_cached(
                    "SELECT rel_path, direction, sha1 FROM unconfirmed_transfers
                     WHERE sync_root_id = ?1
                       AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4))
                     ORDER BY rel_path ASC;",
                )?;
                let mut rows = stmt.query(params![sync_root_id, old_norm, lower, upper])?;
                while let Some(row) = rows.next()? {
                    unconfirmed_matches.push((row.get(0)?, row.get(1)?, row.get(2)?));
                }
            }
            for (old_rel, direction, sha1) in unconfirmed_matches {
                let new_rel = if old_rel == old_norm {
                    new_norm.clone()
                } else {
                    let tail = old_rel
                        .strip_prefix(old_norm)
                        .and_then(|s| s.strip_prefix('/'))
                        .unwrap_or("");
                    if new_norm.is_empty() {
                        tail.to_string()
                    } else {
                        format!("{new_norm}/{tail}")
                    }
                };
                if new_rel.is_empty() || new_rel == old_rel {
                    continue;
                }
                tx.execute(
                    "DELETE FROM unconfirmed_transfers
                     WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = ?3 AND sha1 = ?4;",
                    params![sync_root_id, new_rel, direction, sha1],
                )?;
                tx.execute(
                    "UPDATE unconfirmed_transfers
                     SET rel_path = ?1
                     WHERE sync_root_id = ?2 AND rel_path = ?3 AND direction = ?4 AND sha1 = ?5;",
                    params![new_rel, sync_root_id, old_rel, direction, sha1],
                )?;
            }
        }

        tx.commit()?;
        Ok(rebound_pairs)
    }

    /// Atomically rewrites `pinned_items.rel_path` prefixes when a folder is renamed or moved
    /// inside an `OnlineOnly` root.
    pub fn rebind_pinned_items_prefix(
        &self,
        sync_root_id: i64,
        old_prefix: &str,
        new_prefix: &str,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(0);
        }
        let Some((old_norm, lower, upper)) = rel_path_prefix_bounds(old_prefix) else {
            return Ok(0);
        };
        let new_norm = new_prefix.trim_matches('/').to_string();
        if old_norm == new_norm {
            return Ok(0);
        }

        let mut conn = self.lock_conn();
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(0);
        }
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let mut matches: Vec<(i64, String)> = Vec::new();
        {
            let mut exact_stmt = tx.prepare_cached(
                "SELECT id, rel_path FROM pinned_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2
                 ORDER BY id ASC;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, old_norm])?;
            while let Some(row) = rows.next()? {
                matches.push((row.get(0)?, row.get(1)?));
            }
        }
        {
            let mut range_stmt = tx.prepare_cached(
                "SELECT id, rel_path FROM pinned_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC, id ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                matches.push((row.get(0)?, row.get(1)?));
            }
        }

        let mut updated = 0usize;
        for (row_id, old_rel) in matches {
            let new_rel = if old_rel == old_norm {
                new_norm.clone()
            } else {
                let tail = old_rel
                    .strip_prefix(old_norm)
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or("");
                if new_norm.is_empty() {
                    tail.to_string()
                } else {
                    format!("{new_norm}/{tail}")
                }
            };
            if new_rel.is_empty() || new_rel == old_rel {
                continue;
            }
            tx.execute(
                "UPDATE pinned_items SET rel_path = ?1, updated_at = ?2 WHERE id = ?3;",
                params![new_rel, now, row_id],
            )?;
            updated += 1;
        }

        tx.commit()?;
        Ok(updated)
    }

    /// Updates a single `pinned_items.rel_path` row identified by `(sync_root_id, box_id)`
    /// without touching siblings or descendants (safe under cyclic file name swaps).
    pub fn update_pinned_item_rel_path(
        &self,
        sync_root_id: i64,
        box_id: &str,
        new_rel_path: &str,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(false);
        }
        let new_norm = new_rel_path.trim_matches('/');
        if new_norm.is_empty() {
            return Ok(false);
        }
        let conn = self.lock_conn();
        if !self.may_have(TableHint::PinnedItems) {
            return Ok(false);
        }
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE pinned_items
             SET rel_path = ?1, updated_at = ?2
             WHERE sync_root_id = ?3 AND box_id = ?4 AND rel_path <> ?1;",
            params![new_norm, now, sync_root_id, box_id],
        )?;
        Ok(changed > 0)
    }
}

pub(super) fn row_to_pinned_item(row: &rusqlite::Row<'_>) -> Result<PinnedItem, DbError> {
    let item_type_str: String = row.get(3)?;
    let hydrated_int: i64 = row.get(9)?;
    Ok(PinnedItem {
        id: row.get(0)?,
        sync_root_id: row.get(1)?,
        box_id: row.get(2)?,
        item_type: ItemType::parse(&item_type_str)?,
        rel_path: row.get(4)?,
        pinned_path: row.get(5)?,
        expected_size: row.get(6)?,
        expected_sha1: row.get(7)?,
        expected_etag: row.get(8)?,
        hydrated: hydrated_int != 0,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

pub(super) fn row_to_dirty_staging_file(
    row: &rusqlite::Row<'_>,
) -> Result<DirtyStagingFile, DbError> {
    let dirty_state_str: String = row.get(11)?;
    let rejection_opt: Option<String> = row.get(12)?;
    let rejection_reason = match rejection_opt {
        Some(s) => Some(UploadRejectionReason::parse(&s)?),
        None => None,
    };
    Ok(DirtyStagingFile {
        id: row.get(0)?,
        sync_root_id: row.get(1)?,
        rel_path: row.get(2)?,
        parent_box_id: row.get(3)?,
        box_file_id: row.get(4)?,
        base_etag: row.get(5)?,
        base_sha1: row.get(6)?,
        content_modified_at: row.get(7)?,
        staging_path: row.get(8)?,
        size: row.get(9)?,
        local_mtime_ns: row.get(10)?,
        dirty_state: DirtyStagingState::parse(&dirty_state_str)?,
        rejection_reason,
        last_error: row.get(13)?,
        created_at: row.get(14)?,
        updated_at: row.get(15)?,
    })
}

// ============================================================================
// Offline Folder Listings (kept-offline Online-Only directories)
// ============================================================================

impl StateStore {
    pub fn save_folder_listing(
        &self,
        root_id: i64,
        box_folder_id: &str,
        items: &[BoxEntry],
    ) -> Result<(), DbError> {
        let mut items: Vec<&BoxEntry> = items.iter().collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        let listing = serde_json::to_string(&items).map_err(std::io::Error::from)?;
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::FolderListings).begin_write_guard();
        conn.execute(
            "INSERT INTO folder_listings (sync_root_id, box_folder_id, listing) VALUES (?1, ?2, ?3)
             ON CONFLICT(sync_root_id, box_folder_id) DO UPDATE SET listing = excluded.listing
             WHERE listing <> excluded.listing;",
            params![root_id, box_folder_id, listing],
        )?;
        Ok(())
    }

    pub fn load_folder_listing(
        &self,
        root_id: i64,
        box_folder_id: &str,
    ) -> Result<Option<Vec<BoxEntry>>, DbError> {
        if !self.may_have(TableHint::FolderListings) {
            return Ok(None);
        }
        let listing: Option<String> = self
            .lock_read_conn()
            .query_row(
                "SELECT listing FROM folder_listings WHERE sync_root_id = ?1 AND box_folder_id = ?2;",
                params![root_id, box_folder_id],
                |row| row.get(0),
            )
            .optional()?;
        // One that cannot be read is as good as none: it is listed again.
        Ok(listing.and_then(|l| serde_json::from_str(&l).ok()))
    }

    /// Drops the listings of the folders that are not in `needed`.
    pub fn retain_folder_listings(&self, root_id: i64, needed: &[&str]) -> Result<(), DbError> {
        if !self.may_have(TableHint::FolderListings) {
            return Ok(());
        }
        let needed = serde_json::to_string(needed).map_err(std::io::Error::from)?;
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM folder_listings WHERE sync_root_id = ?1
             AND box_folder_id NOT IN (SELECT value FROM json_each(?2));",
            params![root_id, needed],
        )?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::FolderListings);
        }
        Ok(())
    }
}
