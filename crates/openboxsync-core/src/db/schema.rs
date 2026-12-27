use super::DbError;
use rusqlite::{Connection, OptionalExtension};
use std::path::{Path, PathBuf};

pub(super) fn normalize_db_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Drops legacy redundant or unfiltered `tracked_items` indexes from schema v1/v2 databases once
/// the lean partial v3 indexes are in place, reclaiming B-tree pages via `incremental_vacuum`.
pub(super) fn migrate_v2_lean_indexes_if_needed(conn: &mut Connection) -> Result<(), DbError> {
    let legacy_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'index'
           AND name IN (
               'idx_tracked_items_root',
               'idx_tracked_items_parent',
               'idx_tracked_items_state',
               'idx_tracked_items_root_type',
               'idx_tracked_items_dev_ino',
               'idx_tracked_items_root_size'
           );",
        [],
        |row| row.get(0),
    )?;
    if legacy_count == 0 {
        return Ok(());
    }
    conn.execute_batch(
        "
        DROP INDEX IF EXISTS idx_tracked_items_root;
        DROP INDEX IF EXISTS idx_tracked_items_parent;
        DROP INDEX IF EXISTS idx_tracked_items_state;
        DROP INDEX IF EXISTS idx_tracked_items_root_type;
        DROP INDEX IF EXISTS idx_tracked_items_dev_ino;
        DROP INDEX IF EXISTS idx_tracked_items_root_size;
        PRAGMA incremental_vacuum;
        ",
    )?;
    Ok(())
}

/// Idempotently expands the `CHECK` constraints on `rejected_uploads` and `dirty_staging_files`
/// to allow `'invalid_name'` (for Box-forbidden filenames such as POSIX backslashes on Linux)
/// while preserving 100% of existing rows.
pub(super) fn migrate_v3_rejected_uploads_if_needed(conn: &mut Connection) -> Result<(), DbError> {
    let rej_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'rejected_uploads';",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let dirty_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'dirty_staging_files';",
            [],
            |row| row.get(0),
        )
        .optional()?;

    let need_rej = rej_sql
        .as_deref()
        .is_some_and(|s| !s.contains("'invalid_name'"));
    let need_dirty = dirty_sql
        .as_deref()
        .is_some_and(|s| !s.contains("'invalid_name'"));
    if !need_rej && !need_dirty {
        return Ok(());
    }

    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let migrate_res = (|| -> Result<(), DbError> {
        let tx = conn.transaction()?;
        if need_rej {
            tx.execute_batch(
                "
                CREATE TABLE rejected_uploads_v4 (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                    rel_path     TEXT NOT NULL,
                    item_type    TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
                    size         INTEGER NOT NULL DEFAULT 0,
                    mtime_ns     INTEGER NOT NULL DEFAULT 0,
                    reason       TEXT NOT NULL CHECK (reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision', 'invalid_name')),
                    signature    TEXT NOT NULL,
                    message      TEXT NOT NULL,
                    created_at   TEXT NOT NULL,
                    updated_at   TEXT NOT NULL,
                    UNIQUE(sync_root_id, rel_path)
                );
                INSERT INTO rejected_uploads_v4 (
                    id, sync_root_id, rel_path, item_type, size, mtime_ns,
                    reason, signature, message, created_at, updated_at
                )
                SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns,
                       reason, signature, message, created_at, updated_at
                FROM rejected_uploads;
                DROP TABLE rejected_uploads;
                ALTER TABLE rejected_uploads_v4 RENAME TO rejected_uploads;
                CREATE INDEX IF NOT EXISTS idx_rejected_uploads_updated ON rejected_uploads(updated_at DESC, id DESC);
                ",
            )?;
        }
        if need_dirty {
            tx.execute_batch(
                "
                CREATE TABLE dirty_staging_files_v4 (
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
                    rejection_reason    TEXT CHECK (rejection_reason IS NULL OR rejection_reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision', 'invalid_name')),
                    last_error          TEXT,
                    created_at          TEXT NOT NULL,
                    updated_at          TEXT NOT NULL,
                    UNIQUE(sync_root_id, rel_path)
                );
                INSERT INTO dirty_staging_files_v4 (
                    id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
                )
                SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                       content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                       rejection_reason, last_error, created_at, updated_at
                FROM dirty_staging_files;
                DROP TABLE dirty_staging_files;
                ALTER TABLE dirty_staging_files_v4 RENAME TO dirty_staging_files;
                CREATE INDEX IF NOT EXISTS idx_dirty_staging_root_state ON dirty_staging_files(sync_root_id, dirty_state);
                CREATE INDEX IF NOT EXISTS idx_dirty_staging_box_file ON dirty_staging_files(sync_root_id, box_file_id);
                CREATE INDEX IF NOT EXISTS idx_dirty_staging_path ON dirty_staging_files(staging_path);
                ",
            )?;
        }
        tx.commit()?;
        Ok(())
    })();
    let fk_res = conn.execute_batch("PRAGMA foreign_keys = ON;");
    migrate_res?;
    fk_res?;
    Ok(())
}

/// Idempotently adds semantic `fingerprint` and `auto_quiet_after_initial` columns to
/// `alert_incidents` so `--until-changed` acknowledgements and permanent-skip alerts survive app
/// upgrades without spuriously re-alerting when human-readable summary/details wording changes.
pub(super) fn migrate_v4_alert_incident_fingerprints_if_needed(
    conn: &mut Connection,
) -> Result<(), DbError> {
    let mut stmt = conn.prepare("PRAGMA table_info(alert_incidents);")?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    if cols.is_empty() {
        return Ok(());
    }
    if !cols.iter().any(|c| c == "fingerprint") {
        conn.execute(
            "ALTER TABLE alert_incidents ADD COLUMN fingerprint TEXT;",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "auto_quiet_after_initial") {
        conn.execute(
            "ALTER TABLE alert_incidents ADD COLUMN auto_quiet_after_initial INTEGER NOT NULL DEFAULT 0;",
            [],
        )?;
    }
    Ok(())
}

/// Idempotently adds nullable `remote_name TEXT` to `tracked_items` (0 bytes overhead when `NULL`
/// for the 99.999% of normal items) before `SCHEMA_SQL` creates the sparse partial index
/// `idx_tracked_items_remote_name`.
pub(super) fn migrate_v5_tracked_remote_name_if_needed(
    conn: &mut Connection,
) -> Result<(), DbError> {
    let mut stmt = conn.prepare("PRAGMA table_info(tracked_items);")?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    if cols.is_empty() {
        return Ok(());
    }
    if !cols.iter().any(|c| c == "remote_name") {
        conn.execute("ALTER TABLE tracked_items ADD COLUMN remote_name TEXT;", [])?;
    }
    Ok(())
}

/// Adds the mark of an edited online-only file whose new name or folder Box does not know yet.
pub(super) fn add_unsent_move_mark_if_needed(conn: &Connection) -> Result<(), DbError> {
    let has_mark: bool = conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM pragma_table_info('dirty_staging_files') WHERE name = 'unsent_move'
         );",
        [],
        |r| r.get(0),
    )?;
    if !has_mark {
        conn.execute(
            "ALTER TABLE dirty_staging_files ADD COLUMN unsent_move INTEGER NOT NULL DEFAULT 0;",
            [],
        )?;
    }
    Ok(())
}

/// Drops redundant single-column `sync_root_id` indexes already covered by leading
/// `(sync_root_id, rel_path)` composite or `UNIQUE` indexes, reclaiming freed pages via
/// `PRAGMA incremental_vacuum`.
pub(super) fn migrate_v6_drop_redundant_indexes_if_needed(
    conn: &mut Connection,
) -> Result<(), DbError> {
    let redundant_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'index'
           AND name IN (
               'idx_transfer_sessions_root',
               'idx_rejected_uploads_root',
               'idx_split_backups_root'
           );",
        [],
        |row| row.get(0),
    )?;
    if redundant_count == 0 {
        return Ok(());
    }
    conn.execute_batch(
        "
        DROP INDEX IF EXISTS idx_transfer_sessions_root;
        DROP INDEX IF EXISTS idx_rejected_uploads_root;
        DROP INDEX IF EXISTS idx_split_backups_root;
        PRAGMA incremental_vacuum;
        ",
    )?;
    Ok(())
}

/// Migrates `folder_listings` off `WITHOUT ROWID` (large JSON blobs inline in a `WITHOUT ROWID`
/// primary B-tree cause severe page splits and write amplification) while preserving all rows.
pub(super) fn migrate_v7_folder_listings_rowid_if_needed(
    conn: &mut Connection,
) -> Result<(), DbError> {
    let existing_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'folder_listings';",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(sql) = existing_sql else {
        return Ok(());
    };
    if !sql.to_ascii_uppercase().contains("WITHOUT ROWID") {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute_batch(
        "
        CREATE TABLE folder_listings_v7 (
            sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
            box_folder_id TEXT NOT NULL,
            listing       TEXT NOT NULL,
            PRIMARY KEY (sync_root_id, box_folder_id)
        );
        INSERT INTO folder_listings_v7 (sync_root_id, box_folder_id, listing)
        SELECT sync_root_id, box_folder_id, listing FROM folder_listings;
        DROP TABLE folder_listings;
        ALTER TABLE folder_listings_v7 RENAME TO folder_listings;
        ",
    )?;
    tx.commit()?;
    Ok(())
}

pub(super) fn migrate_v1_sync_roots_if_needed(conn: &mut Connection) -> Result<(), DbError> {
    let existing_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sync_roots';",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(sql) = existing_sql else {
        return Ok(());
    };
    if sql.contains("'online_only'") && sql.contains("'backup_upload_only'") {
        return Ok(());
    }

    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let migrate_res = (|| -> Result<(), DbError> {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "
            CREATE TABLE sync_roots_v2 (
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
            INSERT INTO sync_roots_v2 (
                id, box_folder_id, name, sync_mode, local_path, local_override_path,
                root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                last_full_scan_at, created_at, updated_at
            )
            SELECT
                id, box_folder_id, name, sync_mode, local_path, local_override_path,
                root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                last_full_scan_at, created_at, updated_at
            FROM sync_roots;
            DROP TABLE sync_roots;
            ALTER TABLE sync_roots_v2 RENAME TO sync_roots;
            ",
        )?;
        tx.commit()?;
        Ok(())
    })();
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    migrate_res?;

    let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check;")?;
    let mut fk_rows = fk_stmt.query([])?;
    if let Some(row) = fk_rows.next()? {
        let tbl: String = row.get(0)?;
        return Err(DbError::IntegrityFailed(vec![format!(
            "foreign_key_check failed on table {tbl} after sync_roots migration"
        )]));
    }
    Ok(())
}

pub(super) fn reclaim_space_conn(conn: &Connection) -> Result<i64, DbError> {
    let before: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
    if before > 0 {
        // PRAGMA incremental_vacuum yields one row per vacuumed page; we must drain
        // the cursor completely so SQLite frees every freelist page instead of stopping after page 1.
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum;")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    }
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let after: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
    Ok((before - after).max(0))
}

pub(super) const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_roots (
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

CREATE TABLE IF NOT EXISTS exclusion_rules (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rule_type    TEXT NOT NULL CHECK (rule_type IN ('box_item_id', 'rel_path', 'glob')),
    pattern      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE(sync_root_id, rule_type, pattern)
);

CREATE TABLE IF NOT EXISTS tracked_items (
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
    remote_name        TEXT,
    UNIQUE(sync_root_id, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_tracked_items_parent_v3 ON tracked_items(parent_box_id, sync_root_id, name);
CREATE INDEX IF NOT EXISTS idx_tracked_items_dev_ino_v2 ON tracked_items(local_dev, local_ino)
    WHERE local_dev IS NOT NULL AND local_ino IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tracked_items_non_synced ON tracked_items(sync_state)
    WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error');
CREATE INDEX IF NOT EXISTS idx_tracked_items_root_file_size ON tracked_items(sync_root_id, size)
    WHERE item_type = 'file';
CREATE INDEX IF NOT EXISTS idx_tracked_items_root_folders ON tracked_items(sync_root_id, rel_path)
    WHERE item_type = 'folder';
CREATE INDEX IF NOT EXISTS idx_tracked_items_null_parent ON tracked_items(sync_root_id, rel_path) WHERE parent_box_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_tracked_items_remote_name ON tracked_items(sync_root_id, parent_box_id) WHERE remote_name IS NOT NULL;

CREATE TABLE IF NOT EXISTS tracked_root_counts (
    sync_root_id INTEGER PRIMARY KEY REFERENCES sync_roots(id) ON DELETE CASCADE,
    item_count   INTEGER NOT NULL DEFAULT 0
);

CREATE TRIGGER IF NOT EXISTS trg_tracked_counts_ins
AFTER INSERT ON tracked_items
BEGIN
    INSERT INTO tracked_root_counts (sync_root_id, item_count)
    VALUES (NEW.sync_root_id, 1)
    ON CONFLICT(sync_root_id) DO UPDATE SET item_count = item_count + 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_tracked_counts_del
AFTER DELETE ON tracked_items
BEGIN
    UPDATE tracked_root_counts
    SET item_count = MAX(0, item_count - 1)
    WHERE sync_root_id = OLD.sync_root_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_tracked_counts_upd_root
AFTER UPDATE OF sync_root_id ON tracked_items
WHEN OLD.sync_root_id != NEW.sync_root_id
BEGIN
    UPDATE tracked_root_counts
    SET item_count = MAX(0, item_count - 1)
    WHERE sync_root_id = OLD.sync_root_id;
    INSERT INTO tracked_root_counts (sync_root_id, item_count)
    VALUES (NEW.sync_root_id, 1)
    ON CONFLICT(sync_root_id) DO UPDATE SET item_count = item_count + 1;
END;

CREATE TABLE IF NOT EXISTS transfer_sessions (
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

CREATE INDEX IF NOT EXISTS idx_transfer_sessions_root_rel ON transfer_sessions(sync_root_id, rel_path);
CREATE INDEX IF NOT EXISTS idx_transfer_sessions_expires ON transfer_sessions(expires_at);

CREATE TABLE IF NOT EXISTS unconfirmed_transfers (
    sync_root_id       INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rel_path           TEXT NOT NULL,
    direction          TEXT NOT NULL CHECK (direction IN ('upload', 'download')),
    sha1               TEXT NOT NULL,
    box_id             TEXT,
    parent_box_id      TEXT,
    etag               TEXT,
    remote_modified_at TEXT,
    size               INTEGER NOT NULL,
    local_mtime_ns     INTEGER,
    local_dev          INTEGER,
    local_ino          INTEGER,
    noted_at           TEXT NOT NULL,
    PRIMARY KEY (sync_root_id, rel_path, direction, sha1)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS unconfirmed_moves (
    sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    box_id        TEXT NOT NULL,
    direction     TEXT NOT NULL CHECK (direction IN ('upload', 'download')),
    item_type     TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
    from_rel_path TEXT NOT NULL,
    to_rel_path   TEXT NOT NULL,
    parent_box_id TEXT NOT NULL,
    noted_at      TEXT NOT NULL,
    PRIMARY KEY (sync_root_id, box_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS withdrawn_uploads (
    sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    parent_box_id TEXT NOT NULL,
    name          TEXT NOT NULL,
    withdrawn_at  TEXT NOT NULL,
    PRIMARY KEY (sync_root_id, parent_box_id, name)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS kept_folders (
    sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rel_path      TEXT NOT NULL,
    kept_at       TEXT NOT NULL,
    PRIMARY KEY (sync_root_id, rel_path)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS blocked_changes (
    sync_root_id     INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    box_id           TEXT NOT NULL,
    parent_box_id    TEXT NOT NULL,
    item_type        TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
    rel_path         TEXT NOT NULL,
    is_deletion      INTEGER NOT NULL,
    reason           TEXT NOT NULL,
    last_tried_at    TEXT NOT NULL,
    is_being_retried INTEGER NOT NULL,
    PRIMARY KEY (sync_root_id, box_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS skipped_paths (
    sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rel_path     TEXT NOT NULL,
    problem      TEXT NOT NULL CHECK (problem IN ('not_readable', 'disk_fault', 'changing')),
    reason       TEXT NOT NULL,
    times_seen   INTEGER NOT NULL,
    last_seen_at TEXT NOT NULL,
    try_again_at TEXT NOT NULL,
    PRIMARY KEY (sync_root_id, rel_path)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS rejected_uploads (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rel_path     TEXT NOT NULL,
    item_type    TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
    size         INTEGER NOT NULL DEFAULT 0,
    mtime_ns     INTEGER NOT NULL DEFAULT 0,
    reason       TEXT NOT NULL CHECK (reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision', 'invalid_name')),
    signature    TEXT NOT NULL,
    message      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE(sync_root_id, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_rejected_uploads_updated ON rejected_uploads(updated_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS pinned_items (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    box_id        TEXT NOT NULL,
    item_type     TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
    rel_path      TEXT NOT NULL,
    pinned_path   TEXT,
    expected_size INTEGER,
    expected_sha1 TEXT,
    expected_etag TEXT,
    hydrated      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE(sync_root_id, box_id)
);

CREATE INDEX IF NOT EXISTS idx_pinned_items_root_rel ON pinned_items(sync_root_id, rel_path);
CREATE INDEX IF NOT EXISTS idx_pinned_items_folder_box_id ON pinned_items(box_id)
    WHERE item_type = 'folder';

CREATE TABLE IF NOT EXISTS disks_below_roots (
    sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rel_path     TEXT NOT NULL,
    is_mounted   INTEGER NOT NULL,
    PRIMARY KEY (sync_root_id, rel_path)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS folder_listings (
    sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    box_folder_id TEXT NOT NULL,
    listing       TEXT NOT NULL,
    PRIMARY KEY (sync_root_id, box_folder_id)
);

CREATE TABLE IF NOT EXISTS dirty_staging_files (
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
    rejection_reason    TEXT CHECK (rejection_reason IS NULL OR rejection_reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision', 'invalid_name')),
    last_error          TEXT,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    unsent_move         INTEGER NOT NULL DEFAULT 0,
    UNIQUE(sync_root_id, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_dirty_staging_root_state ON dirty_staging_files(sync_root_id, dirty_state);
CREATE INDEX IF NOT EXISTS idx_dirty_staging_box_file ON dirty_staging_files(sync_root_id, box_file_id);
CREATE INDEX IF NOT EXISTS idx_dirty_staging_path ON dirty_staging_files(staging_path);

CREATE TABLE IF NOT EXISTS activity_log (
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

CREATE INDEX IF NOT EXISTS idx_activity_log_category_id ON activity_log(category, id DESC);

CREATE TRIGGER IF NOT EXISTS trg_activity_log_cap
AFTER INSERT ON activity_log
BEGIN
    DELETE FROM activity_log
    WHERE id IN (
        SELECT id FROM activity_log
        ORDER BY id DESC
        LIMIT -1 OFFSET 1000
    );
END;

CREATE TABLE IF NOT EXISTS pending_operations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    priority     INTEGER NOT NULL,
    op_kind      TEXT NOT NULL,
    dedup_key    TEXT NOT NULL,
    sync_root_id INTEGER REFERENCES sync_roots(id) ON DELETE CASCADE,
    label        TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'preempted')),
    attempts     INTEGER NOT NULL DEFAULT 0,
    not_before   TEXT,
    last_error   TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pending_ops_sched ON pending_operations(priority ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_pending_ops_status_sched ON pending_operations(status, priority ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_pending_ops_dedup ON pending_operations(dedup_key, status);

CREATE TABLE IF NOT EXISTS global_ignore_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern    TEXT NOT NULL UNIQUE,
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS global_ignore_presets (
    preset_id  TEXT PRIMARY KEY NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_incidents (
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
    updated_at           TEXT NOT NULL,
    fingerprint          TEXT,
    auto_quiet_after_initial INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_alert_incidents_status_next
    ON alert_incidents(status, next_notify_at);

CREATE TABLE IF NOT EXISTS alert_delivery_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    sent_at       TEXT NOT NULL,
    kind          TEXT NOT NULL,
    transport     TEXT NOT NULL,
    recipients    TEXT NOT NULL,
    incident_keys TEXT NOT NULL DEFAULT '[]',
    succeeded     INTEGER NOT NULL CHECK (succeeded IN (0, 1)),
    error_kind    TEXT,
    error_message TEXT
);

CREATE TRIGGER IF NOT EXISTS trg_alert_delivery_log_cap
AFTER INSERT ON alert_delivery_log
BEGIN
    DELETE FROM alert_delivery_log
    WHERE id IN (
        SELECT id FROM alert_delivery_log
        ORDER BY id DESC
        LIMIT -1 OFFSET 100
    );
END;

CREATE TABLE IF NOT EXISTS split_backups (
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

CREATE INDEX IF NOT EXISTS idx_split_backups_folder_id ON split_backups(split_folder_box_id);

CREATE TABLE IF NOT EXISTS wrapped_backup_items (
    box_id           TEXT PRIMARY KEY NOT NULL REFERENCES tracked_items(box_id) ON DELETE CASCADE,
    sync_root_id     INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    content_encoding TEXT NOT NULL CHECK (content_encoding IN ('gzip')),
    original_size    INTEGER NOT NULL DEFAULT 0,
    original_sha256  TEXT NOT NULL,
    original_sha1    TEXT,
    updated_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wrapped_backup_items_root ON wrapped_backup_items(sync_root_id);

CREATE TABLE IF NOT EXISTS disk_health_state (
    disk_id                TEXT PRIMARY KEY NOT NULL,
    display_name           TEXT NOT NULL,
    bus_kind               TEXT NOT NULL DEFAULT 'unknown',
    is_ssd                 INTEGER,
    roles_json             TEXT NOT NULL DEFAULT '[]',
    mount_points_json      TEXT NOT NULL DEFAULT '[]',
    state                  TEXT NOT NULL CHECK (state IN ('healthy', 'watch', 'failing', 'unavailable')),
    smart_available        INTEGER NOT NULL DEFAULT 0,
    smart_failing          INTEGER NOT NULL DEFAULT 0,
    reallocated_sectors    INTEGER,
    pending_sectors        INTEGER,
    offline_uncorrectable  INTEGER,
    reported_uncorrectable INTEGER,
    media_errors           INTEGER,
    bad_sectors_total      INTEGER,
    bad_sectors_baseline   INTEGER,
    udma_crc_errors        INTEGER,
    udma_crc_baseline      INTEGER,
    wear_used_pct          INTEGER,
    avail_spare_pct        INTEGER,
    spare_thresh_pct       INTEGER,
    fs_errors              INTEGER NOT NULL DEFAULT 0,
    fs_errors_baseline     INTEGER NOT NULL DEFAULT 0,
    read_fault_files       INTEGER NOT NULL DEFAULT 0,
    temperature_c          INTEGER,
    power_on_hours         INTEGER,
    slowness_active        INTEGER NOT NULL DEFAULT 0,
    slowness_detail        TEXT,
    reasons_json           TEXT NOT NULL DEFAULT '[]',
    summary                TEXT NOT NULL DEFAULT '',
    watermark_json         TEXT NOT NULL DEFAULT '{}',
    first_seen_at          TEXT NOT NULL,
    last_checked_at        TEXT NOT NULL,
    last_smart_updated_at  TEXT,
    active                 INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS disk_health_daily (
    disk_id              TEXT NOT NULL REFERENCES disk_health_state(disk_id) ON DELETE CASCADE,
    day_utc              TEXT NOT NULL,
    bad_sectors_min      INTEGER,
    bad_sectors_max      INTEGER,
    media_errors_min     INTEGER,
    media_errors_max     INTEGER,
    udma_crc_min         INTEGER,
    udma_crc_max         INTEGER,
    fs_errors_min        INTEGER NOT NULL DEFAULT 0,
    fs_errors_max        INTEGER NOT NULL DEFAULT 0,
    wear_used_pct_max    INTEGER,
    temp_c_max           INTEGER,
    read_fault_files_max INTEGER NOT NULL DEFAULT 0,
    light_reads          INTEGER NOT NULL DEFAULT 0,
    light_read_ms        INTEGER NOT NULL DEFAULT 0,
    medium_reads         INTEGER NOT NULL DEFAULT 0,
    medium_read_ms       INTEGER NOT NULL DEFAULT 0,
    heavy_reads          INTEGER NOT NULL DEFAULT 0,
    heavy_read_ms        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (disk_id, day_utc)
);
";
