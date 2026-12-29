//! A second copy of the program's own records. It is made once a day and takes their place when a
//! power cut or a failing disk has damaged them. A copy that is some hours old is as good as records
//! that a crash has left behind: everything is compared with Box in full afterwards.

use super::{format_utc, ActivityLevel, DbError, NewActivityEntry, StateStore};
use crate::alerts::{AlertIncidentKind, AlertIncidentUpdate};
use crate::platform::{free_bytes, rename_with_lock_retry, sync_dir, to_os_fs_path};
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

const SMALL_DB_COPY_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MEDIUM_DB_COPY_AGE: Duration = Duration::from_secs(72 * 60 * 60);
const LARGE_DB_COPY_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Databases at or above `64 MiB` store a fast-gzipped safety copy (`state.sqlite.copy.gz`) and
/// refresh less frequently when setup has not changed, cutting disk space ~3–5× and daily SSD
/// write amplification up to 7× on multi-million-file libraries.
pub const SAFE_COPY_COMPRESS_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
pub const SAFE_COPY_LARGE_DB_THRESHOLD_BYTES: u64 = 512 * 1024 * 1024;
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);
/// Consecutive safe-copy failures before opening a persistent alert incident.
pub const SAFE_COPY_ALERT_FAILURE_THRESHOLD: u32 = 2;

/// Set while files of online-only folders may have edits that the records know nothing about.
pub const META_RESCUE_UNKNOWN_EDITS: &str = "rescue_unknown_edits";
/// The time of the copy that was used, until the user has been told.
pub const META_RECORDS_RESTORED: &str = "records_restored_from";
/// The folders and rules at the time of the last copy.
const META_COPIED_SETUP: &str = "safe_copy_setup";
const META_SAFE_COPY_FAILURES: &str = "safe_copy_consecutive_failures";
const RECORDS_ARE_OLDER: &str = "records_are_older:";

/// Set for a folder until its restored records have been compared with the disk.
pub(crate) fn meta_records_are_older(root_id: i64) -> String {
    format!("{RECORDS_ARE_OLDER}{root_id}")
}

fn beside(db_path: &Path, suffix: &str) -> PathBuf {
    let mut name = db_path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn copy_path(db_path: &Path) -> PathBuf {
    beside(db_path, ".copy")
}

fn compressed_copy_path(db_path: &Path) -> PathBuf {
    beside(db_path, ".copy.gz")
}

/// Computes the steady-state safety-copy `(max_age, use_gzip)` policy for a database of `db_bytes`.
/// Setup changes (sync roots, ignore rules, policies) always trigger an immediate refresh regardless
/// of age.
pub(crate) fn safe_copy_policy_for_db_bytes(db_bytes: u64) -> (Duration, bool) {
    if db_bytes >= SAFE_COPY_LARGE_DB_THRESHOLD_BYTES {
        (LARGE_DB_COPY_AGE, true)
    } else if db_bytes >= SAFE_COPY_COMPRESS_THRESHOLD_BYTES {
        (MEDIUM_DB_COPY_AGE, true)
    } else {
        (SMALL_DB_COPY_AGE, false)
    }
}

fn existing_safe_copies_newest_first(db_path: &Path) -> Vec<(PathBuf, bool, SystemTime)> {
    let mut found = Vec::new();
    for (path, is_gzip) in [
        (compressed_copy_path(db_path), true),
        (copy_path(db_path), false),
    ] {
        if let Ok(made) = fs::metadata(to_os_fs_path(&path)).and_then(|m| m.modified()) {
            found.push((path, is_gzip, made));
        }
    }
    found.sort_by_key(|a| std::cmp::Reverse(a.2));
    found
}

fn check(conn: &Connection) -> Result<(), DbError> {
    let mut stmt = conn.prepare("PRAGMA quick_check;")?;
    let lines = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut problems = lines.collect::<Result<Vec<_>, _>>()?;
    problems.retain(|line| !line.eq_ignore_ascii_case("ok"));
    if problems.is_empty() {
        Ok(())
    } else {
        Err(DbError::IntegrityFailed(problems))
    }
}

impl DbError {
    pub fn is_damage(&self) -> bool {
        use rusqlite::ffi::{
            Error, SQLITE_IOERR_CORRUPTFS, SQLITE_IOERR_READ, SQLITE_IOERR_SHORT_READ,
        };
        use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
        // A place on the disk that cannot be read any more is as lost as a wrong one.
        const LOST: [i32; 3] = [
            SQLITE_IOERR_READ,
            SQLITE_IOERR_SHORT_READ,
            SQLITE_IOERR_CORRUPTFS,
        ];
        match self {
            Self::Sqlite(err) => match err.sqlite_error() {
                Some(Error {
                    code: DatabaseCorrupt | NotADatabase,
                    ..
                }) => true,
                Some(Error { extended_code, .. }) => LOST.contains(extended_code),
                None => false,
            },
            Self::IntegrityFailed(_) => true,
            _ => false,
        }
    }
}

impl StateStore {
    /// Makes the copy if the last one is older than the size-adaptive refresh interval (daily for
    /// small DBs, every 3 days for `64–512 MiB`, weekly for `>= 512 MiB`), or immediately if
    /// folders or rules changed since: an older copy would bring back a folder that was
    /// disconnected. Returns whether it did.
    pub fn refresh_safe_copy(&self) -> Result<bool, DbError> {
        let Some(db_path) = &self.db_path else {
            return Ok(false);
        };
        let db_size = fs::metadata(to_os_fs_path(db_path))
            .map(|m| m.len())
            .unwrap_or(0);
        let (max_age, want_gzip) = safe_copy_policy_for_db_bytes(db_size);
        let latest = existing_safe_copies_newest_first(db_path)
            .into_iter()
            .next();
        let is_fresh = latest.is_some_and(|(_, is_gzip, made)| {
            // If an existing large server still has only a legacy uncompressed `.copy`, keep the
            // 24h cadence once so it upgrades promptly to compressed `.copy.gz` and reclaims space.
            let effective_max_age = if want_gzip && !is_gzip {
                SMALL_DB_COPY_AGE
            } else {
                max_age
            };
            // A time in the future (the clock was wrong) must not stop the copies.
            SystemTime::now()
                .duration_since(made)
                .is_ok_and(|age| age < effective_max_age)
        });
        if is_fresh && self.get_meta(META_COPIED_SETUP)? == Some(self.setup()?) {
            return Ok(false);
        }
        self.make_safe_copy()
    }

    fn setup(&self) -> Result<String, DbError> {
        let conn = self.lock_read_conn();
        Ok(conn.query_row(
            "SELECT COALESCE(group_concat(line, char(10)), '') FROM (
                 SELECT 'r|' || concat_ws('|', id, box_folder_id, sync_mode, local_path,
                                          local_override_path, enabled) AS line FROM sync_roots
                 UNION ALL
                 SELECT 'e|' || concat_ws('|', sync_root_id, rule_type, pattern) FROM exclusion_rules
                 UNION ALL
                 SELECT 'g|' || concat_ws('|', pattern, enabled) FROM global_ignore_rules
                 UNION ALL
                 SELECT 'p|' || concat_ws('|', preset_id, enabled) FROM global_ignore_presets
                 UNION ALL
                 SELECT 'm|' || concat_ws('|', key, value) FROM meta
                 WHERE key LIKE 'backup_delete_policy:%'
                    OR key LIKE 'oversized_file_policy:%'
                    OR key LIKE 'incompatible_name_policy:%'
                    OR key LIKE 'backup_priority:%'
                    OR key LIKE 'backup_sla_hours:%'
                    OR key LIKE 'hydration_%'
                    OR key LIKE 'bandwidth_%'
                    OR key LIKE 'pacing_%'
                    OR key LIKE 'notification_%'
                    OR key LIKE 'ignore_%'
                    OR key LIKE 'low_freq_%'
                    OR key IN (
                        'autostart_enabled',
                        'default_shared_link_access',
                        'pin_tray_icon',
                        'max_upload_kbps',
                        'max_download_kbps',
                        'transfer_pacing_policy_json'
                    )
                 ORDER BY 1
             );",
            [],
            |row| row.get(0),
        )?)
    }

    /// Returns `false` if there is nothing to copy yet.
    pub fn make_safe_copy(&self) -> Result<bool, DbError> {
        let Some(db_path) = &self.db_path else {
            return Ok(false);
        };
        let db_size = fs::metadata(to_os_fs_path(db_path))
            .map(|m| m.len())
            .unwrap_or(0);
        let (_, use_gzip) = safe_copy_policy_for_db_bytes(db_size);
        self.make_safe_copy_with_mode(use_gzip)
    }

    pub(crate) fn make_safe_copy_with_mode(&self, use_gzip: bool) -> Result<bool, DbError> {
        let Some(db_path) = &self.db_path else {
            return Ok(false);
        };
        if !self.is_initialized()? {
            return Ok(false);
        }
        let started = Instant::now();
        let dir = db_path.parent().unwrap_or(Path::new("."));
        let db_size = fs::metadata(to_os_fs_path(db_path))?.len();
        let wal_size = fs::metadata(to_os_fs_path(&beside(db_path, "-wal")))
            .map(|m| m.len())
            .unwrap_or(0);
        let total_size = db_size.saturating_add(wal_size);
        if free_bytes(dir).is_some_and(|free| free < total_size.saturating_mul(2)) {
            return Err(io::Error::from(io::ErrorKind::StorageFull).into());
        }
        let setup = self.setup()?;
        // Stage `.copy.part` inside a private `0700` directory so even in `--system` mode
        // (`/var/lib/openboxsync` `0755`), `VACUUM INTO` never exposes a world-readable window.
        let stage_dir = beside(db_path, &format!(".copy.stage.{}", std::process::id()));
        let _ = fs::remove_dir_all(to_os_fs_path(&stage_dir));
        create_private_dir(&stage_dir)?;
        struct StageDirGuard(PathBuf);
        impl Drop for StageDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(to_os_fs_path(&self.0));
            }
        }
        let _stage_guard = StageDirGuard(stage_dir.clone());
        let unfinished = stage_dir.join("state.sqlite.copy.part");
        let unfinished_gz = stage_dir.join("state.sqlite.copy.gz.part");

        let made = (|| {
            // Its own connection: the others stay free for the running program.
            let conn = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            conn.busy_timeout(BUSY_TIMEOUT)?;
            // Damaged records must not take the place of a good copy.
            check(&conn)?;
            conn.execute("VACUUM INTO ?1;", [unfinished.to_string_lossy()])?;
            let copy_bytes = if use_gzip {
                compress_file_private_0600(&unfinished, &unfinished_gz)?;
                let _ = fs::remove_file(to_os_fs_path(&unfinished));
                let sz = fs::metadata(to_os_fs_path(&unfinished_gz))
                    .map(|m| m.len())
                    .unwrap_or(0);
                put_in_place(&unfinished_gz, &compressed_copy_path(db_path))?;
                // Remove any legacy uncompressed `.copy` once `.copy.gz` is safely durable.
                let _ = fs::remove_file(to_os_fs_path(&copy_path(db_path)));
                sz
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&unfinished, fs::Permissions::from_mode(0o600))?;
                }
                let sz = fs::metadata(to_os_fs_path(&unfinished))
                    .map(|m| m.len())
                    .unwrap_or(0);
                put_in_place(&unfinished, &copy_path(db_path))?;
                // Remove any stale compressed `.copy.gz` if the DB shrank back under threshold.
                let _ = fs::remove_file(to_os_fs_path(&compressed_copy_path(db_path)));
                sz
            };
            self.set_meta(META_COPIED_SETUP, &setup)?;
            let (next_age, _) = safe_copy_policy_for_db_bytes(db_size);
            tracing::info!(
                db_bytes = db_size,
                copy_bytes,
                compressed = use_gzip,
                refresh_hours = next_age.as_secs() / 3600,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "saved safety copy of local OpenBoxSync records"
            );
            Ok(true)
        })();
        if made.is_err() {
            let _ = fs::remove_file(to_os_fs_path(&unfinished));
            let _ = fs::remove_file(to_os_fs_path(&unfinished_gz));
        }
        made
    }

    /// Tracks repeated daily safe-copy failures so persistent disk/permission problems surface
    /// in alerts and activity history instead of being silently swallowed in logs.
    pub fn record_safe_copy_outcome(
        &self,
        outcome: Result<bool, &str>,
        now: DateTime<Utc>,
    ) -> Result<u32, DbError> {
        let key = AlertIncidentKind::SafeCopyFailed.global_key();
        match outcome {
            Ok(_) => {
                if self.get_meta(META_SAFE_COPY_FAILURES)?.is_some() {
                    let _ = self.delete_meta(META_SAFE_COPY_FAILURES);
                }
                let _ = self.resolve_alert_incident(&key, now);
                Ok(0)
            }
            Err(problem) => {
                let prev = self
                    .get_meta(META_SAFE_COPY_FAILURES)?
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .unwrap_or(0);
                let count = prev.saturating_add(1);
                let _ = self.set_meta(META_SAFE_COPY_FAILURES, &count.to_string());
                if count >= SAFE_COPY_ALERT_FAILURE_THRESHOLD {
                    let update = AlertIncidentUpdate::new(
                        key,
                        AlertIncidentKind::SafeCopyFailed,
                        None,
                        format!(
                            "Could not back up local OpenBoxSync records ({count} consecutive failures)"
                        ),
                        format!(
                            "Check free disk space and permissions in the state directory. Last error: {problem}"
                        ),
                    );
                    let _ = self.upsert_open_alert_incident(&update, now);
                    let _ = self.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Warn,
                        category: "safe_copy_failed".to_string(),
                        sync_root_id: None,
                        box_id: None,
                        rel_path: None,
                        message: format!(
                            "Daily safety backup of local records failed ({count} times in a row): {problem}"
                        ),
                        details_json: None,
                    });
                }
                Ok(count)
            }
        }
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let os_path = to_os_fs_path(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(&os_path)?;
        fs::set_permissions(&os_path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&os_path)?;
    }
    Ok(())
}

fn create_private_file_0600(dst: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(to_os_fs_path(dst))
}

fn copy_file_private_0600(src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = File::open(to_os_fs_path(src))?;
    let mut writer = create_private_file_0600(dst)?;
    io::copy(&mut reader, &mut writer)?;
    writer.sync_all()?;
    Ok(())
}

fn compress_file_private_0600(src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = File::open(to_os_fs_path(src))?;
    let writer = create_private_file_0600(dst)?;
    let mut encoder = GzEncoder::new(writer, Compression::fast());
    io::copy(&mut reader, &mut encoder)?;
    let mut writer = encoder.finish()?;
    writer.flush()?;
    writer.sync_all()?;
    Ok(())
}

fn decompress_gzip_file_private_0600(src: &Path, dst: &Path) -> Result<(), DbError> {
    let reader = File::open(to_os_fs_path(src))?;
    let mut decoder = GzDecoder::new(reader);
    let mut writer = create_private_file_0600(dst)?;
    match io::copy(&mut decoder, &mut writer) {
        Ok(_) => {
            writer.sync_all()?;
            Ok(())
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput
                    | io::ErrorKind::InvalidData
                    | io::ErrorKind::UnexpectedEof
            ) =>
        {
            Err(DbError::IntegrityFailed(vec![format!(
                "corrupt compressed safety copy: {err}"
            )]))
        }
        Err(err) => Err(err.into()),
    }
}

fn put_in_place(from: &Path, to: &Path) -> Result<(), DbError> {
    File::options()
        .write(true)
        .open(to_os_fs_path(from))?
        .sync_all()?;
    rename_with_lock_retry(from, to)?;
    sync_dir(to.parent().unwrap_or(Path::new(".")));
    Ok(())
}

/// True only when the SQLite file itself proved structurally corrupt (as opposed to transient
/// I/O errors while copying or preparing `.restored`).
fn is_copy_corrupt(err: &DbError) -> bool {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    match err {
        DbError::Sqlite(e) => matches!(
            e.sqlite_error().map(|se| se.code),
            Some(DatabaseCorrupt | NotADatabase)
        ),
        DbError::IntegrityFailed(_) => true,
        _ => false,
    }
}

/// A power cut can leave an empty file, or a valid one without anything that was still in its write
/// log. Going on with it would start new records and hide that the old ones are lost.
pub(super) fn refuse_blank_records(conn: &Connection, db_path: &Path) -> Result<(), DbError> {
    if !to_os_fs_path(&copy_path(db_path)).exists()
        && !to_os_fs_path(&compressed_copy_path(db_path)).exists()
    {
        return Ok(());
    }
    let has_settings: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta');",
        [],
        |row| row.get(0),
    )?;
    // A copy is only made once everything is set up, and that is never taken back.
    let is_set_up = has_settings
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM meta WHERE key = 'initialized' AND value = 'true');",
            [],
            |row| row.get(0),
        )?;
    if is_set_up {
        Ok(())
    } else {
        Err(DbError::IntegrityFailed(vec![
            "the records are empty".into()
        ]))
    }
}

/// Puts the last good copy (compressed `.copy.gz` or legacy `.copy`) in the place of damaged
/// records, which stay beside it. Nobody may have them open. Returns the time of the copy, or
/// `None` if there is no usable one.
pub fn restore_safe_copy(db_path: &Path) -> Result<Option<DateTime<Utc>>, DbError> {
    let candidates = existing_safe_copies_newest_first(db_path);
    if candidates.is_empty() {
        return Ok(None);
    }
    let prepared = beside(db_path, ".restored");
    for (copy, is_gzip, made_sys) in candidates {
        let made = DateTime::<Utc>::from(made_sys);
        // Remove stale staging files and sidecars left by an interrupted earlier restore attempt.
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let _ = fs::remove_file(to_os_fs_path(&beside(&prepared, suffix)));
        }
        let stage_res = if is_gzip {
            decompress_gzip_file_private_0600(&copy, &prepared)
        } else {
            copy_file_private_0600(&copy, &prepared).map_err(DbError::from)
        };
        let prep_res = stage_res.and_then(|()| prepare(&prepared, made));
        if let Err(err) = prep_res {
            for suffix in ["", "-journal", "-wal", "-shm"] {
                let _ = fs::remove_file(to_os_fs_path(&beside(&prepared, suffix)));
            }
            if !is_copy_corrupt(&err) {
                // Transient I/O error on `.restored`: never destroy the safety copy!
                return Err(err);
            }
            // As long as it is there, empty records count as lost and nobody could set up again.
            rename_with_lock_retry(&copy, &beside(&copy, ".damaged"))?;
            continue;
        }
        // Preserve damaged originals beside the DB WITHOUT stripping live `-wal`/`-shm` before
        // `put_in_place` succeeds, so a failed replacement leaves the original DB untouched.
        // Because `prepare()` sets `PRAGMA journal_mode = DELETE`, SQLite will ignore any stale
        // `-wal` on the replaced file even if power is cut before `-wal`/`-shm` are removed below.
        let damaged = beside(db_path, ".damaged");
        for suffix in ["", "-wal", "-shm"] {
            let _ = fs::remove_file(to_os_fs_path(&beside(&damaged, suffix)));
            let src = beside(db_path, suffix);
            if fs::symlink_metadata(to_os_fs_path(&src)).is_ok() {
                let dst = beside(&damaged, suffix);
                if fs::hard_link(to_os_fs_path(&src), to_os_fs_path(&dst)).is_err() {
                    let _ = copy_file_private_0600(&src, &dst);
                }
            }
        }
        put_in_place(&prepared, db_path)?;
        for log in ["-wal", "-shm"] {
            let stale = beside(db_path, log);
            if fs::symlink_metadata(to_os_fs_path(&stale)).is_ok() {
                let _ = fs::remove_file(to_os_fs_path(&stale));
            }
        }
        sync_dir(db_path.parent().unwrap_or(Path::new(".")));
        return Ok(Some(made));
    }
    Ok(None)
}

fn prepare(path: &Path, made: DateTime<Utc>) -> Result<(), DbError> {
    let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // Everything has to be in this one file before it is moved.
    conn.query_row("PRAGMA journal_mode = DELETE;", [], |_| Ok(()))?;
    check(&conn)?;
    let tx = conn.transaction()?;
    let now = format_utc(Utc::now());
    tx.execute("UPDATE sync_roots SET last_full_scan_at = NULL;", [])?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value, updated_at)
         SELECT ?1 || id, '1', ?2 FROM sync_roots WHERE sync_mode <> 'online_only';",
        [RECORDS_ARE_OLDER, &now],
    )?;
    for (key, value) in [
        (META_RESCUE_UNKNOWN_EDITS, "1".to_string()),
        (META_RECORDS_RESTORED, format_utc(made)),
    ] {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value, updated_at) VALUES (?1, ?2, ?3);",
            [key, &value, &now],
        )?;
    }
    tx.commit()?;
    conn.close().map_err(|(_, err)| err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{NewSyncRoot, SyncMode};
    use tempfile::TempDir;

    #[test]
    fn test_safe_copy_setup_tracks_ignore_rules_and_failure_alert_threshold() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.sqlite");
        let store = StateStore::open(&db_path).unwrap();
        store.set_initialized(true).unwrap();
        store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "100".to_string(),
                name: "Docs".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Docs").to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let setup_before = store.setup().unwrap();
        store.add_global_ignore_rule("*.scratch").unwrap();
        let setup_after_ignore = store.setup().unwrap();
        assert_ne!(
            setup_before, setup_after_ignore,
            "adding a global ignore rule must change setup fingerprint so safe copy refreshes"
        );

        store
            .set_meta("backup_delete_policy:1", "keep_on_box")
            .unwrap();
        let setup_after_policy = store.setup().unwrap();
        assert_ne!(
            setup_after_ignore, setup_after_policy,
            "changing policy meta key must change setup fingerprint"
        );

        // Consecutive safe-copy failure tracking: 1 failure -> 1, 2 failures -> 2 (alert threshold),
        // success -> resets to 0.
        let now = Utc::now();
        assert_eq!(
            store
                .record_safe_copy_outcome(Err("disk full"), now)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .record_safe_copy_outcome(Err("disk full"), now)
                .unwrap(),
            2
        );
        assert_eq!(store.record_safe_copy_outcome(Ok(true), now).unwrap(), 0);
    }

    #[test]
    fn test_restore_safe_copy_cleans_stale_restored_wal_and_sets_private_perms() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.sqlite");
        let store = StateStore::open(&db_path).unwrap();
        store.set_initialized(true).unwrap();
        store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "200".to_string(),
                name: "Work".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Work").to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-2".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        assert!(store.make_safe_copy().unwrap());
        drop(store);

        let copy = beside(&db_path, ".copy");
        assert!(copy.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&copy).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "safe copy must be created 0o600");
        }

        // Plant a corrupt stale `.restored-wal` beside `.restored` before restoring:
        // restore_safe_copy must sweep it first so SQLite never replays corrupt WAL into `.restored`.
        let restored = beside(&db_path, ".restored");
        fs::write(beside(&restored, "-wal"), b"garbage-stale-wal").unwrap();
        fs::write(&db_path, b"corrupt-primary-db").unwrap();

        let made = restore_safe_copy(&db_path).unwrap();
        assert!(
            made.is_some(),
            "restore must succeed despite stale .restored-wal"
        );
        assert!(!beside(&restored, "-wal").exists());

        let reopened = StateStore::open(&db_path).unwrap();
        let roots = reopened.list_sync_roots().unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].name, "Work");
    }

    #[test]
    fn test_safe_copy_size_adaptive_policy_and_compressed_roundtrip_with_fallback() {
        assert_eq!(
            safe_copy_policy_for_db_bytes(10 * 1024 * 1024),
            (SMALL_DB_COPY_AGE, false)
        );
        assert_eq!(
            safe_copy_policy_for_db_bytes(SAFE_COPY_COMPRESS_THRESHOLD_BYTES),
            (MEDIUM_DB_COPY_AGE, true)
        );
        assert_eq!(
            safe_copy_policy_for_db_bytes(SAFE_COPY_LARGE_DB_THRESHOLD_BYTES),
            (LARGE_DB_COPY_AGE, true)
        );

        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.sqlite");
        let store = StateStore::open(&db_path).unwrap();
        store.set_initialized(true).unwrap();
        store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "300".to_string(),
                name: "Archive".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("Archive").to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-3".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Create legacy uncompressed copy first, then upgrade to compressed `.copy.gz`:
        // the legacy uncompressed `.copy` must be removed to reclaim space immediately.
        assert!(store.make_safe_copy_with_mode(false).unwrap());
        assert!(copy_path(&db_path).exists());
        assert!(store.make_safe_copy_with_mode(true).unwrap());
        assert!(compressed_copy_path(&db_path).exists());
        assert!(!copy_path(&db_path).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(compressed_copy_path(&db_path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "compressed safe copy must be created 0o600");
        }
        drop(store);

        // Damage primary DB and verify `.copy.gz` restores cleanly.
        fs::write(&db_path, b"corrupt-primary").unwrap();
        assert!(restore_safe_copy(&db_path).unwrap().is_some());
        let reopened = StateStore::open(&db_path).unwrap();
        let roots = reopened.list_sync_roots().unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].name, "Archive");

        // Blank DB must still be refused when only `.copy.gz` exists.
        drop(reopened);
        fs::remove_file(&db_path).unwrap();
        let Err(err) = StateStore::open(&db_path) else {
            panic!("blank DB with .copy.gz must be refused");
        };
        assert!(err.is_damage(), "blank DB with .copy.gz must be refused");

        // If `.copy.gz` is corrupt while an older uncompressed `.copy` exists, restore must
        // quarantine `.copy.gz.damaged` and fall back cleanly to `.copy`.
        assert!(restore_safe_copy(&db_path).unwrap().is_some());
        let restored_store = StateStore::open(&db_path).unwrap();
        restored_store.set_initialized(true).unwrap();
        assert!(restored_store.make_safe_copy_with_mode(false).unwrap());
        drop(restored_store);
        fs::write(compressed_copy_path(&db_path), b"not-valid-gzip").unwrap();
        fs::write(&db_path, b"corrupt-again").unwrap();
        assert!(restore_safe_copy(&db_path).unwrap().is_some());
        assert!(beside(&compressed_copy_path(&db_path), ".damaged").exists());
        let final_store = StateStore::open(&db_path).unwrap();
        assert_eq!(final_store.list_sync_roots().unwrap().len(), 1);
    }
}
