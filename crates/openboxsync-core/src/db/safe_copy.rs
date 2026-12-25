//! A second copy of the program's own records. It is made once a day and takes their place when a
//! power cut or a failing disk has damaged them. A copy that is some hours old is as good as records
//! that a crash has left behind: everything is compared with Box in full afterwards.

use super::{format_utc, DbError, StateStore};
use crate::platform::{free_bytes, sync_dir};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const COPY_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Set while files of online-only folders may have edits that the records know nothing about.
pub const META_RESCUE_UNKNOWN_EDITS: &str = "rescue_unknown_edits";
/// The time of the copy that was used, until the user has been told.
pub const META_RECORDS_RESTORED: &str = "records_restored_from";
/// The folders and rules at the time of the last copy.
const META_COPIED_SETUP: &str = "safe_copy_setup";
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
    /// Makes the copy if the last one is older than a day, or if folders or rules changed since:
    /// an older copy would bring back a folder that was disconnected. Returns whether it did.
    pub fn refresh_safe_copy(&self) -> Result<bool, DbError> {
        let Some(db_path) = &self.db_path else {
            return Ok(false);
        };
        let made = fs::metadata(copy_path(db_path)).and_then(|m| m.modified());
        // A time in the future (the clock was wrong) must not stop the copies.
        let is_fresh = made.is_ok_and(|t| {
            SystemTime::now()
                .duration_since(t)
                .is_ok_and(|age| age < COPY_AGE)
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
                 SELECT concat_ws('|', id, box_folder_id, sync_mode, local_path,
                                  local_override_path, enabled) AS line FROM sync_roots
                 UNION ALL
                 SELECT concat_ws('|', sync_root_id, rule_type, pattern) FROM exclusion_rules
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
        if !self.is_initialized()? {
            return Ok(false);
        }
        let dir = db_path.parent().unwrap_or(Path::new("."));
        let size = fs::metadata(db_path)?.len();
        if free_bytes(dir).is_some_and(|free| free < size * 2) {
            return Err(io::Error::from(io::ErrorKind::StorageFull).into());
        }
        let setup = self.setup()?;
        let unfinished = beside(db_path, ".copy.part");
        let _ = fs::remove_file(&unfinished);
        let made = (|| {
            // Its own connection: the others stay free for the running program.
            let conn = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            // Damaged records must not take the place of a good copy.
            check(&conn)?;
            conn.execute("VACUUM INTO ?1;", [unfinished.to_string_lossy()])?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&unfinished, fs::Permissions::from_mode(0o600))?;
            }
            put_in_place(&unfinished, &copy_path(db_path))?;
            self.set_meta(META_COPIED_SETUP, &setup)?;
            Ok(true)
        })();
        if made.is_err() {
            let _ = fs::remove_file(&unfinished);
        }
        made
    }
}

fn put_in_place(from: &Path, to: &Path) -> Result<(), DbError> {
    File::options().write(true).open(from)?.sync_all()?;
    fs::rename(from, to)?;
    sync_dir(to.parent().unwrap_or(Path::new(".")));
    Ok(())
}

/// A power cut can leave an empty file, or a valid one without anything that was still in its write
/// log. Going on with it would start new records and hide that the old ones are lost.
pub(super) fn refuse_blank_records(conn: &Connection, db_path: &Path) -> Result<(), DbError> {
    if !copy_path(db_path).exists() {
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

/// Puts the last good copy in the place of damaged records, which stay beside it. Nobody may have
/// them open. Returns the time of the copy, or `None` if there is no usable one.
pub fn restore_safe_copy(db_path: &Path) -> Result<Option<DateTime<Utc>>, DbError> {
    let copy = copy_path(db_path);
    let Ok(made) = fs::metadata(&copy).and_then(|m| m.modified()) else {
        return Ok(None);
    };
    let made = DateTime::<Utc>::from(made);
    let prepared = beside(db_path, ".restored");
    // `fs::copy` keeps the permissions.
    fs::copy(&copy, &prepared)?;
    if let Err(err) = prepare(&prepared, made) {
        let _ = fs::remove_file(&prepared);
        if !err.is_damage() {
            return Err(err);
        }
        // As long as it is there, empty records count as lost and nobody could set up again.
        fs::rename(&copy, beside(&copy, ".damaged"))?;
        return Ok(None);
    }
    // Until the last step the damaged records are found again, so a crash here changes nothing.
    let damaged = beside(db_path, ".damaged");
    let _ = fs::remove_file(&damaged);
    let _ = fs::hard_link(db_path, &damaged);
    for log in ["-wal", "-shm"] {
        let from = beside(db_path, log);
        if from.exists() {
            fs::rename(&from, beside(&damaged, log))?;
        }
    }
    put_in_place(&prepared, db_path)?;
    Ok(Some(made))
}

fn prepare(path: &Path, made: DateTime<Utc>) -> Result<(), DbError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    // Everything has to be in this one file before it is moved.
    conn.query_row("PRAGMA journal_mode = DELETE;", [], |_| Ok(()))?;
    check(&conn)?;
    conn.execute("UPDATE sync_roots SET last_full_scan_at = NULL;", [])?;
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value, updated_at)
         SELECT ?1 || id, '1', ?2 FROM sync_roots WHERE sync_mode <> 'online_only';",
        [RECORDS_ARE_OLDER, &format_utc(Utc::now())],
    )?;
    for (key, value) in [
        (META_RESCUE_UNKNOWN_EDITS, "1".to_string()),
        (META_RECORDS_RESTORED, format_utc(made)),
    ] {
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value, updated_at) VALUES (?1, ?2, ?3);",
            [key, &value, &format_utc(Utc::now())],
        )?;
    }
    conn.close().map_err(|(_, err)| err)?;
    Ok(())
}
