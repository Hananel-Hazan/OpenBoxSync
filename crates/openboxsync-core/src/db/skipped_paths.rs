//! Files and folders of this computer that could not be read, so that Box does not have their
//! present content. Everything else is synced; these are tried again.

use super::{format_utc, DbError, StateStore, SyncMode};
use crate::alerts::{AlertIncidentKind, AlertIncidentUpdate};
use crate::platform::is_disk_fault;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension};
use std::collections::BTreeMap;
use std::io;

/// Enough for the user to see what is wrong. A failing disk can hold back a whole tree.
const MAX_PER_FOLDER: i64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipProblem {
    /// Nothing is wrong with the disk, but reading is not allowed now.
    NotReadable,
    DiskFault,
    /// Another program wrote to the file each time it was being read.
    Changing,
}

impl SkipProblem {
    pub fn of(err: &io::Error) -> Self {
        if is_disk_fault(err) {
            Self::DiskFault
        } else {
            Self::NotReadable
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::NotReadable => "not_readable",
            Self::DiskFault => "disk_fault",
            Self::Changing => "changing",
        }
    }

    /// Reading from a failing disk again and again can finish it off.
    fn wait_before_retry(self) -> Duration {
        match self {
            Self::DiskFault => Duration::hours(24),
            Self::NotReadable | Self::Changing => Duration::hours(1),
        }
    }
}

impl StateStore {
    /// Records that `rel_path` could not be read now. Returns whether the user has not heard of it
    /// yet.
    pub fn note_skipped_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        problem: SkipProblem,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        let is_known = {
            let conn = self.lock_conn();
            let known: Option<String> = conn
                .prepare_cached(
                    "SELECT reason FROM skipped_paths WHERE sync_root_id = ?1 AND rel_path = ?2;",
                )?
                .query_row(params![sync_root_id, rel_path], |row| row.get(0))
                .optional()?;
            conn.prepare_cached(
                "INSERT INTO skipped_paths
                     (sync_root_id, rel_path, problem, reason, times_seen, last_seen_at,
                      try_again_at)
                 SELECT ?1, ?2, ?3, ?4, 1, ?5, ?6
                 WHERE ?7 OR (SELECT COUNT(*) FROM skipped_paths WHERE sync_root_id = ?1) < ?8
                 ON CONFLICT (sync_root_id, rel_path) DO UPDATE SET
                     times_seen = 1 + CASE WHEN problem = excluded.problem THEN times_seen ELSE 0 END,
                     problem = excluded.problem,
                     reason = excluded.reason,
                     last_seen_at = excluded.last_seen_at,
                     try_again_at = excluded.try_again_at;",
            )?
            .execute(params![
                sync_root_id,
                rel_path,
                problem.as_str(),
                reason,
                format_utc(now),
                format_utc(now + problem.wait_before_retry()),
                known.is_some(),
                MAX_PER_FOLDER,
            ])?;
            known.as_deref() == Some(reason)
        };
        self.update_skipped_paths_alerts(sync_root_id, now)?;
        Ok(!is_known)
    }

    /// Called after everything below `prefixes` was synced (without any, the whole folder): what
    /// was not recorded again since `started_at` can be read by now, or is gone.
    pub fn forget_solved_skipped_paths(
        &self,
        sync_root_id: i64,
        prefixes: &[String],
        started_at: &str,
    ) -> Result<(), DbError> {
        let mut forgotten = 0;
        let whole_folder = [String::new()];
        let prefixes = if prefixes.is_empty() {
            &whole_folder
        } else {
            prefixes
        };
        for prefix in prefixes {
            forgotten += self
                .lock_conn()
                .prepare_cached(
                    "DELETE FROM skipped_paths
                     WHERE sync_root_id = ?1 AND last_seen_at < ?2
                       AND (?3 = '' OR rel_path = ?3
                            OR substr(rel_path, 1, length(?3) + 1) = ?3 || '/');",
                )?
                .execute(params![sync_root_id, started_at, prefix])?;
        }
        if forgotten > 0 {
            self.update_skipped_paths_alerts(sync_root_id, Utc::now())?;
        }
        Ok(())
    }

    pub fn list_skipped_paths(&self, sync_root_id: i64) -> Result<Vec<(String, String)>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path, reason FROM skipped_paths WHERE sync_root_id = ?1 ORDER BY rel_path;",
        )?;
        let rows = stmt.query_map([sync_root_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Hands out, for each folder, the paths whose time to be tried again has come.
    pub fn take_skipped_paths_to_retry(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<(i64, Vec<String>)>, DbError> {
        let mut by_folder: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        // A time further away than any wait only means that the clock was put back since.
        let times = params![
            format_utc(now),
            format_utc(now + SkipProblem::DiskFault.wait_before_retry()),
            SyncMode::OnlineOnly.as_str(),
        ];
        let is_due = "(try_again_at <= ?1 OR try_again_at > ?2)
                      AND sync_root_id IN (SELECT id FROM sync_roots
                                           WHERE enabled = 1 AND sync_mode <> ?3)";
        {
            let conn = self.lock_read_conn();
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT sync_root_id, rel_path FROM skipped_paths WHERE {is_due};"
            ))?;
            let rows = stmt.query_map(times, |row| Ok((row.get(0)?, row.get(1)?)))?;
            for row in rows {
                let (sync_root_id, rel_path) = row?;
                by_folder.entry(sync_root_id).or_default().push(rel_path);
            }
        }
        if !by_folder.is_empty() {
            let next = format_utc(now + SkipProblem::NotReadable.wait_before_retry());
            let conn = self.lock_conn();
            for (sync_root_id, rel_paths) in &by_folder {
                for rel_path in rel_paths {
                    conn.prepare_cached(
                        "UPDATE skipped_paths SET try_again_at = ?3
                         WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?
                    .execute(params![sync_root_id, rel_path, next])?;
                }
            }
        }
        Ok(by_folder.into_iter().collect())
    }

    fn update_skipped_paths_alerts(
        &self,
        sync_root_id: i64,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        for kind in [
            AlertIncidentKind::UnreadableScanDirs,
            AlertIncidentKind::ChronicSkippedLiveFiles,
        ] {
            self.update_skipped_paths_alert(sync_root_id, kind, now)?;
        }
        Ok(())
    }

    fn update_skipped_paths_alert(
        &self,
        sync_root_id: i64,
        kind: AlertIncidentKind,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        // The user hears of a disk fault at once, of the rest when it does not go away by itself.
        let worth_telling = match kind {
            AlertIncidentKind::ChronicSkippedLiveFiles => {
                "problem = 'changing' AND times_seen >= 3"
            }
            _ => "(problem = 'not_readable' AND times_seen >= 2) OR problem = 'disk_fault'",
        };
        let (count, disk_faults, examples) = {
            let conn = self.lock_conn();
            let (count, disk_faults): (i64, i64) = conn
                .prepare_cached(&format!(
                    "SELECT COUNT(*), COALESCE(SUM(problem = 'disk_fault'), 0)
                     FROM skipped_paths WHERE sync_root_id = ?1 AND ({worth_telling});"
                ))?
                .query_row([sync_root_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT rel_path, reason FROM skipped_paths
                 WHERE sync_root_id = ?1 AND ({worth_telling})
                 ORDER BY problem, rel_path LIMIT 5;"
            ))?;
            let rows = stmt.query_map([sync_root_id], |row| {
                let (rel_path, reason): (String, String) = (row.get(0)?, row.get(1)?);
                Ok(format!("'{rel_path}' ({reason})"))
            })?;
            (count, disk_faults, rows.collect::<Result<Vec<_>, _>>()?)
        };
        let key = kind.root_key(sync_root_id);
        if count == 0 {
            self.resolve_alert_incident(&key, now)?;
            return Ok(());
        }
        let folder = self
            .get_sync_root(sync_root_id)?
            .map(|root| root.name)
            .unwrap_or_default();
        let examples = examples.join(", ");
        let (title, details) = if kind == AlertIncidentKind::ChronicSkippedLiveFiles {
            (
                format!("{count} file(s) in '{folder}' change each time they are being uploaded"),
                format!(
                    "Box does not have their present content. Consider adding active log or \
                     database files to .boxignore: {examples}"
                ),
            )
        } else {
            let advice = if disk_faults > 0 {
                "The disk reports errors and may be failing: check it soon. "
            } else {
                ""
            };
            (
                format!("{count} file(s) or folder(s) in '{folder}' cannot be read"),
                format!(
                    "{advice}Box keeps what it already has of them, and everything else is \
                     synced: {examples}"
                ),
            )
        };
        let update = AlertIncidentUpdate::new(key, kind, Some(sync_root_id), title, details);
        self.upsert_open_alert_incident(&update, now)?;
        Ok(())
    }
}
