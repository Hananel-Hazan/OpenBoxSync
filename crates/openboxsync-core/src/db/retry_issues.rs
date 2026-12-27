//! Retryable sync-issue tables: `blocked_changes` (remote Box changes blocked locally or remotely)
//! and `skipped_paths` (local files/folders temporarily unreadable, changing, or hitting disk faults).

use super::tracked::rel_path_prefix_bounds;
use super::{format_utc, DbError, ItemType, StateStore, SyncMode, TableHint};
use crate::alerts::{AlertIncidentKind, AlertIncidentUpdate};
use crate::platform::is_disk_fault;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension};
use std::collections::{BTreeMap, HashSet};
use std::io;

// ============================================================================
// Blocked Changes
// ============================================================================

/// How long a blocked change waits until it is tried again.
pub const BLOCKED_CHANGE_RETRY_SECS: i64 = 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedChange {
    pub sync_root_id: i64,
    pub box_id: String,
    pub parent_box_id: String,
    pub item_type: ItemType,
    /// Where the item belongs now; for a deletion, where it still is.
    pub rel_path: String,
    pub is_deletion: bool,
    /// What stands in the way, in words for the user.
    pub reason: String,
}

fn row_to_blocked_change(row: &rusqlite::Row<'_>) -> rusqlite::Result<BlockedChange> {
    Ok(BlockedChange {
        sync_root_id: row.get(0)?,
        box_id: row.get(1)?,
        parent_box_id: row.get(2)?,
        item_type: match row.get::<_, String>(3)?.as_str() {
            "folder" => ItemType::Folder,
            _ => ItemType::File,
        },
        rel_path: row.get(4)?,
        is_deletion: row.get(5)?,
        reason: row.get(6)?,
    })
}

const COLUMNS: &str =
    "sync_root_id, box_id, parent_box_id, item_type, rel_path, is_deletion, reason";

impl StateStore {
    /// Records a change that was tried now. Returns whether the user has not heard of it yet.
    pub fn note_blocked_change(&self, change: &BlockedChange) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::BlockedChanges).begin_write_guard();
        let known: Option<String> = conn
            .prepare_cached(
                "SELECT reason FROM blocked_changes WHERE sync_root_id = ?1 AND box_id = ?2;",
            )?
            .query_row(params![change.sync_root_id, change.box_id], |r| r.get(0))
            .optional()?;
        conn.prepare_cached(
            "INSERT OR REPLACE INTO blocked_changes
                 (sync_root_id, box_id, parent_box_id, item_type, rel_path, is_deletion, reason,
                  last_tried_at, is_being_retried)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0);",
        )?
        .execute(params![
            change.sync_root_id,
            change.box_id,
            change.parent_box_id,
            change.item_type.as_str(),
            change.rel_path,
            change.is_deletion,
            change.reason,
            format_utc(Utc::now()),
        ])?;
        Ok(known.as_deref() != Some(change.reason.as_str()))
    }

    /// Records a batch of blocked changes in a single SQLite transaction, returning for each item
    /// whether the user has not heard of this `(box_id, reason)` yet.
    pub fn note_blocked_changes_batch(
        &self,
        changes: &[BlockedChange],
    ) -> Result<Vec<bool>, DbError> {
        if changes.is_empty() {
            return Ok(Vec::new());
        }
        let now_str = format_utc(Utc::now());
        let mut conn = self.lock_conn();
        let _hint = self.hint(TableHint::BlockedChanges).begin_write_guard();
        let tx = conn.transaction()?;
        let mut is_new = Vec::with_capacity(changes.len());
        {
            let mut sel = tx.prepare_cached(
                "SELECT reason FROM blocked_changes WHERE sync_root_id = ?1 AND box_id = ?2;",
            )?;
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO blocked_changes
                     (sync_root_id, box_id, parent_box_id, item_type, rel_path, is_deletion, reason,
                      last_tried_at, is_being_retried)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0);",
            )?;
            for change in changes {
                let known: Option<String> = sel
                    .query_row(params![change.sync_root_id, change.box_id], |r| r.get(0))
                    .optional()?;
                ins.execute(params![
                    change.sync_root_id,
                    change.box_id,
                    change.parent_box_id,
                    change.item_type.as_str(),
                    change.rel_path,
                    change.is_deletion,
                    change.reason,
                    &now_str,
                ])?;
                is_new.push(known.as_deref() != Some(change.reason.as_str()));
            }
        }
        tx.commit()?;
        Ok(is_new)
    }

    pub fn list_blocked_changes(&self, sync_root_id: i64) -> Result<Vec<BlockedChange>, DbError> {
        if !self.may_have(TableHint::BlockedChanges) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM blocked_changes WHERE sync_root_id = ?1 ORDER BY rel_path;"
        ))?;
        let rows = stmt.query_map([sync_root_id], row_to_blocked_change)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Hands out the changes whose time has come, or about which there is news (`in_the_news`: Box
    /// ids), and marks them as being retried. A retry that was cut off, for example by a power cut,
    /// is handed out again.
    pub fn take_blocked_changes_to_retry(
        &self,
        in_the_news: &HashSet<&str>,
    ) -> Result<Vec<BlockedChange>, DbError> {
        if !self.may_have(TableHint::BlockedChanges) {
            return Ok(Vec::new());
        }
        let now = Utc::now();
        let wait = Duration::seconds(BLOCKED_CHANGE_RETRY_SECS);
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Select and mark `is_being_retried = 1` inside one transaction so a concurrent
        // `note_blocked_change` can never be clobbered between read and write.
        let to_retry: Vec<BlockedChange> = {
            let mut stmt = tx.prepare_cached(&format!(
                "SELECT {COLUMNS},
                        is_being_retried = 1 OR last_tried_at <= ?1 OR last_tried_at > ?2
                 FROM blocked_changes
                 WHERE sync_root_id IN (SELECT id FROM sync_roots WHERE enabled = 1);"
            ))?;
            let times = params![format_utc(now - wait), format_utc(now + wait)];
            let rows =
                stmt.query_map(times, |row| Ok((row_to_blocked_change(row)?, row.get(7)?)))?;
            rows.filter_map(|row| match row {
                Ok((change, is_due)) => {
                    (is_due || in_the_news.contains(change.box_id.as_str())).then_some(Ok(change))
                }
                Err(err) => Some(Err(err)),
            })
            .collect::<Result<_, _>>()?
        };
        if !to_retry.is_empty() {
            let mut upd = tx.prepare_cached(
                "UPDATE blocked_changes SET is_being_retried = 1
                 WHERE sync_root_id = ?1 AND box_id = ?2;",
            )?;
            for change in &to_retry {
                upd.execute(params![change.sync_root_id, change.box_id])?;
            }
        }
        tx.commit()?;
        Ok(to_retry)
    }

    /// A pass over the whole folder tries all its changes again.
    pub fn retry_blocked_changes_of(&self, sync_root_id: i64) -> Result<(), DbError> {
        if !self.may_have(TableHint::BlockedChanges) {
            return Ok(());
        }
        if self.has_blocked_changes(sync_root_id, false)? {
            self.lock_conn().execute(
                "UPDATE blocked_changes SET is_being_retried = 1 WHERE sync_root_id = ?1;",
                [sync_root_id],
            )?;
        }
        Ok(())
    }

    /// The user asked for it, so nothing waits any longer.
    pub fn retry_blocked_changes_now(&self) -> Result<(), DbError> {
        if !self.may_have(TableHint::BlockedChanges) {
            return Ok(());
        }
        self.lock_conn()
            .execute("UPDATE blocked_changes SET is_being_retried = 1;", [])?;
        Ok(())
    }

    /// Called when a folder was synced without an error: what was retried and not recorded again
    /// is solved.
    pub fn forget_solved_blocked_changes(&self, sync_root_id: i64) -> Result<(), DbError> {
        if !self.may_have(TableHint::BlockedChanges) {
            return Ok(());
        }
        if self.has_blocked_changes(sync_root_id, true)? {
            {
                let conn = self.lock_conn();
                let deleted = conn.execute(
                    "DELETE FROM blocked_changes WHERE sync_root_id = ?1 AND is_being_retried = 1;",
                    [sync_root_id],
                )?;
                if deleted > 0 {
                    self.refresh_hint_under_writer_lock(&conn, TableHint::BlockedChanges);
                }
            }
            self.update_blocked_changes_alert(sync_root_id)?;
        }
        Ok(())
    }

    fn has_blocked_changes(&self, sync_root_id: i64, retried: bool) -> Result<bool, DbError> {
        if !self.may_have(TableHint::BlockedChanges) {
            return Ok(false);
        }
        Ok(self
            .lock_read_conn()
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM blocked_changes
                               WHERE sync_root_id = ?1 AND is_being_retried >= ?2);",
            )?
            .query_row(params![sync_root_id, retried], |r| r.get(0))?)
    }

    pub fn update_blocked_changes_alert(&self, sync_root_id: i64) -> Result<(), DbError> {
        let kind = AlertIncidentKind::BlockedBoxChanges;
        let key = kind.root_key(sync_root_id);
        let changes = self.list_blocked_changes(sync_root_id)?;
        if changes.is_empty() {
            self.resolve_alert_incident(&key, Utc::now())?;
            return Ok(());
        }
        let folder = self
            .get_sync_root(sync_root_id)?
            .map(|root| root.name)
            .unwrap_or_default();
        let examples: Vec<String> = changes
            .iter()
            .take(5)
            .map(|change| format!("'{}' ({})", change.rel_path, change.reason))
            .collect();
        let update = AlertIncidentUpdate::new(
            key,
            kind,
            Some(sync_root_id),
            format!(
                "{} change(s) made on Box could not be brought to '{folder}'",
                changes.len()
            ),
            format!(
                "Everything else is synced. These are tried again every hour: {}",
                examples.join(", ")
            ),
        );
        self.upsert_open_alert_incident(&update, Utc::now())?;
        Ok(())
    }
}

// ============================================================================
// Skipped Paths
// ============================================================================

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
    /// Records that `rel_path` could not be read now and updates alert incidents immediately.
    /// Returns whether the user has not heard of it yet.
    pub fn note_skipped_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        problem: SkipProblem,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        let (changed, is_new) =
            self.note_skipped_path_inner(sync_root_id, rel_path, problem, reason, now)?;
        if changed == 0 {
            return Ok(false);
        }
        self.update_skipped_paths_alerts(sync_root_id, now)?;
        Ok(is_new)
    }

    /// Records that `rel_path` could not be read now WITHOUT rebuilding alert incidents yet; the
    /// caller must invoke [`Self::refresh_skipped_paths_alerts`] once after the pass finishes.
    pub fn note_skipped_path_deferred(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        problem: SkipProblem,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        let (changed, is_new) =
            self.note_skipped_path_inner(sync_root_id, rel_path, problem, reason, now)?;
        Ok(changed > 0 && is_new)
    }

    fn note_skipped_path_inner(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        problem: SkipProblem,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(usize, bool), DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::SkippedPaths).begin_write_guard();
        let known: Option<String> = conn
            .prepare_cached(
                "SELECT reason FROM skipped_paths WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?
            .query_row(params![sync_root_id, rel_path], |row| row.get(0))
            .optional()?;
        let changed = conn
            .prepare_cached(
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
        Ok((changed, known.as_deref() != Some(reason)))
    }

    /// Records a batch of skipped paths in a single SQLite transaction and rebuilds alerts ONCE
    /// at the end (instead of N separate transactions and 2×N alert rebuilds).
    pub fn note_skipped_paths_batch(
        &self,
        sync_root_id: i64,
        entries: &[(&str, SkipProblem, &str)],
        now: DateTime<Utc>,
    ) -> Result<Vec<bool>, DbError> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let now_str = format_utc(now);
        let retry_disk_fault = format_utc(now + SkipProblem::DiskFault.wait_before_retry());
        let retry_normal = format_utc(now + SkipProblem::NotReadable.wait_before_retry());
        let (any_changed, is_new_flags) = {
            let mut conn = self.lock_conn();
            let _hint = self.hint(TableHint::SkippedPaths).begin_write_guard();
            let tx = conn.transaction()?;
            let mut flags = Vec::with_capacity(entries.len());
            let mut total_changed = 0usize;
            {
                let mut sel = tx.prepare_cached(
                    "SELECT reason FROM skipped_paths WHERE sync_root_id = ?1 AND rel_path = ?2;",
                )?;
                let mut ins = tx.prepare_cached(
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
                )?;
                for &(rel_path, problem, reason) in entries {
                    let known: Option<String> = sel
                        .query_row(params![sync_root_id, rel_path], |row| row.get(0))
                        .optional()?;
                    let try_again = if problem == SkipProblem::DiskFault {
                        &retry_disk_fault
                    } else {
                        &retry_normal
                    };
                    let changed = ins.execute(params![
                        sync_root_id,
                        rel_path,
                        problem.as_str(),
                        reason,
                        &now_str,
                        try_again,
                        known.is_some(),
                        MAX_PER_FOLDER,
                    ])?;
                    total_changed += changed;
                    flags.push(changed > 0 && known.as_deref() != Some(reason));
                }
            }
            tx.commit()?;
            (total_changed > 0, flags)
        };
        if any_changed {
            self.update_skipped_paths_alerts(sync_root_id, now)?;
        }
        Ok(is_new_flags)
    }

    /// Rebuilds the `UnreadableScanDirs` and `ChronicSkippedLiveFiles` alerts for `sync_root_id`.
    pub fn refresh_skipped_paths_alerts(
        &self,
        sync_root_id: i64,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        self.update_skipped_paths_alerts(sync_root_id, now)
    }

    /// Called after everything below `prefixes` was synced (without any, the whole folder): what
    /// was not recorded again since `started_at` can be read by now, or is gone.
    pub fn forget_solved_skipped_paths(
        &self,
        sync_root_id: i64,
        prefixes: &[String],
        started_at: &str,
    ) -> Result<(), DbError> {
        if !self.may_have(TableHint::SkippedPaths) {
            return Ok(());
        }
        let forgotten = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;
            let mut deleted = 0usize;
            if prefixes.is_empty() {
                deleted += tx.execute(
                    "DELETE FROM skipped_paths WHERE sync_root_id = ?1 AND last_seen_at < ?2;",
                    params![sync_root_id, started_at],
                )?;
            } else {
                let mut del_all = tx.prepare_cached(
                    "DELETE FROM skipped_paths WHERE sync_root_id = ?1 AND last_seen_at < ?2;",
                )?;
                let mut del_prefix = tx.prepare_cached(
                    "DELETE FROM skipped_paths
                     WHERE sync_root_id = ?1 AND last_seen_at < ?2
                       AND (rel_path = ?3 OR (rel_path >= ?4 AND rel_path < ?5));",
                )?;
                for prefix in prefixes {
                    if let Some((norm, lower, upper)) = rel_path_prefix_bounds(prefix) {
                        deleted += del_prefix.execute(params![
                            sync_root_id,
                            started_at,
                            norm,
                            lower,
                            upper
                        ])?;
                    } else {
                        deleted += del_all.execute(params![sync_root_id, started_at])?;
                    }
                }
            }
            tx.commit()?;
            if deleted > 0 {
                self.refresh_hint_under_writer_lock(&conn, TableHint::SkippedPaths);
            }
            deleted
        };
        if forgotten > 0 {
            self.update_skipped_paths_alerts(sync_root_id, Utc::now())?;
        }
        Ok(())
    }

    pub fn list_skipped_paths(&self, sync_root_id: i64) -> Result<Vec<(String, String)>, DbError> {
        if !self.may_have(TableHint::SkippedPaths) {
            return Ok(Vec::new());
        }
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
        if !self.may_have(TableHint::SkippedPaths) {
            return Ok(Vec::new());
        }
        let mut by_folder: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        // A time further away than any wait only means that the clock was put back since.
        let now_str = format_utc(now);
        let next_disk_fault = format_utc(now + SkipProblem::DiskFault.wait_before_retry());
        let next_normal = format_utc(now + SkipProblem::NotReadable.wait_before_retry());
        let is_due = "(try_again_at <= ?1 OR try_again_at > ?2)
                      AND sync_root_id IN (SELECT id FROM sync_roots
                                           WHERE enabled = 1 AND sync_mode <> ?3)";
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Select and advance `try_again_at` inside one writer transaction so concurrent callers
        // cannot claim the same due rows twice or overwrite an interleaved update.
        {
            let mut stmt = tx.prepare_cached(&format!(
                "SELECT sync_root_id, rel_path FROM skipped_paths
                 WHERE {is_due}
                 ORDER BY sync_root_id, rel_path;"
            ))?;
            let rows = stmt.query_map(
                params![&now_str, &next_disk_fault, SyncMode::OnlineOnly.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            for row in rows {
                let (sync_root_id, rel_path) = row?;
                by_folder.entry(sync_root_id).or_default().push(rel_path);
            }
        }
        if !by_folder.is_empty() {
            let mut upd = tx.prepare_cached(
                "UPDATE skipped_paths
                 SET try_again_at = CASE WHEN problem = 'disk_fault' THEN ?3 ELSE ?4 END
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            for (sync_root_id, rel_paths) in &by_folder {
                for rel_path in rel_paths {
                    upd.execute(params![
                        sync_root_id,
                        rel_path,
                        &next_disk_fault,
                        &next_normal
                    ])?;
                }
            }
        }
        tx.commit()?;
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
        let (count, disk_faults, examples) = if !self.may_have(TableHint::SkippedPaths) {
            (0i64, 0i64, Vec::new())
        } else {
            let conn = self.lock_read_conn();
            let (count, disk_faults): (i64, i64) = conn
                .prepare_cached(&format!(
                    "SELECT COUNT(*), COALESCE(SUM(problem = 'disk_fault'), 0)
                     FROM skipped_paths WHERE sync_root_id = ?1 AND ({worth_telling});"
                ))?
                .query_row([sync_root_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let examples = if count > 0 {
                let mut stmt = conn.prepare_cached(&format!(
                    "SELECT rel_path, reason FROM skipped_paths
                     WHERE sync_root_id = ?1 AND ({worth_telling})
                     ORDER BY problem, rel_path LIMIT 5;"
                ))?;
                let rows = stmt.query_map([sync_root_id], |row| {
                    let (rel_path, reason): (String, String) = (row.get(0)?, row.get(1)?);
                    Ok(format!("'{rel_path}' ({reason})"))
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            } else {
                Vec::new()
            };
            (count, disk_faults, examples)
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

#[cfg(test)]
mod skipped_path_tests {
    use super::*;
    use crate::db::{
        DirtyStagingState, ItemType, NewDirtyStagingFile, NewPendingOperation, NewRejectedUpload,
        NewSyncRoot, SyncMode, SyncState, TrackedItem, TransferDirection, UnconfirmedTransfer,
        UploadOutcomeCommit, UploadRejectionReason, UpsertWrappedBackup,
    };
    use tempfile::TempDir;

    fn make_root(store: &StateStore, box_id: &str, name: &str, enabled: bool) -> i64 {
        store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: box_id.to_string(),
                name: name.to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: format!("/tmp/{name}"),
                local_override_path: None,
                root_marker_uuid: format!("uuid-{box_id}"),
                expected_mount_point: None,
                expected_device_id: None,
                enabled,
            })
            .unwrap()
            .id
    }

    #[test]
    fn test_skipped_paths_500_cap_and_disk_fault_24h_backoff() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root_id = make_root(&store, "1", "Docs", true);
        let now = Utc::now();

        for i in 0..500 {
            assert!(store
                .note_skipped_path(
                    root_id,
                    &format!("f{i:04}.txt"),
                    SkipProblem::NotReadable,
                    "eacces",
                    now,
                )
                .unwrap());
        }
        assert!(
            !store
                .note_skipped_path(
                    root_id,
                    "overflow.txt",
                    SkipProblem::NotReadable,
                    "eacces",
                    now,
                )
                .unwrap(),
            "501st skipped path must return false at 500-row cap"
        );

        let root2 = make_root(&store, "2", "Disk", true);
        store
            .note_skipped_path(root2, "bad.bin", SkipProblem::DiskFault, "eio", now)
            .unwrap();
        store
            .note_skipped_path(root2, "perm.bin", SkipProblem::NotReadable, "eacces", now)
            .unwrap();
        let first_due = store
            .take_skipped_paths_to_retry(now + Duration::hours(24))
            .unwrap()
            .into_iter()
            .find(|(id, _)| *id == root2)
            .map(|(_, v)| v)
            .unwrap_or_default();
        assert_eq!(first_due.len(), 2);
        let later_due = store
            .take_skipped_paths_to_retry(now + Duration::hours(26))
            .unwrap()
            .into_iter()
            .find(|(id, _)| *id == root2)
            .map(|(_, v)| v)
            .unwrap_or_default();
        assert_eq!(later_due, vec!["perm.bin".to_string()]);
    }

    #[test]
    fn test_commit_upload_outcome_refusals_enabled_filter_and_clock_skew() {
        let tmp = TempDir::new().unwrap();
        let hash_dir = tmp.path().join("dir#hash");
        std::fs::create_dir_all(&hash_dir).unwrap();
        let db_path = hash_dir.join("state.sqlite");
        let store = StateStore::open(&db_path).unwrap();
        let root_en = make_root(&store, "10", "EnabledRoot", true);
        let root_dis = make_root(&store, "20", "DisabledRoot", false);

        let old_item = TrackedItem {
            sync_root_id: root_en,
            box_id: "old-box-1".to_string(),
            parent_box_id: Some("10".to_string()),
            item_type: ItemType::File,
            rel_path: "a.pdf".to_string(),
            name: "a.pdf".to_string(),
            remote_name: None,
            etag: Some("0".to_string()),
            sha1: None,
            size: 10,
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
        };
        store.upsert_tracked_item(&old_item).unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root_en,
                rel_path: "a.pdf".to_string(),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: 1,
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                message: "too big".to_string(),
            })
            .unwrap();
        let new_item = TrackedItem {
            box_id: "new-box-2".to_string(),
            etag: Some("1".to_string()),
            ..old_item
        };
        let sha_hex = "a".repeat(40);
        let sha256_hex = "b".repeat(64);
        let wrapped = UpsertWrappedBackup {
            box_id: "new-box-2",
            sync_root_id: root_en,
            content_encoding: "gzip",
            original_size: 10,
            original_sha256: &sha256_hex,
            original_sha1: Some(&sha_hex),
        };
        store
            .commit_upload_outcome(&UploadOutcomeCommit {
                tracked: &new_item,
                delete_old_box_id: Some("old-box-1"),
                wrapped_backup: Some(&wrapped),
                clear_rejected_rel_path: Some("a.pdf"),
                pending_namemap_parent: Some(("", "10")),
                activity: None,
            })
            .unwrap();
        assert!(store
            .get_tracked_item_by_box_id("old-box-1")
            .unwrap()
            .is_none());
        assert!(store
            .get_tracked_item_by_box_id("new-box-2")
            .unwrap()
            .is_some());
        assert!(store
            .get_wrapped_backup_by_box_id("new-box-2")
            .unwrap()
            .is_some());
        assert!(store
            .list_rejected_uploads_for_root(root_en)
            .unwrap()
            .is_empty());

        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root_dis,
                rel_path: "big.bin".to_string(),
                item_type: ItemType::File,
                size: 100,
                mtime_ns: 1,
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                message: "big".to_string(),
            })
            .unwrap();
        let limits = crate::box_api::BoxUserAccountLimits {
            user_id: "u1".to_string(),
            max_upload_size_bytes: Some(1000),
            space_amount_bytes: Some(1000),
            space_used_bytes: Some(0),
            fetched_at: format_utc(Utc::now()),
        };
        assert!(store.take_refusals_that_fit(&limits).unwrap().is_empty());

        let now = Utc::now();
        let op = store
            .enqueue_pending_operation(&NewPendingOperation {
                op_kind: "sync_root_now".to_string(),
                sync_root_id: Some(root_en),
                priority: 10,
                dedup_key: "op-skew".to_string(),
                label: "test".to_string(),
                payload_json: "{}".to_string(),
            })
            .unwrap();
        store
            .requeue_pending_operation_with_backoff(op.id, "err", now + Duration::days(365))
            .unwrap();
        assert!(!store.is_operation_waiting_after_failure("op-skew").unwrap());

        let ut = UnconfirmedTransfer {
            direction: TransferDirection::Upload,
            sync_root_id: root_en,
            rel_path: "sub/doc.txt".to_string(),
            sha1: "aabbcc".to_string(),
            box_id: None,
            parent_box_id: Some("10".to_string()),
            etag: None,
            remote_modified_at: None,
            size: 5,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            noted_at: now,
        };
        store.note_unconfirmed_transfer(&ut).unwrap();
        let mut unnorm = ut.clone();
        unnorm.rel_path = "/sub/doc.txt/".to_string();
        unnorm.sha1 = "AABBCC".to_string();
        store.forget_unconfirmed_transfer(&unnorm).unwrap();
        assert!(store
            .list_unconfirmed_transfers(root_en)
            .unwrap()
            .is_empty());

        store.note_unconfirmed_transfer(&ut).unwrap();
        let dirty = store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: root_en,
                rel_path: "sub/doc.txt".to_string(),
                parent_box_id: "10".to_string(),
                box_file_id: Some("bf-1".to_string()),
                base_etag: Some("e1".to_string()),
                base_sha1: Some("aabbcc".to_string()),
                content_modified_at: None,
                staging_path: "/tmp/stg-1".to_string(),
                size: 5,
                local_mtime_ns: 1,
                dirty_state: DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            })
            .unwrap();
        let (rebound, _) = store
            .rebind_dirty_staging_row(
                dirty.id,
                "sub/renamed.txt",
                "10",
                Some("bf-1"),
                Some("e1"),
                Some("aabbcc"),
                DirtyStagingState::PendingUpload,
            )
            .unwrap();
        assert!(store.has_unsent_move(rebound.id).unwrap());
        let overwritten = store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: root_en,
                rel_path: "sub/renamed.txt".to_string(),
                parent_box_id: "10".to_string(),
                box_file_id: Some("bf-1".to_string()),
                base_etag: Some("e1".to_string()),
                base_sha1: Some("aabbcc".to_string()),
                content_modified_at: None,
                staging_path: "/tmp/stg-2".to_string(),
                size: 6,
                local_mtime_ns: 2,
                dirty_state: DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            })
            .unwrap();
        assert!(!store.has_unsent_move(overwritten.id).unwrap());

        store
            .rebind_dirty_staging_prefix(root_en, "sub", "moved_sub")
            .unwrap();
        assert!(store
            .is_unconfirmed_upload(root_en, "moved_sub/doc.txt", "aabbcc")
            .unwrap());
        assert!(!store
            .is_unconfirmed_upload(root_en, "sub/doc.txt", "aabbcc")
            .unwrap());

        #[cfg(target_os = "linux")]
        {
            let online_dirs = StateStore::peek_online_only_dirs(&db_path).unwrap();
            assert!(online_dirs.is_empty());
        }
    }

    #[test]
    fn test_take_skipped_paths_to_retry_is_atomic_under_writer_lock_and_concurrency() {
        use std::sync::{Arc, Barrier};

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let root_id = make_root(&store, "42", "AtomicRoot", true);
        let now = Utc::now();
        let due_at = now + Duration::hours(2);

        // 1. Deterministic serialization check: while a writer holds `lock_conn()` and resolves a
        //    due skipped path, `take_skipped_paths_to_retry` must wait for the writer transaction
        //    rather than reading stale pre-commit state from the reader connection.
        store
            .note_skipped_path(
                root_id,
                "raced.txt",
                SkipProblem::NotReadable,
                "eacces",
                now,
            )
            .unwrap();
        let started_tx = Arc::new(Barrier::new(2));
        let store_reader = Arc::clone(&store);
        let started_bg = Arc::clone(&started_tx);
        let writer_guard = store.lock_conn();
        let reader_handle = std::thread::spawn(move || {
            started_bg.wait();
            store_reader.take_skipped_paths_to_retry(due_at).unwrap()
        });
        started_tx.wait();
        std::thread::sleep(std::time::Duration::from_millis(40));
        writer_guard
            .execute(
                "DELETE FROM skipped_paths WHERE sync_root_id = ?1 AND rel_path = 'raced.txt';",
                [root_id],
            )
            .unwrap();
        drop(writer_guard);
        let taken = reader_handle.join().unwrap();
        assert!(
            taken.is_empty(),
            "take_skipped_paths_to_retry must observe committed writer state atomically, got {taken:?}"
        );

        // 2. Concurrent callers racing on due skipped paths must claim each path strictly once.
        for i in 0..16 {
            store
                .note_skipped_path(
                    root_id,
                    &format!("item_{i:02}.bin"),
                    SkipProblem::NotReadable,
                    "eacces",
                    now,
                )
                .unwrap();
        }
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                s.take_skipped_paths_to_retry(due_at).unwrap()
            }));
        }
        let mut claimed = Vec::new();
        for h in handles {
            for (_, paths) in h.join().unwrap() {
                claimed.extend(paths);
            }
        }
        claimed.sort();
        let expected: Vec<String> = (0..16).map(|i| format!("item_{i:02}.bin")).collect();
        assert_eq!(
            claimed, expected,
            "every due skipped path must be claimed exactly once across concurrent callers"
        );
    }
}
