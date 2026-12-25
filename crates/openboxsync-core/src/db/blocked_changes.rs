//! Changes made on Box that this computer could not follow, because Box does not hand out the file
//! or the disk refuses it. Box reports a change once, so without this record it would be forgotten.

use super::{format_utc, DbError, ItemType, StateStore, TableHint};
use crate::alerts::{AlertIncidentKind, AlertIncidentUpdate};
use chrono::{Duration, Utc};
use rusqlite::{params, OptionalExtension};
use std::collections::HashSet;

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
        let tx = conn.transaction()?;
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
