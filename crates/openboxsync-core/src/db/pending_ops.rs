use super::{format_utc, DbError, StateStore, TableHint};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

pub const OP_PRIORITY_INTERACTIVE: i32 = 1;
/// Priority tier for incremental local/remote/FUSE sync operations.
pub const OP_PRIORITY_INCREMENTAL_SYNC: i32 = 2;
/// Priority tier for high-priority or fast small-root heavy background scans.
pub const OP_PRIORITY_HEAVY_BACKGROUND: i32 = 3;
/// Priority tier for normal large-root heavy background scans.
pub const OP_PRIORITY_HEAVY_BACKGROUND_NORMAL: i32 = 4;
/// Priority tier for explicitly deprioritized low-priority heavy background scans.
pub const OP_PRIORITY_HEAVY_BACKGROUND_LOW: i32 = 5;
/// Upper bound of runnable background operation priorities when unpaused.
pub const OP_PRIORITY_BACKGROUND_MAX: i32 = OP_PRIORITY_HEAVY_BACKGROUND_LOW;
/// The longest time a failed background operation waits for its next try.
pub const LONGEST_OPERATION_WAIT_SECS: i64 = 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingOpStatus {
    Queued,
    Running,
    Preempted,
}

impl PendingOpStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Preempted => "preempted",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "preempted" => Ok(Self::Preempted),
            other => Err(DbError::InvalidEnum(format!("pending_op_status `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOperation {
    pub id: i64,
    pub priority: i32,
    pub op_kind: String,
    pub dedup_key: String,
    pub sync_root_id: Option<i64>,
    pub label: String,
    pub payload_json: String,
    pub status: PendingOpStatus,
    pub attempts: i64,
    pub not_before: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewPendingOperation {
    pub priority: i32,
    pub op_kind: String,
    pub dedup_key: String,
    pub sync_root_id: Option<i64>,
    pub label: String,
    pub payload_json: String,
}

impl StateStore {
    /// Resets any `pending_operations` left in `running` or `preempted` state after a restart/crash
    /// back to `queued` (clearing any retry backoff) so pending work resumes cleanly on startup.
    pub fn reset_interrupted_pending_operations_on_startup(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let n = conn.execute(
            "UPDATE pending_operations
             SET status = 'queued', not_before = NULL, updated_at = ?1
             WHERE status IN ('running', 'preempted');",
            [&now],
        )?;
        if n > 0 {
            self.hint(TableHint::PendingOperations).mark_non_empty();
        } else {
            self.refresh_pending_operations_hint_under_writer_lock(&conn);
        }
        Ok(n)
    }

    /// Persists a new durable operation into `pending_operations` in `queued` state.
    pub fn enqueue_pending_operation(
        &self,
        op: &NewPendingOperation,
    ) -> Result<PendingOperation, DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO pending_operations
                (priority, op_kind, dedup_key, sync_root_id, label, payload_json, status, attempts, not_before, last_error, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', 0, NULL, NULL, ?7, ?7);",
            params![
                op.priority,
                op.op_kind,
                op.dedup_key,
                op.sync_root_id,
                op.label,
                op.payload_json,
                now,
            ],
        )?;
        let id = conn.last_insert_rowid();
        conn.query_row(
            "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
             FROM pending_operations WHERE id = ?1;",
            [id],
            |row| Ok(row_to_pending_operation(row)),
        )?
    }

    /// Enqueues a durable operation, atomically coalescing into an existing `queued` or `preempted`
    /// row with the same `dedup_key` (never mutating a currently `running` row so changes that
    /// arrive mid-run are guaranteed to trigger a follow-up pass).
    pub fn enqueue_or_coalesce_pending_operation<F>(
        &self,
        op: &NewPendingOperation,
        merge_payload: F,
    ) -> Result<PendingOperation, DbError>
    where
        F: FnOnce(&str, &str) -> (String, String),
    {
        let mut conn = self.lock_conn();
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let existing: Option<PendingOperation> = tx
            .query_row(
                "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                        status, attempts, not_before, last_error, created_at, updated_at
                 FROM pending_operations
                 WHERE dedup_key = ?1 AND status IN ('queued', 'preempted')
                 ORDER BY id ASC
                 LIMIT 1;",
                [&op.dedup_key],
                |row| Ok(row_to_pending_operation(row)),
            )
            .optional()?
            .transpose()?;

        let target_id = if let Some(existing_row) = existing {
            let (merged_payload, merged_label) =
                merge_payload(&existing_row.payload_json, &op.payload_json);
            let best_priority = existing_row.priority.min(op.priority);
            if best_priority == existing_row.priority
                && merged_label == existing_row.label
                && merged_payload == existing_row.payload_json
                && existing_row.not_before.is_none()
            {
                // Identical pending operation is already queued with no backoff to clear:
                // return immediately without issuing a write `UPDATE` or dirtying a WAL page.
                tx.commit()?;
                return Ok(existing_row);
            }
            tx.execute(
                "UPDATE pending_operations
                 SET priority = ?1,
                     label = ?2,
                     payload_json = ?3,
                     not_before = NULL,
                     updated_at = ?4
                 WHERE id = ?5;",
                params![
                    best_priority,
                    merged_label,
                    merged_payload,
                    now,
                    existing_row.id
                ],
            )?;
            existing_row.id
        } else {
            tx.execute(
                "INSERT INTO pending_operations
                    (priority, op_kind, dedup_key, sync_root_id, label, payload_json, status, attempts, not_before, last_error, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', 0, NULL, NULL, ?7, ?7);",
                params![
                    op.priority,
                    op.op_kind,
                    op.dedup_key,
                    op.sync_root_id,
                    op.label,
                    op.payload_json,
                    now,
                ],
            )?;
            tx.last_insert_rowid()
        };

        let row = tx.query_row(
            "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
             FROM pending_operations WHERE id = ?1;",
            [target_id],
            |row| Ok(row_to_pending_operation(row)),
        )??;
        tx.commit()?;
        Ok(row)
    }

    /// Updates the priority of any queued/preempted pending operation matching `dedup_key`
    /// (without touching running operations or resetting backoff timers).
    pub fn update_queued_pending_operation_priority(
        &self,
        dedup_key: &str,
        priority: i32,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let affected = conn.execute(
            "UPDATE pending_operations
             SET priority = ?1, updated_at = ?2
             WHERE dedup_key = ?3 AND status IN ('queued', 'preempted');",
            params![priority, now, dedup_key],
        )?;
        Ok(affected)
    }

    /// Re-sequences queued/preempted pending operations matching `(dedup_key, priority)` in exact
    /// ranked order within a single transaction so `claim_next_pending_operation` (`ORDER BY
    /// priority ASC, ..., id ASC`) honors the full multi-key scheduler ranking across restarts
    /// (preventing an interrupted lower-ranked root from leaping ahead solely due to an older `id`
    /// or `preempted` status).
    pub fn resequence_queued_operations_in_order(
        &self,
        ordered_dedup_keys: &[(String, i32)],
    ) -> Result<usize, DbError> {
        if ordered_dedup_keys.is_empty() || !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let mut _hint = None;
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());
        let mut moved = 0usize;

        for (dedup_key, priority) in ordered_dedup_keys {
            let existing: Option<PendingOperation> = tx
                .query_row(
                    "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                            status, attempts, not_before, last_error, created_at, updated_at
                     FROM pending_operations
                     WHERE dedup_key = ?1 AND status IN ('queued', 'preempted')
                     ORDER BY id ASC
                     LIMIT 1;",
                    [dedup_key],
                    |row| Ok(row_to_pending_operation(row)),
                )
                .optional()?
                .transpose()?;
            let Some(op) = existing else {
                continue;
            };
            _hint
                .get_or_insert_with(|| self.hint(TableHint::PendingOperations).begin_write_guard());
            tx.execute(
                "DELETE FROM pending_operations
                 WHERE dedup_key = ?1 AND status IN ('queued', 'preempted');",
                [dedup_key],
            )?;
            tx.execute(
                "INSERT INTO pending_operations (
                    priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', ?7, ?8, ?9, ?10, ?11);",
                params![
                    priority,
                    op.op_kind,
                    op.dedup_key,
                    op.sync_root_id,
                    op.label,
                    op.payload_json,
                    op.attempts,
                    op.not_before,
                    op.last_error,
                    op.created_at,
                    now,
                ],
            )?;
            moved += 1;
        }
        tx.commit()?;
        Ok(moved)
    }

    /// Returns `true` when at least one other runnable (`queued` or `preempted`, `not_before <= now`)
    /// operation with `priority <= max_priority` is waiting behind `exclude_op_id`.
    pub fn has_other_runnable_pending_operation(
        &self,
        exclude_op_id: i64,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        self.has_other_runnable_pending_operation_in_range(
            exclude_op_id,
            i32::MIN,
            max_priority,
            now,
        )
    }

    /// Returns `true` when at least one other runnable (`queued` or `preempted`, `not_before <= now`)
    /// operation with `min_priority <= priority <= max_priority` is waiting behind `exclude_op_id`.
    pub fn has_other_runnable_pending_operation_in_range(
        &self,
        exclude_op_id: i64,
        min_priority: i32,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let now_str = format_utc(now);
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pending_operations
                 WHERE id != ?1
                   AND priority >= ?2
                   AND priority <= ?3
                   AND status IN ('queued', 'preempted')
                   AND (not_before IS NULL OR not_before <= ?4)
                 LIMIT 1;",
                params![exclude_op_id, min_priority, max_priority, now_str],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Returns `true` if any active or waiting pending operation row currently exists for
    /// `dedup_key` (with `status IN ('queued', 'preempted', 'running')`).
    pub fn has_pending_operation_with_dedup_key(&self, dedup_key: &str) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pending_operations
                 WHERE dedup_key = ?1
                   AND status IN ('queued', 'preempted', 'running')
                 LIMIT 1;",
                params![dedup_key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// The operation failed and waits for the time of its next try.
    pub fn is_operation_waiting_after_failure(&self, dedup_key: &str) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let now = Utc::now();
        let max_not_before =
            format_utc(now + chrono::Duration::seconds(LONGEST_OPERATION_WAIT_SECS));
        Ok(self.lock_read_conn().query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM pending_operations
                 WHERE dedup_key = ?1
                   AND status = 'queued'
                   AND not_before > ?2
                   AND not_before <= ?3
             );",
            params![dedup_key, format_utc(now), max_not_before],
            |r| r.get(0),
        )?)
    }

    /// Rotates a running operation that yielded cooperatively at a checkpoint boundary to the
    /// tail of its priority queue (`status = 'queued'`, fresh tail `id`, `attempts = 0`) so
    /// waiting sibling roots get fair execution time before this operation resumes from its
    /// saved checkpoint.
    pub fn rotate_pending_operation_to_tail(&self, id: i64) -> Result<bool, DbError> {
        self.rotate_pending_operation_to_tail_with_priority(id, None)
    }

    /// Like [`Self::rotate_pending_operation_to_tail`], optionally adjusting the re-queued
    /// operation's priority atomically inside the same SQLite transaction (e.g., demoting an
    /// auto-promoted `Normal` daily-refresh root back to normal bulk priority once it hits a
    /// multi-slice checkpoint yield).
    pub fn rotate_pending_operation_to_tail_with_priority(
        &self,
        id: i64,
        new_priority: Option<i32>,
    ) -> Result<bool, DbError> {
        let mut conn = self.lock_conn();
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
        let tx = conn.transaction()?;
        let existing: Option<PendingOperation> = tx
            .query_row(
                "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                        status, attempts, not_before, last_error, created_at, updated_at
                 FROM pending_operations WHERE id = ?1;",
                [id],
                |row| Ok(row_to_pending_operation(row)),
            )
            .optional()?
            .transpose()?;
        let Some(op) = existing else {
            tx.commit()?;
            return Ok(false);
        };
        let eff_priority = new_priority.unwrap_or(op.priority);
        let now = format_utc(Utc::now());
        tx.execute("DELETE FROM pending_operations WHERE id = ?1;", [id])?;
        if !op.dedup_key.is_empty() {
            // If a duplicate queued row was enqueued while `op` was running, coalesce cleanly.
            tx.execute(
                "DELETE FROM pending_operations
                 WHERE dedup_key = ?1 AND status IN ('queued', 'preempted');",
                [&op.dedup_key],
            )?;
        }
        tx.execute(
            "INSERT INTO pending_operations (
                priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                status, attempts, not_before, last_error, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', 0, NULL, NULL, ?7, ?8);",
            params![
                eff_priority,
                op.op_kind,
                op.dedup_key,
                op.sync_root_id,
                op.label,
                op.payload_json,
                op.created_at,
                now,
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Atomically claims the highest-priority runnable pending operation (`priority <= max_priority`
    /// and `not_before <= now`), preferring previously preempted work within the same priority tier.
    pub fn claim_next_pending_operation(
        &self,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<Option<PendingOperation>, DbError> {
        self.claim_next_pending_operation_in_priority_range(i32::MIN, max_priority, now)
    }

    /// Atomically claims the highest-priority runnable pending operation inside
    /// `min_priority..=max_priority` (`not_before <= now`), preferring previously preempted work
    /// within the same priority tier. Used by weighted fair backup scheduling to grant a bounded
    /// lower-priority time-slice without mutating stored priorities in SQLite.
    ///
    /// No wait is ever set longer than [`LONGEST_OPERATION_WAIT_SECS`], so a later `not_before`
    /// only means that the clock was put back since; such an operation is runnable.
    pub fn claim_next_pending_operation_in_priority_range(
        &self,
        min_priority: i32,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<Option<PendingOperation>, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(None);
        }
        let mut conn = self.lock_conn();
        let claimed = {
            let tx = conn.transaction()?;
            let now_str = format_utc(now);
            let longest_wait_end =
                format_utc(now + chrono::Duration::seconds(LONGEST_OPERATION_WAIT_SECS));

            let next_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM pending_operations
                     WHERE priority >= ?1
                       AND priority <= ?2
                       AND status IN ('queued', 'preempted')
                       AND (not_before IS NULL OR not_before <= ?3 OR not_before > ?4)
                     ORDER BY priority ASC,
                              CASE status WHEN 'preempted' THEN 0 ELSE 1 END ASC,
                              id ASC
                     LIMIT 1;",
                    params![min_priority, max_priority, now_str, longest_wait_end],
                    |r| r.get(0),
                )
                .optional()?;

            if let Some(id) = next_id {
                tx.execute(
                    "UPDATE pending_operations
                     SET status = 'running',
                         attempts = attempts + 1,
                         not_before = NULL,
                         updated_at = ?1
                     WHERE id = ?2;",
                    params![now_str, id],
                )?;

                let row = tx.query_row(
                    "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                            status, attempts, not_before, last_error, created_at, updated_at
                     FROM pending_operations WHERE id = ?1;",
                    [id],
                    |row| Ok(row_to_pending_operation(row)),
                )??;
                tx.commit()?;
                Some(row)
            } else {
                tx.commit()?;
                None
            }
        };
        if claimed.is_none() {
            self.refresh_pending_operations_hint_under_writer_lock(&conn);
        }
        Ok(claimed)
    }

    /// Marks an active operation as `preempted` (reverting its attempt counter since cooperative
    /// preemption is not a failure) so it resumes automatically once higher-priority work finishes.
    pub fn mark_pending_operation_preempted(&self, id: i64) -> Result<(), DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(());
        }
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
        let now = format_utc(Utc::now());
        conn.execute(
            "UPDATE pending_operations
             SET status = 'preempted',
                 attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END,
                 not_before = NULL,
                 updated_at = ?1
             WHERE id = ?2;",
            params![now, id],
        )?;
        Ok(())
    }

    /// Re-queues a failed background operation with a retry backoff timestamp (`not_before`).
    pub fn requeue_pending_operation_with_backoff(
        &self,
        id: i64,
        last_error: &str,
        not_before: DateTime<Utc>,
    ) -> Result<(), DbError> {
        self.requeue_pending_operation_with_backoff_options(id, last_error, not_before, false)
    }

    /// Re-queues a failed background operation, optionally resetting `attempts` to `0` when the
    /// interrupted run made verified forward progress (preventing long multi-day backups from
    /// exhausting retry limits across transient hourly/network hiccups).
    pub fn requeue_pending_operation_with_backoff_options(
        &self,
        id: i64,
        last_error: &str,
        not_before: DateTime<Utc>,
        reset_attempts: bool,
    ) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
        let now = format_utc(Utc::now());
        let nb = format_utc(not_before);
        if reset_attempts {
            conn.execute(
                "UPDATE pending_operations
                 SET status = 'queued',
                     attempts = 0,
                     last_error = ?1,
                     not_before = ?2,
                     updated_at = ?3
                 WHERE id = ?4;",
                params![last_error, nb, now, id],
            )?;
        } else {
            conn.execute(
                "UPDATE pending_operations
                 SET status = 'queued',
                     last_error = ?1,
                     not_before = ?2,
                     updated_at = ?3
                 WHERE id = ?4;",
                params![last_error, nb, now, id],
            )?;
        }
        Ok(())
    }

    /// Ends the wait of every operation that failed earlier, because what stopped them is over.
    /// Returns how many there were.
    pub fn end_waits_of_pending_operations(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        Ok(self.lock_conn().execute(
            "UPDATE pending_operations SET not_before = NULL, updated_at = ?1
             WHERE status = 'queued' AND not_before IS NOT NULL;",
            [format_utc(Utc::now())],
        )?)
    }

    /// Removes a completed (or permanently terminated) operation from `pending_operations` so the
    /// table stays at zero rows whenever the daemon is idle.
    pub fn complete_pending_operation(&self, id: i64) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let n = conn.execute("DELETE FROM pending_operations WHERE id = ?1;", [id])?;
        if n > 0 {
            self.refresh_pending_operations_hint_under_writer_lock(&conn);
        }
        Ok(n > 0)
    }

    /// Removes non-running queued/preempted background operations targeting a removed sync root.
    pub fn delete_pending_background_operations_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let n = conn.execute(
            "DELETE FROM pending_operations
             WHERE sync_root_id = ?1
               AND priority > ?2
               AND status IN ('queued', 'preempted');",
            params![sync_root_id, OP_PRIORITY_INTERACTIVE],
        )?;
        if n > 0 {
            self.refresh_pending_operations_hint_under_writer_lock(&conn);
        }
        Ok(n)
    }

    /// Returns up to `limit` pending operations ordered by priority and scheduling order.
    pub fn list_pending_operations(&self, limit: usize) -> Result<Vec<PendingOperation>, DbError> {
        if limit == 0 || !self.may_have(TableHint::PendingOperations) {
            return Ok(Vec::new());
        }
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
             FROM pending_operations
             ORDER BY CASE status WHEN 'running' THEN 0 WHEN 'preempted' THEN 1 ELSE 2 END ASC,
                      priority ASC,
                      id ASC
             LIMIT ?1;",
        )?;
        let rows = stmt.query_map([limit as i64], |row| Ok(row_to_pending_operation(row)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r??);
        }
        if out.is_empty() {
            self.hint(TableHint::PendingOperations)
                .clear_if_unchanged(token);
        }
        Ok(out)
    }

    /// Counts all currently queued/preempted operations (excluding any single `running` row).
    pub fn count_queued_pending_operations(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let conn = self.lock_read_conn();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pending_operations WHERE status IN ('queued', 'preempted');",
            [],
            |r| r.get(0),
        )?;
        if n == 0 {
            let any_row: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !any_row {
                self.hint(TableHint::PendingOperations)
                    .clear_if_unchanged(token);
            }
        }
        Ok(n.max(0) as usize)
    }

    /// Returns `true` if any `queued`/`preempted` operation exists with `priority <= max_priority`.
    pub fn has_pending_operation_with_priority_lte(
        &self,
        max_priority: i32,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let conn = self.lock_read_conn();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pending_operations
                 WHERE priority <= ?1 AND status IN ('queued', 'preempted')
                 LIMIT 1;",
                [max_priority],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            let any_row: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !any_row {
                self.hint(TableHint::PendingOperations)
                    .clear_if_unchanged(token);
            }
        }
        Ok(exists.is_some())
    }

    /// Returns the earliest `not_before` timestamp among deferred operations (`priority <= max_priority`)
    /// so the coordinator sleeps precisely until the next retry is due.
    pub fn next_pending_operation_not_before(
        &self,
        max_priority: i32,
    ) -> Result<Option<String>, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(None);
        }
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let conn = self.lock_read_conn();
        let next: Option<String> = conn
            .query_row(
                "SELECT MIN(not_before) FROM pending_operations
                 WHERE priority <= ?1
                   AND status IN ('queued', 'preempted')
                   AND not_before IS NOT NULL;",
                [max_priority],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if next.is_none() {
            let any_row: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !any_row {
                self.hint(TableHint::PendingOperations)
                    .clear_if_unchanged(token);
            }
        }
        Ok(next)
    }

    pub(super) fn refresh_pending_operations_hint_under_writer_lock(&self, conn: &Connection) {
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::PendingOperations)
                .clear_if_unchanged(token);
        }
    }
}

fn row_to_pending_operation(row: &rusqlite::Row<'_>) -> Result<PendingOperation, DbError> {
    let status_raw: String = row.get(7)?;
    Ok(PendingOperation {
        id: row.get(0)?,
        priority: row.get(1)?,
        op_kind: row.get(2)?,
        dedup_key: row.get(3)?,
        sync_root_id: row.get(4)?,
        label: row.get(5)?,
        payload_json: row.get(6)?,
        status: PendingOpStatus::parse(&status_raw)?,
        attempts: row.get(8)?,
        not_before: row.get(9)?,
        last_error: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}
