use super::TableHint;
use super::{format_utc, DbError, StateStore};
use crate::alerts::{
    delivery_retry_backoff_secs, redact_sensitive_text, AlertDeliveryRecord, AlertIncident,
    AlertIncidentKind, AlertIncidentSeverity, AlertIncidentStatus, AlertIncidentUpdate,
    ALERT_INCIDENTS_MAX_RESOLVED_ROWS,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension};
use std::collections::{HashMap, HashSet};

/// Per-root SQLite aggregate statistics used to assemble weekly and on-demand backup status reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootReportAggregate {
    pub files_count: u64,
    pub total_bytes: u64,
    pub pending_conflicts: u64,
    pub rejected_count: u64,
    pub last_synced_at: Option<String>,
    pub last_updated_at: Option<String>,
    pub last_activity_at: Option<String>,
}

impl StateStore {
    // --- alert_incidents & alert_delivery_log ---

    /// Lock-free O(1) fast-path check returning `false` when zero open alert incidents and zero
    /// pending "Resolved / All Clear" notices exist (enabling `0.0%` idle CPU / `0` SQLite reads).
    #[inline]
    pub fn may_have_pending_alert_work(&self) -> bool {
        self.may_have(TableHint::OpenAlertIncidents)
    }

    /// Opens a new alert incident (or updates an already-open one, preserving `first_opened_at`,
    /// `initial_notified_at`, `next_notify_at`, `retry_count`, and `snoozed_until`).
    /// Re-opening a previously resolved incident with the same semantic identity within the default
    /// 24h reminder cooldown preserves notification pacing instead of emitting duplicate bursts.
    pub fn upsert_open_alert_incident(
        &self,
        update: &AlertIncidentUpdate,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        self.upsert_open_alert_incident_with_reopen_cooldown(
            update,
            now,
            crate::alerts::DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
        )
    }

    /// Opens or updates an alert incident with an explicit anti-flapping reopen cooldown window
    /// (`reopen_cooldown_secs`). When a resolved incident with the same semantic fingerprint (or
    /// summary+details when un-fingerprinted) reopens before `last_notified_at + reopen_cooldown_secs`,
    /// `first_opened_at`, `initial_notified_at`, and `last_notified_at` are preserved,
    /// `occurrence_count` increments, and `next_notify_at` is held until the cooldown expires.
    pub fn upsert_open_alert_incident_with_reopen_cooldown(
        &self,
        update: &AlertIncidentUpdate,
        now: DateTime<Utc>,
        reopen_cooldown_secs: u64,
    ) -> Result<AlertIncident, DbError> {
        let conn = self.lock_conn();
        let _guard = self.hint(TableHint::OpenAlertIncidents).begin_write_guard();
        let now_str = format_utc(now);
        let coalesce_due = now + Duration::seconds(update.effective_coalesce_secs() as i64);
        let initial_due_str = format_utc(coalesce_due);

        struct ExistingAlertIncidentRow {
            kind: String,
            status: String,
            severity: String,
            sync_root_id: Option<i64>,
            summary: String,
            details: String,
            occurrence_count: i64,
            snoozed_until: Option<String>,
            fingerprint: Option<String>,
            initial_notified_at: Option<String>,
            last_notified_at: Option<String>,
        }

        let existing: Option<ExistingAlertIncidentRow> = conn
            .query_row(
                "SELECT kind, status, severity, sync_root_id, summary, details, occurrence_count, snoozed_until, fingerprint, initial_notified_at, last_notified_at
                 FROM alert_incidents WHERE incident_key = ?1;",
                params![update.incident_key],
                |r| {
                    Ok(ExistingAlertIncidentRow {
                        kind: r.get(0)?,
                        status: r.get(1)?,
                        severity: r.get(2)?,
                        sync_root_id: r.get(3)?,
                        summary: r.get(4)?,
                        details: r.get(5)?,
                        occurrence_count: r.get(6)?,
                        snoozed_until: r.get(7)?,
                        fingerprint: r.get(8)?,
                        initial_notified_at: r.get(9)?,
                        last_notified_at: r.get(10)?,
                    })
                },
            )
            .optional()?;

        match existing {
            Some(ref prev) if prev.status == "open" => {
                // For `DiskHealth`, the freshly evaluated state (`Failing` -> Critical, `Watch` ->
                // Warning) is authoritative so a drive that genuinely drops from Failing back to
                // Watch (for example after a pre-upgrade transient pending-sector flicker clears)
                // does not stay locked at Critical forever.
                let effective_sev = if update.kind == AlertIncidentKind::DiskHealth {
                    update.severity
                } else if prev.severity == "critical"
                    || update.severity == AlertIncidentSeverity::Critical
                {
                    AlertIncidentSeverity::Critical
                } else {
                    AlertIncidentSeverity::Warning
                };
                // Semantic change check for `--until-changed` acknowledgements and change-only
                // hardware alerts (`DiskHealth`):
                // - When both existing and incoming rows carry a canonical semantic `fingerprint`
                //   (e.g. SHA-256 over sorted rejected paths or disk watermark), compare
                //   fingerprints directly so app upgrades changing wording/sorting never spuriously
                //   re-alert.
                // - When backfilling a `fingerprint` onto a pre-upgrade `--until-changed` row
                //   (`prev.fingerprint IS NULL` -> `Some(fp)`), preserve the acknowledgement quietly
                //   without waking on prose changes.
                // - Otherwise fall back to comparing `summary` / `details`.
                let is_until_changed = prev.snoozed_until.as_deref()
                    == Some(crate::alerts::ALERT_SNOOZE_UNTIL_CHANGED);
                let is_timed_snooze = prev.snoozed_until.as_deref().is_some_and(|s| {
                    s != crate::alerts::ALERT_SNOOZE_UNTIL_CHANGED
                        && DateTime::parse_from_rfc3339(s)
                            .ok()
                            .is_some_and(|until| now < until.with_timezone(&Utc))
                });
                let semantic_changed =
                    match (prev.fingerprint.as_deref(), update.fingerprint.as_deref()) {
                        (Some(old_fp), Some(new_fp)) => old_fp != new_fp,
                        (None, Some(_)) if is_until_changed => false,
                        _ => prev.summary != update.summary || prev.details != update.details,
                    };
                let stepped_down = update.kind == AlertIncidentKind::DiskHealth
                    && prev.severity == "critical"
                    && effective_sev == AlertIncidentSeverity::Warning;
                let wake_until_changed = (is_until_changed && semantic_changed && !stepped_down)
                    || (update.kind.alerts_only_on_change()
                        && semantic_changed
                        && !stepped_down
                        && !is_timed_snooze
                        && prev.initial_notified_at.is_some());
                let fingerprint_unchanged = match (&prev.fingerprint, &update.fingerprint) {
                    (Some(old_fp), Some(new_fp)) => old_fp == new_fp,
                    (None, None) | (Some(_), None) => true,
                    (None, Some(_)) => false,
                };
                let completely_unchanged = !wake_until_changed
                    && prev.kind == update.kind.as_str()
                    && prev.severity == effective_sev.as_str()
                    && prev.sync_root_id == update.sync_root_id
                    && prev.summary == update.summary
                    && prev.details == update.details
                    && fingerprint_unchanged;
                if wake_until_changed {
                    conn.execute(
                        "UPDATE alert_incidents
                         SET kind = ?2,
                             severity = ?3,
                             sync_root_id = ?4,
                             summary = ?5,
                             details = ?6,
                             occurrence_count = occurrence_count + 1,
                             last_seen_at = ?7,
                             snoozed_until = NULL,
                             next_notify_at = ?8,
                             updated_at = ?7,
                             fingerprint = COALESCE(?9, fingerprint),
                             auto_quiet_after_initial = 0
                         WHERE incident_key = ?1;",
                        params![
                            update.incident_key,
                            update.kind.as_str(),
                            effective_sev.as_str(),
                            update.sync_root_id,
                            update.summary,
                            update.details,
                            now_str,
                            initial_due_str,
                            update.fingerprint,
                        ],
                    )?;
                } else if !completely_unchanged {
                    conn.execute(
                        "UPDATE alert_incidents
                         SET kind = ?2,
                             severity = ?3,
                             sync_root_id = ?4,
                             summary = ?5,
                             details = ?6,
                             occurrence_count = occurrence_count + 1,
                             last_seen_at = ?7,
                             updated_at = ?7,
                             fingerprint = COALESCE(?8, fingerprint),
                             auto_quiet_after_initial = 0
                         WHERE incident_key = ?1;",
                        params![
                            update.incident_key,
                            update.kind.as_str(),
                            effective_sev.as_str(),
                            update.sync_root_id,
                            update.summary,
                            update.details,
                            now_str,
                            update.fingerprint,
                        ],
                    )?;
                }
            }
            Some(ref prev) => {
                let same_semantic =
                    match (prev.fingerprint.as_deref(), update.fingerprint.as_deref()) {
                        (Some(a), Some(b)) => a == b,
                        _ => prev.summary == update.summary && prev.details == update.details,
                    };
                let flapping_next_notify = if same_semantic && reopen_cooldown_secs > 0 {
                    prev.last_notified_at
                        .as_deref()
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| dt.with_timezone(&Utc))
                        .and_then(|last_notified| {
                            let cooldown_until =
                                last_notified + Duration::seconds(reopen_cooldown_secs as i64);
                            (now < cooldown_until).then(|| cooldown_until.max(coalesce_due))
                        })
                } else {
                    None
                };

                if let Some(next_notify) = flapping_next_notify {
                    let next_notify_str = format_utc(next_notify);
                    // Preserve `resolved_notified_at` across suppressed flapping reopens so a
                    // subsequent resolve does not emit a spurious `[Resolved] All Clear` email
                    // when no new error alert was delivered in the meantime; `resolved_notified_at`
                    // is cleared inside `mark_alert_incidents_delivered` once a fresh email sends.
                    conn.execute(
                        "UPDATE alert_incidents
                         SET kind = ?2,
                             severity = ?3,
                             status = 'open',
                             sync_root_id = ?4,
                             summary = ?5,
                             details = ?6,
                             occurrence_count = ?7,
                             last_seen_at = ?8,
                             next_notify_at = ?9,
                             retry_count = 0,
                             last_delivery_error = NULL,
                             snoozed_until = NULL,
                             resolved_at = NULL,
                             updated_at = ?8,
                             fingerprint = COALESCE(?10, fingerprint),
                             auto_quiet_after_initial = 0
                         WHERE incident_key = ?1;",
                        params![
                            update.incident_key,
                            update.kind.as_str(),
                            update.severity.as_str(),
                            update.sync_root_id,
                            update.summary,
                            update.details,
                            prev.occurrence_count.saturating_add(1),
                            now_str,
                            next_notify_str,
                            update.fingerprint,
                        ],
                    )?;
                } else {
                    // Re-opening a previously resolved incident starts fresh.
                    conn.execute(
                        "UPDATE alert_incidents
                         SET kind = ?2,
                             severity = ?3,
                             status = 'open',
                             sync_root_id = ?4,
                             summary = ?5,
                             details = ?6,
                             occurrence_count = 1,
                             first_opened_at = ?7,
                             last_seen_at = ?7,
                             initial_notified_at = NULL,
                             last_notified_at = NULL,
                             next_notify_at = ?8,
                             retry_count = 0,
                             last_delivery_error = NULL,
                             snoozed_until = NULL,
                             resolved_at = NULL,
                             resolved_notified_at = NULL,
                             updated_at = ?7,
                             fingerprint = ?9,
                             auto_quiet_after_initial = 0
                         WHERE incident_key = ?1;",
                        params![
                            update.incident_key,
                            update.kind.as_str(),
                            update.severity.as_str(),
                            update.sync_root_id,
                            update.summary,
                            update.details,
                            now_str,
                            initial_due_str,
                            update.fingerprint,
                        ],
                    )?;
                }
            }
            None => {
                conn.execute(
                    "INSERT INTO alert_incidents (
                        incident_key, kind, severity, status, sync_root_id, summary, details,
                        occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                        last_notified_at, next_notify_at, retry_count, last_delivery_error,
                        snoozed_until, resolved_at, resolved_notified_at, updated_at,
                        fingerprint, auto_quiet_after_initial
                     ) VALUES (
                        ?1, ?2, ?3, 'open', ?4, ?5, ?6,
                        1, ?7, ?7, NULL,
                        NULL, ?8, 0, NULL,
                        NULL, NULL, NULL, ?7,
                        ?9, 0
                     );",
                    params![
                        update.incident_key,
                        update.kind.as_str(),
                        update.severity.as_str(),
                        update.sync_root_id,
                        update.summary,
                        update.details,
                        now_str,
                        initial_due_str,
                        update.fingerprint,
                    ],
                )?;
            }
        }

        conn.query_row(
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
             FROM alert_incidents
             WHERE incident_key = ?1;",
            params![update.incident_key],
            row_to_alert_incident,
        )?
    }

    /// Marks an open alert incident resolved, auto-pruning resolved history to `<= 200` rows.
    /// Returns `true` when an open incident transitioned to resolved.
    pub fn resolve_alert_incident(
        &self,
        incident_key: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok(false);
        }
        let now_str = format_utc(now);
        let changed = conn.execute(
            "UPDATE alert_incidents
             SET status = 'resolved',
                 resolved_at = ?2,
                 retry_count = 0,
                 next_notify_at = NULL,
                 snoozed_until = NULL,
                 updated_at = ?2
             WHERE incident_key = ?1 AND status = 'open';",
            params![incident_key, now_str],
        )?;
        if changed > 0 {
            prune_resolved_alert_incidents_conn(&conn)?;
            refresh_alert_hint_under_writer_lock(&conn, self.hint(TableHint::OpenAlertIncidents));
        }
        Ok(changed > 0)
    }

    /// Resolves all open incidents whose `incident_key` starts with `prefix` and is NOT in `active_keys`.
    pub fn resolve_alert_incidents_by_prefix_except(
        &self,
        prefix: &str,
        active_keys: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok(0);
        }
        let mut stmt =
            conn.prepare_cached("SELECT incident_key FROM alert_incidents WHERE status = 'open';")?;
        let mut rows = stmt.query([])?;
        let mut saw_any_open = false;
        let mut to_resolve = Vec::new();
        while let Some(row) = rows.next()? {
            saw_any_open = true;
            let key: String = row.get(0)?;
            if key.starts_with(prefix) && !active_keys.contains(&key) {
                to_resolve.push(key);
            }
        }
        drop(rows);
        drop(stmt);

        if to_resolve.is_empty() {
            if !saw_any_open {
                refresh_alert_hint_under_writer_lock(
                    &conn,
                    self.hint(TableHint::OpenAlertIncidents),
                );
            }
            return Ok(0);
        }
        let now_str = format_utc(now);
        let mut resolved = 0usize;
        for key in &to_resolve {
            let changed = conn.execute(
                "UPDATE alert_incidents
                 SET status = 'resolved',
                     resolved_at = ?2,
                     retry_count = 0,
                     next_notify_at = NULL,
                     snoozed_until = NULL,
                     updated_at = ?2
                 WHERE incident_key = ?1 AND status = 'open';",
                params![key, now_str],
            )?;
            resolved += changed;
        }
        if resolved > 0 {
            prune_resolved_alert_incidents_conn(&conn)?;
            refresh_alert_hint_under_writer_lock(&conn, self.hint(TableHint::OpenAlertIncidents));
        }
        Ok(resolved)
    }

    /// Lists all currently open alert incidents (uses dedicated WAL read connection + lock-free hint).
    pub fn list_open_alert_incidents(&self) -> Result<Vec<AlertIncident>, DbError> {
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
             FROM alert_incidents
             WHERE status = 'open'
             ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END, first_opened_at ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_alert_incident(row)??);
        }
        Ok(out)
    }

    /// Lists resolved incidents that had previously been emailed (`initial_notified_at IS NOT NULL`)
    /// and have not yet emitted a "Resolved / All Clear" confirmation (`resolved_notified_at IS NULL`).
    pub fn list_pending_resolved_alert_notifications(&self) -> Result<Vec<AlertIncident>, DbError> {
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok(Vec::new());
        }
        let token = self.hint(TableHint::OpenAlertIncidents).begin_read();
        let mut conn = self.lock_read_conn();
        // Run both the pending-resolved query and the empty-table check inside a single
        // DEFERRED read snapshot so a concurrent open -> resolved transition cannot split across
        // two WAL snapshots and clear the hint while a "Resolved / All Clear" notice is pending.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)?;
        let out = {
            let mut stmt = tx.prepare_cached(
                "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                        occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                        last_notified_at, next_notify_at, retry_count, last_delivery_error,
                        snoozed_until, resolved_at, resolved_notified_at, updated_at,
                        fingerprint, auto_quiet_after_initial
                 FROM alert_incidents
                 WHERE status = 'resolved'
                   AND initial_notified_at IS NOT NULL
                   AND resolved_notified_at IS NULL
                 ORDER BY resolved_at ASC;",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(row_to_alert_incident(row)??);
            }
            out
        };
        if out.is_empty() {
            let still_pending: bool = tx
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM alert_incidents
                        WHERE status = 'open'
                           OR (status = 'resolved' AND initial_notified_at IS NOT NULL AND resolved_notified_at IS NULL)
                        LIMIT 1
                    );",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !still_pending {
                self.hint(TableHint::OpenAlertIncidents)
                    .clear_if_unchanged(token);
            }
        }
        tx.finish()?;
        Ok(out)
    }

    /// Lists alert incidents for CLI/UI inspection (open first, optionally followed by recent resolved).
    pub fn list_alert_incidents(
        &self,
        include_resolved: bool,
        limit: usize,
    ) -> Result<Vec<AlertIncident>, DbError> {
        if limit == 0 || (!include_resolved && !self.may_have(TableHint::OpenAlertIncidents)) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let sql = if include_resolved {
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
             FROM alert_incidents
             ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END,
                      CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                      updated_at DESC
             LIMIT ?1;"
        } else {
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
             FROM alert_incidents
             WHERE status = 'open'
             ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                      first_opened_at ASC
             LIMIT ?1;"
        };
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query([limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_alert_incident(row)??);
        }
        Ok(out)
    }

    /// Returns `(total_open_incidents, active_unsnoozed_open_incidents)`.
    pub fn count_open_alert_incidents(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(usize, usize), DbError> {
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok((0, 0));
        }
        let open = self.list_open_alert_incidents()?;
        let total = open.len();
        let unsnoozed = open.iter().filter(|i| !i.is_snoozed_at(now)).count();
        Ok((total, unsnoozed))
    }

    /// Snoozes/acknowledges an open incident for `snooze_secs`.
    pub fn snooze_alert_incident(
        &self,
        incident_key: &str,
        snooze_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        let until_str = format_utc(now + Duration::seconds(snooze_secs as i64));
        self.set_alert_incident_snoozed_until(incident_key, &until_str, now)
    }

    /// Acknowledges an open incident until its summary or details change (suppressing daily
    /// repeat emails for accepted static issues while automatically re-alerting on any change).
    pub fn acknowledge_alert_incident_until_changed(
        &self,
        incident_key: &str,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        self.set_alert_incident_snoozed_until(
            incident_key,
            crate::alerts::ALERT_SNOOZE_UNTIL_CHANGED,
            now,
        )
    }

    fn set_alert_incident_snoozed_until(
        &self,
        incident_key: &str,
        snoozed_until_value: &str,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let changed = conn.execute(
            "UPDATE alert_incidents
             SET snoozed_until = ?2,
                 updated_at = ?3
             WHERE incident_key = ?1 AND status = 'open';",
            params![incident_key, snoozed_until_value, now_str],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!(
                "no open alert incident found with key `{incident_key}`"
            )));
        }
        conn.query_row(
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
             FROM alert_incidents
             WHERE incident_key = ?1;",
            params![incident_key],
            row_to_alert_incident,
        )?
    }

    /// Advances delivery timestamps and schedules the next consolidated reminder ONLY after
    /// transport delivery succeeds. Never auto-snoozes incidents — only explicit user
    /// `alerts ack <KEY> --until-changed` or `--for <duration>` sets `snoozed_until`.
    pub fn mark_alert_incidents_delivered(
        &self,
        incident_keys: &[String],
        next_notify_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        if incident_keys.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let now_str = format_utc(now);
        let next_str = format_utc(next_notify_at);
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE alert_incidents
                 SET initial_notified_at = COALESCE(initial_notified_at, ?2),
                     last_notified_at = ?2,
                     next_notify_at = CASE
                         WHEN kind = 'disk_health' THEN NULL
                         ELSE ?3
                     END,
                     resolved_notified_at = NULL,
                     retry_count = 0,
                     last_delivery_error = NULL,
                     updated_at = ?2
                 WHERE incident_key = ?1 AND status = 'open';",
            )?;
            for key in incident_keys {
                stmt.execute(params![key, now_str, next_str])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// One-shot startup migration for open incidents previously auto-quieted (`auto_quiet_after_initial = 1`):
    /// clears `auto_quiet_after_initial = 0`, and when `snoozed_until = 'until_changed'`, clears
    /// `snoozed_until` and schedules `next_notify_at = now + 60s` so unacknowledged errors resume
    /// daily consolidated reminders (while preserving explicit user `--until-changed` acks where
    /// `auto_quiet_after_initial = 0` and preserving explicit timed snoozes).
    pub fn clear_legacy_auto_quiet_incidents(&self, now: DateTime<Utc>) -> Result<usize, DbError> {
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let resume_due_str = format_utc(now + Duration::seconds(60));
        let changed = conn.execute(
            "UPDATE alert_incidents
             SET auto_quiet_after_initial = 0,
                 snoozed_until = CASE
                     WHEN snoozed_until = ?1 THEN NULL
                     ELSE snoozed_until
                 END,
                 next_notify_at = CASE
                     WHEN snoozed_until = ?1 THEN ?2
                     ELSE next_notify_at
                 END,
                 updated_at = ?3
             WHERE status = 'open' AND auto_quiet_after_initial = 1;",
            params![
                crate::alerts::ALERT_SNOOZE_UNTIL_CHANGED,
                resume_due_str,
                now_str
            ],
        )?;
        if changed > 0 {
            refresh_alert_hint_under_writer_lock(&conn, self.hint(TableHint::OpenAlertIncidents));
        }
        Ok(changed)
    }

    /// One-shot idempotent startup migration clearing pre-existing 24-hour daily reminder timers
    /// on already-alerted `disk_health` incidents (`next_notify_at > last_notified_at + 1h` with
    /// `retry_count = 0`) so disk warnings stay quiet until they deteriorate/change and appear
    /// only in the weekly status report. Preserves pending 10s deterioration wakeups and
    /// failed-delivery retry backoffs (`retry_count > 0`).
    pub fn clear_legacy_disk_health_daily_reminders(
        &self,
        now: DateTime<Utc>,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::OpenAlertIncidents) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT incident_key, last_notified_at, next_notify_at
             FROM alert_incidents
             WHERE status = 'open'
               AND kind = 'disk_health'
               AND initial_notified_at IS NOT NULL
               AND next_notify_at IS NOT NULL
               AND retry_count = 0;",
        )?;
        let mut rows = stmt.query([])?;
        let mut to_clear = Vec::new();
        while let Some(row) = rows.next()? {
            let key: String = row.get(0)?;
            let last_raw: Option<String> = row.get(1)?;
            let next_raw: Option<String> = row.get(2)?;
            let is_legacy_daily = match (last_raw.as_deref(), next_raw.as_deref()) {
                (Some(l), Some(n)) => match (
                    DateTime::parse_from_rfc3339(l).ok(),
                    DateTime::parse_from_rfc3339(n).ok(),
                ) {
                    (Some(ldt), Some(ndt)) => ndt.signed_duration_since(ldt).num_seconds() > 3600,
                    _ => false,
                },
                _ => false,
            };
            if is_legacy_daily {
                to_clear.push(key);
            }
        }
        drop(rows);
        drop(stmt);

        if to_clear.is_empty() {
            return Ok(0);
        }
        let now_str = format_utc(now);
        let mut cleared = 0usize;
        for key in &to_clear {
            cleared += conn.execute(
                "UPDATE alert_incidents
                 SET next_notify_at = NULL,
                     updated_at = ?2
                 WHERE incident_key = ?1 AND status = 'open' AND kind = 'disk_health';",
                params![key, now_str],
            )?;
        }
        if cleared > 0 {
            refresh_alert_hint_under_writer_lock(&conn, self.hint(TableHint::OpenAlertIncidents));
        }
        Ok(cleared)
    }

    /// Records a failed alert email delivery attempt without advancing `initial_notified_at` /
    /// `last_notified_at`, scheduling durable backoff (`5m -> 15m -> 1h`) that survives restarts.
    pub fn mark_alert_incidents_delivery_failed(
        &self,
        incident_keys: &[String],
        error_message: &str,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        if incident_keys.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let now_str = format_utc(now);
        let safe_err = redact_sensitive_text(&crate::truncate_utf8(error_message, 400));
        let tx = conn.transaction()?;
        for key in incident_keys {
            let cur_retries: i64 = tx
                .query_row(
                    "SELECT retry_count FROM alert_incidents WHERE incident_key = ?1;",
                    params![key],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(0);
            let backoff = delivery_retry_backoff_secs(cur_retries.max(0) as u32);
            let next_retry_str = format_utc(now + Duration::seconds(backoff as i64));
            tx.execute(
                "UPDATE alert_incidents
                 SET retry_count = retry_count + 1,
                     next_notify_at = ?2,
                     last_delivery_error = ?3,
                     updated_at = ?4
                 WHERE incident_key = ?1
                   AND (
                       status = 'open'
                       OR (status = 'resolved' AND initial_notified_at IS NOT NULL AND resolved_notified_at IS NULL)
                   );",
                params![key, next_retry_str, safe_err, now_str],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Marks resolved incidents as having emitted (or skipped) their "Resolved / All Clear" notice.
    pub fn mark_alert_incidents_resolved_notified(
        &self,
        incident_keys: &[String],
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        if incident_keys.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let now_str = format_utc(now);
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE alert_incidents
                 SET resolved_notified_at = ?2,
                     next_notify_at = NULL,
                     last_delivery_error = NULL,
                     updated_at = ?2
                 WHERE incident_key = ?1;",
            )?;
            for key in incident_keys {
                stmt.execute(params![key, now_str])?;
            }
        }
        tx.commit()?;
        prune_resolved_alert_incidents_conn(&conn)?;
        refresh_alert_hint_under_writer_lock(&conn, self.hint(TableHint::OpenAlertIncidents));
        Ok(())
    }

    /// Appends one entry to the ring-buffered (`<= 100` rows) `alert_delivery_log`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_alert_delivery(
        &self,
        kind: &str,
        transport: &str,
        recipients: &[String],
        incident_keys: &[String],
        succeeded: bool,
        error_kind: Option<&str>,
        error_message: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let recips_str = recipients.join(", ");
        let keys_json = serde_json::to_string(incident_keys).unwrap_or_else(|_| "[]".to_string());
        let safe_err = error_message.map(|m| redact_sensitive_text(&crate::truncate_utf8(m, 400)));
        conn.execute(
            "INSERT INTO alert_delivery_log (
                sent_at, kind, transport, recipients, incident_keys, succeeded, error_kind, error_message
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            params![
                now_str,
                kind,
                transport,
                recips_str,
                keys_json,
                i64::from(succeeded),
                error_kind,
                safe_err,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Collects per-root file counts, backed-up byte totals, pending conflicts, rejected upload
    /// counts, and latest activity timestamps using the read-only WAL connection so live uploads
    /// and IPC are never stalled behind report generation.
    pub fn collect_root_report_aggregates(
        &self,
    ) -> Result<HashMap<i64, RootReportAggregate>, DbError> {
        let conn = self.lock_read_conn();
        let mut out: HashMap<i64, RootReportAggregate> = HashMap::new();

        {
            let mut stmt = conn.prepare_cached(
                "SELECT
                    sync_root_id,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN size > 0 THEN size ELSE 0 END), 0),
                    SUM(CASE WHEN sync_state = 'conflict_pending_user' THEN 1 ELSE 0 END),
                    MAX(last_synced_at),
                    MAX(updated_at)
                 FROM tracked_items
                 WHERE item_type = 'file'
                 GROUP BY sync_root_id;",
            )?;
            let rows = stmt.query_map([], |row| {
                let root_id: i64 = row.get(0)?;
                let files_count: i64 = row.get(1)?;
                let total_bytes: i64 = row.get(2)?;
                let conflicts: i64 = row.get(3)?;
                let last_synced_at: Option<String> = row.get(4)?;
                let last_updated_at: Option<String> = row.get(5)?;
                Ok((
                    root_id,
                    files_count.max(0) as u64,
                    total_bytes.max(0) as u64,
                    conflicts.max(0) as u64,
                    last_synced_at,
                    last_updated_at,
                ))
            })?;
            for row in rows {
                let (
                    root_id,
                    files_count,
                    total_bytes,
                    pending_conflicts,
                    last_synced_at,
                    last_updated_at,
                ) = row?;
                let entry = out.entry(root_id).or_default();
                entry.files_count = files_count;
                entry.total_bytes = total_bytes;
                entry.pending_conflicts = pending_conflicts;
                entry.last_synced_at = last_synced_at;
                entry.last_updated_at = last_updated_at;
            }
        }

        if self.may_have(TableHint::RejectedUploads) {
            let mut stmt = conn.prepare_cached(
                "SELECT sync_root_id, COUNT(*)
                 FROM rejected_uploads
                 GROUP BY sync_root_id;",
            )?;
            let rows = stmt.query_map([], |row| {
                let root_id: i64 = row.get(0)?;
                let count: i64 = row.get(1)?;
                Ok((root_id, count.max(0) as u64))
            })?;
            for row in rows {
                let (root_id, count) = row?;
                out.entry(root_id).or_default().rejected_count = count;
            }
        }

        {
            let mut stmt = conn.prepare_cached(
                "SELECT sync_root_id, MAX(created_at)
                 FROM activity_log
                 WHERE sync_root_id IS NOT NULL
                 GROUP BY sync_root_id;",
            )?;
            let rows = stmt.query_map([], |row| {
                let root_id: i64 = row.get(0)?;
                let last_act: Option<String> = row.get(1)?;
                Ok((root_id, last_act))
            })?;
            for row in rows {
                let (root_id, last_act) = row?;
                out.entry(root_id).or_default().last_activity_at = last_act;
            }
        }

        Ok(out)
    }

    /// Counts successful operational alert deliveries (`alert`, `reminder`, `resolved`) since `since`
    /// for rolling hourly flood-cap enforcement.
    pub fn count_successful_alert_deliveries_since(
        &self,
        since: DateTime<Utc>,
    ) -> Result<usize, DbError> {
        let conn = self.lock_read_conn();
        let since_str = format_utc(since);
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM alert_delivery_log
             WHERE succeeded = 1
               AND sent_at >= ?1
               AND kind IN ('alert', 'reminder', 'resolved');",
            params![since_str],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// Returns the most recent delivery log entry (if any).
    pub fn latest_alert_delivery(&self) -> Result<Option<AlertDeliveryRecord>, DbError> {
        let conn = self.lock_read_conn();
        conn.query_row(
            "SELECT id, sent_at, kind, transport, recipients, incident_keys, succeeded, error_kind, error_message
             FROM alert_delivery_log
             ORDER BY id DESC
             LIMIT 1;",
            [],
            |row| {
                let keys_json: String = row.get(5)?;
                let incident_keys =
                    serde_json::from_str::<Vec<String>>(&keys_json).unwrap_or_default();
                let succ_int: i64 = row.get(6)?;
                Ok(AlertDeliveryRecord {
                    id: row.get(0)?,
                    sent_at: row.get(1)?,
                    kind: row.get(2)?,
                    transport: row.get(3)?,
                    recipients: row.get(4)?,
                    incident_keys,
                    succeeded: succ_int != 0,
                    error_kind: row.get(7)?,
                    error_message: row.get(8)?,
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    pub fn alert_delivery_log_count(&self) -> Result<i64, DbError> {
        let conn = self.lock_read_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM alert_delivery_log;", [], |r| r.get(0))?)
    }

    pub fn list_recent_alert_deliveries(
        &self,
        limit: usize,
    ) -> Result<Vec<AlertDeliveryRecord>, DbError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sent_at, kind, transport, recipients, incident_keys, succeeded, error_kind, error_message
             FROM alert_delivery_log
             ORDER BY id DESC
             LIMIT ?1;",
        )?;
        let mut rows = stmt.query([limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let keys_json: String = row.get(5)?;
            let incident_keys = serde_json::from_str::<Vec<String>>(&keys_json).unwrap_or_default();
            let succ_int: i64 = row.get(6)?;
            out.push(AlertDeliveryRecord {
                id: row.get(0)?,
                sent_at: row.get(1)?,
                kind: row.get(2)?,
                transport: row.get(3)?,
                recipients: row.get(4)?,
                incident_keys,
                succeeded: succ_int != 0,
                error_kind: row.get(7)?,
                error_message: row.get(8)?,
            });
        }
        Ok(out)
    }
}

fn prune_resolved_alert_incidents_conn(conn: &rusqlite::Connection) -> Result<usize, DbError> {
    let deleted = conn.execute(
        "DELETE FROM alert_incidents
         WHERE incident_key IN (
             SELECT incident_key FROM alert_incidents
             WHERE status = 'resolved'
               AND (initial_notified_at IS NULL OR resolved_notified_at IS NOT NULL)
             ORDER BY updated_at DESC
             LIMIT -1 OFFSET ?1
         );",
        [ALERT_INCIDENTS_MAX_RESOLVED_ROWS as i64],
    )?;
    Ok(deleted)
}

fn refresh_alert_hint_under_writer_lock(
    conn: &rusqlite::Connection,
    hint: &super::AtomicTableNonEmptyHint,
) {
    let token = hint.begin_read();
    let still_pending: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM alert_incidents
                WHERE status = 'open'
                   OR (status = 'resolved' AND initial_notified_at IS NOT NULL AND resolved_notified_at IS NULL)
                LIMIT 1
            );",
            [],
            |r| r.get(0),
        )
        .unwrap_or(true);
    if !still_pending {
        hint.clear_if_unchanged(token);
    }
}

fn row_to_alert_incident(
    row: &rusqlite::Row<'_>,
) -> Result<Result<AlertIncident, DbError>, rusqlite::Error> {
    let kind_str: String = row.get(1)?;
    let sev_str: String = row.get(2)?;
    let status_str: String = row.get(3)?;
    let parsed = (|| -> Result<AlertIncident, DbError> {
        let kind = AlertIncidentKind::parse(&kind_str)
            .ok_or_else(|| DbError::InvalidEnum(format!("alert_incident.kind `{kind_str}`")))?;
        let severity = AlertIncidentSeverity::parse(&sev_str)
            .ok_or_else(|| DbError::InvalidEnum(format!("alert_incident.severity `{sev_str}`")))?;
        let status = AlertIncidentStatus::parse(&status_str)
            .ok_or_else(|| DbError::InvalidEnum(format!("alert_incident.status `{status_str}`")))?;
        Ok(AlertIncident {
            incident_key: row.get(0)?,
            kind,
            severity,
            status,
            sync_root_id: row.get(4)?,
            summary: row.get(5)?,
            details: row.get(6)?,
            occurrence_count: row.get(7)?,
            first_opened_at: row.get(8)?,
            last_seen_at: row.get(9)?,
            initial_notified_at: row.get(10)?,
            last_notified_at: row.get(11)?,
            next_notify_at: row.get(12)?,
            retry_count: row.get(13)?,
            last_delivery_error: row.get(14)?,
            snoozed_until: row.get(15)?,
            resolved_at: row.get(16)?,
            resolved_notified_at: row.get(17)?,
            updated_at: row.get(18)?,
            fingerprint: row.get(19)?,
            auto_quiet_after_initial: row.get::<_, i64>(20).unwrap_or(0) != 0,
        })
    })();
    Ok(parsed)
}
