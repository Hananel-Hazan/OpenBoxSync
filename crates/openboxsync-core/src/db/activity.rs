use super::{format_utc, ActivityLevel, DbError, StateStore};
use crate::alerts::AlertIncidentSeverity;
use crate::paths::AppPaths;
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub id: i64,
    pub created_at: String,
    pub level: ActivityLevel,
    pub category: String,
    pub sync_root_id: Option<i64>,
    pub box_id: Option<String>,
    pub rel_path: Option<String>,
    pub message: String,
    pub details_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewActivityEntry {
    pub level: ActivityLevel,
    pub category: String,
    pub sync_root_id: Option<i64>,
    pub box_id: Option<String>,
    pub rel_path: Option<String>,
    pub message: String,
    pub details_json: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityHistoryFilter {
    #[default]
    All,
    Uploads,
    Downloads,
    Errors,
    Skipped,
}

impl ActivityHistoryFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Uploads => "uploads",
            Self::Downloads => "downloads",
            Self::Errors => "errors",
            Self::Skipped => "skipped",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "uploads" | "upload" => Some(Self::Uploads),
            "downloads" | "download" => Some(Self::Downloads),
            "errors" | "error" | "warnings" | "warning" | "failed" => Some(Self::Errors),
            "skipped" | "skip" | "ignored" => Some(Self::Skipped),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityHistorySource {
    ActivityLog,
    RejectedUpload,
    AlertIncident,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityHistoryItemDto {
    pub source: ActivityHistorySource,
    pub source_id: String,
    pub timestamp: String,
    pub level: ActivityLevel,
    pub category: String,
    pub filter_bucket: ActivityHistoryFilter,
    pub sync_root_id: Option<i64>,
    pub root_name: Option<String>,
    pub rel_path: Option<String>,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryableItemTarget {
    pub sync_root_id: i64,
    pub rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityHistorySnapshotDto {
    pub filter: ActivityHistoryFilter,
    pub search: String,
    pub total_matching: usize,
    pub counts_all: usize,
    pub counts_uploads: usize,
    pub counts_downloads: usize,
    pub counts_errors: usize,
    pub counts_skipped: usize,
    pub retryable_failed_count: usize,
    pub retryable_targets: Vec<RetryableItemTarget>,
    pub items: Vec<ActivityHistoryItemDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteDiagnosticStats {
    pub quick_check_ok: bool,
    pub quick_check_summary: String,
    pub journal_mode: String,
    pub auto_vacuum: i64,
    pub page_count: i64,
    pub page_size: i64,
    pub freelist_count: i64,
    pub db_file_bytes: u64,
    pub wal_file_bytes: u64,
    pub shm_file_bytes: u64,
    pub table_counts: BTreeMap<String, i64>,
}

fn classify_activity_entry_bucket(entry: &ActivityEntry) -> ActivityHistoryFilter {
    let cat = entry.category.as_str();
    if cat == "upload_rejected"
        || cat == "circuit_breaker"
        || cat == "self_update_rolled_back"
        || cat == "conflict_pending_user"
        || cat == "read_only_preserved"
        || cat == "read_only_restored"
        || entry.level == ActivityLevel::Error
    {
        return ActivityHistoryFilter::Errors;
    }
    if cat == "upload_skipped_local"
        || cat == "scan_skipped_unreadable"
        || cat == "online_only_rename_skipped"
        || cat == "circuit_breaker_skipped"
        || cat == "windows_name_incompatible"
        || cat.contains("skip")
    {
        return ActivityHistoryFilter::Skipped;
    }
    if cat == "file_uploaded" || cat == "upload" || cat.contains("upload") {
        return ActivityHistoryFilter::Uploads;
    }
    if cat == "file_downloaded"
        || cat == "download"
        || cat == "restore_local"
        || cat.contains("download")
    {
        return ActivityHistoryFilter::Downloads;
    }
    if entry.level == ActivityLevel::Warn {
        return ActivityHistoryFilter::Errors;
    }
    ActivityHistoryFilter::All
}

fn matches_activity_filter(item: &ActivityHistoryItemDto, filter: ActivityHistoryFilter) -> bool {
    match filter {
        ActivityHistoryFilter::All => true,
        ActivityHistoryFilter::Errors => {
            item.filter_bucket == ActivityHistoryFilter::Errors
                || item.source == ActivityHistorySource::AlertIncident
        }
        other => item.filter_bucket == other,
    }
}

fn matches_activity_search(item: &ActivityHistoryItemDto, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    item.message.to_ascii_lowercase().contains(needle_lower)
        || item.category.to_ascii_lowercase().contains(needle_lower)
        || item
            .rel_path
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().contains(needle_lower))
        || item
            .root_name
            .as_deref()
            .is_some_and(|r| r.to_ascii_lowercase().contains(needle_lower))
}

impl StateStore {
    // --- activity_log ---

    pub fn log_activity(&self, entry: &NewActivityEntry) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO activity_log (
                created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            params![
                now,
                entry.level.as_str(),
                entry.category,
                entry.sync_root_id,
                entry.box_id,
                entry.rel_path,
                entry.message,
                entry.details_json,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn activity_log_count(&self) -> Result<i64, DbError> {
        let conn = self.lock_read_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM activity_log;", [], |r| r.get(0))?)
    }

    pub fn recent_activity(&self, limit: usize) -> Result<Vec<ActivityEntry>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT id, created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
             FROM activity_log
             ORDER BY id DESC
             LIMIT ?1;",
        )?;
        let mut rows = stmt.query([limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let level_str: String = row.get(2)?;
            out.push(ActivityEntry {
                id: row.get(0)?,
                created_at: row.get(1)?,
                level: ActivityLevel::parse(&level_str)?,
                category: row.get(3)?,
                sync_root_id: row.get(4)?,
                box_id: row.get(5)?,
                rel_path: row.get(6)?,
                message: row.get(7)?,
                details_json: row.get(8)?,
            });
        }
        Ok(out)
    }

    /// Lists the most recent `activity_log` entries whose `category` matches any element of
    /// `categories`, ordered newest-first (`id DESC`).
    pub fn recent_activity_by_categories(
        &self,
        categories: &[&str],
        limit: usize,
    ) -> Result<Vec<ActivityEntry>, DbError> {
        if categories.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let placeholders = (1..=categories.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let limit_idx = categories.len() + 1;
        let sql = format!(
            "SELECT id, created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
             FROM activity_log
             WHERE category IN ({placeholders})
             ORDER BY id DESC
             LIMIT ?{limit_idx};"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut dyn_params: Vec<rusqlite::types::Value> = categories
            .iter()
            .map(|c| rusqlite::types::Value::Text((*c).to_string()))
            .collect();
        dyn_params.push(rusqlite::types::Value::Integer(limit as i64));
        let mut rows = stmt.query(rusqlite::params_from_iter(dyn_params))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let level_str: String = row.get(2)?;
            out.push(ActivityEntry {
                id: row.get(0)?,
                created_at: row.get(1)?,
                level: ActivityLevel::parse(&level_str)?,
                category: row.get(3)?,
                sync_root_id: row.get(4)?,
                box_id: row.get(5)?,
                rel_path: row.get(6)?,
                message: row.get(7)?,
                details_json: row.get(8)?,
            });
        }
        Ok(out)
    }

    pub fn prune_activity_log(&self, max_rows: usize) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM activity_log
             WHERE id IN (
                 SELECT id FROM activity_log
                 ORDER BY id DESC
                 LIMIT -1 OFFSET ?1
             );",
            [max_rows as i64],
        )?;
        Ok(deleted)
    }

    /// Collects path-free SQLite integrity (`PRAGMA quick_check`), pragma metrics, file sizes,
    /// and bounded table row counts for diagnostics bundles.
    pub fn collect_sqlite_diagnostic_stats(
        &self,
        paths: &AppPaths,
    ) -> Result<SqliteDiagnosticStats, DbError> {
        let conn = self.lock_read_conn();
        let quick_rows: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA quick_check(10);")?;
            let mut rows = stmt.query([])?;
            let mut lines = Vec::new();
            while let Some(row) = rows.next()? {
                lines.push(row.get::<_, String>(0)?);
            }
            lines
        };
        let quick_check_ok = quick_rows.len() == 1 && quick_rows[0].eq_ignore_ascii_case("ok");
        let quick_check_summary = if quick_rows.is_empty() {
            "empty".to_string()
        } else {
            quick_rows.join("; ")
        };

        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap_or_else(|_| "unknown".to_string());
        let auto_vacuum: i64 = conn
            .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
            .unwrap_or(0);
        let page_count: i64 = conn
            .query_row("PRAGMA page_count;", [], |r| r.get(0))
            .unwrap_or(0);
        let page_size: i64 = conn
            .query_row("PRAGMA page_size;", [], |r| r.get(0))
            .unwrap_or(0);
        let freelist_count: i64 = conn
            .query_row("PRAGMA freelist_count;", [], |r| r.get(0))
            .unwrap_or(0);

        let mut table_counts = BTreeMap::new();
        for table in [
            "sync_roots",
            "tracked_items",
            "transfer_sessions",
            "exclusion_rules",
            "global_ignore_rules",
            "global_ignore_presets",
            "activity_log",
            "rejected_uploads",
            "alert_incidents",
            "alert_delivery_log",
            "pinned_items",
            "dirty_staging_files",
            "pending_operations",
            "split_backups",
        ] {
            let sql = format!("SELECT COUNT(*) FROM {table};");
            if let Ok(cnt) = conn.query_row(&sql, [], |r| r.get::<_, i64>(0)) {
                table_counts.insert(table.to_string(), cnt);
            }
        }
        drop(conn);

        let db_path = paths.db_path();
        let db_file_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
        let wal_path = std::path::PathBuf::from(format!("{}-wal", db_path.display()));
        let shm_path = std::path::PathBuf::from(format!("{}-shm", db_path.display()));
        let wal_file_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let shm_file_bytes = std::fs::metadata(&shm_path).map(|m| m.len()).unwrap_or(0);

        Ok(SqliteDiagnosticStats {
            quick_check_ok,
            quick_check_summary,
            journal_mode,
            auto_vacuum,
            page_count,
            page_size,
            freelist_count,
            db_file_bytes,
            wal_file_bytes,
            shm_file_bytes,
            table_counts,
        })
    }

    /// Queries a unified, searchable, newest-first history across bounded `activity_log`,
    /// `rejected_uploads`, and open `alert_incidents` strictly on the WAL read connection.
    pub fn query_activity_history(
        &self,
        filter: ActivityHistoryFilter,
        search: Option<&str>,
        limit: usize,
    ) -> Result<ActivityHistorySnapshotDto, DbError> {
        let effective_limit = limit.clamp(1, 1000);
        let search_trimmed = search.unwrap_or("").trim().to_string();
        let needle_lower = search_trimmed.to_ascii_lowercase();

        let roots = self.list_sync_roots()?;
        let root_names: HashMap<i64, String> =
            roots.iter().map(|r| (r.id, r.name.clone())).collect();

        let activity_entries = self.recent_activity(1000)?;
        let rejected_uploads = self.list_recent_rejected_uploads(500)?;
        let open_incidents = self.list_alert_incidents(false, 200)?;

        let mut merged: Vec<ActivityHistoryItemDto> = Vec::with_capacity(
            activity_entries.len() + rejected_uploads.len() + open_incidents.len(),
        );
        let mut retry_seen: HashSet<(i64, String)> = HashSet::new();
        let mut retryable_targets: Vec<RetryableItemTarget> = Vec::new();

        for r in &rejected_uploads {
            let is_permanent_skip = r.is_non_retryable_permanent_skip();
            if !is_permanent_skip {
                let key = (r.sync_root_id, r.rel_path.clone());
                if retry_seen.insert(key) {
                    retryable_targets.push(RetryableItemTarget {
                        sync_root_id: r.sync_root_id,
                        rel_path: r.rel_path.clone(),
                    });
                }
            }
            merged.push(ActivityHistoryItemDto {
                source: ActivityHistorySource::RejectedUpload,
                source_id: format!("rejected:{}", r.id),
                timestamp: r.updated_at.clone(),
                level: if is_permanent_skip {
                    ActivityLevel::Warn
                } else {
                    ActivityLevel::Error
                },
                category: format!("rejected:{}", r.reason.as_str()),
                filter_bucket: if is_permanent_skip {
                    ActivityHistoryFilter::Skipped
                } else {
                    ActivityHistoryFilter::Errors
                },
                sync_root_id: Some(r.sync_root_id),
                root_name: root_names.get(&r.sync_root_id).cloned(),
                rel_path: Some(r.rel_path.clone()),
                message: format!("[{}] {}", r.display_short_label(), r.message),
                retryable: !is_permanent_skip,
            });
        }

        // Also include failed OnlineOnly dirty staging files as retryable targets.
        for root in &roots {
            if let Ok(dirty_files) = self.list_dirty_staging_for_root(root.id) {
                for df in dirty_files {
                    if df.last_error.is_some()
                        || df.dirty_state == super::DirtyStagingState::Rejected
                    {
                        let key = (root.id, df.rel_path.clone());
                        if retry_seen.insert(key) {
                            retryable_targets.push(RetryableItemTarget {
                                sync_root_id: root.id,
                                rel_path: df.rel_path.clone(),
                            });
                        }
                    }
                }
            }
        }

        for inc in &open_incidents {
            let level = match inc.severity {
                AlertIncidentSeverity::Critical => ActivityLevel::Error,
                AlertIncidentSeverity::Warning => ActivityLevel::Warn,
            };
            merged.push(ActivityHistoryItemDto {
                source: ActivityHistorySource::AlertIncident,
                source_id: format!("incident:{}", inc.incident_key),
                timestamp: inc.last_seen_at.clone(),
                level,
                category: format!("alert:{}", inc.kind.as_str()),
                filter_bucket: ActivityHistoryFilter::Errors,
                sync_root_id: inc.sync_root_id,
                root_name: inc.sync_root_id.and_then(|id| root_names.get(&id).cloned()),
                rel_path: None,
                message: if inc.details.is_empty() {
                    inc.summary.clone()
                } else {
                    format!("{} ({})", inc.summary, inc.details)
                },
                retryable: false,
            });
        }

        for entry in activity_entries {
            let bucket = classify_activity_entry_bucket(&entry);
            let retryable = (entry.category == "upload_rejected"
                || entry.category == "upload_skipped_local")
                && entry.sync_root_id.is_some()
                && entry.rel_path.is_some();
            if retryable {
                if let (Some(rid), Some(ref rp)) = (entry.sync_root_id, &entry.rel_path) {
                    if retry_seen.insert((rid, rp.clone())) {
                        retryable_targets.push(RetryableItemTarget {
                            sync_root_id: rid,
                            rel_path: rp.clone(),
                        });
                    }
                }
            }
            let root_name = entry
                .sync_root_id
                .and_then(|id| root_names.get(&id).cloned());
            merged.push(ActivityHistoryItemDto {
                source: ActivityHistorySource::ActivityLog,
                source_id: format!("activity:{}", entry.id),
                timestamp: entry.created_at,
                level: entry.level,
                category: entry.category,
                filter_bucket: bucket,
                sync_root_id: entry.sync_root_id,
                root_name,
                rel_path: entry.rel_path,
                message: entry.message,
                retryable,
            });
        }

        // Sort newest-first by ISO-8601 UTC timestamp, breaking ties with rejected/incidents first.
        merged.sort_by(|a, b| {
            b.timestamp
                .cmp(&a.timestamp)
                .then_with(|| b.source_id.cmp(&a.source_id))
        });

        let mut counts_all = 0usize;
        let mut counts_uploads = 0usize;
        let mut counts_downloads = 0usize;
        let mut counts_errors = 0usize;
        let mut counts_skipped = 0usize;
        let mut filtered: Vec<ActivityHistoryItemDto> = Vec::new();

        for item in merged {
            if !matches_activity_search(&item, &needle_lower) {
                continue;
            }
            counts_all += 1;
            if matches_activity_filter(&item, ActivityHistoryFilter::Uploads) {
                counts_uploads += 1;
            }
            if matches_activity_filter(&item, ActivityHistoryFilter::Downloads) {
                counts_downloads += 1;
            }
            if matches_activity_filter(&item, ActivityHistoryFilter::Errors) {
                counts_errors += 1;
            }
            if matches_activity_filter(&item, ActivityHistoryFilter::Skipped) {
                counts_skipped += 1;
            }
            if matches_activity_filter(&item, filter) {
                filtered.push(item);
            }
        }

        let total_matching = filtered.len();
        filtered.truncate(effective_limit);

        Ok(ActivityHistorySnapshotDto {
            filter,
            search: search_trimmed,
            total_matching,
            counts_all,
            counts_uploads,
            counts_downloads,
            counts_errors,
            counts_skipped,
            retryable_failed_count: retryable_targets.len(),
            retryable_targets,
            items: filtered,
        })
    }
}
