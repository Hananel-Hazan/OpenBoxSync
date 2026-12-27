//! Crash-recovery journal tables: `unconfirmed_transfers`, `unconfirmed_moves`,
//! `withdrawn_uploads`, and `kept_folders`.
//!
//! Together these tables let OpenBoxSync survive an abrupt kill or power cut at any moment and
//! settle in-flight transfers, moves, withdrawn online-only uploads, and locally-preserved folders
//! cleanly on restart without duplicate conflicts or data loss.

use super::{format_utc, DbError, ItemType, StateStore, TableHint, TransferDirection};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::sync::{Arc, Condvar, Mutex};

// ============================================================================
// Unconfirmed Transfers
// ============================================================================

/// Entries normally live for the length of one transfer. What is left after this long belongs to
/// files that were removed before they could be sent.
const UNCONFIRMED_TRANSFER_MAX_AGE_DAYS: i64 = 30;

/// What becomes the tracked item once the transfer is known to have gone through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnconfirmedTransfer {
    pub direction: TransferDirection,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub sha1: String,
    /// `None` for a new file, which has no id until Box accepts it.
    pub box_id: Option<String>,
    /// The Box folder a new file is sent to.
    pub parent_box_id: Option<String>,
    /// Known in advance only for downloads.
    pub etag: Option<String>,
    pub remote_modified_at: Option<String>,
    pub size: u64,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<i64>,
    pub local_ino: Option<i64>,
    pub noted_at: DateTime<Utc>,
}

struct BatchSlot {
    done: Mutex<Option<Result<(), String>>>,
}

struct PendingBatchEntry {
    transfer: UnconfirmedTransfer,
    slot: Arc<BatchSlot>,
}

#[derive(Default)]
struct UnconfirmedBatcherState {
    flushing: bool,
    queue: Vec<PendingBatchEntry>,
}

/// Leader-follower group-commit batcher for durable `unconfirmed_transfers` notes.
///
/// The first caller arriving while idle immediately becomes leader (`0 ms` extra latency) and
/// commits in one `PRAGMA synchronous = FULL` transaction. Concurrent callers arriving during that
/// `fsync` enqueue onto `queue` and are committed together in ONE single durable transaction by the
/// next leader, collapsing `N` concurrent `ActiveTwoWay` `fsync`s into `1–2` while guaranteeing
/// every caller's row is durable on disk before returning.
pub(super) struct UnconfirmedBatcher {
    state: Mutex<UnconfirmedBatcherState>,
    cv: Condvar,
}

impl UnconfirmedBatcher {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(UnconfirmedBatcherState::default()),
            cv: Condvar::new(),
        }
    }
}

struct FlushLeaderGuard<'a> {
    batcher: &'a UnconfirmedBatcher,
    waiters: Vec<Arc<BatchSlot>>,
    completed: bool,
}

impl Drop for FlushLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            for slot in &self.waiters {
                *slot.done.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(Err("unconfirmed transfer batch commit aborted".to_string()));
            }
        }
        let mut st = self.batcher.state.lock().unwrap_or_else(|e| e.into_inner());
        st.flushing = false;
        self.batcher.cv.notify_all();
    }
}

impl StateStore {
    /// Notes a transfer that is about to take effect. The note is on disk when this returns.
    ///
    /// Backup folders are left out: there the local file always wins, so nothing has to be told
    /// apart, and bulk backups keep their write rate. Downloads into an online-only folder are only
    /// a cache.
    pub fn note_unconfirmed_transfer(&self, transfer: &UnconfirmedTransfer) -> Result<(), DbError> {
        let mut st = self
            .unconfirmed_batcher
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !st.flushing {
            st.flushing = true;
            let mut batch = Vec::with_capacity(st.queue.len() + 1);
            let mut waiters = Vec::with_capacity(st.queue.len());
            for entry in st.queue.drain(..) {
                batch.push(entry.transfer);
                waiters.push(entry.slot);
            }
            drop(st);
            batch.push(transfer.clone());
            return self.commit_leader_unconfirmed_batch(&batch, waiters);
        }

        // Another thread is currently syncing a durable batch; enqueue and either let the next
        // leader commit us or become leader ourselves when the current flush finishes.
        let my_slot = Arc::new(BatchSlot {
            done: Mutex::new(None),
        });
        st.queue.push(PendingBatchEntry {
            transfer: transfer.clone(),
            slot: Arc::clone(&my_slot),
        });
        loop {
            if let Some(res) = my_slot
                .done
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                return res.map_err(|msg| DbError::Io(std::io::Error::other(msg)));
            }
            if !st.flushing {
                st.flushing = true;
                let mut batch = Vec::with_capacity(st.queue.len());
                let mut waiters = Vec::with_capacity(st.queue.len());
                for entry in st.queue.drain(..) {
                    batch.push(entry.transfer);
                    waiters.push(entry.slot);
                }
                drop(st);
                let commit_res = self.commit_leader_unconfirmed_batch(&batch, waiters);
                // Check our own slot first (in case another leader committed us before we woke).
                if let Some(res) = my_slot
                    .done
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    return res.map_err(|msg| DbError::Io(std::io::Error::other(msg)));
                }
                return commit_res;
            }
            st = self
                .unconfirmed_batcher
                .cv
                .wait(st)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    fn commit_leader_unconfirmed_batch(
        &self,
        batch: &[UnconfirmedTransfer],
        waiters: Vec<Arc<BatchSlot>>,
    ) -> Result<(), DbError> {
        let mut guard = FlushLeaderGuard {
            batcher: &self.unconfirmed_batcher,
            waiters,
            completed: false,
        };
        let res = if batch.is_empty() {
            Ok(())
        } else {
            self.note_unconfirmed_transfers_batch(batch)
        };
        let waiter_result = match &res {
            Ok(()) => Ok(()),
            Err(err) => Err(err.to_string()),
        };
        for slot in &guard.waiters {
            *slot.done.lock().unwrap_or_else(|e| e.into_inner()) = Some(waiter_result.clone());
        }
        guard.completed = true;
        drop(guard);
        res
    }

    /// Durably notes a batch of transfers in one single `PRAGMA synchronous = FULL` transaction.
    pub fn note_unconfirmed_transfers_batch(
        &self,
        transfers: &[UnconfirmedTransfer],
    ) -> Result<(), DbError> {
        if transfers.is_empty() {
            return Ok(());
        }
        let was_non_empty = self.may_have(TableHint::UnconfirmedTransfers);
        let mut conn = self.lock_conn_durable()?;
        let _hint = self
            .hint(TableHint::UnconfirmedTransfers)
            .begin_write_guard();
        let tx = conn.transaction()?;
        let mut inserted = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO unconfirmed_transfers (
                    sync_root_id, rel_path, direction, sha1, box_id, parent_box_id, etag,
                    remote_modified_at, size, local_mtime_ns, local_dev, local_ino, noted_at
                 )
                 SELECT id, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13 FROM sync_roots
                 WHERE id = ?1
                   AND sync_mode != 'backup_upload_only'
                   AND (?3 = 'upload' OR sync_mode != 'online_only');",
            )?;
            for transfer in transfers {
                inserted += stmt.execute(params![
                    transfer.sync_root_id,
                    transfer.rel_path.trim_matches('/'),
                    transfer.direction.as_str(),
                    transfer.sha1.to_ascii_lowercase(),
                    transfer.box_id,
                    transfer.parent_box_id,
                    transfer.etag,
                    transfer.remote_modified_at,
                    transfer.size as i64,
                    transfer.local_mtime_ns,
                    transfer.local_dev,
                    transfer.local_ino,
                    format_utc(transfer.noted_at),
                ])?;
            }
        }
        tx.commit()?;
        drop(_hint);
        if inserted == 0 && !was_non_empty {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(())
    }

    /// Whether Box holding `sha1` at `rel_path` is the result of an earlier upload from this
    /// computer whose outcome was never recorded.
    pub fn is_unconfirmed_upload(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        sha1: &str,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::UnconfirmedTransfers) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let found = conn
            .prepare_cached(
                "SELECT 1 FROM unconfirmed_transfers
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = 'upload' AND sha1 = ?3;",
            )?
            .query_row(
                params![
                    sync_root_id,
                    rel_path.trim_matches('/'),
                    sha1.to_ascii_lowercase()
                ],
                |_| Ok(()),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Unconfirmed transfers of one folder, oldest first.
    pub fn list_unconfirmed_transfers(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<UnconfirmedTransfer>, DbError> {
        if !self.may_have(TableHint::UnconfirmedTransfers) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path, direction, sha1, box_id, parent_box_id, etag, remote_modified_at,
                    size, local_mtime_ns, local_dev, local_ino, noted_at
             FROM unconfirmed_transfers WHERE sync_root_id = ?1 ORDER BY noted_at;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut transfers = Vec::new();
        while let Some(row) = rows.next()? {
            let direction: String = row.get(1)?;
            let size: i64 = row.get(7)?;
            let noted_at: String = row.get(11)?;
            transfers.push(UnconfirmedTransfer {
                direction: TransferDirection::parse(&direction)?,
                sync_root_id,
                rel_path: row.get(0)?,
                sha1: row.get(2)?,
                box_id: row.get(3)?,
                parent_box_id: row.get(4)?,
                etag: row.get(5)?,
                remote_modified_at: row.get(6)?,
                size: size.max(0) as u64,
                local_mtime_ns: row.get(8)?,
                local_dev: row.get(9)?,
                local_ino: row.get(10)?,
                noted_at: DateTime::parse_from_rfc3339(&noted_at)
                    .map(|t| t.with_timezone(&Utc))
                    .unwrap_or_default(),
            });
        }
        Ok(transfers)
    }

    pub fn forget_unconfirmed_transfer(
        &self,
        transfer: &UnconfirmedTransfer,
    ) -> Result<(), DbError> {
        if !self.may_have(TableHint::UnconfirmedTransfers) {
            return Ok(());
        }
        let conn = self.lock_conn();
        let changed = conn
            .prepare_cached(
                "DELETE FROM unconfirmed_transfers
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = ?3 AND sha1 = ?4;",
            )?
            .execute(params![
                transfer.sync_root_id,
                transfer.rel_path.trim_matches('/'),
                transfer.direction.as_str(),
                transfer.sha1.to_ascii_lowercase(),
            ])?;
        if changed > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(())
    }

    pub fn prune_unconfirmed_transfers(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::UnconfirmedTransfers) {
            return Ok(0);
        }
        let oldest = format_utc(Utc::now() - Duration::days(UNCONFIRMED_TRANSFER_MAX_AGE_DAYS));
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM unconfirmed_transfers WHERE noted_at < ?1;",
            [oldest],
        )?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(deleted)
    }
}

/// Called wherever the outcome of a transfer is recorded, inside the same transaction. A refusal by
/// Box is an outcome too.
///
/// Gated behind `may_have_unconfirmed` (`TableHint::UnconfirmedTransfers`) so bulk backups and
/// clean scans execute zero SQLite statements when `unconfirmed_transfers` is empty.
///
/// An online-only edit is settled only when its staging row goes away. Until then a listing from
/// Box may refresh the tracked item, which says nothing about the edit.
pub(super) fn confirm_transfers_conn(
    conn: &Connection,
    sync_root_id: i64,
    rel_path: &str,
    may_have_unconfirmed: bool,
) -> Result<usize, DbError> {
    if !may_have_unconfirmed {
        return Ok(0);
    }
    let deleted = conn
        .prepare_cached(
            "DELETE FROM unconfirmed_transfers
             WHERE sync_root_id = ?1 AND rel_path = ?2
               AND NOT EXISTS (
                   SELECT 1 FROM dirty_staging_files d WHERE d.sync_root_id = ?1 AND d.rel_path = ?2
               );",
        )?
        .execute(params![sync_root_id, rel_path])?;
    Ok(deleted)
}

#[cfg(test)]
mod unconfirmed_transfer_tests {
    use super::*;
    use crate::db::{NewSyncRoot, SyncMode};

    fn store_with_root(mode: SyncMode) -> (tempfile::TempDir, StateStore, i64) {
        let tmp = tempfile::TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "1".to_string(),
                name: "Root".to_string(),
                sync_mode: mode,
                local_path: "/tmp/root".to_string(),
                local_override_path: None,
                root_marker_uuid: "marker".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        (tmp, store, root.id)
    }

    fn transfer(root: i64, direction: TransferDirection, rel_path: &str) -> UnconfirmedTransfer {
        UnconfirmedTransfer {
            direction,
            sync_root_id: root,
            rel_path: rel_path.to_string(),
            sha1: "abc".to_string(),
            box_id: None,
            parent_box_id: Some("1".to_string()),
            etag: None,
            remote_modified_at: None,
            size: 1,
            local_mtime_ns: Some(2),
            local_dev: Some(3),
            local_ino: Some(4),
            noted_at: DateTime::from_timestamp(4_000_000_000 + direction as i64, 0).unwrap(),
        }
    }

    #[test]
    fn test_notes_survive_a_power_cut_without_slowing_other_writes() {
        let (_tmp, store, _) = store_with_root(SyncMode::ActiveTwoWay);
        let level = |conn: &Connection| -> i64 {
            conn.query_row("PRAGMA synchronous;", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(level(&store.lock_conn_durable().unwrap()), 2);
        assert_eq!(level(&store.lock_conn()), 1);
    }

    #[test]
    fn test_notes_are_kept_only_where_they_are_needed_and_not_forever() {
        use TransferDirection::{Download, Upload};
        for (mode, expected) in [
            (SyncMode::ActiveTwoWay, vec![Upload, Download]),
            (SyncMode::OnlineOnly, vec![Upload]),
            (SyncMode::BackupUploadOnly, vec![]),
        ] {
            let (_tmp, store, root) = store_with_root(mode);
            for direction in [Upload, Download] {
                let note = transfer(root, direction, "a.bin");
                store.note_unconfirmed_transfer(&note).unwrap();
            }
            let listed = store.list_unconfirmed_transfers(root).unwrap();
            let wanted: Vec<_> = expected
                .iter()
                .map(|d| transfer(root, *d, "a.bin"))
                .collect();
            assert_eq!(listed, wanted, "{mode:?}");
        }

        let (_tmp, store, root) = store_with_root(SyncMode::ActiveTwoWay);
        let mut old = transfer(root, Upload, "old.bin");
        old.noted_at = Utc::now() - Duration::days(UNCONFIRMED_TRANSFER_MAX_AGE_DAYS + 1);
        store.note_unconfirmed_transfer(&old).unwrap();
        store
            .note_unconfirmed_transfer(&transfer(root, Upload, "new.bin"))
            .unwrap();
        assert_eq!(store.prune_unconfirmed_transfers().unwrap(), 1);
        assert!(store.is_unconfirmed_upload(root, "new.bin", "ABC").unwrap());
        assert!(!store.is_unconfirmed_upload(root, "old.bin", "abc").unwrap());
    }

    #[test]
    fn test_concurrent_unconfirmed_transfer_batcher_commits_all_threads_durably() {
        use std::sync::{Arc, Barrier};
        let (_tmp, store, root) = store_with_root(SyncMode::ActiveTwoWay);
        let store = Arc::new(store);
        let threads = 8usize;
        let per_thread = 12usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for i in 0..per_thread {
                    let mut note = transfer(
                        root,
                        TransferDirection::Upload,
                        &format!("dir/t{t}_f{i}.bin"),
                    );
                    note.sha1 = format!("{t:02x}{i:02x}");
                    store.note_unconfirmed_transfer(&note).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let listed = store.list_unconfirmed_transfers(root).unwrap();
        assert_eq!(listed.len(), threads * per_thread);
        assert!(store
            .is_unconfirmed_upload(root, "dir/t7_f11.bin", "070b")
            .unwrap());
    }
}

// ============================================================================
// Unconfirmed Moves
// ============================================================================

const UNCONFIRMED_MOVE_MAX_AGE_DAYS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnconfirmedMove {
    /// `Upload` for a move made on Box, `Download` for one made on this computer's disk.
    pub direction: TransferDirection,
    pub sync_root_id: i64,
    pub box_id: String,
    pub item_type: ItemType,
    pub from_rel_path: String,
    pub to_rel_path: String,
    /// The Box folder that holds the item afterwards.
    pub parent_box_id: String,
    pub noted_at: DateTime<Utc>,
}

impl StateStore {
    /// Notes a move that is about to be made. The note is on disk when this returns.
    ///
    /// Backup folders are left out: there the local file always wins.
    pub fn note_unconfirmed_move(&self, mv: &UnconfirmedMove) -> Result<(), DbError> {
        let was_non_empty = self.may_have(TableHint::UnconfirmedMoves);
        let conn = self.lock_conn_durable()?;
        let _hint = self.hint(TableHint::UnconfirmedMoves).begin_write_guard();
        let inserted = conn
            .prepare_cached(
                "INSERT OR REPLACE INTO unconfirmed_moves (
                    sync_root_id, box_id, direction, item_type, from_rel_path, to_rel_path,
                    parent_box_id, noted_at
                 )
                 SELECT id, ?2, ?3, ?4, ?5, ?6, ?7, ?8 FROM sync_roots
                 WHERE id = ?1 AND sync_mode != 'backup_upload_only';",
            )?
            .execute(params![
                mv.sync_root_id,
                mv.box_id,
                mv.direction.as_str(),
                mv.item_type.as_str(),
                mv.from_rel_path,
                mv.to_rel_path,
                mv.parent_box_id,
                format_utc(mv.noted_at),
            ])?;
        drop(_hint);
        if inserted == 0 && !was_non_empty {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedMoves);
        }
        Ok(())
    }

    /// Unconfirmed moves of one folder in the order they were made.
    pub fn list_unconfirmed_moves(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<UnconfirmedMove>, DbError> {
        if !self.may_have(TableHint::UnconfirmedMoves) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, direction, item_type, from_rel_path, to_rel_path, parent_box_id,
                    noted_at
             FROM unconfirmed_moves WHERE sync_root_id = ?1 ORDER BY noted_at;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut moves = Vec::new();
        while let Some(row) = rows.next()? {
            let direction: String = row.get(1)?;
            let item_type: String = row.get(2)?;
            let noted_at: String = row.get(6)?;
            moves.push(UnconfirmedMove {
                direction: TransferDirection::parse(&direction)?,
                sync_root_id,
                box_id: row.get(0)?,
                item_type: ItemType::parse(&item_type)?,
                from_rel_path: row.get(3)?,
                to_rel_path: row.get(4)?,
                parent_box_id: row.get(5)?,
                noted_at: DateTime::parse_from_rfc3339(&noted_at)
                    .map(|t| t.with_timezone(&Utc))
                    .unwrap_or_default(),
            });
        }
        Ok(moves)
    }

    pub fn forget_unconfirmed_move(&self, sync_root_id: i64, box_id: &str) -> Result<(), DbError> {
        if !self.may_have(TableHint::UnconfirmedMoves) {
            return Ok(());
        }
        let conn = self.lock_conn();
        let deleted = conn
            .prepare_cached(
                "DELETE FROM unconfirmed_moves WHERE sync_root_id = ?1 AND box_id = ?2;",
            )?
            .execute(params![sync_root_id, box_id])?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedMoves);
        }
        Ok(())
    }

    pub fn prune_unconfirmed_moves(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::UnconfirmedMoves) {
            return Ok(0);
        }
        let oldest = format_utc(Utc::now() - Duration::days(UNCONFIRMED_MOVE_MAX_AGE_DAYS));
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM unconfirmed_moves WHERE noted_at < ?1;",
            [oldest],
        )?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedMoves);
        }
        Ok(deleted)
    }
}

// ============================================================================
// Withdrawn Uploads
// ============================================================================

const WITHDRAWN_UPLOAD_MAX_AGE_DAYS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawnUpload {
    pub sync_root_id: i64,
    /// The Box folder and the name the file was being sent to.
    pub parent_box_id: String,
    pub name: String,
    /// What Box may have accepted there. Empty when the request was not sent before the program
    /// ended, or is not sent yet.
    pub sha1s: Vec<String>,
    /// When the file was withdrawn, or last sent if that was later.
    pub last_active_at: DateTime<Utc>,
}

impl StateStore {
    /// Withdrawn uploads of one folder that no staged file has taken over since (single read query).
    pub fn list_withdrawn_uploads(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<WithdrawnUpload>, DbError> {
        if !self.may_have(TableHint::WithdrawnUploads) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT w.parent_box_id, w.name, w.withdrawn_at, n.sha1, n.noted_at
             FROM withdrawn_uploads w
             LEFT JOIN unconfirmed_transfers n
               ON n.sync_root_id = w.sync_root_id
              AND n.direction = 'upload'
              AND n.box_id IS NULL
              AND n.parent_box_id = w.parent_box_id
              AND (
                  n.rel_path = w.name
                  OR (
                      length(n.rel_path) > length(w.name)
                      AND substr(n.rel_path, length(n.rel_path) - length(w.name)) = '/' || w.name
                  )
              )
             WHERE w.sync_root_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM dirty_staging_files d
                   WHERE d.sync_root_id = w.sync_root_id
                     AND d.parent_box_id = w.parent_box_id
                     AND (
                         d.rel_path = w.name
                         OR (
                             length(d.rel_path) > length(w.name)
                             AND substr(d.rel_path, length(d.rel_path) - length(w.name)) = '/' || w.name
                         )
                     )
               )
             ORDER BY w.withdrawn_at, w.parent_box_id, w.name, n.noted_at;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut uploads: Vec<WithdrawnUpload> = Vec::new();
        while let Some(row) = rows.next()? {
            let parent_box_id: String = row.get(0)?;
            let name: String = row.get(1)?;
            let withdrawn_at = parse_time(&row.get::<_, String>(2)?);
            let sha1_opt: Option<String> = row.get(3)?;
            let noted_at_opt: Option<String> = row.get(4)?;
            let entry = match uploads.last_mut() {
                Some(last) if last.parent_box_id == parent_box_id && last.name == name => last,
                _ => {
                    uploads.push(WithdrawnUpload {
                        sync_root_id,
                        parent_box_id,
                        name,
                        sha1s: Vec::new(),
                        last_active_at: withdrawn_at,
                    });
                    uploads.last_mut().expect("just pushed")
                }
            };
            if let Some(sha1) = sha1_opt {
                if let Some(noted_str) = noted_at_opt {
                    entry.last_active_at = entry.last_active_at.max(parse_time(&noted_str));
                }
                entry.sha1s.push(sha1);
            }
        }
        Ok(uploads)
    }

    /// Whether the user renamed or deleted the new file that was being sent to this place. Without
    /// that record nobody may take it off Box: its staging row is also gone when, for example, the
    /// folder was disconnected.
    pub fn is_withdrawn_upload(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        rel_path: &str,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::WithdrawnUploads) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let found = conn
            .prepare_cached(
                "SELECT 1 FROM withdrawn_uploads
                 WHERE sync_root_id = ?1 AND parent_box_id = ?2 AND name = ?3;",
            )?
            .query_row(
                params![sync_root_id, parent_box_id, leaf_name(rel_path)],
                |_| Ok(()),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Box has no copy of the withdrawn file, or none that is still ours to remove.
    pub fn forget_withdrawn_upload(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        name: &str,
    ) -> Result<(), DbError> {
        let check_withdrawn = self.may_have(TableHint::WithdrawnUploads);
        let check_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        if !check_withdrawn && !check_unconfirmed {
            return Ok(());
        }
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;
        let del_w = if check_withdrawn {
            forget_withdrawn_upload_conn(&tx, sync_root_id, parent_box_id, name)?
        } else {
            0
        };
        let mut del_u = 0usize;
        if check_unconfirmed {
            let sent_there: Vec<(String, String)> = tx
                .prepare_cached(
                    "SELECT rel_path, sha1 FROM unconfirmed_transfers
                     WHERE sync_root_id = ?1 AND direction = 'upload' AND box_id IS NULL
                       AND parent_box_id = ?2;",
                )?
                .query_map(params![sync_root_id, parent_box_id], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<Result<_, _>>()?;
            for (rel_path, sha1) in sent_there {
                if leaf_name(&rel_path) == name {
                    del_u += tx.execute(
                        "DELETE FROM unconfirmed_transfers
                         WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = 'upload'
                           AND sha1 = ?3;",
                        params![sync_root_id, rel_path, sha1],
                    )?;
                }
            }
        }
        tx.commit()?;
        if del_w > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::WithdrawnUploads);
        }
        if del_u > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(())
    }

    pub fn prune_withdrawn_uploads(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::WithdrawnUploads) {
            return Ok(0);
        }
        let oldest = format_utc(Utc::now() - Duration::days(WITHDRAWN_UPLOAD_MAX_AGE_DAYS));
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM withdrawn_uploads WHERE withdrawn_at < ?1;",
            [oldest],
        )?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::WithdrawnUploads);
        }
        Ok(deleted)
    }
}

/// Called in the transaction that takes a staged file away from its name. Returns whether Box may
/// have, or still get, a new file under that name.
pub(super) fn withdraw_upload_conn(conn: &Connection, staging_id: i64) -> Result<bool, DbError> {
    let sent_to: Option<(i64, String, String)> = conn
        .prepare_cached(
            "SELECT d.sync_root_id, d.parent_box_id, d.rel_path FROM dirty_staging_files d
             WHERE d.id = ?1 AND d.box_file_id IS NULL
               AND (d.dirty_state = 'uploading' OR EXISTS (
                   SELECT 1 FROM unconfirmed_transfers n
                   WHERE n.sync_root_id = d.sync_root_id AND n.rel_path = d.rel_path
                     AND n.direction = 'upload'
               ));",
        )?
        .query_row([staging_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?;
    let Some((sync_root_id, parent_box_id, rel_path)) = sent_to else {
        return Ok(false);
    };
    conn.prepare_cached(
        "INSERT OR REPLACE INTO withdrawn_uploads (
            sync_root_id, parent_box_id, name, withdrawn_at
         ) VALUES (?1, ?2, ?3, ?4);",
    )?
    .execute(params![
        sync_root_id,
        parent_box_id,
        leaf_name(&rel_path),
        format_utc(Utc::now()),
    ])?;
    Ok(true)
}

/// Also called when a staged file under that name takes over whatever Box has there.
pub(super) fn forget_withdrawn_upload_conn(
    conn: &Connection,
    sync_root_id: i64,
    parent_box_id: &str,
    name: &str,
) -> Result<usize, DbError> {
    let deleted = conn
        .prepare_cached(
            "DELETE FROM withdrawn_uploads
             WHERE sync_root_id = ?1 AND parent_box_id = ?2 AND name = ?3;",
        )?
        .execute(params![sync_root_id, parent_box_id, name])?;
    Ok(deleted)
}

pub(super) fn leaf_name(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

fn parse_time(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_default()
}

#[cfg(test)]
mod withdrawn_upload_tests {
    use super::*;
    use crate::db::{
        NewDirtyStagingFile, NewSyncRoot, SyncMode, TransferDirection, UnconfirmedTransfer,
    };

    #[test]
    fn test_list_withdrawn_uploads_single_query_joins_sha1s_and_excludes_taken_over_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.db")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "root-w".to_string(),
                name: "RootW".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: tmp.path().join("mnt").to_string_lossy().to_string(),
                local_override_path: None,
                root_marker_uuid: "mw".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let t0 = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let t1 = DateTime::from_timestamp(1_700_000_100, 0).unwrap();
        {
            let conn = store.lock_conn();
            let _h = store.hint(TableHint::WithdrawnUploads).begin_write_guard();
            for (parent, name) in [
                ("p1", "report.txt"),
                ("p1", "taken.txt"),
                ("p2", "קובץ.txt"),
            ] {
                conn.execute(
                    "INSERT INTO withdrawn_uploads (sync_root_id, parent_box_id, name, withdrawn_at)
                     VALUES (?1, ?2, ?3, ?4);",
                    params![root.id, parent, name, format_utc(t0)],
                )
                .unwrap();
            }
        }
        // Unconfirmed upload matching nested path in p1 and UTF-8 nested path in p2.
        for (parent, rel, sha, noted) in [
            ("p1", "sub/report.txt", "aaa111", t1),
            ("p1", "other_report.txt", "zzz999", t1), // must NOT match report.txt
            ("p2", "תיקייה/קובץ.txt", "bbb222", t1),
        ] {
            store
                .note_unconfirmed_transfer(&UnconfirmedTransfer {
                    direction: TransferDirection::Upload,
                    sync_root_id: root.id,
                    rel_path: rel.to_string(),
                    sha1: sha.to_string(),
                    box_id: None,
                    parent_box_id: Some(parent.to_string()),
                    etag: None,
                    remote_modified_at: None,
                    size: 10,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    noted_at: noted,
                })
                .unwrap();
        }
        // A dirty staging file takes over p1/taken.txt (nested path "sub/taken.txt").
        store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: root.id,
                box_file_id: None,
                parent_box_id: "p1".to_string(),
                rel_path: "sub/taken.txt".to_string(),
                staging_path: tmp.path().join("taken.stg").to_string_lossy().to_string(),
                base_etag: None,
                base_sha1: None,
                content_modified_at: None,
                size: 5,
                local_mtime_ns: 1,
                dirty_state: crate::db::DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            })
            .unwrap();

        let listed = store.list_withdrawn_uploads(root.id).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].parent_box_id, "p1");
        assert_eq!(listed[0].name, "report.txt");
        assert_eq!(listed[0].sha1s, vec!["aaa111".to_string()]);
        assert_eq!(listed[0].last_active_at, t1);

        assert_eq!(listed[1].parent_box_id, "p2");
        assert_eq!(listed[1].name, "קובץ.txt");
        assert_eq!(listed[1].sha1s, vec!["bbb222".to_string()]);
        assert_eq!(listed[1].last_active_at, t1);
    }
}

// ============================================================================
// Kept Folders
// ============================================================================

impl StateStore {
    pub fn note_kept_folder(&self, sync_root_id: i64, rel_path: &str) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::KeptFolders).begin_write_guard();
        conn.prepare_cached(
            "INSERT OR REPLACE INTO kept_folders (sync_root_id, rel_path, kept_at)
             VALUES (?1, ?2, ?3);",
        )?
        .execute(params![sync_root_id, rel_path, format_utc(Utc::now())])?;
        Ok(())
    }

    pub fn list_kept_folders(&self, sync_root_id: i64) -> Result<Vec<String>, DbError> {
        if !self.may_have(TableHint::KeptFolders) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path FROM kept_folders WHERE sync_root_id = ?1 ORDER BY rel_path;",
        )?;
        let rows = stmt.query_map([sync_root_id], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn forget_kept_folder(&self, sync_root_id: i64, rel_path: &str) -> Result<(), DbError> {
        if !self.may_have(TableHint::KeptFolders) {
            return Ok(());
        }
        let conn = self.lock_conn();
        let deleted = conn
            .prepare_cached("DELETE FROM kept_folders WHERE sync_root_id = ?1 AND rel_path = ?2;")?
            .execute(params![sync_root_id, rel_path])?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::KeptFolders);
        }
        Ok(())
    }
}
