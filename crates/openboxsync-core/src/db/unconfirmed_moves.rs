//! Renames and moves that this computer has started and not yet recorded as done.
//!
//! When the program dies between a rename taking effect and the record of it, the next start still
//! looks for the item under its old name. A file the user has deleted since then would come back,
//! and one they renamed again would get its earlier name back.

use super::{format_utc, DbError, ItemType, StateStore, TransferDirection};
use chrono::{DateTime, Duration, Utc};
use rusqlite::params;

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
        let conn = self.lock_conn_durable()?;
        conn.prepare_cached(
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
        Ok(())
    }

    /// Unconfirmed moves of one folder in the order they were made.
    pub fn list_unconfirmed_moves(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<UnconfirmedMove>, DbError> {
        let conn = self.lock_conn();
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
        self.lock_conn()
            .prepare_cached(
                "DELETE FROM unconfirmed_moves WHERE sync_root_id = ?1 AND box_id = ?2;",
            )?
            .execute(params![sync_root_id, box_id])?;
        Ok(())
    }

    pub fn prune_unconfirmed_moves(&self) -> Result<usize, DbError> {
        let oldest = format_utc(Utc::now() - Duration::days(UNCONFIRMED_MOVE_MAX_AGE_DAYS));
        Ok(self.lock_conn().execute(
            "DELETE FROM unconfirmed_moves WHERE noted_at < ?1;",
            [oldest],
        )?)
    }
}
