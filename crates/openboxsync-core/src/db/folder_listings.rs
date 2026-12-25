//! The last known contents of folders that are kept offline, and of the folders that lead to them,
//! so they can be opened while Box is out of reach.

use super::{DbError, StateStore, TableHint};
use crate::box_api::BoxEntry;
use rusqlite::{params, OptionalExtension};

impl StateStore {
    pub fn save_folder_listing(
        &self,
        root_id: i64,
        box_folder_id: &str,
        items: &[BoxEntry],
    ) -> Result<(), DbError> {
        let mut items: Vec<&BoxEntry> = items.iter().collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        let listing = serde_json::to_string(&items).map_err(std::io::Error::from)?;
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::FolderListings).begin_write_guard();
        conn.execute(
            "INSERT INTO folder_listings (sync_root_id, box_folder_id, listing) VALUES (?1, ?2, ?3)
             ON CONFLICT(sync_root_id, box_folder_id) DO UPDATE SET listing = excluded.listing
             WHERE listing <> excluded.listing;",
            params![root_id, box_folder_id, listing],
        )?;
        Ok(())
    }

    pub fn load_folder_listing(
        &self,
        root_id: i64,
        box_folder_id: &str,
    ) -> Result<Option<Vec<BoxEntry>>, DbError> {
        if !self.may_have(TableHint::FolderListings) {
            return Ok(None);
        }
        let listing: Option<String> = self
            .lock_read_conn()
            .query_row(
                "SELECT listing FROM folder_listings WHERE sync_root_id = ?1 AND box_folder_id = ?2;",
                params![root_id, box_folder_id],
                |row| row.get(0),
            )
            .optional()?;
        // One that cannot be read is as good as none: it is listed again.
        Ok(listing.and_then(|l| serde_json::from_str(&l).ok()))
    }

    /// Drops the listings of the folders that are not in `needed`.
    pub fn retain_folder_listings(&self, root_id: i64, needed: &[&str]) -> Result<(), DbError> {
        if !self.may_have(TableHint::FolderListings) {
            return Ok(());
        }
        let needed = serde_json::to_string(needed).map_err(std::io::Error::from)?;
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM folder_listings WHERE sync_root_id = ?1
             AND box_folder_id NOT IN (SELECT value FROM json_each(?2));",
            params![root_id, needed],
        )?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::FolderListings);
        }
        Ok(())
    }
}
