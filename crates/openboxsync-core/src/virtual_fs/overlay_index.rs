//! Lock-free / `RwLock` in-memory overlay index for `OnlineOnly` virtual mounts
//! (shared across Linux `/dev/fuse` and Windows `CfApi`).
//!
//! Because unpinned, clean `OnlineOnly` remote items are **never** stored in SQLite,
//! a root's entire set of explicit `PinnedItem`s, `DirtyStagingFile`s, and `RejectedUpload`s is
//! small (`0` rows at rest on typical roots). Keeping a live `RwLock` mirror in memory lets every
//! virtual filesystem lookup, attribute query, directory enumeration, and badge roll-up answer
//! with **zero SQLite mutex acquisitions**.

use crate::db::{DirtyStagingFile, ItemType, PinnedItem, RejectedUpload, StateStore};
use crate::virtual_fs::normalize_rel;
use std::collections::HashMap;
use std::sync::{Mutex, RwLock};

#[derive(Debug, Default, Clone, PartialEq)]
struct OverlaySnapshot {
    dirty_by_rel: HashMap<String, DirtyStagingFile>,
    dirty_by_box_id: HashMap<String, DirtyStagingFile>,
    pinned_by_rel: HashMap<String, PinnedItem>,
    pinned_by_box_id: HashMap<String, PinnedItem>,
    pinned_folder_prefixes: Vec<String>,
    rejected_by_rel: HashMap<String, RejectedUpload>,
}

impl OverlaySnapshot {
    fn insert_dirty(&mut self, row: DirtyStagingFile) {
        if let Some(box_id) = row.box_file_id.as_ref().filter(|id| !id.is_empty()) {
            self.dirty_by_box_id.insert(box_id.clone(), row.clone());
        }
        self.dirty_by_rel.insert(row.rel_path.clone(), row);
    }

    fn insert_pinned(&mut self, item: PinnedItem) {
        if item.item_type == ItemType::Folder {
            self.pinned_folder_prefixes.push(item.rel_path.clone());
        }
        if !item.box_id.is_empty() {
            self.pinned_by_box_id
                .insert(item.box_id.clone(), item.clone());
        }
        self.pinned_by_rel.insert(item.rel_path.clone(), item);
    }

    fn replace_file(
        &mut self,
        rel_path: &str,
        dirty: Option<DirtyStagingFile>,
        pinned: Option<PinnedItem>,
        rejected: Option<RejectedUpload>,
    ) {
        if let Some(box_id) = self
            .dirty_by_rel
            .remove(rel_path)
            .and_then(|d| d.box_file_id)
        {
            let same = |row: &DirtyStagingFile| row.rel_path == rel_path;
            if self.dirty_by_box_id.get(&box_id).is_some_and(same) {
                self.dirty_by_box_id.remove(&box_id);
            }
        }
        if let Some(old) = self.pinned_by_rel.remove(rel_path) {
            let same = |item: &PinnedItem| item.rel_path == rel_path;
            if self.pinned_by_box_id.get(&old.box_id).is_some_and(same) {
                self.pinned_by_box_id.remove(&old.box_id);
            }
            self.pinned_folder_prefixes.retain(|pfx| pfx != rel_path);
        }
        self.rejected_by_rel.remove(rel_path);
        if let Some(row) = dirty {
            self.insert_dirty(row);
        }
        if let Some(item) = pinned {
            self.insert_pinned(item);
        }
        if let Some(row) = rejected {
            self.rejected_by_rel.insert(rel_path.to_string(), row);
        }
    }
}

/// Fast `RwLock` local overlay index for a single `OnlineOnly` sync root (`sync_root_id`).
#[derive(Debug)]
pub struct OnlineOverlayIndex {
    root_id: i64,
    inner: RwLock<OverlaySnapshot>,
    /// Held from reading SQLite until the snapshot is replaced, so that of two refreshes at the
    /// same time the older answer can never replace the newer one.
    refreshing: Mutex<()>,
}

impl OnlineOverlayIndex {
    pub fn new(root_id: i64) -> Self {
        Self {
            root_id,
            inner: RwLock::new(OverlaySnapshot::default()),
            refreshing: Mutex::new(()),
        }
    }

    /// Returns `true` if `rel_path` or `box_id` currently has an active dirty staging entry in
    /// the in-memory overlay (zero SQLite queries).
    pub fn is_dirty_record(&self, box_id: Option<&str>, rel_path: &str) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard.dirty_by_rel.is_empty() && guard.dirty_by_box_id.is_empty() {
            return false;
        }
        if let Some(bid) = box_id.filter(|id| !id.is_empty()) {
            if guard.dirty_by_box_id.contains_key(bid) {
                return true;
            }
        }
        guard.dirty_by_rel.contains_key(rel_path)
    }

    /// Snapshots active dirty `rel_path` and `box_file_id` sets in one lock for batch eviction
    /// checks (returns `None` when there are zero dirty files on this root).
    pub fn dirty_protection_sets(
        &self,
    ) -> Option<(
        std::collections::HashSet<String>,
        std::collections::HashSet<String>,
    )> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard.dirty_by_rel.is_empty() && guard.dirty_by_box_id.is_empty() {
            return None;
        }
        Some((
            guard.dirty_by_rel.keys().cloned().collect(),
            guard.dirty_by_box_id.keys().cloned().collect(),
        ))
    }

    pub fn load_from_store(store: &StateStore, root_id: i64) -> Self {
        let idx = Self::new(root_id);
        idx.refresh_from_store(store);
        idx
    }

    pub fn root_id(&self) -> i64 {
        self.root_id
    }

    /// Refreshes the in-memory overlay snapshot from SQLite. Must be called outside metadata locks
    /// whenever SQLite dirty/pinned/rejected rows for `self.root_id` are mutated.
    pub fn refresh_from_store(&self, store: &StateStore) {
        let _refreshing = self.refreshing.lock().unwrap_or_else(|e| e.into_inner());
        let dirty_rows = store
            .list_dirty_staging_by_prefix(self.root_id, "")
            .unwrap_or_default();
        let pinned_rows = store
            .list_pinned_items_by_prefix(self.root_id, "")
            .unwrap_or_default();
        let rejected_rows = store
            .list_rejected_uploads_by_prefix(self.root_id, "")
            .unwrap_or_default();

        let mut next = OverlaySnapshot::default();
        for d in dirty_rows {
            next.insert_dirty(d);
        }
        for p in pinned_rows {
            next.insert_pinned(p);
        }
        for r in rejected_rows {
            next.rejected_by_rel.insert(r.rel_path.clone(), r);
        }

        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = next;
    }

    /// Refreshes only what is known about the file at `rel_path`.
    pub fn refresh_path(&self, store: &StateStore, rel_path: &str) {
        let rel_path = normalize_rel(rel_path);
        let is_read = {
            let _refreshing = self.refreshing.lock().unwrap_or_else(|e| e.into_inner());
            let rows = (
                store.get_dirty_staging_by_rel_path(self.root_id, &rel_path),
                store.get_pinned_item_by_rel_path(self.root_id, &rel_path),
                store.get_rejected_upload(self.root_id, &rel_path),
            );
            if let (Ok(dirty), Ok(pinned), Ok(rejected)) = rows {
                let mut now = self.inner.write().unwrap_or_else(|e| e.into_inner());
                now.replace_file(&rel_path, dirty, pinned, rejected);
                true
            } else {
                false
            }
        };
        if !is_read {
            self.refresh_from_store(store);
        }
    }

    /// O(1) lookup of `(dirty_override, pinned_override)` for a remote file with zero SQLite locks.
    pub fn get_file_overlay(
        &self,
        box_file_id: &str,
        rel_path: &str,
    ) -> (Option<DirtyStagingFile>, Option<PinnedItem>) {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let dirty = guard
            .dirty_by_rel
            .get(rel_path)
            .or_else(|| guard.dirty_by_box_id.get(box_file_id))
            .cloned();
        let pinned = guard
            .pinned_by_box_id
            .get(box_file_id)
            .or_else(|| guard.pinned_by_rel.get(rel_path))
            .cloned();
        (dirty, pinned)
    }

    pub fn get_dirty_by_rel(&self, rel_path: &str) -> Option<DirtyStagingFile> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.dirty_by_rel.get(rel_path).cloned()
    }

    pub fn list_direct_unlinked_dirty_in_folder(
        &self,
        folder_rel_path: &str,
    ) -> Vec<DirtyStagingFile> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard.dirty_by_rel.is_empty() {
            return Vec::new();
        }
        guard
            .dirty_by_rel
            .values()
            .filter(|d| d.box_file_id.is_none() && parent_rel_of(&d.rel_path) == folder_rel_path)
            .cloned()
            .collect()
    }

    pub fn is_item_pinned(&self, box_id: Option<&str>, rel_path: &str) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(bid) = box_id {
            if guard.pinned_by_box_id.contains_key(bid) {
                return true;
            }
        }
        if guard.pinned_by_rel.contains_key(rel_path) {
            return true;
        }
        guard
            .pinned_folder_prefixes
            .iter()
            .any(|pfx| is_at_or_under(rel_path, pfx))
    }

    /// Whether the folder is kept offline or has something in it that is.
    pub fn leads_to_pinned(&self, folder_rel: &str) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut pinned = guard.pinned_by_rel.keys();
        pinned.any(|rel| is_at_or_under(rel, folder_rel))
            || guard
                .pinned_folder_prefixes
                .iter()
                .any(|pfx| is_at_or_under(folder_rel, pfx))
    }

    pub fn get_pinned_by_box_id(&self, box_id: &str) -> Option<PinnedItem> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.pinned_by_box_id.get(box_id).cloned()
    }

    pub fn get_rejected_by_rel(&self, rel_path: &str) -> Option<RejectedUpload> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.rejected_by_rel.get(rel_path).cloned()
    }

    /// Returns `(dirty_rows, rejected_rows, pinned_rows)` matching `rel_prefix` from memory.
    pub fn snapshot_by_prefix(
        &self,
        rel_prefix: &str,
    ) -> (Vec<DirtyStagingFile>, Vec<RejectedUpload>, Vec<PinnedItem>) {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let dirty = guard
            .dirty_by_rel
            .values()
            .filter(|d| is_at_or_under(&d.rel_path, rel_prefix))
            .cloned()
            .collect();
        let rejected = guard
            .rejected_by_rel
            .values()
            .filter(|r| is_at_or_under(&r.rel_path, rel_prefix))
            .cloned()
            .collect();
        let pinned = guard
            .pinned_by_rel
            .values()
            .filter(|p| is_at_or_under(&p.rel_path, rel_prefix))
            .cloned()
            .collect();
        (dirty, rejected, pinned)
    }
}

fn parent_rel_of(rel_path: &str) -> &str {
    let trimmed = rel_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((p, _)) => p,
        None => "",
    }
}

fn is_at_or_under(candidate: &str, prefix: &str) -> bool {
    let norm_cand = candidate.trim_matches('/');
    let norm_pfx = prefix.trim_matches('/');
    if norm_pfx.is_empty() {
        return true;
    }
    norm_cand == norm_pfx
        || norm_cand
            .strip_prefix(norm_pfx)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        DirtyStagingState, NewDirtyStagingFile, NewPinnedItem, NewRejectedUpload,
        UploadRejectionReason,
    };
    use crate::startup::{initialize_sync_root, MountTable};

    #[test]
    fn test_refreshing_one_file_gives_the_same_as_refreshing_all() {
        let tmp = tempfile::TempDir::new().unwrap();
        let paths = crate::paths::AppPaths::from_root(tmp.path().join("state"));
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        let mounts = MountTable::from_proc_mountinfo().unwrap();
        let (mode, dir) = (crate::db::SyncMode::OnlineOnly, tmp.path().join("Online"));
        let root = initialize_sync_root(&store, &mounts, "1", "Online", mode, &dir, None).unwrap();
        let index = OnlineOverlayIndex::load_from_store(&store, root.id);
        let is_same = |step: &str, rel: &str| {
            index.refresh_path(&store, rel);
            let now = index.inner.read().unwrap().clone();
            let all = OnlineOverlayIndex::load_from_store(&store, root.id);
            assert_eq!(now, *all.inner.read().unwrap(), "{step}");
        };
        let edit = |rel: &str, box_id: Option<&str>| NewDirtyStagingFile {
            sync_root_id: root.id,
            rel_path: rel.to_string(),
            parent_box_id: "1".to_string(),
            box_file_id: box_id.map(str::to_string),
            base_etag: None,
            base_sha1: None,
            content_modified_at: None,
            staging_path: format!("/staging/{rel}"),
            size: 1,
            local_mtime_ns: 1,
            dirty_state: DirtyStagingState::PendingUpload,
            rejection_reason: None,
            last_error: None,
        };
        let pin = |rel: &str, box_id: &str, item_type| NewPinnedItem {
            sync_root_id: root.id,
            box_id: box_id.to_string(),
            item_type,
            rel_path: rel.to_string(),
            pinned_path: None,
            expected_size: None,
            expected_sha1: None,
            expected_etag: None,
            hydrated: false,
        };

        store.upsert_dirty_staging_file(&edit("a", None)).unwrap();
        is_same("a new file", "a");
        let sent = store.upsert_dirty_staging_file(&edit("a", Some("7")));
        is_same("the file is on Box", "a");
        store.upsert_dirty_staging_file(&edit("b", None)).unwrap();
        is_same("another file", "b");
        store.delete_dirty_staging_file(sent.unwrap().id).unwrap();
        is_same("the edit was sent", "a");
        store
            .upsert_pinned_item(&pin("b", "8", ItemType::File))
            .unwrap();
        is_same("kept offline", "b");
        store
            .upsert_pinned_item(&pin("dir", "9", ItemType::Folder))
            .unwrap();
        is_same("a folder kept offline", "dir");
        is_same("the folder again", "dir");
        store.delete_pinned_item_by_box_id(root.id, "8").unwrap();
        is_same("no longer kept offline", "b");
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "b".to_string(),
                item_type: ItemType::File,
                size: 1,
                mtime_ns: 1,
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                message: "too large".to_string(),
            })
            .unwrap();
        is_same("refused", "b");
        store.delete_rejected_upload(root.id, "b").unwrap();
        is_same("no longer refused", "b");
    }
}
