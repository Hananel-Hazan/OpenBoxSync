//! Lock-free / `RwLock` in-memory overlay index for `OnlineOnly` virtual mounts.
//!
//! ### Unified Lock Ordering Hierarchy (Zero Deadlocks, Zero Tokio-Worker SQLite Blocking)
//! 1. `OnlineOnlyMountManager::lifecycle_lock` (`tokio::sync::Mutex`)
//! 2. `OnlineOnlyMountManager::mounts` (`tokio::sync::Mutex`)
//! 3. `OnlineOnlyFs::file_handles` / `dir_handles` / `active_hydrations` (`tokio::sync::Mutex`)
//! 4. `OnlineOnlyFs::meta` (`tokio::sync::Mutex` — never held across Box HTTP calls)
//! 5. Leaf synchronous locks (never held across `.await`, never nested in reverse order):
//!    - `OnlineOverlayIndex` (`std::sync::RwLock`)
//!    - `HydrationCacheManager` block pool / writer maps (`std::sync::Mutex`)
//!    - `ActiveFolderWatcher` (`std::sync::Mutex`)
//!    - `StateStore` SQLite connection (`std::sync::Mutex`)
//!
//! Because unpinned, clean `OnlineOnly` remote items are **never** stored in SQLite (Invariant #9),
//! a root's entire set of explicit `PinnedItem`s, `DirtyStagingFile`s, and `RejectedUpload`s is
//! small (`0` rows at rest on typical roots). Keeping a live `RwLock` mirror in memory lets every
//! `FUSE_LOOKUP`, `FUSE_GETATTR`, `FUSE_READDIRPLUS`, and `compute_inode_badge_info` answer with
//! **zero SQLite mutex acquisitions**.

use openboxsync_core::db::{DirtyStagingFile, ItemType, PinnedItem, RejectedUpload, StateStore};
use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Debug, Default, Clone)]
struct OverlaySnapshot {
    dirty_by_rel: HashMap<String, DirtyStagingFile>,
    dirty_by_box_id: HashMap<String, DirtyStagingFile>,
    pinned_by_rel: HashMap<String, PinnedItem>,
    pinned_by_box_id: HashMap<String, PinnedItem>,
    pinned_folder_prefixes: Vec<String>,
    rejected_by_rel: HashMap<String, RejectedUpload>,
}

/// Fast `RwLock` local overlay index for a single `OnlineOnly` sync root (`sync_root_id`).
#[derive(Debug)]
pub struct OnlineOverlayIndex {
    root_id: i64,
    inner: RwLock<OverlaySnapshot>,
}

impl OnlineOverlayIndex {
    pub fn new(root_id: i64) -> Self {
        Self {
            root_id,
            inner: RwLock::new(OverlaySnapshot::default()),
        }
    }

    pub fn load_from_store(store: &StateStore, root_id: i64) -> Self {
        let idx = Self::new(root_id);
        idx.refresh_from_store(store);
        idx
    }

    /// Refreshes the in-memory overlay snapshot from SQLite. Must be called outside `OnlineOnlyFs::meta`
    /// whenever SQLite dirty/pinned/rejected rows for `self.root_id` are mutated.
    pub fn refresh_from_store(&self, store: &StateStore) {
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
            if let Some(ref bid) = d.box_file_id {
                if !bid.is_empty() {
                    next.dirty_by_box_id.insert(bid.clone(), d.clone());
                }
            }
            next.dirty_by_rel.insert(d.rel_path.clone(), d);
        }
        for p in pinned_rows {
            if p.item_type == ItemType::Folder {
                next.pinned_folder_prefixes.push(p.rel_path.clone());
            }
            if !p.box_id.is_empty() {
                next.pinned_by_box_id.insert(p.box_id.clone(), p.clone());
            }
            next.pinned_by_rel.insert(p.rel_path.clone(), p);
        }
        for r in rejected_rows {
            next.rejected_by_rel.insert(r.rel_path.clone(), r);
        }

        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = next;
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
