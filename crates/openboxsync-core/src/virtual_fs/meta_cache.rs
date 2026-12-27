//! Cross-platform bounded (`<= 50,000` entries by default) in-memory virtual node metadata table,
//! directory listing cache, negative lookup cache slots, and recursive folder badge roll-up
//! shared across Linux `/dev/fuse` and Windows `CfApi`.
//!
//! A `dir_cache` entry promises that **every** child of that folder is present in the table, so a
//! cached listing is always complete. Eviction drops the parent's `dir_cache` entry together with
//! any victim, and a freshly loaded listing is committed as one unit
//! ([`MetadataTable::commit_folder_listing`]) that is never trimmed by its own insertion. A single
//! folder with more children than `max_entries` therefore exceeds the cap until the next eviction.

use crate::db::{ItemType, PinnedItem};
use crate::hydration::RemoteFileSpec;
use crate::ignore::IgnoreFilter;
use crate::ipc::PathBadgeStatus;
use crate::virtual_fs::node_pins::NodePins;
use crate::virtual_fs::overlay_index::OnlineOverlayIndex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Canonical virtual root node ID (`1`, matching Linux `FUSE_ROOT_ID`).
pub const VIRTUAL_ROOT_NODE_ID: u64 = 1;
/// Reserved virtual `.noindex` node ID (`2`).
pub const VIRTUAL_NOINDEX_NODE_ID: u64 = 2;
/// Reserved virtual `.openboxsync-root` marker node ID (`3`).
pub const VIRTUAL_ROOT_MARKER_NODE_ID: u64 = 3;
/// First dynamically allocated virtual node ID (`10`).
pub const FIRST_DYNAMIC_NODE_ID: u64 = 10;

#[derive(Debug, Clone)]
pub enum NodeBacking {
    RemoteFolder {
        box_id: String,
        etag: Option<String>,
        modified_ns: i64,
    },
    RemoteFile {
        box_id: String,
        parent_box_id: String,
        size: u64,
        sha1: Option<String>,
        etag: Option<String>,
        content_modified_at: Option<String>,
        modified_ns: i64,
    },
    LocalDirtyOnlyFile {
        parent_box_id: String,
    },
    LocalScratchFile {
        scratch_path: PathBuf,
        size: u64,
        modified_ns: i64,
    },
    LocalScratchFolder {
        modified_ns: i64,
    },
}

#[derive(Debug, Clone)]
pub struct InodeRecord {
    pub ino: u64,
    pub parent_ino: u64,
    pub name: String,
    pub rel_path: String,
    pub backing: NodeBacking,
    pub nlookup: u64,
    pub open_handles: usize,
    pub unlinked: bool,
    pub last_used_seq: u64,
    /// The size changed on Box, and the system may still go by the old one. It would then cut the
    /// new version off, or fill it up with zeros.
    pub size_is_news: bool,
    /// How often someone else gave the file new content on Box while it was known here.
    pub foreign_versions: u32,
}

impl InodeRecord {
    /// The size of a file as Box has it.
    fn size_on_box(&self) -> Option<u64> {
        match self.backing {
            NodeBacking::RemoteFile { size, .. } => Some(size),
            _ => None,
        }
    }

    fn sha1_on_box(&self) -> Option<&str> {
        match &self.backing {
            NodeBacking::RemoteFile { sha1, .. } => sha1.as_deref(),
            _ => None,
        }
    }

    fn etag_on_box(&self) -> Option<&str> {
        match &self.backing {
            NodeBacking::RemoteFile { etag, .. } => etag.as_deref(),
            _ => None,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(
            self.backing,
            NodeBacking::RemoteFolder { .. } | NodeBacking::LocalScratchFolder { .. }
        )
    }

    pub fn remote_file_spec(&self, sync_root_id: i64) -> Option<RemoteFileSpec> {
        match &self.backing {
            NodeBacking::RemoteFile {
                box_id,
                parent_box_id,
                size,
                sha1,
                etag,
                content_modified_at,
                ..
            } => Some(RemoteFileSpec {
                sync_root_id,
                box_file_id: box_id.clone(),
                parent_box_id: parent_box_id.clone(),
                rel_path: self.rel_path.clone(),
                size: *size,
                sha1: sha1.clone(),
                etag: etag.clone(),
                content_modified_at: content_modified_at.clone(),
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CachedDirListing {
    pub child_inos: BTreeSet<u64>,
    pub fetched_at: Instant,
    /// Set once the folder may have changed on Box: when to ask again. The old listing is still
    /// what the user sees for as long as Box cannot be reached.
    pub ask_again_at: Option<Instant>,
}

impl CachedDirListing {
    pub fn is_current(&self) -> bool {
        self.ask_again_at.is_none()
    }

    /// Box could not be reached a moment ago, so the old listing has to do.
    pub fn is_waiting_for_box(&self) -> bool {
        self.ask_again_at.is_some_and(|at| at > Instant::now())
    }
}

#[derive(Debug, Clone)]
pub struct NegativeCacheEntry {
    pub expires_at: Instant,
}

pub struct MetadataTable {
    pub max_entries: usize,
    pub next_ino: u64,
    pub next_seq: u64,
    pub inodes: HashMap<u64, InodeRecord>,
    pub by_rel_path: HashMap<String, u64>,
    pub by_box_id: HashMap<String, u64>,
    pub children_by_parent: HashMap<u64, HashSet<u64>>,
    pub dir_cache: HashMap<u64, CachedDirListing>,
    /// Per-parent negative lookup cache (`parent_ino -> (name -> entry)`) so lookup queries borrow
    /// `&str` with zero `String` allocation and folder invalidation is O(1).
    pub negative_cache: HashMap<u64, HashMap<String, NegativeCacheEntry>>,
    negative_cache_len: usize,
    /// Tracks open-but-unlinked nodes by normalized `rel_path` until final handle release completes
    /// deferred staging cleanup, preventing lookups or directory listings from resurrecting an
    /// unlinked `LocalDirtyOnlyFile` while a reader handle is still draining.
    pub unlinked_inos_by_rel: HashMap<String, HashSet<u64>>,
    /// Queued `(parent_ino, name)` kernel dcache invalidations emitted by LRU eviction during
    /// `upsert_node` calls so callers can drain and push them off-lock.
    pub pending_eviction_invals: Vec<(u64, String)>,
    /// Nodes and folder listings in active use, which eviction must leave in place.
    pub pins: NodePins,
    /// Optional reference to the mount's overlay index so eviction never drops dirty `RemoteFile`
    /// inodes whose staged edits have not yet finished uploading.
    overlay: Option<Arc<OnlineOverlayIndex>>,
}

impl MetadataTable {
    pub fn new(root_box_folder_id: &str, max_entries: usize) -> Self {
        let now_ns = current_unix_ns();
        let mut inodes = HashMap::new();
        let mut by_rel_path = HashMap::new();
        let mut by_box_id = HashMap::new();

        inodes.insert(
            VIRTUAL_ROOT_NODE_ID,
            InodeRecord {
                ino: VIRTUAL_ROOT_NODE_ID,
                parent_ino: VIRTUAL_ROOT_NODE_ID,
                name: String::new(),
                rel_path: String::new(),
                backing: NodeBacking::RemoteFolder {
                    box_id: root_box_folder_id.to_string(),
                    etag: None,
                    modified_ns: now_ns,
                },
                nlookup: 1,
                open_handles: 0,
                unlinked: false,
                last_used_seq: 1,
                size_is_news: false,
                foreign_versions: 0,
            },
        );
        by_rel_path.insert(String::new(), VIRTUAL_ROOT_NODE_ID);
        by_box_id.insert(root_box_folder_id.to_string(), VIRTUAL_ROOT_NODE_ID);

        Self {
            max_entries: max_entries.max(16),
            next_ino: FIRST_DYNAMIC_NODE_ID,
            next_seq: 1,
            inodes,
            by_rel_path,
            by_box_id,
            children_by_parent: HashMap::new(),
            dir_cache: HashMap::new(),
            negative_cache: HashMap::new(),
            negative_cache_len: 0,
            unlinked_inos_by_rel: HashMap::new(),
            pending_eviction_invals: Vec::new(),
            pins: NodePins::default(),
            overlay: None,
        }
    }

    pub fn set_overlay(&mut self, overlay: Arc<OnlineOverlayIndex>) {
        self.overlay = Some(overlay);
    }

    pub fn take_pending_eviction_invals(&mut self) -> Vec<(u64, String)> {
        std::mem::take(&mut self.pending_eviction_invals)
    }

    pub fn touch_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    pub fn get(&self, ino: u64) -> Option<&InodeRecord> {
        self.inodes.get(&ino)
    }

    pub fn get_mut(&mut self, ino: u64) -> Option<&mut InodeRecord> {
        let seq = self.touch_seq();
        if let Some(rec) = self.inodes.get_mut(&ino) {
            rec.last_used_seq = seq;
            Some(rec)
        } else {
            None
        }
    }

    /// Whether the size changed on Box since the last call.
    pub fn take_size_news(&mut self, ino: u64) -> bool {
        let rec = self.inodes.get_mut(&ino);
        rec.is_some_and(|rec| std::mem::take(&mut rec.size_is_news))
    }

    pub fn record_negative_lookup(&mut self, parent_ino: u64, name: &str, ttl: Duration) {
        if self.negative_cache_len >= 8192 {
            let now = Instant::now();
            let mut remaining = 0usize;
            self.negative_cache.retain(|_, entries| {
                entries.retain(|_, v| v.expires_at > now);
                remaining += entries.len();
                !entries.is_empty()
            });
            self.negative_cache_len = remaining;
            if self.negative_cache_len >= 8192 {
                self.negative_cache.clear();
                self.negative_cache_len = 0;
            }
        }
        let entries = self.negative_cache.entry(parent_ino).or_default();
        let entry = NegativeCacheEntry {
            expires_at: Instant::now() + ttl,
        };
        if let Some(slot) = entries.get_mut(name) {
            *slot = entry;
        } else {
            entries.insert(name.to_string(), entry);
            self.negative_cache_len += 1;
        }
    }

    pub fn is_negative_cached(&self, parent_ino: u64, name: &str) -> bool {
        self.negative_cache
            .get(&parent_ino)
            .and_then(|entries| entries.get(name))
            .is_some_and(|e| e.expires_at > Instant::now())
    }

    pub fn remove_negative_lookup(&mut self, parent_ino: u64, name: &str) -> bool {
        let Some(entries) = self.negative_cache.get_mut(&parent_ino) else {
            return false;
        };
        if entries.remove(name).is_some() {
            self.negative_cache_len = self.negative_cache_len.saturating_sub(1);
            if entries.is_empty() {
                self.negative_cache.remove(&parent_ino);
            }
            true
        } else {
            false
        }
    }

    pub fn upsert_node(
        &mut self,
        parent_ino: u64,
        name: String,
        rel_path: String,
        backing: NodeBacking,
    ) -> u64 {
        let (ino, invals) = self.upsert_node_with_invals(parent_ino, name, rel_path, backing);
        if !invals.is_empty() {
            self.pending_eviction_invals.extend(invals);
        }
        ino
    }

    /// Inserts or updates a node while protecting the newly-inserted inode from immediate LRU
    /// eviction, returning `(ino, kernel_invals)` for any older `nlookup > 0` entries evicted.
    pub fn upsert_node_with_invals(
        &mut self,
        parent_ino: u64,
        name: String,
        rel_path: String,
        backing: NodeBacking,
    ) -> (u64, Vec<(u64, String)>) {
        self.upsert_node_with_invals_inner(parent_ino, name, rel_path, backing, false)
    }

    /// Same as [`Self::upsert_node_with_invals`] for this mount's own finished uploads, so our own
    /// upload never bumps `foreign_versions` or marks `size_is_news`.
    pub fn upsert_own_upload_with_invals(
        &mut self,
        parent_ino: u64,
        name: String,
        rel_path: String,
        backing: NodeBacking,
    ) -> (u64, Vec<(u64, String)>) {
        self.upsert_node_with_invals_inner(parent_ino, name, rel_path, backing, true)
    }

    fn upsert_node_with_invals_inner(
        &mut self,
        parent_ino: u64,
        name: String,
        rel_path: String,
        backing: NodeBacking,
        is_own_upload: bool,
    ) -> (u64, Vec<(u64, String)>) {
        let len_before = self.inodes.len();
        let ino = self.upsert_node_deferring_eviction_inner(
            parent_ino,
            name,
            rel_path,
            backing,
            is_own_upload,
        );
        let invals = if self.inodes.len() > len_before {
            self.evict_excess_except(|r| r.ino == ino)
        } else {
            Vec::new()
        };
        (ino, invals)
    }

    /// Inserts or updates a node without enforcing `max_entries`. Used while loading a whole folder,
    /// which must finish with [`Self::commit_folder_listing`].
    pub fn upsert_node_deferring_eviction(
        &mut self,
        parent_ino: u64,
        name: String,
        rel_path: String,
        backing: NodeBacking,
    ) -> u64 {
        self.upsert_node_deferring_eviction_inner(parent_ino, name, rel_path, backing, false)
    }

    fn upsert_node_deferring_eviction_inner(
        &mut self,
        parent_ino: u64,
        name: String,
        rel_path: String,
        backing: NodeBacking,
        is_own_upload: bool,
    ) -> u64 {
        self.remove_negative_lookup(parent_ino, &name);
        let norm_rel = normalize_rel(&rel_path);
        let new_box_id = match &backing {
            NodeBacking::RemoteFolder { box_id, .. } | NodeBacking::RemoteFile { box_id, .. } => {
                Some(box_id.clone())
            }
            _ => None,
        };

        let existing_ino = new_box_id
            .as_ref()
            .and_then(|bid| self.by_box_id.get(bid).copied())
            .or_else(|| self.by_rel_path.get(&norm_rel).copied())
            .filter(|&ino| ino != VIRTUAL_ROOT_NODE_ID && self.inodes.contains_key(&ino));

        let seq = self.touch_seq();

        if let Some(ino) = existing_ino {
            let old_parent_ino = self.inodes.get(&ino).map(|old| old.parent_ino);
            if let Some(old) = self.inodes.get(&ino) {
                if old.rel_path != norm_rel && self.by_rel_path.get(&old.rel_path) == Some(&ino) {
                    self.by_rel_path.remove(&old.rel_path);
                }
                match &old.backing {
                    NodeBacking::RemoteFolder { box_id, .. }
                    | NodeBacking::RemoteFile { box_id, .. }
                        if new_box_id.as_deref() != Some(box_id.as_str())
                            && self.by_box_id.get(box_id) == Some(&ino) =>
                    {
                        self.by_box_id.remove(box_id);
                    }
                    _ => {}
                }
            }
            if let Some(old_p) = old_parent_ino {
                if old_p != parent_ino {
                    if let Some(set) = self.children_by_parent.get_mut(&old_p) {
                        set.remove(&ino);
                        if set.is_empty() {
                            self.children_by_parent.remove(&old_p);
                        }
                    }
                }
            }
            if let Some(prev_at_rel) = self.by_rel_path.insert(norm_rel.clone(), ino) {
                if prev_at_rel != ino {
                    self.remove_inode_if_safe(prev_at_rel);
                }
            }
            if let Some(ref bid) = new_box_id {
                self.by_box_id.insert(bid.clone(), ino);
            }
            self.children_by_parent
                .entry(parent_ino)
                .or_default()
                .insert(ino);
            if let Some(rec) = self.inodes.get_mut(&ino) {
                rec.parent_ino = parent_ino;
                rec.name = name;
                rec.rel_path = norm_rel;
                let size_before = rec.size_on_box();
                let sha1_before = rec.sha1_on_box().map(str::to_string);
                let etag_before = rec.etag_on_box().map(str::to_string);
                rec.backing = backing;
                if !is_own_upload {
                    let is_new_size = size_before.is_some() && size_before != rec.size_on_box();
                    rec.size_is_news |= is_new_size;
                    let sha1_now = rec.sha1_on_box();
                    let etag_now = rec.etag_on_box();
                    let content_changed = match (sha1_before.as_deref(), sha1_now) {
                        (Some(before), Some(now)) => !before.eq_ignore_ascii_case(now),
                        _ => {
                            etag_before.is_some()
                                && etag_now.is_some()
                                && etag_now != etag_before.as_deref()
                        }
                    };
                    if is_new_size || content_changed {
                        rec.foreign_versions = rec.foreign_versions.wrapping_add(1);
                    }
                }
                rec.last_used_seq = seq;
            }
            return ino;
        }

        let ino = self.next_ino;
        self.next_ino += 1;

        if let Some(ref bid) = new_box_id {
            self.by_box_id.insert(bid.clone(), ino);
        }
        self.by_rel_path.insert(norm_rel.clone(), ino);
        self.children_by_parent
            .entry(parent_ino)
            .or_default()
            .insert(ino);
        self.inodes.insert(
            ino,
            InodeRecord {
                ino,
                parent_ino,
                name,
                rel_path: norm_rel,
                backing,
                nlookup: 0,
                open_handles: 0,
                unlinked: false,
                last_used_seq: seq,
                size_is_news: false,
                foreign_versions: 0,
            },
        );

        ino
    }

    /// Marks `folder_ino` as completely listed and only then trims the table back to `max_entries`,
    /// never dropping the folder or the children that were just loaded. Returns kernel dcache
    /// invalidations for evicted entries.
    pub fn commit_folder_listing(
        &mut self,
        folder_ino: u64,
        child_inos: Vec<u64>,
    ) -> Vec<(u64, String)> {
        self.dir_cache.insert(
            folder_ino,
            CachedDirListing {
                child_inos: child_inos.into_iter().collect(),
                fetched_at: Instant::now(),
                ask_again_at: None,
            },
        );
        self.evict_excess_except(|r| r.ino == folder_ino || r.parent_ino == folder_ino)
    }

    /// Rebinds `src_ino` in-place to `(new_parent_ino, new_name, dst_rel, new_backing)` so
    /// atomic editor saves (`rename(tmp, target)`) preserve target identity while retiring any
    /// overwritten target node cleanly.
    pub fn rebind_inode_on_rename(
        &mut self,
        src_ino: u64,
        new_parent_ino: u64,
        new_name: String,
        dst_rel: String,
        new_backing: NodeBacking,
    ) -> u64 {
        self.remove_negative_lookup(new_parent_ino, &new_name);
        let norm_dst = normalize_rel(&dst_rel);
        let new_box_id = match &new_backing {
            NodeBacking::RemoteFolder { box_id, .. } | NodeBacking::RemoteFile { box_id, .. } => {
                Some(box_id.clone())
            }
            _ => None,
        };

        if src_ino == VIRTUAL_ROOT_NODE_ID || !self.inodes.contains_key(&src_ino) {
            return self.upsert_node(new_parent_ino, new_name, norm_dst, new_backing);
        }

        let mut displaced: Vec<u64> = Vec::new();
        if let Some(&rel_ino) = self.by_rel_path.get(&norm_dst) {
            if rel_ino != src_ino && rel_ino != VIRTUAL_ROOT_NODE_ID {
                displaced.push(rel_ino);
            }
        }
        if let Some(ref bid) = new_box_id {
            if let Some(&bid_ino) = self.by_box_id.get(bid) {
                if bid_ino != src_ino
                    && bid_ino != VIRTUAL_ROOT_NODE_ID
                    && !displaced.contains(&bid_ino)
                {
                    displaced.push(bid_ino);
                }
            }
        }
        for other_ino in displaced {
            let has_open = self
                .inodes
                .get(&other_ino)
                .is_some_and(|r| r.open_handles > 0);
            if has_open {
                self.mark_inode_unlinked_while_open(other_ino);
            } else {
                self.remove_inode_completely(other_ino);
            }
        }

        let seq = self.touch_seq();
        let (old_parent_ino, old_rel, old_box_id) = {
            let rec = self.inodes.get(&src_ino).expect("checked contains_key");
            let obid = match &rec.backing {
                NodeBacking::RemoteFolder { box_id, .. }
                | NodeBacking::RemoteFile { box_id, .. } => Some(box_id.clone()),
                _ => None,
            };
            (rec.parent_ino, rec.rel_path.clone(), obid)
        };

        if old_rel != norm_dst && self.by_rel_path.get(&old_rel) == Some(&src_ino) {
            self.by_rel_path.remove(&old_rel);
        }
        if let Some(ref obid) = old_box_id {
            if new_box_id.as_deref() != Some(obid.as_str())
                && self.by_box_id.get(obid) == Some(&src_ino)
            {
                self.by_box_id.remove(obid);
            }
        }
        if old_parent_ino != new_parent_ino {
            if let Some(set) = self.children_by_parent.get_mut(&old_parent_ino) {
                set.remove(&src_ino);
                if set.is_empty() {
                    self.children_by_parent.remove(&old_parent_ino);
                }
            }
            if let Some(old_listing) = self.dir_cache.get_mut(&old_parent_ino) {
                old_listing.child_inos.remove(&src_ino);
            }
        }

        self.by_rel_path.insert(norm_dst.clone(), src_ino);
        if let Some(ref bid) = new_box_id {
            self.by_box_id.insert(bid.clone(), src_ino);
        }
        self.children_by_parent
            .entry(new_parent_ino)
            .or_default()
            .insert(src_ino);
        if let Some(new_listing) = self.dir_cache.get_mut(&new_parent_ino) {
            new_listing.child_inos.insert(src_ino);
        }

        if let Some(rec) = self.inodes.get_mut(&src_ino) {
            rec.parent_ino = new_parent_ino;
            rec.name = new_name;
            rec.rel_path = norm_dst;
            rec.backing = new_backing;
            rec.unlinked = false;
            rec.last_used_seq = seq;
        }

        src_ino
    }

    pub fn count_direct_subdirs(&self, dir_ino: u64) -> u32 {
        self.children_by_parent
            .get(&dir_ino)
            .map(|set| {
                set.iter()
                    .filter(|&&c_ino| {
                        c_ino != dir_ino
                            && self
                                .inodes
                                .get(&c_ino)
                                .is_some_and(|r| !r.unlinked && r.is_dir())
                    })
                    .count() as u32
            })
            .unwrap_or(0)
    }

    pub fn has_pending_unlinked_rel(&self, rel_path: &str) -> bool {
        let norm = normalize_rel(rel_path);
        self.unlinked_inos_by_rel
            .get(&norm)
            .is_some_and(|set| !set.is_empty())
    }

    pub fn clear_unlinked_ino_rel(&mut self, ino: u64, rel_path: &str) {
        let norm = normalize_rel(rel_path);
        let remove_key = if let Some(set) = self.unlinked_inos_by_rel.get_mut(&norm) {
            set.remove(&ino);
            set.is_empty()
        } else {
            false
        };
        if remove_key {
            self.unlinked_inos_by_rel.remove(&norm);
        }
    }

    pub fn mark_inode_unlinked_while_open(&mut self, ino: u64) {
        if ino == VIRTUAL_ROOT_NODE_ID {
            return;
        }
        let Some(rec) = self.inodes.get_mut(&ino) else {
            return;
        };
        rec.unlinked = true;
        let rel = rec.rel_path.clone();
        let parent_ino = rec.parent_ino;
        let box_id_opt = match &rec.backing {
            NodeBacking::RemoteFolder { box_id, .. } | NodeBacking::RemoteFile { box_id, .. } => {
                Some(box_id.clone())
            }
            _ => None,
        };
        self.unlinked_inos_by_rel
            .entry(normalize_rel(&rel))
            .or_default()
            .insert(ino);
        if self.by_rel_path.get(&rel) == Some(&ino) {
            self.by_rel_path.remove(&rel);
        }
        if let Some(bid) = box_id_opt {
            if self.by_box_id.get(&bid) == Some(&ino) {
                self.by_box_id.remove(&bid);
            }
        }
        if let Some(set) = self.children_by_parent.get_mut(&parent_ino) {
            set.remove(&ino);
            if set.is_empty() {
                self.children_by_parent.remove(&parent_ino);
            }
        }
        if let Some(parent_listing) = self.dir_cache.get_mut(&parent_ino) {
            parent_listing.child_inos.remove(&ino);
        }
    }

    pub fn remove_inode_completely(&mut self, ino: u64) -> Option<InodeRecord> {
        if ino == VIRTUAL_ROOT_NODE_ID {
            return None;
        }
        let removed = self.inodes.remove(&ino)?;
        self.clear_unlinked_ino_rel(ino, &removed.rel_path);
        if self.by_rel_path.get(&removed.rel_path) == Some(&ino) {
            self.by_rel_path.remove(&removed.rel_path);
        }
        match &removed.backing {
            NodeBacking::RemoteFolder { box_id, .. } | NodeBacking::RemoteFile { box_id, .. }
                if self.by_box_id.get(box_id) == Some(&ino) =>
            {
                self.by_box_id.remove(box_id);
            }
            _ => {}
        }
        if let Some(set) = self.children_by_parent.get_mut(&removed.parent_ino) {
            set.remove(&ino);
            if set.is_empty() {
                self.children_by_parent.remove(&removed.parent_ino);
            }
        }
        self.dir_cache.remove(&ino);
        if let Some(removed_neg) = self.negative_cache.remove(&ino) {
            self.negative_cache_len = self.negative_cache_len.saturating_sub(removed_neg.len());
        }
        if let Some(parent_listing) = self.dir_cache.get_mut(&removed.parent_ino) {
            parent_listing.child_inos.remove(&ino);
        }
        Some(removed)
    }

    pub fn rewrite_descendant_paths(&mut self, old_prefix: &str, new_prefix: &str) {
        let old_norm = normalize_rel(old_prefix);
        let new_norm = normalize_rel(new_prefix);
        if old_norm.is_empty() || old_norm == new_norm {
            return;
        }
        let old_slash = format!("{old_norm}/");
        let mut affected: Vec<(u64, String, String)> = Vec::new();
        if let Some(&root_ino) = self
            .by_rel_path
            .get(&new_norm)
            .or_else(|| self.by_rel_path.get(&old_norm))
        {
            let mut stack = vec![root_ino];
            while let Some(dir_ino) = stack.pop() {
                let Some(children) = self.children_by_parent.get(&dir_ino) else {
                    continue;
                };
                for &child_ino in children {
                    if child_ino == dir_ino {
                        continue;
                    }
                    if let Some(rec) = self.inodes.get(&child_ino) {
                        if !rec.unlinked {
                            if let Some(tail) = rec.rel_path.strip_prefix(&old_slash) {
                                let updated = if new_norm.is_empty() {
                                    tail.to_string()
                                } else {
                                    format!("{new_norm}/{tail}")
                                };
                                affected.push((rec.ino, rec.rel_path.clone(), updated));
                            }
                        }
                    }
                    if self.children_by_parent.contains_key(&child_ino) {
                        stack.push(child_ino);
                    }
                }
            }
        } else {
            affected = self
                .inodes
                .values()
                .filter_map(|rec| {
                    if rec.unlinked {
                        return None;
                    }
                    let tail = rec.rel_path.strip_prefix(&old_slash)?;
                    let updated = if new_norm.is_empty() {
                        tail.to_string()
                    } else {
                        format!("{new_norm}/{tail}")
                    };
                    Some((rec.ino, rec.rel_path.clone(), updated))
                })
                .collect();
        }

        for (ino, old_rel, _) in &affected {
            if self.by_rel_path.get(old_rel) == Some(ino) {
                self.by_rel_path.remove(old_rel);
            }
        }
        for (ino, _, new_rel) in affected {
            self.by_rel_path.insert(new_rel.clone(), ino);
            if let Some(rec) = self.inodes.get_mut(&ino) {
                rec.rel_path = new_rel;
            }
        }
    }

    pub fn remove_inode_if_safe(&mut self, ino: u64) -> bool {
        let can_remove = self.inodes.get(&ino).is_some_and(|r| {
            ino != VIRTUAL_ROOT_NODE_ID
                && r.open_handles == 0
                && !matches!(
                    r.backing,
                    NodeBacking::LocalScratchFile { .. }
                        | NodeBacking::LocalScratchFolder { .. }
                        | NodeBacking::LocalDirtyOnlyFile { .. }
                )
        });
        if can_remove {
            self.remove_inode_completely(ino);
            true
        } else {
            false
        }
    }

    /// Decrements `nlookup` and reaps unlinked closed inodes without running LRU eviction.
    /// Callers processing a `FUSE_BATCH_FORGET` call this per item and then invoke
    /// [`Self::evict_excess_if_needed`] once at the end of the batch.
    pub fn forget_no_evict(&mut self, ino: u64, nlookup: u64) {
        if ino == VIRTUAL_ROOT_NODE_ID {
            return;
        }
        let mut drop_unlinked = false;
        if let Some(rec) = self.inodes.get_mut(&ino) {
            rec.nlookup = rec.nlookup.saturating_sub(nlookup);
            if rec.unlinked && rec.open_handles == 0 && rec.nlookup == 0 {
                drop_unlinked = true;
            }
        }
        if drop_unlinked {
            self.remove_inode_completely(ino);
        }
    }

    pub fn forget(&mut self, ino: u64, nlookup: u64) -> Vec<(u64, String)> {
        self.forget_no_evict(ino, nlookup);
        if self.inodes.len() > self.max_entries {
            return self.evict_excess_if_needed();
        }
        Vec::new()
    }

    /// Dynamically adjusts the in-memory inode cap (e.g. when sharing a daemon-wide metadata
    /// budget across 50+ concurrent `OnlineOnly` mounts) and evicts excess clean entries.
    pub fn set_max_entries(&mut self, max_entries: usize) -> Vec<(u64, String)> {
        self.max_entries = max_entries.max(16);
        self.evict_excess_if_needed()
    }

    /// Target low-watermark size after a batch eviction pass (5% hysteresis below `max_entries`),
    /// avoiding per-insert full-table scans once the table reaches `max_entries`.
    #[inline]
    pub fn eviction_low_watermark(&self) -> usize {
        self.max_entries.saturating_sub(self.max_entries / 20)
    }

    pub fn evict_excess_if_needed(&mut self) -> Vec<(u64, String)> {
        self.evict_excess_except(|_| false)
    }

    /// Evicts least-recently-used clean leaves down to [`Self::eviction_low_watermark`] once the
    /// table exceeds `max_entries`: first entries the kernel does not reference, then files, and
    /// folders last (a process may be working inside one).
    fn evict_excess_except(
        &mut self,
        is_protected: impl Fn(&InodeRecord) -> bool,
    ) -> Vec<(u64, String)> {
        if self.inodes.len() <= self.max_entries {
            return Vec::new();
        }
        let target_len = self.eviction_low_watermark();

        let dirty_sets = self
            .overlay
            .as_ref()
            .and_then(|ov| ov.dirty_protection_sets());

        let pins = self.pins.lock();
        let mut candidates: Vec<(u8, u64, u64)> = self
            .inodes
            .values()
            .filter(|r| {
                let is_dirty = dirty_sets.as_ref().is_some_and(|(rels, bids)| {
                    rels.contains(&r.rel_path)
                        || match &r.backing {
                            NodeBacking::RemoteFile { box_id, .. } => bids.contains(box_id),
                            _ => false,
                        }
                });
                let has_children = self
                    .children_by_parent
                    .get(&r.ino)
                    .is_some_and(|children| !children.is_empty());
                r.ino != VIRTUAL_ROOT_NODE_ID
                    && !is_protected(r)
                    && !is_dirty
                    && !pins.protects(r.ino, r.parent_ino)
                    && r.open_handles == 0
                    && !has_children
                    && matches!(
                        r.backing,
                        NodeBacking::RemoteFile { .. } | NodeBacking::RemoteFolder { .. }
                    )
            })
            .map(|r| {
                let tier = match (r.nlookup, r.is_dir()) {
                    (0, _) => 0,
                    (_, false) => 1,
                    (_, true) => 2,
                };
                (tier, r.last_used_seq, r.ino)
            })
            .collect();
        drop(pins);

        let to_evict = self.inodes.len().saturating_sub(target_len);
        if to_evict == 0 || candidates.is_empty() {
            return Vec::new();
        }
        let victims = if to_evict < candidates.len() {
            let (before, _, _) = candidates.select_nth_unstable(to_evict);
            before
        } else {
            &mut candidates[..]
        };

        let mut kernel_invals = Vec::new();
        for &(nlookup_tier, _, victim_ino) in victims.iter() {
            if self.inodes.len() <= target_len {
                break;
            }
            if let Some(rec) = self.inodes.get(&victim_ino) {
                let p_ino = rec.parent_ino;
                if nlookup_tier > 0 && !rec.name.is_empty() {
                    kernel_invals.push((p_ino, rec.name.clone()));
                }
                self.dir_cache.remove(&p_ino);
            }
            self.remove_inode_completely(victim_ino);
        }
        kernel_invals
    }

    pub fn has_current_listing(&self, folder_ino: u64) -> bool {
        self.dir_cache
            .get(&folder_ino)
            .is_some_and(CachedDirListing::is_current)
    }

    pub fn is_waiting_for_box(&self, folder_ino: u64) -> bool {
        self.dir_cache
            .get(&folder_ino)
            .is_some_and(CachedDirListing::is_waiting_for_box)
    }

    /// Keeps showing the old listing, if there is one, and asks Box again after `wait`.
    pub fn keep_old_listing_for(&mut self, folder_ino: u64, wait: Duration) -> bool {
        let Some(listing) = self.dir_cache.get_mut(&folder_ino) else {
            return false;
        };
        listing.ask_again_at = Some(Instant::now() + wait);
        true
    }

    pub fn invalidate_folder_by_ino(&mut self, folder_ino: u64) -> Vec<(u64, String)> {
        if let Some(listing) = self.dir_cache.get_mut(&folder_ino) {
            listing.ask_again_at = Some(Instant::now());
        }
        let Some(entries) = self.negative_cache.remove(&folder_ino) else {
            return Vec::new();
        };
        self.negative_cache_len = self.negative_cache_len.saturating_sub(entries.len());
        entries.into_keys().map(|name| (folder_ino, name)).collect()
    }

    pub fn invalidate_folder_by_box_id(&mut self, folder_box_id: &str) -> Vec<(u64, String)> {
        if let Some(&ino) = self.by_box_id.get(folder_box_id) {
            self.invalidate_folder_by_ino(ino)
        } else {
            Vec::new()
        }
    }

    pub fn invalidate_all_dirs(&mut self) -> Vec<(u64, String)> {
        let now = Instant::now();
        for listing in self.dir_cache.values_mut() {
            listing.ask_again_at = Some(now);
        }
        self.negative_cache_len = 0;
        self.negative_cache
            .drain()
            .flat_map(|(p_ino, entries)| entries.into_keys().map(move |name| (p_ino, name)))
            .collect()
    }

    pub fn invalidate_for_ignore_change(&mut self, ignore: &IgnoreFilter) -> Vec<(u64, String)> {
        self.dir_cache.clear();
        self.negative_cache_len = 0;
        let mut kernel_invals: Vec<(u64, String)> = self
            .negative_cache
            .drain()
            .flat_map(|(p_ino, entries)| entries.into_keys().map(move |name| (p_ino, name)))
            .collect();
        let to_evict: Vec<u64> = self
            .inodes
            .values()
            .filter_map(|r| {
                if r.ino == VIRTUAL_ROOT_NODE_ID || r.open_handles > 0 {
                    return None;
                }
                let (is_dir, box_id) = match &r.backing {
                    NodeBacking::RemoteFolder { box_id, .. } => (true, box_id.as_str()),
                    NodeBacking::RemoteFile { box_id, .. } => (false, box_id.as_str()),
                    _ => return None,
                };
                let mut ignored = ignore.should_ignore_local(&r.rel_path, is_dir)
                    || ignore.is_box_id_excluded(box_id);
                if !ignored {
                    let mut scan = r.rel_path.as_str();
                    while let Some((anc, _)) = scan.rsplit_once('/') {
                        if !anc.is_empty() && ignore.should_ignore_local(anc, true) {
                            ignored = true;
                            break;
                        }
                        scan = anc;
                    }
                }
                if ignored {
                    Some(r.ino)
                } else {
                    None
                }
            })
            .collect();
        for ino in to_evict {
            if let Some(removed) = self.remove_inode_completely(ino) {
                if !removed.name.is_empty() {
                    kernel_invals.push((removed.parent_ino, removed.name));
                }
            }
        }
        kernel_invals
    }
}

pub fn normalize_rel(rel: &str) -> String {
    rel.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

pub fn join_rel(parent_rel: &str, name: &str) -> String {
    let p = normalize_rel(parent_rel);
    let n = name.trim_matches('/');
    if p.is_empty() {
        n.to_string()
    } else {
        format!("{p}/{n}")
    }
}

pub fn split_parent_and_name(rel_path: &str) -> (&str, &str) {
    let trimmed = rel_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", trimmed),
    }
}

pub fn current_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

pub fn split_ns(ns: i64) -> (u64, u32) {
    if ns <= 0 {
        return (0, 0);
    }
    let u = ns as u64;
    (u / 1_000_000_000, (u % 1_000_000_000) as u32)
}

pub fn is_rel_at_or_under(candidate: &str, prefix: &str) -> bool {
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

pub fn is_rel_strictly_under(candidate: &str, prefix: &str) -> bool {
    let norm_cand = candidate.trim_matches('/');
    let norm_pfx = prefix.trim_matches('/');
    if norm_cand.is_empty() {
        return false;
    }
    if norm_pfx.is_empty() {
        return true;
    }
    norm_cand
        .strip_prefix(norm_pfx)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Precomputed `O(1)` lookup indices built once per batch or [`eval_dir_rollup_in_meta`] call so
/// deep directory badge roll-ups never scan `meta.inodes.values()` or `pinned_rows` per child.
pub struct DirRollupIndex<'a> {
    any_cached_file: bool,
    cached_strict_ancestors: HashSet<&'a str>,
    any_non_empty_pinned: bool,
    pinned_strict_ancestors: HashSet<&'a str>,
    any_unhydrated_pinned_file: bool,
    unhydrated_pinned_file_ancestors_or_self: HashSet<&'a str>,
    pinned_by_box_id: HashMap<&'a str, &'a PinnedItem>,
    pinned_folder_box_ids: HashSet<&'a str>,
    pinned_folder_raw_rels: HashSet<&'a str>,
    pinned_folder_norm_rels: HashSet<&'a str>,
    root_folder_pinned: bool,
}

impl<'a> DirRollupIndex<'a> {
    pub fn build(
        meta: &'a MetadataTable,
        pinned_rows: &'a [PinnedItem],
        resident_map: &HashMap<String, u64>,
    ) -> Self {
        let mut idx = Self {
            any_cached_file: false,
            cached_strict_ancestors: HashSet::new(),
            any_non_empty_pinned: false,
            pinned_strict_ancestors: HashSet::new(),
            any_unhydrated_pinned_file: false,
            unhydrated_pinned_file_ancestors_or_self: HashSet::new(),
            pinned_by_box_id: HashMap::new(),
            pinned_folder_box_ids: HashSet::new(),
            pinned_folder_raw_rels: HashSet::new(),
            pinned_folder_norm_rels: HashSet::new(),
            root_folder_pinned: false,
        };

        if !resident_map.is_empty() {
            for (bid, &bytes) in resident_map {
                if bytes == 0 {
                    continue;
                }
                let Some(&ino) = meta.by_box_id.get(bid) else {
                    continue;
                };
                let Some(rec) = meta.inodes.get(&ino) else {
                    continue;
                };
                if !matches!(rec.backing, NodeBacking::RemoteFile { .. }) {
                    continue;
                }
                let rel = rec.rel_path.trim_matches('/');
                if rel.is_empty() {
                    continue;
                }
                idx.any_cached_file = true;
                let mut scan = rel;
                while let Some((anc, _)) = scan.rsplit_once('/') {
                    if !idx.cached_strict_ancestors.insert(anc) {
                        break;
                    }
                    scan = anc;
                }
            }
        }

        if !pinned_rows.is_empty() {
            for p in pinned_rows {
                idx.pinned_by_box_id.entry(p.box_id.as_str()).or_insert(p);
                let norm_rel = p.rel_path.trim_matches('/');
                if !norm_rel.is_empty() {
                    idx.any_non_empty_pinned = true;
                    let mut scan = norm_rel;
                    while let Some((anc, _)) = scan.rsplit_once('/') {
                        if !idx.pinned_strict_ancestors.insert(anc) {
                            break;
                        }
                        scan = anc;
                    }
                }
                match p.item_type {
                    ItemType::File => {
                        if !p.hydrated {
                            idx.any_unhydrated_pinned_file = true;
                            if !norm_rel.is_empty() {
                                idx.unhydrated_pinned_file_ancestors_or_self
                                    .insert(norm_rel);
                                let mut scan = norm_rel;
                                while let Some((anc, _)) = scan.rsplit_once('/') {
                                    if !idx.unhydrated_pinned_file_ancestors_or_self.insert(anc) {
                                        break;
                                    }
                                    scan = anc;
                                }
                            }
                        }
                    }
                    ItemType::Folder => {
                        idx.pinned_folder_box_ids.insert(p.box_id.as_str());
                        idx.pinned_folder_raw_rels.insert(p.rel_path.as_str());
                        if norm_rel.is_empty() {
                            idx.root_folder_pinned = true;
                        } else {
                            idx.pinned_folder_norm_rels.insert(norm_rel);
                        }
                    }
                }
            }
        }

        idx
    }

    #[inline]
    fn has_cached_descendant(&self, dir_rel: &str) -> bool {
        if !self.any_cached_file {
            return false;
        }
        let norm_dir = dir_rel.trim_matches('/');
        if norm_dir.is_empty() {
            true
        } else {
            self.cached_strict_ancestors.contains(norm_dir)
        }
    }

    #[inline]
    fn has_pinned_descendant(&self, dir_rel: &str) -> bool {
        if !self.any_non_empty_pinned {
            return false;
        }
        let norm_dir = dir_rel.trim_matches('/');
        if norm_dir.is_empty() {
            true
        } else {
            self.pinned_strict_ancestors.contains(norm_dir)
        }
    }

    #[inline]
    fn has_unhydrated_pinned_file_at_or_under(&self, dir_rel: &str) -> bool {
        if !self.any_unhydrated_pinned_file {
            return false;
        }
        let norm_dir = dir_rel.trim_matches('/');
        if norm_dir.is_empty() {
            true
        } else {
            self.unhydrated_pinned_file_ancestors_or_self
                .contains(norm_dir)
        }
    }

    #[inline]
    fn has_inherited_folder_pin(&self, item_rel: &str) -> bool {
        if !self.root_folder_pinned && self.pinned_folder_norm_rels.is_empty() {
            return false;
        }
        let norm = item_rel.trim_matches('/');
        if norm.is_empty() {
            return false;
        }
        if self.root_folder_pinned {
            return true;
        }
        let mut scan = norm;
        while let Some((anc, _)) = scan.rsplit_once('/') {
            if self.pinned_folder_norm_rels.contains(anc) {
                return true;
            }
            scan = anc;
        }
        false
    }

    #[inline]
    fn is_folder_explicitly_pinned(&self, box_id: &str, rel_path: &str) -> bool {
        self.pinned_folder_box_ids.contains(box_id)
            || self.pinned_folder_raw_rels.contains(rel_path)
    }
}

pub fn eval_dir_rollup_in_meta(
    meta: &MetadataTable,
    dir_ino: u64,
    dir_rel: &str,
    folder_pinned: bool,
    pinned_rows: &[PinnedItem],
    resident_map: &HashMap<String, u64>,
) -> PathBadgeStatus {
    let idx = DirRollupIndex::build(meta, pinned_rows, resident_map);
    eval_dir_rollup_with_index(meta, dir_ino, dir_rel, folder_pinned, &idx, resident_map)
}

/// Evaluates recursive directory badge roll-up reusing a prebuilt [`DirRollupIndex`] across an
/// entire mount batch so `resident_map` and `pinned_rows` are indexed only once per batch.
pub fn eval_dir_rollup_with_index(
    meta: &MetadataTable,
    dir_ino: u64,
    dir_rel: &str,
    folder_pinned: bool,
    idx: &DirRollupIndex<'_>,
    resident_map: &HashMap<String, u64>,
) -> PathBadgeStatus {
    eval_dir_rollup_indexed(meta, dir_ino, dir_rel, folder_pinned, idx, resident_map)
}

fn eval_dir_rollup_indexed(
    meta: &MetadataTable,
    dir_ino: u64,
    dir_rel: &str,
    folder_pinned: bool,
    idx: &DirRollupIndex<'_>,
    resident_map: &HashMap<String, u64>,
) -> PathBadgeStatus {
    if folder_pinned {
        return if idx.has_unhydrated_pinned_file_at_or_under(dir_rel) {
            PathBadgeStatus::PartialOffline
        } else {
            PathBadgeStatus::Offline
        };
    }

    if let Some(listing) = meta.dir_cache.get(&dir_ino) {
        let mut child_statuses = Vec::with_capacity(listing.child_inos.len());
        for &c_ino in &listing.child_inos {
            let Some(crec) = meta.get(c_ino) else {
                continue;
            };
            let st = match &crec.backing {
                NodeBacking::LocalScratchFile { .. } | NodeBacking::LocalScratchFolder { .. } => {
                    PathBadgeStatus::Ignored
                }
                NodeBacking::LocalDirtyOnlyFile { .. } => PathBadgeStatus::Syncing,
                NodeBacking::RemoteFile { box_id, size, .. } => {
                    let pin_entry = idx.pinned_by_box_id.get(box_id.as_str()).copied();
                    let inherited_folder_pin = idx.has_inherited_folder_pin(&crec.rel_path);
                    let is_pinned = pin_entry.is_some() || inherited_folder_pin;
                    let pin_hydrated = pin_entry.is_some_and(|p| p.hydrated);
                    let resident = resident_map.get(box_id).copied().unwrap_or(0);
                    if (is_pinned && (pin_hydrated || *size == 0))
                        || (*size > 0 && resident >= *size)
                    {
                        PathBadgeStatus::Offline
                    } else if resident > 0 && resident < *size {
                        PathBadgeStatus::PartialOffline
                    } else {
                        PathBadgeStatus::OnlineOnly
                    }
                }
                NodeBacking::RemoteFolder { box_id, .. } => {
                    let child_folder_pinned =
                        idx.is_folder_explicitly_pinned(box_id, &crec.rel_path);
                    eval_dir_rollup_indexed(
                        meta,
                        c_ino,
                        &crec.rel_path,
                        child_folder_pinned,
                        idx,
                        resident_map,
                    )
                }
            };
            child_statuses.push(st);
        }
        return PathBadgeStatus::combine_children(child_statuses, false);
    }

    if idx.has_pinned_descendant(dir_rel) || idx.has_cached_descendant(dir_rel) {
        PathBadgeStatus::PartialOffline
    } else {
        PathBadgeStatus::OnlineOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_remote_file(box_id: &str) -> NodeBacking {
        NodeBacking::RemoteFile {
            box_id: box_id.to_string(),
            parent_box_id: "0".to_string(),
            size: 128,
            sha1: None,
            etag: Some("1".to_string()),
            content_modified_at: None,
            modified_ns: 1,
        }
    }

    #[test]
    fn test_upsert_node_preserves_newly_inserted_inode_when_full_of_looked_up_entries() {
        // Fill table to `max_entries` (16, including root) where every existing entry has `nlookup >= 1`.
        let mut table = MetadataTable::new("0", 16);
        let mut first_ino = 0u64;
        for i in 0..15 {
            let ino = table.upsert_node(
                VIRTUAL_ROOT_NODE_ID,
                format!("old_{i}.txt"),
                format!("old_{i}.txt"),
                make_remote_file(&format!("old_{i}")),
            );
            if i == 0 {
                first_ino = ino;
            }
            table.get_mut(ino).unwrap().nlookup = 1;
        }
        assert_eq!(table.inodes.len(), 16);
        assert!(table.take_pending_eviction_invals().is_empty());

        // Inserting one more node must keep the new node (even with `nlookup == 0`),
        // evict the oldest existing entry instead, and emit its kernel dcache invalidation.
        let new_ino = table.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            "fresh.txt".to_string(),
            "fresh.txt".to_string(),
            make_remote_file("fresh_box_id"),
        );
        assert!(
            table.get(new_ino).is_some(),
            "newly inserted inode must never be evicted by its own upsert_node call"
        );
        assert!(
            table.get(first_ino).is_none(),
            "oldest looked-up entry should be evicted instead"
        );
        assert_eq!(table.inodes.len(), 16);
        let pending = table.take_pending_eviction_invals();
        assert_eq!(
            pending,
            vec![(VIRTUAL_ROOT_NODE_ID, "old_0.txt".to_string())]
        );
    }

    /// Fills `table` up to `max_entries` with files the kernel already references.
    fn fill_with_looked_up_files(table: &mut MetadataTable) {
        while table.inodes.len() < table.max_entries {
            let name = format!("old_{}.txt", table.inodes.len());
            let backing = make_remote_file(&name);
            let ino = table.upsert_node(VIRTUAL_ROOT_NODE_ID, name.clone(), name, backing);
            table.get_mut(ino).unwrap().nlookup = 1;
        }
    }

    fn add_folder(table: &mut MetadataTable, name: &str) -> u64 {
        table.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            name.to_string(),
            name.to_string(),
            NodeBacking::RemoteFolder {
                box_id: format!("id_{name}"),
                etag: None,
                modified_ns: 0,
            },
        )
    }

    fn load_listing(
        table: &mut MetadataTable,
        folder_ino: u64,
        folder: &str,
        n: usize,
    ) -> Vec<u64> {
        let children: Vec<u64> = (0..n)
            .map(|i| {
                table.upsert_node_deferring_eviction(
                    folder_ino,
                    format!("f{i}.txt"),
                    format!("{folder}/f{i}.txt"),
                    make_remote_file(&format!("{folder}_f{i}")),
                )
            })
            .collect();
        let _ = table.commit_folder_listing(folder_ino, children.clone());
        children
    }

    #[test]
    fn test_commit_folder_listing_keeps_every_child_when_table_is_full_of_looked_up_entries() {
        let mut table = MetadataTable::new("0", 16);
        let folder = add_folder(&mut table, "docs");
        fill_with_looked_up_files(&mut table);

        let children = load_listing(&mut table, folder, "docs", 8);

        assert!(children.iter().all(|&c| table.get(c).is_some()));
        assert_eq!(
            table.dir_cache[&folder].child_inos,
            children.iter().copied().collect::<BTreeSet<u64>>()
        );
        assert_eq!(table.inodes.len(), 16, "older entries make room instead");
    }

    #[test]
    fn test_folder_larger_than_the_table_stays_complete_until_the_next_listing() {
        let mut table = MetadataTable::new("0", 16);
        let wide = add_folder(&mut table, "wide");
        let small = add_folder(&mut table, "small");

        let wide_children = load_listing(&mut table, wide, "wide", 40);
        assert!(wide_children.iter().all(|&c| table.get(c).is_some()));
        assert!(table.dir_cache.contains_key(&wide));

        let small_children = load_listing(&mut table, small, "small", 4);
        assert!(small_children.iter().all(|&c| table.get(c).is_some()));
        assert_eq!(table.inodes.len(), 16, "the table shrinks back to its cap");
        assert!(
            !table.dir_cache.contains_key(&wide),
            "a listing that lost children must not be reported as complete"
        );
    }

    #[test]
    fn test_pins_block_eviction_until_the_last_guard_is_dropped() {
        let mut table = MetadataTable::new("0", 64);
        let listed = add_folder(&mut table, "listed");
        let open_dir = add_folder(&mut table, "open_dir");
        let children = load_listing(&mut table, listed, "listed", 40);

        let first = table.pins.pin_listing(listed);
        let second = table.pins.pin_listing(listed);
        let node = table.pins.pin_node(open_dir);
        drop(first);
        let _ = table.set_max_entries(16);
        assert!(children.iter().all(|&c| table.get(c).is_some()));
        assert!(table.get(open_dir).is_some());
        assert!(table.dir_cache.contains_key(&listed));

        drop(second);
        drop(node);
        let _ = table.evict_excess_if_needed();
        assert_eq!(table.inodes.len(), 16);
        assert!(table.get(open_dir).is_none(), "the oldest entry goes first");
        assert!(!table.dir_cache.contains_key(&listed));
    }

    #[test]
    fn test_looked_up_folders_are_evicted_after_looked_up_files() {
        let mut table = MetadataTable::new("0", 32);
        let folder = add_folder(&mut table, "cwd"); // Oldest entry in the table.
        table.get_mut(folder).unwrap().nlookup = 1;
        fill_with_looked_up_files(&mut table);
        let _ = table.set_max_entries(16);
        assert_eq!(table.inodes.len(), 16);
        assert!(table.get(folder).is_some());
    }

    #[test]
    fn test_rewrite_descendant_paths_never_resurrects_unlinked_inodes() {
        let mut table = MetadataTable::new("0", 32);
        let dir_ino = table.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            "src_dir".to_string(),
            "src_dir".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "dir_1".to_string(),
                etag: Some("1".to_string()),
                modified_ns: 1,
            },
        );
        let live_ino = table.upsert_node(
            dir_ino,
            "live.txt".to_string(),
            "src_dir/live.txt".to_string(),
            make_remote_file("f_live"),
        );
        let unlinked_ino = table.upsert_node(
            dir_ino,
            "gone.txt".to_string(),
            "src_dir/gone.txt".to_string(),
            make_remote_file("f_gone"),
        );

        // Simulate open-while-unlinked on `src_dir/gone.txt`, then rename `src_dir` -> `dst_dir`.
        table.get_mut(unlinked_ino).unwrap().open_handles = 1;
        table.mark_inode_unlinked_while_open(unlinked_ino);
        assert!(table.has_pending_unlinked_rel("src_dir/gone.txt"));
        assert!(!table.by_rel_path.contains_key("src_dir/gone.txt"));

        table.rewrite_descendant_paths("src_dir", "dst_dir");

        // Live child moves cleanly to `dst_dir/live.txt`.
        assert_eq!(table.by_rel_path.get("dst_dir/live.txt"), Some(&live_ino));
        assert_eq!(table.get(live_ino).unwrap().rel_path, "dst_dir/live.txt");
        assert!(!table.by_rel_path.contains_key("src_dir/live.txt"));

        // Unlinked child MUST NOT be resurrected in `by_rel_path` or desynced from `unlinked_inos_by_rel`.
        assert!(
            !table.by_rel_path.contains_key("dst_dir/gone.txt"),
            "unlinked inode must never be reinserted into by_rel_path"
        );
        assert!(!table.by_rel_path.contains_key("src_dir/gone.txt"));
        assert_eq!(
            table.get(unlinked_ino).unwrap().rel_path,
            "src_dir/gone.txt"
        );
        assert!(table.has_pending_unlinked_rel("src_dir/gone.txt"));
        assert!(!table.has_pending_unlinked_rel("dst_dir/gone.txt"));

        // Closing the unlinked inode cleans `unlinked_inos_by_rel` cleanly with zero orphan entries.
        table.clear_unlinked_ino_rel(
            unlinked_ino,
            &table.get(unlinked_ino).unwrap().rel_path.clone(),
        );
        assert!(!table.has_pending_unlinked_rel("src_dir/gone.txt"));
    }

    #[test]
    fn test_eval_dir_rollup_in_meta_indexed_cached_pinned_and_uncached_subtrees() {
        let mut meta = MetadataTable::new("0", 256);
        let dir_cached = meta.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            "CachedDir".to_string(),
            "CachedDir".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "d_cached".to_string(),
                etag: Some("1".to_string()),
                modified_ns: 1,
            },
        );
        let dir_deep = meta.upsert_node(
            dir_cached,
            "Nested".to_string(),
            "CachedDir/Nested".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "d_nested".to_string(),
                etag: Some("1".to_string()),
                modified_ns: 1,
            },
        );
        let _f_cached = meta.upsert_node(
            dir_deep,
            "hot.bin".to_string(),
            "CachedDir/Nested/hot.bin".to_string(),
            make_remote_file("f_hot"),
        );
        let dir_cold = meta.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            "ColdDir".to_string(),
            "ColdDir".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "d_cold".to_string(),
                etag: Some("1".to_string()),
                modified_ns: 1,
            },
        );
        let dir_pinned = meta.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            "PinnedDir".to_string(),
            "PinnedDir".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "d_pinned".to_string(),
                etag: Some("1".to_string()),
                modified_ns: 1,
            },
        );

        meta.dir_cache.insert(
            VIRTUAL_ROOT_NODE_ID,
            CachedDirListing {
                child_inos: [dir_cached, dir_cold, dir_pinned].into_iter().collect(),
                fetched_at: Instant::now(),
                ask_again_at: None,
            },
        );

        // 1. Empty resident_map & empty pinned_rows -> all OnlineOnly.
        let empty_res = HashMap::new();
        assert_eq!(
            eval_dir_rollup_in_meta(&meta, VIRTUAL_ROOT_NODE_ID, "", false, &[], &empty_res),
            PathBadgeStatus::OnlineOnly
        );

        // 2. Deep cached file marks CachedDir + root PartialOffline while ColdDir stays OnlineOnly.
        let mut resident = HashMap::new();
        resident.insert("f_hot".to_string(), 128u64);
        assert_eq!(
            eval_dir_rollup_in_meta(&meta, dir_cached, "CachedDir", false, &[], &resident),
            PathBadgeStatus::PartialOffline
        );
        assert_eq!(
            eval_dir_rollup_in_meta(&meta, dir_cold, "ColdDir", false, &[], &resident),
            PathBadgeStatus::OnlineOnly
        );
        assert_eq!(
            eval_dir_rollup_in_meta(&meta, VIRTUAL_ROOT_NODE_ID, "", false, &[], &resident),
            PathBadgeStatus::PartialOffline
        );

        // 3. Pinned folder with hydrated vs unhydrated pinned file.
        let pinned_folder = PinnedItem {
            id: 1,
            sync_root_id: 1,
            box_id: "d_pinned".to_string(),
            item_type: ItemType::Folder,
            rel_path: "PinnedDir".to_string(),
            pinned_path: None,
            expected_size: None,
            expected_sha1: None,
            expected_etag: None,
            hydrated: false,
            created_at: "2026-12-23T00:00:00Z".to_string(),
            updated_at: "2026-12-23T00:00:00Z".to_string(),
        };
        let pinned_unhydrated_file = PinnedItem {
            id: 2,
            sync_root_id: 1,
            box_id: "f_pin".to_string(),
            item_type: ItemType::File,
            rel_path: "PinnedDir/sub/a.txt".to_string(),
            pinned_path: None,
            expected_size: Some(64),
            expected_sha1: None,
            expected_etag: None,
            hydrated: false,
            created_at: "2026-12-23T00:00:00Z".to_string(),
            updated_at: "2026-12-23T00:00:00Z".to_string(),
        };
        assert_eq!(
            eval_dir_rollup_in_meta(
                &meta,
                dir_pinned,
                "PinnedDir",
                true,
                std::slice::from_ref(&pinned_folder),
                &empty_res
            ),
            PathBadgeStatus::Offline
        );
        assert_eq!(
            eval_dir_rollup_in_meta(
                &meta,
                dir_pinned,
                "PinnedDir",
                true,
                &[pinned_folder.clone(), pinned_unhydrated_file],
                &empty_res
            ),
            PathBadgeStatus::PartialOffline
        );
        assert_eq!(
            eval_dir_rollup_in_meta(
                &meta,
                VIRTUAL_ROOT_NODE_ID,
                "",
                false,
                std::slice::from_ref(&pinned_folder),
                &empty_res
            ),
            PathBadgeStatus::PartialOffline
        );
    }

    #[test]
    fn test_negative_cache_nested_forget_no_evict_and_subtree_rewrite() {
        let mut table = MetadataTable::new("0", 16);
        let dir_a = table.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            "dir_a".to_string(),
            "dir_a".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "fa".to_string(),
                etag: None,
                modified_ns: 1,
            },
        );
        let dir_b = table.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            "dir_b".to_string(),
            "dir_b".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "fb".to_string(),
                etag: None,
                modified_ns: 1,
            },
        );
        let sub_a = table.upsert_node(
            dir_a,
            "sub".to_string(),
            "dir_a/sub".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "fsub".to_string(),
                etag: None,
                modified_ns: 1,
            },
        );
        let deep_file = table.upsert_node(
            sub_a,
            "leaf.txt".to_string(),
            "dir_a/sub/leaf.txt".to_string(),
            NodeBacking::RemoteFile {
                box_id: "fl".to_string(),
                parent_box_id: "fsub".to_string(),
                size: 10,
                sha1: None,
                etag: None,
                content_modified_at: None,
                modified_ns: 1,
            },
        );

        // Nested negative lookup cache isolates per-parent folders and supports zero-alloc reads.
        table.record_negative_lookup(dir_a, "missing_a", Duration::from_secs(30));
        table.record_negative_lookup(dir_b, "missing_b", Duration::from_secs(30));
        assert!(table.is_negative_cached(dir_a, "missing_a"));
        assert!(table.is_negative_cached(dir_b, "missing_b"));
        let inv = table.invalidate_folder_by_ino(dir_a);
        assert_eq!(inv, vec![(dir_a, "missing_a".to_string())]);
        assert!(!table.is_negative_cached(dir_a, "missing_a"));
        assert!(table.is_negative_cached(dir_b, "missing_b"));

        // Subtree descendant path rewrite works via `children_by_parent` even after parent rename.
        table.rebind_inode_on_rename(
            dir_a,
            VIRTUAL_ROOT_NODE_ID,
            "dir_renamed".to_string(),
            "dir_renamed".to_string(),
            NodeBacking::RemoteFolder {
                box_id: "fa".to_string(),
                etag: None,
                modified_ns: 2,
            },
        );
        table.rewrite_descendant_paths("dir_a", "dir_renamed");
        assert_eq!(table.get(sub_a).unwrap().rel_path, "dir_renamed/sub");
        assert_eq!(
            table.get(deep_file).unwrap().rel_path,
            "dir_renamed/sub/leaf.txt"
        );
        assert_eq!(
            table.by_rel_path.get("dir_renamed/sub/leaf.txt"),
            Some(&deep_file)
        );
        assert!(!table.by_rel_path.contains_key("dir_a/sub/leaf.txt"));

        // `forget_no_evict` defers eviction until `evict_excess_if_needed` runs once at batch end,
        // and `children_by_parent` protects non-empty parent dirs (`dir_a`, `sub_a`) from eviction.
        let mut extra_inos = Vec::new();
        for i in 0..24 {
            let ino = table.upsert_node_deferring_eviction(
                dir_b,
                format!("f_{i}.txt"),
                format!("dir_b/f_{i}.txt"),
                NodeBacking::RemoteFile {
                    box_id: format!("bf_{i}"),
                    parent_box_id: "fb".to_string(),
                    size: 1,
                    sha1: None,
                    etag: None,
                    content_modified_at: None,
                    modified_ns: 1,
                },
            );
            table.get_mut(ino).unwrap().nlookup = 1;
            extra_inos.push(ino);
        }
        assert!(table.inodes.len() > 16);
        for ino in extra_inos {
            table.forget_no_evict(ino, 1);
        }
        // Still over capacity until the single batch-end eviction runs.
        assert!(table.inodes.len() > 16);
        let _ = table.evict_excess_if_needed();
        assert!(table.inodes.len() <= 16);
        assert!(table.get(dir_a).is_some());
        assert!(table.get(sub_a).is_some());
    }

    #[test]
    fn test_batch_eviction_hysteresis_and_large_flat_dir_child_set_ops() {
        // 1. Batch low-watermark hysteresis (5% below max_entries = 100 -> target 95).
        let mut table = MetadataTable::new("0", 100);
        assert_eq!(table.eviction_low_watermark(), 95);
        for i in 0..99 {
            table.upsert_node(
                VIRTUAL_ROOT_NODE_ID,
                format!("seed_{i:03}.txt"),
                format!("seed_{i:03}.txt"),
                make_remote_file(&format!("b_seed_{i:03}")),
            );
        }
        assert_eq!(table.inodes.len(), 100);

        // Crossing max_entries triggers ONE batch eviction down to low_watermark (95).
        let trigger_ino = table.upsert_node(
            VIRTUAL_ROOT_NODE_ID,
            "trigger.txt".to_string(),
            "trigger.txt".to_string(),
            make_remote_file("b_trigger"),
        );
        assert!(table.get(trigger_ino).is_some());
        assert_eq!(
            table.inodes.len(),
            95,
            "single overflow must batch-evict 5% down to low watermark"
        );
        let survivor_after_batch = table
            .by_rel_path
            .get("seed_006.txt")
            .copied()
            .expect("newer entry survives");
        assert!(
            !table.by_rel_path.contains_key("seed_000.txt"),
            "oldest entries evicted first"
        );

        // Next 5 inserts fill 96..=100 without triggering another eviction pass.
        for i in 0..5 {
            table.upsert_node(
                VIRTUAL_ROOT_NODE_ID,
                format!("headroom_{i}.txt"),
                format!("headroom_{i}.txt"),
                make_remote_file(&format!("b_headroom_{i}")),
            );
        }
        assert_eq!(table.inodes.len(), 100);
        assert!(
            table.get(survivor_after_batch).is_some(),
            "inserts within hysteresis headroom must not trigger eviction"
        );

        // 2. Large flat directory child insertion, rename, unlink, and removal use O(log N) BTreeSet.
        let mut wide_table = MetadataTable::new("0", 8_192);
        let dir_a = add_folder(&mut wide_table, "wide_a");
        let dir_b = add_folder(&mut wide_table, "wide_b");
        let children = load_listing(&mut wide_table, dir_a, "wide_a", 4_000);
        let _ = wide_table.commit_folder_listing(dir_b, Vec::new());
        assert_eq!(wide_table.dir_cache[&dir_a].child_inos.len(), 4_000);

        // Deterministic sorted order preserved.
        let sorted_inos: Vec<u64> = wide_table.dir_cache[&dir_a]
            .child_inos
            .iter()
            .copied()
            .collect();
        assert_eq!(sorted_inos, children);

        // Rebind 500 children from dir_a -> dir_b, mark 500 unlinked, remove remaining 3,000.
        for (i, &ino) in children.iter().enumerate() {
            if i < 500 {
                wide_table.rebind_inode_on_rename(
                    ino,
                    dir_b,
                    format!("moved_{i}.txt"),
                    format!("wide_b/moved_{i}.txt"),
                    make_remote_file(&format!("wide_a_f{i}")),
                );
            } else if i < 1_000 {
                wide_table.mark_inode_unlinked_while_open(ino);
            } else {
                wide_table.remove_inode_completely(ino);
            }
        }
        assert!(wide_table.dir_cache[&dir_a].child_inos.is_empty());
        assert_eq!(wide_table.dir_cache[&dir_b].child_inos.len(), 500);
    }
}
