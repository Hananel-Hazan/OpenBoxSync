//! Kernel invalidation, Box event application, warm prefetch, and coalesced flush scheduling.

use super::super::protocol::{
    write_fuse_notify_inval_entry, write_fuse_notify_inval_inode, FUSE_ROOT_ID,
};
use super::{
    resolve_online_ignore_filter, shared_warm_root_prefetch_sem, OnlineOnlyFs,
    FAILED_SAVE_NOTIFY_COOLDOWN,
};
use crate::notifications::NotificationUrgency;
use async_trait::async_trait;
use openboxsync_core::box_api::{BoxEntry, BoxEvent};
use openboxsync_core::db::ItemType;
use openboxsync_core::hydration::{DirtyFlushOutcome, UploadObserver};
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::transfers::parse_rfc3339_to_system_time;
use openboxsync_core::virtual_fs::{
    current_unix_ns, join_rel, normalize_rel, split_parent_and_name, NodeBacking,
};
use std::collections::{HashMap, HashSet};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

#[async_trait]
impl UploadObserver for OnlineOnlyFs {
    async fn uploaded(&self, rel_path: &str, entry: &BoxEntry) {
        self.tell_listings_in_flight(&entry.id, Some(entry));
        self.update_inode_from_uploaded_entry(rel_path, entry).await;
    }

    async fn upload_settled(&self, rel_path: &str, entry: &BoxEntry) {
        self.refresh_overlay_at_async(rel_path).await;
        self.update_inode_from_uploaded_entry(rel_path, entry).await;
    }

    async fn hide_withdrawn(&self, entry: &BoxEntry) -> bool {
        let hidden = {
            let mut meta = self.meta.lock().await;
            let shown = meta.by_box_id.get(&entry.id).copied();
            let node = shown.and_then(|ino| meta.get(ino).cloned());
            if node.as_ref().is_some_and(|node| node.open_handles > 0) {
                return false;
            }
            node.map(|node| {
                meta.remove_inode_completely(node.ino);
                (node.parent_ino, node.name)
            })
        };
        self.tell_listings_in_flight(&entry.id, None);
        self.push_kernel_entry_invalidations(hidden.into_iter().collect());
        true
    }
}

/// How often to look for copies on Box that nobody wants and that could not be removed at once.
const WITHDRAWN_UPLOADS_CHECK_INTERVAL: Duration = Duration::from_secs(30);

impl OnlineOnlyFs {
    /// Asynchronously pushes kernel dcache entry invalidations off-lock so `write(/dev/fuse)`
    /// (`parent->i_rwsem`) can never invert against `OnlineOnlyFs::meta`.
    pub(super) fn push_kernel_entry_invalidations(&self, entries: Vec<(u64, String)>) {
        if entries.is_empty() {
            return;
        }
        let Some(fd_keepalive) = self.clone_fuse_fd() else {
            return;
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn_blocking(move || {
                let fd = fd_keepalive.get_ref().as_raw_fd();
                for (parent_ino, name) in entries {
                    write_fuse_notify_inval_entry(fd, parent_ino, &name);
                }
            });
        }
    }

    pub(super) fn push_kernel_inode_attr_invalidation(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        let Some(fd_keepalive) = self.clone_fuse_fd() else {
            return;
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            // `off = -1` tells Linux `fuse_reverse_inval_inode` to invalidate attributes ONLY
            // without discarding clean kernel page-cache pages.
            rt.spawn_blocking(move || {
                let fd = fd_keepalive.get_ref().as_raw_fd();
                write_fuse_notify_inval_inode(fd, ino, -1, 0);
            });
        }
    }

    /// Makes sure that the system asks for the size of a file again before it uses it, if that has
    /// changed on Box. Returns whether it had.
    pub(super) async fn settle_size_news(&self, ino: u64) -> bool {
        let is_news = self.meta.lock().await.take_size_news(ino);
        if let Some(fd_keepalive) = self.clone_fuse_fd().filter(|_| is_news) {
            let told = tokio::task::spawn_blocking(move || {
                write_fuse_notify_inval_inode(fd_keepalive.get_ref().as_raw_fd(), ino, -1, 0);
            });
            let _ = told.await;
        }
        is_news
    }

    pub(super) fn push_kernel_inode_full_invalidation(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        let Some(fd_keepalive) = self.clone_fuse_fd() else {
            return;
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn_blocking(move || {
                let fd = fd_keepalive.get_ref().as_raw_fd();
                write_fuse_notify_inval_inode(fd, ino, 0, 0);
            });
        }
    }

    /// Synchronously delivers kernel dcache/inode invalidations from external daemon tasks
    /// (such as `/2.0/events` or ignore-rule updates, always called AFTER dropping `self.meta`)
    /// so subsequent VFS lookups immediately observe remote additions/updates without race windows.
    async fn await_kernel_invalidations(&self, entries: Vec<(u64, String)>, inodes: Vec<u64>) {
        if entries.is_empty() && inodes.is_empty() {
            return;
        }
        let Some(fd_keepalive) = self.clone_fuse_fd() else {
            return;
        };
        let _ = tokio::task::spawn_blocking(move || {
            let fd = fd_keepalive.get_ref().as_raw_fd();
            for (parent_ino, name) in entries {
                write_fuse_notify_inval_entry(fd, parent_ino, &name);
            }
            for ino in inodes {
                if ino != 0 {
                    write_fuse_notify_inval_inode(fd, ino, 0, 0);
                }
            }
        })
        .await;
    }

    /// The program may have been killed, or Box out of reach, before a file was taken off Box that
    /// the user had renamed or deleted here while it was being sent.
    pub(in crate::fuse_mount) fn spawn_withdrawn_uploads_check(self: &Arc<Self>) {
        let fs = Arc::clone(self);
        let mut stop = self.shutdown_rx.clone();
        self.register_background_flush(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.wait_for(|stopping| *stopping) => return,
                    checked = fs.hydration.remove_withdrawn_uploads(fs.root.id) => {
                        if let Err(err) = checked {
                            tracing::debug!(error = %err, "could not look for withdrawn uploads; will retry");
                        }
                    }
                }
                tokio::select! {
                    _ = stop.wait_for(|stopping| *stopping) => return,
                    () = tokio::time::sleep(WITHDRAWN_UPLOADS_CHECK_INTERVAL) => {}
                }
            }
        }));
    }

    pub(crate) fn spawn_warm_root_prefetch(self: &Arc<Self>) {
        if self.client.active_rate_limit_cooldown_remaining().is_some() {
            return;
        }
        let fs_clone = Arc::clone(self);
        let mut shutdown = self.shutdown_rx.clone();
        let sem = Arc::clone(shared_warm_root_prefetch_sem());
        let handle = tokio::spawn(async move {
            if *shutdown.borrow() {
                return;
            }
            let permit = tokio::select! {
                biased;
                _ = shutdown.wait_for(|v| *v) => return,
                p = sem.acquire_owned() => match p {
                    Ok(permit) => permit,
                    Err(_) => return,
                },
            };
            if *shutdown.borrow()
                || fs_clone
                    .client
                    .active_rate_limit_cooldown_remaining()
                    .is_some()
            {
                drop(permit);
                return;
            }
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|v| *v) => {}
                _ = fs_clone.ensure_folder_cached(FUSE_ROOT_ID) => {}
            }
            drop(permit);
        });
        self.register_background_flush(handle);
    }

    pub(super) fn spawn_child_folder_prefetch(self: &Arc<Self>, child_dir_inos: Vec<u64>) {
        if child_dir_inos.is_empty() || self.client.active_rate_limit_cooldown_remaining().is_some()
        {
            return;
        }
        let capped: Vec<u64> = child_dir_inos.into_iter().take(6).collect();
        let fs_clone = Arc::clone(self);
        let mut shutdown = self.shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            for dir_ino in capped {
                if *shutdown.borrow()
                    || fs_clone
                        .client
                        .active_rate_limit_cooldown_remaining()
                        .is_some()
                {
                    break;
                }
                let already_cached = fs_clone.meta.lock().await.has_current_listing(dir_ino);
                if already_cached {
                    continue;
                }
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|v| *v) => break,
                    _ = fs_clone.fetch_folder_into_cache(dir_ino) => {}
                }
            }
        });
        self.register_background_flush(handle);
    }

    pub(crate) fn refresh_overlay(&self) {
        self.overlay.refresh_from_store(&self.store);
    }

    pub(crate) async fn refresh_overlay_async(&self) {
        let overlay = Arc::clone(&self.overlay);
        let store = Arc::clone(&self.store);
        let _ = tokio::task::spawn_blocking(move || {
            overlay.refresh_from_store(&store);
        })
        .await;
    }

    /// The same after only the file at `rel_path` changed. It takes as long no matter how many files
    /// wait for their upload.
    pub(crate) async fn refresh_overlay_at_async(&self, rel_path: &str) {
        let overlay = Arc::clone(&self.overlay);
        let store = Arc::clone(&self.store);
        let rel = rel_path.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            overlay.refresh_path(&store, &rel);
        })
        .await;
    }

    pub(super) fn current_ignore_filter(&self) -> Arc<IgnoreFilter> {
        Arc::clone(&*self.cached_ignore.read().unwrap_or_else(|e| e.into_inner()))
    }

    fn reload_ignore_filter_with_shared(
        &self,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) -> Arc<IgnoreFilter> {
        let loaded = resolve_online_ignore_filter(
            &self.store,
            self.root.id,
            self.initial_root_boxignore.as_deref(),
            shared_global_ignore,
        );
        *self
            .cached_ignore
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::clone(&loaded);
        loaded
    }

    pub(crate) async fn invalidate_for_ignore_change_and_notify_with_shared(
        &self,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) {
        self.refresh_overlay_async().await;
        let ignore = self.reload_ignore_filter_with_shared(shared_global_ignore);
        let kernel_invals = {
            let mut meta = self.meta.lock().await;
            meta.invalidate_for_ignore_change(&ignore)
        };
        self.await_kernel_invalidations(kernel_invals, vec![FUSE_ROOT_ID])
            .await;
    }

    pub(crate) async fn update_max_metadata_entries(&self, max_entries: usize) {
        let kernel_invals = {
            let mut meta = self.meta.lock().await;
            meta.set_max_entries(max_entries)
        };
        self.push_kernel_entry_invalidations(kernel_invals);
    }

    pub(crate) async fn cancel_hydration(&self, box_file_id: &str) -> bool {
        if let Some(name) = self.hydration_progress.cancel_file(box_file_id) {
            self.notifier
                .notify(
                    "OpenBoxSync Hydration Cancelled",
                    &format!("Cancelled on-demand download of '{name}'."),
                    NotificationUrgency::Normal,
                )
                .await;
            true
        } else {
            false
        }
    }

    pub(crate) async fn apply_box_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        self.apply_box_events_inner(events, full_invalidation, true)
            .await;
    }

    pub(crate) async fn apply_box_events_inner(
        &self,
        events: &[BoxEvent],
        full_invalidation: bool,
        invalidate_shared_hydration: bool,
    ) {
        if full_invalidation {
            self.refresh_overlay_async().await;
            let (neg_invals, dir_inos) = {
                let mut meta = self.meta.lock().await;
                let dir_inos: Vec<u64> = meta.dir_cache.keys().copied().collect();
                let neg = meta.invalidate_all_dirs();
                (neg, dir_inos)
            };
            self.await_kernel_invalidations(neg_invals, dir_inos).await;
            return;
        }
        if events.is_empty() {
            return;
        }

        // Invalidate clean block cache once per unique file ID when called directly (skipped when
        // `OnlineOnlyMountManager::apply_remote_events` already invalidated the shared pool).
        if invalidate_shared_hydration && self.hydration.has_cached_clean_blocks() {
            let mut unique_files: HashMap<&str, Option<&str>> = HashMap::new();
            for ev in events {
                if let Some(ref src) = ev.source {
                    if src.item_type == "file" && !src.id.is_empty() {
                        unique_files.insert(src.id.as_str(), src.etag.as_deref());
                    }
                }
            }
            for (file_id, new_etag) in unique_files {
                self.hydration
                    .invalidate_file_blocks_except_etag(file_id, new_etag);
            }
        }

        // Snapshot pinned rows ONCE (1 RwLock read instead of `events.len()` locks) so unpinned
        // mounts skip all per-event overlay lookups in O(1).
        let (_, _, pinned_rows) = self.overlay.snapshot_by_prefix("");
        if !pinned_rows.is_empty() {
            let pinned_files: HashMap<&str, &openboxsync_core::db::PinnedItem> = pinned_rows
                .iter()
                .filter(|p| p.item_type == ItemType::File && !p.box_id.is_empty())
                .map(|p| (p.box_id.as_str(), p))
                .collect();
            if !pinned_files.is_empty() {
                struct StalePinUpdate {
                    box_id: String,
                    pinned_path: Option<String>,
                    expected_size: Option<u64>,
                    new_etag: Option<String>,
                }
                let mut stale_pin_updates: Vec<StalePinUpdate> = Vec::new();
                for ev in events {
                    let Some(ref src) = ev.source else {
                        continue;
                    };
                    if src.item_type != "file" || src.id.is_empty() || src.etag.is_none() {
                        continue;
                    }
                    if let Some(&pin) = pinned_files.get(src.id.as_str()) {
                        if pin.expected_etag != src.etag
                            && self
                                .overlay
                                .get_file_overlay(&src.id, &pin.rel_path)
                                .0
                                .is_none()
                        {
                            stale_pin_updates.push(StalePinUpdate {
                                box_id: src.id.clone(),
                                pinned_path: pin.pinned_path.clone(),
                                expected_size: pin.expected_size.map(|v| v.max(0) as u64),
                                new_etag: src.etag.clone(),
                            });
                        }
                    }
                }
                if !stale_pin_updates.is_empty() {
                    let store = Arc::clone(&self.store);
                    let root_id = self.root.id;
                    let _ = tokio::task::spawn_blocking(move || {
                        for upd in stale_pin_updates {
                            let _ = store.update_pinned_item_hydration(
                                root_id,
                                &upd.box_id,
                                upd.pinned_path.as_deref(),
                                upd.expected_size,
                                None,
                                upd.new_etag.as_deref(),
                                false,
                            );
                        }
                    })
                    .await;
                    self.refresh_overlay_async().await;
                }
            }
        }

        // Single-pass `meta.lock().await`: skip unrelated events in O(1) with zero String clones
        // or HashSet allocations when neither `src.id` nor `src.parent.id` exists in `by_box_id`.
        let mut entry_invals: Vec<(u64, String)> = Vec::new();
        let mut inode_invals: Vec<u64> = Vec::new();
        {
            let mut meta = self.meta.lock().await;
            let mut invalidate_all = false;
            let mut folders_to_invalidate_inos: HashSet<u64> = HashSet::new();

            for ev in events {
                let Some(ref src) = ev.source else {
                    invalidate_all = true;
                    break;
                };
                let src_ino = if !src.id.is_empty() {
                    meta.by_box_id.get(&src.id).copied()
                } else {
                    None
                };
                let parent_ino = src
                    .parent
                    .as_ref()
                    .filter(|p| !p.id.is_empty())
                    .and_then(|p| meta.by_box_id.get(&p.id).copied());

                if src_ino.is_none() && parent_ino.is_none() {
                    continue;
                }

                let is_remove_event = ev.event_type.contains("TRASH")
                    || ev.event_type.contains("DELETE")
                    || src.item_status.as_deref().is_some_and(|s| s != "active");

                if let Some(p_ino) = parent_ino {
                    folders_to_invalidate_inos.insert(p_ino);
                    if !src.name.is_empty() {
                        meta.remove_negative_lookup(p_ino, &src.name);
                        entry_invals.push((p_ino, src.name.clone()));
                    }
                }

                if let Some(ino) = src_ino {
                    let rec_info = meta.get(ino).map(|r| (r.parent_ino, r.name.clone()));
                    if let Some((rec_parent_ino, rec_name)) = rec_info {
                        if (src.item_type == "folder" || src.item_type == "file")
                            && meta.get(rec_parent_ino).is_some_and(|pr| {
                                matches!(pr.backing, NodeBacking::RemoteFolder { .. })
                            })
                        {
                            folders_to_invalidate_inos.insert(rec_parent_ino);
                        }
                        if src.item_type == "folder" {
                            folders_to_invalidate_inos.insert(ino);
                        }
                        let mut removed = false;
                        if is_remove_event {
                            if !rec_name.is_empty() {
                                entry_invals.push((rec_parent_ino, rec_name.clone()));
                            }
                            removed = meta.remove_inode_if_safe(ino);
                            if removed {
                                folders_to_invalidate_inos.remove(&ino);
                            }
                        }
                        if src.item_type == "file" && !removed {
                            inode_invals.push(ino);
                            if !is_remove_event && !rec_name.is_empty() {
                                entry_invals.push((rec_parent_ino, rec_name));
                            }
                        }
                    }
                }
            }

            if invalidate_all {
                inode_invals.extend(meta.dir_cache.keys().copied());
                entry_invals.extend(meta.invalidate_all_dirs());
            } else {
                for d_ino in folders_to_invalidate_inos {
                    inode_invals.push(d_ino);
                    entry_invals.extend(meta.invalidate_folder_by_ino(d_ino));
                }
            }
        }
        self.await_kernel_invalidations(entry_invals, inode_invals)
            .await;
    }

    /// Spawns `flush_and_sync_inode_metadata` onto `background_flushes` so slow multi-second Box
    /// uploads never freeze desktop editors on `close()` / `rename()`, while awaiting up to
    /// `fast_budget` (`250 ms`) so fast small saves complete deterministically before returning.
    pub(super) async fn run_flush_with_fast_budget(
        self: &Arc<Self>,
        rel_path: &str,
        fast_budget: Duration,
    ) -> Option<bool> {
        let norm = normalize_rel(rel_path);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<bool>();
        let fs_clone = Arc::clone(self);
        let mut shutdown = self.shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            if *shutdown.borrow() {
                let _ = done_tx.send(false);
                return;
            }
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|v| *v) => {
                    let _ = done_tx.send(false);
                }
                uploaded = fs_clone.flush_and_sync_inode_metadata(&norm) => {
                    let _ = done_tx.send(uploaded);
                }
            }
        });
        self.register_background_flush(handle);
        tokio::time::timeout(fast_budget, done_rx)
            .await
            .ok()
            .and_then(Result::ok)
    }

    pub(super) fn cancel_pending_new_flush(&self, rel_path: &str) {
        let norm = normalize_rel(rel_path);
        let mut map = self
            .pending_new_flushes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&norm);
    }

    pub(super) fn schedule_coalesced_new_file_flush(self: &Arc<Self>, rel_path: String) {
        let norm = normalize_rel(&rel_path);
        let seq = self.flush_seq.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = self
                .pending_new_flushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(norm.clone(), seq);
        }
        let delay = self.config.new_file_flush_coalesce;
        let fs_clone = Arc::clone(self);
        let mut shutdown = self.shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            if *shutdown.borrow() {
                return;
            }
            if !delay.is_zero() {
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|v| *v) => return,
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            let still_current = {
                let mut map = fs_clone
                    .pending_new_flushes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if map.get(&norm) == Some(&seq) {
                    map.remove(&norm);
                    true
                } else {
                    false
                }
            };
            if still_current && !*shutdown.borrow() {
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|v| *v) => {}
                    _ = fs_clone.flush_and_sync_inode_metadata(&norm) => {}
                }
            }
        });
        self.register_background_flush(handle);
    }

    pub(super) fn rewrite_pending_new_flushes_prefix(&self, old_prefix: &str, new_prefix: &str) {
        let old_norm = normalize_rel(old_prefix);
        let new_norm = normalize_rel(new_prefix);
        if old_norm.is_empty() || old_norm == new_norm {
            return;
        }
        let old_slash = format!("{old_norm}/");
        let mut map = self
            .pending_new_flushes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let updates: Vec<(String, String, u64)> = map
            .iter()
            .filter_map(|(rel, &seq)| {
                let updated = if rel == &old_norm {
                    new_norm.clone()
                } else {
                    let tail = rel.strip_prefix(&old_slash)?;
                    if new_norm.is_empty() {
                        tail.to_string()
                    } else {
                        format!("{new_norm}/{tail}")
                    }
                };
                Some((rel.clone(), updated, seq))
            })
            .collect();
        for (old_k, _, _) in &updates {
            map.remove(old_k);
        }
        for (_, new_k, seq) in updates {
            if !new_k.is_empty() {
                map.insert(new_k, seq);
            }
        }
    }

    pub(crate) async fn flush_and_sync_inode_metadata(&self, rel_path: &str) -> bool {
        let norm_rel = normalize_rel(rel_path);
        let res = self
            .hydration
            .flush_dirty_file(self.root.id, &norm_rel)
            .await;
        match &res {
            Ok(DirtyFlushOutcome::Uploaded { .. } | DirtyFlushOutcome::SkippedOpenHandle) => {
                self.refresh_overlay_at_async(&norm_rel).await;
            }
            _ => self.refresh_overlay_async().await,
        }
        match res {
            Ok(DirtyFlushOutcome::Uploaded { .. }) => true,
            Ok(DirtyFlushOutcome::ReadOnlyPreserved {
                preserved_rel_path,
                remote_entry,
                ..
            }) => {
                let mut inval_dir_ino = None;
                let mut inval_file_ino = None;
                let mut entry_invals = Vec::new();
                {
                    let mut meta = self.meta.lock().await;
                    if let Some(ref rem) = remote_entry {
                        if let Some(&ino) = meta.by_box_id.get(&rem.id) {
                            inval_file_ino = Some(ino);
                            let parent_ino =
                                meta.get(ino).map(|r| r.parent_ino).unwrap_or(FUSE_ROOT_ID);
                            let p_box = rem
                                .parent
                                .as_ref()
                                .map(|p| p.id.clone())
                                .unwrap_or_else(|| self.root.box_folder_id.clone());
                            let mod_ns = rem
                                .effective_modified_at()
                                .and_then(parse_rfc3339_to_system_time)
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
                                .unwrap_or_else(current_unix_ns);
                            entry_invals.push((parent_ino, rem.name.clone()));
                            let (_, ev_invals) = meta.upsert_node_with_invals(
                                parent_ino,
                                rem.name.clone(),
                                norm_rel.clone(),
                                NodeBacking::RemoteFile {
                                    box_id: rem.id.clone(),
                                    parent_box_id: p_box,
                                    size: rem.size.unwrap_or(0),
                                    sha1: rem.sha1.clone(),
                                    etag: rem.etag.clone(),
                                    content_modified_at: rem
                                        .effective_modified_at()
                                        .map(str::to_string),
                                    modified_ns: mod_ns,
                                },
                            );
                            entry_invals.extend(ev_invals);
                        }
                    }
                    let (parent_rel, ro_name) = split_parent_and_name(&preserved_rel_path);
                    if let Some(&p_ino) = meta.by_rel_path.get(parent_rel) {
                        inval_dir_ino = Some(p_ino);
                        entry_invals.push((p_ino, ro_name.to_string()));
                        let p_box = match meta.get(p_ino).map(|r| &r.backing) {
                            Some(NodeBacking::RemoteFolder { box_id, .. }) => box_id.clone(),
                            _ => self.root.box_folder_id.clone(),
                        };
                        let (_, ev_invals) = meta.upsert_node_with_invals(
                            p_ino,
                            ro_name.to_string(),
                            preserved_rel_path.clone(),
                            NodeBacking::LocalDirtyOnlyFile {
                                parent_box_id: p_box,
                            },
                        );
                        entry_invals.extend(ev_invals);
                    }
                }
                self.push_kernel_entry_invalidations(entry_invals);
                if let Some(f_ino) = inval_file_ino {
                    self.push_kernel_inode_full_invalidation(f_ino);
                }
                if let Some(d_ino) = inval_dir_ino {
                    self.push_kernel_inode_full_invalidation(d_ino);
                }
                self.notifier.notify_dedup(
                    &format!("ro:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "Saved Local Copy (Read-Only Box Folder)",
                    &format!(
                        "'{}' is read-only on Box; preserved your edits locally as '{}'.",
                        norm_rel, preserved_rel_path
                    ),
                    NotificationUrgency::Normal,
                );
                false
            }
            Ok(DirtyFlushOutcome::Conflict {
                conflicted_copy_entry,
                message,
            }) => {
                let mut neg_invals = Vec::new();
                let mut inval_dir_ino = None;
                {
                    let mut meta = self.meta.lock().await;
                    let (parent_rel, _) = split_parent_and_name(&norm_rel);
                    if let Some(&p_ino) = meta.by_rel_path.get(parent_rel) {
                        inval_dir_ino = Some(p_ino);
                        neg_invals = meta.invalidate_folder_by_ino(p_ino);
                        if let Some(conf) = conflicted_copy_entry {
                            let conf_rel = join_rel(parent_rel, &conf.name);
                            let p_box = conf
                                .parent
                                .as_ref()
                                .map(|p| p.id.clone())
                                .unwrap_or_else(|| self.root.box_folder_id.clone());
                            let (_, ev_invals) = meta.upsert_node_with_invals(
                                p_ino,
                                conf.name.clone(),
                                conf_rel,
                                NodeBacking::RemoteFile {
                                    box_id: conf.id.clone(),
                                    parent_box_id: p_box,
                                    size: conf.size.unwrap_or(0),
                                    sha1: conf.sha1.clone(),
                                    etag: conf.etag.clone(),
                                    content_modified_at: conf
                                        .effective_modified_at()
                                        .map(str::to_string),
                                    modified_ns: current_unix_ns(),
                                },
                            );
                            neg_invals.extend(ev_invals);
                        }
                    }
                }
                self.push_kernel_entry_invalidations(neg_invals);
                if let Some(d_ino) = inval_dir_ino {
                    self.push_kernel_inode_full_invalidation(d_ino);
                }
                self.notifier.notify_dedup(
                    &format!("conflict:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "File Conflict Preserved",
                    &message,
                    NotificationUrgency::Normal,
                );
                false
            }
            Ok(DirtyFlushOutcome::Rejected { message, .. }) => {
                self.notifier.notify_dedup(
                    &format!("reject:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "Could Not Upload Online-Only Edit",
                    &message,
                    NotificationUrgency::Normal,
                );
                false
            }
            Ok(DirtyFlushOutcome::SkippedOpenHandle) => false,
            Err(err) => {
                tracing::debug!(
                    rel_path = %norm_rel,
                    error = %err,
                    "deferred OnlineOnly dirty upload (staged copy stays locked on disk)"
                );
                false
            }
        }
    }

    pub(super) async fn update_inode_from_uploaded_entry(&self, norm_rel: &str, entry: &BoxEntry) {
        let mut target_ino_opt = None;
        let mut neg_invals = Vec::new();
        {
            let mut meta = self.meta.lock().await;
            let mod_ns = entry
                .effective_modified_at()
                .and_then(parse_rfc3339_to_system_time)
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
                .unwrap_or_else(current_unix_ns);

            if let Some(&existing_ino) = meta.by_box_id.get(&entry.id) {
                if let Some(existing_rec) = meta.get(existing_ino).cloned() {
                    if !existing_rec.unlinked {
                        let parent_box_id = entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                match meta.get(existing_rec.parent_ino).map(|r| &r.backing) {
                                    Some(NodeBacking::RemoteFolder { box_id, .. }) => {
                                        Some(box_id.clone())
                                    }
                                    _ => None,
                                }
                            })
                            .unwrap_or_else(|| self.root.box_folder_id.clone());
                        let (ino, ev_invals) = meta.upsert_own_upload_with_invals(
                            existing_rec.parent_ino,
                            existing_rec.name,
                            existing_rec.rel_path,
                            NodeBacking::RemoteFile {
                                box_id: entry.id.clone(),
                                parent_box_id,
                                size: entry.size.unwrap_or(0),
                                sha1: entry.sha1.clone(),
                                etag: entry.etag.clone(),
                                content_modified_at: entry
                                    .effective_modified_at()
                                    .map(str::to_string),
                                modified_ns: mod_ns,
                            },
                        );
                        neg_invals.extend(ev_invals);
                        target_ino_opt = Some(ino);
                    }
                }
            }

            if target_ino_opt.is_none() {
                let (parent_rel, base_name) = split_parent_and_name(norm_rel);
                let entry_parent_id = entry
                    .parent
                    .as_ref()
                    .map(|p| p.id.as_str())
                    .filter(|s| !s.is_empty());

                let parent_ino_opt = entry_parent_id
                    .and_then(|pid| meta.by_box_id.get(pid).copied())
                    .or_else(|| {
                        if parent_rel.is_empty() {
                            Some(FUSE_ROOT_ID)
                        } else {
                            meta.by_rel_path.get(parent_rel).copied()
                        }
                    });

                let Some(parent_ino) = parent_ino_opt else {
                    neg_invals = meta.invalidate_all_dirs();
                    drop(meta);
                    self.push_kernel_entry_invalidations(neg_invals);
                    return;
                };

                let live_parent_rel = meta
                    .get(parent_ino)
                    .map(|r| r.rel_path.clone())
                    .unwrap_or_default();
                let parent_box_id = entry_parent_id
                    .map(str::to_string)
                    .or_else(|| match meta.get(parent_ino).map(|r| &r.backing) {
                        Some(NodeBacking::RemoteFolder { box_id, .. }) => Some(box_id.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| self.root.box_folder_id.clone());

                let child_name = if entry.name.is_empty() {
                    base_name.to_string()
                } else {
                    entry.name.clone()
                };
                let effective_rel = join_rel(&live_parent_rel, &child_name);

                if !meta.by_rel_path.contains_key(&effective_rel) {
                    neg_invals.extend(meta.invalidate_folder_by_ino(parent_ino));
                } else {
                    let (ino, ev_invals) = meta.upsert_own_upload_with_invals(
                        parent_ino,
                        child_name,
                        effective_rel,
                        NodeBacking::RemoteFile {
                            box_id: entry.id.clone(),
                            parent_box_id,
                            size: entry.size.unwrap_or(0),
                            sha1: entry.sha1.clone(),
                            etag: entry.etag.clone(),
                            content_modified_at: entry.effective_modified_at().map(str::to_string),
                            modified_ns: mod_ns,
                        },
                    );
                    neg_invals.extend(ev_invals);
                    target_ino_opt = Some(ino);
                }
            }
        }

        if !neg_invals.is_empty() {
            self.push_kernel_entry_invalidations(neg_invals);
        }
        if let Some(ino) = target_ino_opt {
            self.push_kernel_inode_attr_invalidation(ino);
        }
    }
}
