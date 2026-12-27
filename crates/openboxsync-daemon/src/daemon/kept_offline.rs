//! Keeps the copies of files and folders that the user wants available offline up to date.

use super::*;
use openboxsync_core::box_api::{BoxApiError, BoxEntry, BoxEvent};
use openboxsync_core::db::{ItemType, PinnedItem};
use openboxsync_core::hydration::HydrationError;
use std::collections::{BTreeSet, HashMap, HashSet};

const SHORTEST_WAIT: Duration = Duration::from_secs(60);
const LONGEST_WAIT: Duration = Duration::from_secs(3600);

/// Outdated items are marked in the database, so a restart loses none.
pub(super) struct KeptOffline {
    /// Something may be outdated.
    due: AtomicBool,
    /// News from Box was lost: compare also the files that are not in a kept folder.
    compare_files: AtomicBool,
    /// News from Box was lost: refresh all cached ancestor listings along pinned paths.
    refresh_all_ancestors: AtomicBool,
    /// Box folder IDs whose cached `folder_listings` may be stale due to recent Box events.
    stale_ancestors: std::sync::Mutex<HashSet<String>>,
    /// Box item IDs (pinned items or unpinned ancestor folders) moved, renamed, or trashed on Box
    /// whose parent chain should be verified against Box even when their previous parent wasn't
    /// reported in the `ITEM_MOVE` event.
    check_pin_ids: std::sync::Mutex<HashSet<String>>,
    /// Taken by the one pass that runs; how long to wait after a failure, and until when.
    pause: Mutex<(Duration, Option<Instant>)>,
}

impl Default for KeptOffline {
    fn default() -> Self {
        Self {
            due: AtomicBool::new(true),
            compare_files: AtomicBool::new(false),
            refresh_all_ancestors: AtomicBool::new(false),
            stale_ancestors: std::sync::Mutex::new(HashSet::new()),
            check_pin_ids: std::sync::Mutex::new(HashSet::new()),
            pause: Mutex::new((SHORTEST_WAIT, None)),
        }
    }
}

struct Refresh<'a> {
    ctrl: &'a DaemonController,
    client: BoxApiClient,
    hyd: Arc<HydrationCacheManager>,
    root: &'a SyncRoot,
    ignore: IgnoreFilter,
    refresh_all_ancestors: bool,
    stale_ancestors: &'a HashSet<String>,
    check_pin_ids: &'a HashSet<String>,
}

impl DaemonController {
    /// Marks offline pin metadata as needing an ancestor-listing / refresh pass (for example
    /// immediately after the user pins or unpins a path via IPC or a file-manager menu).
    pub(super) fn note_kept_offline_pin_changed(&self) {
        self.kept_offline.due.store(true, Ordering::SeqCst);
        self.hydration_wake.notify_one();
    }

    pub(super) fn note_kept_offline_changes(&self, events: &[BoxEvent], everything: bool) {
        if !self.store.may_have_pinned_items() {
            return;
        }
        let folders: HashSet<&str> = events
            .iter()
            .filter_map(|ev| ev.source.as_ref())
            .flat_map(|src| {
                let itself = (src.item_type == "folder").then_some(src.id.as_str());
                itself
                    .into_iter()
                    .chain(src.parent.as_ref().map(|p| p.id.as_str()))
            })
            .collect();
        let folders: Vec<&str> = folders.into_iter().collect();
        let outdated = (!everything).then_some(folders.as_slice());
        if let Err(err) = self.store.mark_kept_folders_outdated(outdated) {
            tracing::warn!(error = %err, "could not note changes in folders kept offline");
        }
        if everything {
            self.kept_offline
                .compare_files
                .store(true, Ordering::SeqCst);
            self.kept_offline
                .refresh_all_ancestors
                .store(true, Ordering::SeqCst);
        } else if !folders.is_empty() || !events.is_empty() {
            if !folders.is_empty() {
                let mut stale = self
                    .kept_offline
                    .stale_ancestors
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for id in &folders {
                    stale.insert((*id).to_string());
                }
            }
            if self.store.may_have_pinned_items() {
                let mut check = self
                    .kept_offline
                    .check_pin_ids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for ev in events {
                    if let Some(src) = ev.source.as_ref() {
                        if ev.event_type.is_empty()
                            || matches!(
                                ev.event_type.as_str(),
                                "ITEM_MOVE"
                                    | "ITEM_RENAME"
                                    | "ITEM_TRASH"
                                    | "ITEM_UNDELETE_VIA_TRASH"
                            )
                        {
                            check.insert(src.id.clone());
                        }
                    }
                }
            }
        }
        self.kept_offline.due.store(true, Ordering::SeqCst);
        self.hydration_wake.notify_one();
    }

    /// Fetches what is outdated, in the background and one pass at a time.
    pub(super) async fn refresh_kept_offline(self: &Arc<Self>) {
        let kept = &self.kept_offline;
        if !kept.due.load(Ordering::Acquire) {
            return;
        }
        if !self.store.may_have_pinned_items() {
            kept.due.store(false, Ordering::Release);
            kept.compare_files.store(false, Ordering::Release);
            kept.refresh_all_ancestors.store(false, Ordering::Release);
            kept.stale_ancestors
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            kept.check_pin_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            return;
        }
        // Check lock contention and retry backoff BEFORE spawning a Tokio task.
        {
            let Ok(pause) = kept.pause.try_lock() else {
                return;
            };
            if pause.1.is_some_and(|until| Instant::now() < until) {
                return;
            }
        }
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let ctrl = Arc::clone(self);
        tokio::spawn(async move {
            let kept = &ctrl.kept_offline;
            let Ok(mut pause) = kept.pause.try_lock() else {
                return;
            };
            if pause.1.is_some_and(|until| Instant::now() < until) {
                return;
            }
            kept.due.store(false, Ordering::SeqCst);
            let compare_files = kept.compare_files.swap(false, Ordering::SeqCst);
            let refresh_all_ancestors = kept.refresh_all_ancestors.swap(false, Ordering::SeqCst);
            let stale_ancestors = {
                let mut guard = kept
                    .stale_ancestors
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            let check_pin_ids = {
                let mut guard = kept.check_pin_ids.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            let result = tokio::select! {
                _ = ctrl.shutdown_cancel.cancelled() => return,
                result = ctrl.refresh_kept_offline_now(
                    compare_files,
                    refresh_all_ancestors,
                    &stale_ancestors,
                    &check_pin_ids,
                ) => result,
            };
            let wait = pause.0;
            *pause = (SHORTEST_WAIT, None);
            if let Err(err) = result {
                tracing::warn!(error = %err, "could not update all files kept offline; will try again");
                kept.due.store(true, Ordering::SeqCst);
                kept.compare_files.fetch_or(compare_files, Ordering::SeqCst);
                kept.refresh_all_ancestors
                    .fetch_or(refresh_all_ancestors, Ordering::SeqCst);
                if !stale_ancestors.is_empty() {
                    let mut guard = kept
                        .stale_ancestors
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    guard.extend(stale_ancestors);
                }
                if !check_pin_ids.is_empty() {
                    let mut guard = kept.check_pin_ids.lock().unwrap_or_else(|e| e.into_inner());
                    guard.extend(check_pin_ids);
                }
                *pause = ((wait * 2).min(LONGEST_WAIT), Some(Instant::now() + wait));
            }
        });
    }

    async fn refresh_kept_offline_now(
        &self,
        compare_files: bool,
        refresh_all_ancestors: bool,
        stale_ancestors: &HashSet<String>,
        check_pin_ids: &HashSet<String>,
    ) -> Result<(), HydrationError> {
        let (Some(engine), Some(hyd)) =
            (self.current_engine().await, self.current_hydration().await)
        else {
            return Ok(());
        };
        let mut result = Ok(());
        for root in self.store.list_sync_roots()? {
            if !root.enabled || root.sync_mode != SyncMode::OnlineOnly {
                continue;
            }
            let refresh = Refresh {
                ctrl: self,
                client: engine.client.clone(),
                hyd: Arc::clone(&hyd),
                root: &root,
                ignore: self.load_root_ignore_filter(&root),
                refresh_all_ancestors,
                stale_ancestors,
                check_pin_ids,
            };
            result = refresh.folders().await.and(result);
            result = refresh.files(compare_files).await.and(result);
            result = refresh.remember_the_way().await.and(result);
        }
        self.mount_manager.refresh_all_overlays().await;
        result
    }
}

impl Refresh<'_> {
    fn pin(&self, box_id: &str) -> Result<Option<PinnedItem>, HydrationError> {
        let store = &self.ctrl.store;
        Ok(store.get_pinned_item_by_box_id(self.root.id, box_id)?)
    }

    /// Rebinds a batch of renamed/moved pinned items in two phases so cyclic swaps
    /// (`a <-> b` or `dir1 <-> dir2`) never clobber each other's `rel_path`.
    fn rebind_renamed_pins(
        &self,
        renames: &[(String, String, String, bool)],
    ) -> Result<(), HydrationError> {
        if renames.is_empty() {
            return Ok(());
        }
        let store = &self.ctrl.store;
        for (box_id, old_rel, _, is_folder) in renames {
            let tmp = format!("__openboxsync_rebind_{box_id}__");
            if *is_folder {
                store.rebind_pinned_items_prefix(self.root.id, old_rel, &tmp)?;
            } else {
                store.update_pinned_item_rel_path(self.root.id, box_id, &tmp)?;
            }
        }
        for (box_id, _, new_rel, is_folder) in renames {
            let tmp = format!("__openboxsync_rebind_{box_id}__");
            if *is_folder {
                store.rebind_pinned_items_prefix(self.root.id, &tmp, new_rel)?;
            } else {
                store.update_pinned_item_rel_path(self.root.id, box_id, new_rel)?;
            }
        }
        Ok(())
    }

    /// Lists each outdated folder again. New folders in it count as outdated too.
    async fn folders(&self) -> Result<(), HydrationError> {
        let mut result = Ok(());
        let mut done = HashSet::new();
        loop {
            let mut outdated = self.ctrl.store.list_outdated_kept_folders(self.root.id)?;
            outdated.retain(|folder| done.insert(folder.box_id.clone()));
            if outdated.is_empty() {
                return result;
            }
            for folder in outdated {
                match self.folder(&folder).await {
                    Ok(()) => self.ctrl.store.mark_kept_folder_current(&folder)?,
                    Err(err) => result = Err(err),
                }
            }
        }
    }

    async fn folder(&self, folder: &PinnedItem) -> Result<(), HydrationError> {
        let items = match self.client.list_all_folder_items(&folder.box_id).await {
            Ok(items) => items,
            Err(BoxApiError::NotFound(_)) => return self.forget_gone(folder.clone()).await,
            Err(err) => return Err(err.into()),
        };
        let store = &self.ctrl.store;
        store.save_folder_listing(self.root.id, &folder.box_id, &items)?;
        let mut result = Ok(());
        let mut kept_entries: Vec<(&BoxEntry, String)> = Vec::with_capacity(items.len());
        let mut kept_on_box: HashMap<&str, String> = HashMap::with_capacity(items.len());
        for item in &items {
            let rel = if folder.rel_path.is_empty() {
                item.name.clone()
            } else {
                format!("{}/{}", folder.rel_path, item.name)
            };
            if self
                .ignore
                .should_ignore_remote(&item.id, &item.item_type, &rel, &item.name)
            {
                continue;
            }
            kept_on_box.insert(item.id.as_str(), rel.clone());
            kept_entries.push((item, rel));
        }

        // First prune direct children that disappeared from Box or became ignored so they
        // cannot collide with renamed items moving into their former names.
        let below = store.list_pinned_items_by_prefix(self.root.id, &folder.rel_path)?;
        for pin in below {
            let parent = pin.rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
            if parent == folder.rel_path
                && pin.box_id != folder.box_id
                && !kept_on_box.contains_key(pin.box_id.as_str())
            {
                self.forget_gone(pin).await?;
            }
        }

        // Next update `rel_path` in place for any pinned child that was renamed/moved on Box.
        let mut renames: Vec<(String, String, String, bool)> = Vec::new();
        for (item, rel) in &kept_entries {
            if let Some(prev) = self.pin(&item.id)? {
                if prev.rel_path != *rel {
                    renames.push((
                        item.id.clone(),
                        prev.rel_path,
                        rel.clone(),
                        prev.item_type == ItemType::Folder,
                    ));
                }
            }
        }
        self.rebind_renamed_pins(&renames)?;

        for (item, rel) in &kept_entries {
            let known = self.pin(&item.id)?;
            if self.pin(&folder.box_id)?.is_none() {
                return Ok(()); // No longer wanted offline.
            }
            if item.item_type == "folder" {
                if known.is_none() {
                    self.hyd.pin_folder_offline(self.root.id, &item.id, rel)?;
                    store.mark_kept_folders_outdated(Some(&[item.id.as_str()]))?;
                }
            } else if item.item_type == "file"
                && known.is_none_or(|p| !p.hydrated || p.expected_etag != item.etag)
            {
                let spec = RemoteFileSpec::from_box_entry(self.root.id, rel, &folder.box_id, item);
                result = self.fetch(&spec, Some(&folder.box_id)).await.and(result);
            }
        }
        result
    }

    async fn forget_gone(&self, pin: PinnedItem) -> Result<(), HydrationError> {
        let gone = if pin.item_type == ItemType::Folder {
            let store = &self.ctrl.store;
            store.list_pinned_items_by_prefix(self.root.id, &pin.rel_path)?
        } else {
            vec![pin]
        };
        self.hyd.forget_kept_items(&gone).await
    }

    async fn files(&self, compare_all: bool) -> Result<(), HydrationError> {
        let mut result = Ok(());
        for pin in self.ctrl.store.list_pinned_items_for_root(self.root.id)? {
            if pin.item_type != ItemType::File || (pin.hydrated && !compare_all) {
                continue;
            }
            let entry = match self.client.get_file_info(&pin.box_id).await {
                Ok(entry) => entry,
                Err(BoxApiError::NotFound(_)) => {
                    self.forget_gone(pin).await?;
                    continue;
                }
                Err(err) => {
                    result = Err(err.into());
                    continue;
                }
            };
            let (parent_rel, current_name) = pin
                .rel_path
                .rsplit_once('/')
                .map_or(("", pin.rel_path.as_str()), |(d, n)| (d, n));
            let effective_rel = if !entry.name.is_empty() && entry.name != current_name {
                let new_rel = if parent_rel.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{parent_rel}/{}", entry.name)
                };
                self.ctrl
                    .store
                    .update_pinned_item_rel_path(self.root.id, &pin.box_id, &new_rel)?;
                new_rel
            } else {
                pin.rel_path.clone()
            };
            if !pin.hydrated || pin.expected_etag != entry.etag {
                let parent = entry.parent.as_ref().map_or("", |p| p.id.as_str());
                let spec =
                    RemoteFileSpec::from_box_entry(self.root.id, &effective_rel, parent, &entry);
                result = self.fetch(&spec, None).await.and(result);
            }
        }
        result
    }

    /// Walks `parent.id` links on Box to recover a pinned item's current relative path under
    /// `self.root.box_folder_id`. Returns `Ok(None)` if the item was deleted or moved outside
    /// this sync root.
    async fn resolve_rel_path_from_box(
        &self,
        pin: &PinnedItem,
    ) -> Result<Option<String>, HydrationError> {
        let entry = match pin.item_type {
            ItemType::Folder => self.client.get_folder_info(&pin.box_id).await,
            ItemType::File => self.client.get_file_info(&pin.box_id).await,
        };
        let entry = match entry {
            Ok(e) => e,
            Err(BoxApiError::NotFound(_)) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let mut parts = vec![entry.name];
        let mut parent_id = entry.parent.map(|p| p.id);
        for _ in 0..64 {
            let Some(pid) = parent_id else {
                return Ok(None);
            };
            if pid == self.root.box_folder_id {
                parts.reverse();
                return Ok(Some(parts.join("/")));
            }
            let anc = match self.client.get_folder_info(&pid).await {
                Ok(a) => a,
                Err(BoxApiError::NotFound(_)) => return Ok(None),
                Err(err) => return Err(err.into()),
            };
            parts.push(anc.name);
            parent_id = anc.parent.map(|p| p.id);
        }
        Ok(None)
    }

    /// Makes sure that everything kept offline can be reached from the top without Box.
    async fn remember_the_way(&self) -> Result<(), HydrationError> {
        let store = &self.ctrl.store;
        for pass in 0..2 {
            let pins = store.list_pinned_items_for_root(self.root.id)?;
            let mut on_the_way: BTreeSet<String> = BTreeSet::new();
            let mut expected_children: HashMap<String, HashSet<(&'static str, String)>> =
                HashMap::new();
            for pin in &pins {
                for (i, _) in pin.rel_path.match_indices('/') {
                    on_the_way.insert(pin.rel_path[..i].to_string());
                }
                if !pin.rel_path.is_empty() {
                    on_the_way.insert(String::new());
                    let (anc, child) = pin
                        .rel_path
                        .rsplit_once('/')
                        .map_or(("", pin.rel_path.as_str()), |(p, n)| (p, n));
                    let kind = match pin.item_type {
                        ItemType::Folder => "folder",
                        ItemType::File => "file",
                    };
                    expected_children
                        .entry(anc.to_string())
                        .or_default()
                        .insert((kind, child.to_string()));
                }
            }
            let anc_dirs: Vec<String> = on_the_way.iter().cloned().collect();
            for rel in &anc_dirs {
                if !rel.is_empty() {
                    let (anc, child) = rel
                        .rsplit_once('/')
                        .map_or(("", rel.as_str()), |(p, n)| (p, n));
                    expected_children
                        .entry(anc.to_string())
                        .or_default()
                        .insert(("folder", child.to_string()));
                }
            }

            let is_folder = |p: &&PinnedItem| p.item_type == ItemType::Folder;
            let mut needed: Vec<String> = Vec::new();
            for folder in pins.iter().filter(is_folder) {
                needed.push(folder.box_id.clone());
                if store
                    .load_folder_listing(self.root.id, &folder.box_id)?
                    .is_none()
                {
                    self.list_and_remember(&folder.box_id).await?;
                }
            }
            let mut folder_ids: HashMap<String, String> = HashMap::new();
            let mut listed_child_ids: HashMap<String, HashSet<String>> = HashMap::new();
            let mut missing_ancestors: Vec<String> = Vec::new();
            let mut rebound_any = false;
            for rel in &on_the_way {
                let id = if rel.is_empty() {
                    Some(&self.root.box_folder_id)
                } else {
                    folder_ids.get(rel)
                };
                let Some(id) = id.cloned() else {
                    missing_ancestors.push(rel.clone());
                    continue;
                };
                // If an unpinned ancestor folder itself received a Box move/rename/trash event,
                // schedule its descendant pins for Box parent-chain resolution even if its old
                // parent folder wasn't marked stale by Box's `ITEM_MOVE` event.
                if !rel.is_empty() && self.check_pin_ids.contains(&id) {
                    missing_ancestors.push(rel.clone());
                }
                let known = store.load_folder_listing(self.root.id, &id)?;
                let needs_refresh = self.refresh_all_ancestors
                    || self.stale_ancestors.contains(&id)
                    || match known.as_ref() {
                        None => true,
                        Some(cached) => expected_children.get(rel).is_some_and(|want| {
                            want.iter().any(|(kind, child_name)| {
                                !cached
                                    .iter()
                                    .any(|e| e.item_type == *kind && e.name == *child_name)
                            })
                        }),
                    };
                let items = if needs_refresh {
                    self.list_and_remember(&id).await?
                } else {
                    known.clone().unwrap_or_default()
                };
                listed_child_ids.insert(rel.clone(), items.iter().map(|i| i.id.clone()).collect());
                // If an ancestor refresh reveals that a pinned child or an unpinned ancestor
                // folder along the way was renamed on Box, update `pinned_items.rel_path` in place.
                if needs_refresh {
                    let mut renames: Vec<(String, String, String, bool)> = Vec::new();
                    let mut seen_ids: HashSet<String> = HashSet::new();
                    for item in &items {
                        let below = if rel.is_empty() {
                            item.name.clone()
                        } else {
                            format!("{rel}/{}", item.name)
                        };
                        if let Some(prev) = self.pin(&item.id)? {
                            if prev.rel_path != below {
                                seen_ids.insert(item.id.clone());
                                renames.push((
                                    item.id.clone(),
                                    prev.rel_path,
                                    below,
                                    prev.item_type == ItemType::Folder,
                                ));
                            }
                        }
                    }
                    if let Some(prev_items) = known.as_ref() {
                        let prev_folders: HashMap<&str, &str> = prev_items
                            .iter()
                            .filter(|e| e.item_type == "folder")
                            .map(|e| (e.id.as_str(), e.name.as_str()))
                            .collect();
                        for item in items.iter().filter(|i| i.item_type == "folder") {
                            if seen_ids.contains(&item.id) {
                                continue;
                            }
                            if let Some(old_name) = prev_folders.get(item.id.as_str()) {
                                if *old_name != item.name.as_str() {
                                    let old_rel = if rel.is_empty() {
                                        (*old_name).to_string()
                                    } else {
                                        format!("{rel}/{old_name}")
                                    };
                                    let new_rel = if rel.is_empty() {
                                        item.name.clone()
                                    } else {
                                        format!("{rel}/{}", item.name)
                                    };
                                    renames.push((item.id.clone(), old_rel, new_rel, true));
                                }
                            }
                        }
                    }
                    if !renames.is_empty() {
                        self.rebind_renamed_pins(&renames)?;
                        rebound_any = true;
                    }
                }
                for item in items.into_iter().filter(|i| i.item_type == "folder") {
                    let below = if rel.is_empty() {
                        item.name
                    } else {
                        format!("{rel}/{}", item.name)
                    };
                    folder_ids.insert(below, item.id);
                }
                needed.push(id);
            }

            // Resolve any pinned item directly via Box parent chains when:
            // - an unpinned ancestor moved/renamed (`missing_ancestors`),
            // - the pinned item disappeared from its recorded parent folder's listing (e.g. a
            //   standalone pinned file or empty folder moved across branches while offline), or
            // - Box emitted a live `ITEM_MOVE`/`ITEM_RENAME`/`ITEM_TRASH` event for that pin
            //   (since `ITEM_MOVE` only names the destination parent, not the old parent).
            if pass == 0 {
                let mut sorted_pins: Vec<&PinnedItem> = pins
                    .iter()
                    .filter(|p| {
                        let under_missing_anc = missing_ancestors.iter().any(|anc| {
                            p.rel_path == *anc
                                || p.rel_path
                                    .strip_prefix(anc.as_str())
                                    .is_some_and(|rest| rest.starts_with('/'))
                        });
                        let parent_rel = p.rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
                        let missing_from_listed_parent = !p.rel_path.is_empty()
                            && listed_child_ids
                                .get(parent_rel)
                                .is_some_and(|ids| !ids.contains(&p.box_id));
                        let touched_by_event = self.check_pin_ids.contains(&p.box_id);
                        under_missing_anc || missing_from_listed_parent || touched_by_event
                    })
                    .collect();
                sorted_pins.sort_by_key(|p| p.rel_path.len());
                let mut covered_prefixes: Vec<String> = Vec::new();
                let mut renames: Vec<(String, String, String, bool)> = Vec::new();
                let mut gone_pins: Vec<PinnedItem> = Vec::new();
                for pin in sorted_pins {
                    if covered_prefixes.iter().any(|pref| {
                        pin.rel_path
                            .strip_prefix(pref.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                    }) {
                        continue;
                    }
                    if pin.item_type == ItemType::Folder {
                        covered_prefixes.push(pin.rel_path.clone());
                    }
                    match self.resolve_rel_path_from_box(pin).await? {
                        Some(new_rel) => {
                            if new_rel != pin.rel_path {
                                renames.push((
                                    pin.box_id.clone(),
                                    pin.rel_path.clone(),
                                    new_rel,
                                    pin.item_type == ItemType::Folder,
                                ));
                            }
                        }
                        None => {
                            gone_pins.push(pin.clone());
                        }
                    }
                }
                for gone in gone_pins {
                    self.forget_gone(gone).await?;
                    rebound_any = true;
                }
                if !renames.is_empty() {
                    self.rebind_renamed_pins(&renames)?;
                    rebound_any = true;
                }
            }

            if !rebound_any || pass == 1 {
                let needed: Vec<&str> = needed.iter().map(String::as_str).collect();
                store.retain_folder_listings(self.root.id, &needed)?;
                return Ok(());
            }
        }
        Ok(())
    }

    async fn list_and_remember(&self, box_id: &str) -> Result<Vec<BoxEntry>, HydrationError> {
        let items = self.client.list_all_folder_items(box_id).await?;
        let store = &self.ctrl.store;
        store.save_folder_listing(self.root.id, box_id, &items)?;
        Ok(items)
    }

    /// `folder`: the kept folder that asks for the file. The user can change their mind meanwhile.
    async fn fetch(
        &self,
        spec: &RemoteFileSpec,
        folder: Option<&str>,
    ) -> Result<(), HydrationError> {
        let store = &self.ctrl.store;
        if store
            .get_dirty_staging_by_rel_path(self.root.id, &spec.rel_path)?
            .is_some()
        {
            return Ok(()); // The change made here goes to Box first, which brings us back.
        }
        let pin = self.hyd.pin_file_offline(spec).await?;
        if folder.map_or(Ok(false), |id| self.pin(id).map(|p| p.is_none()))? {
            self.hyd.forget_kept_items(&[pin]).await?;
        }
        Ok(())
    }
}
