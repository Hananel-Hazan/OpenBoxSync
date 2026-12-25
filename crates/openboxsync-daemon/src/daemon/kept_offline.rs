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
    /// Taken by the one pass that runs; how long to wait after a failure, and until when.
    pause: Mutex<(Duration, Option<Instant>)>,
}

impl Default for KeptOffline {
    fn default() -> Self {
        Self {
            due: AtomicBool::new(true),
            compare_files: AtomicBool::new(false),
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
}

impl DaemonController {
    pub(super) fn note_kept_offline_changes(&self, events: &[BoxEvent], everything: bool) {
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
            let result = tokio::select! {
                _ = ctrl.shutdown_cancel.cancelled() => return,
                result = ctrl.refresh_kept_offline_now(compare_files) => result,
            };
            let wait = pause.0;
            *pause = (SHORTEST_WAIT, None);
            if let Err(err) = result {
                tracing::warn!(error = %err, "could not update all files kept offline; will try again");
                kept.due.store(true, Ordering::SeqCst);
                kept.compare_files.fetch_or(compare_files, Ordering::SeqCst);
                *pause = ((wait * 2).min(LONGEST_WAIT), Some(Instant::now() + wait));
            }
        });
    }

    async fn refresh_kept_offline_now(&self, compare_files: bool) -> Result<(), HydrationError> {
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
        for item in &items {
            let rel = if folder.rel_path.is_empty() {
                item.name.clone()
            } else {
                format!("{}/{}", folder.rel_path, item.name)
            };
            let ignore = &self.ignore;
            if ignore.should_ignore_remote(&item.id, &item.item_type, &rel, &item.name) {
                continue;
            }
            let known = self.pin(&item.id)?.filter(|p| p.rel_path == rel);
            if self.pin(&folder.box_id)?.is_none() {
                return Ok(()); // No longer wanted offline.
            }
            if item.item_type == "folder" {
                if known.is_none() {
                    self.hyd.pin_folder_offline(self.root.id, &item.id, &rel)?;
                    let store = &self.ctrl.store;
                    store.mark_kept_folders_outdated(Some(&[item.id.as_str()]))?;
                }
            } else if item.item_type == "file"
                && known.is_none_or(|p| !p.hydrated || p.expected_etag != item.etag)
            {
                let spec = RemoteFileSpec::from_box_entry(self.root.id, &rel, &folder.box_id, item);
                result = self.fetch(&spec, Some(&folder.box_id)).await.and(result);
            }
        }
        let on_box: HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
        let below = self
            .ctrl
            .store
            .list_pinned_items_by_prefix(self.root.id, &folder.rel_path)?;
        for pin in below {
            let parent = pin.rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
            if parent == folder.rel_path
                && pin.box_id != folder.box_id
                && !on_box.contains(pin.box_id.as_str())
            {
                self.forget_gone(pin).await?;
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
            if !pin.hydrated || pin.expected_etag != entry.etag {
                let parent = entry.parent.as_ref().map_or("", |p| p.id.as_str());
                let spec =
                    RemoteFileSpec::from_box_entry(self.root.id, &pin.rel_path, parent, &entry);
                result = self.fetch(&spec, None).await.and(result);
            }
        }
        result
    }

    /// Makes sure that everything kept offline can be reached from the top without Box.
    async fn remember_the_way(&self) -> Result<(), HydrationError> {
        let store = &self.ctrl.store;
        let pins = store.list_pinned_items_for_root(self.root.id)?;
        let mut on_the_way: BTreeSet<&str> = BTreeSet::new();
        for pin in &pins {
            on_the_way.extend(
                pin.rel_path
                    .match_indices('/')
                    .map(|(i, _)| &pin.rel_path[..i]),
            );
            on_the_way.extend((!pin.rel_path.is_empty()).then_some(""));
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
        for rel in on_the_way {
            let id = if rel.is_empty() {
                Some(&self.root.box_folder_id)
            } else {
                folder_ids.get(rel)
            };
            let Some(id) = id.cloned() else {
                continue;
            };
            let known = store.load_folder_listing(self.root.id, &id)?;
            let items = match known {
                Some(items) => items,
                None => self.list_and_remember(&id).await?,
            };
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
        let needed: Vec<&str> = needed.iter().map(String::as_str).collect();
        store.retain_folder_listings(self.root.id, &needed)?;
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
