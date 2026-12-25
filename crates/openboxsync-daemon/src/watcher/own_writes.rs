//! In a watched folder the program also hears about its own writes. While it writes, every change
//! there is held back and then compared with what the program recorded: what matches was its own
//! doing, and the rest came from someone else and is synced.

use super::{
    collect_watchable_dirs_with_boxignores, RawWatchChange, SuppressionState, WatchedRootState,
    WatcherState,
};
use openboxsync_core::db::{ItemType, StateStore, TrackedItem};
use openboxsync_core::ignore::is_builtin_local_ignored_name;
use openboxsync_core::platform::means_nothing_is_there;
use openboxsync_core::startup::{is_as_recorded, relative_subpath_str, MountTable};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Instant};

const CHECK_EVERY: Duration = Duration::from_millis(100);
const MAX_HELD_PATHS_PER_ROOT: usize = 10_000;

/// Where every change seen in a watched folder is reported.
#[derive(Clone)]
pub(super) struct ChangeSink {
    pub(super) suppression: Arc<Mutex<SuppressionState>>,
    pub(super) changes: mpsc::UnboundedSender<RawWatchChange>,
    pub(super) held: mpsc::UnboundedSender<(Instant, RawWatchChange)>,
}

impl ChangeSink {
    pub(super) fn report(&self, root_dir: &Path, change: RawWatchChange) {
        let hold_until = self
            .suppression
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hold_until(change.root_id, root_dir, &change.path, Instant::now());
        let _ = match hold_until {
            Some(until) => self.held.send((until, change)).is_ok(),
            None => self.changes.send(change).is_ok(),
        };
    }
}

struct Held {
    until: Instant,
    changes: Vec<RawWatchChange>,
}

#[derive(Default)]
struct HeldChanges {
    by_root: HashMap<i64, HashMap<PathBuf, Held>>,
}

impl HeldChanges {
    fn hold(&mut self, until: Instant, mut change: RawWatchChange) {
        let paths = self.by_root.entry(change.root_id).or_default();
        if paths.len() >= MAX_HELD_PATHS_PER_ROOT && !paths.contains_key(&change.path) {
            let until = paths.values().map(|h| h.until).fold(until, Instant::max);
            paths.clear();
            change = RawWatchChange::whole_root(change.root_id, change.path);
            paths.insert(
                change.path.clone(),
                Held {
                    until,
                    changes: vec![change],
                },
            );
            return;
        }
        let held = paths.entry(change.path.clone()).or_insert_with(|| Held {
            until,
            changes: Vec::new(),
        });
        held.until = held.until.max(until);
        if !held.changes.contains(&change) {
            held.changes.push(change);
        }
    }

    /// Takes out what nobody is writing to any more.
    fn take_ready(
        &mut self,
        now: Instant,
        state: &Mutex<WatcherState>,
        suppression: &Mutex<SuppressionState>,
    ) -> Vec<(WatchedRootState, HashMap<PathBuf, Held>)> {
        let mut ready = Vec::new();
        self.by_root.retain(|&root_id, paths| {
            let state = state.lock().unwrap_or_else(|e| e.into_inner());
            // No longer watched: whatever ended that also takes care of the folder's content.
            let Some(root) = state.roots.get(&root_id) else {
                return false;
            };
            let mut guard = suppression.lock().unwrap_or_else(|e| e.into_inner());
            let mut done = HashMap::new();
            paths.retain(|path, held| {
                let ended = held.until <= now && !guard.is_busy(root_id, &root.root_dir, path, now);
                if ended {
                    let changes = std::mem::take(&mut held.changes);
                    let until = held.until;
                    done.insert(path.clone(), Held { until, changes });
                }
                !ended
            });
            if !done.is_empty() {
                ready.push((root.part_below(&root.root_dir), done));
            }
            !paths.is_empty()
        });
        ready
    }
}

pub(super) async fn run_held_changes_loop(
    mut held_rx: mpsc::UnboundedReceiver<(Instant, RawWatchChange)>,
    state: Arc<Mutex<WatcherState>>,
    suppression: Arc<Mutex<SuppressionState>>,
    changes: mpsc::UnboundedSender<RawWatchChange>,
    store: Arc<StateStore>,
) {
    let mut held = HeldChanges::default();
    let mut next_check = Instant::now();
    loop {
        tokio::select! {
            item = held_rx.recv() => {
                let Some((until, change)) = item else {
                    return;
                };
                if held.by_root.is_empty() {
                    next_check = Instant::now() + CHECK_EVERY;
                }
                held.hold(until, change);
            }
            _ = sleep_until(next_check), if !held.by_root.is_empty() => {
                let ready = held.take_ready(Instant::now(), &state, &suppression);
                if !ready.is_empty() {
                    let store = Arc::clone(&store);
                    let changes = changes.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        report_changes_of_others(&store, ready, &changes);
                    })
                    .await;
                }
                next_check = Instant::now() + CHECK_EVERY;
            }
        }
    }
}

fn report_changes_of_others(
    store: &StateStore,
    ready: Vec<(WatchedRootState, HashMap<PathBuf, Held>)>,
    changes: &mpsc::UnboundedSender<RawWatchChange>,
) {
    let mounts = MountTable::from_proc_mountinfo().ok();
    for (root, paths) in ready {
        for (path, held) in paths {
            // The folder can have been moved, or a part of it left out, in the meantime.
            if !path.starts_with(&root.root_dir)
                || root.is_event_excluded_lexical(&path, root.watched_dirs.contains(&path))
            {
                continue;
            }
            for change in held.changes {
                if change.force_full
                    || !is_own_write(store, &root, change.root_id, &path, mounts.as_ref())
                {
                    let _ = changes.send(change);
                }
            }
        }
    }
}

fn is_own_write(
    store: &StateStore,
    root: &WatchedRootState,
    root_id: i64,
    path: &Path,
    mounts: Option<&MountTable>,
) -> bool {
    let Some(rel_path) = relative_subpath_str(&root.root_dir, path) else {
        return false;
    };
    let Ok(recorded) = store.get_tracked_item_by_rel_path(root_id, &rel_path) else {
        return false;
    };
    match (fs::symlink_metadata(path), recorded) {
        (Ok(meta), Some(item)) if meta.is_dir() && item.item_type == ItemType::Folder => {
            is_folder_as_recorded(store, root, root_id, path, &rel_path, mounts)
        }
        (Ok(_), Some(item)) => is_as_recorded(&item, path),
        (Ok(_), None) => false,
        (Err(err), recorded) => recorded.is_none() && means_nothing_is_there(&err),
    }
}

fn is_folder_as_recorded(
    store: &StateStore,
    root: &WatchedRootState,
    root_id: i64,
    path: &Path,
    rel_path: &str,
    mounts: Option<&MountTable>,
) -> bool {
    let Ok(items) = store.list_tracked_items_by_prefix(root_id, rel_path) else {
        return false;
    };
    let is_ignored = |rel: &str, is_dir: bool| root.ignore_filter.should_ignore_local(rel, is_dir);
    let mut recorded: HashMap<String, TrackedItem> = items
        .into_iter()
        .filter(|i| i.rel_path != rel_path)
        .filter(|i| !is_ignored(&i.rel_path, i.item_type == ItemType::Folder))
        .map(|i| (i.rel_path.clone(), i))
        .collect();
    let (dirs, _) = collect_watchable_dirs_with_boxignores(
        path,
        &root.root_dir,
        root.root_dev,
        &root.ignore_filter,
        &root.skip_paths,
        mounts,
    );
    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            return false;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            let entry_path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                return false;
            };
            if is_builtin_local_ignored_name(&name) || root.is_under_skip_path(&entry_path) {
                continue;
            }
            let Some(rel) = relative_subpath_str(&root.root_dir, &entry_path) else {
                return false;
            };
            if is_ignored(&rel, is_dir) {
                continue;
            }
            match recorded.remove(&rel) {
                Some(item) if is_as_recorded(&item, &entry_path) => {}
                _ => return false,
            }
        }
    }
    // What is left was recorded and is gone.
    recorded.is_empty()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::watcher::{ActiveFolderWatcher, WatchTrigger};
    use notify::event::Flag;
    use notify::{Event, EventKind};
    use openboxsync_core::db::{SyncMode, SyncRoot, SyncState};
    use openboxsync_core::startup::initialize_sync_root;
    use openboxsync_core::transfers::metadata_mtime_ns;
    use std::collections::BTreeSet;
    use tempfile::TempDir;

    /// Records a file and the folders above it, like a download does.
    pub(in crate::watcher) fn record_as_synced(
        store: &StateStore,
        root_id: i64,
        root_dir: &Path,
        rel: &str,
    ) {
        let mut item_path = PathBuf::new();
        for part in Path::new(rel) {
            item_path.push(part);
            let meta = fs::metadata(root_dir.join(&item_path)).unwrap();
            let rel_path = item_path.to_str().unwrap().to_string();
            store
                .upsert_tracked_item(&TrackedItem {
                    box_id: format!("id:{rel_path}"),
                    sync_root_id: root_id,
                    parent_box_id: None,
                    item_type: if meta.is_dir() {
                        ItemType::Folder
                    } else {
                        ItemType::File
                    },
                    name: part.to_str().unwrap().to_string(),
                    rel_path,
                    size: if meta.is_dir() { 0 } else { meta.len() as i64 },
                    sha1: None,
                    etag: None,
                    remote_modified_at: None,
                    local_mtime_ns: metadata_mtime_ns(&meta),
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: None,
                    updated_at: String::new(),
                    remote_name: None,
                })
                .unwrap();
        }
    }

    struct Watched {
        store: Arc<StateStore>,
        watcher: ActiveFolderWatcher,
        triggers: mpsc::UnboundedReceiver<WatchTrigger>,
        root: SyncRoot,
        dir: PathBuf,
        _tmp: TempDir,
    }

    impl Watched {
        /// A two-way folder with `files`, all of them synced.
        fn new(files: &[&str]) -> Self {
            let tmp = TempDir::new().unwrap();
            let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
            let dir = tmp.path().join("TwoWay");
            let root = initialize_sync_root(
                &store,
                &MountTable::from_mount_points(["/"]),
                "100",
                "TwoWay",
                SyncMode::ActiveTwoWay,
                &dir,
                None,
            )
            .unwrap();
            let (tx, triggers) = mpsc::unbounded_channel();
            let watcher =
                ActiveFolderWatcher::start(Duration::from_millis(50), tx, Arc::clone(&store))
                    .unwrap();
            let mut watched = Self {
                store,
                watcher,
                triggers,
                root,
                dir,
                _tmp: tmp,
            };
            for file in files {
                watched.write_as_program(file, b"synced");
            }
            watched
                .watcher
                .sync_roots(std::slice::from_ref(&watched.root))
                .unwrap();
            watched
        }

        fn write(&self, rel: &str, bytes: &[u8]) {
            let path = self.dir.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }

        fn write_as_program(&self, rel: &str, bytes: &[u8]) {
            self.write(rel, bytes);
            record_as_synced(&self.store, self.root.id, &self.dir, rel);
        }

        /// The folders to look at that are reported within `limit`.
        async fn reported(&mut self, limit: Duration) -> BTreeSet<String> {
            let deadline = Instant::now() + limit;
            let mut reported = BTreeSet::new();
            while let Ok(Some(trigger)) =
                tokio::time::timeout_at(deadline, self.triggers.recv()).await
            {
                if trigger.full_root_scan {
                    reported.insert("everything".to_string());
                }
                reported.extend(trigger.dirty_prefixes);
            }
            reported
        }
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[tokio::test]
    async fn test_changes_made_while_the_program_writes_are_reported_when_it_is_done() {
        for whole_folder in [true, false] {
            let mut watched = Watched::new(&[
                "deleted/a.txt",
                "edited/a.txt",
                "added/a.txt",
                "renamed/a.txt",
                "program/a.txt",
                "program/b.txt",
            ]);
            if whole_folder {
                watched
                    .watcher
                    .suppress_root(watched.root.id, Duration::from_millis(600));
            } else {
                watched
                    .watcher
                    .expect_echoes(watched.root.id, Duration::from_millis(600));
            }
            fs::remove_file(watched.dir.join("deleted/a.txt")).unwrap();
            watched.write("edited/a.txt", b"edited by a person");
            watched.write("added/new.txt", b"new");
            fs::rename(
                watched.dir.join("renamed/a.txt"),
                watched.dir.join("renamed/b.txt"),
            )
            .unwrap();
            watched.write_as_program("program/a.txt", b"a newer version from Box");
            watched.write_as_program("program/new/deeper/c.txt", b"new on Box");
            fs::remove_file(watched.dir.join("program/b.txt")).unwrap();
            watched
                .store
                .delete_tracked_item("id:program/b.txt")
                .unwrap();

            assert_eq!(
                watched.reported(Duration::from_millis(300)).await,
                set(&[]),
                "nothing is reported while the program writes"
            );
            assert_eq!(
                watched.reported(Duration::from_secs(2)).await,
                set(&["deleted", "edited", "added", "renamed"]),
            );
        }
    }

    #[tokio::test]
    async fn test_a_change_to_the_file_being_written_is_reported_when_that_ends() {
        let mut watched = Watched::new(&["work/a.txt", "work/b.txt"]);
        let (watcher, id) = (&watched.watcher, watched.root.id);
        watcher.suppress_rel_path(id, "work/a.txt", Duration::from_secs(60));
        watched.write_as_program("work/a.txt", b"a newer version from Box");
        assert_eq!(watched.reported(Duration::from_millis(400)).await, set(&[]));
        watched.write("work/a.txt", b"edited by a person");
        assert_eq!(watched.reported(Duration::from_millis(400)).await, set(&[]));
        // The download is over, which shortens the wait.
        watched
            .watcher
            .suppress_rel_path(id, "work/a.txt", Duration::from_millis(100));
        assert_eq!(
            watched.reported(Duration::from_secs(2)).await,
            set(&["work"])
        );
    }

    #[tokio::test]
    async fn test_a_folder_replaced_while_the_program_writes_is_reported() {
        let mut watched = Watched::new(&["work/sub/a.txt", "same/sub/a.txt"]);
        watched
            .watcher
            .suppress_root(watched.root.id, Duration::from_millis(300));
        let outside = watched.dir.parent().unwrap();
        for name in ["work", "same"] {
            fs::rename(watched.dir.join(name), outside.join(name)).unwrap();
        }
        fs::remove_file(outside.join("work/sub/a.txt")).unwrap();
        for name in ["work", "same"] {
            fs::rename(outside.join(name), watched.dir.join(name)).unwrap();
        }
        assert_eq!(
            watched.reported(Duration::from_secs(2)).await,
            set(&["work"])
        );
    }

    #[tokio::test]
    async fn test_reports_the_system_dropped_while_the_program_writes_lead_to_a_full_look() {
        let mut watched = Watched::new(&["work/a.txt"]);
        watched
            .watcher
            .suppress_root(watched.root.id, Duration::from_millis(300));
        watched
            .watcher
            .inject_notify_event_for_test(Event::new(EventKind::Other).set_flag(Flag::Rescan));
        assert_eq!(
            watched.reported(Duration::from_secs(2)).await,
            set(&["everything"])
        );
    }

    #[test]
    fn test_too_many_held_changes_become_one_full_look() {
        let mut held = HeldChanges::default();
        let now = Instant::now();
        for n in 0..=MAX_HELD_PATHS_PER_ROOT {
            let path = PathBuf::from(format!("/root/{n}"));
            held.hold(
                now,
                RawWatchChange::whole_subtree(1, Path::new("/root"), path),
            );
        }
        let paths = &held.by_root[&1];
        assert_eq!(paths.len(), 1);
        assert!(paths.values().all(|h| h.changes[0].force_full));
    }
}
