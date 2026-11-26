use boxsync_core::db::{SyncMode, SyncRoot};
use boxsync_core::ignore::is_builtin_local_ignored_name;
use boxsync_core::startup::effective_sync_root_path;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};

pub const DEFAULT_SETTLE_DEBOUNCE: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchTrigger {
    pub root_id: i64,
    pub sample_paths: Vec<PathBuf>,
}

/// Manages Linux `inotify` watches strictly for enabled `ActiveTwoWay` sync roots
/// (`LowFreqClone` roots are never watched) and debounces burst writes before triggering sync.
pub struct ActiveFolderWatcher {
    watcher: RecommendedWatcher,
    watched_roots: Arc<Mutex<HashMap<i64, PathBuf>>>,
    suppress_until: Arc<Mutex<HashMap<i64, Instant>>>,
    debouncer_task: JoinHandle<()>,
}

impl ActiveFolderWatcher {
    pub fn start(
        settle_debounce: Duration,
        trigger_tx: mpsc::UnboundedSender<WatchTrigger>,
    ) -> Result<Self, notify::Error> {
        let watched_roots: Arc<Mutex<HashMap<i64, PathBuf>>> = Arc::new(Mutex::new(HashMap::new()));
        let suppress_until: Arc<Mutex<HashMap<i64, Instant>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let (raw_tx, raw_rx) = mpsc::unbounded_channel::<(i64, PathBuf)>();

        let roots_for_cb = Arc::clone(&watched_roots);
        let suppress_for_cb = Arc::clone(&suppress_until);

        let watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let event = match res {
                Ok(ev) => ev,
                Err(err) => {
                    tracing::warn!(error = %err, "inotify watcher reported error");
                    return;
                }
            };

            if !is_relevant_event_kind(&event.kind) {
                return;
            }

            let now = Instant::now();
            let roots_snapshot: Vec<(i64, PathBuf)> = {
                let guard = roots_for_cb.lock().unwrap_or_else(|e| e.into_inner());
                guard.iter().map(|(&id, p)| (id, p.clone())).collect()
            };

            for path in event.paths {
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(is_builtin_local_ignored_name)
                {
                    continue;
                }

                // Match the deepest watched ActiveTwoWay root containing this path.
                let matched_root = roots_snapshot
                    .iter()
                    .filter(|(_, root_dir)| path == *root_dir || path.starts_with(root_dir))
                    .max_by_key(|(_, root_dir)| root_dir.as_os_str().len())
                    .map(|(id, _)| *id);

                let Some(root_id) = matched_root else {
                    continue;
                };

                // Ignore root-level `.boxsync-root` or self-echoes immediately following local sync writes.
                let suppressed = {
                    let guard = suppress_for_cb.lock().unwrap_or_else(|e| e.into_inner());
                    guard.get(&root_id).is_some_and(|until| now < *until)
                };
                if suppressed {
                    continue;
                }

                let _ = raw_tx.send((root_id, path));
            }
        })?;

        let debouncer_task = tokio::spawn(run_debouncer_loop(
            raw_rx,
            trigger_tx,
            settle_debounce.max(Duration::from_millis(50)),
        ));

        Ok(Self {
            watcher,
            watched_roots,
            suppress_until,
            debouncer_task,
        })
    }

    /// Synchronizes `inotify` watches so ONLY enabled `ActiveTwoWay` roots with existing directories
    /// are watched. `LowFreqClone` roots are explicitly excluded and unwatched if previously active.
    pub fn sync_roots(&mut self, roots: &[SyncRoot]) -> Result<(), notify::Error> {
        let mut desired: HashMap<i64, PathBuf> = HashMap::new();
        for root in roots {
            if !root.enabled || root.sync_mode != SyncMode::ActiveTwoWay {
                continue;
            }
            let raw_dir = effective_sync_root_path(root);
            if !raw_dir.is_dir() {
                continue;
            }
            let watch_dir = fs::canonicalize(raw_dir).unwrap_or_else(|_| raw_dir.to_path_buf());
            desired.insert(root.id, watch_dir);
        }

        let current = {
            let guard = self.watched_roots.lock().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };

        // Unwatch roots removed, disabled, switched to LowFreqClone, or moved.
        let mut removed_ids = Vec::new();
        for (root_id, old_path) in &current {
            let keep = desired.get(root_id).is_some_and(|new_p| new_p == old_path);
            if !keep {
                if let Err(err) = self.watcher.unwatch(old_path) {
                    tracing::debug!(
                        root_id,
                        path = %old_path.display(),
                        error = %err,
                        "unwatch skipped or failed"
                    );
                }
                removed_ids.push(*root_id);
            }
        }

        if !removed_ids.is_empty() {
            let mut guard = self.watched_roots.lock().unwrap_or_else(|e| e.into_inner());
            for id in removed_ids {
                guard.remove(&id);
            }
        }

        // Register new ActiveTwoWay roots.
        for (root_id, watch_dir) in desired {
            let already_same = current
                .get(&root_id)
                .is_some_and(|old_path| old_path == &watch_dir);
            if already_same {
                continue;
            }
            self.watcher.watch(&watch_dir, RecursiveMode::Recursive)?;
            let mut guard = self.watched_roots.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(root_id, watch_dir);
            tracing::info!(root_id, "registered inotify recursive watch for ActiveTwoWay root");
        }

        Ok(())
    }

    pub fn watched_root_ids(&self) -> Vec<i64> {
        let guard = self.watched_roots.lock().unwrap_or_else(|e| e.into_inner());
        let mut ids: Vec<i64> = guard.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub fn is_watching_root(&self, root_id: i64) -> bool {
        let guard = self.watched_roots.lock().unwrap_or_else(|e| e.into_inner());
        guard.contains_key(&root_id)
    }

    /// Suppresses `inotify` triggers for `root_id` during `duration` so local writes made by the
    /// sync engine itself do not trigger a redundant follow-up reconcile pass.
    pub fn suppress_root(&self, root_id: i64, duration: Duration) {
        let deadline = Instant::now() + duration;
        let mut guard = self.suppress_until.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(root_id).or_insert(deadline);
        if deadline > *entry {
            *entry = deadline;
        }
    }

    pub fn shutdown(self) {
        self.debouncer_task.abort();
    }
}

impl Drop for ActiveFolderWatcher {
    fn drop(&mut self) {
        self.debouncer_task.abort();
    }
}

fn is_relevant_event_kind(kind: &EventKind) -> bool {
    !matches!(kind, EventKind::Access(_) | EventKind::Other)
}

async fn run_debouncer_loop(
    mut raw_rx: mpsc::UnboundedReceiver<(i64, PathBuf)>,
    trigger_tx: mpsc::UnboundedSender<WatchTrigger>,
    settle_debounce: Duration,
) {
    struct PendingRoot {
        deadline: Instant,
        paths: HashSet<PathBuf>,
    }

    let mut pending: HashMap<i64, PendingRoot> = HashMap::new();

    loop {
        let next_deadline = pending.values().map(|p| p.deadline).min();

        match next_deadline {
            None => {
                let Some((root_id, path)) = raw_rx.recv().await else {
                    break;
                };
                let mut paths = HashSet::new();
                paths.insert(path);
                pending.insert(
                    root_id,
                    PendingRoot {
                        deadline: Instant::now() + settle_debounce,
                        paths,
                    },
                );
            }
            Some(deadline) => {
                tokio::select! {
                    maybe_item = raw_rx.recv() => {
                        let Some((root_id, path)) = maybe_item else {
                            break;
                        };
                        let entry = pending.entry(root_id).or_insert_with(|| PendingRoot {
                            deadline: Instant::now() + settle_debounce,
                            paths: HashSet::new(),
                        });
                        entry.deadline = Instant::now() + settle_debounce;
                        if entry.paths.len() < 32 {
                            entry.paths.insert(path);
                        }
                    }
                    _ = sleep_until(deadline) => {
                        let now = Instant::now();
                        let ready_ids: Vec<i64> = pending
                            .iter()
                            .filter(|(_, p)| p.deadline <= now)
                            .map(|(&id, _)| id)
                            .collect();

                        for root_id in ready_ids {
                            if let Some(item) = pending.remove(&root_id) {
                                let mut sample_paths: Vec<PathBuf> = item.paths.into_iter().collect();
                                sample_paths.sort();
                                let _ = trigger_tx.send(WatchTrigger {
                                    root_id,
                                    sample_paths,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn normalize_watch_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxsync_core::db::StateStore;
    use boxsync_core::startup::{initialize_sync_root, MountTable};
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_watcher_only_watches_active_two_way_and_debounces_burst_writes() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let mount_table = MountTable::from_mount_points(["/"]);

        let active_dir = tmp.path().join("ActiveRoot");
        let clone_dir = tmp.path().join("CloneRoot");

        let active_root = initialize_sync_root(
            &store,
            &mount_table,
            "100",
            "Active",
            SyncMode::ActiveTwoWay,
            &active_dir,
            None,
        )
        .unwrap();
        let clone_root = initialize_sync_root(
            &store,
            &mount_table,
            "200",
            "Clone",
            SyncMode::LowFreqClone,
            &clone_dir,
            None,
        )
        .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut watcher = ActiveFolderWatcher::start(Duration::from_millis(120), tx).unwrap();
        let roots = store.list_sync_roots().unwrap();
        watcher.sync_roots(&roots).unwrap();

        assert_eq!(watcher.watched_root_ids(), vec![active_root.id]);
        assert!(watcher.is_watching_root(active_root.id));
        assert!(!watcher.is_watching_root(clone_root.id));

        // Writes in LowFreqClone must NOT emit triggers.
        fs::write(clone_dir.join("ignored_by_tier.txt"), b"clone data").unwrap();
        // Ignored temp/lock files in ActiveTwoWay must NOT emit triggers.
        fs::write(active_dir.join("notes.txt.swp"), b"swap").unwrap();
        fs::write(active_dir.join("download.boxpart"), b"part").unwrap();

        tokio::time::sleep(Duration::from_millis(220)).await;
        assert!(rx.try_recv().is_err());

        // Burst writes inside ActiveTwoWay subdirectory must coalesce into ONE trigger.
        let sub = active_dir.join("nested");
        fs::create_dir_all(&sub).unwrap();
        for i in 0..4 {
            fs::write(sub.join(format!("file_{i}.txt")), format!("payload {i}")).unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("expected debounced watch trigger")
            .expect("channel open");
        assert_eq!(trigger.root_id, active_root.id);
        assert!(!trigger.sample_paths.is_empty());

        // No second duplicate trigger should immediately follow.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(rx.try_recv().is_err());

        // Self-echo suppression prevents triggers during the suppression window.
        watcher.suppress_root(active_root.id, Duration::from_millis(400));
        fs::write(active_dir.join("self_echo.txt"), b"from daemon").unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(rx.try_recv().is_err());

        watcher.shutdown();
    }
}
