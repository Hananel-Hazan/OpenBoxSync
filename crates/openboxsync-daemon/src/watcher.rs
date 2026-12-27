use notify::event::{CreateKind, ModifyKind, RemoveKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use openboxsync_core::db::{ExclusionRule, StateStore, SyncRoot};
use openboxsync_core::ignore::{
    classify_boxignore_diff, is_builtin_local_ignored_name, BoxignoreDiffKind, GlobalIgnoreConfig,
    IgnoreFilter, BOXIGNORE_FILENAME,
};
use openboxsync_core::startup::{
    effective_sync_root_path, is_strict_subpath, is_virtual_fuse_fstype, normalize_lexical_path,
    relative_subpath_str, MountTable,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

mod own_writes;
use own_writes::{run_held_changes_loop, ChangeSink};

pub const DEFAULT_SETTLE_DEBOUNCE: Duration = Duration::from_millis(1500);
pub const MAX_DIRTY_PREFIXES_PER_TRIGGER: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchTrigger {
    pub root_id: i64,
    pub sample_paths: Vec<PathBuf>,
    /// Coalesced relative dirty prefixes inside the sync root (e.g. `["docs/sub"]`).
    /// Empty when `full_root_scan` is `true` (or when only `shallow_root_scan` / `boxignore_dirs` is set).
    pub dirty_prefixes: Vec<String>,
    /// Subset of `dirty_prefixes` whose events were strictly direct-child file changes (no folder
    /// tree creation/rename), allowing non-recursive directory checks without walking child trees.
    pub shallow_dirs: Vec<String>,
    /// Relative directory paths (`""` for root, `"sub"` for `sub/.boxignore`) whose `.boxignore`
    /// file was created, edited, or deleted — handled via zero-crawl local untracking when tightened.
    pub boxignore_dirs: Vec<String>,
    /// True when top-level `<sync_root>/` direct children should be diffed non-recursively
    /// (e.g. root-level moves/renames or root directory events) without walking untouched
    /// sibling subdirectories.
    pub shallow_root_scan: bool,
    /// True when the daemon must fall back to a full-root scan (subdirectory path-cap overflow,
    /// non-UTF8 path, or kernel rescan flag).
    pub full_root_scan: bool,
}

#[derive(Debug, Clone)]
pub struct BoxignoreWatchOutcome {
    pub any_rule_changed: bool,
    pub relaxed_dirs: Vec<String>,
    pub old_root_filter: Option<IgnoreFilter>,
    pub new_root_filter: Option<IgnoreFilter>,
    pub old_boxignore_overrides: HashMap<String, Option<String>>,
    pub pending_cache_updates: HashMap<String, Option<String>>,
    pub unwatched_dirs: usize,
    pub newly_watched_dirs: usize,
}

#[derive(Debug, PartialEq)]
struct RawWatchChange {
    root_id: i64,
    path: PathBuf,
    dirty_prefix: Option<String>,
    boxignore_dir: Option<String>,
    shallow_dir: bool,
    top_leaf: bool,
    shallow_root: bool,
    force_full: bool,
}

impl RawWatchChange {
    fn whole_root(root_id: i64, path: PathBuf) -> Self {
        Self {
            root_id,
            path,
            dirty_prefix: None,
            boxignore_dir: None,
            shallow_dir: false,
            top_leaf: false,
            shallow_root: false,
            force_full: true,
        }
    }

    /// Everything below `path`, which can be a folder.
    fn whole_subtree(root_id: i64, root_dir: &Path, path: PathBuf) -> Self {
        let dirty_prefix = relative_subpath_str(root_dir, &path);
        Self {
            force_full: dirty_prefix.is_none(),
            dirty_prefix,
            ..Self::whole_root(root_id, path)
        }
    }
}

#[derive(Debug, PartialEq)]
enum DynamicWatchCmd {
    EnsureDirTree {
        root_id: i64,
        path: PathBuf,
    },
    RefreshAfterRenameOrRemove {
        root_id: i64,
        path: PathBuf,
        /// The watches went away with what was here, whatever may be here by now.
        gone: bool,
    },
    ResyncRootDirs {
        root_id: i64,
    },
}

impl DynamicWatchCmd {
    fn target(&self) -> (i64, Option<&Path>) {
        match self {
            Self::EnsureDirTree { root_id, path }
            | Self::RefreshAfterRenameOrRemove { root_id, path, .. } => (*root_id, Some(path)),
            Self::ResyncRootDirs { root_id } => (*root_id, None),
        }
    }
}

/// Platform directory identity (`(st_dev, st_ino)` on Unix) used to detect fast same-name
/// directory replacements/swaps without re-registering unchanged `inotify` watches on resyncs.
type DirIdentity = Option<(u64, u64)>;

#[inline]
fn dir_identity_from_meta(meta: &fs::Metadata) -> DirIdentity {
    #[cfg(unix)]
    {
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

#[derive(Debug)]
struct WatchedRootState {
    root_dir: PathBuf,
    box_folder_id: String,
    root_dev: Option<u64>,
    /// Root-level ignore filter (global ignore rules + SQLite exclusion rules + root `.boxignore`),
    /// preserved separately from `boxignore_cache` so removing or replacing a subdirectory with
    /// a cached `.boxignore` can rebuild `ignore_filter` without retaining stale subdirectory rules.
    base_ignore: IgnoreFilter,
    ignore_filter: Arc<IgnoreFilter>,
    /// Last observed contents of `.boxignore` files keyed by relative directory (`""` for root).
    boxignore_cache: HashMap<String, String>,
    /// Normalized paths of nested non-watched sync roots (e.g. carved-out `OnlineOnly` mounts)
    /// skipped lexically BEFORE any VFS syscall.
    skip_paths: Arc<[PathBuf]>,
    /// Active per-directory `RecursiveMode::NonRecursive` inotify watch paths for this root
    /// mapped to their `(st_dev, st_ino)` identity on Unix, kept sorted in a `BTreeMap` so
    /// atomic file saves (`Modify(Name)`) probe prefix ranges in `O(log D)` and fast same-name
    /// folder swaps rebind watches whenever a directory's inode changes.
    watched_dirs: BTreeMap<PathBuf, DirIdentity>,
}

impl WatchedRootState {
    /// The watched folders at and below `path`, in order.
    fn watched_below<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Iterator<Item = (&'a PathBuf, DirIdentity)> {
        self.watched_dirs
            .range::<Path, _>((Bound::Included(path), Bound::Unbounded))
            .take_while(move |(dir, _)| dir.starts_with(path))
            .map(|(dir, &id)| (dir, id))
    }

    /// A copy that knows only the watched folders at and below `path`. A copy of them all for
    /// each saved file would take longer than the save in a root with many folders.
    fn part_below(&self, path: &Path) -> Self {
        Self {
            root_dir: self.root_dir.clone(),
            box_folder_id: self.box_folder_id.clone(),
            root_dev: self.root_dev,
            base_ignore: self.base_ignore.clone(),
            ignore_filter: Arc::clone(&self.ignore_filter),
            boxignore_cache: self.boxignore_cache.clone(),
            skip_paths: Arc::clone(&self.skip_paths),
            watched_dirs: self
                .watched_below(path)
                .map(|(dir, id)| (dir.clone(), id))
                .collect(),
        }
    }

    fn is_under_skip_path(&self, path: &Path) -> bool {
        let norm = normalize_lexical_path(path);
        self.skip_paths
            .iter()
            .any(|sk| norm == *sk || norm.starts_with(sk))
    }

    fn is_path_excluded_lexical(&self, path: &Path) -> bool {
        if self.is_under_skip_path(path) {
            return true;
        }
        if let Some(rel) = relative_subpath_str(&self.root_dir, path) {
            if self.ignore_filter.should_ignore_local(&rel, true) {
                return true;
            }
        }
        false
    }

    fn is_event_excluded_lexical(&self, path: &Path, is_watched_dir: bool) -> bool {
        if self.is_under_skip_path(path) {
            return true;
        }
        if let Some(rel) = relative_subpath_str(&self.root_dir, path) {
            if rel == BOXIGNORE_FILENAME || rel.ends_with(&format!("/{BOXIGNORE_FILENAME}")) {
                return false;
            }
            if is_watched_dir {
                return self.ignore_filter.should_ignore_local(&rel, true);
            }
            if self.ignore_filter.should_ignore_local(&rel, false)
                && self.ignore_filter.should_ignore_local(&rel, true)
            {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Default, Clone)]
pub struct PendingWatchSummary {
    pub prefixes: HashSet<String>,
    pub shallow_dirs: HashSet<String>,
    pub shallow_root_scan: bool,
    pub full_root_scan: bool,
}

impl PendingWatchSummary {
    pub fn merge_from(&mut self, other: &Self) {
        if other.full_root_scan {
            self.full_root_scan = true;
            self.shallow_root_scan = false;
            self.prefixes.clear();
            self.shallow_dirs.clear();
            return;
        }
        if self.full_root_scan {
            return;
        }
        let self_deep: HashSet<String> = self
            .prefixes
            .difference(&self.shallow_dirs)
            .cloned()
            .collect();
        let other_deep: HashSet<String> = other
            .prefixes
            .difference(&other.shallow_dirs)
            .cloned()
            .collect();
        self.shallow_root_scan |= other.shallow_root_scan;
        self.prefixes.extend(other.prefixes.iter().cloned());
        self.shallow_dirs.extend(other.shallow_dirs.iter().cloned());
        for dp in self_deep.iter().chain(other_deep.iter()) {
            self.shallow_dirs.remove(dp);
        }
    }

    pub fn overlaps_rel_path(&self, rel_path: &str) -> bool {
        self.overlaps_rel_path_inner(rel_path, false)
    }

    /// Returns whether an already-tracked directory `rel_path` has active or pending changes
    /// inside it (excluding sibling file changes in an enclosing `shallow_dir` / `shallow_root_scan`).
    pub fn overlaps_rel_path_for_tracked_dir(&self, rel_path: &str) -> bool {
        self.overlaps_rel_path_inner(rel_path, true)
    }

    fn overlaps_rel_path_inner(&self, rel_path: &str, is_tracked_dir: bool) -> bool {
        if self.full_root_scan {
            return true;
        }
        let norm = rel_path.trim_matches('/');
        if norm.is_empty() {
            return self.shallow_root_scan || !self.prefixes.is_empty();
        }
        if self.shallow_root_scan && !norm.contains('/') && !is_tracked_dir {
            return true;
        }
        self.prefixes.iter().any(|p| {
            let p_norm = p.trim_matches('/');
            if p_norm == norm {
                return true;
            }
            if p_norm
                .strip_prefix(norm)
                .is_some_and(|rest| rest.starts_with('/'))
            {
                return true;
            }
            if let Some(rest) = norm.strip_prefix(p_norm) {
                if let Some(after_slash) = rest.strip_prefix('/') {
                    if self.shallow_dirs.contains(p) || self.shallow_dirs.contains(p_norm) {
                        return !after_slash.contains('/') && !is_tracked_dir;
                    }
                    return true;
                }
            }
            false
        })
    }
}

#[derive(Debug, Default)]
struct WatcherState {
    roots: HashMap<i64, WatchedRootState>,
}

/// When the program writes in a watched folder itself.
#[derive(Debug, Default)]
struct SuppressionState {
    roots_until: HashMap<i64, Instant>,
    paths_until: HashMap<i64, HashMap<String, Instant>>,
    /// Late reports of writes that are over.
    echoes_until: HashMap<i64, Instant>,
}

impl SuppressionState {
    fn extend(windows: &mut HashMap<i64, Instant>, root_id: i64, duration: Duration) {
        let deadline = Instant::now() + duration;
        let entry = windows.entry(root_id).or_insert(deadline);
        *entry = (*entry).max(deadline);
    }

    fn still_open(
        windows: &mut HashMap<i64, Instant>,
        root_id: i64,
        now: Instant,
    ) -> Option<Instant> {
        let until = *windows.get(&root_id)?;
        if until <= now {
            windows.remove(&root_id);
            return None;
        }
        Some(until)
    }

    fn suppress_root(&mut self, root_id: i64, duration: Duration) {
        Self::extend(&mut self.roots_until, root_id, duration);
    }

    fn expect_echoes(&mut self, root_id: i64, duration: Duration) {
        Self::extend(&mut self.echoes_until, root_id, duration);
    }

    fn suppress_rel_path(&mut self, root_id: i64, rel_path: &str, duration: Duration) {
        let norm = rel_path.trim_matches('/').replace('\\', "/");
        if norm.is_empty() {
            self.suppress_root(root_id, duration);
            return;
        }
        let now = Instant::now();
        let deadline = now + duration;
        let map = self.paths_until.entry(root_id).or_default();
        map.retain(|_, until| *until > now);
        map.insert(norm, deadline);
    }

    /// The earliest moment to tell who made a change of `path`, if that has to wait at all.
    fn hold_until(
        &mut self,
        root_id: i64,
        root_dir: &Path,
        path: &Path,
        now: Instant,
    ) -> Option<Instant> {
        let is_busy = self.busy_until(root_id, root_dir, path, now).is_some();
        Self::still_open(&mut self.echoes_until, root_id, now).or(is_busy.then_some(now))
    }

    /// The exact deadline until which the program itself is at work on `path` (if any). It can
    /// finish sooner than announced, so callers also listen to `suppression_changed`.
    fn busy_until(
        &mut self,
        root_id: i64,
        root_dir: &Path,
        path: &Path,
        now: Instant,
    ) -> Option<Instant> {
        let mut latest = Self::still_open(&mut self.roots_until, root_id, now);
        if let Some(paths) = self.paths_until.get_mut(&root_id) {
            paths.retain(|_, until| *until > now);
            if paths.is_empty() {
                self.paths_until.remove(&root_id);
            } else if let Some(rel) = relative_subpath_str(root_dir, path) {
                for (busy, &until) in paths.iter() {
                    if rel
                        .strip_prefix(busy.as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                    {
                        latest = Some(latest.map_or(until, |prev| prev.max(until)));
                    }
                }
            }
        }
        latest
    }
}

fn is_inotify_watch_limit_error(err: &notify::Error) -> bool {
    match &err.kind {
        notify::ErrorKind::MaxFilesWatch => true,
        notify::ErrorKind::Io(io_err) => {
            #[cfg(unix)]
            {
                io_err.raw_os_error() == Some(libc::ENOSPC)
                    || io_err.raw_os_error() == Some(libc::EMFILE)
            }
            #[cfg(not(unix))]
            {
                let _ = io_err;
                false
            }
        }
        _ => false,
    }
}

fn note_watch_error_if_limit(err: &notify::Error, path: &Path, flag: &AtomicBool) -> bool {
    if is_inotify_watch_limit_error(err) {
        if !flag.swap(true, Ordering::SeqCst) {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "kernel inotify watch limit (fs.inotify.max_user_watches) reached; falling back to periodic folder scans so no local changes are missed"
            );
        }
        return true;
    }
    false
}

#[derive(Clone)]
struct WatcherCallbackCtx {
    state: Arc<Mutex<WatcherState>>,
    dyn_tx: mpsc::UnboundedSender<DynamicWatchCmd>,
    sink: ChangeSink,
}

impl WatcherCallbackCtx {
    fn create_recommended_watcher(&self) -> Result<RecommendedWatcher, notify::Error> {
        let ctx_for_cb = self.clone();
        notify::recommended_watcher(move |res: notify::Result<Event>| {
            ctx_for_cb.handle_notify_event(res);
        })
    }

    fn handle_notify_event(&self, res: notify::Result<Event>) {
        let state_for_cb = &self.state;
        let dyn_tx_for_cb = &self.dyn_tx;

        let event = match res {
            Ok(ev) => ev,
            Err(err) => {
                tracing::warn!(error = %err, "inotify watcher reported error");
                return;
            }
        };

        // Check `need_rescan()` (`IN_Q_OVERFLOW`) BEFORE `is_relevant_event_kind` because
        // kernel queue overflow arrives as `EventKind::Other` with `Flag::Rescan`.
        let need_rescan = event.need_rescan();
        if !need_rescan && !is_relevant_event_kind(&event.kind) {
            return;
        }

        if need_rescan && event.paths.is_empty() {
            let root_pairs: Vec<(i64, PathBuf)> = {
                let guard = state_for_cb.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .roots
                    .iter()
                    .map(|(&id, st)| (id, st.root_dir.clone()))
                    .collect()
            };
            for (root_id, root_dir) in &root_pairs {
                let _ = dyn_tx_for_cb.send(DynamicWatchCmd::ResyncRootDirs { root_id: *root_id });
                self.sink.report(
                    root_dir,
                    RawWatchChange::whole_root(*root_id, root_dir.clone()),
                );
            }
            return;
        }

        for path in event.paths {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_builtin_local_ignored_name)
            {
                continue;
            }

            // Match the deepest watched ActiveTwoWay root containing this path and check
            // lexical exclusions / carved-out OnlineOnly skip paths BEFORE any VFS syscalls.
            let matched = {
                let guard = state_for_cb.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .roots
                    .iter()
                    .filter(|(_, st)| path == st.root_dir || path.starts_with(&st.root_dir))
                    .max_by_key(|(_, st)| st.root_dir.as_os_str().len())
                    .map(|(&id, st)| {
                        let is_watched_dir = st.watched_dirs.contains_key(&path);
                        (
                            id,
                            st.root_dir.clone(),
                            st.is_event_excluded_lexical(&path, is_watched_dir),
                            is_watched_dir,
                        )
                    })
            };

            let Some((root_id, root_dir, is_excluded, is_watched_dir)) = matched else {
                continue;
            };
            if is_excluded {
                continue;
            }

            // Watch new subdirectories at once, also those made by the program itself.
            if need_rescan {
                let _ = dyn_tx_for_cb.send(DynamicWatchCmd::ResyncRootDirs { root_id });
            } else {
                match &event.kind {
                    EventKind::Create(CreateKind::Folder | CreateKind::Any | CreateKind::Other) => {
                        let _ = dyn_tx_for_cb.send(DynamicWatchCmd::EnsureDirTree {
                            root_id,
                            path: path.clone(),
                        });
                    }
                    EventKind::Modify(ModifyKind::Name(_))
                    | EventKind::Remove(RemoveKind::Folder | RemoveKind::Any | RemoveKind::Other) =>
                    {
                        let gone = matches!(
                            event.kind,
                            EventKind::Remove(_)
                                | EventKind::Modify(ModifyKind::Name(RenameMode::From))
                        );
                        let _ = dyn_tx_for_cb.send(DynamicWatchCmd::RefreshAfterRenameOrRemove {
                            root_id,
                            path: path.clone(),
                            gone,
                        });
                    }
                    _ => {}
                }
            }

            let is_known_or_folder_event = is_watched_dir
                || matches!(
                    event.kind,
                    EventKind::Create(CreateKind::Folder) | EventKind::Remove(RemoveKind::Folder)
                );
            let (dirty_prefix, boxignore_dir, shallow_dir, top_leaf, shallow_root, force_full) =
                classify_watch_path(
                    &root_dir,
                    &path,
                    &event.kind,
                    is_known_or_folder_event,
                    need_rescan,
                );
            self.sink.report(
                &root_dir,
                RawWatchChange {
                    root_id,
                    path,
                    dirty_prefix,
                    boxignore_dir,
                    shallow_dir,
                    top_leaf,
                    shallow_root,
                    force_full,
                },
            );
        }
    }
}

/// Manages mount-boundary-safe Linux `inotify` per-directory `NonRecursive` watches strictly for
/// enabled `ActiveTwoWay` sync roots (`LowFreqClone`, `OnlineOnly`, and `BackupUploadOnly` roots
/// are never watched), allocating a kernel `inotify` instance lazily ONLY while at least one
/// `ActiveTwoWay` root is active (dropping back to `0` `inotify` instances otherwise).
pub struct ActiveFolderWatcher {
    watcher: Arc<Mutex<Option<RecommendedWatcher>>>,
    cb_ctx: WatcherCallbackCtx,
    watch_ops_lock: Arc<Mutex<()>>,
    state: Arc<Mutex<WatcherState>>,
    suppression: Arc<Mutex<SuppressionState>>,
    suppression_changed: Arc<Notify>,
    watch_limit_exhausted: Arc<AtomicBool>,
    pending_dirty: Arc<Mutex<HashMap<i64, PendingWatchSummary>>>,
    debouncer_task: JoinHandle<()>,
    dynamic_watch_task: JoinHandle<()>,
    held_changes_task: JoinHandle<()>,
}

impl ActiveFolderWatcher {
    pub fn start(
        settle_debounce: Duration,
        trigger_tx: mpsc::UnboundedSender<WatchTrigger>,
        store: Arc<StateStore>,
    ) -> Result<Self, notify::Error> {
        let state: Arc<Mutex<WatcherState>> = Arc::new(Mutex::new(WatcherState::default()));
        let suppression: Arc<Mutex<SuppressionState>> =
            Arc::new(Mutex::new(SuppressionState::default()));
        let suppression_changed = Arc::new(Notify::new());
        let watch_limit_exhausted = Arc::new(AtomicBool::new(false));
        let pending_dirty: Arc<Mutex<HashMap<i64, PendingWatchSummary>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let watch_ops_lock: Arc<Mutex<()>> = Arc::new(Mutex::new(()));

        let (raw_tx, raw_rx) = mpsc::unbounded_channel::<RawWatchChange>();
        let (dyn_tx, dyn_rx) = mpsc::unbounded_channel::<DynamicWatchCmd>();
        let (held_tx, held_rx) = mpsc::unbounded_channel();

        let sink = ChangeSink {
            suppression: Arc::clone(&suppression),
            changes: raw_tx.clone(),
            held: held_tx,
        };
        let cb_ctx = WatcherCallbackCtx {
            state: Arc::clone(&state),
            dyn_tx,
            sink: sink.clone(),
        };

        let watcher = Arc::new(Mutex::new(None));
        let debouncer_task = tokio::spawn(run_debouncer_loop(
            raw_rx,
            trigger_tx,
            settle_debounce.max(Duration::from_millis(50)),
            Arc::clone(&pending_dirty),
        ));
        let dynamic_watch_task = tokio::spawn(run_dynamic_watch_loop(
            dyn_rx,
            Arc::clone(&watcher),
            Arc::clone(&watch_ops_lock),
            Arc::clone(&state),
            sink,
            Arc::clone(&watch_limit_exhausted),
        ));
        let held_changes_task = tokio::spawn(run_held_changes_loop(
            held_rx,
            Arc::clone(&state),
            Arc::clone(&suppression),
            Arc::clone(&suppression_changed),
            raw_tx,
            store,
        ));

        Ok(Self {
            watcher,
            cb_ctx,
            watch_ops_lock,
            state,
            suppression,
            suppression_changed,
            watch_limit_exhausted,
            pending_dirty,
            debouncer_task,
            dynamic_watch_task,
            held_changes_task,
        })
    }

    /// Synchronizes `inotify` per-directory `NonRecursive` watches with no extra SQLite exclusions.
    pub fn sync_roots(&mut self, roots: &[SyncRoot]) -> Result<(), notify::Error> {
        self.sync_roots_with_exclusions(roots, &HashMap::new())
    }

    /// Feeds a synthetic `notify::Event` (such as an `IN_Q_OVERFLOW` `Flag::Rescan` event) directly
    /// through the watcher's live callback classification & debounce pipeline.
    pub fn inject_notify_event_for_test(&self, event: Event) {
        self.cb_ctx.handle_notify_event(Ok(event));
    }

    /// Synchronizes mount-boundary-safe `NonRecursive` `inotify` watches so ONLY enabled
    /// `ActiveTwoWay` roots (and their non-excluded, non-FUSE, non-symlink subdirectories) are
    /// watched. `LowFreqClone` and `OnlineOnly` roots, `ExclusionRule` prefixes, nested
    /// `OnlineOnly` carve-outs, and any `fuse*` mounts are strictly skipped and unwatched if
    /// previously active.
    pub fn sync_roots_with_exclusions(
        &mut self,
        roots: &[SyncRoot],
        exclusions_by_root: &HashMap<i64, Vec<ExclusionRule>>,
    ) -> Result<(), notify::Error> {
        self.sync_roots_with_global_and_exclusions(
            roots,
            &GlobalIgnoreConfig::default(),
            exclusions_by_root,
        )
    }

    pub fn sync_roots_with_global_and_exclusions(
        &mut self,
        roots: &[SyncRoot],
        global_ignore: &GlobalIgnoreConfig,
        exclusions_by_root: &HashMap<i64, Vec<ExclusionRule>>,
    ) -> Result<(), notify::Error> {
        let _ops_guard = self
            .watch_ops_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let live_mounts = MountTable::from_proc_mountinfo().ok();

        let mut desired: HashMap<i64, WatchedRootState> = HashMap::new();
        for root in roots {
            if !root.enabled || !root.sync_mode.uses_inotify() {
                continue;
            }
            let raw_dir = effective_sync_root_path(root);
            if live_mounts
                .as_ref()
                .is_some_and(|mt| is_path_on_fuse_mount(raw_dir, mt))
            {
                tracing::warn!(
                    root_id = root.id,
                    path = %raw_dir.display(),
                    "skipping inotify watch on FUSE mount"
                );
                continue;
            }
            if !raw_dir.is_dir() {
                continue;
            }
            let watch_dir = fs::canonicalize(raw_dir)
                .map(|p| openboxsync_core::platform::strip_windows_extended_prefix_path(&p))
                .unwrap_or_else(|_| raw_dir.to_path_buf());
            if live_mounts
                .as_ref()
                .is_some_and(|mt| is_path_on_fuse_mount(&watch_dir, mt))
            {
                tracing::warn!(
                    root_id = root.id,
                    path = %watch_dir.display(),
                    "skipping inotify watch on canonical FUSE mount"
                );
                continue;
            }

            #[cfg(unix)]
            let root_dev = fs::symlink_metadata(&watch_dir).ok().map(|m| m.dev());
            #[cfg(not(unix))]
            let root_dev: Option<u64> = None;

            let rules = exclusions_by_root
                .get(&root.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let base_ignore =
                IgnoreFilter::load_from_root_with_global(&watch_dir, global_ignore, rules);
            let mut boxignore_cache = HashMap::new();
            if let Ok(bi_txt) = fs::read_to_string(watch_dir.join(BOXIGNORE_FILENAME)) {
                boxignore_cache.insert(String::new(), bi_txt);
            }

            // Collect nested other sync root paths (especially carved-out OnlineOnly mounts) so
            // they are skipped lexically even before/after FUSE mount transitions.
            let skip_paths = compute_skip_paths_for_root(root.id, raw_dir, &watch_dir, roots);

            let (mut watched_dirs, sub_boxignores) = collect_watchable_dirs_with_boxignores(
                &watch_dir,
                &watch_dir,
                root_dev,
                &base_ignore,
                &skip_paths,
                live_mounts.as_ref(),
            );
            // On Windows, `ReadDirectoryChangesW` holds an open handle on every watched directory
            // which blocks users from renaming or deleting watched subdirectories. Use a single
            // `RecursiveMode::Recursive` watch on the sync root while still loading nested
            // `.boxignore` files above and filtering excluded paths in our event handler.
            #[cfg(windows)]
            {
                let root_id_val = watched_dirs.get(&watch_dir).copied().flatten();
                watched_dirs.clear();
                watched_dirs.insert(watch_dir.clone(), root_id_val);
            }
            #[cfg(not(windows))]
            let _ = &mut watched_dirs;
            boxignore_cache.extend(sub_boxignores);
            let ignore_filter = Arc::new(build_effective_ignore_with_cache(
                &base_ignore,
                &boxignore_cache,
            ));

            desired.insert(
                root.id,
                WatchedRootState {
                    root_dir: watch_dir,
                    box_folder_id: root.box_folder_id.clone(),
                    root_dev,
                    base_ignore,
                    ignore_filter,
                    boxignore_cache,
                    skip_paths: skip_paths.into(),
                    watched_dirs,
                },
            );
        }

        let all_current_dirs: BTreeMap<PathBuf, DirIdentity> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut map = BTreeMap::new();
            for st in guard.roots.values() {
                for (dir, &id) in &st.watched_dirs {
                    map.insert(dir.clone(), id);
                }
            }
            map
        };

        let mut all_desired_dirs: BTreeMap<PathBuf, DirIdentity> = BTreeMap::new();
        for st in desired.values() {
            for (dir, &id) in &st.watched_dirs {
                all_desired_dirs.insert(dir.clone(), id);
            }
        }

        // Unwatch directories removed, disabled, excluded, or switched to OnlineOnly/LowFreqClone.
        let to_unwatch: Vec<PathBuf> = all_current_dirs
            .keys()
            .filter(|dir| !all_desired_dirs.contains_key(*dir))
            .cloned()
            .collect();
        let (to_rebind, to_watch) = dirs_to_watch(&all_desired_dirs, &all_current_dirs);
        let mut to_watch_set: HashSet<PathBuf> =
            HashSet::with_capacity(to_rebind.len() + to_watch.len());
        to_watch_set.extend(to_rebind.iter().cloned());
        to_watch_set.extend(to_watch.iter().cloned());
        let mut successfully_watched: HashSet<PathBuf> = all_desired_dirs
            .keys()
            .filter(|dir| !to_watch_set.contains(*dir))
            .cloned()
            .collect();

        let mut hit_watch_limit = false;
        let mut root_watch_err: Option<notify::Error> = None;
        {
            let mut w_guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            if all_desired_dirs.is_empty() {
                // Release the kernel inotify FD completely when no ActiveTwoWay roots are watched.
                *w_guard = None;
                successfully_watched.clear();
            } else {
                if w_guard.is_none() {
                    match self.cb_ctx.create_recommended_watcher() {
                        Ok(w) => *w_guard = Some(w),
                        Err(err) => {
                            if is_inotify_watch_limit_error(&err) {
                                self.watch_limit_exhausted.store(true, Ordering::SeqCst);
                            }
                            return Err(err);
                        }
                    }
                }
                if let Some(ref mut w) = *w_guard {
                    for old_dir in to_unwatch.iter().chain(to_rebind.iter()) {
                        if let Err(err) = w.unwatch(old_dir) {
                            tracing::debug!(
                                path = %old_dir.display(),
                                error = %err,
                                "non-recursive unwatch skipped or already removed"
                            );
                        }
                    }
                    #[cfg(windows)]
                    let watch_mode = RecursiveMode::Recursive;
                    #[cfg(not(windows))]
                    let watch_mode = RecursiveMode::NonRecursive;
                    for new_dir in to_rebind.iter().chain(to_watch.iter()) {
                        match w.watch(new_dir, watch_mode) {
                            Ok(()) => {
                                successfully_watched.insert(new_dir.clone());
                            }
                            Err(err) => {
                                if note_watch_error_if_limit(
                                    &err,
                                    new_dir,
                                    &self.watch_limit_exhausted,
                                ) {
                                    hit_watch_limit = true;
                                }
                                // A directory disappearing concurrently is benign; record root-level failure
                                // and still commit `successfully_watched` below so `self.state` never
                                // desynchronizes from active kernel `inotify` watch descriptors.
                                let is_root_dir =
                                    desired.values().any(|st| st.root_dir == *new_dir);
                                if is_root_dir && root_watch_err.is_none() {
                                    root_watch_err = Some(err);
                                } else {
                                    tracing::debug!(
                                        path = %new_dir.display(),
                                        error = %err,
                                        "skipped non-recursive watch on transient subdirectory"
                                    );
                                }
                            }
                        }
                    }
                }
                if successfully_watched.is_empty() {
                    *w_guard = None;
                }
            }
        }
        if !hit_watch_limit {
            self.watch_limit_exhausted.store(false, Ordering::SeqCst);
        }

        desired.retain(|_, st| {
            st.watched_dirs
                .retain(|d, _| successfully_watched.contains(d));
            st.watched_dirs.contains_key(&st.root_dir)
        });

        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.roots = desired;
        }

        if let Some(err) = root_watch_err {
            return Err(err);
        }

        tracing::debug!(
            unwatched = to_unwatch.len(),
            rebound = to_rebind.len(),
            newly_watched = to_watch.len(),
            total_watched_dirs = successfully_watched.len(),
            "synchronized mount-boundary-safe NonRecursive inotify watches"
        );

        Ok(())
    }

    /// Incrementally updates `ignore_filter` and nested-mount `skip_paths` for a single watched
    /// `ActiveTwoWay` root and unwatches any directories that are now excluded or carved out,
    /// without walking the rest of the root filesystem.
    pub fn update_root_exclusions_and_unwatch(
        &mut self,
        root_id: i64,
        roots: &[SyncRoot],
        exclusions: &[ExclusionRule],
    ) -> usize {
        self.update_root_exclusions_and_unwatch_with_global(
            root_id,
            roots,
            &GlobalIgnoreConfig::default(),
            exclusions,
        )
    }

    pub fn update_root_exclusions_and_unwatch_with_global(
        &mut self,
        root_id: i64,
        roots: &[SyncRoot],
        global_ignore: &GlobalIgnoreConfig,
        exclusions: &[ExclusionRule],
    ) -> usize {
        let _ops_guard = self
            .watch_ops_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(root) = roots.iter().find(|r| r.id == root_id) else {
            return 0;
        };
        let raw_dir = effective_sync_root_path(root);
        let new_ignore =
            IgnoreFilter::load_from_root_with_global(raw_dir, global_ignore, exclusions);

        let to_unwatch: Vec<PathBuf> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(st) = guard.roots.get_mut(&root_id) else {
                return 0;
            };
            st.base_ignore = new_ignore.clone();
            st.ignore_filter = Arc::new(build_effective_ignore_with_cache(
                &st.base_ignore,
                &st.boxignore_cache,
            ));
            st.skip_paths =
                compute_skip_paths_for_root(root_id, raw_dir, &st.root_dir, roots).into();
            let stale: Vec<PathBuf> = st
                .watched_dirs
                .keys()
                .filter(|d| **d != st.root_dir && st.is_path_excluded_lexical(d))
                .cloned()
                .collect();
            for old_dir in &stale {
                st.watched_dirs.remove(old_dir);
            }
            stale
        };

        if !to_unwatch.is_empty() {
            let mut w_guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut w) = *w_guard {
                for old_dir in &to_unwatch {
                    if let Err(err) = w.unwatch(old_dir) {
                        tracing::debug!(
                            path = %old_dir.display(),
                            error = %err,
                            "incremental non-recursive unwatch skipped or already removed"
                        );
                    }
                }
            }
        }

        tracing::debug!(
            root_id,
            unwatched = to_unwatch.len(),
            "incrementally updated inotify exclusions and unwatched excluded subtrees"
        );
        to_unwatch.len()
    }

    /// Incrementally updates `ignore_filter` and nested-mount `skip_paths` for a single watched
    /// `ActiveTwoWay` root and attaches `NonRecursive` watches strictly under `subtree_rel`
    /// (`""` = root) without re-walking untouched sibling directories when `subtree_rel` is non-empty.
    pub fn update_root_exclusions_and_watch_subtree(
        &mut self,
        root_id: i64,
        roots: &[SyncRoot],
        exclusions: &[ExclusionRule],
        subtree_rel: &str,
    ) -> usize {
        self.update_root_exclusions_and_watch_subtree_with_global(
            root_id,
            roots,
            &GlobalIgnoreConfig::default(),
            exclusions,
            subtree_rel,
        )
    }

    pub fn update_root_exclusions_and_watch_subtree_with_global(
        &mut self,
        root_id: i64,
        roots: &[SyncRoot],
        global_ignore: &GlobalIgnoreConfig,
        exclusions: &[ExclusionRule],
        subtree_rel: &str,
    ) -> usize {
        let _ops_guard = self
            .watch_ops_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(root) = roots.iter().find(|r| r.id == root_id) else {
            return 0;
        };
        let raw_dir = effective_sync_root_path(root);
        let new_ignore =
            IgnoreFilter::load_from_root_with_global(raw_dir, global_ignore, exclusions);

        let (effective_ignore, root_dir, root_dev, skip_paths, already_watched, stale_to_unwatch) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(st) = guard.roots.get_mut(&root_id) else {
                return 0;
            };
            let eff = Arc::new(build_effective_ignore_with_cache(
                &new_ignore,
                &st.boxignore_cache,
            ));
            st.base_ignore = new_ignore.clone();
            st.ignore_filter = Arc::clone(&eff);
            st.skip_paths =
                compute_skip_paths_for_root(root_id, raw_dir, &st.root_dir, roots).into();
            let stale: Vec<PathBuf> = st
                .watched_dirs
                .keys()
                .filter(|d| **d != st.root_dir && st.is_path_excluded_lexical(d))
                .cloned()
                .collect();
            for old_dir in &stale {
                st.watched_dirs.remove(old_dir);
            }
            (
                eff,
                st.root_dir.clone(),
                st.root_dev,
                Arc::clone(&st.skip_paths),
                st.watched_dirs.clone(),
                stale,
            )
        };

        if !stale_to_unwatch.is_empty() {
            let mut w_guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut w) = *w_guard {
                for old_dir in &stale_to_unwatch {
                    let _ = w.unwatch(old_dir);
                }
            }
        }

        let trimmed_rel = subtree_rel.trim_matches('/');
        let target_dir = if trimmed_rel.is_empty() {
            root_dir.clone()
        } else {
            normalize_lexical_path(&root_dir.join(trimmed_rel))
        };
        let live_mounts = MountTable::from_proc_mountinfo().ok();
        let (discovered, new_sub_bis) = collect_watchable_dirs_with_boxignores(
            &target_dir,
            &root_dir,
            root_dev,
            &effective_ignore,
            &skip_paths,
            live_mounts.as_ref(),
        );
        if !new_sub_bis.is_empty() {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(st) = guard.roots.get_mut(&root_id) {
                if st.root_dir == root_dir {
                    st.boxignore_cache.extend(new_sub_bis);
                    st.base_ignore = new_ignore.clone();
                    st.ignore_filter = Arc::new(build_effective_ignore_with_cache(
                        &st.base_ignore,
                        &st.boxignore_cache,
                    ));
                }
            }
        }
        #[cfg(windows)]
        {
            let _ = (&discovered, &already_watched);
            0
        }
        #[cfg(not(windows))]
        {
            let to_add: Vec<(PathBuf, DirIdentity)> = discovered
                .into_iter()
                .filter(|(d, id)| already_watched.get(d) != Some(id))
                .collect();
            if to_add.is_empty() {
                return 0;
            }

            let mut added = Vec::new();
            {
                let mut w_guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut w) = *w_guard {
                    for (dir, id) in to_add {
                        if already_watched.contains_key(&dir) {
                            let _ = w.unwatch(&dir);
                        }
                        match w.watch(&dir, RecursiveMode::NonRecursive) {
                            Ok(()) => added.push((dir, id)),
                            Err(err) => {
                                if !note_watch_error_if_limit(
                                    &err,
                                    &dir,
                                    &self.watch_limit_exhausted,
                                ) {
                                    tracing::debug!(
                                        path = %dir.display(),
                                        error = %err,
                                        "skipped incremental non-recursive watch on transient subdirectory"
                                    );
                                }
                            }
                        }
                    }
                }
            }

            if !added.is_empty() {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(st) = guard.roots.get_mut(&root_id) {
                    if st.root_dir == root_dir {
                        for (dir, id) in &added {
                            if !st.is_path_excluded_lexical(dir) {
                                st.watched_dirs.insert(dir.clone(), *id);
                            }
                        }
                    }
                }
            }

            tracing::debug!(
                root_id,
                subtree_rel = trimmed_rel,
                newly_watched = added.len(),
                "incrementally attached inotify watches to included subtree"
            );
            added.len()
        }
    }

    /// Evaluates `.boxignore` edits in `boxignore_dirs` against the cached `.boxignore` snapshot
    /// for `root_id`, detaching `inotify` watches on newly ignored directories with `0` disk walks
    /// when rules were strictly tightened, and re-watching only relaxed subtrees when relaxed.
    pub fn apply_boxignore_changes(
        &mut self,
        root_id: i64,
        roots: &[SyncRoot],
        global_ignore: &GlobalIgnoreConfig,
        exclusions: &[ExclusionRule],
        boxignore_dirs: &[String],
    ) -> BoxignoreWatchOutcome {
        let _ops_guard = self
            .watch_ops_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(root) = roots.iter().find(|r| r.id == root_id) else {
            return BoxignoreWatchOutcome {
                any_rule_changed: false,
                relaxed_dirs: Vec::new(),
                old_root_filter: None,
                new_root_filter: None,
                old_boxignore_overrides: HashMap::new(),
                pending_cache_updates: HashMap::new(),
                unwatched_dirs: 0,
                newly_watched_dirs: 0,
            };
        };
        let raw_dir = effective_sync_root_path(root);
        let new_ignore =
            IgnoreFilter::load_from_root_with_global(raw_dir, global_ignore, exclusions);

        let mut any_rule_changed = false;
        let mut relaxed_dirs: Vec<String> = Vec::new();
        let mut disk_contents: Vec<(String, Option<String>)> =
            Vec::with_capacity(boxignore_dirs.len());
        for dir_rel in boxignore_dirs {
            let norm = dir_rel.trim_matches('/').to_string();
            let bi_path = if norm.is_empty() {
                raw_dir.join(BOXIGNORE_FILENAME)
            } else {
                raw_dir.join(&norm).join(BOXIGNORE_FILENAME)
            };
            disk_contents.push((norm, fs::read_to_string(bi_path).ok()));
        }

        let mut old_boxignore_overrides: HashMap<String, Option<String>> = HashMap::new();
        let mut pending_cache_updates: HashMap<String, Option<String>> = HashMap::new();

        let (
            old_root_filter,
            effective_ignore,
            root_dir,
            root_dev,
            skip_paths,
            already_watched,
            stale_to_unwatch,
        ) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(st) = guard.roots.get_mut(&root_id) else {
                return BoxignoreWatchOutcome {
                    any_rule_changed: true,
                    relaxed_dirs: boxignore_dirs
                        .iter()
                        .map(|d| d.trim_matches('/').to_string())
                        .collect(),
                    old_root_filter: None,
                    new_root_filter: Some(new_ignore),
                    old_boxignore_overrides,
                    pending_cache_updates,
                    unwatched_dirs: 0,
                    newly_watched_dirs: 0,
                };
            };

            let old_filter = (*st.ignore_filter).clone();
            let mut working_cache = st.boxignore_cache.clone();
            for (norm_dir, new_txt) in disk_contents {
                let old_txt_owned = st.boxignore_cache.get(&norm_dir).cloned();
                match classify_boxignore_diff(
                    &norm_dir,
                    old_txt_owned.as_deref(),
                    new_txt.as_deref(),
                ) {
                    BoxignoreDiffKind::Unchanged => {}
                    BoxignoreDiffKind::StrictlyTightened => {
                        any_rule_changed = true;
                    }
                    BoxignoreDiffKind::RelaxedOrReordered => {
                        any_rule_changed = true;
                        relaxed_dirs.push(norm_dir.clone());
                    }
                }
                old_boxignore_overrides.insert(norm_dir.clone(), old_txt_owned);
                pending_cache_updates.insert(norm_dir.clone(), new_txt.clone());
                match new_txt {
                    Some(txt) => {
                        working_cache.insert(norm_dir, txt);
                    }
                    None => {
                        working_cache.remove(&norm_dir);
                    }
                }
            }

            // Build effective watcher ignore including cached + newly edited subdirectory `.boxignore` files.
            // Note: `st.boxignore_cache` is only committed via `commit_boxignore_cache_updates` once
            // reconciliation succeeds, so a preempted/retried relaxation never loses its baseline diff!
            let effective_ignore = Arc::new(build_effective_ignore_with_cache(
                &new_ignore,
                &working_cache,
            ));

            st.base_ignore = new_ignore.clone();
            st.ignore_filter = Arc::clone(&effective_ignore);
            st.skip_paths =
                compute_skip_paths_for_root(root_id, raw_dir, &st.root_dir, roots).into();
            let stale: Vec<PathBuf> = st
                .watched_dirs
                .keys()
                .filter(|d| **d != st.root_dir && st.is_path_excluded_lexical(d))
                .cloned()
                .collect();
            for old_dir in &stale {
                st.watched_dirs.remove(old_dir);
            }
            (
                Some(old_filter),
                effective_ignore,
                st.root_dir.clone(),
                st.root_dev,
                Arc::clone(&st.skip_paths),
                st.watched_dirs.clone(),
                stale,
            )
        };

        let unwatched_dirs = stale_to_unwatch.len();
        if !stale_to_unwatch.is_empty() {
            let mut w_guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut w) = *w_guard {
                for old_dir in &stale_to_unwatch {
                    let _ = w.unwatch(old_dir);
                }
            }
        }

        relaxed_dirs.sort();
        relaxed_dirs.dedup();
        if relaxed_dirs.iter().any(String::is_empty) {
            relaxed_dirs = vec![String::new()];
        }

        #[cfg_attr(windows, allow(unused_mut))]
        let mut newly_watched_dirs = 0usize;
        if !relaxed_dirs.is_empty() {
            let live_mounts = MountTable::from_proc_mountinfo().ok();
            let mut candidate_dirs: HashMap<PathBuf, DirIdentity> = HashMap::new();
            let mut discovered_sub_bis: HashMap<String, String> = HashMap::new();
            for r_dir in &relaxed_dirs {
                let target_dir = if r_dir.is_empty() {
                    root_dir.clone()
                } else {
                    normalize_lexical_path(&root_dir.join(r_dir))
                };
                let (dirs, sub_bis) = collect_watchable_dirs_with_boxignores(
                    &target_dir,
                    &root_dir,
                    root_dev,
                    &effective_ignore,
                    &skip_paths,
                    live_mounts.as_ref(),
                );
                for (k, v) in sub_bis {
                    discovered_sub_bis.insert(k, v);
                }
                for (d, id) in dirs {
                    if already_watched.get(&d) != Some(&id) {
                        candidate_dirs.insert(d, id);
                    }
                }
            }
            for (k, v) in discovered_sub_bis {
                pending_cache_updates.entry(k).or_insert(Some(v));
            }

            // Windows uses a single root-level `RecursiveMode::Recursive` watch;
            // never open per-subdirectory handles or track subdirectories in `watched_dirs`.
            #[cfg(windows)]
            let _ = &candidate_dirs;
            #[cfg(not(windows))]
            if !candidate_dirs.is_empty() {
                let mut added: Vec<(PathBuf, DirIdentity)> = Vec::new();
                {
                    let mut w_guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(ref mut w) = *w_guard {
                        for (dir, id) in candidate_dirs {
                            if already_watched.contains_key(&dir) {
                                let _ = w.unwatch(&dir);
                            }
                            match w.watch(&dir, RecursiveMode::NonRecursive) {
                                Ok(()) => added.push((dir, id)),
                                Err(err) => {
                                    let _ = note_watch_error_if_limit(
                                        &err,
                                        &dir,
                                        &self.watch_limit_exhausted,
                                    );
                                }
                            }
                        }
                    }
                }
                if !added.is_empty() {
                    let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(st) = guard.roots.get_mut(&root_id) {
                        if st.root_dir == root_dir {
                            for (dir, id) in &added {
                                if !st.is_path_excluded_lexical(dir) {
                                    st.watched_dirs.insert(dir.clone(), *id);
                                }
                            }
                        }
                    }
                    newly_watched_dirs = added.len();
                }
            }
        }

        BoxignoreWatchOutcome {
            any_rule_changed,
            relaxed_dirs,
            old_root_filter,
            new_root_filter: Some((*effective_ignore).clone()),
            old_boxignore_overrides,
            pending_cache_updates,
            unwatched_dirs,
            newly_watched_dirs,
        }
    }

    /// Commits `.boxignore` cache updates for `root_id` after reconciliation succeeds.
    pub fn commit_boxignore_cache_updates(
        &mut self,
        root_id: i64,
        updates: &HashMap<String, Option<String>>,
    ) {
        if updates.is_empty() {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.roots.get_mut(&root_id) {
            for (norm_dir, maybe_txt) in updates {
                match maybe_txt {
                    Some(txt) => {
                        st.boxignore_cache.insert(norm_dir.clone(), txt.clone());
                    }
                    None => {
                        st.boxignore_cache.remove(norm_dir);
                    }
                }
            }
        }
    }

    /// Watched roots with the directory each one is watched at.
    pub fn watched_root_dirs(&self) -> HashMap<i64, PathBuf> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .roots
            .iter()
            .map(|(&id, st)| (id, st.root_dir.clone()))
            .collect()
    }

    pub fn watched_root_ids(&self) -> Vec<i64> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut ids: Vec<i64> = guard.roots.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub fn is_watching_root(&self, root_id: i64) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.roots.contains_key(&root_id)
    }

    /// Returns a snapshot of currently debouncing `inotify` dirty prefixes per root (zero syscalls).
    pub fn pending_dirty_snapshot(&self) -> HashMap<i64, PendingWatchSummary> {
        self.pending_dirty
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns the sorted list of directory paths currently holding `NonRecursive` `inotify`
    /// watches for `root_id`.
    pub fn watched_dir_paths(&self, root_id: i64) -> Vec<PathBuf> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut paths: Vec<PathBuf> = guard
            .roots
            .get(&root_id)
            .map(|st| st.watched_dirs.keys().cloned().collect())
            .unwrap_or_default();
        paths.sort();
        paths
    }

    /// The program is about to change `root_id` itself for up to `duration`. Changes reported
    /// meanwhile are held back, and later synced unless they are what the program recorded.
    pub fn suppress_root(&self, root_id: i64, duration: Duration) {
        {
            let mut guard = self.suppression.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(root_id, duration);
        }
        self.suppression_changed.notify_one();
    }

    /// The program has just changed `root_id` itself and the reports of that may still arrive.
    pub fn expect_echoes(&self, root_id: i64, duration: Duration) {
        {
            let mut guard = self.suppression.lock().unwrap_or_else(|e| e.into_inner());
            guard.expect_echoes(root_id, duration);
        }
        self.suppression_changed.notify_one();
    }

    /// The same as [`Self::suppress_root`] for `rel_path` and everything below it only.
    pub fn suppress_rel_path(&self, root_id: i64, rel_path: &str, duration: Duration) {
        {
            let mut guard = self.suppression.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_rel_path(root_id, rel_path, duration);
        }
        self.suppression_changed.notify_one();
    }

    /// Returns `true` when the kernel `inotify` watch descriptor ceiling (`ENOSPC` / `MaxFilesWatch`)
    /// was hit while attaching directory watches, signaling the daemon scheduler to run periodic
    /// fallback disk scans on `ActiveTwoWay` roots.
    pub fn watch_limit_exhausted(&self) -> bool {
        self.watch_limit_exhausted.load(Ordering::Acquire)
    }

    /// Forces the watch-limit-exhausted flag (for deterministic fallback-polling seam tests).
    pub fn set_watch_limit_exhausted_for_test(&self, exhausted: bool) {
        self.watch_limit_exhausted
            .store(exhausted, Ordering::SeqCst);
    }

    /// Returns `true` when a kernel `inotify` instance (`RecommendedWatcher`) is currently open.
    pub fn has_live_inotify_instance(&self) -> bool {
        self.watcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn shutdown(self) {
        self.debouncer_task.abort();
        self.dynamic_watch_task.abort();
        self.held_changes_task.abort();
    }
}

impl Drop for ActiveFolderWatcher {
    fn drop(&mut self) {
        self.debouncer_task.abort();
        self.dynamic_watch_task.abort();
        self.held_changes_task.abort();
    }
}

fn compute_skip_paths_for_root(
    root_id: i64,
    raw_dir: &Path,
    watch_dir: &Path,
    all_roots: &[SyncRoot],
) -> Vec<PathBuf> {
    let mut skip_paths: Vec<PathBuf> = Vec::new();
    for other in all_roots {
        if other.id == root_id {
            continue;
        }
        let other_eff = effective_sync_root_path(other);
        if is_strict_subpath(other_eff, raw_dir) || is_strict_subpath(other_eff, watch_dir) {
            let norm_other = normalize_lexical_path(other_eff);
            if !skip_paths.contains(&norm_other) {
                skip_paths.push(norm_other);
            }
            if let Some(rel) = relative_subpath_str(raw_dir, other_eff) {
                let mapped = normalize_lexical_path(&watch_dir.join(&rel));
                if !skip_paths.contains(&mapped) {
                    skip_paths.push(mapped);
                }
            }
        }
    }
    skip_paths
}

fn is_path_on_fuse_mount(path: &Path, mounts: &MountTable) -> bool {
    mounts.is_under_virtual_fuse_mount_lexical(path)
        || mounts.fstype_for(path).is_some_and(is_virtual_fuse_fstype)
}

fn is_dir_watchable(
    dir: &Path,
    root_dir: &Path,
    root_dev: Option<u64>,
    ignore_filter: &IgnoreFilter,
    skip_paths: &[PathBuf],
    live_mounts: Option<&MountTable>,
) -> Option<DirIdentity> {
    let norm_dir = normalize_lexical_path(dir);
    let norm_root = normalize_lexical_path(root_dir);

    if norm_dir != norm_root {
        let rel = relative_subpath_str(&norm_root, &norm_dir)?;
        if ignore_filter.should_ignore_local(&rel, true) {
            return None;
        }
        if skip_paths
            .iter()
            .any(|sk| norm_dir == *sk || norm_dir.starts_with(sk))
        {
            return None;
        }
    }

    // Zero-syscall lexical check against known virtual `fuse*` mountpoints (excluding `fuseblk`
    // block volumes such as NTFS-3G / VeraCrypt) BEFORE `symlink_metadata`.
    if live_mounts.is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(&norm_dir)) {
        return None;
    }
    is_dir_watchable_on_disk(&norm_dir, &norm_root, root_dev, ignore_filter, live_mounts)
}

/// The part of [`is_dir_watchable`] that has to look at the disk, returning its platform
/// directory identity (`(st_dev, st_ino)` on Unix) on success.
fn is_dir_watchable_on_disk(
    norm_dir: &Path,
    norm_root: &Path,
    root_dev: Option<u64>,
    ignore_filter: &IgnoreFilter,
    live_mounts: Option<&MountTable>,
) -> Option<DirIdentity> {
    let meta = fs::symlink_metadata(norm_dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }

    #[cfg(not(unix))]
    let _ = (root_dev, live_mounts);
    #[cfg(unix)]
    if let Some(expected_dev) = root_dev {
        if meta.dev() != expected_dev {
            // Crossing a mount boundary (`st_dev` changed): refresh `/proc/self/mountinfo`
            // without touching the mounted filesystem and skip any virtual `fuse*` (or unknown) mount.
            let fresh_mt = MountTable::from_proc_mountinfo().ok();
            let mt_ref = fresh_mt.as_ref().or(live_mounts);
            let is_fuse_or_unknown = match mt_ref {
                Some(mt) => {
                    mt.is_under_virtual_fuse_mount_lexical(norm_dir)
                        || mt.fstype_for(norm_dir).is_none_or(is_virtual_fuse_fstype)
                }
                None => true,
            };
            if is_fuse_or_unknown {
                tracing::debug!(
                    path = %norm_dir.display(),
                    root_dev = expected_dev,
                    dir_dev = meta.dev(),
                    "skipping inotify watch across FUSE mount boundary"
                );
                return None;
            }
        }
    }

    let ok = norm_dir == norm_root
        || relative_subpath_str(norm_root, norm_dir)
            .is_none_or(|rel| !ignore_filter.is_skipped_env_on_disk(&rel, norm_dir));
    ok.then(|| dir_identity_from_meta(&meta))
}

fn build_effective_ignore_with_cache(
    base: &IgnoreFilter,
    boxignore_cache: &HashMap<String, String>,
) -> IgnoreFilter {
    let mut effective = base.clone();
    let mut sub_keys: Vec<String> = boxignore_cache
        .keys()
        .filter(|k| !k.is_empty())
        .cloned()
        .collect();
    sub_keys.sort();
    for sk in sub_keys {
        if let Some(txt) = boxignore_cache.get(&sk) {
            effective.add_boxignore_file(&sk, txt);
        }
    }
    effective
}

/// Iteratively collects all real, non-symlink, non-excluded, non-FUSE directories rooted at
/// `start_dir` (inside `root_dir`) along with their `(st_dev, st_ino)` identity, without ever
/// issuing VFS syscalls into excluded prefixes or `fuse*` mountpoints.
fn collect_watchable_dirs_with_boxignores(
    start_dir: &Path,
    root_dir: &Path,
    root_dev: Option<u64>,
    ignore_filter: &IgnoreFilter,
    skip_paths: &[PathBuf],
    live_mounts: Option<&MountTable>,
) -> (BTreeMap<PathBuf, DirIdentity>, HashMap<String, String>) {
    let mut dirs = BTreeMap::new();
    let mut discovered_boxignores = HashMap::new();
    let start_norm = normalize_lexical_path(start_dir);
    let Some(start_id) = is_dir_watchable(
        &start_norm,
        root_dir,
        root_dev,
        ignore_filter,
        skip_paths,
        live_mounts,
    ) else {
        return (dirs, discovered_boxignores);
    };

    let norm_root = normalize_lexical_path(root_dir);
    let mut stack: Vec<(PathBuf, Arc<IgnoreFilter>)> =
        vec![(start_norm.clone(), Arc::new(ignore_filter.clone()))];
    dirs.insert(start_norm, start_id);

    while let Some((dir, mut cur_ignore)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let entries: Vec<fs::DirEntry> = rd.flatten().collect();
        if dir != norm_root && entries.iter().any(|e| e.file_name() == BOXIGNORE_FILENAME) {
            if let (Some(dir_rel), Ok(txt)) = (
                relative_subpath_str(&norm_root, &dir),
                fs::read_to_string(dir.join(BOXIGNORE_FILENAME)),
            ) {
                discovered_boxignores.insert(dir_rel.clone(), txt.clone());
                let mut next = (*cur_ignore).clone();
                next.add_boxignore_file(&dir_rel, &txt);
                cur_ignore = Arc::new(next);
            }
        }
        for entry in entries {
            let name = entry.file_name();
            if name.to_str().is_some_and(is_builtin_local_ignored_name) {
                continue;
            }
            let child_path = normalize_lexical_path(&entry.path());
            if dirs.contains_key(&child_path) {
                continue;
            }
            // Lexical checks BEFORE `entry.file_type()`, which has to ask the disk on some drives:
            // never look into nested OnlineOnly carve-outs or FUSE mounts.
            if skip_paths
                .iter()
                .any(|sk| child_path == *sk || child_path.starts_with(sk))
                || live_mounts.is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(&child_path))
            {
                continue;
            }
            if entry.file_type().is_ok_and(|ft| !ft.is_dir()) {
                continue;
            }
            let Some(rel) = relative_subpath_str(&norm_root, &child_path) else {
                continue;
            };
            if !cur_ignore.should_ignore_local(&rel, true) {
                if let Some(child_id) = is_dir_watchable_on_disk(
                    &child_path,
                    &norm_root,
                    root_dev,
                    &cur_ignore,
                    live_mounts,
                ) {
                    dirs.insert(child_path.clone(), child_id);
                    stack.push((child_path, Arc::clone(&cur_ignore)));
                }
            }
        }
    }

    (dirs, discovered_boxignores)
}

#[cfg(test)]
fn collect_watchable_dirs(
    start_dir: &Path,
    root_dir: &Path,
    root_dev: Option<u64>,
    ignore_filter: &IgnoreFilter,
    skip_paths: &[PathBuf],
    live_mounts: Option<&MountTable>,
) -> std::collections::BTreeSet<PathBuf> {
    collect_watchable_dirs_with_boxignores(
        start_dir,
        root_dir,
        root_dev,
        ignore_filter,
        skip_paths,
        live_mounts,
    )
    .0
    .into_keys()
    .collect()
}

async fn run_dynamic_watch_loop(
    mut dyn_rx: mpsc::UnboundedReceiver<DynamicWatchCmd>,
    watcher: Arc<Mutex<Option<RecommendedWatcher>>>,
    watch_ops_lock: Arc<Mutex<()>>,
    state: Arc<Mutex<WatcherState>>,
    sink: ChangeSink,
    watch_limit_exhausted: Arc<AtomicBool>,
) {
    const MAX_DYN_CMD_BATCH: usize = 256;
    while let Some(first_cmd) = dyn_rx.recv().await {
        let mut batch = Vec::with_capacity(16);
        batch.push(first_cmd);
        while batch.len() < MAX_DYN_CMD_BATCH {
            match dyn_rx.try_recv() {
                Ok(next) => batch.push(next),
                Err(_) => break,
            }
        }
        let watcher_c = Arc::clone(&watcher);
        let ops_c = Arc::clone(&watch_ops_lock);
        let state_c = Arc::clone(&state);
        let sink_c = sink.clone();
        let limit_c = Arc::clone(&watch_limit_exhausted);

        // Run batched directory walks & `inotify` watch updates off Tokio async worker threads,
        // refreshing the host mount table ONCE per batch instead of once per directory event.
        let _ = tokio::task::spawn_blocking(move || {
            let _ops_guard = ops_c.lock().unwrap_or_else(|e| e.into_inner());
            let live_mounts = MountTable::from_proc_mountinfo().ok();
            for (at, cmd) in batch.iter().enumerate() {
                // One rename or removal is reported several times.
                if batch[at + 1..].contains(cmd) {
                    continue;
                }
                process_dynamic_watch_cmd(
                    cmd,
                    live_mounts.as_ref(),
                    &watcher_c,
                    &state_c,
                    &sink_c,
                    &limit_c,
                );
            }
        })
        .await;
    }
}

fn dir_has_non_ignored_entry(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        if !entry
            .file_name()
            .to_str()
            .is_some_and(is_builtin_local_ignored_name)
        {
            return true;
        }
    }
    false
}

/// Splits desired directories into `(rebind_changed_inode, newly_added)` so normal watch syncs
/// only call `inotify_add_watch` on genuinely new directories or directories whose `(dev, ino)`
/// changed (e.g., drive remounted or folder atomically swapped at the same path).
#[cfg(not(windows))]
fn dirs_to_watch(
    desired: &BTreeMap<PathBuf, DirIdentity>,
    watched: &BTreeMap<PathBuf, DirIdentity>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut to_rebind = Vec::new();
    let mut to_add = Vec::new();
    for (dir, new_id) in desired {
        match watched.get(dir) {
            None => to_add.push(dir.clone()),
            Some(old_id) if old_id != new_id => to_rebind.push(dir.clone()),
            Some(_) => {}
        }
    }
    (to_rebind, to_add)
}

/// On Windows, only whole roots are watched recursively (`ReadDirectoryChangesW`); re-watching an
/// unchanged root would lose events in between.
#[cfg(windows)]
fn dirs_to_watch(
    desired: &BTreeMap<PathBuf, DirIdentity>,
    watched: &BTreeMap<PathBuf, DirIdentity>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let to_add = desired
        .keys()
        .filter(|dir| !watched.contains_key(*dir))
        .cloned()
        .collect();
    (Vec::new(), to_add)
}

fn process_dynamic_watch_cmd(
    cmd: &DynamicWatchCmd,
    live_mounts: Option<&MountTable>,
    watcher: &Arc<Mutex<Option<RecommendedWatcher>>>,
    state: &Arc<Mutex<WatcherState>>,
    sink: &ChangeSink,
    watch_limit_exhausted: &AtomicBool,
) {
    #[cfg(windows)]
    let _ = watch_limit_exhausted;
    let (root_id, path) = cmd.target();
    let snapshot = {
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let root = guard.roots.get(&root_id);
        root.map(|root| root.part_below(&normalize_lexical_path(path.unwrap_or(&root.root_dir))))
    };
    let Some(root_st) = snapshot else {
        return;
    };
    match cmd {
        DynamicWatchCmd::EnsureDirTree { path, .. } => {
            let (discovered, new_sub_bis) = collect_watchable_dirs_with_boxignores(
                path,
                &root_st.root_dir,
                root_st.root_dev,
                &root_st.ignore_filter,
                &root_st.skip_paths,
                live_mounts,
            );
            let to_add: Vec<(PathBuf, DirIdentity, bool)> = discovered
                .into_iter()
                .filter_map(|(d, id)| match root_st.watched_dirs.get(&d) {
                    None => Some((d, id, false)),
                    Some(old_id) if old_id != &id => Some((d, id, true)),
                    Some(_) => None,
                })
                .collect();
            if to_add.is_empty() && new_sub_bis.is_empty() {
                return;
            }
            let mut added: Vec<(PathBuf, DirIdentity)> = Vec::new();
            #[cfg(not(windows))]
            if !to_add.is_empty() {
                let mut w_guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut w) = *w_guard {
                    for (dir, id, rebind) in to_add {
                        if rebind {
                            let _ = w.unwatch(&dir);
                        }
                        match w.watch(&dir, RecursiveMode::NonRecursive) {
                            Ok(()) => added.push((dir, id)),
                            Err(err) => {
                                let _ =
                                    note_watch_error_if_limit(&err, &dir, watch_limit_exhausted);
                            }
                        }
                    }
                }
            }
            #[cfg(windows)]
            let _ = (&to_add, &mut added);
            if !added.is_empty() || !new_sub_bis.is_empty() {
                let mut inserted_dirs: Vec<PathBuf> = Vec::new();
                {
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(live_st) = guard.roots.get_mut(&root_id) {
                        if live_st.root_dir == root_st.root_dir {
                            if !new_sub_bis.is_empty() {
                                for (k, v) in new_sub_bis {
                                    live_st.boxignore_cache.insert(k, v);
                                }
                                live_st.ignore_filter =
                                    Arc::new(build_effective_ignore_with_cache(
                                        &live_st.base_ignore,
                                        &live_st.boxignore_cache,
                                    ));
                            }
                            for (dir, id) in &added {
                                if !live_st.is_path_excluded_lexical(dir) {
                                    live_st.watched_dirs.insert(dir.clone(), *id);
                                    inserted_dirs.push(dir.clone());
                                }
                            }
                        }
                    }
                }
                // Run disk probes strictly outside `state.lock()` to avoid holding the watcher
                // state mutex across `read_dir` syscalls while closing the `mkdir` -> immediate
                // child file-write race window.
                let any_populated = inserted_dirs
                    .iter()
                    .any(|dir| dir_has_non_ignored_entry(dir));
                if any_populated {
                    sink.report(
                        &root_st.root_dir,
                        RawWatchChange::whole_subtree(root_id, &root_st.root_dir, path.clone()),
                    );
                }
            }
        }
        DynamicWatchCmd::RefreshAfterRenameOrRemove { path, gone, .. } => {
            let norm_path = normalize_lexical_path(path);

            // 1. Watches of folders that are gone, excluded, or replaced by a different `(dev, ino)`
            //    (handles fast same-name watched two-way folder swaps cleanly).
            let stale: HashSet<PathBuf> = root_st
                .watched_dirs
                .iter()
                .filter(|(d, old_id)| {
                    if **d == root_st.root_dir {
                        // Never drop the root watch on `gone`, but DO rebind if the root directory
                        // was atomically swapped to a different `(dev, ino)`.
                        return !*gone
                            && fs::symlink_metadata(d)
                                .ok()
                                .filter(|m| !m.file_type().is_symlink() && m.is_dir())
                                .is_some_and(|m| dir_identity_from_meta(&m) != **old_id);
                    }
                    *gone
                        || root_st.is_path_excluded_lexical(d)
                        || match fs::symlink_metadata(d) {
                            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {
                                dir_identity_from_meta(&m) != **old_id
                            }
                            _ => true,
                        }
                })
                .map(|(d, _)| d.clone())
                .collect();

            if !stale.is_empty() {
                let mut w_guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut w) = *w_guard {
                    for old_dir in &stale {
                        let _ = w.unwatch(old_dir);
                    }
                }
            }

            // 1b. Identify any cached subdirectory `.boxignore` entries under `norm_path` so a
            //     deleted, moved-away, or replaced folder never leaves stale ignore rules behind.
            let pruned_bi_keys: Vec<String> = relative_subpath_str(&root_st.root_dir, &norm_path)
                .map(|rel| {
                    let prefix_slash = format!("{rel}/");
                    root_st
                        .boxignore_cache
                        .keys()
                        .filter(|k| !k.is_empty() && (**k == rel || k.starts_with(&prefix_slash)))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let scan_ignore_owned = if pruned_bi_keys.is_empty() {
                None
            } else {
                let mut trimmed_cache = root_st.boxignore_cache.clone();
                for k in &pruned_bi_keys {
                    trimmed_cache.remove(k);
                }
                Some(build_effective_ignore_with_cache(
                    &root_st.base_ignore,
                    &trimmed_cache,
                ))
            };
            let scan_ignore = scan_ignore_owned
                .as_ref()
                .unwrap_or(root_st.ignore_filter.as_ref());

            // 2. If `path` is a newly renamed-in or swapped directory, attach `NonRecursive`
            //    watches to it and all watchable subdirectories underneath it, and emit a deep
            //    dirty prefix so renaming a populated directory over an existing folder scans its subtree.
            let (discovered, new_sub_bis) = collect_watchable_dirs_with_boxignores(
                path,
                &root_st.root_dir,
                root_st.root_dev,
                scan_ignore,
                &root_st.skip_paths,
                live_mounts,
            );
            let is_live_dir = !discovered.is_empty();
            let mut added: Vec<(PathBuf, DirIdentity)> = Vec::new();
            #[cfg(not(windows))]
            if is_live_dir {
                let mut w_guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut w) = *w_guard {
                    for (dir, id) in discovered {
                        let old_id = root_st.watched_dirs.get(&dir);
                        let needs_watch =
                            old_id.is_none() || stale.contains(&dir) || old_id != Some(&id);
                        if needs_watch {
                            if old_id.is_some() && !stale.contains(&dir) {
                                let _ = w.unwatch(&dir);
                            }
                            match w.watch(&dir, RecursiveMode::NonRecursive) {
                                Ok(()) => added.push((dir, id)),
                                Err(err) => {
                                    let _ = note_watch_error_if_limit(
                                        &err,
                                        &dir,
                                        watch_limit_exhausted,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            #[cfg(windows)]
            let _ = (&discovered, &mut added);

            if !stale.is_empty()
                || !added.is_empty()
                || !new_sub_bis.is_empty()
                || !pruned_bi_keys.is_empty()
            {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(live_st) = guard.roots.get_mut(&root_id) {
                    if live_st.root_dir == root_st.root_dir {
                        let mut rebuild_ignore = false;
                        for k in &pruned_bi_keys {
                            if live_st.boxignore_cache.remove(k).is_some() {
                                rebuild_ignore = true;
                            }
                        }
                        for (k, v) in new_sub_bis {
                            live_st.boxignore_cache.insert(k, v);
                            rebuild_ignore = true;
                        }
                        if rebuild_ignore {
                            live_st.ignore_filter = Arc::new(build_effective_ignore_with_cache(
                                &live_st.base_ignore,
                                &live_st.boxignore_cache,
                            ));
                        }
                        for s in stale {
                            live_st.watched_dirs.remove(&s);
                        }
                        for (dir, id) in added {
                            if !live_st.is_path_excluded_lexical(&dir) {
                                live_st.watched_dirs.insert(dir, id);
                            }
                        }
                    }
                }
            }

            if is_live_dir {
                sink.report(
                    &root_st.root_dir,
                    RawWatchChange::whole_subtree(root_id, &root_st.root_dir, path.clone()),
                );
            }
        }
        DynamicWatchCmd::ResyncRootDirs { .. } => {
            let (mut desired, new_sub_bis) = collect_watchable_dirs_with_boxignores(
                &root_st.root_dir,
                &root_st.root_dir,
                root_st.root_dev,
                &root_st.ignore_filter,
                &root_st.skip_paths,
                live_mounts,
            );
            #[cfg(windows)]
            {
                let root_id_val = desired.get(&root_st.root_dir).copied().flatten();
                desired.clear();
                desired.insert(root_st.root_dir.clone(), root_id_val);
            }
            #[cfg(not(windows))]
            let _ = &mut desired;
            let to_unwatch: Vec<PathBuf> = root_st
                .watched_dirs
                .keys()
                .filter(|d| !desired.contains_key(*d))
                .cloned()
                .collect();
            let (to_rebind, to_watch) = dirs_to_watch(&desired, &root_st.watched_dirs);
            let mut added: Vec<(PathBuf, DirIdentity)> = Vec::new();
            {
                let mut w_guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut w) = *w_guard {
                    for old_dir in to_unwatch.iter().chain(to_rebind.iter()) {
                        let _ = w.unwatch(old_dir);
                    }
                    #[cfg(windows)]
                    let watch_mode = RecursiveMode::Recursive;
                    #[cfg(not(windows))]
                    let watch_mode = RecursiveMode::NonRecursive;
                    for new_dir in to_rebind.into_iter().chain(to_watch) {
                        let new_id = desired.get(&new_dir).copied().flatten();
                        match w.watch(&new_dir, watch_mode) {
                            Ok(()) => added.push((new_dir, new_id)),
                            Err(err) => {
                                let _ = note_watch_error_if_limit(
                                    &err,
                                    &new_dir,
                                    watch_limit_exhausted,
                                );
                            }
                        }
                    }
                }
            }
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(live_st) = guard.roots.get_mut(&root_id) {
                if live_st.root_dir == root_st.root_dir {
                    if !new_sub_bis.is_empty() {
                        for (k, v) in new_sub_bis {
                            live_st.boxignore_cache.insert(k, v);
                        }
                        live_st.ignore_filter = Arc::new(build_effective_ignore_with_cache(
                            &live_st.base_ignore,
                            &live_st.boxignore_cache,
                        ));
                    }
                    for s in to_unwatch {
                        live_st.watched_dirs.remove(&s);
                    }
                    for (dir, id) in added {
                        live_st.watched_dirs.insert(dir, id);
                    }
                }
            }
        }
    }
}

fn is_relevant_event_kind(kind: &EventKind) -> bool {
    !matches!(kind, EventKind::Access(_) | EventKind::Other)
}

/// Classifies an `inotify` path into `(dirty_prefix, boxignore_dir, shallow_dir, top_leaf, shallow_root, force_full)`
/// using in-memory `is_known_or_folder_event` (zero VFS `symlink_metadata` syscalls in callback).
fn classify_watch_path(
    root_dir: &Path,
    path: &Path,
    kind: &EventKind,
    is_known_or_folder_event: bool,
    need_rescan: bool,
) -> (Option<String>, Option<String>, bool, bool, bool, bool) {
    if need_rescan || matches!(kind, EventKind::Any) {
        return (None, None, false, false, false, true);
    }

    let Ok(rel_path) = path.strip_prefix(root_dir) else {
        return (None, None, false, false, false, true);
    };
    if rel_path.as_os_str().is_empty() {
        return (None, None, false, false, true, false);
    }

    let mut segments = Vec::new();
    for comp in rel_path.components() {
        let Some(s) = comp.as_os_str().to_str() else {
            return (None, None, false, false, false, true);
        };
        segments.push(s);
    }
    if segments.is_empty() {
        return (None, None, false, false, true, false);
    }

    if segments.last() == Some(&BOXIGNORE_FILENAME) {
        let bi_dir = segments[..segments.len() - 1].join("/");
        return (None, Some(bi_dir), false, false, false, false);
    }

    let is_rename = matches!(kind, EventKind::Modify(ModifyKind::Name(_)));
    let rel_norm = segments.join("/");
    if is_rename && segments.len() == 1 {
        return (
            Some(rel_norm),
            None,
            false,
            !is_known_or_folder_event,
            true,
            false,
        );
    }

    if segments.len() == 1 {
        // Direct child of root (non-rename): mark `top_leaf` when it is not a folder/watched dir
        // so bulk top-level file bursts can fold into `shallow_root_scan` without ever dropping
        // deep folder prefixes or `shallow_dirs`.
        (
            Some(rel_norm),
            None,
            false,
            !is_known_or_folder_event,
            false,
            false,
        )
    } else if is_known_or_folder_event {
        (Some(rel_norm), None, false, false, false, false)
    } else {
        // File (or removed/moved child) inside a watched subdirectory: mark its parent directory
        // as a shallow dirty directory so untouched child subdirectories are never walked.
        let parent_prefix = segments[..segments.len() - 1].join("/");
        (Some(parent_prefix), None, true, false, false, false)
    }
}

/// Removes redundant descendant prefixes when an ancestor prefix is already present.
pub fn coalesce_dirty_prefixes(prefixes: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut cleaned: Vec<String> = prefixes
        .into_iter()
        .map(|p| p.trim_matches('/').to_string())
        .filter(|p| !p.is_empty())
        .collect();
    cleaned.sort();
    cleaned.dedup();

    let mut out: Vec<String> = Vec::with_capacity(cleaned.len());
    for cand in cleaned {
        let covered_by_ancestor = out.iter().any(|existing| {
            cand == *existing
                || cand
                    .strip_prefix(existing.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        });
        if !covered_by_ancestor {
            out.push(cand);
        }
    }
    out
}

/// Coalesces deep subtree prefixes and shallow single-directory prefixes without letting a
/// shallow parent directory (e.g. `"Projects"`) swallow a child directory (`"Projects/sub"`).
pub fn coalesce_dirty_and_shallow_prefixes(
    deep_prefixes: impl IntoIterator<Item = String>,
    shallow_dirs: impl IntoIterator<Item = String>,
) -> (Vec<String>, Vec<String>) {
    let coalesced_deep = coalesce_dirty_prefixes(deep_prefixes);
    let mut cleaned_shallow: Vec<String> = shallow_dirs
        .into_iter()
        .map(|p| p.trim_matches('/').to_string())
        .filter(|p| !p.is_empty())
        .filter(|s| {
            !coalesced_deep.iter().any(|d| {
                s == d
                    || s.strip_prefix(d.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        })
        .collect();
    cleaned_shallow.sort();
    cleaned_shallow.dedup();

    let mut all_dirty: Vec<String> =
        Vec::with_capacity(coalesced_deep.len() + cleaned_shallow.len());
    all_dirty.extend(coalesced_deep);
    all_dirty.extend(cleaned_shallow.iter().cloned());
    all_dirty.sort();
    all_dirty.dedup();
    (all_dirty, cleaned_shallow)
}

async fn run_debouncer_loop(
    mut raw_rx: mpsc::UnboundedReceiver<RawWatchChange>,
    trigger_tx: mpsc::UnboundedSender<WatchTrigger>,
    settle_debounce: Duration,
    shared_dirty: Arc<Mutex<HashMap<i64, PendingWatchSummary>>>,
) {
    let max_settle_wait = (settle_debounce * 4).max(settle_debounce + Duration::from_millis(100));

    struct PendingRoot {
        first_seen: Instant,
        deadline: Instant,
        paths: HashSet<PathBuf>,
        top_leaf_prefixes: HashSet<String>,
        shallow_dirs: HashSet<String>,
        deep_prefixes: HashSet<String>,
        boxignore_dirs: HashSet<String>,
        shallow_root_scan: bool,
        full_root_scan: bool,
    }

    fn sync_shared_summary(
        shared: &Mutex<HashMap<i64, PendingWatchSummary>>,
        root_id: i64,
        entry: Option<&PendingRoot>,
    ) {
        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        match entry {
            Some(e) => {
                let mut prefixes: HashSet<String> = e
                    .deep_prefixes
                    .iter()
                    .chain(e.shallow_dirs.iter())
                    .chain(e.top_leaf_prefixes.iter())
                    .cloned()
                    .collect();
                let shallow_dirs: HashSet<String> = e
                    .shallow_dirs
                    .iter()
                    .filter(|s| !e.deep_prefixes.contains(*s))
                    .cloned()
                    .collect();
                for bd in &e.boxignore_dirs {
                    if bd.is_empty() {
                        prefixes.insert(BOXIGNORE_FILENAME.to_string());
                    } else {
                        prefixes.insert(format!("{bd}/{BOXIGNORE_FILENAME}"));
                    }
                }
                guard.insert(
                    root_id,
                    PendingWatchSummary {
                        prefixes,
                        shallow_dirs,
                        shallow_root_scan: e.shallow_root_scan,
                        full_root_scan: e.full_root_scan,
                    },
                );
            }
            None => {
                guard.remove(&root_id);
            }
        }
    }

    fn record_change(
        entry: &mut PendingRoot,
        change: RawWatchChange,
        settle_debounce: Duration,
        max_settle_wait: Duration,
    ) {
        let now = Instant::now();
        entry.deadline = (now + settle_debounce).min(entry.first_seen + max_settle_wait);
        if entry.paths.len() < MAX_DIRTY_PREFIXES_PER_TRIGGER {
            entry.paths.insert(change.path);
        }
        if let Some(bi_dir) = change.boxignore_dir {
            entry.boxignore_dirs.insert(bi_dir);
            return;
        }
        if entry.full_root_scan || change.force_full {
            entry.full_root_scan = true;
            entry.shallow_root_scan = false;
            entry.top_leaf_prefixes.clear();
            entry.shallow_dirs.clear();
            entry.deep_prefixes.clear();
            return;
        }
        if change.shallow_root {
            entry.shallow_root_scan = true;
        }
        if let Some(pfx) = change.dirty_prefix {
            if change.shallow_dir {
                entry.shallow_dirs.insert(pfx);
            } else if change.top_leaf {
                entry.top_leaf_prefixes.insert(pfx);
            } else {
                entry.top_leaf_prefixes.remove(&pfx);
                entry.shallow_dirs.remove(&pfx);
                entry.deep_prefixes.insert(pfx);
            }

            let total_tracked = entry.deep_prefixes.len()
                + entry.shallow_dirs.len()
                + entry.top_leaf_prefixes.len();
            if total_tracked > MAX_DIRTY_PREFIXES_PER_TRIGGER {
                // Fold top-level leaf file entries into `shallow_root_scan` FIRST so dragging 40+
                // top-level files never drops deep subfolder edits or `shallow_dirs`, and never
                // escalates to a full-root crawl of unrelated subdirectories.
                if !entry.top_leaf_prefixes.is_empty() {
                    entry.top_leaf_prefixes.clear();
                    entry.shallow_root_scan = true;
                }
                let (all_dirs, coalesced_shallow) = coalesce_dirty_and_shallow_prefixes(
                    entry.deep_prefixes.drain(),
                    entry.shallow_dirs.drain(),
                );
                if all_dirs.len() > MAX_DIRTY_PREFIXES_PER_TRIGGER {
                    entry.full_root_scan = true;
                    entry.shallow_root_scan = false;
                } else {
                    let shallow_set: HashSet<String> = coalesced_shallow.into_iter().collect();
                    for p in all_dirs {
                        if !shallow_set.contains(&p) {
                            entry.deep_prefixes.insert(p);
                        }
                    }
                    entry.shallow_dirs = shallow_set;
                }
            }
        } else if !change.shallow_root {
            entry.full_root_scan = true;
            entry.shallow_root_scan = false;
            entry.top_leaf_prefixes.clear();
            entry.shallow_dirs.clear();
            entry.deep_prefixes.clear();
        }
    }

    let mut pending: HashMap<i64, PendingRoot> = HashMap::new();

    loop {
        let next_deadline = pending.values().map(|p| p.deadline).min();

        match next_deadline {
            None => {
                let Some(change) = raw_rx.recv().await else {
                    break;
                };
                let root_id = change.root_id;
                let now = Instant::now();
                let mut entry = PendingRoot {
                    first_seen: now,
                    deadline: now + settle_debounce,
                    paths: HashSet::new(),
                    top_leaf_prefixes: HashSet::new(),
                    shallow_dirs: HashSet::new(),
                    deep_prefixes: HashSet::new(),
                    boxignore_dirs: HashSet::new(),
                    shallow_root_scan: false,
                    full_root_scan: false,
                };
                record_change(&mut entry, change, settle_debounce, max_settle_wait);
                sync_shared_summary(&shared_dirty, root_id, Some(&entry));
                pending.insert(root_id, entry);
            }
            Some(deadline) => {
                tokio::select! {
                    maybe_item = raw_rx.recv() => {
                        let Some(change) = maybe_item else {
                            break;
                        };
                        let root_id = change.root_id;
                        let now = Instant::now();
                        let entry = pending.entry(root_id).or_insert_with(|| PendingRoot {
                            first_seen: now,
                            deadline: now + settle_debounce,
                            paths: HashSet::new(),
                            top_leaf_prefixes: HashSet::new(),
                            shallow_dirs: HashSet::new(),
                            deep_prefixes: HashSet::new(),
                            boxignore_dirs: HashSet::new(),
                            shallow_root_scan: false,
                            full_root_scan: false,
                        });
                        record_change(entry, change, settle_debounce, max_settle_wait);
                        sync_shared_summary(&shared_dirty, root_id, Some(entry));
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
                                sync_shared_summary(&shared_dirty, root_id, None);
                                let mut sample_paths: Vec<PathBuf> = item.paths.into_iter().collect();
                                sample_paths.sort();
                                let mut boxignore_dirs: Vec<String> =
                                    item.boxignore_dirs.into_iter().collect();
                                boxignore_dirs.sort();
                                let (dirty_prefixes, shallow_dirs, shallow_root_scan, full_root_scan) =
                                    if item.full_root_scan {
                                        (Vec::new(), Vec::new(), false, true)
                                    } else {
                                        let combined_deep_and_leaf = item
                                            .deep_prefixes
                                            .into_iter()
                                            .chain(item.top_leaf_prefixes.into_iter());
                                        let (coalesced, shallow_only) =
                                            coalesce_dirty_and_shallow_prefixes(
                                                combined_deep_and_leaf,
                                                item.shallow_dirs,
                                            );
                                        if coalesced.is_empty()
                                            && !item.shallow_root_scan
                                            && boxignore_dirs.is_empty()
                                        {
                                            (Vec::new(), Vec::new(), false, true)
                                        } else {
                                            (coalesced, shallow_only, item.shallow_root_scan, false)
                                        }
                                    };
                                let _ = trigger_tx.send(WatchTrigger {
                                    root_id,
                                    sample_paths,
                                    dirty_prefixes,
                                    shallow_dirs,
                                    boxignore_dirs,
                                    shallow_root_scan,
                                    full_root_scan,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::own_writes::tests::record_as_synced;
    use super::*;
    use openboxsync_core::db::{ExclusionRuleType, StateStore, SyncMode};
    use openboxsync_core::startup::{initialize_sync_root, MountTable};
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_watcher_only_watches_active_two_way_and_debounces_burst_writes() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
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
        let mut watcher =
            ActiveFolderWatcher::start(Duration::from_millis(120), tx, Arc::clone(&store)).unwrap();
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
        assert!(!trigger.full_root_scan);
        assert_eq!(trigger.dirty_prefixes, vec!["nested".to_string()]);

        // No second duplicate trigger should immediately follow.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(rx.try_recv().is_err());

        // Self-echo suppression prevents triggers during the suppression window.
        watcher.suppress_root(active_root.id, Duration::from_millis(400));
        fs::write(active_dir.join("self_echo.txt"), b"from daemon").unwrap();
        record_as_synced(&store, active_root.id, &active_dir, "self_echo.txt");
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(rx.try_recv().is_err());

        // Wait past suppression window, then edit `.boxignore` -> must emit targeted `boxignore_dirs`
        // without forcing a deep `full_root_scan` crawl!
        tokio::time::sleep(Duration::from_millis(250)).await;
        fs::write(active_dir.join(".boxignore"), b"*.tmp\n").unwrap();
        let boxignore_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("expected boxignore trigger")
            .expect("channel open");
        assert!(!boxignore_trigger.full_root_scan);
        assert!(boxignore_trigger.dirty_prefixes.is_empty());
        assert_eq!(boxignore_trigger.boxignore_dirs, vec![String::new()]);

        // Root-level rename must set `shallow_root_scan` without forcing a deep `full_root_scan`.
        let top_a = active_dir.join("top_a.txt");
        let top_b = active_dir.join("top_b.txt");
        fs::write(&top_a, b"move me").unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("expected initial create trigger");
        fs::rename(&top_a, &top_b).unwrap();
        let rename_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("expected root rename trigger")
            .expect("channel open");
        assert!(rename_trigger.shallow_root_scan);
        assert!(!rename_trigger.full_root_scan);

        watcher.shutdown();
    }

    #[tokio::test]
    async fn test_non_recursive_watcher_dynamically_watches_new_subdirs_and_skips_exclusions() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let mount_table = MountTable::from_mount_points(["/"]);

        let active_dir = tmp.path().join("ActiveRoot");
        fs::create_dir_all(active_dir.join("Work")).unwrap();
        fs::create_dir_all(active_dir.join("ExcludedDir/Deep")).unwrap();
        fs::create_dir_all(active_dir.join("CarvedOnlineOnly/Sub")).unwrap();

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
        let _carved_root = initialize_sync_root(
            &store,
            &mount_table,
            "200",
            "CarvedOnlineOnly",
            SyncMode::OnlineOnly,
            &active_dir.join("CarvedOnlineOnly"),
            None,
        )
        .unwrap();

        store
            .add_exclusion_rule(active_root.id, ExclusionRuleType::RelPath, "ExcludedDir")
            .unwrap();
        store
            .add_exclusion_rule(
                active_root.id,
                ExclusionRuleType::RelPath,
                "CarvedOnlineOnly",
            )
            .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut watcher =
            ActiveFolderWatcher::start(Duration::from_millis(100), tx, Arc::clone(&store)).unwrap();
        let roots = store.list_sync_roots().unwrap();
        let mut ex_map = HashMap::new();
        ex_map.insert(
            active_root.id,
            store.list_exclusion_rules(active_root.id).unwrap(),
        );
        watcher.sync_roots_with_exclusions(&roots, &ex_map).unwrap();

        let watched = watcher.watched_dir_paths(active_root.id);
        let canon_root = openboxsync_core::platform::strip_windows_extended_prefix_path(
            &fs::canonicalize(&active_dir).unwrap(),
        );
        assert!(watched.contains(&canon_root));
        #[cfg(not(windows))]
        assert!(watched.contains(&canon_root.join("Work")));
        assert!(!watched
            .iter()
            .any(|p| p.ends_with("ExcludedDir") || p.ends_with("Deep")));
        assert!(!watched
            .iter()
            .any(|p| p.ends_with("CarvedOnlineOnly") || p.ends_with("Sub")));

        // Writes inside ExcludedDir or CarvedOnlineOnly must produce ZERO triggers.
        fs::write(active_dir.join("ExcludedDir/Deep/ignored.txt"), b"nope").unwrap();
        fs::write(
            active_dir.join("CarvedOnlineOnly/Sub/fuse_like.txt"),
            b"nope",
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert!(rx.try_recv().is_err());

        // Dynamically creating a nested real subdirectory attaches NonRecursive watches on Unix
        // (on Windows the single root Recursive watch already monitors all new subdirectories).
        let deep_new = active_dir.join("Work/Dynamic/Leaf");
        fs::create_dir_all(&deep_new).unwrap();
        let _create_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("expected create trigger")
            .expect("channel open");

        #[cfg(not(windows))]
        {
            // Wait briefly for dynamic_watch_task to register Leaf, then write inside Leaf.
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if watcher
                    .watched_dir_paths(active_root.id)
                    .contains(&canon_root.join("Work/Dynamic/Leaf"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(watcher
                .watched_dir_paths(active_root.id)
                .contains(&canon_root.join("Work/Dynamic/Leaf")));
        }

        // Drain any trailing event before writing into Leaf.
        tokio::time::sleep(Duration::from_millis(160)).await;
        while rx.try_recv().is_ok() {}

        fs::write(deep_new.join("hello.txt"), b"dynamic subdir edit").unwrap();
        let leaf_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("expected leaf edit trigger")
            .expect("channel open");
        assert_eq!(leaf_trigger.root_id, active_root.id);
        assert!(!leaf_trigger.full_root_scan);
        assert_eq!(
            leaf_trigger.dirty_prefixes,
            vec!["Work/Dynamic/Leaf".to_string()]
        );

        // Removing the exclusion rule and re-syncing watcher attaches watches to ExcludedDir/Deep!
        for r in store.list_exclusion_rules(active_root.id).unwrap() {
            if r.pattern == "ExcludedDir" {
                store.remove_exclusion_rule(r.id).unwrap();
            }
        }
        ex_map.insert(
            active_root.id,
            store.list_exclusion_rules(active_root.id).unwrap(),
        );
        watcher.sync_roots_with_exclusions(&roots, &ex_map).unwrap();
        let watched_after = watcher.watched_dir_paths(active_root.id);
        #[cfg(not(windows))]
        {
            assert!(watched_after.contains(&canon_root.join("ExcludedDir")));
            assert!(watched_after.contains(&canon_root.join("ExcludedDir/Deep")));
        }
        assert!(!watched_after
            .iter()
            .any(|p| p.ends_with("CarvedOnlineOnly")));

        // Renaming a watched subdirectory updates per-directory NonRecursive watches cleanly on Unix
        // and succeeds without holding child directory handles on Windows!
        let renamed_dir = active_dir.join("Work/DynamicRenamed");
        fs::rename(active_dir.join("Work/Dynamic"), &renamed_dir).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
        #[cfg(not(windows))]
        {
            let rename_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < rename_deadline {
                let paths = watcher.watched_dir_paths(active_root.id);
                if paths.contains(&canon_root.join("Work/DynamicRenamed/Leaf"))
                    && !paths.contains(&canon_root.join("Work/Dynamic"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let paths_after_mv = watcher.watched_dir_paths(active_root.id);
            assert!(paths_after_mv.contains(&canon_root.join("Work/DynamicRenamed/Leaf")));
            assert!(!paths_after_mv.contains(&canon_root.join("Work/Dynamic")));
        }

        tokio::time::sleep(Duration::from_millis(160)).await;
        while rx.try_recv().is_ok() {}
        fs::write(renamed_dir.join("Leaf/after_mv.txt"), b"still watched").unwrap();
        let after_mv_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("expected edit trigger inside renamed subdir")
            .expect("channel open");
        assert_eq!(
            after_mv_trigger.dirty_prefixes,
            vec!["Work/DynamicRenamed/Leaf".to_string()]
        );

        watcher.shutdown();
    }

    #[test]
    fn test_collect_watchable_dirs_skips_fuse_mount_table_entries() {
        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("Box");
        let real_sub = root_dir.join("Real");
        let fake_fuse = root_dir.join("FuseMount");
        let fake_fuse_child = fake_fuse.join("InsideFuse");
        fs::create_dir_all(&real_sub).unwrap();
        fs::create_dir_all(&fake_fuse_child).unwrap();

        let mt = MountTable::from_entries([
            (PathBuf::from("/"), Some("ext4".to_string())),
            (fake_fuse.clone(), Some("fuse.openboxsync".to_string())),
        ]);

        let watched = collect_watchable_dirs(
            &root_dir,
            &root_dir,
            None,
            &IgnoreFilter::empty(),
            &[],
            Some(&mt),
        );
        assert!(watched.contains(&normalize_lexical_path(&root_dir)));
        assert!(watched.contains(&normalize_lexical_path(&real_sub)));
        assert!(!watched.contains(&normalize_lexical_path(&fake_fuse)));
        assert!(!watched.contains(&normalize_lexical_path(&fake_fuse_child)));

        // Block-backed `fuseblk` volumes (e.g. NTFS-3G / VeraCrypt) MUST still be watchable,
        // while nested virtual `fuse.openboxsync` carve-outs inside them remain skipped.
        let mt_fuseblk = MountTable::from_entries([
            (PathBuf::from("/"), Some("ext4".to_string())),
            (tmp.path().to_path_buf(), Some("fuseblk".to_string())),
            (fake_fuse.clone(), Some("fuse.openboxsync".to_string())),
        ]);
        let watched_blk = collect_watchable_dirs(
            &root_dir,
            &root_dir,
            None,
            &IgnoreFilter::empty(),
            &[],
            Some(&mt_fuseblk),
        );
        assert!(watched_blk.contains(&normalize_lexical_path(&root_dir)));
        assert!(watched_blk.contains(&normalize_lexical_path(&real_sub)));
        assert!(!watched_blk.contains(&normalize_lexical_path(&fake_fuse)));
        assert!(!watched_blk.contains(&normalize_lexical_path(&fake_fuse_child)));
    }

    #[test]
    fn test_coalesce_dirty_prefixes_and_path_cap_fallback() {
        assert_eq!(
            coalesce_dirty_prefixes([
                "docs/sub/a".to_string(),
                "docs".to_string(),
                "media/photos".to_string(),
                "docs/sub".to_string(),
                "/media/photos/2026/".to_string(),
            ]),
            vec!["docs".to_string(), "media/photos".to_string()]
        );
        // Sibling with shared string prefix (`doc` vs `docs`) must NOT be merged.
        assert_eq!(
            coalesce_dirty_prefixes(["doc".to_string(), "docs".to_string()]),
            vec!["doc".to_string(), "docs".to_string()]
        );
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn test_incremental_watcher_unwatch_and_watch_subtree_without_touching_siblings() {
        use openboxsync_core::db::ExclusionRuleType;

        let tmp = tempfile::TempDir::new().unwrap();
        let root_dir = tmp.path().join("Box");
        let keep_sub = root_dir.join("Keep/sub1");
        let arch_sub = root_dir.join("Archive/nested");
        fs::create_dir_all(&keep_sub).unwrap();
        fs::create_dir_all(&arch_sub).unwrap();
        fs::write(root_dir.join("top.txt"), b"hello").unwrap();
        fs::write(arch_sub.join("old.bin"), b"data").unwrap();

        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut watcher =
            ActiveFolderWatcher::start(Duration::from_millis(50), tx, Arc::clone(&store)).unwrap();

        let root = SyncRoot {
            id: 1,
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: root_dir.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "u-inc".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
            last_full_scan_at: None,
            created_at: String::new(),
            updated_at: String::new(),
        };
        let roots = vec![root];
        watcher
            .sync_roots_with_exclusions(&roots, &HashMap::new())
            .unwrap();

        let canon_root = openboxsync_core::platform::strip_windows_extended_prefix_path(
            &fs::canonicalize(&root_dir).unwrap(),
        );
        let canon_keep_sub = canon_root.join("Keep").join("sub1");
        let canon_arch = canon_root.join("Archive");
        let canon_arch_sub = canon_root.join("Archive").join("nested");

        let before = watcher.watched_dir_paths(1);
        assert!(before.contains(&canon_keep_sub));
        assert!(before.contains(&canon_arch));
        assert!(before.contains(&canon_arch_sub));

        // Incrementally exclude `Archive`: unwatches `Archive` + `Archive/nested`, leaving `Keep/sub1` intact.
        let excl = vec![ExclusionRule {
            id: 10,
            sync_root_id: 1,
            rule_type: ExclusionRuleType::RelPath,
            pattern: "Archive".to_string(),
            created_at: String::new(),
        }];
        let unwatched = watcher.update_root_exclusions_and_unwatch(1, &roots, &excl);
        assert_eq!(unwatched, 2);
        let after_unwatch = watcher.watched_dir_paths(1);
        assert!(after_unwatch.contains(&canon_keep_sub));
        assert!(!after_unwatch.contains(&canon_arch));
        assert!(!after_unwatch.contains(&canon_arch_sub));

        // Incrementally re-include `Archive`: attaches watches strictly under `Archive`.
        let added = watcher.update_root_exclusions_and_watch_subtree(1, &roots, &[], "Archive");
        assert_eq!(added, 2);
        let after_rewatch = watcher.watched_dir_paths(1);
        assert!(after_rewatch.contains(&canon_keep_sub));
        assert!(after_rewatch.contains(&canon_arch));
        assert!(after_rewatch.contains(&canon_arch_sub));

        // Single-file exclusion (`top.txt`) unwatches 0 directories and does not drop root watches.
        let file_excl = vec![ExclusionRule {
            id: 11,
            sync_root_id: 1,
            rule_type: ExclusionRuleType::RelPath,
            pattern: "top.txt".to_string(),
            created_at: String::new(),
        }];
        assert_eq!(
            watcher.update_root_exclusions_and_unwatch(1, &roots, &file_excl),
            0
        );
        assert_eq!(watcher.watched_dir_paths(1), after_rewatch);

        watcher.shutdown();
    }

    #[tokio::test]
    async fn test_watcher_skips_boxignore_directories_and_emits_shallow_dirs() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let mounts = MountTable::from_mount_points(["/"]);
        let root_dir = tmp.path().join("BoxIgnored");
        fs::create_dir_all(root_dir.join("src/nested")).unwrap();
        fs::create_dir_all(root_dir.join("__pycache__")).unwrap();
        fs::create_dir_all(root_dir.join("build/out")).unwrap();
        fs::write(root_dir.join(".boxignore"), "__pycache__/\nbuild/\n").unwrap();
        fs::write(root_dir.join("src/main.rs"), b"fn main() {}\n").unwrap();

        let root = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "BoxIgnored",
            SyncMode::ActiveTwoWay,
            &root_dir,
            None,
        )
        .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut watcher =
            ActiveFolderWatcher::start(Duration::from_millis(80), tx, Arc::clone(&store)).unwrap();
        watcher
            .sync_roots_with_exclusions(std::slice::from_ref(&root), &HashMap::new())
            .unwrap();

        let canon_root = openboxsync_core::platform::strip_windows_extended_prefix_path(
            &fs::canonicalize(&root_dir).unwrap(),
        );
        let watched = watcher.watched_dir_paths(root.id);
        assert!(watched.contains(&canon_root));
        #[cfg(not(windows))]
        {
            assert!(watched.contains(&canon_root.join("src")));
            assert!(watched.contains(&canon_root.join("src").join("nested")));
        }
        assert!(
            !watched.contains(&canon_root.join("__pycache__")),
            "__pycache__ excluded via .boxignore must never receive an inotify watch"
        );
        assert!(
            !watched.contains(&canon_root.join("build")),
            "build/ excluded via .boxignore must never receive an inotify watch"
        );
        assert!(!watched.contains(&canon_root.join("build").join("out")));

        // Editing a file inside `.boxignore`d `__pycache__` emits zero triggers.
        fs::write(root_dir.join("__pycache__/mod.cpython-312.pyc"), b"pyc").unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), rx.recv())
                .await
                .is_err(),
            "events inside .boxignore directories must not fire watch triggers"
        );

        // Editing a regular file inside `src/` emits `dirty_prefixes == ["src"]` AND `shallow_dirs == ["src"]`.
        fs::write(
            root_dir.join("src/main.rs"),
            b"fn main() { println!(\"hi\"); }\n",
        )
        .unwrap();
        let trig = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("expected WatchTrigger for src/main.rs")
            .unwrap();
        assert_eq!(trig.root_id, root.id);
        assert!(!trig.full_root_scan);
        assert_eq!(trig.dirty_prefixes, vec!["src".to_string()]);
        assert_eq!(trig.shallow_dirs, vec!["src".to_string()]);

        watcher.shutdown();
    }

    #[tokio::test]
    async fn test_coalesce_shallow_vs_deep_prefixes_overflow_and_sub_boxignore_preservation() {
        // 1. Shallow parent `"Projects"` must NEVER swallow shallow child `"Projects/sub"`,
        //    whereas deep `"Projects"` DOES coalesce `"Projects/sub"`.
        let (all_shallow, shallow_only) = coalesce_dirty_and_shallow_prefixes(
            std::iter::empty::<String>(),
            ["Projects".to_string(), "Projects/sub".to_string()],
        );
        assert_eq!(
            all_shallow,
            vec!["Projects".to_string(), "Projects/sub".to_string()]
        );
        assert_eq!(
            shallow_only,
            vec!["Projects".to_string(), "Projects/sub".to_string()]
        );

        let (all_deep, shallow_after_deep) = coalesce_dirty_and_shallow_prefixes(
            ["Projects".to_string()],
            ["Projects/sub".to_string()],
        );
        assert_eq!(all_deep, vec!["Projects".to_string()]);
        assert!(shallow_after_deep.is_empty());

        // 2. `PendingWatchSummary` must NOT mark an already-tracked sibling subfolder `Syncing`
        //    when only its parent is in `shallow_dirs` or `shallow_root_scan`.
        let summary = PendingWatchSummary {
            prefixes: HashSet::from(["Projects".to_string()]),
            shallow_dirs: HashSet::from(["Projects".to_string()]),
            shallow_root_scan: true,
            full_root_scan: false,
        };
        assert!(summary.overlaps_rel_path("Projects"));
        assert!(summary.overlaps_rel_path_for_tracked_dir("Projects"));
        assert!(summary.overlaps_rel_path("Projects/readme.txt"));
        assert!(!summary.overlaps_rel_path_for_tracked_dir("Projects/UntouchedSub"));
        assert!(!summary.overlaps_rel_path("Projects/UntouchedSub/deep.txt"));
        assert!(!summary.overlaps_rel_path_for_tracked_dir("TopExistingDir"));

        // 3. Pre-existing `sub/.boxignore` is respected on startup, preserved across root
        //    exclusion updates, and 40+ top-level file bursts fold into `shallow_root_scan`
        //    without dropping deep `"Projects/sub"` edits!
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let mounts = MountTable::from_mount_points(["/"]);
        let root_dir = tmp.path().join("BoxSubIgnore");
        fs::create_dir_all(root_dir.join("Projects/sub")).unwrap();
        fs::create_dir_all(root_dir.join("Projects/ignored_cache")).unwrap();
        fs::write(root_dir.join("Projects/.boxignore"), "ignored_cache/\n").unwrap();

        let root = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "BoxSubIgnore",
            SyncMode::ActiveTwoWay,
            &root_dir,
            None,
        )
        .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut watcher =
            ActiveFolderWatcher::start(Duration::from_millis(120), tx, Arc::clone(&store)).unwrap();
        let roots = vec![root.clone()];
        watcher
            .sync_roots_with_exclusions(&roots, &HashMap::new())
            .unwrap();

        let canon_root = openboxsync_core::platform::strip_windows_extended_prefix_path(
            &fs::canonicalize(&root_dir).unwrap(),
        );
        #[cfg(not(windows))]
        assert!(watcher
            .watched_dir_paths(root.id)
            .contains(&canon_root.join("Projects").join("sub")));
        assert!(
            !watcher
                .watched_dir_paths(root.id)
                .contains(&canon_root.join("Projects").join("ignored_cache")),
            "pre-existing Projects/.boxignore must skip watching Projects/ignored_cache"
        );

        // Updating SQLite exclusions must retain cached `Projects/.boxignore` rules!
        watcher.update_root_exclusions_and_unwatch(root.id, &roots, &[]);
        fs::write(root_dir.join("Projects/ignored_cache/skip.bin"), b"x").unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(220), rx.recv())
                .await
                .is_err(),
            "Projects/.boxignore must remain active after update_root_exclusions_and_unwatch"
        );

        // Burst 40 top-level files + edit inside `Projects/sub/spec.md` + `Projects/readme.md`:
        // top-level leaf files fold into `shallow_root_scan = true` while BOTH `Projects` and
        // `Projects/sub` remain in `dirty_prefixes`!
        for i in 0..40 {
            fs::write(root_dir.join(format!("top_{i}.txt")), b"t").unwrap();
        }
        fs::write(root_dir.join("Projects/readme.md"), b"r").unwrap();
        fs::write(root_dir.join("Projects/sub/spec.md"), b"s").unwrap();

        let burst_trig = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("expected burst WatchTrigger")
            .unwrap();
        assert!(!burst_trig.full_root_scan);
        assert!(burst_trig.shallow_root_scan);
        assert!(burst_trig.dirty_prefixes.contains(&"Projects".to_string()));
        assert!(burst_trig
            .dirty_prefixes
            .contains(&"Projects/sub".to_string()));

        watcher.shutdown();
    }

    #[tokio::test]
    async fn test_lazy_inotify_instance_allocated_only_when_active_two_way_roots_exist() {
        let tmp = tempfile::TempDir::new().unwrap();
        let active_dir = tmp.path().join("active");
        let backup_dir = tmp.path().join("backup");
        fs::create_dir_all(&active_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();

        let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();
        let store = Arc::new(openboxsync_core::db::StateStore::open_in_app_paths(&paths).unwrap());
        let mounts = MountTable::from_mount_points(["/"]);
        let backup_root = openboxsync_core::startup::initialize_sync_root(
            &store,
            &mounts,
            "b1",
            "BackupOnly",
            SyncMode::BackupUploadOnly,
            &backup_dir,
            None,
        )
        .unwrap();
        let active_root = openboxsync_core::startup::initialize_sync_root(
            &store,
            &mounts,
            "a1",
            "Active",
            SyncMode::ActiveTwoWay,
            &active_dir,
            None,
        )
        .unwrap();

        let (tx, _rx) = mpsc::unbounded_channel();
        let mut watcher =
            ActiveFolderWatcher::start(Duration::from_millis(80), tx, Arc::clone(&store)).unwrap();
        assert!(
            !watcher.has_live_inotify_instance(),
            "startup before watching ActiveTwoWay roots must hold 0 kernel inotify instances"
        );

        // Syncing only non-inotify roots keeps 0 kernel inotify instances.
        watcher
            .sync_roots(std::slice::from_ref(&backup_root))
            .unwrap();
        assert!(!watcher.has_live_inotify_instance());

        // Adding an ActiveTwoWay root lazily opens 1 kernel inotify instance.
        watcher
            .sync_roots(&[backup_root.clone(), active_root])
            .unwrap();
        assert!(watcher.has_live_inotify_instance());

        // Removing/pausing ActiveTwoWay roots drops the kernel inotify instance back to 0.
        watcher.sync_roots(&[backup_root]).unwrap();
        assert!(!watcher.has_live_inotify_instance());

        watcher.shutdown();
    }

    #[tokio::test]
    async fn test_removing_subdir_with_boxignore_prunes_stale_ignore_cache_rules() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root_dir = tmp.path().join("BoxPruneIgnore");
        fs::create_dir_all(root_dir.join("sub/secret")).unwrap();
        fs::write(root_dir.join("sub/.boxignore"), "secret/\n").unwrap();
        fs::write(root_dir.join("sub/secret/old.txt"), b"ignored").unwrap();

        let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();
        let store = Arc::new(openboxsync_core::db::StateStore::open_in_app_paths(&paths).unwrap());
        let mounts = MountTable::from_mount_points(["/"]);
        let root = openboxsync_core::startup::initialize_sync_root(
            &store,
            &mounts,
            "0",
            "BoxPruneIgnore",
            SyncMode::ActiveTwoWay,
            &root_dir,
            None,
        )
        .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut watcher =
            ActiveFolderWatcher::start(Duration::from_millis(80), tx, Arc::clone(&store)).unwrap();
        watcher
            .sync_roots_with_exclusions(std::slice::from_ref(&root), &HashMap::new())
            .unwrap();

        // Confirm `sub/secret` starts ignored by `sub/.boxignore`.
        fs::write(root_dir.join("sub/secret/still_ignored.txt"), b"x").unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(220), rx.recv())
                .await
                .is_err(),
            "sub/secret must initially be ignored by sub/.boxignore"
        );

        // Remove `sub/` entirely -> `RefreshAfterRenameOrRemove` must prune `sub` from
        // `boxignore_cache` and rebuild `ignore_filter` from `base_ignore`.
        fs::remove_dir_all(root_dir.join("sub")).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
        // Drain any follow-up removal notifications and let dynamic watch refresh finish.
        tokio::time::sleep(Duration::from_millis(150)).await;
        while rx.try_recv().is_ok() {}

        // Recreate `sub/secret/` WITHOUT `.boxignore` and write a file inside it: the watcher
        // must now detect it rather than silently ignoring it via stale cached rules!
        fs::create_dir_all(root_dir.join("sub/secret")).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        while rx.try_recv().is_ok() {}
        fs::write(root_dir.join("sub/secret/live.txt"), b"visible").unwrap();

        let trig = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("expected watch trigger after stale subdir .boxignore was pruned")
            .unwrap();
        assert!(
            trig.full_root_scan
                || trig
                    .dirty_prefixes
                    .iter()
                    .any(|p| p == "sub" || p == "sub/secret"),
            "expected trigger covering sub/secret, got: {trig:?}"
        );

        watcher.shutdown();
    }

    /// A watched two-way folder with `Docs/Work/plan.txt`.
    struct Watched {
        tmp: TempDir,
        root: SyncRoot,
        watcher: ActiveFolderWatcher,
        triggers: mpsc::UnboundedReceiver<WatchTrigger>,
    }

    impl Watched {
        fn new() -> Self {
            let tmp = TempDir::new().unwrap();
            let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
            let mounts = MountTable::from_mount_points(["/"]);
            let dir = tmp.path().join("Box");
            fs::create_dir_all(dir.join("Docs/Work")).unwrap();
            fs::write(dir.join("Docs/Work/plan.txt"), b"plan").unwrap();
            let mode = SyncMode::ActiveTwoWay;
            let root =
                initialize_sync_root(&store, &mounts, "100", "Box", mode, &dir, None).unwrap();
            let (tx, triggers) = mpsc::unbounded_channel();
            let mut watcher =
                ActiveFolderWatcher::start(Duration::from_millis(50), tx, store).unwrap();
            watcher.sync_roots(std::slice::from_ref(&root)).unwrap();
            Self {
                tmp,
                root,
                watcher,
                triggers,
            }
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.tmp.path().join("Box").join(rel)
        }

        async fn is_noticed(&mut self, rel: &str) -> bool {
            tokio::time::sleep(Duration::from_millis(400)).await;
            while self.triggers.try_recv().is_ok() {}
            fs::write(self.path(rel), b"new").unwrap();
            tokio::time::timeout(Duration::from_secs(1), self.triggers.recv())
                .await
                .is_ok()
        }
    }

    /// `change` is finished before the program gets to look at the first part of it.
    fn at_once(watched: &Watched, change: impl FnOnce()) {
        let lock = Arc::clone(&watched.watcher.watch_ops_lock);
        let _busy = lock.lock().unwrap();
        change();
        std::thread::sleep(Duration::from_millis(100));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_a_folder_replaced_at_once_is_still_watched() {
        let mut watched = Watched::new();
        let (docs, work) = (watched.path("Docs"), watched.path("Docs/Work"));
        at_once(&watched, || {
            fs::remove_dir_all(&docs).unwrap();
            fs::create_dir_all(&work).unwrap();
        });
        assert!(
            watched.is_noticed("Docs/new.txt").await,
            "deleted, made again"
        );
        assert!(watched.is_noticed("Docs/Work/new.txt").await, "one below");

        let old = watched.path("Old");
        at_once(&watched, || {
            fs::rename(&docs, &old).unwrap();
            fs::create_dir_all(&work).unwrap();
        });
        for rel in [
            "Docs/a.txt",
            "Docs/Work/a.txt",
            "Old/a.txt",
            "Old/Work/a.txt",
        ] {
            assert!(watched.is_noticed(rel).await, "{rel} after a rename");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_a_root_that_was_away_for_a_moment_is_watched_again() {
        let mut watched = Watched::new();
        let (root, away) = (watched.path(""), watched.tmp.path().join("away"));
        fs::rename(&root, &away).unwrap();
        fs::create_dir_all(watched.path("Docs/Work")).unwrap();
        let roots = std::slice::from_ref(&watched.root);
        watched.watcher.sync_roots(roots).unwrap();
        for rel in ["a.txt", "Docs/a.txt", "Docs/Work/a.txt"] {
            assert!(watched.is_noticed(rel).await, "{rel}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_fast_same_name_folder_swap_from_outside_rebinds_nested_watches() {
        let mut watched = Watched::new();
        let (docs, work) = (watched.path("Docs"), watched.path("Docs/Work"));
        let staging = watched.tmp.path().join("staging_docs");
        fs::create_dir_all(staging.join("Work")).unwrap();
        let old_outside = watched.tmp.path().join("old_docs");

        // Swap `Docs` (including nested `Docs/Work`) with a pre-populated staging directory of
        // the exact same layout while watch processing is held back so both renames complete
        // before the watcher inspects disk.
        at_once(&watched, || {
            fs::rename(&docs, &old_outside).unwrap();
            fs::rename(&staging, &docs).unwrap();
        });

        assert!(work.is_dir());
        assert!(
            watched.is_noticed("Docs/after_swap.txt").await,
            "swapped folder must receive events after same-name replacement"
        );
        assert!(
            watched.is_noticed("Docs/Work/after_swap.txt").await,
            "nested subfolder inside swapped folder must rebind watch via (dev, ino)"
        );
    }

    #[test]
    fn test_dirs_to_watch_skips_unchanged_dirs_and_rebinds_changed_inode() {
        let mut watched = BTreeMap::new();
        watched.insert(PathBuf::from("/root"), Some((1, 100)));
        watched.insert(PathBuf::from("/root/a"), Some((1, 101)));
        watched.insert(PathBuf::from("/root/b"), Some((1, 102)));

        let mut desired = watched.clone();
        // Unchanged sync: zero rebinds, zero adds!
        let (rebind, add) = dirs_to_watch(&desired, &watched);
        assert!(rebind.is_empty());
        assert!(add.is_empty());

        // Swap `/root/a` to a new inode and add `/root/c`:
        desired.insert(PathBuf::from("/root/a"), Some((1, 999)));
        desired.insert(PathBuf::from("/root/c"), Some((1, 103)));
        let (rebind, add) = dirs_to_watch(&desired, &watched);
        #[cfg(not(windows))]
        assert_eq!(rebind, vec![PathBuf::from("/root/a")]);
        #[cfg(windows)]
        assert!(rebind.is_empty());
        assert_eq!(add, vec![PathBuf::from("/root/c")]);
    }
}
