//! Mount handle, `fusermount3` `/dev/fuse` descriptor handoff, and multi-root lifecycle manager.

use super::ops::{CoveredFolder, OnlineOnlyFs, OnlineOnlyFsInit};
use super::protocol::{
    read_one_fuse_packet, read_pod_unaligned, FuseInHeader, FUSE_INIT, FUSE_INTERRUPT,
    FUSE_READ_BUF_BYTES,
};
use super::{FuseMountError, OnlineOnlyMountConfig, DEFAULT_MAX_METADATA_ENTRIES};
use crate::notifications::Notifier;
use openboxsync_core::box_api::{BoxApiClient, BoxEvent};
use openboxsync_core::db::{StateStore, SyncMode, SyncRoot};
use openboxsync_core::hydration::HydrationCacheManager;
use openboxsync_core::ignore::{IgnoreFilter, BOXIGNORE_FILENAME};
use openboxsync_core::ipc::PathBadgeStatus;
use openboxsync_core::paths::{sanitize_host_command_env, AppPaths, RealUserHome};
use openboxsync_core::platform::FuseConnection;
use openboxsync_core::startup::{
    effective_sync_root_path, find_fusermount_binary, fuse_connections_at, probe_fuse_available,
    read_root_marker, unmount_fuse_mountpoint, RootMarker,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::Duration;
use tokio::io::{unix::AsyncFd, Interest};
use tokio::sync::{oneshot, watch, Mutex};
use tokio::task::JoinHandle;

const MAX_POOLED_FUSE_READ_BUFFERS: usize = 4;
/// How long requests that are being answered may still take when their mount goes away.
const LAST_ANSWERS_TIMEOUT: Duration = Duration::from_secs(2);
/// Daemon-wide total metadata entry budget shared across all active `OnlineOnly` FUSE mounts when
/// using the default per-mount limit so 50+ mounts stay well under steady-state RSS targets.
pub const DEFAULT_TOTAL_METADATA_ENTRIES_BUDGET: usize = 100_000;
/// Minimum per-mount metadata entries floor when sharing [`DEFAULT_TOTAL_METADATA_ENTRIES_BUDGET`].
pub const MIN_PER_MOUNT_METADATA_ENTRIES: usize = 2_000;

const MOUNT_KIND: &str = "openboxsync";

/// Computes the effective per-mount metadata cap. Custom (non-default) configs are preserved
/// verbatim, while default configs scale smoothly across many concurrent mounts (`<= 100K` total
/// cached inodes across 50 mounts instead of `50 * 50K = 2.5M`).
pub(crate) fn effective_per_mount_metadata_budget(
    configured_per_mount: usize,
    total_online_mounts: usize,
) -> usize {
    if configured_per_mount != DEFAULT_MAX_METADATA_ENTRIES || total_online_mounts <= 2 {
        return configured_per_mount;
    }
    (DEFAULT_TOTAL_METADATA_ENTRIES_BUDGET / total_online_mounts)
        .clamp(MIN_PER_MOUNT_METADATA_ENTRIES, DEFAULT_MAX_METADATA_ENTRIES)
}

fn compile_shared_global_ignore(store: &StateStore) -> Option<Arc<IgnoreFilter>> {
    store
        .load_global_ignore_config()
        .ok()
        .map(|g| Arc::new(IgnoreFilter::from_global_and_exclusion_rules(&g, &[])))
}

fn shared_fuse_read_buffer_pool() -> &'static StdMutex<Vec<Vec<u8>>> {
    static POOL: OnceLock<StdMutex<Vec<Vec<u8>>>> = OnceLock::new();
    POOL.get_or_init(|| StdMutex::new(Vec::new()))
}

fn checkout_fuse_read_buffer() -> Vec<u8> {
    let mut pool = shared_fuse_read_buffer_pool()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    pool.pop().unwrap_or_else(|| vec![0u8; FUSE_READ_BUF_BYTES])
}

fn checkin_fuse_read_buffer(buf: Vec<u8>) {
    if buf.len() != FUSE_READ_BUF_BYTES {
        return;
    }
    let mut pool = shared_fuse_read_buffer_pool()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if pool.len() < MAX_POOLED_FUSE_READ_BUFFERS {
        pool.push(buf);
    }
}

/// When somebody unmounts the folder, the kernel reports an error and nothing to read.
const NEWS_OR_END: Interest = Interest::READABLE.add(Interest::ERROR);

pub struct OnlineOnlyMountHandle {
    root_id: i64,
    mountpoint: PathBuf,
    pub(crate) fs: Arc<OnlineOnlyFs>,
    shutdown_tx: watch::Sender<bool>,
    loop_task: JoinHandle<()>,
    device: Weak<AsyncFd<fs::File>>,
    _cut_on_drop: CutOnDrop,
}

/// A notice to the kernel can wait for a folder that is locked by a program which waits for our
/// answer. Neither goes on after the last answer was given, and then this process could not end.
struct CutOnDrop(Option<FuseConnection>);

impl Drop for CutOnDrop {
    fn drop(&mut self) {
        if let Some(connection) = &self.0 {
            let _ = connection.abort();
        }
    }
}

impl OnlineOnlyMountHandle {
    /// Mounts an `OnlineOnly` root onto `effective_sync_root_path(&root)` via `fusermount3`
    /// without dynamically linking `libfuse`, awaiting `FUSE_INIT` readiness before returning.
    pub async fn mount(
        root: SyncRoot,
        app_paths: AppPaths,
        store: Arc<StateStore>,
        client: Arc<BoxApiClient>,
        hydration: Arc<HydrationCacheManager>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
    ) -> Result<Self, FuseMountError> {
        Self::mount_with_shared_ignore(
            root, app_paths, store, client, hydration, notifier, config, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn mount_with_shared_ignore(
        root: SyncRoot,
        app_paths: AppPaths,
        store: Arc<StateStore>,
        client: Arc<BoxApiClient>,
        hydration: Arc<HydrationCacheManager>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) -> Result<Self, FuseMountError> {
        if !probe_fuse_available() {
            return Err(FuseMountError::FuseUnavailable);
        }

        let mountpoint = effective_sync_root_path(&root).to_path_buf();
        fs::create_dir_all(&mountpoint)?;

        let marker = read_root_marker(&mountpoint).unwrap_or(RootMarker {
            version: 1,
            uuid: root.root_marker_uuid.clone(),
            box_folder_id: root.box_folder_id.clone(),
            created_at: root.created_at.clone(),
        });
        let root_marker_bytes = serde_json::to_vec_pretty(&marker).unwrap_or_default();
        let initial_root_boxignore = fs::read_to_string(mountpoint.join(BOXIGNORE_FILENAME)).ok();

        let covered_folder = CoveredFolder::open(&mountpoint)?;
        let mp_for_mount = mountpoint.clone();
        let app_paths_for_mount = app_paths.clone();
        let fuse_fd = tokio::task::spawn_blocking(move || {
            mount_via_fusermount(&mp_for_mount, MOUNT_KIND, &app_paths_for_mount)
        })
        .await
        .map_err(|e| FuseMountError::Io(io::Error::other(e.to_string())))??;
        let cut_on_drop = CutOnDrop(fuse_connections_at(&mountpoint).pop());
        let fuse_file = fs::File::from(fuse_fd);
        // SAFETY: `fuse_file` owns the `/dev/fuse` descriptor exclusively for the entire
        // lifetime of `AsyncFd` and is never closed before `AsyncFd` is dropped.
        let async_fd = Arc::new(
            unsafe { AsyncFd::register_with_interest(fuse_file, NEWS_OR_END) }
                .map_err(|e| FuseMountError::Io(e.into()))?,
        );

        let root_id = root.id;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let fs = OnlineOnlyFs::new(OnlineOnlyFsInit {
            root,
            store,
            client,
            hydration,
            notifier,
            config,
            root_marker_bytes,
            initial_root_boxignore,
            shared_global_ignore,
            shutdown_rx: shutdown_rx.clone(),
        });
        fs.set_fuse_fd(Arc::clone(&async_fd));
        let device = Arc::downgrade(&async_fd);
        let (init_tx, init_rx) = oneshot::channel::<()>();

        let fs_for_loop = Arc::clone(&fs);
        let fd_for_loop = Arc::clone(&async_fd);
        let loop_task = tokio::spawn(async move {
            struct ClearFuseFdGuard(Arc<OnlineOnlyFs>);
            impl Drop for ClearFuseFdGuard {
                fn drop(&mut self) {
                    self.0.clear_fuse_fd();
                }
            }
            let _clear_fd_guard = ClearFuseFdGuard(Arc::clone(&fs_for_loop));
            let mut init_tx_opt = Some(init_tx);

            loop {
                tokio::select! {
                    _ = crate::wait_for_shutdown(&mut shutdown_rx) => break,
                    ready = fd_for_loop.ready(NEWS_OR_END) => {
                        let Ok(mut guard) = ready else {
                            break;
                        };
                        let raw_fd = guard.get_inner().as_raw_fd();
                        let mut read_buf = checkout_fuse_read_buffer();
                        let io_res = guard.try_io(|_| read_one_fuse_packet(raw_fd, &mut read_buf));
                        checkin_fuse_read_buffer(read_buf);
                        match io_res {
                            Ok(Ok(Some(packet))) => {
                                let header_opt = (packet.len() >= size_of::<FuseInHeader>())
                                    .then(|| unsafe {
                                        read_pod_unaligned::<FuseInHeader>(&packet, 0)
                                    });
                                if header_opt.is_some_and(|h| h.opcode == FUSE_INIT) {
                                    fs_for_loop.dispatch_packet(raw_fd, packet).await;
                                    if let Some(tx) = init_tx_opt.take() {
                                        let _ = tx.send(());
                                    }
                                    // Asynchronously warm root directory listing right after FUSE_INIT.
                                    fs_for_loop.spawn_warm_root_prefetch();
                                } else if header_opt.is_some_and(|h| h.opcode == FUSE_INTERRUPT) {
                                    // Handle `FUSE_INTERRUPT` synchronously on the `/dev/fuse`
                                    // reader loop so FIFO ordering against pre-registered
                                    // interruptible requests is never reordered across tasks.
                                    fs_for_loop.handle_interrupt_packet(&packet);
                                } else {
                                    let cancel_guard = header_opt
                                        .filter(|h| OnlineOnlyFs::is_interruptible_opcode(h.opcode))
                                        .map(|h| fs_for_loop.pre_register_request_cancel(h.unique));
                                    let fs_task = Arc::clone(&fs_for_loop);
                                    let fd_keepalive = Arc::clone(&fd_for_loop);
                                    tokio::spawn(async move {
                                        let _cancel_guard = cancel_guard;
                                        // `dispatch_packet` guards every reply-expecting request
                                        // with `FuseReplyGuard` + `CatchUnwindFuture`, while
                                        // `fd_keepalive` keeps `/dev/fuse` open until it finishes.
                                        let fd = fd_keepalive.get_ref().as_raw_fd();
                                        fs_task.dispatch_packet(fd, packet).await;
                                    });
                                }
                            }
                            Ok(Ok(None)) => {
                                break;
                            }
                            Ok(Err(err)) => {
                                tracing::warn!(error = %err, "FUSE device read error; stopping mount loop");
                                break;
                            }
                            Err(_would_block) => {}
                        }
                    }
                }
            }
        });

        let _ = tokio::time::timeout(Duration::from_secs(5), init_rx).await;

        tracing::info!(
            root_id,
            mountpoint = %mountpoint.display(),
            "mounted pure-Rust OnlineOnly FUSE filesystem"
        );
        covered_folder.spawn_rescue(&fs);
        fs.spawn_withdrawn_uploads_check();

        Ok(Self {
            root_id,
            mountpoint,
            fs,
            shutdown_tx,
            loop_task,
            device,
            _cut_on_drop: cut_on_drop,
        })
    }

    pub fn root_id(&self) -> i64 {
        self.root_id
    }

    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    pub async fn apply_box_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        self.fs.apply_box_events(events, full_invalidation).await;
    }

    pub async fn invalidate_all_metadata(&self) {
        self.fs.apply_box_events(&[], true).await;
    }

    pub fn refresh_overlay(&self) {
        self.fs.refresh_overlay();
    }

    pub async fn invalidate_for_ignore_change(&self) {
        self.invalidate_for_ignore_change_with_shared(None).await;
    }

    pub(crate) async fn invalidate_for_ignore_change_with_shared(
        &self,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) {
        self.fs
            .invalidate_for_ignore_change_and_notify_with_shared(shared_global_ignore)
            .await;
    }

    pub async fn update_max_metadata_entries(&self, max_entries: usize) {
        self.fs.update_max_metadata_entries(max_entries).await;
    }

    pub async fn cancel_hydration(&self, box_file_id: &str) -> bool {
        self.fs.cancel_hydration(box_file_id).await
    }

    pub async fn cached_inode_count(&self) -> usize {
        self.fs.meta.lock().await.inodes.len()
    }

    pub async fn query_rel_path_badge(
        &self,
        rel_path: &str,
    ) -> Result<(PathBadgeStatus, bool, bool, Option<String>), i32> {
        let (ino, _pin) = self.fs.resolve_ino_for_rel_path(rel_path).await?;
        self.fs.compute_inode_badge_info(ino).await
    }

    pub async fn query_rel_path_badges(
        &self,
        rel_paths: &[&str],
    ) -> Vec<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>> {
        self.fs.query_rel_path_badges(rel_paths).await
    }

    pub async fn set_rel_path_pinned(
        &self,
        rel_path: &str,
        pinned: bool,
    ) -> Result<(PathBadgeStatus, bool, bool), i32> {
        let (ino, _pin) = self.fs.resolve_ino_for_rel_path(rel_path).await?;
        self.fs.set_inode_pinned(ino, pinned).await
    }

    fn has_ended(&self) -> bool {
        self.loop_task.is_finished()
    }

    /// Cleanly unmounts this `OnlineOnly` mount via `fusermount3 -uz` and waits for the
    /// `/dev/fuse` loop task to exit (preventing any orphaned `ENOTCONN` mountpoint).
    pub async fn unmount(self) -> io::Result<()> {
        let Self {
            fs,
            shutdown_tx,
            mountpoint,
            loop_task,
            device,
            _cut_on_drop,
            ..
        } = self;
        fs.clear_fuse_fd();
        let _ = shutdown_tx.send(true);
        {
            let inflight = fs
                .in_flight_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for tx in inflight.values() {
                tx.send_replace(true);
            }
        }
        fs.hydration_progress.cancel_all();
        let mp = mountpoint.clone();
        let unmount_res = tokio::task::spawn_blocking(move || unmount_fuse_mountpoint(&mp))
            .await
            .unwrap_or_else(|e| Err(io::Error::other(e.to_string())));
        let _ = tokio::time::timeout(Duration::from_secs(5), loop_task).await;
        // Abort the kernel FUSE connection immediately after the mount loop stops so any
        // kernel-blocked invalidation notice or handler releases `device` promptly instead of
        // waiting the full `LAST_ANSWERS_TIMEOUT` before `_cut_on_drop` drops at return.
        let _ = tokio::task::spawn_blocking(move || drop(_cut_on_drop)).await;
        let flushes = {
            let mut guard = fs
                .background_flushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in flushes {
            handle.abort();
            let _ = tokio::time::timeout(Duration::from_secs(1), handle).await;
        }
        // Whoever still answers a request or sends a notice holds the device open.
        let deadline = tokio::time::Instant::now() + LAST_ANSWERS_TIMEOUT;
        while device.strong_count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Drain remaining open handles whose kernel `FUSE_RELEASE` will never arrive after
        // unmount so `CloudReaderGuard` releases `open_cloud_readers` counts cleanly.
        fs.drain_open_handles_on_unmount().await;
        unmount_res
    }
}

/// Manages active `OnlineOnly` FUSE mounts across all configured sync roots in the daemon.
pub struct OnlineOnlyMountManager {
    app_paths: AppPaths,
    store: Arc<StateStore>,
    notifier: Arc<dyn Notifier>,
    config: OnlineOnlyMountConfig,
    lifecycle_lock: Mutex<()>,
    shutting_down: AtomicBool,
    initial_mounts_ready: AtomicBool,
    mounts: Mutex<HashMap<i64, OnlineOnlyMountHandle>>,
}

impl OnlineOnlyMountManager {
    pub fn new(
        app_paths: AppPaths,
        store: Arc<StateStore>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
    ) -> Self {
        Self {
            app_paths,
            store,
            notifier,
            config,
            lifecycle_lock: Mutex::new(()),
            shutting_down: AtomicBool::new(false),
            initial_mounts_ready: AtomicBool::new(false),
            mounts: Mutex::new(HashMap::new()),
        }
    }

    pub fn mark_initial_mounts_ready(&self) {
        self.initial_mounts_ready.store(true, Ordering::SeqCst);
    }

    pub fn is_initial_mounts_ready(&self) -> bool {
        self.initial_mounts_ready.load(Ordering::SeqCst)
    }

    pub async fn mounted_root_ids(&self) -> Vec<i64> {
        let guard = self.mounts.lock().await;
        let mut ids: Vec<i64> = guard.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Whether a folder was unmounted by someone else, such as with "Eject" in the file manager.
    pub async fn has_ended_mounts(&self) -> bool {
        self.mounts.lock().await.values().any(|h| h.has_ended())
    }

    pub async fn is_mounted(&self, root_id: i64) -> bool {
        self.mounts.lock().await.contains_key(&root_id)
    }

    pub async fn cached_inode_count(&self, root_id: i64) -> Option<usize> {
        let fs = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        }?;
        let count = fs.meta.lock().await.inodes.len();
        Some(count)
    }

    /// Reconciles active FUSE mounts against `roots`: unmounts removed/disabled/mode-switched/moved
    /// roots first, then mounts enabled `OnlineOnly` roots when `allow_mounts` is `true`.
    pub async fn sync_mounts(
        &self,
        roots: &[SyncRoot],
        allow_mounts: bool,
        client_and_hydration: Option<(Arc<BoxApiClient>, Arc<HydrationCacheManager>)>,
    ) -> Result<(), FuseMountError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        if self.shutting_down.load(Ordering::SeqCst) {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        }

        let desired: HashMap<i64, SyncRoot> = if allow_mounts && client_and_hydration.is_some() {
            roots
                .iter()
                .filter(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
                .map(|r| (r.id, r.clone()))
                .collect()
        } else {
            HashMap::new()
        };

        let to_unmount: Vec<OnlineOnlyMountHandle> = {
            let mut guard = self.mounts.lock().await;
            let stale_ids: Vec<i64> = guard
                .iter()
                .filter(|(rid, handle)| match desired.get(rid) {
                    None => true,
                    Some(want) => {
                        handle.has_ended() || effective_sync_root_path(want) != handle.mountpoint()
                    }
                })
                .map(|(&rid, _)| rid)
                .collect();
            stale_ids
                .into_iter()
                .filter_map(|rid| guard.remove(&rid))
                .collect()
        };

        unmount_handles_parallel_deepest_first(to_unmount).await;

        let Some((client, hydration)) = client_and_hydration else {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        };
        if !allow_mounts || desired.is_empty() {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        };
        if !probe_fuse_available() {
            tracing::warn!("skipping OnlineOnly mount: /dev/fuse or fusermount3 unavailable");
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        }

        let total_desired_mounts = desired.len();
        let per_mount_meta_budget = effective_per_mount_metadata_budget(
            self.config.max_metadata_entries,
            total_desired_mounts,
        );

        let (already_mounted, existing_fs_list): (HashSet<i64>, Vec<Arc<OnlineOnlyFs>>) = {
            let guard = self.mounts.lock().await;
            (
                guard.keys().copied().collect(),
                guard.values().map(|h| Arc::clone(&h.fs)).collect(),
            )
        };
        for fs in existing_fs_list {
            fs.update_max_metadata_entries(per_mount_meta_budget).await;
        }
        let mut by_depth: std::collections::BTreeMap<usize, Vec<(i64, SyncRoot)>> =
            std::collections::BTreeMap::new();
        for (rid, root) in desired {
            if already_mounted.contains(&rid) {
                continue;
            }
            let depth = effective_sync_root_path(&root).components().count();
            by_depth.entry(depth).or_default().push((rid, root));
        }

        let shared_global_ignore = if by_depth.is_empty() {
            None
        } else {
            let store_c = Arc::clone(&self.store);
            tokio::task::spawn_blocking(move || compile_shared_global_ignore(&store_c))
                .await
                .unwrap_or(None)
        };

        let mut first_err: Option<FuseMountError> = None;
        let mut failed_mountpoints: Vec<PathBuf> = Vec::new();

        for (_depth, mut tier) in by_depth {
            tier.sort_by_key(|(rid, _)| *rid);
            let sem = Arc::new(tokio::sync::Semaphore::new(8));
            let mut join_set = tokio::task::JoinSet::new();
            for (rid, root) in tier {
                let mp = effective_sync_root_path(&root).to_path_buf();
                if failed_mountpoints
                    .iter()
                    .any(|failed_p| mp.starts_with(failed_p))
                {
                    continue;
                }
                let app_paths = self.app_paths.clone();
                let store = Arc::clone(&self.store);
                let client = Arc::clone(&client);
                let hydration = Arc::clone(&hydration);
                let notifier = Arc::clone(&self.notifier);
                let mut config = self.config.clone();
                config.max_metadata_entries = per_mount_meta_budget;
                let shared_ig = shared_global_ignore.clone();
                let sem_c = Arc::clone(&sem);
                join_set.spawn(async move {
                    let _permit = sem_c.acquire_owned().await;
                    let res = OnlineOnlyMountHandle::mount_with_shared_ignore(
                        root, app_paths, store, client, hydration, notifier, config, shared_ig,
                    )
                    .await;
                    (rid, mp, res)
                });
            }

            let mut mounted_batch = Vec::new();
            while let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok((rid, _mp, Ok(handle))) => mounted_batch.push((rid, handle)),
                    Ok((rid, mp, Err(err))) => {
                        tracing::warn!(
                            root_id = rid,
                            mountpoint = %mp.display(),
                            error = %err,
                            "OnlineOnly mount failed for single root; continuing remaining mounts"
                        );
                        failed_mountpoints.push(mp);
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                    Err(join_err) => {
                        if first_err.is_none() {
                            first_err =
                                Some(FuseMountError::Io(io::Error::other(join_err.to_string())));
                        }
                    }
                }
            }
            if !mounted_batch.is_empty() {
                if self.shutting_down.load(Ordering::SeqCst) {
                    let handles: Vec<OnlineOnlyMountHandle> =
                        mounted_batch.into_iter().map(|(_, h)| h).collect();
                    unmount_handles_parallel_deepest_first(handles).await;
                    self.initial_mounts_ready.store(true, Ordering::SeqCst);
                    return Ok(());
                }
                let mut guard = self.mounts.lock().await;
                for (rid, handle) in mounted_batch {
                    guard.insert(rid, handle);
                }
            }
        }

        self.initial_mounts_ready.store(true, Ordering::SeqCst);
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    pub async fn unmount_root(&self, root_id: i64) -> io::Result<bool> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let removed = self.mounts.lock().await.remove(&root_id);
        if let Some(h) = removed {
            h.unmount().await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Temporarily unmounts all active `OnlineOnly` mounts (e.g. during removable-drive disconnect,
    /// recovery pause, or auth sign-out) **without** latching `shutting_down`, so subsequent
    /// `sync_mounts` calls remount cleanly once the drive or session recovers.
    pub async fn unmount_all_temporary(&self) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let all: Vec<OnlineOnlyMountHandle> = {
            let mut guard = self.mounts.lock().await;
            guard.drain().map(|(_, h)| h).collect()
        };
        unmount_handles_parallel_deepest_first(all).await;
    }

    /// Final daemon-shutdown unmount: permanently latches `shutting_down = true` and detaches all mounts.
    pub async fn unmount_all(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _lifecycle = self.lifecycle_lock.lock().await;
        let all: Vec<OnlineOnlyMountHandle> = {
            let mut guard = self.mounts.lock().await;
            guard.drain().map(|(_, h)| h).collect()
        };
        unmount_handles_parallel_deepest_first(all).await;
    }

    pub async fn invalidate_root(&self, root_id: i64) {
        let fs_opt = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        };
        if let Some(fs) = fs_opt {
            fs.apply_box_events(&[], true).await;
        }
    }

    pub async fn refresh_all_overlays(&self) {
        let fs_list: Vec<Arc<OnlineOnlyFs>> = {
            let guard = self.mounts.lock().await;
            guard.values().map(|h| Arc::clone(&h.fs)).collect()
        };
        if fs_list.is_empty() {
            return;
        }
        let _ = tokio::task::spawn_blocking(move || {
            for fs in fs_list {
                fs.refresh_overlay();
            }
        })
        .await;
    }

    pub async fn invalidate_for_ignore_change(&self, target_root_id: Option<i64>) {
        let store_c = Arc::clone(&self.store);
        let shared_global_ignore =
            tokio::task::spawn_blocking(move || compile_shared_global_ignore(&store_c))
                .await
                .unwrap_or(None);
        let targets: Vec<Arc<OnlineOnlyFs>> = {
            let guard = self.mounts.lock().await;
            guard
                .iter()
                .filter(|(&rid, _)| target_root_id.is_none_or(|tid| tid == rid))
                .map(|(_, h)| Arc::clone(&h.fs))
                .collect()
        };
        for fs in targets {
            fs.invalidate_for_ignore_change_and_notify_with_shared(shared_global_ignore.clone())
                .await;
        }
    }

    pub async fn apply_remote_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        let fs_list: Vec<Arc<OnlineOnlyFs>> = {
            let guard = self.mounts.lock().await;
            guard.values().map(|h| Arc::clone(&h.fs)).collect()
        };
        if fs_list.is_empty() {
            return;
        }
        // Invalidate the shared HydrationCacheManager ONCE per unique updated file ID instead of
        // repeating `N_mounts * N_events` block-pool lock acquisitions across every mount.
        if !full_invalidation && !events.is_empty() {
            let mut seen_hydration_addrs: Vec<usize> = Vec::with_capacity(1);
            let mut unique_files: Option<HashMap<&str, Option<&str>>> = None;
            for fs in &fs_list {
                let addr = Arc::as_ptr(&fs.hydration) as usize;
                if seen_hydration_addrs.contains(&addr) {
                    continue;
                }
                seen_hydration_addrs.push(addr);
                if fs.hydration.has_cached_clean_blocks() {
                    let files = unique_files.get_or_insert_with(|| {
                        let mut map = HashMap::new();
                        for ev in events {
                            if let Some(ref src) = ev.source {
                                if src.item_type == "file" && !src.id.is_empty() {
                                    map.insert(src.id.as_str(), src.etag.as_deref());
                                }
                            }
                        }
                        map
                    });
                    for (&file_id, &new_etag) in files.iter() {
                        fs.hydration
                            .invalidate_file_blocks_except_etag(file_id, new_etag);
                    }
                }
            }
        }
        for fs in fs_list {
            fs.apply_box_events_inner(events, full_invalidation, false)
                .await;
        }
    }

    pub async fn cancel_hydration(&self, root_id: i64, box_file_id: &str) -> bool {
        let fs_opt = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        };
        if let Some(fs) = fs_opt {
            fs.cancel_hydration(box_file_id).await
        } else {
            false
        }
    }

    pub async fn query_rel_path_badge(
        &self,
        root_id: i64,
        rel_path: &str,
    ) -> Option<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>> {
        let fs = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        }?;
        let res = match fs.resolve_ino_for_rel_path(rel_path).await {
            Ok((ino, _pin)) => fs.compute_inode_badge_info(ino).await,
            Err(errno) => Err(errno),
        };
        Some(res)
    }

    pub async fn query_rel_path_badges(
        &self,
        root_id: i64,
        rel_paths: &[&str],
    ) -> Option<Vec<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>>> {
        let fs = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        }?;
        Some(fs.query_rel_path_badges(rel_paths).await)
    }

    pub async fn set_rel_path_pinned(
        &self,
        root_id: i64,
        rel_path: &str,
        pinned: bool,
    ) -> Option<Result<(PathBadgeStatus, bool, bool), i32>> {
        let fs = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        }?;
        let res = match fs.resolve_ino_for_rel_path(rel_path).await {
            Ok((ino, _pin)) => fs.set_inode_pinned(ino, pinned).await,
            Err(errno) => Err(errno),
        };
        Some(res)
    }

    pub async fn resolve_rel_path_box_item(
        &self,
        root_id: i64,
        rel_path: &str,
    ) -> Option<Result<openboxsync_core::virtual_fs::ResolvedVirtualBoxItem, i32>> {
        let fs = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        }?;
        Some(fs.resolve_box_item_for_rel_path(rel_path).await)
    }

    pub async fn flush_dirty_rel_path(&self, root_id: i64, rel_path: &str) -> Option<bool> {
        let fs = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        }?;
        Some(fs.flush_and_sync_inode_metadata(rel_path).await)
    }
}

async fn unmount_handles_parallel_deepest_first(handles: Vec<OnlineOnlyMountHandle>) {
    if handles.is_empty() {
        return;
    }
    let mut by_depth: std::collections::BTreeMap<usize, Vec<OnlineOnlyMountHandle>> =
        std::collections::BTreeMap::new();
    for h in handles {
        let depth = h.mountpoint().components().count();
        by_depth.entry(depth).or_default().push(h);
    }
    for (_depth, tier) in by_depth.into_iter().rev() {
        let mut join_set = tokio::task::JoinSet::new();
        for h in tier {
            join_set.spawn(async move {
                let _ = h.unmount().await;
            });
        }
        while join_set.join_next().await.is_some() {}
    }
}

/// `kind` is the name of the file system in the system's list of mounts.
pub(super) fn mount_via_fusermount(
    mountpoint: &Path,
    kind: &str,
    app_paths: &AppPaths,
) -> Result<OwnedFd, FuseMountError> {
    let (fusermount_bin, is_fuse3) =
        find_fusermount_binary().ok_or(FuseMountError::FuseUnavailable)?;
    let real_home = RealUserHome::resolve()?;

    let mut sv = [-1i32; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(FuseMountError::Io(io::Error::last_os_error()));
    }
    let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    let rcv_timeout = libc::timeval {
        tv_sec: 15,
        tv_usec: 0,
    };
    let _ = unsafe {
        libc::setsockopt(
            parent_sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&rcv_timeout as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };

    let child_raw_fd = child_sock.as_raw_fd();
    let nonempty = if is_fuse3 { "" } else { ",nonempty" };
    let mount_opts = format!("rw,nosuid,nodev{nonempty},fsname={kind},subtype={kind}");

    let mut cmd = std::process::Command::new(&fusermount_bin);
    sanitize_host_command_env(&mut cmd, &real_home, Some(app_paths.root()));
    cmd.env("_FUSE_COMMFD", child_raw_fd.to_string())
        .arg("-o")
        .arg(mount_opts)
        .arg(mountpoint)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(child_raw_fd, libc::F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| FuseMountError::MountFailed {
        mountpoint: mountpoint.display().to_string(),
        reason: format!("failed spawning {}: {e}", fusermount_bin.display()),
    })?;
    drop(child_sock);

    let recv_res = recv_fd_from_socket(parent_sock.as_raw_fd());
    if matches!(
        &recv_res,
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
    ) {
        let _ = child.kill();
    }
    let output = child
        .wait_with_output()
        .map_err(|e| FuseMountError::MountFailed {
            mountpoint: mountpoint.display().to_string(),
            reason: e.to_string(),
        })?;

    match recv_res {
        Ok(fuse_fd) if output.status.success() => {
            unsafe {
                libc::fcntl(fuse_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                let cur_fl = libc::fcntl(fuse_fd.as_raw_fd(), libc::F_GETFL);
                if cur_fl >= 0 {
                    libc::fcntl(
                        fuse_fd.as_raw_fd(),
                        libc::F_SETFL,
                        cur_fl | libc::O_NONBLOCK,
                    );
                }
            }
            Ok(fuse_fd)
        }
        Ok(_fd) => {
            let _ = unmount_fuse_mountpoint(mountpoint);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(FuseMountError::MountFailed {
                mountpoint: mountpoint.display().to_string(),
                reason: format!("fusermount exited with {}: {stderr}", output.status),
            })
        }
        Err(recv_err) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if stderr.is_empty() {
                recv_err.to_string()
            } else {
                format!("{stderr} ({recv_err})")
            };
            Err(FuseMountError::MountFailed {
                mountpoint: mountpoint.display().to_string(),
                reason: detail,
            })
        }
    }
}

fn recv_fd_from_socket(sock_fd: RawFd) -> io::Result<OwnedFd> {
    let mut data_buf = [0u8; 16];
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr().cast(),
        iov_len: data_buf.len(),
    };

    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = vec![0usize; cmsg_space.div_ceil(size_of::<usize>())];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    loop {
        let rc = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fusermount closed control socket without sending /dev/fuse descriptor",
            ));
        }
        break;
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::other(
            "control message truncated on _FUSE_COMMFD",
        ));
    }
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(io::Error::other("missing SCM_RIGHTS control header"));
    }
    let hdr = unsafe { *cmsg };
    let min_cmsg_len = unsafe { libc::CMSG_LEN(size_of::<RawFd>() as u32) } as usize;
    if hdr.cmsg_level != libc::SOL_SOCKET
        || hdr.cmsg_type != libc::SCM_RIGHTS
        || (hdr.cmsg_len as usize) < min_cmsg_len
    {
        return Err(io::Error::other(
            "unexpected or truncated control message on _FUSE_COMMFD",
        ));
    }

    let fd_ptr = unsafe { libc::CMSG_DATA(cmsg) }.cast::<RawFd>();
    let raw_fd = unsafe { std::ptr::read_unaligned(fd_ptr) };
    if raw_fd < 0 {
        return Err(io::Error::other("invalid negative /dev/fuse descriptor"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

#[cfg(test)]
mod tests {
    use super::super::protocol::{write_fuse_notify_inval_entry, FUSE_ROOT_ID};
    use super::super::test_support::OnlineFolderParts;
    use super::*;
    use crate::notifications::NoopNotifier;
    use openboxsync_core::startup::require_or_probe_fuse_for_tests;

    /// A request that comes in after the last one was read gets no answer. The folder it locks may
    /// be the one that a notice waits for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_unmount_frees_an_unanswered_request_and_the_notice_that_waits_for_it() {
        if !require_or_probe_fuse_for_tests() {
            return;
        }
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("Online");
        let box_is_away = "http://127.0.0.1:9";
        let parts = OnlineFolderParts::new(tmp.path(), box_is_away);
        let handle = OnlineOnlyMountHandle::mount(
            parts.root,
            parts.paths,
            parts.store,
            parts.client,
            parts.hydration,
            Arc::new(NoopNotifier),
            OnlineOnlyMountConfig::default(),
        )
        .await
        .unwrap();

        let device = handle.device.upgrade().unwrap();
        handle.shutdown_tx.send(true).unwrap();
        while !handle.loop_task.is_finished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let request = std::thread::spawn(move || fs::create_dir(dir.join("new")));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let notice = std::thread::spawn(move || {
            write_fuse_notify_inval_entry(device.get_ref().as_raw_fd(), FUSE_ROOT_ID, "news");
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!request.is_finished() && !notice.is_finished());

        handle.unmount().await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !request.is_finished() || !notice.is_finished() {
            assert!(std::time::Instant::now() < deadline, "still waiting");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(request.join().unwrap().is_err());
    }

    #[tokio::test]
    async fn test_drain_and_drop_release_open_cloud_readers_without_fuse_release() {
        use super::super::test_support::{mock_box, unmounted_folder};

        let (server, on_box) = mock_box().await;
        on_box
            .lock()
            .unwrap()
            .seed_file("1", "data.bin", b"cached-cloud-content".to_vec());
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let hydration = Arc::clone(&parts.hydration);
        let (folder, running) = unmounted_folder(parts);

        let ino = folder
            .op_lookup(FUSE_ROOT_ID, "data.bin")
            .await
            .unwrap()
            .nodeid;

        // 1. Open read-only and read to populate the clean block pool; never call `op_release`.
        let fh = folder
            .op_open(ino, libc::O_RDONLY as u32, 0)
            .await
            .unwrap()
            .fh;
        let (_keep, cancel) = watch::channel(false);
        assert_eq!(
            folder.op_read(fh, 0, 64, 0, cancel).await.unwrap(),
            b"cached-cloud-content"
        );
        assert!(hydration.clean_pool_bytes() > 0);
        // While open, clean cache eviction must protect the open cloud reader's blocks.
        hydration.empty_clean_cache().await.unwrap();
        assert!(
            hydration.clean_pool_bytes() > 0,
            "open_cloud_readers must pin clean blocks while handle is open"
        );

        // Draining handles on unmount releases `CloudReaderGuard`, allowing clean cache to hit 0.
        folder.drain_open_handles_on_unmount().await;
        hydration.empty_clean_cache().await.unwrap();
        assert_eq!(
            hydration.clean_pool_bytes(),
            0,
            "drain_open_handles_on_unmount must release open_cloud_readers"
        );

        // 2. Open `LazyReadWriteCloud` (`O_RDWR` without `O_TRUNC`), hydrate, then drop `folder`
        //    directly without calling `op_release` or `drain`: Drop must still release reader count.
        let fh2 = folder
            .op_open(ino, libc::O_RDWR as u32, 0)
            .await
            .unwrap()
            .fh;
        let (_keep2, cancel2) = watch::channel(false);
        assert_eq!(
            folder.op_read(fh2, 0, 64, 0, cancel2).await.unwrap(),
            b"cached-cloud-content"
        );
        assert!(hydration.clean_pool_bytes() > 0);
        hydration.empty_clean_cache().await.unwrap();
        assert!(hydration.clean_pool_bytes() > 0);

        drop((folder, running));
        hydration.empty_clean_cache().await.unwrap();
        assert_eq!(
            hydration.clean_pool_bytes(),
            0,
            "dropping OnlineOnlyFs must release remaining CloudReaderGuard counts"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_live_unmount_with_open_cloud_file_releases_open_cloud_readers() {
        use super::super::test_support::mock_box;
        if !require_or_probe_fuse_for_tests() {
            return;
        }
        let (server, on_box) = mock_box().await;
        on_box
            .lock()
            .unwrap()
            .seed_file("1", "held.bin", b"held-open-across-unmount".to_vec());

        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("Online");
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let hydration = Arc::clone(&parts.hydration);
        let handle = OnlineOnlyMountHandle::mount(
            parts.root,
            parts.paths,
            parts.store,
            parts.client,
            parts.hydration,
            Arc::new(NoopNotifier),
            OnlineOnlyMountConfig::default(),
        )
        .await
        .unwrap();

        let file_path = dir.join("held.bin");
        let open_fd = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut f = fs::File::open(&file_path).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"held-open-across-unmount");
            f
        })
        .await
        .unwrap();

        assert!(hydration.clean_pool_bytes() > 0);
        hydration.empty_clean_cache().await.unwrap();
        assert!(hydration.clean_pool_bytes() > 0);

        // Unmount while `open_fd` is STILL held open so Linux does not send FUSE_RELEASE first.
        handle.unmount().await.unwrap();
        hydration.empty_clean_cache().await.unwrap();
        assert_eq!(
            hydration.clean_pool_bytes(),
            0,
            "unmount must drain open handles and release open_cloud_readers"
        );
        drop(open_fd);
    }
}
