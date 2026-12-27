//! `OPEN`, `READ`, on-demand cloud hydration streaming, and hydration progress notices.

use super::super::protocol::{
    hydration_err_to_errno, io_err_to_errno, FuseOpenOut, VIRTUAL_NOINDEX_INO,
    VIRTUAL_ROOT_MARKER_INO,
};
use super::{
    wait_for_watch_true, CloudReaderGuard, OnlineOnlyFs, OpenFileHandle, EVICTED_NODE_ERRNO,
    HYDRATION_NOTIFY_PER_FILE_COOLDOWN, HYDRATION_TRANSIENT_TIMEOUT_MS,
};
use crate::notifications::{NotificationSpec, NotificationUrgency};
use openboxsync_core::hydration::RemoteFileSpec;
use openboxsync_core::virtual_fs::{HydrationNoticeEvent, InodeRecord, NodeBacking};
use std::fs::{self, OpenOptions};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use tokio::sync::{watch, Mutex};

impl OnlineOnlyFs {
    pub(in crate::fuse_mount) async fn op_open(
        &self,
        ino: u64,
        flags: u32,
        caller_pid: u32,
    ) -> Result<FuseOpenOut, i32> {
        let acc = flags & (libc::O_ACCMODE as u32);
        let is_write = acc == (libc::O_WRONLY as u32)
            || acc == (libc::O_RDWR as u32)
            || (flags & (libc::O_TRUNC as u32)) != 0;
        let truncate = (flags & (libc::O_TRUNC as u32)) != 0;

        if ino == VIRTUAL_NOINDEX_INO {
            if is_write {
                return Err(libc::EACCES);
            }
            let fh = self.alloc_fh();
            self.file_handles.lock().await.insert(
                fh,
                OpenFileHandle::ReadOnlyVirtual {
                    data: Arc::new(Vec::new()),
                },
            );
            return Ok(FuseOpenOut {
                fh,
                open_flags: 0,
                backing_id: 0,
            });
        }
        if ino == VIRTUAL_ROOT_MARKER_INO {
            if is_write {
                return Err(libc::EACCES);
            }
            let fh = self.alloc_fh();
            self.file_handles.lock().await.insert(
                fh,
                OpenFileHandle::ReadOnlyVirtual {
                    data: Arc::clone(&self.root_marker_bytes),
                },
            );
            return Ok(FuseOpenOut {
                fh,
                open_flags: 0,
                backing_id: 0,
            });
        }

        let _pin = self.pins.pin_node(ino);
        self.settle_size_news(ino).await;
        let rec = {
            let mut meta = self.meta.lock().await;
            let r = meta.get_mut(ino).cloned().ok_or(EVICTED_NODE_ERRNO)?;
            if r.is_dir() {
                return Err(libc::EISDIR);
            }
            r
        };

        let open_handle = match &rec.backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => {
                let scr_path = scratch_path.clone();
                let f = tokio::task::spawn_blocking(move || {
                    let mut opts = OpenOptions::new();
                    opts.read(true).write(is_write);
                    if truncate && is_write {
                        opts.truncate(true);
                    }
                    opts.open(&scr_path)
                })
                .await
                .map_err(|_| libc::EIO)?
                .map_err(io_err_to_errno)?;
                OpenFileHandle::LocalScratch {
                    ino,
                    file: Arc::new(StdMutex::new(f)),
                    writable: is_write,
                    flushed: Arc::new(AtomicBool::new(!is_write)),
                }
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                if is_write {
                    self.cancel_pending_new_flush(&rec.rel_path);
                    let (w, is_new) = self.open_local_copy(rec.clone(), truncate).await?;
                    OpenFileHandle::WritableStaging {
                        ino,
                        writer: Arc::new(Mutex::new(Some(w))),
                        is_new_unlinked_box_id: is_new,
                    }
                } else {
                    let overlay_dirty = self.overlay.get_dirty_by_rel(&rec.rel_path);
                    let store = Arc::clone(&self.store);
                    let root_id = self.root.id;
                    let rel_lookup = rec.rel_path.clone();
                    let staging_file = tokio::task::spawn_blocking(move || {
                        overlay_dirty
                            .or_else(|| {
                                store
                                    .get_dirty_staging_by_rel_path(root_id, &rel_lookup)
                                    .ok()
                                    .flatten()
                            })
                            .and_then(|d| fs::File::open(&d.staging_path).ok())
                            .map(|f| Arc::new(StdMutex::new(f)))
                    })
                    .await
                    .ok()
                    .flatten();
                    OpenFileHandle::ReadOnlyLocalDirty {
                        ino,
                        rel_path: Arc::new(StdRwLock::new(rec.rel_path.clone())),
                        staging_file,
                    }
                }
            }
            NodeBacking::RemoteFile { .. } => {
                let spec = rec.remote_file_spec(self.root.id).ok_or(libc::ENOENT)?;
                let (dirty_opt, pin_opt) = self
                    .overlay
                    .get_file_overlay(&spec.box_file_id, &spec.rel_path);
                let already_dirty = dirty_opt.is_some();
                if is_write && (truncate || already_dirty) {
                    let w = self
                        .hydration
                        .open_writable_existing(&spec, truncate)
                        .await
                        .map_err(hydration_err_to_errno)?;
                    self.refresh_overlay_async().await;
                    OpenFileHandle::WritableStaging {
                        ino,
                        writer: Arc::new(Mutex::new(Some(w))),
                        is_new_unlinked_box_id: false,
                    }
                } else {
                    let is_pinned = pin_opt.is_some()
                        || self
                            .overlay
                            .is_item_pinned(Some(&spec.box_file_id), &spec.rel_path);
                    let skip_proc_caller_check = self.config.caller_comm_resolver.is_none()
                        && (already_dirty
                            || is_pinned
                            || spec.size <= self.hydration.thumbnailer_guard_bytes_fast());
                    if !skip_proc_caller_check {
                        let caller_comm = self.resolve_caller_comm(caller_pid);
                        self.hydration
                            .check_caller_hydration_allowed(
                                caller_comm.as_deref(),
                                self.root.id,
                                Some(&spec.box_file_id),
                                &spec.rel_path,
                                spec.size,
                            )
                            .await
                            .map_err(hydration_err_to_errno)?;
                    }
                    let reader_guard = CloudReaderGuard::acquire(
                        Arc::clone(&self.hydration),
                        spec.box_file_id.clone(),
                    );
                    if is_write {
                        // `O_RDWR` / `O_WRONLY` without `O_TRUNC` on a clean cloud file (LibreOffice
                        // view-only open, `flock`, `touch`): defer staging materialization until
                        // the first actual write/truncate so unmodified closes never download or
                        // re-upload duplicate Box file versions.
                        OpenFileHandle::LazyReadWriteCloud {
                            ino,
                            spec,
                            opened_version: rec.foreign_versions,
                            promoted_writer: Arc::new(Mutex::new(None)),
                            _reader_guard: reader_guard,
                        }
                    } else {
                        OpenFileHandle::ReadOnlyCloud {
                            ino,
                            spec,
                            opened_version: rec.foreign_versions,
                            _reader_guard: reader_guard,
                        }
                    }
                }
            }
            _ => return Err(libc::EISDIR),
        };

        {
            let mut meta = self.meta.lock().await;
            let Some(r) = meta.get_mut(ino) else {
                drop(meta);
                if let OpenFileHandle::WritableStaging { writer, .. } = open_handle {
                    if let Some(w) = writer.lock().await.take() {
                        w.close_discarded();
                    }
                }
                return Err(libc::ENOENT);
            };
            r.open_handles += 1;
        }
        let fh = self.alloc_fh();
        self.file_handles.lock().await.insert(fh, open_handle);
        Ok(FuseOpenOut {
            fh,
            open_flags: 0,
            backing_id: 0,
        })
    }

    async fn read_cloud_spec_with_progress(
        &self,
        ino: u64,
        spec: RemoteFileSpec,
        offset: u64,
        want: usize,
        caller_pid: u32,
        mut req_cancel_rx: watch::Receiver<bool>,
    ) -> Result<Vec<u8>, i32> {
        // The reader has the size of the old version, and maybe its first half.
        if self.settle_size_news(ino).await {
            return Err(libc::EIO);
        }
        let live_spec = {
            let meta = self.meta.lock().await;
            meta.by_box_id
                .get(&spec.box_file_id)
                .and_then(|&f_ino| meta.get(f_ino))
                .and_then(|r| r.remote_file_spec(self.root.id))
                .unwrap_or(spec)
        };

        let already_hydrating = self
            .hydration_progress
            .has_open_session(&live_spec.box_file_id);
        let (dirty_opt, pin_opt) = self
            .overlay
            .get_file_overlay(&live_spec.box_file_id, &live_spec.rel_path);
        let pin_local_hit = if dirty_opt.is_some() {
            false
        } else if let Some(pin) = pin_opt.as_ref().filter(|pin| {
            pin.hydrated
                && match (&pin.expected_etag, &live_spec.etag) {
                    (Some(pe), Some(se)) => pe == se,
                    _ => true,
                }
        }) {
            if let Some(p_str) = pin.pinned_path.as_deref() {
                let p_path = std::path::PathBuf::from(p_str);
                if self.hydration.has_cached_pin_read_handle(
                    &p_path,
                    pin.expected_size,
                    pin.expected_etag.as_deref(),
                    pin.expected_sha1.as_deref(),
                ) {
                    true
                } else {
                    tokio::task::spawn_blocking(move || p_path.is_file())
                        .await
                        .unwrap_or(false)
                }
            } else {
                false
            }
        } else {
            false
        };
        let range_was_cached_locally = dirty_opt.is_some()
            || pin_local_hit
            || self
                .hydration
                .is_range_cached_in_pool(&live_spec, offset, want);
        let is_pinned = pin_opt.is_some()
            || self
                .overlay
                .is_item_pinned(Some(&live_spec.box_file_id), &live_spec.rel_path);
        let caller_comm = if !range_was_cached_locally
            && !is_pinned
            && live_spec.size > self.hydration.thumbnailer_guard_bytes_fast()
        {
            self.resolve_caller_comm(caller_pid)
        } else {
            None
        };
        let is_local_cache_hit = !already_hydrating && range_was_cached_locally;

        let track_notify = !is_local_cache_hit
            && live_spec.size >= self.config.hydration_notify_threshold_bytes
            && !is_pinned;

        let mut file_cancel_rx = if track_notify {
            Some(self.begin_or_get_hydration_progress(&live_spec).await?)
        } else {
            None
        };

        struct ActiveHydrationReadScope<'a> {
            fs: &'a OnlineOnlyFs,
            box_file_id: Option<String>,
        }
        impl Drop for ActiveHydrationReadScope<'_> {
            fn drop(&mut self) {
                if let Some(ref bid) = self.box_file_id {
                    self.fs.hydration_progress.finish_read_scope(bid);
                }
            }
        }
        let _hyd_read_scope = ActiveHydrationReadScope {
            fs: self,
            box_file_id: track_notify.then(|| live_spec.box_file_id.clone()),
        };

        let min_elapsed = self.config.hydration_notify_min_elapsed;
        let download_fut = async {
            let read_fut = self.hydration.read_vec_for_caller_with_overlay(
                &live_spec,
                offset,
                want,
                caller_comm.as_deref(),
                dirty_opt.as_ref(),
                pin_opt.as_ref(),
            );
            if track_notify && !min_elapsed.is_zero() {
                let slow_notice_fut = async {
                    tokio::time::sleep(min_elapsed).await;
                    self.maybe_emit_delayed_hydration_notice(&live_spec).await;
                    std::future::pending::<()>().await;
                };
                tokio::select! {
                    res = read_fut => res,
                    _ = slow_notice_fut => unreachable!(),
                }
            } else {
                read_fut.await
            }
        };

        let read_res = tokio::select! {
            _ = wait_for_watch_true(&mut req_cancel_rx) => {
                // Single-request FUSE_INTERRUPT cancels ONLY this read call (`EINTR`),
                // never aborting other open readers or emitting global cancel popups.
                return Err(libc::EINTR);
            }
            _ = async {
                if let Some(ref mut rx) = file_cancel_rx {
                    wait_for_watch_true(rx).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                return Err(libc::ECANCELED);
            }
            res = download_fut => res,
        };

        let buf = match read_res {
            Ok(bytes) => bytes,
            Err(err) => {
                let is_etag_mismatch = matches!(
                    &err,
                    openboxsync_core::hydration::HydrationError::Io(io_err)
                        if io_err.kind() == std::io::ErrorKind::InvalidData
                );
                if is_etag_mismatch {
                    let mut invals = Vec::new();
                    {
                        let mut meta = self.meta.lock().await;
                        if let Some(rec) = meta.get(ino).cloned() {
                            let p_ino = rec.parent_ino;
                            invals.extend(meta.invalidate_folder_by_ino(p_ino));
                            if !rec.name.is_empty() {
                                invals.push((p_ino, rec.name));
                            }
                        }
                    }
                    self.push_kernel_entry_invalidations(invals);
                    self.push_kernel_inode_full_invalidation(ino);
                }
                return Err(hydration_err_to_errno(err));
            }
        };

        let n = buf.len();
        if n > 0 {
            // Only invalidate kernel inode attributes when new bytes were hydrated from Box
            // (so `st_blocks` actually transitioned from `0` -> `> 0`), avoiding redundant
            // `FUSE_NOTIFY_INVAL_INODE` spawns on every 128 KiB local cache hit.
            if !range_was_cached_locally {
                self.push_kernel_inode_attr_invalidation(ino);
            }
            if track_notify {
                self.advance_hydration_progress(&live_spec, n as u64).await;
            }
        }
        Ok(buf)
    }

    pub(in crate::fuse_mount) async fn op_read(
        &self,
        fh: u64,
        offset: u64,
        size: u32,
        caller_pid: u32,
        req_cancel_rx: watch::Receiver<bool>,
    ) -> Result<Vec<u8>, i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };
        let want = size as usize;
        if want == 0 {
            return Ok(Vec::new());
        }

        match handle {
            OpenFileHandle::ReadOnlyVirtual { data } => {
                if offset >= data.len() as u64 {
                    return Ok(Vec::new());
                }
                let start = offset as usize;
                let end = (start + want).min(data.len());
                Ok(data[start..end].to_vec())
            }
            OpenFileHandle::LocalScratch { file, .. } => {
                Self::read_std_file_slice_async(file, offset, want).await
            }
            OpenFileHandle::WritableStaging { ino, writer, .. } => {
                let mut guard = writer.lock().await;
                if guard.is_none() {
                    if let Some((_, file, _, _)) = self.get_demoted_local_scratch(fh).await {
                        drop(guard);
                        return Self::read_std_file_slice_async(file, offset, want).await;
                    }
                    let reopened = self.reopen_writable_staging_for_ino(ino).await?;
                    *guard = Some(reopened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                w.read_at_async(offset, want)
                    .await
                    .map_err(hydration_err_to_errno)
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                opened_version,
                promoted_writer,
                ..
            } => {
                {
                    let guard = promoted_writer.lock().await;
                    if let Some(ref w) = *guard {
                        return w
                            .read_at_async(offset, want)
                            .await
                            .map_err(hydration_err_to_errno);
                    }
                    if let Some((_, file, _, _)) = self.get_demoted_local_scratch(fh).await {
                        drop(guard);
                        return Self::read_std_file_slice_async(file, offset, want).await;
                    }
                }
                let is_other_version = |rec: &InodeRecord| rec.foreign_versions != opened_version;
                if self
                    .meta
                    .lock()
                    .await
                    .get(ino)
                    .is_some_and(is_other_version)
                {
                    self.settle_size_news(ino).await;
                    return Err(libc::EIO);
                }
                self.read_cloud_spec_with_progress(
                    ino,
                    spec,
                    offset,
                    want,
                    caller_pid,
                    req_cancel_rx,
                )
                .await
            }
            OpenFileHandle::ReadOnlyLocalDirty {
                ino,
                rel_path,
                staging_file,
            } => {
                let is_unlinked = {
                    let meta = self.meta.lock().await;
                    meta.get(ino).is_some_and(|r| r.unlinked)
                };
                if is_unlinked {
                    if let Some(stg_f) = staging_file {
                        return Self::read_std_file_slice_async(stg_f, offset, want).await;
                    }
                    return Ok(Vec::new());
                }
                let cur_rel = rel_path.read().unwrap_or_else(|e| e.into_inner()).clone();
                match self
                    .hydration
                    .read_local_or_dirty_at_async(self.root.id, cur_rel.clone(), offset, want)
                    .await
                    .map_err(hydration_err_to_errno)?
                {
                    Some(buf) => Ok(buf),
                    None => {
                        // Coalesced background flush uploaded the new file to Box and removed its
                        // dirty staging row while this reader handle was open: seamlessly fall back
                        // to the promoted `RemoteFile` inode instead of returning a false 0-byte EOF!
                        let promoted_spec = {
                            let meta = self.meta.lock().await;
                            meta.get(ino)
                                .or_else(|| {
                                    meta.by_rel_path.get(&cur_rel).and_then(|&i| meta.get(i))
                                })
                                .and_then(|r| r.remote_file_spec(self.root.id))
                        };
                        if let Some(spec) = promoted_spec {
                            self.read_cloud_spec_with_progress(
                                ino,
                                spec,
                                offset,
                                want,
                                caller_pid,
                                req_cancel_rx,
                            )
                            .await
                        } else if let Some(stg_f) = staging_file {
                            Self::read_std_file_slice_async(stg_f, offset, want).await
                        } else {
                            Ok(Vec::new())
                        }
                    }
                }
            }
            OpenFileHandle::ReadOnlyCloud {
                ino,
                spec,
                opened_version,
                ..
            } => {
                let is_other_version = |rec: &InodeRecord| rec.foreign_versions != opened_version;
                if self
                    .meta
                    .lock()
                    .await
                    .get(ino)
                    .is_some_and(is_other_version)
                {
                    // Half of the old version and half of the new one are neither of them.
                    self.settle_size_news(ino).await;
                    return Err(libc::EIO);
                }
                self.read_cloud_spec_with_progress(
                    ino,
                    spec,
                    offset,
                    want,
                    caller_pid,
                    req_cancel_rx,
                )
                .await
            }
        }
    }

    async fn begin_or_get_hydration_progress(
        &self,
        spec: &RemoteFileSpec,
    ) -> Result<watch::Receiver<bool>, i32> {
        let (rx, event) = self
            .hydration_progress
            .begin_or_join_read(spec, self.config.hydration_notify_min_elapsed)
            .map_err(|_| libc::ECANCELED)?;
        if let Some(HydrationNoticeEvent::StartImmediate {
            file_name,
            total_bytes,
        }) = event
        {
            self.notifier.notify_spec(
                NotificationSpec::replaceable(
                    "hydration:active",
                    "Hydrating Online-Only File",
                    format!(
                        "Downloading '{file_name}' (0% of {} MiB)...",
                        (total_bytes / (1024 * 1024)).max(1)
                    ),
                    NotificationUrgency::Low,
                    true,
                    Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                )
                .with_hydration_progress(true),
            );
        }
        Ok(rx)
    }

    async fn maybe_emit_delayed_hydration_notice(&self, spec: &RemoteFileSpec) {
        let Some(HydrationNoticeEvent::StartDelayed {
            file_name,
            total_bytes,
            active_total,
        }) = self
            .hydration_progress
            .poll_delayed_notice(&spec.box_file_id, self.config.hydration_notify_min_elapsed)
        else {
            return;
        };

        let body = if active_total > 1 {
            format!("Opening {active_total} Online-Only files (including '{file_name}')...")
        } else {
            format!(
                "Downloading '{file_name}' ({} MiB)...",
                (total_bytes / (1024 * 1024)).max(1)
            )
        };
        self.notifier.notify_spec(
            NotificationSpec::replaceable(
                "hydration:active",
                "Opening Online-Only File",
                body,
                NotificationUrgency::Low,
                true,
                Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
            )
            .with_hydration_progress(true)
            .with_dedup(
                format!("hyd:{}:{}", self.root.id, spec.box_file_id),
                HYDRATION_NOTIFY_PER_FILE_COOLDOWN,
            ),
        );
    }

    async fn advance_hydration_progress(&self, spec: &RemoteFileSpec, delta_bytes: u64) {
        match self.hydration_progress.advance_bytes(
            &spec.box_file_id,
            delta_bytes,
            self.config.hydration_notify_min_elapsed,
        ) {
            Some(HydrationNoticeEvent::Half {
                file_name,
                immediate_legacy,
            }) => {
                self.notifier.notify_spec(
                    NotificationSpec::replaceable(
                        "hydration:active",
                        if immediate_legacy {
                            "Hydrating Online-Only File"
                        } else {
                            "Opening Online-Only File"
                        },
                        format!("Downloading '{file_name}' (50%)..."),
                        NotificationUrgency::Low,
                        true,
                        Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                    )
                    .with_hydration_progress(true),
                );
            }
            Some(HydrationNoticeEvent::Done { file_name }) => {
                self.notifier.notify_spec(
                    NotificationSpec::replaceable(
                        "hydration:active",
                        "Online-Only File Ready",
                        format!("Finished streaming '{file_name}'."),
                        NotificationUrgency::Low,
                        true,
                        Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                    )
                    .with_hydration_progress(true),
                );
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::protocol::FUSE_ROOT_ID;
    use super::super::super::test_support::{mock_box, save_new, OnlineFolderParts};
    use super::super::{OnlineOnlyFs, OnlineOnlyFsInit, OnlineOnlyMountConfig};
    use super::*;
    use crate::notifications::NoopNotifier;
    use std::time::Duration;

    #[tokio::test]
    async fn test_wait_for_watch_true_ignores_dropped_false_sender_and_wakes_on_true() {
        let (tx, mut rx) = watch::channel(false);
        drop(tx);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), wait_for_watch_true(&mut rx))
                .await
                .is_err(),
            "dropping watch::Sender while false must stay pending"
        );

        let (tx2, mut rx2) = watch::channel(false);
        let _ = tx2.send(false);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), wait_for_watch_true(&mut rx2))
                .await
                .is_err(),
            "sending false must not trigger cancel"
        );
        let _ = tx2.send(true);
        drop(tx2);
        tokio::time::timeout(Duration::from_millis(50), wait_for_watch_true(&mut rx2))
            .await
            .expect("sending true (even followed by immediate drop) must wake immediately");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_dropped_watch_sender_does_not_emit_false_ecanceled_or_eintr() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (_keep_running, shutdown_rx) = watch::channel(false);
        let folder = OnlineOnlyFs::new(OnlineOnlyFsInit {
            root: parts.root,
            store: parts.store,
            client: parts.client,
            hydration: parts.hydration,
            notifier: Arc::new(NoopNotifier),
            config: OnlineOnlyMountConfig {
                new_file_flush_coalesce: Duration::from_secs(600),
                hydration_notify_threshold_bytes: 0,
                ..OnlineOnlyMountConfig::default()
            },
            root_marker_bytes: Vec::new(),
            initial_root_boxignore: None,
            shared_global_ignore: None,
            shutdown_rx,
        });

        // 1. Seed two remote files and make downloads take 250ms so we can drop the watch
        //    senders mid-flight.
        save_new(&folder, "keep_reading.bin", b"full-payload-bytes").await;
        assert!(
            folder
                .flush_and_sync_inode_metadata("keep_reading.bin")
                .await
        );
        save_new(&folder, "real_cancel.bin", b"cancel-me-bytes").await;
        assert!(
            folder
                .flush_and_sync_inode_metadata("real_cancel.bin")
                .await
        );
        folder.hydration.empty_clean_cache().await.unwrap();

        let keep_box_id = on_box
            .lock()
            .unwrap()
            .files
            .values()
            .find(|f| f.name == "keep_reading.bin")
            .unwrap()
            .id
            .clone();
        let cancel_box_id = on_box
            .lock()
            .unwrap()
            .files
            .values()
            .find(|f| f.name == "real_cancel.bin")
            .unwrap()
            .id
            .clone();

        {
            let mut st = on_box.lock().unwrap();
            st.full_service = false;
            st.download_delay = Duration::from_millis(300);
        }

        // Drop BOTH `hydration_progress` entry (file_cancel_rx sender) AND `req_cancel_tx` while
        // the read is in flight: read MUST complete cleanly without false ECANCELED / EINTR!
        let keep_ino = folder
            .op_lookup(FUSE_ROOT_ID, "keep_reading.bin")
            .await
            .unwrap()
            .nodeid;
        let keep_fh = folder
            .op_open(keep_ino, libc::O_RDONLY as u32, 0)
            .await
            .unwrap()
            .fh;
        let (req_tx, req_rx) = watch::channel(false);
        let folder_r = Arc::clone(&folder);
        let read_task =
            tokio::spawn(async move { folder_r.op_read(keep_fh, 0, 64, 0, req_rx).await });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !folder.hydration_progress.has_open_session(&keep_box_id) {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        folder.hydration_progress.remove(&keep_box_id);
        drop(req_tx);

        assert_eq!(
            read_task.await.unwrap(),
            Ok(b"full-payload-bytes".to_vec()),
            "dropped watch::Sender while false must not fail an active read with ECANCELED/EINTR"
        );
        folder.op_release(keep_fh).await.unwrap();

        // 2. Explicit `cancel_file` sends `true` and MUST still return ECANCELED!
        let cancel_ino = folder
            .op_lookup(FUSE_ROOT_ID, "real_cancel.bin")
            .await
            .unwrap()
            .nodeid;
        let cancel_fh = folder
            .op_open(cancel_ino, libc::O_RDONLY as u32, 0)
            .await
            .unwrap()
            .fh;
        let (_req_tx2, req_rx2) = watch::channel(false);
        let folder_c = Arc::clone(&folder);
        let cancel_task =
            tokio::spawn(async move { folder_c.op_read(cancel_fh, 0, 64, 0, req_rx2).await });

        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !folder.hydration_progress.has_open_session(&cancel_box_id) {
            assert!(tokio::time::Instant::now() < deadline2);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(folder
            .hydration_progress
            .cancel_file(&cancel_box_id)
            .is_some());
        assert_eq!(cancel_task.await.unwrap(), Err(libc::ECANCELED));
        folder.op_release(cancel_fh).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_read_skips_caller_comm_on_warm_cache_small_and_pinned_files_but_blocks_cold_thumbnailer(
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        parts
            .hydration
            .update_limits(16 * 1024 * 1024, 60, 64)
            .await
            .unwrap();

        let resolver_calls = Arc::new(AtomicUsize::new(0));
        let resolver_calls_c = Arc::clone(&resolver_calls);
        let (_keep_running, shutdown_rx) = watch::channel(false);
        let folder = OnlineOnlyFs::new(OnlineOnlyFsInit {
            root: parts.root,
            store: parts.store,
            client: parts.client,
            hydration: parts.hydration,
            notifier: Arc::new(NoopNotifier),
            config: OnlineOnlyMountConfig {
                new_file_flush_coalesce: Duration::from_secs(600),
                caller_comm_resolver: Some(Arc::new(move |pid| {
                    resolver_calls_c.fetch_add(1, Ordering::SeqCst);
                    match pid {
                        4242 => Some("kio_thumbnail".to_string()),
                        1001 => Some("cat".to_string()),
                        _ => None,
                    }
                })),
                ..OnlineOnlyMountConfig::default()
            },
            root_marker_bytes: Vec::new(),
            initial_root_boxignore: None,
            shared_global_ignore: None,
            shutdown_rx,
        });

        let small_bytes = vec![b's'; 32];
        let large_bytes: Vec<u8> = (0u8..=255).collect();
        save_new(&folder, "small.bin", &small_bytes).await;
        assert!(folder.flush_and_sync_inode_metadata("small.bin").await);
        save_new(&folder, "large.bin", &large_bytes).await;
        assert!(folder.flush_and_sync_inode_metadata("large.bin").await);
        folder.hydration.empty_clean_cache().await.unwrap();

        // 1. Small file (<= thumbnailer_guard_bytes): cold op_read skips caller_comm resolution
        //    even when called by a thumbnailer PID.
        let small_ino = folder
            .op_lookup(FUSE_ROOT_ID, "small.bin")
            .await
            .unwrap()
            .nodeid;
        let small_fh = folder
            .op_open(small_ino, libc::O_RDONLY as u32, 4242)
            .await
            .unwrap()
            .fh;
        resolver_calls.store(0, Ordering::SeqCst);
        let (_tx, rx) = watch::channel(false);
        assert_eq!(
            folder.op_read(small_fh, 0, 32, 4242, rx).await.unwrap(),
            small_bytes
        );
        assert_eq!(
            resolver_calls.load(Ordering::SeqCst),
            0,
            "op_read on file <= thumbnailer_guard_bytes must skip /proc caller lookup"
        );
        folder.op_release(small_fh).await.unwrap();

        // 2. Large file (> thumbnailer_guard_bytes) cold read: thumbnailer MUST still be blocked
        //    with EACCES!
        let large_ino = folder
            .op_lookup(FUSE_ROOT_ID, "large.bin")
            .await
            .unwrap()
            .nodeid;
        let large_fh = folder
            .op_open(large_ino, libc::O_RDONLY as u32, 1001)
            .await
            .unwrap()
            .fh;
        resolver_calls.store(0, Ordering::SeqCst);
        let (_tx2, rx2) = watch::channel(false);
        assert_eq!(
            folder.op_read(large_fh, 0, 64, 4242, rx2).await,
            Err(libc::EACCES),
            "cold read above thumbnailer_guard_bytes must still block thumbnailers"
        );
        assert_eq!(resolver_calls.load(Ordering::SeqCst), 1);

        // 3. Normal cold read hydrates block 0; subsequent warm-cache slice reads skip caller_comm!
        resolver_calls.store(0, Ordering::SeqCst);
        let (_tx3, rx3) = watch::channel(false);
        assert_eq!(
            folder.op_read(large_fh, 0, 64, 1001, rx3).await.unwrap(),
            large_bytes[0..64].to_vec()
        );
        assert_eq!(resolver_calls.load(Ordering::SeqCst), 1);

        resolver_calls.store(0, Ordering::SeqCst);
        for chunk in 0..4usize {
            let off = (chunk * 64) as u64;
            let (_txc, rxc) = watch::channel(false);
            assert_eq!(
                folder.op_read(large_fh, off, 64, 1001, rxc).await.unwrap(),
                large_bytes[chunk * 64..(chunk + 1) * 64].to_vec()
            );
        }
        assert_eq!(
            resolver_calls.load(Ordering::SeqCst),
            0,
            "warm block cache hits must skip /proc caller resolution"
        );

        // 4. Pinned offline large file: reads skip caller_comm resolution and serve off worker threads.
        let large_spec = {
            let meta = folder.meta.lock().await;
            meta.get(large_ino)
                .unwrap()
                .remote_file_spec(folder.root.id)
                .unwrap()
        };
        folder
            .hydration
            .pin_file_offline(&large_spec)
            .await
            .unwrap();
        folder.refresh_overlay_async().await;
        resolver_calls.store(0, Ordering::SeqCst);
        for chunk in 0..2usize {
            let off = (chunk * 128) as u64;
            let (_txp, rxp) = watch::channel(false);
            assert_eq!(
                folder.op_read(large_fh, off, 128, 4242, rxp).await.unwrap(),
                large_bytes[chunk * 128..(chunk + 1) * 128].to_vec()
            );
        }
        assert_eq!(
            resolver_calls.load(Ordering::SeqCst),
            0,
            "pinned offline reads must skip /proc caller resolution"
        );
        folder.op_release(large_fh).await.unwrap();
    }
}
