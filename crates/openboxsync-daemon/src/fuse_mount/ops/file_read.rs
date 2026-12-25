//! `OPEN`, `READ`, on-demand cloud hydration streaming, and hydration progress notices.

use super::super::protocol::{
    hydration_err_to_errno, io_err_to_errno, FuseOpenOut, VIRTUAL_NOINDEX_INO,
    VIRTUAL_ROOT_MARKER_INO,
};
use super::{
    OnlineOnlyFs, OpenFileHandle, EVICTED_NODE_ERRNO, HYDRATION_NOTIFY_PER_FILE_COOLDOWN,
    HYDRATION_TRANSIENT_TIMEOUT_MS,
};
use crate::notifications::{NotificationSpec, NotificationUrgency};
use openboxsync_core::hydration::RemoteFileSpec;
use openboxsync_core::virtual_fs::{HydrationNoticeEvent, InodeRecord, NodeBacking};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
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
                let mut opts = OpenOptions::new();
                opts.read(true).write(is_write);
                if truncate && is_write {
                    opts.truncate(true);
                }
                let f = opts.open(scratch_path).map_err(io_err_to_errno)?;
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
                    let staging_file = self
                        .overlay
                        .get_dirty_by_rel(&rec.rel_path)
                        .or_else(|| {
                            self.store
                                .get_dirty_staging_by_rel_path(self.root.id, &rec.rel_path)
                                .ok()
                                .flatten()
                        })
                        .and_then(|d| fs::File::open(&d.staging_path).ok())
                        .map(|f| Arc::new(StdMutex::new(f)));
                    OpenFileHandle::ReadOnlyLocalDirty {
                        ino,
                        rel_path: Arc::new(StdRwLock::new(rec.rel_path.clone())),
                        staging_file,
                    }
                }
            }
            NodeBacking::RemoteFile { .. } => {
                let spec = rec.remote_file_spec(self.root.id).ok_or(libc::ENOENT)?;
                let already_dirty = self
                    .overlay
                    .get_file_overlay(&spec.box_file_id, &spec.rel_path)
                    .0
                    .is_some();
                if is_write && (truncate || already_dirty) {
                    let w = self
                        .hydration
                        .open_writable_existing(&spec, truncate)
                        .await
                        .map_err(hydration_err_to_errno)?;
                    self.refresh_overlay();
                    OpenFileHandle::WritableStaging {
                        ino,
                        writer: Arc::new(Mutex::new(Some(w))),
                        is_new_unlinked_box_id: false,
                    }
                } else if is_write {
                    // `O_RDWR` / `O_WRONLY` without `O_TRUNC` on a clean cloud file (LibreOffice
                    // view-only open, `flock`, `touch`): enforce caller guard and defer staging
                    // materialization until the first actual write/truncate so unmodified closes
                    // never download or re-upload duplicate Box file versions.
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
                    OpenFileHandle::LazyReadWriteCloud {
                        ino,
                        spec,
                        opened_version: rec.foreign_versions,
                        promoted_writer: Arc::new(Mutex::new(None)),
                    }
                } else {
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
                    OpenFileHandle::ReadOnlyCloud {
                        ino,
                        spec,
                        opened_version: rec.foreign_versions,
                    }
                }
            }
            _ => return Err(libc::EISDIR),
        };

        let cloud_reader_id = match &open_handle {
            OpenFileHandle::ReadOnlyCloud { spec, .. }
            | OpenFileHandle::LazyReadWriteCloud { spec, .. } => Some(spec.box_file_id.clone()),
            _ => None,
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
        if let Some(ref bid) = cloud_reader_id {
            self.hydration.register_open_cloud_reader(bid);
        }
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
        let caller_comm = self.resolve_caller_comm(caller_pid);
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
        let pin_local_hit = pin_opt.as_ref().is_some_and(|pin| {
            pin.hydrated
                && match (&pin.expected_etag, &live_spec.etag) {
                    (Some(pe), Some(se)) => pe == se,
                    _ => true,
                }
                && pin
                    .pinned_path
                    .as_deref()
                    .is_some_and(|p| std::path::Path::new(p).is_file())
        });
        let range_was_cached_locally = dirty_opt.is_some()
            || pin_local_hit
            || self
                .hydration
                .is_range_cached_in_pool(&live_spec, offset, want);
        let is_local_cache_hit = !already_hydrating && range_was_cached_locally;

        let track_notify = !is_local_cache_hit
            && live_spec.size >= self.config.hydration_notify_threshold_bytes
            && !self
                .overlay
                .is_item_pinned(Some(&live_spec.box_file_id), &live_spec.rel_path);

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
            _ = req_cancel_rx.changed() => {
                if *req_cancel_rx.borrow() {
                    // Single-request FUSE_INTERRUPT cancels ONLY this read call (`EINTR`),
                    // never aborting other open readers or emitting global cancel popups.
                    return Err(libc::EINTR);
                }
                self.hydration
                    .read_vec_for_caller_with_overlay(
                        &live_spec,
                        offset,
                        want,
                        caller_comm.as_deref(),
                        dirty_opt.as_ref(),
                        pin_opt.as_ref(),
                    )
                    .await
            }
            _ = async {
                if let Some(ref mut rx) = file_cancel_rx {
                    if *rx.borrow_and_update() {
                        return;
                    }
                    let _ = rx.changed().await;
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
                let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
                let len = f.metadata().map_err(io_err_to_errno)?.len();
                if offset >= len {
                    return Ok(Vec::new());
                }
                f.seek(SeekFrom::Start(offset)).map_err(io_err_to_errno)?;
                let mut buf = vec![0u8; want.min((len - offset) as usize)];
                let mut total = 0usize;
                while total < buf.len() {
                    let n = f.read(&mut buf[total..]).map_err(io_err_to_errno)?;
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                buf.truncate(total);
                Ok(buf)
            }
            OpenFileHandle::WritableStaging { ino, writer, .. } => {
                let mut guard = writer.lock().await;
                if guard.is_none() {
                    let reopened = self.reopen_writable_staging_for_ino(ino).await?;
                    *guard = Some(reopened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                let mut buf = vec![0u8; want];
                let n = w
                    .read_at(offset, &mut buf)
                    .map_err(hydration_err_to_errno)?;
                buf.truncate(n);
                Ok(buf)
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                opened_version,
                promoted_writer,
            } => {
                {
                    let guard = promoted_writer.lock().await;
                    if let Some(ref w) = *guard {
                        let mut buf = vec![0u8; want];
                        let n = w
                            .read_at(offset, &mut buf)
                            .map_err(hydration_err_to_errno)?;
                        buf.truncate(n);
                        return Ok(buf);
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
                    if let Some(ref stg_f) = staging_file {
                        return Self::read_std_file_slice(stg_f, offset, want);
                    }
                    return Ok(Vec::new());
                }
                let cur_rel = rel_path.read().unwrap_or_else(|e| e.into_inner()).clone();
                let mut buf = vec![0u8; want];
                match self
                    .hydration
                    .read_local_or_dirty_at(self.root.id, &cur_rel, offset, &mut buf)
                    .map_err(hydration_err_to_errno)?
                {
                    Some(n) => {
                        buf.truncate(n);
                        Ok(buf)
                    }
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
                        } else if let Some(ref stg_f) = staging_file {
                            Self::read_std_file_slice(stg_f, offset, want)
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
