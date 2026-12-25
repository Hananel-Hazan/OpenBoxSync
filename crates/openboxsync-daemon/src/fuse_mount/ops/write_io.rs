//! File & directory mutation operations: `CREATE`, `WRITE`, `SETATTR`, `FSYNC`, `FLUSH`, `RELEASE`, `MKDIR`, `UNLINK`, `RMDIR`.

use super::super::protocol::{
    box_api_err_to_errno, hydration_err_to_errno, io_err_to_errno, FuseAttrOut, FuseCreateOut,
    FuseEntryOut, FuseOpenOut, FuseSetattrIn, FuseWriteOut, FATTR_FH, FATTR_MTIME, FATTR_MTIME_NOW,
    FATTR_SIZE, FUSE_ROOT_ID, VIRTUAL_NOINDEX_INO, VIRTUAL_ROOT_MARKER_INO,
};
use super::super::VIRTUAL_NOINDEX_FILENAME;
use super::{
    OnlineOnlyFs, OpenFileHandle, EVICTED_NODE_ERRNO, FAST_INLINE_FLUSH_BUDGET,
    NEGATIVE_GENERAL_LOOKUP_TTL,
};
use openboxsync_core::box_api::BoxApiError;
use openboxsync_core::hydration::WritableStagingHandle;
use openboxsync_core::startup::{LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::{
    format_mtime_ns_rfc3339, metadata_mtime_ns, parse_rfc3339_to_system_time,
};
use openboxsync_core::virtual_fs::{current_unix_ns, join_rel, NodeBacking};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

impl OnlineOnlyFs {
    pub(super) async fn op_create(
        self: &Arc<Self>,
        parent_ino: u64,
        name: &str,
        flags: u32,
    ) -> Result<FuseCreateOut, i32> {
        if name.is_empty() || name.contains('/') {
            return Err(libc::EINVAL);
        }
        if parent_ino == FUSE_ROOT_ID
            && (name == VIRTUAL_NOINDEX_FILENAME
                || name == ROOT_MARKER_FILENAME
                || name == LEGACY_ROOT_MARKER_FILENAME)
        {
            return Err(libc::EACCES);
        }

        let _pin = self.pins.pin_listing(parent_ino);
        let _ = self.ensure_folder_loaded(parent_ino).await?;
        let (parent_rel, parent_box_id, existing_rec) = {
            let meta = self.meta.lock().await;
            let parent = meta.get(parent_ino).ok_or(EVICTED_NODE_ERRNO)?;
            if !parent.is_dir() {
                return Err(libc::ENOTDIR);
            }
            let p_box = match &parent.backing {
                NodeBacking::RemoteFolder { box_id, .. } => box_id.clone(),
                NodeBacking::LocalScratchFolder { .. } => String::new(),
                _ => return Err(libc::ENOTDIR),
            };
            let child_rel = join_rel(&parent.rel_path, name);
            let existing = meta
                .by_rel_path
                .get(&child_rel)
                .and_then(|&ino| meta.get(ino))
                .filter(|r| !r.unlinked)
                .cloned();
            (parent.rel_path.clone(), p_box, existing)
        };

        if let Some(ref ex) = existing_rec {
            if ex.is_dir() {
                return Err(libc::EISDIR);
            }
            if (flags & (libc::O_EXCL as u32)) != 0 {
                return Err(libc::EEXIST);
            }
        }

        let child_rel = join_rel(&parent_rel, name);
        let ignore = self.current_ignore_filter();
        let truncate = existing_rec.is_none() || (flags & (libc::O_TRUNC as u32)) != 0;

        if parent_box_id.is_empty() || ignore.should_ignore_local(&child_rel, false) {
            let scr_path = match existing_rec.as_ref().map(|r| &r.backing) {
                Some(NodeBacking::LocalScratchFile { scratch_path, .. }) => scratch_path.clone(),
                _ => self
                    .hydration
                    .create_scratch_file(self.root.id)
                    .await
                    .map_err(hydration_err_to_errno)?,
            };
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true);
            if truncate {
                opts.truncate(true);
            }
            let file = opts.open(&scr_path).map_err(io_err_to_errno)?;
            let now_ns = current_unix_ns();

            let (ino, attr, ev_invals) = {
                let mut meta = self.meta.lock().await;
                let (ino, mut ev_invals) = meta.upsert_node_with_invals(
                    parent_ino,
                    name.to_string(),
                    child_rel,
                    NodeBacking::LocalScratchFile {
                        scratch_path: scr_path.clone(),
                        size: 0,
                        modified_ns: now_ns,
                    },
                );
                let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
                rec.nlookup = rec.nlookup.saturating_add(1);
                rec.open_handles += 1;
                let snap = rec.clone();
                ev_invals.extend(meta.take_pending_eviction_invals());
                (ino, self.build_attr_for_record(&snap, 0), ev_invals)
            };
            if !ev_invals.is_empty() {
                self.push_kernel_entry_invalidations(ev_invals);
            }

            let fh = self.alloc_fh();
            self.file_handles.lock().await.insert(
                fh,
                OpenFileHandle::LocalScratch {
                    ino,
                    file: Arc::new(StdMutex::new(file)),
                    flushed: Arc::new(AtomicBool::new(false)),
                },
            );

            return Ok(FuseCreateOut {
                entry: self.make_positive_entry_out(attr),
                open: FuseOpenOut {
                    fh,
                    open_flags: 0,
                    backing_id: 0,
                },
            });
        }

        self.cancel_pending_new_flush(&child_rel);

        let (writer_handle, is_new_unlinked, backing) = if let Some(spec) = existing_rec
            .as_ref()
            .and_then(|r| r.remote_file_spec(self.root.id))
        {
            let w = self
                .hydration
                .open_writable_existing(&spec, truncate)
                .await
                .map_err(hydration_err_to_errno)?;
            (w, false, existing_rec.unwrap().backing)
        } else {
            let w = self
                .hydration
                .open_writable_new(
                    self.root.id,
                    &parent_box_id,
                    &child_rel,
                    truncate || existing_rec.is_none(),
                )
                .await
                .map_err(hydration_err_to_errno)?;
            (
                w,
                true,
                NodeBacking::LocalDirtyOnlyFile {
                    parent_box_id: parent_box_id.clone(),
                },
            )
        };
        self.refresh_overlay();

        let (ino, attr, ev_invals) = {
            let mut meta = self.meta.lock().await;
            let (ino, mut ev_invals) =
                meta.upsert_node_with_invals(parent_ino, name.to_string(), child_rel, backing);
            let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
            rec.nlookup = rec.nlookup.saturating_add(1);
            rec.open_handles += 1;
            let snap = rec.clone();
            ev_invals.extend(meta.take_pending_eviction_invals());
            (ino, self.build_attr_for_record(&snap, 0), ev_invals)
        };
        if !ev_invals.is_empty() {
            self.push_kernel_entry_invalidations(ev_invals);
        }

        let fh = self.alloc_fh();
        self.file_handles.lock().await.insert(
            fh,
            OpenFileHandle::WritableStaging {
                ino,
                writer: Arc::new(Mutex::new(Some(writer_handle))),
                is_new_unlinked_box_id: is_new_unlinked,
            },
        );

        Ok(FuseCreateOut {
            entry: self.make_positive_entry_out(attr),
            open: FuseOpenOut {
                fh,
                open_flags: 0,
                backing_id: 0,
            },
        })
    }

    pub(super) async fn reopen_writable_staging_for_ino(
        &self,
        ino: u64,
    ) -> Result<WritableStagingHandle, i32> {
        let rec = {
            let meta = self.meta.lock().await;
            meta.get(ino).cloned().ok_or(libc::EBADF)?
        };
        let res = match &rec.backing {
            NodeBacking::LocalDirtyOnlyFile { parent_box_id } => {
                self.cancel_pending_new_flush(&rec.rel_path);
                self.hydration
                    .open_writable_new(self.root.id, parent_box_id, &rec.rel_path, false)
                    .await
                    .map_err(hydration_err_to_errno)
            }
            NodeBacking::RemoteFile { .. } => {
                let spec = rec.remote_file_spec(self.root.id).ok_or(libc::EBADF)?;
                self.hydration
                    .open_writable_existing(&spec, false)
                    .await
                    .map_err(hydration_err_to_errno)
            }
            _ => Err(libc::EBADF),
        };
        if res.is_ok() {
            self.refresh_overlay();
        }
        res
    }

    pub(super) async fn op_write(
        &self,
        fh: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<FuseWriteOut, i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };

        match handle {
            OpenFileHandle::WritableStaging { ino, writer, .. } => {
                let mut guard = writer.lock().await;
                if guard.is_none() {
                    let reopened = self.reopen_writable_staging_for_ino(ino).await?;
                    *guard = Some(reopened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                let written = w.write_at(offset, data).map_err(hydration_err_to_errno)?;
                let _ = self.meta.lock().await.get_mut(ino);
                Ok(FuseWriteOut {
                    size: written as u32,
                    padding: 0,
                })
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                promoted_writer,
            } => {
                let mut guard = promoted_writer.lock().await;
                if guard.is_none() {
                    let live_spec = {
                        let meta = self.meta.lock().await;
                        meta.get(ino)
                            .and_then(|r| r.remote_file_spec(self.root.id))
                            .unwrap_or(spec)
                    };
                    let opened = self
                        .hydration
                        .open_writable_existing(&live_spec, false)
                        .await
                        .map_err(hydration_err_to_errno)?;
                    self.refresh_overlay();
                    *guard = Some(opened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                let written = w.write_at(offset, data).map_err(hydration_err_to_errno)?;
                let _ = self.meta.lock().await.get_mut(ino);
                Ok(FuseWriteOut {
                    size: written as u32,
                    padding: 0,
                })
            }
            OpenFileHandle::LocalScratch { ino, file, flushed } => {
                flushed.store(false, Ordering::SeqCst);
                let new_len = {
                    let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
                    f.seek(SeekFrom::Start(offset)).map_err(io_err_to_errno)?;
                    f.write_all(data).map_err(io_err_to_errno)?;
                    f.metadata()
                        .map(|m| m.len())
                        .unwrap_or(offset + data.len() as u64)
                };
                let mut meta = self.meta.lock().await;
                if let Some(rec) = meta.get_mut(ino) {
                    if let NodeBacking::LocalScratchFile {
                        ref mut size,
                        ref mut modified_ns,
                        ..
                    } = rec.backing
                    {
                        *size = new_len;
                        *modified_ns = current_unix_ns();
                    }
                }
                Ok(FuseWriteOut {
                    size: data.len() as u32,
                    padding: 0,
                })
            }
            _ => Err(libc::EBADF),
        }
    }

    pub(super) async fn op_setattr(
        self: &Arc<Self>,
        ino: u64,
        setattr: &FuseSetattrIn,
    ) -> Result<FuseAttrOut, i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Err(libc::EACCES);
        }
        // Resizing may download or upload the file before its attributes are read back.
        let _pin = self.pins.pin_node(ino);

        if (setattr.valid & FATTR_SIZE) != 0 {
            let new_size = setattr.size;
            let mut handled_via_fh = false;

            if (setattr.valid & FATTR_FH) != 0 {
                let fh_opt = self.file_handles.lock().await.get(&setattr.fh).cloned();
                match fh_opt {
                    Some(OpenFileHandle::WritableStaging {
                        ino: h_ino, writer, ..
                    }) => {
                        let mut guard = writer.lock().await;
                        if guard.is_none() {
                            if let Ok(reopened) = self.reopen_writable_staging_for_ino(h_ino).await
                            {
                                *guard = Some(reopened);
                            }
                        }
                        if let Some(ref w) = *guard {
                            w.set_len(new_size).map_err(hydration_err_to_errno)?;
                            handled_via_fh = true;
                        }
                    }
                    Some(OpenFileHandle::LazyReadWriteCloud {
                        ino: h_ino,
                        spec,
                        promoted_writer,
                    }) => {
                        let mut guard = promoted_writer.lock().await;
                        if guard.is_none() {
                            let live_spec = {
                                let meta = self.meta.lock().await;
                                meta.get(h_ino)
                                    .and_then(|r| r.remote_file_spec(self.root.id))
                                    .unwrap_or(spec)
                            };
                            let opened = self
                                .hydration
                                .open_writable_existing(&live_spec, new_size == 0)
                                .await
                                .map_err(hydration_err_to_errno)?;
                            self.refresh_overlay();
                            *guard = Some(opened);
                        }
                        if let Some(ref w) = *guard {
                            w.set_len(new_size).map_err(hydration_err_to_errno)?;
                            handled_via_fh = true;
                        }
                    }
                    Some(OpenFileHandle::LocalScratch { file, flushed, .. }) => {
                        flushed.store(false, Ordering::SeqCst);
                        let f = file.lock().unwrap_or_else(|e| e.into_inner());
                        f.set_len(new_size).map_err(io_err_to_errno)?;
                        handled_via_fh = true;
                    }
                    _ => {}
                }
            }

            if !handled_via_fh {
                let rec = {
                    let meta = self.meta.lock().await;
                    meta.get(ino).cloned().ok_or(EVICTED_NODE_ERRNO)?
                };
                match &rec.backing {
                    NodeBacking::LocalScratchFile { scratch_path, .. } => {
                        let f = OpenOptions::new()
                            .write(true)
                            .open(scratch_path)
                            .map_err(io_err_to_errno)?;
                        f.set_len(new_size).map_err(io_err_to_errno)?;
                    }
                    NodeBacking::LocalDirtyOnlyFile { parent_box_id } => {
                        let w = self
                            .hydration
                            .open_writable_new(
                                self.root.id,
                                parent_box_id,
                                &rec.rel_path,
                                new_size == 0,
                            )
                            .await
                            .map_err(hydration_err_to_errno)?;
                        if new_size > 0 {
                            w.set_len(new_size).map_err(hydration_err_to_errno)?;
                        }
                        let _ = w.sync_and_close().map_err(hydration_err_to_errno)?;
                        self.refresh_overlay();
                    }
                    NodeBacking::RemoteFile { .. } => {
                        let spec = rec.remote_file_spec(self.root.id).ok_or(libc::ENOENT)?;
                        let w = self
                            .hydration
                            .open_writable_existing(&spec, new_size == 0)
                            .await
                            .map_err(hydration_err_to_errno)?;
                        if new_size > 0 {
                            w.set_len(new_size).map_err(hydration_err_to_errno)?;
                        }
                        let _ = w.sync_and_close().map_err(hydration_err_to_errno)?;
                        self.refresh_overlay();
                        let _ = self
                            .run_flush_with_fast_budget(&rec.rel_path, FAST_INLINE_FLUSH_BUDGET)
                            .await;
                    }
                    _ => return Err(libc::EISDIR),
                }
            }
        }

        if (setattr.valid & (FATTR_MTIME | FATTR_MTIME_NOW)) != 0 {
            let target_time = if (setattr.valid & FATTR_MTIME_NOW) != 0 {
                SystemTime::now()
            } else {
                UNIX_EPOCH + Duration::new(setattr.mtime, setattr.mtimensec)
            };
            let target_ns = target_time
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);
            let rec = {
                let mut meta = self.meta.lock().await;
                if let Some(r) = meta.get_mut(ino) {
                    if let NodeBacking::LocalScratchFile {
                        ref mut modified_ns,
                        ..
                    } = r.backing
                    {
                        *modified_ns = target_ns;
                    }
                }
                meta.get(ino).cloned().ok_or(EVICTED_NODE_ERRNO)?
            };
            if let NodeBacking::LocalScratchFile {
                ref scratch_path, ..
            } = rec.backing
            {
                if let Ok(f) = OpenOptions::new().write(true).open(scratch_path) {
                    let _ = f.set_modified(target_time);
                }
            } else if let Some(dirty) = self.overlay.get_dirty_by_rel(&rec.rel_path) {
                if let Ok(f) = OpenOptions::new().write(true).open(&dirty.staging_path) {
                    let _ = f.set_modified(target_time);
                }
                let disk_meta = fs::metadata(&dirty.staging_path).ok();
                let new_len = disk_meta
                    .as_ref()
                    .map(|m| m.len())
                    .unwrap_or(dirty.size.max(0) as u64);
                let new_ns = disk_meta
                    .as_ref()
                    .and_then(metadata_mtime_ns)
                    .unwrap_or(target_ns);
                let mtime_rfc = format_mtime_ns_rfc3339(new_ns);
                let _ = self.store.update_dirty_staging_metadata(
                    dirty.id,
                    new_len,
                    new_ns,
                    mtime_rfc.as_deref(),
                    dirty.dirty_state,
                );
                self.refresh_overlay();
            }
        }

        self.op_getattr(ino).await
    }

    pub(super) async fn op_fsync(&self, fh: u64) -> Result<(), i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };
        match handle {
            OpenFileHandle::WritableStaging { writer, .. } => {
                let guard = writer.lock().await;
                if let Some(ref w) = *guard {
                    w.sync_data().map_err(hydration_err_to_errno)?;
                }
            }
            OpenFileHandle::LazyReadWriteCloud {
                promoted_writer, ..
            } => {
                let guard = promoted_writer.lock().await;
                if let Some(ref w) = *guard {
                    w.sync_data().map_err(hydration_err_to_errno)?;
                }
            }
            OpenFileHandle::LocalScratch { file, .. } => {
                let f = file.lock().unwrap_or_else(|e| e.into_inner());
                f.sync_all().map_err(io_err_to_errno)?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) async fn op_flush(self: &Arc<Self>, fh: u64) -> Result<(), i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };

        match handle {
            OpenFileHandle::WritableStaging {
                ino,
                writer,
                is_new_unlinked_box_id,
            } => {
                // `FUSE_FLUSH` fires synchronously on every `close(fd)` (whereas Linux VFS queues
                // `FUSE_RELEASE` asynchronously after `close(fd)` returns):
                // - When `open_cnt > 1` or `is_unlinked`, only `sync_data()` locally.
                // - On the final descriptor (`open_cnt <= 1`), seal the staging writer synchronously
                //   before `close(fd)` returns so an immediate `rename(tmp, target)` never races an
                //   in-flight `FUSE_RELEASE`: newly-created temp files enter the `120 ms` atomic
                //   rename coalescer, while existing files flush up to `FAST_INLINE_FLUSH_BUDGET`.
                let (open_cnt, is_unlinked) = {
                    let meta = self.meta.lock().await;
                    meta.get(ino)
                        .map(|r| (r.open_handles, r.unlinked))
                        .unwrap_or((0, true))
                };
                if open_cnt > 1 || is_unlinked {
                    let guard = writer.lock().await;
                    if let Some(ref w) = *guard {
                        w.sync_data().map_err(hydration_err_to_errno)?;
                    }
                } else {
                    let closed_rel = {
                        let mut guard = writer.lock().await;
                        if let Some(w) = guard.take() {
                            Some(w.sync_and_close().map_err(hydration_err_to_errno)?.rel_path)
                        } else {
                            None
                        }
                    };
                    if let Some(rel) = closed_rel {
                        self.refresh_overlay();
                        if is_new_unlinked_box_id {
                            self.schedule_coalesced_new_file_flush(rel);
                        } else {
                            let _ = self
                                .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                                .await;
                        }
                    }
                }
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                promoted_writer,
                ..
            } => {
                let (open_cnt, is_unlinked) = {
                    let meta = self.meta.lock().await;
                    meta.get(ino)
                        .map(|r| (r.open_handles, r.unlinked))
                        .unwrap_or((0, true))
                };
                if open_cnt > 1 || is_unlinked {
                    let guard = promoted_writer.lock().await;
                    if let Some(ref w) = *guard {
                        w.sync_data().map_err(hydration_err_to_errno)?;
                    }
                } else {
                    let closed_rel = {
                        let mut guard = promoted_writer.lock().await;
                        if let Some(w) = guard.take() {
                            Some(w.sync_and_close().map_err(hydration_err_to_errno)?.rel_path)
                        } else {
                            None
                        }
                    };
                    if let Some(rel) = closed_rel {
                        self.refresh_overlay();
                        let _ = self
                            .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                            .await;
                    }
                }
            }
            OpenFileHandle::LocalScratch { file, flushed, .. } => {
                let f = file.lock().unwrap_or_else(|e| e.into_inner());
                let _ = f.sync_data();
                flushed.store(true, Ordering::SeqCst);
            }
            _ => {}
        }
        Ok(())
    }

    async fn finalize_closed_inode_if_unlinked(&self, ino: u64) -> usize {
        let (remaining_open, cleanup_action) = {
            let mut meta = self.meta.lock().await;
            let Some(rec) = meta.get_mut(ino) else {
                return 0;
            };
            rec.open_handles = rec.open_handles.saturating_sub(1);
            let remaining = rec.open_handles;
            if remaining > 0 || !rec.unlinked {
                return remaining;
            }
            let backing = rec.backing.clone();
            let rel = rec.rel_path.clone();
            let nlookup = rec.nlookup;
            meta.clear_unlinked_ino_rel(ino, &rel);
            let rel_recreated = meta.by_rel_path.get(&rel).is_some_and(|&cur| cur != ino);
            let box_id_rebound = match &backing {
                NodeBacking::RemoteFile { box_id, .. } => {
                    meta.by_box_id.get(box_id).is_some_and(|&cur| cur != ino)
                }
                _ => false,
            };
            if nlookup == 0 {
                meta.remove_inode_completely(ino);
            }
            (
                remaining,
                Some((backing, rel, rel_recreated, box_id_rebound)),
            )
        };

        if let Some((backing, rel, rel_recreated, box_id_rebound)) = cleanup_action {
            match backing {
                NodeBacking::LocalScratchFile { scratch_path, .. } => {
                    let _ = fs::remove_file(scratch_path);
                }
                NodeBacking::LocalDirtyOnlyFile { .. } if !rel_recreated => {
                    let _ = self
                        .hydration
                        .discard_dirty_staging(self.root.id, &rel, None)
                        .await;
                    self.refresh_overlay();
                }
                NodeBacking::RemoteFile { box_id, .. } if !rel_recreated && !box_id_rebound => {
                    let _ = self
                        .hydration
                        .discard_dirty_staging(self.root.id, &rel, Some(&box_id))
                        .await;
                    self.hydration
                        .invalidate_file_blocks_except_etag(&box_id, None);
                    self.refresh_overlay();
                }
                _ => {}
            }
        }
        remaining_open
    }

    pub(super) async fn op_release(self: &Arc<Self>, fh: u64) -> Result<(), i32> {
        let Some(handle) = self.file_handles.lock().await.remove(&fh) else {
            return Ok(());
        };

        match handle {
            OpenFileHandle::ReadOnlyVirtual { .. } => {}
            OpenFileHandle::ReadOnlyCloud { ino, spec } => {
                self.hydration
                    .unregister_open_cloud_reader(&spec.box_file_id);
                let remaining_open = self.finalize_closed_inode_if_unlinked(ino).await;
                if remaining_open == 0 {
                    self.hydration_progress.remove(&spec.box_file_id);
                }
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                promoted_writer,
            } => {
                self.hydration
                    .unregister_open_cloud_reader(&spec.box_file_id);
                let is_unlinked = {
                    let meta = self.meta.lock().await;
                    meta.get(ino).is_some_and(|r| r.unlinked)
                };
                let closed_rel = {
                    let mut guard = promoted_writer.lock().await;
                    if let Some(w) = guard.take() {
                        if is_unlinked {
                            w.close_discarded();
                            None
                        } else {
                            match w.sync_and_close() {
                                Ok(dirty) => Some(dirty.rel_path),
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed closing promoted writable staging handle");
                                    None
                                }
                            }
                        }
                    } else {
                        None
                    }
                };
                let remaining_open = self.finalize_closed_inode_if_unlinked(ino).await;
                if remaining_open == 0 {
                    self.hydration_progress.remove(&spec.box_file_id);
                }
                if let Some(rel) = closed_rel {
                    if !is_unlinked {
                        self.refresh_overlay();
                        let _ = self
                            .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                            .await;
                    }
                }
            }
            OpenFileHandle::ReadOnlyLocalDirty { ino, .. }
            | OpenFileHandle::LocalScratch { ino, .. } => {
                let _ = self.finalize_closed_inode_if_unlinked(ino).await;
            }
            OpenFileHandle::WritableStaging {
                ino,
                writer,
                is_new_unlinked_box_id,
            } => {
                let is_unlinked = {
                    let meta = self.meta.lock().await;
                    meta.get(ino).is_some_and(|r| r.unlinked)
                };
                let closed_rel = {
                    let mut guard = writer.lock().await;
                    if let Some(w) = guard.take() {
                        if is_unlinked {
                            w.close_discarded();
                            None
                        } else {
                            match w.sync_and_close() {
                                Ok(dirty) => Some(dirty.rel_path),
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed closing writable staging handle");
                                    None
                                }
                            }
                        }
                    } else {
                        None
                    }
                };
                let _ = self.finalize_closed_inode_if_unlinked(ino).await;
                if let Some(rel) = closed_rel {
                    if !is_unlinked {
                        self.refresh_overlay();
                        if is_new_unlinked_box_id {
                            self.schedule_coalesced_new_file_flush(rel);
                        } else {
                            let _ = self
                                .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                                .await;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub(super) async fn op_mkdir(
        self: &Arc<Self>,
        parent_ino: u64,
        name: &str,
    ) -> Result<FuseEntryOut, i32> {
        if name.is_empty() || name.contains('/') {
            return Err(libc::EINVAL);
        }
        if parent_ino == FUSE_ROOT_ID
            && (name == VIRTUAL_NOINDEX_FILENAME
                || name == ROOT_MARKER_FILENAME
                || name == LEGACY_ROOT_MARKER_FILENAME)
        {
            return Err(libc::EACCES);
        }

        let _pin = self.pins.pin_listing(parent_ino);
        let _ = self.ensure_folder_loaded(parent_ino).await?;
        let (parent_rel, parent_box_id) = {
            let meta = self.meta.lock().await;
            let parent = meta.get(parent_ino).ok_or(EVICTED_NODE_ERRNO)?;
            if !parent.is_dir() {
                return Err(libc::ENOTDIR);
            }
            let child_rel = join_rel(&parent.rel_path, name);
            if meta.by_rel_path.contains_key(&child_rel) {
                return Err(libc::EEXIST);
            }
            let p_box = match &parent.backing {
                NodeBacking::RemoteFolder { box_id, .. } => box_id.clone(),
                NodeBacking::LocalScratchFolder { .. } => String::new(),
                _ => return Err(libc::ENOTDIR),
            };
            (parent.rel_path.clone(), p_box)
        };

        let child_rel = join_rel(&parent_rel, name);
        let ignore = self.current_ignore_filter();
        if parent_box_id.is_empty() || ignore.should_ignore_local(&child_rel, true) {
            let (snap, ev_invals) = {
                let mut meta = self.meta.lock().await;
                let (ino, mut ev_invals) = meta.upsert_node_with_invals(
                    parent_ino,
                    name.to_string(),
                    child_rel,
                    NodeBacking::LocalScratchFolder {
                        modified_ns: current_unix_ns(),
                    },
                );
                let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
                rec.nlookup = rec.nlookup.saturating_add(1);
                let snap = rec.clone();
                ev_invals.extend(meta.take_pending_eviction_invals());
                (snap, ev_invals)
            };
            if !ev_invals.is_empty() {
                self.push_kernel_entry_invalidations(ev_invals);
            }
            return Ok(self.make_positive_entry_out(self.build_attr_for_record(&snap, 0)));
        }

        let created = self
            .client
            .create_folder(&parent_box_id, name)
            .await
            .map_err(box_api_err_to_errno)?;
        let mod_ns = created
            .effective_modified_at()
            .and_then(parse_rfc3339_to_system_time)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or_else(current_unix_ns);

        let (snap, ev_invals) = {
            let mut meta = self.meta.lock().await;
            let (ino, mut ev_invals) = meta.upsert_node_with_invals(
                parent_ino,
                created.name,
                child_rel,
                NodeBacking::RemoteFolder {
                    box_id: created.id,
                    etag: created.etag,
                    modified_ns: mod_ns,
                },
            );
            let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
            rec.nlookup = rec.nlookup.saturating_add(1);
            let snap = rec.clone();
            ev_invals.extend(meta.take_pending_eviction_invals());
            (snap, ev_invals)
        };
        if !ev_invals.is_empty() {
            self.push_kernel_entry_invalidations(ev_invals);
        }
        Ok(self.make_positive_entry_out(self.build_attr_for_record(&snap, 0)))
    }

    pub(super) async fn op_unlink(
        self: &Arc<Self>,
        parent_ino: u64,
        name: &str,
    ) -> Result<(), i32> {
        if parent_ino == FUSE_ROOT_ID
            && (name == VIRTUAL_NOINDEX_FILENAME
                || name == ROOT_MARKER_FILENAME
                || name == LEGACY_ROOT_MARKER_FILENAME)
        {
            return Err(libc::EACCES);
        }

        let _pin = self.pins.pin_listing(parent_ino);
        let _ = self.ensure_folder_loaded(parent_ino).await?;
        let target_rec = {
            let meta = self.meta.lock().await;
            let parent = meta.get(parent_ino).ok_or(EVICTED_NODE_ERRNO)?;
            let child_rel = join_rel(&parent.rel_path, name);
            let Some(&ino) = meta.by_rel_path.get(&child_rel) else {
                return Err(libc::ENOENT);
            };
            let rec = meta.get(ino).cloned().ok_or(libc::ENOENT)?;
            if rec.is_dir() {
                return Err(libc::EISDIR);
            }
            rec
        };

        self.cancel_pending_new_flush(&target_rec.rel_path);

        // If a remote file is unlinked, delete it on Box immediately regardless of open handles
        // (matching POSIX unlink-while-open semantics: directory entry disappears now, open FDs
        // keep reading/writing local backing until `op_release`).
        if let NodeBacking::RemoteFile {
            ref box_id,
            ref etag,
            ..
        } = target_rec.backing
        {
            match self.client.delete_file(box_id, etag.as_deref()).await {
                Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                Err(err) => return Err(box_api_err_to_errno(err)),
            }
            let _ = self.hydration.unpin_item(self.root.id, box_id).await;
            self.refresh_overlay();
        }

        let neg_ttl = NEGATIVE_GENERAL_LOOKUP_TTL.min(self.config.dir_cache_ttl);
        let deferred_while_open = {
            let mut meta = self.meta.lock().await;
            let still_open = meta.get(target_rec.ino).is_some_and(|r| r.open_handles > 0);
            let deferred = if still_open {
                meta.mark_inode_unlinked_while_open(target_rec.ino);
                true
            } else {
                meta.remove_inode_completely(target_rec.ino);
                false
            };
            meta.record_negative_lookup(parent_ino, name, neg_ttl);
            deferred
        };

        // Discard SQLite dirty staging immediately even when open handles exist (both
        // `ReadOnlyLocalDirty` and `WritableStaging` hold their own open OS file descriptors to
        // preserve POSIX unlink-while-open I/O), ensuring periodic `flush_all_dirty_files` never
        // uploads an already-unlinked file.
        match &target_rec.backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => {
                if !deferred_while_open {
                    let _ = fs::remove_file(scratch_path);
                }
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                let _ = self
                    .hydration
                    .discard_dirty_staging(self.root.id, &target_rec.rel_path, None)
                    .await;
                self.refresh_overlay();
            }
            NodeBacking::RemoteFile { box_id, .. } => {
                let _ = self
                    .hydration
                    .discard_dirty_staging(self.root.id, &target_rec.rel_path, Some(box_id))
                    .await;
                if !deferred_while_open {
                    self.hydration
                        .invalidate_file_blocks_except_etag(box_id, None);
                }
                self.refresh_overlay();
            }
            _ => {}
        }

        Ok(())
    }

    pub(super) async fn op_rmdir(self: &Arc<Self>, parent_ino: u64, name: &str) -> Result<(), i32> {
        let _pin = self.pins.pin_listing(parent_ino);
        let _ = self.ensure_folder_loaded(parent_ino).await?;
        let target_rec = {
            let meta = self.meta.lock().await;
            let parent = meta.get(parent_ino).ok_or(EVICTED_NODE_ERRNO)?;
            let child_rel = join_rel(&parent.rel_path, name);
            let Some(&ino) = meta.by_rel_path.get(&child_rel) else {
                return Err(libc::ENOENT);
            };
            let rec = meta.get(ino).cloned().ok_or(libc::ENOENT)?;
            if !rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            rec
        };

        // Guard both scratch AND remote folders against deleting non-empty local scratch/dirty children.
        let has_local_children = {
            let meta = self.meta.lock().await;
            let has_local_inodes =
                meta.children_by_parent
                    .get(&target_rec.ino)
                    .is_some_and(|children| {
                        children.iter().any(|&c_ino| {
                            c_ino != target_rec.ino
                                && meta.inodes.get(&c_ino).is_some_and(|r| {
                                    !r.unlinked
                                        && matches!(
                                            r.backing,
                                            NodeBacking::LocalScratchFile { .. }
                                                | NodeBacking::LocalScratchFolder { .. }
                                                | NodeBacking::LocalDirtyOnlyFile { .. }
                                        )
                                })
                        })
                    });
            has_local_inodes
                || self
                    .overlay
                    .snapshot_by_prefix(&target_rec.rel_path)
                    .0
                    .iter()
                    .any(|d| !meta.has_pending_unlinked_rel(&d.rel_path))
        };
        if has_local_children {
            return Err(libc::ENOTEMPTY);
        }

        match &target_rec.backing {
            NodeBacking::LocalScratchFolder { .. } => {
                let has_children = {
                    let meta = self.meta.lock().await;
                    meta.children_by_parent
                        .get(&target_rec.ino)
                        .is_some_and(|children| {
                            children.iter().any(|&c_ino| {
                                c_ino != target_rec.ino
                                    && meta.inodes.get(&c_ino).is_some_and(|r| !r.unlinked)
                            })
                        })
                };
                if has_children {
                    return Err(libc::ENOTEMPTY);
                }
            }
            NodeBacking::RemoteFolder { box_id, etag, .. } => {
                match self
                    .client
                    .delete_folder(box_id, false, etag.as_deref())
                    .await
                {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                    Err(err) => return Err(box_api_err_to_errno(err)),
                }
                let _ = self
                    .store
                    .delete_pinned_items_by_prefix(self.root.id, &target_rec.rel_path);
                self.refresh_overlay();
            }
            _ => return Err(libc::ENOTDIR),
        }

        let neg_ttl = NEGATIVE_GENERAL_LOOKUP_TTL.min(self.config.dir_cache_ttl);
        let mut meta = self.meta.lock().await;
        meta.remove_inode_completely(target_rec.ino);
        meta.record_negative_lookup(parent_ino, name, neg_ttl);
        Ok(())
    }
}
