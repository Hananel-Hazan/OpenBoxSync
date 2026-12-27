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
use openboxsync_core::virtual_fs::{
    current_unix_ns, join_rel, DisplacedCloudFile, DisplacedRemoteState, InodeRecord, NodeBacking,
};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// Safely decodes Linux FUSE `SETATTR` `(mtime, mtimensec)` wire fields (`time64_t` signed
/// seconds + sub-second nanoseconds) into `(SystemTime, unix_ns)` without panicking on
/// pre-1970 negative timestamps, invalid `mtimensec >= 1_000_000_000`, or post-2262 `i64`
/// nanosecond wrap/overflow.
pub(super) fn decode_fuse_setattr_mtime(mtime: u64, mtimensec: u32) -> (SystemTime, i64) {
    const MAX_NSEC: u32 = 999_999_999;
    const NS_PER_SEC: i128 = 1_000_000_000;
    let sec = mtime as i64;
    let nsec = mtimensec.min(MAX_NSEC);
    let target_time = if sec >= 0 {
        UNIX_EPOCH
            .checked_add(Duration::new(sec as u64, nsec))
            .unwrap_or_else(|| {
                UNIX_EPOCH
                    .checked_add(Duration::new((i64::MAX / 1_000_000_000) as u64, MAX_NSEC))
                    .unwrap_or(UNIX_EPOCH)
            })
    } else {
        let abs_sec = sec.unsigned_abs();
        let (sub_sec, sub_nsec) = if nsec == 0 {
            (abs_sec, 0)
        } else {
            (abs_sec - 1, 1_000_000_000 - nsec)
        };
        UNIX_EPOCH
            .checked_sub(Duration::new(sub_sec, sub_nsec))
            .unwrap_or(UNIX_EPOCH)
    };
    let target_ns = (sec as i128)
        .saturating_mul(NS_PER_SEC)
        .saturating_add(nsec as i128)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    (target_time, target_ns)
}

pub(super) fn system_time_to_unix_ns_clamped(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos().min(i64::MAX as u128) as i64,
        Err(err) => {
            let before = err.duration().as_nanos();
            if before > i64::MAX as u128 {
                i64::MIN
            } else {
                -(before as i64)
            }
        }
    }
}

impl OnlineOnlyFs {
    async fn write_to_local_scratch_fd(
        &self,
        ino: u64,
        file: Arc<StdMutex<fs::File>>,
        writable: bool,
        flushed: Arc<AtomicBool>,
        offset: u64,
        data: &[u8],
    ) -> Result<FuseWriteOut, i32> {
        if !writable {
            return Err(libc::EBADF);
        }
        flushed.store(false, Ordering::SeqCst);
        let write_len = data.len();
        let owned_data = data.to_vec();
        let new_len = tokio::task::spawn_blocking(move || -> std::io::Result<u64> {
            let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(&owned_data)?;
            Ok(f.metadata()
                .map(|m| m.len())
                .unwrap_or(offset + write_len as u64))
        })
        .await
        .map_err(|_| libc::EIO)?
        .map_err(io_err_to_errno)?;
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
            size: write_len as u32,
            padding: 0,
        })
    }

    async fn truncate_local_scratch_fd(
        &self,
        ino: u64,
        file: Arc<StdMutex<fs::File>>,
        writable: bool,
        flushed: Arc<AtomicBool>,
        new_size: u64,
    ) -> Result<(), i32> {
        if !writable {
            return Err(libc::EBADF);
        }
        flushed.store(false, Ordering::SeqCst);
        tokio::task::spawn_blocking(move || {
            let f = file.lock().unwrap_or_else(|e| e.into_inner());
            f.set_len(new_size)
        })
        .await
        .map_err(|_| libc::EIO)?
        .map_err(io_err_to_errno)?;
        let mut meta = self.meta.lock().await;
        if let Some(rec) = meta.get_mut(ino) {
            if let NodeBacking::LocalScratchFile {
                ref mut size,
                ref mut modified_ns,
                ..
            } = rec.backing
            {
                *size = new_size;
                *modified_ns = current_unix_ns();
            }
        }
        Ok(())
    }
    pub(in crate::fuse_mount) async fn op_create(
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
            let scr_open = scr_path.clone();
            let file = tokio::task::spawn_blocking(move || {
                let mut opts = OpenOptions::new();
                opts.read(true).write(true).create(true);
                if truncate {
                    opts.truncate(true);
                }
                opts.open(&scr_open)
            })
            .await
            .map_err(|_| libc::EIO)?
            .map_err(io_err_to_errno)?;
            let now_ns = current_unix_ns();

            let (ino, attr_snap, ev_invals) = {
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
                let attr_snap = self.capture_attr_snapshot(rec.clone(), 0);
                ev_invals.extend(meta.take_pending_eviction_invals());
                (ino, attr_snap, ev_invals)
            };
            if !ev_invals.is_empty() {
                self.push_kernel_entry_invalidations(ev_invals);
            }
            let attr = self.finish_attr_snapshot(attr_snap).await;

            let fh = self.alloc_fh();
            self.file_handles.lock().await.insert(
                fh,
                OpenFileHandle::LocalScratch {
                    ino,
                    file: Arc::new(StdMutex::new(file)),
                    writable: true,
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

        let reopened = existing_rec.filter(|r| {
            matches!(
                r.backing,
                NodeBacking::LocalDirtyOnlyFile { .. } | NodeBacking::RemoteFile { .. }
            )
        });
        let is_reopened = reopened.is_some();
        let (writer_handle, is_new_unlinked, backing) = if let Some(rec) = reopened {
            let backing = rec.backing.clone();
            let (w, is_new) = self.open_local_copy(rec, truncate).await?;
            (w, is_new, backing)
        } else if let Some(replaced) = self.take_back_replaced(&child_rel, &parent_box_id).await {
            let w = self
                .hydration
                .open_writable_existing(&replaced, true)
                .await
                .map_err(hydration_err_to_errno)?;
            self.refresh_overlay_async().await;
            let backing = NodeBacking::RemoteFile {
                box_id: replaced.box_file_id,
                parent_box_id: replaced.parent_box_id,
                size: 0,
                sha1: replaced.sha1,
                etag: replaced.etag,
                content_modified_at: replaced.content_modified_at,
                modified_ns: current_unix_ns(),
            };
            (w, false, backing)
        } else {
            let w = self
                .hydration
                .open_writable_new(self.root.id, &parent_box_id, &child_rel, truncate)
                .await
                .map_err(hydration_err_to_errno)?;
            self.refresh_overlay_at_async(&child_rel).await;
            (
                w,
                true,
                NodeBacking::LocalDirtyOnlyFile {
                    parent_box_id: parent_box_id.clone(),
                },
            )
        };

        let (ino, attr_snap, ev_invals) = {
            let mut meta = self.meta.lock().await;
            // An upload that finished since then has already told the node which file it is on Box.
            let backing = match meta.by_rel_path.get(&child_rel).and_then(|&i| meta.get(i)) {
                Some(rec) if is_reopened => rec.backing.clone(),
                _ => backing,
            };
            let (ino, mut ev_invals) =
                meta.upsert_node_with_invals(parent_ino, name.to_string(), child_rel, backing);
            let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
            rec.nlookup = rec.nlookup.saturating_add(1);
            rec.open_handles += 1;
            let attr_snap = self.capture_attr_snapshot(rec.clone(), 0);
            ev_invals.extend(meta.take_pending_eviction_invals());
            (ino, attr_snap, ev_invals)
        };
        if !ev_invals.is_empty() {
            self.push_kernel_entry_invalidations(ev_invals);
        }
        let attr = self.finish_attr_snapshot(attr_snap).await;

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

    /// Opens the local copy of the file `rec` for writing. Also returns whether the file is still
    /// new, that is, not on Box yet.
    pub(super) async fn open_local_copy(
        &self,
        mut rec: InodeRecord,
        truncate: bool,
    ) -> Result<(WritableStagingHandle, bool), i32> {
        if matches!(rec.backing, NodeBacking::LocalDirtyOnlyFile { .. }) {
            let unsent = self
                .hydration
                .open_writable_unsent(self.root.id, &rec.rel_path, truncate)
                .await
                .map_err(hydration_err_to_errno)?;
            if let Some(w) = unsent {
                self.refresh_overlay_at_async(&rec.rel_path).await;
                return Ok((w, true));
            }
            // Its upload finished after `rec` was read, and the node knew the file on Box before
            // the unsent copy went away. Starting a new file here would clash with that one.
            let meta = self.meta.lock().await;
            rec = meta.get(rec.ino).cloned().ok_or(EVICTED_NODE_ERRNO)?;
        }
        let (opened, is_new) = match &rec.backing {
            NodeBacking::LocalDirtyOnlyFile { parent_box_id } => (
                self.hydration
                    .open_writable_new(self.root.id, parent_box_id, &rec.rel_path, truncate)
                    .await,
                true,
            ),
            _ => {
                let spec = rec.remote_file_spec(self.root.id).ok_or(libc::EBADF)?;
                let opened = self.hydration.open_writable_existing(&spec, truncate).await;
                (opened, false)
            }
        };
        let writer = opened.map_err(hydration_err_to_errno)?;
        self.refresh_overlay_at_async(&rec.rel_path).await;
        Ok((writer, is_new))
    }

    pub(super) async fn reopen_writable_staging_for_ino(
        &self,
        ino: u64,
    ) -> Result<WritableStagingHandle, i32> {
        let rec = {
            let meta = self.meta.lock().await;
            meta.get(ino).cloned().ok_or(libc::EBADF)?
        };
        if rec.unlinked {
            return Err(libc::ENOENT);
        }
        self.cancel_pending_new_flush(&rec.rel_path);
        let (writer, _) = self.open_local_copy(rec, false).await?;
        Ok(writer)
    }

    pub(in crate::fuse_mount) async fn op_write(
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
                    if let Some((s_ino, file, writable, flushed)) =
                        self.get_demoted_local_scratch(fh).await
                    {
                        drop(guard);
                        return self
                            .write_to_local_scratch_fd(s_ino, file, writable, flushed, offset, data)
                            .await;
                    }
                    let reopened = self.reopen_writable_staging_for_ino(ino).await?;
                    *guard = Some(reopened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                let written = w
                    .write_at_async(offset, data.to_vec())
                    .await
                    .map_err(hydration_err_to_errno)?;
                Ok(FuseWriteOut {
                    size: written as u32,
                    padding: 0,
                })
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                promoted_writer,
                ..
            } => {
                let mut guard = promoted_writer.lock().await;
                if guard.is_none() {
                    if let Some((s_ino, file, writable, flushed)) =
                        self.get_demoted_local_scratch(fh).await
                    {
                        drop(guard);
                        return self
                            .write_to_local_scratch_fd(s_ino, file, writable, flushed, offset, data)
                            .await;
                    }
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
                    self.refresh_overlay_async().await;
                    *guard = Some(opened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                let written = w
                    .write_at_async(offset, data.to_vec())
                    .await
                    .map_err(hydration_err_to_errno)?;
                Ok(FuseWriteOut {
                    size: written as u32,
                    padding: 0,
                })
            }
            OpenFileHandle::LocalScratch {
                ino,
                file,
                writable,
                flushed,
            } => {
                if !writable {
                    return Err(libc::EBADF);
                }
                let scratch_lock = self.scratch_io_lock_for_fh(fh);
                let scratch_guard = scratch_lock.lock().await;
                let is_still_scratch = {
                    let meta = self.meta.lock().await;
                    meta.get(ino)
                        .is_some_and(|r| matches!(r.backing, NodeBacking::LocalScratchFile { .. }))
                };
                if !is_still_scratch {
                    // If a concurrent rename-to-synced already promoted `fh` to `WritableStaging`
                    // while we waited on `scratch_lock`, write through that promoted writer instead
                    // of opening a duplicate staging handle.
                    let promoted = self.get_promoted_writable_staging(fh).await;
                    drop(scratch_guard);
                    if let Some((p_ino, writer)) = promoted {
                        let mut guard = writer.lock().await;
                        if guard.is_none() {
                            if let Some((s_ino, s_file, s_writable, s_flushed)) =
                                self.get_demoted_local_scratch(fh).await
                            {
                                drop(guard);
                                return self
                                    .write_to_local_scratch_fd(
                                        s_ino, s_file, s_writable, s_flushed, offset, data,
                                    )
                                    .await;
                            }
                            let reopened = self.reopen_writable_staging_for_ino(p_ino).await?;
                            *guard = Some(reopened);
                        }
                        let Some(ref w) = *guard else {
                            return Err(libc::EBADF);
                        };
                        let written = w
                            .write_at_async(offset, data.to_vec())
                            .await
                            .map_err(hydration_err_to_errno)?;
                        return Ok(FuseWriteOut {
                            size: written as u32,
                            padding: 0,
                        });
                    }
                    // A `dup()` close may have fired `FUSE_FLUSH` before a rename promoted the
                    // scratch file to dirty staging while this FD stayed open: lazily promote to
                    // `WritableStaging` so writes land in the live staging file.
                    let rec = {
                        let meta = self.meta.lock().await;
                        meta.get(ino).cloned().ok_or(libc::EBADF)?
                    };
                    if rec.unlinked {
                        return Err(libc::ENOENT);
                    }
                    self.cancel_pending_new_flush(&rec.rel_path);
                    let (reopened, is_new) = self.open_local_copy(rec, false).await?;
                    let written = reopened
                        .write_at_async(offset, data.to_vec())
                        .await
                        .map_err(hydration_err_to_errno)?;
                    if let Some(slot) = self.file_handles.lock().await.get_mut(&fh) {
                        *slot = OpenFileHandle::WritableStaging {
                            ino,
                            writer: Arc::new(Mutex::new(Some(reopened))),
                            is_new_unlinked_box_id: is_new,
                        };
                    } else {
                        reopened.close_discarded();
                    }
                    return Ok(FuseWriteOut {
                        size: written as u32,
                        padding: 0,
                    });
                }
                let res = self
                    .write_to_local_scratch_fd(ino, file, writable, flushed, offset, data)
                    .await;
                drop(scratch_guard);
                res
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
                            if let Some((s_ino, file, writable, flushed)) =
                                self.get_demoted_local_scratch(setattr.fh).await
                            {
                                drop(guard);
                                self.truncate_local_scratch_fd(
                                    s_ino, file, writable, flushed, new_size,
                                )
                                .await?;
                                handled_via_fh = true;
                            } else {
                                if let Ok(reopened) =
                                    self.reopen_writable_staging_for_ino(h_ino).await
                                {
                                    *guard = Some(reopened);
                                }
                                if let Some(ref w) = *guard {
                                    w.set_len_async(new_size)
                                        .await
                                        .map_err(hydration_err_to_errno)?;
                                    handled_via_fh = true;
                                }
                            }
                        } else if let Some(ref w) = *guard {
                            w.set_len_async(new_size)
                                .await
                                .map_err(hydration_err_to_errno)?;
                            handled_via_fh = true;
                        }
                    }
                    Some(OpenFileHandle::LazyReadWriteCloud {
                        ino: h_ino,
                        spec,
                        promoted_writer,
                        ..
                    }) => {
                        let mut guard = promoted_writer.lock().await;
                        if guard.is_none() {
                            if let Some((s_ino, file, writable, flushed)) =
                                self.get_demoted_local_scratch(setattr.fh).await
                            {
                                drop(guard);
                                self.truncate_local_scratch_fd(
                                    s_ino, file, writable, flushed, new_size,
                                )
                                .await?;
                                handled_via_fh = true;
                            } else {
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
                                self.refresh_overlay_async().await;
                                *guard = Some(opened);
                                if let Some(ref w) = *guard {
                                    w.set_len_async(new_size)
                                        .await
                                        .map_err(hydration_err_to_errno)?;
                                    handled_via_fh = true;
                                }
                            }
                        } else if let Some(ref w) = *guard {
                            w.set_len_async(new_size)
                                .await
                                .map_err(hydration_err_to_errno)?;
                            handled_via_fh = true;
                        }
                    }
                    Some(OpenFileHandle::LocalScratch {
                        ino: h_ino,
                        file,
                        writable,
                        flushed,
                    }) => {
                        if !writable {
                            return Err(libc::EBADF);
                        }
                        let scratch_lock = self.scratch_io_lock_for_fh(setattr.fh);
                        let scratch_guard = scratch_lock.lock().await;
                        let is_still_scratch = {
                            let meta = self.meta.lock().await;
                            meta.get(h_ino).is_some_and(|r| {
                                matches!(r.backing, NodeBacking::LocalScratchFile { .. })
                            })
                        };
                        if !is_still_scratch {
                            let promoted = self.get_promoted_writable_staging(setattr.fh).await;
                            drop(scratch_guard);
                            if let Some((p_ino, writer)) = promoted {
                                let mut guard = writer.lock().await;
                                if guard.is_none() {
                                    if let Some((s_ino, s_file, s_writable, s_flushed)) =
                                        self.get_demoted_local_scratch(setattr.fh).await
                                    {
                                        drop(guard);
                                        self.truncate_local_scratch_fd(
                                            s_ino, s_file, s_writable, s_flushed, new_size,
                                        )
                                        .await?;
                                        handled_via_fh = true;
                                    } else {
                                        if let Ok(reopened) =
                                            self.reopen_writable_staging_for_ino(p_ino).await
                                        {
                                            *guard = Some(reopened);
                                        }
                                        if let Some(ref w) = *guard {
                                            w.set_len_async(new_size)
                                                .await
                                                .map_err(hydration_err_to_errno)?;
                                            handled_via_fh = true;
                                        }
                                    }
                                } else if let Some(ref w) = *guard {
                                    w.set_len_async(new_size)
                                        .await
                                        .map_err(hydration_err_to_errno)?;
                                    handled_via_fh = true;
                                }
                            } else {
                                let rec = {
                                    let meta = self.meta.lock().await;
                                    meta.get(h_ino).cloned().ok_or(libc::EBADF)?
                                };
                                if rec.unlinked {
                                    return Err(libc::ENOENT);
                                }
                                self.cancel_pending_new_flush(&rec.rel_path);
                                let (reopened, is_new) =
                                    self.open_local_copy(rec, new_size == 0).await?;
                                if new_size > 0 {
                                    reopened
                                        .set_len_async(new_size)
                                        .await
                                        .map_err(hydration_err_to_errno)?;
                                }
                                if let Some(slot) =
                                    self.file_handles.lock().await.get_mut(&setattr.fh)
                                {
                                    *slot = OpenFileHandle::WritableStaging {
                                        ino: h_ino,
                                        writer: Arc::new(Mutex::new(Some(reopened))),
                                        is_new_unlinked_box_id: is_new,
                                    };
                                } else {
                                    reopened.close_discarded();
                                }
                                handled_via_fh = true;
                            }
                        } else {
                            self.truncate_local_scratch_fd(
                                h_ino, file, writable, flushed, new_size,
                            )
                            .await?;
                            drop(scratch_guard);
                            handled_via_fh = true;
                        }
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
                        let scr_path = scratch_path.clone();
                        tokio::task::spawn_blocking(move || {
                            let f = OpenOptions::new().write(true).open(&scr_path)?;
                            f.set_len(new_size)
                        })
                        .await
                        .map_err(|_| libc::EIO)?
                        .map_err(io_err_to_errno)?;
                    }
                    NodeBacking::LocalDirtyOnlyFile { .. } | NodeBacking::RemoteFile { .. } => {
                        let (w, is_new) = self.open_local_copy(rec, new_size == 0).await?;
                        if new_size > 0 {
                            w.set_len_async(new_size)
                                .await
                                .map_err(hydration_err_to_errno)?;
                        }
                        let closed = w
                            .sync_and_close_async()
                            .await
                            .map_err(hydration_err_to_errno)?;
                        self.refresh_overlay_async().await;
                        if !is_new {
                            let _ = self
                                .run_flush_with_fast_budget(
                                    &closed.rel_path,
                                    FAST_INLINE_FLUSH_BUDGET,
                                )
                                .await;
                        }
                    }
                    _ => return Err(libc::EISDIR),
                }
            }
        }

        if (setattr.valid & (FATTR_MTIME | FATTR_MTIME_NOW)) != 0 {
            let (target_time, target_ns) = if (setattr.valid & FATTR_MTIME_NOW) != 0 {
                let now = SystemTime::now();
                (now, system_time_to_unix_ns_clamped(now))
            } else {
                decode_fuse_setattr_mtime(setattr.mtime, setattr.mtimensec)
            };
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
                let scr_path = scratch_path.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(f) = OpenOptions::new().write(true).open(&scr_path) {
                        let _ = f.set_modified(target_time);
                    }
                })
                .await;
            } else if let Some(dirty) = self.overlay.get_dirty_by_rel(&rec.rel_path) {
                let store = Arc::clone(&self.store);
                let dirty_rel = dirty.rel_path.clone();
                let dirty_id = dirty.id;
                let dirty_size = dirty.size;
                let dirty_state = dirty.dirty_state;
                let staging_path = dirty.staging_path;
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(f) = OpenOptions::new().write(true).open(&staging_path) {
                        let _ = f.set_modified(target_time);
                    }
                    let disk_meta = fs::metadata(&staging_path).ok();
                    let new_len = disk_meta
                        .as_ref()
                        .map(|m| m.len())
                        .unwrap_or(dirty_size.max(0) as u64);
                    let new_ns = disk_meta
                        .as_ref()
                        .and_then(metadata_mtime_ns)
                        .unwrap_or(target_ns);
                    let mtime_rfc = format_mtime_ns_rfc3339(new_ns);
                    let _ = store.update_dirty_staging_metadata(
                        dirty_id,
                        new_len,
                        new_ns,
                        mtime_rfc.as_deref(),
                        dirty_state,
                    );
                })
                .await;
                self.refresh_overlay_at_async(&dirty_rel).await;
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
                    w.sync_data_async().await.map_err(hydration_err_to_errno)?;
                } else if let Some((_, file, _, _)) = self.get_demoted_local_scratch(fh).await {
                    drop(guard);
                    tokio::task::spawn_blocking(move || {
                        let f = file.lock().unwrap_or_else(|e| e.into_inner());
                        f.sync_all()
                    })
                    .await
                    .map_err(|_| libc::EIO)?
                    .map_err(io_err_to_errno)?;
                }
            }
            OpenFileHandle::LazyReadWriteCloud {
                promoted_writer, ..
            } => {
                let guard = promoted_writer.lock().await;
                if let Some(ref w) = *guard {
                    w.sync_data_async().await.map_err(hydration_err_to_errno)?;
                } else if let Some((_, file, _, _)) = self.get_demoted_local_scratch(fh).await {
                    drop(guard);
                    tokio::task::spawn_blocking(move || {
                        let f = file.lock().unwrap_or_else(|e| e.into_inner());
                        f.sync_all()
                    })
                    .await
                    .map_err(|_| libc::EIO)?
                    .map_err(io_err_to_errno)?;
                }
            }
            OpenFileHandle::LocalScratch { file, .. } => {
                tokio::task::spawn_blocking(move || {
                    let f = file.lock().unwrap_or_else(|e| e.into_inner());
                    f.sync_all()
                })
                .await
                .map_err(|_| libc::EIO)?
                .map_err(io_err_to_errno)?;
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
                        w.sync_data_async().await.map_err(hydration_err_to_errno)?;
                    } else if let Some((_, file, writable, flushed)) =
                        self.get_demoted_local_scratch(fh).await
                    {
                        drop(guard);
                        if writable {
                            let _ = tokio::task::spawn_blocking(move || {
                                let f = file.lock().unwrap_or_else(|e| e.into_inner());
                                let _ = f.sync_data();
                            })
                            .await;
                            flushed.store(true, Ordering::SeqCst);
                        }
                    }
                } else {
                    let closed_rel = {
                        let mut guard = writer.lock().await;
                        if let Some(w) = guard.take() {
                            Some(
                                w.sync_and_close_async()
                                    .await
                                    .map_err(hydration_err_to_errno)?
                                    .rel_path,
                            )
                        } else if let Some((_, file, writable, flushed)) =
                            self.get_demoted_local_scratch(fh).await
                        {
                            drop(guard);
                            if writable {
                                let _ = tokio::task::spawn_blocking(move || {
                                    let f = file.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = f.sync_data();
                                })
                                .await;
                                flushed.store(true, Ordering::SeqCst);
                            }
                            None
                        } else {
                            None
                        }
                    };
                    if let Some(rel) = closed_rel {
                        self.refresh_overlay_at_async(&rel).await;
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
                        w.sync_data_async().await.map_err(hydration_err_to_errno)?;
                    } else if let Some((_, file, writable, flushed)) =
                        self.get_demoted_local_scratch(fh).await
                    {
                        drop(guard);
                        if writable {
                            let _ = tokio::task::spawn_blocking(move || {
                                let f = file.lock().unwrap_or_else(|e| e.into_inner());
                                let _ = f.sync_data();
                            })
                            .await;
                            flushed.store(true, Ordering::SeqCst);
                        }
                    }
                } else {
                    let closed_rel = {
                        let mut guard = promoted_writer.lock().await;
                        if let Some(w) = guard.take() {
                            Some(
                                w.sync_and_close_async()
                                    .await
                                    .map_err(hydration_err_to_errno)?
                                    .rel_path,
                            )
                        } else if let Some((_, file, writable, flushed)) =
                            self.get_demoted_local_scratch(fh).await
                        {
                            drop(guard);
                            if writable {
                                let _ = tokio::task::spawn_blocking(move || {
                                    let f = file.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = f.sync_data();
                                })
                                .await;
                                flushed.store(true, Ordering::SeqCst);
                            }
                            None
                        } else {
                            None
                        }
                    };
                    if let Some(rel) = closed_rel {
                        self.refresh_overlay_at_async(&rel).await;
                        let _ = self
                            .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                            .await;
                    }
                }
            }
            OpenFileHandle::LocalScratch {
                file,
                writable,
                flushed,
                ..
            } if writable => {
                let _ = tokio::task::spawn_blocking(move || {
                    let f = file.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = f.sync_data();
                })
                .await;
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
            // A new file of this name may be on its way (or its inode may have been evicted while
            // still dirty in SQLite/overlay): never discard a recreated file's dirty staging row!
            let rel_recreated = meta.by_rel_path.get(&rel).is_some_and(|&cur| cur != ino)
                || self.hydration.writer_count_for_path(self.root.id, &rel) > 0
                || self.overlay.get_dirty_by_rel(&rel).is_some();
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

        if let Some((backing, rel, mut rel_recreated, box_id_rebound)) = cleanup_action {
            if !rel_recreated
                && matches!(
                    backing,
                    NodeBacking::LocalDirtyOnlyFile { .. } | NodeBacking::RemoteFile { .. }
                )
            {
                let store = Arc::clone(&self.store);
                let root_id = self.root.id;
                let rel_lookup = rel.clone();
                rel_recreated = tokio::task::spawn_blocking(move || {
                    store
                        .get_dirty_staging_by_rel_path(root_id, &rel_lookup)
                        .ok()
                        .flatten()
                        .is_some()
                })
                .await
                .unwrap_or(false);
            }
            match backing {
                NodeBacking::LocalScratchFile { scratch_path, .. } => {
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = fs::remove_file(scratch_path);
                    })
                    .await;
                }
                NodeBacking::LocalDirtyOnlyFile { .. } if !rel_recreated => {
                    let _ = self
                        .hydration
                        .discard_dirty_staging(self.root.id, &rel, None)
                        .await;
                    self.refresh_overlay_async().await;
                }
                NodeBacking::RemoteFile { box_id, .. } if !rel_recreated && !box_id_rebound => {
                    let _ = self
                        .hydration
                        .discard_dirty_staging(self.root.id, &rel, Some(&box_id))
                        .await;
                    self.hydration
                        .invalidate_file_blocks_except_etag(&box_id, None);
                    self.refresh_overlay_async().await;
                }
                _ => {}
            }
        }
        remaining_open
    }

    pub(in crate::fuse_mount) async fn op_release(self: &Arc<Self>, fh: u64) -> Result<(), i32> {
        let Some(handle) = self.file_handles.lock().await.remove(&fh) else {
            self.remove_scratch_io_lock(fh);
            return Ok(());
        };
        self.remove_scratch_io_lock(fh);

        match handle {
            OpenFileHandle::ReadOnlyVirtual { .. } => {}
            OpenFileHandle::ReadOnlyCloud {
                ino,
                spec,
                _reader_guard,
                ..
            } => {
                drop(_reader_guard);
                let remaining_open = self.finalize_closed_inode_if_unlinked(ino).await;
                if remaining_open == 0 {
                    self.hydration_progress.remove(&spec.box_file_id);
                }
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                promoted_writer,
                _reader_guard,
                ..
            } => {
                drop(_reader_guard);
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
                            match w.sync_and_close_async().await {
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
                        self.refresh_overlay_at_async(&rel).await;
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
                            match w.sync_and_close_async().await {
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
                        self.refresh_overlay_at_async(&rel).await;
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
        self.tell_listings_in_flight(&created.id, Some(&created));
        let mod_ns = created
            .effective_modified_at()
            .and_then(parse_rfc3339_to_system_time)
            .map(system_time_to_unix_ns_clamped)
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
        let mut target_rec = {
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

        // For an unsent new file (`LocalDirtyOnlyFile`), discard SQLite dirty staging BEFORE
        // removing the inode from `self.meta`:
        // - If we acquire `write_staging_lock` before an in-flight upload finalizes, SQLite
        //   atomically records `withdrawn_uploads` so the upload cleans up its copy on Box.
        // - If the upload finalized first, `UploadObserver::uploaded` already promoted this inode
        //   to `NodeBacking::RemoteFile` under `write_staging_lock`, so reloading `target_rec`
        //   here routes cleanly into `client.delete_file` below without leaving an orphan on Box.
        let mut discarded_local_dirty = false;
        if matches!(target_rec.backing, NodeBacking::LocalDirtyOnlyFile { .. }) {
            let discarded = self
                .hydration
                .discard_dirty_staging(self.root.id, &target_rec.rel_path, None)
                .await
                .ok()
                .flatten();
            if discarded.is_some() {
                discarded_local_dirty = true;
            } else {
                let meta = self.meta.lock().await;
                if let Some(updated) = meta.get(target_rec.ino).cloned() {
                    target_rec = updated;
                }
            }
        }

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
                Ok(()) => {
                    if let Some(spec) = target_rec.remote_file_spec(self.root.id) {
                        self.deferred_deletes.record(
                            &target_rec.rel_path,
                            DisplacedCloudFile {
                                sync_root_id: spec.sync_root_id,
                                box_file_id: Some(spec.box_file_id),
                                parent_box_id: spec.parent_box_id,
                                rel_path: spec.rel_path,
                                size: spec.size,
                                base_etag: spec.etag,
                                base_sha1: spec.sha1,
                                content_modified_at: spec.content_modified_at,
                                remote_state: DisplacedRemoteState::InTrash,
                                scratch_copy: None,
                                recorded_at: std::time::Instant::now(),
                            },
                        );
                    }
                }
                Err(BoxApiError::NotFound(_)) => {}
                Err(err) => return Err(box_api_err_to_errno(err)),
            }
            self.tell_listings_in_flight(box_id, None);
            let _ = self.hydration.unpin_item(self.root.id, box_id).await;
            self.refresh_overlay_async().await;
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
                    let p = scratch_path.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = fs::remove_file(p);
                    })
                    .await;
                }
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                if !discarded_local_dirty {
                    let _ = self
                        .hydration
                        .discard_dirty_staging(self.root.id, &target_rec.rel_path, None)
                        .await;
                }
                self.refresh_overlay_async().await;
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
                self.refresh_overlay_async().await;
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
                self.tell_listings_in_flight(box_id, None);
                let store = Arc::clone(&self.store);
                let root_id = self.root.id;
                let rel_pfx = target_rec.rel_path.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = store.delete_pinned_items_by_prefix(root_id, &rel_pfx);
                })
                .await;
                self.refresh_overlay_async().await;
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

#[cfg(test)]
mod tests {
    use super::super::super::test_support::{
        mock_box, save_new, unmounted_folder, OnlineFolderParts,
    };
    use super::*;
    use openboxsync_core::hydration::UploadObserver;

    /// Between reading what a file is and opening it, its upload may finish.
    #[tokio::test]
    async fn test_opening_a_new_file_whose_upload_just_finished_opens_the_one_on_box() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (folder, _running) = unmounted_folder(parts);
        save_new(&folder, "new.txt", b"first").await;
        let before = {
            let meta = folder.meta.lock().await;
            meta.get(meta.by_rel_path["new.txt"]).cloned().unwrap()
        };
        assert!(folder.flush_and_sync_inode_metadata("new.txt").await);
        let (opened, is_new) = folder.open_local_copy(before, false).await.unwrap();

        assert!(!is_new);
        let mut content = [0; 5];
        opened.read_at(0, &mut content).unwrap();
        assert_eq!(&content, b"first");
        let closed = opened.sync_and_close().unwrap();
        let on_box = on_box.lock().unwrap();
        assert_eq!(on_box.files.keys().next(), closed.box_file_id.as_ref());
    }

    /// Applications save under a temporary name first, and the user may change their mind. Either
    /// can come at any moment of the upload.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_a_new_file_renamed_or_deleted_during_its_upload_leaves_nothing_behind() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, root_id) = (Arc::clone(&parts.store), parts.root.id);
        let (folder, _running) = unmounted_folder(parts);
        let mut expected = Vec::new();
        for i in 0..240u64 {
            let (temp, name) = (format!("{i:03}.new"), format!("{i:03}.txt"));
            let how = ["renamed", "replaces another", "deleted"][i as usize % 3];
            if how == "replaces another" {
                save_new(&folder, &name, b"before").await;
                assert!(folder.flush_and_sync_inode_metadata(&name).await);
            }
            save_new(&folder, &temp, b"newest").await;
            let change = async {
                tokio::time::sleep(Duration::from_micros(i * 25)).await;
                if how == "deleted" {
                    folder.op_unlink(FUSE_ROOT_ID, &temp).await
                } else {
                    folder
                        .op_rename(FUSE_ROOT_ID, &temp, FUSE_ROOT_ID, &name, 0)
                        .await
                }
            };
            let (_, changed) = tokio::join!(folder.flush_and_sync_inode_metadata(&temp), change);
            assert_eq!(changed, Ok(()), "{how} {i}");
            if how != "deleted" {
                expected.push((name, b"newest".to_vec()));
            }
        }
        let unsent = || store.list_dirty_staging_for_root(root_id).unwrap();
        while let Some(row) = unsent().first() {
            folder.flush_and_sync_inode_metadata(&row.rel_path).await;
        }

        let on_box = on_box.lock().unwrap();
        let mut left: Vec<_> = on_box
            .files
            .values()
            .map(|file| (file.name.clone(), file.bytes.to_vec()))
            .collect();
        left.sort();
        let names = |files: &[(String, Vec<u8>)]| -> Vec<String> {
            files.iter().map(|(name, _)| name.clone()).collect()
        };
        assert_eq!(names(&left), names(&expected));
        assert!(left == expected);
    }

    /// Only the user's own rename or delete makes the uploaded copy unwanted. Its record is also
    /// gone when the folder is disconnected, and a copy that is in use has to stay.
    #[tokio::test]
    async fn test_an_uploaded_file_that_nobody_withdrew_or_that_is_in_use_stays_on_box() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, root) = (Arc::clone(&parts.store), parts.root.clone());
        let (folder, _running) = unmounted_folder(parts);
        save_new(&folder, "in use.txt", b"first").await;
        assert!(folder.flush_and_sync_inode_metadata("in use.txt").await);
        let ino = folder.meta.lock().await.by_rel_path["in use.txt"];
        let fh = folder.op_open(ino, libc::O_RDONLY as u32, 0).await;
        let on_box_now = on_box.lock().unwrap().files.values().next().cloned();
        let entry = folder.client.get_file_info(&on_box_now.unwrap().id).await;
        let entry = entry.unwrap();
        assert!(!folder.hide_withdrawn(&entry).await);
        folder.op_release(fh.unwrap().fh).await.unwrap();
        assert!(folder.hide_withdrawn(&entry).await);

        on_box.lock().unwrap().upload_delay = Duration::from_millis(300);
        save_new(&folder, "sent.txt", b"first").await;
        let disconnect = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(store.list_dirty_staging_for_root(root.id).unwrap().len(), 1);
            store.deselect_sync_root(root.id).unwrap();
        };
        tokio::join!(folder.flush_and_sync_inode_metadata("sent.txt"), disconnect);
        let on_box = on_box.lock().unwrap();
        let mut left: Vec<_> = on_box.files.values().map(|f| f.name.as_str()).collect();
        left.sort_unstable();
        assert_eq!(left, ["in use.txt", "sent.txt"]);
    }

    /// The list of a folder may have been made just before this mount changes something in it.
    #[tokio::test]
    async fn test_a_listing_on_its_way_undoes_no_change_made_meanwhile() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (folder, _running) = unmounted_folder(parts);
        for name in ["deleted", "edited", "renamed", "saved, then renamed"] {
            save_new(&folder, name, b"first").await;
            if name != "saved, then renamed" {
                assert!(folder.flush_and_sync_inode_metadata(name).await);
            }
        }
        for name in ["deleted folder", "renamed folder"] {
            folder.op_mkdir(FUSE_ROOT_ID, name).await.unwrap();
        }
        let edited = folder.meta.lock().await.by_rel_path["edited"];
        let flags = (libc::O_WRONLY | libc::O_TRUNC) as u32;
        let edited = folder.op_open(edited, flags, 0).await.unwrap().fh;
        folder
            .op_write(edited, 0, b"first and second")
            .await
            .unwrap();

        on_box.lock().unwrap().list_folder_delay = Duration::from_millis(500);
        let changes = async {
            while folder.lock_listings().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let rename = async |from: &str, to: &str| {
                let renamed = folder.op_rename(FUSE_ROOT_ID, from, FUSE_ROOT_ID, to, 0);
                renamed.await.unwrap();
            };
            folder.op_release(edited).await.unwrap();
            folder.op_unlink(FUSE_ROOT_ID, "deleted").await.unwrap();
            folder
                .op_rmdir(FUSE_ROOT_ID, "deleted folder")
                .await
                .unwrap();
            folder.op_mkdir(FUSE_ROOT_ID, "new folder").await.unwrap();
            rename("renamed", "renamed 2").await;
            let uploaded = folder.flush_and_sync_inode_metadata("saved, then renamed");
            assert!(uploaded.await);
            rename("saved, then renamed", "saved, then renamed 2").await;
            // Last, because it makes the mount forget every list: the next step would wait for one.
            rename("renamed folder", "renamed folder 2").await;
            assert!(!folder.lock_listings().is_empty(), "the listing was faster");
        };
        let (listed, ()) = tokio::join!(folder.fetch_folder_into_cache(FUSE_ROOT_ID), changes);
        listed.unwrap();

        let meta = folder.meta.lock().await;
        let mut shown: Vec<(&str, u64)> = meta.children_by_parent[&FUSE_ROOT_ID]
            .iter()
            .filter_map(|&ino| meta.get(ino))
            .filter(|r| !r.unlinked)
            .map(|r| match r.backing {
                NodeBacking::RemoteFile { size, .. } => (r.name.as_str(), size),
                _ => (r.name.as_str(), 0),
            })
            .collect();
        shown.sort_unstable();
        assert_eq!(
            shown,
            [
                ("edited", 16),
                ("new folder", 0),
                ("renamed 2", 5),
                ("renamed folder 2", 0),
                ("saved, then renamed 2", 5),
            ]
        );
    }

    #[tokio::test]
    async fn test_unlinked_reopen_returns_enoent_and_recreated_dirty_survives_old_release() {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, root_id) = (Arc::clone(&parts.store), parts.root.id);
        let (folder, _running) = unmounted_folder(parts);

        // 1. Create and unlink while open -> reopening unlinked inode must return ENOENT.
        let created = folder
            .op_create(
                FUSE_ROOT_ID,
                "victim.txt",
                (libc::O_RDWR | libc::O_TRUNC) as u32,
            )
            .await
            .unwrap();
        folder
            .op_write(created.open.fh, 0, b"old-data")
            .await
            .unwrap();
        folder.op_unlink(FUSE_ROOT_ID, "victim.txt").await.unwrap();
        assert_eq!(
            folder
                .reopen_writable_staging_for_ino(created.entry.nodeid)
                .await
                .err(),
            Some(libc::ENOENT)
        );

        // 2. Recreate a new dirty file at the same `rel_path`, evict its inode from `meta`, then
        //    release the OLD unlinked handle: the recreated dirty staging row must survive!
        save_new(&folder, "victim.txt", b"new-precious").await;
        let new_ino = folder.meta.lock().await.by_rel_path["victim.txt"];
        folder.meta.lock().await.remove_inode_completely(new_ino);
        folder.op_release(created.open.fh).await.unwrap();
        let row = store
            .get_dirty_staging_by_rel_path(root_id, "victim.txt")
            .unwrap()
            .expect("recreated dirty staging row must not be discarded by old unlinked release");
        assert_eq!(fs::read(&row.staging_path).unwrap(), b"new-precious");
    }

    #[tokio::test]
    async fn test_dup_flushed_local_scratch_rename_then_write_promotes_without_loss() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (folder, _running) = unmounted_folder(parts);

        // Create an ignored scratch file (`.goutputstream-dup`), write, simulate dup `close()`
        // firing `op_flush` while the original FD remains open, rename to synced `final.txt`,
        // then write MORE bytes through the still-open FD and release!
        let scr = folder
            .op_create(
                FUSE_ROOT_ID,
                ".goutputstream-dup",
                (libc::O_RDWR | libc::O_TRUNC) as u32,
            )
            .await
            .unwrap();
        folder.op_write(scr.open.fh, 0, b"part1-").await.unwrap();
        folder.op_flush(scr.open.fh).await.unwrap();
        folder
            .op_rename(
                FUSE_ROOT_ID,
                ".goutputstream-dup",
                FUSE_ROOT_ID,
                "final.txt",
                0,
            )
            .await
            .unwrap();
        folder.op_write(scr.open.fh, 6, b"part2").await.unwrap();
        folder.op_release(scr.open.fh).await.unwrap();

        let _ = folder.flush_and_sync_inode_metadata("final.txt").await;
        let on_box = on_box.lock().unwrap();
        let file = on_box
            .files
            .values()
            .find(|f| f.name == "final.txt")
            .expect("final.txt uploaded to Box");
        assert_eq!(file.bytes.as_slice(), b"part1-part2");
    }

    #[tokio::test]
    async fn test_own_upload_preserves_foreign_versions_and_tell_listings_keeps_parentless_entry() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (folder, _running) = unmounted_folder(parts);

        // 1. Our own upload must NOT bump `foreign_versions` on the inode.
        save_new(&folder, "doc.txt", b"v1").await;
        assert!(folder.flush_and_sync_inode_metadata("doc.txt").await);
        let ino = folder.meta.lock().await.by_rel_path["doc.txt"];
        let v_before = folder.meta.lock().await.get(ino).unwrap().foreign_versions;
        let fh = folder
            .op_open(ino, (libc::O_WRONLY | libc::O_TRUNC) as u32, 0)
            .await
            .unwrap()
            .fh;
        folder.op_write(fh, 0, b"v2-longer").await.unwrap();
        folder.op_release(fh).await.unwrap();
        let _ = folder.flush_and_sync_inode_metadata("doc.txt").await;
        assert_eq!(
            on_box
                .lock()
                .unwrap()
                .files
                .values()
                .find(|f| f.name == "doc.txt")
                .unwrap()
                .bytes
                .as_slice(),
            b"v2-longer"
        );
        let v_after = folder.meta.lock().await.get(ino).unwrap().foreign_versions;
        assert_eq!(
            v_before, v_after,
            "own upload must not bump foreign_versions"
        );

        // 2. `tell_listings_in_flight` must NOT insert `None` (deleted) when `entry.parent` is `None`.
        let (tx, _rx) = tokio::sync::watch::channel(None);
        folder.lock_listings().insert(
            folder.root.box_folder_id.clone(),
            super::super::ListingInFlight {
                outcome: Arc::new(tx),
                changed_meanwhile: std::collections::HashMap::new(),
            },
        );
        let parentless = openboxsync_core::box_api::BoxEntry {
            id: "f-no-parent".to_string(),
            item_type: "file".to_string(),
            name: "orphan.txt".to_string(),
            etag: Some("1".to_string()),
            sha1: None,
            size: Some(3),
            modified_at: None,
            content_modified_at: None,
            item_status: Some("active".to_string()),
            parent: None,
            path_collection: None,
        };
        folder.tell_listings_in_flight("f-no-parent", Some(&parentless));
        assert!(
            !folder.lock_listings()[&folder.root.box_folder_id]
                .changed_meanwhile
                .contains_key("f-no-parent"),
            "parent: None entry must not be recorded as deleted in listings_in_flight"
        );
    }

    #[test]
    fn test_decode_fuse_setattr_mtime_handles_pre_1970_overflow_and_invalid_nsec() {
        // Pre-1970 whole second (-1s = 1969-12-31T23:59:59Z)
        let (t, ns) = decode_fuse_setattr_mtime((-1i64) as u64, 0);
        assert_eq!(t, UNIX_EPOCH - Duration::from_secs(1));
        assert_eq!(ns, -1_000_000_000);

        // Pre-1970 with sub-second nanoseconds (-1s + 0.25s = -0.75s)
        let (t, ns) = decode_fuse_setattr_mtime((-1i64) as u64, 250_000_000);
        assert_eq!(t, UNIX_EPOCH - Duration::new(0, 750_000_000));
        assert_eq!(ns, -750_000_000);

        // Deep pre-1970 and extreme i64::MIN never panic or overflow
        let (t, ns) = decode_fuse_setattr_mtime((-86_400i64) as u64, 500_000_000);
        assert_eq!(t, UNIX_EPOCH - Duration::new(86_399, 500_000_000));
        assert_eq!(ns, -86_399_500_000_000);

        let (_, ns_min) = decode_fuse_setattr_mtime(i64::MIN as u64, 0);
        assert_eq!(ns_min, i64::MIN);
        let (_, ns_min_bad_nsec) = decode_fuse_setattr_mtime(i64::MIN as u64, u32::MAX);
        assert_eq!(ns_min_bad_nsec, i64::MIN);

        // Invalid mtimensec >= 1_000_000_000 clamps to 999_999_999 without panicking
        let (t_clamped, ns_clamped) = decode_fuse_setattr_mtime(1_700_000_000, 1_000_000_000);
        assert_eq!(
            t_clamped,
            UNIX_EPOCH + Duration::new(1_700_000_000, 999_999_999)
        );
        assert_eq!(ns_clamped, 1_700_000_000_999_999_999);
        let (t_max_nsec, ns_max_nsec) = decode_fuse_setattr_mtime(1_700_000_000, u32::MAX);
        assert_eq!(
            t_max_nsec,
            UNIX_EPOCH + Duration::new(1_700_000_000, 999_999_999)
        );
        assert_eq!(ns_max_nsec, 1_700_000_000_999_999_999);

        // Huge post-2262 timestamps saturate cleanly to i64::MAX instead of wrapping negative
        let (_, ns_2286) = decode_fuse_setattr_mtime(10_000_000_000u64, 123_456_789);
        assert_eq!(ns_2286, i64::MAX);
        let (_, ns_max) = decode_fuse_setattr_mtime(i64::MAX as u64, u32::MAX);
        assert_eq!(ns_max, i64::MAX);
    }

    #[tokio::test]
    async fn test_op_setattr_pre_1970_huge_2262_and_invalid_nsec_never_panics() {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, root_id) = (Arc::clone(&parts.store), parts.root.id);
        let (folder, _running) = unmounted_folder(parts);

        save_new(&folder, "dirty.txt", b"hello").await;
        save_new(&folder, ".scratch.swp", b"temp").await;
        let dirty_ino = folder.meta.lock().await.by_rel_path["dirty.txt"];
        let scratch_ino = folder.meta.lock().await.by_rel_path[".scratch.swp"];

        let cases = [
            ((-3600i64) as u64, 500_000_000u32),
            (1_700_000_000u64, 2_000_000_000u32),
            (10_000_000_000u64, 0u32),
            (i64::MAX as u64, u32::MAX),
        ];
        for ino in [dirty_ino, scratch_ino] {
            for (mtime, mtimensec) in cases {
                let req = FuseSetattrIn {
                    valid: FATTR_MTIME,
                    mtime,
                    mtimensec,
                    ..FuseSetattrIn::default()
                };
                let attr_out = folder.op_setattr(ino, &req).await.unwrap();
                if mtime == 10_000_000_000u64 {
                    assert_eq!(
                        attr_out.attr.mtime,
                        (i64::MAX / 1_000_000_000) as u64,
                        "post-2262 timestamp must clamp to i64::MAX seconds instead of wrapping"
                    );
                }
            }
        }
        let dirty_row = store
            .get_dirty_staging_by_rel_path(root_id, "dirty.txt")
            .unwrap()
            .unwrap();
        assert!(dirty_row.local_mtime_ns > 0);
    }

    #[tokio::test]
    async fn test_op_write_hot_path_does_not_lock_metadata_table() {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (folder, _running) = unmounted_folder(parts);

        // 1. Open a WritableStaging handle on a brand-new file.
        let created = folder
            .op_create(
                FUSE_ROOT_ID,
                "fast_write.txt",
                (libc::O_CREAT | libc::O_RDWR) as u32,
            )
            .await
            .unwrap();
        let writable_ino = created.entry.nodeid;
        let writable_fh = created.open.fh;

        // 2. Seed a remote file, open it O_RDWR (LazyReadWriteCloud), and promote it with 1 byte.
        save_new(&folder, "lazy_write.txt", b"seed").await;
        assert!(folder.flush_and_sync_inode_metadata("lazy_write.txt").await);
        let lazy_ino = folder
            .op_lookup(FUSE_ROOT_ID, "lazy_write.txt")
            .await
            .unwrap()
            .nodeid;
        let lazy_fh = folder
            .op_open(lazy_ino, libc::O_RDWR as u32, 0)
            .await
            .unwrap()
            .fh;
        folder.op_write(lazy_fh, 0, b"X").await.unwrap();

        // 3. Hold `folder.meta` across both hot-path `op_write` calls: neither may contend on it!
        {
            let _meta_guard = folder.meta.lock().await;
            let w1 = tokio::time::timeout(
                Duration::from_millis(500),
                folder.op_write(writable_fh, 0, b"zero-meta-lock"),
            )
            .await
            .expect("WritableStaging op_write must not contend on self.meta")
            .unwrap();
            assert_eq!(w1.size, 14);

            let w2 = tokio::time::timeout(
                Duration::from_millis(500),
                folder.op_write(lazy_fh, 1, b"-promoted-fast"),
            )
            .await
            .expect("promoted LazyReadWriteCloud op_write must not contend on self.meta")
            .unwrap();
            assert_eq!(w2.size, 14);
        }

        // Verify live attributes and written bytes are intact.
        let attr1 = folder.op_getattr(writable_ino).await.unwrap();
        assert_eq!(attr1.attr.size, 14);
        let attr2 = folder.op_getattr(lazy_ino).await.unwrap();
        assert_eq!(attr2.attr.size, 15);

        let (_tx, rx1) = tokio::sync::watch::channel(false);
        assert_eq!(
            folder.op_read(writable_fh, 0, 64, 0, rx1).await.unwrap(),
            b"zero-meta-lock"
        );
        let (_tx2, rx2) = tokio::sync::watch::channel(false);
        assert_eq!(
            folder.op_read(lazy_fh, 0, 64, 0, rx2).await.unwrap(),
            b"X-promoted-fast"
        );

        folder.op_release(writable_fh).await.unwrap();
        folder.op_release(lazy_fh).await.unwrap();
    }
}
