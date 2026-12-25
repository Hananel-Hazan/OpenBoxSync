//! `RENAME` / `RENAME2` orchestration and open-handle retargeting across scratch, dirty, and remote backings.

use super::super::protocol::{
    box_api_err_to_errno, hydration_err_to_errno, io_err_to_errno, FUSE_ROOT_ID, RENAME_EXCHANGE,
    RENAME_NOREPLACE,
};
use super::super::VIRTUAL_NOINDEX_FILENAME;
use super::replaced_files::{GoneFile, OldFileOnBox};
use super::{OnlineOnlyFs, OpenFileHandle, EVICTED_NODE_ERRNO, FAST_INLINE_FLUSH_BUDGET};
use openboxsync_core::box_api::BoxApiError;
use openboxsync_core::db::{DbError, DirtyStagingFile};
use openboxsync_core::hydration::{HydrationError, RemoteFileSpec};
use openboxsync_core::startup::{LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::parse_rfc3339_to_system_time;
use openboxsync_core::virtual_fs::{
    current_unix_ns, join_rel, normalize_rel, InodeRecord, NodeBacking,
};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::UNIX_EPOCH;
use tokio::sync::Mutex;

enum RenameError {
    Errno(i32),
    /// The unsent copy that was to be renamed is gone: the file is an ordinary one on Box now.
    UploadJustFinished,
}

impl From<i32> for RenameError {
    fn from(errno: i32) -> Self {
        Self::Errno(errno)
    }
}

struct RenameCtx {
    src_rec: InodeRecord,
    new_parent_ino: u64,
    new_name: String,
    dst_rel: String,
    dst_parent_box_id: String,
    dst_rec_opt: Option<InodeRecord>,
    dst_is_ignored: bool,
    dst_target_spec: Option<RemoteFileSpec>,
}

impl OnlineOnlyFs {
    pub(super) async fn op_rename(
        self: &Arc<Self>,
        old_parent_ino: u64,
        old_name: &str,
        new_parent_ino: u64,
        new_name: &str,
        flags: u32,
    ) -> Result<(), i32> {
        const ATTEMPTS: usize = 3;
        for _ in 0..ATTEMPTS {
            let renamed = self
                .try_rename(old_parent_ino, old_name, new_parent_ino, new_name, flags)
                .await;
            match renamed {
                Ok(()) => return Ok(()),
                Err(RenameError::Errno(errno)) => return Err(errno),
                Err(RenameError::UploadJustFinished) => self.refresh_overlay_async().await,
            }
        }
        Err(libc::EIO)
    }

    async fn try_rename(
        self: &Arc<Self>,
        old_parent_ino: u64,
        old_name: &str,
        new_parent_ino: u64,
        new_name: &str,
        flags: u32,
    ) -> Result<(), RenameError> {
        if (flags & RENAME_EXCHANGE) != 0 {
            return Err(libc::EINVAL.into());
        }
        if old_name.is_empty()
            || new_name.is_empty()
            || old_name.contains('/')
            || new_name.contains('/')
        {
            return Err(libc::EINVAL.into());
        }
        if (old_parent_ino == FUSE_ROOT_ID
            && (old_name == VIRTUAL_NOINDEX_FILENAME
                || old_name == ROOT_MARKER_FILENAME
                || old_name == LEGACY_ROOT_MARKER_FILENAME))
            || (new_parent_ino == FUSE_ROOT_ID
                && (new_name == VIRTUAL_NOINDEX_FILENAME
                    || new_name == ROOT_MARKER_FILENAME
                    || new_name == LEGACY_ROOT_MARKER_FILENAME))
        {
            return Err(libc::EACCES.into());
        }
        if old_parent_ino == new_parent_ino && old_name == new_name {
            return Ok(());
        }

        let _old_pin = self.pins.pin_listing(old_parent_ino);
        let _new_pin = self.pins.pin_listing(new_parent_ino);
        let _ = self.ensure_folder_loaded(old_parent_ino).await?;
        if new_parent_ino != old_parent_ino {
            let _ = self.ensure_folder_loaded(new_parent_ino).await?;
        }

        let (src_rec, dst_parent_rel, dst_parent_box_id, dst_rec_opt) = {
            let meta = self.meta.lock().await;
            let old_p = meta.get(old_parent_ino).ok_or(EVICTED_NODE_ERRNO)?;
            let new_p = meta.get(new_parent_ino).ok_or(EVICTED_NODE_ERRNO)?;
            if !old_p.is_dir() || !new_p.is_dir() {
                return Err(libc::ENOTDIR.into());
            }
            let src_rel = join_rel(&old_p.rel_path, old_name);
            let dst_rel = join_rel(&new_p.rel_path, new_name);
            let src_ino = meta
                .by_rel_path
                .get(&src_rel)
                .copied()
                .ok_or(libc::ENOENT)?;
            let src = meta
                .get(src_ino)
                .filter(|r| !r.unlinked)
                .cloned()
                .ok_or(libc::ENOENT)?;
            let dst = meta
                .by_rel_path
                .get(&dst_rel)
                .and_then(|&ino| meta.get(ino))
                .filter(|r| !r.unlinked)
                .cloned();
            let dst_p_box = match &new_p.backing {
                NodeBacking::RemoteFolder { box_id, .. } => box_id.clone(),
                NodeBacking::LocalScratchFolder { .. } => String::new(),
                _ => return Err(libc::ENOTDIR.into()),
            };
            (src, new_p.rel_path.clone(), dst_p_box, dst)
        };

        if let Some(ref dst_rec) = dst_rec_opt {
            if (flags & RENAME_NOREPLACE) != 0 {
                return Err(libc::EEXIST.into());
            }
            if src_rec.is_dir() && !dst_rec.is_dir() {
                return Err(libc::ENOTDIR.into());
            }
            if !src_rec.is_dir() && dst_rec.is_dir() {
                return Err(libc::EISDIR.into());
            }
        }

        let dst_rel = join_rel(&dst_parent_rel, new_name);
        let ignore = self.current_ignore_filter();
        let dst_is_ignored =
            dst_parent_box_id.is_empty() || ignore.should_ignore_local(&dst_rel, src_rec.is_dir());

        self.cancel_pending_new_flush(&src_rec.rel_path);
        self.cancel_pending_new_flush(&dst_rel);

        let mut dst_target_spec = dst_rec_opt
            .as_ref()
            .and_then(|d| d.remote_file_spec(self.root.id))
            .or_else(|| {
                self.overlay.get_dirty_by_rel(&dst_rel).and_then(|d| {
                    d.box_file_id.map(|bid| RemoteFileSpec {
                        sync_root_id: self.root.id,
                        box_file_id: bid,
                        parent_box_id: d.parent_box_id,
                        rel_path: dst_rel.clone(),
                        size: d.size.max(0) as u64,
                        sha1: d.base_sha1,
                        etag: d.base_etag,
                        content_modified_at: d.content_modified_at,
                    })
                })
            });

        if dst_rec_opt.is_none() && !dst_is_ignored && !src_rec.is_dir() {
            dst_target_spec = self.take_back_replaced(&dst_rel, &dst_parent_box_id).await;
        }
        let taken_back = match &dst_rec_opt {
            None => dst_target_spec.clone(),
            Some(_) => None,
        };

        let ctx = RenameCtx {
            src_rec,
            new_parent_ino,
            new_name: new_name.to_string(),
            dst_rel,
            dst_parent_box_id,
            dst_rec_opt,
            dst_is_ignored,
            dst_target_spec,
        };

        if let NodeBacking::LocalScratchFolder { modified_ns } = ctx.src_rec.backing {
            return Ok(self.rename_local_scratch_folder(&ctx, modified_ns).await?);
        }
        if let NodeBacking::LocalScratchFile {
            ref scratch_path,
            size,
            modified_ns,
        } = ctx.src_rec.backing
        {
            return Ok(self
                .rename_local_scratch_file(&ctx, scratch_path, size, modified_ns)
                .await?);
        }
        if !ctx.src_rec.is_dir()
            && self
                .overlay
                .get_dirty_by_rel(&ctx.src_rec.rel_path)
                .is_some()
        {
            let renamed = self.rename_dirty_staged_file(&ctx).await;
            if let (Err(RenameError::UploadJustFinished), Some(spec)) = (&renamed, taken_back) {
                // For the next attempt.
                let gone = GoneFile {
                    parent_box_id: ctx.dst_parent_box_id,
                    on_box: OldFileOnBox::StillThere(spec),
                    scratch_copy: None,
                };
                self.just_gone.note(&ctx.dst_rel, gone);
            }
            return renamed;
        }
        if let Some(src_spec) = ctx.src_rec.remote_file_spec(self.root.id) {
            if ctx.dst_is_ignored {
                // Such a file stays on this computer only, so its content has to be here first.
                let copy = self
                    .hydration
                    .open_writable_existing(&src_spec, false)
                    .await;
                let copied = copy.and_then(|copy| copy.sync_and_close());
                self.refresh_overlay_async().await;
                copied.map_err(hydration_err_to_errno)?;
                let renamed = self.rename_dirty_staged_file(&ctx).await;
                let (root_id, rel) = (self.root.id, &ctx.src_rec.rel_path);
                if renamed.is_err() && self.hydration.writer_count_for_path(root_id, rel) == 0 {
                    // It was not edited, so there is nothing to upload.
                    let id = Some(src_spec.box_file_id.as_str());
                    let _ = self.hydration.discard_dirty_staging(root_id, rel, id).await;
                    self.refresh_overlay_async().await;
                }
                return renamed;
            }
            return Ok(self.rename_remote_file(&ctx, src_spec).await?);
        }
        if let NodeBacking::RemoteFolder { box_id, etag, .. } = &ctx.src_rec.backing {
            return Ok(self
                .rename_remote_folder(&ctx, box_id, etag.as_deref())
                .await?);
        }

        Err(libc::EINVAL.into())
    }

    async fn rename_local_scratch_folder(
        &self,
        ctx: &RenameCtx,
        modified_ns: i64,
    ) -> Result<(), i32> {
        if ctx.dst_is_ignored {
            let mut meta = self.meta.lock().await;
            if let Some(ref dst) = ctx.dst_rec_opt {
                let dst_has_children =
                    meta.children_by_parent
                        .get(&dst.ino)
                        .is_some_and(|children| {
                            children.iter().any(|&c_ino| {
                                c_ino != dst.ino
                                    && meta.inodes.get(&c_ino).is_some_and(|r| !r.unlinked)
                            })
                        });
                if dst_has_children {
                    return Err(libc::ENOTEMPTY);
                }
            }
            meta.rebind_inode_on_rename(
                ctx.src_rec.ino,
                ctx.new_parent_ino,
                ctx.new_name.clone(),
                ctx.dst_rel.clone(),
                NodeBacking::LocalScratchFolder { modified_ns },
            );
            meta.rewrite_descendant_paths(&ctx.src_rec.rel_path, &ctx.dst_rel);
            return Ok(());
        }

        let created = self
            .client
            .create_folder(&ctx.dst_parent_box_id, &ctx.new_name)
            .await
            .map_err(box_api_err_to_errno)?;
        self.tell_listings_in_flight(&created.id, Some(&created));
        let mut meta = self.meta.lock().await;
        meta.rebind_inode_on_rename(
            ctx.src_rec.ino,
            ctx.new_parent_ino,
            created.name,
            ctx.dst_rel.clone(),
            NodeBacking::RemoteFolder {
                box_id: created.id,
                etag: created.etag,
                modified_ns: current_unix_ns(),
            },
        );
        meta.rewrite_descendant_paths(&ctx.src_rec.rel_path, &ctx.dst_rel);
        Ok(())
    }

    async fn rename_local_scratch_file(
        self: &Arc<Self>,
        ctx: &RenameCtx,
        scratch_path: &Path,
        size: u64,
        modified_ns: i64,
    ) -> Result<(), i32> {
        if ctx.dst_is_ignored {
            let mut meta = self.meta.lock().await;
            if let Some(ref dst) = ctx.dst_rec_opt {
                if let NodeBacking::LocalScratchFile {
                    scratch_path: ref old_scr,
                    ..
                } = dst.backing
                {
                    let _ = fs::remove_file(old_scr);
                }
            }
            let new_ino = meta.rebind_inode_on_rename(
                ctx.src_rec.ino,
                ctx.new_parent_ino,
                ctx.new_name.clone(),
                ctx.dst_rel.clone(),
                NodeBacking::LocalScratchFile {
                    scratch_path: scratch_path.to_path_buf(),
                    size,
                    modified_ns,
                },
            );
            drop(meta);
            self.retarget_open_handle_inos_and_paths(
                ctx.src_rec.ino,
                new_ino,
                &ctx.src_rec.rel_path,
                &ctx.dst_rel,
            )
            .await;
            return Ok(());
        }

        // Distinguish a still-open scratch handle (`QSaveFile`, which renames before `close()`)
        // from an already-`FUSE_FLUSH`ed handle whose asynchronous kernel `FUSE_RELEASE` is
        // merely still in flight after `close()` returned (`GIO` `.goutputstream-*`).
        let has_active_open_scratch = self
            .has_unflushed_open_scratch_handle(ctx.src_rec.ino)
            .await;
        let adopt_src_path = if has_active_open_scratch {
            let copy_path = self
                .hydration
                .create_scratch_file(self.root.id)
                .await
                .map_err(hydration_err_to_errno)?;
            let src_for_copy = scratch_path.to_path_buf();
            let dst_for_copy = copy_path.clone();
            let copy_res =
                tokio::task::spawn_blocking(move || fs::copy(&src_for_copy, &dst_for_copy))
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))
                    .and_then(|r| r);
            if let Err(err) = copy_res {
                let rm_copy = copy_path.clone();
                let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_copy)).await;
                return Err(io_err_to_errno(err));
            }
            copy_path
        } else {
            scratch_path.to_path_buf()
        };

        let adopted = match self
            .hydration
            .adopt_scratch_into_dirty_staging(
                self.root.id,
                &ctx.dst_parent_box_id,
                &ctx.dst_rel,
                &adopt_src_path,
                ctx.dst_target_spec.as_ref(),
            )
            .await
        {
            Ok(row) => row,
            Err(err) => {
                if has_active_open_scratch {
                    let rm_copy = adopt_src_path.clone();
                    let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_copy)).await;
                }
                return Err(hydration_err_to_errno(err));
            }
        };
        self.refresh_overlay_async().await;

        let (new_ino, prev_open) = {
            let mut meta = self.meta.lock().await;
            let prev_open = meta
                .get(ctx.src_rec.ino)
                .map(|r| r.open_handles)
                .unwrap_or(0);
            let backing = if let Some(ref spec) = ctx.dst_target_spec {
                NodeBacking::RemoteFile {
                    box_id: spec.box_file_id.clone(),
                    parent_box_id: ctx.dst_parent_box_id.clone(),
                    size: adopted.size.max(0) as u64,
                    sha1: spec.sha1.clone(),
                    etag: spec.etag.clone(),
                    content_modified_at: adopted.content_modified_at.clone(),
                    modified_ns: adopted.local_mtime_ns,
                }
            } else {
                NodeBacking::LocalDirtyOnlyFile {
                    parent_box_id: ctx.dst_parent_box_id.clone(),
                }
            };
            let up_ino = meta.rebind_inode_on_rename(
                ctx.src_rec.ino,
                ctx.new_parent_ino,
                ctx.new_name.clone(),
                ctx.dst_rel.clone(),
                backing,
            );
            (up_ino, prev_open)
        };

        if has_active_open_scratch {
            let rm_path = scratch_path.to_path_buf();
            let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_path)).await;
            self.promote_open_scratch_handles_to_staging(
                ctx.src_rec.ino,
                new_ino,
                &ctx.dst_rel,
                &ctx.dst_parent_box_id,
                ctx.dst_target_spec.as_ref(),
            )
            .await;
        } else {
            if prev_open > 0 {
                self.retarget_open_handle_inos_and_paths(
                    ctx.src_rec.ino,
                    new_ino,
                    &ctx.src_rec.rel_path,
                    &ctx.dst_rel,
                )
                .await;
            }
            let _ = self
                .run_flush_with_fast_budget(&ctx.dst_rel, FAST_INLINE_FLUSH_BUDGET)
                .await;
        }
        Ok(())
    }

    async fn rename_dirty_staged_file(
        self: &Arc<Self>,
        ctx: &RenameCtx,
    ) -> Result<(), RenameError> {
        if ctx.dst_is_ignored {
            let scr_path = self
                .hydration
                .create_scratch_file(self.root.id)
                .await
                .map_err(hydration_err_to_errno)?;
            let src_d = self
                .overlay
                .get_dirty_by_rel(&ctx.src_rec.rel_path)
                .or_else(|| {
                    self.store
                        .get_dirty_staging_by_rel_path(self.root.id, &ctx.src_rec.rel_path)
                        .ok()
                        .flatten()
                });
            let Some(src_d) = src_d else {
                let rm_scr = scr_path.clone();
                let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_scr)).await;
                return Err(RenameError::UploadJustFinished);
            };
            let src_staging = src_d.staging_path.clone();
            let dst_scr = scr_path.clone();
            let copy = move || {
                fs::copy(&src_staging, &dst_scr)?;
                fs::File::open(&dst_scr)?.sync_all()
            };
            let copy_res = tokio::task::spawn_blocking(copy)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))
                .and_then(|r| r);
            if let Err(err) = copy_res {
                self.hydration.remove_scratch_file(&scr_path).await;
                if err.kind() == io::ErrorKind::NotFound {
                    return Err(RenameError::UploadJustFinished);
                }
                return Err(io_err_to_errno(err).into());
            }
            // From here on this may be the only copy.
            self.hydration
                .note_scratch_origin(&scr_path, &ctx.src_rec.rel_path)
                .await;
            let on_box = match self.take_off_box(ctx, &src_d).await {
                Ok(on_box) => on_box,
                Err(err) => {
                    self.hydration.remove_scratch_file(&scr_path).await;
                    return Err(err);
                }
            };
            if let Err(errno) = self
                .demote_open_handles_to_local_scratch(ctx.src_rec.ino, &scr_path)
                .await
            {
                if let OldFileOnBox::InTrash(spec) = &on_box {
                    if let Ok(entry) = self.client.restore_file(&spec.box_file_id).await {
                        self.tell_listings_in_flight(&entry.id, Some(&entry));
                    }
                }
                self.hydration.remove_scratch_file(&scr_path).await;
                return Err(errno.into());
            }
            let _ = self
                .hydration
                .discard_dirty_staging(self.root.id, &ctx.src_rec.rel_path, None)
                .await;
            let gone = GoneFile {
                parent_box_id: src_d.parent_box_id.clone(),
                on_box,
                scratch_copy: Some(scr_path.clone()),
            };
            self.just_gone.note(&ctx.src_rec.rel_path, gone);
            self.refresh_overlay_async().await;
            let meta_path = scr_path.clone();
            let scr_len = tokio::task::spawn_blocking(move || {
                fs::metadata(&meta_path).map(|m| m.len()).unwrap_or(0)
            })
            .await
            .unwrap_or(0);
            let mut meta = self.meta.lock().await;
            meta.rebind_inode_on_rename(
                ctx.src_rec.ino,
                ctx.new_parent_ino,
                ctx.new_name.clone(),
                ctx.dst_rel.clone(),
                NodeBacking::LocalScratchFile {
                    scratch_path: scr_path,
                    size: scr_len,
                    modified_ns: current_unix_ns(),
                },
            );
            return Ok(());
        }

        let prev_writers = self
            .retarget_open_writers(ctx.src_rec.ino, &ctx.dst_rel, ctx.dst_target_spec.is_none())
            .await;

        let (mut rebound, superseded_remote_id) = match self
            .hydration
            .rebind_dirty_staging_target(
                self.root.id,
                &ctx.src_rec.rel_path,
                &ctx.dst_rel,
                &ctx.dst_parent_box_id,
                ctx.dst_target_spec.as_ref(),
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                self.restore_retargeted_open_writers(prev_writers).await;
                return Err(match err {
                    HydrationError::Db(DbError::NotFound(_)) => RenameError::UploadJustFinished,
                    err => hydration_err_to_errno(err).into(),
                });
            }
        };
        self.refresh_overlay_async().await;

        if ctx.dst_target_spec.is_none() {
            // Sent together with the content when Box is out of reach now.
            if let Ok(Some(moved)) = self.hydration.send_move_of_edit(&mut rebound).await {
                self.tell_listings_in_flight(&moved.id, Some(&moved));
            }
        }

        let new_ino = {
            let mut meta = self.meta.lock().await;
            let backing = if let Some(ref bid) = rebound.box_file_id {
                NodeBacking::RemoteFile {
                    box_id: bid.clone(),
                    parent_box_id: ctx.dst_parent_box_id.clone(),
                    size: rebound.size.max(0) as u64,
                    sha1: rebound.base_sha1.clone(),
                    etag: rebound.base_etag.clone(),
                    content_modified_at: rebound.content_modified_at.clone(),
                    modified_ns: rebound.local_mtime_ns,
                }
            } else {
                NodeBacking::LocalDirtyOnlyFile {
                    parent_box_id: ctx.dst_parent_box_id.clone(),
                }
            };
            meta.rebind_inode_on_rename(
                ctx.src_rec.ino,
                ctx.new_parent_ino,
                ctx.new_name.clone(),
                ctx.dst_rel.clone(),
                backing,
            )
        };
        self.retarget_open_handle_inos_and_paths(
            ctx.src_rec.ino,
            new_ino,
            &ctx.src_rec.rel_path,
            &ctx.dst_rel,
        )
        .await;

        if let Some(old_bid) = superseded_remote_id {
            if self.client.delete_file(&old_bid, None).await.is_ok() {
                self.tell_listings_in_flight(&old_bid, None);
            }
        }
        if self
            .hydration
            .writer_count_for_path(self.root.id, &ctx.dst_rel)
            == 0
        {
            let _ = self
                .run_flush_with_fast_budget(&ctx.dst_rel, FAST_INLINE_FLUSH_BUDGET)
                .await;
        }
        Ok(())
    }

    /// Deletes a file on Box that is getting a name here that is never synced.
    async fn take_off_box(
        &self,
        ctx: &RenameCtx,
        src: &DirtyStagingFile,
    ) -> Result<OldFileOnBox, RenameError> {
        let Some(box_file_id) = src.box_file_id.clone() else {
            return Ok(OldFileOnBox::Never);
        };
        let spec = RemoteFileSpec {
            sync_root_id: self.root.id,
            box_file_id,
            parent_box_id: src.parent_box_id.clone(),
            rel_path: ctx.src_rec.rel_path.clone(),
            size: src.size.max(0) as u64,
            sha1: src.base_sha1.clone(),
            etag: src.base_etag.clone(),
            content_modified_at: src.content_modified_at.clone(),
        };
        let deleted = self
            .client
            .delete_file(&spec.box_file_id, spec.etag.as_deref())
            .await;
        match deleted {
            Ok(()) => {
                self.tell_listings_in_flight(&spec.box_file_id, None);
                Ok(OldFileOnBox::InTrash(spec))
            }
            Err(BoxApiError::NotFound(_)) => {
                self.tell_listings_in_flight(&spec.box_file_id, None);
                Ok(OldFileOnBox::Never)
            }
            // Then the rename only makes a copy. The old file stays on Box, or gets a new version
            // when the program saves under its name now.
            Err(err) if err.is_box_unreachable() => Ok(OldFileOnBox::StillThere(spec)),
            Err(err) => {
                let now = self
                    .store
                    .get_dirty_staging_by_rel_path(self.root.id, &spec.rel_path);
                let is_still_unsent = now
                    .ok()
                    .flatten()
                    .is_some_and(|now| now.id == src.id && now.base_etag == src.base_etag);
                if is_still_unsent {
                    Err(box_api_err_to_errno(err).into())
                } else {
                    Err(RenameError::UploadJustFinished)
                }
            }
        }
    }

    async fn rename_remote_file_overwrite(
        &self,
        ctx: &RenameCtx,
        src_spec: &RemoteFileSpec,
        target_spec: &RemoteFileSpec,
    ) -> Result<(), i32> {
        let dst_has_dirty = self.overlay.get_dirty_by_rel(&ctx.dst_rel).is_some()
            || self
                .store
                .get_dirty_staging_by_rel_path(self.root.id, &ctx.dst_rel)
                .ok()
                .flatten()
                .is_some();

        let w = self
            .hydration
            .open_writable_existing(src_spec, false)
            .await
            .map_err(hydration_err_to_errno)?;
        let src_dirty = match w.sync_and_close() {
            Ok(d) => d,
            Err(err) => {
                let _ = self
                    .hydration
                    .discard_dirty_staging(
                        self.root.id,
                        &ctx.src_rec.rel_path,
                        Some(&src_spec.box_file_id),
                    )
                    .await;
                self.refresh_overlay_async().await;
                return Err(hydration_err_to_errno(err));
            }
        };

        if dst_has_dirty {
            // Preserve `dst_rel`'s existing uncommitted dirty edits intact unless the
            // remote overwrite of `target_spec.box_file_id` actually succeeds on Box!
            let up_res = openboxsync_core::transfers::upload_file_smart(
                &self.client,
                &self.store,
                &openboxsync_core::transfers::UploadRequest {
                    sync_root_id: self.root.id,
                    rel_path: &ctx.dst_rel,
                    parent_folder_id: &ctx.dst_parent_box_id,
                    existing_file_id: Some(&target_spec.box_file_id),
                    if_match_etag: target_spec.etag.as_deref(),
                    local_path: Path::new(&src_dirty.staging_path),
                    content_modified_at: src_dirty.content_modified_at.as_deref(),
                },
                &self.hydration.config().transfer_config,
            )
            .await;
            let _ = self
                .hydration
                .discard_dirty_staging(
                    self.root.id,
                    &ctx.src_rec.rel_path,
                    Some(&src_spec.box_file_id),
                )
                .await;
            let up = match up_res {
                Ok(up) => up,
                Err(_) => {
                    self.refresh_overlay_async().await;
                    return Err(libc::EIO);
                }
            };
            let _ = self
                .hydration
                .discard_dirty_staging(self.root.id, &ctx.dst_rel, Some(&target_spec.box_file_id))
                .await;
            self.hydration
                .invalidate_file_blocks_except_etag(&up.entry.id, up.entry.etag.as_deref());
            let _ = self
                .store
                .delete_rejected_upload(self.root.id, &ctx.dst_rel);
            self.tell_listings_in_flight(&up.entry.id, Some(&up.entry));
            self.update_inode_from_uploaded_entry(&ctx.dst_rel, &up.entry)
                .await;
        } else {
            if let Err(err) = self
                .hydration
                .rebind_dirty_staging_target(
                    self.root.id,
                    &ctx.src_rec.rel_path,
                    &ctx.dst_rel,
                    &ctx.dst_parent_box_id,
                    Some(target_spec),
                )
                .await
            {
                let _ = self
                    .hydration
                    .discard_dirty_staging(
                        self.root.id,
                        &ctx.src_rec.rel_path,
                        Some(&src_spec.box_file_id),
                    )
                    .await;
                self.refresh_overlay_async().await;
                return Err(hydration_err_to_errno(err));
            }
            self.refresh_overlay_async().await;
            // Upload overwrite to `target_spec.box_file_id` and delete `src_spec` atomically;
            // if offline, discard temporary staging on `dst` and return EIO instead of leaving
            // duplicate `src` + `dst` files (`mv` -> `cp` corruption).
            if !self.flush_and_sync_inode_metadata(&ctx.dst_rel).await {
                let _ = self
                    .hydration
                    .discard_dirty_staging(
                        self.root.id,
                        &ctx.dst_rel,
                        Some(&target_spec.box_file_id),
                    )
                    .await;
                self.refresh_overlay_async().await;
                return Err(libc::EIO);
            }
        }
        let deleted = self
            .client
            .delete_file(&src_spec.box_file_id, src_spec.etag.as_deref())
            .await;
        if deleted.is_ok() {
            self.tell_listings_in_flight(&src_spec.box_file_id, None);
        }
        let _ = self
            .hydration
            .unpin_item(self.root.id, &src_spec.box_file_id)
            .await;
        self.refresh_overlay_async().await;
        let mut meta = self.meta.lock().await;
        let target_backing = meta
            .by_box_id
            .get(&target_spec.box_file_id)
            .and_then(|&ino| meta.get(ino))
            .map(|r| r.backing.clone())
            .unwrap_or(NodeBacking::RemoteFile {
                box_id: target_spec.box_file_id.clone(),
                parent_box_id: ctx.dst_parent_box_id.clone(),
                size: src_spec.size,
                sha1: src_spec.sha1.clone(),
                etag: None,
                content_modified_at: src_spec.content_modified_at.clone(),
                modified_ns: current_unix_ns(),
            });
        meta.rebind_inode_on_rename(
            ctx.src_rec.ino,
            ctx.new_parent_ino,
            ctx.new_name.clone(),
            ctx.dst_rel.clone(),
            target_backing,
        );
        Ok(())
    }

    async fn rename_remote_file(
        &self,
        ctx: &RenameCtx,
        src_spec: RemoteFileSpec,
    ) -> Result<(), i32> {
        if ctx.dst_is_ignored || ctx.dst_parent_box_id.is_empty() {
            return Err(libc::EXDEV);
        }
        if let Some(ref target_spec) = ctx.dst_target_spec {
            return self
                .rename_remote_file_overwrite(ctx, &src_spec, target_spec)
                .await;
        }

        let moved = self
            .client
            .move_or_rename_file(
                &src_spec.box_file_id,
                Some(&ctx.dst_parent_box_id),
                Some(&ctx.new_name),
                src_spec.etag.as_deref(),
            )
            .await
            .map_err(box_api_err_to_errno)?;
        self.tell_listings_in_flight(&moved.id, Some(&moved));

        // Keep `pinned_items.rel_path` synchronized when a pinned clean RemoteFile is renamed/moved!
        if self
            .store
            .rebind_pinned_items_prefix(self.root.id, &ctx.src_rec.rel_path, &ctx.dst_rel)
            .is_ok_and(|cnt| cnt > 0)
        {
            self.refresh_overlay_async().await;
        }

        let mod_ns = moved
            .effective_modified_at()
            .and_then(parse_rfc3339_to_system_time)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or_else(current_unix_ns);

        let moved_cmod = moved.effective_modified_at().map(str::to_string);
        let mut meta = self.meta.lock().await;
        meta.rebind_inode_on_rename(
            ctx.src_rec.ino,
            ctx.new_parent_ino,
            moved.name.clone(),
            ctx.dst_rel.clone(),
            NodeBacking::RemoteFile {
                box_id: moved.id.clone(),
                parent_box_id: ctx.dst_parent_box_id.clone(),
                size: moved.size.unwrap_or(src_spec.size),
                sha1: moved.sha1.or(src_spec.sha1),
                etag: moved.etag,
                content_modified_at: moved_cmod,
                modified_ns: mod_ns,
            },
        );
        Ok(())
    }

    async fn rename_remote_folder(
        &self,
        ctx: &RenameCtx,
        box_id: &str,
        etag: Option<&str>,
    ) -> Result<(), i32> {
        if ctx.dst_is_ignored || ctx.dst_parent_box_id.is_empty() {
            return Err(libc::EXDEV);
        }
        let moved = self
            .client
            .move_or_rename_folder(
                box_id,
                Some(&ctx.dst_parent_box_id),
                Some(&ctx.new_name),
                etag,
            )
            .await
            .map_err(box_api_err_to_errno)?;
        self.tell_listings_in_flight(&moved.id, Some(&moved));

        let _ = self
            .hydration
            .rebind_dirty_staging_prefix(self.root.id, &ctx.src_rec.rel_path, &ctx.dst_rel)
            .await;
        self.refresh_overlay_async().await;
        self.rewrite_pending_new_flushes_prefix(&ctx.src_rec.rel_path, &ctx.dst_rel);
        self.retarget_open_writers_under_prefix(&ctx.src_rec.rel_path, &ctx.dst_rel)
            .await;

        let neg_invals = {
            let mut meta = self.meta.lock().await;
            meta.rebind_inode_on_rename(
                ctx.src_rec.ino,
                ctx.new_parent_ino,
                moved.name,
                ctx.dst_rel.clone(),
                NodeBacking::RemoteFolder {
                    box_id: moved.id,
                    etag: moved.etag,
                    modified_ns: current_unix_ns(),
                },
            );
            meta.rewrite_descendant_paths(&ctx.src_rec.rel_path, &ctx.dst_rel);
            meta.invalidate_all_dirs()
        };
        self.push_kernel_entry_invalidations(neg_invals);
        Ok(())
    }

    async fn demote_open_handles_to_local_scratch(
        &self,
        target_ino: u64,
        scr_path: &Path,
    ) -> Result<(), i32> {
        let mut handles = self.file_handles.lock().await;
        let matching: Vec<(u64, bool)> = handles
            .iter()
            .filter_map(|(&fh, h)| match h {
                OpenFileHandle::WritableStaging { ino, .. }
                | OpenFileHandle::LazyReadWriteCloud { ino, .. }
                    if *ino == target_ino =>
                {
                    Some((fh, true))
                }
                OpenFileHandle::ReadOnlyLocalDirty { ino, .. }
                | OpenFileHandle::ReadOnlyCloud { ino, .. }
                    if *ino == target_ino =>
                {
                    Some((fh, false))
                }
                _ => None,
            })
            .collect();

        if matching.is_empty() {
            return Ok(());
        }

        let mut reopened: Vec<(u64, fs::File, bool)> = Vec::with_capacity(matching.len());
        for (fh, writable) in matching {
            let mut opts = OpenOptions::new();
            opts.read(true).write(writable);
            let f = opts.open(scr_path).map_err(io_err_to_errno)?;
            reopened.push((fh, f, writable));
        }

        let mut writers = Vec::new();
        for (fh, file, writable) in reopened {
            let Some(handle) = handles.get_mut(&fh) else {
                continue;
            };
            match handle {
                OpenFileHandle::WritableStaging { writer, .. } => {
                    writers.push(Arc::clone(writer));
                }
                OpenFileHandle::LazyReadWriteCloud {
                    spec,
                    promoted_writer,
                    ..
                } => {
                    writers.push(Arc::clone(promoted_writer));
                    self.hydration
                        .unregister_open_cloud_reader(&spec.box_file_id);
                }
                OpenFileHandle::ReadOnlyCloud { spec, .. } => {
                    self.hydration
                        .unregister_open_cloud_reader(&spec.box_file_id);
                }
                OpenFileHandle::ReadOnlyLocalDirty { .. } => {}
                _ => continue,
            }
            *handle = OpenFileHandle::LocalScratch {
                ino: target_ino,
                file: Arc::new(StdMutex::new(file)),
                writable,
                flushed: Arc::new(AtomicBool::new(!writable)),
            };
        }
        drop(handles);
        for writer in writers {
            if let Some(w) = writer.lock().await.take() {
                w.close_discarded();
            }
        }
        Ok(())
    }

    async fn has_unflushed_open_scratch_handle(&self, target_ino: u64) -> bool {
        let handles = self.file_handles.lock().await;
        handles.values().any(|h| {
            matches!(
                h,
                OpenFileHandle::LocalScratch {
                    ino,
                    writable: true,
                    flushed,
                    ..
                } if *ino == target_ino && !flushed.load(Ordering::SeqCst)
            )
        })
    }

    async fn promote_open_scratch_handles_to_staging(
        &self,
        old_ino: u64,
        new_ino: u64,
        dst_rel: &str,
        dst_parent_box_id: &str,
        dst_target_spec: Option<&RemoteFileSpec>,
    ) {
        let scratch: Vec<(u64, bool)> = {
            let handles = self.file_handles.lock().await;
            handles
                .iter()
                .filter_map(|(&fh, handle)| match handle {
                    OpenFileHandle::LocalScratch { ino, writable, .. } if *ino == old_ino => {
                        Some((fh, *writable))
                    }
                    _ => None,
                })
                .collect()
        };
        for (fh, writable) in scratch {
            if !writable {
                let staging_file = self
                    .overlay
                    .get_dirty_by_rel(dst_rel)
                    .or_else(|| {
                        self.store
                            .get_dirty_staging_by_rel_path(self.root.id, dst_rel)
                            .ok()
                            .flatten()
                    })
                    .and_then(|d| fs::File::open(&d.staging_path).ok())
                    .map(|f| Arc::new(StdMutex::new(f)));
                if let Some(handle) = self.file_handles.lock().await.get_mut(&fh) {
                    *handle = OpenFileHandle::ReadOnlyLocalDirty {
                        ino: new_ino,
                        rel_path: Arc::new(StdRwLock::new(normalize_rel(dst_rel))),
                        staging_file,
                    };
                }
                continue;
            }
            let opened_res = if let Some(spec) = dst_target_spec {
                self.hydration.open_writable_existing(spec, false).await
            } else {
                self.hydration
                    .open_writable_new(self.root.id, dst_parent_box_id, dst_rel, false)
                    .await
            };
            let Ok(w) = opened_res else {
                continue;
            };
            if let Some(handle) = self.file_handles.lock().await.get_mut(&fh) {
                *handle = OpenFileHandle::WritableStaging {
                    ino: new_ino,
                    writer: Arc::new(Mutex::new(Some(w))),
                    is_new_unlinked_box_id: dst_target_spec.is_none(),
                };
            }
        }
        self.refresh_overlay_async().await;
    }

    async fn retarget_open_writers_under_prefix(&self, old_prefix: &str, new_prefix: &str) {
        let old_norm = normalize_rel(old_prefix);
        let new_norm = normalize_rel(new_prefix);
        if old_norm.is_empty() || old_norm == new_norm {
            return;
        }
        let old_slash = format!("{old_norm}/");
        for handle in self.open_handles(|_| true).await {
            match handle {
                OpenFileHandle::WritableStaging { writer, .. }
                | OpenFileHandle::LazyReadWriteCloud {
                    promoted_writer: writer,
                    ..
                } => {
                    let mut w_guard = writer.lock().await;
                    if let Some(ref mut w) = *w_guard {
                        let cur = w.rel_path().to_string();
                        if cur == old_norm {
                            w.update_rel_path(&new_norm);
                        } else if let Some(tail) = cur.strip_prefix(&old_slash) {
                            let updated = if new_norm.is_empty() {
                                tail.to_string()
                            } else {
                                format!("{new_norm}/{tail}")
                            };
                            w.update_rel_path(&updated);
                        }
                    }
                }
                OpenFileHandle::ReadOnlyLocalDirty { rel_path, .. } => {
                    let mut guard = rel_path.write().unwrap_or_else(|e| e.into_inner());
                    if *guard == old_norm {
                        *guard = new_norm.clone();
                    } else if let Some(tail) = guard.strip_prefix(&old_slash) {
                        *guard = if new_norm.is_empty() {
                            tail.to_string()
                        } else {
                            format!("{new_norm}/{tail}")
                        };
                    }
                }
                _ => {}
            }
        }
    }

    async fn retarget_open_handle_inos_and_paths(
        &self,
        old_ino: u64,
        new_ino: u64,
        old_rel: &str,
        new_rel: &str,
    ) {
        let old_norm = normalize_rel(old_rel);
        let new_norm = normalize_rel(new_rel);
        let mut handles = self.file_handles.lock().await;
        for handle in handles.values_mut() {
            match handle {
                OpenFileHandle::WritableStaging { ino, .. }
                | OpenFileHandle::ReadOnlyCloud { ino, .. }
                | OpenFileHandle::LazyReadWriteCloud { ino, .. }
                | OpenFileHandle::LocalScratch { ino, .. }
                    if *ino == old_ino =>
                {
                    *ino = new_ino;
                }
                OpenFileHandle::ReadOnlyLocalDirty { ino, rel_path, .. } => {
                    if *ino == old_ino {
                        *ino = new_ino;
                    }
                    let mut guard = rel_path.write().unwrap_or_else(|e| e.into_inner());
                    if *guard == old_norm {
                        *guard = new_norm.clone();
                    }
                }
                _ => {}
            }
        }
    }

    async fn retarget_open_writers(
        &self,
        src_ino: u64,
        new_rel_path: &str,
        still_unlinked_box_id: bool,
    ) -> Vec<RetargetedWriterSnapshot> {
        let mut writers = Vec::new();
        for (&fh, handle) in self.file_handles.lock().await.iter_mut() {
            match handle {
                OpenFileHandle::WritableStaging {
                    ino,
                    writer,
                    is_new_unlinked_box_id,
                } if *ino == src_ino => {
                    let prev_flag = *is_new_unlinked_box_id;
                    *is_new_unlinked_box_id = still_unlinked_box_id;
                    writers.push(RetargetedWriterSnapshot {
                        fh,
                        prev_is_new_unlinked: Some(prev_flag),
                        writer: Arc::clone(writer),
                        prev_rel_path: None,
                    });
                }
                OpenFileHandle::LazyReadWriteCloud {
                    ino,
                    promoted_writer,
                    ..
                } if *ino == src_ino => {
                    writers.push(RetargetedWriterSnapshot {
                        fh,
                        prev_is_new_unlinked: None,
                        writer: Arc::clone(promoted_writer),
                        prev_rel_path: None,
                    });
                }
                _ => {}
            }
        }
        for snap in &mut writers {
            if let Some(w) = snap.writer.lock().await.as_mut() {
                snap.prev_rel_path = Some(w.rel_path().to_string());
                w.update_rel_path(new_rel_path);
            }
        }
        writers
    }

    async fn restore_retargeted_open_writers(&self, prev_writers: Vec<RetargetedWriterSnapshot>) {
        if prev_writers.is_empty() {
            return;
        }
        {
            let mut handles = self.file_handles.lock().await;
            for snap in &prev_writers {
                if let (
                    Some(prev_is_new),
                    Some(OpenFileHandle::WritableStaging {
                        is_new_unlinked_box_id,
                        ..
                    }),
                ) = (snap.prev_is_new_unlinked, handles.get_mut(&snap.fh))
                {
                    *is_new_unlinked_box_id = prev_is_new;
                }
            }
        }
        for snap in prev_writers {
            if let Some(old_rel) = snap.prev_rel_path {
                if let Some(w) = snap.writer.lock().await.as_mut() {
                    w.update_rel_path(&old_rel);
                }
            }
        }
    }
}

struct RetargetedWriterSnapshot {
    fh: u64,
    prev_is_new_unlinked: Option<bool>,
    writer: Arc<Mutex<Option<openboxsync_core::hydration::WritableStagingHandle>>>,
    prev_rel_path: Option<String>,
}
