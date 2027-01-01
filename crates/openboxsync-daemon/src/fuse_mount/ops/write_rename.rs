//! `RENAME` / `RENAME2` orchestration and open-handle retargeting across scratch, dirty, and remote backings.

use super::super::protocol::{
    box_api_err_to_errno, hydration_err_to_errno, io_err_to_errno, transfer_err_to_errno,
    FUSE_ROOT_ID, RENAME_EXCHANGE, RENAME_NOREPLACE,
};
use super::super::VIRTUAL_NOINDEX_FILENAME;
use super::{OnlineOnlyFs, OpenFileHandle, EVICTED_NODE_ERRNO, FAST_INLINE_FLUSH_BUDGET};
use openboxsync_core::box_api::{BoxApiError, BoxEntry};
use openboxsync_core::db::{DbError, DirtyStagingFile};
use openboxsync_core::hydration::{HydrationError, RemoteFileSpec};
use openboxsync_core::startup::{LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::parse_rfc3339_to_system_time;
use openboxsync_core::virtual_fs::{
    current_unix_ns, join_rel, normalize_rel, DisplacedCloudFile, DisplacedRemoteState,
    InodeRecord, NodeBacking,
};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::UNIX_EPOCH;
use tokio::sync::{Mutex, OwnedMutexGuard};

type WriterHandleSlot = Arc<Mutex<Option<openboxsync_core::hydration::WritableStagingHandle>>>;
type WriterHandleGuard =
    OwnedMutexGuard<Option<openboxsync_core::hydration::WritableStagingHandle>>;

struct PendingScratchDemotion {
    scr_len: u64,
    had_dirty_staging: bool,
    reopened: Vec<(u64, fs::File, bool)>,
    held_writer_guards: Vec<WriterHandleGuard>,
}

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
    dst_replaced_dirty_id: Option<i64>,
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

        let dst_dirty_row = self.overlay.get_dirty_by_rel(&dst_rel);
        let mut dst_target_spec = dst_rec_opt
            .as_ref()
            .and_then(|d| d.remote_file_spec(self.root.id))
            .or_else(|| {
                dst_dirty_row.as_ref().and_then(|d| {
                    d.box_file_id.clone().map(|bid| RemoteFileSpec {
                        sync_root_id: self.root.id,
                        box_file_id: bid,
                        parent_box_id: d.parent_box_id.clone(),
                        rel_path: dst_rel.clone(),
                        size: d.size.max(0) as u64,
                        sha1: d.base_sha1.clone(),
                        etag: d.base_etag.clone(),
                        content_modified_at: d.content_modified_at.clone(),
                    })
                })
            });
        let dst_replaced_dirty_id = if dst_target_spec.is_none() {
            dst_dirty_row.as_ref().map(|d| d.id)
        } else {
            None
        };
        if dst_target_spec.is_none()
            && dst_replaced_dirty_id.is_none()
            && dst_rec_opt
                .as_ref()
                .is_some_and(|d| matches!(d.backing, NodeBacking::LocalDirtyOnlyFile { .. }))
        {
            // Destination was a newly created unsent file whose upload settled and refreshed
            // `overlay` right between reading `meta` and reading `overlay`; retry so we pick up
            // its newly assigned `RemoteFile` target.
            return Err(RenameError::UploadJustFinished);
        }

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
            dst_replaced_dirty_id,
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
                self.deferred_deletes.record(
                    &ctx.dst_rel,
                    DisplacedCloudFile {
                        sync_root_id: spec.sync_root_id,
                        box_file_id: Some(spec.box_file_id),
                        parent_box_id: ctx.dst_parent_box_id,
                        rel_path: spec.rel_path,
                        size: spec.size,
                        base_etag: spec.etag,
                        base_sha1: spec.sha1,
                        content_modified_at: spec.content_modified_at,
                        remote_state: DisplacedRemoteState::StillOnBox,
                        scratch_copy: None,
                        recorded_at: std::time::Instant::now(),
                    },
                );
            }
            return renamed;
        }
        if let Some(src_spec) = ctx.src_rec.remote_file_spec(self.root.id) {
            if ctx.dst_is_ignored {
                // Single-copy direct remote -> scratch path (0 staging temp files, 0 SQLite dirty
                // rows) preserving read-only 403 rejection and atomic-save Box ID continuity.
                return self.rename_clean_remote_to_ignored(&ctx, &src_spec).await;
            }
            return self.rename_remote_file(&ctx, src_spec).await;
        }
        if let NodeBacking::RemoteFolder { box_id, etag, .. } = &ctx.src_rec.backing {
            return Ok(self
                .rename_remote_folder(&ctx, box_id, etag.as_deref())
                .await?);
        }

        Err(libc::EINVAL.into())
    }

    async fn rename_local_scratch_folder(
        self: &Arc<Self>,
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

        // Promote non-ignored descendant folders on Box BEFORE mutating `self.meta` so any remote
        // folder-creation failure rolls back cleanly without desyncing kernel dcache and `meta`.
        struct PendingFolderPromotion {
            ino: u64,
            parent_ino: u64,
            rel_path: String,
            entry: BoxEntry,
        }
        struct PendingFilePromotion {
            ino: u64,
            parent_ino: u64,
            name: String,
            rel_path: String,
            parent_box_id: String,
        }

        let ignore = self.current_ignore_filter();
        let old_prefix = normalize_rel(&ctx.src_rec.rel_path);
        let new_prefix = normalize_rel(&ctx.dst_rel);
        let old_slash = format!("{old_prefix}/");

        let mut queue: VecDeque<(u64, String)> =
            VecDeque::from([(ctx.src_rec.ino, created.id.clone())]);
        let mut promoted_folders: Vec<PendingFolderPromotion> = Vec::new();
        let mut promoted_files: Vec<PendingFilePromotion> = Vec::new();

        while let Some((parent_ino, parent_box_id)) = queue.pop_front() {
            let mut children: Vec<(u64, String, String, NodeBacking)> = {
                let meta = self.meta.lock().await;
                meta.children_by_parent
                    .get(&parent_ino)
                    .into_iter()
                    .flat_map(|set| set.iter().copied())
                    .filter(|&c_ino| c_ino != parent_ino)
                    .filter_map(|c_ino| {
                        let rec = meta.get(c_ino)?;
                        if rec.unlinked {
                            return None;
                        }
                        Some((
                            rec.ino,
                            rec.name.clone(),
                            rec.rel_path.clone(),
                            rec.backing.clone(),
                        ))
                    })
                    .collect()
            };
            children.sort_by(|a, b| a.1.cmp(&b.1));

            for (c_ino, c_name, c_old_rel, c_backing) in children {
                let c_new_rel = if let Some(tail) = c_old_rel.strip_prefix(&old_slash) {
                    if new_prefix.is_empty() {
                        tail.to_string()
                    } else {
                        format!("{new_prefix}/{tail}")
                    }
                } else {
                    join_rel(&new_prefix, &c_name)
                };
                match c_backing {
                    NodeBacking::LocalScratchFolder { .. } => {
                        if ignore.should_ignore_local(&c_new_rel, true) {
                            continue;
                        }
                        match self.client.create_folder(&parent_box_id, &c_name).await {
                            Ok(sub_created) => {
                                let sub_id = sub_created.id.clone();
                                promoted_folders.push(PendingFolderPromotion {
                                    ino: c_ino,
                                    parent_ino,
                                    rel_path: c_new_rel,
                                    entry: sub_created,
                                });
                                queue.push_back((c_ino, sub_id));
                            }
                            Err(err) => {
                                let _ = self.client.delete_folder(&created.id, true, None).await;
                                return Err(box_api_err_to_errno(err));
                            }
                        }
                    }
                    NodeBacking::LocalScratchFile { .. } => {
                        if ignore.should_ignore_local(&c_new_rel, false) {
                            continue;
                        }
                        promoted_files.push(PendingFilePromotion {
                            ino: c_ino,
                            parent_ino,
                            name: c_name,
                            rel_path: c_new_rel,
                            parent_box_id: parent_box_id.clone(),
                        });
                    }
                    NodeBacking::RemoteFolder { box_id, .. } => {
                        queue.push_back((c_ino, box_id));
                    }
                    _ => {}
                }
            }
        }

        self.tell_listings_in_flight(&created.id, Some(&created));
        for pf in &promoted_folders {
            self.tell_listings_in_flight(&pf.entry.id, Some(&pf.entry));
        }

        {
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
            for pf in promoted_folders {
                if meta.get(pf.ino).is_some_and(|r| !r.unlinked) {
                    meta.rebind_inode_on_rename(
                        pf.ino,
                        pf.parent_ino,
                        pf.entry.name,
                        pf.rel_path,
                        NodeBacking::RemoteFolder {
                            box_id: pf.entry.id,
                            etag: pf.entry.etag,
                            modified_ns: current_unix_ns(),
                        },
                    );
                }
            }
        }

        let mut any_file_promoted = false;
        for pf in promoted_files {
            let live_scratch_path = {
                let meta = self.meta.lock().await;
                match meta.get(pf.ino) {
                    Some(r) if !r.unlinked => match &r.backing {
                        NodeBacking::LocalScratchFile { scratch_path, .. } => {
                            Some(scratch_path.clone())
                        }
                        _ => None,
                    },
                    _ => None,
                }
            };
            let Some(scratch_path) = live_scratch_path else {
                continue;
            };
            let (has_active_open_scratch, scratch_io_guards) =
                self.quiesce_open_scratch_handles(pf.ino).await;
            let adopt_src_path = if has_active_open_scratch {
                let copy_path = match self.hydration.create_scratch_file(self.root.id).await {
                    Ok(p) => p,
                    Err(err) => {
                        drop(scratch_io_guards);
                        tracing::warn!(
                            rel_path = %pf.rel_path,
                            error = %err,
                            "failed allocating scratch copy while promoting folder child; keeping local scratch"
                        );
                        continue;
                    }
                };
                let src_for_copy = scratch_path.clone();
                let dst_for_copy = copy_path.clone();
                let copy_res =
                    tokio::task::spawn_blocking(move || fs::copy(&src_for_copy, &dst_for_copy))
                        .await
                        .map_err(|e| io::Error::other(e.to_string()))
                        .and_then(|r| r);
                if let Err(err) = copy_res {
                    drop(scratch_io_guards);
                    self.hydration.remove_scratch_file(&copy_path).await;
                    tracing::warn!(
                        rel_path = %pf.rel_path,
                        error = %err,
                        "failed copying open scratch child while promoting folder; keeping local scratch"
                    );
                    continue;
                }
                copy_path
            } else {
                scratch_path.clone()
            };

            if let Err(err) = self
                .hydration
                .adopt_scratch_into_dirty_staging(
                    self.root.id,
                    &pf.parent_box_id,
                    &pf.rel_path,
                    &adopt_src_path,
                    None,
                )
                .await
            {
                drop(scratch_io_guards);
                if has_active_open_scratch {
                    self.hydration.remove_scratch_file(&adopt_src_path).await;
                }
                tracing::warn!(
                    rel_path = %pf.rel_path,
                    error = %err,
                    "failed adopting scratch child into dirty staging during folder promotion"
                );
                continue;
            }
            any_file_promoted = true;

            let (new_ino, prev_open) = {
                let mut meta = self.meta.lock().await;
                let prev_open = meta.get(pf.ino).map(|r| r.open_handles).unwrap_or(0);
                let up_ino = meta.rebind_inode_on_rename(
                    pf.ino,
                    pf.parent_ino,
                    pf.name.clone(),
                    pf.rel_path.clone(),
                    NodeBacking::LocalDirtyOnlyFile {
                        parent_box_id: pf.parent_box_id.clone(),
                    },
                );
                (up_ino, prev_open)
            };

            if has_active_open_scratch {
                self.hydration.remove_scratch_file(&scratch_path).await;
                self.promote_open_scratch_handles_to_staging(
                    pf.ino,
                    new_ino,
                    &pf.rel_path,
                    &pf.parent_box_id,
                    None,
                )
                .await;
                drop(scratch_io_guards);
            } else {
                if prev_open > 0 {
                    self.retarget_open_handle_inos_and_paths(
                        pf.ino,
                        new_ino,
                        &pf.rel_path,
                        &pf.rel_path,
                    )
                    .await;
                }
                drop(scratch_io_guards);
                self.schedule_coalesced_new_file_flush(pf.rel_path);
            }
        }
        if any_file_promoted {
            self.refresh_overlay_async().await;
        }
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
            let (new_ino, displaced_scratch) = {
                let mut meta = self.meta.lock().await;
                let displaced = ctx.dst_rec_opt.as_ref().and_then(|dst| {
                    let live = meta.get(dst.ino)?;
                    if live.ino != ctx.src_rec.ino && live.open_handles == 0 {
                        if let NodeBacking::LocalScratchFile {
                            scratch_path: ref old_scr,
                            ..
                        } = live.backing
                        {
                            return Some(old_scr.clone());
                        }
                    }
                    None
                });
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
                (new_ino, displaced)
            };
            if let Some(old_scr) = displaced_scratch {
                self.hydration.remove_scratch_file(&old_scr).await;
            }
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
        // merely still in flight after `close()` returned (`GIO` `.goutputstream-*`), while
        // holding per-`fh` scratch I/O locks across `fs::copy` + staging adoption + handle
        // promotion so no concurrent `op_write`/`op_setattr` bytes can land in `scratch_path`.
        let (has_active_open_scratch, scratch_io_guards) =
            self.quiesce_open_scratch_handles(ctx.src_rec.ino).await;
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
                drop(scratch_io_guards);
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
            .adopt_scratch_into_dirty_staging_replacing(
                self.root.id,
                &ctx.dst_parent_box_id,
                &ctx.dst_rel,
                &adopt_src_path,
                ctx.dst_target_spec.as_ref(),
                ctx.dst_replaced_dirty_id,
            )
            .await
        {
            Ok(row) => row,
            Err(err) => {
                drop(scratch_io_guards);
                if has_active_open_scratch {
                    let rm_copy = adopt_src_path.clone();
                    let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_copy)).await;
                }
                return Err(hydration_err_to_errno(err));
            }
        };
        let effective_target_spec = ctx.dst_target_spec.clone().or_else(|| {
            adopted.box_file_id.as_ref().map(|bid| RemoteFileSpec {
                sync_root_id: self.root.id,
                box_file_id: bid.clone(),
                parent_box_id: ctx.dst_parent_box_id.clone(),
                rel_path: ctx.dst_rel.clone(),
                size: adopted.size.max(0) as u64,
                sha1: adopted.base_sha1.clone(),
                etag: adopted.base_etag.clone(),
                content_modified_at: adopted.content_modified_at.clone(),
            })
        });
        self.refresh_overlay_async().await;

        let (new_ino, prev_open, displaced_scratch) = {
            let mut meta = self.meta.lock().await;
            let displaced = ctx.dst_rec_opt.as_ref().and_then(|dst| {
                let live = meta.get(dst.ino)?;
                if live.ino != ctx.src_rec.ino && live.open_handles == 0 {
                    if let NodeBacking::LocalScratchFile {
                        scratch_path: ref old_scr,
                        ..
                    } = live.backing
                    {
                        return Some(old_scr.clone());
                    }
                }
                None
            });
            let prev_open = meta
                .get(ctx.src_rec.ino)
                .map(|r| r.open_handles)
                .unwrap_or(0);
            let backing = if let Some(ref spec) = effective_target_spec {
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
            (up_ino, prev_open, displaced)
        };
        if let Some(old_scr) = displaced_scratch {
            self.hydration.remove_scratch_file(&old_scr).await;
        }

        if has_active_open_scratch {
            let rm_path = scratch_path.to_path_buf();
            let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_path)).await;
            self.promote_open_scratch_handles_to_staging(
                ctx.src_rec.ino,
                new_ino,
                &ctx.dst_rel,
                &ctx.dst_parent_box_id,
                effective_target_spec.as_ref(),
            )
            .await;
            drop(scratch_io_guards);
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
            drop(scratch_io_guards);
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
            let src_d = match self.overlay.get_dirty_by_rel(&ctx.src_rec.rel_path) {
                Some(d) => Some(d),
                None => {
                    let store = Arc::clone(&self.store);
                    let root_id = self.root.id;
                    let rel = ctx.src_rec.rel_path.clone();
                    tokio::task::spawn_blocking(move || {
                        store
                            .get_dirty_staging_by_rel_path(root_id, &rel)
                            .ok()
                            .flatten()
                    })
                    .await
                    .unwrap_or(None)
                }
            };
            let Some(src_d) = src_d else {
                return Err(RenameError::UploadJustFinished);
            };
            // Remove from Box first while `src_d` remains safely durable in SQLite dirty staging
            // and open writers can still write without blocking on remote network latency. If Box
            // refuses (e.g. read-only 403), we abort cleanly with zero scratch or handle mutation.
            let (remote_state, spec_opt) = self.take_off_box(ctx, &src_d).await?;
            let scr_path = match self.hydration.create_scratch_file(self.root.id).await {
                Ok(p) => p,
                Err(err) => {
                    if remote_state == DisplacedRemoteState::InTrash {
                        if let Some(spec) = &spec_opt {
                            if let Ok(entry) = self.client.restore_file(&spec.box_file_id).await {
                                self.tell_listings_in_flight(&entry.id, Some(&entry));
                            }
                        }
                    }
                    return Err(hydration_err_to_errno(err).into());
                }
            };
            // Quiesce every open writer on `src_rec.ino` BEFORE copying `src_staging` -> `scr_path`
            // and keep `file_handles` pointing to the old locked handles until `discard_dirty_staging`
            // and `meta.rebind_inode_on_rename(..., LocalScratchFile)` complete so no concurrent
            // `op_write` / `op_setattr` can observe `LocalScratch` before `meta` is rebound.
            let demotion = match self
                .snapshot_and_quiesce_open_handles_for_demotion(
                    ctx.src_rec.ino,
                    &scr_path,
                    Some(Path::new(&src_d.staging_path)),
                    Some(&ctx.src_rec.rel_path),
                )
                .await
            {
                Ok(res) => res,
                Err(err) => {
                    if remote_state == DisplacedRemoteState::InTrash {
                        if let Some(spec) = &spec_opt {
                            if let Ok(entry) = self.client.restore_file(&spec.box_file_id).await {
                                self.tell_listings_in_flight(&entry.id, Some(&entry));
                            }
                        }
                    }
                    self.hydration.remove_scratch_file(&scr_path).await;
                    return Err(err);
                }
            };
            let _ = self
                .hydration
                .discard_dirty_staging(self.root.id, &ctx.src_rec.rel_path, None)
                .await;
            self.deferred_deletes.record(
                &ctx.src_rec.rel_path,
                DisplacedCloudFile {
                    sync_root_id: self.root.id,
                    box_file_id: spec_opt.as_ref().map(|s| s.box_file_id.clone()),
                    parent_box_id: src_d.parent_box_id.clone(),
                    rel_path: ctx.src_rec.rel_path.clone(),
                    size: spec_opt
                        .as_ref()
                        .map(|s| s.size)
                        .unwrap_or_else(|| src_d.size.max(0) as u64),
                    base_etag: spec_opt.as_ref().and_then(|s| s.etag.clone()),
                    base_sha1: spec_opt.as_ref().and_then(|s| s.sha1.clone()),
                    content_modified_at: spec_opt
                        .as_ref()
                        .and_then(|s| s.content_modified_at.clone()),
                    remote_state,
                    scratch_copy: Some(scr_path.clone()),
                    recorded_at: std::time::Instant::now(),
                },
            );
            self.refresh_overlay_async().await;
            let (new_ino, displaced_scratch) = {
                let mut meta = self.meta.lock().await;
                let displaced = ctx.dst_rec_opt.as_ref().and_then(|dst| {
                    let live = meta.get(dst.ino)?;
                    if live.ino != ctx.src_rec.ino && live.open_handles == 0 {
                        if let NodeBacking::LocalScratchFile {
                            ref scratch_path, ..
                        } = live.backing
                        {
                            return Some(scratch_path.clone());
                        }
                    }
                    None
                });
                let new_ino = meta.rebind_inode_on_rename(
                    ctx.src_rec.ino,
                    ctx.new_parent_ino,
                    ctx.new_name.clone(),
                    ctx.dst_rel.clone(),
                    NodeBacking::LocalScratchFile {
                        scratch_path: scr_path.clone(),
                        size: demotion.scr_len,
                        modified_ns: current_unix_ns(),
                    },
                );
                (new_ino, displaced)
            };
            if let Some(old_scr) = displaced_scratch {
                self.hydration.remove_scratch_file(&old_scr).await;
            }
            self.commit_demoted_local_scratch_handles(
                ctx.src_rec.ino,
                new_ino,
                &scr_path,
                demotion,
            )
            .await;
            return Ok(());
        }

        let prev_writers = self
            .retarget_open_writers(ctx.src_rec.ino, &ctx.dst_rel, ctx.dst_target_spec.is_none())
            .await;

        let (mut rebound, superseded_remote_id) = match self
            .hydration
            .rebind_dirty_staging_target_replacing(
                self.root.id,
                &ctx.src_rec.rel_path,
                &ctx.dst_rel,
                &ctx.dst_parent_box_id,
                ctx.dst_target_spec.as_ref(),
                ctx.dst_replaced_dirty_id,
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

    /// Single-copy rename of a clean remote file into an ignored local scratch name (`a.txt` ->
    /// `a.txt~`): copies directly from pin/cache/Box into scratch (zero `.stg` temp files, zero
    /// SQLite dirty rows) while preserving read-only 403 errors and Box file ID continuity.
    async fn rename_clean_remote_to_ignored(
        &self,
        ctx: &RenameCtx,
        src_spec: &RemoteFileSpec,
    ) -> Result<(), RenameError> {
        let (scr_path, scr_len) = self
            .hydration
            .copy_remote_to_scratch(src_spec)
            .await
            .map_err(hydration_err_to_errno)?;
        // Persist `.origin` BEFORE removing from Box so a crash immediately after Box accepts
        // `delete_file` rescues the scratch copy instead of discarding it as unowned temp data.
        self.hydration
            .note_scratch_origin(&scr_path, &ctx.src_rec.rel_path)
            .await;
        let remote_state = match self
            .client
            .delete_file(&src_spec.box_file_id, src_spec.etag.as_deref())
            .await
        {
            Ok(()) => {
                self.tell_listings_in_flight(&src_spec.box_file_id, None);
                DisplacedRemoteState::InTrash
            }
            Err(BoxApiError::NotFound(_)) => {
                self.tell_listings_in_flight(&src_spec.box_file_id, None);
                DisplacedRemoteState::LocalOnly
            }
            Err(err) if err.is_box_unreachable() => {
                // File is still intact on Box; no crash rescue of the clean scratch copy is needed.
                self.hydration.forget_scratch_origin(&scr_path).await;
                DisplacedRemoteState::StillOnBox
            }
            Err(err) => {
                self.hydration.remove_scratch_file(&scr_path).await;
                return Err(box_api_err_to_errno(err).into());
            }
        };
        let demotion = match self
            .snapshot_and_quiesce_open_handles_for_demotion(ctx.src_rec.ino, &scr_path, None, None)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                if remote_state == DisplacedRemoteState::InTrash {
                    if let Ok(entry) = self.client.restore_file(&src_spec.box_file_id).await {
                        self.tell_listings_in_flight(&entry.id, Some(&entry));
                    }
                }
                self.hydration.remove_scratch_file(&scr_path).await;
                return Err(err);
            }
        };
        let scr_len = if demotion.had_dirty_staging {
            demotion.scr_len
        } else {
            scr_len
        };
        if demotion.had_dirty_staging {
            let _ = self
                .hydration
                .discard_dirty_staging(self.root.id, &ctx.src_rec.rel_path, None)
                .await;
        }
        let _ = self
            .hydration
            .unpin_item(self.root.id, &src_spec.box_file_id)
            .await;
        self.deferred_deletes.record(
            &ctx.src_rec.rel_path,
            DisplacedCloudFile {
                sync_root_id: self.root.id,
                box_file_id: Some(src_spec.box_file_id.clone()),
                parent_box_id: src_spec.parent_box_id.clone(),
                rel_path: src_spec.rel_path.clone(),
                size: src_spec.size,
                base_etag: src_spec.etag.clone(),
                base_sha1: src_spec.sha1.clone(),
                content_modified_at: src_spec.content_modified_at.clone(),
                remote_state,
                scratch_copy: Some(scr_path.clone()),
                recorded_at: std::time::Instant::now(),
            },
        );
        self.refresh_overlay_async().await;
        let (new_ino, displaced_scratch) = {
            let mut meta = self.meta.lock().await;
            let displaced = ctx.dst_rec_opt.as_ref().and_then(|dst| {
                let live = meta.get(dst.ino)?;
                if live.ino != ctx.src_rec.ino && live.open_handles == 0 {
                    if let NodeBacking::LocalScratchFile {
                        ref scratch_path, ..
                    } = live.backing
                    {
                        return Some(scratch_path.clone());
                    }
                }
                None
            });
            let new_ino = meta.rebind_inode_on_rename(
                ctx.src_rec.ino,
                ctx.new_parent_ino,
                ctx.new_name.clone(),
                ctx.dst_rel.clone(),
                NodeBacking::LocalScratchFile {
                    scratch_path: scr_path.clone(),
                    size: scr_len,
                    modified_ns: current_unix_ns(),
                },
            );
            (new_ino, displaced)
        };
        if let Some(old_scr) = displaced_scratch {
            self.hydration.remove_scratch_file(&old_scr).await;
        }
        self.commit_demoted_local_scratch_handles(ctx.src_rec.ino, new_ino, &scr_path, demotion)
            .await;
        Ok(())
    }

    /// Consumes a recently displaced cloud file at `rel_path` (from `deferred_deletes`) when an
    /// editor replaces it, restoring the Box file from Trash if needed so the new save becomes its
    /// next version instead of creating a separate Box file ID.
    pub(super) async fn take_back_replaced(
        &self,
        rel_path: &str,
        parent_box_id: &str,
    ) -> Option<RemoteFileSpec> {
        let gone = self.deferred_deletes.take(rel_path, Some(parent_box_id))?;
        if let Some(copy) = gone.scratch_copy {
            self.hydration.forget_scratch_origin(&copy).await;
        }
        let box_file_id = gone.box_file_id?;
        let old = RemoteFileSpec {
            sync_root_id: self.root.id,
            box_file_id,
            parent_box_id: gone.parent_box_id,
            rel_path: gone.rel_path,
            size: gone.size,
            sha1: gone.base_sha1,
            etag: gone.base_etag,
            content_modified_at: gone.content_modified_at,
        };
        match gone.remote_state {
            DisplacedRemoteState::LocalOnly => None,
            DisplacedRemoteState::Deferred | DisplacedRemoteState::StillOnBox => Some(old),
            DisplacedRemoteState::InTrash => {
                let restored = match self.client.restore_file(&old.box_file_id).await {
                    Err(err) if !matches!(err, BoxApiError::NotFound(_)) => {
                        self.client.get_file_info(&old.box_file_id).await
                    }
                    answer => answer,
                };
                let entry = restored.ok()?;
                self.tell_listings_in_flight(&entry.id, Some(&entry));
                Some(RemoteFileSpec {
                    size: entry.size.unwrap_or(0),
                    content_modified_at: entry.effective_modified_at().map(str::to_string),
                    sha1: entry.sha1,
                    etag: entry.etag,
                    ..old
                })
            }
        }
    }

    /// Deletes a file on Box that is getting a name here that is never synced.
    async fn take_off_box(
        &self,
        ctx: &RenameCtx,
        src: &DirtyStagingFile,
    ) -> Result<(DisplacedRemoteState, Option<RemoteFileSpec>), RenameError> {
        let Some(box_file_id) = src.box_file_id.clone() else {
            return Ok((DisplacedRemoteState::LocalOnly, None));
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
                Ok((DisplacedRemoteState::InTrash, Some(spec)))
            }
            Err(BoxApiError::NotFound(_)) => {
                self.tell_listings_in_flight(&spec.box_file_id, None);
                Ok((DisplacedRemoteState::LocalOnly, None))
            }
            // Then the rename only makes a copy. The old file stays on Box, or gets a new version
            // when the program saves under its name now.
            Err(err) if err.is_box_unreachable() => {
                Ok((DisplacedRemoteState::StillOnBox, Some(spec)))
            }
            Err(err) => {
                let store = Arc::clone(&self.store);
                let root_id = self.root.id;
                let rel = spec.rel_path.clone();
                let now = tokio::task::spawn_blocking(move || {
                    store.get_dirty_staging_by_rel_path(root_id, &rel)
                })
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
                let is_still_unsent =
                    now.is_some_and(|now| now.id == src.id && now.base_etag == src.base_etag);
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
        let dst_has_dirty = self.overlay.get_dirty_by_rel(&ctx.dst_rel).is_some() || {
            let store = Arc::clone(&self.store);
            let root_id = self.root.id;
            let dst_rel = ctx.dst_rel.clone();
            tokio::task::spawn_blocking(move || {
                store
                    .get_dirty_staging_by_rel_path(root_id, &dst_rel)
                    .ok()
                    .flatten()
                    .is_some()
            })
            .await
            .unwrap_or(false)
        };

        // Materialize `src_spec` into an isolated scratch file off-Tokio (zero SQLite dirty row
        // churn on `src_rel` and zero synchronous `sync_and_close` on worker threads), then upload
        // directly onto `target_spec.box_file_id`. Failing overwrites (403/507/413/offline)
        // propagate the exact POSIX errno without destroying `dst_rel`'s uncommitted edits or
        // spawning spurious read-only/conflict side copies.
        let (scr_path, _) = self
            .hydration
            .copy_remote_to_scratch(src_spec)
            .await
            .map_err(hydration_err_to_errno)?;

        let up_res = openboxsync_core::transfers::upload_file_smart(
            &self.client,
            &self.store,
            &openboxsync_core::transfers::UploadRequest {
                sync_root_id: self.root.id,
                rel_path: &ctx.dst_rel,
                parent_folder_id: &ctx.dst_parent_box_id,
                existing_file_id: Some(&target_spec.box_file_id),
                if_match_etag: target_spec.etag.as_deref(),
                local_path: &scr_path,
                content_modified_at: src_spec.content_modified_at.as_deref(),
            },
            &self.hydration.config().transfer_config,
        )
        .await;
        self.hydration.remove_scratch_file(&scr_path).await;
        let up = match up_res {
            Ok(up) => up,
            Err(err) => {
                self.refresh_overlay_async().await;
                return Err(transfer_err_to_errno(err));
            }
        };

        if dst_has_dirty {
            let _ = self
                .hydration
                .discard_dirty_staging(self.root.id, &ctx.dst_rel, Some(&target_spec.box_file_id))
                .await;
        }
        self.hydration
            .invalidate_file_blocks_except_etag(&up.entry.id, up.entry.etag.as_deref());
        {
            let store = Arc::clone(&self.store);
            let root_id = self.root.id;
            let dst_rel = ctx.dst_rel.clone();
            let up_id = up.entry.id.clone();
            let up_size = up.entry.size;
            let up_sha1 = up.entry.sha1.clone();
            let up_etag = up.entry.etag.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store.delete_rejected_upload(root_id, &dst_rel);
                if let Ok(Some(pin)) = store.get_pinned_item_by_box_id(root_id, &up_id) {
                    let _ = store.update_pinned_item_hydration(
                        root_id,
                        &up_id,
                        pin.pinned_path.as_deref(),
                        up_size,
                        up_sha1.as_deref(),
                        up_etag.as_deref(),
                        false,
                    );
                }
            })
            .await;
        }
        self.tell_listings_in_flight(&up.entry.id, Some(&up.entry));
        self.update_inode_from_uploaded_entry(&ctx.dst_rel, &up.entry)
            .await;

        if src_spec.box_file_id != target_spec.box_file_id {
            let deleted = self
                .client
                .delete_file(&src_spec.box_file_id, src_spec.etag.as_deref())
                .await;
            if deleted.is_ok() || matches!(deleted, Err(BoxApiError::NotFound(_))) {
                self.tell_listings_in_flight(&src_spec.box_file_id, None);
            }
            let _ = self
                .hydration
                .unpin_item(self.root.id, &src_spec.box_file_id)
                .await;
        }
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
                size: up.entry.size.unwrap_or(src_spec.size),
                sha1: up.entry.sha1.clone().or_else(|| src_spec.sha1.clone()),
                etag: up.entry.etag.clone(),
                content_modified_at: up
                    .entry
                    .effective_modified_at()
                    .map(str::to_string)
                    .or_else(|| src_spec.content_modified_at.clone()),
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
    ) -> Result<(), RenameError> {
        if ctx.dst_is_ignored || ctx.dst_parent_box_id.is_empty() {
            return Err(libc::EXDEV.into());
        }
        if let Some(ref target_spec) = ctx.dst_target_spec {
            return Ok(self
                .rename_remote_file_overwrite(ctx, &src_spec, target_spec)
                .await?);
        }

        let moved = match self
            .client
            .move_or_rename_file(
                &src_spec.box_file_id,
                Some(&ctx.dst_parent_box_id),
                Some(&ctx.new_name),
                src_spec.etag.as_deref(),
            )
            .await
        {
            Ok(entry) => entry,
            Err(BoxApiError::Conflict { .. }) if ctx.dst_replaced_dirty_id.is_some() => {
                return Err(RenameError::UploadJustFinished);
            }
            Err(err) => return Err(box_api_err_to_errno(err).into()),
        };
        self.tell_listings_in_flight(&moved.id, Some(&moved));

        // Keep `pinned_items.rel_path` synchronized when a pinned clean RemoteFile is renamed/moved!
        let rebound_pins = {
            let store = Arc::clone(&self.store);
            let root_id = self.root.id;
            let src_rel = ctx.src_rec.rel_path.clone();
            let dst_rel = ctx.dst_rel.clone();
            tokio::task::spawn_blocking(move || {
                store.rebind_pinned_items_prefix(root_id, &src_rel, &dst_rel)
            })
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0)
        };
        if rebound_pins > 0 {
            self.refresh_overlay_async().await;
        }

        let mod_ns = moved
            .effective_modified_at()
            .and_then(parse_rfc3339_to_system_time)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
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

    /// Quiesces all open writable handles on `target_ino` in deterministic `fh` order, copies the
    /// authoritative staging file (if `src_staging_override` is provided or a `LazyReadWriteCloud`
    /// handle was concurrently promoted to a writer) into `scr_path` + `sync_all`, records
    /// crash-rescue `.origin` when needed, and opens replacement `fs::File` descriptors on
    /// `scr_path` WITHOUT mutating `self.file_handles` yet.
    ///
    /// Keeping `self.file_handles` pointing to the old locked handles until `discard_dirty_staging`
    /// and `meta.rebind_inode_on_rename(..., LocalScratchFile)` complete ensures any concurrent
    /// `op_write`/`op_setattr` blocks cleanly on `held_writer_guards` rather than observing
    /// `LocalScratch` against a not-yet-rebound `meta` entry.
    async fn snapshot_and_quiesce_open_handles_for_demotion(
        &self,
        target_ino: u64,
        scr_path: &Path,
        src_staging_override: Option<&Path>,
        origin_rel_for_rescue: Option<&str>,
    ) -> Result<PendingScratchDemotion, RenameError> {
        loop {
            let (writer_arcs, matching_snapshot) = {
                let handles = self.file_handles.lock().await;
                let mut writers: Vec<(u64, WriterHandleSlot)> = Vec::new();
                let mut matching: Vec<(u64, bool)> = Vec::new();
                for (&fh, h) in handles.iter() {
                    match h {
                        OpenFileHandle::WritableStaging { ino, writer, .. }
                            if *ino == target_ino =>
                        {
                            writers.push((fh, Arc::clone(writer)));
                            matching.push((fh, true));
                        }
                        OpenFileHandle::LazyReadWriteCloud {
                            ino,
                            promoted_writer,
                            ..
                        } if *ino == target_ino => {
                            writers.push((fh, Arc::clone(promoted_writer)));
                            matching.push((fh, true));
                        }
                        OpenFileHandle::ReadOnlyLocalDirty { ino, .. }
                        | OpenFileHandle::ReadOnlyCloud { ino, .. }
                            if *ino == target_ino =>
                        {
                            matching.push((fh, false));
                        }
                        _ => {}
                    }
                }
                writers.sort_unstable_by_key(|(fh, _)| *fh);
                matching.sort_unstable_by_key(|(fh, _)| *fh);
                (writers, matching)
            };

            let mut locked_writers = Vec::with_capacity(writer_arcs.len());
            for (fh, writer_arc) in writer_arcs {
                locked_writers.push((fh, writer_arc.lock_owned().await));
            }

            let mut active_writer_staging: Option<PathBuf> = None;
            for (_, guard) in &locked_writers {
                if let Some(ref w) = **guard {
                    w.sync_data_async().await.map_err(hydration_err_to_errno)?;
                    if active_writer_staging.is_none() {
                        active_writer_staging = Some(w.staging_path().to_path_buf());
                    }
                }
            }
            let live_overlay_staging = if active_writer_staging.is_none() {
                let rel_opt = origin_rel_for_rescue.map(str::to_string).or_else(|| {
                    self.meta
                        .try_lock()
                        .ok()
                        .and_then(|m| m.get(target_ino).map(|r| r.rel_path.clone()))
                });
                let rel_opt = match rel_opt {
                    Some(r) => Some(r),
                    None => self
                        .meta
                        .lock()
                        .await
                        .get(target_ino)
                        .map(|r| r.rel_path.clone()),
                };
                rel_opt
                    .and_then(|rel| self.overlay.get_dirty_by_rel(&rel))
                    .map(|d| PathBuf::from(d.staging_path))
            } else {
                None
            };
            let had_dirty_staging = src_staging_override.is_some()
                || active_writer_staging.is_some()
                || live_overlay_staging.is_some();
            let copy_src_opt = active_writer_staging
                .or(live_overlay_staging)
                .or_else(|| src_staging_override.map(Path::to_path_buf));

            let scr_len = if let Some(src_staging) = copy_src_opt {
                let dst_scr = scr_path.to_path_buf();
                let copy_res = tokio::task::spawn_blocking(move || -> io::Result<u64> {
                    fs::copy(&src_staging, &dst_scr)?;
                    let f = fs::File::open(&dst_scr)?;
                    f.sync_all()?;
                    Ok(f.metadata().map(|m| m.len()).unwrap_or(0))
                })
                .await
                .map_err(|e| io::Error::other(e.to_string()))
                .and_then(|r| r);
                match copy_res {
                    Ok(len) => len,
                    Err(err) => {
                        if err.kind() == io::ErrorKind::NotFound && src_staging_override.is_some() {
                            return Err(RenameError::UploadJustFinished);
                        }
                        return Err(io_err_to_errno(err).into());
                    }
                }
            } else {
                let meta_path = scr_path.to_path_buf();
                tokio::task::spawn_blocking(move || {
                    fs::metadata(&meta_path).map(|m| m.len()).unwrap_or(0)
                })
                .await
                .unwrap_or(0)
            };

            if let Some(origin_rel) = origin_rel_for_rescue {
                self.hydration
                    .note_scratch_origin(scr_path, origin_rel)
                    .await;
            } else if had_dirty_staging {
                if let Some(origin_rel) = {
                    let meta = self.meta.lock().await;
                    meta.get(target_ino).map(|r| r.rel_path.clone())
                } {
                    self.hydration
                        .note_scratch_origin(scr_path, &origin_rel)
                        .await;
                }
            }

            let reopened = if matching_snapshot.is_empty() {
                Vec::new()
            } else {
                let open_path = scr_path.to_path_buf();
                let to_open = matching_snapshot.clone();
                tokio::task::spawn_blocking(move || -> io::Result<Vec<(u64, fs::File, bool)>> {
                    let mut out = Vec::with_capacity(to_open.len());
                    for (fh, writable) in to_open {
                        let mut opts = OpenOptions::new();
                        opts.read(true).write(writable);
                        let f = opts.open(&open_path)?;
                        out.push((fh, f, writable));
                    }
                    Ok(out)
                })
                .await
                .map_err(|e| io::Error::other(e.to_string()))
                .and_then(|r| r)
                .map_err(io_err_to_errno)?
            };

            let handles = self.file_handles.lock().await;
            let mut live_matching: Vec<(u64, bool)> = handles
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
            live_matching.sort_unstable_by_key(|(fh, _)| *fh);
            if live_matching != matching_snapshot {
                drop(handles);
                drop(reopened);
                drop(locked_writers);
                continue;
            }
            drop(handles);

            let mut held_writer_guards = Vec::with_capacity(locked_writers.len());
            for (_, mut guard) in locked_writers {
                if let Some(w) = guard.take() {
                    w.close_discarded();
                }
                held_writer_guards.push(guard);
            }
            return Ok(PendingScratchDemotion {
                scr_len,
                had_dirty_staging,
                reopened,
                held_writer_guards,
            });
        }
    }

    /// Commits a [`PendingScratchDemotion`] **after** `self.meta` has already been rebound to
    /// `NodeBacking::LocalScratchFile` at `new_ino`: atomically swaps every matching entry in
    /// `self.file_handles` to `OpenFileHandle::LocalScratch { ino: new_ino, .. }`, demotes any
    /// handle that raced in via `op_open` before `meta` rebound, and finally releases
    /// `held_writer_guards` so blocked `op_write`/`op_setattr` callers resume cleanly on `scr_path`.
    async fn commit_demoted_local_scratch_handles(
        &self,
        old_ino: u64,
        new_ino: u64,
        scr_path: &Path,
        demotion: PendingScratchDemotion,
    ) {
        let PendingScratchDemotion {
            reopened,
            held_writer_guards,
            ..
        } = demotion;
        let mut swapped_fhs: HashSet<u64> = HashSet::with_capacity(reopened.len());
        let late_handles: Vec<(u64, bool)> = {
            let mut handles = self.file_handles.lock().await;
            for (fh, file, writable) in reopened {
                if let Some(handle) = handles.get_mut(&fh) {
                    // Overwriting `ReadOnlyCloud` / `LazyReadWriteCloud` drops its
                    // `Arc<CloudReaderGuard>`, unregistering `open_cloud_readers` once.
                    *handle = OpenFileHandle::LocalScratch {
                        ino: new_ino,
                        file: Arc::new(StdMutex::new(file)),
                        writable,
                        flushed: Arc::new(AtomicBool::new(!writable)),
                    };
                    swapped_fhs.insert(fh);
                }
            }
            handles
                .iter()
                .filter_map(|(&fh, h)| {
                    if swapped_fhs.contains(&fh) {
                        return None;
                    }
                    match h {
                        OpenFileHandle::WritableStaging { ino, .. }
                        | OpenFileHandle::LazyReadWriteCloud { ino, .. }
                            if *ino == old_ino || *ino == new_ino =>
                        {
                            Some((fh, true))
                        }
                        OpenFileHandle::ReadOnlyLocalDirty { ino, .. }
                        | OpenFileHandle::ReadOnlyCloud { ino, .. }
                            if *ino == old_ino || *ino == new_ino =>
                        {
                            Some((fh, false))
                        }
                        _ => None,
                    }
                })
                .collect()
        };

        if !late_handles.is_empty() {
            let open_path = scr_path.to_path_buf();
            if let Ok(Ok(late_reopened)) =
                tokio::task::spawn_blocking(move || -> io::Result<Vec<(u64, fs::File, bool)>> {
                    let mut out = Vec::with_capacity(late_handles.len());
                    for (fh, writable) in late_handles {
                        let mut opts = OpenOptions::new();
                        opts.read(true).write(writable);
                        let f = opts.open(&open_path)?;
                        out.push((fh, f, writable));
                    }
                    Ok(out)
                })
                .await
            {
                let mut late_writers: Vec<WriterHandleSlot> = Vec::new();
                {
                    let mut handles = self.file_handles.lock().await;
                    for (fh, file, writable) in late_reopened {
                        if let Some(handle) = handles.get_mut(&fh) {
                            match handle {
                                OpenFileHandle::WritableStaging { writer, .. } => {
                                    late_writers.push(Arc::clone(writer));
                                }
                                OpenFileHandle::LazyReadWriteCloud {
                                    promoted_writer, ..
                                } => {
                                    late_writers.push(Arc::clone(promoted_writer));
                                }
                                _ => {}
                            }
                            *handle = OpenFileHandle::LocalScratch {
                                ino: new_ino,
                                file: Arc::new(StdMutex::new(file)),
                                writable,
                                flushed: Arc::new(AtomicBool::new(!writable)),
                            };
                        }
                    }
                }
                for writer in late_writers {
                    if let Some(w) = writer.lock().await.take() {
                        w.close_discarded();
                    }
                }
            }
        }

        drop(held_writer_guards);
    }

    /// Quiesces all open writable `LocalScratch` handles on `target_ino` in deterministic ascending
    /// `fh` order, flushes their descriptors (`sync_data`), and returns `(has_unflushed_open, guards)`
    /// so rename-to-synced can copy, adopt, rebind, and promote handles without losing concurrent writes.
    async fn quiesce_open_scratch_handles(
        &self,
        target_ino: u64,
    ) -> (bool, Vec<OwnedMutexGuard<()>>) {
        loop {
            let writable_fhs: Vec<u64> = {
                let handles = self.file_handles.lock().await;
                let mut fhs: Vec<u64> = handles
                    .iter()
                    .filter_map(|(&fh, h)| match h {
                        OpenFileHandle::LocalScratch {
                            ino,
                            writable: true,
                            ..
                        } if *ino == target_ino => Some(fh),
                        _ => None,
                    })
                    .collect();
                fhs.sort_unstable();
                fhs
            };

            let mut guards = Vec::with_capacity(writable_fhs.len());
            for &fh in &writable_fhs {
                guards.push(self.scratch_io_lock_for_fh(fh).lock_owned().await);
            }

            let (live_fhs, has_unflushed, files_to_sync) = {
                let handles = self.file_handles.lock().await;
                let mut fhs = Vec::new();
                let mut unflushed = false;
                let mut files = Vec::new();
                for (&fh, h) in handles.iter() {
                    if let OpenFileHandle::LocalScratch {
                        ino,
                        file,
                        writable: true,
                        flushed,
                    } = h
                    {
                        if *ino == target_ino {
                            fhs.push(fh);
                            if !flushed.load(Ordering::SeqCst) {
                                unflushed = true;
                            }
                            files.push(Arc::clone(file));
                        }
                    }
                }
                fhs.sort_unstable();
                (fhs, unflushed, files)
            };

            if live_fhs != writable_fhs {
                drop(guards);
                continue;
            }

            if !files_to_sync.is_empty() {
                let _ = tokio::task::spawn_blocking(move || {
                    for file in files_to_sync {
                        let f = file.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = f.sync_data();
                    }
                })
                .await;
            }

            return (has_unflushed, guards);
        }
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
                let overlay_dirty = self.overlay.get_dirty_by_rel(dst_rel);
                let store = Arc::clone(&self.store);
                let root_id = self.root.id;
                let dst_rel_owned = dst_rel.to_string();
                let staging_file = tokio::task::spawn_blocking(move || {
                    overlay_dirty
                        .or_else(|| {
                            store
                                .get_dirty_staging_by_rel_path(root_id, &dst_rel_owned)
                                .ok()
                                .flatten()
                        })
                        .and_then(|d| fs::File::open(&d.staging_path).ok())
                        .map(|f| Arc::new(StdMutex::new(f)))
                })
                .await
                .ok()
                .flatten();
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

#[cfg(test)]
mod replaced_file_tests {
    use super::super::super::protocol::FUSE_ROOT_ID;
    use super::super::super::test_support::{
        mock_box, read_all, save_new, sha1_hex, unmounted_folder, LiveMockBoxState,
        OnlineFolderParts,
    };
    use openboxsync_core::hydration::{HydrationCacheManager, HydrationConfig};
    use openboxsync_core::virtual_fs::NodeBacking;
    use std::sync::{Arc, Mutex};

    /// The ways of Vim and Emacs (backup name first), of GTK editors (temporary file, backup name,
    /// then the temporary file in its place), and of programs that delete the old file.
    #[tokio::test]
    async fn test_a_file_that_an_editor_replaces_stays_the_same_file_on_box() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        for (way, is_open) in [
            ("backup", true),
            ("temp and backup", false),
            ("delete", true),
        ] {
            let name = format!("{way}.txt");
            let backup = format!("{way}.txt~");
            save_new(&folder, &name, b"first").await;
            assert!(folder.flush_and_sync_inode_metadata(&name).await);
            let id_of = |name: &str| {
                let on_box = on_box.lock().unwrap();
                let mut found = on_box.files.values().filter(|f| f.name == name);
                let file = found.next().unwrap_or_else(|| panic!("{way}: not on Box"));
                assert!(found.next().is_none());
                (file.id.clone(), file.bytes.to_vec())
            };
            let (before, _) = id_of(&name);
            let ino = folder.meta.lock().await.by_rel_path[&name];
            let reader = match is_open {
                true => Some(folder.op_open(ino, libc::O_RDONLY as u32, 0).await.unwrap()),
                false => None,
            };

            if way == "delete" {
                folder.op_unlink(FUSE_ROOT_ID, &name).await.unwrap();
                save_new(&folder, &name, b"second").await;
            } else {
                if way == "temp and backup" {
                    save_new(&folder, ".goutputstream-A1B2C3", b"second").await;
                }
                let to_backup = folder.op_rename(FUSE_ROOT_ID, &name, FUSE_ROOT_ID, &backup, 0);
                assert_eq!(to_backup.await, Ok(()), "{way}");
                assert_eq!(read_all(&folder, &backup).await, b"first", "{way}");
                if way == "temp and backup" {
                    let temp = ".goutputstream-A1B2C3";
                    let in_place = folder.op_rename(FUSE_ROOT_ID, temp, FUSE_ROOT_ID, &name, 0);
                    assert_eq!(in_place.await, Ok(()), "{way}");
                } else {
                    save_new(&folder, &name, b"second").await;
                }
            }
            if let Some(reader) = reader {
                folder.op_release(reader.fh).await.unwrap();
            }
            folder.flush_and_sync_inode_metadata(&name).await;

            assert_eq!(id_of(&name), (before, b"second".to_vec()), "{way}");
            assert_eq!(read_all(&folder, &name).await, b"second", "{way}");
            let on_box = on_box.lock().unwrap();
            assert!(on_box.files.values().all(|f| f.name != backup), "{way}");
        }
    }

    fn files_on_box(on_box: &Mutex<LiveMockBoxState>) -> Vec<(String, String, Vec<u8>)> {
        let on_box = on_box.lock().unwrap();
        let mut files: Vec<_> = on_box
            .files
            .values()
            .map(|f| (f.name.clone(), f.id.clone(), f.bytes.to_vec()))
            .collect();
        files.sort();
        files
    }

    #[tokio::test]
    async fn test_a_file_replaced_while_box_is_out_of_reach_is_sent_as_its_next_version() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        save_new(&folder, "a.txt", b"first").await;
        assert!(folder.flush_and_sync_inode_metadata("a.txt").await);
        let id = files_on_box(&on_box)[0].1.clone();
        assert_eq!(read_all(&folder, "a.txt").await, b"first");

        on_box.lock().unwrap().offline = true;
        let to_backup = folder.op_rename(FUSE_ROOT_ID, "a.txt", FUSE_ROOT_ID, "a.txt~", 0);
        assert_eq!(to_backup.await, Ok(()));
        save_new(&folder, "a.txt", b"second").await;
        assert_eq!(read_all(&folder, "a.txt").await, b"second");
        assert_eq!(read_all(&folder, "a.txt~").await, b"first");
        on_box.lock().unwrap().offline = false;
        let is_sent = || files_on_box(&on_box)[0].2 == b"second";
        for _ in 0..200 {
            // The attempts made when the file was closed may still go on.
            if is_sent() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            folder.flush_and_sync_inode_metadata("a.txt").await;
        }
        let expected = ("a.txt".to_string(), id, b"second".to_vec());
        assert_eq!(files_on_box(&on_box), [expected]);
    }

    #[tokio::test]
    async fn test_a_file_that_may_not_be_deleted_on_box_keeps_its_name() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, root_id) = (parts.store.clone(), parts.root.id);
        let (folder, _running) = unmounted_folder(parts);
        save_new(&folder, "a.txt", b"first").await;
        assert!(folder.flush_and_sync_inode_metadata("a.txt").await);
        let before = files_on_box(&on_box);
        let delete = ("DELETE".to_string(), format!("/2.0/files/{}", before[0].1));
        on_box.lock().unwrap().refused.insert(delete, 403);
        let to_backup = folder.op_rename(FUSE_ROOT_ID, "a.txt", FUSE_ROOT_ID, "a.txt~", 0);
        assert_eq!(to_backup.await, Err(libc::EACCES));
        assert_eq!(read_all(&folder, "a.txt").await, b"first");
        let unsent = store.get_dirty_staging_by_rel_path(root_id, "a.txt");
        assert!(unsent.unwrap().is_none());
        assert_eq!(files_on_box(&on_box), before);
    }

    /// The program is killed, or updated, while a file has a name that is not synced.
    #[tokio::test]
    async fn test_the_only_copy_of_a_file_survives_the_end_of_the_program() {
        for is_saved_again in [false, true] {
            let (server, on_box) = mock_box().await;
            let tmp = tempfile::TempDir::new().unwrap();
            let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
            let (paths, store, client) = (
                parts.paths.clone(),
                parts.store.clone(),
                parts.client.clone(),
            );
            let (folder, running) = unmounted_folder(parts);
            save_new(&folder, "thesis.tex", b"years of work").await;
            assert!(folder.flush_and_sync_inode_metadata("thesis.tex").await);
            save_new(&folder, "thesis.tex", b"years of work and a day").await;
            let to_backup =
                folder.op_rename(FUSE_ROOT_ID, "thesis.tex", FUSE_ROOT_ID, "thesis.tex~", 0);
            assert_eq!(to_backup.await, Ok(()));
            assert!(files_on_box(&on_box).is_empty());
            if is_saved_again {
                save_new(&folder, "thesis.tex", b"done").await;
            }
            drop((folder, running));

            let _next = HydrationCacheManager::open(
                paths.clone(),
                store,
                client,
                HydrationConfig::default(),
            )
            .unwrap();
            let kept: Vec<_> = std::fs::read_dir(paths.recovered_edits_dir())
                .map(|dir| dir.map(|entry| entry.unwrap().path()).collect())
                .unwrap_or_default();
            if is_saved_again {
                assert!(kept.is_empty(), "{kept:?}");
            } else {
                assert_eq!(kept.len(), 1, "{kept:?}");
                assert!(kept[0].to_string_lossy().ends_with(" thesis.tex"));
                assert_eq!(std::fs::read(&kept[0]).unwrap(), b"years of work and a day");
            }
        }
    }

    #[tokio::test]
    async fn test_a_file_in_a_new_folder_does_not_replace_one_in_the_folder_before() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        let save_in = async |dir: u64, content: &[u8]| {
            let flags = (libc::O_CREAT | libc::O_WRONLY) as u32;
            let fh = folder.op_create(dir, "a.txt", flags).await.unwrap().open.fh;
            folder.op_write(fh, 0, content).await.unwrap();
            folder.op_release(fh).await.unwrap();
            assert!(folder.flush_and_sync_inode_metadata("d/a.txt").await);
        };
        let first = folder.op_mkdir(FUSE_ROOT_ID, "d").await.unwrap().nodeid;
        save_in(first, b"first").await;
        folder.op_unlink(first, "a.txt").await.unwrap();
        let away = folder.op_rename(FUSE_ROOT_ID, "d", FUSE_ROOT_ID, "d-old", 0);
        away.await.unwrap();
        let second = folder.op_mkdir(FUSE_ROOT_ID, "d").await.unwrap().nodeid;
        save_in(second, b"second").await;

        let on_box = on_box.lock().unwrap();
        let files = on_box.collect_rel_files("1");
        assert_eq!(files.keys().collect::<Vec<_>>(), ["d/a.txt"]);
        assert_eq!(files["d/a.txt"].1, b"second");
    }

    /// The pages of a file that a program reads bit by bit must all be from the same version.
    #[tokio::test]
    async fn test_an_open_file_never_shows_half_of_the_old_and_half_of_a_new_version() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        save_new(&folder, "a.txt", b"first").await;
        assert!(folder.flush_and_sync_inode_metadata("a.txt").await);
        let ino = folder
            .op_lookup(FUSE_ROOT_ID, "a.txt")
            .await
            .unwrap()
            .nodeid;
        let open = async || folder.op_open(ino, libc::O_RDONLY as u32, 0).await.unwrap();
        let read = async |fh: u64| {
            let (_keep, cancel) = tokio::sync::watch::channel(false);
            folder.op_read(fh, 0, 5, 0, cancel).await
        };
        let before = open().await.fh;
        assert_eq!(read(before).await.unwrap(), b"first");

        {
            let mut on_box = on_box.lock().unwrap();
            let file = on_box.files.values_mut().next().unwrap();
            file.bytes = Arc::new(b"other".to_vec());
            file.sha1 = sha1_hex(b"other");
            file.etag += 1;
        }
        folder.apply_box_events(&[], true).await;
        assert_eq!(read_all(&folder, "a.txt").await, b"other");
        assert_eq!(read(before).await, Err(libc::EIO));
        folder.op_release(before).await.unwrap();

        let fh = open().await.fh;
        assert_eq!(read(fh).await.unwrap(), b"other");
        folder.op_release(fh).await.unwrap();
    }

    /// Editors compare the time of a file with the one that it had after their last save.
    #[tokio::test]
    async fn test_the_time_of_a_saved_file_does_not_change_when_it_is_uploaded() {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        let time_of = async |name: &str| {
            let found = folder.op_lookup(FUSE_ROOT_ID, name).await.unwrap();
            (found.attr.mtime, found.attr.mtimensec)
        };
        for saved_as in ["notes.txt", ".goutputstream-A1B2C3"] {
            save_new(&folder, saved_as, b"text").await;
            let after_save = time_of(saved_as).await;
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            if saved_as != "notes.txt" {
                let in_place =
                    folder.op_rename(FUSE_ROOT_ID, saved_as, FUSE_ROOT_ID, "notes.txt", 0);
                in_place.await.unwrap();
                assert_eq!(
                    time_of("notes.txt").await,
                    after_save,
                    "{saved_as}: renamed"
                );
            }
            folder.flush_and_sync_inode_metadata("notes.txt").await;
            assert_eq!(
                time_of("notes.txt").await,
                after_save,
                "{saved_as}: uploaded"
            );
            folder.apply_box_events(&[], true).await;
            assert_eq!(time_of("notes.txt").await, after_save, "{saved_as}: listed");
        }
    }

    #[tokio::test]
    async fn test_renaming_ignored_scratch_folder_to_synced_promotes_nested_folders_and_files() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, hydration, root_id) = (
            Arc::clone(&parts.store),
            Arc::clone(&parts.hydration),
            parts.root.id,
        );
        let (folder, _running) = unmounted_folder(parts);

        // Names matching `*~` are globally ignored by built-in safety ignore rules, so `draft_dir~`
        // and everything created under it starts as `LocalScratchFolder` / `LocalScratchFile`.
        let top_dir = folder.op_mkdir(FUSE_ROOT_ID, "draft_dir~").await.unwrap();
        let sub_dir = folder.op_mkdir(top_dir.nodeid, "sub").await.unwrap();
        let deep_dir = folder.op_mkdir(sub_dir.nodeid, "deep").await.unwrap();
        let nested_ign = folder
            .op_mkdir(sub_dir.nodeid, "ignored_sub~")
            .await
            .unwrap();

        let write_closed = async |dir_ino: u64, name: &str, bytes: &[u8]| {
            let flags = (libc::O_CREAT | libc::O_WRONLY) as u32;
            let created = folder.op_create(dir_ino, name, flags).await.unwrap();
            folder.op_write(created.open.fh, 0, bytes).await.unwrap();
            folder.op_release(created.open.fh).await.unwrap();
        };
        write_closed(top_dir.nodeid, "top.txt", b"top-data").await;
        write_closed(sub_dir.nodeid, "mid.txt", b"mid-data").await;
        write_closed(deep_dir.nodeid, "leaf.txt", b"leaf-data").await;
        // Still-ignored children under the renamed tree must remain local scratch.
        write_closed(sub_dir.nodeid, ".keep.swp", b"swap-data").await;
        write_closed(nested_ign.nodeid, "pkg.js", b"pkg-data").await;

        // Also hold one scratch file open for writing across the folder rename.
        let open_child = folder
            .op_create(
                sub_dir.nodeid,
                "open.txt",
                (libc::O_CREAT | libc::O_RDWR) as u32,
            )
            .await
            .unwrap();
        folder
            .op_write(open_child.open.fh, 0, b"before-")
            .await
            .unwrap();

        assert!(on_box.lock().unwrap().files.is_empty());
        assert_eq!(on_box.lock().unwrap().folders.len(), 1);

        // Rename ignored folder -> non-ignored synced folder `project`.
        folder
            .op_rename(FUSE_ROOT_ID, "draft_dir~", FUSE_ROOT_ID, "project", 0)
            .await
            .unwrap();

        // Finish writing to the promoted open handle and close it.
        folder
            .op_write(open_child.open.fh, 7, b"after")
            .await
            .unwrap();
        folder.op_release(open_child.open.fh).await.unwrap();

        {
            let meta = folder.meta.lock().await;
            for dir_rel in ["project", "project/sub", "project/sub/deep"] {
                let ino = meta.by_rel_path[dir_rel];
                assert!(
                    matches!(
                        meta.get(ino).unwrap().backing,
                        NodeBacking::RemoteFolder { .. }
                    ),
                    "{dir_rel} must be promoted to RemoteFolder"
                );
            }
            let nested_ign_ino = meta.by_rel_path["project/sub/ignored_sub~"];
            assert!(
                matches!(
                    meta.get(nested_ign_ino).unwrap().backing,
                    NodeBacking::LocalScratchFolder { .. }
                ),
                "nested ignored folder must remain LocalScratchFolder"
            );
            for scr_rel in ["project/sub/.keep.swp", "project/sub/ignored_sub~/pkg.js"] {
                let ino = meta.by_rel_path[scr_rel];
                assert!(
                    matches!(
                        meta.get(ino).unwrap().backing,
                        NodeBacking::LocalScratchFile { .. }
                    ),
                    "{scr_rel} must remain LocalScratchFile"
                );
                assert!(store
                    .get_dirty_staging_by_rel_path(root_id, scr_rel)
                    .unwrap()
                    .is_none());
            }
        }

        // Flush promoted dirty files to Box and verify the exact synced tree on Box.
        for (rel, res) in hydration.flush_all_dirty_files().await.unwrap() {
            res.unwrap_or_else(|e| panic!("failed flushing promoted {rel}: {e}"));
        }
        let on_box_files: Vec<(String, Vec<u8>)> = {
            let mut v: Vec<_> = on_box
                .lock()
                .unwrap()
                .collect_rel_files("1")
                .into_iter()
                .map(|(rel, (_, bytes))| (rel, bytes))
                .collect();
            v.sort();
            v
        };
        assert_eq!(
            on_box_files,
            vec![
                (
                    "project/sub/deep/leaf.txt".to_string(),
                    b"leaf-data".to_vec()
                ),
                ("project/sub/mid.txt".to_string(), b"mid-data".to_vec()),
                ("project/sub/open.txt".to_string(), b"before-after".to_vec()),
                ("project/top.txt".to_string(), b"top-data".to_vec()),
            ]
        );

        // Still-ignored scratch files remain locally readable and were never uploaded.
        let swp_ino = folder.meta.lock().await.by_rel_path["project/sub/.keep.swp"];
        let swp_fh = folder
            .op_open(swp_ino, libc::O_RDONLY as u32, 0)
            .await
            .unwrap()
            .fh;
        let (_keep, cancel) = tokio::sync::watch::channel(false);
        assert_eq!(
            folder.op_read(swp_fh, 0, 64, 0, cancel).await.unwrap(),
            b"swap-data"
        );
        folder.op_release(swp_fh).await.unwrap();
    }

    #[tokio::test]
    async fn test_rename_local_scratch_file_guards_open_handles_before_unlinking_displaced_scratch()
    {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));

        save_new(&folder, "target.txt~", b"old-open-bytes").await;
        let target_ino = folder.meta.lock().await.by_rel_path["target.txt~"];
        let old_scr_path = match &folder.meta.lock().await.get(target_ino).unwrap().backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => scratch_path.clone(),
            other => panic!("expected LocalScratchFile, got {other:?}"),
        };
        let open_reader = folder
            .op_open(target_ino, libc::O_RDONLY as u32, 0)
            .await
            .unwrap();

        // Overwrite `target.txt~` with `replacement.txt~` while `open_reader` is still open.
        save_new(&folder, "replacement.txt~", b"new-bytes").await;
        let rep_ino = folder.meta.lock().await.by_rel_path["replacement.txt~"];
        let rep_scr_path = match &folder.meta.lock().await.get(rep_ino).unwrap().backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => scratch_path.clone(),
            other => panic!("expected LocalScratchFile, got {other:?}"),
        };
        folder
            .op_rename(
                FUSE_ROOT_ID,
                "replacement.txt~",
                FUSE_ROOT_ID,
                "target.txt~",
                0,
            )
            .await
            .unwrap();

        // Displaced scratch file must remain on disk while `open_reader` holds it open!
        assert!(
            old_scr_path.exists(),
            "must not unlink displaced LocalScratchFile while open_handles > 0"
        );
        let (_keep, cancel) = tokio::sync::watch::channel(false);
        assert_eq!(
            folder
                .op_read(open_reader.fh, 0, 64, 0, cancel)
                .await
                .unwrap(),
            b"old-open-bytes"
        );
        assert_eq!(read_all(&folder, "target.txt~").await, b"new-bytes");

        // Final release of the displaced handle cleans up the unlinked scratch file on disk.
        folder.op_release(open_reader.fh).await.unwrap();
        assert!(
            !old_scr_path.exists(),
            "displaced scratch file must be removed once final open handle closes"
        );

        // When `open_handles == 0`, overwriting removes the displaced scratch file immediately.
        save_new(&folder, "third.txt~", b"third-bytes").await;
        folder
            .op_rename(FUSE_ROOT_ID, "third.txt~", FUSE_ROOT_ID, "target.txt~", 0)
            .await
            .unwrap();
        assert!(
            !rep_scr_path.exists(),
            "closed displaced LocalScratchFile must be removed immediately on overwrite"
        );
        assert_eq!(read_all(&folder, "target.txt~").await, b"third-bytes");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_rename_dirty_to_ignored_preserves_concurrent_open_writes() {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));

        for iter in 0..8usize {
            let name = format!("race_{iter}.txt");
            let backup = format!("race_{iter}.txt~");
            save_new(&folder, &name, b"initial").await;
            assert!(folder.flush_and_sync_inode_metadata(&name).await);

            let ino = folder.meta.lock().await.by_rel_path[&name];
            let fh = folder
                .op_open(ino, (libc::O_RDWR | libc::O_TRUNC) as u32, 0)
                .await
                .unwrap()
                .fh;

            // Write 64 fixed-size 8-byte blocks at disjoint offsets while concurrently renaming
            // the open dirty file to an ignored backup name across a real HTTP DELETE to Box.
            let blocks = 64usize;
            let folder_w = Arc::clone(&folder);
            let writer_task = tokio::spawn(async move {
                for b in 0..blocks {
                    let chunk = format!("BLK{b:04}!");
                    assert_eq!(chunk.len(), 8);
                    folder_w
                        .op_write(fh, (b * 8) as u64, chunk.as_bytes())
                        .await
                        .unwrap();
                    if b % 4 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            });
            let folder_r = Arc::clone(&folder);
            let name_c = name.clone();
            let backup_c = backup.clone();
            let rename_task = tokio::spawn(async move {
                tokio::task::yield_now().await;
                folder_r
                    .op_rename(FUSE_ROOT_ID, &name_c, FUSE_ROOT_ID, &backup_c, 0)
                    .await
            });

            writer_task.await.unwrap();
            rename_task.await.unwrap().unwrap();
            folder.op_release(fh).await.unwrap();

            let mut expected = Vec::with_capacity(blocks * 8);
            for b in 0..blocks {
                expected.extend_from_slice(format!("BLK{b:04}!").as_bytes());
            }
            assert_eq!(
                read_all(&folder, &backup).await,
                expected,
                "iter {iter}: concurrent open writes must never be lost across rename-to-ignored"
            );
        }
    }

    #[tokio::test]
    async fn test_rename_remote_file_overwrite_propagates_exact_errno_without_side_effects() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, root_id) = (Arc::clone(&parts.store), parts.root.id);
        let (folder, _running) = unmounted_folder(parts);

        save_new(&folder, "src.txt", b"from-src").await;
        assert!(folder.flush_and_sync_inode_metadata("src.txt").await);
        save_new(&folder, "dst.txt", b"orig-dst").await;
        assert!(folder.flush_and_sync_inode_metadata("dst.txt").await);

        let dst_id = {
            let box_state = on_box.lock().unwrap();
            box_state
                .files
                .values()
                .find(|f| f.name == "dst.txt")
                .unwrap()
                .id
                .clone()
        };
        let upload_key = (
            "POST".to_string(),
            format!("/api/2.0/files/{dst_id}/content"),
        );

        // 1. Clean destination + 403 Forbidden -> EACCES, zero bogus read-only copies or dirty rows.
        on_box
            .lock()
            .unwrap()
            .refused
            .insert(upload_key.clone(), 403);
        assert_eq!(
            folder
                .op_rename(FUSE_ROOT_ID, "src.txt", FUSE_ROOT_ID, "dst.txt", 0)
                .await,
            Err(libc::EACCES)
        );
        assert!(store
            .list_dirty_staging_for_root(root_id)
            .unwrap()
            .is_empty());
        assert!(store
            .list_rejected_uploads_for_root(root_id)
            .unwrap()
            .is_empty());
        assert_eq!(read_all(&folder, "src.txt").await, b"from-src");
        assert_eq!(read_all(&folder, "dst.txt").await, b"orig-dst");
        {
            let meta = folder.meta.lock().await;
            assert!(
                !meta.by_rel_path.keys().any(|k| k.contains("local copy")),
                "failed 403 overwrite must not fabricate read-only local copy"
            );
        }

        // 2. Clean destination + 507 Quota Exceeded -> ENOSPC, zero rejected rows.
        on_box
            .lock()
            .unwrap()
            .refused
            .insert(upload_key.clone(), 507);
        assert_eq!(
            folder
                .op_rename(FUSE_ROOT_ID, "src.txt", FUSE_ROOT_ID, "dst.txt", 0)
                .await,
            Err(libc::ENOSPC)
        );
        assert!(store
            .list_rejected_uploads_for_root(root_id)
            .unwrap()
            .is_empty());

        // 3. Dirty destination + 403 Forbidden -> EACCES AND preserves dst's uncommitted edits.
        on_box.lock().unwrap().refused.remove(&upload_key);
        on_box.lock().unwrap().offline = true;
        let dst_ino = folder.meta.lock().await.by_rel_path["dst.txt"];
        let fh = folder
            .op_open(dst_ino, (libc::O_WRONLY | libc::O_TRUNC) as u32, 0)
            .await
            .unwrap()
            .fh;
        folder.op_write(fh, 0, b"unsent-dst").await.unwrap();
        // Snapshot pre-existing background tasks (such as 600s coalesced-flush sleepers from
        // earlier `save_new` calls) so we await ONLY the flush spawned by this `op_release` while
        // Box is still offline, preventing it from racing into the `offline = false` + 403 setup.
        let prior_flushes: Vec<_> = {
            let mut guard = folder
                .background_flushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        folder.op_release(fh).await.unwrap();
        let release_flushes: Vec<_> = {
            let mut guard = folder
                .background_flushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        {
            let mut guard = folder
                .background_flushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.extend(prior_flushes);
        }
        for handle in release_flushes {
            let _ = handle.await;
        }
        assert!(folder.hydration.wait_for_active_uploads(None).await);
        on_box.lock().unwrap().offline = false;
        on_box
            .lock()
            .unwrap()
            .refused
            .insert(upload_key.clone(), 403);
        assert_eq!(
            folder
                .op_rename(FUSE_ROOT_ID, "src.txt", FUSE_ROOT_ID, "dst.txt", 0)
                .await,
            Err(libc::EACCES)
        );
        assert_eq!(read_all(&folder, "dst.txt").await, b"unsent-dst");

        // 4. Once Box accepts the version upload, overwrite succeeds cleanly and deletes `src.txt`.
        on_box.lock().unwrap().refused.remove(&upload_key);
        folder
            .op_rename(FUSE_ROOT_ID, "src.txt", FUSE_ROOT_ID, "dst.txt", 0)
            .await
            .unwrap();
        assert_eq!(read_all(&folder, "dst.txt").await, b"from-src");
        assert_eq!(
            files_on_box(&on_box),
            vec![("dst.txt".to_string(), dst_id, b"from-src".to_vec())]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_rename_to_ignored_concurrent_write_and_setattr_never_resurrect_old_synced_path() {
        use super::super::super::protocol::{FuseSetattrIn, FATTR_FH, FATTR_SIZE};

        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, root_id) = (Arc::clone(&parts.store), parts.root.id);
        let (folder, _running) = unmounted_folder(parts);

        // Exercise BOTH dirty-staged (`O_RDWR | O_TRUNC`) and clean-remote (`LazyReadWriteCloud`
        // via `O_RDWR` without `O_TRUNC`) rename-to-ignored under concurrent `op_write` + `op_setattr(FATTR_SIZE)`.
        for (idx, truncate) in [true, false, true, false, true, false]
            .into_iter()
            .enumerate()
        {
            let name = format!("demote_race_{idx}.txt");
            let backup = format!("demote_race_{idx}.txt~");
            save_new(&folder, &name, b"seed-content-0123456789").await;
            assert!(folder.flush_and_sync_inode_metadata(&name).await);

            let ino = folder.meta.lock().await.by_rel_path[&name];
            let open_flags = if truncate {
                (libc::O_RDWR | libc::O_TRUNC) as u32
            } else {
                libc::O_RDWR as u32
            };
            let fh = folder.op_open(ino, open_flags, 0).await.unwrap().fh;

            let blocks = 48usize;
            let folder_w = Arc::clone(&folder);
            let writer_task = tokio::spawn(async move {
                // Start with an `ftruncate` via `op_setattr(FATTR_FH | FATTR_SIZE)` then stream writes.
                let setattr_trunc = FuseSetattrIn {
                    valid: FATTR_FH | FATTR_SIZE,
                    fh,
                    size: 0,
                    ..FuseSetattrIn::default()
                };
                folder_w.op_setattr(ino, &setattr_trunc).await.unwrap();
                for b in 0..blocks {
                    let chunk = format!("WRT{b:04}!");
                    folder_w
                        .op_write(fh, (b * 8) as u64, chunk.as_bytes())
                        .await
                        .unwrap();
                    if b % 3 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                // Extend slightly via `op_setattr(FATTR_SIZE)` then restore exact length.
                let final_len = (blocks * 8) as u64;
                let setattr_grow = FuseSetattrIn {
                    valid: FATTR_FH | FATTR_SIZE,
                    fh,
                    size: final_len + 16,
                    ..FuseSetattrIn::default()
                };
                folder_w.op_setattr(ino, &setattr_grow).await.unwrap();
                let setattr_fit = FuseSetattrIn {
                    valid: FATTR_FH | FATTR_SIZE,
                    fh,
                    size: final_len,
                    ..FuseSetattrIn::default()
                };
                folder_w.op_setattr(ino, &setattr_fit).await.unwrap();
            });

            let folder_r = Arc::clone(&folder);
            let name_c = name.clone();
            let backup_c = backup.clone();
            let rename_task = tokio::spawn(async move {
                tokio::task::yield_now().await;
                folder_r
                    .op_rename(FUSE_ROOT_ID, &name_c, FUSE_ROOT_ID, &backup_c, 0)
                    .await
            });

            writer_task.await.unwrap();
            rename_task.await.unwrap().unwrap();
            folder.op_release(fh).await.unwrap();

            let mut expected = Vec::with_capacity(blocks * 8);
            for b in 0..blocks {
                expected.extend_from_slice(format!("WRT{b:04}!").as_bytes());
            }
            assert_eq!(
                read_all(&folder, &backup).await,
                expected,
                "iter {idx} (truncate={truncate}): demoted scratch file lost concurrent writes/setattr"
            );
            assert!(
                store
                    .get_dirty_staging_by_rel_path(root_id, &name)
                    .unwrap()
                    .is_none(),
                "iter {idx} (truncate={truncate}): old synced path must NEVER be ghost-resurrected in dirty_staging_files"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_rename_open_local_scratch_to_synced_preserves_concurrent_writes() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let hydration = Arc::clone(&parts.hydration);
        let (folder, _running) = unmounted_folder(parts);

        for iter in 0..8usize {
            let tmp_name = format!(".qsave_race_{iter}.tmp~");
            let final_name = format!("promoted_{iter}.txt");
            let created = folder
                .op_create(
                    FUSE_ROOT_ID,
                    &tmp_name,
                    (libc::O_CREAT | libc::O_RDWR) as u32,
                )
                .await
                .unwrap();
            let fh = created.open.fh;

            let blocks = 64usize;
            let folder_w = Arc::clone(&folder);
            let writer_task = tokio::spawn(async move {
                for b in 0..blocks {
                    let chunk = format!("SCR{b:04}!");
                    folder_w
                        .op_write(fh, (b * 8) as u64, chunk.as_bytes())
                        .await
                        .unwrap();
                    if b % 4 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            });

            let folder_r = Arc::clone(&folder);
            let tmp_c = tmp_name.clone();
            let final_c = final_name.clone();
            let rename_task = tokio::spawn(async move {
                tokio::task::yield_now().await;
                folder_r
                    .op_rename(FUSE_ROOT_ID, &tmp_c, FUSE_ROOT_ID, &final_c, 0)
                    .await
            });

            writer_task.await.unwrap();
            rename_task.await.unwrap().unwrap();
            folder.op_release(fh).await.unwrap();

            for (rel, res) in hydration.flush_all_dirty_files().await.unwrap() {
                res.unwrap_or_else(|e| panic!("failed flushing {rel}: {e}"));
            }

            let mut expected = Vec::with_capacity(blocks * 8);
            for b in 0..blocks {
                expected.extend_from_slice(format!("SCR{b:04}!").as_bytes());
            }
            assert_eq!(
                read_all(&folder, &final_name).await,
                expected,
                "iter {iter}: concurrent writes on open LocalScratch must survive promotion"
            );
            let uploaded = {
                let on_box = on_box.lock().unwrap();
                on_box
                    .files
                    .values()
                    .find(|f| f.name == final_name)
                    .map(|f| f.bytes.to_vec())
            };
            assert_eq!(
                uploaded.as_deref(),
                Some(expected.as_slice()),
                "iter {iter}: uploaded Box file must contain all concurrent scratch writes"
            );
        }
    }
}
