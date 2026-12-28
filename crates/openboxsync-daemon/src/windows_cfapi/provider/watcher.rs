//! Lightweight root-level `ReadDirectoryChangesW` watcher for a connected Windows `CfApi`
//! sync root.
//!
//! `cldflt.sys` only emits `NOTIFY_FILE_CLOSE_COMPLETION` / `NOTIFY_RENAME_COMPLETION` for
//! existing cloud placeholders. Brand-new regular files, brand-new local subfolders, `.boxignore`
//! edits, and Step 2 of Microsoft Office / Notepad++ atomic temp-rename saves (`~WRL0001.tmp` ->
//! `Report.docx`) create or rename non-placeholder filesystem entries, so this single recursive
//! root watcher detects and stages them promptly without ever opening per-subdirectory handles.

#![cfg(windows)]

use super::super::ffi;
use super::{is_internal_root_control_file, CfApiSyncRootProvider};
use notify::event::{CreateKind, ModifyKind};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use openboxsync_core::ignore::BOXIGNORE_FILENAME;
use openboxsync_core::platform::to_os_fs_path;
use openboxsync_core::virtual_fs::{
    is_windows_atomic_temp_filename, join_rel, normalize_rel, rel_path_from_windows_normalized,
    split_parent_and_name,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};

const CFAPI_LOCAL_WATCH_DEBOUNCE: Duration = Duration::from_millis(250);

/// Starts a single `RecursiveMode::Recursive` watcher on `provider.mountpoint` and a coalescing
/// async handler that stages brand-new local files, new local folders, and Office/Notepad++
/// atomic temp-rename replacements.
pub(crate) fn spawn_cfapi_local_watcher(
    provider: Arc<CfApiSyncRootProvider>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Option<(RecommendedWatcher, JoinHandle<()>)> {
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<String>();
    let mountpoint = provider.mountpoint.clone();

    let mut watcher = match notify::recommended_watcher(move |res: notify::Result<Event>| {
        let Ok(ev) = res else {
            return;
        };
        let relevant = matches!(
            ev.kind,
            EventKind::Create(
                CreateKind::File | CreateKind::Folder | CreateKind::Any | CreateKind::Other
            ) | EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Name(_) | ModifyKind::Any)
        );
        if !relevant {
            return;
        }
        for path in ev.paths {
            let path_str = path.to_string_lossy();
            if let Some(rel) = rel_path_from_windows_normalized(&mountpoint, None, Some(&path_str))
            {
                if !rel.is_empty() {
                    let _ = ev_tx.send(rel);
                }
            }
        }
    }) {
        Ok(w) => w,
        Err(err) => {
            tracing::warn!(
                root_id = provider.root.id,
                mountpoint = %provider.mountpoint.display(),
                error = %err,
                "could not start local watcher for Windows CfApi root"
            );
            return None;
        }
    };

    if let Err(err) = watcher.watch(&provider.mountpoint, RecursiveMode::Recursive) {
        tracing::warn!(
            root_id = provider.root.id,
            mountpoint = %provider.mountpoint.display(),
            error = %err,
            "failed attaching recursive watch to Windows CfApi root"
        );
        return None;
    }

    let task = tokio::spawn(async move {
        let mut pending: HashMap<String, Instant> = HashMap::new();
        loop {
            let next_deadline = pending.values().copied().min();
            if let Some(deadline) = next_deadline {
                tokio::select! {
                    _ = crate::wait_for_shutdown(&mut shutdown_rx) => break,
                    maybe_rel = ev_rx.recv() => {
                        let Some(rel) = maybe_rel else { break };
                        let due = Instant::now() + CFAPI_LOCAL_WATCH_DEBOUNCE;
                        pending.insert(rel, due);
                        while let Ok(more) = ev_rx.try_recv() {
                            pending.insert(more, due);
                        }
                    }
                    _ = sleep_until(deadline) => {
                        let now = Instant::now();
                        let mut ready: Vec<String> = pending
                            .iter()
                            .filter(|(_, due)| **due <= now)
                            .map(|(rel, _)| rel.clone())
                            .collect();
                        for r in &ready {
                            pending.remove(r);
                        }
                        // Process shallower paths first so parent folders are created before child files.
                        ready.sort_by_key(|r| (r.matches('/').count(), r.clone()));
                        let mut handled: HashSet<String> = HashSet::new();
                        for rel in ready {
                            handle_settled_local_path(&provider, &rel, &mut handled).await;
                        }
                    }
                }
            } else {
                tokio::select! {
                    _ = crate::wait_for_shutdown(&mut shutdown_rx) => break,
                    maybe_rel = ev_rx.recv() => {
                        let Some(rel) = maybe_rel else { break };
                        let due = Instant::now() + CFAPI_LOCAL_WATCH_DEBOUNCE;
                        pending.insert(rel, due);
                        while let Ok(more) = ev_rx.try_recv() {
                            pending.insert(more, due);
                        }
                    }
                }
            }
        }
    });

    Some((watcher, task))
}

async fn handle_settled_local_path(
    provider: &Arc<CfApiSyncRootProvider>,
    raw_rel: &str,
    handled: &mut HashSet<String>,
) {
    let rel = normalize_rel(raw_rel);
    if rel.is_empty() || !handled.insert(rel.to_lowercase()) {
        return;
    }
    if rel == BOXIGNORE_FILENAME {
        provider
            .invalidate_for_ignore_change_with_shared(None)
            .await;
        return;
    }
    let (_, leaf) = split_parent_and_name(&rel);
    if is_internal_root_control_file(&rel) || is_windows_atomic_temp_filename(leaf) {
        return;
    }

    let full = provider.local_path_for_rel(&rel);
    let full_for_snap = full.clone();
    let rel_for_snap = rel.clone();
    let Ok(Ok(snap)) = tokio::task::spawn_blocking(move || {
        ffi::query_placeholder_snapshot(&full_for_snap, &rel_for_snap)
    })
    .await
    else {
        return;
    };

    let ignore = provider.current_ignore_filter();
    if ignore.should_ignore_local(&rel, snap.is_dir) {
        return;
    }

    if snap.is_dir {
        if snap.is_placeholder {
            return;
        }
        if provider.ensure_remote_folder_chain(&rel).await.is_ok() {
            // Also sweep any regular files/subfolders already created inside this brand-new folder
            // before the watcher debounce elapsed (closing the `mkdir + write` race).
            let scan_root = full.clone();
            let scan_rel = rel.clone();
            let child_entries: Vec<(PathBuf, String, bool)> =
                tokio::task::spawn_blocking(move || {
                    let mut out: Vec<(PathBuf, String, bool)> = Vec::new();
                    let mut stack = vec![(scan_root, scan_rel)];
                    while let Some((dir, dir_rel)) = stack.pop() {
                        let Ok(rd) = fs::read_dir(to_os_fs_path(&dir)) else {
                            continue;
                        };
                        for entry in rd.flatten() {
                            let name = entry.file_name().to_string_lossy().into_owned();
                            let child_rel = join_rel(&dir_rel, &name);
                            if is_internal_root_control_file(&child_rel)
                                || is_windows_atomic_temp_filename(&name)
                            {
                                continue;
                            }
                            let child_full = entry.path();
                            if let Ok(csnap) =
                                ffi::query_placeholder_snapshot(&child_full, &child_rel)
                            {
                                if !csnap.is_placeholder {
                                    out.push((child_full.clone(), child_rel.clone(), csnap.is_dir));
                                    if csnap.is_dir {
                                        stack.push((child_full, child_rel));
                                    }
                                }
                            }
                        }
                    }
                    out
                })
                .await
                .unwrap_or_default();

            for (child_full, child_rel, is_dir) in child_entries {
                if !handled.insert(child_rel.to_lowercase())
                    || ignore.should_ignore_local(&child_rel, is_dir)
                {
                    continue;
                }
                if is_dir {
                    let _ = provider.ensure_remote_folder_chain(&child_rel).await;
                } else {
                    provider
                        .stage_local_file_for_upload(&child_full, &child_rel, None, None)
                        .await;
                }
            }
        }
        return;
    }

    // Existing cloud placeholders are handled by `cf_on_notify_file_close_completion`; this watcher
    // handles brand-new regular files and Office / Notepad++ Step-2 atomic temp-rename swaps!
    if !snap.is_placeholder {
        provider
            .stage_local_file_for_upload(&full, &rel, None, None)
            .await;
    }
}
