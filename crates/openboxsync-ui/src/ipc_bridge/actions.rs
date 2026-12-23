//! Adoption jobs, serialized FIFO mutation queue worker, and native directory picker.

use super::{
    ActionJobOutcome, AtomicBoolResetGuard, DialogBackend, DirPickTarget, ExecuteAdoptionRequest,
    IpcBridge, NativeDirPickOutcome, QueuedMutationJob, StatusActionSpec, UiEvent,
    ADOPTION_POLL_INTERVAL, LONG_IPC_TIMEOUT, MAX_SYNC_BUSY_RETRIES,
};
use openboxsync_core::adopt::{AdoptionJobKind, AdoptionScanOptions};
use openboxsync_core::ipc::{AdoptionJobState, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{sanitize_host_command_env, RealUserHome};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc as tokio_mpsc, watch};

impl IpcBridge {
    fn spawn_adoption_job(&self, start_req: IpcRequest, kind: AdoptionJobKind) {
        // Advance `adoption_gen` BEFORE signalling the prior poller so the superseded task
        // immediately observes the newer generation and never emits stale error/cancel events.
        let gen = self.adoption_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        {
            let mut guard = self
                .adoption_poll_cancel_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((_, prev_tx)) = guard.replace((gen, stop_tx)) {
                let _ = prev_tx.send(true);
            }
        }

        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let cancel_slot = Arc::clone(&self.adoption_poll_cancel_tx);
        let active_scan_slot = Arc::clone(&self.active_scan_job_id);
        let adoption_gen_arc = Arc::clone(&self.adoption_gen);

        let notify = |ctx_cell: &Arc<OnceLock<egui::Context>>| {
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        };

        self.rt.spawn(async move {
            let is_current = |stop_rx: &watch::Receiver<bool>| {
                !*stop_rx.borrow() && adoption_gen_arc.load(Ordering::SeqCst) == gen
            };
            let emit_err = |msg: String, stop_rx: &watch::Receiver<bool>| {
                if !is_current(stop_rx) {
                    return;
                }
                let ev = match kind {
                    AdoptionJobKind::Scan => UiEvent::AdoptionPreviewLoaded(Err(msg)),
                    AdoptionJobKind::Execute => UiEvent::AdoptionCompleted(Err(msg)),
                };
                let _ = tx.send(ev);
                notify(&ctx_cell);
            };

            let start_resp = match IpcClient::send(&sock, &start_req).await {
                Ok(IpcResponse::Ok(IpcPayload::AdoptionJob(state))) => *state,
                Ok(IpcResponse::Error { code, message }) => {
                    emit_err(format!("[{code}] {message}"), &stop_rx);
                    return;
                }
                Ok(IpcResponse::Ok(other)) => {
                    emit_err(
                        format!("unexpected adoption_job payload: {other:?}"),
                        &stop_rx,
                    );
                    return;
                }
                Err(err) => {
                    emit_err(err.to_string(), &stop_rx);
                    return;
                }
            };

            let job_id = start_resp.job_id().to_string();
            if !is_current(&stop_rx) {
                if kind == AdoptionJobKind::Scan {
                    let _ = IpcClient::send(
                        &sock,
                        &IpcRequest::CancelAdoptionJob {
                            job_id: job_id.clone(),
                        },
                    )
                    .await;
                }
                return;
            }
            if kind == AdoptionJobKind::Scan {
                let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                *g = Some(job_id.clone());
            }

            let clear_active_scan = || {
                if kind == AdoptionJobKind::Scan {
                    let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                    if g.as_deref() == Some(job_id.as_str()) {
                        *g = None;
                    }
                }
            };

            let mut current = start_resp;
            let mut consecutive_poll_errors: u8 = 0;
            loop {
                if !is_current(&stop_rx) {
                    clear_active_scan();
                    break;
                }
                match &current {
                    AdoptionJobState::Running {
                        job_id: jid,
                        kind: jkind,
                        progress,
                    } => {
                        let _ = tx.send(UiEvent::AdoptionJobProgress {
                            job_id: jid.clone(),
                            kind: *jkind,
                            progress: progress.clone(),
                        });
                        notify(&ctx_cell);
                    }
                    AdoptionJobState::ScanCompleted { preview, .. } => {
                        clear_active_scan();
                        let _ = tx.send(UiEvent::AdoptionPreviewLoaded(Ok(preview.clone())));
                        notify(&ctx_cell);
                        break;
                    }
                    AdoptionJobState::ExecuteCompleted { report, status, .. } => {
                        let _ = tx.send(UiEvent::AdoptionCompleted(Ok((
                            report.clone(),
                            Box::new(status.clone()),
                        ))));
                        notify(&ctx_cell);
                        break;
                    }
                    AdoptionJobState::Failed { code, message, .. } => {
                        clear_active_scan();
                        emit_err(format!("[{code}] {message}"), &stop_rx);
                        break;
                    }
                    AdoptionJobState::Cancelled { kind: jkind, .. } => {
                        clear_active_scan();
                        let _ = tx.send(UiEvent::AdoptionJobCancelled { kind: *jkind });
                        notify(&ctx_cell);
                        break;
                    }
                }

                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if !is_current(&stop_rx) {
                            clear_active_scan();
                            break;
                        }
                    }
                    _ = tokio::time::sleep(ADOPTION_POLL_INTERVAL) => {}
                }

                match IpcClient::send(
                    &sock,
                    &IpcRequest::GetAdoptionJob {
                        job_id: Some(job_id.clone()),
                    },
                )
                .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::AdoptionJob(state))) => {
                        consecutive_poll_errors = 0;
                        current = *state;
                    }
                    Ok(IpcResponse::Error { code, message }) => {
                        clear_active_scan();
                        emit_err(format!("[{code}] {message}"), &stop_rx);
                        break;
                    }
                    Ok(IpcResponse::Ok(other)) => {
                        clear_active_scan();
                        emit_err(
                            format!("unexpected adoption poll payload: {other:?}"),
                            &stop_rx,
                        );
                        break;
                    }
                    Err(err) => {
                        consecutive_poll_errors = consecutive_poll_errors.saturating_add(1);
                        if consecutive_poll_errors <= 1 {
                            continue;
                        }
                        clear_active_scan();
                        emit_err(err.to_string(), &stop_rx);
                        break;
                    }
                }
            }

            let mut guard = cancel_slot.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_ref().is_some_and(|(g, _)| *g == gen) {
                *guard = None;
            }
        });
    }

    pub fn scan_adoption(
        &self,
        local_dir: String,
        box_folder_id: String,
        options: AdoptionScanOptions,
    ) {
        let local_dir = crate::state::expand_tilde_ui_path_default(&local_dir);
        self.spawn_adoption_job(
            IpcRequest::StartAdoptionScan {
                local_dir,
                box_folder_id,
                options,
            },
            AdoptionJobKind::Scan,
        );
    }

    pub fn execute_adoption(&self, req: ExecuteAdoptionRequest) {
        let ExecuteAdoptionRequest {
            local_dir,
            box_folder_id,
            root_name,
            sync_mode,
            local_override_path,
            options,
            plan,
            reuse_cached_preview,
        } = req;
        let local_dir = crate::state::expand_tilde_ui_path_default(&local_dir);
        let local_override_path = local_override_path
            .as_deref()
            .map(crate::state::expand_tilde_ui_path_default);
        self.spawn_adoption_job(
            IpcRequest::StartAdoptionExecute {
                local_dir,
                box_folder_id,
                root_name,
                sync_mode,
                local_override_path,
                options,
                plan,
                reuse_cached_preview,
            },
            AdoptionJobKind::Execute,
        );
    }

    /// Stops any in-flight scan poller and cancels an active daemon scan (even if `StartAdoptionScan`
    /// has not returned its `job_id` yet).
    pub fn cancel_active_adoption_scan(&self, known_job_id: Option<String>) {
        self.stop_adoption_poller();
        let resolved_id = known_job_id.or_else(|| {
            self.active_scan_job_id
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
        });
        if let Some(job_id) = resolved_id {
            self.cancel_adoption_job(job_id, AdoptionJobKind::Scan);
        } else {
            let _ = self.tx.send(UiEvent::AdoptionJobCancelled {
                kind: AdoptionJobKind::Scan,
            });
            if let Some(ctx) = self.egui_ctx.get() {
                ctx.request_repaint();
            }
        }
    }

    /// Quietly releases a completed scan's cached daemon preview when the user dismisses the wizard
    /// without executing, freeing daemon RAM immediately without flashing a cancel banner.
    pub fn discard_adoption_preview(&self, job_id: String) {
        let sock = self.paths.socket_path();
        self.rt.spawn(async move {
            let _ = IpcClient::send(&sock, &IpcRequest::CancelAdoptionJob { job_id }).await;
        });
    }

    pub fn cancel_adoption_job(&self, job_id: String, kind: AdoptionJobKind) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let active_scan_slot = Arc::clone(&self.active_scan_job_id);
        let is_scan = kind == AdoptionJobKind::Scan;
        if is_scan {
            self.stop_adoption_poller();
        }
        self.rt.spawn(async move {
            let res = IpcClient::send(
                &sock,
                &IpcRequest::CancelAdoptionJob {
                    job_id: job_id.clone(),
                },
            )
            .await;
            if is_scan {
                let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                if g.as_deref() == Some(job_id.as_str()) {
                    *g = None;
                }
            }
            match res {
                Ok(IpcResponse::Ok(IpcPayload::AdoptionJob(state))) => match *state {
                    AdoptionJobState::Cancelled { kind: jkind, .. } => {
                        let _ = tx.send(UiEvent::AdoptionJobCancelled { kind: jkind });
                    }
                    AdoptionJobState::ScanCompleted { preview, .. } => {
                        let _ = tx.send(UiEvent::AdoptionPreviewLoaded(Ok(preview)));
                    }
                    AdoptionJobState::ExecuteCompleted { report, status, .. } => {
                        let _ = tx.send(UiEvent::AdoptionCompleted(Ok((report, Box::new(status)))));
                    }
                    _ => {
                        let _ = tx.send(UiEvent::AdoptionJobCancelled { kind });
                    }
                },
                Ok(IpcResponse::Error { code, .. }) if code == "job_not_found" => {
                    let _ = tx.send(UiEvent::AdoptionJobCancelled { kind });
                }
                Ok(IpcResponse::Error { code, message }) => {
                    let _ = tx.send(UiEvent::AdoptionCancelFailed(format!("[{code}] {message}")));
                }
                Ok(IpcResponse::Ok(_)) => {
                    let _ = tx.send(UiEvent::AdoptionJobCancelled { kind });
                }
                Err(err) => {
                    let _ = tx.send(UiEvent::AdoptionCancelFailed(err.to_string()));
                }
            }
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn rename_online_only_root(
        &self,
        root_or_path: String,
        new_name: String,
        new_parent_path: Option<String>,
    ) {
        let new_parent_path = new_parent_path
            .as_deref()
            .map(crate::state::expand_tilde_ui_path_default);
        self.spawn_ipc_with_timeout(
            IpcRequest::RenameOnlineOnlyRoot {
                root_or_path,
                new_name,
                new_parent_path,
            },
            LONG_IPC_TIMEOUT,
            |res| {
                UiEvent::OnlineOnlyRootRenamed(res.and_then(|p| match p {
                    IpcPayload::RootUpdated { root, status } => Ok((root, status)),
                    other => Err(format!("unexpected root_updated payload: {other:?}")),
                }))
            },
        );
    }

    pub fn pick_directory(&self, target: DirPickTarget, initial_dir: PathBuf) {
        if self.dir_picker_in_flight.swap(true, Ordering::AcqRel) {
            return;
        }
        let flag = Arc::clone(&self.dir_picker_in_flight);
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let state_root = self.paths.root().to_path_buf();
        std::thread::spawn(move || {
            let _reset_guard = AtomicBoolResetGuard { flag };
            let outcome = run_native_dir_picker(&initial_dir, &state_root);
            let _ = tx.send(UiEvent::DirectoryPicked {
                target,
                outcome,
                initial_dir,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }
}

pub(super) async fn run_mutation_queue_worker(
    sock: PathBuf,
    mut rx: tokio_mpsc::UnboundedReceiver<QueuedMutationJob>,
    tx: mpsc::Sender<UiEvent>,
    ctx_cell: Arc<OnceLock<egui::Context>>,
    cancelled_ids: Arc<StdMutex<HashSet<u64>>>,
    sync_busy_retry_delay: Duration,
) {
    let notify = |ctx_cell: &Arc<OnceLock<egui::Context>>| {
        if let Some(ctx) = ctx_cell.get() {
            ctx.request_repaint();
        }
    };

    while let Some(job) = rx.recv().await {
        let is_cancelled = {
            let mut guard = cancelled_ids.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&job.id)
        };
        if is_cancelled {
            let _ = tx.send(UiEvent::ActionJobFinished {
                id: job.id,
                outcome: Box::new(ActionJobOutcome::Cancelled),
            });
            notify(&ctx_cell);
            continue;
        }

        let _ = tx.send(UiEvent::ActionJobStarted { id: job.id });
        notify(&ctx_cell);

        let mut attempt = 0usize;
        let outcome = loop {
            let res = send_status_action_once(&sock, &job.spec).await;
            match res {
                ActionJobOutcome::Failed {
                    code: Some(ref code),
                    ..
                } if code == "sync_busy" && attempt < MAX_SYNC_BUSY_RETRIES => {
                    attempt += 1;
                    let cancelled_now = {
                        let mut guard = cancelled_ids.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&job.id)
                    };
                    if cancelled_now {
                        break ActionJobOutcome::Cancelled;
                    }
                    let _ = tx.send(UiEvent::ActionJobProgress {
                        id: job.id,
                        detail: format!(
                            "Waiting for background sync (retry {attempt}/{MAX_SYNC_BUSY_RETRIES})..."
                        ),
                    });
                    notify(&ctx_cell);
                    tokio::time::sleep(sync_busy_retry_delay).await;
                    let cancelled_after_sleep = {
                        let mut guard = cancelled_ids.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&job.id)
                    };
                    if cancelled_after_sleep {
                        break ActionJobOutcome::Cancelled;
                    }
                    continue;
                }
                other => break other,
            }
        };

        // Ensure stale cancel token (if user clicked cancel right as the job finished) is cleared.
        cancelled_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&job.id);

        let _ = tx.send(UiEvent::ActionJobFinished {
            id: job.id,
            outcome: Box::new(outcome),
        });
        notify(&ctx_cell);
    }
}

async fn send_status_action_once(sock: &Path, spec: &StatusActionSpec) -> ActionJobOutcome {
    let req = match spec {
        StatusActionSpec::MakeSubtreeOnlineOnly { path } => IpcRequest::MakeSubtreeOnlineOnly {
            path: crate::state::expand_tilde_ui_path_default(path),
        },
        StatusActionSpec::RestoreSubtreeLocal { path } => IpcRequest::RestoreSubtreeLocal {
            path: crate::state::expand_tilde_ui_path_default(path),
        },
        StatusActionSpec::DeselectSubtree {
            root_id,
            rel_path_prefix,
            dirty_policy,
            ..
        } => IpcRequest::DeselectSubtree {
            root_id: *root_id,
            rel_path_prefix: rel_path_prefix.clone(),
            dirty_policy: *dirty_policy,
        },
        StatusActionSpec::IncludeSubtree {
            root_id,
            rel_path_prefix,
            box_item_id,
            hydrate,
        } => IpcRequest::IncludeSubtree {
            root_id: *root_id,
            rel_path_prefix: rel_path_prefix.clone(),
            box_item_id: box_item_id.clone(),
            hydrate: *hydrate,
        },
        StatusActionSpec::SetPathPinned { path, pinned } => IpcRequest::SetPathPinned {
            path: crate::state::expand_tilde_ui_path_default(path),
            pinned: *pinned,
        },
        StatusActionSpec::UpsertSyncRoot {
            box_folder_id,
            name,
            sync_mode,
            local_path,
            local_override_path,
        } => IpcRequest::UpsertSyncRoot {
            box_folder_id: box_folder_id.clone(),
            name: name.clone(),
            sync_mode: *sync_mode,
            local_path: crate::state::expand_tilde_ui_path_default(local_path),
            local_override_path: local_override_path
                .as_deref()
                .map(crate::state::expand_tilde_ui_path_default),
        },
        StatusActionSpec::DeselectSyncRoot {
            root_id,
            dirty_policy,
            delete_local_files,
            ..
        } => IpcRequest::DeselectSyncRoot {
            root_id: *root_id,
            dirty_policy: *dirty_policy,
            delete_local_files: *delete_local_files,
        },
        StatusActionSpec::MoveSyncRoot {
            root_id,
            new_path,
            as_override,
            move_existing_files,
        } => IpcRequest::MoveSyncRoot {
            root_id: *root_id,
            new_path: crate::state::expand_tilde_ui_path_default(new_path),
            as_override: *as_override,
            move_existing_files: *move_existing_files,
        },
    };

    let resp = match IpcClient::send_with_timeout(sock, &req, LONG_IPC_TIMEOUT).await {
        Ok(IpcResponse::Ok(payload)) => payload,
        Ok(IpcResponse::Error { code, message }) => {
            return ActionJobOutcome::Failed {
                raw_error: format!("[{code}] {message}"),
                code: Some(code),
            };
        }
        Err(err) => {
            return ActionJobOutcome::Failed {
                code: None,
                raw_error: err.to_string(),
            };
        }
    };

    match (spec, resp) {
        (
            StatusActionSpec::MakeSubtreeOnlineOnly { path },
            IpcPayload::RootUpdated { root, status },
        ) => ActionJobOutcome::SubtreeConverted {
            path: path.clone(),
            is_restore: false,
            summary: "Online-Only (0 B)".to_string(),
            root: Box::new(root),
            status: Box::new(status),
        },
        (
            StatusActionSpec::MakeSubtreeOnlineOnly { path },
            IpcPayload::DirtyFilesBlocked {
                rel_path_prefix,
                dirty_paths,
            },
        ) => ActionJobOutcome::SubtreeDirtyBlocked {
            path: path.clone(),
            is_restore: false,
            rel_path_prefix,
            dirty_paths,
        },
        (
            StatusActionSpec::RestoreSubtreeLocal { path },
            IpcPayload::RootUpdated { root, status },
        ) => ActionJobOutcome::SubtreeConverted {
            path: path.clone(),
            is_restore: true,
            summary: format!("Restored locally in \"{}\"", root.name),
            root: Box::new(root),
            status: Box::new(status),
        },
        (
            StatusActionSpec::RestoreSubtreeLocal { path },
            IpcPayload::DirtyFilesBlocked {
                rel_path_prefix,
                dirty_paths,
            },
        ) => ActionJobOutcome::SubtreeDirtyBlocked {
            path: path.clone(),
            is_restore: true,
            rel_path_prefix,
            dirty_paths,
        },
        (StatusActionSpec::DeselectSubtree { .. }, IpcPayload::Ack { message, status }) => {
            ActionJobOutcome::DeselectDone {
                summary: message,
                status: Box::new(status),
            }
        }
        (
            StatusActionSpec::DeselectSubtree {
                root_id,
                root_name,
                rel_path_prefix,
                ..
            },
            IpcPayload::DirtyFilesBlocked { dirty_paths, .. },
        ) => ActionJobOutcome::DeselectDirtyBlocked {
            root_id: *root_id,
            root_name: root_name.clone(),
            rel_path_prefix: Some(rel_path_prefix.clone()),
            dirty_paths,
        },
        (StatusActionSpec::DeselectSyncRoot { .. }, IpcPayload::Ack { message, status }) => {
            ActionJobOutcome::DeselectDone {
                summary: message,
                status: Box::new(status),
            }
        }
        (
            StatusActionSpec::DeselectSyncRoot {
                root_id, root_name, ..
            },
            IpcPayload::DirtyFilesBlocked { dirty_paths, .. },
        ) => ActionJobOutcome::DeselectDirtyBlocked {
            root_id: *root_id,
            root_name: root_name.clone(),
            rel_path_prefix: None,
            dirty_paths,
        },
        (StatusActionSpec::IncludeSubtree { .. }, IpcPayload::Ack { message, status }) => {
            ActionJobOutcome::Ack {
                summary: message,
                status: Box::new(status),
            }
        }
        (
            StatusActionSpec::SetPathPinned { pinned, .. },
            IpcPayload::PathPinUpdated { entry, message },
        ) => {
            let summary = if *pinned {
                "Kept offline".to_string()
            } else if message.trim().is_empty() {
                "Set to Online-Only".to_string()
            } else {
                "Set to Online-Only (0 B)".to_string()
            };
            ActionJobOutcome::PinUpdated { entry, summary }
        }
        (
            StatusActionSpec::UpsertSyncRoot { .. } | StatusActionSpec::MoveSyncRoot { .. },
            IpcPayload::RootUpdated { root, status },
        ) => ActionJobOutcome::RootUpdated {
            root: Box::new(root),
            status: Box::new(status),
        },
        (_, other) => ActionJobOutcome::Failed {
            code: Some("unexpected_payload".to_string()),
            raw_error: format!("unexpected daemon payload: {other:?}"),
        },
    }
}

/// Orders native external folder dialogs according to `$XDG_CURRENT_DESKTOP`:
/// KDE / Plasma / LXQt desktops try `kdialog` first, whereas GNOME / GTK / tiling / other
/// desktops try `zenity` first (with automatic fallback to the other if missing).
pub fn preferred_dialog_backends(xdg_current_desktop: Option<&str>) -> [DialogBackend; 2] {
    let prefers_kde = xdg_current_desktop.is_some_and(|raw| {
        raw.split(':').any(|part| {
            let low = part.trim().to_ascii_lowercase();
            low.contains("kde") || low.contains("plasma") || low.contains("lxqt")
        })
    });
    if prefers_kde {
        [DialogBackend::Kdialog, DialogBackend::Zenity]
    } else {
        [DialogBackend::Zenity, DialogBackend::Kdialog]
    }
}

pub fn run_native_dir_picker_with(
    initial_dir: &Path,
    real_home: &RealUserHome,
    state_root: &Path,
    backends: &[DialogBackend],
    kdialog_bin: &Path,
    zenity_bin: &Path,
) -> NativeDirPickOutcome {
    let start = if initial_dir.exists() {
        initial_dir.to_path_buf()
    } else if let Some(parent) = initial_dir.parent().filter(|p| p.exists()) {
        parent.to_path_buf()
    } else if real_home.path().exists() {
        real_home.path().to_path_buf()
    } else {
        PathBuf::from("/")
    };

    for backend in backends {
        let mut cmd = match backend {
            DialogBackend::Kdialog => {
                let mut c = std::process::Command::new(kdialog_bin);
                c.arg("--getexistingdirectory").arg(&start);
                c
            }
            DialogBackend::Zenity => {
                let mut c = std::process::Command::new(zenity_bin);
                c.args(["--file-selection", "--directory"])
                    .arg(format!("--filename={}/", start.display()));
                c
            }
        };
        sanitize_host_command_env(&mut cmd, real_home, Some(state_root));

        let Ok(out) = cmd.output() else {
            continue;
        };

        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return if s.is_empty() {
                NativeDirPickOutcome::Cancelled
            } else {
                NativeDirPickOutcome::Selected(PathBuf::from(s))
            };
        }

        // Exit codes >= 125 or signal termination indicate the dialog helper failed to launch
        // (e.g. missing library/display); exit code 1/5 indicates the user clicked Cancel.
        match out.status.code() {
            Some(code) if code < 125 => return NativeDirPickOutcome::Cancelled,
            _ => continue,
        }
    }

    NativeDirPickOutcome::Unavailable
}

fn run_native_dir_picker(initial_dir: &Path, state_root: &Path) -> NativeDirPickOutcome {
    if let Some(platform_res) = openboxsync_core::platform::open_native_directory_picker_platform(
        "Select Sync Folder — OpenBoxSync",
        Some(initial_dir),
    ) {
        return match platform_res {
            Ok(Some(path)) => NativeDirPickOutcome::Selected(path),
            Ok(None) => NativeDirPickOutcome::Cancelled,
            Err(_) => NativeDirPickOutcome::Unavailable,
        };
    }

    let Ok(real_home) = RealUserHome::resolve() else {
        return NativeDirPickOutcome::Unavailable;
    };
    let xdg_desktop = std::env::var("XDG_CURRENT_DESKTOP").ok();
    let backends = preferred_dialog_backends(xdg_desktop.as_deref());
    run_native_dir_picker_with(
        initial_dir,
        &real_home,
        state_root,
        &backends,
        Path::new("kdialog"),
        Path::new("zenity"),
    )
}
