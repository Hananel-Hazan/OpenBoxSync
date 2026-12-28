//! Windows Cloud Files API (`cldflt.sys`) callback registration, RAII fetch cleanup, and
//! delete/rename/close event handlers for [`CfApiSyncRootProvider`].

#![cfg(windows)]

use super::super::ffi::{self, CF_STATUS_SUCCESS};
use super::{box_entry_modified_ns, is_internal_root_control_file, CfApiSyncRootProvider};
use crate::notifications::{NotificationSpec, NotificationUrgency};
use openboxsync_core::box_api::BoxApiError;
use openboxsync_core::hydration::RemoteFileSpec;
use openboxsync_core::platform::to_os_fs_path;
use openboxsync_core::transfers::{metadata_mtime_ns, parse_rfc3339_to_system_time};
use openboxsync_core::virtual_fs::{
    current_unix_ns, is_windows_atomic_temp_filename, normalize_rel, plan_cfapi_transfer_slices,
    rel_path_from_windows_normalized, should_reject_cfapi_fetch_for_caller, split_parent_and_name,
    CfFileIdentity, CfItemKind, HydrationNoticeEvent, NodeBacking, PendingOfflineMove,
    VIRTUAL_ROOT_NODE_ID,
};
use std::fs;
use std::io;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_CLOUD_FILE_ACCESS_DENIED, STATUS_CLOUD_FILE_IN_USE,
    STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE, STATUS_CLOUD_FILE_PINNED,
    STATUS_CLOUD_FILE_REQUEST_CANCELED, STATUS_CLOUD_FILE_UNSUCCESSFUL,
};
use windows_sys::Win32::Storage::CloudFilters::{
    CF_CALLBACK_FETCH_DATA_FLAG_EXPLICIT_HYDRATION, CF_CALLBACK_INFO, CF_CALLBACK_PARAMETERS,
    CF_CALLBACK_REGISTRATION, CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, CF_CALLBACK_TYPE_FETCH_DATA,
    CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS, CF_CALLBACK_TYPE_NONE, CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,
    CF_CALLBACK_TYPE_NOTIFY_DELETE, CF_CALLBACK_TYPE_NOTIFY_DELETE_COMPLETION,
    CF_CALLBACK_TYPE_NOTIFY_FILE_CLOSE_COMPLETION, CF_CALLBACK_TYPE_NOTIFY_RENAME,
    CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION,
};

const HYDRATION_TRANSIENT_TIMEOUT_MS: i32 = 3000;
const HYDRATION_NOTIFY_PER_FILE_COOLDOWN: Duration = Duration::from_secs(60);
const DELETE_COMPLETION_ATOMIC_SAVE_GRACE: Duration = Duration::from_millis(300);
const CFAPI_TRANSFER_CHUNK_BYTES: u64 = 1024 * 1024; // 1 MiB aligned chunks to cldflt.sys

/// RAII cleanup guard ensuring every in-flight `FETCH_DATA` request releases its open-cloud-reader
/// count, progress-tracker scope, active-fetch registry entry, and completes `cldflt.sys` with a
/// non-zero failed range even if the Tokio task is aborted or panics mid-transfer.
struct FetchDataCleanupGuard {
    provider: Arc<CfApiSyncRootProvider>,
    box_file_id: String,
    connection_key: i64,
    transfer_key: i64,
    remaining_offset: u64,
    remaining_end: u64,
    reader_registered: bool,
    progress_registered: bool,
    active_registered: bool,
    transfer_completed: bool,
}

impl FetchDataCleanupGuard {
    fn mark_slice_transferred(&mut self, offset: u64, len: u64) {
        self.remaining_offset = offset.saturating_add(len);
        if self.remaining_offset >= self.remaining_end {
            self.transfer_completed = true;
        }
    }

    fn finish_and_cleanup(&mut self, final_error: Option<NTSTATUS>) {
        if self.reader_registered {
            self.reader_registered = false;
            self.provider
                .hydration
                .unregister_open_cloud_reader(&self.box_file_id);
        }
        if self.progress_registered {
            self.progress_registered = false;
            let remaining = self
                .provider
                .core
                .progress
                .finish_read_scope(&self.box_file_id);
            if remaining == 0 {
                self.provider.core.progress.remove(&self.box_file_id);
            }
        }
        if self.active_registered {
            self.active_registered = false;
            self.provider
                .active_fetches
                .unregister(self.connection_key, self.transfer_key);
        }
        if !self.transfer_completed {
            self.transfer_completed = true;
            if let Some(err_status) = final_error {
                let rem_len = self
                    .remaining_end
                    .saturating_sub(self.remaining_offset)
                    .max(1);
                let _ = ffi::execute_transfer_data_error(
                    self.connection_key,
                    self.transfer_key,
                    self.remaining_offset,
                    rem_len,
                    err_status,
                );
            }
        }
    }
}

impl Drop for FetchDataCleanupGuard {
    fn drop(&mut self) {
        self.finish_and_cleanup(Some(STATUS_CLOUD_FILE_REQUEST_CANCELED));
    }
}

impl CfApiSyncRootProvider {
    pub fn callback_table() -> [CF_CALLBACK_REGISTRATION; 10] {
        [
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS,
                Callback: Some(cf_on_fetch_placeholders),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_FETCH_DATA,
                Callback: Some(cf_on_fetch_data),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_CANCEL_FETCH_DATA,
                Callback: Some(cf_on_cancel_fetch_data),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,
                Callback: Some(cf_on_notify_dehydrate),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_DELETE,
                Callback: Some(cf_on_notify_delete),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_DELETE_COMPLETION,
                Callback: Some(cf_on_notify_delete_completion),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_RENAME,
                Callback: Some(cf_on_notify_rename),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION,
                Callback: Some(cf_on_notify_rename_completion),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_FILE_CLOSE_COMPLETION,
                Callback: Some(cf_on_notify_file_close_completion),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NONE,
                Callback: None,
            },
        ]
    }

    async fn handle_fetch_placeholders_async(
        self: Arc<Self>,
        connection_key: i64,
        transfer_key: i64,
        rel_path: String,
        identity_opt: Option<CfFileIdentity>,
    ) {
        let folder_box_id = identity_opt
            .as_ref()
            .filter(|i| i.kind == CfItemKind::Folder)
            .map(|i| i.box_id.clone())
            .unwrap_or_else(|| {
                if rel_path.is_empty() {
                    self.root.box_folder_id.clone()
                } else {
                    String::new()
                }
            });

        if folder_box_id.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_placeholders(
                    connection_key,
                    transfer_key,
                    &[],
                    STATUS_CLOUD_FILE_UNSUCCESSFUL,
                )
            })
            .await;
            return;
        }

        match self
            .fetch_and_cache_folder_specs(&rel_path, &folder_box_id)
            .await
        {
            Ok(specs) => {
                let _ = tokio::task::spawn_blocking(move || {
                    ffi::execute_transfer_placeholders(
                        connection_key,
                        transfer_key,
                        &specs,
                        CF_STATUS_SUCCESS,
                    )
                })
                .await;
            }
            Err(err) => {
                tracing::warn!(
                    root_id = self.root.id,
                    folder_id = %folder_box_id,
                    error = %err,
                    "CfApi FETCH_PLACEHOLDERS failed"
                );
                let _ = tokio::task::spawn_blocking(move || {
                    ffi::execute_transfer_placeholders(
                        connection_key,
                        transfer_key,
                        &[],
                        STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE,
                    )
                })
                .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_fetch_data_async(
        self: Arc<Self>,
        connection_key: i64,
        transfer_key: i64,
        rel_path: String,
        identity_opt: Option<CfFileIdentity>,
        required_offset: u64,
        required_length: u64,
        file_size: u64,
        is_explicit: bool,
        caller_image: Option<String>,
    ) {
        let Some(mut spec) = identity_opt.and_then(|i| i.to_remote_file_spec()) else {
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_data_error(
                    connection_key,
                    transfer_key,
                    required_offset,
                    required_length,
                    STATUS_CLOUD_FILE_UNSUCCESSFUL,
                )
            })
            .await;
            return;
        };
        if spec.rel_path.is_empty() && !rel_path.is_empty() {
            spec.rel_path = rel_path.clone();
        }

        let settings = self.hydration.settings().await;
        let is_pinned = self
            .core
            .overlay
            .is_item_pinned(Some(&spec.box_file_id), &rel_path);
        if let Some(blocked_proc) = should_reject_cfapi_fetch_for_caller(
            caller_image.as_deref(),
            is_explicit,
            is_pinned,
            spec.size.max(file_size),
            settings.thumbnailer_guard_bytes,
        ) {
            tracing::debug!(
                root_id = self.root.id,
                rel_path = %rel_path,
                caller = %blocked_proc,
                "blocked Windows background scanner from hydrating large unpinned OnlineOnly file"
            );
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_data_error(
                    connection_key,
                    transfer_key,
                    required_offset,
                    required_length,
                    STATUS_CLOUD_FILE_ACCESS_DENIED,
                )
            })
            .await;
            return;
        }

        let effective_size = spec.size.max(file_size);
        let slices = plan_cfapi_transfer_slices(
            required_offset,
            required_length,
            effective_size,
            CFAPI_TRANSFER_CHUNK_BYTES,
        );
        if slices.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_data(connection_key, transfer_key, 0, &[], CF_STATUS_SUCCESS)
            })
            .await;
            return;
        }

        let initial_offset = slices[0].0;
        let initial_end = slices
            .last()
            .map(|(o, l)| o.saturating_add(*l))
            .unwrap_or_else(|| required_offset.saturating_add(required_length));

        let mut cancel_rx =
            self.active_fetches
                .register(connection_key, transfer_key, &spec.box_file_id);
        let mut guard = FetchDataCleanupGuard {
            provider: Arc::clone(&self),
            box_file_id: spec.box_file_id.clone(),
            connection_key,
            transfer_key,
            remaining_offset: initial_offset,
            remaining_end: initial_end,
            reader_registered: false,
            progress_registered: false,
            active_registered: true,
            transfer_completed: false,
        };

        let is_cache_hit = self.hydration.is_range_cached_locally(
            &spec,
            required_offset,
            required_length.min(usize::MAX as u64) as usize,
        );
        let track_notify =
            !is_cache_hit && effective_size >= self.core.config.hydration_notify_threshold_bytes;
        let min_elapsed = self.core.config.hydration_notify_min_elapsed;
        let mut file_cancel_rx = if track_notify {
            match self.core.progress.begin_or_join_read(&spec, min_elapsed) {
                Ok((rx, event)) => {
                    guard.progress_registered = true;
                    if let Some(ev) = event {
                        self.emit_hydration_notice(&spec, ev);
                    }
                    Some(rx)
                }
                Err(_) => {
                    guard.finish_and_cleanup(Some(STATUS_CLOUD_FILE_REQUEST_CANCELED));
                    return;
                }
            }
        } else {
            None
        };

        self.hydration.register_open_cloud_reader(&spec.box_file_id);
        guard.reader_registered = true;

        let mut transferred_total = 0u64;
        let mut failed_status: Option<NTSTATUS> = None;

        for (offset, len) in slices {
            if *cancel_rx.borrow() || file_cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                failed_status = Some(STATUS_CLOUD_FILE_REQUEST_CANCELED);
                break;
            }

            let mut buf = vec![0u8; len as usize];
            let read_fut = async {
                let inner = self.hydration.read_at_for_caller(
                    &spec,
                    offset,
                    &mut buf,
                    caller_image.as_deref(),
                );
                if track_notify && !min_elapsed.is_zero() {
                    let delay_fut = async {
                        tokio::time::sleep(min_elapsed).await;
                        if let Some(ev) = self
                            .core
                            .progress
                            .poll_delayed_notice(&spec.box_file_id, min_elapsed)
                        {
                            self.emit_hydration_notice(&spec, ev);
                        }
                        std::future::pending::<()>().await;
                    };
                    tokio::select! {
                        r = inner => r,
                        _ = delay_fut => unreachable!(),
                    }
                } else {
                    inner.await
                }
            };

            let read_outcome = tokio::select! {
                _ = cancel_rx.wait_for(|v| *v) => {
                    Err(STATUS_CLOUD_FILE_REQUEST_CANCELED)
                }
                _ = async {
                    if let Some(ref mut frx) = file_cancel_rx {
                        if *frx.borrow_and_update() {
                            return;
                        }
                        let _ = frx.changed().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    Err(STATUS_CLOUD_FILE_REQUEST_CANCELED)
                }
                res = read_fut => match res {
                    Ok(n) => Ok(n),
                    Err(openboxsync_core::hydration::HydrationError::ThumbnailerBlocked { .. }) => {
                        Err(STATUS_CLOUD_FILE_ACCESS_DENIED)
                    }
                    Err(_) => Err(STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE),
                },
            };

            match read_outcome {
                Ok(n) if n == len as usize => {
                    buf.truncate(n);
                    let transfer_res = tokio::task::spawn_blocking(move || {
                        ffi::execute_transfer_data(
                            connection_key,
                            transfer_key,
                            offset,
                            &buf,
                            CF_STATUS_SUCCESS,
                        )
                    })
                    .await
                    .unwrap_or_else(|e| Err(io::Error::other(e.to_string())));

                    if transfer_res.is_err() {
                        failed_status = Some(STATUS_CLOUD_FILE_UNSUCCESSFUL);
                        break;
                    }
                    guard.mark_slice_transferred(offset, n as u64);
                    transferred_total = transferred_total.saturating_add(n as u64);
                    ffi::report_provider_progress(
                        connection_key,
                        transfer_key,
                        required_length.max(transferred_total),
                        transferred_total,
                    );
                    if track_notify {
                        if let Some(ev) = self.core.progress.advance_bytes(
                            &spec.box_file_id,
                            n as u64,
                            min_elapsed,
                        ) {
                            self.emit_hydration_notice(&spec, ev);
                        }
                    }
                }
                Ok(short_n) => {
                    tracing::warn!(
                        root_id = self.root.id,
                        box_file_id = %spec.box_file_id,
                        offset,
                        expected = len,
                        actual = short_n,
                        "CfApi FETCH_DATA short or unaligned read; failing transfer cleanly"
                    );
                    failed_status = Some(STATUS_CLOUD_FILE_UNSUCCESSFUL);
                    break;
                }
                Err(status) => {
                    failed_status = Some(status);
                    break;
                }
            }
        }

        if let Some(err_status) = failed_status {
            let rem_offset = guard.remaining_offset;
            let rem_len = guard.remaining_end.saturating_sub(rem_offset).max(1);
            // Complete `cldflt.sys` off the Tokio worker thread, then release tracking resources.
            guard.transfer_completed = true;
            guard.finish_and_cleanup(None);
            let _ = tokio::task::spawn_blocking(move || {
                ffi::execute_transfer_data_error(
                    connection_key,
                    transfer_key,
                    rem_offset,
                    rem_len,
                    err_status,
                )
            })
            .await;
        } else {
            guard.transfer_completed = true;
            guard.finish_and_cleanup(None);
        }
    }

    async fn propagate_remote_delete_and_cleanup(&self, rel_path: &str, ident: &CfFileIdentity) {
        let del_res = match ident.kind {
            CfItemKind::File => {
                self.client
                    .delete_file(&ident.box_id, ident.etag.as_deref())
                    .await
            }
            CfItemKind::Folder => {
                self.client
                    .delete_folder(&ident.box_id, false, ident.etag.as_deref())
                    .await
            }
        };
        match del_res {
            Ok(()) | Err(BoxApiError::NotFound(_)) => {}
            Err(err) => {
                tracing::warn!(
                    root_id = self.root.id,
                    rel_path = %rel_path,
                    box_id = %ident.box_id,
                    error = %err,
                    "failed propagating Windows CfApi delete to Box"
                );
                return;
            }
        }

        let _ = self
            .hydration
            .discard_dirty_staging(self.root.id, rel_path, Some(&ident.box_id))
            .await;
        match ident.kind {
            CfItemKind::File => {
                let _ = self.hydration.unpin_item(self.root.id, &ident.box_id).await;
                self.hydration
                    .invalidate_file_blocks_except_etag(&ident.box_id, None);
            }
            CfItemKind::Folder => {
                let _ = self.hydration.unpin_subtree(self.root.id, rel_path).await;
            }
        }
        {
            let mut meta = self.core.meta.lock().await;
            if let Some(&ino) = meta
                .by_box_id
                .get(&ident.box_id)
                .or_else(|| meta.by_rel_path.get(rel_path))
            {
                meta.remove_inode_completely(ino);
            }
        }
        self.refresh_overlay();
    }

    fn emit_hydration_notice(&self, spec: &RemoteFileSpec, event: HydrationNoticeEvent) {
        match event {
            HydrationNoticeEvent::StartImmediate {
                file_name,
                total_bytes,
            } => {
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
            HydrationNoticeEvent::StartDelayed {
                file_name,
                total_bytes,
                active_total,
            } => {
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
            HydrationNoticeEvent::Half {
                file_name,
                immediate_legacy,
            } => {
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
            HydrationNoticeEvent::Done { file_name } => {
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
        }
    }
}

unsafe fn borrow_provider<'a>(info: *const CF_CALLBACK_INFO) -> Option<&'a CfApiSyncRootProvider> {
    if info.is_null() {
        return None;
    }
    let ctx = (*info).CallbackContext as *const CfApiSyncRootProvider;
    if ctx.is_null() {
        None
    } else {
        Some(&*ctx)
    }
}

unsafe fn clone_provider_arc(info: *const CF_CALLBACK_INFO) -> Option<Arc<CfApiSyncRootProvider>> {
    if info.is_null() {
        return None;
    }
    let ctx = (*info).CallbackContext as *const CfApiSyncRootProvider;
    if ctx.is_null() {
        return None;
    }
    Arc::increment_strong_count(ctx);
    Some(Arc::from_raw(ctx))
}

unsafe fn extract_identity(info: *const CF_CALLBACK_INFO) -> (Vec<u8>, Option<CfFileIdentity>) {
    if info.is_null() || (*info).FileIdentity.is_null() || (*info).FileIdentityLength == 0 {
        return (Vec::new(), None);
    }
    let raw = std::slice::from_raw_parts(
        (*info).FileIdentity.cast::<u8>(),
        (*info).FileIdentityLength as usize,
    );
    (raw.to_vec(), CfFileIdentity::decode(raw))
}

unsafe fn extract_rel_path(
    provider: &CfApiSyncRootProvider,
    info: *const CF_CALLBACK_INFO,
) -> Option<String> {
    let vol_dos = ffi::from_wide_ptr((*info).VolumeDosName);
    let norm_path = ffi::from_wide_ptr((*info).NormalizedPath);
    rel_path_from_windows_normalized(
        &provider.mountpoint,
        vol_dos.as_deref(),
        norm_path.as_deref(),
    )
}

unsafe extern "system" fn cf_on_fetch_placeholders(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let Some(rel_path) = extract_rel_path(&provider, callback_info) else {
            let _ = ffi::execute_transfer_placeholders(
                conn_key,
                transfer_key,
                &[],
                STATUS_CLOUD_FILE_UNSUCCESSFUL,
            );
            return;
        };
        let (_, identity_opt) = extract_identity(callback_info);
        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            provider
                .handle_fetch_placeholders_async(conn_key, transfer_key, rel_path, identity_opt)
                .await;
        });
    }));
}

unsafe extern "system" fn cf_on_fetch_data(
    callback_info: *const CF_CALLBACK_INFO,
    callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        if callback_parameters.is_null() {
            return;
        }
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let file_size = (*callback_info).FileSize.max(0) as u64;
        let fetch = (*callback_parameters).Anonymous.FetchData;
        let required_offset = fetch.RequiredFileOffset.max(0) as u64;
        let required_length = fetch.RequiredLength.max(0) as u64;
        let is_explicit = (fetch.Flags & CF_CALLBACK_FETCH_DATA_FLAG_EXPLICIT_HYDRATION) != 0;
        let Some(rel_path) = extract_rel_path(&provider, callback_info) else {
            let _ = ffi::execute_transfer_data_error(
                conn_key,
                transfer_key,
                required_offset,
                required_length,
                STATUS_CLOUD_FILE_UNSUCCESSFUL,
            );
            return;
        };
        let (_, identity_opt) = extract_identity(callback_info);
        let caller_image = if (*callback_info).ProcessInfo.is_null() {
            None
        } else {
            ffi::from_wide_ptr((*(*callback_info).ProcessInfo).ImagePath)
        };

        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            provider
                .handle_fetch_data_async(
                    conn_key,
                    transfer_key,
                    rel_path,
                    identity_opt,
                    required_offset,
                    required_length,
                    file_size,
                    is_explicit,
                    caller_image,
                )
                .await;
        });
    }));
}

unsafe extern "system" fn cf_on_cancel_fetch_data(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = borrow_provider(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        provider
            .active_fetches
            .cancel_by_transfer_key(conn_key, transfer_key);
    }));
}

unsafe extern "system" fn cf_on_notify_dehydrate(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = borrow_provider(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let rel_path = extract_rel_path(provider, callback_info).unwrap_or_default();
        let (raw_ident, identity_opt) = extract_identity(callback_info);
        let box_id = identity_opt.as_ref().map(|i| i.box_id.as_str());

        let is_dirty = (!rel_path.is_empty()
            && provider.core.overlay.get_dirty_by_rel(&rel_path).is_some())
            || box_id.is_some_and(|bid| {
                provider
                    .core
                    .overlay
                    .get_file_overlay(bid, &rel_path)
                    .0
                    .is_some()
            });
        let is_pinned = provider.core.overlay.is_item_pinned(box_id, &rel_path);

        let status = if is_dirty {
            STATUS_CLOUD_FILE_IN_USE
        } else if is_pinned {
            STATUS_CLOUD_FILE_PINNED
        } else {
            CF_STATUS_SUCCESS
        };
        let _ = ffi::execute_ack_dehydrate(conn_key, transfer_key, status, &raw_ident);
    }));
}

unsafe extern "system" fn cf_on_notify_delete(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = borrow_provider(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let rel_path = extract_rel_path(provider, callback_info);
        let (_, identity_opt) = extract_identity(callback_info);

        // Record displaced cloud identity so 2-step editor delete+rename saves preserve box_file_id,
        // unless this deletion is an internal placeholder removal (ignore tightening / remote mirror).
        if let Some(ref rel) = rel_path {
            let box_id = identity_opt.as_ref().map(|i| i.box_id.as_str());
            let is_dir = identity_opt
                .as_ref()
                .is_some_and(|i| i.kind == CfItemKind::Folder);
            if !provider.is_internal_delete_suppressed(rel, box_id)
                && !provider
                    .current_ignore_filter()
                    .should_ignore_local(rel, is_dir)
            {
                if let Some(ident) = identity_opt.as_ref().filter(|i| i.kind == CfItemKind::File) {
                    provider.atomic_saves.record_displaced_target(
                        rel,
                        &ident.box_id,
                        &ident.parent_box_id,
                        ident.etag.clone(),
                        ident.sha1.clone(),
                    );
                }
            }
        }
        let _ = ffi::execute_ack_delete(conn_key, transfer_key, CF_STATUS_SUCCESS);
    }));
}

unsafe extern "system" fn cf_on_notify_delete_completion(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        let Some(rel_path) = extract_rel_path(&provider, callback_info) else {
            return;
        };
        let (_, name) = split_parent_and_name(&rel_path);
        if rel_path.is_empty()
            || is_internal_root_control_file(&rel_path)
            || is_windows_atomic_temp_filename(name)
        {
            return;
        }
        let (_, identity_opt) = extract_identity(callback_info);
        let Some(ident) = identity_opt else {
            return;
        };
        // Never propagate cloud deletes caused by ignore-rule tightening, remote-delete mirroring,
        // withdrawn-upload cleanup, or ignored paths.
        if provider.is_internal_delete_suppressed(&rel_path, Some(&ident.box_id))
            || provider
                .current_ignore_filter()
                .should_ignore_local(&rel_path, ident.kind == CfItemKind::Folder)
        {
            return;
        }
        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            // Brief grace window so 2-step editor delete+rename atomic saves recreate the path
            // and consume `atomic_saves` before we treat the delete as permanent on Box.
            tokio::time::sleep(DELETE_COMPLETION_ATOMIC_SAVE_GRACE).await;
            if provider.is_internal_delete_suppressed(&rel_path, Some(&ident.box_id))
                || provider
                    .current_ignore_filter()
                    .should_ignore_local(&rel_path, ident.kind == CfItemKind::Folder)
            {
                return;
            }
            let full_path = provider.local_path_for_rel(&rel_path);
            let exists_now =
                tokio::task::spawn_blocking(move || to_os_fs_path(&full_path).exists())
                    .await
                    .unwrap_or(true);
            if exists_now {
                return;
            }
            if ident.kind == CfItemKind::File {
                let displaced = provider
                    .atomic_saves
                    .take_preserved_identity_for_target(&rel_path);
                if !displaced
                    .as_ref()
                    .is_some_and(|p| p.box_file_id == ident.box_id)
                {
                    // Identity was already consumed by an atomic save swap; never delete on Box.
                    return;
                }
            }
            provider
                .propagate_remote_delete_and_cleanup(&rel_path, &ident)
                .await;
        });
    }));
}

unsafe extern "system" fn cf_on_notify_rename(
    callback_info: *const CF_CALLBACK_INFO,
    callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = borrow_provider(callback_info) else {
            return;
        };
        let conn_key = (*callback_info).ConnectionKey;
        let transfer_key = (*callback_info).TransferKey;
        let source_rel = extract_rel_path(provider, callback_info);
        let (_, identity_opt) = extract_identity(callback_info);

        let target_rel = if callback_parameters.is_null() {
            None
        } else {
            let vol_dos = ffi::from_wide_ptr((*callback_info).VolumeDosName);
            let target_w = ffi::from_wide_ptr((*callback_parameters).Anonymous.Rename.TargetPath);
            rel_path_from_windows_normalized(
                &provider.mountpoint,
                vol_dos.as_deref(),
                target_w.as_deref(),
            )
        };

        // Microsoft Office 3-step save step 1: `rename Report.docx -> ~WRL0002.tmp`.
        // Record `Report.docx`'s cloud identity synchronously before step 2 renames `~WRL0001.tmp` onto it.
        if let (Some(ref src_rel), Some(ref dst_rel)) = (&source_rel, &target_rel) {
            let (_, target_name) = split_parent_and_name(dst_rel);
            if is_windows_atomic_temp_filename(target_name) {
                if let Some(ident) = identity_opt.as_ref().filter(|i| i.kind == CfItemKind::File) {
                    provider.atomic_saves.record_displaced_target(
                        src_rel,
                        &ident.box_id,
                        &ident.parent_box_id,
                        ident.etag.clone(),
                        ident.sha1.clone(),
                    );
                }
            }
        }

        let _ = ffi::execute_ack_rename(conn_key, transfer_key, CF_STATUS_SUCCESS);
    }));
}

unsafe extern "system" fn cf_on_notify_rename_completion(
    callback_info: *const CF_CALLBACK_INFO,
    callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        if callback_parameters.is_null() {
            return;
        }
        let target_rel_opt = extract_rel_path(&provider, callback_info);
        let vol_dos = ffi::from_wide_ptr((*callback_info).VolumeDosName);
        let source_w =
            ffi::from_wide_ptr((*callback_parameters).Anonymous.RenameCompletion.SourcePath);
        let source_rel_opt = rel_path_from_windows_normalized(
            &provider.mountpoint,
            vol_dos.as_deref(),
            source_w.as_deref(),
        );
        let (_, identity_opt) = extract_identity(callback_info);

        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            match (source_rel_opt, target_rel_opt) {
                // Moved OUT of the sync root -> treat as cloud delete (if tracked and not an atomic temp).
                (Some(source_rel), None) => {
                    let (_, src_name) = split_parent_and_name(&source_rel);
                    if !source_rel.is_empty()
                        && !is_internal_root_control_file(&source_rel)
                        && !is_windows_atomic_temp_filename(src_name)
                    {
                        if let Some(ident) = identity_opt {
                            if !provider.atomic_saves.has_pending_swap(&source_rel)
                                && !provider
                                    .current_ignore_filter()
                                    .should_ignore_local(&source_rel, ident.kind == CfItemKind::Folder)
                            {
                                provider
                                    .propagate_remote_delete_and_cleanup(&source_rel, &ident)
                                    .await;
                            }
                        }
                    }
                }
                // Moved INTO the sync root from outside -> stage as new local file upload.
                (None, Some(target_rel)) => {
                    let (_, dst_name) = split_parent_and_name(&target_rel);
                    if !target_rel.is_empty()
                        && !is_internal_root_control_file(&target_rel)
                        && !is_windows_atomic_temp_filename(dst_name)
                    {
                        let full_dst = provider.local_path_for_rel(&target_rel);
                        provider
                            .stage_local_file_for_upload(&full_dst, &target_rel, None, None)
                            .await;
                    }
                }
                (None, None) => {}
                (Some(source_rel), Some(target_rel)) => {
                    let (src_parent_rel, src_name) = split_parent_and_name(&source_rel);
                    let (dst_parent_rel, dst_name) = split_parent_and_name(&target_rel);

                    // Step 2 of Microsoft Office / Notepad++ atomic save: `~WRL0001.tmp` -> `Report.docx`.
                    if is_windows_atomic_temp_filename(src_name)
                        && !is_windows_atomic_temp_filename(dst_name)
                    {
                        let preserved = provider
                            .atomic_saves
                            .take_preserved_identity_for_swap(&source_rel, &target_rel);
                        let full_dst = provider.local_path_for_rel(&target_rel);
                        provider
                            .stage_local_file_for_upload(&full_dst, &target_rel, None, preserved)
                            .await;
                        return;
                    }

                    // Regular rename or cross-folder move of a tracked cloud item -> propagate to Box API.
                    if !is_windows_atomic_temp_filename(dst_name) && !dst_name.is_empty() {
                        if let Some(ident) = identity_opt {
                            let cross_folder =
                                normalize_rel(src_parent_rel) != normalize_rel(dst_parent_rel);
                            let dst_parent_box_id =
                                match provider.resolve_parent_box_id(dst_parent_rel).await {
                                    Some(id) => Some(id),
                                    None if cross_folder => {
                                        provider.ensure_remote_folder_chain(dst_parent_rel).await.ok()
                                    }
                                    None => None,
                                };
                            if cross_folder && dst_parent_box_id.is_none() {
                                tracing::warn!(
                                    root_id = provider.root.id,
                                    source = %source_rel,
                                    target = %target_rel,
                                    "could not resolve destination parent Box folder ID for CfApi move"
                                );
                                return;
                            }
                            let effective_parent_id = dst_parent_box_id
                                .clone()
                                .unwrap_or_else(|| ident.parent_box_id.clone());
                            let move_parent_arg = if cross_folder
                                || effective_parent_id != ident.parent_box_id
                            {
                                Some(effective_parent_id.as_str())
                            } else {
                                None
                            };

                            let res = match ident.kind {
                                CfItemKind::File => {
                                    provider
                                        .client
                                        .move_or_rename_file(
                                            &ident.box_id,
                                            move_parent_arg,
                                            Some(dst_name),
                                            ident.etag.as_deref(),
                                        )
                                        .await
                                }
                                CfItemKind::Folder => {
                                    provider
                                        .client
                                        .move_or_rename_folder(
                                            &ident.box_id,
                                            move_parent_arg,
                                            Some(dst_name),
                                            ident.etag.as_deref(),
                                        )
                                        .await
                                }
                            };
                            match res {
                                Ok(updated) => {
                                    let mut new_ident = ident.clone();
                                    new_ident.rel_path = target_rel.clone();
                                    new_ident.parent_box_id = effective_parent_id.clone();
                                    new_ident.etag = updated.etag.clone();
                                    let encoded = new_ident.encode();
                                    let full = provider.local_path_for_rel(&target_rel);
                                    let mod_ns = box_entry_modified_ns(&updated);
                                    let sz = updated.size.unwrap_or(ident.size);
                                    let root_id = provider.root.id;
                                    let rel_log = target_rel.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Err(err) = ffi::update_placeholder_metadata(
                                            &full, &encoded, sz, mod_ns, true,
                                        ) {
                                            tracing::warn!(
                                                root_id,
                                                rel_path = %rel_log,
                                                error = %err,
                                                "CfUpdatePlaceholder failed after rename/move"
                                            );
                                        }
                                    })
                                    .await;

                                    match ident.kind {
                                        CfItemKind::Folder => {
                                            let _ = provider
                                                .hydration
                                                .rebind_dirty_staging_prefix(
                                                    provider.root.id,
                                                    &source_rel,
                                                    &target_rel,
                                                )
                                                .await;
                                            let _ = provider.store.rebind_pinned_items_prefix(
                                                provider.root.id,
                                                &source_rel,
                                                &target_rel,
                                            );
                                            let mut meta = provider.core.meta.lock().await;
                                            let src_ino_opt = meta
                                                .by_box_id
                                                .get(&ident.box_id)
                                                .copied()
                                                .or_else(|| meta.by_rel_path.get(&source_rel).copied());
                                            let new_parent_ino = meta
                                                .by_box_id
                                                .get(&effective_parent_id)
                                                .copied()
                                                .or_else(|| {
                                                    meta.by_rel_path
                                                        .get(&normalize_rel(dst_parent_rel))
                                                        .copied()
                                                })
                                                .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                                            if let Some(src_ino) = src_ino_opt {
                                                meta.rebind_inode_on_rename(
                                                    src_ino,
                                                    new_parent_ino,
                                                    updated.name,
                                                    target_rel.clone(),
                                                    NodeBacking::RemoteFolder {
                                                        box_id: updated.id,
                                                        etag: updated.etag,
                                                        modified_ns: mod_ns,
                                                    },
                                                );
                                                meta.rewrite_descendant_paths(
                                                    &source_rel,
                                                    &target_rel,
                                                );
                                            }
                                        }
                                        CfItemKind::File => {
                                            if provider
                                                .store
                                                .get_dirty_staging_by_rel_path(
                                                    provider.root.id,
                                                    &source_rel,
                                                )
                                                .ok()
                                                .flatten()
                                                .is_some()
                                            {
                                                if let Ok((mut rebound, _)) = provider
                                                    .hydration
                                                    .rebind_dirty_staging_target(
                                                        provider.root.id,
                                                        &source_rel,
                                                        &target_rel,
                                                        &effective_parent_id,
                                                        None,
                                                    )
                                                    .await
                                                {
                                                    if updated.etag.is_some() {
                                                        rebound.base_etag = updated.etag.clone();
                                                    }
                                                    let _ = provider.store.note_move_sent(&rebound);
                                                }
                                            }
                                            let _ = provider.store.rebind_pinned_items_prefix(
                                                provider.root.id,
                                                &source_rel,
                                                &target_rel,
                                            );
                                            let mut meta = provider.core.meta.lock().await;
                                            let src_ino_opt = meta
                                                .by_box_id
                                                .get(&ident.box_id)
                                                .copied()
                                                .or_else(|| meta.by_rel_path.get(&source_rel).copied());
                                            let new_parent_ino = meta
                                                .by_box_id
                                                .get(&effective_parent_id)
                                                .copied()
                                                .or_else(|| {
                                                    meta.by_rel_path
                                                        .get(&normalize_rel(dst_parent_rel))
                                                        .copied()
                                                })
                                                .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                                            if let Some(src_ino) = src_ino_opt {
                                                let content_modified_at =
                                                    updated.effective_modified_at().map(str::to_string);
                                                meta.rebind_inode_on_rename(
                                                    src_ino,
                                                    new_parent_ino,
                                                    updated.name,
                                                    target_rel.clone(),
                                                    NodeBacking::RemoteFile {
                                                        box_id: updated.id,
                                                        parent_box_id: effective_parent_id,
                                                        size: sz,
                                                        sha1: updated.sha1.or(ident.sha1),
                                                        etag: updated.etag,
                                                        content_modified_at,
                                                        modified_ns: mod_ns,
                                                    },
                                                );
                                            }
                                        }
                                    }
                                    provider.refresh_overlay();
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        root_id = provider.root.id,
                                        source = %source_rel,
                                        target = %target_rel,
                                        error = %err,
                                        "failed propagating Windows CfApi rename/move to Box"
                                    );
                                    if !matches!(
                                        err,
                                        BoxApiError::NotFound(_) | BoxApiError::Forbidden { .. }
                                    ) {
                                        let mut tracked_by_dirty_row = false;
                                        match ident.kind {
                                            CfItemKind::Folder => {
                                                let _ = provider
                                                    .hydration
                                                    .rebind_dirty_staging_prefix(
                                                        provider.root.id,
                                                        &source_rel,
                                                        &target_rel,
                                                    )
                                                    .await;
                                            }
                                            CfItemKind::File => {
                                                if provider
                                                    .store
                                                    .get_dirty_staging_by_rel_path(
                                                        provider.root.id,
                                                        &source_rel,
                                                    )
                                                    .ok()
                                                    .flatten()
                                                    .is_some()
                                                {
                                                    tracked_by_dirty_row = provider
                                                        .hydration
                                                        .rebind_dirty_staging_target(
                                                            provider.root.id,
                                                            &source_rel,
                                                            &target_rel,
                                                            &effective_parent_id,
                                                            None,
                                                        )
                                                        .await
                                                        .is_ok();
                                                }
                                            }
                                        }
                                        // Record the pending offline move BEFORE clearing IN_SYNC
                                        // on disk so the resulting handle-close callback never
                                        // misclassifies this metadata-only rename as a content edit!
                                        if !tracked_by_dirty_row {
                                            provider.pending_offline_moves.record(
                                                &source_rel,
                                                PendingOfflineMove {
                                                    kind: ident.kind,
                                                    box_id: ident.box_id.clone(),
                                                    target_rel: target_rel.clone(),
                                                    target_parent_box_id: effective_parent_id
                                                        .clone(),
                                                    move_parent: move_parent_arg.is_some(),
                                                    target_name: dst_name.to_string(),
                                                    etag: ident.etag.clone(),
                                                    size: ident.size,
                                                    sha1: ident.sha1.clone(),
                                                    content_modified_at: ident
                                                        .content_modified_at
                                                        .clone(),
                                                },
                                            );
                                        }

                                        let mut new_ident = ident.clone();
                                        new_ident.rel_path = target_rel.clone();
                                        new_ident.parent_box_id = effective_parent_id.clone();
                                        let encoded = new_ident.encode();
                                        let full = provider.local_path_for_rel(&target_rel);
                                        let sz = ident.size;
                                        let fallback_mod_ns = ident
                                            .content_modified_at
                                            .as_deref()
                                            .and_then(parse_rfc3339_to_system_time)
                                            .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
                                            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64);
                                        let mod_ns = tokio::task::spawn_blocking(move || {
                                            let preserved_ns = fallback_mod_ns
                                                .or_else(|| {
                                                    fs::metadata(to_os_fs_path(&full))
                                                        .ok()
                                                        .and_then(|m| metadata_mtime_ns(&m))
                                                })
                                                .unwrap_or_else(current_unix_ns);
                                            let _ = ffi::update_placeholder_metadata(
                                                &full,
                                                &encoded,
                                                sz,
                                                preserved_ns,
                                                false,
                                            );
                                            preserved_ns
                                        })
                                        .await
                                        .unwrap_or_else(|_| current_unix_ns());

                                        let _ = provider.store.rebind_pinned_items_prefix(
                                            provider.root.id,
                                            &source_rel,
                                            &target_rel,
                                        );
                                        {
                                            let mut meta = provider.core.meta.lock().await;
                                            let src_ino_opt = meta
                                                .by_box_id
                                                .get(&ident.box_id)
                                                .copied()
                                                .or_else(|| meta.by_rel_path.get(&source_rel).copied());
                                            let new_parent_ino = meta
                                                .by_box_id
                                                .get(&effective_parent_id)
                                                .copied()
                                                .or_else(|| {
                                                    meta.by_rel_path
                                                        .get(&normalize_rel(dst_parent_rel))
                                                        .copied()
                                                })
                                                .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                                            if let Some(src_ino) = src_ino_opt {
                                                let backing = match ident.kind {
                                                    CfItemKind::Folder => NodeBacking::RemoteFolder {
                                                        box_id: ident.box_id.clone(),
                                                        etag: ident.etag.clone(),
                                                        modified_ns: mod_ns,
                                                    },
                                                    CfItemKind::File => NodeBacking::RemoteFile {
                                                        box_id: ident.box_id.clone(),
                                                        parent_box_id: effective_parent_id.clone(),
                                                        size: ident.size,
                                                        sha1: ident.sha1.clone(),
                                                        etag: ident.etag.clone(),
                                                        content_modified_at: ident
                                                            .content_modified_at
                                                            .clone(),
                                                        modified_ns: mod_ns,
                                                    },
                                                };
                                                meta.rebind_inode_on_rename(
                                                    src_ino,
                                                    new_parent_ino,
                                                    dst_name.to_string(),
                                                    target_rel.clone(),
                                                    backing,
                                                );
                                                if ident.kind == CfItemKind::Folder {
                                                    meta.rewrite_descendant_paths(
                                                        &source_rel,
                                                        &target_rel,
                                                    );
                                                }
                                            }
                                        }
                                        provider.refresh_overlay();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
    }));
}

unsafe extern "system" fn cf_on_notify_file_close_completion(
    callback_info: *const CF_CALLBACK_INFO,
    _callback_parameters: *const CF_CALLBACK_PARAMETERS,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(provider) = clone_provider_arc(callback_info) else {
            return;
        };
        let Some(rel_path) = extract_rel_path(&provider, callback_info) else {
            return;
        };
        let (_, identity_opt) = extract_identity(callback_info);
        let (_, file_name) = split_parent_and_name(&rel_path);
        if rel_path.is_empty()
            || is_internal_root_control_file(&rel_path)
            || is_windows_atomic_temp_filename(file_name)
        {
            return;
        }
        let rt = provider.rt_handle.clone();
        rt.spawn(async move {
            let full = provider.local_path_for_rel(&rel_path);
            let full_c = full.clone();
            let rel_c = rel_path.clone();
            let Ok(Ok((snap, file_len))) = tokio::task::spawn_blocking(move || {
                let s = ffi::query_placeholder_snapshot(&full_c, &rel_c)?;
                let len = fs::metadata(to_os_fs_path(&full_c))
                    .map(|m| m.len())
                    .unwrap_or(0);
                Ok::<_, io::Error>((s, len))
            })
            .await
            else {
                return;
            };
            if snap.is_dir {
                return;
            }
            let effective_ident = snap.identity.clone().or(identity_opt);
            // Skip self-echo from metadata-only offline renames (which clear IN_SYNC without
            // modifying bytes) and never copy/hydrate a dehydrated `0 B` placeholder on close.
            if snap.is_placeholder
                && snap.modified_data_size == 0
                && (provider.is_pending_offline_move_for(&rel_path, effective_ident.as_ref())
                    || (snap.on_disk_data_size == 0 && file_len > 0))
            {
                return;
            }
            if !snap.in_sync || snap.modified_data_size > 0 || !snap.is_placeholder {
                provider
                    .stage_local_file_for_upload(&full, &rel_path, effective_ident, None)
                    .await;
            }
        });
    }));
}
