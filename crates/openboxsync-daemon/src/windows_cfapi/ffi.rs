//! Safe Win32 Cloud Files API (`cldapi.dll`) FFI wrappers for Windows 10 1709+ / Windows 11.
//!
//! All raw handles are owned via RAII guards and never held across `.await` points.

#![cfg(windows)]

use openboxsync_core::platform::{
    strip_windows_extended_prefix_path, to_os_fs_path, unregister_cfapi_sync_root,
    OPENBOXSYNC_CFAPI_PROVIDER_GUID,
};
use openboxsync_core::virtual_fs::{
    unix_ns_to_windows_filetime, CfFileIdentity, CfPlaceholderPinState, PlaceholderDiskSnapshot,
    CF_MAX_FILE_IDENTITY_BYTES,
};
use std::ffi::{c_void, OsStr, OsString};
use std::io;
use std::mem::{offset_of, size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, STATUS_SUCCESS,
};
use windows_sys::Win32::Storage::CloudFilters::{
    CfCloseHandle, CfConnectSyncRoot, CfConvertToPlaceholder, CfCreatePlaceholders,
    CfDehydratePlaceholder, CfDisconnectSyncRoot, CfExecute, CfGetPlaceholderInfo,
    CfGetPlaceholderStateFromAttributeTag, CfHydratePlaceholder, CfOpenFileWithOplock,
    CfRegisterSyncRoot, CfReportProviderProgress, CfSetInSyncState, CfSetPinState,
    CfUpdatePlaceholder, CF_CALLBACK_REGISTRATION, CF_CONNECTION_KEY,
    CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION, CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
    CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO, CF_CONVERT_FLAG_MARK_IN_SYNC, CF_CONVERT_FLAG_NONE,
    CF_CREATE_FLAG_NONE, CF_DEHYDRATE_FLAG_NONE, CF_FS_METADATA, CF_HARDLINK_POLICY_NONE,
    CF_HYDRATE_FLAG_NONE, CF_HYDRATION_POLICY,
    CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED, CF_HYDRATION_POLICY_PARTIAL,
    CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE, CF_INSYNC_POLICY_TRACK_FILE_LAST_WRITE_TIME,
    CF_IN_SYNC_STATE_IN_SYNC, CF_IN_SYNC_STATE_NOT_IN_SYNC, CF_OPEN_FILE_FLAG_EXCLUSIVE,
    CF_OPEN_FILE_FLAG_WRITE_ACCESS, CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE,
    CF_OPERATION_ACK_DELETE_FLAG_NONE, CF_OPERATION_ACK_RENAME_FLAG_NONE, CF_OPERATION_INFO,
    CF_OPERATION_PARAMETERS, CF_OPERATION_PARAMETERS_0_1, CF_OPERATION_PARAMETERS_0_2,
    CF_OPERATION_PARAMETERS_0_3, CF_OPERATION_PARAMETERS_0_6, CF_OPERATION_PARAMETERS_0_7,
    CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
    CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION,
    CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_NONE, CF_OPERATION_TYPE_ACK_DEHYDRATE,
    CF_OPERATION_TYPE_ACK_DELETE, CF_OPERATION_TYPE_ACK_RENAME, CF_OPERATION_TYPE_TRANSFER_DATA,
    CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS, CF_PIN_STATE, CF_PIN_STATE_EXCLUDED,
    CF_PIN_STATE_INHERIT, CF_PIN_STATE_PINNED, CF_PIN_STATE_UNPINNED,
    CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC, CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE,
    CF_PLACEHOLDER_CREATE_INFO, CF_PLACEHOLDER_INFO_STANDARD,
    CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT, CF_PLACEHOLDER_STANDARD_INFO,
    CF_PLACEHOLDER_STATE_PARTIAL, CF_POPULATION_POLICY, CF_POPULATION_POLICY_FULL,
    CF_POPULATION_POLICY_MODIFIER_NONE, CF_REGISTER_FLAG_NONE, CF_REGISTER_FLAG_UPDATE,
    CF_SET_IN_SYNC_FLAG_NONE, CF_SET_PIN_FLAG_NONE, CF_SET_PIN_FLAG_RECURSE, CF_SYNC_POLICIES,
    CF_SYNC_REGISTRATION, CF_UPDATE_FLAG_CLEAR_IN_SYNC, CF_UPDATE_FLAG_DEHYDRATE,
    CF_UPDATE_FLAG_MARK_IN_SYNC,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING,
};
use windows_sys::Win32::UI::Shell::{
    SHChangeNotify, SHCNE_UPDATEDIR, SHCNE_UPDATEITEM, SHCNF_FLUSHNOWAIT, SHCNF_PATHW,
};

pub fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string pointer from Windows `CfApi` callbacks.
///
/// # Safety
/// `ptr` must either be null or point to a valid NUL-terminated UTF-16 buffer.
pub(crate) unsafe fn from_wide_ptr(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    if len == 0 {
        return None;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    Some(OsString::from_wide(slice).to_string_lossy().into_owned())
}

fn hresult_err(hr: i32, context: &str) -> io::Error {
    io::Error::other(format!("{context} failed (HRESULT 0x{:08X})", hr as u32))
}

#[inline]
fn cf_op_param_size<T>() -> u32 {
    (offset_of!(CF_OPERATION_PARAMETERS, Anonymous) + size_of::<T>()) as u32
}

struct OwnedWinHandle(HANDLE);

impl OwnedWinHandle {
    fn open(path: &Path, desired_access: u32) -> io::Result<Self> {
        let os_path = to_os_fs_path(path);
        let wide = to_wide_null(os_path.as_os_str());
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedCfProtectedHandle(HANDLE);

impl OwnedCfProtectedHandle {
    fn open_exclusive(path: &Path) -> io::Result<Self> {
        let os_path = to_os_fs_path(path);
        let wide = to_wide_null(os_path.as_os_str());
        let mut handle: HANDLE = ptr::null_mut();
        let hr = unsafe {
            CfOpenFileWithOplock(
                wide.as_ptr(),
                CF_OPEN_FILE_FLAG_EXCLUSIVE | CF_OPEN_FILE_FLAG_WRITE_ACCESS,
                &mut handle,
            )
        };
        if hr < 0 || handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(hresult_err(hr, "CfOpenFileWithOplock"))
        } else {
            Ok(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedCfProtectedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CfCloseHandle(self.0);
            }
        }
    }
}

/// Specification for creating a single Windows `CfApi` file or folder placeholder.
#[derive(Debug, Clone)]
pub struct CfPlaceholderEntrySpec {
    pub relative_name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_ns: i64,
    pub identity_bytes: Vec<u8>,
}

/// Registers (or updates an existing registration for) a Windows `CfApi` sync root.
pub fn register_sync_root(
    mountpoint: &Path,
    root_marker_uuid: &str,
    box_folder_id: &str,
) -> io::Result<()> {
    let clean = strip_windows_extended_prefix_path(mountpoint);
    let path_w = to_wide_null(clean.as_os_str());
    let name_w = to_wide_null("OpenBoxSync");
    let ver_w = to_wide_null(openboxsync_core::APP_VERSION);
    // Include the globally unique `root_marker_uuid` so multiple profiles or parallel test
    // daemons on the same Windows account never collide on SQLite auto-increment `root_id`.
    let sync_root_id_bytes = format!("obs-root:{root_marker_uuid}:{box_folder_id}").into_bytes();

    let reg = CF_SYNC_REGISTRATION {
        StructSize: size_of::<CF_SYNC_REGISTRATION>() as u32,
        ProviderName: name_w.as_ptr(),
        ProviderVersion: ver_w.as_ptr(),
        SyncRootIdentity: sync_root_id_bytes.as_ptr().cast(),
        SyncRootIdentityLength: sync_root_id_bytes.len() as u32,
        FileIdentity: ptr::null(),
        FileIdentityLength: 0,
        ProviderId: OPENBOXSYNC_CFAPI_PROVIDER_GUID,
    };

    let policies = CF_SYNC_POLICIES {
        StructSize: size_of::<CF_SYNC_POLICIES>() as u32,
        Hydration: CF_HYDRATION_POLICY {
            Primary: CF_HYDRATION_POLICY_PARTIAL,
            Modifier: CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED,
        },
        Population: CF_POPULATION_POLICY {
            Primary: CF_POPULATION_POLICY_FULL,
            Modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
        },
        InSync: CF_INSYNC_POLICY_TRACK_FILE_LAST_WRITE_TIME
            | CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE,
        HardLink: CF_HARDLINK_POLICY_NONE,
        PlaceholderManagement: CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    };

    let hr = unsafe { CfRegisterSyncRoot(path_w.as_ptr(), &reg, &policies, CF_REGISTER_FLAG_NONE) };
    if hr >= 0 {
        return Ok(());
    }
    let hr_upd =
        unsafe { CfRegisterSyncRoot(path_w.as_ptr(), &reg, &policies, CF_REGISTER_FLAG_UPDATE) };
    if hr_upd >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr_upd, "CfRegisterSyncRoot"))
    }
}

/// Cleanly unregisters a Windows `CfApi` sync root (`CfUnregisterSyncRoot`).
pub fn unregister_sync_root(mountpoint: &Path) -> io::Result<()> {
    unregister_cfapi_sync_root(mountpoint)
}

/// Connects callback handlers to an active registered `CfApi` sync root.
///
/// # Safety
/// `context` must remain valid for all callback invocations until after `CfDisconnectSyncRoot`
/// returns on the resulting `CF_CONNECTION_KEY`.
pub(crate) unsafe fn connect_sync_root(
    mountpoint: &Path,
    callbacks: &[CF_CALLBACK_REGISTRATION],
    context: *const c_void,
) -> io::Result<CF_CONNECTION_KEY> {
    let clean = strip_windows_extended_prefix_path(mountpoint);
    let path_w = to_wide_null(clean.as_os_str());
    let mut key: CF_CONNECTION_KEY = 0;
    let flags = CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO
        | CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH
        | CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION;
    let hr = unsafe {
        CfConnectSyncRoot(
            path_w.as_ptr(),
            callbacks.as_ptr(),
            context,
            flags,
            &mut key,
        )
    };
    if hr >= 0 {
        Ok(key)
    } else {
        Err(hresult_err(hr, "CfConnectSyncRoot"))
    }
}

/// Disconnects an active `CfApi` sync root callback connection.
pub fn disconnect_sync_root(connection_key: CF_CONNECTION_KEY) -> io::Result<()> {
    let hr = unsafe { CfDisconnectSyncRoot(connection_key) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfDisconnectSyncRoot"))
    }
}

fn build_create_infos(
    specs: &[CfPlaceholderEntrySpec],
    supersede: bool,
) -> (Vec<Vec<u16>>, Vec<CF_PLACEHOLDER_CREATE_INFO>) {
    let wide_names: Vec<Vec<u16>> = specs
        .iter()
        .map(|s| to_wide_null(&s.relative_name))
        .collect();
    let flags = if supersede {
        CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC | CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE
    } else {
        CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC
    };
    let infos: Vec<CF_PLACEHOLDER_CREATE_INFO> = specs
        .iter()
        .zip(wide_names.iter())
        .map(|(spec, wname)| {
            let ft = unix_ns_to_windows_filetime(spec.modified_ns);
            let attrs = if spec.is_dir {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_NORMAL
            };
            CF_PLACEHOLDER_CREATE_INFO {
                RelativeFileName: wname.as_ptr(),
                FsMetadata: CF_FS_METADATA {
                    BasicInfo: FILE_BASIC_INFO {
                        CreationTime: ft,
                        LastAccessTime: ft,
                        LastWriteTime: ft,
                        ChangeTime: ft,
                        FileAttributes: attrs,
                    },
                    FileSize: if spec.is_dir { 0 } else { spec.size as i64 },
                },
                FileIdentity: spec.identity_bytes.as_ptr().cast(),
                FileIdentityLength: spec.identity_bytes.len() as u32,
                Flags: flags,
                Result: 0,
                CreateUsn: 0,
            }
        })
        .collect();
    (wide_names, infos)
}

fn create_placeholders_with_mode(
    base_dir: &Path,
    specs: &[CfPlaceholderEntrySpec],
    supersede: bool,
) -> io::Result<u32> {
    const HRESULT_ERROR_FILE_EXISTS: i32 = 0x8007_0050_u32 as i32;
    const HRESULT_ERROR_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;

    if specs.is_empty() {
        return Ok(0);
    }
    let os_path = to_os_fs_path(base_dir);
    let base_w = to_wide_null(os_path.as_os_str());
    let (_wide_names, mut infos) = build_create_infos(specs, supersede);
    let mut processed: u32 = 0;
    let hr = unsafe {
        CfCreatePlaceholders(
            base_w.as_ptr(),
            infos.as_mut_ptr(),
            infos.len() as u32,
            CF_CREATE_FLAG_NONE,
            &mut processed,
        )
    };

    if supersede {
        if hr < 0 {
            return Err(hresult_err(hr, "CfCreatePlaceholders(supersede)"));
        }
        for (idx, info) in infos.iter().enumerate() {
            if info.Result < 0 {
                return Err(hresult_err(
                    info.Result,
                    &format!(
                        "CfCreatePlaceholders(supersede entry '{}')",
                        specs[idx].relative_name
                    ),
                ));
            }
        }
        if (processed as usize) < infos.len() {
            return Err(io::Error::other(format!(
                "CfCreatePlaceholders(supersede) processed only {processed}/{} entries",
                infos.len()
            )));
        }
        return Ok(processed);
    }

    let mut ok_count = 0u32;
    let mut first_unexpected_err: Option<(usize, i32)> = None;
    for (idx, info) in infos.iter().enumerate() {
        if info.Result >= 0 {
            ok_count += 1;
        } else if info.Result == HRESULT_ERROR_FILE_EXISTS
            || info.Result == HRESULT_ERROR_ALREADY_EXISTS
        {
            // Benign when non-superseding: pre-existing local or dirty file is preserved.
        } else {
            tracing::debug!(
                entry = %specs[idx].relative_name,
                hresult = format_args!("0x{:08X}", info.Result as u32),
                "CfCreatePlaceholders per-entry creation reported error"
            );
            if first_unexpected_err.is_none() {
                first_unexpected_err = Some((idx, info.Result));
            }
        }
    }

    if hr < 0 {
        if let Some((idx, entry_hr)) = first_unexpected_err {
            return Err(hresult_err(
                entry_hr,
                &format!("CfCreatePlaceholders(entry '{}')", specs[idx].relative_name),
            ));
        }
        if ok_count == 0 && hr != HRESULT_ERROR_FILE_EXISTS && hr != HRESULT_ERROR_ALREADY_EXISTS {
            return Err(hresult_err(hr, "CfCreatePlaceholders"));
        }
    }
    Ok(ok_count)
}

/// Creates `0 B` file placeholders and on-demand-populated folder placeholders directly inside
/// `base_dir` without overwriting any pre-existing local or dirty files.
pub fn create_placeholders(base_dir: &Path, specs: &[CfPlaceholderEntrySpec]) -> io::Result<u32> {
    create_placeholders_with_mode(base_dir, specs, false)
}

/// Creates or supersedes clean placeholders directly inside `base_dir` using
/// `CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE` so remote updates refresh stale placeholder metadata.
/// Callers MUST verify that none of `specs` correspond to dirty or locally modified files.
pub fn create_or_supersede_placeholders(
    base_dir: &Path,
    specs: &[CfPlaceholderEntrySpec],
) -> io::Result<u32> {
    create_placeholders_with_mode(base_dir, specs, true)
}

/// Completes a `CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS` callback with child placeholders, or reports
/// a failure status without disabling future on-demand population.
pub fn execute_transfer_placeholders(
    connection_key: CF_CONNECTION_KEY,
    transfer_key: i64,
    specs: &[CfPlaceholderEntrySpec],
    completion_status: NTSTATUS,
) -> io::Result<()> {
    let is_success = completion_status == STATUS_SUCCESS;
    let (_wide_names, mut infos) = if is_success {
        build_create_infos(specs, false)
    } else {
        (Vec::new(), Vec::new())
    };
    let op_info = CF_OPERATION_INFO {
        StructSize: size_of::<CF_OPERATION_INFO>() as u32,
        Type: CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS,
        ConnectionKey: connection_key,
        TransferKey: transfer_key,
        CorrelationVector: ptr::null(),
        SyncStatus: ptr::null(),
        RequestKey: 0,
    };
    let mut op_params: CF_OPERATION_PARAMETERS = unsafe { zeroed() };
    op_params.ParamSize = cf_op_param_size::<CF_OPERATION_PARAMETERS_0_7>();
    op_params.Anonymous.TransferPlaceholders = CF_OPERATION_PARAMETERS_0_7 {
        Flags: if is_success {
            CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION
        } else {
            CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_NONE
        },
        CompletionStatus: completion_status,
        PlaceholderTotalCount: infos.len() as i64,
        PlaceholderArray: if infos.is_empty() {
            ptr::null_mut()
        } else {
            infos.as_mut_ptr()
        },
        PlaceholderCount: infos.len() as u32,
        EntriesProcessed: 0,
    };

    let hr = unsafe { CfExecute(&op_info, &mut op_params) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfExecute(TransferPlaceholders)"))
    }
}

/// Transfers a 4 KiB-aligned (or EOF-bounded) chunk of hydrated bytes back to `cldflt.sys`.
pub fn execute_transfer_data(
    connection_key: CF_CONNECTION_KEY,
    transfer_key: i64,
    offset: u64,
    data: &[u8],
    completion_status: NTSTATUS,
) -> io::Result<()> {
    let is_success = completion_status == STATUS_SUCCESS;
    let op_info = CF_OPERATION_INFO {
        StructSize: size_of::<CF_OPERATION_INFO>() as u32,
        Type: CF_OPERATION_TYPE_TRANSFER_DATA,
        ConnectionKey: connection_key,
        TransferKey: transfer_key,
        CorrelationVector: ptr::null(),
        SyncStatus: ptr::null(),
        RequestKey: 0,
    };
    let mut op_params: CF_OPERATION_PARAMETERS = unsafe { zeroed() };
    op_params.ParamSize = cf_op_param_size::<CF_OPERATION_PARAMETERS_0_6>();
    op_params.Anonymous.TransferData = CF_OPERATION_PARAMETERS_0_6 {
        Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
        CompletionStatus: completion_status,
        Buffer: if !is_success || data.is_empty() {
            ptr::null()
        } else {
            data.as_ptr().cast()
        },
        Offset: offset as i64,
        Length: data.len() as i64,
    };

    let hr = unsafe { CfExecute(&op_info, &mut op_params) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfExecute(TransferData)"))
    }
}

/// Completes a failed or cancelled `FETCH_DATA` request with `Buffer = NULL` and the non-zero
/// failed byte range `(offset, length)` required by `cldflt.sys` so Windows returns the error
/// immediately instead of stalling until the 60-second kernel timeout.
pub fn execute_transfer_data_error(
    connection_key: CF_CONNECTION_KEY,
    transfer_key: i64,
    offset: u64,
    length: u64,
    completion_status: NTSTATUS,
) -> io::Result<()> {
    let op_info = CF_OPERATION_INFO {
        StructSize: size_of::<CF_OPERATION_INFO>() as u32,
        Type: CF_OPERATION_TYPE_TRANSFER_DATA,
        ConnectionKey: connection_key,
        TransferKey: transfer_key,
        CorrelationVector: ptr::null(),
        SyncStatus: ptr::null(),
        RequestKey: 0,
    };
    let mut op_params: CF_OPERATION_PARAMETERS = unsafe { zeroed() };
    op_params.ParamSize = cf_op_param_size::<CF_OPERATION_PARAMETERS_0_6>();
    op_params.Anonymous.TransferData = CF_OPERATION_PARAMETERS_0_6 {
        Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
        CompletionStatus: completion_status,
        Buffer: ptr::null(),
        Offset: offset as i64,
        Length: length.max(1) as i64,
    };

    let hr = unsafe { CfExecute(&op_info, &mut op_params) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfExecute(TransferDataError)"))
    }
}

/// Reports live byte hydration progress to Windows Explorer / shell progress bars.
pub fn report_provider_progress(
    connection_key: CF_CONNECTION_KEY,
    transfer_key: i64,
    total_bytes: u64,
    completed_bytes: u64,
) {
    let _ = unsafe {
        CfReportProviderProgress(
            connection_key,
            transfer_key,
            total_bytes as i64,
            completed_bytes.min(total_bytes) as i64,
        )
    };
}

/// Acknowledges or rejects a `CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE` callback.
pub fn execute_ack_dehydrate(
    connection_key: CF_CONNECTION_KEY,
    transfer_key: i64,
    completion_status: NTSTATUS,
    file_identity: &[u8],
) -> io::Result<()> {
    let op_info = CF_OPERATION_INFO {
        StructSize: size_of::<CF_OPERATION_INFO>() as u32,
        Type: CF_OPERATION_TYPE_ACK_DEHYDRATE,
        ConnectionKey: connection_key,
        TransferKey: transfer_key,
        CorrelationVector: ptr::null(),
        SyncStatus: ptr::null(),
        RequestKey: 0,
    };
    let mut op_params: CF_OPERATION_PARAMETERS = unsafe { zeroed() };
    op_params.ParamSize = cf_op_param_size::<CF_OPERATION_PARAMETERS_0_1>();
    op_params.Anonymous.AckDehydrate = CF_OPERATION_PARAMETERS_0_1 {
        Flags: CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE,
        CompletionStatus: completion_status,
        FileIdentity: if file_identity.is_empty() {
            ptr::null()
        } else {
            file_identity.as_ptr().cast()
        },
        FileIdentityLength: file_identity.len() as u32,
    };
    let hr = unsafe { CfExecute(&op_info, &mut op_params) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfExecute(AckDehydrate)"))
    }
}

/// Acknowledges a `CF_CALLBACK_TYPE_NOTIFY_DELETE` callback.
pub fn execute_ack_delete(
    connection_key: CF_CONNECTION_KEY,
    transfer_key: i64,
    completion_status: NTSTATUS,
) -> io::Result<()> {
    let op_info = CF_OPERATION_INFO {
        StructSize: size_of::<CF_OPERATION_INFO>() as u32,
        Type: CF_OPERATION_TYPE_ACK_DELETE,
        ConnectionKey: connection_key,
        TransferKey: transfer_key,
        CorrelationVector: ptr::null(),
        SyncStatus: ptr::null(),
        RequestKey: 0,
    };
    let mut op_params: CF_OPERATION_PARAMETERS = unsafe { zeroed() };
    op_params.ParamSize = cf_op_param_size::<CF_OPERATION_PARAMETERS_0_2>();
    op_params.Anonymous.AckDelete = CF_OPERATION_PARAMETERS_0_2 {
        Flags: CF_OPERATION_ACK_DELETE_FLAG_NONE,
        CompletionStatus: completion_status,
    };
    let hr = unsafe { CfExecute(&op_info, &mut op_params) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfExecute(AckDelete)"))
    }
}

/// Acknowledges a `CF_CALLBACK_TYPE_NOTIFY_RENAME` callback.
pub fn execute_ack_rename(
    connection_key: CF_CONNECTION_KEY,
    transfer_key: i64,
    completion_status: NTSTATUS,
) -> io::Result<()> {
    let op_info = CF_OPERATION_INFO {
        StructSize: size_of::<CF_OPERATION_INFO>() as u32,
        Type: CF_OPERATION_TYPE_ACK_RENAME,
        ConnectionKey: connection_key,
        TransferKey: transfer_key,
        CorrelationVector: ptr::null(),
        SyncStatus: ptr::null(),
        RequestKey: 0,
    };
    let mut op_params: CF_OPERATION_PARAMETERS = unsafe { zeroed() };
    op_params.ParamSize = cf_op_param_size::<CF_OPERATION_PARAMETERS_0_3>();
    op_params.Anonymous.AckRename = CF_OPERATION_PARAMETERS_0_3 {
        Flags: CF_OPERATION_ACK_RENAME_FLAG_NONE,
        CompletionStatus: completion_status,
    };
    let hr = unsafe { CfExecute(&op_info, &mut op_params) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfExecute(AckRename)"))
    }
}

fn map_cf_pin_state(pin: CF_PIN_STATE) -> CfPlaceholderPinState {
    match pin {
        CF_PIN_STATE_PINNED => CfPlaceholderPinState::Pinned,
        CF_PIN_STATE_UNPINNED => CfPlaceholderPinState::Unpinned,
        CF_PIN_STATE_EXCLUDED => CfPlaceholderPinState::Excluded,
        CF_PIN_STATE_INHERIT => CfPlaceholderPinState::Inherit,
        _ => CfPlaceholderPinState::Unspecified,
    }
}

/// Queries live Windows `CfGetPlaceholderInfo(CF_PLACEHOLDER_INFO_STANDARD)` for `full_path`.
pub fn query_placeholder_snapshot(
    full_path: &Path,
    rel_path: &str,
) -> io::Result<PlaceholderDiskSnapshot> {
    const HRESULT_ERROR_NOT_A_CLOUD_FILE: i32 = 0x8007_0178u32 as i32;
    const HRESULT_ERROR_CLOUD_FILE_NOT_SUPPORTED: i32 = 0x8007_017Bu32 as i32;

    let os_path = to_os_fs_path(full_path);
    let is_dir = os_path.is_dir();
    let handle = OwnedWinHandle::open(full_path, FILE_READ_ATTRIBUTES)?;

    let byte_len = size_of::<CF_PLACEHOLDER_STANDARD_INFO>() + CF_MAX_FILE_IDENTITY_BYTES;
    let mut aligned_buf = vec![0u64; byte_len.div_ceil(size_of::<u64>())];
    let raw_byte_len = aligned_buf.len() * size_of::<u64>();
    let mut returned: u32 = 0;
    let hr = unsafe {
        CfGetPlaceholderInfo(
            handle.raw(),
            CF_PLACEHOLDER_INFO_STANDARD,
            aligned_buf.as_mut_ptr().cast(),
            raw_byte_len as u32,
            &mut returned,
        )
    };
    if hr < 0 {
        if hr == HRESULT_ERROR_NOT_A_CLOUD_FILE || hr == HRESULT_ERROR_CLOUD_FILE_NOT_SUPPORTED {
            let on_disk = std::fs::metadata(&os_path).map(|m| m.len()).unwrap_or(0);
            return Ok(PlaceholderDiskSnapshot {
                rel_path: rel_path.to_string(),
                is_dir,
                is_placeholder: false,
                in_sync: false,
                pin_state: CfPlaceholderPinState::Unspecified,
                on_disk_data_size: on_disk,
                modified_data_size: on_disk,
                identity: None,
            });
        }
        return Err(hresult_err(hr, "CfGetPlaceholderInfo"));
    }

    // SAFETY: `aligned_buf` is 8-byte aligned (`Vec<u64>`) and sized >= `CF_PLACEHOLDER_STANDARD_INFO`.
    let info = unsafe { &*(aligned_buf.as_ptr().cast::<CF_PLACEHOLDER_STANDARD_INFO>()) };
    let bytes =
        unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), raw_byte_len) };
    let id_offset = offset_of!(CF_PLACEHOLDER_STANDARD_INFO, FileIdentity);
    let id_len = (info.FileIdentityLength as usize).min(bytes.len().saturating_sub(id_offset));
    let identity = if id_len > 0 {
        CfFileIdentity::decode(&bytes[id_offset..id_offset + id_len])
    } else {
        None
    };

    Ok(PlaceholderDiskSnapshot {
        rel_path: rel_path.to_string(),
        is_dir,
        is_placeholder: true,
        in_sync: info.InSyncState == CF_IN_SYNC_STATE_IN_SYNC,
        pin_state: map_cf_pin_state(info.PinState),
        on_disk_data_size: info.OnDiskDataSize.max(0) as u64,
        modified_data_size: info.ModifiedDataSize.max(0) as u64,
        identity,
    })
}

/// Returns `true` when directory `full_path` already has its children populated on disk
/// (`CF_PLACEHOLDER_STATE_PARTIAL` is unset — true for both regular non-placeholder directories
/// and already-populated `CfApi` directory placeholders) without triggering `FETCH_PLACEHOLDERS`.
pub fn is_dir_placeholder_populated(full_path: &Path) -> io::Result<bool> {
    let handle = OwnedWinHandle::open(full_path, FILE_READ_ATTRIBUTES)?;
    let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.raw(),
            FileAttributeTagInfo,
            (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let state = unsafe {
        CfGetPlaceholderStateFromAttributeTag(tag_info.FileAttributes, tag_info.ReparseTag)
    };
    Ok((state & CF_PLACEHOLDER_STATE_PARTIAL) == 0)
}

/// Sets native Explorer cloud pin state (`Pinned` = solid green checkmark, `Unpinned` = cloud icon).
pub fn set_pin_state(full_path: &Path, pinned: bool, recurse: bool) -> io::Result<()> {
    let handle = OwnedWinHandle::open(
        full_path,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
    )?;
    let state = if pinned {
        CF_PIN_STATE_PINNED
    } else {
        CF_PIN_STATE_UNPINNED
    };
    let flags = if recurse {
        CF_SET_PIN_FLAG_RECURSE
    } else {
        CF_SET_PIN_FLAG_NONE
    };
    let hr = unsafe { CfSetPinState(handle.raw(), state, flags, ptr::null_mut()) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfSetPinState"))
    }
}

/// Marks a placeholder as `IN_SYNC` or `NOT_IN_SYNC` in Windows Explorer.
pub fn set_in_sync_state(full_path: &Path, in_sync: bool) -> io::Result<()> {
    let handle = OwnedWinHandle::open(
        full_path,
        FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
    )?;
    let state = if in_sync {
        CF_IN_SYNC_STATE_IN_SYNC
    } else {
        CF_IN_SYNC_STATE_NOT_IN_SYNC
    };
    let mut usn: i64 = 0;
    let hr = unsafe { CfSetInSyncState(handle.raw(), state, CF_SET_IN_SYNC_FLAG_NONE, &mut usn) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfSetInSyncState"))
    }
}

/// Explicitly hydrates a placeholder on disk (e.g., when pinned offline).
pub fn hydrate_placeholder(full_path: &Path) -> io::Result<()> {
    let handle = OwnedWinHandle::open(
        full_path,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
    )?;
    let hr =
        unsafe { CfHydratePlaceholder(handle.raw(), 0, -1, CF_HYDRATE_FLAG_NONE, ptr::null_mut()) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfHydratePlaceholder"))
    }
}

/// Safely dehydrates a clean, unpinned, closed placeholder back to `0 B` on disk using an exclusive oplock.
pub fn dehydrate_placeholder(full_path: &Path) -> io::Result<()> {
    let handle = OwnedCfProtectedHandle::open_exclusive(full_path)?;
    let hr = unsafe {
        CfDehydratePlaceholder(handle.raw(), 0, -1, CF_DEHYDRATE_FLAG_NONE, ptr::null_mut())
    };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfDehydratePlaceholder"))
    }
}

/// Converts a regular local file into a tracked `CfApi` placeholder with `identity_bytes`.
pub fn convert_to_placeholder(
    full_path: &Path,
    identity_bytes: &[u8],
    mark_in_sync: bool,
) -> io::Result<()> {
    let handle = OwnedWinHandle::open(
        full_path,
        FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
    )?;
    let flags = if mark_in_sync {
        CF_CONVERT_FLAG_MARK_IN_SYNC
    } else {
        CF_CONVERT_FLAG_NONE
    };
    let mut usn: i64 = 0;
    let hr = unsafe {
        CfConvertToPlaceholder(
            handle.raw(),
            identity_bytes.as_ptr().cast(),
            identity_bytes.len() as u32,
            flags,
            &mut usn,
            ptr::null_mut(),
        )
    };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfConvertToPlaceholder"))
    }
}

/// Updates an existing placeholder's cloud identity, size, timestamp, and in-sync status.
pub fn update_placeholder_metadata(
    full_path: &Path,
    identity_bytes: &[u8],
    file_size: u64,
    modified_ns: i64,
    mark_in_sync: bool,
) -> io::Result<()> {
    let handle = OwnedWinHandle::open(
        full_path,
        FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
    )?;
    let ft = unix_ns_to_windows_filetime(modified_ns);
    let is_dir = to_os_fs_path(full_path).is_dir();
    let meta = CF_FS_METADATA {
        BasicInfo: FILE_BASIC_INFO {
            CreationTime: ft,
            LastAccessTime: ft,
            LastWriteTime: ft,
            ChangeTime: ft,
            FileAttributes: if is_dir {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_NORMAL
            },
        },
        FileSize: if is_dir { 0 } else { file_size as i64 },
    };
    let flags = if mark_in_sync {
        CF_UPDATE_FLAG_MARK_IN_SYNC
    } else {
        CF_UPDATE_FLAG_CLEAR_IN_SYNC
    };
    let mut usn: i64 = 0;
    let hr = unsafe {
        CfUpdatePlaceholder(
            handle.raw(),
            &meta,
            identity_bytes.as_ptr().cast(),
            identity_bytes.len() as u32,
            ptr::null(),
            0,
            flags,
            &mut usn,
            ptr::null_mut(),
        )
    };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfUpdatePlaceholder"))
    }
}

/// Atomically dehydrates an unpinned file placeholder to `0 B` on disk and updates its cloud
/// identity, size, timestamp, and `IN_SYNC` state under an exclusive oplock so stale hydrated
/// bytes are never marked `IN_SYNC` with a newer remote version.
pub fn update_and_dehydrate_placeholder(
    full_path: &Path,
    identity_bytes: &[u8],
    file_size: u64,
    modified_ns: i64,
) -> io::Result<()> {
    let handle = OwnedCfProtectedHandle::open_exclusive(full_path)?;
    let ft = unix_ns_to_windows_filetime(modified_ns);
    let meta = CF_FS_METADATA {
        BasicInfo: FILE_BASIC_INFO {
            CreationTime: ft,
            LastAccessTime: ft,
            LastWriteTime: ft,
            ChangeTime: ft,
            FileAttributes: FILE_ATTRIBUTE_NORMAL,
        },
        FileSize: file_size as i64,
    };
    let mut usn: i64 = 0;
    let hr = unsafe {
        CfUpdatePlaceholder(
            handle.raw(),
            &meta,
            identity_bytes.as_ptr().cast(),
            identity_bytes.len() as u32,
            ptr::null(),
            0,
            CF_UPDATE_FLAG_MARK_IN_SYNC | CF_UPDATE_FLAG_DEHYDRATE,
            &mut usn,
            ptr::null_mut(),
        )
    };
    if hr >= 0 {
        Ok(())
    } else {
        Err(hresult_err(hr, "CfUpdatePlaceholder(DEHYDRATE)"))
    }
}

/// Notifies Windows Explorer to refresh cloud status icons for `full_path`.
pub fn notify_explorer_path_changed(full_path: &Path, is_dir: bool) {
    let clean = strip_windows_extended_prefix_path(full_path);
    let wide = to_wide_null(clean.as_os_str());
    let event = if is_dir {
        SHCNE_UPDATEDIR
    } else {
        SHCNE_UPDATEITEM
    };
    unsafe {
        SHChangeNotify(
            event as i32,
            SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
            wide.as_ptr().cast(),
            ptr::null(),
        );
    }
}

/// Convenience constant re-exported for callback success acknowledgements.
pub const CF_STATUS_SUCCESS: NTSTATUS = STATUS_SUCCESS;
