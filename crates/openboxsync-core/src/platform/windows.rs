use crate::paths::RealUserHome;
use crate::platform::fs_safety::{
    build_windows_dir_picker_command_parts, to_os_fs_path, windows_pipe_name_for_path, FileIdentity,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use tokio::sync::Mutex as AsyncMutex;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_IO_PENDING, ERROR_LOCK_VIOLATION, ERROR_NO_MORE_FILES, ERROR_PIPE_BUSY, HANDLE,
    INVALID_HANDLE_VALUE, MAX_PATH, STILL_ACTIVE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::CloudFilters::{
    CfGetPlatformInfo, CfRegisterSyncRoot, CfUnregisterSyncRoot, CF_HARDLINK_POLICY_NONE,
    CF_HYDRATION_POLICY, CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED,
    CF_HYDRATION_POLICY_PARTIAL, CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE,
    CF_INSYNC_POLICY_TRACK_FILE_LAST_WRITE_TIME, CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    CF_PLATFORM_INFO, CF_POPULATION_POLICY, CF_POPULATION_POLICY_FULL,
    CF_POPULATION_POLICY_MODIFIER_NONE, CF_REGISTER_FLAG_NONE, CF_SYNC_POLICIES,
    CF_SYNC_REGISTRATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW,
    GetFileInformationByHandle, GetLogicalDriveStringsW, GetVolumeInformationW,
    GetVolumePathNamesForVolumeNameW, LockFileEx, UnlockFileEx, BY_HANDLE_FILE_INFORMATION,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, OPEN_EXISTING,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_SZ,
    RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken, CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW, DETACHED_PROCESS, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_Profile, SHGetKnownFolderPath, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Environment variable that disables Windows DPAPI wrapping on auth token files (useful when
/// migrating portable `.exe.home` across machines or in headless CI tests).
pub const DISABLE_DPAPI_ENV_VAR: &str = "OPENBOXSYNC_DISABLE_DPAPI";

const WINDOWS_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const WINDOWS_RUN_VALUE_NAME: &str = "OpenBoxSync";

pub type IpcClientStream = NamedPipeClient;
pub type IpcClientReadHalf = ReadHalf<NamedPipeClient>;
pub type IpcClientWriteHalf = WriteHalf<NamedPipeClient>;

pub type IpcServerStream = NamedPipeServer;
pub type IpcServerReadHalf = ReadHalf<NamedPipeServer>;
pub type IpcServerWriteHalf = WriteHalf<NamedPipeServer>;

fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

fn from_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        OsString::from_wide(slice).to_string_lossy().into_owned()
    }
}

/// Returns the current Windows user's SID string (e.g. `"S-1-5-21-..."`) for owner-only DACLs.
fn current_user_sid_string() -> io::Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }
    let _guard = HandleGuard(token);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }

    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GetTokenInformation(TokenUser) returned buffer size smaller than TOKEN_USER",
        ));
    }

    let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
    let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf_bytes,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GetTokenInformation(TokenUser) returned truncated TOKEN_USER buffer",
        ));
    }

    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_wstr: *mut u16 = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) };
    if ok == 0 || sid_wstr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let sid_str = from_wide_ptr(sid_wstr);
    unsafe {
        LocalFree(sid_wstr.cast());
    }
    Ok(sid_str)
}

/// RAII wrapper around a Win32 heap-allocated `SECURITY_DESCRIPTOR` from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
struct OwnedSecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
}

impl OwnedSecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide = to_wide_null(sddl);
        let mut raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                ptr::null_mut(),
            )
        };
        if ok == 0 || raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { raw })
    }

    fn current_user_pipe_dacl() -> io::Result<Self> {
        let sid = current_user_sid_string()?;
        // Grant Generic All strictly to the current user SID (no other local users or network).
        Self::from_sddl(&format!("D:P(A;;GA;;;{sid})"))
    }

    fn current_user_file_dacl(inherit_children: bool) -> io::Result<Self> {
        let sid = current_user_sid_string()?;
        let flags = if inherit_children { "OICI" } else { "" };
        Self::from_sddl(&format!("D:P(A;{flags};FA;;;{sid})"))
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                LocalFree(self.raw);
            }
        }
    }
}

fn create_named_pipe_instance(pipe_name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first)
        .reject_remote_clients(true)
        .in_buffer_size(64 * 1024)
        .out_buffer_size(64 * 1024);

    if let Ok(sd) = OwnedSecurityDescriptor::current_user_pipe_dacl() {
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.raw,
            bInheritHandle: 0,
        };
        // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` with an initialized security
        // descriptor that remains alive for the duration of `create_with_security_attributes_raw`.
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
            )
        }
    } else {
        opts.create(pipe_name)
    }
}

/// Splits a connected client IPC stream into owned read and write halves.
pub fn split_ipc_client_stream(stream: IpcClientStream) -> (IpcClientReadHalf, IpcClientWriteHalf) {
    tokio::io::split(stream)
}

/// Splits an accepted server IPC stream into owned read and write halves.
pub fn split_ipc_server_stream(stream: IpcServerStream) -> (IpcServerReadHalf, IpcServerWriteHalf) {
    tokio::io::split(stream)
}

/// Connects to the daemon's Windows Named Pipe derived from `endpoint_path`, retrying briefly
/// on `ERROR_PIPE_BUSY` while the server rotates its listener instance.
pub async fn connect_ipc_stream(endpoint_path: &Path) -> io::Result<IpcClientStream> {
    let pipe_name = windows_pipe_name_for_path(endpoint_path);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match ClientOptions::new().open(&pipe_name) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                if Instant::now() >= deadline {
                    return Err(err);
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Returns `true` if a live daemon is currently listening on the Named Pipe for `endpoint_path`.
pub async fn probe_ipc_endpoint_alive(endpoint_path: &Path, timeout: Duration) -> bool {
    let pipe_name = windows_pipe_name_for_path(endpoint_path);
    let probe = async move {
        match ClientOptions::new().open(&pipe_name) {
            Ok(_) => true,
            Err(err) => err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32),
        }
    };
    matches!(tokio::time::timeout(timeout, probe).await, Ok(true))
}

/// Cross-platform IPC listener backed by Windows Named Pipes with a current-user-only DACL.
pub struct IpcServerListener {
    pipe_name: String,
    next_server: AsyncMutex<NamedPipeServer>,
}

impl IpcServerListener {
    pub async fn bind(endpoint_path: &Path) -> io::Result<Self> {
        if let Some(parent) = endpoint_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let pipe_name = windows_pipe_name_for_path(endpoint_path);
        match create_named_pipe_instance(&pipe_name, true) {
            Ok(server) => Ok(Self {
                pipe_name,
                next_server: AsyncMutex::new(server),
            }),
            Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "another OpenBoxSync daemon is already listening on {pipe_name} ({})",
                        endpoint_path.display()
                    ),
                ))
            }
            Err(err) => Err(err),
        }
    }

    pub async fn accept(&self) -> io::Result<IpcServerStream> {
        let mut guard = self.next_server.lock().await;
        guard.connect().await?;
        let replacement = create_named_pipe_instance(&self.pipe_name, false)?;
        let connected = std::mem::replace(&mut *guard, replacement);
        Ok(connected)
    }

    pub fn cleanup_endpoint_file(_endpoint_path: &Path) {
        // Windows Named Pipes are kernel objects cleaned automatically when all handles close.
    }
}

fn known_folder_path(folder_id: &windows_sys::core::GUID) -> io::Result<PathBuf> {
    let mut raw_path: *mut u16 = ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, ptr::null_mut(), &mut raw_path) };
    if hr != 0 || raw_path.is_null() {
        return Err(io::Error::other(format!(
            "SHGetKnownFolderPath failed with HRESULT 0x{hr:08x}"
        )));
    }
    let path_str = from_wide_ptr(raw_path);
    unsafe {
        CoTaskMemFree(raw_path.cast());
    }
    if path_str.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "SHGetKnownFolderPath returned empty path",
        ));
    }
    Ok(PathBuf::from(path_str))
}

/// Resolves the Windows user profile directory via `SHGetKnownFolderPath(FOLDERID_Profile)`,
/// falling back to `%USERPROFILE%`.
pub fn resolve_real_user_home_path() -> io::Result<PathBuf> {
    if let Ok(path) = known_folder_path(&FOLDERID_Profile) {
        return Ok(path);
    }
    env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "USERPROFILE is not set"))
}

/// Returns `%LOCALAPPDATA%\OpenBoxSync` (or `<real_home>\AppData\Local\OpenBoxSync`).
pub fn default_non_portable_state_root_for(real_home: &Path) -> PathBuf {
    if let Ok(local_app_data) = known_folder_path(&FOLDERID_LocalAppData) {
        return local_app_data.join("OpenBoxSync");
    }
    if let Some(local_app_data) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local_app_data).join("OpenBoxSync");
    }
    real_home.join("AppData").join("Local").join("OpenBoxSync")
}

pub fn default_system_state_root_path() -> PathBuf {
    env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(|p| PathBuf::from(p).join("OpenBoxSync"))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\OpenBoxSync"))
}

fn read_registry_string(root: HKEY, subkey: &str, value_name: &str) -> io::Result<String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey: HKEY = ptr::null_mut();
    let open_rc = unsafe {
        RegOpenKeyExW(
            root,
            subkey_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if open_rc != 0 {
        return Err(io::Error::from_raw_os_error(open_rc as i32));
    }

    struct HkeyGuard(HKEY);
    impl Drop for HkeyGuard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
    let _guard = HkeyGuard(hkey);

    let mut size_bytes: u32 = 0;
    let rc = unsafe {
        RegGetValueW(
            hkey,
            ptr::null(),
            value_w.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut size_bytes,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    if size_bytes == 0 {
        return Ok(String::new());
    }

    let mut buf = vec![0u16; (size_bytes as usize).div_ceil(2)];
    let rc = unsafe {
        RegGetValueW(
            hkey,
            ptr::null(),
            value_w.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size_bytes,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(OsString::from_wide(&buf[..nul_pos])
        .to_string_lossy()
        .trim()
        .to_string())
}

/// Reads the Windows host machine GUID from `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
pub fn read_host_machine_id_platform() -> io::Result<String> {
    let guid = read_registry_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Cryptography",
        "MachineGuid",
    )?;
    if guid.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows MachineGuid registry value is empty",
        ));
    }
    Ok(guid)
}

fn apply_ntfs_owner_only_acl(path: &Path, inherit_children: bool, strict: bool) -> io::Result<()> {
    let sd = match OwnedSecurityDescriptor::current_user_file_dacl(inherit_children) {
        Ok(sd) => sd,
        Err(err) => {
            if strict {
                return Err(err);
            }
            return Ok(());
        }
    };

    let mut dacl_present: i32 = 0;
    let mut dacl = ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    let ok = unsafe {
        GetSecurityDescriptorDacl(sd.raw, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if ok == 0 || dacl_present == 0 || dacl.is_null() {
        let err = io::Error::last_os_error();
        return if strict { Err(err) } else { Ok(()) };
    }

    let os_path = to_os_fs_path(path);
    let mut path_w = to_wide_null(os_path.as_os_str());
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if rc == 0 {
        return Ok(());
    }
    // FAT32 / exFAT volumes do not support NTFS ACLs (`ERROR_INVALID_FUNCTION` = 1,
    // `ERROR_NOT_SUPPORTED` = 50, `ERROR_INVALID_PARAMETER` = 87).
    if !strict || matches!(rc, 1 | 50 | 87) {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(rc as i32))
}

pub fn apply_owner_only_dir_acl(dir: &Path, strict: bool) -> io::Result<()> {
    apply_ntfs_owner_only_acl(dir, true, strict)
}

pub fn apply_owner_only_file_acl(path: &Path, strict: bool) -> io::Result<()> {
    apply_ntfs_owner_only_acl(path, false, strict)
}

#[derive(Debug, Serialize, Deserialize)]
struct DpapiEnvelope {
    openboxsync_dpapi_v1: String,
}

fn dpapi_disabled() -> bool {
    env::var(DISABLE_DPAPI_ENV_VAR)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Protects auth secret bytes on Windows using per-user DPAPI (`CryptProtectData`), unless
/// `OPENBOXSYNC_DISABLE_DPAPI=1` is set.
pub fn protect_secret_bytes(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    if dpapi_disabled() {
        return Ok(plaintext.to_vec());
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let desc = to_wide_null("OpenBoxSync Auth Credentials");
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            desc.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        // Fall back to NTFS owner-only ACL plaintext if DPAPI is unavailable (e.g., certain
        // container/CI environments without user DPAPI master key).
        tracing::debug!(
            error = %io::Error::last_os_error(),
            "DPAPI CryptProtectData unavailable; storing secret with NTFS owner-only ACL"
        );
        return Ok(plaintext.to_vec());
    }
    let protected_slice =
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let encoded = BASE64_STANDARD.encode(protected_slice);
    unsafe {
        LocalFree(out_blob.pbData.cast());
    }
    let env = DpapiEnvelope {
        openboxsync_dpapi_v1: encoded,
    };
    serde_json::to_vec(&env).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Unprotects DPAPI-wrapped secret bytes on Windows while seamlessly reading plaintext JSON too.
pub fn unprotect_secret_bytes(stored: &[u8]) -> io::Result<Vec<u8>> {
    let Ok(env) = serde_json::from_slice::<DpapiEnvelope>(stored) else {
        return Ok(stored.to_vec());
    };
    let raw = BASE64_STANDARD
        .decode(env.openboxsync_dpapi_v1.trim())
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid DPAPI base64: {e}"),
            )
        })?;

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(io::Error::last_os_error());
    }
    let plain =
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec() };
    unsafe {
        LocalFree(out_blob.pbData.cast());
    }
    Ok(plain)
}

/// Queries Windows `(dwVolumeSerialNumber, (nFileIndexHigh << 32) | nFileIndexLow)` using a
/// zero-access metadata handle (`dwDesiredAccess = 0`) so it works even on files locked by
/// Microsoft Office or antivirus scanners.
pub fn file_identity_for_path(path: &Path, _meta: Option<&fs::Metadata>) -> Option<FileIdentity> {
    let os_path = to_os_fs_path(path);
    let wide = to_wide_null(os_path.as_os_str());
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0, // metadata-only query, never triggers sharing violations
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return None;
    }
    let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    if file_index == 0 {
        return None;
    }
    Some(FileIdentity {
        dev: info.dwVolumeSerialNumber as i64,
        ino: file_index as i64,
    })
}

pub fn metadata_device_id(path: &Path, meta: &fs::Metadata) -> Option<i64> {
    file_identity_for_path(path, Some(meta)).map(|id| id.dev)
}

/// Not needed here: the device id already is the serial number of the volume.
pub fn volume_uuid(_dir: &Path) -> Option<String> {
    None
}

fn query_windows_volume_fs_type(root_wide_null: &[u16]) -> Option<String> {
    let mut fs_name_buf = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationW(
            root_wide_null.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_name_buf.as_mut_ptr(),
            fs_name_buf.len() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    let nul = fs_name_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name_buf.len());
    let s = OsString::from_wide(&fs_name_buf[..nul])
        .to_string_lossy()
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Enumerates mounted Windows volumes and their mount paths (`C:\`, `V:\`, directory mount points)
/// alongside their filesystem type (`NTFS`, `exFAT`, `FAT32`, `ReFS`) for `MountTable`.
///
/// Combines `FindFirstVolumeW`/`FindNextVolumeW` (which discovers local partitions and directory
/// mount points) with `GetLogicalDriveStringsW` so VeraCrypt volumes, `subst` drives, and SMB
/// mapped network drives (e.g., `V:\`, `Z:\`) are also detected reliably.
pub fn enumerate_windows_mount_entries() -> io::Result<Vec<(PathBuf, Option<String>)>> {
    let mut entries = Vec::new();
    let mut seen_lower = std::collections::HashSet::<String>::new();
    let mut vol_name = vec![0u16; MAX_PATH as usize + 1];

    let find_handle = unsafe { FindFirstVolumeW(vol_name.as_mut_ptr(), vol_name.len() as u32) };
    if find_handle != INVALID_HANDLE_VALUE && !find_handle.is_null() {
        struct FindGuard(HANDLE);
        impl Drop for FindGuard {
            fn drop(&mut self) {
                unsafe {
                    FindVolumeClose(self.0);
                }
            }
        }
        let _guard = FindGuard(find_handle);

        loop {
            let fs_type = query_windows_volume_fs_type(&vol_name);

            let mut needed: u32 = 0;
            unsafe {
                GetVolumePathNamesForVolumeNameW(
                    vol_name.as_ptr(),
                    ptr::null_mut(),
                    0,
                    &mut needed,
                );
            }
            if needed > 0 {
                let mut paths_buf = vec![0u16; needed as usize];
                let ok = unsafe {
                    GetVolumePathNamesForVolumeNameW(
                        vol_name.as_ptr(),
                        paths_buf.as_mut_ptr(),
                        paths_buf.len() as u32,
                        &mut needed,
                    )
                };
                if ok != 0 {
                    // Multi-string list terminated by double NUL.
                    let mut idx = 0usize;
                    while idx < paths_buf.len() && paths_buf[idx] != 0 {
                        let end = paths_buf[idx..]
                            .iter()
                            .position(|&c| c == 0)
                            .map(|off| idx + off)
                            .unwrap_or(paths_buf.len());
                        let mount_str = OsString::from_wide(&paths_buf[idx..end]);
                        if !mount_str.is_empty() {
                            let key = mount_str
                                .to_string_lossy()
                                .trim_end_matches(['\\', '/'])
                                .to_ascii_lowercase();
                            if seen_lower.insert(key) {
                                entries.push((PathBuf::from(mount_str), fs_type.clone()));
                            }
                        }
                        idx = end + 1;
                    }
                }
            }

            let next_ok = unsafe {
                FindNextVolumeW(find_handle, vol_name.as_mut_ptr(), vol_name.len() as u32)
            };
            if next_ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                    tracing::debug!(error = %err, "FindNextVolumeW stopped early");
                }
                break;
            }
        }
    }

    // Supplement with `GetLogicalDriveStringsW` so VeraCrypt volumes, `subst` virtual drives,
    // and SMB mapped drive letters are never missed by the Volume Manager API.
    let needed = unsafe { GetLogicalDriveStringsW(0, ptr::null_mut()) };
    if needed > 0 {
        let mut drives_buf = vec![0u16; needed as usize + 1];
        let written =
            unsafe { GetLogicalDriveStringsW(drives_buf.len() as u32, drives_buf.as_mut_ptr()) };
        let limit = (written as usize).min(drives_buf.len());
        let mut idx = 0usize;
        while idx < limit && drives_buf[idx] != 0 {
            let end = drives_buf[idx..limit]
                .iter()
                .position(|&c| c == 0)
                .map(|off| idx + off)
                .unwrap_or(limit);
            let slice = &drives_buf[idx..end];
            if !slice.is_empty() {
                let drive_os = OsString::from_wide(slice);
                let key = drive_os
                    .to_string_lossy()
                    .trim_end_matches(['\\', '/'])
                    .to_ascii_lowercase();
                if seen_lower.insert(key) {
                    let mut wide_null = Vec::with_capacity(slice.len() + 1);
                    wide_null.extend_from_slice(slice);
                    wide_null.push(0);
                    let fs_type = query_windows_volume_fs_type(&wide_null);
                    entries.push((PathBuf::from(drive_os), fs_type));
                }
            }
            idx = end + 1;
        }
    }

    if entries.is_empty() {
        return Err(io::Error::last_os_error());
    }
    Ok(entries)
}

/// Reads the current `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync` value, if any.
pub fn read_windows_autostart_value() -> Option<String> {
    read_registry_string(HKEY_CURRENT_USER, WINDOWS_RUN_KEY, WINDOWS_RUN_VALUE_NAME)
        .ok()
        .filter(|s| !s.is_empty())
}

/// Writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync`.
pub fn write_windows_autostart_value(command_line: &str) -> io::Result<()> {
    let subkey_w = to_wide_null(WINDOWS_RUN_KEY);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let val_name_w = to_wide_null(WINDOWS_RUN_VALUE_NAME);
    let val_data_w = to_wide_null(command_line);
    let rc_set = unsafe {
        RegSetValueExW(
            hkey,
            val_name_w.as_ptr(),
            0,
            REG_SZ,
            val_data_w.as_ptr().cast(),
            (val_data_w.len() * std::mem::size_of::<u16>()) as u32,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if rc_set != 0 {
        return Err(io::Error::from_raw_os_error(rc_set as i32));
    }
    Ok(())
}

/// Removes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync` if present.
pub fn remove_windows_autostart_value() -> io::Result<bool> {
    let subkey_w = to_wide_null(WINDOWS_RUN_KEY);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let val_name_w = to_wide_null(WINDOWS_RUN_VALUE_NAME);
    let rc_del = unsafe { RegDeleteValueW(hkey, val_name_w.as_ptr()) };
    unsafe {
        RegCloseKey(hkey);
    }
    if rc_del == 0 {
        Ok(true)
    } else if rc_del == ERROR_FILE_NOT_FOUND {
        Ok(false)
    } else {
        Err(io::Error::from_raw_os_error(rc_del as i32))
    }
}

/// Opens a URL or local directory in the user's default Windows browser or File Explorer
/// using `ShellExecuteW`.
pub fn open_url_on_host_platform(
    url: &str,
    _real_home: &RealUserHome,
    _state_root: Option<&Path>,
) -> io::Result<()> {
    let verb = to_wide_null("open");
    let target = to_wide_null(url);
    let rc = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if rc <= 32 {
        return Err(io::Error::other(format!(
            "ShellExecuteW failed to open '{url}' (code {rc})"
        )));
    }
    Ok(())
}

/// Opens a native Windows folder selection dialog via STA PowerShell `FolderBrowserDialog`
/// (hidden console window), returning `Some(Ok(Some(path)))` on selection or `Some(Ok(None))` on cancel.
pub fn open_native_directory_picker_platform(
    title: &str,
    initial_dir: Option<&Path>,
) -> Option<io::Result<Option<PathBuf>>> {
    let existing_initial = initial_dir.filter(|d| d.is_dir());
    let (script, env_vars) = build_windows_dir_picker_command_parts(title, existing_initial);

    let mut cmd = Command::new("powershell.exe");
    cmd.arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-STA")
        .arg("-Command")
        .arg(script)
        .envs(env_vars)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = match cmd.output() {
        Ok(o) => o,
        Err(err) => return Some(Err(err)),
    };
    if !out.status.success() {
        return None;
    }
    let selected = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if selected.is_empty() {
        Some(Ok(None))
    } else {
        Some(Ok(Some(PathBuf::from(selected))))
    }
}

pub fn configure_detached_command(cmd: &mut Command) {
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | CREATE_NO_WINDOW);
}

pub fn terminate_child_process_tree(pid: u32) {
    if pid > 0 {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Cross-process advisory exclusive file lock backed by Win32 `LockFileEx` / `UnlockFileEx`.
pub struct AdvisoryFileLock {
    file: File,
}

impl Drop for AdvisoryFileLock {
    fn drop(&mut self) {
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        unsafe {
            let _ = UnlockFileEx(
                self.file.as_raw_handle() as HANDLE,
                0,
                1,
                0,
                &mut overlapped,
            );
        }
    }
}

fn try_lock_file_exclusive(file: &File) -> io::Result<bool> {
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as HANDLE,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    let would_block = matches!(
        err.raw_os_error(),
        Some(code) if code == ERROR_LOCK_VIOLATION as i32 || code == ERROR_IO_PENDING as i32
    );
    if would_block {
        Ok(false)
    } else {
        Err(err)
    }
}

impl AdvisoryFileLock {
    /// Writes the current process ID through the already-locked handle (avoiding Windows
    /// `ERROR_LOCK_VIOLATION` from opening a second handle on a locked region).
    pub fn write_pid(&mut self) -> io::Result<()> {
        let pid = std::process::id().to_string();
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(pid.as_bytes())?;
        self.file.flush()?;
        Ok(())
    }

    pub fn try_acquire_exclusive(lock_path: &Path) -> io::Result<Option<Self>> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;

        if try_lock_file_exclusive(&file)? {
            Ok(Some(Self { file }))
        } else {
            Ok(None)
        }
    }

    pub async fn acquire_exclusive(
        lock_path: &Path,
        mut cancel: Option<&mut tokio::sync::watch::Receiver<bool>>,
    ) -> io::Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;

        loop {
            if try_lock_file_exclusive(&file)? {
                return Ok(Self { file });
            }

            if let Some(ref mut rx) = cancel {
                if *rx.borrow() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "lock acquisition cancelled",
                    ));
                }
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "lock acquisition cancelled",
                            ));
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
            } else {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

/// Returns `true` if OS process `pid` currently exists and is still active on Windows.
pub fn is_process_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` performs a read-only handle
    // lookup; any returned non-null handle is closed immediately via `CloseHandle`.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
    }
    let mut exit_code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    unsafe {
        CloseHandle(handle);
    }
    ok != 0 && exit_code == (STILL_ACTIVE as u32)
}

/// Deterministic Windows Cloud Files provider GUID for OpenBoxSync.
pub const OPENBOXSYNC_CFAPI_PROVIDER_GUID: windows_sys::core::GUID = windows_sys::core::GUID {
    data1: 0x4f42_5359,
    data2: 0x4e43,
    data3: 0x4346,
    data4: [0x90, 0x10, 0x6f, 0x70, 0x65, 0x6e, 0x62, 0x78],
};

/// Queries the Windows Cloud Files (`cldapi.dll`) platform version `(build, revision, integration)`.
pub fn cfapi_platform_info() -> Option<(u32, u32, u32)> {
    let mut info = CF_PLATFORM_INFO {
        BuildNumber: 0,
        RevisionNumber: 0,
        IntegrationNumber: 0,
    };
    let hr = unsafe { CfGetPlatformInfo(&mut info) };
    if hr >= 0 && info.BuildNumber > 0 {
        Some((
            info.BuildNumber,
            info.RevisionNumber,
            info.IntegrationNumber,
        ))
    } else {
        None
    }
}

/// Unregisters a Windows `CfApi` sync root cleanly (`CfUnregisterSyncRoot`).
///
/// Idempotent: returns `Ok(())` when the folder does not exist or is already unregistered.
pub fn unregister_cfapi_sync_root(path: &Path) -> io::Result<()> {
    const HR_FILE_NOT_FOUND: i32 = 0x8007_0002_u32 as i32;
    const HR_PATH_NOT_FOUND: i32 = 0x8007_0003_u32 as i32;
    const HR_NOT_UNDER_SYNC_ROOT: i32 = 0x8007_0186_u32 as i32;
    const HR_NOT_FOUND: i32 = 0x8007_0490_u32 as i32;

    let clean = crate::platform::strip_windows_extended_prefix_path(path);
    let wide = to_wide_null(clean.as_os_str());
    let hr = unsafe { CfUnregisterSyncRoot(wide.as_ptr()) };
    if hr >= 0
        || matches!(
            hr,
            HR_FILE_NOT_FOUND | HR_PATH_NOT_FOUND | HR_NOT_UNDER_SYNC_ROOT | HR_NOT_FOUND
        )
    {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(hr))
    }
}

/// Probes whether the Windows Cloud Files API (`cldapi.dll` + `cldflt.sys`) is active and permits
/// registering user-level sync roots on this Windows host. Cached process-wide after the first check.
pub fn probe_cfapi_available() -> bool {
    use std::sync::OnceLock;
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        if cfapi_platform_info().is_none() {
            return false;
        }
        let probe_dir = env::temp_dir().join(format!(
            "openboxsync-cfapi-probe-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        if fs::create_dir_all(&probe_dir).is_err() {
            return false;
        }
        struct CleanupGuard(PathBuf);
        impl Drop for CleanupGuard {
            fn drop(&mut self) {
                let _ = unregister_cfapi_sync_root(&self.0);
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = CleanupGuard(probe_dir.clone());

        let path_w = to_wide_null(probe_dir.as_os_str());
        let name_w = to_wide_null("OpenBoxSyncProbe");
        let ver_w = to_wide_null(crate::APP_VERSION);
        let root_id_bytes = b"probe";
        let reg = CF_SYNC_REGISTRATION {
            StructSize: std::mem::size_of::<CF_SYNC_REGISTRATION>() as u32,
            ProviderName: name_w.as_ptr(),
            ProviderVersion: ver_w.as_ptr(),
            SyncRootIdentity: root_id_bytes.as_ptr().cast(),
            SyncRootIdentityLength: root_id_bytes.len() as u32,
            FileIdentity: ptr::null(),
            FileIdentityLength: 0,
            ProviderId: OPENBOXSYNC_CFAPI_PROVIDER_GUID,
        };
        let policies = CF_SYNC_POLICIES {
            StructSize: std::mem::size_of::<CF_SYNC_POLICIES>() as u32,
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

        let hr =
            unsafe { CfRegisterSyncRoot(path_w.as_ptr(), &reg, &policies, CF_REGISTER_FLAG_NONE) };
        if hr >= 0 {
            let _ = unsafe { CfUnregisterSyncRoot(path_w.as_ptr()) };
            true
        } else {
            tracing::debug!(
                hresult = format_args!("0x{:08X}", hr as u32),
                "Windows CfApi sync-root probe unavailable on this host"
            );
            false
        }
    })
}

/// Available free bytes for the current user on the volume containing `path`, matching Unix
/// `statvfs::f_bavail * f_frsize`. Accepts either a directory or a file path (walking up to the
/// parent directory when needed).
pub fn free_bytes(path: &std::path::Path) -> Option<u64> {
    fn query_dir(dir: &std::path::Path) -> Option<u64> {
        let wide = to_wide_null(to_os_fs_path(dir));
        let mut free_available: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16 and all three output pointers reference valid
        // stack-allocated `u64`s (`ULARGE_INTEGER`-compatible 64-bit unsigned ints).
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_available,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok != 0 {
            Some(free_available)
        } else {
            None
        }
    }

    let mut candidate = if path.is_file() {
        path.parent().unwrap_or(path)
    } else {
        path
    };
    loop {
        if let Some(bytes) = query_dir(candidate) {
            return Some(bytes);
        }
        let Some(parent) = candidate.parent() else {
            return None;
        };
        if parent == candidate || parent.as_os_str().is_empty() {
            return None;
        }
        candidate = parent;
    }
}
