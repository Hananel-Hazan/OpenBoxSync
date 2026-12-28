//! Windows disk health parsers and Win32 IOCTL probe backend.
//!
//! Pure binary response parsers compile on all platforms so they are unit-tested on Linux too.
//! The live `#[cfg(windows)]` backend uses `CreateFileW` + `DeviceIoControl` with zero-access
//! volume handles where possible, cleanly reporting `DiskSmartProbe::Unavailable` (never falsely
//! `Healthy`) when SMART IOCTLs return `ERROR_ACCESS_DENIED` for standard non-admin users.

use super::{DiskIoStatCounter, DiskSmartProbe, NvmeSmartSnapshot};

/// Parses a Windows 512-byte NVMe SMART / Health Information Log page (NVMe spec 1.4, Figure 194).
///
/// Layout:
/// - Byte 0: Critical Warning bitmap (bit 0 = spare, bit 1 = temperature, bit 2 = reliability,
///   bit 3 = read_only, bit 4 = volatile_memory)
/// - Bytes 1..=2: Composite Temperature (u16 LE, Kelvin)
/// - Byte 3: Available Spare (%)
/// - Byte 4: Available Spare Threshold (%)
/// - Byte 5: Percentage Used (%)
/// - Bytes 128..=143: Power On Hours (u128 LE; clamped to u64)
/// - Bytes 160..=175: Media and Data Integrity Errors (u128 LE; clamped to u64)
/// - Bytes 176..=191: Number of Error Information Log Entries (u128 LE; ignored for health)
pub fn parse_nvme_health_log_page(buf: &[u8]) -> Option<NvmeSmartSnapshot> {
    if buf.len() < 192 {
        return None;
    }
    let crit_bits = buf[0];
    let mut critical_warnings = Vec::new();
    if crit_bits & 0x01 != 0 {
        critical_warnings.push("spare".to_string());
    }
    if crit_bits & 0x02 != 0 {
        critical_warnings.push("temperature".to_string());
    }
    if crit_bits & 0x04 != 0 {
        critical_warnings.push("reliability".to_string());
    }
    if crit_bits & 0x08 != 0 {
        critical_warnings.push("read_only".to_string());
    }
    if crit_bits & 0x10 != 0 {
        critical_warnings.push("volatile_memory".to_string());
    }

    let temp_k = u16::from_le_bytes([buf[1], buf[2]]);
    let avail_spare_pct = Some(buf[3]);
    let spare_thresh_pct = Some(buf[4]);
    let percent_used = Some(buf[5]);
    let poh_lo = u64::from_le_bytes(buf[128..136].try_into().ok()?);
    let poh_hi = u64::from_le_bytes(buf[136..144].try_into().ok()?);
    let power_on_hours = if poh_hi > 0 { u64::MAX } else { poh_lo };
    let media_lo = u64::from_le_bytes(buf[160..168].try_into().ok()?);
    let media_hi = u64::from_le_bytes(buf[168..176].try_into().ok()?);
    let media_errors = if media_hi > 0 { u64::MAX } else { media_lo };
    let err_log_lo = u64::from_le_bytes(buf[176..184].try_into().ok()?);

    Some(NvmeSmartSnapshot {
        smart_updated_unix: None,
        critical_warnings,
        avail_spare_pct,
        spare_thresh_pct,
        percent_used,
        media_errors: Some(media_errors),
        num_err_log_entries: Some(err_log_lo),
        power_on_hours: Some(power_on_hours),
        temperature_kelvin: (temp_k > 0).then_some(temp_k),
        selftest_status: None,
    })
}

/// Parses a Windows `DISK_PERFORMANCE` structure (`IOCTL_DISK_PERFORMANCE`) into our common
/// [`DiskIoStatCounter`].
///
/// Layout (64-bit little-endian Windows ABI):
/// - `0..8`: `BytesRead` (i64)
/// - `8..16`: `BytesWritten` (i64)
/// - `16..24`: `ReadTime` (i64, 100-ns ticks)
/// - `24..32`: `WriteTime` (i64, 100-ns ticks)
/// - `32..40`: `IdleTime` (i64, 100-ns ticks)
/// - `40..44`: `ReadCount` (u32)
/// - `44..48`: `WriteCount` (u32)
pub fn parse_windows_disk_performance(buf: &[u8]) -> Option<DiskIoStatCounter> {
    if buf.len() < 48 {
        return None;
    }
    let read_ticks_100ns = i64::from_le_bytes(buf[16..24].try_into().ok()?).max(0) as u64;
    let write_ticks_100ns = i64::from_le_bytes(buf[24..32].try_into().ok()?).max(0) as u64;
    let read_count = u32::from_le_bytes(buf[40..44].try_into().ok()?) as u64;
    let write_count = u32::from_le_bytes(buf[44..48].try_into().ok()?) as u64;

    let read_time_ms = read_ticks_100ns / 10_000;
    let write_time_ms = write_ticks_100ns / 10_000;
    Some(DiskIoStatCounter {
        reads_completed: read_count,
        read_time_ms,
        writes_completed: write_count,
        write_time_ms,
        io_time_ms: read_time_ms.saturating_add(write_time_ms),
    })
}

/// Parses a Windows `STORAGE_PREDICT_FAILURE` output buffer (`IOCTL_STORAGE_PREDICT_FAILURE`).
/// First 4 bytes = `PredictFailure` (ULONG: non-zero means failure predicted).
pub fn parse_windows_predict_failure(buf: &[u8], temp_c: Option<i16>) -> Option<DiskSmartProbe> {
    if buf.len() < 4 {
        return None;
    }
    let predict = u32::from_le_bytes(buf[0..4].try_into().ok()?) != 0;
    Some(DiskSmartProbe::GenericPredict {
        predict_failure: predict,
        temperature_c: temp_c,
    })
}

/// Parses a Windows `STORAGE_TEMPERATURE_DATA_DESCRIPTOR` buffer (returns first valid sensor
/// Celsius reading across all reported `STORAGE_TEMPERATURE_INFO` entries).
///
/// Header is 24 bytes (`Version`, `Size`, `CriticalTemperature`, `WarningTemperature`, `InfoCount`,
/// `Reserved0`, `Reserved1`, `Reserved2`), followed by 16-byte `STORAGE_TEMPERATURE_INFO` entries
/// where `Temperature` (i16, Celsius, or `0x8000` / `-32768` when not reported) sits at `+2`.
pub fn parse_windows_temperature_descriptor(buf: &[u8]) -> Option<i16> {
    if buf.len() < 40 {
        return None;
    }
    let info_count = usize::from(u16::from_le_bytes([buf[12], buf[13]]));
    if info_count == 0 {
        return None;
    }
    for idx in 0..info_count {
        let entry_start = 24usize.saturating_add(idx.saturating_mul(16));
        if entry_start.saturating_add(16) > buf.len() {
            break;
        }
        let temp_c = i16::from_le_bytes([buf[entry_start + 2], buf[entry_start + 3]]);
        if (-40..=150).contains(&temp_c) {
            return Some(temp_c);
        }
    }
    None
}

/// Parses a Windows `DEVICE_SEEK_PENALTY_DESCRIPTOR` (`StorageDeviceSeekPenaltyProperty`, ID 7):
/// `Version` (u32), `Size` (u32), `IncursSeekPenalty` (BOOLEAN u8 at offset 8).
/// Returns `Some(true)` for SSD (no seek penalty), `Some(false)` for spinning HDD.
pub fn parse_windows_seek_penalty_is_ssd(buf: &[u8]) -> Option<bool> {
    if buf.len() < 9 {
        return None;
    }
    Some(buf[8] == 0)
}

#[cfg(windows)]
pub mod live {
    use super::*;
    use crate::disk_health::{hash_disk_id, sanitize_disk_display_name, DiskBusKind};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_MORE_DATA, GENERIC_READ, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDriveTypeW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const DRIVE_REMOTE: u32 = 4;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;

    const IOCTL_DISK_PERFORMANCE: u32 = 0x0007_0020;
    const IOCTL_STORAGE_PREDICT_FAILURE: u32 = 0x002D_1100;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

    const STORAGE_DEVICE_PROPERTY: u32 = 0;
    const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
    const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 50;
    const STORAGE_DEVICE_TEMPERATURE_PROPERTY: u32 = 52;
    const PROPERTY_STANDARD_QUERY: u32 = 0;
    const PROTOCOL_TYPE_NVME: u32 = 3;
    const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
    const NVME_LOG_PAGE_HEALTH_INFO: u32 = 2;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn open_device(device_path: &str, desired_access: u32) -> Result<HandleGuard, u32> {
        let wide = to_wide_null(device_path);
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            Err(unsafe { GetLastError() })
        } else {
            Ok(HandleGuard(handle))
        }
    }

    /// Raw probe result for one Windows physical disk.
    #[derive(Debug, Clone)]
    pub struct WindowsPhysicalDiskProbe {
        pub disk_number: u32,
        pub disk_id: String,
        /// `true` when `disk_id` was derived from a verified hardware serial number rather than a
        /// positional `PhysicalDriveN` fallback.
        pub has_hardware_id: bool,
        pub display_name: String,
        pub bus_kind: DiskBusKind,
        pub is_ssd: Option<bool>,
        pub smart: DiskSmartProbe,
        pub io_stat: Option<DiskIoStatCounter>,
    }

    /// Resolves a local path to `(volume_mount_point, physical_disk_numbers)`. Returns `None` for
    /// remote network shares (`DRIVE_REMOTE`), optical drives, RAM disks, or unreachable paths.
    pub fn resolve_windows_local_physical_disks(path: &Path) -> Option<(String, Vec<u32>)> {
        let wide_path = to_wide_null(path);
        let mut vol_buf = vec![0u16; 512];
        let ok = unsafe {
            GetVolumePathNameW(
                wide_path.as_ptr(),
                vol_buf.as_mut_ptr(),
                vol_buf.len() as u32,
            )
        };
        if ok == 0 {
            return None;
        }
        let nul = vol_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(vol_buf.len());
        let vol_root = String::from_utf16_lossy(&vol_buf[..nul]);
        let drive_type = unsafe { GetDriveTypeW(vol_buf.as_ptr()) };
        if matches!(drive_type, DRIVE_REMOTE | DRIVE_CDROM | DRIVE_RAMDISK) {
            return None;
        }

        // Resolve the canonical `\\?\Volume{GUID}` path via `GetVolumeNameForVolumeMountPointW`
        // so NTFS directory mount points (`C:\mnt\disk2\`) work just like drive letters (`C:\`).
        // Fall back to `\\.\X:` only for drive-letter mounts without a volume GUID (e.g. subst).
        let mut vol_guid_buf = vec![0u16; 128];
        let vol_dev = if unsafe {
            GetVolumeNameForVolumeMountPointW(
                vol_buf.as_ptr(),
                vol_guid_buf.as_mut_ptr(),
                vol_guid_buf.len() as u32,
            )
        } != 0
        {
            let gnul = vol_guid_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(vol_guid_buf.len());
            String::from_utf16_lossy(&vol_guid_buf[..gnul])
                .trim_end_matches('\\')
                .to_string()
        } else {
            let trimmed = vol_root.trim_end_matches('\\');
            let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
            if stripped.len() == 2 && stripped.ends_with(':') {
                format!(r"\\.\{stripped}")
            } else {
                return None;
            }
        };
        let handle = open_device(&vol_dev, 0).ok()?;
        let mut out_buf = vec![0u8; 512];
        let mut bytes_ret = 0u32;
        let mut ok = unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                ptr::null(),
                0,
                out_buf.as_mut_ptr().cast(),
                out_buf.len() as u32,
                &mut bytes_ret,
                ptr::null_mut(),
            )
        };
        if ok == 0 && unsafe { GetLastError() } == ERROR_MORE_DATA {
            out_buf.resize(4096, 0);
            bytes_ret = 0;
            ok = unsafe {
                DeviceIoControl(
                    handle.0,
                    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                    ptr::null(),
                    0,
                    out_buf.as_mut_ptr().cast(),
                    out_buf.len() as u32,
                    &mut bytes_ret,
                    ptr::null_mut(),
                )
            };
        }
        let ret_len = (bytes_ret as usize).min(out_buf.len());
        if ok == 0 || ret_len < 16 {
            return None;
        }
        let count = u32::from_le_bytes(out_buf[0..4].try_into().ok()?) as usize;
        let mut nums = Vec::new();
        // `VOLUME_DISK_EXTENTS`: `NumberOfDiskExtents` (u32), 4-byte padding, then array of
        // 24-byte `DISK_EXTENT` structs whose first 4 bytes are `DiskNumber`.
        for idx in 0..count {
            let offset = 8usize.saturating_add(idx.saturating_mul(24));
            if offset.saturating_add(4) <= ret_len {
                let n = u32::from_le_bytes(out_buf[offset..offset + 4].try_into().ok()?);
                if !nums.contains(&n) {
                    nums.push(n);
                }
            }
        }
        if nums.is_empty() {
            return None;
        }
        Some((vol_root, nums))
    }

    fn query_device_descriptor(handle: HANDLE) -> (String, DiskBusKind, Option<String>) {
        // `STORAGE_PROPERTY_QUERY`: PropertyId (u32), QueryType (u32), AdditionalParameters[1] (u8)
        let mut query = [0u8; 12];
        query[0..4].copy_from_slice(&STORAGE_DEVICE_PROPERTY.to_le_bytes());
        query[4..8].copy_from_slice(&PROPERTY_STANDARD_QUERY.to_le_bytes());
        let mut out = vec![0u8; 1024];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                query.as_ptr().cast(),
                query.len() as u32,
                out.as_mut_ptr().cast(),
                out.len() as u32,
                &mut ret,
                ptr::null_mut(),
            )
        };
        let ret_len = (ret as usize).min(out.len());
        if ok == 0 || ret_len < 40 {
            return (String::new(), DiskBusKind::Unknown, None);
        }
        let read_cstr = |off_idx: usize| -> String {
            let off =
                u32::from_le_bytes(out[off_idx..off_idx + 4].try_into().unwrap_or([0, 0, 0, 0]))
                    as usize;
            if off == 0 || off >= ret_len {
                return String::new();
            }
            let slice = &out[off..ret_len];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            String::from_utf8_lossy(&slice[..end]).trim().to_string()
        };
        let vendor = read_cstr(12);
        let product = read_cstr(16);
        let serial = read_cstr(24);
        let bus_type = out[28];
        let bus_kind = match bus_type {
            17 => DiskBusKind::Nvme,
            3 | 11 => DiskBusKind::Ata,
            1 | 7 | 10 => DiskBusKind::Scsi,
            _ => DiskBusKind::Unknown,
        };
        let model = match (vendor.is_empty(), product.is_empty()) {
            (false, false) => format!("{vendor} {product}"),
            (true, false) => product,
            (false, true) => vendor,
            (true, true) => String::new(),
        };
        (model, bus_kind, (!serial.is_empty()).then_some(serial))
    }

    fn query_is_ssd_seek_penalty(handle: HANDLE) -> Option<bool> {
        let mut query = [0u8; 12];
        query[0..4].copy_from_slice(&STORAGE_DEVICE_SEEK_PENALTY_PROPERTY.to_le_bytes());
        query[4..8].copy_from_slice(&PROPERTY_STANDARD_QUERY.to_le_bytes());
        let mut out = [0u8; 32];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                query.as_ptr().cast(),
                query.len() as u32,
                out.as_mut_ptr().cast(),
                out.len() as u32,
                &mut ret,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let ret_len = (ret as usize).min(out.len());
        parse_windows_seek_penalty_is_ssd(&out[..ret_len])
    }

    fn query_predict_failure(handle: HANDLE, temp_c: Option<i16>) -> Result<DiskSmartProbe, u32> {
        let mut pred_buf = vec![0u8; 516];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_PREDICT_FAILURE,
                ptr::null(),
                0,
                pred_buf.as_mut_ptr().cast(),
                pred_buf.len() as u32,
                &mut ret,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        let ret_len = (ret as usize).min(pred_buf.len());
        parse_windows_predict_failure(&pred_buf[..ret_len], temp_c).ok_or(0)
    }

    fn query_temperature_c(handle: HANDLE) -> Option<i16> {
        let mut query = [0u8; 12];
        query[0..4].copy_from_slice(&STORAGE_DEVICE_TEMPERATURE_PROPERTY.to_le_bytes());
        query[4..8].copy_from_slice(&PROPERTY_STANDARD_QUERY.to_le_bytes());
        let mut out = vec![0u8; 256];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                query.as_ptr().cast(),
                query.len() as u32,
                out.as_mut_ptr().cast(),
                out.len() as u32,
                &mut ret,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let ret_len = (ret as usize).min(out.len());
        parse_windows_temperature_descriptor(&out[..ret_len])
    }

    fn query_nvme_health_log(handle: HANDLE) -> Result<NvmeSmartSnapshot, u32> {
        // `STORAGE_PROPERTY_QUERY` (8 bytes) + `STORAGE_PROTOCOL_SPECIFIC_DATA` (40 bytes) + 512 bytes log.
        let mut buf = vec![0u8; 8 + 40 + 512];
        buf[0..4].copy_from_slice(&STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY.to_le_bytes());
        buf[4..8].copy_from_slice(&PROPERTY_STANDARD_QUERY.to_le_bytes());
        buf[8..12].copy_from_slice(&PROTOCOL_TYPE_NVME.to_le_bytes());
        buf[12..16].copy_from_slice(&NVME_DATA_TYPE_LOG_PAGE.to_le_bytes());
        buf[16..20].copy_from_slice(&NVME_LOG_PAGE_HEALTH_INFO.to_le_bytes());
        // `STORAGE_PROTOCOL_SPECIFIC_DATA` starts at offset 8:
        // +0 ProtocolType, +4 DataType, +8 ProtocolDataRequestValue, +12 SubValue,
        // +16 ProtocolDataOffset (40), +20 ProtocolDataLength (512).
        buf[24..28].copy_from_slice(&40u32.to_le_bytes());
        buf[28..32].copy_from_slice(&512u32.to_le_bytes());

        let mut ret = 0u32;
        let buf_len = buf.len() as u32;
        let buf_ptr = buf.as_mut_ptr();
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                buf_ptr.cast_const().cast(),
                buf_len,
                buf_ptr.cast(),
                buf_len,
                &mut ret,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        // Output starts with `STORAGE_PROTOCOL_DATA_DESCRIPTOR` (Version u32, Size u32, then
        // `STORAGE_PROTOCOL_SPECIFIC_DATA` 40 bytes, then 512-byte log page at `8 + ProtocolDataOffset`).
        let ret_len = (ret as usize).min(buf.len());
        if ret_len < 8 + 40 {
            return Err(0);
        }
        let out_off = u32::from_le_bytes(buf[24..28].try_into().unwrap_or([0; 4])) as usize;
        let log_start = 8usize.saturating_add(out_off);
        if out_off < 40 || ret_len < log_start.saturating_add(192) {
            return Err(0);
        }
        parse_nvme_health_log_page(&buf[log_start..ret_len]).ok_or(0)
    }

    fn query_disk_performance(handle: HANDLE) -> Option<DiskIoStatCounter> {
        let mut out = vec![0u8; 256];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_PERFORMANCE,
                ptr::null(),
                0,
                out.as_mut_ptr().cast(),
                out.len() as u32,
                &mut ret,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let ret_len = (ret as usize).min(out.len());
        parse_windows_disk_performance(&out[..ret_len])
    }

    /// Probes one Windows physical drive (`\\.\PhysicalDriveN`), returning `Unavailable` when
    /// SMART cannot be queried without administrator privileges.
    pub fn probe_windows_physical_disk(disk_number: u32) -> WindowsPhysicalDiskProbe {
        let dev_path = format!(r"\\.\PhysicalDrive{disk_number}");
        let fallback_name = format!("PhysicalDrive{disk_number}");
        let handle = match open_device(&dev_path, 0) {
            Ok(h) => h,
            Err(code) => {
                let reason = if code == ERROR_ACCESS_DENIED {
                    "SMART requires administrator privileges on Windows".to_string()
                } else {
                    format!("Disk device could not be queried (Win32 error {code})")
                };
                return WindowsPhysicalDiskProbe {
                    disk_number,
                    disk_id: hash_disk_id(&format!("win-disk:{disk_number}")),
                    has_hardware_id: false,
                    display_name: fallback_name,
                    bus_kind: DiskBusKind::Unknown,
                    is_ssd: None,
                    smart: DiskSmartProbe::Unavailable { reason },
                    io_stat: None,
                };
            }
        };

        let (raw_model, bus_kind, serial_opt) = query_device_descriptor(handle.0);
        let display_name = sanitize_disk_display_name(&raw_model, &fallback_name);
        let has_hardware_id = serial_opt.is_some();
        let raw_id = match serial_opt {
            Some(ref s) => format!("win:{display_name}:{s}"),
            None => format!("win-disk:{disk_number}:{display_name}"),
        };
        let disk_id = hash_disk_id(&raw_id);
        let is_ssd = if bus_kind == DiskBusKind::Nvme {
            Some(true)
        } else {
            query_is_ssd_seek_penalty(handle.0)
        };
        let io_stat = query_disk_performance(handle.0);
        let temp_c = query_temperature_c(handle.0);

        let smart = if bus_kind == DiskBusKind::Nvme {
            let nvme_res = match query_nvme_health_log(handle.0) {
                Ok(nvme) => Ok(nvme),
                Err(code) if code == ERROR_ACCESS_DENIED => open_device(&dev_path, GENERIC_READ)
                    .and_then(|rd_handle| query_nvme_health_log(rd_handle.0)),
                Err(code) => Err(code),
            };
            match nvme_res {
                Ok(nvme) => DiskSmartProbe::Nvme(nvme),
                Err(nvme_err) => {
                    // USB-NVMe enclosures and RAID/RST controllers may fail raw NVMe log pages
                    // while still supporting `IOCTL_STORAGE_PREDICT_FAILURE`.
                    let pred_res = match query_predict_failure(handle.0, temp_c) {
                        Ok(p) => Ok(p),
                        Err(code) if code == ERROR_ACCESS_DENIED => {
                            open_device(&dev_path, GENERIC_READ)
                                .and_then(|rd| query_predict_failure(rd.0, temp_c))
                        }
                        Err(code) => Err(code),
                    };
                    match pred_res {
                        Ok(p) => p,
                        Err(pred_err) => {
                            let reason = if nvme_err == ERROR_ACCESS_DENIED
                                || pred_err == ERROR_ACCESS_DENIED
                            {
                                "SMART requires administrator privileges on Windows".to_string()
                            } else {
                                "NVMe SMART health log could not be read on Windows".to_string()
                            };
                            DiskSmartProbe::Unavailable { reason }
                        }
                    }
                }
            }
        } else {
            let pred_res = match query_predict_failure(handle.0, temp_c) {
                Ok(p) => Ok(p),
                Err(code) if code == ERROR_ACCESS_DENIED => open_device(&dev_path, GENERIC_READ)
                    .and_then(|rd| query_predict_failure(rd.0, temp_c)),
                Err(code) => Err(code),
            };
            match pred_res {
                Ok(p) => p,
                Err(code) => {
                    let reason = if code == ERROR_ACCESS_DENIED {
                        "SMART requires administrator privileges on Windows".to_string()
                    } else if code == 0 {
                        "SMART failure prediction returned no data".to_string()
                    } else {
                        "SMART telemetry is not available for this disk on Windows".to_string()
                    };
                    DiskSmartProbe::Unavailable { reason }
                }
            }
        };

        WindowsPhysicalDiskProbe {
            disk_number,
            disk_id,
            has_hardware_id,
            display_name,
            bus_kind,
            is_ssd,
            smart,
            io_stat,
        }
    }
}
