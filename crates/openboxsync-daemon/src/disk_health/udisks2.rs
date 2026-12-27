//! Pure-Rust `zbus` reader for `org.freedesktop.UDisks2` cached SMART telemetry on Linux.
//!
//! Strictly read-only: queries `ObjectManager.GetManagedObjects` and cached `SmartGetAttributes`
//! on `Drive.Ata` and `NVMe.Controller`. Never calls `SmartUpdate`, `SmartSelftestStart`,
//! `PmWakeup`, or `PmGetState`, so sleeping disks are never woken and no root/polkit prompt is
//! ever triggered (works for both desktop users and the unprivileged `openboxsync` service user).
//! Raw hardware serials, WWNs, and UDisks2 drive IDs are hashed immediately into `disk-<16hex>`
//! and never retained, logged, or returned.

use openboxsync_core::disk_health::{hash_disk_id, AtaSmartAttribute, DiskBusKind, DiskSmartProbe};
use std::collections::HashMap;

/// Normalized drive entry extracted from UDisks2 (strictly serial-free).
#[derive(Debug, Clone)]
pub struct Udisks2DriveInfo {
    /// Non-reversible privacy-safe hashed physical disk ID (`disk-<16hex>`).
    pub disk_id: String,
    /// Human-readable model name (never contains serial number).
    pub display_name: String,
    pub bus_kind: DiskBusKind,
    pub is_ssd: Option<bool>,
    pub smart: DiskSmartProbe,
}

/// Complete read-only UDisks2 snapshot keyed by kernel whole-disk block name (`"sda"`, `"nvme0n1"`).
#[derive(Debug, Clone, Default)]
pub struct Udisks2Snapshot {
    pub by_block_dev: HashMap<String, Udisks2DriveInfo>,
}

/// Strips `/dev/` from a UDisks2 block path (`"/dev/sda"` -> `"sda"`).
pub fn normalize_dev_basename(raw_dev: &str) -> Option<String> {
    let trimmed = raw_dev.trim_matches('\0').trim();
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed.strip_prefix("/dev/").unwrap_or(trimmed);
    if name.is_empty() || name.contains('/') {
        return None;
    }
    Some(name.to_string())
}

/// Maps raw UDisks2 drive identity fields to a privacy-safe `disk-<16hex>` ID without ever
/// exposing the serial number.
pub fn derive_udisks2_disk_id(
    drive_id: &str,
    wwn: &str,
    serial: &str,
    model: &str,
    fallback_dev: &str,
) -> String {
    let id_t = drive_id.trim();
    if !id_t.is_empty() {
        return hash_disk_id(&format!("udisks2-id:{id_t}"));
    }
    let wwn_t = wwn.trim();
    if !wwn_t.is_empty() {
        return hash_disk_id(&format!("udisks2-wwn:{wwn_t}"));
    }
    let ser_t = serial.trim();
    if !ser_t.is_empty() {
        return hash_disk_id(&format!("udisks2-serial:{}:{ser_t}", model.trim()));
    }
    hash_disk_id(&format!("udisks2-dev:{fallback_dev}:{}", model.trim()))
}

/// Parses an ATA attribute tuple returned by `org.freedesktop.UDisks2.Drive.Ata.SmartGetAttributes`.
#[allow(clippy::too_many_arguments)]
pub fn ata_attr_from_tuple(
    id: u8,
    name: String,
    flags: u16,
    value: i32,
    worst: i32,
    threshold: i32,
    pretty: i64,
    pretty_unit: i32,
) -> AtaSmartAttribute {
    AtaSmartAttribute {
        id,
        name,
        flags,
        value,
        worst,
        threshold,
        pretty,
        pretty_unit,
    }
}

#[cfg(target_os = "linux")]
pub mod live {
    use super::*;
    use openboxsync_core::disk_health::{
        sanitize_disk_display_name, AtaSmartSnapshot, NvmeSmartSnapshot,
    };
    use std::time::Duration;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

    const UDISKS2_DEST: &str = "org.freedesktop.UDisks2";
    const UDISKS2_ROOT: &str = "/org/freedesktop/UDisks2";
    const IFACE_BLOCK: &str = "org.freedesktop.UDisks2.Block";
    const IFACE_DRIVE: &str = "org.freedesktop.UDisks2.Drive";
    const IFACE_DRIVE_ATA: &str = "org.freedesktop.UDisks2.Drive.Ata";
    const IFACE_NVME_CTRL: &str = "org.freedesktop.UDisks2.NVMe.Controller";

    type AtaAttrTuple = (
        u8,
        String,
        u16,
        i32,
        i32,
        i32,
        i64,
        i32,
        HashMap<String, OwnedValue>,
    );

    fn prop_str(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
        let val = props.get(key)?;
        String::try_from(val.clone()).ok()
    }

    fn prop_bytes_to_str(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
        let val = props.get(key)?;
        let bytes = Vec::<u8>::try_from(val.clone()).ok()?;
        let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Some(String::from_utf8_lossy(&bytes[..nul]).into_owned())
    }

    fn prop_bool(props: &HashMap<String, OwnedValue>, key: &str) -> Option<bool> {
        bool::try_from(props.get(key)?.clone()).ok()
    }

    fn prop_i32(props: &HashMap<String, OwnedValue>, key: &str) -> Option<i32> {
        i32::try_from(props.get(key)?.clone()).ok()
    }

    fn prop_i64(props: &HashMap<String, OwnedValue>, key: &str) -> Option<i64> {
        i64::try_from(props.get(key)?.clone()).ok()
    }

    fn prop_u8(props: &HashMap<String, OwnedValue>, key: &str) -> Option<u8> {
        u8::try_from(props.get(key)?.clone()).ok()
    }

    fn prop_u16(props: &HashMap<String, OwnedValue>, key: &str) -> Option<u16> {
        u16::try_from(props.get(key)?.clone()).ok()
    }

    fn prop_u64(props: &HashMap<String, OwnedValue>, key: &str) -> Option<u64> {
        u64::try_from(props.get(key)?.clone()).ok()
    }

    fn prop_f64(props: &HashMap<String, OwnedValue>, key: &str) -> Option<f64> {
        f64::try_from(props.get(key)?.clone()).ok()
    }

    fn prop_vec_str(props: &HashMap<String, OwnedValue>, key: &str) -> Vec<String> {
        props
            .get(key)
            .and_then(|v| Vec::<String>::try_from(v.clone()).ok())
            .unwrap_or_default()
    }

    fn prop_obj_path(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
        let val = props.get(key)?;
        OwnedObjectPath::try_from(val.clone())
            .ok()
            .map(|p| p.as_str().to_string())
    }

    async fn fetch_ata_attributes(
        conn: &zbus::Connection,
        drive_path: &str,
    ) -> Vec<AtaSmartAttribute> {
        let Ok(proxy) = zbus::Proxy::new(conn, UDISKS2_DEST, drive_path, IFACE_DRIVE_ATA).await
        else {
            return Vec::new();
        };
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            proxy.call::<_, _, Vec<AtaAttrTuple>>("SmartGetAttributes", &(opts,)),
        )
        .await;
        match res {
            Ok(Ok(rows)) => rows
                .into_iter()
                .map(
                    |(id, name, flags, value, worst, threshold, pretty, unit, _)| {
                        ata_attr_from_tuple(id, name, flags, value, worst, threshold, pretty, unit)
                    },
                )
                .collect(),
            _ => Vec::new(),
        }
    }

    async fn fetch_nvme_attributes(
        conn: &zbus::Connection,
        drive_path: &str,
    ) -> HashMap<String, OwnedValue> {
        let Ok(proxy) = zbus::Proxy::new(conn, UDISKS2_DEST, drive_path, IFACE_NVME_CTRL).await
        else {
            return HashMap::new();
        };
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            proxy.call::<_, _, HashMap<String, OwnedValue>>("SmartGetAttributes", &(opts,)),
        )
        .await;
        match res {
            Ok(Ok(map)) => map,
            _ => HashMap::new(),
        }
    }

    /// Queries `org.freedesktop.UDisks2` over the Linux system D-Bus with a strict 5-second
    /// budget. Never calls `SmartUpdate` or wakes sleeping drives.
    pub async fn query_udisks2_snapshot() -> Result<Udisks2Snapshot, String> {
        let fut = async {
            let conn = zbus::Connection::system()
                .await
                .map_err(|e| format!("System D-Bus unavailable ({e})"))?;
            let om = zbus::fdo::ObjectManagerProxy::builder(&conn)
                .destination(UDISKS2_DEST)
                .map_err(|e| format!("UDisks2 D-Bus destination error ({e})"))?
                .path(UDISKS2_ROOT)
                .map_err(|e| format!("UDisks2 D-Bus path error ({e})"))?
                .build()
                .await
                .map_err(|e| format!("UDisks2 service unavailable ({e})"))?;
            let objects = om
                .get_managed_objects()
                .await
                .map_err(|e| format!("UDisks2 not running or unreachable ({e})"))?;

            // Map drive object path -> whole-disk kernel block names (`"sda"`, `"nvme0n1"`).
            let mut block_to_drive: HashMap<String, String> = HashMap::new();
            let mut drive_to_first_block: HashMap<String, String> = HashMap::new();
            for ifaces in objects.values() {
                let Some(block_props) = ifaces
                    .iter()
                    .find(|(k, _)| k.as_str() == IFACE_BLOCK)
                    .map(|(_, v)| v)
                else {
                    continue;
                };
                // Skip partition objects; we key drives by their whole-disk block device name.
                if ifaces
                    .keys()
                    .any(|k| k.as_str() == "org.freedesktop.UDisks2.Partition")
                {
                    continue;
                }
                let Some(drive_path) = prop_obj_path(block_props, "Drive") else {
                    continue;
                };
                if drive_path == "/" || drive_path.is_empty() {
                    continue;
                }
                let dev_str = prop_bytes_to_str(block_props, "PreferredDevice")
                    .or_else(|| prop_bytes_to_str(block_props, "Device"))
                    .unwrap_or_default();
                if let Some(dev_name) = normalize_dev_basename(&dev_str) {
                    drive_to_first_block
                        .entry(drive_path.clone())
                        .or_insert_with(|| dev_name.clone());
                    block_to_drive.insert(dev_name, drive_path);
                }
            }

            // Build `Udisks2DriveInfo` for each drive object referenced by a whole block device.
            let mut drives_by_path: HashMap<String, Udisks2DriveInfo> = HashMap::new();
            for (obj_path, ifaces) in &objects {
                let path_str = obj_path.as_str();
                if !drive_to_first_block.contains_key(path_str) {
                    continue;
                }
                let Some(drv_props) = ifaces
                    .iter()
                    .find(|(k, _)| k.as_str() == IFACE_DRIVE)
                    .map(|(_, v)| v)
                else {
                    continue;
                };
                let fallback_dev = drive_to_first_block
                    .get(path_str)
                    .map(String::as_str)
                    .unwrap_or("disk");
                let raw_model = prop_str(drv_props, "Model").unwrap_or_default();
                let raw_drive_id = prop_str(drv_props, "Id").unwrap_or_default();
                let raw_wwn = prop_str(drv_props, "WWN").unwrap_or_default();
                let raw_serial = prop_str(drv_props, "Serial").unwrap_or_default();
                let rotation = prop_i32(drv_props, "RotationRate");
                let is_ssd = match rotation {
                    Some(0) => Some(true),
                    Some(r) if r > 0 => Some(false),
                    _ => None,
                };
                let disk_id = derive_udisks2_disk_id(
                    &raw_drive_id,
                    &raw_wwn,
                    &raw_serial,
                    &raw_model,
                    fallback_dev,
                );
                let display_name = sanitize_disk_display_name(&raw_model, fallback_dev);

                let ata_props = ifaces
                    .iter()
                    .find(|(k, _)| k.as_str() == IFACE_DRIVE_ATA)
                    .map(|(_, v)| v);
                let nvme_props = ifaces
                    .iter()
                    .find(|(k, _)| k.as_str() == IFACE_NVME_CTRL)
                    .map(|(_, v)| v);

                let (bus_kind, effective_is_ssd, smart) = if let Some(nvme) = nvme_props {
                    let updated = prop_u64(nvme, "SmartUpdated").filter(|&u| u > 0);
                    let attrs = if updated.is_some() {
                        fetch_nvme_attributes(&conn, path_str).await
                    } else {
                        HashMap::new()
                    };
                    let snap = NvmeSmartSnapshot {
                        smart_updated_unix: updated,
                        critical_warnings: prop_vec_str(nvme, "SmartCriticalWarning"),
                        avail_spare_pct: prop_u8(&attrs, "avail_spare"),
                        spare_thresh_pct: prop_u8(&attrs, "spare_thresh"),
                        percent_used: prop_u8(&attrs, "percent_used"),
                        media_errors: prop_u64(&attrs, "media_errors"),
                        num_err_log_entries: prop_u64(&attrs, "num_err_log_entries"),
                        power_on_hours: prop_u64(nvme, "SmartPowerOnHours").filter(|&h| h > 0),
                        temperature_kelvin: prop_u16(nvme, "SmartTemperature").filter(|&t| t > 0),
                        selftest_status: prop_str(nvme, "SmartSelftestStatus")
                            .filter(|s| !s.is_empty()),
                    };
                    (DiskBusKind::Nvme, Some(true), DiskSmartProbe::Nvme(snap))
                } else if let Some(ata) = ata_props {
                    let supported = prop_bool(ata, "SmartSupported").unwrap_or(false);
                    let enabled = prop_bool(ata, "SmartEnabled").unwrap_or(false);
                    let updated = prop_u64(ata, "SmartUpdated").filter(|&u| u > 0);
                    let attributes = if supported && updated.is_some() {
                        fetch_ata_attributes(&conn, path_str).await
                    } else {
                        Vec::new()
                    };
                    let snap = AtaSmartSnapshot {
                        smart_supported: supported,
                        smart_enabled: enabled,
                        smart_updated_unix: updated,
                        smart_failing: prop_bool(ata, "SmartFailing").unwrap_or(false),
                        num_attributes_failing: prop_i32(ata, "SmartNumAttributesFailing")
                            .unwrap_or(0),
                        num_attributes_failed_in_past: prop_i32(
                            ata,
                            "SmartNumAttributesFailedInThePast",
                        )
                        .unwrap_or(0),
                        num_bad_sectors: prop_i64(ata, "SmartNumBadSectors").unwrap_or(-1),
                        power_on_seconds: prop_u64(ata, "SmartPowerOnSeconds").filter(|&s| s > 0),
                        temperature_kelvin: prop_f64(ata, "SmartTemperature").filter(|&t| t > 0.0),
                        selftest_status: prop_str(ata, "SmartSelftestStatus")
                            .filter(|s| !s.is_empty()),
                        attributes,
                    };
                    (DiskBusKind::Ata, is_ssd, DiskSmartProbe::Ata(snap))
                } else {
                    (
                        DiskBusKind::Unknown,
                        is_ssd,
                        DiskSmartProbe::Unavailable {
                            reason: "SMART telemetry is not exposed by UDisks2 for this drive"
                                .to_string(),
                        },
                    )
                };

                drives_by_path.insert(
                    path_str.to_string(),
                    Udisks2DriveInfo {
                        disk_id,
                        display_name,
                        bus_kind,
                        is_ssd: effective_is_ssd,
                        smart,
                    },
                );
            }

            let mut by_block_dev = HashMap::new();
            for (dev_name, drive_path) in block_to_drive {
                if let Some(info) = drives_by_path.get(&drive_path) {
                    by_block_dev.insert(dev_name, info.clone());
                }
            }
            Ok(Udisks2Snapshot { by_block_dev })
        };

        tokio::time::timeout(Duration::from_secs(5), fut)
            .await
            .map_err(|_| "UDisks2 query timed out".to_string())?
    }
}
