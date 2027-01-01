//! Cross-platform local disk health monitoring, evaluation, and privacy-safe identity helpers.
//!
//! Monitors every physical local disk backing a configured sync root, the hydration cache, or
//! OpenBoxSync's state directory. Strictly observational: never wakes sleeping disks, never
//! starts SMART self-tests, never changes sync state, and never stores or emits raw disk serial
//! numbers in logs, emails, IPC, UI, or diagnostic bundles.

pub mod evaluate;
pub mod explain;
pub mod linux_sysfs;
pub mod windows_probe;

pub use explain::{
    explain_disk_health, format_disk_alert_details_plain, format_roles_for_humans,
    DiskHealthGuidance,
};

#[cfg(test)]
mod tests;

use ring::digest as ring_digest;
use serde::{Deserialize, Serialize};

/// Maximum daily history rows retained per disk in SQLite `disk_health_daily`.
pub const DISK_HEALTH_DAILY_RETENTION_DAYS: usize = 90;

/// Rolling window (days) used to detect bad-sector, media-error, and cable-error growth without
/// flapping between consecutive 15-minute polls.
pub const DISK_GROWTH_WINDOW_DAYS: i64 = 30;

/// Rolling window (days) used for weekly backup report bad-sector change deltas.
pub const DISK_WEEKLY_DELTA_DAYS: i64 = 7;

/// Minimum baseline days required in the same I/O load bucket before evaluating lasting slowness.
pub const DISK_SLOWNESS_MIN_BASELINE_DAYS: usize = 7;

/// Minimum recent active days required in the same I/O load bucket before declaring lasting
/// slowness ("over days", never a single busy afternoon).
pub const DISK_SLOWNESS_RECENT_DAYS: usize = 3;

/// Maximum age (days) of the latest active day in a load bucket before old slowness samples are
/// considered stale and cleared.
pub const DISK_SLOWNESS_MAX_STALE_DAYS: i64 = 7;

/// Maximum calendar span (days before `today`) within which all `DISK_SLOWNESS_RECENT_DAYS` slow
/// active days must occur so isolated busy days spread across months never trigger slowness.
pub const DISK_SLOWNESS_RECENT_SPAN_DAYS: i64 = 14;

/// Minimum reads in a single daily bucket before that day contributes to slowness analysis.
pub const DISK_SLOWNESS_MIN_READS_PER_DAY: u64 = 500;

/// Minimum reads in a single probe interval before recording an interval latency sample.
pub const DISK_SLOWNESS_MIN_READS_PER_INTERVAL: u64 = 200;

/// Relative slowdown ratio required to classify a day as severely slower than the disk's own
/// historical median at similar load (`>= 3.0x`).
pub const DISK_SLOWNESS_MULTIPLIER: f64 = 3.0;

/// Minimum absolute slowdown above baseline (ms) so fast NVMe drives (`0.1 ms -> 0.4 ms`) never
/// false-alarm.
pub const DISK_SLOWNESS_MIN_EXTRA_MS: f64 = 25.0;

/// Number of bad or waiting sectors on first check (without prior history) that immediately
/// classifies a disk as `Failing` even if its own SMART verdict still says healthy.
pub const DISK_BAD_SECTORS_CRITICAL_THRESHOLD: u64 = 50;

/// Number of pending (waiting) or uncorrectable sectors on first check that immediately
/// classifies a disk as `Failing`.
pub const DISK_PENDING_OR_UNCORRECTABLE_CRITICAL_THRESHOLD: u64 = 10;

/// Maximum small isolated pending-sector spike (`1..=4`) that waits for sustained confirmation
/// across `DISK_TRANSIENT_PENDING_CONFIRM_MIN_SECS` (or active further growth on a fresh SMART
/// reading) before escalating to `Failing`, filtering out well-known SSD firmware flickers
/// (such as Crucial MX500 `Current_Pending_Sector` toggling `0 -> 1 -> 0` for 15-60 minutes)
/// without delaying real multi-sector, actively growing, or reallocated-sector failures.
pub const DISK_TRANSIENT_PENDING_MAX_SPIKE: u64 = 4;

/// Minimum continuous elapsed persistence (`2` hours) required alongside a fresher SMART reading
/// before a flat small isolated pending-sector spike (`1..=4`, zero reallocated/offline/I/O
/// faults) escalates to `Failing`. Active growth (`pending` rising further on a fresh SMART
/// reading) escalates immediately without waiting for this window.
pub const DISK_TRANSIENT_PENDING_CONFIRM_MIN_SECS: i64 = 2 * 3600;

/// Number of NVMe media/integrity errors on first check that immediately classifies a disk as
/// `Failing`.
pub const DISK_NVME_MEDIA_ERRORS_CRITICAL_THRESHOLD: u64 = 10;

/// Number of distinct local files returning OS disk read faults (`skipped_paths` `disk_fault`)
/// that classifies a local disk as `Failing`.
pub const DISK_READ_FAULT_FILES_CRITICAL_THRESHOLD: u64 = 3;

/// SSD rated endurance percentage used (`>= 90%`) that classifies an SSD as `Watch`.
pub const DISK_SSD_WEAR_WATCH_PERCENT: u8 = 90;

/// Four-state disk health classification.
///
/// `Unavailable` ("Cannot be checked") is never treated as `Healthy` and never closes an existing
/// open alert for that disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskHealthState {
    Healthy,
    Unavailable,
    Watch,
    Failing,
}

impl DiskHealthState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Watch => "watch",
            Self::Failing => "failing",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "healthy" => Some(Self::Healthy),
            "watch" => Some(Self::Watch),
            "failing" => Some(Self::Failing),
            "unavailable" | "cannot_be_checked" => Some(Self::Unavailable),
            _ => None,
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Watch => "Watch",
            Self::Failing => "Failing",
            Self::Unavailable => "Cannot be checked",
        }
    }

    pub fn is_trouble(self) -> bool {
        matches!(self, Self::Watch | Self::Failing)
    }
}

/// Physical transport / telemetry protocol of a monitored local disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskBusKind {
    Ata,
    Nvme,
    Scsi,
    #[default]
    Unknown,
}

impl DiskBusKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ata => "ata",
            Self::Nvme => "nvme",
            Self::Scsi => "scsi",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ata" | "sata" => Self::Ata,
            "nvme" => Self::Nvme,
            "scsi" | "sas" | "usb" => Self::Scsi,
            _ => Self::Unknown,
        }
    }
}

/// Discrete load bucket used so disk latency is compared only against the same disk's past at
/// similar I/O load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskLoadBucket {
    Light,
    Medium,
    Heavy,
}

impl DiskLoadBucket {
    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "light load",
            Self::Medium => "medium load",
            Self::Heavy => "heavy load",
        }
    }
}

/// Structured machine-readable reason tag explaining why a disk is in `Failing`, `Watch`, or
/// `Unavailable`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DiskHealthReason {
    pub code: String,
    pub severity: DiskHealthState,
    pub message: String,
}

/// Single UDisks2-style ATA SMART attribute entry (parsed without serial numbers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtaSmartAttribute {
    pub id: u8,
    pub name: String,
    pub flags: u16,
    pub value: i32,
    pub worst: i32,
    pub threshold: i32,
    pub pretty: i64,
    /// UDisks2 pretty unit: `1` = dimensionless, `2` = ms, `3` = sectors, `4` = mK.
    pub pretty_unit: i32,
}

/// Raw SMART snapshot collected for one ATA/SATA drive (from UDisks2 or Windows IOCTL).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AtaSmartSnapshot {
    pub smart_supported: bool,
    pub smart_enabled: bool,
    pub smart_updated_unix: Option<u64>,
    pub smart_failing: bool,
    pub num_attributes_failing: i32,
    pub num_attributes_failed_in_past: i32,
    pub num_bad_sectors: i64,
    pub power_on_seconds: Option<u64>,
    /// Temperature in Kelvin as reported by UDisks2 (`0.0` or `None` when unavailable).
    pub temperature_kelvin: Option<f64>,
    pub selftest_status: Option<String>,
    pub attributes: Vec<AtaSmartAttribute>,
}

/// Raw SMART/Health Information Log snapshot collected for one NVMe drive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeSmartSnapshot {
    pub smart_updated_unix: Option<u64>,
    /// UDisks2 NVMe critical warning tokens (`"spare"`, `"temperature"`, `"reliability"`,
    /// `"read_only"`, `"volatile_memory"`).
    pub critical_warnings: Vec<String>,
    pub avail_spare_pct: Option<u8>,
    pub spare_thresh_pct: Option<u8>,
    pub percent_used: Option<u8>,
    pub media_errors: Option<u64>,
    /// Ignored for health verdicts (healthy NVMe drives often log benign command errors).
    pub num_err_log_entries: Option<u64>,
    pub power_on_hours: Option<u64>,
    /// Temperature in Kelvin (`0` or `None` when unavailable).
    pub temperature_kelvin: Option<u16>,
    pub selftest_status: Option<String>,
}

/// Normalized SMART telemetry source for one physical disk probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DiskSmartProbe {
    Ata(AtaSmartSnapshot),
    Nvme(NvmeSmartSnapshot),
    /// Minimal OS verdict (e.g., Windows `IOCTL_STORAGE_PREDICT_FAILURE` + temperature when full
    /// ATA/NVMe attribute tables are unavailable).
    GenericPredict {
        predict_failure: bool,
        temperature_c: Option<i16>,
    },
    /// SMART could not be read (e.g. `udisks2` missing, USB bridge without SMART, or insufficient
    /// privileges on Windows).
    Unavailable {
        reason: String,
    },
}

/// Point-in-time cumulative block-device I/O counters (`/sys/block/<dev>/stat` or Windows
/// `IOCTL_DISK_PERFORMANCE`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskIoStatCounter {
    pub reads_completed: u64,
    pub read_time_ms: u64,
    pub writes_completed: u64,
    pub write_time_ms: u64,
    pub io_time_ms: u64,
}

/// Incremental I/O latency observation computed across one probe interval (`dt_secs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskIoIntervalDelta {
    pub bucket: DiskLoadBucket,
    pub reads: u64,
    pub read_time_ms: u64,
}

/// Complete single-probe input for one physical local disk before evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskProbeInput {
    /// Privacy-safe non-reversible hashed disk ID (`disk-<16hex>`). Never contains raw serials.
    pub disk_id: String,
    /// Human-readable disk label (model name only, never serial number).
    pub display_name: String,
    pub bus_kind: DiskBusKind,
    /// `Some(true)` for SSD/NVMe, `Some(false)` for spinning HDD, `None` if unknown.
    pub is_ssd: Option<bool>,
    /// Human-readable OpenBoxSync roles backed by this disk (e.g. `"Synced: Docs"`, `"Cache"`, `"Records"`).
    pub roles: Vec<String>,
    /// Local mount points backed by this disk (used strictly locally for replacement detection).
    pub mount_points: Vec<String>,
    pub smart: DiskSmartProbe,
    /// Sum of `/sys/fs/ext4/<dev>/errors_count` across mounted filesystems on this disk.
    pub fs_errors: u64,
    /// Distinct local files hitting OS disk faults (`skipped_paths` `disk_fault`) on roots backed
    /// by this local disk.
    pub read_fault_files: u64,
    /// Optional latency delta observed over the interval since the previous probe.
    pub io_delta: Option<DiskIoIntervalDelta>,
}

/// Monotonic peak counters held while a disk alert is open so `Acknowledge` ("until changed")
/// stays quiet across harmless temperature/uptime ticks and wakes immediately on any worse reading.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskAlertWatermark {
    pub severity: Option<DiskHealthState>,
    pub smart_failing: bool,
    pub bad_sectors_max: u64,
    #[serde(default)]
    pub reported_uncorrectable_max: u64,
    pub media_errors_max: u64,
    pub fs_errors_max: u64,
    pub udma_crc_grew_max: u64,
    pub spare_exhausted: bool,
    /// Quantized SSD wear band (`0`, `90`, `95`, `100`) so 91% -> 92% does not nag daily.
    pub wear_band: u8,
    pub read_fault_files_max: u64,
    pub slowness_active: bool,
    #[serde(default)]
    pub critical_warnings_seen: Vec<String>,
    pub reason_codes: Vec<String>,
    /// Pending-sector reading seen on one unconfirmed poll (guards against single-poll SSD
    /// firmware flickers like `0 -> 1 -> 0`). Deliberately excluded from watermark fingerprints so
    /// unconfirmed flickers never wake alerts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed_pending_sectors: Option<u64>,
    /// SMART update timestamp (or probe timestamp) recorded when `unconfirmed_pending_sectors` was
    /// first seen, ensuring rapid re-checks against the same cached SMART snapshot cannot falsely
    /// confirm a flicker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed_pending_smart_ts: Option<String>,
    /// Probe UTC timestamp recorded when `unconfirmed_pending_sectors` was first seen, so the
    /// confirmation window measures continuous elapsed persistence across intermediate polls.
    /// Excluded from watermark fingerprints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed_pending_first_seen_at: Option<String>,
}

/// Capped daily history record stored in SQLite `disk_health_daily` (max 90 days/disk).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDailyHistoryRow {
    pub disk_id: String,
    /// UTC calendar date `YYYY-MM-DD`.
    pub day_utc: String,
    pub bad_sectors_min: Option<u64>,
    pub bad_sectors_max: Option<u64>,
    pub media_errors_min: Option<u64>,
    pub media_errors_max: Option<u64>,
    pub udma_crc_min: Option<u64>,
    pub udma_crc_max: Option<u64>,
    pub fs_errors_min: u64,
    pub fs_errors_max: u64,
    pub wear_used_pct_max: Option<u8>,
    pub temp_c_max: Option<i16>,
    pub read_fault_files_max: u64,
    pub light_reads: u64,
    pub light_read_ms: u64,
    pub medium_reads: u64,
    pub medium_read_ms: u64,
    pub heavy_reads: u64,
    pub heavy_read_ms: u64,
}

impl DiskDailyHistoryRow {
    pub fn bucket_stats(&self, bucket: DiskLoadBucket) -> (u64, u64) {
        match bucket {
            DiskLoadBucket::Light => (self.light_reads, self.light_read_ms),
            DiskLoadBucket::Medium => (self.medium_reads, self.medium_read_ms),
            DiskLoadBucket::Heavy => (self.heavy_reads, self.heavy_read_ms),
        }
    }

    pub fn add_io_delta(&mut self, delta: DiskIoIntervalDelta) {
        match delta.bucket {
            DiskLoadBucket::Light => {
                self.light_reads = self.light_reads.saturating_add(delta.reads);
                self.light_read_ms = self.light_read_ms.saturating_add(delta.read_time_ms);
            }
            DiskLoadBucket::Medium => {
                self.medium_reads = self.medium_reads.saturating_add(delta.reads);
                self.medium_read_ms = self.medium_read_ms.saturating_add(delta.read_time_ms);
            }
            DiskLoadBucket::Heavy => {
                self.heavy_reads = self.heavy_reads.saturating_add(delta.reads);
                self.heavy_read_ms = self.heavy_read_ms.saturating_add(delta.read_time_ms);
            }
        }
    }
}

/// Persisted current evaluation state for one physical disk in SQLite `disk_health_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthRecord {
    pub disk_id: String,
    pub display_name: String,
    pub bus_kind: DiskBusKind,
    pub is_ssd: Option<bool>,
    pub roles: Vec<String>,
    pub mount_points: Vec<String>,
    pub state: DiskHealthState,
    pub smart_available: bool,
    pub smart_failing: bool,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub offline_uncorrectable: Option<u64>,
    pub reported_uncorrectable: Option<u64>,
    pub media_errors: Option<u64>,
    pub bad_sectors_total: Option<u64>,
    pub bad_sectors_baseline: Option<u64>,
    pub udma_crc_errors: Option<u64>,
    pub udma_crc_baseline: Option<u64>,
    pub wear_used_pct: Option<u8>,
    pub avail_spare_pct: Option<u8>,
    pub spare_thresh_pct: Option<u8>,
    pub fs_errors: u64,
    pub fs_errors_baseline: u64,
    pub read_fault_files: u64,
    pub temperature_c: Option<i16>,
    pub power_on_hours: Option<u64>,
    pub slowness_active: bool,
    pub slowness_detail: Option<String>,
    pub reasons: Vec<DiskHealthReason>,
    pub summary: String,
    pub watermark: DiskAlertWatermark,
    pub first_seen_at: String,
    pub last_checked_at: String,
    pub last_smart_updated_at: Option<String>,
    pub active: bool,
}

/// Public/IPC DTO describing one monitored disk (strictly serial-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthEntryDto {
    pub disk_id: String,
    pub display_name: String,
    pub bus_kind: DiskBusKind,
    pub is_ssd: Option<bool>,
    pub roles: Vec<String>,
    pub state: DiskHealthState,
    pub state_label: String,
    pub smart_available: bool,
    pub bad_sectors: Option<u64>,
    pub bad_sectors_delta: Option<i64>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub offline_uncorrectable: Option<u64>,
    pub media_errors: Option<u64>,
    pub udma_crc_errors: Option<u64>,
    pub wear_used_pct: Option<u8>,
    pub avail_spare_pct: Option<u8>,
    pub spare_thresh_pct: Option<u8>,
    pub fs_errors: u64,
    pub read_fault_files: u64,
    pub temperature_c: Option<i16>,
    pub power_on_hours: Option<u64>,
    pub slowness_active: bool,
    pub slowness_detail: Option<String>,
    pub reasons: Vec<DiskHealthReason>,
    pub summary: String,
    pub incident_key: String,
    pub acknowledged: bool,
    pub snoozed: bool,
    pub last_checked_at: String,
}

/// Complete disk health snapshot returned over IPC (`GetDiskHealth`) and used in UI/CLI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthSnapshotDto {
    pub disks: Vec<DiskHealthEntryDto>,
    pub failing_count: usize,
    pub watch_count: usize,
    pub unavailable_count: usize,
    pub healthy_count: usize,
    pub unacknowledged_trouble_count: usize,
    pub last_checked_at: Option<String>,
}

/// Compact summary embedded in `DaemonStatus` and path-free `SystemBackupPublicStatus`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthSummaryDto {
    pub monitored_count: usize,
    pub healthy_count: usize,
    pub watch_count: usize,
    pub failing_count: usize,
    pub unavailable_count: usize,
    pub unacknowledged_trouble_count: usize,
    pub worst_state: Option<DiskHealthState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<DiskHealthEntryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<String>,
}

impl DiskHealthSummaryDto {
    /// Converts a full [`DiskHealthSnapshotDto`] into a compact [`DiskHealthSummaryDto`],
    /// returning `None` when no local disks are monitored.
    pub fn from_snapshot(snap: &DiskHealthSnapshotDto) -> Option<Self> {
        if snap.disks.is_empty() {
            return None;
        }
        let worst_state = if snap.failing_count > 0 {
            Some(DiskHealthState::Failing)
        } else if snap.watch_count > 0 {
            Some(DiskHealthState::Watch)
        } else if snap.unavailable_count > 0 {
            Some(DiskHealthState::Unavailable)
        } else {
            Some(DiskHealthState::Healthy)
        };
        Some(Self {
            monitored_count: snap.disks.len(),
            healthy_count: snap.healthy_count,
            watch_count: snap.watch_count,
            failing_count: snap.failing_count,
            unavailable_count: snap.unavailable_count,
            unacknowledged_trouble_count: snap.unacknowledged_trouble_count,
            worst_state,
            disks: snap.disks.clone(),
            last_checked_at: snap.last_checked_at.clone(),
        })
    }

    /// Returns a path-free copy suitable for world-readable `public-status.json` (`0644`),
    /// stripping nested submount relative directory paths from disk `roles`.
    pub fn sanitized_for_public_status(&self) -> Self {
        let mut out = self.clone();
        for disk in &mut out.disks {
            let mut deduped = Vec::with_capacity(disk.roles.len());
            for role in &disk.roles {
                let clean = sanitize_role_for_public_status(role);
                if !deduped.contains(&clean) {
                    deduped.push(clean);
                }
            }
            disk.roles = deduped;
        }
        out
    }
}

/// Strips nested submount relative paths from a disk role string (`"Synced: Backup (a/b)"` ->
/// `"Synced: Backup (submount)"`) so `public-status.json` remains strictly path-free.
pub fn sanitize_role_for_public_status(role: &str) -> String {
    if let Some(rest) = role.strip_prefix("Synced: ") {
        if let Some((root_part, sub_part)) = rest.rsplit_once(" (") {
            if sub_part.ends_with(')') && !root_part.is_empty() {
                return format!("Synced: {root_part} (submount)");
            }
        }
    }
    role.to_string()
}

/// Computes a privacy-safe, non-reversible 64-bit hex disk identifier (`disk-<16hex>`) from raw
/// hardware identity tokens (serial/WWN/UDisks2 drive ID/Windows disk serial). Raw serial numbers
/// must never be stored in SQLite, logs, emails, IPC, UI, or diagnostics.
pub fn hash_disk_id(raw_hardware_identity: &str) -> String {
    let mut hasher = ring_digest::Context::new(&ring_digest::SHA256);
    hasher.update(b"openboxsync-disk-id-v1:");
    hasher.update(raw_hardware_identity.trim().as_bytes());
    let digest = hasher.finish();
    format!("disk-{}", hex::encode(&digest.as_ref()[..8]))
}

/// Sanitizes a drive model string for display, removing control characters, collapsing whitespace,
/// and stripping obvious trailing serial-like tokens if accidentally appended.
pub fn sanitize_disk_display_name(raw_model: &str, fallback_label: &str) -> String {
    let cleaned: String = raw_model
        .chars()
        .map(|c| {
            if c.is_control() || c == '\r' || c == '\n' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let base = if collapsed.is_empty() {
        fallback_label.trim().to_string()
    } else {
        collapsed
    };
    if base.is_empty() {
        "Local disk".to_string()
    } else {
        crate::truncate_utf8(&base, 64)
    }
}

/// Formats power-on hours compactly (`55,804 h (6.4 yr)`, `240 h (10 d)`, `12 h`).
pub fn format_power_on_hours(hours: Option<u64>) -> String {
    let Some(h) = hours else {
        return "-".to_string();
    };
    let h_commas = format_u64_commas(h);
    if h >= 24 * 365 {
        let years = h as f64 / (24.0 * 365.25);
        format!("{h_commas} h ({years:.1} yr)")
    } else if h >= 48 {
        let days = h / 24;
        format!("{h_commas} h ({days} d)")
    } else {
        format!("{h_commas} h")
    }
}

/// Formats Celsius temperature (`43 C` or `-`).
pub fn format_temperature_c(temp_c: Option<i16>) -> String {
    match temp_c {
        Some(t) => format!("{t} C"),
        None => "-".to_string(),
    }
}

/// Formats a signed bad-sector change (`+12`, `-2`, `0`, or `-`).
pub fn format_bad_sectors_delta(delta: Option<i64>) -> String {
    match delta {
        Some(d) if d > 0 => format!("+{d}"),
        Some(d) if d < 0 => format!("{d}"),
        Some(_) => "0".to_string(),
        None => "-".to_string(),
    }
}

/// Formats bad-sector counts with thousands separators (`690`, `1,200`, or `-`).
pub fn format_bad_sectors_count(count: Option<u64>) -> String {
    match count {
        Some(n) => format_u64_commas(n),
        None => "-".to_string(),
    }
}

fn format_u64_commas(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}
