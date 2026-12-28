//! Platform-neutral Windows Cloud Files API (`CfApi`) protocol codec and production guardrails.
//!
//! Compiled and unit-tested on all operating systems (Linux, Windows, macOS) so wire encoding,
//! 4 KiB chunk alignment, Microsoft Office / Notepad++ atomic temp-rename version preservation,
//! Defender/Search anti-hydration-storm checks, unclean-reboot placeholder reconciliation, and
//! cooperative `CF_CALLBACK_TYPE_CANCEL_FETCH_DATA` cancellation are verified everywhere.

use super::meta_cache::normalize_rel;
use super::policy::is_windows_background_scanner_process;
use crate::hydration::RemoteFileSpec;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Versioned magic prefix stored inside Windows `CfApi` `FileIdentity` blobs.
pub const CF_IDENTITY_MAGIC: &[u8; 4] = b"OBS1";

/// Maximum `FileIdentity` blob length accepted by Windows `cldflt.sys` (`CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH`).
pub const CF_MAX_FILE_IDENTITY_BYTES: usize = 4096;

/// Windows `CfExecute(CF_OPERATION_TYPE_TRANSFER_DATA)` requires 4 KiB alignment on offsets and lengths
/// unless the transfer reaches exact EOF.
pub const CF_TRANSFER_ALIGNMENT_BYTES: u64 = 4096;

/// Seconds between Windows FILETIME epoch (`1601-01-01T00:00:00Z`) and Unix epoch (`1970-01-01T00:00:00Z`).
const WINDOWS_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;
const HNS_PER_SEC: i64 = 10_000_000;
const NS_PER_HNS: i64 = 100;

/// Default TTL for tracking Office / Notepad++ atomic temp-rename save swaps before expiring stale entries.
pub const DEFAULT_ATOMIC_SAVE_TTL: Duration = Duration::from_secs(30);

/// Compact item kind encoded inside [`CfFileIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CfItemKind {
    #[serde(rename = "f")]
    File,
    #[serde(rename = "d")]
    Folder,
}

/// Self-describing cloud identity stored in each Windows `CfApi` placeholder's `FileIdentity` blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfFileIdentity {
    #[serde(rename = "r")]
    pub sync_root_id: i64,
    #[serde(rename = "id")]
    pub box_id: String,
    #[serde(rename = "p")]
    pub parent_box_id: String,
    #[serde(rename = "k")]
    pub kind: CfItemKind,
    #[serde(rename = "rel")]
    pub rel_path: String,
    #[serde(rename = "sz", default)]
    pub size: u64,
    #[serde(rename = "e", default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(rename = "m", default, skip_serializing_if = "Option::is_none")]
    pub content_modified_at: Option<String>,
}

impl CfFileIdentity {
    #[allow(clippy::too_many_arguments)]
    pub fn file(
        sync_root_id: i64,
        box_file_id: impl Into<String>,
        parent_box_id: impl Into<String>,
        rel_path: impl Into<String>,
        size: u64,
        etag: Option<String>,
        sha1: Option<String>,
        content_modified_at: Option<String>,
    ) -> Self {
        Self {
            sync_root_id,
            box_id: box_file_id.into(),
            parent_box_id: parent_box_id.into(),
            kind: CfItemKind::File,
            rel_path: normalize_rel(&rel_path.into()),
            size,
            etag,
            sha1,
            content_modified_at,
        }
    }

    pub fn folder(
        sync_root_id: i64,
        box_folder_id: impl Into<String>,
        parent_box_id: impl Into<String>,
        rel_path: impl Into<String>,
        etag: Option<String>,
    ) -> Self {
        Self {
            sync_root_id,
            box_id: box_folder_id.into(),
            parent_box_id: parent_box_id.into(),
            kind: CfItemKind::Folder,
            rel_path: normalize_rel(&rel_path.into()),
            size: 0,
            etag,
            sha1: None,
            content_modified_at: None,
        }
    }

    pub fn to_remote_file_spec(&self) -> Option<RemoteFileSpec> {
        if self.kind != CfItemKind::File {
            return None;
        }
        Some(RemoteFileSpec {
            sync_root_id: self.sync_root_id,
            box_file_id: self.box_id.clone(),
            parent_box_id: self.parent_box_id.clone(),
            rel_path: self.rel_path.clone(),
            size: self.size,
            sha1: self.sha1.clone(),
            etag: self.etag.clone(),
            content_modified_at: self.content_modified_at.clone(),
        })
    }

    /// Encodes this identity into `b"OBS1" || json`, guaranteeing the result never exceeds
    /// [`CF_MAX_FILE_IDENTITY_BYTES`] (`4096` bytes) even for deeply nested long paths.
    pub fn encode(&self) -> Vec<u8> {
        let try_pack = |ident: &Self| -> Option<Vec<u8>> {
            let json = serde_json::to_vec(ident).ok()?;
            if CF_IDENTITY_MAGIC.len() + json.len() <= CF_MAX_FILE_IDENTITY_BYTES {
                let mut buf = Vec::with_capacity(CF_IDENTITY_MAGIC.len() + json.len());
                buf.extend_from_slice(CF_IDENTITY_MAGIC);
                buf.extend_from_slice(&json);
                Some(buf)
            } else {
                None
            }
        };

        if let Some(buf) = try_pack(self) {
            return buf;
        }

        // Fallback 1: drop non-essential timestamps / checksum if path is near 4 KiB.
        let mut compact = self.clone();
        compact.content_modified_at = None;
        if let Some(buf) = try_pack(&compact) {
            return buf;
        }

        // Fallback 2: omit `rel_path` (callback `NormalizedPath` still gives the live path on Windows)
        // while always preserving canonical `box_id`, `parent_box_id`, `etag`, `sha1`, and `size`.
        compact.rel_path.clear();
        if let Some(buf) = try_pack(&compact) {
            return buf;
        }

        // Fallback 3: minimal canonical identity.
        compact.sha1 = None;
        compact.etag = None;
        try_pack(&compact).unwrap_or_else(|| CF_IDENTITY_MAGIC.to_vec())
    }

    /// Decodes a `CfFileIdentity` produced by [`Self::encode`].
    pub fn decode(raw: &[u8]) -> Option<Self> {
        let payload = raw.strip_prefix(CF_IDENTITY_MAGIC)?;
        let mut parsed: Self = serde_json::from_slice(payload).ok()?;
        if parsed.box_id.is_empty() {
            return None;
        }
        parsed.rel_path = normalize_rel(&parsed.rel_path);
        Some(parsed)
    }
}

/// Converts Unix nanoseconds (`>= 0`) into a signed Windows FILETIME (`100 ns` ticks since `1601-01-01`).
pub fn unix_ns_to_windows_filetime(unix_ns: i64) -> i64 {
    let clamped_ns = unix_ns.max(0);
    let unix_secs = clamped_ns / 1_000_000_000;
    let rem_ns = clamped_ns % 1_000_000_000;
    let total_secs = unix_secs.saturating_add(WINDOWS_TO_UNIX_EPOCH_SECS);
    total_secs
        .saturating_mul(HNS_PER_SEC)
        .saturating_add(rem_ns / NS_PER_HNS)
}

/// Converts a Windows FILETIME (`100 ns` ticks since `1601-01-01`) into Unix nanoseconds (`>= 0`).
pub fn windows_filetime_to_unix_ns(filetime: i64) -> i64 {
    let min_unix_ft = WINDOWS_TO_UNIX_EPOCH_SECS.saturating_mul(HNS_PER_SEC);
    if filetime <= min_unix_ft {
        return 0;
    }
    let unix_hns = filetime - min_unix_ft;
    unix_hns.saturating_mul(NS_PER_HNS)
}

/// Resolves a sync-root-relative POSIX path from a Windows `CfApi` callback's `VolumeDosName`
/// and `NormalizedPath` using Unicode case-insensitive path-component matching (safe for non-ASCII
/// Unicode letters such as German `Ü`/`ü`, Hebrew, Greek, and Turkish `İ` with zero byte-offset
/// slicing).
pub fn rel_path_from_windows_normalized(
    mountpoint_clean: &std::path::Path,
    volume_dos: Option<&str>,
    normalized_path: Option<&str>,
) -> Option<String> {
    let norm = normalized_path.filter(|s| !s.is_empty())?;
    let full_candidate = if let Some(dos) = volume_dos.filter(|s| !s.is_empty()) {
        if norm.starts_with('\\') || norm.starts_with('/') {
            format!("{dos}{norm}")
        } else if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
            norm.to_string()
        } else {
            format!("{dos}\\{norm}")
        }
    } else {
        norm.to_string()
    };

    let mp_str = mountpoint_clean.to_string_lossy();
    fn split_components(raw: &str) -> Vec<&str> {
        let trimmed = raw
            .strip_prefix(r"\\?\")
            .or_else(|| raw.strip_prefix(r"\\.\"))
            .unwrap_or(raw);
        trimmed
            .split(['\\', '/'])
            .filter(|seg| !seg.is_empty())
            .collect()
    }

    let mp_parts = split_components(&mp_str);
    let full_parts = split_components(&full_candidate);
    if mp_parts.is_empty() || full_parts.len() < mp_parts.len() {
        return None;
    }
    for (mp_seg, full_seg) in mp_parts.iter().zip(full_parts.iter()) {
        if mp_seg.to_lowercase() != full_seg.to_lowercase() {
            return None;
        }
    }
    let tail = &full_parts[mp_parts.len()..];
    Some(normalize_rel(&tail.join("/")))
}

/// Computes `4 KiB`-aligned (or exact-EOF-bounded) `(offset, length)` slices for
/// `CfExecute(CF_OPERATION_TYPE_TRANSFER_DATA)`, splitting large requests into `chunk_size` slices.
pub fn plan_cfapi_transfer_slices(
    required_offset: u64,
    required_length: u64,
    file_size: u64,
    chunk_size: u64,
) -> Vec<(u64, u64)> {
    if file_size == 0 || required_offset >= file_size || required_length == 0 {
        return Vec::new();
    }
    let align = CF_TRANSFER_ALIGNMENT_BYTES;
    let eff_chunk = chunk_size.max(align) / align * align;

    let start = (required_offset / align) * align;
    let raw_end = required_offset
        .saturating_add(required_length)
        .min(file_size);
    let aligned_end = if raw_end >= file_size {
        file_size
    } else {
        raw_end.div_ceil(align).saturating_mul(align).min(file_size)
    };

    let mut slices = Vec::new();
    let mut cursor = start;
    while cursor < aligned_end {
        let next = cursor.saturating_add(eff_chunk).min(aligned_end);
        let len = next - cursor;
        if len == 0 {
            break;
        }
        slices.push((cursor, len));
        cursor = next;
    }
    slices
}

/// Returns `true` when `file_name` looks like a transient temporary/lock file created during
/// Microsoft Office, Notepad++, LibreOffice, or VS Code atomic save-and-rename sequences.
pub fn is_windows_atomic_temp_filename(file_name: &str) -> bool {
    let trimmed = file_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("~$")
        || lower.starts_with("~wrl")
        || lower.starts_with(".~lock.")
        || lower.ends_with(".tmp")
        || lower.ends_with(".temp")
        || lower.ends_with(".bak")
        || lower.ends_with(".swp")
        || lower.ends_with(".swx")
        || lower.ends_with(".part")
        || lower.ends_with(".crdownload")
        || lower.ends_with(".wbk")
    {
        return true;
    }
    // Excel / PowerPoint atomic save frequently writes an 8-character uppercase hex temp file
    // with no extension (e.g., `4A3F9B12` or `C0FFEE10.tmp`) immediately before swapping it onto `.xlsx`.
    if trimmed.len() == 8
        && !trimmed.contains('.')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return true;
    }
    false
}

/// Preserved cloud version identity across Microsoft Office / Notepad++ atomic temp-rename saves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreservedCloudIdentity {
    pub box_file_id: String,
    pub parent_box_id: String,
    pub base_etag: Option<String>,
    pub base_sha1: Option<String>,
    pub recorded_at: Instant,
}

/// Tracks recent target-to-temp and temp-to-target renames so Microsoft Office 3-step saves
/// (`write ~WRL0001.tmp` -> `rename report.docx -> ~WRL0002.tmp` -> `rename ~WRL0001.tmp -> report.docx`
/// -> `delete ~WRL0002.tmp`) and Notepad++ 2-step saves (`write notes.txt.tmp` -> `rename notes.txt.tmp -> notes.txt`)
/// preserve `box_file_id`, `base_etag`, and `base_sha1` for an in-place Box version upload.
///
/// Backed by the cross-platform [`super::deferred_delete::DeferredDeleteQueue`].
pub struct AtomicSaveTracker {
    queue: super::deferred_delete::DeferredDeleteQueue,
}

impl Default for AtomicSaveTracker {
    fn default() -> Self {
        Self::new(DEFAULT_ATOMIC_SAVE_TTL)
    }
}

impl AtomicSaveTracker {
    pub fn new(ttl: Duration) -> Self {
        Self {
            queue: super::deferred_delete::DeferredDeleteQueue::for_cfapi(ttl),
        }
    }

    /// Records the cloud identity of `source_rel` when an editor moves or deletes it as part of an
    /// atomic save sequence (e.g., `rename report.docx -> ~WRL0002.tmp` or `delete report.docx`).
    pub fn record_displaced_target(
        &self,
        source_rel: &str,
        box_file_id: impl Into<String>,
        parent_box_id: impl Into<String>,
        base_etag: Option<String>,
        base_sha1: Option<String>,
    ) {
        self.queue.record_displaced_target(
            source_rel,
            box_file_id,
            parent_box_id,
            base_etag,
            base_sha1,
        );
    }

    /// Consumes a preserved cloud identity when a temp file (`source_rel`) is renamed onto `target_rel`.
    pub fn take_preserved_identity_for_swap(
        &self,
        source_rel: &str,
        target_rel: &str,
    ) -> Option<PreservedCloudIdentity> {
        self.queue
            .take_preserved_identity_for_swap(source_rel, target_rel)
    }

    /// Consumes a preserved cloud identity for `target_rel` (used after a delete-then-recreate or
    /// verified temp-to-target swap).
    pub fn take_preserved_identity_for_target(
        &self,
        target_rel: &str,
    ) -> Option<PreservedCloudIdentity> {
        self.queue.take_preserved_identity_for_target(target_rel)
    }

    /// Peeks whether `target_rel` currently has a preserved identity pending atomic replacement.
    pub fn has_pending_swap(&self, target_rel: &str) -> bool {
        self.queue.has_pending(target_rel)
    }
}

/// Platform-neutral pin state mirror of Windows `CF_PIN_STATE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfPlaceholderPinState {
    Unspecified,
    Pinned,
    Unpinned,
    Excluded,
    Inherit,
}

/// Platform-neutral snapshot of an on-disk Windows `CfApi` placeholder read via `CfGetPlaceholderInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderDiskSnapshot {
    pub rel_path: String,
    pub is_dir: bool,
    pub is_placeholder: bool,
    pub in_sync: bool,
    pub pin_state: CfPlaceholderPinState,
    pub on_disk_data_size: u64,
    pub modified_data_size: u64,
    pub identity: Option<CfFileIdentity>,
}

/// Deterministic reconciliation action decided on daemon startup after a crash or unclean reboot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceholderReconcileDecision {
    /// Local edits or unconfirmed modifications exist — NEVER dehydrate; preserve and queue upload!
    PreserveAndQueueDirtyUpload,
    /// Item is pinned in SQLite or Explorer (`CF_PIN_STATE_PINNED`) — keep hydrated and synced.
    EnsurePinnedHydrated,
    /// Clean, unpinned, in-sync hydrated placeholder older than `idle_evict_secs` — safe to dehydrate to `0 B`.
    EligibleForIdleDehydration,
    /// Clean placeholder already in the desired state.
    HealthyInSync,
}

/// Decides how to reconcile a single placeholder on daemon startup (including after unclean reboot / power loss).
///
/// Hard data-safety invariant: whenever `has_dirty_db_row`, `!snap.in_sync`, `snap.modified_data_size > 0`,
/// or `!snap.is_placeholder` (a newly created or Office-swapped regular file), this ALWAYS returns
/// [`PlaceholderReconcileDecision::PreserveAndQueueDirtyUpload`] so unsynced local edits are NEVER
/// dehydrated or dropped.
pub fn reconcile_placeholder_on_startup(
    snap: &PlaceholderDiskSnapshot,
    has_dirty_db_row: bool,
    is_pinned_in_db: bool,
    idle_evict_expired: bool,
) -> PlaceholderReconcileDecision {
    if snap.is_dir {
        if is_pinned_in_db || snap.pin_state == CfPlaceholderPinState::Pinned {
            return PlaceholderReconcileDecision::EnsurePinnedHydrated;
        }
        return PlaceholderReconcileDecision::HealthyInSync;
    }

    if has_dirty_db_row || !snap.is_placeholder || !snap.in_sync || snap.modified_data_size > 0 {
        return PlaceholderReconcileDecision::PreserveAndQueueDirtyUpload;
    }

    if is_pinned_in_db || snap.pin_state == CfPlaceholderPinState::Pinned {
        return PlaceholderReconcileDecision::EnsurePinnedHydrated;
    }

    if snap.on_disk_data_size > 0 && idle_evict_expired {
        return PlaceholderReconcileDecision::EligibleForIdleDehydration;
    }

    PlaceholderReconcileDecision::HealthyInSync
}

/// Evaluates whether a `CF_CALLBACK_TYPE_FETCH_DATA` request should be rejected to prevent
/// Windows Defender (`MsMpEng.exe`) or Windows Search (`SearchProtocolHost.exe`, `SearchIndexer.exe`,
/// `SearchFilterHost.exe`, `dllhost.exe`) background hydration storms on large unpinned files.
///
/// Returns `Some(image_path)` to reject the hydration, or `None` to allow it.
pub fn should_reject_cfapi_fetch_for_caller(
    caller_image_path: Option<&str>,
    is_explicit_hydration: bool,
    is_pinned: bool,
    file_size: u64,
    thumbnailer_guard_bytes: u64,
) -> Option<String> {
    if is_explicit_hydration || is_pinned || thumbnailer_guard_bytes == 0 {
        return None;
    }
    if file_size <= thumbnailer_guard_bytes {
        return None;
    }
    let image = caller_image_path?.trim();
    if image.is_empty() {
        return None;
    }
    if is_windows_background_scanner_process(image) {
        Some(image.to_string())
    } else {
        None
    }
}

type ActiveFetchMap = HashMap<(i64, i64), (String, watch::Sender<bool>)>;

/// Cooperative cancellation registry bridging Windows `CF_CALLBACK_TYPE_CANCEL_FETCH_DATA`
/// `(connection_key, transfer_key)` and daemon-initiated `cancel_hydration(box_file_id)` directly
/// onto active `tokio::sync::watch::Sender<bool>` HTTP `Range` stream cancellation signals.
#[derive(Default)]
pub struct ActiveCfFetchRegistry {
    by_transfer: Mutex<ActiveFetchMap>,
}

impl ActiveCfFetchRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an in-flight `FETCH_DATA` request and returns a `watch::Receiver<bool>` to pass
    /// to `HydrationCacheManager::read_range_cancellable`.
    pub fn register(
        &self,
        connection_key: i64,
        transfer_key: i64,
        box_file_id: impl Into<String>,
    ) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        let mut guard = self.by_transfer.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert((connection_key, transfer_key), (box_file_id.into(), tx));
        rx
    }

    /// Unregisters a completed or aborted `FETCH_DATA` request.
    pub fn unregister(&self, connection_key: i64, transfer_key: i64) {
        let mut guard = self.by_transfer.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&(connection_key, transfer_key));
    }

    /// Invoked directly from `CF_CALLBACK_TYPE_CANCEL_FETCH_DATA` to abort the exact in-flight transfer.
    pub fn cancel_by_transfer_key(&self, connection_key: i64, transfer_key: i64) -> bool {
        let guard = self.by_transfer.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, tx)) = guard.get(&(connection_key, transfer_key)) {
            let _ = tx.send(true);
            true
        } else {
            false
        }
    }

    /// Invoked by UI/CLI `CancelHydration` to abort all in-flight transfers for `box_file_id`.
    pub fn cancel_by_box_file_id(&self, box_file_id: &str) -> bool {
        let guard = self.by_transfer.lock().unwrap_or_else(|e| e.into_inner());
        let mut matched = false;
        for (fid, tx) in guard.values() {
            if fid == box_file_id {
                let _ = tx.send(true);
                matched = true;
            }
        }
        matched
    }

    /// Aborts every active `FETCH_DATA` stream (used during clean disconnect / shutdown).
    pub fn cancel_all(&self) {
        let guard = self.by_transfer.lock().unwrap_or_else(|e| e.into_inner());
        for (_, tx) in guard.values() {
            let _ = tx.send(true);
        }
    }

    pub fn active_count(&self) -> usize {
        self.by_transfer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

/// Clean placeholder rename/move performed while Box was unreachable; replayed by the
/// Windows `CfApi` background sweeper once connectivity returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOfflineMove {
    pub kind: CfItemKind,
    pub box_id: String,
    pub target_rel: String,
    pub target_parent_box_id: String,
    pub move_parent: bool,
    pub target_name: String,
    pub etag: Option<String>,
    pub size: u64,
    pub sha1: Option<String>,
    pub content_modified_at: Option<String>,
}

/// Thread-safe FIFO queue of offline placeholder renames/moves that preserves prior cross-folder
/// `move_parent` state when an item is moved then renamed offline, and rewrites descendant
/// `target_rel` paths when an enclosing folder is renamed offline.
#[derive(Debug, Default)]
pub struct PendingOfflineMoveQueue {
    moves: Mutex<Vec<PendingOfflineMove>>,
}

impl PendingOfflineMoveQueue {
    pub fn record(&self, source_rel: &str, mut mv: PendingOfflineMove) {
        let src_norm = normalize_rel(source_rel);
        mv.target_rel = normalize_rel(&mv.target_rel);
        let mut guard = self.moves.lock().unwrap_or_else(|e| e.into_inner());

        // If an enclosing folder was renamed/moved offline, rewrite queued descendant target_rels
        // so placeholder metadata updates after Box replay still point to the live local path.
        if mv.kind == CfItemKind::Folder && !src_norm.is_empty() && src_norm != mv.target_rel {
            let src_prefix = format!("{src_norm}/");
            for queued in guard.iter_mut() {
                if let Some(rest) = queued.target_rel.strip_prefix(&src_prefix) {
                    queued.target_rel = if mv.target_rel.is_empty() {
                        rest.to_string()
                    } else {
                        format!("{}/{rest}", mv.target_rel)
                    };
                }
            }
        }

        // Preserve `move_parent = true` if a previous offline move changed the parent folder and
        // this subsequent rename only changed the name inside that already-rebound parent.
        let prev_move_parent = guard
            .iter()
            .find(|m| m.box_id == mv.box_id)
            .is_some_and(|m| m.move_parent);
        mv.move_parent |= prev_move_parent;
        guard.retain(|m| m.box_id != mv.box_id);
        guard.push(mv);
    }

    pub fn has_pending_for_box_id(&self, box_id: &str) -> bool {
        if box_id.is_empty() {
            return false;
        }
        let guard = self.moves.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().any(|m| m.box_id == box_id)
    }

    pub fn has_pending_target_rel(&self, target_rel: &str) -> bool {
        let target_lc = normalize_rel(target_rel).to_lowercase();
        if target_lc.is_empty() {
            return false;
        }
        let guard = self.moves.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .any(|m| normalize_rel(&m.target_rel).to_lowercase() == target_lc)
    }

    pub fn take_all(&self) -> Vec<PendingOfflineMove> {
        let mut guard = self.moves.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }

    pub fn requeue_front(&self, mut failed: Vec<PendingOfflineMove>) {
        if failed.is_empty() {
            return;
        }
        let mut guard = self.moves.lock().unwrap_or_else(|e| e.into_inner());
        // If a newer offline move for the same box_id arrived while replay was running, let the
        // newer move win while preserving `move_parent`.
        for newer in guard.iter_mut() {
            if let Some(old) = failed.iter().find(|m| m.box_id == newer.box_id) {
                newer.move_parent |= old.move_parent;
            }
        }
        failed.retain(|old| !guard.iter().any(|newer| newer.box_id == old.box_id));
        failed.extend(guard.drain(..));
        *guard = failed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cf_file_identity_roundtrip_and_4kib_cap() {
        let id = CfFileIdentity::file(
            7,
            "file-991",
            "folder-42",
            "Projects/2026/Report.docx",
            128_000,
            Some("etag-3".to_string()),
            Some("a".repeat(40)),
            Some("2026-12-14T10:00:00Z".to_string()),
        );
        let bytes = id.encode();
        assert!(bytes.starts_with(CF_IDENTITY_MAGIC));
        assert!(bytes.len() <= CF_MAX_FILE_IDENTITY_BYTES);
        let decoded = CfFileIdentity::decode(&bytes).unwrap();
        assert_eq!(decoded, id);

        // Even a path > 5000 chars MUST stay <= 4096 bytes while keeping canonical box_id/etag/sha1!
        let huge_rel = format!("{}/report.pdf", "nested_segment_0123456789/".repeat(220));
        let huge_id = CfFileIdentity::file(
            9,
            "file-huge",
            "folder-deep",
            huge_rel,
            4096,
            Some("etag-9".to_string()),
            Some("b".repeat(40)),
            Some("2026-12-14T10:00:00Z".to_string()),
        );
        let packed = huge_id.encode();
        assert!(packed.len() <= CF_MAX_FILE_IDENTITY_BYTES);
        let unpacked = CfFileIdentity::decode(&packed).unwrap();
        assert_eq!(unpacked.box_id, "file-huge");
        assert_eq!(unpacked.parent_box_id, "folder-deep");
        assert_eq!(unpacked.etag.as_deref(), Some("etag-9"));
        assert_eq!(unpacked.sha1.as_deref(), Some("b".repeat(40).as_str()));
    }

    #[test]
    fn test_windows_filetime_roundtrip_and_alignment_planner() {
        // 2026-12-14T00:00:00Z in Unix seconds = 1797206400
        let unix_ns = 1_797_206_400_i64 * 1_000_000_000 + 123_456_700;
        let ft = unix_ns_to_windows_filetime(unix_ns);
        let back = windows_filetime_to_unix_ns(ft);
        assert_eq!(back, unix_ns);

        // Small unaligned request in middle of a 10 KiB file -> aligned to 4 KiB boundaries
        let slices = plan_cfapi_transfer_slices(100, 500, 10_000, 4096);
        assert_eq!(slices, vec![(0, 4096)]);

        // Request reaching exact EOF (10_000 is not a multiple of 4096, permitted by CfApi at EOF!)
        let eof_slices = plan_cfapi_transfer_slices(4096, 5904, 10_000, 4096);
        assert_eq!(eof_slices, vec![(4096, 4096), (8192, 1808)]);

        // Zero-byte file yields zero slices
        assert!(plan_cfapi_transfer_slices(0, 4096, 0, 4096).is_empty());
    }

    #[test]
    fn test_office_and_notepadpp_atomic_save_preserves_box_file_id() {
        assert!(is_windows_atomic_temp_filename("~WRL0001.tmp"));
        assert!(is_windows_atomic_temp_filename("~$Budget.xlsx"));
        assert!(is_windows_atomic_temp_filename("notes.txt.tmp"));
        assert!(is_windows_atomic_temp_filename("4A3F9B12"));
        assert!(
            is_windows_atomic_temp_filename(".~lock.paper.odt#")
                || is_windows_atomic_temp_filename(".~lock.paper.odt")
        );
        assert!(!is_windows_atomic_temp_filename("Report.docx"));
        assert!(!is_windows_atomic_temp_filename("Makefile"));

        let tracker = AtomicSaveTracker::new(Duration::from_secs(30));

        // Step 1 (Microsoft Word): rename `Docs/Report.docx` -> `Docs/~WRL0002.tmp`
        tracker.record_displaced_target(
            "Docs/Report.docx",
            "box-file-docx-1",
            "box-folder-docs",
            Some("etag-v4".to_string()),
            Some("sha1-v4".to_string()),
        );
        assert!(tracker.has_pending_swap("docs/report.docx"));

        // Step 2 (Microsoft Word): rename `Docs/~WRL0001.tmp` -> `Docs/Report.docx`
        let preserved = tracker
            .take_preserved_identity_for_swap("Docs/~WRL0001.tmp", "Docs/Report.docx")
            .expect("Office temp swap must recover original box_file_id and base_etag");
        assert_eq!(preserved.box_file_id, "box-file-docx-1");
        assert_eq!(preserved.base_etag.as_deref(), Some("etag-v4"));
        assert_eq!(preserved.base_sha1.as_deref(), Some("sha1-v4"));

        // Non-temp rename must NOT steal preserved identity
        tracker.record_displaced_target("Docs/other.txt", "f2", "d1", None, None);
        assert!(tracker
            .take_preserved_identity_for_swap("Docs/manual_rename.txt", "Docs/other.txt")
            .is_none());
    }

    #[test]
    fn test_unclean_reboot_reconciliation_never_dehydrates_dirty_edits() {
        let base_id = CfFileIdentity::file(
            1,
            "f1",
            "0",
            "work/draft.docx",
            50_000,
            Some("1".into()),
            None,
            None,
        );

        // Unclean reboot left placeholder NOT_IN_SYNC on disk even before SQLite saw the edit
        let not_in_sync = PlaceholderDiskSnapshot {
            rel_path: "work/draft.docx".to_string(),
            is_dir: false,
            is_placeholder: true,
            in_sync: false,
            pin_state: CfPlaceholderPinState::Unpinned,
            on_disk_data_size: 50_000,
            modified_data_size: 4096,
            identity: Some(base_id.clone()),
        };
        assert_eq!(
            reconcile_placeholder_on_startup(&not_in_sync, false, false, true),
            PlaceholderReconcileDecision::PreserveAndQueueDirtyUpload
        );

        // SQLite dirty row also blocks dehydration even if disk claims in_sync
        let db_dirty = PlaceholderDiskSnapshot {
            in_sync: true,
            modified_data_size: 0,
            ..not_in_sync.clone()
        };
        assert_eq!(
            reconcile_placeholder_on_startup(&db_dirty, true, false, true),
            PlaceholderReconcileDecision::PreserveAndQueueDirtyUpload
        );

        // Pinned item stays hydrated even when idle-expired
        assert_eq!(
            reconcile_placeholder_on_startup(&db_dirty, false, true, true),
            PlaceholderReconcileDecision::EnsurePinnedHydrated
        );

        // Clean unpinned hydrated file past idle expiry dehydrates back to 0 B
        assert_eq!(
            reconcile_placeholder_on_startup(&db_dirty, false, false, true),
            PlaceholderReconcileDecision::EligibleForIdleDehydration
        );
    }

    #[test]
    fn test_defender_search_anti_storm_and_cooperative_cancel_registry() {
        let limit = 20 * 1024 * 1024;
        // Defender & Search blocked on large unpinned implicit hydration
        assert!(should_reject_cfapi_fetch_for_caller(
            Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"),
            false,
            false,
            50 * 1024 * 1024,
            limit,
        )
        .is_some());
        assert!(should_reject_cfapi_fetch_for_caller(
            Some(r"C:\Windows\System32\SearchProtocolHost.exe"),
            false,
            false,
            50 * 1024 * 1024,
            limit,
        )
        .is_some());

        // Allowed for user apps, explicit hydration, pinned files, or files <= guard threshold
        assert!(should_reject_cfapi_fetch_for_caller(
            Some(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
            false,
            false,
            50 * 1024 * 1024,
            limit,
        )
        .is_none());
        assert!(should_reject_cfapi_fetch_for_caller(
            Some(r"C:\Windows\System32\SearchProtocolHost.exe"),
            true,
            false,
            50 * 1024 * 1024,
            limit,
        )
        .is_none());
        assert!(should_reject_cfapi_fetch_for_caller(
            Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"),
            false,
            true,
            50 * 1024 * 1024,
            limit,
        )
        .is_none());
        assert!(should_reject_cfapi_fetch_for_caller(
            Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"),
            false,
            false,
            1024,
            limit,
        )
        .is_none());

        // Cooperative cancel registry triggers watch channel immediately
        let reg = ActiveCfFetchRegistry::new();
        let rx1 = reg.register(101, 555, "file-big");
        let rx2 = reg.register(101, 556, "file-other");
        assert_eq!(reg.active_count(), 2);
        assert!(!*rx1.borrow());
        assert!(reg.cancel_by_transfer_key(101, 555));
        assert!(*rx1.borrow());
        assert!(!*rx2.borrow());
        assert!(reg.cancel_by_box_file_id("file-other"));
        assert!(*rx2.borrow());
        reg.unregister(101, 555);
        reg.unregister(101, 556);
        assert_eq!(reg.active_count(), 0);
    }

    #[test]
    fn test_pending_offline_move_queue_preserves_parent_move_and_rewrites_descendants() {
        let q = PendingOfflineMoveQueue::default();
        // Step 1: move file from dirA (parent pA) -> dirB (parent pB) while offline.
        q.record(
            "dirA/a.txt",
            PendingOfflineMove {
                kind: CfItemKind::File,
                box_id: "f1".to_string(),
                target_rel: "dirB/a.txt".to_string(),
                target_parent_box_id: "pB".to_string(),
                move_parent: true,
                target_name: "a.txt".to_string(),
                etag: Some("e1".to_string()),
                size: 12,
                sha1: None,
                content_modified_at: Some("2026-12-20T00:00:00Z".to_string()),
            },
        );
        // Step 2: rename the moved file inside dirB (same parent pB -> move_parent=false on this step).
        q.record(
            "dirB/a.txt",
            PendingOfflineMove {
                kind: CfItemKind::File,
                box_id: "f1".to_string(),
                target_rel: "dirB/b.txt".to_string(),
                target_parent_box_id: "pB".to_string(),
                move_parent: false,
                target_name: "b.txt".to_string(),
                etag: Some("e1".to_string()),
                size: 12,
                sha1: None,
                content_modified_at: Some("2026-12-20T00:00:00Z".to_string()),
            },
        );
        // Step 3: rename parent folder dirB -> dirC while offline; child target_rel must follow.
        q.record(
            "dirB",
            PendingOfflineMove {
                kind: CfItemKind::Folder,
                box_id: "pB".to_string(),
                target_rel: "dirC".to_string(),
                target_parent_box_id: "root".to_string(),
                move_parent: false,
                target_name: "dirC".to_string(),
                etag: Some("e2".to_string()),
                size: 0,
                sha1: None,
                content_modified_at: None,
            },
        );

        let drained = q.take_all();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].box_id, "f1");
        assert!(
            drained[0].move_parent,
            "subsequent same-folder rename must never discard earlier cross-folder move_parent"
        );
        assert_eq!(drained[0].target_parent_box_id, "pB");
        assert_eq!(drained[0].target_name, "b.txt");
        assert_eq!(
            drained[0].target_rel, "dirC/b.txt",
            "renaming parent folder offline must rewrite queued child target_rel"
        );
        assert_eq!(drained[1].box_id, "pB");
        assert_eq!(drained[1].target_rel, "dirC");

        // Requeuing failed moves must keep newer moves that arrived concurrently while preserving move_parent.
        q.record(
            "dirC/b.txt",
            PendingOfflineMove {
                kind: CfItemKind::File,
                box_id: "f1".to_string(),
                target_rel: "dirC/c.txt".to_string(),
                target_parent_box_id: "pB".to_string(),
                move_parent: false,
                target_name: "c.txt".to_string(),
                etag: Some("e1".to_string()),
                size: 12,
                sha1: None,
                content_modified_at: None,
            },
        );
        q.requeue_front(drained);
        let merged = q.take_all();
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].box_id, "pB");
        assert_eq!(merged[1].box_id, "f1");
        assert_eq!(merged[1].target_name, "c.txt");
        assert!(merged[1].move_parent);
    }

    #[test]
    fn test_rel_path_from_windows_normalized_unicode_case_folding_and_no_slice_panic() {
        use std::path::Path;

        // Standard Windows path with spaces and mixed ASCII case.
        assert_eq!(
            rel_path_from_windows_normalized(
                Path::new(r"C:\Users\Alex Smith\BoxOnlineOnly"),
                Some("C:"),
                Some(r"\Users\alex smith\boxonlineonly\Docs\Report.docx"),
            )
            .as_deref(),
            Some("Docs/Report.docx")
        );

        // Non-ASCII German umlaut case difference (`Ü` vs `ü`).
        assert_eq!(
            rel_path_from_windows_normalized(
                Path::new(r"C:\Users\JÜRGEN\Box"),
                Some("C:"),
                Some(r"\Users\jürgen\box\Sub\Datei.pdf"),
            )
            .as_deref(),
            Some("Sub/Datei.pdf")
        );

        // Turkish dotted capital `İ` expands byte length on `to_lowercase()` (2 -> 3 bytes);
        // component comparison must never slice on mismatched byte offsets or panic.
        assert_eq!(
            rel_path_from_windows_normalized(
                Path::new(r"C:\Users\İstanbul\Box"),
                Some("C:"),
                Some(r"\Users\istanbul\Box\not_matching.txt"),
            ),
            None
        );
        assert_eq!(
            rel_path_from_windows_normalized(
                Path::new(r"C:\Users\İstanbul\Box"),
                Some("C:"),
                Some(r"\Users\İSTANBUL\BOX\Rapor.docx"),
            )
            .as_deref(),
            Some("Rapor.docx")
        );

        // Sibling prefix must not falsely match (`Box2` != `Box`).
        assert_eq!(
            rel_path_from_windows_normalized(
                Path::new(r"C:\Users\Alex\Box"),
                Some("C:"),
                Some(r"\Users\Alex\Box2\file.txt"),
            ),
            None
        );

        // Exact mountpoint root resolves to empty relative path.
        assert_eq!(
            rel_path_from_windows_normalized(
                Path::new(r"C:\Users\Alex\Box"),
                Some("C:"),
                Some(r"\Users\Alex\Box"),
            )
            .as_deref(),
            Some("")
        );

        // PendingOfflineMoveQueue lookups match box_id and Unicode case-insensitive target_rel.
        let q = PendingOfflineMoveQueue::default();
        q.record(
            "Übung/Alt.txt",
            PendingOfflineMove {
                kind: CfItemKind::File,
                box_id: "f-uni-1".to_string(),
                target_rel: "Übung/Neu.txt".to_string(),
                target_parent_box_id: "p1".to_string(),
                move_parent: false,
                target_name: "Neu.txt".to_string(),
                etag: None,
                size: 10,
                sha1: None,
                content_modified_at: None,
            },
        );
        assert!(q.has_pending_for_box_id("f-uni-1"));
        assert!(!q.has_pending_for_box_id("f-other"));
        assert!(q.has_pending_target_rel("übung/neu.txt"));
        assert!(!q.has_pending_target_rel("übung/alt.txt"));
    }
}
