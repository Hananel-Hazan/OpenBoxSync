use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry};
use crate::db::{DbError, ItemType, StateStore};
use crate::platform::{validate_box_item_name, validate_windows_component_name};
use crate::reconciler::CancelSignal;
use crate::restore::{BackupFolderNameDecoder, DecodedContentWrapper, DecodedFolderChild};
use crate::split_backup::is_split_backup_folder_name;
use chrono::Utc;
use ring::digest as ring_digest;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::Path;
use thiserror::Error;

/// Reserved per-folder sidecar filename stored on Box **only** inside folders that contain
/// `>= 1` safely name-mapped child item.
pub const BACKUP_NAMEMAP_FILENAME: &str = ".openboxsync-namemap.json";

/// Current schema version of [`BackupNameMapManifest`].
pub const BACKUP_NAMEMAP_SCHEMA_VERSION: u32 = 1;

/// Hard upper bound (`16 MiB`) when downloading or parsing a `.openboxsync-namemap.json` sidecar
/// so a corrupted or malicious file can never exhaust daemon/CLI RAM.
pub const MAX_BACKUP_NAMEMAP_BYTES: usize = 16 * 1024 * 1024;

/// Maximum Box filename length in Unicode scalar values (Box REST v2.0 limit) and UTF-8 bytes
/// (ext4/NTFS portable fallback ceiling).
const BOX_MAX_FILENAME_CHARS: usize = 255;
const SAFE_MAX_FILENAME_BYTES: usize = 255;
const OBS_NAME_MARKER: &str = ".obs-name-";
const OBS_WAF_MARKER: &str = ".obs-waf-";
const OBS_WAF_GZIP_EXT: &str = ".gz";

/// Per-root Box-incompatible filename handling policy for `BackupUploadOnly` roots (persisted in
/// SQLite `meta` under `incompatible_name_policy:<root_id>`).
///
/// Strictly opt-in and `BackupUploadOnly`-only: `ActiveTwoWay`, `LowFreqClone`, and `OnlineOnly`
/// roots always behave as [`IncompatibleNamePolicy::Skip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IncompatibleNamePolicy {
    /// Default everywhere: skip Box-incompatible names (`invalid_name`) and losing sibling case
    /// collisions (`case_collision`) and record them in `rejected_uploads` (`O(1)` zero overhead).
    #[default]
    Skip,
    /// Opt-in `BackupUploadOnly` mode: map Box-incompatible names and losing case-only sibling
    /// collisions deterministically to Box-safe names (`<stem>.obs-name-<8hex>[.<ext>]`), and
    /// transparently wrap Box edge security-filter (`403` HTML WAF) blocked backup files in
    /// standard gzip (`<name>.obs-waf-<8hex>.gz`), recording exact original names and integrity
    /// metadata in the parent Box folder's `.openboxsync-namemap.json` sidecar for 100%
    /// SQLite-independent disaster recovery via `openboxsync restore`.
    SafeMap,
}

impl IncompatibleNamePolicy {
    #[inline]
    pub const fn is_safe_map(self) -> bool {
        matches!(self, Self::SafeMap)
    }

    #[inline]
    pub const fn as_meta_string(self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::SafeMap => "safe_map",
        }
    }

    #[inline]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Skip => "skip (default)",
            Self::SafeMap => "safe-map",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "skip" | "off" | "none" | "default" => Some(Self::Skip),
            "safe-map" | "safe_map" | "safemap" | "map" => Some(Self::SafeMap),
            _ => None,
        }
    }
}

/// Reason a local backup item was mapped to a Box-safe name (or content-wrapped).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameMapReason {
    InvalidName,
    CaseCollision,
    SecurityFilter,
}

impl NameMapReason {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_name",
            Self::CaseCollision => "case_collision",
            Self::SecurityFilter => "security_filter",
        }
    }

    /// Deterministically classifies why a mapped local basename required safe mapping.
    pub fn classify_local_name(raw_name: &str) -> Self {
        if validate_box_item_name(raw_name).is_err() {
            Self::InvalidName
        } else {
            Self::CaseCollision
        }
    }
}

/// Reversible content encoding applied strictly to `BackupUploadOnly` files blocked by Box's edge
/// upload security filter (WAF HTTP `403` HTML response).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupContentEncoding {
    Gzip,
}

impl BackupContentEncoding {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gzip" => Some(Self::Gzip),
            _ => None,
        }
    }
}

/// One mapped child entry inside a Box folder's `.openboxsync-namemap.json` sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupNameMapEntry {
    pub original_name: String,
    pub item_type: ItemType,
    pub reason: NameMapReason,
    pub sha256_tag: String,
    /// Optional reversible content encoding (e.g., `"gzip"`) when a `BackupUploadOnly` file's raw
    /// payload triggered Box's edge upload security filter. Omitted for normal name-mapped items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<BackupContentEncoding>,
    /// Original uncompressed byte length when `content_encoding` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_size: Option<u64>,
    /// Lowercase hex SHA-256 of the original uncompressed file when `content_encoding` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sha256: Option<String>,
    /// Lowercase hex SHA-1 of the original uncompressed file when `content_encoding` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sha1: Option<String>,
}

/// Versioned `.openboxsync-namemap.json` (`schema_version: 1`) sidecar placed **only** inside a
/// Box folder containing `>= 1` mapped child item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupNameMapManifest {
    pub schema_version: u32,
    pub app_version: String,
    pub updated_at: String,
    pub entries: BTreeMap<String, BackupNameMapEntry>,
}

impl BackupNameMapManifest {
    pub fn new(entries: BTreeMap<String, BackupNameMapEntry>) -> Self {
        Self {
            schema_version: BACKUP_NAMEMAP_SCHEMA_VERSION,
            app_version: crate::APP_VERSION.to_string(),
            updated_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            entries,
        }
    }

    /// Parses a `.openboxsync-namemap.json` JSON payload while enforcing the hard byte cap and
    /// `schema_version == 1`. Individual entry traversal checks happen per-entry during decode or
    /// strictly via [`Self::validate_strict`].
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, SafeNameMapError> {
        if bytes.len() > MAX_BACKUP_NAMEMAP_BYTES {
            return Err(SafeNameMapError::InvalidManifest(format!(
                "{BACKUP_NAMEMAP_FILENAME} exceeds maximum size ({} > {} bytes)",
                bytes.len(),
                MAX_BACKUP_NAMEMAP_BYTES
            )));
        }
        let manifest: Self = serde_json::from_slice(bytes).map_err(|e| {
            SafeNameMapError::InvalidManifest(format!(
                "invalid JSON in {BACKUP_NAMEMAP_FILENAME}: {e}"
            ))
        })?;
        if manifest.schema_version != BACKUP_NAMEMAP_SCHEMA_VERSION {
            return Err(SafeNameMapError::InvalidManifest(format!(
                "unsupported {BACKUP_NAMEMAP_FILENAME} schema_version {} (expected {})",
                manifest.schema_version, BACKUP_NAMEMAP_SCHEMA_VERSION
            )));
        }
        Ok(manifest)
    }

    /// Strictly validates every key and entry in this manifest (used before uploading or in strict
    /// validation checks).
    pub fn validate_strict(&self) -> Result<(), SafeNameMapError> {
        if self.schema_version != BACKUP_NAMEMAP_SCHEMA_VERSION {
            return Err(SafeNameMapError::InvalidManifest(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, BACKUP_NAMEMAP_SCHEMA_VERSION
            )));
        }
        for (box_name, entry) in &self.entries {
            if validate_box_item_name(box_name).is_err() || is_reserved_namemap_filename(box_name) {
                return Err(SafeNameMapError::InvalidManifest(format!(
                    "invalid box_name key '{box_name}'"
                )));
            }
            if is_traversal_unsafe_name(&entry.original_name) {
                return Err(SafeNameMapError::InvalidManifest(format!(
                    "unsafe original_name '{}' for box_name '{box_name}'",
                    entry.original_name
                )));
            }
            if entry.sha256_tag.len() != 8
                || !entry.sha256_tag.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(SafeNameMapError::InvalidManifest(format!(
                    "invalid sha256_tag '{}' for box_name '{box_name}'",
                    entry.sha256_tag
                )));
            }
            if entry.content_encoding.is_some() {
                if entry.item_type != ItemType::File {
                    return Err(SafeNameMapError::InvalidManifest(format!(
                        "content_encoding is only valid for files (got folder for '{box_name}')"
                    )));
                }
                if let Some(ref s256) = entry.original_sha256 {
                    if s256.len() != 64 || !s256.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(SafeNameMapError::InvalidManifest(format!(
                            "invalid original_sha256 '{s256}' for box_name '{box_name}'"
                        )));
                    }
                }
                if let Some(ref s1) = entry.original_sha1 {
                    if s1.len() != 40 || !s1.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(SafeNameMapError::InvalidManifest(format!(
                            "invalid original_sha1 '{s1}' for box_name '{box_name}'"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum SafeNameMapError {
    #[error("Box API error: {0}")]
    Api(#[from] BoxApiError),

    #[error("SQLite error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid name-map manifest: {0}")]
    InvalidManifest(String),

    #[error("local file or folder '{colliding_name}' collides with reserved sidecar '{BACKUP_NAMEMAP_FILENAME}' in '{dir_rel}'")]
    LocalSidecarCollision {
        dir_rel: String,
        colliding_name: String,
    },

    #[error("existing Box file '{BACKUP_NAMEMAP_FILENAME}' in folder '{folder_id}' is not a valid OpenBoxSync name-map sidecar ({detail}); refusing to overwrite")]
    RemoteNonSidecarCollision { folder_id: String, detail: String },

    #[error("name-map operation cancelled")]
    Cancelled,
}

/// Returns `true` if `name` matches `.openboxsync-namemap.json` (case-insensitively).
#[inline]
pub fn is_reserved_namemap_filename(name: &str) -> bool {
    name.eq_ignore_ascii_case(BACKUP_NAMEMAP_FILENAME)
}

/// Returns `true` if `name` could cause path traversal or is universally illegal across filesystems
/// (`""`, `.`, `..`, contains `/`, or contains `\0`).
#[inline]
pub fn is_traversal_unsafe_name(name: &str) -> bool {
    name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0')
}

/// Returns the deterministic 8-character lowercase hex SHA-256 tag for `raw_name`.
pub fn sha256_name_tag(raw_name: &str) -> String {
    let digest = ring_digest::digest(&ring_digest::SHA256, raw_name.as_bytes());
    let full = hex::encode(digest.as_ref());
    full[..8].to_string()
}

fn sanitize_char_for_safe_box_name(c: char) -> char {
    let code = c as u32;
    if code <= 0x1F
        || code == 0x7F
        || code > 0xFFFF
        || matches!(c, '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*')
    {
        '_'
    } else {
        c
    }
}

fn sanitize_ext(raw_ext: &str) -> Option<String> {
    let trimmed = raw_ext.trim_end_matches([' ', '.']);
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed.chars().count() > 16 {
        return None;
    }
    if trimmed.chars().any(|c| {
        let code = c as u32;
        code <= 0x20
            || code == 0x7F
            || code > 0xFFFF
            || matches!(c, '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*')
    }) {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_stem(raw_stem: &str) -> String {
    let mapped: String = raw_stem
        .chars()
        .map(sanitize_char_for_safe_box_name)
        .collect();
    let trimmed = mapped.trim_matches([' ', '.']);
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

fn truncate_stem_to_budget(stem: &str, max_chars: usize, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut bytes_used = 0usize;
    for (chars_used, ch) in stem.chars().enumerate() {
        let ch_len = ch.len_utf8();
        if chars_used + 1 > max_chars || bytes_used + ch_len > max_bytes {
            break;
        }
        out.push(ch);
        bytes_used += ch_len;
    }
    let trimmed = out.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        let cap = max_chars.min(max_bytes);
        if cap >= 4 {
            "item".to_string()
        } else if cap == 0 {
            String::new()
        } else {
            "item"[..cap].to_string()
        }
    } else {
        trimmed.to_string()
    }
}

fn ensure_not_windows_reserved_stem(stem: &str, max_chars: usize, max_bytes: usize) -> String {
    let first_seg = stem.split('.').next().unwrap_or(stem).trim_end_matches(' ');
    if first_seg.is_empty() || validate_windows_component_name(first_seg).is_err() {
        let prefixed = format!("_{stem}");
        return truncate_stem_to_budget(&prefixed, max_chars, max_bytes);
    }
    stem.to_string()
}

/// Deterministically encodes a Box-incompatible or case-colliding local item name into a
/// Box-valid, Windows-NTFS-safe, UTF-8-char- and byte-bounded name of the form
/// `<sanitized_stem>.obs-name-<8hex>[.<ext>]` (with `-2`, `-3`, ... collision disambiguation
/// against `existing_lower_set`).
pub fn encode_safe_box_name(
    raw_name: &str,
    item_type: ItemType,
    existing_lower_set: &HashSet<String>,
) -> String {
    let tag = sha256_name_tag(raw_name);
    let (raw_stem, ext_opt) = match item_type {
        ItemType::Folder => (raw_name, None),
        ItemType::File => match raw_name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => match sanitize_ext(ext) {
                Some(clean_ext) => (stem, Some(clean_ext)),
                None => (raw_name, None),
            },
            _ => (raw_name, None),
        },
    };
    let clean_stem = sanitize_stem(raw_stem);
    let ext_suffix = ext_opt
        .as_deref()
        .map(|e| format!(".{e}"))
        .unwrap_or_default();

    for attempt in 1u64.. {
        let disambig = if attempt == 1 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        let suffix = format!("{OBS_NAME_MARKER}{tag}{disambig}{ext_suffix}");
        let suffix_chars = suffix.chars().count();
        let suffix_bytes = suffix.len();
        let max_stem_chars = BOX_MAX_FILENAME_CHARS.saturating_sub(suffix_chars).max(1);
        let max_stem_bytes = SAFE_MAX_FILENAME_BYTES.saturating_sub(suffix_bytes).max(1);
        let truncated = truncate_stem_to_budget(&clean_stem, max_stem_chars, max_stem_bytes);
        let stem_fit = ensure_not_windows_reserved_stem(&truncated, max_stem_chars, max_stem_bytes);
        let candidate = format!("{stem_fit}{suffix}");
        let cand_lower = candidate.to_lowercase();
        if candidate.chars().count() <= BOX_MAX_FILENAME_CHARS
            && candidate.len() <= SAFE_MAX_FILENAME_BYTES
            && !existing_lower_set.contains(&cand_lower)
            && !is_reserved_namemap_filename(&candidate)
            && !is_split_backup_folder_name(&candidate)
            && validate_box_item_name(&candidate).is_ok()
            && validate_windows_component_name(&candidate).is_ok()
        {
            return candidate;
        }
    }
    unreachable!("unbounded collision disambiguation loop always terminates")
}

/// Deterministically encodes a `BackupUploadOnly` filename whose raw content triggered Box's edge
/// security filter (WAF `403` HTML) into a Box-valid, BMP-safe, Windows-NTFS-safe `.gz` filename
/// of the form `<sanitized_name>.obs-waf-<8hex>[-N].gz` so both `openboxsync restore` and manual
/// `gunzip` users immediately recognize the original file and compression format.
pub fn encode_safe_waf_gzip_box_name(
    raw_name: &str,
    existing_lower_set: &HashSet<String>,
) -> String {
    let tag = sha256_name_tag(raw_name);
    let clean_stem = sanitize_stem(raw_name);
    for attempt in 1u64.. {
        let disambig = if attempt == 1 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        let suffix = format!("{OBS_WAF_MARKER}{tag}{disambig}{OBS_WAF_GZIP_EXT}");
        let suffix_chars = suffix.chars().count();
        let suffix_bytes = suffix.len();
        let max_stem_chars = BOX_MAX_FILENAME_CHARS.saturating_sub(suffix_chars).max(1);
        let max_stem_bytes = SAFE_MAX_FILENAME_BYTES.saturating_sub(suffix_bytes).max(1);
        let truncated = truncate_stem_to_budget(&clean_stem, max_stem_chars, max_stem_bytes);
        let stem_fit = ensure_not_windows_reserved_stem(&truncated, max_stem_chars, max_stem_bytes);
        let candidate = format!("{stem_fit}{suffix}");
        let cand_lower = candidate.to_lowercase();
        if candidate.chars().count() <= BOX_MAX_FILENAME_CHARS
            && candidate.len() <= SAFE_MAX_FILENAME_BYTES
            && !existing_lower_set.contains(&cand_lower)
            && !is_reserved_namemap_filename(&candidate)
            && !is_split_backup_folder_name(&candidate)
            && validate_box_item_name(&candidate).is_ok()
            && validate_windows_component_name(&candidate).is_ok()
        {
            return candidate;
        }
    }
    unreachable!("unbounded collision disambiguation loop always terminates")
}

/// Returns the fallback filename stem for a gzip-wrapped Box entry (stripping the `.gz` transport
/// extension when non-empty so decompressed fallback restores do not carry a misleading `.gz`).
#[inline]
pub fn wrapped_gzip_fallback_name(box_name: &str) -> &str {
    box_name
        .strip_suffix(OBS_WAF_GZIP_EXT)
        .filter(|s| !s.is_empty())
        .unwrap_or(box_name)
}

/// Persisted SQLite `meta` key tracking parent Box folders whose `.openboxsync-namemap.json`
/// sidecar still needs a crash-recovery flush (`""` / absent when clean -> 0 bytes overhead).
pub fn pending_namemap_parents_meta_key(sync_root_id: i64) -> String {
    format!("pending_namemap_parents:{sync_root_id}")
}

/// Records `(parent_box_id, parent_rel_path)` pairs that still need `.openboxsync-namemap.json`
/// synchronization in SQLite `meta` so an interrupted backup self-heals on the next scan.
pub fn record_pending_namemap_parents(
    store: &StateStore,
    sync_root_id: i64,
    parents: &[(String, String)],
) -> Result<(), DbError> {
    if parents.is_empty() {
        return Ok(());
    }
    let key = pending_namemap_parents_meta_key(sync_root_id);
    let existing_raw = store.get_meta(&key)?;
    let mut changed = existing_raw.is_none();
    let mut map: BTreeMap<String, String> = existing_raw
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    for (pid, rel) in parents {
        if map.insert(pid.clone(), rel.clone()).as_deref() != Some(rel.as_str()) {
            changed = true;
        }
    }
    if changed {
        if let Ok(json) = serde_json::to_string(&map) {
            store.set_meta(&key, &json)?;
        }
    }
    Ok(())
}

/// Loads any pending `(parent_box_id, parent_rel_path)` pairs awaiting sidecar sync after a crash.
pub fn load_pending_namemap_parents(
    store: &StateStore,
    sync_root_id: i64,
) -> Result<Vec<(String, String)>, DbError> {
    let key = pending_namemap_parents_meta_key(sync_root_id);
    let Some(raw) = store.get_meta(&key)? else {
        return Ok(Vec::new());
    };
    let map: BTreeMap<String, String> = serde_json::from_str(&raw).unwrap_or_default();
    Ok(map.into_iter().collect())
}

/// Removes flushed `parent_box_ids` from `pending_namemap_parents:<root_id>` (deleting the meta
/// key completely once empty).
pub fn clear_pending_namemap_parents(
    store: &StateStore,
    sync_root_id: i64,
    flushed_parent_ids: &[String],
) -> Result<(), DbError> {
    if flushed_parent_ids.is_empty() {
        return Ok(());
    }
    let key = pending_namemap_parents_meta_key(sync_root_id);
    let Some(raw) = store.get_meta(&key)? else {
        return Ok(());
    };
    let mut map: BTreeMap<String, String> = serde_json::from_str(&raw).unwrap_or_default();
    for pid in flushed_parent_ids {
        map.remove(pid);
    }
    if map.is_empty() {
        let _ = store.delete_meta(&key)?;
    } else if let Ok(json) = serde_json::to_string(&map) {
        store.set_meta(&key, &json)?;
    }
    Ok(())
}

/// Outcome of synchronizing a single Box folder's `.openboxsync-namemap.json` sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarSyncOutcome {
    Unchanged,
    Uploaded { box_file_id: String, entries: usize },
    TrashedEmpty,
}

/// Builds the expected [`BackupNameMapManifest`] entries for `(sync_root_id, parent_box_id)` from
/// SQLite `tracked_items` (composing cleanly with `split_backups` and `wrapped_backup_items`).
pub fn build_expected_namemap_entries(
    store: &StateStore,
    sync_root_id: i64,
    parent_box_id: &str,
) -> Result<BTreeMap<String, BackupNameMapEntry>, DbError> {
    let mapped_items = store.list_mapped_tracked_items_in_parent(sync_root_id, parent_box_id)?;
    if mapped_items.is_empty() {
        return Ok(BTreeMap::new());
    }
    let wrapped_by_box_id = if store
        .has_wrapped_backups_for_root(sync_root_id)
        .unwrap_or(false)
    {
        store.list_wrapped_backups_in_parent(sync_root_id, parent_box_id)?
    } else {
        std::collections::HashMap::new()
    };
    let split_names_by_folder_id = if store
        .has_split_backups_for_root(sync_root_id)
        .unwrap_or(false)
    {
        store.list_split_folder_names_in_parent(sync_root_id, parent_box_id)?
    } else {
        std::collections::HashMap::new()
    };
    let mut entries = BTreeMap::new();
    for item in mapped_items {
        let Some(mapped_base) = item.remote_name.as_deref() else {
            continue;
        };
        let wrapped_opt = if item.item_type == ItemType::File {
            wrapped_by_box_id.get(&item.box_id).cloned()
        } else {
            None
        };
        let box_child_name = if item.item_type == ItemType::File && wrapped_opt.is_none() {
            split_names_by_folder_id
                .get(&item.box_id)
                .cloned()
                .unwrap_or_else(|| mapped_base.to_string())
        } else {
            mapped_base.to_string()
        };
        if let Some(wrapped) = wrapped_opt {
            let encoding = BackupContentEncoding::parse(&wrapped.content_encoding)
                .unwrap_or(BackupContentEncoding::Gzip);
            entries.insert(
                box_child_name,
                BackupNameMapEntry {
                    original_name: item.name.clone(),
                    item_type: item.item_type,
                    reason: NameMapReason::SecurityFilter,
                    sha256_tag: sha256_name_tag(&item.name),
                    content_encoding: Some(encoding),
                    original_size: Some(wrapped.original_size),
                    original_sha256: Some(wrapped.original_sha256),
                    original_sha1: wrapped.original_sha1.or(item.sha1),
                },
            );
        } else {
            entries.insert(
                box_child_name,
                BackupNameMapEntry {
                    original_name: item.name.clone(),
                    item_type: item.item_type,
                    reason: NameMapReason::classify_local_name(&item.name),
                    sha256_tag: sha256_name_tag(&item.name),
                    content_encoding: None,
                    original_size: None,
                    original_sha256: None,
                    original_sha1: None,
                },
            );
        }
    }
    Ok(entries)
}

/// Downloads and validates a `.openboxsync-namemap.json` file from Box with hard byte-limit and
/// cooperative cancellation enforcement.
pub async fn download_and_parse_box_namemap(
    client: &BoxApiClient,
    entry: &BoxEntry,
    cancel: Option<&CancelSignal>,
) -> Result<BackupNameMapManifest, SafeNameMapError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(SafeNameMapError::Cancelled);
    }
    if let Some(sz) = entry.size {
        if sz > MAX_BACKUP_NAMEMAP_BYTES as u64 {
            return Err(SafeNameMapError::InvalidManifest(format!(
                "{BACKUP_NAMEMAP_FILENAME} size {} exceeds {} byte safety cap",
                sz, MAX_BACKUP_NAMEMAP_BYTES
            )));
        }
    }
    let resp = if let Some(sig) = cancel {
        tokio::select! {
            biased;
            _ = sig.cancelled() => return Err(SafeNameMapError::Cancelled),
            res = client.download_file_range(&entry.id, None, None) => res?,
        }
    } else {
        client.download_file_range(&entry.id, None, None).await?
    };
    if !resp.status().is_success() {
        return Err(SafeNameMapError::Api(BoxApiError::Api {
            status: resp.status().as_u16(),
            code: None,
            message: format!(
                "failed to download {BACKUP_NAMEMAP_FILENAME}: HTTP {}",
                resp.status().as_u16()
            ),
            request_id: None,
        }));
    }
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    use futures_util::StreamExt;
    loop {
        let next = if let Some(sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(SafeNameMapError::Cancelled),
                chunk = stream.next() => chunk,
            }
        } else {
            stream.next().await
        };
        let Some(chunk_res) = next else {
            break;
        };
        let chunk = chunk_res
            .map_err(|e| BoxApiError::Http(crate::box_api::sanitize_reqwest_error(&e, "")))?;
        if buf.len().saturating_add(chunk.len()) > MAX_BACKUP_NAMEMAP_BYTES {
            return Err(SafeNameMapError::InvalidManifest(format!(
                "{BACKUP_NAMEMAP_FILENAME} stream exceeded {} byte safety cap",
                MAX_BACKUP_NAMEMAP_BYTES
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    BackupNameMapManifest::parse_bytes(&buf)
}

async fn run_cancellable_namemap_api<T, Fut>(
    cancel: Option<&CancelSignal>,
    fut: Fut,
) -> Result<T, SafeNameMapError>
where
    Fut: std::future::Future<Output = Result<T, BoxApiError>>,
{
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(SafeNameMapError::Cancelled);
    }
    if let Some(sig) = cancel {
        tokio::select! {
            biased;
            _ = sig.cancelled() => Err(SafeNameMapError::Cancelled),
            res = fut => res.map_err(SafeNameMapError::Api),
        }
    } else {
        fut.await.map_err(SafeNameMapError::Api)
    }
}

fn merge_active_existing_namemap_entries(
    expected_entries: &BTreeMap<String, BackupNameMapEntry>,
    existing_manifest: &BackupNameMapManifest,
    active_child_names_lower: &HashSet<String>,
) -> BTreeMap<String, BackupNameMapEntry> {
    let mut merged = expected_entries.clone();
    for (box_name, entry) in &existing_manifest.entries {
        if merged.contains_key(box_name) {
            continue;
        }
        // Preserve valid mappings for items that are still active on Box (e.g. `KeepOnBox`
        // archival deletes, `.boxignore`d already-backed-up items, or multi-host backups), while
        // still pruning items that were actually deleted or renamed away on Box.
        let wrapper_valid =
            match entry.content_encoding {
                None => true,
                Some(_) => {
                    entry.item_type == ItemType::File
                        && entry.original_sha256.as_deref().is_none_or(|s| {
                            s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                        && entry.original_sha1.as_deref().is_none_or(|s| {
                            s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                }
            };
        if active_child_names_lower.contains(&box_name.to_lowercase())
            && validate_box_item_name(box_name).is_ok()
            && !is_reserved_namemap_filename(box_name)
            && !is_traversal_unsafe_name(&entry.original_name)
            && entry.sha256_tag.len() == 8
            && entry.sha256_tag.bytes().all(|b| b.is_ascii_hexdigit())
            && wrapper_valid
        {
            merged.insert(box_name.clone(), entry.clone());
        }
    }
    merged
}

const MAX_NAMEMAP_PRECONDITION_RETRIES: usize = 2;

async fn upload_updated_namemap_version(
    client: &BoxApiClient,
    sidecar: &BoxEntry,
    parent_box_id: &str,
    expected_entries: &BTreeMap<String, BackupNameMapEntry>,
    active_child_names_lower: &HashSet<String>,
    cancel: Option<&CancelSignal>,
) -> Result<SidecarSyncOutcome, SafeNameMapError> {
    if sidecar.item_type != "file" {
        return Err(SafeNameMapError::RemoteNonSidecarCollision {
            folder_id: parent_box_id.to_string(),
            detail: "existing Box item is a folder, not a file".to_string(),
        });
    }
    let existing_manifest = match download_and_parse_box_namemap(client, sidecar, cancel).await {
        Ok(m) => m,
        Err(SafeNameMapError::Cancelled) => return Err(SafeNameMapError::Cancelled),
        Err(SafeNameMapError::Api(api_err)) => return Err(SafeNameMapError::Api(api_err)),
        Err(err) => {
            return Err(SafeNameMapError::RemoteNonSidecarCollision {
                folder_id: parent_box_id.to_string(),
                detail: err.to_string(),
            });
        }
    };
    let merged_entries = merge_active_existing_namemap_entries(
        expected_entries,
        &existing_manifest,
        active_child_names_lower,
    );
    if merged_entries.is_empty() {
        return trash_validated_namemap_sidecar(client, sidecar, cancel).await;
    }
    if existing_manifest.entries == merged_entries {
        return Ok(SidecarSyncOutcome::Unchanged);
    }
    let manifest = BackupNameMapManifest::new(merged_entries.clone());
    manifest.validate_strict()?;
    let payload_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
        SafeNameMapError::InvalidManifest(format!("failed to serialize name map: {e}"))
    })?;
    let uploaded = run_cancellable_namemap_api(
        cancel,
        client.upload_file_version(
            &sidecar.id,
            BACKUP_NAMEMAP_FILENAME,
            bytes::Bytes::from(payload_bytes),
            sidecar.etag.as_deref(),
            None,
        ),
    )
    .await?;
    Ok(SidecarSyncOutcome::Uploaded {
        box_file_id: uploaded.id,
        entries: merged_entries.len(),
    })
}

async fn trash_validated_namemap_sidecar(
    client: &BoxApiClient,
    sidecar: &BoxEntry,
    cancel: Option<&CancelSignal>,
) -> Result<SidecarSyncOutcome, SafeNameMapError> {
    match run_cancellable_namemap_api(
        cancel,
        client.delete_file(&sidecar.id, sidecar.etag.as_deref()),
    )
    .await
    {
        Ok(()) | Err(SafeNameMapError::Api(BoxApiError::NotFound(_))) => {
            Ok(SidecarSyncOutcome::TrashedEmpty)
        }
        Err(err) => Err(err),
    }
}

/// Synchronizes a Box folder's `.openboxsync-namemap.json` sidecar against `expected_entries`:
/// - Guards against clobbering any local user file/folder named `.openboxsync-namemap.json`.
/// - Guards against overwriting or trashing any pre-existing Box `.openboxsync-namemap.json` that
///   is not a valid OpenBoxSync name-map manifest.
/// - Preserves valid sidecar mappings for still-active Box items (such as `KeepOnBox` archival
///   entries) while pruning entries whose Box items were deleted or renamed away.
/// - Uploads/updates atomically via Box file version upload with strict `If-Match` ETag
///   re-merge retries on `412 PreconditionFailed` (never blindly overwriting or trashing with
///   `etag = None`).
/// - Trashes `.openboxsync-namemap.json` automatically once merged entries become empty.
pub async fn sync_box_folder_namemap(
    client: &BoxApiClient,
    parent_box_id: &str,
    parent_local_dir: Option<&Path>,
    parent_rel_path: &str,
    expected_entries: &BTreeMap<String, BackupNameMapEntry>,
    cancel: Option<&CancelSignal>,
) -> Result<SidecarSyncOutcome, SafeNameMapError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(SafeNameMapError::Cancelled);
    }
    let local_colliding_name: Option<String> = if let Some(local_dir) = parent_local_dir {
        let dir_os = crate::platform::to_os_fs_path(local_dir);
        tokio::task::spawn_blocking(move || {
            let rd = std::fs::read_dir(&dir_os).ok()?;
            rd.flatten().find_map(|ent| {
                ent.file_name()
                    .to_str()
                    .filter(|n| is_reserved_namemap_filename(n))
                    .map(str::to_string)
            })
        })
        .await
        .map_err(|e| SafeNameMapError::Io(io::Error::other(e.to_string())))?
    } else {
        None
    };
    if let Some(colliding_name) = local_colliding_name {
        if !expected_entries.is_empty() {
            return Err(SafeNameMapError::LocalSidecarCollision {
                dir_rel: parent_rel_path.to_string(),
                colliding_name,
            });
        }
        return Ok(SidecarSyncOutcome::Unchanged);
    }

    for attempt in 0..=MAX_NAMEMAP_PRECONDITION_RETRIES {
        // Fast path: if we already know this folder's `.openboxsync-namemap.json` file ID, fetch
        // its metadata directly (`O(1)` GET) instead of paginating the entire parent folder.
        // Fall back to `list_all_folder_items` if the cached file vanished/moved OR if the remote
        // manifest contains extra entries not in `expected_entries` (requiring active-child checks).
        if let Some(cached_id) = client.cached_namemap_sidecar_id(parent_box_id) {
            match run_cancellable_namemap_api(cancel, client.get_file_info(&cached_id)).await {
                Ok(sidecar)
                    if sidecar.item_type == "file"
                        && sidecar.item_status.as_deref().is_none_or(|s| s == "active")
                        && sidecar.parent.as_ref().map(|p| p.id.as_str())
                            == Some(parent_box_id)
                        && is_reserved_namemap_filename(&sidecar.name) =>
                {
                    let existing_manifest =
                        match download_and_parse_box_namemap(client, &sidecar, cancel).await {
                            Ok(m) => m,
                            Err(SafeNameMapError::Cancelled) => {
                                return Err(SafeNameMapError::Cancelled);
                            }
                            Err(SafeNameMapError::Api(api_err)) => {
                                return Err(SafeNameMapError::Api(api_err));
                            }
                            Err(err) => {
                                return Err(SafeNameMapError::RemoteNonSidecarCollision {
                                    folder_id: parent_box_id.to_string(),
                                    detail: err.to_string(),
                                });
                            }
                        };
                    let no_external_entries = existing_manifest
                        .entries
                        .keys()
                        .all(|k| expected_entries.contains_key(k));
                    if no_external_entries {
                        if expected_entries.is_empty() {
                            match trash_validated_namemap_sidecar(client, &sidecar, cancel).await {
                                Ok(outcome) => {
                                    client.evict_namemap_sidecar_id(parent_box_id);
                                    return Ok(outcome);
                                }
                                Err(SafeNameMapError::Api(BoxApiError::PreconditionFailed {
                                    ..
                                })) if attempt < MAX_NAMEMAP_PRECONDITION_RETRIES => {
                                    continue;
                                }
                                Err(err) => return Err(err),
                            }
                        }
                        if existing_manifest.entries == *expected_entries {
                            return Ok(SidecarSyncOutcome::Unchanged);
                        }
                        let manifest = BackupNameMapManifest::new(expected_entries.clone());
                        manifest.validate_strict()?;
                        let payload_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
                            SafeNameMapError::InvalidManifest(format!(
                                "failed to serialize name map: {e}"
                            ))
                        })?;
                        match run_cancellable_namemap_api(
                            cancel,
                            client.upload_file_version(
                                &sidecar.id,
                                BACKUP_NAMEMAP_FILENAME,
                                bytes::Bytes::from(payload_bytes),
                                sidecar.etag.as_deref(),
                                None,
                            ),
                        )
                        .await
                        {
                            Ok(uploaded) => {
                                client.cache_namemap_sidecar_id(parent_box_id, uploaded.id.clone());
                                return Ok(SidecarSyncOutcome::Uploaded {
                                    box_file_id: uploaded.id,
                                    entries: expected_entries.len(),
                                });
                            }
                            Err(SafeNameMapError::Api(BoxApiError::PreconditionFailed {
                                ..
                            })) if attempt < MAX_NAMEMAP_PRECONDITION_RETRIES => {
                                continue;
                            }
                            Err(SafeNameMapError::Api(BoxApiError::NotFound(_))) => {
                                client.evict_namemap_sidecar_id(parent_box_id);
                            }
                            Err(err) => return Err(err),
                        }
                    }
                }
                Ok(_) | Err(SafeNameMapError::Api(BoxApiError::NotFound(_))) => {
                    client.evict_namemap_sidecar_id(parent_box_id);
                }
                Err(err) => return Err(err),
            }
        }

        let entries =
            run_cancellable_namemap_api(cancel, client.list_all_folder_items(parent_box_id))
                .await?;

        let mut existing_sidecar: Option<BoxEntry> = None;
        let mut active_child_names_lower: HashSet<String> = HashSet::new();
        for entry in entries {
            if entry.item_status.as_deref().is_some_and(|s| s != "active") {
                continue;
            }
            if is_reserved_namemap_filename(&entry.name) {
                if existing_sidecar.is_none() {
                    existing_sidecar = Some(entry);
                }
            } else {
                active_child_names_lower.insert(entry.name.to_lowercase());
            }
        }

        if let Some(sidecar) = existing_sidecar {
            if sidecar.item_type == "file" {
                client.cache_namemap_sidecar_id(parent_box_id, sidecar.id.clone());
            }
            match upload_updated_namemap_version(
                client,
                &sidecar,
                parent_box_id,
                expected_entries,
                &active_child_names_lower,
                cancel,
            )
            .await
            {
                Ok(outcome) => {
                    match &outcome {
                        SidecarSyncOutcome::Uploaded { box_file_id, .. } => {
                            client.cache_namemap_sidecar_id(parent_box_id, box_file_id.clone());
                        }
                        SidecarSyncOutcome::TrashedEmpty => {
                            client.evict_namemap_sidecar_id(parent_box_id);
                        }
                        SidecarSyncOutcome::Unchanged => {}
                    }
                    return Ok(outcome);
                }
                Err(SafeNameMapError::Api(BoxApiError::PreconditionFailed { .. }))
                    if attempt < MAX_NAMEMAP_PRECONDITION_RETRIES =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }

        client.evict_namemap_sidecar_id(parent_box_id);
        if expected_entries.is_empty() {
            return Ok(SidecarSyncOutcome::Unchanged);
        }

        let manifest = BackupNameMapManifest::new(expected_entries.clone());
        manifest.validate_strict()?;
        let payload_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
            SafeNameMapError::InvalidManifest(format!("failed to serialize name map: {e}"))
        })?;

        match run_cancellable_namemap_api(
            cancel,
            client.upload_new_file(
                parent_box_id,
                BACKUP_NAMEMAP_FILENAME,
                bytes::Bytes::from(payload_bytes),
                None,
            ),
        )
        .await
        {
            Ok(uploaded) => {
                client.cache_namemap_sidecar_id(parent_box_id, uploaded.id.clone());
                return Ok(SidecarSyncOutcome::Uploaded {
                    box_file_id: uploaded.id,
                    entries: expected_entries.len(),
                });
            }
            Err(SafeNameMapError::Api(api_err))
                if api_err.is_item_name_in_use() && attempt < MAX_NAMEMAP_PRECONDITION_RETRIES =>
            {
                // Concurrent creation race: re-list, validate, and merge the racing sidecar on
                // the next iteration instead of blindly overwriting a user file.
                continue;
            }
            Err(err) => return Err(err),
        }
    }

    unreachable!("bounded namemap sync retry loop always returns on final attempt")
}

/// Default [`BackupFolderNameDecoder`] for `openboxsync restore`:
/// - `0` extra Box API calls on folders without `.openboxsync-namemap.json` (99.999% of folders).
/// - Decodes `.openboxsync-namemap.json` v1 sidecars when present, rejecting path-traversal
///   entries (`""`, `.`, `..`, `/`, `\0`) and falling back deterministically with explicit warnings
///   on Windows / case-insensitive filesystems.
#[derive(Debug, Clone, Copy, Default)]
pub struct BackupNameMapFolderDecoder {
    pub case_insensitive_fs: bool,
    pub windows_rules: bool,
}

impl BackupNameMapFolderDecoder {
    pub const fn for_current_platform() -> Self {
        Self {
            case_insensitive_fs: cfg!(windows),
            windows_rules: cfg!(windows),
        }
    }
}

#[async_trait::async_trait]
impl BackupFolderNameDecoder for BackupNameMapFolderDecoder {
    async fn decode_folder_children(
        &self,
        client: &BoxApiClient,
        folder_id: &str,
        raw_entries: Vec<BoxEntry>,
        cancel: Option<&CancelSignal>,
    ) -> Result<(Vec<DecodedFolderChild>, Vec<String>), crate::transfers::TransferError> {
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(crate::transfers::TransferError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "restore cancelled",
            )));
        }
        let active: Vec<BoxEntry> = raw_entries
            .into_iter()
            .filter(|e| e.item_status.as_deref().is_none_or(|s| s == "active"))
            .collect();
        let sidecar_idx = active
            .iter()
            .position(|e| e.item_type == "file" && is_reserved_namemap_filename(&e.name));
        let Some(idx) = sidecar_idx else {
            let children = active
                .into_iter()
                .map(|box_entry| {
                    let logical_name = box_entry.name.clone();
                    DecodedFolderChild {
                        box_entry,
                        logical_name,
                        fallback_warning: None,
                        content_wrapper: None,
                    }
                })
                .collect();
            return Ok((children, Vec::new()));
        };

        let sidecar = &active[idx];
        let manifest = match download_and_parse_box_namemap(client, sidecar, cancel).await {
            Ok(m) => m,
            Err(SafeNameMapError::Cancelled) => {
                return Err(crate::transfers::TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                )));
            }
            Err(err) => {
                let warn = format!(
                    "Box folder '{folder_id}' contains '{BACKUP_NAMEMAP_FILENAME}' that could not be parsed as an OpenBoxSync name map ({err}); restoring items using their Box names"
                );
                let children = active
                    .into_iter()
                    .map(|box_entry| {
                        let logical_name = box_entry.name.clone();
                        DecodedFolderChild {
                            box_entry,
                            logical_name,
                            fallback_warning: None,
                            content_wrapper: None,
                        }
                    })
                    .collect();
                return Ok((children, vec![warn]));
            }
        };

        let non_sidecar: Vec<BoxEntry> = active
            .into_iter()
            .enumerate()
            .filter_map(|(i, e)| (i != idx).then_some(e))
            .collect();

        Ok(decode_folder_children_with_manifest(
            non_sidecar,
            &manifest,
            self.case_insensitive_fs,
            self.windows_rules,
        ))
    }
}

#[inline]
fn restore_collision_key(name: &str, case_insensitive_fs: bool) -> String {
    if case_insensitive_fs {
        name.to_lowercase()
    } else {
        name.to_string()
    }
}

/// Pure, cross-platform helper decoding active folder children against a parsed
/// [`BackupNameMapManifest`] with explicit `case_insensitive_fs` and `windows_rules` switches
/// (allowing full Windows NTFS fallback testing on Linux hosts as well).
///
/// Enforces exact-name collision protection on case-sensitive filesystems and Unicode
/// case-insensitive collision protection on case-insensitive filesystems so a tampered
/// `.openboxsync-namemap.json` can never silently merge two folders, displace an unmapped
/// legitimate file, or steal another mapped entry's Box fallback name.
pub fn decode_folder_children_with_manifest(
    active_non_sidecar: Vec<BoxEntry>,
    manifest: &BackupNameMapManifest,
    case_insensitive_fs: bool,
    windows_rules: bool,
) -> (Vec<DecodedFolderChild>, Vec<String>) {
    let mut warnings = Vec::new();
    let lower_index: std::collections::HashMap<String, &BackupNameMapEntry> = manifest
        .entries
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v))
        .collect();

    let mut claimed_keys: HashSet<String> = HashSet::with_capacity(active_non_sidecar.len() * 2);
    let mut reserved_fallback_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();

    for entry in &active_non_sidecar {
        let mapped_opt = manifest
            .entries
            .get(&entry.name)
            .or_else(|| lower_index.get(&entry.name.to_lowercase()).copied());
        if let Some(mapped) = mapped_opt {
            let box_key = restore_collision_key(&entry.name, case_insensitive_fs);
            *reserved_fallback_counts.entry(box_key).or_insert(0) += 1;
            if entry.item_type == "folder" {
                if let Some(stem) = entry
                    .name
                    .strip_suffix(crate::split_backup::SPLIT_BACKUP_FOLDER_SUFFIX)
                {
                    let stem_key = restore_collision_key(stem, case_insensitive_fs);
                    *reserved_fallback_counts.entry(stem_key).or_insert(0) += 1;
                }
            } else if entry.item_type == "file" && mapped.content_encoding.is_some() {
                let unwrapped_stem = wrapped_gzip_fallback_name(&entry.name);
                if unwrapped_stem != entry.name {
                    let stem_key = restore_collision_key(unwrapped_stem, case_insensitive_fs);
                    *reserved_fallback_counts.entry(stem_key).or_insert(0) += 1;
                }
            }
        } else {
            claimed_keys.insert(restore_collision_key(&entry.name, case_insensitive_fs));
            if entry.item_type == "folder" {
                if let Some(stem) = entry
                    .name
                    .strip_suffix(crate::split_backup::SPLIT_BACKUP_FOLDER_SUFFIX)
                {
                    claimed_keys.insert(restore_collision_key(stem, case_insensitive_fs));
                }
            }
        }
    }

    let mut children = Vec::with_capacity(active_non_sidecar.len());
    for box_entry in active_non_sidecar {
        let mapped_opt = manifest
            .entries
            .get(&box_entry.name)
            .or_else(|| lower_index.get(&box_entry.name.to_lowercase()).copied());

        let Some(mapped) = mapped_opt else {
            let logical_name = box_entry.name.clone();
            children.push(DecodedFolderChild {
                box_entry,
                logical_name,
                fallback_warning: None,
                content_wrapper: None,
            });
            continue;
        };

        let content_wrapper = match mapped.content_encoding {
            Some(encoding) => {
                if box_entry.item_type != "file" || mapped.item_type != ItemType::File {
                    warnings.push(format!(
                        "ignoring invalid content_encoding on non-file Box entry '{}' in {BACKUP_NAMEMAP_FILENAME}",
                        box_entry.name
                    ));
                    None
                } else {
                    Some(DecodedContentWrapper {
                        encoding,
                        original_size: mapped.original_size,
                        original_sha256: mapped.original_sha256.clone(),
                        original_sha1: mapped.original_sha1.clone(),
                    })
                }
            }
            None => None,
        };

        if is_traversal_unsafe_name(&mapped.original_name) {
            warnings.push(format!(
                "rejecting tampered {BACKUP_NAMEMAP_FILENAME} entry for '{}': unsafe original_name '{}'",
                box_entry.name,
                sanitize_display_name(&mapped.original_name)
            ));
            children.push(DecodedFolderChild {
                box_entry,
                logical_name: mapped.original_name.clone(),
                fallback_warning: None,
                content_wrapper: None,
            });
            continue;
        }

        let is_split_folder =
            box_entry.item_type == "folder" && is_split_backup_folder_name(&box_entry.name);
        let is_wrapped_file = content_wrapper.is_some();
        let fallback_stem = if is_split_folder {
            box_entry
                .name
                .strip_suffix(crate::split_backup::SPLIT_BACKUP_FOLDER_SUFFIX)
                .unwrap_or(&box_entry.name)
        } else if is_wrapped_file {
            wrapped_gzip_fallback_name(&box_entry.name)
        } else {
            box_entry.name.as_str()
        };
        let self_box_key = restore_collision_key(&box_entry.name, case_insensitive_fs);
        let self_stem_key = restore_collision_key(fallback_stem, case_insensitive_fs);

        let platform_safe = is_component_safe_for_platform(&mapped.original_name, windows_rules);
        let orig_key = restore_collision_key(&mapped.original_name, case_insensitive_fs);
        let steals_other_fallback = reserved_fallback_counts.get(&orig_key).is_some_and(|&cnt| {
            let own_count = usize::from(orig_key == self_box_key)
                + usize::from(
                    (is_split_folder || (is_wrapped_file && fallback_stem != box_entry.name))
                        && orig_key == self_stem_key,
                );
            cnt > own_count
        });
        let collides = claimed_keys.contains(&orig_key) || steals_other_fallback;

        if platform_safe && !collides {
            claimed_keys.insert(orig_key);
            children.push(DecodedFolderChild {
                box_entry,
                logical_name: mapped.original_name.clone(),
                fallback_warning: None,
                content_wrapper,
            });
        } else if is_split_folder {
            if claimed_keys.contains(&self_stem_key) || claimed_keys.contains(&self_box_key) {
                warnings.push(format!(
                    "rejecting colliding {BACKUP_NAMEMAP_FILENAME} entry for '{}': fallback target '{fallback_stem}' is already claimed",
                    box_entry.name
                ));
                children.push(DecodedFolderChild {
                    box_entry,
                    logical_name: String::new(),
                    fallback_warning: None,
                    content_wrapper: None,
                });
                continue;
            }
            let reason_phrase = if collides {
                if case_insensitive_fs {
                    "conflicts case-insensitively with a sibling on this filesystem"
                } else {
                    "conflicts with a sibling on this filesystem"
                }
            } else {
                "is not valid on this filesystem"
            };
            let warn = format!(
                "filename '{}' {reason_phrase}; restoring under safe Box name '{fallback_stem}'",
                sanitize_display_name(&mapped.original_name)
            );
            claimed_keys.insert(self_stem_key);
            claimed_keys.insert(self_box_key);
            let logical_name = box_entry.name.clone();
            children.push(DecodedFolderChild {
                box_entry,
                logical_name,
                fallback_warning: Some(warn),
                content_wrapper: None,
            });
        } else {
            let fallback = if is_wrapped_file {
                fallback_stem.to_string()
            } else {
                box_entry.name.clone()
            };
            let fallback_key = restore_collision_key(&fallback, case_insensitive_fs);
            if claimed_keys.contains(&fallback_key) {
                warnings.push(format!(
                    "rejecting colliding {BACKUP_NAMEMAP_FILENAME} entry for '{}': fallback target '{fallback}' is already claimed",
                    box_entry.name
                ));
                children.push(DecodedFolderChild {
                    box_entry,
                    logical_name: String::new(),
                    fallback_warning: None,
                    content_wrapper: None,
                });
                continue;
            }
            claimed_keys.insert(fallback_key);
            let reason_phrase = if collides {
                if case_insensitive_fs {
                    "conflicts case-insensitively with a sibling on this filesystem"
                } else {
                    "conflicts with a sibling on this filesystem"
                }
            } else {
                "is not valid on this filesystem"
            };
            let warn = format!(
                "filename '{}' {reason_phrase}; restoring under safe Box name '{fallback}'",
                sanitize_display_name(&mapped.original_name)
            );
            children.push(DecodedFolderChild {
                box_entry,
                logical_name: fallback,
                fallback_warning: Some(warn),
                content_wrapper,
            });
        }
    }

    (children, warnings)
}

fn is_component_safe_for_platform(name: &str, windows_rules: bool) -> bool {
    if is_traversal_unsafe_name(name) || name.contains('\\') {
        return false;
    }
    if windows_rules && validate_windows_component_name(name).is_err() {
        return false;
    }
    true
}

fn sanitize_display_name(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::db::{NewSyncRoot, SyncMode, SyncState, TrackedItem};
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tempfile::TempDir;
    use wiremock::matchers::{any, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct StaticMapAuth;

    #[async_trait]
    impl AuthProvider for StaticMapAuth {
        fn provider_name(&self) -> &'static str {
            "static-namemap-test"
        }

        async fn is_authenticated(&self) -> bool {
            true
        }

        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }

        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
    }

    fn make_entry(id: &str, item_type: &str, name: &str) -> BoxEntry {
        BoxEntry {
            id: id.to_string(),
            item_type: item_type.to_string(),
            name: name.to_string(),
            size: Some(128),
            sha1: None,
            etag: Some("1".to_string()),
            modified_at: None,
            content_modified_at: None,
            item_status: Some("active".to_string()),
            parent: None,
            path_collection: None,
        }
    }

    fn make_mapped_entry(original_name: &str, item_type: ItemType) -> BackupNameMapEntry {
        BackupNameMapEntry {
            original_name: original_name.to_string(),
            item_type,
            reason: NameMapReason::classify_local_name(original_name),
            sha256_tag: sha256_name_tag(original_name),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        }
    }

    #[test]
    fn test_encode_safe_box_name_edge_cases_and_bounds() {
        let empty = HashSet::new();

        // 1. Trailing, leading, and whitespace-only names.
        let stitched = encode_safe_box_name("Image Series Stitched ", ItemType::Folder, &empty);
        let stitched_tag = sha256_name_tag("Image Series Stitched ");
        assert_eq!(
            stitched,
            format!("Image Series Stitched.obs-name-{stitched_tag}")
        );
        assert!(validate_box_item_name(&stitched).is_ok());
        assert!(validate_windows_component_name(&stitched).is_ok());

        let lead = encode_safe_box_name("  lead ", ItemType::File, &empty);
        assert_eq!(
            lead,
            format!("lead.obs-name-{}", sha256_name_tag("  lead "))
        );

        let spaces = encode_safe_box_name("   ", ItemType::File, &empty);
        assert_eq!(spaces, format!("item.obs-name-{}", sha256_name_tag("   ")));

        // Determinism check.
        assert_eq!(
            stitched,
            encode_safe_box_name("Image Series Stitched ", ItemType::Folder, &empty)
        );

        // 2. Newlines, tabs, and control chars preserve short file extensions.
        let nl_raw = "An epilepsy mutation alters channel\nexcitability.pdf";
        let nl_mapped = encode_safe_box_name(nl_raw, ItemType::File, &empty);
        assert!(nl_mapped.ends_with(".pdf"));
        assert!(!nl_mapped.contains('\n'));
        assert!(nl_mapped.contains(&format!(".obs-name-{}", sha256_name_tag(nl_raw))));
        assert!(validate_box_item_name(&nl_mapped).is_ok());
        assert!(validate_windows_component_name(&nl_mapped).is_ok());

        for ctrl in [
            "tab\tname.txt",
            "cr\rname.log",
            "del\x7fname.bin",
            "nul\0name.dat",
        ] {
            let mapped = encode_safe_box_name(ctrl, ItemType::File, &empty);
            assert!(
                validate_box_item_name(&mapped).is_ok(),
                "failed Box rules for {ctrl:?}: {mapped}"
            );
            assert!(
                validate_windows_component_name(&mapped).is_ok(),
                "failed Windows rules for {ctrl:?}: {mapped}"
            );
        }

        // 3. Backslashes (including systemd mount unit filenames).
        let mount = encode_safe_box_name("snap-foo\\x2dbar.mount", ItemType::File, &empty);
        assert!(mount.starts_with("snap-foo_x2dbar.obs-name-"));
        assert!(mount.ends_with(".mount"));
        assert!(!mount.contains('\\'));
        assert!(validate_box_item_name(&mount).is_ok());
        assert!(validate_windows_component_name(&mount).is_ok());

        let nested_bs = encode_safe_box_name("a\\b\\c.txt", ItemType::File, &empty);
        assert!(nested_bs.starts_with("a_b_c.obs-name-"));
        assert!(nested_bs.ends_with(".txt"));

        // 4. >255-char UTF-8 names (ASCII, Hebrew, CJK, 4-byte emoji): stay <= 255 chars AND <= 255 bytes!
        let long_cases = [
            format!("{}.pdf", "a".repeat(310)),
            format!("{}.txt", "ש".repeat(200)),
            format!("{}.tar", "漢".repeat(180)),
            format!("{}.png", "🚀".repeat(120)),
            format!("{} ", "α".repeat(260)),
        ];
        for raw in &long_cases {
            let mapped = encode_safe_box_name(raw, ItemType::File, &empty);
            assert!(
                mapped.chars().count() <= BOX_MAX_FILENAME_CHARS,
                "exceeded char limit: {}",
                mapped.chars().count()
            );
            assert!(
                mapped.len() <= SAFE_MAX_FILENAME_BYTES,
                "exceeded UTF-8 byte limit: {}",
                mapped.len()
            );
            assert!(validate_box_item_name(&mapped).is_ok());
            assert!(validate_windows_component_name(&mapped).is_ok());
        }
        assert!(encode_safe_box_name(&long_cases[0], ItemType::File, &empty).ends_with(".pdf"));
        assert!(encode_safe_box_name(&long_cases[1], ItemType::File, &empty).ends_with(".txt"));
        assert!(encode_safe_box_name(&long_cases[2], ItemType::File, &empty).ends_with(".tar"));
        assert!(encode_safe_box_name(&long_cases[3], ItemType::File, &empty).ends_with(".png"));

        // 4b. Non-BMP 4-byte emoji stems and extensions + WAF gzip wrapped names.
        for emoji_raw in [
            "report_\u{1F9EA}.pdf",
            "\u{1F9EA}.\u{1F9EA}",
            "lab_\u{1F525}",
        ] {
            let mapped = encode_safe_box_name(emoji_raw, ItemType::File, &empty);
            assert!(validate_box_item_name(&mapped).is_ok());
            assert!(validate_windows_component_name(&mapped).is_ok());
            assert!(!mapped.chars().any(|c| (c as u32) > 0xFFFF));

            let waf_gz = encode_safe_waf_gzip_box_name(emoji_raw, &empty);
            assert!(waf_gz.ends_with(".gz"));
            assert!(waf_gz.contains(".obs-waf-"));
            assert!(validate_box_item_name(&waf_gz).is_ok());
            assert!(validate_windows_component_name(&waf_gz).is_ok());
        }
        let main_go_gz = encode_safe_waf_gzip_box_name("main.go", &empty);
        assert!(main_go_gz.starts_with("main.go.obs-waf-"));
        assert!(main_go_gz.ends_with(".gz"));
        let mut taken = HashSet::new();
        taken.insert(main_go_gz.to_lowercase());
        let main_go_gz_2 = encode_safe_waf_gzip_box_name("main.go", &taken);
        assert!(main_go_gz_2.ends_with("-2.gz"));
        assert_ne!(main_go_gz, main_go_gz_2);
        assert_eq!(
            wrapped_gzip_fallback_name(&main_go_gz),
            main_go_gz.strip_suffix(".gz").unwrap()
        );

        // 5. Dots, Windows reserved device names, and Windows forbidden chars.
        let special_cases = [
            ".",
            "..",
            "...",
            "CON",
            "con",
            "NUL",
            "AUX.txt",
            "COM1",
            "com9.log",
            "LPT1.tar.gz",
            "CON .txt",
            "CON.a.b",
            "a<b:c>d\"e|f?g*h.txt",
            "trailing.",
        ];
        for raw in special_cases {
            for kind in [ItemType::File, ItemType::Folder] {
                let mapped = encode_safe_box_name(raw, kind, &empty);
                assert!(
                    validate_box_item_name(&mapped).is_ok(),
                    "invalid Box name '{mapped}' for raw '{raw}' ({kind:?})"
                );
                assert!(
                    validate_windows_component_name(&mapped).is_ok(),
                    "invalid Windows name '{mapped}' for raw '{raw}' ({kind:?})"
                );
                assert!(!is_reserved_namemap_filename(&mapped));
                assert!(!is_split_backup_folder_name(&mapped));
            }
        }
        let aux_txt = encode_safe_box_name("AUX.txt", ItemType::File, &empty);
        assert!(aux_txt.starts_with("_AUX.obs-name-"));
        assert!(aux_txt.ends_with(".txt"));

        // 6. Case-collision sibling mapping and `-2`, `-3`, ... `-100` disambiguation within 255B limit.
        let mut taken = HashSet::new();
        taken.insert("svd_v11_v1".to_string());
        let first = encode_safe_box_name("svd_v11_v1", ItemType::File, &taken);
        assert_eq!(
            first,
            format!("svd_v11_v1.obs-name-{}", sha256_name_tag("svd_v11_v1"))
        );
        taken.insert(first.to_lowercase());
        let second = encode_safe_box_name("svd_v11_v1", ItemType::File, &taken);
        assert!(second.ends_with("-2"));
        taken.insert(second.to_lowercase());
        let third = encode_safe_box_name("svd_v11_v1", ItemType::File, &taken);
        assert!(third.ends_with("-3"));

        // Stress disambiguation up to -100 on an already-long multi-byte name.
        let long_raw = format!("{}.csv", "漢".repeat(150));
        let mut crowded = HashSet::new();
        for i in 1..=100usize {
            let cand = encode_safe_box_name(&long_raw, ItemType::File, &crowded);
            assert!(cand.chars().count() <= BOX_MAX_FILENAME_CHARS);
            assert!(cand.len() <= SAFE_MAX_FILENAME_BYTES);
            assert!(cand.ends_with(".csv"));
            assert!(!is_reserved_namemap_filename(&cand));
            assert!(!is_split_backup_folder_name(&cand));
            assert!(validate_box_item_name(&cand).is_ok());
            assert!(validate_windows_component_name(&cand).is_ok());
            assert!(
                crowded.insert(cand.to_lowercase()),
                "collision at iteration {i}"
            );
        }
    }

    #[test]
    fn test_pending_namemap_parents_roundtrip_update_and_clear() {
        let store = StateStore::open_in_memory().unwrap();
        assert!(load_pending_namemap_parents(&store, 7).unwrap().is_empty());

        record_pending_namemap_parents(
            &store,
            7,
            &[
                ("p1".to_string(), "alpha".to_string()),
                ("p2".to_string(), "beta".to_string()),
            ],
        )
        .unwrap();
        let loaded = load_pending_namemap_parents(&store, 7).unwrap();
        assert_eq!(
            loaded,
            vec![
                ("p1".to_string(), "alpha".to_string()),
                ("p2".to_string(), "beta".to_string()),
            ]
        );

        // Updating an existing parent's rel_path (e.g. after folder rename) persists the new value.
        record_pending_namemap_parents(
            &store,
            7,
            &[("p1".to_string(), "alpha_renamed".to_string())],
        )
        .unwrap();
        let loaded2 = load_pending_namemap_parents(&store, 7).unwrap();
        assert_eq!(
            loaded2,
            vec![
                ("p1".to_string(), "alpha_renamed".to_string()),
                ("p2".to_string(), "beta".to_string()),
            ]
        );

        clear_pending_namemap_parents(&store, 7, &["p1".to_string()]).unwrap();
        assert_eq!(
            load_pending_namemap_parents(&store, 7).unwrap(),
            vec![("p2".to_string(), "beta".to_string())]
        );

        clear_pending_namemap_parents(&store, 7, &["p2".to_string()]).unwrap();
        assert!(load_pending_namemap_parents(&store, 7).unwrap().is_empty());
        assert!(store
            .get_meta(&pending_namemap_parents_meta_key(7))
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_decode_folder_children_case_collisions_split_composition_and_traversal() {
        let mut entries = BTreeMap::new();
        // 1. Mapped sibling colliding case-insensitively with unmapped `svd_v11_V1`.
        let svd_box = encode_safe_box_name("svd_v11_v1", ItemType::File, &HashSet::new());
        entries.insert(
            svd_box.clone(),
            make_mapped_entry("svd_v11_v1", ItemType::File),
        );
        // 2. Two mapped siblings colliding case-insensitively with EACH OTHER on Windows.
        let pair_upper_box = "pair_upper.obs-name-11111111.txt".to_string();
        let pair_lower_box = "pair_lower.obs-name-22222222.txt".to_string();
        entries.insert(
            pair_upper_box.clone(),
            make_mapped_entry("Pair_Alpha.txt", ItemType::File),
        );
        entries.insert(
            pair_lower_box.clone(),
            make_mapped_entry("pair_alpha.txt", ItemType::File),
        );
        // 3. Split + mapped file with trailing space (`big archive.tar `) -> Linux restores exact,
        //    Windows falls back cleanly to safe Box stem with a SINGLE clear warning.
        let big_mapped_base =
            encode_safe_box_name("big archive.tar ", ItemType::File, &HashSet::new());
        let big_split_box = crate::split_backup::split_folder_name_for(&big_mapped_base);
        entries.insert(
            big_split_box.clone(),
            make_mapped_entry("big archive.tar ", ItemType::File),
        );
        // 4. Split + mapped file (`big archive .tar`) colliding case-insensitively with unmapped
        //    `BIG ARCHIVE .TAR` on Windows.
        let big_case_base =
            encode_safe_box_name("big archive .tar", ItemType::File, &HashSet::new());
        let big_case_split_box = crate::split_backup::split_folder_name_for(&big_case_base);
        entries.insert(
            big_case_split_box.clone(),
            make_mapped_entry("big archive .tar", ItemType::File),
        );
        // 5. Tampered traversal-unsafe entries.
        for (idx, bad) in ["", ".", "..", "../x", "a/b", "x\0y"].iter().enumerate() {
            entries.insert(
                format!("tampered_{idx}.obs-name-deadbeef"),
                BackupNameMapEntry {
                    original_name: (*bad).to_string(),
                    item_type: ItemType::File,
                    reason: NameMapReason::InvalidName,
                    sha256_tag: "deadbeef".to_string(),
                    content_encoding: None,
                    original_size: None,
                    original_sha256: None,
                    original_sha1: None,
                },
            );
        }

        let manifest = BackupNameMapManifest::new(entries);
        // Put mapped `svd_v11_v1` BEFORE unmapped `svd_v11_V1` to prove unmapped always wins on CI FS!
        let mut raw = vec![
            make_entry("f-svd-mapped", "file", &svd_box),
            make_entry("f-svd-clean", "file", "svd_v11_V1"),
            make_entry("f-pair-1", "file", &pair_upper_box),
            make_entry("f-pair-2", "file", &pair_lower_box),
            make_entry("d-big-split", "folder", &big_split_box),
            make_entry("f-big-clean", "file", "BIG ARCHIVE .TAR"),
            make_entry("d-big-case-split", "folder", &big_case_split_box),
        ];
        for idx in 0..6 {
            raw.push(make_entry(
                &format!("f-bad-{idx}"),
                "file",
                &format!("tampered_{idx}.obs-name-deadbeef"),
            ));
        }

        // Linux (case-sensitive, POSIX rules): all legitimate names restore verbatim!
        let (linux_children, linux_warns) =
            decode_folder_children_with_manifest(raw.clone(), &manifest, false, false);
        assert_eq!(
            linux_warns.len(),
            6,
            "expected 6 tampered traversal warnings"
        );
        let by_id = |list: &[DecodedFolderChild], id: &str| {
            list.iter().find(|c| c.box_entry.id == id).unwrap().clone()
        };
        assert_eq!(
            by_id(&linux_children, "f-svd-mapped").logical_name,
            "svd_v11_v1"
        );
        assert!(by_id(&linux_children, "f-svd-mapped")
            .fallback_warning
            .is_none());
        assert_eq!(
            by_id(&linux_children, "f-svd-clean").logical_name,
            "svd_v11_V1"
        );
        assert_eq!(
            by_id(&linux_children, "f-pair-1").logical_name,
            "Pair_Alpha.txt"
        );
        assert_eq!(
            by_id(&linux_children, "f-pair-2").logical_name,
            "pair_alpha.txt"
        );
        assert_eq!(
            by_id(&linux_children, "d-big-split").logical_name,
            "big archive.tar "
        );
        assert!(by_id(&linux_children, "d-big-split")
            .fallback_warning
            .is_none());
        assert_eq!(
            by_id(&linux_children, "d-big-case-split").logical_name,
            "big archive .tar"
        );
        assert!(by_id(&linux_children, "d-big-case-split")
            .fallback_warning
            .is_none());
        for (idx, bad) in ["", ".", "..", "../x", "a/b", "x\0y"].iter().enumerate() {
            let c = by_id(&linux_children, &format!("f-bad-{idx}"));
            assert_eq!(c.logical_name, *bad);
            assert!(is_traversal_unsafe_name(&c.logical_name));
        }

        // Windows (`case_insensitive_fs = true, windows_rules = true`):
        // - Unmapped `svd_v11_V1` wins; mapped `svd_v11_v1` falls back to `svd_box` with warning.
        // - `Pair_Alpha.txt` wins; `pair_alpha.txt` falls back to `pair_lower_box` with warning.
        // - Trailing-space split `big archive.tar ` falls back to `big_split_box` with 1 warning mentioning `big_mapped_base`.
        // - Case-colliding split `big archive .tar` falls back to `big_case_split_box` with 1 warning mentioning `big_case_base`.
        let (win_children, win_warns) =
            decode_folder_children_with_manifest(raw, &manifest, true, true);
        assert_eq!(win_warns.len(), 6);
        let svd_m = by_id(&win_children, "f-svd-mapped");
        assert_eq!(svd_m.logical_name, svd_box);
        assert!(svd_m
            .fallback_warning
            .as_deref()
            .unwrap()
            .contains("conflicts case-insensitively"));
        assert_eq!(
            by_id(&win_children, "f-svd-clean").logical_name,
            "svd_v11_V1"
        );

        assert_eq!(
            by_id(&win_children, "f-pair-1").logical_name,
            "Pair_Alpha.txt"
        );
        assert!(by_id(&win_children, "f-pair-1").fallback_warning.is_none());
        let pair_2 = by_id(&win_children, "f-pair-2");
        assert_eq!(pair_2.logical_name, pair_lower_box);
        assert!(pair_2.fallback_warning.is_some());

        let big_sp = by_id(&win_children, "d-big-split");
        assert_eq!(big_sp.logical_name, big_split_box);
        assert!(big_sp
            .fallback_warning
            .as_deref()
            .unwrap()
            .contains(&big_mapped_base));

        let big_case_sp = by_id(&win_children, "d-big-case-split");
        assert_eq!(big_case_sp.logical_name, big_case_split_box);
        assert!(big_case_sp
            .fallback_warning
            .as_deref()
            .unwrap()
            .contains(&big_case_base));
    }

    #[tokio::test]
    async fn test_download_and_parse_box_namemap_caps_and_cancel() {
        let server = MockServer::start().await;
        let cfg = BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(5),
        };
        let client = BoxApiClient::new(Arc::new(StaticMapAuth), cfg).unwrap();

        // 1. Pre-cancelled returns Cancelled with 0 HTTP calls.
        let cancel = CancelSignal::new();
        cancel.cancel();
        let entry = make_entry("nm-1", "file", BACKUP_NAMEMAP_FILENAME);
        let err = download_and_parse_box_namemap(&client, &entry, Some(&cancel))
            .await
            .unwrap_err();
        assert!(matches!(err, SafeNameMapError::Cancelled));

        // 2. Entry advertising size > MAX_BACKUP_NAMEMAP_BYTES fails immediately with 0 HTTP calls.
        let mut huge_entry = make_entry("nm-huge", "file", BACKUP_NAMEMAP_FILENAME);
        huge_entry.size = Some((MAX_BACKUP_NAMEMAP_BYTES + 1) as u64);
        let err = download_and_parse_box_namemap(&client, &huge_entry, None)
            .await
            .unwrap_err();
        assert!(matches!(err, SafeNameMapError::InvalidManifest(_)));

        // 3. Stream exceeding MAX_BACKUP_NAMEMAP_BYTES (even when `entry.size` is None) is aborted cleanly.
        let mut unknown_sz_entry = make_entry("nm-stream-big", "file", BACKUP_NAMEMAP_FILENAME);
        unknown_sz_entry.size = None;
        let oversized_body = vec![b' '; MAX_BACKUP_NAMEMAP_BYTES + 128];
        Mock::given(method("GET"))
            .and(path("/2.0/files/nm-stream-big/content"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(oversized_body))
            .mount(&server)
            .await;
        let err = download_and_parse_box_namemap(&client, &unknown_sz_entry, None)
            .await
            .unwrap_err();
        assert!(matches!(err, SafeNameMapError::InvalidManifest(_)));

        // 4. Unsupported schema version fails with InvalidManifest.
        Mock::given(method("GET"))
            .and(path("/2.0/files/nm-v2/content"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": 99,
                "app_version": "9.9.9",
                "updated_at": "2026-01-01T00:00:00Z",
                "entries": {}
            })))
            .mount(&server)
            .await;
        let v2_entry = make_entry("nm-v2", "file", BACKUP_NAMEMAP_FILENAME);
        let err = download_and_parse_box_namemap(&client, &v2_entry, None)
            .await
            .unwrap_err();
        assert!(matches!(err, SafeNameMapError::InvalidManifest(_)));
    }

    struct MockSidecarState {
        sidecar: Option<(String, String, u32, Vec<u8>)>, // (id, item_type, etag, bytes)
        extra_items: Vec<(String, String, String)>,      // (id, item_type, name)
        fail_first_version_412: bool,
        inject_race_409_on_new: Option<(String, Vec<u8>)>,
        uploads_new: usize,
        uploads_ver: usize,
        deletes: usize,
    }

    struct SidecarResponder {
        state: Arc<Mutex<MockSidecarState>>,
        folder_id: String,
    }

    fn extract_multipart_file_bytes(req: &Request) -> Vec<u8> {
        let ct = req
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .expect("content-type");
        let boundary = ct
            .split("boundary=")
            .nth(1)
            .expect("boundary")
            .trim()
            .trim_matches('"');
        let delim = format!("--{boundary}").into_bytes();
        let body = req.body.as_slice();
        let mut positions = Vec::new();
        let mut i = 0usize;
        while i + delim.len() <= body.len() {
            if &body[i..i + delim.len()] == delim.as_slice() {
                positions.push(i);
                i += delim.len();
            } else {
                i += 1;
            }
        }
        for w in positions.windows(2) {
            let part = &body[w[0] + delim.len()..w[1]];
            let part = part.strip_prefix(b"\r\n").unwrap_or(part);
            let part = part.strip_suffix(b"\r\n").unwrap_or(part);
            let Some(hdr_end) = part.windows(4).position(|x| x == b"\r\n\r\n") else {
                continue;
            };
            let hdrs = String::from_utf8_lossy(&part[..hdr_end]);
            if hdrs.contains("name=\"file\"") {
                return part[hdr_end + 4..].to_vec();
            }
        }
        panic!("missing file part in multipart upload");
    }

    impl Respond for SidecarResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let m = req.method.as_str();
            let p = req.url.path();
            let mut st = self.state.lock().unwrap();

            if m == "GET" && p == format!("/2.0/folders/{}/items", self.folder_id) {
                let mut entries = Vec::new();
                if let Some((ref id, ref item_type, etag, ref bytes)) = st.sidecar {
                    entries.push(serde_json::json!({
                        "type": item_type,
                        "id": id,
                        "name": BACKUP_NAMEMAP_FILENAME,
                        "size": bytes.len(),
                        "etag": etag.to_string(),
                        "item_status": "active"
                    }));
                }
                for (id, item_type, name) in &st.extra_items {
                    entries.push(serde_json::json!({
                        "type": item_type,
                        "id": id,
                        "name": name,
                        "size": 16,
                        "etag": "1",
                        "item_status": "active"
                    }));
                }
                return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "total_count": entries.len(),
                    "entries": entries
                }));
            }

            if m == "GET" && p.starts_with("/2.0/files/") && p.ends_with("/content") {
                let fid = p
                    .trim_start_matches("/2.0/files/")
                    .trim_end_matches("/content");
                if let Some((ref id, _, _, ref bytes)) = st.sidecar {
                    if id == fid {
                        return ResponseTemplate::new(200).set_body_bytes(bytes.clone());
                    }
                }
                return ResponseTemplate::new(404);
            }

            if m == "POST" && p == "/api/2.0/files/content" {
                st.uploads_new += 1;
                if let Some((race_id, race_bytes)) = st.inject_race_409_on_new.take() {
                    st.sidecar = Some((race_id.clone(), "file".to_string(), 1, race_bytes));
                    return ResponseTemplate::new(409).set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 409,
                        "code": "item_name_in_use",
                        "message": "Item already exists",
                        "context_info": {
                            "conflicts": [{
                                "type": "file",
                                "id": race_id,
                                "name": BACKUP_NAMEMAP_FILENAME
                            }]
                        }
                    }));
                }
                let bytes = extract_multipart_file_bytes(req);
                let id = "sc-1".to_string();
                st.sidecar = Some((id.clone(), "file".to_string(), 1, bytes.clone()));
                return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "type": "file",
                        "id": id,
                        "name": BACKUP_NAMEMAP_FILENAME,
                        "size": bytes.len(),
                        "etag": "1",
                        "item_status": "active"
                    }]
                }));
            }

            if m == "POST" && p.starts_with("/api/2.0/files/") && p.ends_with("/content") {
                st.uploads_ver += 1;
                let has_if_match = req.headers.get("if-match").is_some();
                if st.fail_first_version_412 && has_if_match {
                    st.fail_first_version_412 = false;
                    return ResponseTemplate::new(412).set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 412,
                        "code": "precondition_failed",
                        "message": "ETag mismatch"
                    }));
                }
                let bytes = extract_multipart_file_bytes(req);
                if let Some((ref id, _, ref mut etag, ref mut cur_bytes)) = st.sidecar {
                    *etag += 1;
                    *cur_bytes = bytes;
                    return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                        "entries": [{
                            "type": "file",
                            "id": id.clone(),
                            "name": BACKUP_NAMEMAP_FILENAME,
                            "size": cur_bytes.len(),
                            "etag": etag.to_string(),
                            "item_status": "active"
                        }]
                    }));
                }
                return ResponseTemplate::new(404);
            }

            if m == "DELETE" && p.starts_with("/2.0/files/") {
                st.deletes += 1;
                st.sidecar = None;
                return ResponseTemplate::new(204);
            }

            ResponseTemplate::new(404)
        }
    }

    #[tokio::test]
    async fn test_sync_box_folder_namemap_lifecycle_collisions_412_and_409_race() {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(MockSidecarState {
            sidecar: None,
            extra_items: Vec::new(),
            fail_first_version_412: false,
            inject_race_409_on_new: None,
            uploads_new: 0,
            uploads_ver: 0,
            deletes: 0,
        }));
        Mock::given(any())
            .respond_with(SidecarResponder {
                state: Arc::clone(&state),
                folder_id: "fld-1".to_string(),
            })
            .mount(&server)
            .await;

        let client = BoxApiClient::new(
            Arc::new(StaticMapAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();

        let tmp = TempDir::new().unwrap();
        let box_name_1 =
            encode_safe_box_name("Image Series Stitched ", ItemType::Folder, &HashSet::new());
        let mut expected_1 = BTreeMap::new();
        expected_1.insert(
            box_name_1.clone(),
            make_mapped_entry("Image Series Stitched ", ItemType::Folder),
        );

        // 1. Local sibling `.openboxsync-namemap.json` (any case) refuses with 0 Box calls!
        let local_clash_dir = tmp.path().join("clash");
        std::fs::create_dir_all(&local_clash_dir).unwrap();
        std::fs::write(local_clash_dir.join(".OPENBOXSYNC-NAMEMAP.JSON"), b"user").unwrap();
        let err = sync_box_folder_namemap(
            &client,
            "fld-1",
            Some(&local_clash_dir),
            "clash",
            &expected_1,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            SafeNameMapError::LocalSidecarCollision { .. }
        ));
        assert_eq!(state.lock().unwrap().uploads_new, 0);

        // 2. Upload new sidecar when absent.
        let clean_dir = tmp.path().join("clean");
        std::fs::create_dir_all(&clean_dir).unwrap();
        let out = sync_box_folder_namemap(
            &client,
            "fld-1",
            Some(&clean_dir),
            "clean",
            &expected_1,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            SidecarSyncOutcome::Uploaded {
                box_file_id: "sc-1".to_string(),
                entries: 1
            }
        );
        assert_eq!(state.lock().unwrap().uploads_new, 1);

        // 3. Re-sync with identical entries returns Unchanged with 0 upload calls!
        let out2 = sync_box_folder_namemap(
            &client,
            "fld-1",
            Some(&clean_dir),
            "clean",
            &expected_1,
            None,
        )
        .await
        .unwrap();
        assert_eq!(out2, SidecarSyncOutcome::Unchanged);
        assert_eq!(state.lock().unwrap().uploads_new, 1);
        assert_eq!(state.lock().unwrap().uploads_ver, 0);

        // 4. Changed entries updates atomically via upload_file_version, recovering from 412 If-Match mismatch!
        let box_name_2 = encode_safe_box_name("svd_v11_v1", ItemType::File, &HashSet::new());
        let mut expected_2 = expected_1.clone();
        expected_2.insert(box_name_2, make_mapped_entry("svd_v11_v1", ItemType::File));
        state.lock().unwrap().fail_first_version_412 = true;
        let out3 = sync_box_folder_namemap(
            &client,
            "fld-1",
            Some(&clean_dir),
            "clean",
            &expected_2,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            out3,
            SidecarSyncOutcome::Uploaded {
                box_file_id: "sc-1".to_string(),
                entries: 2
            }
        );
        assert_eq!(
            state.lock().unwrap().uploads_ver,
            2,
            "1 initial 412 + 1 fallback retry"
        );

        // 5. Empty expected_entries automatically trashes valid OpenBoxSync sidecar.
        let empty = BTreeMap::new();
        let out4 =
            sync_box_folder_namemap(&client, "fld-1", Some(&clean_dir), "clean", &empty, None)
                .await
                .unwrap();
        assert_eq!(out4, SidecarSyncOutcome::TrashedEmpty);
        assert_eq!(state.lock().unwrap().deletes, 1);

        // 6. Existing Box `.openboxsync-namemap.json` that is NOT valid namemap JSON ->
        //    RemoteNonSidecarCollision on BOTH overwrite AND trash (0 writes, 0 deletes)!
        {
            let mut st = state.lock().unwrap();
            st.sidecar = Some((
                "user-file-9".to_string(),
                "file".to_string(),
                1,
                br#"{"not":"an openboxsync namemap"}"#.to_vec(),
            ));
            st.uploads_ver = 0;
            st.deletes = 0;
        }
        let err_ow = sync_box_folder_namemap(
            &client,
            "fld-1",
            Some(&clean_dir),
            "clean",
            &expected_1,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err_ow,
            SafeNameMapError::RemoteNonSidecarCollision { .. }
        ));
        let err_trash =
            sync_box_folder_namemap(&client, "fld-1", Some(&clean_dir), "clean", &empty, None)
                .await
                .unwrap_err();
        assert!(matches!(
            err_trash,
            SafeNameMapError::RemoteNonSidecarCollision { .. }
        ));
        assert_eq!(state.lock().unwrap().uploads_ver, 0);
        assert_eq!(state.lock().unwrap().deletes, 0);

        // 7. Concurrent 409 Conflict race on upload_new_file:
        //    - If the racing file IS a valid OpenBoxSync namemap, updates it via upload_file_version cleanly!
        let older_manifest_bytes =
            serde_json::to_vec(&BackupNameMapManifest::new(expected_1.clone())).unwrap();
        {
            let mut st = state.lock().unwrap();
            st.sidecar = None;
            st.inject_race_409_on_new = Some(("sc-race".to_string(), older_manifest_bytes));
            st.uploads_ver = 0;
        }
        let out_race = sync_box_folder_namemap(
            &client,
            "fld-1",
            Some(&clean_dir),
            "clean",
            &expected_2,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            out_race,
            SidecarSyncOutcome::Uploaded {
                box_file_id: "sc-race".to_string(),
                entries: 2
            }
        );
        assert_eq!(state.lock().unwrap().uploads_ver, 1);

        //    - If the racing file is NOT a valid OpenBoxSync namemap, refuses with RemoteNonSidecarCollision!
        {
            let mut st = state.lock().unwrap();
            st.sidecar = None;
            st.inject_race_409_on_new =
                Some(("user-race".to_string(), b"plain user notes".to_vec()));
            st.uploads_ver = 0;
        }
        let err_race = sync_box_folder_namemap(
            &client,
            "fld-1",
            Some(&clean_dir),
            "clean",
            &expected_2,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err_race,
            SafeNameMapError::RemoteNonSidecarCollision { .. }
        ));
        assert_eq!(state.lock().unwrap().uploads_ver, 0);
    }

    #[test]
    fn test_build_expected_namemap_entries_composes_regular_and_split_items() {
        let store = StateStore::open_in_memory().unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "root-0".to_string(),
                name: "Backup".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: "/backup".to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-nm-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let mapped_folder =
            encode_safe_box_name("Image Series Stitched ", ItemType::Folder, &HashSet::new());
        let mapped_split_base =
            encode_safe_box_name("big archive.tar ", ItemType::File, &HashSet::new());
        let mapped_split_folder = crate::split_backup::split_folder_name_for(&mapped_split_base);

        let now = "2026-06-15T00:00:00Z".to_string();
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: "box-dir-1".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("root-0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Image Series Stitched ".to_string(),
                name: "Image Series Stitched ".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: Some(mapped_folder.clone()),
            })
            .unwrap();
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: "box-split-1".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("root-0".to_string()),
                item_type: ItemType::File,
                rel_path: "big archive.tar ".to_string(),
                name: "big archive.tar ".to_string(),
                size: 4096,
                sha1: Some("a".repeat(40)),
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: Some(mapped_split_base),
            })
            .unwrap();
        store
            .upsert_split_backup(&crate::db::UpsertSplitBackup {
                sync_root_id: root.id,
                rel_path: "big archive.tar ".to_string(),
                parent_box_id: "root-0".to_string(),
                split_folder_box_id: "box-split-1".to_string(),
                split_folder_name: mapped_split_folder.clone(),
                manifest_box_id: Some("m-1".to_string()),
                readme_box_id: Some("r-1".to_string()),
                total_size: 4096,
                part_size: 2048,
                whole_file_sha256: Some("b".repeat(64)),
                whole_file_sha1: Some("a".repeat(40)),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                state: crate::db::SplitBackupState::Committed,
                parts: Vec::new(),
            })
            .unwrap();

        let entries = build_expected_namemap_entries(&store, root.id, "root-0").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries.get(&mapped_folder).unwrap().original_name,
            "Image Series Stitched "
        );
        assert_eq!(
            entries.get(&mapped_split_folder).unwrap().original_name,
            "big archive.tar "
        );
        assert_eq!(
            entries.get(&mapped_split_folder).unwrap().item_type,
            ItemType::File
        );
        let manifest = BackupNameMapManifest::new(entries);
        assert!(manifest.validate_strict().is_ok());
    }

    #[tokio::test]
    async fn test_audit_regressions_collision_protection_and_keep_on_box_merge() {
        // 1. Linux exact-name collision protection:
        //    - Unmapped `"docs"` and `"report.txt"` must ALWAYS beat mapped entries claiming the
        //      same exact name (even if the mapped Box item sorts earlier by `box_id`).
        //    - Two mapped siblings claiming `"same.txt"` must not collide; the second falls back.
        //    - Mapped-to-fallback theft (`a_steal` claiming `b_bs.obs-name-22222222` while `b_bs`
        //      falls back because of `\`) must be blocked via `reserved_fallback_counts`.
        let mut entries = BTreeMap::new();
        entries.insert(
            "evil_dir.obs-name-11111111".to_string(),
            make_mapped_entry("docs", ItemType::Folder),
        );
        entries.insert(
            "evil_file.obs-name-22222222".to_string(),
            make_mapped_entry("report.txt", ItemType::File),
        );
        entries.insert(
            "dup_1.obs-name-33333333".to_string(),
            make_mapped_entry("same.txt", ItemType::File),
        );
        entries.insert(
            "dup_2.obs-name-44444444".to_string(),
            make_mapped_entry("same.txt", ItemType::File),
        );
        entries.insert(
            "a_steal.obs-name-55555555".to_string(),
            make_mapped_entry("b_bs.obs-name-66666666", ItemType::File),
        );
        entries.insert(
            "b_bs.obs-name-66666666".to_string(),
            make_mapped_entry("bad\\name", ItemType::File),
        );
        let manifest = BackupNameMapManifest::new(entries);

        let raw = vec![
            make_entry("a-evil-dir", "folder", "evil_dir.obs-name-11111111"),
            make_entry("z-real-docs", "folder", "docs"),
            make_entry("a-evil-file", "file", "evil_file.obs-name-22222222"),
            make_entry("z-real-report", "file", "report.txt"),
            make_entry("f-dup-1", "file", "dup_1.obs-name-33333333"),
            make_entry("f-dup-2", "file", "dup_2.obs-name-44444444"),
            make_entry("f-steal", "file", "a_steal.obs-name-55555555"),
            make_entry("f-bs", "file", "b_bs.obs-name-66666666"),
        ];
        let (linux_children, linux_warns) =
            decode_folder_children_with_manifest(raw, &manifest, false, false);
        assert!(linux_warns.is_empty());
        let by_id = |list: &[DecodedFolderChild], id: &str| {
            list.iter().find(|c| c.box_entry.id == id).unwrap().clone()
        };
        assert_eq!(by_id(&linux_children, "z-real-docs").logical_name, "docs");
        assert_eq!(
            by_id(&linux_children, "a-evil-dir").logical_name,
            "evil_dir.obs-name-11111111"
        );
        assert!(by_id(&linux_children, "a-evil-dir")
            .fallback_warning
            .is_some());
        assert_eq!(
            by_id(&linux_children, "z-real-report").logical_name,
            "report.txt"
        );
        assert_eq!(
            by_id(&linux_children, "a-evil-file").logical_name,
            "evil_file.obs-name-22222222"
        );
        assert!(by_id(&linux_children, "a-evil-file")
            .fallback_warning
            .is_some());
        assert_eq!(by_id(&linux_children, "f-dup-1").logical_name, "same.txt");
        assert_eq!(
            by_id(&linux_children, "f-dup-2").logical_name,
            "dup_2.obs-name-44444444"
        );
        assert!(by_id(&linux_children, "f-dup-2").fallback_warning.is_some());
        assert_eq!(
            by_id(&linux_children, "f-steal").logical_name,
            "a_steal.obs-name-55555555"
        );
        assert!(by_id(&linux_children, "f-steal").fallback_warning.is_some());
        assert_eq!(
            by_id(&linux_children, "f-bs").logical_name,
            "b_bs.obs-name-66666666"
        );
        assert!(by_id(&linux_children, "f-bs").fallback_warning.is_some());

        // 2. Unicode case folding on Windows (`Äpfel.txt` vs `äpfel.txt`): must collide case-insensitively!
        let mut uni_entries = BTreeMap::new();
        uni_entries.insert(
            "aepfel.obs-name-77777777.txt".to_string(),
            make_mapped_entry("äpfel.txt", ItemType::File),
        );
        let uni_manifest = BackupNameMapManifest::new(uni_entries);
        let uni_raw = vec![
            make_entry("u-mapped", "file", "aepfel.obs-name-77777777.txt"),
            make_entry("u-clean", "file", "Äpfel.txt"),
        ];
        let (win_uni, _) = decode_folder_children_with_manifest(uni_raw, &uni_manifest, true, true);
        assert_eq!(by_id(&win_uni, "u-clean").logical_name, "Äpfel.txt");
        assert_eq!(
            by_id(&win_uni, "u-mapped").logical_name,
            "aepfel.obs-name-77777777.txt"
        );
        assert!(by_id(&win_uni, "u-mapped").fallback_warning.is_some());

        // 3. Active-Box merge preservation: `sync_box_folder_namemap` must preserve existing
        //    manifest entries whose Box items are STILL active on Box (e.g. `KeepOnBox` / `.boxignore`),
        //    while pruning entries whose Box items are gone, and only trashing the sidecar once no
        //    mapped Box items remain active in the folder!
        let server = MockServer::start().await;
        let archived_box = encode_safe_box_name("archived .txt", ItemType::File, &HashSet::new());
        let deleted_box = encode_safe_box_name("deleted .txt", ItemType::File, &HashSet::new());
        let live_box = encode_safe_box_name("live .txt", ItemType::File, &HashSet::new());

        let mut initial_entries = BTreeMap::new();
        initial_entries.insert(
            archived_box.clone(),
            make_mapped_entry("archived .txt", ItemType::File),
        );
        initial_entries.insert(
            deleted_box.clone(),
            make_mapped_entry("deleted .txt", ItemType::File),
        );
        let initial_bytes =
            serde_json::to_vec(&BackupNameMapManifest::new(initial_entries)).unwrap();

        let state = Arc::new(Mutex::new(MockSidecarState {
            sidecar: Some(("sc-keep".to_string(), "file".to_string(), 1, initial_bytes)),
            extra_items: vec![
                (
                    "box-arch".to_string(),
                    "file".to_string(),
                    archived_box.clone(),
                ),
                ("box-live".to_string(), "file".to_string(), live_box.clone()),
            ],
            fail_first_version_412: false,
            inject_race_409_on_new: None,
            uploads_new: 0,
            uploads_ver: 0,
            deletes: 0,
        }));
        Mock::given(any())
            .respond_with(SidecarResponder {
                state: Arc::clone(&state),
                folder_id: "fld-keep".to_string(),
            })
            .mount(&server)
            .await;

        let client = BoxApiClient::new(
            Arc::new(StaticMapAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();

        let mut expected_live_only = BTreeMap::new();
        expected_live_only.insert(
            live_box.clone(),
            make_mapped_entry("live .txt", ItemType::File),
        );
        let out = sync_box_folder_namemap(&client, "fld-keep", None, "", &expected_live_only, None)
            .await
            .unwrap();
        assert_eq!(
            out,
            SidecarSyncOutcome::Uploaded {
                box_file_id: "sc-keep".to_string(),
                entries: 2,
            }
        );
        {
            let st = state.lock().unwrap();
            let raw_bytes = &st.sidecar.as_ref().unwrap().3;
            let parsed: BackupNameMapManifest = serde_json::from_slice(raw_bytes).unwrap();
            assert!(parsed.entries.contains_key(&live_box));
            assert!(
                parsed.entries.contains_key(&archived_box),
                "active archived Box item must be preserved in sidecar"
            );
            assert!(
                !parsed.entries.contains_key(&deleted_box),
                "deleted Box item must be pruned from sidecar"
            );
        }

        // Empty `expected` while `archived_box` is still active on Box (and `live_box` is removed):
        // must update sidecar down to 1 entry (`archived_box`) and NOT trash it!
        state
            .lock()
            .unwrap()
            .extra_items
            .retain(|(_, _, n)| n != &live_box);
        let empty = BTreeMap::new();
        let out_keep = sync_box_folder_namemap(&client, "fld-keep", None, "", &empty, None)
            .await
            .unwrap();
        assert_eq!(
            out_keep,
            SidecarSyncOutcome::Uploaded {
                box_file_id: "sc-keep".to_string(),
                entries: 1,
            }
        );
        assert_eq!(state.lock().unwrap().deletes, 0);

        // Once `archived_box` is gone from Box too, empty `expected` auto-trashes the sidecar.
        state.lock().unwrap().extra_items.clear();
        let out_trash = sync_box_folder_namemap(&client, "fld-keep", None, "", &empty, None)
            .await
            .unwrap();
        assert_eq!(out_trash, SidecarSyncOutcome::TrashedEmpty);
        assert_eq!(state.lock().unwrap().deletes, 1);
    }
}
