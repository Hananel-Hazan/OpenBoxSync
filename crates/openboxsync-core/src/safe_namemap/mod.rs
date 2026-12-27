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
mod tests;
