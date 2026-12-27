use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry};
use crate::db::{
    format_utc, ActivityLevel, ItemType, NewActivityEntry, SplitBackupPartRecord,
    SplitBackupRecord, SplitBackupState, StateStore, SyncState, TrackedItem, UpsertSplitBackup,
};
use crate::platform::{rename_with_lock_retry, to_os_fs_path};
use crate::reconciler::{BackupYieldProbe, CancelSignal};
use crate::transfers::{
    advise_std_file_dontneed, advise_std_file_sequential, boxpart_path_for,
    check_local_path_unchanged_before_commit, check_std_file_unchanged,
    compute_file_sha256_streaming, format_human_bytes, format_mtime_ns_rfc3339,
    open_regular_std_file_nofollow, parse_rfc3339_to_system_time,
    upload_file_range_smart_with_hashers, FastSha1, RangeUploadOutcome, RangeUploadRequest,
    SourceFileSnapshot, TransferConfig, TransferError, ACTIVITY_CATEGORY_FILE_UPLOADED,
    DEFAULT_HASH_BUFFER_BYTES,
};
use bytes::Bytes;
use chrono::Utc;
use futures_util::StreamExt;
use reqwest::StatusCode;
use ring::digest::{self as ring_digest, Context as RingDigestContext};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, Read as StdRead, Write as StdWrite};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::AsyncWriteExt;

/// Suffix appended to a file's Box name when storing an opt-in split backup folder on Box.
pub const SPLIT_BACKUP_FOLDER_SUFFIX: &str = ".openboxsync-split";

/// Filename of the atomic commit manifest uploaded **last** inside `<name>.openboxsync-split/`.
pub const SPLIT_BACKUP_MANIFEST_NAME: &str = "MANIFEST.json";

/// Filename of the human-readable rejoin instructions inside `<name>.openboxsync-split/`.
pub const SPLIT_BACKUP_RESTORE_README_NAME: &str = "RESTORE.txt";

/// Current schema version of [`SplitBackupManifest`].
pub const SPLIT_BACKUP_SCHEMA_VERSION: u32 = 1;

/// Default lower bound (`64 MiB`) for adaptive part sizing on real Box plans (`>= 128 MiB` cap).
pub const DEFAULT_MIN_SPLIT_PART_SIZE_BYTES: u64 = 64 * 1024 * 1024;

/// Default upper bound (`25 GiB`) for adaptive part sizing so even `150 GiB+` plans keep parts
/// resumable, memory-lean, and fast to incrementally update.
pub const DEFAULT_MAX_SPLIT_PART_SIZE_BYTES: u64 = 25 * 1024 * 1024 * 1024;

/// Minimum user-configurable `--part-size` override enforced by CLI/IPC (`1 MiB`).
pub const MIN_USER_SPLIT_PART_SIZE_BYTES: u64 = 1024 * 1024;

/// Maximum number of parts allowed in a single split backup folder (`10,000`).
pub const MAX_SPLIT_PARTS: usize = 10_000;

/// Maximum dynamic part-size halving steps when a shared-folder owner enforces a tighter upload
/// cap than the authenticated user's own account limit.
pub const MAX_PART_SIZE_STEP_DOWNS: usize = 10;

/// Hard upper bound (`16 MiB`) when downloading or reading a `MANIFEST.json` sidecar so a
/// corrupted or malicious file can never exhaust daemon/CLI RAM.
pub const MAX_SPLIT_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

/// Maximum Box filename length in Unicode scalar values (Box REST v2.0 limit).
const BOX_MAX_FILENAME_CHARS: usize = 255;

/// Per-root oversized-file handling policy for `BackupUploadOnly` roots (persisted in SQLite
/// `meta` under `oversized_file_policy:<root_id>`).
///
/// Strictly opt-in and `BackupUploadOnly`-only: `ActiveTwoWay`, `LowFreqClone`, and `OnlineOnly`
/// roots always behave as [`OversizedFilePolicy::Skip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OversizedFilePolicy {
    /// Default everywhere: skip files exceeding the Box single-file upload limit and record a
    /// `file_size_limit_exceeded` rejection (`O(1)` zero-overhead check, zero sidecars).
    #[default]
    Skip,
    /// Opt-in `BackupUploadOnly` mode: stream-split files exceeding the Box single-file limit
    /// directly from disk (`0 B` temp files) into `<effective_box_name>.openboxsync-split/`.
    Split {
        /// Optional explicit part size in bytes (`None` = adaptive from live Box `max_upload_size`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part_size_bytes: Option<u64>,
    },
}

impl OversizedFilePolicy {
    #[inline]
    pub const fn is_split(self) -> bool {
        matches!(self, Self::Split { .. })
    }

    #[inline]
    pub const fn override_part_size_bytes(self) -> Option<u64> {
        match self {
            Self::Skip => None,
            Self::Split { part_size_bytes } => part_size_bytes,
        }
    }

    pub fn as_meta_string(self) -> String {
        match self {
            Self::Skip => "skip".to_string(),
            Self::Split {
                part_size_bytes: None,
            } => "split".to_string(),
            Self::Split {
                part_size_bytes: Some(bytes),
            } => format!("split:{bytes}"),
        }
    }

    pub fn short_label(self) -> String {
        match self {
            Self::Skip => "skip (default)".to_string(),
            Self::Split {
                part_size_bytes: None,
            } => "split (adaptive)".to_string(),
            Self::Split {
                part_size_bytes: Some(bytes),
            } => format!("split ({} parts)", format_human_bytes(bytes)),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        if matches!(lower.as_str(), "skip" | "off" | "none" | "default") {
            return Some(Self::Skip);
        }
        if lower == "split" || lower == "split:auto" || lower == "split:adaptive" {
            return Some(Self::Split {
                part_size_bytes: None,
            });
        }
        if let Some(rest) = lower.strip_prefix("split:") {
            let bytes = parse_byte_size_spec(rest)?;
            return Some(Self::Split {
                part_size_bytes: Some(bytes),
            });
        }
        None
    }
}

/// Parses a positive human-readable byte size string such as `"64MiB"`, `"2GiB"`, `"10G"`,
/// `"500MB"`, or `"1073741824"`. Rejects zero, negative values, and overflows.
pub fn parse_byte_size_spec(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let digit_end = s
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b'.')
        .count();
    if digit_end == 0 {
        return None;
    }
    let num_part = &s[..digit_end];
    let unit_part = s[digit_end..].trim().to_ascii_lowercase();
    let mult: u128 = match unit_part.as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "ki" | "kib" => 1024,
        "m" | "mb" => 1_000_000,
        "mi" | "mib" => 1024 * 1024,
        "g" | "gb" => 1_000_000_000,
        "gi" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" => 1_000_000_000_000,
        "ti" | "tib" => 1024_u128 * 1024 * 1024 * 1024,
        _ => return None,
    };

    let bytes = if num_part.contains('.') {
        let val: f64 = num_part.parse().ok()?;
        if !val.is_finite() || val <= 0.0 {
            return None;
        }
        let scaled = val * (mult as f64);
        if !scaled.is_finite() || scaled < 1.0 || scaled > (u64::MAX as f64) {
            return None;
        }
        scaled.floor() as u64
    } else {
        let val: u128 = num_part.parse().ok()?;
        if val == 0 {
            return None;
        }
        let prod = val.checked_mul(mult)?;
        u64::try_from(prod).ok()?
    };

    (bytes > 0).then_some(bytes)
}

#[derive(Debug, Error)]
pub enum SplitBackupError {
    #[error("Box API error: {0}")]
    Api(#[from] BoxApiError),

    #[error("transfer error: {0}")]
    Transfer(#[from] TransferError),

    #[error("SQLite error: {0}")]
    Db(#[from] crate::db::DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid split backup manifest: {0}")]
    InvalidManifest(String),

    #[error("split backup checksum mismatch: {0}")]
    ChecksumMismatch(String),

    #[error("split backup part sizing failed: {0}")]
    InvalidPartSize(String),

    #[error("split backup cancelled")]
    Cancelled,
}

impl SplitBackupError {
    pub fn is_skippable_local_source_error(&self) -> bool {
        match self {
            Self::Transfer(t) => t.is_skippable_local_source_error(),
            Self::Io(e) => matches!(
                e.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::NotADirectory
            ),
            _ => false,
        }
    }
}

/// Computes the effective split part size in bytes from the live Box `max_upload_size`, the
/// target `file_size`, and an optional per-root user override.
///
/// Rules:
/// - Adaptive default (`override_part_size == None`): `<= 50%` of `max_upload_size`, bounded to
///   `[64 MiB, 25 GiB]` on real Box accounts (`max_upload_size >= 128 MiB`), aligned cleanly to
///   whole MiB boundaries. On synthetic tiny caps (`< 128 MiB`), scales cleanly to `<= 50%`.
/// - User override (`override_part_size == Some(req)`): clamped strictly to `<= 80%` of
///   `max_upload_size` (and strictly `< max_upload_size` whenever `max_upload_size >= 2`).
/// - Part count safety: ensures `ceil(file_size / part_size) <= MAX_SPLIT_PARTS` (bumping up to
///   the `80%` ceiling if necessary, or returning [`SplitBackupError::InvalidPartSize`] if even
///   the maximum allowed part size cannot fit the file in `MAX_SPLIT_PARTS` parts).
pub fn effective_split_part_size(
    max_upload_size: u64,
    file_size: u64,
    override_part_size: Option<u64>,
) -> Result<u64, SplitBackupError> {
    if max_upload_size < 2 {
        return Err(SplitBackupError::InvalidPartSize(format!(
            "Box single-file upload limit ({max_upload_size} bytes) is too small to split files"
        )));
    }
    let hard_ceiling = (max_upload_size.saturating_mul(80) / 100)
        .min(max_upload_size.saturating_sub(1))
        .max(1);
    let adaptive_half = (max_upload_size / 2).max(1);

    let mut chosen = match override_part_size {
        Some(req) if req > 0 => req.min(hard_ceiling),
        Some(_) => {
            return Err(SplitBackupError::InvalidPartSize(
                "split part size override must be greater than 0 bytes".to_string(),
            ));
        }
        None => {
            if max_upload_size >= DEFAULT_MIN_SPLIT_PART_SIZE_BYTES.saturating_mul(2) {
                let raw = adaptive_half.clamp(
                    DEFAULT_MIN_SPLIT_PART_SIZE_BYTES,
                    DEFAULT_MAX_SPLIT_PART_SIZE_BYTES,
                );
                // Align down to a clean 1 MiB boundary while keeping >= 64 MiB.
                let aligned = (raw / (1024 * 1024)) * (1024 * 1024);
                aligned.max(DEFAULT_MIN_SPLIT_PART_SIZE_BYTES)
            } else if adaptive_half >= 128 * 1024 {
                ((adaptive_half / (64 * 1024)) * (64 * 1024)).max(64 * 1024)
            } else {
                adaptive_half
            }
        }
    };

    chosen = chosen.min(hard_ceiling).max(1);

    if file_size > 0 {
        let min_for_part_cap = file_size.div_ceil(MAX_SPLIT_PARTS as u64);
        if min_for_part_cap > hard_ceiling {
            return Err(SplitBackupError::InvalidPartSize(format!(
                "file size {} requires more than {} parts even at maximum part size {}",
                format_human_bytes(file_size),
                MAX_SPLIT_PARTS,
                format_human_bytes(hard_ceiling)
            )));
        }
        if chosen < min_for_part_cap {
            chosen = min_for_part_cap;
        }
    }

    Ok(chosen)
}

/// Returns the deterministic part filename (`"part_0001.bin"`, ..., `"part_9999.bin"`, `"part_10000.bin"`).
pub fn split_part_filename(part_index_1based: u32) -> String {
    format!("part_{part_index_1based:04}.bin")
}

/// Returns `true` if `name` is a candidate split backup folder name (`<stem>.openboxsync-split`).
pub fn is_split_backup_folder_name(name: &str) -> bool {
    name.ends_with(SPLIT_BACKUP_FOLDER_SUFFIX) && name.len() > SPLIT_BACKUP_FOLDER_SUFFIX.len()
}

/// Returns `true` if `name` matches the `part_NNNN.bin` naming pattern inside a split folder.
pub fn is_split_part_filename(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("part_") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(".bin") else {
        return false;
    };
    digits.len() >= 4 && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Computes the Box folder name for a split-backed-up file, respecting Box's `255` UTF-8
/// character filename limit cleanly via deterministic SHA-256 truncation when needed.
pub fn split_folder_name_for(effective_box_name: &str) -> String {
    let suffix_chars = SPLIT_BACKUP_FOLDER_SUFFIX.chars().count();
    if effective_box_name.chars().count() + suffix_chars <= BOX_MAX_FILENAME_CHARS {
        return format!("{effective_box_name}{SPLIT_BACKUP_FOLDER_SUFFIX}");
    }
    let hash_hex = hex::encode(
        ring_digest::digest(&ring_digest::SHA256, effective_box_name.as_bytes()).as_ref(),
    );
    let short_tag = &hash_hex[..8];
    // Reserve `1` ('-') + `8` (hex) + `suffix_chars` (18) = 27 chars.
    let keep_chars = BOX_MAX_FILENAME_CHARS.saturating_sub(suffix_chars + 9);
    let prefix: String = effective_box_name.chars().take(keep_chars).collect();
    format!("{prefix}-{short_tag}{SPLIT_BACKUP_FOLDER_SUFFIX}")
}

/// Strictly validates a manifest `original_name` against path-traversal attacks from tampered
/// Box sidecars (rejects empty string, `.`, `..`, `/`, and NUL).
pub fn validate_manifest_original_name(name: &str) -> Result<(), SplitBackupError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(SplitBackupError::InvalidManifest(format!(
            "unsafe original_name '{name}'"
        )));
    }
    if name.contains('/') || name.contains('\0') {
        return Err(SplitBackupError::InvalidManifest(format!(
            "path-traversal or NUL character in original_name '{name}'"
        )));
    }
    Ok(())
}

/// Metadata entry for one contiguous byte range inside [`SplitBackupManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitBackupPartEntry {
    pub index: u32,
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub box_file_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
}

/// Atomic commit manifest (`MANIFEST.json`, schema version `1`) uploaded **last** into
/// `<effective_box_name>.openboxsync-split/`. Self-describing so disaster recovery never needs
/// OpenBoxSync's SQLite database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitBackupManifest {
    pub schema_version: u32,
    pub app_version: String,
    pub original_name: String,
    pub total_size: u64,
    pub part_size: u64,
    pub whole_file_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whole_file_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_modified_at: Option<String>,
    pub created_at: String,
    pub parts: Vec<SplitBackupPartEntry>,
}

fn is_valid_hex_digest(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl SplitBackupManifest {
    /// Strictly validates schema version, traversal safety, contiguous byte ranges, and digest
    /// formatting before any restore or verification operation trusts the manifest.
    pub fn validate(&self) -> Result<(), SplitBackupError> {
        if self.schema_version != SPLIT_BACKUP_SCHEMA_VERSION {
            return Err(SplitBackupError::InvalidManifest(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, SPLIT_BACKUP_SCHEMA_VERSION
            )));
        }
        validate_manifest_original_name(&self.original_name)?;
        if self.total_size == 0 {
            return Err(SplitBackupError::InvalidManifest(
                "total_size must be > 0".to_string(),
            ));
        }
        if self.part_size == 0 {
            return Err(SplitBackupError::InvalidManifest(
                "part_size must be > 0".to_string(),
            ));
        }
        if !is_valid_hex_digest(&self.whole_file_sha256, 64) {
            return Err(SplitBackupError::InvalidManifest(
                "whole_file_sha256 must be a 64-character hex digest".to_string(),
            ));
        }
        if let Some(ref sha1) = self.whole_file_sha1 {
            if !is_valid_hex_digest(sha1, 40) {
                return Err(SplitBackupError::InvalidManifest(
                    "whole_file_sha1 must be a 40-character hex digest".to_string(),
                ));
            }
        }
        if self.parts.is_empty() || self.parts.len() > MAX_SPLIT_PARTS {
            return Err(SplitBackupError::InvalidManifest(format!(
                "invalid part count {} (must be 1..={})",
                self.parts.len(),
                MAX_SPLIT_PARTS
            )));
        }
        let mut expected_offset = 0u64;
        let mut seen_part_names: HashSet<&str> = HashSet::with_capacity(self.parts.len());
        for (i, part) in self.parts.iter().enumerate() {
            let expected_index = (i + 1) as u32;
            if part.index != expected_index {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "expected part index {expected_index}, found {}",
                    part.index
                )));
            }
            if part.name.is_empty()
                || part.name == "."
                || part.name == ".."
                || part.name.contains('/')
                || part.name.contains('\\')
                || part.name.contains(':')
                || part.name.contains('\0')
                || part.name.bytes().any(|b| b < 0x20 || b == 0x7F)
                || crate::platform::validate_windows_component_name(&part.name).is_err()
            {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "unsafe part filename '{}'",
                    part.name
                )));
            }
            if !seen_part_names.insert(part.name.as_str()) {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "duplicate part filename '{}'",
                    part.name
                )));
            }
            if part.size == 0 {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "part {} ('{}') has zero size",
                    part.index, part.name
                )));
            }
            if part.offset != expected_offset {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "part {} ('{}') offset {} does not match expected contiguous offset {expected_offset}",
                    part.index, part.name, part.offset
                )));
            }
            if !is_valid_hex_digest(&part.sha256, 64) {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "part {} ('{}') sha256 must be a 64-character hex digest",
                    part.index, part.name
                )));
            }
            if let Some(ref s1) = part.sha1 {
                if !is_valid_hex_digest(s1, 40) {
                    return Err(SplitBackupError::InvalidManifest(format!(
                        "part {} ('{}') sha1 must be a 40-character hex digest",
                        part.index, part.name
                    )));
                }
            }
            expected_offset = expected_offset.checked_add(part.size).ok_or_else(|| {
                SplitBackupError::InvalidManifest("part sizes overflow u64".to_string())
            })?;
        }
        if expected_offset != self.total_size {
            return Err(SplitBackupError::InvalidManifest(format!(
                "sum of part sizes ({expected_offset}) does not match total_size ({})",
                self.total_size
            )));
        }
        Ok(())
    }
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn powershell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

/// Formats human-readable `RESTORE.txt` instructions stored inside `<name>.openboxsync-split/`.
pub fn format_split_restore_readme(manifest: &SplitBackupManifest) -> String {
    let safe_display_name: String = manifest
        .original_name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let sh_quoted = shell_single_quote(&safe_display_name);
    let ps_quoted = powershell_single_quote(&safe_display_name);
    let human_total = format_human_bytes(manifest.total_size);
    let human_part = format_human_bytes(manifest.part_size);
    let part_count = manifest.parts.len();
    let unix_join = if part_count <= 9_999 {
        format!("cat part_*.bin > {sh_quoted}")
    } else {
        format!("ls -v part_*.bin | xargs cat > {sh_quoted}")
    };
    format!(
        "OpenBoxSync Split Backup\n\
         ========================\n\
         \n\
         Original file : {safe_display_name}\n\
         Total size    : {human_total} ({} bytes)\n\
         Part size     : {human_part} ({part_count} parts)\n\
         SHA-256       : {}\n\
         Created (UTC) : {}\n\
         \n\
         This file exceeded the Box single-file upload limit, so OpenBoxSync split it into\n\
         sequential binary parts. MANIFEST.json is uploaded last as an atomic commit marker.\n\
         \n\
         How to restore:\n\
         \n\
         1. With OpenBoxSync (automatic streaming rejoin + SHA-256 verification):\n\
            openboxsync restore --box-folder-id <BACKUP_ROOT_ID> --target <RESTORE_DIR>\n\
            # Or restore just this split folder directly (local dir or box:<FOLDER_ID>):\n\
            openboxsync restore-split <THIS_FOLDER_OR_BOX_ID> --output {sh_quoted}\n\
         \n\
         2. Without OpenBoxSync on Linux / macOS (after downloading this folder from Box):\n\
            {unix_join}\n\
            sha256sum {sh_quoted}\n\
            # Verify the output matches: {}\n\
         \n\
         3. Without OpenBoxSync on Windows PowerShell (after downloading this folder from Box):\n\
            $out = [System.IO.File]::OpenWrite({ps_quoted})\n\
            Get-ChildItem part_*.bin | Sort-Object Name | ForEach-Object {{\n\
                $in = [System.IO.File]::OpenRead($_.FullName); $in.CopyTo($out); $in.Close()\n\
            }}\n\
            $out.Close()\n\
            Get-FileHash {ps_quoted} -Algorithm SHA256\n",
        manifest.total_size,
        manifest.whole_file_sha256,
        manifest.created_at,
        manifest.whole_file_sha256
    )
}

/// Request parameters for uploading or incrementally updating a split oversized backup file.
#[derive(Debug, Clone)]
pub struct SplitBackupUploadRequest<'a> {
    pub sync_root_id: i64,
    pub rel_path: &'a str,
    /// Effective Box parent folder ID where `<effective_box_name>.openboxsync-split/` lives.
    pub parent_folder_id: &'a str,
    /// Effective Box basename (defaults to the local basename; may be safe-mapped for
    /// Box-incompatible filenames).
    pub effective_box_name: &'a str,
    /// Exact original local filename stored in `MANIFEST.json`.
    pub original_name: &'a str,
    pub local_path: &'a Path,
    pub trust_inodes: bool,
    pub policy: OversizedFilePolicy,
    /// Effective Box single-file limit ceiling to size parts against (may be tightened reactively
    /// below the account's own cap when a shared folder owner returns HTTP 413).
    pub effective_max_upload_size: Option<u64>,
    pub content_modified_at: Option<&'a str>,
    pub cancel: Option<&'a CancelSignal>,
    pub yield_probe: Option<&'a BackupYieldProbe>,
}

/// Outcome returned by [`upload_split_backup`].
#[derive(Debug)]
pub enum SplitBackupUploadOutcome {
    /// All parts, `RESTORE.txt`, and `MANIFEST.json` committed cleanly on Box.
    Committed {
        tracked: Box<TrackedItem>,
        activity: Box<NewActivityEntry>,
        split_folder_box_id: String,
        part_size: u64,
        total_parts: usize,
        parts_uploaded: usize,
        parts_reused: usize,
    },
    /// Cooperative backup time-slice yield fired between parts; all completed parts are durably
    /// checkpointed in SQLite `split_backups` so the next turn resumes with zero wasted bytes.
    YieldedBetweenParts {
        completed_parts: usize,
        total_parts: usize,
    },
    /// A real local sibling or non-split Box item collides with `<name>.openboxsync-split`.
    NameConflict { message: String },
}

/// Source for standalone [`restore_split_backup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitRestoreSource {
    LocalDir(PathBuf),
    BoxFolder { folder_id: String },
}

/// Options for standalone [`restore_split_backup`].
#[derive(Debug, Clone)]
pub struct SplitRestoreOptions {
    pub source: SplitRestoreSource,
    /// Destination file path (required unless `verify_only == true`; if a directory is passed,
    /// the validated `manifest.original_name` is appended inside it).
    pub output_path: Option<PathBuf>,
    /// Verify manifest and part/output integrity with zero disk writes.
    pub verify_only: bool,
    /// Overwrite an existing file at `output_path` whose content differs from the manifest.
    pub overwrite: bool,
    pub cancel: Option<CancelSignal>,
}

/// Structured report returned by [`restore_split_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitRestoreReport {
    pub original_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    pub total_size: u64,
    pub part_size: u64,
    pub part_count: usize,
    pub whole_file_sha256: String,
    pub verify_only: bool,
    pub verified_ok: bool,
    pub bytes_restored: u64,
    pub skipped_already_verified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Bounded streaming chunk size (`4 MiB`) used when rejoining or verifying split backup parts.
const SPLIT_RESTORE_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// Returns `true` if `name` is one of the managed artifacts inside a `.openboxsync-split/` folder
/// (`MANIFEST.json`, `RESTORE.txt`, or `part_NNNN.bin`).
pub(crate) fn is_split_artifact_filename(name: &str) -> bool {
    name == SPLIT_BACKUP_MANIFEST_NAME
        || name == SPLIT_BACKUP_RESTORE_README_NAME
        || is_split_part_filename(name)
}

fn check_split_cancelled(cancel: Option<&CancelSignal>) -> Result<(), SplitBackupError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(SplitBackupError::Cancelled);
    }
    Ok(())
}

async fn run_cancellable_api<T, Fut>(
    cancel: Option<&CancelSignal>,
    fut: Fut,
) -> Result<T, SplitBackupError>
where
    Fut: std::future::Future<Output = Result<T, BoxApiError>>,
{
    check_split_cancelled(cancel)?;
    if let Some(sig) = cancel {
        tokio::select! {
            biased;
            _ = sig.cancelled() => Err(SplitBackupError::Cancelled),
            res = fut => res.map_err(SplitBackupError::Api),
        }
    } else {
        fut.await.map_err(SplitBackupError::Api)
    }
}

#[derive(Debug, Clone)]
struct ComputedPartHash {
    index: u32,
    name: String,
    offset: u64,
    size: u64,
    sha256: String,
}

#[derive(Debug, Clone)]
struct ComputedSplitFileHashes {
    whole_sha256: String,
    whole_sha1: String,
    parts: Vec<ComputedPartHash>,
}

struct SplitReadDontNeedGuard(fs::File);

impl Drop for SplitReadDontNeedGuard {
    fn drop(&mut self) {
        advise_std_file_dontneed(&self.0, 0, 0);
    }
}

async fn compute_file_split_hashes_streaming(
    local_path: &Path,
    rel_path: &str,
    expected: SourceFileSnapshot,
    part_size: u64,
    cancel: Option<&CancelSignal>,
) -> Result<ComputedSplitFileHashes, SplitBackupError> {
    if part_size == 0 {
        return Err(SplitBackupError::InvalidPartSize(
            "part_size must be > 0".to_string(),
        ));
    }
    let os_path = to_os_fs_path(local_path);
    let rel_owned = rel_path.to_string();
    let cancel_owned = cancel.cloned();
    tokio::task::spawn_blocking(
        move || -> Result<ComputedSplitFileHashes, SplitBackupError> {
            let (file, opened_snap) = open_regular_std_file_nofollow(&os_path)?;
            let unchanged = opened_snap.size == expected.size
                && opened_snap.mtime_ns == expected.mtime_ns
                && (expected.dev.is_none() || opened_snap.dev == expected.dev)
                && (expected.ino.is_none() || opened_snap.ino == expected.ino);
            if !unchanged {
                return Err(SplitBackupError::Transfer(
                    TransferError::LocalFileChangedDuringTransfer {
                        rel_path: rel_owned,
                        detail: "source file changed before split hash pass".to_string(),
                    },
                ));
            }
            let mut guard = SplitReadDontNeedGuard(file);
            let std_file = &mut guard.0;
            advise_std_file_sequential(std_file);

            let total_size = expected.size;
            let mut buf = vec![0u8; DEFAULT_HASH_BUFFER_BYTES];
            let mut whole_sha256 = RingDigestContext::new(&ring_digest::SHA256);
            let mut whole_sha1 = FastSha1::new();
            let mut parts = Vec::new();
            let mut offset = 0u64;
            let mut index = 1u32;

            while offset < total_size {
                if cancel_owned
                    .as_ref()
                    .is_some_and(CancelSignal::is_cancelled)
                {
                    return Err(SplitBackupError::Cancelled);
                }
                let part_len = (total_size - offset).min(part_size);
                let mut part_sha256 = RingDigestContext::new(&ring_digest::SHA256);
                let mut remaining = part_len;

                while remaining > 0 {
                    if cancel_owned
                        .as_ref()
                        .is_some_and(CancelSignal::is_cancelled)
                    {
                        return Err(SplitBackupError::Cancelled);
                    }
                    let to_read = (remaining as usize).min(buf.len());
                    let n = std_file.read(&mut buf[..to_read])?;
                    if n == 0 {
                        return Err(SplitBackupError::Transfer(
                            TransferError::LocalFileChangedDuringTransfer {
                                rel_path: rel_owned,
                                detail: format!(
                                    "source file truncated during split hash pass at offset {}",
                                    offset + (part_len - remaining)
                                ),
                            },
                        ));
                    }
                    let slice = &buf[..n];
                    whole_sha256.update(slice);
                    whole_sha1.update(slice);
                    part_sha256.update(slice);
                    remaining -= n as u64;
                }

                check_std_file_unchanged(std_file, &rel_owned, expected)?;
                advise_std_file_dontneed(std_file, offset, part_len);
                parts.push(ComputedPartHash {
                    index,
                    name: split_part_filename(index),
                    offset,
                    size: part_len,
                    sha256: hex::encode(part_sha256.finish().as_ref()),
                });
                offset += part_len;
                index += 1;
            }
            drop(guard);

            Ok(ComputedSplitFileHashes {
                whole_sha256: hex::encode(whole_sha256.finish().as_ref()),
                whole_sha1: hex::encode(whole_sha1.finalize().as_ref()),
                parts,
            })
        },
    )
    .await
    .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))?
}

async fn find_local_sibling_case_collision(
    local_path: &Path,
    split_folder_name: &str,
) -> Result<Option<String>, SplitBackupError> {
    let Some(parent) = local_path.parent() else {
        return Ok(None);
    };
    if parent.as_os_str().is_empty() {
        return Ok(None);
    }
    let parent_os = to_os_fs_path(parent);
    let target_name = split_folder_name.to_string();
    tokio::task::spawn_blocking(move || -> io::Result<Option<String>> {
        let rd = match fs::read_dir(&parent_os) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        for entry_res in rd {
            let entry = entry_res?;
            let fname = entry.file_name();
            let lossy = fname.to_string_lossy();
            if lossy.eq_ignore_ascii_case(&target_name) {
                return Ok(Some(lossy.into_owned()));
            }
        }
        Ok(None)
    })
    .await
    .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))?
    .map_err(SplitBackupError::Io)
}

async fn upload_or_update_split_sidecar_file(
    client: &BoxApiClient,
    split_folder_box_id: &str,
    file_name: &str,
    existing_file_id: Option<&str>,
    bytes: Bytes,
    cancel: Option<&CancelSignal>,
) -> Result<BoxEntry, SplitBackupError> {
    check_split_cancelled(cancel)?;
    if let Some(file_id) = existing_file_id {
        match run_cancellable_api(
            cancel,
            client.upload_file_version(file_id, file_name, bytes.clone(), None, None),
        )
        .await
        {
            Ok(entry) => return Ok(entry),
            Err(SplitBackupError::Api(BoxApiError::NotFound(_))) => {
                // Sidecar file was removed remotely; fall back to creating a fresh file.
            }
            Err(err) => return Err(err),
        }
    }

    match run_cancellable_api(
        cancel,
        client.upload_new_file(split_folder_box_id, file_name, bytes.clone(), None),
    )
    .await
    {
        Ok(entry) => Ok(entry),
        Err(SplitBackupError::Api(ref api_err))
            if api_err.is_item_name_in_use() || matches!(api_err, BoxApiError::Conflict { .. }) =>
        {
            let mut conflict_id: Option<String> = None;
            if let BoxApiError::Conflict { conflicts, .. } = api_err {
                if let Some(c) = conflicts
                    .iter()
                    .find(|c| c.item_type == "file" && !c.id.is_empty())
                {
                    conflict_id = Some(c.id.clone());
                }
            }
            if conflict_id.is_none() {
                let items =
                    run_cancellable_api(cancel, client.list_all_folder_items(split_folder_box_id))
                        .await?;
                conflict_id = items
                    .into_iter()
                    .find(|e| {
                        e.item_type == "file"
                            && e.item_status.as_deref().is_none_or(|s| s == "active")
                            && e.name.eq_ignore_ascii_case(file_name)
                    })
                    .map(|e| e.id);
            }
            let Some(found_id) = conflict_id else {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "conflict uploading '{file_name}' into split folder '{split_folder_box_id}', but existing item could not be located"
                )));
            };
            run_cancellable_api(
                cancel,
                client.upload_file_version(&found_id, file_name, bytes, None, None),
            )
            .await
        }
        Err(err) => Err(err),
    }
}

async fn run_cancellable_range_upload<F>(
    cancel: Option<&CancelSignal>,
    fut: F,
) -> Result<Result<(RangeUploadOutcome, Option<RingDigestContext>), TransferError>, SplitBackupError>
where
    F: std::future::Future<
        Output = Result<(RangeUploadOutcome, Option<RingDigestContext>), TransferError>,
    >,
{
    if let Some(sig) = cancel {
        if sig.is_cancelled() {
            return Err(SplitBackupError::Cancelled);
        }
        tokio::select! {
            biased;
            _ = sig.cancelled() => Err(SplitBackupError::Cancelled),
            res = fut => match res {
                Err(TransferError::Api(BoxApiError::Cancelled)) => Err(SplitBackupError::Cancelled),
                other => Ok(other),
            },
        }
    } else {
        match fut.await {
            Err(TransferError::Api(BoxApiError::Cancelled)) => Err(SplitBackupError::Cancelled),
            other => Ok(other),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn upload_single_split_part(
    client: &BoxApiClient,
    store: &Arc<StateStore>,
    req: &SplitBackupUploadRequest<'_>,
    transfer_cfg: &TransferConfig,
    split_folder_box_id: &str,
    part_name: &str,
    range_offset: u64,
    range_len: u64,
    pre_snap: SourceFileSnapshot,
    existing_target: Option<(String, Option<String>)>,
    whole_sha256_ctx: Option<RingDigestContext>,
    whole_sha1_ctx: Option<RingDigestContext>,
) -> Result<(RangeUploadOutcome, Option<RingDigestContext>), SplitBackupError> {
    check_split_cancelled(req.cancel)?;
    let session_rel_path = format!("{}#split:{part_name}", req.rel_path);
    let base_req = RangeUploadRequest {
        sync_root_id: req.sync_root_id,
        session_rel_path: &session_rel_path,
        parent_folder_id: split_folder_box_id,
        box_file_name: part_name,
        existing_file_id: None,
        if_match_etag: None,
        local_path: req.local_path,
        range_offset,
        range_len,
        expected_source_size: pre_snap.size,
        expected_source_mtime_ns: pre_snap.mtime_ns,
        expected_source_dev: pre_snap.dev,
        expected_source_ino: pre_snap.ino,
        content_modified_at: None,
    };

    if let Some((old_id, old_etag)) = existing_target {
        let first_req = RangeUploadRequest {
            existing_file_id: Some(&old_id),
            if_match_etag: old_etag.as_deref(),
            ..base_req
        };
        match run_cancellable_range_upload(
            req.cancel,
            upload_file_range_smart_with_hashers(
                client,
                store.as_ref(),
                Some(store),
                &first_req,
                transfer_cfg,
                whole_sha256_ctx.clone(),
                whole_sha1_ctx.clone(),
            ),
        )
        .await?
        {
            Ok(res) => return Ok(res),
            Err(TransferError::Api(BoxApiError::PreconditionFailed { .. }))
                if old_etag.is_some() =>
            {
                let retry_req = RangeUploadRequest {
                    existing_file_id: Some(&old_id),
                    if_match_etag: None,
                    ..base_req
                };
                match run_cancellable_range_upload(
                    req.cancel,
                    upload_file_range_smart_with_hashers(
                        client,
                        store.as_ref(),
                        Some(store),
                        &retry_req,
                        transfer_cfg,
                        whole_sha256_ctx.clone(),
                        whole_sha1_ctx.clone(),
                    ),
                )
                .await?
                {
                    Ok(res) => return Ok(res),
                    Err(TransferError::Api(BoxApiError::NotFound(_))) => {
                        // Fall through to brand-new file upload below.
                    }
                    Err(TransferError::Api(
                        api_err @ BoxApiError::FileSizeLimitExceeded { .. },
                    )) => {
                        return Err(SplitBackupError::Api(api_err));
                    }
                    Err(err) => return Err(SplitBackupError::Transfer(err)),
                }
            }
            Err(TransferError::Api(BoxApiError::NotFound(_))) => {
                // Old part file was removed remotely; fall through to brand-new file upload.
            }
            Err(TransferError::Api(api_err @ BoxApiError::FileSizeLimitExceeded { .. })) => {
                return Err(SplitBackupError::Api(api_err));
            }
            Err(err) => return Err(SplitBackupError::Transfer(err)),
        }
    }

    match run_cancellable_range_upload(
        req.cancel,
        upload_file_range_smart_with_hashers(
            client,
            store.as_ref(),
            Some(store),
            &base_req,
            transfer_cfg,
            whole_sha256_ctx.clone(),
            whole_sha1_ctx.clone(),
        ),
    )
    .await?
    {
        Ok(res) => Ok(res),
        Err(TransferError::Api(api_err @ BoxApiError::FileSizeLimitExceeded { .. })) => {
            Err(SplitBackupError::Api(api_err))
        }
        Err(TransferError::Api(ref api_err)) if api_err.is_item_name_in_use() => {
            let mut conflict_id: Option<String> = None;
            if let BoxApiError::Conflict { conflicts, .. } = api_err {
                if let Some(c) = conflicts
                    .iter()
                    .find(|c| c.item_type == "file" && !c.id.is_empty())
                {
                    conflict_id = Some(c.id.clone());
                }
            }
            if conflict_id.is_none() {
                let items = run_cancellable_api(
                    req.cancel,
                    client.list_all_folder_items(split_folder_box_id),
                )
                .await?;
                conflict_id = items
                    .into_iter()
                    .find(|e| {
                        e.item_type == "file"
                            && e.item_status.as_deref().is_none_or(|s| s == "active")
                            && e.name.eq_ignore_ascii_case(part_name)
                    })
                    .map(|e| e.id);
            }
            let Some(found_id) = conflict_id else {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "conflict uploading part '{part_name}' into split folder '{split_folder_box_id}', but existing item could not be located"
                )));
            };
            let update_req = RangeUploadRequest {
                existing_file_id: Some(&found_id),
                if_match_etag: None,
                ..base_req
            };
            run_cancellable_range_upload(
                req.cancel,
                upload_file_range_smart_with_hashers(
                    client,
                    store.as_ref(),
                    Some(store),
                    &update_req,
                    transfer_cfg,
                    whole_sha256_ctx,
                    whole_sha1_ctx,
                ),
            )
            .await?
            .map_err(|err| match err {
                TransferError::Api(api_err @ BoxApiError::FileSizeLimitExceeded { .. }) => {
                    SplitBackupError::Api(api_err)
                }
                other => SplitBackupError::Transfer(other),
            })
        }
        Err(err) => Err(SplitBackupError::Transfer(err)),
    }
}

async fn persist_split_backup_async(
    store: &Arc<StateStore>,
    input: UpsertSplitBackup,
) -> Result<SplitBackupRecord, SplitBackupError> {
    let st = Arc::clone(store);
    tokio::task::spawn_blocking(move || st.upsert_split_backup(&input))
        .await
        .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))?
        .map_err(SplitBackupError::Db)
}

/// Streams an oversized local file directly from disk (`0 B` temp files) into a self-describing
/// `<effective_box_name>.openboxsync-split/` folder on Box, checkpointing every part in SQLite
/// `split_backups`, diffing unchanged parts on edits, stepping down part sizes dynamically on
/// tighter shared-folder caps, and uploading `MANIFEST.json` last as an atomic commit marker.
pub async fn upload_split_backup(
    client: &BoxApiClient,
    store: &Arc<StateStore>,
    req: &SplitBackupUploadRequest<'_>,
    transfer_cfg: &TransferConfig,
) -> Result<SplitBackupUploadOutcome, SplitBackupError> {
    check_split_cancelled(req.cancel)?;
    validate_manifest_original_name(req.original_name)?;

    // 1. Open and snapshot the regular local file without following symlinks.
    let local_os_path = to_os_fs_path(req.local_path);
    let raw_snap = tokio::task::spawn_blocking(move || -> io::Result<SourceFileSnapshot> {
        let (_file, snap) = open_regular_std_file_nofollow(&local_os_path)?;
        Ok(snap)
    })
    .await
    .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))??;

    if raw_snap.size == 0 {
        return Err(SplitBackupError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot split empty file '{}'", req.rel_path),
        )));
    }

    let source_size = raw_snap.size;
    let source_mtime_ns = raw_snap.mtime_ns;
    let source_dev = req.trust_inodes.then_some(raw_snap.dev).flatten();
    let source_ino = req.trust_inodes.then_some(raw_snap.ino).flatten();
    let pre_snap = SourceFileSnapshot {
        size: source_size,
        mtime_ns: source_mtime_ns,
        dev: source_dev,
        ino: source_ino,
    };
    let content_modified_at = req
        .content_modified_at
        .map(str::to_string)
        .or_else(|| source_mtime_ns.and_then(format_mtime_ns_rfc3339));

    // 2. Local sibling collision guard: never create `<name>.openboxsync-split/` on Box if a
    //    local sibling already occupies that name (case-insensitively).
    let split_folder_name = split_folder_name_for(req.effective_box_name);
    if let Some(colliding) =
        find_local_sibling_case_collision(req.local_path, &split_folder_name).await?
    {
        return Ok(SplitBackupUploadOutcome::NameConflict {
            message: format!(
                "local sibling '{}' collides with split backup folder '{}'",
                colliding, split_folder_name
            ),
        });
    }

    // 3. Determine initial effective upload cap and adaptive/overridden part size.
    let effective_cap = match (
        req.effective_max_upload_size.filter(|&v| v > 0),
        client.cached_max_upload_size_bytes().filter(|&v| v > 0),
    ) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => source_size.saturating_sub(1).max(1),
    };
    let override_part_size = req.policy.override_part_size_bytes();
    let desired_part_size =
        effective_split_part_size(effective_cap, source_size, override_part_size)?;
    let hard_ceiling = (effective_cap.saturating_mul(80) / 100)
        .min(effective_cap.saturating_sub(1))
        .max(1);

    // 4. Load any existing `split_backups` record from SQLite.
    let existing_opt = {
        let st = Arc::clone(store);
        let root_id = req.sync_root_id;
        let rel = req.rel_path.to_string();
        tokio::task::spawn_blocking(move || st.get_split_backup_by_rel_path(root_id, &rel))
            .await
            .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))??
    };

    // 5. Verify existing Box split folder or create/adopt a clean split folder on Box.
    let mut existing_active: Option<SplitBackupRecord> = None;
    let mut split_folder_box_id: Option<String> = None;
    let mut manifest_box_id: Option<String> = None;
    let mut readme_box_id: Option<String> = None;
    let mut existing_box_files_by_name: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut prior_committed_part_ids: HashSet<String> = HashSet::new();

    if let Some(ex) = existing_opt {
        match run_cancellable_api(req.cancel, client.get_folder_info(&ex.split_folder_box_id)).await
        {
            Ok(info)
                if info.item_type == "folder"
                    && info.item_status.as_deref().is_none_or(|s| s == "active")
                    && info
                        .parent
                        .as_ref()
                        .is_none_or(|p| p.id == req.parent_folder_id) =>
            {
                split_folder_box_id = Some(ex.split_folder_box_id.clone());
                manifest_box_id = ex.manifest_box_id.clone();
                readme_box_id = ex.readme_box_id.clone();
                for p in &ex.parts {
                    if !p.box_file_id.is_empty() {
                        existing_box_files_by_name
                            .insert(p.name.clone(), (p.box_file_id.clone(), p.etag.clone()));
                        if ex.state == SplitBackupState::Committed {
                            prior_committed_part_ids.insert(p.box_file_id.clone());
                        }
                    }
                }
                existing_active = Some(ex);
            }
            Ok(_) | Err(SplitBackupError::Api(BoxApiError::NotFound(_))) => {
                // Split folder was trashed/deleted remotely; recreate cleanly below.
            }
            Err(err) => return Err(err),
        }
    }

    let split_folder_box_id = match split_folder_box_id {
        Some(id) => id,
        None => match run_cancellable_api(
            req.cancel,
            client.create_folder(req.parent_folder_id, &split_folder_name),
        )
        .await
        {
            Ok(created) => created.id,
            Err(SplitBackupError::Api(api_err))
                if api_err.is_item_name_in_use()
                    || matches!(api_err, BoxApiError::Conflict { .. }) =>
            {
                let parent_items = run_cancellable_api(
                    req.cancel,
                    client.list_all_folder_items(req.parent_folder_id),
                )
                .await?;
                let matched = parent_items.into_iter().find(|e| {
                    e.item_status.as_deref().is_none_or(|s| s == "active")
                        && e.name.eq_ignore_ascii_case(&split_folder_name)
                });
                let Some(conflict_entry) = matched else {
                    return Err(SplitBackupError::Api(api_err));
                };
                if conflict_entry.item_type != "folder" {
                    return Ok(SplitBackupUploadOutcome::NameConflict {
                        message: format!(
                            "existing Box file '{}' collides with split backup folder '{}'",
                            conflict_entry.name, split_folder_name
                        ),
                    });
                }
                // Never adopt a folder already tracked in SQLite as a regular user folder.
                let (tracked_opt, split_by_fid_opt) = {
                    let st = Arc::clone(store);
                    let fid = conflict_entry.id.clone();
                    tokio::task::spawn_blocking(move || {
                        Ok::<_, crate::db::DbError>((
                            st.get_tracked_item_by_box_id(&fid)?,
                            st.get_split_backup_by_folder_id(&fid)?,
                        ))
                    })
                    .await
                    .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))??
                };
                if tracked_opt.is_some() && split_by_fid_opt.is_none() {
                    return Ok(SplitBackupUploadOutcome::NameConflict {
                        message: format!(
                            "existing Box folder '{}' is already tracked as a regular folder",
                            conflict_entry.name
                        ),
                    });
                }
                let child_items = run_cancellable_api(
                    req.cancel,
                    client.list_all_folder_items(&conflict_entry.id),
                )
                .await?;
                let active_children: Vec<BoxEntry> = child_items
                    .into_iter()
                    .filter(|e| e.item_status.as_deref().is_none_or(|s| s == "active"))
                    .collect();
                let all_split_artifacts = active_children
                    .iter()
                    .all(|e| e.item_type == "file" && is_split_artifact_filename(&e.name));
                if !all_split_artifacts {
                    return Ok(SplitBackupUploadOutcome::NameConflict {
                        message: format!(
                            "existing Box folder '{}' contains non-split files and will not be overwritten",
                            conflict_entry.name
                        ),
                    });
                }
                for child in active_children {
                    if child.name == SPLIT_BACKUP_MANIFEST_NAME {
                        manifest_box_id = Some(child.id);
                    } else if child.name == SPLIT_BACKUP_RESTORE_README_NAME {
                        readme_box_id = Some(child.id);
                    } else if is_split_part_filename(&child.name) {
                        existing_box_files_by_name.insert(child.name, (child.id, child.etag));
                    }
                }
                conflict_entry.id
            }
            Err(err) => return Err(err),
        },
    };

    // 6. Decide initial part size and whether this run is Case A (incremental update),
    //    Case B (crash-resume), or Case C (fresh upload).
    let keep_existing_part_size = existing_active.as_ref().is_some_and(|ex| {
        ex.part_size > 0
            && ex.part_size <= hard_ceiling
            && source_size.div_ceil(ex.part_size) <= MAX_SPLIT_PARTS as u64
            && override_part_size.is_none_or(|ov| {
                let eff_ov = ov.min(hard_ceiling);
                if ex.state == SplitBackupState::Uploading {
                    ex.part_size <= eff_ov
                } else {
                    ex.part_size == eff_ov
                }
            })
    });
    let mut current_part_size = if keep_existing_part_size {
        existing_active.as_ref().unwrap().part_size
    } else {
        desired_part_size
    };

    let is_incremental_update = existing_active.as_ref().is_some_and(|ex| {
        ex.state == SplitBackupState::Committed
            || ex.total_size != source_size
            || ex.local_mtime_ns != source_mtime_ns
            || current_part_size != ex.part_size
    });
    let is_resume_uploading = existing_active.as_ref().is_some_and(|ex| {
        ex.state == SplitBackupState::Uploading
            && ex.total_size == source_size
            && ex.local_mtime_ns == source_mtime_ns
            && current_part_size == ex.part_size
    });

    // 7. Upload parts with dynamic step-down on tighter shared-folder owner 413 caps,
    //    per-part SQLite checkpointing, and cooperative yield between parts.
    for step_down in 0..=MAX_PART_SIZE_STEP_DOWNS {
        check_split_cancelled(req.cancel)?;
        let total_parts = source_size.div_ceil(current_part_size) as usize;
        if total_parts == 0 || total_parts > MAX_SPLIT_PARTS {
            return Err(SplitBackupError::InvalidPartSize(format!(
                "file size {} requires {total_parts} parts (max {MAX_SPLIT_PARTS})",
                format_human_bytes(source_size)
            )));
        }

        let mut completed_by_index: BTreeMap<u32, SplitBackupPartRecord> = BTreeMap::new();
        let mut parts_reused = 0usize;
        let mut parts_uploaded = 0usize;
        let mut precomputed_whole: Option<(String, String)> = None;
        let mut precomputed_part_sha256: HashMap<u32, String> = HashMap::new();
        let mut needs_resume_verify = false;

        if step_down == 0 && is_incremental_update {
            // Case A: Stream local file once, reuse every unchanged part (0 B uploaded!),
            // and upload only changed/added parts.
            let computed = compute_file_split_hashes_streaming(
                req.local_path,
                req.rel_path,
                pre_snap,
                current_part_size,
                req.cancel,
            )
            .await?;
            for cp in &computed.parts {
                precomputed_part_sha256.insert(cp.index, cp.sha256.clone());
            }
            let ex = existing_active.as_ref().unwrap();
            if ex.part_size == current_part_size {
                let prev_by_idx: HashMap<u32, &SplitBackupPartRecord> =
                    ex.parts.iter().map(|p| (p.index, p)).collect();
                for cp in &computed.parts {
                    if let Some(prev) = prev_by_idx.get(&cp.index) {
                        if prev.offset == cp.offset
                            && prev.size == cp.size
                            && prev.sha256.eq_ignore_ascii_case(&cp.sha256)
                            && !prev.box_file_id.is_empty()
                        {
                            completed_by_index.insert(cp.index, (*prev).clone());
                            parts_reused += 1;
                        }
                    }
                }
            }
            precomputed_whole = Some((computed.whole_sha256, computed.whole_sha1));
        } else if step_down == 0 && is_resume_uploading {
            // Case B: Crash-resume of an in-progress `Uploading` split backup.
            let ex = existing_active.as_ref().unwrap();
            for p in &ex.parts {
                if p.index >= 1 && (p.index as usize) <= total_parts && !p.box_file_id.is_empty() {
                    let expected_off = u64::from(p.index - 1) * current_part_size;
                    let expected_len = (source_size - expected_off).min(current_part_size);
                    if p.offset == expected_off && p.size == expected_len {
                        completed_by_index.insert(p.index, p.clone());
                    }
                }
            }
            parts_reused = completed_by_index.len();
            needs_resume_verify = !completed_by_index.is_empty();
        } else if step_down == 0 {
            // Case C: Brand-new split backup — persist folder ID right away for crash resilience.
            persist_split_backup_async(
                store,
                UpsertSplitBackup {
                    sync_root_id: req.sync_root_id,
                    rel_path: req.rel_path.to_string(),
                    parent_box_id: req.parent_folder_id.to_string(),
                    split_folder_box_id: split_folder_box_id.clone(),
                    split_folder_name: split_folder_name.clone(),
                    manifest_box_id: manifest_box_id.clone(),
                    readme_box_id: readme_box_id.clone(),
                    total_size: source_size,
                    part_size: current_part_size,
                    whole_file_sha256: None,
                    whole_file_sha1: None,
                    local_mtime_ns: source_mtime_ns,
                    local_dev: source_dev.map(|v| v as u64),
                    local_ino: source_ino.map(|v| v as u64),
                    state: SplitBackupState::Uploading,
                    parts: Vec::new(),
                },
            )
            .await?;
        }

        let mut whole_sha256_ctx = if precomputed_whole.is_none() && completed_by_index.is_empty() {
            Some(RingDigestContext::new(&ring_digest::SHA256))
        } else {
            None
        };
        let mut whole_sha1_ctx = if precomputed_whole.is_none() && completed_by_index.is_empty() {
            Some(RingDigestContext::new(
                &ring_digest::SHA1_FOR_LEGACY_USE_ONLY,
            ))
        } else {
            None
        };

        let mut stepped_down = false;
        for part_idx in 1..=(total_parts as u32) {
            check_split_cancelled(req.cancel)?;
            if completed_by_index.contains_key(&part_idx) {
                continue;
            }
            let offset = u64::from(part_idx - 1) * current_part_size;
            let len = (source_size - offset).min(current_part_size);
            let part_name = split_part_filename(part_idx);
            let existing_target = existing_box_files_by_name.get(&part_name).cloned();

            match upload_single_split_part(
                client,
                store,
                req,
                transfer_cfg,
                &split_folder_box_id,
                &part_name,
                offset,
                len,
                pre_snap,
                existing_target,
                whole_sha256_ctx.take(),
                whole_sha1_ctx.take(),
            )
            .await
            {
                Ok((outcome, next_w1)) => {
                    if let Some(expected_part_sha256) = precomputed_part_sha256.get(&part_idx) {
                        if !outcome
                            .part_sha256_hex
                            .eq_ignore_ascii_case(expected_part_sha256)
                        {
                            return Err(SplitBackupError::Transfer(
                                TransferError::LocalFileChangedDuringTransfer {
                                    rel_path: req.rel_path.to_string(),
                                    detail: format!(
                                        "part {} bytes changed between hash pass and upload",
                                        part_idx
                                    ),
                                },
                            ));
                        }
                    }
                    whole_sha256_ctx = outcome.whole_sha256_ctx;
                    whole_sha1_ctx = next_w1;
                    let part_rec = SplitBackupPartRecord {
                        index: part_idx,
                        name: part_name.clone(),
                        offset,
                        size: len,
                        sha256: outcome.part_sha256_hex,
                        sha1: Some(outcome.part_sha1_hex),
                        box_file_id: outcome.entry.id.clone(),
                        etag: outcome.entry.etag.clone(),
                    };
                    existing_box_files_by_name
                        .insert(part_name, (outcome.entry.id, outcome.entry.etag));
                    completed_by_index.insert(part_idx, part_rec);
                    parts_uploaded += 1;

                    // Checkpoint SQLite durably after EVERY uploaded part.
                    let checkpoint_parts: Vec<SplitBackupPartRecord> =
                        completed_by_index.values().cloned().collect();
                    persist_split_backup_async(
                        store,
                        UpsertSplitBackup {
                            sync_root_id: req.sync_root_id,
                            rel_path: req.rel_path.to_string(),
                            parent_box_id: req.parent_folder_id.to_string(),
                            split_folder_box_id: split_folder_box_id.clone(),
                            split_folder_name: split_folder_name.clone(),
                            manifest_box_id: manifest_box_id.clone(),
                            readme_box_id: readme_box_id.clone(),
                            total_size: source_size,
                            part_size: current_part_size,
                            whole_file_sha256: None,
                            whole_file_sha1: None,
                            local_mtime_ns: source_mtime_ns,
                            local_dev: source_dev.map(|v| v as u64),
                            local_ino: source_ino.map(|v| v as u64),
                            state: SplitBackupState::Uploading,
                            parts: checkpoint_parts,
                        },
                    )
                    .await?;

                    // Cooperative yield between parts (never interrupts mid-part HTTP upload, and
                    // does not yield once every part is already complete).
                    if completed_by_index.len() < total_parts {
                        check_split_cancelled(req.cancel)?;
                        if let Some(probe) = req.yield_probe {
                            if probe.should_yield() {
                                probe.mark_yielded();
                                return Ok(SplitBackupUploadOutcome::YieldedBetweenParts {
                                    completed_parts: completed_by_index.len(),
                                    total_parts,
                                });
                            }
                        }
                    }
                }
                Err(SplitBackupError::Api(api_err @ BoxApiError::FileSizeLimitExceeded { .. })) => {
                    let next_part_size = current_part_size / 2;
                    let can_step_down = step_down < MAX_PART_SIZE_STEP_DOWNS
                        && next_part_size > 0
                        && next_part_size < current_part_size
                        && source_size.div_ceil(next_part_size) <= MAX_SPLIT_PARTS as u64;
                    if !can_step_down {
                        return Err(SplitBackupError::Api(api_err));
                    }
                    tracing::warn!(
                        rel_path = req.rel_path,
                        split_folder_box_id = %split_folder_box_id,
                        old_part_size = current_part_size,
                        new_part_size = next_part_size,
                        step_down_attempt = step_down + 1,
                        error = %api_err,
                        "Box rejected split part due to tighter upload limit; stepping down part size"
                    );
                    // Clean up any uncommitted parts uploaded at the old incompatible part size.
                    for old_part in completed_by_index.values() {
                        if !prior_committed_part_ids.contains(&old_part.box_file_id) {
                            match client.delete_file(&old_part.box_file_id, None).await {
                                Ok(()) | Err(BoxApiError::NotFound(_)) => {
                                    existing_box_files_by_name.remove(&old_part.name);
                                }
                                Err(del_err) => {
                                    tracing::warn!(
                                        part_id = %old_part.box_file_id,
                                        part_name = %old_part.name,
                                        error = %del_err,
                                        "best-effort cleanup of oversized split part failed during step-down"
                                    );
                                }
                            }
                        }
                    }
                    current_part_size = next_part_size;
                    persist_split_backup_async(
                        store,
                        UpsertSplitBackup {
                            sync_root_id: req.sync_root_id,
                            rel_path: req.rel_path.to_string(),
                            parent_box_id: req.parent_folder_id.to_string(),
                            split_folder_box_id: split_folder_box_id.clone(),
                            split_folder_name: split_folder_name.clone(),
                            manifest_box_id: manifest_box_id.clone(),
                            readme_box_id: readme_box_id.clone(),
                            total_size: source_size,
                            part_size: current_part_size,
                            whole_file_sha256: None,
                            whole_file_sha1: None,
                            local_mtime_ns: source_mtime_ns,
                            local_dev: source_dev.map(|v| v as u64),
                            local_ino: source_ino.map(|v| v as u64),
                            state: SplitBackupState::Uploading,
                            parts: Vec::new(),
                        },
                    )
                    .await?;
                    stepped_down = true;
                    break;
                }
                Err(err) => return Err(err),
            }
        }

        if stepped_down {
            continue;
        }

        // 8. Finalize whole-file SHA-256 / SHA-1 and verify all parts before committing manifest.
        let (whole_file_sha256, whole_file_sha1) = if let Some((w256, w1)) = precomputed_whole {
            check_local_path_unchanged_before_commit(
                &to_os_fs_path(req.local_path),
                req.rel_path,
                pre_snap,
            )
            .await?;
            (w256, Some(w1))
        } else if let (false, Some(w256_ctx)) = (needs_resume_verify, whole_sha256_ctx) {
            check_local_path_unchanged_before_commit(
                &to_os_fs_path(req.local_path),
                req.rel_path,
                pre_snap,
            )
            .await?;
            let w256 = hex::encode(w256_ctx.finish().as_ref());
            let w1 = whole_sha1_ctx.map(|c| hex::encode(c.finish().as_ref()));
            (w256, w1)
        } else {
            // Resumed upload OR streaming whole-file digest context unavailable: compute
            // authoritative whole-file & per-part digests and verify EVERY part in
            // `completed_by_index` still matches the local file bytes before committing
            // `MANIFEST.json`.
            let computed = compute_file_split_hashes_streaming(
                req.local_path,
                req.rel_path,
                pre_snap,
                current_part_size,
                req.cancel,
            )
            .await?;
            for cp in &computed.parts {
                let matches = completed_by_index.get(&cp.index).is_some_and(|rec| {
                    rec.offset == cp.offset
                        && rec.size == cp.size
                        && rec.sha256.eq_ignore_ascii_case(&cp.sha256)
                });
                if !matches {
                    let existing_target = existing_box_files_by_name.get(&cp.name).cloned();
                    let (outcome, _) = upload_single_split_part(
                        client,
                        store,
                        req,
                        transfer_cfg,
                        &split_folder_box_id,
                        &cp.name,
                        cp.offset,
                        cp.size,
                        pre_snap,
                        existing_target,
                        None,
                        None,
                    )
                    .await?;
                    if !outcome.part_sha256_hex.eq_ignore_ascii_case(&cp.sha256) {
                        return Err(SplitBackupError::Transfer(
                            TransferError::LocalFileChangedDuringTransfer {
                                rel_path: req.rel_path.to_string(),
                                detail: format!(
                                    "part {} bytes changed during split verification re-upload",
                                    cp.index
                                ),
                            },
                        ));
                    }
                    let part_rec = SplitBackupPartRecord {
                        index: cp.index,
                        name: cp.name.clone(),
                        offset: cp.offset,
                        size: cp.size,
                        sha256: outcome.part_sha256_hex,
                        sha1: Some(outcome.part_sha1_hex),
                        box_file_id: outcome.entry.id.clone(),
                        etag: outcome.entry.etag.clone(),
                    };
                    existing_box_files_by_name
                        .insert(cp.name.clone(), (outcome.entry.id, outcome.entry.etag));
                    completed_by_index.insert(cp.index, part_rec);
                    parts_uploaded += 1;
                    parts_reused = parts_reused.saturating_sub(1);
                }
            }
            (computed.whole_sha256, Some(computed.whole_sha1))
        };

        let ordered_parts: Vec<SplitBackupPartRecord> = completed_by_index.into_values().collect();
        let created_at = format_utc(Utc::now());
        let manifest = SplitBackupManifest {
            schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
            app_version: crate::APP_VERSION.to_string(),
            original_name: req.original_name.to_string(),
            total_size: source_size,
            part_size: current_part_size,
            whole_file_sha256: whole_file_sha256.clone(),
            whole_file_sha1: whole_file_sha1.clone(),
            content_modified_at: content_modified_at.clone(),
            created_at,
            parts: ordered_parts
                .iter()
                .map(|p| SplitBackupPartEntry {
                    index: p.index,
                    name: p.name.clone(),
                    offset: p.offset,
                    size: p.size,
                    sha256: p.sha256.clone(),
                    box_file_id: Some(p.box_file_id.clone()),
                    sha1: p.sha1.clone(),
                })
                .collect(),
        };
        manifest.validate()?;

        // 9. Atomic commit sequence: upload `RESTORE.txt`, then upload `MANIFEST.json` LAST.
        let readme_bytes = Bytes::from(format_split_restore_readme(&manifest).into_bytes());
        let readme_entry = upload_or_update_split_sidecar_file(
            client,
            &split_folder_box_id,
            SPLIT_BACKUP_RESTORE_README_NAME,
            readme_box_id.as_deref(),
            readme_bytes,
            req.cancel,
        )
        .await?;
        readme_box_id = Some(readme_entry.id.clone());

        let manifest_json_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| SplitBackupError::InvalidManifest(e.to_string()))?;
        let manifest_entry = upload_or_update_split_sidecar_file(
            client,
            &split_folder_box_id,
            SPLIT_BACKUP_MANIFEST_NAME,
            manifest_box_id.as_deref(),
            Bytes::from(manifest_json_bytes),
            req.cancel,
        )
        .await?;
        manifest_box_id = Some(manifest_entry.id.clone());

        // 10. Delete obsolete tail parts on Box AFTER `MANIFEST.json` commit succeeded.
        let final_part_ids: HashSet<&str> = ordered_parts
            .iter()
            .map(|p| p.box_file_id.as_str())
            .collect();
        let mut obsolete_ids: Vec<String> = Vec::new();
        for (box_id, _) in existing_box_files_by_name.values() {
            if !final_part_ids.contains(box_id.as_str()) && !obsolete_ids.contains(box_id) {
                obsolete_ids.push(box_id.clone());
            }
        }
        for box_id in &prior_committed_part_ids {
            if !final_part_ids.contains(box_id.as_str()) && !obsolete_ids.contains(box_id) {
                obsolete_ids.push(box_id.clone());
            }
        }
        if existing_active.is_some() || step_down > 0 {
            // Best-effort prune any lingering obsolete `part_NNNN.bin` files left on Box after an
            // edit/shrink/resume or dynamic part-size step-down so manual `cat part_*.bin` joins
            // stay strictly consistent with `MANIFEST.json`.
            if let Ok(remote_items) = client.list_all_folder_items(&split_folder_box_id).await {
                for item in remote_items {
                    if item.item_type == "file"
                        && item.item_status.as_deref().is_none_or(|s| s == "active")
                        && is_split_part_filename(&item.name)
                        && !final_part_ids.contains(item.id.as_str())
                        && !obsolete_ids.contains(&item.id)
                    {
                        obsolete_ids.push(item.id);
                    }
                }
            }
        }
        for obsolete_id in obsolete_ids {
            match client.delete_file(&obsolete_id, None).await {
                Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                Err(err) => {
                    tracing::warn!(
                        rel_path = req.rel_path,
                        obsolete_part_id = %obsolete_id,
                        error = %err,
                        "failed to delete obsolete tail split part after manifest commit"
                    );
                }
            }
        }

        // 11. Persist `Committed` state in SQLite and return `TrackedItem` + `NewActivityEntry`.
        persist_split_backup_async(
            store,
            UpsertSplitBackup {
                sync_root_id: req.sync_root_id,
                rel_path: req.rel_path.to_string(),
                parent_box_id: req.parent_folder_id.to_string(),
                split_folder_box_id: split_folder_box_id.clone(),
                split_folder_name: split_folder_name.clone(),
                manifest_box_id: manifest_box_id.clone(),
                readme_box_id: readme_box_id.clone(),
                total_size: source_size,
                part_size: current_part_size,
                whole_file_sha256: Some(whole_file_sha256),
                whole_file_sha1: whole_file_sha1.clone(),
                local_mtime_ns: source_mtime_ns,
                local_dev: source_dev.map(|v| v as u64),
                local_ino: source_ino.map(|v| v as u64),
                state: SplitBackupState::Committed,
                parts: ordered_parts,
            },
        )
        .await?;

        let now_str = format_utc(Utc::now());
        let tracked = TrackedItem {
            box_id: split_folder_box_id.clone(),
            sync_root_id: req.sync_root_id,
            parent_box_id: Some(req.parent_folder_id.to_string()),
            item_type: ItemType::File,
            rel_path: req.rel_path.to_string(),
            name: req.original_name.to_string(),
            size: source_size as i64,
            sha1: whole_file_sha1,
            etag: manifest_entry.etag.clone(),
            remote_modified_at: manifest_entry.effective_modified_at().map(str::to_string),
            local_mtime_ns: source_mtime_ns,
            local_dev: source_dev,
            local_ino: source_ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_str.clone()),
            updated_at: now_str,
            remote_name: (req.effective_box_name != req.original_name)
                .then(|| req.effective_box_name.to_string()),
        };
        let activity = NewActivityEntry {
            level: ActivityLevel::Info,
            category: ACTIVITY_CATEGORY_FILE_UPLOADED.to_string(),
            sync_root_id: Some(req.sync_root_id),
            box_id: Some(split_folder_box_id.clone()),
            rel_path: Some(req.rel_path.to_string()),
            message: format!(
                "Uploaded split backup '{}' ({}, {} parts)",
                req.rel_path,
                format_human_bytes(source_size),
                total_parts
            ),
            details_json: Some(
                serde_json::json!({
                    "split_backup": true,
                    "split_folder_box_id": split_folder_box_id,
                    "size": source_size,
                    "part_size": current_part_size,
                    "total_parts": total_parts,
                    "parts_uploaded": parts_uploaded,
                    "parts_reused": parts_reused,
                })
                .to_string(),
            ),
        };
        return Ok(SplitBackupUploadOutcome::Committed {
            tracked: Box::new(tracked),
            activity: Box::new(activity),
            split_folder_box_id,
            part_size: current_part_size,
            total_parts,
            parts_uploaded,
            parts_reused,
        });
    }

    Err(SplitBackupError::InvalidPartSize(
        "exceeded maximum split part-size step-downs".to_string(),
    ))
}

/// Updates `MANIFEST.json` and `RESTORE.txt` inside an already-moved/renamed `.openboxsync-split/`
/// folder so SQLite-free restore recovers the new filename cleanly.
pub async fn update_split_backup_manifest_after_rename(
    client: &BoxApiClient,
    store: &StateStore,
    split_folder_box_id: &str,
    new_rel_path: &str,
    new_parent_box_id: &str,
    new_split_folder_name: &str,
    new_original_name: &str,
) -> Result<(), SplitBackupError> {
    validate_manifest_original_name(new_original_name)?;
    let Some(rec) = store.get_split_backup_by_folder_id(split_folder_box_id)? else {
        return Err(SplitBackupError::InvalidManifest(format!(
            "no split backup record found for Box folder '{split_folder_box_id}'"
        )));
    };

    let mut manifest_box_id = rec.manifest_box_id.clone();
    let mut readme_box_id = rec.readme_box_id.clone();

    if rec.state == SplitBackupState::Committed {
        let whole_sha256 = rec.whole_file_sha256.clone().ok_or_else(|| {
            SplitBackupError::InvalidManifest(format!(
                "committed split backup '{split_folder_box_id}' is missing whole_file_sha256"
            ))
        })?;
        let manifest = SplitBackupManifest {
            schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
            app_version: crate::APP_VERSION.to_string(),
            original_name: new_original_name.to_string(),
            total_size: rec.total_size,
            part_size: rec.part_size,
            whole_file_sha256: whole_sha256,
            whole_file_sha1: rec.whole_file_sha1.clone(),
            content_modified_at: rec.local_mtime_ns.and_then(format_mtime_ns_rfc3339),
            created_at: rec.created_at.clone(),
            parts: rec
                .parts
                .iter()
                .map(|p| SplitBackupPartEntry {
                    index: p.index,
                    name: p.name.clone(),
                    offset: p.offset,
                    size: p.size,
                    sha256: p.sha256.clone(),
                    box_file_id: Some(p.box_file_id.clone()),
                    sha1: p.sha1.clone(),
                })
                .collect(),
        };
        manifest.validate()?;

        let readme_bytes = Bytes::from(format_split_restore_readme(&manifest).into_bytes());
        let readme_entry = upload_or_update_split_sidecar_file(
            client,
            split_folder_box_id,
            SPLIT_BACKUP_RESTORE_README_NAME,
            readme_box_id.as_deref(),
            readme_bytes,
            None,
        )
        .await?;
        readme_box_id = Some(readme_entry.id);

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| SplitBackupError::InvalidManifest(e.to_string()))?;
        let manifest_entry = upload_or_update_split_sidecar_file(
            client,
            split_folder_box_id,
            SPLIT_BACKUP_MANIFEST_NAME,
            manifest_box_id.as_deref(),
            Bytes::from(manifest_bytes),
            None,
        )
        .await?;
        manifest_box_id = Some(manifest_entry.id);
    }

    if rec.rel_path != new_rel_path {
        let _ = store.delete_split_backup_by_rel_path(rec.sync_root_id, &rec.rel_path)?;
    }
    store.upsert_split_backup(&UpsertSplitBackup {
        sync_root_id: rec.sync_root_id,
        rel_path: new_rel_path.to_string(),
        parent_box_id: new_parent_box_id.to_string(),
        split_folder_box_id: split_folder_box_id.to_string(),
        split_folder_name: new_split_folder_name.to_string(),
        manifest_box_id,
        readme_box_id,
        total_size: rec.total_size,
        part_size: rec.part_size,
        whole_file_sha256: rec.whole_file_sha256,
        whole_file_sha1: rec.whole_file_sha1,
        local_mtime_ns: rec.local_mtime_ns,
        local_dev: rec.local_dev,
        local_ino: rec.local_ino,
        state: rec.state,
        parts: rec.parts,
    })?;
    Ok(())
}

/// Downloads, size-caps (`<= MAX_SPLIT_MANIFEST_BYTES`), parses, and strictly validates a Box
/// `MANIFEST.json` sidecar file.
pub(crate) async fn download_and_parse_box_split_manifest(
    client: &BoxApiClient,
    manifest_entry: &BoxEntry,
    cancel: Option<&CancelSignal>,
) -> Result<SplitBackupManifest, SplitBackupError> {
    check_split_cancelled(cancel)?;
    if let Some(sz) = manifest_entry.size {
        if sz > MAX_SPLIT_MANIFEST_BYTES as u64 {
            return Err(SplitBackupError::InvalidManifest(format!(
                "{SPLIT_BACKUP_MANIFEST_NAME} size ({sz} bytes) exceeds hard limit ({MAX_SPLIT_MANIFEST_BYTES} bytes)"
            )));
        }
    }
    let resp = run_cancellable_api(
        cancel,
        client.download_file_range(&manifest_entry.id, None, None),
    )
    .await?;
    if !resp.status().is_success() {
        return Err(SplitBackupError::InvalidManifest(format!(
            "failed to download {SPLIT_BACKUP_MANIFEST_NAME}: HTTP {}",
            resp.status().as_u16()
        )));
    }
    let mut buf = Vec::with_capacity(
        manifest_entry
            .size
            .unwrap_or(4096)
            .min(MAX_SPLIT_MANIFEST_BYTES as u64) as usize,
    );
    let mut stream = resp.bytes_stream();
    loop {
        let next_chunk = if let Some(sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(SplitBackupError::Cancelled),
                chunk = stream.next() => chunk,
            }
        } else {
            stream.next().await
        };
        let Some(chunk_res) = next_chunk else {
            break;
        };
        let chunk = chunk_res.map_err(|e| {
            SplitBackupError::Api(BoxApiError::Http(crate::box_api::sanitize_reqwest_error(
                &e, "",
            )))
        })?;
        client
            .bandwidth_limiter()
            .acquire_download(chunk.len())
            .await;
        if buf.len().saturating_add(chunk.len()) > MAX_SPLIT_MANIFEST_BYTES {
            return Err(SplitBackupError::InvalidManifest(format!(
                "{SPLIT_BACKUP_MANIFEST_NAME} exceeds hard limit ({MAX_SPLIT_MANIFEST_BYTES} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    let manifest: SplitBackupManifest = serde_json::from_slice(&buf)
        .map_err(|e| SplitBackupError::InvalidManifest(format!("invalid manifest JSON: {e}")))?;
    manifest.validate()?;
    Ok(manifest)
}

enum ExistingOutputCheck {
    Missing,
    VerifiedMatch,
    Differs(String),
    Symlink,
    NonRegular,
}

async fn check_existing_output_file(
    output_path: &Path,
    manifest: &SplitBackupManifest,
) -> Result<ExistingOutputCheck, SplitBackupError> {
    let os_path = to_os_fs_path(output_path);
    let meta = match tokio::fs::symlink_metadata(&os_path).await {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(ExistingOutputCheck::Missing);
        }
        Err(err) => return Err(SplitBackupError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Ok(ExistingOutputCheck::Symlink);
    }
    if !meta.file_type().is_file() {
        return Ok(ExistingOutputCheck::NonRegular);
    }
    if meta.len() != manifest.total_size {
        return Ok(ExistingOutputCheck::Differs(format!(
            "output size mismatch for '{}': expected {} bytes, found {} bytes",
            output_path.display(),
            manifest.total_size,
            meta.len()
        )));
    }
    let (actual_sha256, actual_size) =
        compute_file_sha256_streaming(output_path, SPLIT_RESTORE_CHUNK_BYTES as usize).await?;
    if actual_size == manifest.total_size
        && actual_sha256.eq_ignore_ascii_case(&manifest.whole_file_sha256)
    {
        Ok(ExistingOutputCheck::VerifiedMatch)
    } else {
        Ok(ExistingOutputCheck::Differs(format!(
            "output SHA-256 mismatch for '{}': expected {}, got {}",
            output_path.display(),
            manifest.whole_file_sha256,
            actual_sha256
        )))
    }
}

async fn resolve_restore_output_path(
    output_opt: Option<&Path>,
    manifest: &SplitBackupManifest,
    verify_only: bool,
) -> Result<(Option<PathBuf>, Vec<String>), SplitBackupError> {
    let Some(raw_out) = output_opt else {
        if verify_only {
            return Ok((None, Vec::new()));
        }
        return Err(SplitBackupError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output_path is required unless verify_only is true",
        )));
    };
    let os_out = to_os_fs_path(raw_out);
    match tokio::fs::symlink_metadata(&os_out).await {
        Ok(meta) if meta.file_type().is_symlink() => Err(SplitBackupError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refused to use symbolic link as output path: {}",
                raw_out.display()
            ),
        ))),
        Ok(meta) if meta.file_type().is_dir() => {
            let mut warnings = Vec::new();
            let (safe_name, warn_opt) = crate::restore::resolve_safe_restore_filename(
                &manifest.original_name,
                "restored.bin",
            )
            .map_err(SplitBackupError::InvalidManifest)?;
            if let Some(w) = warn_opt {
                warnings.push(w);
            }
            let joined = raw_out.join(safe_name);
            if let Ok(child_meta) = tokio::fs::symlink_metadata(to_os_fs_path(&joined)).await {
                if child_meta.file_type().is_symlink() {
                    return Err(SplitBackupError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "refused to overwrite symbolic link at output path: {}",
                            joined.display()
                        ),
                    )));
                }
            }
            Ok((Some(joined), warnings))
        }
        Ok(_) | Err(_) => Ok((Some(raw_out.to_path_buf()), Vec::new())),
    }
}

fn apply_manifest_mtime_blocking(path: &Path, content_modified_at: Option<&str>) {
    let Some(raw_ts) = content_modified_at else {
        return;
    };
    let Some(remote_mtime) = parse_rfc3339_to_system_time(raw_ts) else {
        tracing::warn!(
            path = %path.display(),
            timestamp = raw_ts,
            "failed to parse split manifest content_modified_at RFC3339 timestamp"
        );
        return;
    };
    let os_path = to_os_fs_path(path);
    if let Err(err) = fs::OpenOptions::new()
        .write(true)
        .open(&os_path)
        .and_then(|f| f.set_modified(remote_mtime))
    {
        tracing::warn!(
            path = %path.display(),
            timestamp = raw_ts,
            error = %err,
            "failed to apply split manifest content_modified_at mtime before rename"
        );
    }
}

/// Restores or verifies a split backup from either a local `.openboxsync-split/` directory or a
/// remote Box folder ID, streaming parts directly into `<output>.boxpart` with inline per-part
/// and whole-file SHA-256 verification and atomic rename.
pub async fn restore_split_backup(
    client: Option<&BoxApiClient>,
    opts: &SplitRestoreOptions,
) -> Result<SplitRestoreReport, SplitBackupError> {
    check_split_cancelled(opts.cancel.as_ref())?;
    match &opts.source {
        SplitRestoreSource::LocalDir(dir) => restore_split_backup_local(dir, opts).await,
        SplitRestoreSource::BoxFolder { folder_id } => {
            let client = client.ok_or_else(|| {
                SplitBackupError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Box API client is required when restoring from a Box folder",
                ))
            })?;
            restore_split_backup_box(client, folder_id, opts).await
        }
    }
}

async fn restore_split_backup_local(
    dir: &Path,
    opts: &SplitRestoreOptions,
) -> Result<SplitRestoreReport, SplitBackupError> {
    let manifest_path = dir.join(SPLIT_BACKUP_MANIFEST_NAME);
    let manifest_os = to_os_fs_path(&manifest_path);
    let manifest =
        tokio::task::spawn_blocking(move || -> Result<SplitBackupManifest, SplitBackupError> {
            let meta = fs::symlink_metadata(&manifest_os)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "{SPLIT_BACKUP_MANIFEST_NAME} is not a regular file"
                )));
            }
            if meta.len() > MAX_SPLIT_MANIFEST_BYTES as u64 {
                return Err(SplitBackupError::InvalidManifest(format!(
                "{SPLIT_BACKUP_MANIFEST_NAME} exceeds hard limit ({MAX_SPLIT_MANIFEST_BYTES} bytes)"
            )));
            }
            let (file, _) = open_regular_std_file_nofollow(&manifest_os)?;
            let mut raw = Vec::with_capacity((meta.len() as usize).min(MAX_SPLIT_MANIFEST_BYTES));
            file.take((MAX_SPLIT_MANIFEST_BYTES + 1) as u64)
                .read_to_end(&mut raw)?;
            if raw.len() > MAX_SPLIT_MANIFEST_BYTES {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "{SPLIT_BACKUP_MANIFEST_NAME} exceeds hard limit ({MAX_SPLIT_MANIFEST_BYTES} bytes)"
                )));
            }
            let m: SplitBackupManifest = serde_json::from_slice(&raw).map_err(|e| {
                SplitBackupError::InvalidManifest(format!("invalid manifest JSON: {e}"))
            })?;
            m.validate()?;
            Ok(m)
        })
        .await
        .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))??;

    let (resolved_out, warnings) =
        resolve_restore_output_path(opts.output_path.as_deref(), &manifest, opts.verify_only)
            .await?;
    let out_display = resolved_out
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    if opts.verify_only {
        if let Some(ref out_path) = resolved_out {
            match check_existing_output_file(out_path, &manifest).await? {
                ExistingOutputCheck::VerifiedMatch => {
                    return Ok(SplitRestoreReport {
                        original_name: manifest.original_name,
                        output_path: out_display,
                        total_size: manifest.total_size,
                        part_size: manifest.part_size,
                        part_count: manifest.parts.len(),
                        whole_file_sha256: manifest.whole_file_sha256,
                        verify_only: true,
                        verified_ok: true,
                        bytes_restored: 0,
                        skipped_already_verified: true,
                        warnings,
                    });
                }
                ExistingOutputCheck::Missing => {
                    return Err(SplitBackupError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("output file not found: {}", out_path.display()),
                    )));
                }
                ExistingOutputCheck::Symlink | ExistingOutputCheck::NonRegular => {
                    return Err(SplitBackupError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("output path is not a regular file: {}", out_path.display()),
                    )));
                }
                ExistingOutputCheck::Differs(msg) => {
                    return Err(SplitBackupError::ChecksumMismatch(msg));
                }
            }
        }

        // Verify every local part sequentially (0 disk writes, bounded 4 MiB RAM + DONTNEED).
        let dir_owned = dir.to_path_buf();
        let manifest_c = manifest.clone();
        let cancel_c = opts.cancel.clone();
        tokio::task::spawn_blocking(move || -> Result<(), SplitBackupError> {
            let mut buf = vec![0u8; SPLIT_RESTORE_CHUNK_BYTES as usize];
            let mut whole_sha256 = RingDigestContext::new(&ring_digest::SHA256);
            for part in &manifest_c.parts {
                if cancel_c.as_ref().is_some_and(CancelSignal::is_cancelled) {
                    return Err(SplitBackupError::Cancelled);
                }
                let part_os = to_os_fs_path(&dir_owned.join(&part.name));
                let (file, snap) = open_regular_std_file_nofollow(&part_os)?;
                if snap.size != part.size {
                    return Err(SplitBackupError::ChecksumMismatch(format!(
                        "part {} ('{}') size mismatch: expected {} bytes, found {} bytes",
                        part.index, part.name, part.size, snap.size
                    )));
                }
                let mut guard = SplitReadDontNeedGuard(file);
                let std_file = &mut guard.0;
                advise_std_file_sequential(std_file);
                let mut part_sha256 = RingDigestContext::new(&ring_digest::SHA256);
                let mut offset = 0u64;
                while offset < part.size {
                    if cancel_c.as_ref().is_some_and(CancelSignal::is_cancelled) {
                        return Err(SplitBackupError::Cancelled);
                    }
                    let want = ((part.size - offset) as usize).min(buf.len());
                    let n = std_file.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(SplitBackupError::ChecksumMismatch(format!(
                            "part {} ('{}') truncated at offset {offset}",
                            part.index, part.name
                        )));
                    }
                    part_sha256.update(&buf[..n]);
                    whole_sha256.update(&buf[..n]);
                    advise_std_file_dontneed(std_file, offset, n as u64);
                    offset += n as u64;
                }
                drop(guard);
                let actual_part_hex = hex::encode(part_sha256.finish().as_ref());
                if !actual_part_hex.eq_ignore_ascii_case(&part.sha256) {
                    return Err(SplitBackupError::ChecksumMismatch(format!(
                        "part {} ('{}') SHA-256 mismatch: expected {}, got {}",
                        part.index, part.name, part.sha256, actual_part_hex
                    )));
                }
            }
            let actual_whole_hex = hex::encode(whole_sha256.finish().as_ref());
            if !actual_whole_hex.eq_ignore_ascii_case(&manifest_c.whole_file_sha256) {
                return Err(SplitBackupError::ChecksumMismatch(format!(
                    "whole-file SHA-256 mismatch: expected {}, got {}",
                    manifest_c.whole_file_sha256, actual_whole_hex
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))??;

        return Ok(SplitRestoreReport {
            original_name: manifest.original_name,
            output_path: out_display,
            total_size: manifest.total_size,
            part_size: manifest.part_size,
            part_count: manifest.parts.len(),
            whole_file_sha256: manifest.whole_file_sha256,
            verify_only: true,
            verified_ok: true,
            bytes_restored: 0,
            skipped_already_verified: false,
            warnings,
        });
    }

    let out_path = resolved_out.expect("non-verify restore always resolves output_path");
    match check_existing_output_file(&out_path, &manifest).await? {
        ExistingOutputCheck::VerifiedMatch => {
            return Ok(SplitRestoreReport {
                original_name: manifest.original_name,
                output_path: out_display,
                total_size: manifest.total_size,
                part_size: manifest.part_size,
                part_count: manifest.parts.len(),
                whole_file_sha256: manifest.whole_file_sha256,
                verify_only: false,
                verified_ok: true,
                bytes_restored: 0,
                skipped_already_verified: true,
                warnings,
            });
        }
        ExistingOutputCheck::Symlink | ExistingOutputCheck::NonRegular => {
            return Err(SplitBackupError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "output path is a symlink or non-regular file: {}",
                    out_path.display()
                ),
            )));
        }
        ExistingOutputCheck::Differs(_) if !opts.overwrite => {
            return Err(SplitBackupError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "output file already exists with different content (pass overwrite to replace): {}",
                    out_path.display()
                ),
            )));
        }
        ExistingOutputCheck::Missing | ExistingOutputCheck::Differs(_) => {}
    }

    let dir_owned = dir.to_path_buf();
    let out_owned = out_path.clone();
    let manifest_c = manifest.clone();
    let cancel_c = opts.cancel.clone();
    tokio::task::spawn_blocking(move || -> Result<(), SplitBackupError> {
        let out_os = to_os_fs_path(&out_owned);
        if let Some(parent) = out_os.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let boxpart_path = boxpart_path_for(&out_owned);
        let boxpart_os = to_os_fs_path(&boxpart_path);
        if let Ok(m) = fs::symlink_metadata(&boxpart_os) {
            if m.file_type().is_symlink() {
                return Err(SplitBackupError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refused to overwrite symbolic link: {}",
                        boxpart_path.display()
                    ),
                )));
            }
        }

        let write_res: Result<(), SplitBackupError> = (|| {
            let mut out_opts = fs::OpenOptions::new();
            out_opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                out_opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut out_file = out_opts.open(&boxpart_os)?;
            let mut buf = vec![0u8; SPLIT_RESTORE_CHUNK_BYTES as usize];
            let mut whole_sha256 = RingDigestContext::new(&ring_digest::SHA256);
            let mut total_written = 0u64;

            for part in &manifest_c.parts {
                if cancel_c.as_ref().is_some_and(CancelSignal::is_cancelled) {
                    return Err(SplitBackupError::Cancelled);
                }
                let part_os = to_os_fs_path(&dir_owned.join(&part.name));
                let (file, snap) = open_regular_std_file_nofollow(&part_os)?;
                if snap.size != part.size {
                    return Err(SplitBackupError::ChecksumMismatch(format!(
                        "part {} ('{}') size mismatch: expected {} bytes, found {} bytes",
                        part.index, part.name, part.size, snap.size
                    )));
                }
                let mut guard = SplitReadDontNeedGuard(file);
                let std_file = &mut guard.0;
                advise_std_file_sequential(std_file);
                let mut part_sha256 = RingDigestContext::new(&ring_digest::SHA256);
                let mut offset = 0u64;
                while offset < part.size {
                    if cancel_c.as_ref().is_some_and(CancelSignal::is_cancelled) {
                        return Err(SplitBackupError::Cancelled);
                    }
                    let want = ((part.size - offset) as usize).min(buf.len());
                    let n = std_file.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(SplitBackupError::ChecksumMismatch(format!(
                            "part {} ('{}') truncated at offset {offset}",
                            part.index, part.name
                        )));
                    }
                    let slice = &buf[..n];
                    out_file.write_all(slice)?;
                    part_sha256.update(slice);
                    whole_sha256.update(slice);
                    advise_std_file_dontneed(std_file, offset, n as u64);
                    offset += n as u64;
                    total_written += n as u64;
                }
                drop(guard);
                let actual_part_hex = hex::encode(part_sha256.finish().as_ref());
                if !actual_part_hex.eq_ignore_ascii_case(&part.sha256) {
                    return Err(SplitBackupError::ChecksumMismatch(format!(
                        "part {} ('{}') SHA-256 mismatch: expected {}, got {}",
                        part.index, part.name, part.sha256, actual_part_hex
                    )));
                }
            }
            if total_written != manifest_c.total_size {
                return Err(SplitBackupError::ChecksumMismatch(format!(
                    "rejoined byte length ({total_written}) != manifest total_size ({})",
                    manifest_c.total_size
                )));
            }
            let actual_whole_hex = hex::encode(whole_sha256.finish().as_ref());
            if !actual_whole_hex.eq_ignore_ascii_case(&manifest_c.whole_file_sha256) {
                return Err(SplitBackupError::ChecksumMismatch(format!(
                    "whole-file SHA-256 mismatch: expected {}, got {}",
                    manifest_c.whole_file_sha256, actual_whole_hex
                )));
            }
            out_file.flush()?;
            out_file.sync_all()?;
            drop(out_file);

            apply_manifest_mtime_blocking(&boxpart_path, manifest_c.content_modified_at.as_deref());
            rename_with_lock_retry(&boxpart_os, &out_os)?;
            Ok(())
        })();

        if write_res.is_err() {
            let _ = crate::platform::remove_file_with_lock_retry(&boxpart_os);
        }
        write_res
    })
    .await
    .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))??;

    Ok(SplitRestoreReport {
        original_name: manifest.original_name,
        output_path: out_display,
        total_size: manifest.total_size,
        part_size: manifest.part_size,
        part_count: manifest.parts.len(),
        whole_file_sha256: manifest.whole_file_sha256,
        verify_only: false,
        verified_ok: true,
        bytes_restored: manifest.total_size,
        skipped_already_verified: false,
        warnings,
    })
}

async fn restore_split_backup_box(
    client: &BoxApiClient,
    folder_id: &str,
    opts: &SplitRestoreOptions,
) -> Result<SplitRestoreReport, SplitBackupError> {
    let entries = run_cancellable_api(
        opts.cancel.as_ref(),
        client.list_all_folder_items(folder_id),
    )
    .await?;
    let active_files: Vec<BoxEntry> = entries
        .into_iter()
        .filter(|e| e.item_type == "file" && e.item_status.as_deref().is_none_or(|s| s == "active"))
        .collect();
    let manifest_entry = active_files
        .iter()
        .find(|e| e.name == SPLIT_BACKUP_MANIFEST_NAME)
        .ok_or_else(|| {
            SplitBackupError::InvalidManifest(format!(
                "{SPLIT_BACKUP_MANIFEST_NAME} not found in Box folder '{folder_id}'"
            ))
        })?;
    let manifest =
        download_and_parse_box_split_manifest(client, manifest_entry, opts.cancel.as_ref()).await?;

    let (resolved_out, warnings) =
        resolve_restore_output_path(opts.output_path.as_deref(), &manifest, opts.verify_only)
            .await?;
    let out_display = resolved_out
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    if opts.verify_only {
        if let Some(ref out_path) = resolved_out {
            match check_existing_output_file(out_path, &manifest).await? {
                ExistingOutputCheck::VerifiedMatch => {
                    return Ok(SplitRestoreReport {
                        original_name: manifest.original_name,
                        output_path: out_display,
                        total_size: manifest.total_size,
                        part_size: manifest.part_size,
                        part_count: manifest.parts.len(),
                        whole_file_sha256: manifest.whole_file_sha256,
                        verify_only: true,
                        verified_ok: true,
                        bytes_restored: 0,
                        skipped_already_verified: true,
                        warnings,
                    });
                }
                ExistingOutputCheck::Missing => {
                    return Err(SplitBackupError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("output file not found: {}", out_path.display()),
                    )));
                }
                ExistingOutputCheck::Symlink | ExistingOutputCheck::NonRegular => {
                    return Err(SplitBackupError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("output path is not a regular file: {}", out_path.display()),
                    )));
                }
                ExistingOutputCheck::Differs(msg) => {
                    return Err(SplitBackupError::ChecksumMismatch(msg));
                }
            }
        }

        // Zero-download cloud integrity audit: verify every manifest part exists in the Box
        // folder listing with exact matching size and (when both present) exact matching SHA-1.
        let by_name: HashMap<&str, &BoxEntry> =
            active_files.iter().map(|e| (e.name.as_str(), e)).collect();
        for part in &manifest.parts {
            let Some(remote_entry) = by_name.get(part.name.as_str()) else {
                return Err(SplitBackupError::InvalidManifest(format!(
                    "missing split part '{}' in Box folder '{folder_id}'",
                    part.name
                )));
            };
            if remote_entry.size != Some(part.size) {
                return Err(SplitBackupError::ChecksumMismatch(format!(
                    "remote part '{}' size mismatch in Box folder '{folder_id}': expected {} bytes, found {:?} bytes",
                    part.name, part.size, remote_entry.size
                )));
            }
            if let (Some(expected_sha1), Some(remote_sha1)) =
                (part.sha1.as_deref(), remote_entry.sha1.as_deref())
            {
                if !remote_sha1.eq_ignore_ascii_case(expected_sha1) {
                    return Err(SplitBackupError::ChecksumMismatch(format!(
                        "remote part '{}' SHA-1 mismatch in Box folder '{folder_id}': expected {}, found {}",
                        part.name, expected_sha1, remote_sha1
                    )));
                }
            }
        }

        return Ok(SplitRestoreReport {
            original_name: manifest.original_name,
            output_path: out_display,
            total_size: manifest.total_size,
            part_size: manifest.part_size,
            part_count: manifest.parts.len(),
            whole_file_sha256: manifest.whole_file_sha256,
            verify_only: true,
            verified_ok: true,
            bytes_restored: 0,
            skipped_already_verified: false,
            warnings,
        });
    }

    let out_path = resolved_out.expect("non-verify restore always resolves output_path");
    match check_existing_output_file(&out_path, &manifest).await? {
        ExistingOutputCheck::VerifiedMatch => {
            return Ok(SplitRestoreReport {
                original_name: manifest.original_name,
                output_path: out_display,
                total_size: manifest.total_size,
                part_size: manifest.part_size,
                part_count: manifest.parts.len(),
                whole_file_sha256: manifest.whole_file_sha256,
                verify_only: false,
                verified_ok: true,
                bytes_restored: 0,
                skipped_already_verified: true,
                warnings,
            });
        }
        ExistingOutputCheck::Symlink | ExistingOutputCheck::NonRegular => {
            return Err(SplitBackupError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "output path is a symlink or non-regular file: {}",
                    out_path.display()
                ),
            )));
        }
        ExistingOutputCheck::Differs(_) if !opts.overwrite => {
            return Err(SplitBackupError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "output file already exists with different content (pass overwrite to replace): {}",
                    out_path.display()
                ),
            )));
        }
        ExistingOutputCheck::Missing | ExistingOutputCheck::Differs(_) => {}
    }

    let part_box_ids: HashMap<String, String> =
        active_files.into_iter().map(|e| (e.name, e.id)).collect();
    let bytes_restored = restore_split_backup_from_box_manifest(
        client,
        folder_id,
        &manifest,
        &part_box_ids,
        &out_path,
        opts.cancel.as_ref(),
    )
    .await?;

    Ok(SplitRestoreReport {
        original_name: manifest.original_name,
        output_path: out_display,
        total_size: manifest.total_size,
        part_size: manifest.part_size,
        part_count: manifest.parts.len(),
        whole_file_sha256: manifest.whole_file_sha256,
        verify_only: false,
        verified_ok: true,
        bytes_restored,
        skipped_already_verified: false,
        warnings,
    })
}

/// Streams and verifies a split backup directly from a pre-parsed Box [`SplitBackupManifest`] and
/// folder listing into `target_path` (shared seam used by `restore::execute_verified_restore`).
pub async fn restore_split_backup_from_box_manifest(
    client: &BoxApiClient,
    split_folder_id: &str,
    manifest: &SplitBackupManifest,
    part_box_ids: &std::collections::HashMap<String, String>,
    target_path: &Path,
    cancel: Option<&CancelSignal>,
) -> Result<u64, SplitBackupError> {
    check_split_cancelled(cancel)?;
    manifest.validate()?;

    let target_os = to_os_fs_path(target_path);
    if let Ok(meta) = tokio::fs::symlink_metadata(&target_os).await {
        if meta.file_type().is_symlink() {
            return Err(SplitBackupError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refused to overwrite symbolic link at target path: {}",
                    target_path.display()
                ),
            )));
        }
        if !meta.file_type().is_file() {
            return Err(SplitBackupError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "target path is a directory or non-regular file: {}",
                    target_path.display()
                ),
            )));
        }
    }

    // Resolve all part Box IDs strictly from the authoritative active folder listing (never from
    // untrusted `part.box_file_id` fields inside `MANIFEST.json`, preventing cross-folder ID redirection).
    let mut resolved_parts: Vec<(&SplitBackupPartEntry, String)> =
        Vec::with_capacity(manifest.parts.len());
    for part in &manifest.parts {
        let box_id = part_box_ids.get(&part.name).cloned().ok_or_else(|| {
            SplitBackupError::InvalidManifest(format!(
                "missing active Box file for part '{}' in split folder '{split_folder_id}'",
                part.name
            ))
        })?;
        resolved_parts.push((part, box_id));
    }

    if let Some(parent) = target_os.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let boxpart_path = boxpart_path_for(target_path);
    let boxpart_os = to_os_fs_path(&boxpart_path);
    if let Ok(meta) = tokio::fs::symlink_metadata(&boxpart_os).await {
        if meta.file_type().is_symlink() {
            return Err(SplitBackupError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refused to overwrite symbolic link at temp path: {}",
                    boxpart_path.display()
                ),
            )));
        }
    }

    let stream_result: Result<u64, SplitBackupError> = async {
        let mut out_opts = tokio::fs::OpenOptions::new();
        out_opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            out_opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut out_file = out_opts.open(&boxpart_os).await?;

        let mut whole_sha256 = RingDigestContext::new(&ring_digest::SHA256);
        let mut total_written = 0u64;
        let max_stream_attempts = client.config().max_retries.saturating_add(1).clamp(1, 6);

        for (part, box_id) in resolved_parts {
            check_split_cancelled(cancel)?;
            let mut part_sha256 = RingDigestContext::new(&ring_digest::SHA256);
            let mut part_offset = 0u64;

            while part_offset < part.size {
                check_split_cancelled(cancel)?;
                let want_len = (part.size - part_offset).min(SPLIT_RESTORE_CHUNK_BYTES);
                let end_inclusive = part_offset + want_len - 1;
                let mut attempt = 0usize;

                loop {
                    if part_offset > end_inclusive || part_offset >= part.size {
                        break;
                    }
                    let req_want_len = end_inclusive - part_offset + 1;
                    let resp = run_cancellable_api(
                        cancel,
                        client.download_file_byte_range(&box_id, part_offset, end_inclusive, None),
                    )
                    .await?;
                    let status = resp.status();
                    if status == StatusCode::RANGE_NOT_SATISFIABLE {
                        return Err(SplitBackupError::ChecksumMismatch(format!(
                            "part '{}' in split folder '{split_folder_id}' returned HTTP 416 at offset {part_offset} (expected {} bytes)",
                            part.name, part.size
                        )));
                    }
                    if status != StatusCode::PARTIAL_CONTENT && status != StatusCode::OK {
                        return Err(SplitBackupError::Api(BoxApiError::Api {
                            status: status.as_u16(),
                            code: None,
                            message: format!(
                                "unexpected HTTP {} downloading split part '{}'",
                                status.as_u16(),
                                part.name
                            ),
                            request_id: None,
                        }));
                    }

                    let mut stream = resp.bytes_stream();
                    let mut received_this_req = 0u64;
                    let mut resp_cursor = 0u64;
                    let mut stream_err: Option<String> = None;

                    loop {
                        let next_chunk = if let Some(sig) = cancel {
                            tokio::select! {
                                biased;
                                _ = sig.cancelled() => return Err(SplitBackupError::Cancelled),
                                chunk = stream.next() => chunk,
                            }
                        } else {
                            stream.next().await
                        };
                        let Some(chunk_res) = next_chunk else {
                            break;
                        };
                        let chunk = match chunk_res {
                            Ok(c) => c,
                            Err(e) => {
                                stream_err =
                                    Some(crate::box_api::sanitize_reqwest_error(&e, ""));
                                break;
                            }
                        };
                        client
                            .bandwidth_limiter()
                            .acquire_download(chunk.len())
                            .await;

                        if status == StatusCode::PARTIAL_CONTENT {
                            if received_this_req.saturating_add(chunk.len() as u64) > req_want_len {
                                return Err(SplitBackupError::ChecksumMismatch(format!(
                                    "part '{}' range response exceeded requested {req_want_len} bytes",
                                    part.name
                                )));
                            }
                            out_file.write_all(&chunk).await?;
                            part_sha256.update(&chunk);
                            whole_sha256.update(&chunk);
                            let n = chunk.len() as u64;
                            received_this_req += n;
                            part_offset += n;
                            total_written += n;
                        } else {
                            // Server ignored `Range` and returned `200 OK` for the whole part.
                            let chunk_start = resp_cursor;
                            let chunk_end = resp_cursor.saturating_add(chunk.len() as u64);
                            resp_cursor = chunk_end;
                            if chunk_end <= part_offset {
                                continue;
                            }
                            let slice_start = (part_offset - chunk_start) as usize;
                            let slice = &chunk[slice_start..];
                            let remaining = part.size.saturating_sub(part_offset);
                            if (slice.len() as u64) > remaining {
                                return Err(SplitBackupError::ChecksumMismatch(format!(
                                    "part '{}' returned more bytes than manifest size {}",
                                    part.name, part.size
                                )));
                            }
                            out_file.write_all(slice).await?;
                            part_sha256.update(slice);
                            whole_sha256.update(slice);
                            let n = slice.len() as u64;
                            received_this_req += n;
                            part_offset += n;
                            total_written += n;
                        }
                    }

                    if let Some(msg) = stream_err {
                        let _ = out_file.flush().await;
                        if attempt + 1 < max_stream_attempts {
                            let delay = client
                                .config()
                                .base_retry_delay
                                .saturating_mul(1u32 << attempt.min(5))
                                .min(Duration::from_secs(2));
                            tracing::warn!(
                                split_folder_id,
                                part_name = %part.name,
                                part_offset,
                                attempt = attempt + 1,
                                max_attempts = max_stream_attempts,
                                error = %msg,
                                "split part download stream interrupted; retrying via HTTP Range"
                            );
                            attempt += 1;
                            if !delay.is_zero() {
                                if let Some(sig) = cancel {
                                    tokio::select! {
                                        biased;
                                        _ = sig.cancelled() => return Err(SplitBackupError::Cancelled),
                                        _ = tokio::time::sleep(delay) => {}
                                    }
                                } else {
                                    tokio::time::sleep(delay).await;
                                }
                            }
                            if part_offset > end_inclusive || part_offset >= part.size {
                                break;
                            }
                            continue;
                        }
                        return Err(SplitBackupError::Api(BoxApiError::Http(msg)));
                    }

                    if status == StatusCode::OK && part_offset < part.size {
                        return Err(SplitBackupError::ChecksumMismatch(format!(
                            "part '{}' truncated: expected {} bytes, received {} bytes",
                            part.name, part.size, part_offset
                        )));
                    }
                    if status == StatusCode::PARTIAL_CONTENT && received_this_req == 0 {
                        return Err(SplitBackupError::ChecksumMismatch(format!(
                            "part '{}' returned 0 bytes for range starting at offset {part_offset}",
                            part.name
                        )));
                    }
                    break;
                }
            }

            let actual_part_hex = hex::encode(part_sha256.finish().as_ref());
            if !actual_part_hex.eq_ignore_ascii_case(&part.sha256) {
                return Err(SplitBackupError::ChecksumMismatch(format!(
                    "part {} ('{}') in split folder '{split_folder_id}' SHA-256 mismatch: expected {}, got {}",
                    part.index, part.name, part.sha256, actual_part_hex
                )));
            }
        }

        if total_written != manifest.total_size {
            return Err(SplitBackupError::ChecksumMismatch(format!(
                "rejoined byte length ({total_written}) != manifest total_size ({})",
                manifest.total_size
            )));
        }
        let actual_whole_hex = hex::encode(whole_sha256.finish().as_ref());
        if !actual_whole_hex.eq_ignore_ascii_case(&manifest.whole_file_sha256) {
            return Err(SplitBackupError::ChecksumMismatch(format!(
                "whole-file SHA-256 mismatch for '{}': expected {}, got {}",
                manifest.original_name, manifest.whole_file_sha256, actual_whole_hex
            )));
        }

        out_file.flush().await?;
        out_file.sync_all().await?;
        drop(out_file);

        let bp_for_mtime = boxpart_path.clone();
        let mtime_str = manifest.content_modified_at.clone();
        let bp_for_rename = boxpart_os.clone();
        let dst_for_rename = target_os.clone();
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            apply_manifest_mtime_blocking(&bp_for_mtime, mtime_str.as_deref());
            rename_with_lock_retry(&bp_for_rename, &dst_for_rename)
        })
        .await
        .map_err(|e| SplitBackupError::Io(io::Error::other(e.to_string())))??;

        Ok(total_written)
    }
    .await;

    if stream_result.is_err() {
        let bp_rm = boxpart_os.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = crate::platform::remove_file_with_lock_retry(&bp_rm);
        })
        .await;
    }
    stream_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::db::{NewSyncRoot, SyncMode};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use tempfile::TempDir;
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct StaticSplitAuth;

    #[async_trait]
    impl AuthProvider for StaticSplitAuth {
        fn provider_name(&self) -> &'static str {
            "static-split-test"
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

    #[derive(Clone)]
    struct MockItem {
        id: String,
        item_type: String,
        name: String,
        parent_id: String,
        bytes: Vec<u8>,
        etag: u32,
        trashed: bool,
    }

    struct MockBoxState {
        next_id: usize,
        items: HashMap<String, MockItem>,
        max_upload_bytes: Option<usize>,
        force_200_on_range: bool,
        events: Vec<String>,
        part_content_downloads: usize,
    }

    impl MockBoxState {
        fn new() -> Self {
            let mut items = HashMap::new();
            items.insert(
                "0".to_string(),
                MockItem {
                    id: "0".to_string(),
                    item_type: "folder".to_string(),
                    name: "All Files".to_string(),
                    parent_id: String::new(),
                    bytes: Vec::new(),
                    etag: 0,
                    trashed: false,
                },
            );
            Self {
                next_id: 1,
                items,
                max_upload_bytes: None,
                force_200_on_range: false,
                events: Vec::new(),
                part_content_downloads: 0,
            }
        }

        fn alloc_id(&mut self, prefix: &str) -> String {
            let id = format!("{prefix}-{}", self.next_id);
            self.next_id += 1;
            id
        }

        fn active_children(&self, parent_id: &str) -> Vec<&MockItem> {
            let mut out: Vec<&MockItem> = self
                .items
                .values()
                .filter(|it| !it.trashed && it.parent_id == parent_id)
                .collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            out
        }

        fn entry_json(item: &MockItem) -> serde_json::Value {
            if item.item_type == "folder" {
                serde_json::json!({
                    "id": item.id,
                    "type": "folder",
                    "name": item.name,
                    "etag": item.etag.to_string(),
                    "parent": { "id": item.parent_id, "type": "folder" },
                    "item_status": if item.trashed { "trashed" } else { "active" }
                })
            } else {
                let sha1 = hex::encode(FastSha1::digest(&item.bytes).as_ref());
                serde_json::json!({
                    "id": item.id,
                    "type": "file",
                    "name": item.name,
                    "size": item.bytes.len(),
                    "sha1": sha1,
                    "etag": item.etag.to_string(),
                    "parent": { "id": item.parent_id, "type": "folder" },
                    "modified_at": "2026-06-15T12:00:00Z",
                    "item_status": if item.trashed { "trashed" } else { "active" }
                })
            }
        }
    }

    fn parse_multipart_upload(req: &Request) -> (serde_json::Value, Vec<u8>) {
        let ct = req
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .expect("missing content-type");
        let boundary = ct
            .split("boundary=")
            .nth(1)
            .expect("missing boundary")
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
        let mut attrs: Option<serde_json::Value> = None;
        let mut file_bytes: Option<Vec<u8>> = None;
        for w in positions.windows(2) {
            let start = w[0] + delim.len();
            let end = w[1];
            let part = &body[start..end];
            let part = part.strip_prefix(b"\r\n").unwrap_or(part);
            let part = part.strip_suffix(b"\r\n").unwrap_or(part);
            let Some(hdr_end) = part.windows(4).position(|x| x == b"\r\n\r\n") else {
                continue;
            };
            let hdrs = String::from_utf8_lossy(&part[..hdr_end]);
            let payload = &part[hdr_end + 4..];
            if hdrs.contains("name=\"attributes\"") {
                attrs = Some(serde_json::from_slice(payload).expect("valid attributes JSON"));
            } else if hdrs.contains("name=\"file\"") {
                file_bytes = Some(payload.to_vec());
            }
        }
        (
            attrs.expect("attributes part"),
            file_bytes.expect("file part"),
        )
    }

    struct StatefulBoxResponder {
        state: Arc<Mutex<MockBoxState>>,
    }

    impl Respond for StatefulBoxResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let method = req.method.as_str();
            let p = req.url.path();
            let mut st = self.state.lock().unwrap();

            // Create folder: POST /2.0/folders
            if method == "POST" && p == "/2.0/folders" {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let name = body["name"].as_str().unwrap().to_string();
                let parent_id = body["parent"]["id"].as_str().unwrap().to_string();
                if let Some(existing) = st
                    .active_children(&parent_id)
                    .into_iter()
                    .find(|it| it.name.eq_ignore_ascii_case(&name))
                {
                    return ResponseTemplate::new(409).set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 409,
                        "code": "item_name_in_use",
                        "message": "Item with the same name already exists",
                        "context_info": {
                            "conflicts": [{
                                "type": existing.item_type,
                                "id": existing.id,
                                "name": existing.name
                            }]
                        }
                    }));
                }
                let id = st.alloc_id("dir");
                let item = MockItem {
                    id: id.clone(),
                    item_type: "folder".to_string(),
                    name: name.clone(),
                    parent_id,
                    bytes: Vec::new(),
                    etag: 0,
                    trashed: false,
                };
                let json = MockBoxState::entry_json(&item);
                st.items.insert(id, item);
                st.events.push(format!("create_folder:{name}"));
                return ResponseTemplate::new(201).set_body_json(json);
            }

            // List folder items: GET /2.0/folders/{id}/items
            if method == "GET" && p.starts_with("/2.0/folders/") && p.ends_with("/items") {
                let fid = p
                    .trim_start_matches("/2.0/folders/")
                    .trim_end_matches("/items");
                if st.items.get(fid).is_none_or(|f| f.trashed) {
                    return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                        "type": "error", "status": 404, "code": "not_found", "message": "not found"
                    }));
                }
                let entries: Vec<serde_json::Value> = st
                    .active_children(fid)
                    .into_iter()
                    .map(MockBoxState::entry_json)
                    .collect();
                return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "total_count": entries.len(),
                    "entries": entries
                }));
            }

            // Get folder info: GET /2.0/folders/{id}
            if method == "GET" && p.starts_with("/2.0/folders/") {
                let fid = p.trim_start_matches("/2.0/folders/");
                return match st.items.get(fid) {
                    Some(item) if !item.trashed && item.item_type == "folder" => {
                        ResponseTemplate::new(200).set_body_json(MockBoxState::entry_json(item))
                    }
                    _ => ResponseTemplate::new(404).set_body_json(serde_json::json!({
                        "type": "error", "status": 404, "code": "not_found", "message": "not found"
                    })),
                };
            }

            // Upload new file: POST /api/2.0/files/content
            if method == "POST" && p == "/api/2.0/files/content" {
                let (attrs, bytes) = parse_multipart_upload(req);
                let name = attrs["name"].as_str().unwrap().to_string();
                let parent_id = attrs["parent"]["id"].as_str().unwrap().to_string();
                if let Some(limit) = st.max_upload_bytes {
                    if bytes.len() > limit {
                        st.events.push(format!("reject_413:{name}:{}", bytes.len()));
                        return ResponseTemplate::new(413).set_body_json(serde_json::json!({
                            "type": "error",
                            "status": 413,
                            "code": "file_size_limit_exceeded",
                            "message": "File size exceeds shared folder owner limit"
                        }));
                    }
                }
                if let Some(existing) = st
                    .active_children(&parent_id)
                    .into_iter()
                    .find(|it| it.name.eq_ignore_ascii_case(&name))
                {
                    return ResponseTemplate::new(409).set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 409,
                        "code": "item_name_in_use",
                        "message": "Item already exists",
                        "context_info": {
                            "conflicts": [{
                                "type": existing.item_type,
                                "id": existing.id,
                                "name": existing.name
                            }]
                        }
                    }));
                }
                let id = st.alloc_id("file");
                let item = MockItem {
                    id: id.clone(),
                    item_type: "file".to_string(),
                    name: name.clone(),
                    parent_id,
                    bytes,
                    etag: 0,
                    trashed: false,
                };
                let json = MockBoxState::entry_json(&item);
                st.items.insert(id, item);
                st.events.push(format!("upload_new:{name}"));
                return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [json]
                }));
            }

            // Upload file version: POST /api/2.0/files/{id}/content
            if method == "POST" && p.starts_with("/api/2.0/files/") && p.ends_with("/content") {
                let fid = p
                    .trim_start_matches("/api/2.0/files/")
                    .trim_end_matches("/content");
                let (attrs, bytes) = parse_multipart_upload(req);
                let name = attrs["name"].as_str().unwrap_or("").to_string();
                if let Some(limit) = st.max_upload_bytes {
                    if bytes.len() > limit {
                        st.events.push(format!("reject_413:{name}:{}", bytes.len()));
                        return ResponseTemplate::new(413).set_body_json(serde_json::json!({
                            "type": "error",
                            "status": 413,
                            "code": "file_size_limit_exceeded",
                            "message": "File size exceeds shared folder owner limit"
                        }));
                    }
                }
                let Some(item) = st.items.get_mut(fid) else {
                    return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                        "type": "error", "status": 404, "code": "not_found", "message": "not found"
                    }));
                };
                if item.trashed {
                    return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                        "type": "error", "status": 404, "code": "not_found", "message": "trashed"
                    }));
                }
                item.bytes = bytes;
                item.etag += 1;
                if !name.is_empty() {
                    item.name = name.clone();
                }
                let nm = item.name.clone();
                let json = MockBoxState::entry_json(item);
                st.events.push(format!("upload_ver:{nm}"));
                return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [json]
                }));
            }

            // Delete file: DELETE /2.0/files/{id}
            if method == "DELETE" && p.starts_with("/2.0/files/") {
                let fid = p.trim_start_matches("/2.0/files/");
                let Some(item) = st.items.get_mut(fid) else {
                    return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                        "type": "error", "status": 404, "code": "not_found", "message": "not found"
                    }));
                };
                let nm = item.name.clone();
                item.trashed = true;
                st.events.push(format!("delete_file:{nm}"));
                return ResponseTemplate::new(204);
            }

            // Download file content: GET /2.0/files/{id}/content
            if method == "GET" && p.starts_with("/2.0/files/") && p.ends_with("/content") {
                let fid = p
                    .trim_start_matches("/2.0/files/")
                    .trim_end_matches("/content");
                let Some(item) = st.items.get(fid).cloned() else {
                    return ResponseTemplate::new(404);
                };
                if item.trashed {
                    return ResponseTemplate::new(404);
                }
                if is_split_part_filename(&item.name) {
                    st.part_content_downloads += 1;
                }
                if !st.force_200_on_range {
                    if let Some(range_hdr) = req.headers.get("range").and_then(|v| v.to_str().ok())
                    {
                        if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                            let parts: Vec<&str> = spec.split('-').collect();
                            let start: usize = parts[0].parse().unwrap_or(0);
                            let end_incl: usize = if parts.len() > 1 && !parts[1].is_empty() {
                                parts[1]
                                    .parse()
                                    .unwrap_or(item.bytes.len().saturating_sub(1))
                            } else {
                                item.bytes.len().saturating_sub(1)
                            };
                            if start >= item.bytes.len() {
                                return ResponseTemplate::new(416);
                            }
                            let clamped_end = end_incl.min(item.bytes.len() - 1);
                            let slice = item.bytes[start..=clamped_end].to_vec();
                            return ResponseTemplate::new(206)
                                .insert_header(
                                    "content-range",
                                    format!("bytes {start}-{clamped_end}/{}", item.bytes.len())
                                        .as_str(),
                                )
                                .set_body_bytes(slice);
                        }
                    }
                }
                return ResponseTemplate::new(200).set_body_bytes(item.bytes);
            }

            ResponseTemplate::new(404)
        }
    }

    async fn start_stateful_mock_box() -> (MockServer, Arc<Mutex<MockBoxState>>, BoxApiClient) {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(MockBoxState::new()));
        Mock::given(any())
            .respond_with(StatefulBoxResponder {
                state: Arc::clone(&state),
            })
            .mount(&server)
            .await;
        let client = BoxApiClient::new(
            Arc::new(StaticSplitAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 1,
                base_retry_delay: Duration::from_millis(2),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();
        (server, state, client)
    }

    fn make_backup_store_and_root(tmp: &TempDir) -> (Arc<StateStore>, i64) {
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Backup".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-split-unit".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        (store, root.id)
    }

    #[test]
    fn test_effective_split_part_size_across_plans_overrides_clamping_and_part_limits() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;

        // 250 MB Personal Free cap -> 50% = 125 MB -> aligned down to whole MiB (>= 64 MiB).
        let p_250mb = effective_split_part_size(250_000_000, 10 * GIB, None).unwrap();
        assert_eq!(p_250mb, 119 * MIB);
        assert!(p_250mb * 2 <= 250_000_000);

        // 5 GiB Business cap -> 2.5 GiB (2560 MiB).
        assert_eq!(
            effective_split_part_size(5 * GIB, 80 * GIB, None).unwrap(),
            2560 * MIB
        );

        // 15 GiB Business Plus cap -> 7.5 GiB (7680 MiB).
        assert_eq!(
            effective_split_part_size(15 * GIB, 80 * GIB, None).unwrap(),
            7680 * MIB
        );

        // 50 GiB Enterprise cap -> 25 GiB.
        assert_eq!(
            effective_split_part_size(50 * GIB, 150 * GIB, None).unwrap(),
            25 * GIB
        );

        // 150 GiB Enterprise Plus cap -> capped at 25 GiB default upper bound!
        assert_eq!(
            effective_split_part_size(150 * GIB, 500 * GIB, None).unwrap(),
            DEFAULT_MAX_SPLIT_PART_SIZE_BYTES
        );

        // Custom override <= 80% is honored verbatim.
        assert_eq!(
            effective_split_part_size(50 * GIB, 150 * GIB, Some(10 * GIB)).unwrap(),
            10 * GIB
        );

        // Custom override > 80% is strictly clamped to 80% of cap.
        assert_eq!(
            effective_split_part_size(50 * GIB, 150 * GIB, Some(49 * GIB)).unwrap(),
            40 * GIB
        );

        // Zero override rejected.
        assert!(matches!(
            effective_split_part_size(50 * GIB, 150 * GIB, Some(0)),
            Err(SplitBackupError::InvalidPartSize(_))
        ));

        // File requiring > MAX_SPLIT_PARTS at adaptive default auto-bumps up to 80% ceiling.
        let tiny_cap = 1000u64;
        let bumped = effective_split_part_size(tiny_cap, 7_000_000, None).unwrap();
        assert_eq!(bumped, 700);
        assert!(7_000_000u64.div_ceil(bumped) <= MAX_SPLIT_PARTS as u64);

        // File exceeding 80% ceiling * MAX_SPLIT_PARTS fails cleanly.
        assert!(matches!(
            effective_split_part_size(tiny_cap, 9_000_000, None),
            Err(SplitBackupError::InvalidPartSize(_))
        ));

        // Long filename truncation strictly fits Box's 255 UTF-8 char limit.
        let long_name = format!("{}.tar.zst", "α".repeat(250));
        let split_name = split_folder_name_for(&long_name);
        assert!(split_name.chars().count() <= 255);
        assert!(is_split_backup_folder_name(&split_name));

        // Manifest path-traversal validation.
        assert!(validate_manifest_original_name("../evil.bin").is_err());
        assert!(validate_manifest_original_name("a/b.bin").is_err());
        assert!(validate_manifest_original_name(".").is_err());
        assert!(validate_manifest_original_name("..").is_err());
        assert!(validate_manifest_original_name("").is_err());
        assert!(validate_manifest_original_name("ok\0bad").is_err());
        assert!(validate_manifest_original_name("BETSE_sim.zip").is_ok());
    }

    #[tokio::test]
    async fn test_upload_split_backup_fresh_incremental_edit_shrink_and_rename() {
        let (_server, state, client) = start_stateful_mock_box().await;
        let tmp = TempDir::new().unwrap();
        let (store, root_id) = make_backup_store_and_root(&tmp);
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        // 4-part file (4 * 1024 = 4096 bytes, part_size = 1024 via override).
        let mut payload: Vec<u8> = (0..4096usize).map(|i| ((i * 13 + 5) % 251) as u8).collect();
        let file_path = data_dir.join("sim.zip");
        fs::write(&file_path, &payload).unwrap();

        let transfer_cfg = TransferConfig {
            chunked_threshold_bytes: 1024 * 1024,
            ..TransferConfig::default()
        };

        // 1. Fresh upload: parts uploaded in order, RESTORE.txt next, MANIFEST.json LAST.
        let out1 = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "data/sim.zip",
                parent_folder_id: "0",
                effective_box_name: "sim.zip",
                original_name: "sim.zip",
                local_path: &file_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(1024),
                },
                effective_max_upload_size: Some(2048),
                content_modified_at: Some("2026-06-15T12:00:00Z"),
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        let split_folder_id = match out1 {
            SplitBackupUploadOutcome::Committed {
                tracked,
                activity,
                split_folder_box_id,
                part_size,
                total_parts,
                parts_uploaded,
                parts_reused,
            } => {
                assert_eq!(tracked.item_type, ItemType::File);
                assert_eq!(tracked.box_id, split_folder_box_id);
                assert_eq!(tracked.size, 4096);
                assert!(tracked.sha1.is_some());
                assert!(activity.message.contains("4 parts"));
                assert_eq!(part_size, 1024);
                assert_eq!(total_parts, 4);
                assert_eq!(parts_uploaded, 4);
                assert_eq!(parts_reused, 0);
                split_folder_box_id
            }
            other => panic!("expected Committed, got {other:?}"),
        };
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.events,
                vec![
                    "create_folder:sim.zip.openboxsync-split",
                    "upload_new:part_0001.bin",
                    "upload_new:part_0002.bin",
                    "upload_new:part_0003.bin",
                    "upload_new:part_0004.bin",
                    "upload_new:RESTORE.txt",
                    "upload_new:MANIFEST.json",
                ]
            );
        }

        // 2. 1-byte edit in part 2 -> parts 1, 3, 4 reused (0 B uploaded!), ONLY part 2 uploaded!
        payload[1500] ^= 0xFF;
        fs::write(&file_path, &payload).unwrap();
        state.lock().unwrap().events.clear();
        let out2 = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "data/sim.zip",
                parent_folder_id: "0",
                effective_box_name: "sim.zip",
                original_name: "sim.zip",
                local_path: &file_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(1024),
                },
                effective_max_upload_size: Some(2048),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        match out2 {
            SplitBackupUploadOutcome::Committed {
                total_parts,
                parts_uploaded,
                parts_reused,
                ..
            } => {
                assert_eq!(total_parts, 4);
                assert_eq!(parts_uploaded, 1);
                assert_eq!(parts_reused, 3);
            }
            other => panic!("expected Committed, got {other:?}"),
        }
        assert_eq!(
            state.lock().unwrap().events,
            vec![
                "upload_ver:part_0002.bin",
                "upload_ver:RESTORE.txt",
                "upload_ver:MANIFEST.json",
            ]
        );

        // 3. Shrink file from 4 parts to 2 parts (part 1 unchanged, part 2 modified) ->
        //    obsolete `part_0003.bin` and `part_0004.bin` deleted STRICTLY AFTER MANIFEST.json!
        let shrunk = &payload[..1800];
        fs::write(&file_path, shrunk).unwrap();
        state.lock().unwrap().events.clear();
        let out3 = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "data/sim.zip",
                parent_folder_id: "0",
                effective_box_name: "sim.zip",
                original_name: "sim.zip",
                local_path: &file_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(1024),
                },
                effective_max_upload_size: Some(2048),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        match out3 {
            SplitBackupUploadOutcome::Committed {
                total_parts,
                parts_uploaded,
                parts_reused,
                ..
            } => {
                assert_eq!(total_parts, 2);
                assert_eq!(parts_uploaded, 1);
                assert_eq!(parts_reused, 1);
            }
            other => panic!("expected Committed, got {other:?}"),
        }
        {
            let st = state.lock().unwrap();
            let manifest_pos = st
                .events
                .iter()
                .position(|e| e == "upload_ver:MANIFEST.json")
                .unwrap();
            let del3_pos = st
                .events
                .iter()
                .position(|e| e == "delete_file:part_0003.bin")
                .unwrap();
            let del4_pos = st
                .events
                .iter()
                .position(|e| e == "delete_file:part_0004.bin")
                .unwrap();
            assert!(del3_pos > manifest_pos && del4_pos > manifest_pos);
        }

        // 4. Rename updates MANIFEST.json + RESTORE.txt and migrates SQLite row cleanly.
        update_split_backup_manifest_after_rename(
            &client,
            store.as_ref(),
            &split_folder_id,
            "data/sim_v2.zip",
            "0",
            "sim_v2.zip.openboxsync-split",
            "sim_v2.zip",
        )
        .await
        .unwrap();
        assert!(store
            .get_split_backup_by_rel_path(root_id, "data/sim.zip")
            .unwrap()
            .is_none());
        let renamed_rec = store
            .get_split_backup_by_rel_path(root_id, "data/sim_v2.zip")
            .unwrap()
            .unwrap();
        assert_eq!(
            renamed_rec.split_folder_name,
            "sim_v2.zip.openboxsync-split"
        );

        // 5. Standalone Box restore verifies the renamed split backup restores byte-for-byte!
        let restored_path = tmp.path().join("out/sim_v2.zip");
        let rep = restore_split_backup(
            Some(&client),
            &SplitRestoreOptions {
                source: SplitRestoreSource::BoxFolder {
                    folder_id: split_folder_id,
                },
                output_path: Some(restored_path.clone()),
                verify_only: false,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(rep.original_name, "sim_v2.zip");
        assert!(rep.verified_ok);
        assert_eq!(rep.bytes_restored, shrunk.len() as u64);
        assert_eq!(fs::read(&restored_path).unwrap(), shrunk);
    }

    #[tokio::test]
    async fn test_upload_split_backup_yield_crash_resume_413_stepdown_and_collision_guard() {
        let (_server, state, client) = start_stateful_mock_box().await;
        let tmp = TempDir::new().unwrap();
        let (store, root_id) = make_backup_store_and_root(&tmp);
        let dir = tmp.path().join("work");
        fs::create_dir_all(&dir).unwrap();

        let payload: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 37 + 11) % 251) as u8)
            .collect();
        let file_path = dir.join("dataset.tar");
        fs::write(&file_path, &payload).unwrap();
        let transfer_cfg = TransferConfig {
            chunked_threshold_bytes: 1024 * 1024,
            ..TransferConfig::default()
        };

        // 1. Local sibling collision guard (case-insensitive) -> NameConflict with 0 Box calls!
        let colliding_local = dir.join("DATASET.TAR.OPENBOXSYNC-SPLIT");
        fs::write(&colliding_local, b"user-file").unwrap();
        let conflict = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "work/dataset.tar",
                parent_folder_id: "0",
                effective_box_name: "dataset.tar",
                original_name: "dataset.tar",
                local_path: &file_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(1024),
                },
                effective_max_upload_size: Some(2048),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        assert!(matches!(
            conflict,
            SplitBackupUploadOutcome::NameConflict { .. }
        ));
        assert!(state.lock().unwrap().events.is_empty());
        fs::remove_file(&colliding_local).unwrap();

        // 2. Cooperative yield after part 1 -> checkpoints SQLite `Uploading` and resumes cleanly!
        let should_yield = Arc::new(AtomicBool::new(true));
        let should_yield_c = Arc::clone(&should_yield);
        let probe = BackupYieldProbe::new(move || should_yield_c.load(Ordering::SeqCst));
        let yielded = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "work/dataset.tar",
                parent_folder_id: "0",
                effective_box_name: "dataset.tar",
                original_name: "dataset.tar",
                local_path: &file_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(1024),
                },
                effective_max_upload_size: Some(2048),
                content_modified_at: None,
                cancel: None,
                yield_probe: Some(&probe),
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        assert!(matches!(
            yielded,
            SplitBackupUploadOutcome::YieldedBetweenParts {
                completed_parts: 1,
                total_parts: 4
            }
        ));
        assert!(probe.did_yield());
        let partial_rec = store
            .get_split_backup_by_rel_path(root_id, "work/dataset.tar")
            .unwrap()
            .unwrap();
        assert_eq!(partial_rec.state, SplitBackupState::Uploading);
        assert_eq!(partial_rec.parts.len(), 1);

        // Resume after yield/crash -> skips part 1, uploads parts 2..4, verifies & commits!
        state.lock().unwrap().events.clear();
        let resumed = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "work/dataset.tar",
                parent_folder_id: "0",
                effective_box_name: "dataset.tar",
                original_name: "dataset.tar",
                local_path: &file_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(1024),
                },
                effective_max_upload_size: Some(2048),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        match resumed {
            SplitBackupUploadOutcome::Committed {
                total_parts,
                parts_uploaded,
                parts_reused,
                ..
            } => {
                assert_eq!(total_parts, 4);
                assert_eq!(parts_uploaded, 3);
                assert_eq!(parts_reused, 1);
            }
            other => panic!("expected Committed after resume, got {other:?}"),
        }
        assert_eq!(
            state.lock().unwrap().events,
            vec![
                "upload_new:part_0002.bin",
                "upload_new:part_0003.bin",
                "upload_new:part_0004.bin",
                "upload_new:RESTORE.txt",
                "upload_new:MANIFEST.json",
            ]
        );

        // 3. Tighter shared-folder owner 413 step-down: account thinks cap is 16384 (initial
        //    part_size = 8192), shared folder owner enforces 2048 -> steps down 8192 -> 4096 -> 2048!
        let big_payload: Vec<u8> = (0..8192usize).map(|i| ((i * 23 + 9) % 251) as u8).collect();
        let step_file = dir.join("shared_owner.bin");
        fs::write(&step_file, &big_payload).unwrap();
        {
            let mut st = state.lock().unwrap();
            st.max_upload_bytes = Some(2048);
            st.events.clear();
        }
        let stepped = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "work/shared_owner.bin",
                parent_folder_id: "0",
                effective_box_name: "shared_owner.bin",
                original_name: "shared_owner.bin",
                local_path: &step_file,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: None,
                },
                effective_max_upload_size: Some(16384),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        match stepped {
            SplitBackupUploadOutcome::Committed {
                part_size,
                total_parts,
                ..
            } => {
                assert_eq!(part_size, 2048);
                assert_eq!(total_parts, 4);
            }
            other => panic!("expected Committed after 413 step-down, got {other:?}"),
        }
        {
            let st = state.lock().unwrap();
            assert!(st
                .events
                .iter()
                .any(|e| e == "reject_413:part_0001.bin:8192"));
            assert!(st
                .events
                .iter()
                .any(|e| e == "reject_413:part_0001.bin:4096"));
        }

        // 4. Exhausting step-downs (owner cap smaller than even MAX_SPLIT_PARTS allows) returns 413!
        let huge_payload = vec![0xCDu8; 25_000];
        let impossible_file = dir.join("too_tight.bin");
        fs::write(&impossible_file, &huge_payload).unwrap();
        {
            let mut st = state.lock().unwrap();
            st.max_upload_bytes = Some(1);
            st.events.clear();
        }
        let err = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "work/too_tight.bin",
                parent_folder_id: "0",
                effective_box_name: "too_tight.bin",
                original_name: "too_tight.bin",
                local_path: &impossible_file,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(8192),
                },
                effective_max_upload_size: Some(16384),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            SplitBackupError::Api(BoxApiError::FileSizeLimitExceeded { .. })
        ));

        // 5. Box 409 conflict: non-split folder returns NameConflict; empty/split-only folder is adopted!
        {
            let mut st = state.lock().unwrap();
            st.max_upload_bytes = None;
            let user_dir_id = st.alloc_id("dir");
            st.items.insert(
                user_dir_id.clone(),
                MockItem {
                    id: user_dir_id.clone(),
                    item_type: "folder".to_string(),
                    name: "busy.bin.openboxsync-split".to_string(),
                    parent_id: "0".to_string(),
                    bytes: Vec::new(),
                    etag: 0,
                    trashed: false,
                },
            );
            let user_file_id = st.alloc_id("file");
            st.items.insert(
                user_file_id.clone(),
                MockItem {
                    id: user_file_id,
                    item_type: "file".to_string(),
                    name: "important_notes.txt".to_string(),
                    parent_id: user_dir_id,
                    bytes: b"do-not-touch".to_vec(),
                    etag: 0,
                    trashed: false,
                },
            );
            let orphan_dir_id = st.alloc_id("dir");
            st.items.insert(
                orphan_dir_id.clone(),
                MockItem {
                    id: orphan_dir_id,
                    item_type: "folder".to_string(),
                    name: "adoptable.bin.openboxsync-split".to_string(),
                    parent_id: "0".to_string(),
                    bytes: Vec::new(),
                    etag: 0,
                    trashed: false,
                },
            );
        }
        let busy_path = dir.join("busy.bin");
        fs::write(&busy_path, &payload).unwrap();
        let box_conflict = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "work/busy.bin",
                parent_folder_id: "0",
                effective_box_name: "busy.bin",
                original_name: "busy.bin",
                local_path: &busy_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(2048),
                },
                effective_max_upload_size: Some(4096),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        assert!(matches!(
            box_conflict,
            SplitBackupUploadOutcome::NameConflict { .. }
        ));

        let adopt_path = dir.join("adoptable.bin");
        fs::write(&adopt_path, &payload).unwrap();
        let adopted = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "work/adoptable.bin",
                parent_folder_id: "0",
                effective_box_name: "adoptable.bin",
                original_name: "adoptable.bin",
                local_path: &adopt_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(2048),
                },
                effective_max_upload_size: Some(4096),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &transfer_cfg,
        )
        .await
        .unwrap();
        assert!(matches!(
            adopted,
            SplitBackupUploadOutcome::Committed { .. }
        ));
    }

    #[tokio::test]
    async fn test_restore_split_backup_local_and_box_verify_only_corruption_and_traversal() {
        let (_server, state, client) = start_stateful_mock_box().await;
        let tmp = TempDir::new().unwrap();
        let (store, root_id) = make_backup_store_and_root(&tmp);

        let payload: Vec<u8> = (0..5000usize)
            .map(|i| ((i * 41 + 19) % 251) as u8)
            .collect();
        let src_file = tmp.path().join("model.ckpt");
        fs::write(&src_file, &payload).unwrap();

        let out = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "model.ckpt",
                parent_folder_id: "0",
                effective_box_name: "model.ckpt",
                original_name: "model.ckpt",
                local_path: &src_file,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(2000),
                },
                effective_max_upload_size: Some(4000),
                content_modified_at: Some("2025-11-10T09:30:00Z"),
                cancel: None,
                yield_probe: None,
            },
            &TransferConfig {
                chunked_threshold_bytes: 1024 * 1024,
                ..TransferConfig::default()
            },
        )
        .await
        .unwrap();
        let split_folder_id = match out {
            SplitBackupUploadOutcome::Committed {
                split_folder_box_id,
                ..
            } => split_folder_box_id,
            other => panic!("expected Committed, got {other:?}"),
        };

        // 1. Box `--verify-only` without `--output`: downloads 0 B of part content!
        state.lock().unwrap().part_content_downloads = 0;
        let box_verify = restore_split_backup(
            Some(&client),
            &SplitRestoreOptions {
                source: SplitRestoreSource::BoxFolder {
                    folder_id: split_folder_id.clone(),
                },
                output_path: None,
                verify_only: true,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert!(box_verify.verified_ok);
        assert_eq!(box_verify.part_count, 3);
        assert_eq!(state.lock().unwrap().part_content_downloads, 0);

        // 2. Box full restore into directory (auto-appends `original_name`), preserves mtime.
        let restore_dir = tmp.path().join("restored_box");
        fs::create_dir_all(&restore_dir).unwrap();
        let box_restored = restore_split_backup(
            Some(&client),
            &SplitRestoreOptions {
                source: SplitRestoreSource::BoxFolder {
                    folder_id: split_folder_id.clone(),
                },
                output_path: Some(restore_dir.clone()),
                verify_only: false,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap();
        let out_file = restore_dir.join("model.ckpt");
        assert!(box_restored.verified_ok);
        assert_eq!(box_restored.bytes_restored, 5000);
        assert_eq!(fs::read(&out_file).unwrap(), payload);

        // 3. Box `--verify-only` WITH `--output`: verifies existing file with 0 part downloads!
        state.lock().unwrap().part_content_downloads = 0;
        let box_verify_out = restore_split_backup(
            Some(&client),
            &SplitRestoreOptions {
                source: SplitRestoreSource::BoxFolder {
                    folder_id: split_folder_id.clone(),
                },
                output_path: Some(out_file.clone()),
                verify_only: true,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert!(box_verify_out.verified_ok);
        assert!(box_verify_out.skipped_already_verified);
        assert_eq!(state.lock().unwrap().part_content_downloads, 0);

        // 4. Local directory export -> full restore, verify-only, corrupted part rejection, traversal rejection.
        let local_split_dir = tmp.path().join("model.ckpt.openboxsync-split");
        fs::create_dir_all(&local_split_dir).unwrap();
        {
            let st = state.lock().unwrap();
            for item in st.active_children(&split_folder_id) {
                fs::write(local_split_dir.join(&item.name), &item.bytes).unwrap();
            }
        }

        // Local verify-only without output.
        let local_v = restore_split_backup(
            None,
            &SplitRestoreOptions {
                source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
                output_path: None,
                verify_only: true,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert!(local_v.verified_ok);

        // Local full restore + idempotent skip on re-run.
        let local_out = tmp.path().join("local_restored.ckpt");
        let local_r1 = restore_split_backup(
            None,
            &SplitRestoreOptions {
                source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
                output_path: Some(local_out.clone()),
                verify_only: false,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(local_r1.bytes_restored, 5000);
        assert_eq!(fs::read(&local_out).unwrap(), payload);

        let local_r2 = restore_split_backup(
            None,
            &SplitRestoreOptions {
                source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
                output_path: Some(local_out.clone()),
                verify_only: false,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert!(local_r2.skipped_already_verified);
        assert_eq!(local_r2.bytes_restored, 0);

        // Corrupted part SHA-256 rejected and `.boxpart` cleaned up!
        let p2_path = local_split_dir.join("part_0002.bin");
        let mut bad_p2 = fs::read(&p2_path).unwrap();
        bad_p2[0] ^= 0x55;
        fs::write(&p2_path, &bad_p2).unwrap();
        let corrupt_out = tmp.path().join("corrupt_target.ckpt");
        let corrupt_err = restore_split_backup(
            None,
            &SplitRestoreOptions {
                source: SplitRestoreSource::LocalDir(local_split_dir.clone()),
                output_path: Some(corrupt_out.clone()),
                verify_only: false,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(corrupt_err, SplitBackupError::ChecksumMismatch(_)));
        assert!(!corrupt_out.exists());
        assert!(!boxpart_path_for(&corrupt_out).exists());

        // Also corrupt part on Box -> Box restore rejects and deletes `.boxpart`!
        {
            let mut st = state.lock().unwrap();
            for item in st.items.values_mut() {
                if item.parent_id == split_folder_id && item.name == "part_0002.bin" {
                    item.bytes[0] ^= 0x55;
                }
            }
            st.force_200_on_range = true;
        }
        let box_corrupt_out = tmp.path().join("box_corrupt.ckpt");
        let box_corrupt_err = restore_split_backup(
            Some(&client),
            &SplitRestoreOptions {
                source: SplitRestoreSource::BoxFolder {
                    folder_id: split_folder_id,
                },
                output_path: Some(box_corrupt_out.clone()),
                verify_only: false,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            box_corrupt_err,
            SplitBackupError::ChecksumMismatch(_)
        ));
        assert!(!box_corrupt_out.exists());
        assert!(!boxpart_path_for(&box_corrupt_out).exists());

        // Path-traversal manifest rejected cleanly!
        let manifest_path = local_split_dir.join(SPLIT_BACKUP_MANIFEST_NAME);
        let mut bad_manifest: SplitBackupManifest =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        bad_manifest.original_name = "../pwned.bin".to_string();
        fs::write(&manifest_path, serde_json::to_vec(&bad_manifest).unwrap()).unwrap();
        let trav_err = restore_split_backup(
            None,
            &SplitRestoreOptions {
                source: SplitRestoreSource::LocalDir(local_split_dir),
                output_path: Some(tmp.path().join("safe_dir")),
                verify_only: false,
                overwrite: false,
                cancel: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(trav_err, SplitBackupError::InvalidManifest(_)));
    }

    #[tokio::test]
    async fn test_upload_split_backup_with_mapped_effective_box_name_and_namemap_composition() {
        let (_server, _state, client) = start_stateful_mock_box().await;
        let tmp = TempDir::new().unwrap();
        let (store, root_id) = make_backup_store_and_root(&tmp);

        // 1. Validate that SplitBackupManifest and RESTORE.txt accept valid Linux original names
        //    with trailing spaces, newlines, and backslashes while sanitizing RESTORE.txt control chars.
        for special in [
            "big archive.tar ",
            "An epilepsy mutation channel\nexcitability.tar",
            "snap-foo\\x2dbar.tar",
        ] {
            assert!(
                validate_manifest_original_name(special).is_ok(),
                "expected validate_manifest_original_name to allow {special:?}"
            );
            let m = SplitBackupManifest {
                schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
                app_version: crate::APP_VERSION.to_string(),
                original_name: special.to_string(),
                total_size: 100,
                part_size: 100,
                whole_file_sha256: "a".repeat(64),
                whole_file_sha1: None,
                content_modified_at: None,
                created_at: "2026-06-15T00:00:00Z".to_string(),
                parts: vec![SplitBackupPartEntry {
                    index: 1,
                    name: "part_0001.bin".to_string(),
                    offset: 0,
                    size: 100,
                    sha256: "b".repeat(64),
                    box_file_id: None,
                    sha1: None,
                }],
            };
            assert!(m.validate().is_ok());
            let readme = format_split_restore_readme(&m);
            assert!(readme.contains("Original file : "));
            assert!(!readme.contains("channel\nexcitability"));
        }

        // 2. Cross-platform mapped split upload (e.g. case-collision mapped effective_box_name):
        //    TrackedItem carries exact `name == original_name` and `remote_name == Some(effective_box_name)`.
        let payload: Vec<u8> = (0..3000usize).map(|i| ((i * 29 + 7) % 251) as u8).collect();
        let file_path = tmp.path().join("dataset_v1.zip");
        fs::write(&file_path, &payload).unwrap();
        let mapped_box_name = crate::safe_namemap::encode_safe_box_name(
            "dataset_v1.zip",
            ItemType::File,
            &HashSet::new(),
        );

        let out = upload_split_backup(
            &client,
            &store,
            &SplitBackupUploadRequest {
                sync_root_id: root_id,
                rel_path: "dataset_v1.zip",
                parent_folder_id: "0",
                effective_box_name: &mapped_box_name,
                original_name: "dataset_v1.zip",
                local_path: &file_path,
                trust_inodes: true,
                policy: OversizedFilePolicy::Split {
                    part_size_bytes: Some(1024),
                },
                effective_max_upload_size: Some(2048),
                content_modified_at: None,
                cancel: None,
                yield_probe: None,
            },
            &TransferConfig {
                chunked_threshold_bytes: 1024 * 1024,
                ..TransferConfig::default()
            },
        )
        .await
        .unwrap();

        let tracked = match out {
            SplitBackupUploadOutcome::Committed { tracked, .. } => *tracked,
            other => panic!("expected Committed, got {other:?}"),
        };
        assert_eq!(tracked.name, "dataset_v1.zip");
        assert_eq!(
            tracked.remote_name.as_deref(),
            Some(mapped_box_name.as_str())
        );
        store.upsert_tracked_item(&tracked).unwrap();

        let expected_nm =
            crate::safe_namemap::build_expected_namemap_entries(store.as_ref(), root_id, "0")
                .unwrap();
        let expected_key = split_folder_name_for(&mapped_box_name);
        let nm_entry = expected_nm
            .get(&expected_key)
            .expect("split folder key present in expected namemap entries");
        assert_eq!(nm_entry.original_name, "dataset_v1.zip");
        assert_eq!(nm_entry.item_type, ItemType::File);

        // 3. On Unix, also exercise literal trailing-space + newline filename on disk end-to-end.
        #[cfg(not(windows))]
        {
            let weird_orig = "big archive\nv1 .tar";
            let weird_box = crate::safe_namemap::encode_safe_box_name(
                weird_orig,
                ItemType::File,
                &HashSet::new(),
            );
            let weird_path = tmp.path().join(weird_orig);
            fs::write(&weird_path, &payload).unwrap();

            let weird_out = upload_split_backup(
                &client,
                &store,
                &SplitBackupUploadRequest {
                    sync_root_id: root_id,
                    rel_path: weird_orig,
                    parent_folder_id: "0",
                    effective_box_name: &weird_box,
                    original_name: weird_orig,
                    local_path: &weird_path,
                    trust_inodes: true,
                    policy: OversizedFilePolicy::Split {
                        part_size_bytes: Some(1024),
                    },
                    effective_max_upload_size: Some(2048),
                    content_modified_at: None,
                    cancel: None,
                    yield_probe: None,
                },
                &TransferConfig {
                    chunked_threshold_bytes: 1024 * 1024,
                    ..TransferConfig::default()
                },
            )
            .await
            .unwrap();

            let (weird_tracked, weird_folder_id) = match weird_out {
                SplitBackupUploadOutcome::Committed {
                    tracked,
                    split_folder_box_id,
                    ..
                } => (*tracked, split_folder_box_id),
                other => panic!("expected Committed, got {other:?}"),
            };
            assert_eq!(weird_tracked.name, weird_orig);
            assert_eq!(
                weird_tracked.remote_name.as_deref(),
                Some(weird_box.as_str())
            );
            store.upsert_tracked_item(&weird_tracked).unwrap();

            let out_dir = tmp.path().join("weird_restored_dir");
            fs::create_dir_all(&out_dir).unwrap();
            let rep = restore_split_backup(
                Some(&client),
                &SplitRestoreOptions {
                    source: SplitRestoreSource::BoxFolder {
                        folder_id: weird_folder_id,
                    },
                    output_path: Some(out_dir.clone()),
                    verify_only: false,
                    overwrite: false,
                    cancel: None,
                },
            )
            .await
            .unwrap();
            assert!(rep.verified_ok);
            assert_eq!(fs::read(out_dir.join(weird_orig)).unwrap(), payload);
        }
    }
}
