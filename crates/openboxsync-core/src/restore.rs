use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry};
use crate::db::{NewSyncRoot, StateStore, SyncMode};
use crate::reconciler::CancelSignal;
use crate::split_backup::{
    download_and_parse_box_split_manifest, is_split_artifact_filename, is_split_backup_folder_name,
    restore_split_backup_from_box_manifest, split_folder_name_for, SplitBackupError,
    SplitBackupManifest, SPLIT_BACKUP_FOLDER_SUFFIX, SPLIT_BACKUP_MANIFEST_NAME,
};
use crate::transfers::{
    compute_file_sha1, compute_file_sha256_streaming, download_file_resumable, DownloadRequest,
    TransferError, DEFAULT_HASH_BUFFER_BYTES,
};
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Default concurrent file download workers for one-way disaster-recovery restores.
pub const DEFAULT_RESTORE_CONCURRENCY: usize = 4;
const MAX_RESTORE_CONCURRENCY: usize = 16;
const DEFAULT_RESTORE_CRAWL_CONCURRENCY: usize = 8;
const MAX_REPORTED_DIFF_PATHS: usize = 200;

/// Policy when a file already exists at the target restore path with different content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RestoreConflictPolicy {
    /// Preserve existing local files whose content differs from Box (never clobber unverified files).
    #[default]
    SkipExisting,
    /// Atomically overwrite existing local files whose size or SHA-1 differs from Box.
    Overwrite,
}

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub box_folder_id: String,
    pub target_dir: PathBuf,
    /// Optional relative subfolder or single-file path inside `box_folder_id` (e.g. `"team/2026"`).
    /// Walks only the exact ancestor chain and skips crawling unrelated sibling folders.
    pub prefix: Option<String>,
    pub dry_run: bool,
    /// Read-only SHA-1 integrity audit comparing Box against `target_dir` with zero disk writes
    /// and zero file downloads.
    pub verify_only: bool,
    pub conflict_policy: RestoreConflictPolicy,
    pub concurrency: usize,
    /// Optional cooperative cancellation handle checked during crawl and download waves.
    pub cancel: Option<CancelSignal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFailure {
    pub rel_path: String,
    pub box_id: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub box_folder_id: String,
    pub target_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    pub dry_run: bool,
    #[serde(default)]
    pub verify_only: bool,
    pub conflict_policy: RestoreConflictPolicy,
    pub folders_discovered: usize,
    pub files_discovered: usize,
    pub folders_created: usize,
    #[serde(default)]
    pub folders_skipped_vanished: usize,
    pub files_to_download: usize,
    pub files_downloaded: usize,
    pub files_skipped_verified: usize,
    pub files_skipped_different: usize,
    pub files_skipped_unsafe_path: usize,
    #[serde(default)]
    pub files_missing: usize,
    #[serde(default)]
    pub files_mismatched: usize,
    pub files_failed: usize,
    pub bytes_planned: u64,
    pub bytes_downloaded: u64,
    #[serde(default)]
    pub split_backups_restored: usize,
    #[serde(default)]
    pub split_backups_skipped_incomplete: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatched_paths: Vec<String>,
    pub failures: Vec<RestoreFailure>,
}

/// A single active Box child item decoded by a [`BackupFolderNameDecoder`], carrying the logical
/// local filename to restore under and an optional fallback warning.
#[derive(Debug, Clone)]
pub struct DecodedFolderChild {
    pub box_entry: BoxEntry,
    pub logical_name: String,
    pub fallback_warning: Option<String>,
}

/// Extension point allowing backup-only folder name-mapping decoders to rewrite logical child
/// names during restore crawls and `--prefix` resolution without duplicating traversal,
/// split-backup reconstruction, or checksum verification.
#[async_trait::async_trait]
pub trait BackupFolderNameDecoder: Send + Sync {
    async fn decode_folder_children(
        &self,
        client: &BoxApiClient,
        folder_id: &str,
        raw_entries: Vec<BoxEntry>,
        cancel: Option<&CancelSignal>,
    ) -> Result<(Vec<DecodedFolderChild>, Vec<String>), TransferError>;
}

/// Default folder decoder that keeps active Box items and passes their Box names through unchanged.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassthroughFolderNameDecoder;

#[async_trait::async_trait]
impl BackupFolderNameDecoder for PassthroughFolderNameDecoder {
    async fn decode_folder_children(
        &self,
        _client: &BoxApiClient,
        _folder_id: &str,
        raw_entries: Vec<BoxEntry>,
        cancel: Option<&CancelSignal>,
    ) -> Result<(Vec<DecodedFolderChild>, Vec<String>), TransferError> {
        check_restore_cancelled(cancel)?;
        let children = raw_entries
            .into_iter()
            .filter(|e| e.item_status.as_deref().is_none_or(|s| s == "active"))
            .map(|box_entry| {
                let logical_name = box_entry.name.clone();
                DecodedFolderChild {
                    box_entry,
                    logical_name,
                    fallback_warning: None,
                }
            })
            .collect();
        Ok((children, Vec::new()))
    }
}

#[derive(Debug, Clone)]
enum RestoreFileSource {
    DirectFile {
        sha1: Option<String>,
        etag: Option<String>,
        content_modified_at: Option<String>,
    },
    SplitBackup {
        split_folder_id: String,
        manifest: Box<SplitBackupManifest>,
        part_box_ids: HashMap<String, String>,
    },
}

#[derive(Debug, Clone)]
struct RestoreFileSpec {
    box_id: String,
    rel_path: String,
    size: u64,
    source: RestoreFileSource,
}

/// Validates a single Box child item name so remote entries can never escape `target_dir`.
pub fn is_safe_restore_component(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    #[cfg(windows)]
    {
        if crate::platform::validate_windows_component_name(name).is_err() {
            return false;
        }
    }
    true
}

/// Validates a decoded restore filename against path traversal (`""`, `.`, `..`, `/`, `\0`)
/// unconditionally, returning `Ok((original_name, None))` when safe on the current platform, or
/// falling back deterministically to `fallback_stem` with a clear warning when the original name
/// contains host-forbidden characters (e.g., `\` or Windows NTFS reserved characters).
pub fn resolve_safe_restore_filename(
    original_name: &str,
    fallback_stem: &str,
) -> Result<(String, Option<String>), String> {
    if original_name.is_empty()
        || original_name == "."
        || original_name == ".."
        || original_name.contains('/')
        || original_name.contains('\0')
    {
        return Err(format!("unsafe restore filename '{original_name}'"));
    }
    if is_safe_restore_component(original_name) {
        return Ok((original_name.to_string(), None));
    }
    if is_safe_restore_component(fallback_stem) {
        let display_orig: String = original_name
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        return Ok((
            fallback_stem.to_string(),
            Some(format!(
                "filename '{display_orig}' is not valid on this filesystem; restoring as '{fallback_stem}'"
            )),
        ));
    }
    Err(format!(
        "unsafe restore filename '{original_name}' and unsafe fallback '{fallback_stem}'"
    ))
}

enum CandidateSplitFolderOutcome {
    ValidSplit {
        manifest: Box<SplitBackupManifest>,
        part_box_ids: HashMap<String, String>,
    },
    IncompleteSplit {
        warning: String,
    },
    NormalFolder {
        entries: Vec<BoxEntry>,
    },
    Vanished,
}

async fn inspect_candidate_split_folder(
    client: &BoxApiClient,
    folder_entry: &BoxEntry,
    cancel: Option<&CancelSignal>,
) -> Result<CandidateSplitFolderOutcome, TransferError> {
    check_restore_cancelled(cancel)?;
    let list_res = if let Some(sig) = cancel {
        tokio::select! {
            biased;
            _ = sig.cancelled() => return Err(TransferError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "restore cancelled",
            ))),
            res = client.list_all_folder_items(&folder_entry.id) => res,
        }
    } else {
        client.list_all_folder_items(&folder_entry.id).await
    };
    let entries = match list_res {
        Ok(list) => list,
        Err(BoxApiError::NotFound(_)) => return Ok(CandidateSplitFolderOutcome::Vanished),
        Err(err) => return Err(TransferError::Api(err)),
    };

    let active: Vec<&BoxEntry> = entries
        .iter()
        .filter(|e| e.item_status.as_deref().is_none_or(|s| s == "active"))
        .collect();

    if let Some(manifest_entry) = active
        .iter()
        .copied()
        .find(|e| e.item_type == "file" && e.name == SPLIT_BACKUP_MANIFEST_NAME)
    {
        match download_and_parse_box_split_manifest(client, manifest_entry, cancel).await {
            Ok(manifest) => {
                let part_box_ids: HashMap<String, String> = active
                    .iter()
                    .filter(|e| e.item_type == "file")
                    .map(|e| (e.name.clone(), e.id.clone()))
                    .collect();
                return Ok(CandidateSplitFolderOutcome::ValidSplit {
                    manifest: Box::new(manifest),
                    part_box_ids,
                });
            }
            Err(SplitBackupError::Cancelled) => {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                )));
            }
            Err(err) => {
                return Ok(CandidateSplitFolderOutcome::IncompleteSplit {
                    warning: format!(
                        "skipping invalid split backup folder '{}': {err}",
                        folder_entry.name
                    ),
                });
            }
        }
    }

    let is_split_only_or_empty = active.is_empty()
        || active
            .iter()
            .all(|e| e.item_type == "file" && is_split_artifact_filename(&e.name));
    if is_split_only_or_empty {
        return Ok(CandidateSplitFolderOutcome::IncompleteSplit {
            warning: format!(
                "skipping incomplete/uncommitted split backup folder '{}' (missing {SPLIT_BACKUP_MANIFEST_NAME})",
                folder_entry.name
            ),
        });
    }

    Ok(CandidateSplitFolderOutcome::NormalFolder { entries })
}

fn split_folder_fallback_stem(child: &DecodedFolderChild) -> &str {
    // Prefer the Box-safe folder name stem first so Windows/host fallbacks always have a
    // portable target name even when `logical_name` decoded a host-incompatible name.
    child
        .box_entry
        .name
        .strip_suffix(SPLIT_BACKUP_FOLDER_SUFFIX)
        .or_else(|| child.logical_name.strip_suffix(SPLIT_BACKUP_FOLDER_SUFFIX))
        .unwrap_or(&child.box_entry.name)
}

fn join_rel_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

fn rel_path_to_target(target_dir: &Path, rel_path: &str) -> PathBuf {
    let mut out = target_dir.to_path_buf();
    for seg in rel_path.split('/') {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    out
}

fn check_restore_cancelled(cancel: Option<&CancelSignal>) -> Result<(), TransferError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(TransferError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            "restore cancelled",
        )));
    }
    Ok(())
}

fn normalize_restore_prefix(raw: &str) -> Result<Vec<String>, TransferError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut segs = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains('\0') {
            return Err(TransferError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsafe restore prefix segment '{seg}' in '{raw}'"),
            )));
        }
        segs.push(seg.to_string());
    }
    Ok(segs)
}

/// Returns `true` if any existing path segment inside `target_dir` along `rel_path` (including
/// the leaf itself) is a symbolic link, preventing symlink-traversal writes or overwrites.
fn has_symlink_component(target_dir: &Path, rel_path: &str) -> bool {
    let mut cur = target_dir.to_path_buf();
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

/// Performs a one-way, checksum-verified, resumable restore (or read-only `--verify-only`
/// integrity audit) from a Box folder (or targeted `--prefix` subpath) into `opts.target_dir`.
///
/// Automatically detects and streaming-rejoins `<name>.openboxsync-split/` split backups, never
/// modifies Box cloud data, and never touches any persistent OpenBoxSync sync-root database.
pub async fn execute_verified_restore(
    client: &BoxApiClient,
    opts: &RestoreOptions,
) -> Result<RestoreReport, TransferError> {
    execute_verified_restore_with_decoder(client, opts, &PassthroughFolderNameDecoder).await
}

/// Performs a verified restore using a caller-supplied [`BackupFolderNameDecoder`] hook.
pub async fn execute_verified_restore_with_decoder(
    client: &BoxApiClient,
    opts: &RestoreOptions,
    decoder: &dyn BackupFolderNameDecoder,
) -> Result<RestoreReport, TransferError> {
    check_restore_cancelled(opts.cancel.as_ref())?;
    let prefix_segments = match opts.prefix.as_deref() {
        Some(raw) => normalize_restore_prefix(raw)?,
        None => Vec::new(),
    };
    let normalized_prefix = if prefix_segments.is_empty() {
        None
    } else {
        Some(prefix_segments.join("/"))
    };

    let mut report = RestoreReport {
        box_folder_id: opts.box_folder_id.clone(),
        target_dir: opts.target_dir.to_string_lossy().into_owned(),
        prefix: normalized_prefix.clone(),
        dry_run: opts.dry_run,
        verify_only: opts.verify_only,
        conflict_policy: opts.conflict_policy,
        ..RestoreReport::default()
    };

    // 1. Resolve optional `--prefix` directly along its ancestor chain (0 sibling folder crawls),
    //    then crawl the targeted Box subtree concurrently.
    let mut folders: Vec<String> = Vec::new();
    let mut files: Vec<RestoreFileSpec> = Vec::new();
    let mut queue: VecDeque<(String, String, Option<Vec<BoxEntry>>)> = VecDeque::new();
    let mut root_crawl_prefix = String::new();

    if prefix_segments.is_empty() {
        queue.push_back((opts.box_folder_id.clone(), String::new(), None));
    } else {
        let mut cur_folder_id = opts.box_folder_id.clone();
        let mut cur_rel = String::new();
        for (idx, seg) in prefix_segments.iter().enumerate() {
            check_restore_cancelled(opts.cancel.as_ref())?;
            let raw_entries = if let Some(sig) = opts.cancel.as_ref() {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "restore cancelled",
                    ))),
                    res = client.list_all_folder_items(&cur_folder_id) => res?,
                }
            } else {
                client.list_all_folder_items(&cur_folder_id).await?
            };

            let (decoded_children, decode_warnings) = decoder
                .decode_folder_children(client, &cur_folder_id, raw_entries, opts.cancel.as_ref())
                .await?;
            report.warnings.extend(decode_warnings);

            let is_last = idx + 1 == prefix_segments.len();
            let mut matched = decoded_children
                .iter()
                .find(|c| c.logical_name == *seg)
                .or_else(|| {
                    decoded_children
                        .iter()
                        .find(|c| c.logical_name.eq_ignore_ascii_case(seg))
                })
                .cloned();

            if matched.is_none() && is_last {
                let split_target = split_folder_name_for(seg);
                matched = decoded_children
                    .iter()
                    .find(|c| {
                        c.box_entry.item_type == "folder"
                            && (c.logical_name.eq_ignore_ascii_case(&split_target)
                                || c.box_entry.name.eq_ignore_ascii_case(&split_target))
                    })
                    .cloned();
            }

            let Some(child) = matched else {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "prefix '{}' not found inside Box folder '{}'",
                        normalized_prefix.as_deref().unwrap_or(""),
                        opts.box_folder_id
                    ),
                )));
            };
            if let Some(w) = child.fallback_warning.as_ref() {
                report.warnings.push(w.clone());
            }

            if is_last
                && child.box_entry.item_type == "folder"
                && is_split_backup_folder_name(&child.box_entry.name)
            {
                match inspect_candidate_split_folder(client, &child.box_entry, opts.cancel.as_ref())
                    .await?
                {
                    CandidateSplitFolderOutcome::ValidSplit {
                        manifest,
                        part_box_ids,
                    } => {
                        let fallback_stem = split_folder_fallback_stem(&child);
                        match resolve_safe_restore_filename(&manifest.original_name, fallback_stem)
                        {
                            Ok((safe_name, warn_opt)) => {
                                if let Some(w) = warn_opt {
                                    report.warnings.push(w);
                                }
                                let rel_path = join_rel_path(&cur_rel, &safe_name);
                                files.push(RestoreFileSpec {
                                    box_id: child.box_entry.id.clone(),
                                    rel_path,
                                    size: manifest.total_size,
                                    source: RestoreFileSource::SplitBackup {
                                        split_folder_id: child.box_entry.id,
                                        manifest,
                                        part_box_ids,
                                    },
                                });
                            }
                            Err(err_msg) => {
                                report.files_skipped_unsafe_path += 1;
                                report.warnings.push(err_msg);
                            }
                        }
                        break;
                    }
                    CandidateSplitFolderOutcome::IncompleteSplit { warning } => {
                        report.split_backups_skipped_incomplete += 1;
                        report.warnings.push(warning);
                        break;
                    }
                    CandidateSplitFolderOutcome::NormalFolder { entries } => {
                        let (safe_name, warn_opt) = resolve_safe_restore_filename(
                            &child.logical_name,
                            &child.box_entry.name,
                        )
                        .map_err(|msg| {
                            TransferError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg))
                        })?;
                        if let Some(w) = warn_opt {
                            report.warnings.push(w);
                        }
                        let next_rel = join_rel_path(&cur_rel, &safe_name);
                        folders.push(next_rel.clone());
                        root_crawl_prefix = next_rel.clone();
                        queue.push_back((child.box_entry.id, next_rel, Some(entries)));
                        break;
                    }
                    CandidateSplitFolderOutcome::Vanished => {
                        return Err(TransferError::Io(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!(
                                "prefix '{}' vanished inside Box folder '{}'",
                                normalized_prefix.as_deref().unwrap_or(""),
                                opts.box_folder_id
                            ),
                        )));
                    }
                }
            }

            let (safe_name, warn_opt) =
                resolve_safe_restore_filename(&child.logical_name, &child.box_entry.name).map_err(
                    |msg| TransferError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg)),
                )?;
            if let Some(w) = warn_opt {
                report.warnings.push(w);
            }
            let next_rel = join_rel_path(&cur_rel, &safe_name);
            let entry = child.box_entry;
            match entry.item_type.as_str() {
                "folder" => {
                    folders.push(next_rel.clone());
                    if is_last {
                        root_crawl_prefix = next_rel.clone();
                        queue.push_back((entry.id, next_rel, None));
                    } else {
                        cur_folder_id = entry.id;
                        cur_rel = next_rel;
                    }
                }
                "file" if is_last => {
                    files.push(RestoreFileSpec {
                        box_id: entry.id,
                        rel_path: next_rel,
                        size: entry.size.unwrap_or(0),
                        source: RestoreFileSource::DirectFile {
                            sha1: entry.sha1,
                            etag: entry.etag,
                            content_modified_at: entry.content_modified_at.or(entry.modified_at),
                        },
                    });
                }
                _ => {
                    return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "prefix segment '{seg}' in '{}' is not a folder on Box",
                            normalized_prefix.as_deref().unwrap_or("")
                        ),
                    )));
                }
            }
        }
    }

    let mut crawl_in_flight = FuturesUnordered::new();
    while !queue.is_empty() || !crawl_in_flight.is_empty() {
        check_restore_cancelled(opts.cancel.as_ref())?;
        let target_conc = client
            .effective_crawl_concurrency(DEFAULT_RESTORE_CRAWL_CONCURRENCY)
            .max(1);
        while crawl_in_flight.len() < target_conc {
            if opts.cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
                break;
            }
            let Some((fid, prefix, prefetched)) = queue.pop_front() else {
                break;
            };
            let client_c = client.clone();
            crawl_in_flight.push(async move {
                let res = match prefetched {
                    Some(entries) => Ok(entries),
                    None => client_c.list_all_folder_items(&fid).await,
                };
                (fid, prefix, res)
            });
        }

        if crawl_in_flight.is_empty() {
            break;
        }
        let next_crawl = if let Some(sig) = opts.cancel.as_ref() {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                ))),
                item = crawl_in_flight.next() => item,
            }
        } else {
            crawl_in_flight.next().await
        };
        let Some((fid, prefix, res)) = next_crawl else {
            break;
        };
        let raw_entries = match res {
            Ok(list) => list,
            Err(BoxApiError::NotFound(_)) if prefix != root_crawl_prefix => {
                // A child Box subfolder disappeared mid-restore; record it and keep restoring siblings.
                report.folders_skipped_vanished += 1;
                continue;
            }
            Err(err) => return Err(TransferError::Api(err)),
        };

        let (decoded_children, decode_warnings) = decoder
            .decode_folder_children(client, &fid, raw_entries, opts.cancel.as_ref())
            .await?;
        report.warnings.extend(decode_warnings);

        for child in decoded_children {
            if let Some(w) = child.fallback_warning.as_ref() {
                report.warnings.push(w.clone());
            }
            if child.box_entry.item_type == "folder"
                && is_split_backup_folder_name(&child.box_entry.name)
            {
                match inspect_candidate_split_folder(client, &child.box_entry, opts.cancel.as_ref())
                    .await?
                {
                    CandidateSplitFolderOutcome::ValidSplit {
                        manifest,
                        part_box_ids,
                    } => {
                        let fallback_stem = split_folder_fallback_stem(&child);
                        match resolve_safe_restore_filename(&manifest.original_name, fallback_stem)
                        {
                            Ok((safe_name, warn_opt)) => {
                                if let Some(w) = warn_opt {
                                    report.warnings.push(w);
                                }
                                let rel_path = join_rel_path(&prefix, &safe_name);
                                files.push(RestoreFileSpec {
                                    box_id: child.box_entry.id.clone(),
                                    rel_path,
                                    size: manifest.total_size,
                                    source: RestoreFileSource::SplitBackup {
                                        split_folder_id: child.box_entry.id,
                                        manifest,
                                        part_box_ids,
                                    },
                                });
                            }
                            Err(err_msg) => {
                                report.files_skipped_unsafe_path += 1;
                                report.warnings.push(err_msg);
                            }
                        }
                        continue;
                    }
                    CandidateSplitFolderOutcome::IncompleteSplit { warning } => {
                        report.split_backups_skipped_incomplete += 1;
                        report.warnings.push(warning);
                        continue;
                    }
                    CandidateSplitFolderOutcome::Vanished => {
                        report.folders_skipped_vanished += 1;
                        continue;
                    }
                    CandidateSplitFolderOutcome::NormalFolder { entries } => {
                        match resolve_safe_restore_filename(
                            &child.logical_name,
                            &child.box_entry.name,
                        ) {
                            Ok((safe_name, warn_opt)) => {
                                if let Some(w) = warn_opt {
                                    report.warnings.push(w);
                                }
                                let rel_path = join_rel_path(&prefix, &safe_name);
                                folders.push(rel_path.clone());
                                queue.push_back((child.box_entry.id, rel_path, Some(entries)));
                            }
                            Err(_) => {
                                report.files_skipped_unsafe_path += 1;
                            }
                        }
                        continue;
                    }
                }
            }

            let safe_name =
                match resolve_safe_restore_filename(&child.logical_name, &child.box_entry.name) {
                    Ok((name, warn_opt)) => {
                        if let Some(w) = warn_opt {
                            report.warnings.push(w);
                        }
                        name
                    }
                    Err(_) => {
                        report.files_skipped_unsafe_path += 1;
                        continue;
                    }
                };
            let rel_path = join_rel_path(&prefix, &safe_name);
            let entry = child.box_entry;
            match entry.item_type.as_str() {
                "folder" => {
                    folders.push(rel_path.clone());
                    queue.push_back((entry.id, rel_path, None));
                }
                "file" => {
                    files.push(RestoreFileSpec {
                        box_id: entry.id,
                        rel_path,
                        size: entry.size.unwrap_or(0),
                        source: RestoreFileSource::DirectFile {
                            sha1: entry.sha1,
                            etag: entry.etag,
                            content_modified_at: entry.content_modified_at.or(entry.modified_at),
                        },
                    });
                }
                _ => {}
            }
        }
    }

    folders.sort();
    folders.dedup();
    // Sort deterministically with DirectFile before SplitBackup on identical `rel_path` so a
    // colliding split manifest cannot displace a sibling normal file or race on the same `.boxpart`.
    files.sort_by(|a, b| {
        let a_is_split = matches!(a.source, RestoreFileSource::SplitBackup { .. });
        let b_is_split = matches!(b.source, RestoreFileSource::SplitBackup { .. });
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a_is_split.cmp(&b_is_split))
            .then_with(|| a.box_id.cmp(&b.box_id))
    });
    let mut deduped_files: Vec<RestoreFileSpec> = Vec::with_capacity(files.len());
    let mut seen_rel_paths: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(files.len());
    for spec in files {
        let key = if cfg!(windows) {
            spec.rel_path.to_ascii_lowercase()
        } else {
            spec.rel_path.clone()
        };
        if !seen_rel_paths.insert(key) {
            report.files_skipped_unsafe_path += 1;
            report.warnings.push(format!(
                "skipping duplicate restore target '{}' (box item {}) to avoid colliding writes",
                spec.rel_path, spec.box_id
            ));
            continue;
        }
        deduped_files.push(spec);
    }
    let files = deduped_files;
    report.folders_discovered = folders.len();
    report.files_discovered = files.len();

    // 2. Ensure target directory tree (strictly skipped in dry-run and verify-only modes).
    if !opts.dry_run && !opts.verify_only {
        tokio::fs::create_dir_all(&opts.target_dir).await?;
        for rel_dir in &folders {
            check_restore_cancelled(opts.cancel.as_ref())?;
            if has_symlink_component(&opts.target_dir, rel_dir) {
                report.files_skipped_unsafe_path += 1;
                continue;
            }
            let dir_path = rel_path_to_target(&opts.target_dir, rel_dir);
            if tokio::fs::symlink_metadata(&dir_path).await.is_err() {
                tokio::fs::create_dir_all(&dir_path).await?;
                report.folders_created += 1;
            }
        }
    }

    // 3. Ephemeral in-memory StateStore solely to satisfy `download_file_resumable`'s session FK
    //    without writing a single byte to the daemon's real SQLite database.
    let ephemeral_store = Arc::new(StateStore::open_in_memory()?);
    let ephemeral_root = ephemeral_store.insert_sync_root(&NewSyncRoot {
        box_folder_id: opts.box_folder_id.clone(),
        name: "restore".to_string(),
        sync_mode: SyncMode::BackupUploadOnly,
        local_path: opts.target_dir.to_string_lossy().into_owned(),
        local_override_path: None,
        root_marker_uuid: "ephemeral-restore".to_string(),
        expected_mount_point: None,
        expected_device_id: None,
        enabled: true,
    })?;
    let ephemeral_root_id = ephemeral_root.id;

    // 4. Inspect existing files for verified resume / audit and download missing/overwritten files concurrently.
    enum FileRestoreResult {
        SkippedVerified,
        SkippedDifferent,
        VerifyMissing(String, u64),
        VerifyMismatched(String),
        PlannedDryRun(u64),
        Downloaded { bytes: u64, is_split: bool },
        Cancelled,
        Failed(RestoreFailure),
    }

    let concurrency = opts.concurrency.clamp(1, MAX_RESTORE_CONCURRENCY);
    let mut file_iter = files.into_iter();
    let mut dl_in_flight = FuturesUnordered::new();

    while !dl_in_flight.is_empty() || file_iter.len() > 0 {
        check_restore_cancelled(opts.cancel.as_ref())?;
        while dl_in_flight.len() < concurrency {
            if opts.cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
                break;
            }
            let Some(spec) = file_iter.next() else {
                break;
            };
            let client_c = client.clone();
            let store_c = Arc::clone(&ephemeral_store);
            let target_dir_c = opts.target_dir.clone();
            let dry_run = opts.dry_run;
            let verify_only = opts.verify_only;
            let conflict_policy = opts.conflict_policy;
            let cancel_c = opts.cancel.clone();

            dl_in_flight.push(async move {
                if has_symlink_component(&target_dir_c, &spec.rel_path) {
                    if verify_only {
                        return FileRestoreResult::VerifyMismatched(spec.rel_path);
                    }
                    return FileRestoreResult::Failed(RestoreFailure {
                        rel_path: spec.rel_path,
                        box_id: spec.box_id,
                        error: "refused to traverse or overwrite symbolic link at target path"
                            .to_string(),
                    });
                }

                let target_path = rel_path_to_target(&target_dir_c, &spec.rel_path);
                let mut existing_differs = false;
                let mut existing_non_regular = false;

                if let Ok(meta) = tokio::fs::symlink_metadata(&target_path).await {
                    if meta.file_type().is_file() {
                        if meta.len() == spec.size {
                            let hash_ok = match &spec.source {
                                RestoreFileSource::DirectFile { sha1, .. } => match sha1.as_deref()
                                {
                                    Some(expected_sha1) => {
                                        compute_file_sha1(&target_path, DEFAULT_HASH_BUFFER_BYTES)
                                            .await
                                            .map(|(hex_sha1, _, _)| {
                                                hex_sha1.eq_ignore_ascii_case(expected_sha1)
                                            })
                                            .unwrap_or(false)
                                    }
                                    None => true,
                                },
                                RestoreFileSource::SplitBackup { manifest, .. } => {
                                    compute_file_sha256_streaming(
                                        &target_path,
                                        DEFAULT_HASH_BUFFER_BYTES,
                                    )
                                    .await
                                    .map(|(hex_sha256, sz)| {
                                        sz == manifest.total_size
                                            && hex_sha256
                                                .eq_ignore_ascii_case(&manifest.whole_file_sha256)
                                    })
                                    .unwrap_or(false)
                                }
                            };
                            if hash_ok {
                                return FileRestoreResult::SkippedVerified;
                            }
                        }
                        existing_differs = true;
                    } else {
                        existing_differs = true;
                        existing_non_regular = true;
                    }
                }

                if verify_only {
                    return if existing_differs {
                        FileRestoreResult::VerifyMismatched(spec.rel_path)
                    } else {
                        FileRestoreResult::VerifyMissing(spec.rel_path, spec.size)
                    };
                }

                if existing_differs && conflict_policy == RestoreConflictPolicy::SkipExisting {
                    return FileRestoreResult::SkippedDifferent;
                }

                if existing_non_regular {
                    return FileRestoreResult::Failed(RestoreFailure {
                        rel_path: spec.rel_path,
                        box_id: spec.box_id,
                        error: "target path exists as a directory or non-regular file".to_string(),
                    });
                }

                if dry_run {
                    return FileRestoreResult::PlannedDryRun(spec.size);
                }

                match spec.source {
                    RestoreFileSource::DirectFile {
                        sha1,
                        etag,
                        content_modified_at,
                    } => {
                        let req = DownloadRequest {
                            sync_root_id: ephemeral_root_id,
                            box_file_id: &spec.box_id,
                            rel_path: &spec.rel_path,
                            target_path: &target_path,
                            expected_etag: etag.as_deref(),
                            expected_sha1: sha1.as_deref(),
                            expected_size: Some(spec.size),
                            content_modified_at: content_modified_at.as_deref(),
                        };
                        match download_file_resumable(&client_c, &store_c, &req).await {
                            Ok(dl) => FileRestoreResult::Downloaded {
                                bytes: dl.size,
                                is_split: false,
                            },
                            Err(err) => FileRestoreResult::Failed(RestoreFailure {
                                rel_path: spec.rel_path,
                                box_id: spec.box_id,
                                error: err.to_string(),
                            }),
                        }
                    }
                    RestoreFileSource::SplitBackup {
                        split_folder_id,
                        manifest,
                        part_box_ids,
                    } => match restore_split_backup_from_box_manifest(
                        &client_c,
                        &split_folder_id,
                        &manifest,
                        &part_box_ids,
                        &target_path,
                        cancel_c.as_ref(),
                    )
                    .await
                    {
                        Ok(restored_bytes) => FileRestoreResult::Downloaded {
                            bytes: restored_bytes,
                            is_split: true,
                        },
                        Err(SplitBackupError::Cancelled) => FileRestoreResult::Cancelled,
                        Err(err) => FileRestoreResult::Failed(RestoreFailure {
                            rel_path: spec.rel_path,
                            box_id: spec.box_id,
                            error: err.to_string(),
                        }),
                    },
                }
            });
        }

        if dl_in_flight.is_empty() {
            break;
        }
        let next_dl = if let Some(sig) = opts.cancel.as_ref() {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                ))),
                item = dl_in_flight.next() => item,
            }
        } else {
            dl_in_flight.next().await
        };
        let Some(outcome) = next_dl else {
            break;
        };
        match outcome {
            FileRestoreResult::SkippedVerified => {
                report.files_skipped_verified += 1;
            }
            FileRestoreResult::SkippedDifferent => {
                report.files_skipped_different += 1;
            }
            FileRestoreResult::VerifyMissing(rel, sz) => {
                report.files_missing += 1;
                report.bytes_planned = report.bytes_planned.saturating_add(sz);
                if report.missing_paths.len() < MAX_REPORTED_DIFF_PATHS {
                    report.missing_paths.push(rel);
                }
            }
            FileRestoreResult::VerifyMismatched(rel) => {
                report.files_mismatched += 1;
                if report.mismatched_paths.len() < MAX_REPORTED_DIFF_PATHS {
                    report.mismatched_paths.push(rel);
                }
            }
            FileRestoreResult::PlannedDryRun(sz) => {
                report.files_to_download += 1;
                report.bytes_planned = report.bytes_planned.saturating_add(sz);
            }
            FileRestoreResult::Downloaded { bytes, is_split } => {
                report.files_to_download += 1;
                report.files_downloaded += 1;
                if is_split {
                    report.split_backups_restored += 1;
                }
                report.bytes_planned = report.bytes_planned.saturating_add(bytes);
                report.bytes_downloaded = report.bytes_downloaded.saturating_add(bytes);
            }
            FileRestoreResult::Cancelled => {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                )));
            }
            FileRestoreResult::Failed(failure) => {
                report.files_to_download += 1;
                report.files_failed += 1;
                report.failures.push(failure);
            }
        }
    }

    report.missing_paths.sort();
    report.mismatched_paths.sort();
    report.failures.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use async_trait::async_trait;
    use sha1::{Digest, Sha1};
    use std::fs;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct StaticAuth;

    #[async_trait]
    impl AuthProvider for StaticAuth {
        fn provider_name(&self) -> &'static str {
            "static-test"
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

    #[tokio::test]
    async fn test_verified_restore_dry_run_resume_skip_and_overwrite_with_path_guard() {
        let server = MockServer::start().await;
        let payload_a = b"config-alpha-v1";
        let payload_b = b"model-weights-v2";
        let sha_a = hex::encode(Sha1::digest(payload_a));
        let sha_b = hex::encode(Sha1::digest(payload_b));

        Mock::given(method("GET"))
            .and(path("/2.0/folders/root-backup/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 3,
                "entries": [
                    {
                        "type": "folder",
                        "id": "sub-1",
                        "name": "nested",
                        "item_status": "active"
                    },
                    {
                        "type": "file",
                        "id": "file-a",
                        "name": "alpha.conf",
                        "size": payload_a.len(),
                        "sha1": sha_a,
                        "etag": "e-a",
                        "content_modified_at": "2026-01-15T12:00:00Z",
                        "item_status": "active"
                    },
                    {
                        "type": "file",
                        "id": "file-evil",
                        "name": "../escape.txt",
                        "size": 4,
                        "sha1": hex::encode(Sha1::digest(b"evil")),
                        "item_status": "active"
                    }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/sub-1/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [
                    {
                        "type": "file",
                        "id": "file-b",
                        "name": "beta.bin",
                        "size": payload_b.len(),
                        "sha1": sha_b,
                        "etag": "e-b",
                        "content_modified_at": "2026-01-16T08:30:00Z",
                        "item_status": "active"
                    }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/files/file-a/content"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload_a.to_vec()))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/files/file-b/content"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload_b.to_vec()))
            .mount(&server)
            .await;

        // Strictly zero mutating Box API requests during restore.
        for mutating in ["POST", "PUT", "DELETE"] {
            Mock::given(method(mutating))
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(&server)
                .await;
        }

        let cfg = BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        };
        let client = BoxApiClient::new(Arc::new(StaticAuth), cfg).unwrap();
        let tmp = TempDir::new().unwrap();
        let target_dir = tmp.path().join("restored");

        // 1. Dry-run discovers both files, blocks traversal name, and writes zero files to disk.
        let dry = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root-backup".to_string(),
                target_dir: target_dir.clone(),
                prefix: None,
                dry_run: true,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(dry.folders_discovered, 1);
        assert_eq!(dry.files_discovered, 2);
        assert_eq!(dry.files_skipped_unsafe_path, 1);
        assert_eq!(dry.files_to_download, 2);
        assert_eq!(dry.files_downloaded, 0);
        assert!(!target_dir.exists());

        // 2. Real restore creates directory tree and downloads + verifies both files.
        let run1 = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root-backup".to_string(),
                target_dir: target_dir.clone(),
                prefix: None,
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(run1.folders_created, 1);
        assert_eq!(run1.files_downloaded, 2);
        assert_eq!(run1.files_failed, 0);
        assert_eq!(fs::read(target_dir.join("alpha.conf")).unwrap(), payload_a);
        assert_eq!(
            fs::read(target_dir.join("nested/beta.bin")).unwrap(),
            payload_b
        );
        assert!(!tmp.path().join("escape.txt").exists());

        // 3. Re-running skips already-verified files and preserves locally altered files under SkipExisting.
        fs::write(target_dir.join("alpha.conf"), b"local-modified").unwrap();
        let run2 = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root-backup".to_string(),
                target_dir: target_dir.clone(),
                prefix: None,
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(run2.files_skipped_verified, 1);
        assert_eq!(run2.files_skipped_different, 1);
        assert_eq!(run2.files_downloaded, 0);
        assert_eq!(
            fs::read(target_dir.join("alpha.conf")).unwrap(),
            b"local-modified"
        );

        // 4. Re-running with Overwrite restores the modified file cleanly while still skipping verified beta.bin.
        let run3 = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root-backup".to_string(),
                target_dir: target_dir.clone(),
                prefix: None,
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::Overwrite,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(run3.files_skipped_verified, 1);
        assert_eq!(run3.files_downloaded, 1);
        assert_eq!(fs::read(target_dir.join("alpha.conf")).unwrap(), payload_a);
    }

    #[tokio::test]
    async fn test_restore_prefix_verify_only_symlink_dir_collision_vanished_folder_and_cancel() {
        let server = MockServer::start().await;
        let payload_keep = b"team-sub-keep-v1";
        let payload_dir_clash = b"wants-file-here";
        let sha_keep = hex::encode(Sha1::digest(payload_keep));
        let sha_clash = hex::encode(Sha1::digest(payload_dir_clash));

        // Root has `team` and `unrelated` — `unrelated` MUST receive 0 API calls when `--prefix team/sub` is used!
        Mock::given(method("GET"))
            .and(path("/2.0/folders/root/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 2,
                "entries": [
                    { "type": "folder", "id": "f-team", "name": "team", "item_status": "active" },
                    { "type": "folder", "id": "f-unrelated", "name": "unrelated", "item_status": "active" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/f-unrelated/items"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/f-team/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [
                    { "type": "folder", "id": "f-sub", "name": "sub", "item_status": "active" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/f-sub/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 3,
                "entries": [
                    { "type": "folder", "id": "f-vanished", "name": "gone_mid_restore", "item_status": "active" },
                    { "type": "file", "id": "file-keep", "name": "keep.txt", "size": payload_keep.len(), "sha1": sha_keep, "item_status": "active" },
                    { "type": "file", "id": "file-clash", "name": "clash_target", "size": payload_dir_clash.len(), "sha1": sha_clash, "item_status": "active" }
                ]
            })))
            .mount(&server)
            .await;

        // Child subfolder vanishes with 404 mid-restore -> must be tolerated without aborting!
        Mock::given(method("GET"))
            .and(path("/2.0/folders/f-vanished/items"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "type": "error", "status": 404, "code": "not_found", "message": "Vanished"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/files/file-keep/content"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload_keep.to_vec()))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/files/file-clash/content"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload_dir_clash.to_vec()))
            .mount(&server)
            .await;

        let cfg = BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        };
        let client = BoxApiClient::new(Arc::new(StaticAuth), cfg).unwrap();
        let tmp = TempDir::new().unwrap();
        let target_dir = tmp.path().join("restored");

        // 1. Unsafe prefix traversal must fail immediately before touching disk.
        let bad_pfx = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root".to_string(),
                target_dir: target_dir.clone(),
                prefix: Some("team/../etc".to_string()),
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await;
        assert!(bad_pfx.is_err());

        // 2. Verify-only audit on empty target reports 2 missing files with 0 disk writes!
        let audit1 = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root".to_string(),
                target_dir: target_dir.clone(),
                prefix: Some("team/sub".to_string()),
                dry_run: false,
                verify_only: true,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert!(audit1.verify_only);
        assert_eq!(audit1.folders_skipped_vanished, 1);
        assert_eq!(audit1.files_missing, 2);
        assert_eq!(audit1.files_mismatched, 0);
        assert_eq!(audit1.files_downloaded, 0);
        assert!(
            !target_dir.exists(),
            "verify_only must write zero directories"
        );

        // 3. Single-file prefix restores ONLY `team/sub/keep.txt` directly!
        let single = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root".to_string(),
                target_dir: target_dir.clone(),
                prefix: Some("team/sub/keep.txt".to_string()),
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(single.files_discovered, 1);
        assert_eq!(single.files_downloaded, 1);
        assert_eq!(
            fs::read(target_dir.join("team/sub/keep.txt")).unwrap(),
            payload_keep
        );

        // 4. Directory-vs-file collision under Overwrite fails gracefully without deleting dir!
        let clash_dir = target_dir.join("team/sub/clash_target");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::write(clash_dir.join("keep_me.txt"), b"must-survive").unwrap();
        let clash_rep = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root".to_string(),
                target_dir: target_dir.clone(),
                prefix: Some("team/sub".to_string()),
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::Overwrite,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(clash_rep.files_skipped_verified, 1);
        assert_eq!(clash_rep.files_failed, 1);
        assert_eq!(clash_rep.folders_skipped_vanished, 1);
        assert_eq!(
            fs::read(clash_dir.join("keep_me.txt")).unwrap(),
            b"must-survive"
        );

        // 5. Verify-only reports 1 verified + 1 mismatched (the directory occupying clash_target).
        let audit2 = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root".to_string(),
                target_dir: target_dir.clone(),
                prefix: Some("team/sub".to_string()),
                dry_run: false,
                verify_only: true,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(audit2.files_skipped_verified, 1);
        assert_eq!(audit2.files_mismatched, 1);
        assert_eq!(audit2.files_missing, 0);

        // 6. Symlink at destination path must NEVER be written through or overwritten!
        #[cfg(unix)]
        {
            let outside_secret = tmp.path().join("outside_secret.txt");
            fs::write(&outside_secret, b"do-not-clobber").unwrap();
            let sym_target = tmp.path().join("sym_restore");
            fs::create_dir_all(sym_target.join("team/sub")).unwrap();
            std::os::unix::fs::symlink(&outside_secret, sym_target.join("team/sub/keep.txt"))
                .unwrap();
            let sym_rep = execute_verified_restore(
                &client,
                &RestoreOptions {
                    box_folder_id: "root".to_string(),
                    target_dir: sym_target.clone(),
                    prefix: Some("team/sub/keep.txt".to_string()),
                    dry_run: false,
                    verify_only: false,
                    conflict_policy: RestoreConflictPolicy::Overwrite,
                    concurrency: 2,
                    cancel: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(sym_rep.files_failed, 1);
            assert_eq!(fs::read(&outside_secret).unwrap(), b"do-not-clobber");
        }

        // 7. Cooperative cancellation stops restore immediately with Interrupted.
        let cancel = CancelSignal::new();
        cancel.cancel();
        let cancelled = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root".to_string(),
                target_dir: target_dir.clone(),
                prefix: Some("team/sub".to_string()),
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: Some(cancel),
            },
        )
        .await;
        assert!(matches!(
            cancelled,
            Err(TransferError::Io(ref e)) if e.kind() == io::ErrorKind::Interrupted
        ));
    }

    #[tokio::test]
    async fn test_stress_concurrent_restore_120_files_under_503_faults_converges_sha1() {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::any;
        use wiremock::{Request, Respond};

        struct RestoreStressResponder {
            folders: HashMap<String, Vec<serde_json::Value>>,
            files: HashMap<String, Vec<u8>>,
            fault_counter: AtomicUsize,
            fault_budget: AtomicUsize,
        }

        impl Respond for RestoreStressResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let n = self.fault_counter.fetch_add(1, Ordering::Relaxed);
                if n.is_multiple_of(11) {
                    let mut cur = self.fault_budget.load(Ordering::SeqCst);
                    let mut injected = false;
                    while cur > 0 {
                        match self.fault_budget.compare_exchange_weak(
                            cur,
                            cur - 1,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(_) => {
                                injected = true;
                                break;
                            }
                            Err(actual) => cur = actual,
                        }
                    }
                    if injected {
                        return ResponseTemplate::new(503).set_body_json(serde_json::json!({
                            "type": "error", "status": 503, "code": "unavailable", "message": "Transient 503"
                        }));
                    }
                }
                let p = req.url.path();
                if p.starts_with("/2.0/folders/") && p.ends_with("/items") {
                    let fid = p
                        .trim_start_matches("/2.0/folders/")
                        .trim_end_matches("/items");
                    if let Some(entries) = self.folders.get(fid) {
                        return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "total_count": entries.len(),
                            "entries": entries
                        }));
                    }
                }
                if p.starts_with("/2.0/files/") && p.ends_with("/content") {
                    let fid = p
                        .trim_start_matches("/2.0/files/")
                        .trim_end_matches("/content");
                    if let Some(bytes) = self.files.get(fid) {
                        return ResponseTemplate::new(200).set_body_bytes(bytes.clone());
                    }
                }
                ResponseTemplate::new(404)
            }
        }

        let mut folders: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
        let mut files: HashMap<String, Vec<u8>> = HashMap::new();
        let mut root_entries = Vec::new();
        for dir_idx in 0..6usize {
            let dir_id = format!("dir-{dir_idx}");
            root_entries.push(serde_json::json!({
                "type": "folder",
                "id": dir_id,
                "name": format!("batch_{dir_idx}"),
                "item_status": "active"
            }));
            let mut dir_entries = Vec::new();
            for file_idx in 0..20usize {
                let fid = format!("f-{dir_idx}-{file_idx}");
                let data = format!(
                    "restore-stress-payload-dir{dir_idx}-file{file_idx}-{}",
                    "x".repeat(file_idx * 37)
                )
                .into_bytes();
                let sha = hex::encode(Sha1::digest(&data));
                dir_entries.push(serde_json::json!({
                    "type": "file",
                    "id": fid,
                    "name": format!("item_{file_idx:02}.dat"),
                    "size": data.len(),
                    "sha1": sha,
                    "etag": "1",
                    "item_status": "active"
                }));
                files.insert(fid, data);
            }
            folders.insert(dir_id, dir_entries);
        }
        folders.insert("root".to_string(), root_entries);

        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(RestoreStressResponder {
                folders,
                files,
                fault_counter: AtomicUsize::new(0),
                fault_budget: AtomicUsize::new(10),
            })
            .mount(&server)
            .await;

        let cfg = BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 4,
            ..BoxApiConfig::default()
        };
        let client = BoxApiClient::new(Arc::new(StaticAuth), cfg).unwrap();
        let tmp = TempDir::new().unwrap();
        let target_dir = tmp.path().join("stress_restored");

        let rep = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root".to_string(),
                target_dir: target_dir.clone(),
                prefix: None,
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 8,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(rep.folders_discovered, 6);
        assert_eq!(rep.files_discovered, 120);
        assert_eq!(rep.files_downloaded, 120);
        assert_eq!(rep.files_failed, 0);

        // Follow-up verify-only audit must confirm 120/120 exact SHA-1 matches with 0 drift!
        let audit = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root".to_string(),
                target_dir,
                prefix: None,
                dry_run: false,
                verify_only: true,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 8,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(audit.files_skipped_verified, 120);
        assert_eq!(audit.files_missing, 0);
        assert_eq!(audit.files_mismatched, 0);
        assert_eq!(audit.files_failed, 0);
    }

    #[test]
    fn test_resolve_safe_restore_filename_blocks_traversal_and_falls_back_cleanly() {
        assert_eq!(
            resolve_safe_restore_filename("BETSE_sim.zip", "fallback.zip").unwrap(),
            ("BETSE_sim.zip".to_string(), None)
        );
        // Backslash is not a safe cross-platform component -> deterministic fallback with warning.
        let (name, warn) =
            resolve_safe_restore_filename("weird\\name.zip", "weird_name.zip").unwrap();
        assert_eq!(name, "weird_name.zip");
        assert!(warn.is_some());

        // Path traversal and NUL are unconditionally rejected regardless of fallback.
        for bad in ["", ".", "..", "../escape.txt", "sub/file.txt", "nul\0byte"] {
            assert!(
                resolve_safe_restore_filename(bad, "safe.txt").is_err(),
                "expected '{bad}' to be rejected unconditionally"
            );
        }
    }

    #[tokio::test]
    async fn test_execute_verified_restore_split_auto_rejoin_prefix_verify_incomplete_and_decoder()
    {
        use crate::split_backup::{
            SplitBackupManifest, SplitBackupPartEntry, SPLIT_BACKUP_SCHEMA_VERSION,
        };
        use ring::digest::{self as ring_digest};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let server = MockServer::start().await;
        let part1 = b"first-half-of-oversized-archive-";
        let part2 = b"second-half-of-oversized-archive!";
        let mut joined = Vec::new();
        joined.extend_from_slice(part1);
        joined.extend_from_slice(part2);

        let p1_sha256 = hex::encode(ring_digest::digest(&ring_digest::SHA256, part1).as_ref());
        let p2_sha256 = hex::encode(ring_digest::digest(&ring_digest::SHA256, part2).as_ref());
        let whole_sha256 = hex::encode(ring_digest::digest(&ring_digest::SHA256, &joined).as_ref());
        let p1_sha1 = hex::encode(Sha1::digest(part1));
        let p2_sha1 = hex::encode(Sha1::digest(part2));

        let manifest = SplitBackupManifest {
            schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
            app_version: crate::APP_VERSION.to_string(),
            original_name: "bigfile.zip".to_string(),
            total_size: joined.len() as u64,
            part_size: part1.len() as u64,
            whole_file_sha256: whole_sha256.clone(),
            whole_file_sha1: Some(hex::encode(Sha1::digest(&joined))),
            content_modified_at: Some("2026-04-01T10:20:30Z".to_string()),
            created_at: "2026-04-01T10:21:00Z".to_string(),
            parts: vec![
                SplitBackupPartEntry {
                    index: 1,
                    name: "part_0001.bin".to_string(),
                    offset: 0,
                    size: part1.len() as u64,
                    sha256: p1_sha256,
                    box_file_id: Some("sp-1".to_string()),
                    sha1: Some(p1_sha1.clone()),
                },
                SplitBackupPartEntry {
                    index: 2,
                    name: "part_0002.bin".to_string(),
                    offset: part1.len() as u64,
                    size: part2.len() as u64,
                    sha256: p2_sha256,
                    box_file_id: Some("sp-2".to_string()),
                    sha1: Some(p2_sha1.clone()),
                },
            ],
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let normal_payload = b"regular-user-doc";
        let normal_sha1 = hex::encode(Sha1::digest(normal_payload));

        // Root has:
        // - `dir` (containing valid `bigfile.zip.openboxsync-split` + normal file)
        // - `unfinished.tar.openboxsync-split` (missing MANIFEST.json, only part_0001.bin -> MUST skip with warning!)
        // - `user.openboxsync-split` (no MANIFEST.json, contains normal user file `notes.txt` -> restores as normal folder!)
        Mock::given(method("GET"))
            .and(path("/2.0/folders/root-s/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 3,
                "entries": [
                    { "type": "folder", "id": "f-dir", "name": "dir", "item_status": "active" },
                    { "type": "folder", "id": "f-incomplete", "name": "unfinished.tar.openboxsync-split", "item_status": "active" },
                    { "type": "folder", "id": "f-user-weird", "name": "user.openboxsync-split", "item_status": "active" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/f-dir/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 2,
                "entries": [
                    { "type": "folder", "id": "f-split-ok", "name": "bigfile.zip.openboxsync-split", "item_status": "active" },
                    { "type": "file", "id": "file-norm", "name": "readme.txt", "size": normal_payload.len(), "sha1": normal_sha1, "item_status": "active" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/f-split-ok/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 4,
                "entries": [
                    { "type": "file", "id": "sp-1", "name": "part_0001.bin", "size": part1.len(), "sha1": p1_sha1, "item_status": "active" },
                    { "type": "file", "id": "sp-2", "name": "part_0002.bin", "size": part2.len(), "sha1": p2_sha1, "item_status": "active" },
                    { "type": "file", "id": "sp-readme", "name": "RESTORE.txt", "size": 20, "item_status": "active" },
                    { "type": "file", "id": "sp-manifest", "name": "MANIFEST.json", "size": manifest_bytes.len(), "item_status": "active" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/f-incomplete/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 2,
                "entries": [
                    { "type": "file", "id": "inc-p1", "name": "part_0001.bin", "size": 100, "item_status": "active" },
                    { "type": "file", "id": "inc-r", "name": "RESTORE.txt", "size": 20, "item_status": "active" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/f-user-weird/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [
                    { "type": "file", "id": "file-weird-note", "name": "notes.txt", "size": normal_payload.len(), "sha1": normal_sha1, "item_status": "active" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/files/sp-manifest/content"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(manifest_bytes))
            .mount(&server)
            .await;

        let part_dl_counter = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&part_dl_counter);
        let p1_vec = part1.to_vec();
        Mock::given(method("GET"))
            .and(path("/2.0/files/sp-1/content"))
            .respond_with(move |_req: &wiremock::Request| {
                c1.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(206).set_body_bytes(p1_vec.clone())
            })
            .mount(&server)
            .await;
        let c2 = Arc::clone(&part_dl_counter);
        let p2_vec = part2.to_vec();
        Mock::given(method("GET"))
            .and(path("/2.0/files/sp-2/content"))
            .respond_with(move |_req: &wiremock::Request| {
                c2.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(206).set_body_bytes(p2_vec.clone())
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/files/file-norm/content"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(normal_payload.to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/files/file-weird-note/content"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(normal_payload.to_vec()))
            .mount(&server)
            .await;

        let cfg = BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        };
        let client = BoxApiClient::new(Arc::new(StaticAuth), cfg).unwrap();
        let tmp = TempDir::new().unwrap();
        let target_dir = tmp.path().join("restored");

        // 1. Full restore discovers & rejoins `dir/bigfile.zip`, skips incomplete split folder
        //    with warning, and restores `user.openboxsync-split/notes.txt` as a normal folder!
        let rep = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root-s".to_string(),
                target_dir: target_dir.clone(),
                prefix: None,
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(rep.files_discovered, 3);
        assert_eq!(rep.files_downloaded, 3);
        assert_eq!(rep.split_backups_restored, 1);
        assert_eq!(rep.split_backups_skipped_incomplete, 1);
        assert_eq!(rep.files_failed, 0);
        assert!(rep
            .warnings
            .iter()
            .any(|w| w.contains("unfinished.tar.openboxsync-split")));
        assert_eq!(
            fs::read(target_dir.join("dir/bigfile.zip")).unwrap(),
            joined
        );
        assert!(!target_dir
            .join("dir/bigfile.zip.openboxsync-split")
            .exists());
        assert!(!target_dir.join("unfinished.tar.openboxsync-split").exists());
        assert_eq!(
            fs::read(target_dir.join("user.openboxsync-split/notes.txt")).unwrap(),
            normal_payload
        );

        // 2. `--verify-only` against already-restored split file downloads 0 part bytes!
        part_dl_counter.store(0, Ordering::SeqCst);
        let audit = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root-s".to_string(),
                target_dir: target_dir.clone(),
                prefix: Some("dir/bigfile.zip".to_string()),
                dry_run: false,
                verify_only: true,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(audit.files_discovered, 1);
        assert_eq!(audit.files_skipped_verified, 1);
        assert_eq!(audit.files_missing, 0);
        assert_eq!(audit.files_mismatched, 0);
        assert_eq!(part_dl_counter.load(Ordering::SeqCst), 0);

        // 3. `--prefix "dir/bigfile.zip"` into a fresh target dir restores ONLY that split file!
        let single_target = tmp.path().join("single_split");
        let pfx_rep = execute_verified_restore(
            &client,
            &RestoreOptions {
                box_folder_id: "root-s".to_string(),
                target_dir: single_target.clone(),
                prefix: Some("dir/bigfile.zip".to_string()),
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(pfx_rep.files_discovered, 1);
        assert_eq!(pfx_rep.files_downloaded, 1);
        assert_eq!(pfx_rep.split_backups_restored, 1);
        assert_eq!(
            fs::read(single_target.join("dir/bigfile.zip")).unwrap(),
            joined
        );
        assert!(!single_target.join("dir/readme.txt").exists());

        // 4. Custom `BackupFolderNameDecoder` hook rewrites logical child names + surfaces warnings!
        struct CustomTestDecoder;

        #[async_trait]
        impl BackupFolderNameDecoder for CustomTestDecoder {
            async fn decode_folder_children(
                &self,
                _client: &BoxApiClient,
                folder_id: &str,
                raw_entries: Vec<BoxEntry>,
                _cancel: Option<&CancelSignal>,
            ) -> Result<(Vec<DecodedFolderChild>, Vec<String>), TransferError> {
                let mut warnings = Vec::new();
                if folder_id == "f-dir" {
                    warnings.push("decoder active on f-dir".to_string());
                }
                let children = raw_entries
                    .into_iter()
                    .filter(|e| e.item_status.as_deref().is_none_or(|s| s == "active"))
                    .map(|box_entry| {
                        let (logical_name, fallback_warning) = if box_entry.name == "readme.txt" {
                            (
                                "decoded_readme.txt".to_string(),
                                Some("mapped readme.txt -> decoded_readme.txt".to_string()),
                            )
                        } else {
                            (box_entry.name.clone(), None)
                        };
                        DecodedFolderChild {
                            box_entry,
                            logical_name,
                            fallback_warning,
                        }
                    })
                    .collect();
                Ok((children, warnings))
            }
        }

        let decoded_target = tmp.path().join("decoded_restore");
        let dec_rep = execute_verified_restore_with_decoder(
            &client,
            &RestoreOptions {
                box_folder_id: "root-s".to_string(),
                target_dir: decoded_target.clone(),
                prefix: Some("dir".to_string()),
                dry_run: false,
                verify_only: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
                cancel: None,
            },
            &CustomTestDecoder,
        )
        .await
        .unwrap();
        assert_eq!(dec_rep.files_downloaded, 2);
        assert_eq!(dec_rep.split_backups_restored, 1);
        assert_eq!(
            fs::read(decoded_target.join("dir/decoded_readme.txt")).unwrap(),
            normal_payload
        );
        assert_eq!(
            fs::read(decoded_target.join("dir/bigfile.zip")).unwrap(),
            joined
        );
        assert!(dec_rep
            .warnings
            .iter()
            .any(|w| w.contains("decoder active on f-dir")));
        assert!(dec_rep
            .warnings
            .iter()
            .any(|w| w.contains("mapped readme.txt -> decoded_readme.txt")));
    }
}
