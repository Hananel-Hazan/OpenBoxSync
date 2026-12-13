use crate::box_api::{BoxApiClient, BoxApiError};
use crate::db::{NewSyncRoot, StateStore, SyncMode};
use crate::reconciler::CancelSignal;
use crate::transfers::{
    compute_file_sha1, download_file_resumable, DownloadRequest, TransferError,
    DEFAULT_HASH_BUFFER_BYTES,
};
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatched_paths: Vec<String>,
    pub failures: Vec<RestoreFailure>,
}

#[derive(Debug, Clone)]
struct RestoreFileSpec {
    box_id: String,
    rel_path: String,
    size: u64,
    sha1: Option<String>,
    etag: Option<String>,
    content_modified_at: Option<String>,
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
        if !is_safe_restore_component(seg) {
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

/// Performs a one-way, SHA-1-verified, resumable restore (or read-only `--verify-only` integrity
/// audit) from a Box folder (or targeted `--prefix` subpath) into `opts.target_dir`.
///
/// Never modifies Box cloud data and never touches any persistent OpenBoxSync sync-root database.
pub async fn execute_verified_restore(
    client: &BoxApiClient,
    opts: &RestoreOptions,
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
    let mut queue: VecDeque<(String, String)> = VecDeque::new();
    let mut root_crawl_prefix = String::new();

    if prefix_segments.is_empty() {
        queue.push_back((opts.box_folder_id.clone(), String::new()));
    } else {
        let mut cur_folder_id = opts.box_folder_id.clone();
        let mut cur_rel = String::new();
        for (idx, seg) in prefix_segments.iter().enumerate() {
            check_restore_cancelled(opts.cancel.as_ref())?;
            let entries = if let Some(sig) = opts.cancel.as_ref() {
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

            let matched = entries
                .iter()
                .find(|e| e.item_status.as_deref().is_none_or(|s| s == "active") && e.name == *seg)
                .or_else(|| {
                    entries.iter().find(|e| {
                        e.item_status.as_deref().is_none_or(|s| s == "active")
                            && e.name.eq_ignore_ascii_case(seg)
                    })
                })
                .cloned();

            let Some(entry) = matched else {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "prefix '{}' not found inside Box folder '{}'",
                        normalized_prefix.as_deref().unwrap_or(""),
                        opts.box_folder_id
                    ),
                )));
            };
            if !is_safe_restore_component(&entry.name) {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "matched Box item '{}' has an unsafe path component",
                        entry.name
                    ),
                )));
            }
            let next_rel = if cur_rel.is_empty() {
                entry.name.clone()
            } else {
                format!("{cur_rel}/{}", entry.name)
            };
            let is_last = idx + 1 == prefix_segments.len();
            match entry.item_type.as_str() {
                "folder" => {
                    folders.push(next_rel.clone());
                    if is_last {
                        root_crawl_prefix = next_rel.clone();
                        queue.push_back((entry.id, next_rel));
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
                        sha1: entry.sha1,
                        etag: entry.etag,
                        content_modified_at: entry.content_modified_at.or(entry.modified_at),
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
            let Some((fid, prefix)) = queue.pop_front() else {
                break;
            };
            let client_c = client.clone();
            crawl_in_flight.push(async move {
                let res = client_c.list_all_folder_items(&fid).await;
                (prefix, res)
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
        let Some((prefix, res)) = next_crawl else {
            break;
        };
        let entries = match res {
            Ok(list) => list,
            Err(BoxApiError::NotFound(_)) if prefix != root_crawl_prefix => {
                // A child Box subfolder disappeared mid-restore; record it and keep restoring siblings.
                report.folders_skipped_vanished += 1;
                continue;
            }
            Err(err) => return Err(TransferError::Api(err)),
        };
        for entry in entries {
            if !entry.item_status.as_deref().is_none_or(|s| s == "active") {
                continue;
            }
            if !is_safe_restore_component(&entry.name) {
                report.files_skipped_unsafe_path += 1;
                continue;
            }
            let rel_path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            match entry.item_type.as_str() {
                "folder" => {
                    folders.push(rel_path.clone());
                    queue.push_back((entry.id, rel_path));
                }
                "file" => {
                    files.push(RestoreFileSpec {
                        box_id: entry.id,
                        rel_path,
                        size: entry.size.unwrap_or(0),
                        sha1: entry.sha1,
                        etag: entry.etag,
                        content_modified_at: entry.content_modified_at.or(entry.modified_at),
                    });
                }
                _ => {}
            }
        }
    }

    folders.sort();
    folders.dedup();
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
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
        Downloaded(u64),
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
                            let sha_ok = match spec.sha1.as_deref() {
                                Some(expected_sha1) => {
                                    compute_file_sha1(&target_path, DEFAULT_HASH_BUFFER_BYTES)
                                        .await
                                        .map(|(hex_sha1, _, _)| {
                                            hex_sha1.eq_ignore_ascii_case(expected_sha1)
                                        })
                                        .unwrap_or(false)
                                }
                                None => true,
                            };
                            if sha_ok {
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

                let req = DownloadRequest {
                    sync_root_id: ephemeral_root_id,
                    box_file_id: &spec.box_id,
                    rel_path: &spec.rel_path,
                    target_path: &target_path,
                    expected_etag: spec.etag.as_deref(),
                    expected_sha1: spec.sha1.as_deref(),
                    expected_size: Some(spec.size),
                    content_modified_at: spec.content_modified_at.as_deref(),
                };
                match download_file_resumable(&client_c, &store_c, &req).await {
                    Ok(dl) => FileRestoreResult::Downloaded(dl.size),
                    Err(err) => FileRestoreResult::Failed(RestoreFailure {
                        rel_path: spec.rel_path,
                        box_id: spec.box_id,
                        error: err.to_string(),
                    }),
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
            FileRestoreResult::Downloaded(sz) => {
                report.files_to_download += 1;
                report.files_downloaded += 1;
                report.bytes_planned = report.bytes_planned.saturating_add(sz);
                report.bytes_downloaded = report.bytes_downloaded.saturating_add(sz);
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
}
