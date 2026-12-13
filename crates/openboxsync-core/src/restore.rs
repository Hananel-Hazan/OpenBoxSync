use crate::box_api::BoxApiClient;
use crate::db::{NewSyncRoot, StateStore, SyncMode};
use crate::transfers::{
    compute_file_sha1, download_file_resumable, DownloadRequest, TransferError,
    DEFAULT_HASH_BUFFER_BYTES,
};
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Default concurrent file download workers for one-way disaster-recovery restores.
pub const DEFAULT_RESTORE_CONCURRENCY: usize = 4;
const MAX_RESTORE_CONCURRENCY: usize = 16;
const DEFAULT_RESTORE_CRAWL_CONCURRENCY: usize = 8;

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
    pub dry_run: bool,
    pub conflict_policy: RestoreConflictPolicy,
    pub concurrency: usize,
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
    pub dry_run: bool,
    pub conflict_policy: RestoreConflictPolicy,
    pub folders_discovered: usize,
    pub files_discovered: usize,
    pub folders_created: usize,
    pub files_to_download: usize,
    pub files_downloaded: usize,
    pub files_skipped_verified: usize,
    pub files_skipped_different: usize,
    pub files_skipped_unsafe_path: usize,
    pub files_failed: usize,
    pub bytes_planned: u64,
    pub bytes_downloaded: u64,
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
        if crate::platform::check_windows_filename_issue(name).is_some() {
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

/// Performs a one-way, SHA-1-verified, resumable restore from a Box folder into `opts.target_dir`.
///
/// Never modifies Box cloud data and never touches any persistent OpenBoxSync sync-root database.
pub async fn execute_verified_restore(
    client: &BoxApiClient,
    opts: &RestoreOptions,
) -> Result<RestoreReport, TransferError> {
    let mut report = RestoreReport {
        box_folder_id: opts.box_folder_id.clone(),
        target_dir: opts.target_dir.to_string_lossy().into_owned(),
        dry_run: opts.dry_run,
        conflict_policy: opts.conflict_policy,
        ..RestoreReport::default()
    };

    // 1. Crawl the Box folder tree concurrently (respecting Box 429 adaptive crawl concurrency).
    let mut folders: Vec<String> = Vec::new();
    let mut files: Vec<RestoreFileSpec> = Vec::new();
    let mut queue: VecDeque<(String, String)> = VecDeque::new();
    queue.push_back((opts.box_folder_id.clone(), String::new()));

    let mut crawl_in_flight = FuturesUnordered::new();
    while !queue.is_empty() || !crawl_in_flight.is_empty() {
        let target_conc = client
            .effective_crawl_concurrency(DEFAULT_RESTORE_CRAWL_CONCURRENCY)
            .max(1);
        while crawl_in_flight.len() < target_conc {
            let Some((fid, prefix)) = queue.pop_front() else {
                break;
            };
            let client_c = client.clone();
            crawl_in_flight.push(async move {
                let res = client_c.list_all_folder_items(&fid).await;
                (prefix, res)
            });
        }

        let Some((prefix, res)) = crawl_in_flight.next().await else {
            break;
        };
        let entries = res?;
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
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    report.folders_discovered = folders.len();
    report.files_discovered = files.len();

    // 2. Ensure target directory tree (skipped in dry-run).
    if !opts.dry_run {
        tokio::fs::create_dir_all(&opts.target_dir).await?;
        for rel_dir in &folders {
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

    // 4. Inspect existing files for verified resume and download missing/overwritten files concurrently.
    enum FileRestoreResult {
        SkippedVerified,
        SkippedDifferent,
        PlannedDryRun(u64),
        Downloaded(u64),
        Failed(RestoreFailure),
    }

    let concurrency = opts.concurrency.clamp(1, MAX_RESTORE_CONCURRENCY);
    let mut file_iter = files.into_iter();
    let mut dl_in_flight = FuturesUnordered::new();

    while !dl_in_flight.is_empty() || file_iter.len() > 0 {
        while dl_in_flight.len() < concurrency {
            let Some(spec) = file_iter.next() else {
                break;
            };
            let client_c = client.clone();
            let store_c = Arc::clone(&ephemeral_store);
            let target_dir_c = opts.target_dir.clone();
            let dry_run = opts.dry_run;
            let conflict_policy = opts.conflict_policy;

            dl_in_flight.push(async move {
                let target_path = rel_path_to_target(&target_dir_c, &spec.rel_path);
                let mut existing_differs = false;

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
                    }
                }

                if existing_differs && conflict_policy == RestoreConflictPolicy::SkipExisting {
                    return FileRestoreResult::SkippedDifferent;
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

        let Some(outcome) = dl_in_flight.next().await else {
            break;
        };
        match outcome {
            FileRestoreResult::SkippedVerified => {
                report.files_skipped_verified += 1;
            }
            FileRestoreResult::SkippedDifferent => {
                report.files_skipped_different += 1;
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
                dry_run: true,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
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
                dry_run: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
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
                dry_run: false,
                conflict_policy: RestoreConflictPolicy::SkipExisting,
                concurrency: 2,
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
                dry_run: false,
                conflict_policy: RestoreConflictPolicy::Overwrite,
                concurrency: 2,
            },
        )
        .await
        .unwrap();
        assert_eq!(run3.files_skipped_verified, 1);
        assert_eq!(run3.files_downloaded, 1);
        assert_eq!(fs::read(target_dir.join("alpha.conf")).unwrap(), payload_a);
    }
}
