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
        std::os::unix::fs::symlink(&outside_secret, sym_target.join("team/sub/keep.txt")).unwrap();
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
    let (name, warn) = resolve_safe_restore_filename("weird\\name.zip", "weird_name.zip").unwrap();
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
async fn test_execute_verified_restore_split_auto_rejoin_prefix_verify_incomplete_and_decoder() {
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
                        content_wrapper: None,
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

#[tokio::test]
async fn test_restore_namemap_zero_extra_api_calls_on_normal_folders() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let server = MockServer::start().await;
    let payload = b"plain-normal-file";
    let sha = hex::encode(Sha1::digest(payload));
    let folder_list_hits = Arc::new(AtomicUsize::new(0));
    let content_hits = Arc::new(AtomicUsize::new(0));

    let fl = Arc::clone(&folder_list_hits);
    Mock::given(method("GET"))
        .and(path("/2.0/folders/root-normal/items"))
        .respond_with(move |_req: &wiremock::Request| {
            fl.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [
                    {
                        "type": "file",
                        "id": "f-plain",
                        "name": "plain.txt",
                        "size": payload.len(),
                        "sha1": sha,
                        "item_status": "active"
                    }
                ]
            }))
        })
        .mount(&server)
        .await;

    let ch = Arc::clone(&content_hits);
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-plain/content"))
        .respond_with(move |_req: &wiremock::Request| {
            ch.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_bytes(payload.to_vec())
        })
        .mount(&server)
        .await;

    let cfg = BoxApiConfig {
        api_base_url: server.uri(),
        upload_base_url: server.uri(),
        ..BoxApiConfig::default()
    };
    let client = BoxApiClient::new(Arc::new(StaticAuth), cfg).unwrap();
    let tmp = TempDir::new().unwrap();
    let target_dir = tmp.path().join("normal_restore");

    let rep = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: "root-normal".to_string(),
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

    assert_eq!(rep.files_downloaded, 1);
    assert_eq!(rep.files_failed, 0);
    assert!(rep.warnings.is_empty());
    assert_eq!(folder_list_hits.load(Ordering::SeqCst), 1);
    assert_eq!(content_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(target_dir.join("plain.txt")).unwrap(), payload);
}

#[cfg(not(windows))]
#[tokio::test]
async fn test_restore_namemap_full_verify_prefix_and_split_composition() {
    use crate::db::ItemType;
    use crate::safe_namemap::{
        encode_safe_box_name, sha256_name_tag, BackupNameMapEntry, BackupNameMapManifest,
        NameMapReason, BACKUP_NAMEMAP_FILENAME,
    };
    use crate::split_backup::{
        SplitBackupManifest, SplitBackupPartEntry, SPLIT_BACKUP_SCHEMA_VERSION,
    };
    use ring::digest as ring_digest;
    use std::collections::{BTreeMap, HashSet};

    let server = MockServer::start().await;

    let stitched_orig = "Image Series Stitched ";
    let stitched_box = encode_safe_box_name(stitched_orig, ItemType::Folder, &HashSet::new());
    let nl_orig = "An epilepsy mutation channel\nexcitability.pdf";
    let nl_box = encode_safe_box_name(nl_orig, ItemType::File, &HashSet::new());
    let svd_lower_orig = "svd_v11_v1";
    let svd_lower_box = encode_safe_box_name(svd_lower_orig, ItemType::File, &HashSet::new());
    let split_orig = "big archive.tar ";
    let split_base_box = encode_safe_box_name(split_orig, ItemType::File, &HashSet::new());
    let split_folder_box = split_folder_name_for(&split_base_box);

    let mut nm_entries = BTreeMap::new();
    nm_entries.insert(
        stitched_box.clone(),
        BackupNameMapEntry {
            original_name: stitched_orig.to_string(),
            item_type: ItemType::Folder,
            reason: NameMapReason::InvalidName,
            sha256_tag: sha256_name_tag(stitched_orig),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );
    nm_entries.insert(
        nl_box.clone(),
        BackupNameMapEntry {
            original_name: nl_orig.to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::InvalidName,
            sha256_tag: sha256_name_tag(nl_orig),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );
    nm_entries.insert(
        svd_lower_box.clone(),
        BackupNameMapEntry {
            original_name: svd_lower_orig.to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::CaseCollision,
            sha256_tag: sha256_name_tag(svd_lower_orig),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );
    nm_entries.insert(
        split_folder_box.clone(),
        BackupNameMapEntry {
            original_name: split_orig.to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::InvalidName,
            sha256_tag: sha256_name_tag(split_orig),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );
    let namemap_bytes = serde_json::to_vec_pretty(&BackupNameMapManifest::new(nm_entries)).unwrap();

    let frame_bytes = b"stitched-frame-001";
    let nl_bytes = b"pdf-payload-with-newline-name";
    let svd_upper_bytes = b"SVD-UPPER-CONTENT";
    let svd_lower_bytes = b"svd-lower-content";
    let sp_part1 = b"mapped-split-part-one-";
    let sp_part2 = b"mapped-split-part-two!";
    let mut sp_joined = Vec::new();
    sp_joined.extend_from_slice(sp_part1);
    sp_joined.extend_from_slice(sp_part2);

    let split_manifest = SplitBackupManifest {
        schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
        app_version: crate::APP_VERSION.to_string(),
        original_name: split_orig.to_string(),
        total_size: sp_joined.len() as u64,
        part_size: sp_part1.len() as u64,
        whole_file_sha256: hex::encode(
            ring_digest::digest(&ring_digest::SHA256, &sp_joined).as_ref(),
        ),
        whole_file_sha1: Some(hex::encode(Sha1::digest(&sp_joined))),
        content_modified_at: None,
        created_at: "2026-06-15T00:00:00Z".to_string(),
        parts: vec![
            SplitBackupPartEntry {
                index: 1,
                name: "part_0001.bin".to_string(),
                offset: 0,
                size: sp_part1.len() as u64,
                sha256: hex::encode(ring_digest::digest(&ring_digest::SHA256, sp_part1).as_ref()),
                box_file_id: Some("sp-p1".to_string()),
                sha1: Some(hex::encode(Sha1::digest(sp_part1))),
            },
            SplitBackupPartEntry {
                index: 2,
                name: "part_0002.bin".to_string(),
                offset: sp_part1.len() as u64,
                size: sp_part2.len() as u64,
                sha256: hex::encode(ring_digest::digest(&ring_digest::SHA256, sp_part2).as_ref()),
                box_file_id: Some("sp-p2".to_string()),
                sha1: Some(hex::encode(Sha1::digest(sp_part2))),
            },
        ],
    };
    let split_manifest_bytes = serde_json::to_vec_pretty(&split_manifest).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/root-nm/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 6,
            "entries": [
                { "type": "file", "id": "f-nm", "name": BACKUP_NAMEMAP_FILENAME, "size": namemap_bytes.len(), "item_status": "active" },
                { "type": "folder", "id": "d-stitched", "name": stitched_box, "item_status": "active" },
                { "type": "file", "id": "f-nl", "name": nl_box, "size": nl_bytes.len(), "sha1": hex::encode(Sha1::digest(nl_bytes)), "item_status": "active" },
                { "type": "file", "id": "f-svd-u", "name": "svd_v11_V1", "size": svd_upper_bytes.len(), "sha1": hex::encode(Sha1::digest(svd_upper_bytes)), "item_status": "active" },
                { "type": "file", "id": "f-svd-l", "name": svd_lower_box, "size": svd_lower_bytes.len(), "sha1": hex::encode(Sha1::digest(svd_lower_bytes)), "item_status": "active" },
                { "type": "folder", "id": "d-split", "name": split_folder_box, "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/d-stitched/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                { "type": "file", "id": "f-frame", "name": "frame001.tif", "size": frame_bytes.len(), "sha1": hex::encode(Sha1::digest(frame_bytes)), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/d-split/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                { "type": "file", "id": "sp-p1", "name": "part_0001.bin", "size": sp_part1.len(), "item_status": "active" },
                { "type": "file", "id": "sp-p2", "name": "part_0002.bin", "size": sp_part2.len(), "item_status": "active" },
                { "type": "file", "id": "sp-man", "name": "MANIFEST.json", "size": split_manifest_bytes.len(), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-nm/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(namemap_bytes))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-frame/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(frame_bytes.to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-nl/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(nl_bytes.to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-svd-u/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(svd_upper_bytes.to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-svd-l/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(svd_lower_bytes.to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/sp-man/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(split_manifest_bytes))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/sp-p1/content"))
        .respond_with(ResponseTemplate::new(206).set_body_bytes(sp_part1.to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/sp-p2/content"))
        .respond_with(ResponseTemplate::new(206).set_body_bytes(sp_part2.to_vec()))
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let tmp = TempDir::new().unwrap();
    let target_dir = tmp.path().join("full");

    // 1. Full restore decodes all 5 logical files (and hides `.openboxsync-namemap.json` sidecar).
    let rep = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: "root-nm".to_string(),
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
    assert_eq!(rep.files_discovered, 5);
    assert_eq!(rep.files_downloaded, 5);
    assert_eq!(rep.split_backups_restored, 1);
    assert_eq!(rep.files_failed, 0);
    assert!(
        rep.warnings.is_empty(),
        "unexpected warnings: {:?}",
        rep.warnings
    );
    assert!(!target_dir.join(BACKUP_NAMEMAP_FILENAME).exists());
    assert_eq!(
        fs::read(target_dir.join(stitched_orig).join("frame001.tif")).unwrap(),
        frame_bytes
    );
    assert_eq!(fs::read(target_dir.join(nl_orig)).unwrap(), nl_bytes);
    assert_eq!(
        fs::read(target_dir.join("svd_v11_V1")).unwrap(),
        svd_upper_bytes
    );
    assert_eq!(
        fs::read(target_dir.join(svd_lower_orig)).unwrap(),
        svd_lower_bytes
    );
    assert_eq!(fs::read(target_dir.join(split_orig)).unwrap(), sp_joined);

    // 2. `--verify-only` confirms 5/5 verified with 0 missing / 0 mismatched.
    let audit = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: "root-nm".to_string(),
            target_dir: target_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: true,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(audit.files_skipped_verified, 5);
    assert_eq!(audit.files_missing, 0);
    assert_eq!(audit.files_mismatched, 0);

    // 3. `--prefix "Image Series Stitched "` preserves trailing space and restores only that folder!
    let pfx_dir = tmp.path().join("pfx_stitched");
    let pfx_rep = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: "root-nm".to_string(),
            target_dir: pfx_dir.clone(),
            prefix: Some(stitched_orig.to_string()),
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(pfx_rep.files_downloaded, 1);
    assert_eq!(
        fs::read(pfx_dir.join(stitched_orig).join("frame001.tif")).unwrap(),
        frame_bytes
    );
    assert!(!pfx_dir.join("svd_v11_V1").exists());

    // 4. `--prefix "big archive.tar "` matches decoded mapped+split file directly!
    let pfx_split_dir = tmp.path().join("pfx_split");
    let pfx_split_rep = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: "root-nm".to_string(),
            target_dir: pfx_split_dir.clone(),
            prefix: Some(split_orig.to_string()),
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(pfx_split_rep.files_downloaded, 1);
    assert_eq!(pfx_split_rep.split_backups_restored, 1);
    assert_eq!(fs::read(pfx_split_dir.join(split_orig)).unwrap(), sp_joined);
}

#[tokio::test]
async fn test_restore_namemap_tampered_traversal_rejected_with_zero_escapes() {
    use crate::db::ItemType;
    use crate::safe_namemap::{
        BackupNameMapEntry, BackupNameMapManifest, NameMapReason, BACKUP_NAMEMAP_FILENAME,
    };
    use std::collections::BTreeMap;

    let server = MockServer::start().await;
    let ok_bytes = b"safe-sibling";
    let ok_sha = hex::encode(Sha1::digest(ok_bytes));

    let mut nm_entries = BTreeMap::new();
    let bad_cases = [
        ("t-1", "evil_up.obs-name-11111111", "../evil.txt", "file"),
        ("t-2", "evil_sub.obs-name-22222222", "sub/evil.txt", "file"),
        ("t-3", "evil_dot.obs-name-33333333", ".", "file"),
        ("t-4", "evil_dotdot.obs-name-44444444", "..", "file"),
        ("t-5", "evil_nul.obs-name-55555555", "a\0b", "file"),
        (
            "t-6",
            "evil_split.obs-name-66666666.openboxsync-split",
            "../evil_split.bin",
            "folder",
        ),
    ];
    for (_, box_name, orig, _) in &bad_cases {
        nm_entries.insert(
            (*box_name).to_string(),
            BackupNameMapEntry {
                original_name: (*orig).to_string(),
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
    let namemap_bytes = serde_json::to_vec(&BackupNameMapManifest::new(nm_entries)).unwrap();

    let mut entries_json = vec![
        serde_json::json!({ "type": "file", "id": "f-nm", "name": BACKUP_NAMEMAP_FILENAME, "size": namemap_bytes.len(), "item_status": "active" }),
        serde_json::json!({ "type": "file", "id": "f-ok", "name": "good.txt", "size": ok_bytes.len(), "sha1": ok_sha, "item_status": "active" }),
    ];
    for (id, box_name, _, itype) in &bad_cases {
        entries_json.push(serde_json::json!({
            "type": itype,
            "id": id,
            "name": box_name,
            "size": 10,
            "item_status": "active"
        }));
    }

    Mock::given(method("GET"))
        .and(path("/2.0/folders/root-evil/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": entries_json.len(),
            "entries": entries_json
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-nm/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(namemap_bytes))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ok/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ok_bytes.to_vec()))
        .mount(&server)
        .await;
    // Tampered split folder must NEVER even be inspected!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/t-6/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let tmp = TempDir::new().unwrap();
    let target_dir = tmp.path().join("sandbox_target");

    let rep = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: "root-evil".to_string(),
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

    assert_eq!(rep.files_skipped_unsafe_path, 6);
    assert_eq!(rep.files_downloaded, 1);
    assert_eq!(rep.files_failed, 0);
    assert_eq!(fs::read(target_dir.join("good.txt")).unwrap(), ok_bytes);
    assert!(!tmp.path().join("evil.txt").exists());
    assert!(!tmp.path().join("evil_split.bin").exists());
    assert!(!target_dir.join("sub").exists());

    // Direct `--prefix` targeting a tampered mapped entry must reject with InvalidInput!
    let pfx_err = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: "root-evil".to_string(),
            target_dir: tmp.path().join("pfx_evil"),
            prefix: Some("evil_split.obs-name-66666666.openboxsync-split".to_string()),
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        pfx_err,
        TransferError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput
    ));
}

#[tokio::test]
async fn test_restore_namemap_windows_case_insensitive_fallback_and_corrupt_sidecar() {
    use crate::db::ItemType;
    use crate::safe_namemap::{
        encode_safe_box_name, sha256_name_tag, BackupNameMapEntry, BackupNameMapFolderDecoder,
        BackupNameMapManifest, NameMapReason, BACKUP_NAMEMAP_FILENAME,
    };
    use crate::split_backup::{
        SplitBackupManifest, SplitBackupPartEntry, SPLIT_BACKUP_SCHEMA_VERSION,
    };
    use ring::digest as ring_digest;
    use std::collections::{BTreeMap, HashSet};

    let server = MockServer::start().await;

    let dir_orig = "Image Series Stitched ";
    let dir_box = encode_safe_box_name(dir_orig, ItemType::Folder, &HashSet::new());
    let nl_orig = "channel\nexcitability.pdf";
    let nl_box = encode_safe_box_name(nl_orig, ItemType::File, &HashSet::new());
    let bs_orig = "snap-foo\\x2dbar.mount";
    let bs_box = encode_safe_box_name(bs_orig, ItemType::File, &HashSet::new());
    let svd_orig = "svd_v11_v1";
    let svd_box = encode_safe_box_name(svd_orig, ItemType::File, &HashSet::new());
    let split_orig = "big archive.tar ";
    let split_base_box = encode_safe_box_name(split_orig, ItemType::File, &HashSet::new());
    let split_folder_box = split_folder_name_for(&split_base_box);

    let mut nm_entries = BTreeMap::new();
    for (k, orig, kind, reason) in [
        (
            &dir_box,
            dir_orig,
            ItemType::Folder,
            NameMapReason::InvalidName,
        ),
        (&nl_box, nl_orig, ItemType::File, NameMapReason::InvalidName),
        (&bs_box, bs_orig, ItemType::File, NameMapReason::InvalidName),
        (
            &svd_box,
            svd_orig,
            ItemType::File,
            NameMapReason::CaseCollision,
        ),
        (
            &split_folder_box,
            split_orig,
            ItemType::File,
            NameMapReason::InvalidName,
        ),
    ] {
        nm_entries.insert(
            k.clone(),
            BackupNameMapEntry {
                original_name: orig.to_string(),
                item_type: kind,
                reason,
                sha256_tag: sha256_name_tag(orig),
                content_encoding: None,
                original_size: None,
                original_sha256: None,
                original_sha1: None,
            },
        );
    }
    let namemap_bytes = serde_json::to_vec(&BackupNameMapManifest::new(nm_entries)).unwrap();

    let p_frame = b"win-frame";
    let p_nl = b"win-nl";
    let p_bs = b"win-bs";
    let p_svd_u = b"WIN-SVD-U";
    let p_svd_l = b"win-svd-l";
    let p_split = b"win-split-payload-bytes";
    let p_corrupt_nm = br#"{"user_owned": true, "notes": "keep my file"}"#;

    let split_manifest = SplitBackupManifest {
        schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
        app_version: crate::APP_VERSION.to_string(),
        original_name: split_orig.to_string(),
        total_size: p_split.len() as u64,
        part_size: p_split.len() as u64,
        whole_file_sha256: hex::encode(ring_digest::digest(&ring_digest::SHA256, p_split).as_ref()),
        whole_file_sha1: Some(hex::encode(Sha1::digest(p_split))),
        content_modified_at: None,
        created_at: "2026-06-15T00:00:00Z".to_string(),
        parts: vec![SplitBackupPartEntry {
            index: 1,
            name: "part_0001.bin".to_string(),
            offset: 0,
            size: p_split.len() as u64,
            sha256: hex::encode(ring_digest::digest(&ring_digest::SHA256, p_split).as_ref()),
            box_file_id: Some("w-sp1".to_string()),
            sha1: Some(hex::encode(Sha1::digest(p_split))),
        }],
    };
    let split_manifest_bytes = serde_json::to_vec(&split_manifest).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/root-win/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 8,
            "entries": [
                { "type": "file", "id": "w-nm", "name": BACKUP_NAMEMAP_FILENAME, "size": namemap_bytes.len(), "item_status": "active" },
                { "type": "folder", "id": "w-dir", "name": dir_box, "item_status": "active" },
                { "type": "file", "id": "w-nl", "name": nl_box, "size": p_nl.len(), "sha1": hex::encode(Sha1::digest(p_nl)), "item_status": "active" },
                { "type": "file", "id": "w-bs", "name": bs_box, "size": p_bs.len(), "sha1": hex::encode(Sha1::digest(p_bs)), "item_status": "active" },
                { "type": "file", "id": "w-svd-u", "name": "svd_v11_V1", "size": p_svd_u.len(), "sha1": hex::encode(Sha1::digest(p_svd_u)), "item_status": "active" },
                { "type": "file", "id": "w-svd-l", "name": svd_box, "size": p_svd_l.len(), "sha1": hex::encode(Sha1::digest(p_svd_l)), "item_status": "active" },
                { "type": "folder", "id": "w-split", "name": split_folder_box, "item_status": "active" },
                { "type": "folder", "id": "w-corrupt-dir", "name": "corrupt_sub", "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/w-dir/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                { "type": "file", "id": "w-frame", "name": "frame.tif", "size": p_frame.len(), "sha1": hex::encode(Sha1::digest(p_frame)), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/w-split/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "entries": [
                { "type": "file", "id": "w-sp1", "name": "part_0001.bin", "size": p_split.len(), "item_status": "active" },
                { "type": "file", "id": "w-sp-man", "name": "MANIFEST.json", "size": split_manifest_bytes.len(), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    // Subfolder containing a non-OpenBoxSync `.openboxsync-namemap.json` -> preserved as a normal user file with warning!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/w-corrupt-dir/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                { "type": "file", "id": "w-corrupt-nm", "name": BACKUP_NAMEMAP_FILENAME, "size": p_corrupt_nm.len(), "sha1": hex::encode(Sha1::digest(p_corrupt_nm)), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    for (fid, bytes, status) in [
        ("w-nm", namemap_bytes.as_slice(), 200u16),
        ("w-frame", p_frame.as_slice(), 200),
        ("w-nl", p_nl.as_slice(), 200),
        ("w-bs", p_bs.as_slice(), 200),
        ("w-svd-u", p_svd_u.as_slice(), 200),
        ("w-svd-l", p_svd_l.as_slice(), 200),
        ("w-sp-man", split_manifest_bytes.as_slice(), 200),
        ("w-sp1", p_split.as_slice(), 206),
        ("w-corrupt-nm", p_corrupt_nm.as_slice(), 200),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/files/{fid}/content")))
            .respond_with(ResponseTemplate::new(status).set_body_bytes(bytes.to_vec()))
            .mount(&server)
            .await;
    }

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let tmp = TempDir::new().unwrap();
    let target_dir = tmp.path().join("win_restored");

    let win_decoder = BackupNameMapFolderDecoder {
        case_insensitive_fs: true,
        windows_rules: true,
    };
    let rep = execute_verified_restore_with_decoder(
        &client,
        &RestoreOptions {
            box_folder_id: "root-win".to_string(),
            target_dir: target_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
        &win_decoder,
    )
    .await
    .unwrap();

    assert_eq!(rep.files_failed, 0);
    assert_eq!(rep.files_downloaded, 7);
    assert_eq!(rep.split_backups_restored, 1);

    // Every Windows-incompatible / case-colliding item restored safely under its Box-safe fallback!
    assert_eq!(
        fs::read(target_dir.join(&dir_box).join("frame.tif")).unwrap(),
        p_frame
    );
    assert_eq!(fs::read(target_dir.join(&nl_box)).unwrap(), p_nl);
    assert_eq!(fs::read(target_dir.join(&bs_box)).unwrap(), p_bs);
    assert_eq!(fs::read(target_dir.join("svd_v11_V1")).unwrap(), p_svd_u);
    assert_eq!(fs::read(target_dir.join(&svd_box)).unwrap(), p_svd_l);
    assert_eq!(fs::read(target_dir.join(&split_base_box)).unwrap(), p_split);

    // Corrupt non-namemap `.openboxsync-namemap.json` preserved as a normal user file!
    assert_eq!(
        fs::read(target_dir.join("corrupt_sub").join(BACKUP_NAMEMAP_FILENAME)).unwrap(),
        p_corrupt_nm
    );

    // Exactly 1 warning for the split+mapped fallback (no duplicate warnings from restore.rs!)
    let split_warnings: Vec<&String> = rep
        .warnings
        .iter()
        .filter(|w| w.contains(&split_base_box))
        .collect();
    assert_eq!(
        split_warnings.len(),
        1,
        "expected exactly 1 warning for mapped+split fallback, got: {:?}",
        rep.warnings
    );
    assert!(rep.warnings.iter().any(|w| w.contains(&svd_box)));
    assert!(rep.warnings.iter().any(|w| w.contains("w-corrupt-dir")));
}

#[tokio::test]
async fn test_restore_audit_regressions_folder_collision_and_split_manifest_disagreement() {
    use crate::db::ItemType;
    use crate::safe_namemap::{
        encode_safe_box_name, sha256_name_tag, BackupNameMapEntry, BackupNameMapManifest,
        NameMapReason, BACKUP_NAMEMAP_FILENAME,
    };
    use crate::split_backup::{
        SplitBackupManifest, SplitBackupPartEntry, SPLIT_BACKUP_SCHEMA_VERSION,
    };
    use ring::digest as ring_digest;
    use std::collections::{BTreeMap, HashSet};

    let server = MockServer::start().await;

    let split_base = encode_safe_box_name("legit .bin", ItemType::File, &HashSet::new());
    let split_folder = split_folder_name_for(&split_base);
    let evil_dir_box = "evil_docs.obs-name-11111111".to_string();

    // Tampered namemap:
    // 1. Maps `evil_dir_box` -> `"docs"` (exact collision with unmapped folder `"docs"`!).
    // 2. Maps `split_folder` -> `"legit .bin"`, while split `MANIFEST.json` claims `"victim.txt"`
    //    (manifest disagreement -> MUST fall back to `split_base`, never `"victim.txt"`!).
    let mut nm_entries = BTreeMap::new();
    nm_entries.insert(
        evil_dir_box.clone(),
        BackupNameMapEntry {
            original_name: "docs".to_string(),
            item_type: ItemType::Folder,
            reason: NameMapReason::InvalidName,
            sha256_tag: sha256_name_tag("docs"),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );
    nm_entries.insert(
        split_folder.clone(),
        BackupNameMapEntry {
            original_name: "legit .bin".to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::InvalidName,
            sha256_tag: sha256_name_tag("legit .bin"),
            content_encoding: None,
            original_size: None,
            original_sha256: None,
            original_sha1: None,
        },
    );
    let namemap_bytes = serde_json::to_vec(&BackupNameMapManifest::new(nm_entries)).unwrap();

    let p_docs = b"real-docs-file";
    let p_evil = b"evil-docs-file";
    let p_split = b"split-disagreement-payload";
    let split_manifest = SplitBackupManifest {
        schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
        app_version: crate::APP_VERSION.to_string(),
        original_name: "victim.txt".to_string(),
        total_size: p_split.len() as u64,
        part_size: p_split.len() as u64,
        whole_file_sha256: hex::encode(ring_digest::digest(&ring_digest::SHA256, p_split).as_ref()),
        whole_file_sha1: Some(hex::encode(Sha1::digest(p_split))),
        content_modified_at: None,
        created_at: "2026-06-15T00:00:00Z".to_string(),
        parts: vec![SplitBackupPartEntry {
            index: 1,
            name: "part_0001.bin".to_string(),
            offset: 0,
            size: p_split.len() as u64,
            sha256: hex::encode(ring_digest::digest(&ring_digest::SHA256, p_split).as_ref()),
            box_file_id: Some("sp-part-1".to_string()),
            sha1: Some(hex::encode(Sha1::digest(p_split))),
        }],
    };
    let split_manifest_bytes = serde_json::to_vec(&split_manifest).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/root-aud/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 4,
            "entries": [
                { "type": "file", "id": "a-nm", "name": BACKUP_NAMEMAP_FILENAME, "size": namemap_bytes.len(), "item_status": "active" },
                { "type": "folder", "id": "a-evil-dir", "name": evil_dir_box, "item_status": "active" },
                { "type": "folder", "id": "z-real-docs", "name": "docs", "item_status": "active" },
                { "type": "folder", "id": "a-split", "name": split_folder, "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/z-real-docs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                { "type": "file", "id": "f-real-doc", "name": "notes.txt", "size": p_docs.len(), "sha1": hex::encode(Sha1::digest(p_docs)), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/a-evil-dir/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                { "type": "file", "id": "f-evil-doc", "name": "notes.txt", "size": p_evil.len(), "sha1": hex::encode(Sha1::digest(p_evil)), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/a-split/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "entries": [
                { "type": "file", "id": "sp-part-1", "name": "part_0001.bin", "size": p_split.len(), "item_status": "active" },
                { "type": "file", "id": "sp-man-1", "name": "MANIFEST.json", "size": split_manifest_bytes.len(), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    for (fid, bytes, status) in [
        ("a-nm", namemap_bytes.as_slice(), 200u16),
        ("f-real-doc", p_docs.as_slice(), 200),
        ("f-evil-doc", p_evil.as_slice(), 200),
        ("sp-man-1", split_manifest_bytes.as_slice(), 200),
        ("sp-part-1", p_split.as_slice(), 206),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/files/{fid}/content")))
            .respond_with(ResponseTemplate::new(status).set_body_bytes(bytes.to_vec()))
            .mount(&server)
            .await;
    }

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let tmp = TempDir::new().unwrap();
    let target_dir = tmp.path().join("audit_restore");

    let rep = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id: "root-aud".to_string(),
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

    assert_eq!(rep.files_failed, 0);
    assert_eq!(rep.files_downloaded, 3);
    // Real `docs/notes.txt` untouched, colliding folder isolated in `evil_dir_box/notes.txt`!
    assert_eq!(
        fs::read(target_dir.join("docs").join("notes.txt")).unwrap(),
        p_docs
    );
    assert_eq!(
        fs::read(target_dir.join(&evil_dir_box).join("notes.txt")).unwrap(),
        p_evil
    );
    // Manifest disagreement fell back safely to `split_base` (never clobbered `victim.txt`)!
    assert!(!target_dir.join("victim.txt").exists());
    assert!(!target_dir.join("legit .bin").exists());
    assert_eq!(fs::read(target_dir.join(&split_base)).unwrap(), p_split);
    assert!(rep.warnings.iter().any(|w| w.contains("disagrees with")));
}

#[tokio::test]
async fn test_restore_wrapped_gzip_verify_tamper_and_windows_fallback_strips_gz() {
    use crate::db::ItemType;
    use crate::safe_namemap::{
        encode_safe_waf_gzip_box_name, sha256_name_tag, wrapped_gzip_fallback_name,
        BackupContentEncoding, BackupNameMapEntry, BackupNameMapFolderDecoder,
        BackupNameMapManifest, NameMapReason, BACKUP_NAMEMAP_FILENAME,
    };
    use flate2::{Compression, GzBuilder};
    use std::collections::{BTreeMap, HashSet};
    use std::io::Write as _;

    let server = MockServer::start().await;

    let ok_plain = b"package main\n// case \".php\": prefix(\"<?php\", \"// \", \"?>\")\n";
    let mut gz_enc = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    gz_enc.write_all(ok_plain).unwrap();
    let ok_gz = gz_enc.finish().unwrap();

    let bad_hash_plain = b"tampered-payload";
    let mut gz_bad = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    gz_bad.write_all(bad_hash_plain).unwrap();
    let bad_gz = gz_bad.finish().unwrap();

    let win_orig = "bad:name.php";
    let ok_box = encode_safe_waf_gzip_box_name(win_orig, &HashSet::new());
    let bad_box = encode_safe_waf_gzip_box_name("tampered.go", &HashSet::new());

    let mut nm = BTreeMap::new();
    nm.insert(
        ok_box.clone(),
        BackupNameMapEntry {
            original_name: win_orig.to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::SecurityFilter,
            sha256_tag: sha256_name_tag(win_orig),
            content_encoding: Some(BackupContentEncoding::Gzip),
            original_size: Some(ok_plain.len() as u64),
            original_sha256: Some(hex::encode(
                ring_digest::digest(&ring_digest::SHA256, ok_plain).as_ref(),
            )),
            original_sha1: Some(hex::encode(Sha1::digest(ok_plain))),
        },
    );
    nm.insert(
        bad_box.clone(),
        BackupNameMapEntry {
            original_name: "tampered.go".to_string(),
            item_type: ItemType::File,
            reason: NameMapReason::SecurityFilter,
            sha256_tag: sha256_name_tag("tampered.go"),
            content_encoding: Some(BackupContentEncoding::Gzip),
            original_size: Some(bad_hash_plain.len() as u64),
            original_sha256: Some("0".repeat(64)), // intentionally wrong SHA-256!
            original_sha1: None,
        },
    );
    let nm_bytes = serde_json::to_vec(&BackupNameMapManifest::new(nm)).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/root-waf/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                { "type": "file", "id": "f-nm", "name": BACKUP_NAMEMAP_FILENAME, "size": nm_bytes.len(), "item_status": "active" },
                { "type": "file", "id": "f-ok", "name": ok_box, "size": ok_gz.len(), "sha1": hex::encode(Sha1::digest(&ok_gz)), "item_status": "active" },
                { "type": "file", "id": "f-bad", "name": bad_box, "size": bad_gz.len(), "sha1": hex::encode(Sha1::digest(&bad_gz)), "item_status": "active" }
            ]
        })))
        .mount(&server)
        .await;

    for (fid, data) in [
        ("f-nm", nm_bytes.as_slice()),
        ("f-ok", ok_gz.as_slice()),
        ("f-bad", bad_gz.as_slice()),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/files/{fid}/content")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(data.to_vec()))
            .mount(&server)
            .await;
    }

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let tmp = TempDir::new().unwrap();
    let target_dir = tmp.path().join("win_waf_restore");

    let win_decoder = BackupNameMapFolderDecoder {
        case_insensitive_fs: true,
        windows_rules: true,
    };
    let rep = execute_verified_restore_with_decoder(
        &client,
        &RestoreOptions {
            box_folder_id: "root-waf".to_string(),
            target_dir: target_dir.clone(),
            prefix: None,
            dry_run: false,
            verify_only: false,
            conflict_policy: RestoreConflictPolicy::SkipExisting,
            concurrency: 2,
            cancel: None,
        },
        &win_decoder,
    )
    .await
    .unwrap();

    assert_eq!(rep.wrapped_files_restored, 1);
    assert_eq!(rep.files_downloaded, 1);
    assert_eq!(rep.files_failed, 1);
    assert!(rep.failures[0].error.contains("SHA-256 mismatch"));

    // Windows fallback stripped `.gz` so the decompressed plaintext has no misleading `.gz` suffix!
    let expected_fallback = wrapped_gzip_fallback_name(&ok_box);
    assert!(!expected_fallback.ends_with(".gz"));
    assert_eq!(
        fs::read(target_dir.join(expected_fallback)).unwrap(),
        ok_plain
    );
    assert!(!target_dir.join("tampered.go").exists());

    // Zero lingering temp files left behind even after the SHA-256 failure.
    let leftover_temps: Vec<_> = fs::read_dir(&target_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        leftover_temps.is_empty(),
        "lingering temp files: {leftover_temps:?}"
    );
}
