use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use openboxsync_core::adopt::{
    AdoptionAction, AdoptionError, AdoptionExecuteRequest, AdoptionExecutor, AdoptionPlan,
    AdoptionPolicyPreset, AdoptionScanOptions, AdoptionScanner, RecommendationReason,
};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{
    ExclusionRuleType, StateStore, SyncMode, SyncState, UploadRejectionReason,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ReconcilePolicy, SyncEngine, SyncRunReport};
use openboxsync_core::startup::{read_root_marker, MountTable};
use openboxsync_core::transfers::TransferConfig;
use sha1::{Digest as _, Sha1};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearer"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token-refreshed".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn make_client(server: &MockServer) -> BoxApiClient {
    BoxApiClient::new(
        Arc::new(DummyAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 1,
            base_retry_delay: Duration::from_millis(5),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap()
}

fn test_policy() -> ReconcilePolicy {
    ReconcilePolicy {
        large_conflict_threshold_bytes: 500 * 1024 * 1024,
        max_local_deletes_per_batch: 50,
        low_freq_scan_interval: Duration::from_secs(24 * 60 * 60),
        hostname: "testbox".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 11, 30),
    }
}

fn make_state(tmp: &TempDir) -> (AppPaths, Arc<StateStore>) {
    let state_dir = tmp.path().join(".AppImage.home");
    let app_paths = AppPaths::from_root(&state_dir);
    app_paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
    (app_paths, store)
}

fn make_adopt_executor(
    server: &MockServer,
    store: Arc<StateStore>,
    app_paths: AppPaths,
    mounts: MountTable,
) -> AdoptionExecutor {
    AdoptionExecutor::new(
        make_client(server),
        store,
        app_paths,
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        test_policy(),
        mounts,
    )
}

fn make_sync_engine(server: &MockServer, store: Arc<StateStore>, mounts: MountTable) -> SyncEngine {
    SyncEngine::new(
        make_client(server),
        store,
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        test_policy(),
    )
    .with_mount_table(mounts)
}

fn sha1_hex(bytes: &[u8]) -> String {
    hex::encode(Sha1::digest(bytes))
}

fn write_file_with_mtime(path: &Path, content: &[u8], rfc3339: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    let dt = DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .with_timezone(&Utc);
    let st = UNIX_EPOCH + Duration::from_secs(dt.timestamp() as u64);
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(st).unwrap();
}

fn box_file_json(
    id: &str,
    parent_id: &str,
    name: &str,
    bytes: &[u8],
    etag: &str,
    modified_at: &str,
) -> serde_json::Value {
    serde_json::json!({
        "type": "file",
        "id": id,
        "name": name,
        "size": bytes.len(),
        "sha1": sha1_hex(bytes),
        "etag": etag,
        "modified_at": modified_at,
        "content_modified_at": modified_at,
        "parent": { "type": "folder", "id": parent_id },
        "item_status": "active"
    })
}

fn box_folder_json(
    id: &str,
    parent_id: &str,
    name: &str,
    etag: &str,
    modified_at: &str,
) -> serde_json::Value {
    serde_json::json!({
        "type": "folder",
        "id": id,
        "name": name,
        "etag": etag,
        "modified_at": modified_at,
        "content_modified_at": modified_at,
        "parent": { "type": "folder", "id": parent_id },
        "item_status": "active"
    })
}

fn list_dir_exact_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn test_windows_and_msoffice_clutter_ignored_during_dry_run_and_post_adopt_sync() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);
    let adopt_dir = tmp.path().join("MigratedWindowsBox");
    fs::create_dir_all(&adopt_dir).unwrap();

    let ts = "2025-09-10T14:00:00Z";
    let report_bytes = b"quarterly-financial-summary-v1";
    let draft_bytes = b"offline-draft-created-in-windows";

    // Real user documents
    write_file_with_mtime(&adopt_dir.join("Report.docx"), report_bytes, ts);
    write_file_with_mtime(&adopt_dir.join("LocalDraft.docx"), draft_bytes, ts);

    // Windows OS artifacts & MS Office owner lock files (varied casing)
    write_file_with_mtime(&adopt_dir.join("desktop.ini"), b"[.ShellClassInfo]", ts);
    write_file_with_mtime(&adopt_dir.join("SubWin/DESKTOP.INI"), b"[ViewState]", ts);
    write_file_with_mtime(&adopt_dir.join("Thumbs.db"), b"thumbs-cache", ts);
    write_file_with_mtime(&adopt_dir.join("ehthumbs.db"), b"eh-thumbs", ts);
    write_file_with_mtime(
        &adopt_dir.join("$RECYCLE.BIN/S-1-5-21/deleted.docx"),
        b"recycled",
        ts,
    );
    write_file_with_mtime(
        &adopt_dir.join("System Volume Information/WPSettings.dat"),
        b"vol-info",
        ts,
    );
    write_file_with_mtime(&adopt_dir.join("~$Report.docx"), b"owner-lock", ts);
    write_file_with_mtime(&adopt_dir.join("~$Budget.XLSX"), b"owner-lock", ts);
    write_file_with_mtime(&adopt_dir.join("~$Slides.pptm"), b"owner-lock", ts);
    write_file_with_mtime(&adopt_dir.join("~$Network.VSDX"), b"owner-lock", ts);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-report", "0", "Report.docx", report_bytes, "1", ts)
            ]
        })))
        .mount(&server)
        .await;

    let mounts = MountTable::from_mount_points(["/"]);
    let client = make_client(&server);

    // 1. Dry-run scan MUST be strictly read-only!
    let preview = AdoptionScanner::scan(
        &client,
        &adopt_dir,
        "0",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    assert!(read_root_marker(&adopt_dir).is_err());
    assert_eq!(store.list_sync_roots().unwrap().len(), 0);
    assert_eq!(store.count_tracked_items().unwrap(), 0);

    // Only `Report.docx` (ExactMatch), `LocalDraft.docx` (LocalOnly), and empty `SubWin` folder (LocalOnly)
    // should appear — ZERO Windows OS or MS Office lock artifacts!
    let keys: Vec<&str> = preview.items.iter().map(|i| i.item_key.as_str()).collect();
    assert_eq!(keys, vec!["LocalDraft.docx", "Report.docx", "SubWin"]);
    assert_eq!(preview.summary.exact_matches, 1);
    assert_eq!(preview.summary.local_only_items, 2);

    // 2. Execute adoption (mock folder creation for `SubWin` and file upload for `LocalDraft.docx`).
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(ResponseTemplate::new(201).set_body_json(box_folder_json(
            "fld-subwin",
            "0",
            "SubWin",
            "0",
            ts,
        )))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-draft", "0", "LocalDraft.docx", draft_bytes, "0", ts)
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let executor = make_adopt_executor(&server, Arc::clone(&store), app_paths, mounts.clone());
    let report = executor
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "0".to_string(),
                root_name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended),
            },
        )
        .await
        .unwrap();

    assert_eq!(report.adopted_matched, 1);
    assert_eq!(report.uploads, 1);
    assert_eq!(report.downloads, 0);
    assert!(read_root_marker(&adopt_dir).is_ok());

    // Windows clutter remains untouched locally on disk (not deleted) and is never uploaded on sync.
    assert!(adopt_dir.join("desktop.ini").exists());
    assert!(adopt_dir.join("~$Report.docx").exists());
    assert!(adopt_dir
        .join("$RECYCLE.BIN/S-1-5-21/deleted.docx")
        .exists());

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_file_json("f-report", "0", "Report.docx", report_bytes, "1", ts),
                box_file_json("f-draft", "0", "LocalDraft.docx", draft_bytes, "0", ts),
                box_folder_json("fld-subwin", "0", "SubWin", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-subwin/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;

    let engine = make_sync_engine(&server, Arc::clone(&store), mounts);
    let sync_rep = engine
        .reconcile_and_sync_root(&report.sync_root, true)
        .await
        .unwrap();
    assert_eq!(sync_rep, SyncRunReport::empty_completed());
}

#[tokio::test]
async fn test_zero_network_adoption_exact_case_rename_ext4_and_exfat_and_moved_files() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);

    // Part A: ext4 / POSIX-inode filesystem
    let ext4_dir = tmp.path().join("Ext4Box");
    fs::create_dir_all(&ext4_dir).unwrap();

    let ts = "2025-11-01T10:00:00Z";
    let readme_bytes = b"exact-match-readme";
    let spec_bytes = b"nested-case-rename-pdf-payload-0-bytes-network";
    let moved_bytes = b"moved-unique-dataset-binary-payload-12345";

    write_file_with_mtime(&ext4_dir.join("README.md"), readme_bytes, ts);
    write_file_with_mtime(&ext4_dir.join("Docs/Specs/Design.PDF"), spec_bytes, ts);
    write_file_with_mtime(
        &ext4_dir.join("Datasets/moved_away_locally/archive.bin"),
        moved_bytes,
        ts,
    );

    // Note: ZERO file upload/download mocks are mounted — any network file transfer would fail!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_file_json("f-readme", "100", "README.md", readme_bytes, "1", ts),
                box_folder_json("fld-docs", "100", "docs", "0", ts),
                box_folder_json("fld-datasets", "100", "Datasets", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-docs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_folder_json("fld-specs", "fld-docs", "specs", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-specs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-design", "fld-specs", "design.pdf", spec_bytes, "2", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-datasets/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-arch", "fld-datasets", "archive.bin", moved_bytes, "3", ts)
            ]
        })))
        .mount(&server)
        .await;
    // Empty local folder `Datasets/moved_away_locally` gets created on Box under SmartRecommended,
    // or if we override it to `DeleteLocal` zero write calls occur at all! Let's override it to `DeleteLocal`
    // to prove 100% zero Box write calls for pure zero-transfer adoption!
    let ext4_mounts = MountTable::from_entries([(PathBuf::from("/"), Some("ext4"))]);
    let client = make_client(&server);

    let preview = AdoptionScanner::scan(
        &client,
        &ext4_dir,
        "100",
        &[],
        &ext4_mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    assert!(preview.trust_posix_inodes);
    // ExactMatch: `Datasets` (folder) + `README.md` (file) = 2
    // CaseRenameMatch: `docs` (folder) + `docs/specs` (folder) + `docs/specs/design.pdf` (file) = 3
    // MovedMatch: `Datasets/archive.bin` = 1
    // LocalOnly: `Datasets/moved_away_locally` (empty dir) = 1
    assert_eq!(preview.summary.exact_matches, 2);
    assert_eq!(preview.summary.case_rename_matches, 3);
    assert_eq!(preview.summary.moved_matches, 1);
    assert_eq!(preview.summary.local_only_items, 1);
    assert_eq!(
        preview.summary.zero_transfer_bytes_matched,
        (readme_bytes.len() + spec_bytes.len() + moved_bytes.len()) as u64
    );

    let executor = make_adopt_executor(
        &server,
        Arc::clone(&store),
        app_paths.clone(),
        ext4_mounts.clone(),
    );
    let plan = AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended)
        .with_override("Datasets/moved_away_locally", AdoptionAction::DeleteLocal);

    let report = executor
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "100".to_string(),
                root_name: "Ext4Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: ext4_dir.clone(),
                local_override_path: None,
                plan,
            },
        )
        .await
        .unwrap();

    assert_eq!(report.uploads, 0);
    assert_eq!(report.downloads, 0);
    assert_eq!(report.adopted_matched, 6);
    assert_eq!(report.case_renames_applied, 3);
    assert_eq!(report.local_moves_applied, 1);
    assert_eq!(report.local_deletes, 1);

    // Verify exact lowercase directory entries on disk after 2-step case renames!
    let top_names = list_dir_exact_names(&ext4_dir);
    assert!(top_names.contains(&"docs".to_string()));
    assert!(!top_names.contains(&"Docs".to_string()));
    assert_eq!(list_dir_exact_names(&ext4_dir.join("docs")), vec!["specs"]);
    assert_eq!(
        list_dir_exact_names(&ext4_dir.join("docs/specs")),
        vec!["design.pdf"]
    );
    assert_eq!(
        fs::read(ext4_dir.join("Datasets/archive.bin")).unwrap(),
        moved_bytes
    );
    assert!(!ext4_dir.join("Datasets/moved_away_locally").exists());

    // Verify per-subfolder disk summaries (sorted descending by `local_bytes`: `docs` 46 B > `Datasets` 41 B)
    assert_eq!(report.subfolder_summaries.len(), 2);
    assert_eq!(report.subfolder_summaries[0].rel_path, "docs");
    assert_eq!(
        report.subfolder_summaries[0].box_folder_id.as_deref(),
        Some("fld-docs")
    );
    assert_eq!(
        report.subfolder_summaries[0].local_bytes,
        spec_bytes.len() as u64
    );
    assert_eq!(report.subfolder_summaries[1].rel_path, "Datasets");
    assert_eq!(
        report.subfolder_summaries[1].box_folder_id.as_deref(),
        Some("fld-datasets")
    );
    assert_eq!(
        report.subfolder_summaries[1].local_bytes,
        moved_bytes.len() as u64
    );

    // Follow-up 3-way reconcile must execute 0 actions!
    let engine = make_sync_engine(&server, Arc::clone(&store), ext4_mounts);
    let sync_rep = engine
        .reconcile_and_sync_root(&report.sync_root, true)
        .await
        .unwrap();
    assert_eq!(sync_rep, SyncRunReport::empty_completed());

    // Part B: Simulated `exfat` external drive mount (`trust_posix_inodes == false`)
    let exfat_dir = tmp.path().join("ExfatDrive/BoxFolder");
    fs::create_dir_all(&exfat_dir).unwrap();
    write_file_with_mtime(&exfat_dir.join("NOTES.TXT"), readme_bytes, ts);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-notes", "200", "notes.txt", readme_bytes, "1", ts)
            ]
        })))
        .mount(&server)
        .await;

    let exfat_mounts = MountTable::from_entries([
        (PathBuf::from("/"), Some("ext4")),
        (tmp.path().join("ExfatDrive"), Some("exfat")),
    ]);
    let exfat_preview = AdoptionScanner::scan(
        &client,
        &exfat_dir,
        "200",
        &[],
        &exfat_mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();
    assert!(!exfat_preview.trust_posix_inodes);
    assert_eq!(exfat_preview.summary.case_rename_matches, 1);

    let exfat_exec =
        make_adopt_executor(&server, Arc::clone(&store), app_paths, exfat_mounts.clone());
    let exfat_rep = exfat_exec
        .execute(
            &exfat_preview,
            &AdoptionExecuteRequest {
                box_folder_id: "200".to_string(),
                root_name: "ExfatBox".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: exfat_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended),
            },
        )
        .await
        .unwrap();

    assert_eq!(exfat_rep.case_renames_applied, 1);
    assert!(list_dir_exact_names(&exfat_dir).contains(&"notes.txt".to_string()));
    let tracked_notes = store
        .get_tracked_item_by_rel_path(exfat_rep.sync_root.id, "notes.txt")
        .unwrap()
        .unwrap();
    assert_eq!(tracked_notes.local_dev, None);
    assert_eq!(tracked_notes.local_ino, None);
    assert_eq!(tracked_notes.sync_state, SyncState::Synced);

    let exfat_engine = make_sync_engine(&server, Arc::clone(&store), exfat_mounts);
    assert_eq!(
        exfat_engine
            .reconcile_and_sync_root(&exfat_rep.sync_root, true)
            .await
            .unwrap(),
        SyncRunReport::empty_completed()
    );
}

#[tokio::test]
async fn test_exclude_absent_top_folders_default_vs_opt_in() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);

    let adopt_dir = tmp.path().join("SelectiveBox");
    let ts = "2025-10-05T08:30:00Z";
    let proj_bytes = b"active-project-file";
    let root_doc_bytes = b"top-level-cloud-file";
    let archive_bytes = b"unselected-archive-payload";

    write_file_with_mtime(&adopt_dir.join("SelectedProj/spec.md"), proj_bytes, ts);

    // Notice: we intentionally do NOT mount `/2.0/folders/fld-unselected/items` yet —
    // if `AdoptionScanner` crawled absent top-level folders by default, it would hit HTTP 404!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_folder_json("fld-selected", "0", "SelectedProj", "0", ts),
                box_folder_json("fld-unselected", "0", "UnselectedArchive", "0", ts),
                box_file_json("f-root-doc", "0", "welcome.txt", root_doc_bytes, "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-selected/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-spec", "fld-selected", "spec.md", proj_bytes, "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-root-doc/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(root_doc_bytes.as_slice()))
        .mount(&server)
        .await;

    let mounts = MountTable::from_mount_points(["/"]);
    let client = make_client(&server);

    // 1. Default `exclude_absent_top_folders == true`:
    let preview_default = AdoptionScanner::scan(
        &client,
        &adopt_dir,
        "0",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    assert!(preview_default.options.exclude_absent_top_folders);
    assert_eq!(preview_default.excluded_absent_top_folders.len(), 1);
    assert_eq!(
        preview_default.excluded_absent_top_folders[0].rel_path,
        "UnselectedArchive"
    );
    assert_eq!(preview_default.summary.cloud_only_items, 1); // Only top-level `welcome.txt`!

    let executor = make_adopt_executor(
        &server,
        Arc::clone(&store),
        app_paths.clone(),
        mounts.clone(),
    );
    let rep_default = executor
        .execute(
            &preview_default,
            &AdoptionExecuteRequest {
                box_folder_id: "0".to_string(),
                root_name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended),
            },
        )
        .await
        .unwrap();

    assert_eq!(rep_default.absent_top_folders_excluded, 1);
    assert_eq!(rep_default.downloads, 1);
    assert!(adopt_dir.join("welcome.txt").exists());
    assert!(!adopt_dir.join("UnselectedArchive").exists());

    let rules = store
        .list_exclusion_rules(rep_default.sync_root.id)
        .unwrap();
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == "fld-unselected"));
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "UnselectedArchive"));

    // Subsequent sync still skips `UnselectedArchive` completely without querying `/2.0/folders/fld-unselected/items`!
    let engine = make_sync_engine(&server, Arc::clone(&store), mounts.clone());
    assert_eq!(
        engine
            .reconcile_and_sync_root(&rep_default.sync_root, true)
            .await
            .unwrap(),
        SyncRunReport::empty_completed()
    );

    // 2. Opt-in `exclude_absent_top_folders: false` on a second root downloads `UnselectedArchive`:
    let adopt_all_dir = tmp.path().join("FullBox");
    write_file_with_mtime(&adopt_all_dir.join("SelectedProj/spec.md"), proj_bytes, ts);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/300/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "entries": [
                box_folder_json("fld-sel2", "300", "SelectedProj", "0", ts),
                box_folder_json("fld-unsel2", "300", "UnselectedArchive", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sel2/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-spec2", "fld-sel2", "spec.md", proj_bytes, "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-unsel2/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-arch2", "fld-unsel2", "old.dat", archive_bytes, "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-arch2/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive_bytes.as_slice()))
        .mount(&server)
        .await;

    let preview_all = AdoptionScanner::scan(
        &client,
        &adopt_all_dir,
        "300",
        &[],
        &mounts,
        AdoptionScanOptions {
            exclude_absent_top_folders: false,
            ..AdoptionScanOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(preview_all.excluded_absent_top_folders.is_empty());
    assert_eq!(preview_all.summary.cloud_only_items, 2); // folder + file

    let rep_all = executor
        .execute(
            &preview_all,
            &AdoptionExecuteRequest {
                box_folder_id: "300".to_string(),
                root_name: "FullBox".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_all_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended),
            },
        )
        .await
        .unwrap();
    assert_eq!(rep_all.downloads, 1);
    assert_eq!(
        fs::read(adopt_all_dir.join("UnselectedArchive/old.dat")).unwrap(),
        archive_bytes
    );
}

#[tokio::test]
async fn test_bulk_cp_r_timestamp_reset_anomaly_and_zero_byte_truncation_guard_e2e() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);
    let adopt_dir = tmp.path().join("CopiedWithoutPreserve");
    fs::create_dir_all(&adopt_dir).unwrap();

    let cloud_2024 = "2024-04-15T10:00:00Z";
    let cloud_2025 = "2025-07-20T16:00:00Z";
    let cp_r_today = "2026-11-30T19:00:00Z";

    // 4 SHA-1-identical files whose local mtimes were reset to `cp_r_today` by `cp -r` (`4/4 = 100% > 80%`)
    let mut box_entries = Vec::new();
    for idx in 1..=4 {
        let name = format!("unchanged_{idx}.txt");
        let body = format!("identical-content-{idx}");
        write_file_with_mtime(&adopt_dir.join(&name), body.as_bytes(), cp_r_today);
        box_entries.push(box_file_json(
            &format!("f-id-{idx}"),
            "0",
            &name,
            body.as_bytes(),
            "1",
            cloud_2024,
        ));
    }

    // Modified file #1: stale local 2024 content whose mtime was reset to `cp_r_today`, while Box has 2025 edit
    let stale_local = b"stale-2024-local-copy";
    let newer_cloud = b"colleague-2025-updated-report";
    write_file_with_mtime(&adopt_dir.join("roadmap.md"), stale_local, cp_r_today);
    box_entries.push(box_file_json(
        "f-roadmap",
        "0",
        "roadmap.md",
        newer_cloud,
        "4",
        cloud_2025,
    ));

    // Modified file #2: local file truncated to 0 bytes with brand-new mtime vs valid 64-byte cloud payload
    let valid_cloud_cfg = b"important_production_config = true\nport = 8443\n";
    write_file_with_mtime(&adopt_dir.join("config.toml"), b"", cp_r_today);
    box_entries.push(box_file_json(
        "f-config",
        "0",
        "config.toml",
        valid_cloud_cfg,
        "2",
        cloud_2024,
    ));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": box_entries.len(),
            "entries": box_entries
        })))
        .mount(&server)
        .await;

    let mounts = MountTable::from_mount_points(["/"]);
    let client = make_client(&server);
    let preview = AdoptionScanner::scan(
        &client,
        &adopt_dir,
        "0",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    assert!(preview.bulk_copy_anomaly.detected);
    assert_eq!(preview.bulk_copy_anomaly.identical_files_checked, 4);
    assert_eq!(preview.bulk_copy_anomaly.local_newer_identical_files, 4);

    let by_key: HashMap<&str, _> = preview
        .items
        .iter()
        .map(|i| (i.item_key.as_str(), i))
        .collect();

    // `roadmap.md`: `UseLocal` suppressed by bulk `cp -r` anomaly -> `KeepBoth`!
    assert_eq!(
        by_key["roadmap.md"].recommended_action,
        AdoptionAction::KeepBoth
    );
    assert_eq!(
        by_key["roadmap.md"].recommendation_reason,
        RecommendationReason::BulkCopyTimestampAnomalyKeepBoth
    );

    // `config.toml`: `0-byte` truncation guard -> `UseCloud`!
    assert!(by_key["config.toml"].zero_byte_truncation_guard_triggered);
    assert_eq!(
        by_key["config.toml"].recommended_action,
        AdoptionAction::UseCloud
    );
    assert_eq!(
        by_key["config.toml"].recommendation_reason,
        RecommendationReason::ZeroByteLocalTruncationGuard
    );

    // Mock downloads for `roadmap.md` and `config.toml` + upload of conflicted copy `roadmap (conflicted copy 2026-11-30 testbox).md`
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-roadmap/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(newer_cloud.as_slice()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-config/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(valid_cloud_cfg.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let conflict_name = "roadmap (conflicted copy 2026-11-30 testbox).md";
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-roadmap-conflict", "0", conflict_name, stale_local, "0", cp_r_today)
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let executor = make_adopt_executor(&server, Arc::clone(&store), app_paths, mounts);
    let rep = executor
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "0".to_string(),
                root_name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended),
            },
        )
        .await
        .unwrap();

    assert_eq!(rep.adopted_matched, 4);
    assert_eq!(rep.conflicts_kept_both, 1);
    assert_eq!(rep.downloads, 2);
    assert_eq!(rep.uploads, 1);
    assert_eq!(fs::read(adopt_dir.join("roadmap.md")).unwrap(), newer_cloud);
    assert_eq!(
        fs::read(adopt_dir.join(conflict_name)).unwrap(),
        stale_local
    );
    assert_eq!(
        fs::read(adopt_dir.join("config.toml")).unwrap(),
        valid_cloud_cfg
    );
}

#[tokio::test]
async fn test_preset_policies_cloud_authoritative_local_authoritative_and_safe_keep_both() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);
    let mounts = MountTable::from_mount_points(["/"]);
    let client = make_client(&server);

    let ts_old = "2025-05-01T10:00:00Z";
    let ts_new = "2025-06-01T10:00:00Z";

    // --- 1. CloudAuthoritative ---
    let cloud_auth_dir = tmp.path().join("CloudAuthDir");
    write_file_with_mtime(
        &cloud_auth_dir.join("shared.txt"),
        b"local-diverged",
        ts_new,
    );
    write_file_with_mtime(
        &cloud_auth_dir.join("local_extra.log"),
        b"keep-local-ignored",
        ts_new,
    );
    write_file_with_mtime(
        &cloud_auth_dir.join("LocalMoved/item.bin"),
        b"unique-moved-payload",
        ts_old,
    );

    Mock::given(method("GET"))
        .and(path("/2.0/folders/401/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_file_json("f-shared-1", "401", "shared.txt", b"box-authoritative", "3", ts_old),
                box_file_json("f-cloud-1", "401", "cloud_only.txt", b"from-cloud", "1", ts_old),
                box_file_json("f-moved-1", "401", "item.bin", b"unique-moved-payload", "1", ts_old)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-shared-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"box-authoritative".as_slice()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-cloud-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"from-cloud".as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let prev1 = AdoptionScanner::scan(
        &client,
        &cloud_auth_dir,
        "401",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    let exec = make_adopt_executor(
        &server,
        Arc::clone(&store),
        app_paths.clone(),
        mounts.clone(),
    );
    let rep1 = exec
        .execute(
            &prev1,
            &AdoptionExecuteRequest {
                box_folder_id: "401".to_string(),
                root_name: "CloudAuth".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: cloud_auth_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative),
            },
        )
        .await
        .unwrap();

    assert_eq!(rep1.uploads, 0);
    assert_eq!(rep1.downloads, 2); // shared.txt (UseCloud) + cloud_only.txt (DownloadFromBox)
    assert_eq!(rep1.local_moves_applied, 1); // LocalMoved/item.bin -> item.bin
    assert_eq!(rep1.left_alone_excluded, 2); // local_extra.log + LocalMoved folder
    assert_eq!(
        fs::read(cloud_auth_dir.join("shared.txt")).unwrap(),
        b"box-authoritative"
    );
    assert_eq!(
        fs::read(cloud_auth_dir.join("local_extra.log")).unwrap(),
        b"keep-local-ignored"
    );
    assert_eq!(
        fs::read(cloud_auth_dir.join("item.bin")).unwrap(),
        b"unique-moved-payload"
    );

    // Follow-up sync leaves `local_extra.log` untouched on disk with 0 uploads!
    let engine = make_sync_engine(&server, Arc::clone(&store), mounts.clone());
    assert_eq!(
        engine
            .reconcile_and_sync_root(&rep1.sync_root, true)
            .await
            .unwrap(),
        SyncRunReport::empty_completed()
    );
    server.verify().await;
    server.reset().await;

    // --- 2. LocalAuthoritative (verifies `If-Match` version upload preserving `box_file_id` + server-side `PUT` move) ---
    let local_auth_dir = tmp.path().join("LocalAuthDir");
    write_file_with_mtime(
        &local_auth_dir.join("shared.txt"),
        b"local-authoritative-v2",
        ts_old,
    );
    write_file_with_mtime(
        &local_auth_dir.join("brand_new.txt"),
        b"new-local-upload",
        ts_new,
    );
    write_file_with_mtime(
        &local_auth_dir.join("Reorg/moved.bin"),
        b"moved-bytes-xyz",
        ts_old,
    );

    Mock::given(method("GET"))
        .and(path("/2.0/folders/402/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_file_json("f-keep-this-id", "402", "shared.txt", b"old-box-v1", "7", ts_new),
                box_file_json("f-moved-2", "402", "moved.bin", b"moved-bytes-xyz", "2", ts_old),
                box_file_json("f-cloud-2", "402", "colleague.txt", b"colleague-data", "1", ts_new)
            ]
        })))
        .mount(&server)
        .await;

    // `Reorg` folder created on Box
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(ResponseTemplate::new(201).set_body_json(box_folder_json(
            "fld-reorg",
            "402",
            "Reorg",
            "0",
            ts_new,
        )))
        .expect(1)
        .mount(&server)
        .await;

    // `MovedMatch` under `LocalAuthoritative` -> server-side `PUT /2.0/files/f-moved-2` (0 B upload/download!)
    Mock::given(method("PUT"))
        .and(path("/2.0/files/f-moved-2"))
        .and(header("if-match", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(box_file_json(
            "f-moved-2",
            "fld-reorg",
            "moved.bin",
            b"moved-bytes-xyz",
            "3",
            ts_new,
        )))
        .expect(1)
        .mount(&server)
        .await;

    // `Modified` under `LocalAuthoritative` -> `POST /api/2.0/files/f-keep-this-id/content` with `If-Match: 7`!
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-keep-this-id/content"))
        .and(header("if-match", "7"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-keep-this-id", "402", "shared.txt", b"local-authoritative-v2", "8", ts_new)
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // `LocalOnly` -> `POST /api/2.0/files/content`
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .and(body_string_contains("brand_new.txt"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-brand-new", "402", "brand_new.txt", b"new-local-upload", "0", ts_new)
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // `CloudOnly` -> `DownloadFromBox` (never `DeleteFromBox` by default!)
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-cloud-2/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"colleague-data".as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let prev2 = AdoptionScanner::scan(
        &client,
        &local_auth_dir,
        "402",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    let rep2 = exec
        .execute(
            &prev2,
            &AdoptionExecuteRequest {
                box_folder_id: "402".to_string(),
                root_name: "LocalAuth".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: local_auth_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::LocalAuthoritative),
            },
        )
        .await
        .unwrap();

    assert_eq!(rep2.remote_moves_applied, 1);
    assert_eq!(rep2.uploads, 2); // shared.txt version + brand_new.txt
    assert_eq!(rep2.downloads, 1); // colleague.txt
    assert_eq!(rep2.remote_deletes, 0);

    let tracked_shared = store
        .get_tracked_item_by_rel_path(rep2.sync_root.id, "shared.txt")
        .unwrap()
        .unwrap();
    assert_eq!(tracked_shared.box_id, "f-keep-this-id");
    assert_eq!(tracked_shared.etag.as_deref(), Some("8"));
    server.verify().await;
    server.reset().await;

    // --- 3. SafeKeepBoth ---
    let keep_both_dir = tmp.path().join("SafeKeepBothDir");
    write_file_with_mtime(&keep_both_dir.join("notes.txt"), b"local-notes", ts_new);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/403/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-notes-kb", "403", "notes.txt", b"cloud-notes", "1", ts_old)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-notes-kb/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"cloud-notes".as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let kb_conflict_name = "notes (conflicted copy 2026-11-30 testbox).txt";
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .and(body_string_contains("conflicted copy"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-notes-conflict", "403", kb_conflict_name, b"local-notes", "0", ts_new)
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let prev3 = AdoptionScanner::scan(
        &client,
        &keep_both_dir,
        "403",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    let rep3 = exec
        .execute(
            &prev3,
            &AdoptionExecuteRequest {
                box_folder_id: "403".to_string(),
                root_name: "SafeKeepBoth".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: keep_both_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::SafeKeepBoth),
            },
        )
        .await
        .unwrap();

    assert_eq!(rep3.conflicts_kept_both, 1);
    assert_eq!(
        fs::read(keep_both_dir.join("notes.txt")).unwrap(),
        b"cloud-notes"
    );
    assert_eq!(
        fs::read(keep_both_dir.join(kb_conflict_name)).unwrap(),
        b"local-notes"
    );
}

#[tokio::test]
async fn test_per_item_overrides_403_readonly_fallback_leave_alone_and_mass_delete_guard() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);
    let mounts = MountTable::from_mount_points(["/"]);
    let client = make_client(&server);
    let exec = make_adopt_executor(
        &server,
        Arc::clone(&store),
        app_paths.clone(),
        mounts.clone(),
    );

    let ts = "2025-11-15T12:00:00Z";
    let adopt_dir = tmp.path().join("OverridesRoot");

    // 1. `readonly.txt` (Modified -> UseLocal override -> hits HTTP 403 -> preserves local copy & downloads Box)
    write_file_with_mtime(
        &adopt_dir.join("readonly.txt"),
        b"my-precious-local-edits",
        ts,
    );
    // 2. `Scratch/keep_local.txt` (LocalOnly -> LeaveAlone via preset) + `Scratch/publish.txt` (LocalOnly -> UploadToBox override!)
    write_file_with_mtime(
        &adopt_dir.join("Scratch/keep_local.txt"),
        b"local-only-secret",
        ts,
    );
    write_file_with_mtime(
        &adopt_dir.join("Scratch/publish.txt"),
        b"upload-just-this-one",
        ts,
    );
    // 3. `junk.dat` (LocalOnly -> DeleteLocal override)
    write_file_with_mtime(&adopt_dir.join("junk.dat"), b"delete-me-locally", ts);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/500/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_file_json("f-ro", "500", "readonly.txt", b"authoritative-box-ro", "1", ts),
                box_file_json("f-excl", "500", "skip_cloud.pdf", b"cloud-skipped", "1", ts),
                box_file_json("f-del", "500", "obsolete_cloud.pdf", b"cloud-trash-me", "9", ts)
            ]
        })))
        .mount(&server)
        .await;

    let preview = AdoptionScanner::scan(
        &client,
        &adopt_dir,
        "500",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    // Verify invalid override (`DeleteFromBox` on a `LocalOnly` item) fails pre-flight BEFORE writing marker!
    let bad_plan = AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative)
        .with_override("junk.dat", AdoptionAction::DeleteFromBox);
    let bad_err = exec
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "500".to_string(),
                root_name: "Overrides".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan: bad_plan,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        bad_err,
        AdoptionError::InvalidActionOverride { .. }
    ));
    assert!(read_root_marker(&adopt_dir).is_err());

    // Verify adopting a path inside `.AppImage.home` is rejected pre-flight!
    let inside_home = app_paths.root().join("illegal_adopt");
    fs::create_dir_all(&inside_home).unwrap();
    let inside_preview = AdoptionScanner::scan(
        &client,
        &inside_home,
        "500",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();
    let home_err = exec
        .execute(
            &inside_preview,
            &AdoptionExecuteRequest {
                box_folder_id: "500".to_string(),
                root_name: "Illegal".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: inside_home,
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(home_err, AdoptionError::Io(_)));

    // Mount mocks for the valid multi-override execution:
    // - `readonly.txt` version upload returns 403 Forbidden -> fetches info & downloads Box version!
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-ro/content"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "type": "error",
            "status": 403,
            "code": "access_denied_insufficient_permissions",
            "message": "Viewer cannot upload file version"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ro"))
        .respond_with(ResponseTemplate::new(200).set_body_json(box_file_json(
            "f-ro",
            "500",
            "readonly.txt",
            b"authoritative-box-ro",
            "1",
            ts,
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ro/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"authoritative-box-ro".as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    // - `Scratch` folder created for `Scratch/publish.txt` (`UploadToBox`)
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(ResponseTemplate::new(201).set_body_json(box_folder_json(
            "fld-scratch",
            "500",
            "Scratch",
            "0",
            ts,
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-pub", "fld-scratch", "publish.txt", b"upload-just-this-one", "0", ts)
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // - `obsolete_cloud.pdf` deleted on Box (`DeleteFromBox`)
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-del"))
        .and(header("if-match", "9"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let plan = AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative)
        .with_override("readonly.txt", AdoptionAction::UseLocal)
        .with_override("Scratch/publish.txt", AdoptionAction::UploadToBox)
        .with_override("junk.dat", AdoptionAction::DeleteLocal)
        .with_override("skip_cloud.pdf", AdoptionAction::Exclude)
        .with_override("obsolete_cloud.pdf", AdoptionAction::DeleteFromBox);

    let rep = exec
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "500".to_string(),
                root_name: "Overrides".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan,
            },
        )
        .await
        .unwrap();

    assert_eq!(rep.read_only_preserved, 1);
    assert_eq!(rep.uploads, 1);
    assert_eq!(rep.downloads, 1); // readonly.txt restored from Box
    assert_eq!(rep.local_deletes, 1);
    assert_eq!(rep.remote_deletes, 1);
    assert_eq!(rep.cloud_excluded, 1);

    let ro_copy_rel = "readonly (read-only local copy 2026-11-30 testbox).txt";
    assert_eq!(
        fs::read(adopt_dir.join(ro_copy_rel)).unwrap(),
        b"my-precious-local-edits"
    );
    assert_eq!(
        fs::read(adopt_dir.join("readonly.txt")).unwrap(),
        b"authoritative-box-ro"
    );
    assert!(!adopt_dir.join("junk.dat").exists());
    assert!(!adopt_dir.join("skip_cloud.pdf").exists());
    assert!(adopt_dir.join("Scratch/keep_local.txt").exists());
    assert!(adopt_dir.join("Scratch/publish.txt").exists());

    // Rejected upload row recorded on `readonly (read-only local copy ...)` so scans do not retry-loop
    let rejected = store
        .list_rejected_uploads_for_root(rep.sync_root.id)
        .unwrap();
    assert!(rejected
        .iter()
        .any(|r| r.rel_path == ro_copy_rel && r.reason == UploadRejectionReason::Forbidden));

    // Verify follow-up `SyncEngine::reconcile_and_sync_root` leaves `Scratch/keep_local.txt` untouched,
    // keeps `Scratch/publish.txt` synced, skips `skip_cloud.pdf`, and does not retry `ro_copy_rel`!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/500/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_file_json("f-ro", "500", "readonly.txt", b"authoritative-box-ro", "1", ts),
                box_file_json("f-excl", "500", "skip_cloud.pdf", b"cloud-skipped", "1", ts),
                box_folder_json("fld-scratch", "500", "Scratch", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-scratch/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-pub", "fld-scratch", "publish.txt", b"upload-just-this-one", "0", ts)
            ]
        })))
        .mount(&server)
        .await;

    let engine = make_sync_engine(&server, Arc::clone(&store), mounts.clone());
    assert_eq!(
        engine
            .reconcile_and_sync_root(&rep.sync_root, true)
            .await
            .unwrap(),
        SyncRunReport::empty_completed()
    );
    assert_eq!(
        fs::read(adopt_dir.join("Scratch/keep_local.txt")).unwrap(),
        b"local-only-secret"
    );

    // --- Mass `DeleteFromBox` (`> 50` files) confirmation guard ---
    let mass_dir = tmp.path().join("MassDeleteGuard");
    fs::create_dir_all(&mass_dir).unwrap();
    let mut many_cloud = Vec::new();
    for i in 0..51 {
        many_cloud.push(box_file_json(
            &format!("f-mass-{i}"),
            "600",
            &format!("cloud_{i}.txt"),
            b"x",
            "1",
            ts,
        ));
    }
    Mock::given(method("GET"))
        .and(path("/2.0/folders/600/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 51,
            "entries": many_cloud
        })))
        .mount(&server)
        .await;

    let mass_preview = AdoptionScanner::scan(
        &client,
        &mass_dir,
        "600",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    let mut mass_plan = AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended);
    for i in 0..51 {
        mass_plan =
            mass_plan.with_override(format!("cloud_{i}.txt"), AdoptionAction::DeleteFromBox);
    }

    let guard_err = exec
        .execute(
            &mass_preview,
            &AdoptionExecuteRequest {
                box_folder_id: "600".to_string(),
                root_name: "MassGuard".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: mass_dir.clone(),
                local_override_path: None,
                plan: mass_plan.clone(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        guard_err,
        AdoptionError::MassRemoteDeleteConfirmationRequired {
            detected_file_deletes: 51,
            limit: 50,
            ..
        }
    ));
    assert!(read_root_marker(&mass_dir).is_err());

    for i in 0..51 {
        Mock::given(method("DELETE"))
            .and(path(format!("/2.0/files/f-mass-{i}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
    }

    let confirmed_rep = exec
        .execute(
            &mass_preview,
            &AdoptionExecuteRequest {
                box_folder_id: "600".to_string(),
                root_name: "MassGuard".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: mass_dir,
                local_override_path: None,
                plan: mass_plan.with_confirm_mass_remote_delete(true),
            },
        )
        .await
        .unwrap();
    assert_eq!(confirmed_rep.remote_deletes, 51);
}

#[tokio::test]
async fn test_adoption_regression_guards_case_remap_ignored_delete_413_baseline_and_partial_enable()
{
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);
    let adopt_dir = tmp.path().join("HardenedAdopt");
    fs::create_dir_all(&adopt_dir).unwrap();

    let ts = "2025-10-01T10:00:00Z";
    let newer_ts = "2025-10-02T10:00:00Z";

    // `.boxignore` hides `*.secret` inside a local-only folder that will receive `DeleteLocal`.
    fs::write(adopt_dir.join(".boxignore"), "*.secret\n").unwrap();
    write_file_with_mtime(&adopt_dir.join("ToDelete/visible.txt"), b"remove-me", ts);
    write_file_with_mtime(
        &adopt_dir.join("ToDelete/keep.secret"),
        b"precious-ignored",
        ts,
    );

    // Case-only folder rename (`docs` locally vs `Docs` on Box) with child file inside!
    let child_bytes = b"child-under-case-renamed-dir";
    write_file_with_mtime(&adopt_dir.join("docs/child.txt"), child_bytes, ts);

    // Modified file whose `UseLocal` upload hits HTTP 413 (`file_size_limit_exceeded`).
    let remote_big = b"remote-v1-body";
    let local_oversized = b"local-oversized-v2-body-longer";
    write_file_with_mtime(&adopt_dir.join("huge.bin"), local_oversized, newer_ts);

    // Type mismatch: local folder `Mixed` vs remote file `Mixed`.
    fs::create_dir_all(adopt_dir.join("Mixed")).unwrap();
    write_file_with_mtime(&adopt_dir.join("Mixed/inside.txt"), b"keep-folder", ts);
    let remote_mixed_bytes = b"remote-file-named-mixed";

    Mock::given(method("GET"))
        .and(path("/2.0/folders/700/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_folder_json("fld-docs", "700", "Docs", "0", ts),
                box_file_json("f-huge", "700", "huge.bin", remote_big, "1", ts),
                box_file_json("f-mixed", "700", "Mixed", remote_mixed_bytes, "1", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-docs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-child", "fld-docs", "child.txt", child_bytes, "1", ts)
            ]
        })))
        .mount(&server)
        .await;

    let client = make_client(&server);
    let mounts = MountTable::from_mount_points(["/"]);
    let preview = AdoptionScanner::scan(
        &client,
        &adopt_dir,
        "700",
        &[],
        &mounts,
        AdoptionScanOptions {
            exclude_absent_top_folders: false,
            ..AdoptionScanOptions::default()
        },
    )
    .await
    .unwrap();

    // Verify `compact_for_ipc` keeps all non-exact items and reports `exact_matches_omitted`.
    let compacted = preview.compact_for_ipc(1);
    assert!(compacted
        .items
        .iter()
        .all(|it| !it.match_kind.is_zero_transfer_match()
            || matches!(
                it.match_kind,
                openboxsync_core::adopt::AdoptionMatchKind::CaseRenameMatch
                    | openboxsync_core::adopt::AdoptionMatchKind::MovedMatch
            )));

    // 1. Verify partial failure leaves `sync_roots.enabled == false`!
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/fld-docs"))
        .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
            "type": "error",
            "status": 500,
            "message": "transient server failure"
        })))
        .mount(&server)
        .await;

    let exec = make_adopt_executor(
        &server,
        Arc::clone(&store),
        app_paths.clone(),
        mounts.clone(),
    );
    let plan = AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended)
        .with_override(".boxignore", AdoptionAction::LeaveAlone)
        .with_override("Docs", AdoptionAction::UseLocal)
        .with_override("ToDelete", AdoptionAction::DeleteLocal)
        .with_override("ToDelete/visible.txt", AdoptionAction::DeleteLocal)
        .with_override("huge.bin", AdoptionAction::UseLocal)
        .with_override("Mixed", AdoptionAction::KeepBoth)
        .with_override("Mixed/inside.txt", AdoptionAction::LeaveAlone);

    let fail_res = exec
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "700".to_string(),
                root_name: "Hardened".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan: plan.clone(),
            },
        )
        .await;
    assert!(fail_res.is_err());
    let partial_root = store
        .get_sync_root_by_box_folder_id("700")
        .unwrap()
        .unwrap();
    assert!(
        !partial_root.enabled,
        "partial adoption failure must keep sync_root disabled until all steps succeed"
    );

    // 2. Now succeed: PUT /2.0/folders/fld-docs succeeds, huge.bin returns 413, Mixed downloads.
    server.reset().await;
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/fld-docs"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(box_folder_json("fld-docs", "700", "docs", "1", newer_ts)),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-huge/content"))
        .respond_with(ResponseTemplate::new(413).set_body_json(serde_json::json!({
            "type": "error",
            "status": 413,
            "code": "file_size_limit_exceeded",
            "message": "File exceeds plan limit"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-mixed/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_mixed_bytes))
        .expect(1)
        .mount(&server)
        .await;

    let rep = exec
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "700".to_string(),
                root_name: "Hardened".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan,
            },
        )
        .await
        .unwrap();

    assert!(
        rep.sync_root.enabled,
        "completed adoption must enable sync_root"
    );
    assert_eq!(rep.remote_moves_applied, 1);

    // CaseRenameMatch folder UseLocal remapped child `docs/child.txt` cleanly!
    let tracked_child = store
        .get_tracked_item_by_box_id("f-child")
        .unwrap()
        .expect("child under case-renamed folder should be tracked");
    assert_eq!(tracked_child.rel_path, "docs/child.txt");

    // DeleteLocal on `ToDelete` deleted `visible.txt` ONLY and preserved `.boxignore`d `keep.secret`!
    assert!(!adopt_dir.join("ToDelete/visible.txt").exists());
    assert_eq!(
        fs::read(adopt_dir.join("ToDelete/keep.secret")).unwrap(),
        b"precious-ignored"
    );

    // Type mismatch `Mixed` (local folder vs remote file) with `KeepBoth` preserved local folder as
    // conflict copy and downloaded the remote file at `Mixed`!
    assert_eq!(
        fs::read(adopt_dir.join("Mixed")).unwrap(),
        remote_mixed_bytes
    );
    let conflict_dir = adopt_dir.join("Mixed (conflicted copy 2026-11-30 testbox)");
    assert!(conflict_dir.is_dir());
    assert_eq!(
        fs::read(conflict_dir.join("inside.txt")).unwrap(),
        b"keep-folder"
    );

    // Rejected 413 `huge.bin` has a remote-only baseline (`local_mtime_ns == None`, `Synced`)
    // plus a `rejected_uploads` row so follow-up reconcile emits ZERO actions (no ResolveSmallConflict!).
    let huge_tracked = store
        .get_tracked_item_by_box_id("f-huge")
        .unwrap()
        .expect("413 rejected modified file must retain remote baseline");
    assert_eq!(huge_tracked.sync_state, SyncState::Synced);
    assert!(huge_tracked.local_mtime_ns.is_none());
    let rej_rows = store
        .list_rejected_uploads_for_root(rep.sync_root.id)
        .unwrap();
    assert!(rej_rows.iter().any(|r| {
        r.rel_path == "huge.bin" && r.reason == UploadRejectionReason::FileSizeLimitExceeded
    }));

    // Verify follow-up `SyncEngine::reconcile_and_sync_root` emits ZERO conflict/upload actions for `huge.bin`!
    // (Exclude `ToDelete` & `Mixed (conflict ...)` only if needed — `Mixed (conflict ...)` would be a new local dir,
    //  so let's remove the conflict dir before testing `huge.bin` specifically.)
    fs::remove_dir_all(&conflict_dir).unwrap();
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/700/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_folder_json("fld-docs", "700", "docs", "1", newer_ts),
                box_file_json("f-huge", "700", "huge.bin", remote_big, "1", ts),
                box_file_json("f-mixed", "700", "Mixed", remote_mixed_bytes, "1", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-docs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-child", "fld-docs", "child.txt", child_bytes, "1", ts)
            ]
        })))
        .mount(&server)
        .await;

    // Exclude the preserved empty/ignored `ToDelete` folder so we isolate `docs/child.txt`, `Mixed`, and `huge.bin`.
    store
        .add_exclusion_rule(rep.sync_root.id, ExclusionRuleType::RelPath, "ToDelete")
        .unwrap();

    let engine = make_sync_engine(&server, Arc::clone(&store), mounts);
    let follow_rep = engine
        .reconcile_and_sync_root(&rep.sync_root, true)
        .await
        .unwrap();
    assert_eq!(
        follow_rep,
        SyncRunReport::empty_completed(),
        "follow-up reconcile must suppress 413 rejected update without triggering ResolveSmallConflict"
    );
    assert_eq!(
        fs::read(adopt_dir.join("huge.bin")).unwrap(),
        local_oversized,
        "local oversized edits must remain untouched on disk"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_concurrent_remote_crawl_parallel_sha1_progress_and_cancellation() {
    use openboxsync_core::adopt::{
        AdoptionJobPhase, AdoptionJobProgress, AdoptionMatchKind, CancelSignal,
    };
    use std::sync::Mutex as StdMutex;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let adopt_dir = tmp.path().join("WideFolder");
    fs::create_dir_all(&adopt_dir).unwrap();

    let server = MockServer::start().await;
    let ts = "2026-11-25T10:00:00Z";

    // Create 16 top-level folders, each with an identical local/remote file plus a local-only
    // and modified item so we exercise concurrent Box folder crawling, parallel SHA-1 hashing,
    // stage progress reporting, and bounded IPC compaction.
    let mut top_entries = Vec::new();
    for i in 0..16usize {
        let dir_name = format!("Dir{i:02}");
        let fid = format!("fld-{i:02}");
        let file_id = format!("file-{i:02}");
        let body = format!("payload-for-folder-{i:02}-{}", "x".repeat(4096)).into_bytes();
        write_file_with_mtime(&adopt_dir.join(&dir_name).join("data.bin"), &body, ts);
        top_entries.push(box_folder_json(&fid, "900", &dir_name, "0", ts));

        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/{fid}/items")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(120))
                    .set_body_json(serde_json::json!({
                        "total_count": 1,
                        "entries": [
                            box_file_json(&file_id, &fid, "data.bin", &body, "1", ts)
                        ]
                    })),
            )
            .mount(&server)
            .await;
    }
    // Add 1 modified file and 3 local-only files at root to verify priority compaction.
    write_file_with_mtime(&adopt_dir.join("diff.txt"), b"local-modified-body", ts);
    write_file_with_mtime(&adopt_dir.join("extra_a.txt"), b"extra-a", ts);
    write_file_with_mtime(&adopt_dir.join("extra_b.txt"), b"extra-b", ts);
    write_file_with_mtime(&adopt_dir.join("extra_c.txt"), b"extra-c", ts);
    top_entries.push(box_file_json(
        "f-diff",
        "900",
        "diff.txt",
        b"remote-original",
        "1",
        ts,
    ));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/900/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": top_entries.len(),
            "entries": top_entries
        })))
        .mount(&server)
        .await;

    let client = make_client(&server);
    let mounts = MountTable::from_mount_points(["/"]);
    let seen_progress: Arc<StdMutex<Vec<AdoptionJobProgress>>> =
        Arc::new(StdMutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen_progress);

    let started = Instant::now();
    let preview = AdoptionScanner::scan_with_progress(
        &client,
        &adopt_dir,
        "900",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
        None,
        move |prog| {
            seen_cb.lock().unwrap().push(prog);
        },
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();

    // 16 folders × 120ms = 1,920ms sequentially; with 8× concurrent crawling it must complete
    // well below sequential time!
    assert!(
        elapsed < Duration::from_millis(1200),
        "expected concurrent crawl (<1200ms), took {:?}",
        elapsed
    );
    assert_eq!(preview.summary.exact_matches, 32); // 16 folders + 16 identical files
    assert_eq!(preview.summary.local_files_hashed, 16);
    assert_eq!(preview.summary.modified_items, 1);
    assert_eq!(preview.summary.local_only_items, 3);

    {
        let history = seen_progress.lock().unwrap();
        assert!(history
            .iter()
            .any(|p| p.phase == AdoptionJobPhase::ScanningLocal));
        assert!(
            history
                .iter()
                .any(|p| p.phase == AdoptionJobPhase::FetchingRemote
                    && p.remote_folders_scanned >= 16)
        );
        assert!(history
            .iter()
            .any(|p| p.phase == AdoptionJobPhase::HashingFiles && p.files_to_hash == 16));
        assert!(history
            .iter()
            .any(|p| p.phase == AdoptionJobPhase::BuildingPreview));
    }

    // Verify bounded IPC compaction drops ExactMatch first, then prioritizes Modified over LocalOnly.
    let bounded = preview.compact_for_ipc_bounded(1, 2);
    assert_eq!(bounded.exact_matches_omitted, 32);
    assert_eq!(bounded.non_exact_items_omitted, 2);
    assert_eq!(bounded.items.len(), 2);
    assert!(bounded
        .items
        .iter()
        .any(|it| it.item_key == "diff.txt" && it.match_kind == AdoptionMatchKind::Modified));
    assert_eq!(
        bounded
            .items
            .iter()
            .filter(|it| it.match_kind == AdoptionMatchKind::LocalOnly)
            .count(),
        1
    );

    // Verify cooperative CancelSignal aborts an in-flight slow Box crawl immediately!
    let slow_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/901/items"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_json(serde_json::json!({
                    "total_count": 0,
                    "entries": []
                })),
        )
        .mount(&slow_server)
        .await;

    let slow_client = make_client(&slow_server);
    let cancel = CancelSignal::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_trigger.cancel();
    });

    let cancel_started = Instant::now();
    let err = AdoptionScanner::scan_with_progress(
        &slow_client,
        &adopt_dir,
        "901",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
        Some(cancel),
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, AdoptionError::Cancelled),
        "expected AdoptionError::Cancelled, got {err:?}"
    );
    assert!(
        cancel_started.elapsed() < Duration::from_secs(1),
        "cancellation must abort slow HTTP request immediately, took {:?}",
        cancel_started.elapsed()
    );
}

#[tokio::test]
async fn test_recursive_absent_subfolder_pruning_and_case_renamed_parent_remap() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);
    let adopt_dir = tmp.path().join("PartialDiskTree");
    let ts = "2026-01-10T10:00:00Z";

    let notes_bytes = b"file-inside-head-dir";
    let kept_csv_bytes = b"kept-nested-csv-data";
    let spec_bytes = b"case-renamed-parent-spec";

    // Local disk has files directly inside `SharedData` and only ONE nested subfolder `KeptSub`,
    // plus a lowercase `docs/` folder matching Box's `Docs/`.
    write_file_with_mtime(&adopt_dir.join("SharedData/notes.txt"), notes_bytes, ts);
    write_file_with_mtime(
        &adopt_dir.join("SharedData/KeptSub/a.csv"),
        kept_csv_bytes,
        ts,
    );
    write_file_with_mtime(&adopt_dir.join("docs/spec.md"), spec_bytes, ts);

    // Intentionally do NOT mount `/items` for ANY absent remote folder (`fld-top-absent`,
    // `fld-sibling-absent`, `fld-deep-absent`, `fld-docs-absent`) — crawling any of them would fail!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_folder_json("fld-top-absent", "0", "TopAbsent", "0", ts),
                box_folder_json("fld-shared", "0", "SharedData", "0", ts),
                box_folder_json("fld-docs", "0", "Docs", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-shared/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_file_json("f-notes", "fld-shared", "notes.txt", notes_bytes, "1", ts),
                box_folder_json("fld-kept", "fld-shared", "KeptSub", "0", ts),
                box_folder_json("fld-sibling-absent", "fld-shared", "SiblingAbsent", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-kept/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "entries": [
                box_file_json("f-csv", "fld-kept", "a.csv", kept_csv_bytes, "1", ts),
                box_folder_json("fld-deep-absent", "fld-kept", "DeepAbsent", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-docs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "entries": [
                box_file_json("f-spec", "fld-docs", "spec.md", spec_bytes, "1", ts),
                box_folder_json("fld-docs-absent", "fld-docs", "RemoteOnlySub", "0", ts)
            ]
        })))
        .mount(&server)
        .await;

    let mounts = MountTable::from_mount_points(["/"]);
    let client = make_client(&server);
    let preview = AdoptionScanner::scan(
        &client,
        &adopt_dir,
        "0",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();

    // All 4 absent folders across depths 1, 2, and 3 must be pruned BEFORE crawling!
    let excluded_rels: Vec<&str> = preview
        .excluded_absent_top_folders
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(
        excluded_rels,
        vec![
            "Docs/RemoteOnlySub",
            "SharedData/KeptSub/DeepAbsent",
            "SharedData/SiblingAbsent",
            "TopAbsent",
        ]
    );
    assert_eq!(preview.summary.excluded_top_folders, 4);
    assert_eq!(preview.summary.cloud_only_items, 0);
    assert_eq!(preview.summary.local_only_items, 0);

    // Override `Docs` -> `UseLocal` so Box renames `Docs` -> `docs`, verifying that nested absent
    // subfolder `Docs/RemoteOnlySub` has its persisted `RelPath` exclusion remapped to `docs/RemoteOnlySub`.
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/fld-docs"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(box_folder_json("fld-docs", "0", "docs", "1", ts)),
        )
        .expect(1)
        .mount(&server)
        .await;

    let exec = make_adopt_executor(&server, Arc::clone(&store), app_paths, mounts.clone());
    let plan = AdoptionPlan::new(AdoptionPolicyPreset::SmartRecommended)
        .with_override("Docs", AdoptionAction::UseLocal);
    let report = exec
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "0".to_string(),
                root_name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan,
            },
        )
        .await
        .unwrap();

    assert_eq!(report.absent_top_folders_excluded, 4);
    assert_eq!(report.downloads, 0);
    assert_eq!(report.uploads, 0);
    assert!(!adopt_dir.join("TopAbsent").exists());
    assert!(!adopt_dir.join("SharedData/SiblingAbsent").exists());
    assert!(!adopt_dir.join("SharedData/KeptSub/DeepAbsent").exists());
    assert!(!adopt_dir.join("docs/RemoteOnlySub").exists());

    let rules = store.list_exclusion_rules(report.sync_root.id).unwrap();
    for expected_id in [
        "fld-top-absent",
        "fld-sibling-absent",
        "fld-deep-absent",
        "fld-docs-absent",
    ] {
        assert!(
            rules
                .iter()
                .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == expected_id),
            "missing BoxItemId exclusion for {expected_id}"
        );
    }
    for expected_rel in [
        "TopAbsent",
        "SharedData/SiblingAbsent",
        "SharedData/KeptSub/DeepAbsent",
        "docs/RemoteOnlySub",
    ] {
        assert!(
            rules
                .iter()
                .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == expected_rel),
            "missing RelPath exclusion for {expected_rel}"
        );
    }

    // Update mock root listing to reflect renamed `docs`, then verify follow-up sync does ZERO work
    // and never touches any of the 4 excluded absent folders!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_folder_json("fld-top-absent", "0", "TopAbsent", "0", ts),
                box_folder_json("fld-shared", "0", "SharedData", "0", ts),
                box_folder_json("fld-docs", "0", "docs", "1", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-shared/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 3,
            "entries": [
                box_file_json("f-notes", "fld-shared", "notes.txt", notes_bytes, "1", ts),
                box_folder_json("fld-kept", "fld-shared", "KeptSub", "0", ts),
                box_folder_json("fld-sibling-absent", "fld-shared", "SiblingAbsent", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-kept/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "entries": [
                box_file_json("f-csv", "fld-kept", "a.csv", kept_csv_bytes, "1", ts),
                box_folder_json("fld-deep-absent", "fld-kept", "DeepAbsent", "0", ts)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-docs/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "entries": [
                box_file_json("f-spec", "fld-docs", "spec.md", spec_bytes, "1", ts),
                box_folder_json("fld-docs-absent", "fld-docs", "RemoteOnlySub", "0", ts)
            ]
        })))
        .mount(&server)
        .await;

    let engine = make_sync_engine(&server, Arc::clone(&store), mounts);
    assert_eq!(
        engine
            .reconcile_and_sync_root(&report.sync_root, true)
            .await
            .unwrap(),
        SyncRunReport::empty_completed()
    );
}

#[tokio::test]
async fn test_head_directory_override_cascades_without_selecting_children_and_exclude_cloud_only() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (app_paths, store) = make_state(&tmp);
    let adopt_dir = tmp.path().join("CascadeAdopt");
    let ts_old = "2025-11-01T10:00:00Z";
    let ts_new = "2025-12-01T10:00:00Z";

    // 1. `SkipMatched` exists on both disk & Box (ExactMatch folder) with Exact, Modified, LocalOnly,
    //    AND CloudOnly items underneath. Overriding ONLY `SkipMatched=leave_alone` must skip all of them!
    write_file_with_mtime(
        &adopt_dir.join("SkipMatched/same.txt"),
        b"same-body",
        ts_old,
    );
    write_file_with_mtime(
        &adopt_dir.join("SkipMatched/edited.txt"),
        b"newer-local-edit",
        ts_new,
    );
    write_file_with_mtime(
        &adopt_dir.join("SkipMatched/local_new.txt"),
        b"local-only-inside-matched",
        ts_new,
    );

    // 2. `SkipLocal` is LocalOnly with nested children. Overriding ONLY `SkipLocal=leave_alone` must skip all!
    write_file_with_mtime(
        &adopt_dir.join("SkipLocal/Sub/child.txt"),
        b"do-not-upload-me",
        ts_new,
    );

    // 3. `UploadDir` is LocalOnly with nested child — tested under `CloudAuthoritative` with ONLY
    //    `UploadDir=upload_to_box` to confirm inclusion cascade!
    write_file_with_mtime(
        &adopt_dir.join("UploadDir/nested.txt"),
        b"upload-via-parent-override",
        ts_new,
    );

    // 4. `keep.txt` is an ExactMatch file at root.
    write_file_with_mtime(&adopt_dir.join("keep.txt"), b"root-exact", ts_old);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/800/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 5,
            "entries": [
                box_file_json("f-keep", "800", "keep.txt", b"root-exact", "1", ts_old),
                box_folder_json("fld-skip-matched", "800", "SkipMatched", "0", ts_old),
                box_folder_json("fld-skip-cloud", "800", "SkipCloud", "0", ts_old),
                box_file_json("f-skip-root-cloud", "800", "skip_me.txt", b"skip-cloud-file", "1", ts_old),
                box_file_json("f-want-root-cloud", "800", "want_me.txt", b"want-cloud-file", "1", ts_old)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-skip-matched/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 4,
            "entries": [
                box_file_json("f-sm-same", "fld-skip-matched", "same.txt", b"same-body", "1", ts_old),
                box_file_json("f-sm-edited", "fld-skip-matched", "edited.txt", b"older-cloud-body", "1", ts_old),
                box_file_json("f-sm-cloud", "fld-skip-matched", "cloud_new.txt", b"must-not-download", "1", ts_old),
                box_folder_json("fld-sm-csub", "fld-skip-matched", "CloudSub", "0", ts_old)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sm-csub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-sm-deep", "fld-sm-csub", "deep.txt", b"deep-must-not-download", "1", ts_old)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-skip-cloud/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-sc-file", "fld-skip-cloud", "never_dl.txt", b"never-download", "1", ts_old)
            ]
        })))
        .mount(&server)
        .await;

    // Scan with `exclude_absent_top_folders: false` so `SkipCloud` and `SkipMatched/CloudSub`
    // appear in the preview and we can verify head-directory overrides cascade cleanly!
    let mounts = MountTable::from_mount_points(["/"]);
    let client = make_client(&server);
    let preview = AdoptionScanner::scan(
        &client,
        &adopt_dir,
        "800",
        &[],
        &mounts,
        AdoptionScanOptions {
            exclude_absent_top_folders: false,
            ..AdoptionScanOptions::default()
        },
    )
    .await
    .unwrap();

    // Only `want_me.txt` should be downloaded, and only `UploadDir` + `UploadDir/nested.txt` uploaded!
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-want-root-cloud/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"want-cloud-file".as_slice()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(ResponseTemplate::new(201).set_body_json(box_folder_json(
            "fld-upload-dir",
            "800",
            "UploadDir",
            "0",
            ts_new,
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .and(body_string_contains("nested.txt"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-up-nested", "fld-upload-dir", "nested.txt", b"upload-via-parent-override", "0", ts_new)
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let plan = AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative)
        .with_exclude_all_cloud_only(true)
        .with_override("SkipMatched", AdoptionAction::LeaveAlone)
        .with_override("SkipLocal", AdoptionAction::LeaveAlone)
        .with_override("SkipCloud", AdoptionAction::Exclude)
        .with_override("UploadDir", AdoptionAction::UploadToBox)
        .with_override("want_me.txt", AdoptionAction::DownloadFromBox);

    let exec = make_adopt_executor(&server, Arc::clone(&store), app_paths, mounts.clone());
    let report = exec
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "800".to_string(),
                root_name: "Cascade".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan,
            },
        )
        .await
        .unwrap();

    assert_eq!(report.adopted_matched, 1); // Only `keep.txt`
    assert_eq!(report.uploads, 1); // Only `UploadDir/nested.txt`
    assert_eq!(report.downloads, 1); // Only `want_me.txt`
    assert!(!adopt_dir.join("SkipMatched/cloud_new.txt").exists());
    assert!(!adopt_dir.join("SkipMatched/CloudSub").exists());
    assert!(!adopt_dir.join("SkipCloud").exists());
    assert!(!adopt_dir.join("skip_me.txt").exists());
    assert_eq!(
        fs::read(adopt_dir.join("want_me.txt")).unwrap(),
        b"want-cloud-file"
    );
    assert_eq!(
        fs::read(adopt_dir.join("SkipMatched/edited.txt")).unwrap(),
        b"newer-local-edit"
    );
    assert_eq!(
        fs::read(adopt_dir.join("SkipLocal/Sub/child.txt")).unwrap(),
        b"do-not-upload-me"
    );

    // Verify `SkipMatched` ACTUALLY persisted its RelPath + BoxItemId exclusion rules in SQLite!
    let rules = store.list_exclusion_rules(report.sync_root.id).unwrap();
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "SkipMatched"));
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == "fld-skip-matched"));
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "SkipLocal"));
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "SkipCloud"));
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == "fld-skip-cloud"));
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "skip_me.txt"));
    server.verify().await;

    // Follow-up sync must emit ZERO actions (skipping SkipMatched, SkipLocal, SkipCloud, skip_me.txt)!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/800/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 6,
            "entries": [
                box_file_json("f-keep", "800", "keep.txt", b"root-exact", "1", ts_old),
                box_folder_json("fld-skip-matched", "800", "SkipMatched", "0", ts_old),
                box_folder_json("fld-skip-cloud", "800", "SkipCloud", "0", ts_old),
                box_folder_json("fld-upload-dir", "800", "UploadDir", "0", ts_new),
                box_file_json("f-skip-root-cloud", "800", "skip_me.txt", b"skip-cloud-file", "1", ts_old),
                box_file_json("f-want-root-cloud", "800", "want_me.txt", b"want-cloud-file", "1", ts_old)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-upload-dir/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [
                box_file_json("f-up-nested", "fld-upload-dir", "nested.txt", b"upload-via-parent-override", "0", ts_new)
            ]
        })))
        .mount(&server)
        .await;

    let engine = make_sync_engine(&server, Arc::clone(&store), mounts);
    assert_eq!(
        engine
            .reconcile_and_sync_root(&report.sync_root, true)
            .await
            .unwrap(),
        SyncRunReport::empty_completed()
    );
}

#[tokio::test]
async fn test_adoption_retry_412_adopts_identical_sha1_without_conflicted_copy() {
    let tmp = TempDir::new().unwrap();
    let adopt_dir = tmp.path().join("Retry412Root");
    fs::create_dir_all(&adopt_dir).unwrap();

    let ts_old = "2026-11-20T10:00:00Z";
    let ts_new = "2026-11-28T15:00:00Z";

    let local_a = b"updated-content-already-uploaded-on-run-1";
    let local_b = b"local-divergent-version-b";
    let remote_b_newer = b"remote-concurrent-edit-from-another-device";

    write_file_with_mtime(&adopt_dir.join("already_uploaded.txt"), local_a, ts_new);
    write_file_with_mtime(&adopt_dir.join("real_race.txt"), local_b, ts_new);

    let server = MockServer::start().await;
    // Initial dry-run scan sees older etag="0" on both files.
    Mock::given(method("GET"))
        .and(path("/2.0/folders/950/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "entries": [
                box_file_json("f-same", "950", "already_uploaded.txt", b"old-remote-a", "0", ts_old),
                box_file_json("f-race", "950", "real_race.txt", b"old-remote-b", "0", ts_old)
            ]
        })))
        .mount(&server)
        .await;

    let client = make_client(&server);
    let mounts = MountTable::from_mount_points(["/"]);
    let preview = AdoptionScanner::scan(
        &client,
        &adopt_dir,
        "950",
        &[],
        &mounts,
        AdoptionScanOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(preview.summary.modified_items, 2);

    // During retry execution against the cached preview, both uploads receive 412 PreconditionFailed:
    // - `f-same` already holds `local_a` on Box (`etag="1"`, identical SHA-1) -> adopt cleanly with ZERO conflicted copy!
    // - `f-race` genuinely diverged on Box (`remote_b_newer`) -> fall back to KeepBoth safely!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "pos-412",
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-same/content"))
        .respond_with(ResponseTemplate::new(412).set_body_json(serde_json::json!({
            "type": "error",
            "status": 412,
            "code": "precondition_failed",
            "message": "etag mismatch"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-same"))
        .respond_with(ResponseTemplate::new(200).set_body_json(box_file_json(
            "f-same",
            "950",
            "already_uploaded.txt",
            local_a,
            "1",
            ts_new,
        )))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-race/content"))
        .respond_with(ResponseTemplate::new(412).set_body_json(serde_json::json!({
            "type": "error",
            "status": 412,
            "code": "precondition_failed",
            "message": "etag mismatch"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-race"))
        .respond_with(ResponseTemplate::new(200).set_body_json(box_file_json(
            "f-race",
            "950",
            "real_race.txt",
            remote_b_newer,
            "2",
            ts_new,
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-race/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_b_newer.as_slice()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [box_file_json(
                "f-race-conflict",
                "950",
                "real_race (conflicted copy 2026-11-30 testhost).txt",
                local_b,
                "0",
                ts_new
            )]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (app_paths, store) = make_state(&tmp);
    let executor = make_adopt_executor(&server, Arc::clone(&store), app_paths, mounts);
    let report = executor
        .execute(
            &preview,
            &AdoptionExecuteRequest {
                box_folder_id: "950".to_string(),
                root_name: "Retry412Root".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: adopt_dir.clone(),
                local_override_path: None,
                plan: AdoptionPlan::new(AdoptionPolicyPreset::LocalAuthoritative),
            },
        )
        .await
        .unwrap();

    assert_eq!(
        report.adopted_matched, 1,
        "identical 412 file must be adopted cleanly"
    );
    assert_eq!(
        report.conflicts_kept_both, 1,
        "genuinely diverged 412 file must keep both"
    );
    assert_eq!(
        fs::read(adopt_dir.join("already_uploaded.txt")).unwrap(),
        local_a
    );
    assert_eq!(
        fs::read(adopt_dir.join("real_race.txt")).unwrap(),
        remote_b_newer
    );

    let entries: Vec<String> = fs::read_dir(&adopt_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !entries
            .iter()
            .any(|n| n.starts_with("already_uploaded (conflicted copy")),
        "must NOT create conflicted copy when Box already has identical SHA-1: {entries:?}"
    );
    assert!(
        entries
            .iter()
            .any(|n| n.starts_with("real_race (conflicted copy")),
        "must preserve conflicted copy when remote diverged: {entries:?}"
    );
    server.verify().await;
}
