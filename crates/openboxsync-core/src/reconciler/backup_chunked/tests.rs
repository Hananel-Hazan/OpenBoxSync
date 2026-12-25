use super::checkpoint::{
    backup_checkpoint_meta_key, maybe_shrink_remaining_dir_files, should_emit_upload_heartbeat,
    take_remaining_windowed_dir_files, BackupScanCheckpoint, MAX_BACKUP_FLAT_DIR_WINDOW_ENTRIES,
};
use super::context::BackupPassContext;
use super::pipeline::{BackupHeavyTransferPipeline, PendingCheckpointSlice};
use crate::reconciler::executor::{TransferOutcomeKind, UPLOAD_HEARTBEAT_LOG_ITEMS};
use crate::reconciler::*;

fn fake_local_file(name: &str) -> LocalSnapshotEntry {
    LocalSnapshotEntry {
        rel_path: format!("huge_dir/{name}"),
        name: name.to_string(),
        item_type: ItemType::File,
        size: 1024,
        mtime_ns: 1_700_000_000_000_000_000,
        dev: None,
        ino: None,
        sha1: None,
        remote_name: None,
    }
}

#[test]
fn test_should_emit_upload_heartbeat_thresholds() {
    assert!(!should_emit_upload_heartbeat(0, Duration::from_secs(600)));
    assert!(!should_emit_upload_heartbeat(1, Duration::from_secs(299)));
    assert!(should_emit_upload_heartbeat(1, Duration::from_secs(300)));
    assert!(should_emit_upload_heartbeat(
        UPLOAD_HEARTBEAT_LOG_ITEMS,
        Duration::from_secs(1)
    ));
}

#[test]
fn test_windowed_dir_files_drain_frees_resume_prefix_and_shrinks_capacity() {
    // Build 10,000 unsorted entries and resume halfway at `file_04999.tif`.
    let entries: Vec<LocalSnapshotEntry> = (0..10_000)
        .rev()
        .map(|i| fake_local_file(&format!("file_{i:05}.tif")))
        .collect();
    let (remaining, skipped) = take_remaining_windowed_dir_files(entries, Some("file_04999.tif"));
    assert_eq!(skipped, 5_000);
    assert_eq!(remaining.len(), 5_000);
    assert_eq!(remaining.front().unwrap().name, "file_05000.tif");
    assert_eq!(remaining.back().unwrap().name, "file_09999.tif");

    // Fresh start (`prev_name_bound = None`) keeps all 10,000 sorted entries and shrinks
    // backing capacity steadily as 1,024-file windows drain.
    let fresh_entries: Vec<LocalSnapshotEntry> = (0..10_000)
        .map(|i| fake_local_file(&format!("img_{i:05}.tif")))
        .collect();
    let (mut queue, fresh_skipped) = take_remaining_windowed_dir_files(fresh_entries, None);
    assert_eq!(fresh_skipped, 0);
    let initial_cap = queue.capacity();
    assert!(initial_cap >= 10_000);

    let mut drained_total = 0usize;
    let mut saw_shrink = false;
    while !queue.is_empty() {
        let take = MAX_BACKUP_FLAT_DIR_WINDOW_ENTRIES.min(queue.len());
        let slice: Vec<_> = queue.drain(..take).collect();
        assert_eq!(slice.len(), take);
        drained_total += slice.len();
        maybe_shrink_remaining_dir_files(&mut queue);
        if queue.capacity() < initial_cap {
            saw_shrink = true;
        }
    }
    assert_eq!(drained_total, 10_000);
    assert!(
        saw_shrink,
        "backing queue capacity must shrink as large flat-dir windows finish"
    );
}

#[test]
fn test_streaming_delete_budget_merges_prior_and_tripping_folders_with_bounded_cap() {
    let mut budget = StreamingDeleteBudget::new(80);
    assert!(!budget.is_unlimited());
    assert_eq!(budget.consumed(), 0);

    // Slice 1: 40 individual file deletes across two subdirs of `alice/old_build`.
    let slice1: Vec<(String, u64)> = (0..40)
        .map(|i| (format!("alice/old_build/sub/f_{i:02}.dat"), 1_000))
        .collect();
    budget.record_deleted_files(&slice1);
    assert_eq!(budget.consumed(), 40);
    assert_eq!(budget.remaining, 40);

    // Slice 2: whole-folder delete of `bob/.claude/plugins/.trash/run1` (25 files, 25 KiB).
    budget.record_deleted_folder("bob/.claude/plugins/.trash/run1", 25, 25_000);
    assert_eq!(budget.consumed(), 65);
    assert_eq!(budget.remaining, 15);

    // Slice 3 trips with 30 more files in `bob/.claude` (10 KiB) + 5 files in `carol/tmp`.
    let slice3 = vec![
        CircuitBreakerFolderSummary {
            folder_path: "bob/.claude".to_string(),
            file_count: 30,
            total_bytes: 10_000,
        },
        CircuitBreakerFolderSummary {
            folder_path: "carol/tmp".to_string(),
            file_count: 5,
            total_bytes: 500,
        },
    ];
    let (merged_bytes, merged) = budget.merge_into_trip_summary(10_500, slice3);
    assert_eq!(merged_bytes, 40_000 + 25_000 + 10_500);
    assert_eq!(merged.len(), 3);
    // `bob/.claude` combines prior 25 + tripping 30 = 55 files (ranked #1).
    assert_eq!(merged[0].folder_path, "bob/.claude");
    assert_eq!(merged[0].file_count, 55);
    assert_eq!(merged[0].total_bytes, 35_000);
    assert_eq!(merged[1].folder_path, "alice/old_build");
    assert_eq!(merged[1].file_count, 40);
    assert_eq!(merged[1].total_bytes, 40_000);
    assert_eq!(merged[2].folder_path, "carol/tmp");
    assert_eq!(merged[2].file_count, 5);

    // Bounded-memory invariant: > MAX_STREAMING_BUDGET_PRIOR_FOLDERS rolls overflow into
    // `<other folders>` instead of growing unboundedly.
    let mut bounded = StreamingDeleteBudget::new(10_000);
    for i in 0..(MAX_STREAMING_BUDGET_PRIOR_FOLDERS + 20) {
        bounded.record_deleted_folder(&format!("user_{i:03}/dir"), 1, 10);
    }
    let (tot_bytes, summaries) = bounded.merge_into_trip_summary(0, Vec::new());
    assert_eq!(
        tot_bytes,
        (MAX_STREAMING_BUDGET_PRIOR_FOLDERS + 20) as u64 * 10
    );
    assert_eq!(
        summaries[0].folder_path,
        STREAMING_BUDGET_OTHER_FOLDERS_LABEL
    );
    assert_eq!(summaries[0].file_count, 20);

    // Unlimited budget stays unlimited and performs zero prior-folder tracking.
    let mut unlim = StreamingDeleteBudget::new(usize::MAX);
    assert!(unlim.is_unlimited());
    unlim.record_deleted_folder("alice/huge", 50_000, 999_999);
    assert_eq!(unlim.consumed(), 0);
    let (u_bytes, u_summaries) = unlim.merge_into_trip_summary(0, Vec::new());
    assert_eq!(u_bytes, 0);
    assert!(u_summaries.is_empty());
}

#[tokio::test]
async fn test_backup_heavy_pipeline_db_flush_failure_never_advances_or_saves_checkpoint() {
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::db::NewSyncRoot;
    use crate::queue::QueueConfig;
    use async_trait::async_trait;
    use tempfile::TempDir;

    struct NoopAuth;
    #[async_trait]
    impl AuthProvider for NoopAuth {
        fn provider_name(&self) -> &'static str {
            "Noop"
        }
        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.sqlite");
    let root_dir = tmp.path().join("backup_src");
    fs::create_dir_all(&root_dir).unwrap();
    let store = Arc::new(StateStore::open(&db_path).unwrap());
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Backup".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-ckpt-flush".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let client = BoxApiClient::new(Arc::new(NoopAuth), BoxApiConfig::default()).unwrap();
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    );

    let initial_ckpt = BackupScanCheckpoint {
        completed_units: vec!["alpha".to_string()],
        started_at: "2026-12-01T00:00:00Z".to_string(),
        ..Default::default()
    };
    let ckpt_key = backup_checkpoint_meta_key(root.id);
    engine
        .save_backup_checkpoint(Some(&ckpt_key), &initial_ckpt)
        .unwrap();

    // Inject a SQLite trigger that fails INSERT into `tracked_items` while keeping `meta`
    // fully writable — proving `save_backup_checkpoint` is genuinely skipped on DB flush error.
    {
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_tracked_insert BEFORE INSERT ON tracked_items \
                 BEGIN SELECT RAISE(ABORT, 'injected tracked_items flush error'); END;",
            )
            .unwrap();
    }

    let base_ignore = IgnoreFilter::default();
    let pass = BackupPassContext {
        root: &root,
        root_dir: &root_dir,
        trust_inodes: true,
        base_ignore: &base_ignore,
        missing_disks: &[],
        mapped_rel_names: None,
        yield_probe: None,
        cancel: None,
        progress: None,
    };
    let mut pipeline = BackupHeavyTransferPipeline::new(&engine, pass, initial_ckpt.clone());
    let advanced_ckpt = BackupScanCheckpoint {
        completed_units: vec!["alpha".to_string(), "beta".to_string()],
        started_at: "2026-12-01T00:00:00Z".to_string(),
        ..Default::default()
    };
    pipeline
        .inline_state_mut()
        .pending_slices
        .push_back(PendingCheckpointSlice {
            slice_id: 1,
            cursor_after: advanced_ckpt,
            remaining_heavy: 1,
            fast_uploads: 0,
        });
    let tracked = TrackedItem {
        box_id: "file-unflushed-1".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::File,
        rel_path: "beta/big.bin".to_string(),
        name: "big.bin".to_string(),
        size: 1024,
        sha1: Some("a".repeat(40)),
        etag: Some("0".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(123),
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some("2026-12-01T00:00:01Z".to_string()),
        updated_at: "2026-12-01T00:00:01Z".to_string(),
        remote_name: None,
    };
    let activity = NewActivityEntry {
        level: ActivityLevel::Info,
        category: "file_uploaded".to_string(),
        sync_root_id: Some(root.id),
        box_id: Some("file-unflushed-1".to_string()),
        rel_path: Some("beta/big.bin".to_string()),
        message: "Uploaded beta/big.bin".to_string(),
        details_json: None,
    };
    pipeline.handle_joined_result_for_test(
        &engine,
        1,
        Ok(TransferOutcomeKind::UploadedBatched {
            tracked: Box::new(tracked),
            activity: Box::new(activity),
            clear_rejected_rel: None,
            namemap_dirty_parent: None,
        }),
        None,
    );

    let drain_err = pipeline
        .drain_all(&engine, Some(&ckpt_key), None, None)
        .await
        .expect_err("DB flush failure must return Err from drain_all");
    assert!(matches!(drain_err, ReconcileError::Db(_)));
    assert!(
        !pipeline.inline_state_mut().pending_upload_items.is_empty(),
        "pending_upload_items must NOT be cleared after a failed SQLite flush"
    );
    assert_eq!(
        pipeline.durable_ckpt().completed_units,
        vec!["alpha".to_string()],
        "durable_ckpt must NOT advance past a slice whose tracked_items failed to flush"
    );
    let persisted_raw = store.get_meta(&ckpt_key).unwrap().unwrap();
    let persisted: BackupScanCheckpoint = serde_json::from_str(&persisted_raw).unwrap();
    assert_eq!(
        persisted.completed_units,
        vec!["alpha".to_string()],
        "meta checkpoint must NOT be overwritten past a failed tracked_items flush"
    );
}

#[tokio::test]
async fn test_heavy_pipeline_worker_panic_records_fatal_error_without_hanging() {
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::db::NewSyncRoot;
    use crate::queue::QueueConfig;
    use async_trait::async_trait;
    use tempfile::TempDir;

    struct NoopAuth;
    #[async_trait]
    impl AuthProvider for NoopAuth {
        fn provider_name(&self) -> &'static str {
            "Noop"
        }
        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("backup_src");
    fs::create_dir_all(&root_dir).unwrap();
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Backup".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-heavy-panic".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let client = BoxApiClient::new(Arc::new(NoopAuth), BoxApiConfig::default()).unwrap();
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    );

    let initial_ckpt = BackupScanCheckpoint {
        completed_units: vec!["alpha".to_string()],
        started_at: "2026-12-01T00:00:00Z".to_string(),
        ..Default::default()
    };
    let base_ignore = IgnoreFilter::default();
    let pass = BackupPassContext {
        root: &root,
        root_dir: &root_dir,
        trust_inodes: true,
        base_ignore: &base_ignore,
        missing_disks: &[],
        mapped_rel_names: None,
        yield_probe: None,
        cancel: None,
        progress: None,
    };
    let mut pipeline = BackupHeavyTransferPipeline::new(&engine, pass, initial_ckpt.clone());
    pipeline
        .inline_state_mut()
        .pending_slices
        .push_back(PendingCheckpointSlice {
            slice_id: 1,
            cursor_after: BackupScanCheckpoint {
                completed_units: vec!["alpha".to_string(), "beta".to_string()],
                started_at: "2026-12-01T00:00:00Z".to_string(),
                ..Default::default()
            },
            remaining_heavy: 1,
            fast_uploads: 0,
        });
    pipeline.inline_state_mut().in_flight.spawn(async move {
        panic!("simulated heavy upload worker panic");
    });

    let err = tokio::time::timeout(
        Duration::from_secs(5),
        pipeline.drain_all(&engine, None, None, None),
    )
    .await
    .expect("panicking heavy worker must not hang drain_all")
    .expect_err("panicking heavy worker must return Err");
    assert!(matches!(err, ReconcileError::Io(_)));
    assert_eq!(
        pipeline.durable_ckpt().completed_units,
        vec!["alpha".to_string()],
        "durable_ckpt must NOT advance past a panicked heavy slice"
    );
}

#[tokio::test]
async fn test_backup_heavy_pipeline_pumps_continuously_and_advances_checkpoint_in_background() {
    use super::checkpoint::MAX_QUEUED_HEAVY_TRANSFERS;
    use super::context::PipelineEnqueueSlice;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::db::NewSyncRoot;
    use crate::queue::QueueConfig;
    use crate::reconciler::executor::DeferredHeavyUploadTask;
    use async_trait::async_trait;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct NoopAuth;
    #[async_trait]
    impl AuthProvider for NoopAuth {
        fn provider_name(&self) -> &'static str {
            "Noop"
        }
        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    struct CountingUploadResponder {
        next_id: Arc<AtomicUsize>,
    }

    impl Respond for CountingUploadResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
            let body = serde_json::json!({
                "entries": [{
                    "id": format!("heavy-file-{n}"),
                    "type": "file",
                    "name": format!("big_{n:02}.bin"),
                    "size": 1024,
                    "sha1": "a".repeat(40),
                    "etag": "0",
                    "modified_at": "2026-12-24T00:00:00Z",
                    "parent": { "id": "0" }
                }]
            });
            ResponseTemplate::new(201).set_body_json(body)
        }
    }

    assert_eq!(
        MAX_QUEUED_HEAVY_TRANSFERS, 32,
        "heavy backlog queue must remain tightly bounded at 32 items"
    );

    let server = MockServer::start().await;
    let uploaded_counter = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(CountingUploadResponder {
            next_id: Arc::clone(&uploaded_counter),
        })
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.sqlite");
    let root_dir = tmp.path().join("backup_src");
    let unit_dir = root_dir.join("unitA");
    fs::create_dir_all(&unit_dir).unwrap();

    // Create 6 heavy tasks while `heavy_lane_workers = 1` (`max_heavy_spawned = 2`), so 4 tasks
    // start in `queued_heavy` and MUST be pumped continuously by the background driver without
    // any further calls to `enqueue_slice` or `drain_all`.
    let mut tasks = Vec::new();
    let folder_map = Arc::new(HashMap::from([("unitA".to_string(), "0".to_string())]));
    let rejected_file_rels = Arc::new(HashSet::new());
    for i in 1..=6usize {
        let name = format!("big_{i:02}.bin");
        let rel_path = format!("unitA/{name}");
        let full = unit_dir.join(&name);
        fs::write(&full, vec![b'x'; 1024]).unwrap();
        tasks.push(DeferredHeavyUploadTask {
            action: SyncAction::UploadNewFile {
                local: Box::new(LocalSnapshotEntry {
                    rel_path,
                    name,
                    item_type: ItemType::File,
                    size: 1024,
                    mtime_ns: 1_700_000_000_000_000_000,
                    dev: None,
                    ino: None,
                    sha1: None,
                    remote_name: None,
                }),
            },
            folder_map: Arc::clone(&folder_map),
            rejected_file_rels: Arc::clone(&rejected_file_rels),
        });
    }

    let store = Arc::new(StateStore::open(&db_path).unwrap());
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Backup".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-bg-pump".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let client = BoxApiClient::new(
        Arc::new(NoopAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let qcfg = QueueConfig {
        heavy_lane_workers: 1,
        ..QueueConfig::default()
    };
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        TwoLaneExecutor::new(qcfg),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    );

    let initial_ckpt = BackupScanCheckpoint {
        active_unit: Some("unitA".to_string()),
        active_unit_uploads: 100,
        started_at: "2026-12-24T00:00:00Z".to_string(),
        ..Default::default()
    };
    let ckpt_key = backup_checkpoint_meta_key(root.id);
    engine
        .save_backup_checkpoint(Some(&ckpt_key), &initial_ckpt)
        .unwrap();

    let base_ignore = IgnoreFilter::default();
    let pass = BackupPassContext {
        root: &root,
        root_dir: &root_dir,
        trust_inodes: true,
        base_ignore: &base_ignore,
        missing_disks: &[],
        mapped_rel_names: None,
        yield_probe: None,
        cancel: None,
        progress: None,
    };
    let mut pipeline = BackupHeavyTransferPipeline::new(&engine, pass, initial_ckpt);
    assert!(
        !pipeline.is_background_active(),
        "pipeline should stay in zero-overhead inline mode before any heavy slice is queued"
    );

    let slice1_cursor = BackupScanCheckpoint {
        active_unit: Some("unitA".to_string()),
        active_unit_dir_cursor: Some("unitA/sub1".to_string()),
        active_unit_uploads: 105, // 100 initial + 5 fast uploads
        started_at: "2026-12-24T00:00:00Z".to_string(),
        ..Default::default()
    };
    pipeline
        .enqueue_slice(
            &engine,
            Some(&ckpt_key),
            PipelineEnqueueSlice {
                tasks,
                cursor_after: Some(slice1_cursor),
                fast_actions_in_slice: 5,
                fast_uploads_in_slice: 5,
                force_save: false,
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert!(
        pipeline.is_background_active(),
        "enqueuing heavy work must spawn the continuous background driver"
    );

    // Do NOT call `enqueue_slice` or `drain_all` (simulating a multi-minute small-file fast-lane
    // window on the caller task). The background driver must pump all 6 heavy uploads to
    // completion AND flush `tracked_items` to SQLite autonomously.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let count = store.count_tracked_items_for_root(root.id).unwrap();
        if count == 6 && uploaded_counter.load(Ordering::SeqCst) == 6 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "background heavy pipeline failed to pump all 6 tasks and flush SQLite autonomously (uploaded={}, tracked={})",
            uploaded_counter.load(Ordering::SeqCst),
            count
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Drain should cleanly return the pipeline back to inline mode with exact monotonic uploads:
    // 100 initial + 5 fast + 6 heavy = 111.
    pipeline
        .drain_all(&engine, Some(&ckpt_key), None, None)
        .await
        .unwrap();
    assert!(
        !pipeline.is_background_active(),
        "drain_all must cleanly reclaim the background driver back to inline mode"
    );
    assert_eq!(
        pipeline.durable_ckpt().active_unit_dir_cursor.as_deref(),
        Some("unitA/sub1")
    );
    assert_eq!(pipeline.durable_ckpt().active_unit_uploads, 111);

    let persisted_raw = store.get_meta(&ckpt_key).unwrap().unwrap();
    let persisted: BackupScanCheckpoint = serde_json::from_str(&persisted_raw).unwrap();
    assert_eq!(persisted.active_unit_uploads, 111);
    assert_eq!(
        persisted.active_unit_dir_cursor.as_deref(),
        Some("unitA/sub1")
    );

    let mut totals = SyncRunTotals::default();
    let mut saw_rej = false;
    pipeline.take_totals_into(&mut totals, &mut saw_rej);
    assert_eq!(totals.uploads, 6);
    assert!(!saw_rej);
}

#[tokio::test]
async fn test_backup_heavy_pipeline_background_drop_cancels_cleanly() {
    use super::context::PipelineEnqueueSlice;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::db::NewSyncRoot;
    use crate::queue::QueueConfig;
    use crate::reconciler::executor::DeferredHeavyUploadTask;
    use async_trait::async_trait;
    use std::collections::{HashMap, HashSet};
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct NoopAuth;
    #[async_trait]
    impl AuthProvider for NoopAuth {
        fn provider_name(&self) -> &'static str {
            "Noop"
        }
        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }
        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_delay(Duration::from_secs(30)))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("backup_src");
    fs::create_dir_all(&root_dir).unwrap();
    let full = root_dir.join("slow.bin");
    fs::write(&full, vec![b'z'; 512]).unwrap();

    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Backup".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-bg-drop".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let client = BoxApiClient::new(
        Arc::new(NoopAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    );

    let base_ignore = IgnoreFilter::default();
    let pass = BackupPassContext {
        root: &root,
        root_dir: &root_dir,
        trust_inodes: true,
        base_ignore: &base_ignore,
        missing_disks: &[],
        mapped_rel_names: None,
        yield_probe: None,
        cancel: None,
        progress: None,
    };
    let mut pipeline =
        BackupHeavyTransferPipeline::new(&engine, pass, BackupScanCheckpoint::default());
    let task = DeferredHeavyUploadTask {
        action: SyncAction::UploadNewFile {
            local: Box::new(LocalSnapshotEntry {
                rel_path: "slow.bin".to_string(),
                name: "slow.bin".to_string(),
                item_type: ItemType::File,
                size: 512,
                mtime_ns: 1_700_000_000_000_000_000,
                dev: None,
                ino: None,
                sha1: None,
                remote_name: None,
            }),
        },
        folder_map: Arc::new(HashMap::new()),
        rejected_file_rels: Arc::new(HashSet::new()),
    };
    pipeline
        .enqueue_slice(
            &engine,
            None,
            PipelineEnqueueSlice {
                tasks: vec![task],
                cursor_after: None,
                fast_actions_in_slice: 0,
                fast_uploads_in_slice: 0,
                force_save: false,
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert!(pipeline.is_background_active());
    // Dropping the pipeline mid-flight must cancel and abort cleanly without blocking.
    drop(pipeline);
    tokio::time::sleep(Duration::from_millis(20)).await;
}
