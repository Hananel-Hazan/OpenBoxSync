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
    )
    .with_backup_streaming_window_size(2);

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
        !pipeline.inline_state_mut().agg.pending_items.is_empty(),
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
    )
    .with_backup_streaming_window_size(2);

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
    )
    .with_backup_streaming_window_size(2);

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

#[tokio::test]
async fn test_missing_backup_folder_protects_global_preset_glob_boxignore_tracked_files_and_folders_and_remote_only_items(
) {
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::ignore::IgnorePresetId;
    use crate::queue::QueueConfig;
    use async_trait::async_trait;
    use std::sync::Mutex;
    use tempfile::TempDir;
    use wiremock::matchers::any;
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

    struct MockBoxTree {
        folders: HashMap<String, (String, String)>,
        files: HashMap<String, (String, String)>,
        recursive_deletes: Vec<String>,
        file_deletes: Vec<String>,
    }

    impl MockBoxTree {
        fn has_children(&self, fid: &str) -> bool {
            self.files.values().any(|(p, _)| p == fid)
                || self.folders.values().any(|(p, _)| p == fid)
        }
        fn remove_subtree(&mut self, root_fid: &str) {
            let mut dirs = HashSet::new();
            let mut q = VecDeque::from([root_fid.to_string()]);
            while let Some(cur) = q.pop_front() {
                if !dirs.insert(cur.clone()) {
                    continue;
                }
                for (cid, (pid, _)) in &self.folders {
                    if pid == &cur {
                        q.push_back(cid.clone());
                    }
                }
            }
            self.folders.retain(|id, _| !dirs.contains(id));
            self.files.retain(|_, (pid, _)| !dirs.contains(pid));
        }
    }

    struct MockBoxTreeResponder(Arc<Mutex<MockBoxTree>>);
    impl Respond for MockBoxTreeResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let method = req.method.as_str();
            let path = req.url.path();
            let mut st = self.0.lock().unwrap();
            if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
                let fid = path
                    .trim_start_matches("/2.0/folders/")
                    .trim_end_matches("/items");
                if fid != "0" && !st.folders.contains_key(fid) {
                    return ResponseTemplate::new(404);
                }
                let mut entries = Vec::new();
                for (id, (pid, name)) in &st.folders {
                    if pid == fid {
                        entries.push(serde_json::json!({
                            "id": id, "type": "folder", "name": name, "etag": "1",
                            "item_status": "active", "parent": { "id": pid }
                        }));
                    }
                }
                for (id, (pid, name)) in &st.files {
                    if pid == fid {
                        entries.push(serde_json::json!({
                            "id": id, "type": "file", "name": name, "size": 10, "etag": "1",
                            "item_status": "active", "parent": { "id": pid }
                        }));
                    }
                }
                return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "total_count": entries.len(),
                    "offset": 0,
                    "entries": entries
                }));
            }
            if method == "GET" && path.starts_with("/2.0/folders/") {
                let fid = path.trim_start_matches("/2.0/folders/");
                let Some((pid, name)) = st.folders.get(fid).cloned() else {
                    return ResponseTemplate::new(404);
                };
                return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": fid, "type": "folder", "name": name, "etag": "1",
                    "item_status": "active", "parent": { "id": pid }
                }));
            }
            if method == "DELETE" && path.starts_with("/2.0/folders/") {
                let fid = path.trim_start_matches("/2.0/folders/");
                let recursive = req
                    .url
                    .query_pairs()
                    .any(|(k, v)| k == "recursive" && v == "true");
                if !st.folders.contains_key(fid) {
                    return ResponseTemplate::new(404);
                }
                if !recursive && st.has_children(fid) {
                    return ResponseTemplate::new(400).set_body_json(serde_json::json!({
                        "type": "error", "status": 400, "code": "folder_not_empty",
                        "message": "Folder is not empty"
                    }));
                }
                if recursive {
                    st.recursive_deletes.push(fid.to_string());
                }
                st.remove_subtree(fid);
                return ResponseTemplate::new(204);
            }
            if method == "DELETE" && path.starts_with("/2.0/files/") {
                let fid = path.trim_start_matches("/2.0/files/");
                if st.files.remove(fid).is_some() {
                    st.file_deletes.push(fid.to_string());
                    return ResponseTemplate::new(204);
                }
                return ResponseTemplate::new(404);
            }
            ResponseTemplate::new(404)
        }
    }

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(MockBoxTree {
        folders: HashMap::from([
            (
                "fld-work".to_string(),
                ("0".to_string(), "work".to_string()),
            ),
            (
                "fld-leaf-ign".to_string(),
                (
                    "fld-work".to_string(),
                    "leaf_with_tracked_ignored".to_string(),
                ),
            ),
            (
                "fld-leaf-clean".to_string(),
                ("fld-work".to_string(), "clean_leaf".to_string()),
            ),
            (
                "fld-pycache".to_string(),
                ("fld-work".to_string(), "__pycache__".to_string()),
            ),
            (
                "fld-unprot".to_string(),
                ("0".to_string(), "unprotected_with_remote_only".to_string()),
            ),
        ]),
        files: HashMap::from([
            // Leaf with 5 tracked files where 2 are now ignored (`keep.secret` via .boxignore, `mod.pyc` via preset).
            (
                "f-l1".to_string(),
                ("fld-leaf-ign".to_string(), "n1.txt".to_string()),
            ),
            (
                "f-l2".to_string(),
                ("fld-leaf-ign".to_string(), "n2.txt".to_string()),
            ),
            (
                "f-l3".to_string(),
                ("fld-leaf-ign".to_string(), "n3.txt".to_string()),
            ),
            (
                "f-lsec".to_string(),
                ("fld-leaf-ign".to_string(), "keep.secret".to_string()),
            ),
            (
                "f-lpyc".to_string(),
                ("fld-leaf-ign".to_string(), "mod.pyc".to_string()),
            ),
            // Clean leaf with 5 normal tracked files.
            (
                "f-c1".to_string(),
                ("fld-leaf-clean".to_string(), "c1.txt".to_string()),
            ),
            (
                "f-c2".to_string(),
                ("fld-leaf-clean".to_string(), "c2.txt".to_string()),
            ),
            (
                "f-c3".to_string(),
                ("fld-leaf-clean".to_string(), "c3.txt".to_string()),
            ),
            (
                "f-c4".to_string(),
                ("fld-leaf-clean".to_string(), "c4.txt".to_string()),
            ),
            (
                "f-c5".to_string(),
                ("fld-leaf-clean".to_string(), "c5.txt".to_string()),
            ),
            // Preset-ignored folder child.
            (
                "f-pychild".to_string(),
                ("fld-pycache".to_string(), "a.cpython.pyc".to_string()),
            ),
            // Unprotected folder (Part 2) with 4 tracked files + 1 untracked remote `.boxnote`.
            (
                "f-u1".to_string(),
                ("fld-unprot".to_string(), "u1.txt".to_string()),
            ),
            (
                "f-u2".to_string(),
                ("fld-unprot".to_string(), "u2.txt".to_string()),
            ),
            (
                "f-u3".to_string(),
                ("fld-unprot".to_string(), "u3.txt".to_string()),
            ),
            (
                "f-u4".to_string(),
                ("fld-unprot".to_string(), "u4.txt".to_string()),
            ),
            (
                "f-unote".to_string(),
                ("fld-unprot".to_string(), "memo.boxnote".to_string()),
            ),
        ]),
        recursive_deletes: Vec::new(),
        file_deletes: Vec::new(),
    }));
    Mock::given(any())
        .respond_with(MockBoxTreeResponder(Arc::clone(&state)))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("BackupRoot");
    fs::create_dir_all(&root_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "BackupRoot",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();

    // Enable preset + root `.boxignore` WITHOUT untracking existing SQLite rows first!
    store
        .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, true)
        .unwrap();
    fs::write(root_dir.join(BOXIGNORE_FILENAME), "*.secret\n").unwrap();

    let now = format_utc(Utc::now());
    let seed = [
        ("fld-work", "0", ItemType::Folder, "work"),
        (
            "fld-leaf-ign",
            "fld-work",
            ItemType::Folder,
            "work/leaf_with_tracked_ignored",
        ),
        (
            "fld-leaf-clean",
            "fld-work",
            ItemType::Folder,
            "work/clean_leaf",
        ),
        (
            "fld-pycache",
            "fld-work",
            ItemType::Folder,
            "work/__pycache__",
        ),
        (
            "f-l1",
            "fld-leaf-ign",
            ItemType::File,
            "work/leaf_with_tracked_ignored/n1.txt",
        ),
        (
            "f-l2",
            "fld-leaf-ign",
            ItemType::File,
            "work/leaf_with_tracked_ignored/n2.txt",
        ),
        (
            "f-l3",
            "fld-leaf-ign",
            ItemType::File,
            "work/leaf_with_tracked_ignored/n3.txt",
        ),
        (
            "f-lsec",
            "fld-leaf-ign",
            ItemType::File,
            "work/leaf_with_tracked_ignored/keep.secret",
        ),
        (
            "f-lpyc",
            "fld-leaf-ign",
            ItemType::File,
            "work/leaf_with_tracked_ignored/mod.pyc",
        ),
        (
            "f-c1",
            "fld-leaf-clean",
            ItemType::File,
            "work/clean_leaf/c1.txt",
        ),
        (
            "f-c2",
            "fld-leaf-clean",
            ItemType::File,
            "work/clean_leaf/c2.txt",
        ),
        (
            "f-c3",
            "fld-leaf-clean",
            ItemType::File,
            "work/clean_leaf/c3.txt",
        ),
        (
            "f-c4",
            "fld-leaf-clean",
            ItemType::File,
            "work/clean_leaf/c4.txt",
        ),
        (
            "f-c5",
            "fld-leaf-clean",
            ItemType::File,
            "work/clean_leaf/c5.txt",
        ),
        (
            "f-pychild",
            "fld-pycache",
            ItemType::File,
            "work/__pycache__/a.cpython.pyc",
        ),
    ];
    for (id, pid, itype, rel) in seed {
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some(pid.to_string()),
                item_type: itype,
                rel_path: rel.to_string(),
                name: rel.rsplit('/').next().unwrap().to_string(),
                size: 10,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(100),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            })
            .unwrap();
    }

    let client = BoxApiClient::new(
        Arc::new(NoopAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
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
    )
    .with_backup_streaming_window_size(2);

    let base_ignore = store.load_root_ignore_filter(root.id, &root_dir).unwrap();
    let mut budget = StreamingDeleteBudget::new(usize::MAX);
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
    let rep1 = engine
        .reconcile_missing_backup_folder(pass, "work", &mut budget)
        .await
        .unwrap();
    assert!(matches!(rep1, SyncRunReport::Completed { .. }));
    {
        let st = state.lock().unwrap();
        assert!(
            st.recursive_deletes.contains(&"fld-leaf-clean".to_string()),
            "clean leaf with zero ignored items should still use verified leaf recursive delete"
        );
        assert!(
            !st.recursive_deletes.contains(&"fld-leaf-ign".to_string()),
            "leaf containing tracked ignored files must NEVER be recursively deleted"
        );
        assert!(!st.recursive_deletes.contains(&"fld-work".to_string()));
        assert!(!st.files.contains_key("f-l1"));
        assert!(!st.files.contains_key("f-l2"));
        assert!(!st.files.contains_key("f-l3"));
        assert!(
            st.files.contains_key("f-lsec"),
            ".boxignore file must survive on Box"
        );
        assert!(
            st.files.contains_key("f-lpyc"),
            "preset-ignored file must survive on Box"
        );
        assert!(
            st.files.contains_key("f-pychild"),
            "preset-ignored subfolder child must survive"
        );
        assert!(
            st.folders.contains_key("fld-pycache"),
            "preset-ignored folder must survive"
        );
        assert!(
            st.folders.contains_key("fld-leaf-ign"),
            "enclosing leaf must survive"
        );
        assert!(
            st.folders.contains_key("fld-work"),
            "enclosing root dir must survive"
        );
        assert!(!st.folders.contains_key("fld-leaf-clean"));
    }
    assert!(store
        .list_tracked_items_by_prefix(root.id, "work")
        .unwrap()
        .is_empty());

    // Part 2: Clear ALL presets and `.boxignore`. Even with zero user rules, Box content check
    // before `delete_unprotected_missing_backup_folder_recursive` must detect untracked
    // `memo.boxnote` on Box and fall back to per-item deletes so `memo.boxnote` and its folder survive!
    store
        .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, false)
        .unwrap();
    fs::remove_file(root_dir.join(BOXIGNORE_FILENAME)).unwrap();
    {
        let mut st = state.lock().unwrap();
        st.recursive_deletes.clear();
        st.file_deletes.clear();
    }
    for (id, pid, itype, rel) in [
        (
            "fld-unprot",
            "0",
            ItemType::Folder,
            "unprotected_with_remote_only",
        ),
        (
            "f-u1",
            "fld-unprot",
            ItemType::File,
            "unprotected_with_remote_only/u1.txt",
        ),
        (
            "f-u2",
            "fld-unprot",
            ItemType::File,
            "unprotected_with_remote_only/u2.txt",
        ),
        (
            "f-u3",
            "fld-unprot",
            ItemType::File,
            "unprotected_with_remote_only/u3.txt",
        ),
        (
            "f-u4",
            "fld-unprot",
            ItemType::File,
            "unprotected_with_remote_only/u4.txt",
        ),
    ] {
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some(pid.to_string()),
                item_type: itype,
                rel_path: rel.to_string(),
                name: rel.rsplit('/').next().unwrap().to_string(),
                size: 10,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(100),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            })
            .unwrap();
    }
    let clean_ignore = store.load_root_ignore_filter(root.id, &root_dir).unwrap();
    let pass2 = BackupPassContext {
        base_ignore: &clean_ignore,
        ..pass
    };
    let rep2 = engine
        .reconcile_missing_backup_folder(pass2, "unprotected_with_remote_only", &mut budget)
        .await
        .unwrap();
    assert!(matches!(rep2, SyncRunReport::Completed { .. }));
    {
        let st = state.lock().unwrap();
        assert!(
            st.recursive_deletes.is_empty(),
            "Box content check must block recursive=true when untracked .boxnote sits on Box"
        );
        assert_eq!(st.file_deletes.len(), 4);
        assert!(
            st.files.contains_key("f-unote"),
            "untracked .boxnote must survive on Box"
        );
        assert!(
            st.folders.contains_key("fld-unprot"),
            "non-empty folder must survive on Box"
        );
    }
    assert!(store
        .list_tracked_items_by_prefix(root.id, "unprotected_with_remote_only")
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn test_missing_backup_folder_persists_dirty_namemaps_across_wave_error_and_cancel_recovery()
{
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::queue::QueueConfig;
    use crate::safe_namemap::{
        load_pending_namemap_parents, sha256_name_tag, BackupNameMapEntry, BackupNameMapManifest,
        NameMapReason, BACKUP_NAMEMAP_FILENAME,
    };
    use async_trait::async_trait;
    use std::sync::Mutex;
    use tempfile::TempDir;
    use wiremock::matchers::any;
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

    struct CrashNamemapMock {
        folders: HashMap<String, (String, String)>,
        files: HashMap<String, (String, String, Vec<u8>)>,
        fail_delete_ids: HashSet<String>,
        op_log: Vec<String>,
    }

    impl CrashNamemapMock {
        fn has_children(&self, fid: &str) -> bool {
            self.files.values().any(|(p, _, _)| p == fid)
                || self.folders.values().any(|(p, _)| p == fid)
        }
        fn remove_subtree(&mut self, root_fid: &str) {
            let mut dirs = HashSet::new();
            let mut q = VecDeque::from([root_fid.to_string()]);
            while let Some(cur) = q.pop_front() {
                if !dirs.insert(cur.clone()) {
                    continue;
                }
                for (cid, (pid, _)) in &self.folders {
                    if pid == &cur {
                        q.push_back(cid.clone());
                    }
                }
            }
            self.folders.retain(|id, _| !dirs.contains(id));
            self.files.retain(|_, (pid, _, _)| !dirs.contains(pid));
        }
    }

    struct CrashNamemapResponder(Arc<Mutex<CrashNamemapMock>>);
    impl Respond for CrashNamemapResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let method = req.method.as_str();
            let path = req.url.path();
            let mut st = self.0.lock().unwrap();
            if method == "GET" && path.starts_with("/2.0/folders/") && path.ends_with("/items") {
                let fid = path
                    .trim_start_matches("/2.0/folders/")
                    .trim_end_matches("/items");
                if fid != "0" && !st.folders.contains_key(fid) {
                    return ResponseTemplate::new(404);
                }
                let mut entries = Vec::new();
                for (id, (pid, name)) in &st.folders {
                    if pid == fid {
                        entries.push(serde_json::json!({
                            "id": id, "type": "folder", "name": name, "etag": "1",
                            "item_status": "active", "parent": { "id": pid }
                        }));
                    }
                }
                for (id, (pid, name, body)) in &st.files {
                    if pid == fid {
                        entries.push(serde_json::json!({
                            "id": id, "type": "file", "name": name, "size": body.len(), "etag": "1",
                            "item_status": "active", "parent": { "id": pid }
                        }));
                    }
                }
                return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "total_count": entries.len(),
                    "offset": 0,
                    "entries": entries
                }));
            }
            if method == "GET" && path.starts_with("/2.0/folders/") {
                let fid = path.trim_start_matches("/2.0/folders/");
                let Some((pid, name)) = st.folders.get(fid).cloned() else {
                    return ResponseTemplate::new(404);
                };
                return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": fid, "type": "folder", "name": name, "etag": "1",
                    "item_status": "active", "parent": { "id": pid }
                }));
            }
            if method == "GET" && path.starts_with("/2.0/files/") && path.ends_with("/content") {
                let fid = path
                    .trim_start_matches("/2.0/files/")
                    .trim_end_matches("/content");
                let Some((_, _, body)) = st.files.get(fid).cloned() else {
                    return ResponseTemplate::new(404);
                };
                return ResponseTemplate::new(200).set_body_bytes(body);
            }
            if method == "DELETE" && path.starts_with("/2.0/folders/") {
                let fid = path.trim_start_matches("/2.0/folders/");
                if st.fail_delete_ids.contains(fid) {
                    return ResponseTemplate::new(500).set_body_json(serde_json::json!({
                        "type": "error", "status": 500, "code": "internal_server_error",
                        "message": "Simulated transient Box failure"
                    }));
                }
                let recursive = req
                    .url
                    .query_pairs()
                    .any(|(k, v)| k == "recursive" && v == "true");
                if !st.folders.contains_key(fid) {
                    return ResponseTemplate::new(404);
                }
                if !recursive && st.has_children(fid) {
                    st.op_log.push(format!("400_NOT_EMPTY:{fid}"));
                    return ResponseTemplate::new(400).set_body_json(serde_json::json!({
                        "type": "error", "status": 400, "code": "folder_not_empty",
                        "message": "Folder is not empty"
                    }));
                }
                st.op_log
                    .push(format!("DELETE_FOLDER:{fid}:recursive={recursive}"));
                st.remove_subtree(fid);
                return ResponseTemplate::new(204);
            }
            if method == "DELETE" && path.starts_with("/2.0/files/") {
                let fid = path.trim_start_matches("/2.0/files/");
                if st.fail_delete_ids.contains(fid) {
                    return ResponseTemplate::new(500).set_body_json(serde_json::json!({
                        "type": "error", "status": 500, "code": "internal_server_error",
                        "message": "Simulated transient Box failure"
                    }));
                }
                if let Some((pid, name, _)) = st.files.remove(fid) {
                    st.op_log
                        .push(format!("DELETE_FILE:{fid}:parent={pid}:name={name}"));
                    return ResponseTemplate::new(204);
                }
                return ResponseTemplate::new(404);
            }
            ResponseTemplate::new(404)
        }
    }

    let make_sidecar_bytes = |box_name: &str, orig_name: &str, item_type: ItemType| -> Vec<u8> {
        let mut entries = BTreeMap::new();
        entries.insert(
            box_name.to_string(),
            BackupNameMapEntry {
                original_name: orig_name.to_string(),
                item_type,
                reason: NameMapReason::InvalidName,
                sha256_tag: sha256_name_tag(orig_name),
                content_encoding: None,
                original_size: None,
                original_sha256: None,
                original_sha1: None,
            },
        );
        serde_json::to_vec(&BackupNameMapManifest::new(entries)).unwrap()
    };

    let sidecar_batch_a = make_sidecar_bytes(
        "leaf_mapped.obs-name-11111111",
        "leaf_mapped_\u{1F9EA}",
        ItemType::Folder,
    );
    let sidecar_batch_b = make_sidecar_bytes(
        "doc.obs-name-22222222.pdf",
        "doc_\u{1F9EA}.pdf",
        ItemType::File,
    );

    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(CrashNamemapMock {
        folders: HashMap::from([
            // Case 1 (Phase A wave error): `batch_a` has a mapped clean leaf + a failing leaf.
            (
                "fld-ba".to_string(),
                ("0".to_string(), "batch_a".to_string()),
            ),
            (
                "fld-ba-leaf-ok".to_string(),
                (
                    "fld-ba".to_string(),
                    "leaf_mapped.obs-name-11111111".to_string(),
                ),
            ),
            (
                "fld-ba-leaf-fail".to_string(),
                ("fld-ba".to_string(), "leaf_fail".to_string()),
            ),
            // Case 2 (Phase B wave error -> recovery): `batch_b` has a mapped file + failing file + sidecar.
            (
                "fld-bb".to_string(),
                ("0".to_string(), "batch_b".to_string()),
            ),
        ]),
        files: HashMap::from([
            (
                "f-a1".to_string(),
                (
                    "fld-ba-leaf-ok".to_string(),
                    "a1.txt".to_string(),
                    b"1".to_vec(),
                ),
            ),
            (
                "f-a2".to_string(),
                (
                    "fld-ba-leaf-ok".to_string(),
                    "a2.txt".to_string(),
                    b"2".to_vec(),
                ),
            ),
            (
                "f-a3".to_string(),
                (
                    "fld-ba-leaf-ok".to_string(),
                    "a3.txt".to_string(),
                    b"3".to_vec(),
                ),
            ),
            (
                "f-a4".to_string(),
                (
                    "fld-ba-leaf-ok".to_string(),
                    "a4.txt".to_string(),
                    b"4".to_vec(),
                ),
            ),
            (
                "f-af1".to_string(),
                (
                    "fld-ba-leaf-fail".to_string(),
                    "f1.txt".to_string(),
                    b"1".to_vec(),
                ),
            ),
            (
                "f-af2".to_string(),
                (
                    "fld-ba-leaf-fail".to_string(),
                    "f2.txt".to_string(),
                    b"2".to_vec(),
                ),
            ),
            (
                "f-af3".to_string(),
                (
                    "fld-ba-leaf-fail".to_string(),
                    "f3.txt".to_string(),
                    b"3".to_vec(),
                ),
            ),
            (
                "f-af4".to_string(),
                (
                    "fld-ba-leaf-fail".to_string(),
                    "f4.txt".to_string(),
                    b"4".to_vec(),
                ),
            ),
            (
                "f-ba-nm".to_string(),
                (
                    "fld-ba".to_string(),
                    BACKUP_NAMEMAP_FILENAME.to_string(),
                    sidecar_batch_a,
                ),
            ),
            (
                "f-b-map".to_string(),
                (
                    "fld-bb".to_string(),
                    "doc.obs-name-22222222.pdf".to_string(),
                    b"m".to_vec(),
                ),
            ),
            (
                "f-b-ok".to_string(),
                ("fld-bb".to_string(), "ok.txt".to_string(), b"o".to_vec()),
            ),
            (
                "f-b-fail".to_string(),
                ("fld-bb".to_string(), "fail.txt".to_string(), b"f".to_vec()),
            ),
            (
                "f-bb-nm".to_string(),
                (
                    "fld-bb".to_string(),
                    BACKUP_NAMEMAP_FILENAME.to_string(),
                    sidecar_batch_b,
                ),
            ),
        ]),
        fail_delete_ids: HashSet::from(["fld-ba-leaf-fail".to_string(), "f-b-fail".to_string()]),
        op_log: Vec::new(),
    }));
    Mock::given(any())
        .respond_with(CrashNamemapResponder(Arc::clone(&state)))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("BackupRoot");
    fs::create_dir_all(&root_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "BackupRoot",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();
    // Unanchored exclusion rule forces `delete_protected_missing_backup_folder_items`.
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::Glob, "*.keep")
        .unwrap();

    let now = format_utc(Utc::now());
    let seed = [
        ("fld-ba", "0", ItemType::Folder, "batch_a", None),
        (
            "fld-ba-leaf-ok",
            "fld-ba",
            ItemType::Folder,
            "batch_a/leaf_mapped_\u{1F9EA}",
            Some("leaf_mapped.obs-name-11111111"),
        ),
        (
            "fld-ba-leaf-fail",
            "fld-ba",
            ItemType::Folder,
            "batch_a/leaf_fail",
            None,
        ),
        (
            "f-a1",
            "fld-ba-leaf-ok",
            ItemType::File,
            "batch_a/leaf_mapped_\u{1F9EA}/a1.txt",
            None,
        ),
        (
            "f-a2",
            "fld-ba-leaf-ok",
            ItemType::File,
            "batch_a/leaf_mapped_\u{1F9EA}/a2.txt",
            None,
        ),
        (
            "f-a3",
            "fld-ba-leaf-ok",
            ItemType::File,
            "batch_a/leaf_mapped_\u{1F9EA}/a3.txt",
            None,
        ),
        (
            "f-a4",
            "fld-ba-leaf-ok",
            ItemType::File,
            "batch_a/leaf_mapped_\u{1F9EA}/a4.txt",
            None,
        ),
        (
            "f-af1",
            "fld-ba-leaf-fail",
            ItemType::File,
            "batch_a/leaf_fail/f1.txt",
            None,
        ),
        (
            "f-af2",
            "fld-ba-leaf-fail",
            ItemType::File,
            "batch_a/leaf_fail/f2.txt",
            None,
        ),
        (
            "f-af3",
            "fld-ba-leaf-fail",
            ItemType::File,
            "batch_a/leaf_fail/f3.txt",
            None,
        ),
        (
            "f-af4",
            "fld-ba-leaf-fail",
            ItemType::File,
            "batch_a/leaf_fail/f4.txt",
            None,
        ),
        ("fld-bb", "0", ItemType::Folder, "batch_b", None),
        (
            "f-b-map",
            "fld-bb",
            ItemType::File,
            "batch_b/doc_\u{1F9EA}.pdf",
            Some("doc.obs-name-22222222.pdf"),
        ),
        ("f-b-ok", "fld-bb", ItemType::File, "batch_b/ok.txt", None),
        (
            "f-b-fail",
            "fld-bb",
            ItemType::File,
            "batch_b/fail.txt",
            None,
        ),
    ];
    for (id, pid, itype, rel, rname) in seed {
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some(pid.to_string()),
                item_type: itype,
                rel_path: rel.to_string(),
                name: rel.rsplit('/').next().unwrap().to_string(),
                size: 1,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(100),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: rname.map(str::to_string),
            })
            .unwrap();
    }

    let client = BoxApiClient::new(
        Arc::new(NoopAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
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
    )
    .with_backup_streaming_window_size(2);

    let base_ignore = store.load_root_ignore_filter(root.id, &root_dir).unwrap();
    let mut budget = StreamingDeleteBudget::new(usize::MAX);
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

    // 1. Phase A wave error: `fld-ba-leaf-ok` succeeds while `fld-ba-leaf-fail` returns HTTP 500.
    //    `fld-ba` MUST already be durably persisted in `pending_namemap_parents:<root_id>`!
    let err_a = engine
        .reconcile_missing_backup_folder(pass, "batch_a", &mut budget)
        .await
        .expect_err("expected Phase A wave error from simulated HTTP 500");
    assert!(matches!(err_a, ReconcileError::Api(_)));
    let pending_a: HashMap<String, String> = load_pending_namemap_parents(&store, root.id)
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(
        pending_a.get("fld-ba").map(String::as_str),
        Some("batch_a"),
        "Phase A wave error must persist dirty namemap parent `fld-ba` in SQLite"
    );

    // 2. Phase B wave error: `f-b-map` succeeds while `f-b-fail` returns HTTP 500.
    //    `fld-bb` MUST already be durably persisted in `pending_namemap_parents:<root_id>`!
    let err_b = engine
        .reconcile_missing_backup_folder(pass, "batch_b", &mut budget)
        .await
        .expect_err("expected Phase B wave error from simulated HTTP 500");
    assert!(matches!(err_b, ReconcileError::Api(_)));
    let pending_b: HashMap<String, String> = load_pending_namemap_parents(&store, root.id)
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(
        pending_b.get("fld-bb").map(String::as_str),
        Some("batch_b"),
        "Phase B wave error must persist dirty namemap parent `fld-bb` in SQLite"
    );

    // 3. Recovery: clear injected errors and retry both folders. Persisted pending namemaps MUST
    //    be absorbed & flushed BEFORE non-recursive parent folder deletion so ZERO zombie folders
    //    remain on Box and `pending_namemap_parents` returns empty!
    state.lock().unwrap().fail_delete_ids.clear();
    let rep_a = engine
        .reconcile_missing_backup_folder(pass, "batch_a", &mut budget)
        .await
        .unwrap();
    assert!(matches!(rep_a, SyncRunReport::Completed { .. }));
    let rep_b = engine
        .reconcile_missing_backup_folder(pass, "batch_b", &mut budget)
        .await
        .unwrap();
    assert!(matches!(rep_b, SyncRunReport::Completed { .. }));

    {
        let st = state.lock().unwrap();
        assert!(
            !st.folders.contains_key("fld-ba"),
            "batch_a must be cleanly deleted after sidecar cleanup (no zombie); op_log={:?}",
            st.op_log
        );
        assert!(
            !st.folders.contains_key("fld-bb"),
            "batch_b must be cleanly deleted after sidecar cleanup (no zombie); op_log={:?}",
            st.op_log
        );
        assert!(
            st.files.is_empty(),
            "all files and sidecars must be deleted on Box, remaining: {:?}",
            st.files.keys().collect::<Vec<_>>()
        );
        assert!(
            !st.op_log.iter().any(|e| e.starts_with("400_NOT_EMPTY:")),
            "sidecar cleanup must happen BEFORE non-recursive folder delete: {:?}",
            st.op_log
        );
    }
    assert!(
        load_pending_namemap_parents(&store, root.id)
            .unwrap()
            .is_empty(),
        "pending_namemap_parents must be empty after recovery"
    );
}

#[tokio::test]
async fn test_backup_rescan_reuses_compiled_ignore_and_windowed_rejected_filters() {
    use super::BackupChunkedRunRequest;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::{BoxApiClient, BoxApiConfig};
    use crate::db::{
        format_utc, NewRejectedUpload, SyncMode, SyncState, TrackedItem, UploadRejectionReason,
    };
    use crate::queue::{QueueConfig, TwoLaneExecutor};
    use async_trait::async_trait;
    use chrono::Utc;
    use std::sync::Mutex;
    use tempfile::TempDir;
    use wiremock::matchers::any;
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

    #[derive(Default)]
    struct MockBoxState {
        next_id: u64,
        uploads: Vec<String>,
        deletes: Vec<String>,
    }

    struct BackupMockResponder(Arc<Mutex<MockBoxState>>);
    impl Respond for BackupMockResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let method = req.method.as_str();
            let path = req.url.path();
            let mut st = self.0.lock().unwrap();
            if method == "POST" && path == "/api/2.0/files/content" {
                let body = String::from_utf8_lossy(&req.body);
                let name = body
                    .split("\"name\":\"")
                    .nth(1)
                    .and_then(|s| s.split('"').next())
                    .unwrap_or("unknown")
                    .to_string();
                st.next_id += 1;
                let fid = format!("up-{}", st.next_id);
                st.uploads.push(name.clone());
                return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "total_count": 1,
                    "entries": [{
                        "id": fid, "type": "file", "name": name, "size": 9, "etag": "1",
                        "sha1": "0123456789abcdef0123456789abcdef01234567",
                        "item_status": "active",
                        "modified_at": "2026-12-26T00:00:00Z",
                        "parent": { "id": "fld-flat" }
                    }]
                }));
            }
            if method == "DELETE" {
                st.deletes.push(path.to_string());
                return ResponseTemplate::new(204);
            }
            ResponseTemplate::new(404)
        }
    }

    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("BackupRoot");
    fs::create_dir_all(root_dir.join("small_top")).unwrap();
    fs::create_dir_all(root_dir.join("stream_unit/sub_a")).unwrap();
    fs::create_dir_all(root_dir.join("stream_unit/sub_b")).unwrap();
    fs::create_dir_all(root_dir.join("flat_dir/nested")).unwrap();

    // Small top-level subtree (oneshot path) with nested `.boxignore` newly ignoring `drop.tmp`.
    fs::write(root_dir.join("small_top/.boxignore"), "*.tmp\n").unwrap();
    fs::write(root_dir.join("small_top/keep.txt"), b"keep").unwrap();
    fs::write(root_dir.join("small_top/drop.tmp"), b"drop").unwrap();

    // Streaming large unit (`window_size = 2`) with two coalesced small sibling subdirs.
    fs::write(root_dir.join("stream_unit/sub_a/.boxignore"), "*.cache\n").unwrap();
    fs::write(root_dir.join("stream_unit/sub_a/a.txt"), b"a").unwrap();
    fs::write(root_dir.join("stream_unit/sub_a/old.cache"), b"c").unwrap();
    fs::write(root_dir.join("stream_unit/sub_b/b1.txt"), b"b1").unwrap();
    fs::write(root_dir.join("stream_unit/sub_b/b2.txt"), b"b2").unwrap();

    // Flat directory split across 3 windows (`window_size = 2`):
    // - `01_rej_same.bin`: unchanged rejected file -> must stay suppressed (NOT retried)
    // - `02_ok.txt`: already synced
    // - `03_rej_mod.bin`: locally modified rejected file -> must clear rejection & upload!
    // - `04_ok.txt`: already synced
    // - `05_rej_deleted.bin`: absent on disk -> stale rejection must be cleared!
    // - `06_new.txt`: new local file so window 3 enters slice execution and sweeps stale rejections
    // - `nested/sub_rej.bin`: rejected file in child subdir -> must NOT be cleared by flat windows!
    fs::write(root_dir.join("flat_dir/01_rej_same.bin"), b"same-data").unwrap();
    fs::write(root_dir.join("flat_dir/02_ok.txt"), b"ok2").unwrap();
    fs::write(root_dir.join("flat_dir/03_rej_mod.bin"), b"new-bytes").unwrap();
    fs::write(root_dir.join("flat_dir/04_ok.txt"), b"ok4").unwrap();
    fs::write(root_dir.join("flat_dir/06_new.txt"), b"new6").unwrap();
    fs::write(root_dir.join("flat_dir/nested/sub_rej.bin"), b"sub").unwrap();

    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "Backup",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    let now = format_utc(Utc::now());
    let stat_file = |rel: &str| -> (i64, i64, Option<i64>, Option<i64>) {
        let p = root_dir.join(rel);
        let m = fs::metadata(&p).unwrap();
        let (dev, ino) = crate::reconciler::scanner::extract_dev_ino(&p, &m, true);
        (
            m.len() as i64,
            crate::reconciler::metadata_mtime_ns(&m).unwrap_or(0),
            dev,
            ino,
        )
    };
    let mk_dir = |bid: &str, pid: &str, rel: &str| TrackedItem {
        box_id: bid.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some(pid.to_string()),
        item_type: ItemType::Folder,
        rel_path: rel.to_string(),
        name: rel.rsplit('/').next().unwrap().to_string(),
        size: 0,
        sha1: None,
        etag: Some("1".to_string()),
        remote_modified_at: Some(now.clone()),
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    };
    let mk_file = |bid: &str, pid: &str, rel: &str| {
        let (size, mtime_ns, dev, ino) = stat_file(rel);
        TrackedItem {
            box_id: bid.to_string(),
            sync_root_id: root.id,
            parent_box_id: Some(pid.to_string()),
            item_type: ItemType::File,
            rel_path: rel.to_string(),
            name: rel.rsplit('/').next().unwrap().to_string(),
            size,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_ns),
            local_dev: dev,
            local_ino: ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        }
    };

    store
        .bulk_upsert_tracked_items(&[
            mk_dir("fld-small", "0", "small_top"),
            mk_file("f-small-bi", "fld-small", "small_top/.boxignore"),
            mk_file("f-small-keep", "fld-small", "small_top/keep.txt"),
            mk_file("f-small-drop", "fld-small", "small_top/drop.tmp"),
            mk_dir("fld-stream", "0", "stream_unit"),
            mk_dir("fld-sub-a", "fld-stream", "stream_unit/sub_a"),
            mk_file("f-sub-a-bi", "fld-sub-a", "stream_unit/sub_a/.boxignore"),
            mk_file("f-sub-a-ok", "fld-sub-a", "stream_unit/sub_a/a.txt"),
            mk_file("f-sub-a-ign", "fld-sub-a", "stream_unit/sub_a/old.cache"),
            mk_dir("fld-sub-b", "fld-stream", "stream_unit/sub_b"),
            mk_file("f-sub-b-1", "fld-sub-b", "stream_unit/sub_b/b1.txt"),
            mk_file("f-sub-b-2", "fld-sub-b", "stream_unit/sub_b/b2.txt"),
            mk_dir("fld-flat", "0", "flat_dir"),
            mk_dir("fld-flat-nested", "fld-flat", "flat_dir/nested"),
            mk_file("f-flat-2", "fld-flat", "flat_dir/02_ok.txt"),
            mk_file("f-flat-4", "fld-flat", "flat_dir/04_ok.txt"),
        ])
        .unwrap();

    // Seed rejected uploads for each test scenario.
    let (s1, m1, _, _) = stat_file("flat_dir/01_rej_same.bin");
    let (s_sub, m_sub, _, _) = stat_file("flat_dir/nested/sub_rej.bin");
    for (rel, size, mtime) in [
        ("flat_dir/01_rej_same.bin", s1 as u64, m1),
        ("flat_dir/03_rej_mod.bin", 1, 1), // mismatched size/mtime -> must retry & clear
        ("flat_dir/05_rej_deleted.bin", 10, 10), // missing locally -> must clear
        ("flat_dir/nested/sub_rej.bin", s_sub as u64, m_sub),
        ("stream_unit/sub_a/stale.cache", 5, 5), // ignored by sub_a/.boxignore -> must sweep
    ] {
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: rel.to_string(),
                item_type: ItemType::File,
                size,
                mtime_ns: mtime,
                reason: UploadRejectionReason::Forbidden,
                message: "403".to_string(),
            })
            .unwrap();
    }

    let server = MockServer::start().await;
    let mock_state = Arc::new(Mutex::new(MockBoxState::default()));
    Mock::given(any())
        .respond_with(BackupMockResponder(Arc::clone(&mock_state)))
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(NoopAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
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
    )
    .with_backup_streaming_window_size(2);

    let base_ignore = store.load_root_ignore_filter(root.id, &root_dir).unwrap();
    let report = engine
        .reconcile_backup_upload_only_chunked_with_hooks(BackupChunkedRunRequest {
            root: &root,
            root_dir: &root_dir,
            trust_inodes: true,
            pre_untracked_actions: 0,
            base_ignore: &base_ignore,
            existing_ckpt: None,
            yield_probe: None,
            cancel: None,
            progress: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        report,
        SyncRunReport::Completed { uploads: 2, .. }
    ));

    // Newly ignored items were untracked locally with ZERO remote Box deletes.
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "small_top/drop.tmp")
        .unwrap()
        .is_none());
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "stream_unit/sub_a/old.cache")
        .unwrap()
        .is_none());
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "small_top/keep.txt")
        .unwrap()
        .is_some());
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "stream_unit/sub_a/a.txt")
        .unwrap()
        .is_some());
    assert!(store
        .get_rejected_upload(root.id, "stream_unit/sub_a/stale.cache")
        .unwrap()
        .is_none());

    // Flat-dir windowed rejected checks:
    // - `01_rej_same.bin` stayed rejected & was NOT uploaded.
    // - `03_rej_mod.bin` cleared rejection & uploaded cleanly.
    // - `05_rej_deleted.bin` cleared stale rejection.
    // - `nested/sub_rej.bin` remained intact (unchanged inside its own subdir).
    assert!(store
        .get_rejected_upload(root.id, "flat_dir/01_rej_same.bin")
        .unwrap()
        .is_some());
    assert!(store
        .get_rejected_upload(root.id, "flat_dir/03_rej_mod.bin")
        .unwrap()
        .is_none());
    assert!(store
        .get_rejected_upload(root.id, "flat_dir/05_rej_deleted.bin")
        .unwrap()
        .is_none());
    assert!(store
        .get_rejected_upload(root.id, "flat_dir/nested/sub_rej.bin")
        .unwrap()
        .is_some());

    let st = mock_state.lock().unwrap();
    assert_eq!(
        st.uploads,
        vec!["03_rej_mod.bin".to_string(), "06_new.txt".to_string()]
    );
    assert!(
        st.deletes.is_empty(),
        "expected zero remote deletes, got {:?}",
        st.deletes
    );
}

#[tokio::test]
async fn test_missing_folder_and_executor_batch_split_backup_deletes() {
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::{BoxApiClient, BoxApiConfig};
    use crate::db::{
        format_utc, SplitBackupState, SyncMode, SyncState, TrackedItem, UpsertSplitBackup,
    };
    use crate::queue::{QueueConfig, TwoLaneExecutor};
    use crate::reconciler::executor::{ExecutePlanRequest, FolderMapScope};
    use async_trait::async_trait;
    use chrono::Utc;
    use std::sync::Mutex;
    use tempfile::TempDir;
    use wiremock::matchers::any;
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

    struct SplitDeleteMock {
        folders: HashSet<String>,
        files: HashSet<String>,
        op_log: Vec<String>,
    }

    struct SplitDeleteResponder(Arc<Mutex<SplitDeleteMock>>);
    impl Respond for SplitDeleteResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let method = req.method.as_str();
            let path = req.url.path();
            let mut st = self.0.lock().unwrap();
            if method == "GET" && path.starts_with("/2.0/folders/") {
                let fid = path.trim_start_matches("/2.0/folders/");
                if st.folders.contains(fid) {
                    return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "id": fid, "type": "folder", "name": fid, "etag": "1",
                        "item_status": "active", "parent": { "id": "0" }
                    }));
                }
                return ResponseTemplate::new(404);
            }
            if method == "DELETE" && path.starts_with("/2.0/folders/") {
                let fid = path.trim_start_matches("/2.0/folders/").to_string();
                let recursive = req
                    .url
                    .query_pairs()
                    .any(|(k, v)| k == "recursive" && v == "true");
                st.op_log
                    .push(format!("DELETE_FOLDER:{fid}:recursive={recursive}"));
                st.folders.remove(&fid);
                return ResponseTemplate::new(204);
            }
            if method == "DELETE" && path.starts_with("/2.0/files/") {
                let fid = path.trim_start_matches("/2.0/files/").to_string();
                st.op_log.push(format!("DELETE_FILE:{fid}"));
                st.files.remove(&fid);
                return ResponseTemplate::new(204);
            }
            ResponseTemplate::new(404)
        }
    }

    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("BackupRoot");
    fs::create_dir_all(&root_dir).unwrap();
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let root = crate::startup::initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "Backup",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();

    let now = format_utc(Utc::now());
    let mk = |bid: &str, pid: &str, ty: ItemType, rel: &str| TrackedItem {
        box_id: bid.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some(pid.to_string()),
        item_type: ty,
        rel_path: rel.to_string(),
        name: rel.rsplit('/').next().unwrap().to_string(),
        size: if ty == ItemType::File { 100 } else { 0 },
        sha1: None,
        etag: Some("1".to_string()),
        remote_modified_at: Some(now.clone()),
        local_mtime_ns: Some(100),
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    };

    // Case 1 (`missing_folder_delete.rs`): folder `gone_a` has 3 normal files + 1 split backup
    // (>= LEAF_RECURSIVE_MIN_FILES) so batch split check must block leaf recursive delete and
    // delete the split backup folder with `recursive=true` while deleting `gone_a` non-recursively.
    // Case 2 (`delete_ops.rs` executor): folder `gone_b` has 2 normal files + 1 split backup.
    store
        .bulk_upsert_tracked_items(&[
            mk("fld-a", "0", ItemType::Folder, "gone_a"),
            mk("f-a1", "fld-a", ItemType::File, "gone_a/1.txt"),
            mk("f-a2", "fld-a", ItemType::File, "gone_a/2.txt"),
            mk("f-a3", "fld-a", ItemType::File, "gone_a/3.txt"),
            mk("split-a", "fld-a", ItemType::File, "gone_a/huge.tar"),
            mk("fld-b", "0", ItemType::Folder, "gone_b"),
            mk("f-b1", "fld-b", ItemType::File, "gone_b/1.txt"),
            mk("f-b2", "fld-b", ItemType::File, "gone_b/2.txt"),
            mk("split-b", "fld-b", ItemType::File, "gone_b/huge2.tar"),
        ])
        .unwrap();
    for (rel, pid, sbid, sname) in [
        (
            "gone_a/huge.tar",
            "fld-a",
            "split-a",
            "huge.tar.openboxsync-split",
        ),
        (
            "gone_b/huge2.tar",
            "fld-b",
            "split-b",
            "huge2.tar.openboxsync-split",
        ),
    ] {
        store
            .upsert_split_backup(&UpsertSplitBackup {
                sync_root_id: root.id,
                rel_path: rel.to_string(),
                parent_box_id: pid.to_string(),
                split_folder_box_id: sbid.to_string(),
                split_folder_name: sname.to_string(),
                manifest_box_id: None,
                readme_box_id: None,
                total_size: 1000,
                part_size: 500,
                whole_file_sha256: None,
                whole_file_sha1: None,
                local_mtime_ns: Some(100),
                local_dev: None,
                local_ino: None,
                state: SplitBackupState::Committed,
                parts: Vec::new(),
            })
            .unwrap();
    }

    let server = MockServer::start().await;
    let mock_state = Arc::new(Mutex::new(SplitDeleteMock {
        folders: HashSet::from([
            "fld-a".to_string(),
            "split-a".to_string(),
            "fld-b".to_string(),
            "split-b".to_string(),
        ]),
        files: HashSet::from([
            "f-a1".to_string(),
            "f-a2".to_string(),
            "f-a3".to_string(),
            "f-b1".to_string(),
            "f-b2".to_string(),
        ]),
        op_log: Vec::new(),
    }));
    Mock::given(any())
        .respond_with(SplitDeleteResponder(Arc::clone(&mock_state)))
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(NoopAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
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
    )
    .with_backup_streaming_window_size(2);

    let base_ignore = store.load_root_ignore_filter(root.id, &root_dir).unwrap();
    let mut budget = StreamingDeleteBudget::new(usize::MAX);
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

    // 1. Run `reconcile_missing_backup_folder` on `gone_a`.
    let rep_a = engine
        .reconcile_missing_backup_folder(pass, "gone_a", &mut budget)
        .await
        .unwrap();
    assert!(matches!(
        rep_a,
        SyncRunReport::Completed {
            remote_deletes: 5,
            ..
        }
    ));

    // 2. Run `execute_plan_with_request` (`delete_ops.rs`) on `gone_b`.
    let actions_b = vec![
        SyncAction::DeleteRemote {
            box_id: "f-b1".to_string(),
            rel_path: "gone_b/1.txt".to_string(),
            item_type: ItemType::File,
            etag: Some("1".to_string()),
        },
        SyncAction::DeleteRemote {
            box_id: "f-b2".to_string(),
            rel_path: "gone_b/2.txt".to_string(),
            item_type: ItemType::File,
            etag: Some("1".to_string()),
        },
        SyncAction::DeleteRemote {
            box_id: "split-b".to_string(),
            rel_path: "gone_b/huge2.tar".to_string(),
            item_type: ItemType::File,
            etag: Some("1".to_string()),
        },
        SyncAction::DeleteRemote {
            box_id: "fld-b".to_string(),
            rel_path: "gone_b".to_string(),
            item_type: ItemType::Folder,
            etag: Some("1".to_string()),
        },
    ];
    let rep_b = engine
        .execute_plan_with_request(ExecutePlanRequest {
            root: &root,
            root_dir: &root_dir,
            trust_inodes: true,
            case_collisions_skipped: 0,
            actions: actions_b,
            folder_map_scope: FolderMapScope::PrefixAndAncestors("gone_b"),
            deferred_heavy_sink: None,
            yield_probe: None,
            cancel: None,
            progress: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        rep_b,
        SyncRunReport::Completed {
            remote_deletes: 4,
            ..
        }
    ));

    let st = mock_state.lock().unwrap();
    assert!(
        st.op_log
            .contains(&"DELETE_FOLDER:split-a:recursive=true".to_string()),
        "op_log={:?}",
        st.op_log
    );
    assert!(
        st.op_log
            .contains(&"DELETE_FOLDER:fld-a:recursive=false".to_string()),
        "op_log={:?}",
        st.op_log
    );
    assert!(
        !st.op_log
            .contains(&"DELETE_FOLDER:fld-a:recursive=true".to_string()),
        "op_log={:?}",
        st.op_log
    );
    assert!(
        st.op_log
            .contains(&"DELETE_FOLDER:split-b:recursive=true".to_string()),
        "op_log={:?}",
        st.op_log
    );
    assert!(
        st.op_log
            .contains(&"DELETE_FOLDER:fld-b:recursive=false".to_string()),
        "op_log={:?}",
        st.op_log
    );
    assert!(
        !st.op_log
            .contains(&"DELETE_FOLDER:fld-b:recursive=true".to_string()),
        "op_log={:?}",
        st.op_log
    );
    assert!(st.folders.is_empty());
    assert!(st.files.is_empty());
}

#[tokio::test]
async fn test_cross_unit_heavy_pipeline_overlaps_next_unit_small_files_with_fifo_checkpoint() {
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::db::NewSyncRoot;
    use crate::queue::QueueConfig;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use tempfile::TempDir;
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct StaticAuth;
    #[async_trait]
    impl AuthProvider for StaticAuth {
        fn provider_name(&self) -> &'static str {
            "StaticAuth"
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

    struct CrossUnitBoxMock {
        next_id: Mutex<u64>,
        unit_a_heavy_completed: Arc<AtomicBool>,
        unit_b_before_unit_a_done: Arc<AtomicBool>,
    }

    impl Respond for CrossUnitBoxMock {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let p = req.url.path();
            if req.method == wiremock::http::Method::POST && p == "/2.0/folders" {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
                let name = body["name"].as_str().unwrap_or("dir");
                let parent = body["parent"]["id"].as_str().unwrap_or("root-1");
                let mut n = self.next_id.lock().unwrap();
                *n += 1;
                let id = format!("fld-{}", *n);
                return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": id,
                    "type": "folder",
                    "name": name,
                    "etag": "0",
                    "parent": { "id": parent, "type": "folder", "name": "p" }
                }));
            }
            if req.method == wiremock::http::Method::POST && p == "/api/2.0/files/content" {
                let raw = String::from_utf8_lossy(&req.body);
                let is_heavy_a = raw.contains("giant_a.bin");
                let is_small_b = raw.contains("small_b.txt");
                if is_heavy_a {
                    // Hold unit_a's heavy upload open until unit_b's small file arrives (or 1.5s
                    // fallback): if unit_a drained before starting unit_b, unit_b could never
                    // arrive before `unit_a_heavy_completed` flips to true.
                    let start = std::time::Instant::now();
                    while !self.unit_b_before_unit_a_done.load(Ordering::SeqCst)
                        && start.elapsed() < Duration::from_millis(1500)
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    self.unit_a_heavy_completed.store(true, Ordering::SeqCst);
                } else if is_small_b && !self.unit_a_heavy_completed.load(Ordering::SeqCst) {
                    self.unit_b_before_unit_a_done.store(true, Ordering::SeqCst);
                }
                let mut n = self.next_id.lock().unwrap();
                *n += 1;
                let id = format!("file-{}", *n);
                let fname = if is_heavy_a {
                    "giant_a.bin"
                } else if is_small_b {
                    "small_b.txt"
                } else {
                    "other.txt"
                };
                let size = if is_heavy_a { 4096 } else { 16 };
                return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "id": id,
                        "type": "file",
                        "name": fname,
                        "size": size,
                        "sha1": "0000000000000000000000000000000000000000",
                        "etag": "0",
                        "modified_at": "2026-12-29T00:00:00Z",
                        "parent": { "id": "root-1", "type": "folder", "name": "root" }
                    }]
                }));
            }
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [],
                "total_count": 0
            }))
        }
    }

    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("backup_root");
    std::fs::create_dir_all(root_dir.join("unit_a")).unwrap();
    std::fs::create_dir_all(root_dir.join("unit_b")).unwrap();
    std::fs::write(root_dir.join("unit_a/giant_a.bin"), vec![b'A'; 4096]).unwrap();
    std::fs::write(root_dir.join("unit_b/small_b.txt"), b"hello-unit-b-123").unwrap();

    let unit_a_heavy_completed = Arc::new(AtomicBool::new(false));
    let unit_b_before_unit_a_done = Arc::new(AtomicBool::new(false));
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(CrossUnitBoxMock {
            next_id: Mutex::new(100),
            unit_a_heavy_completed: Arc::clone(&unit_a_heavy_completed),
            unit_b_before_unit_a_done: Arc::clone(&unit_b_before_unit_a_done),
        })
        .mount(&server)
        .await;

    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "root-1".to_string(),
            name: "CrossUnit".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-cross-unit".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    crate::startup::write_root_marker(&root_dir, &crate::startup::RootMarker::of(&root)).unwrap();

    let client = BoxApiClient::new(
        Arc::new(StaticAuth),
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
        TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 2,
            // Treat >= 2048 bytes as heavy so `giant_a.bin` (4096 B) uses the heavy pipeline
            // while `small_b.txt` (16 B) uses the fast lane!
            heavy_threshold_bytes: 2048,
        }),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    )
    .with_backup_streaming_window_size(16);

    let rep = engine
        .reconcile_whole_root_with_hooks(&root, None, None, None)
        .await
        .expect("cross-unit backup pass should succeed")
        .report;
    assert!(matches!(rep, SyncRunReport::Completed { uploads: 2, .. }));
    assert!(
        unit_b_before_unit_a_done.load(Ordering::SeqCst),
        "unit_b fast-lane small files must run before unit_a's heavy upload finishes"
    );
    assert!(
        store
            .get_tracked_item_by_rel_path(root.id, "unit_a/giant_a.bin")
            .unwrap()
            .is_some(),
        "unit_a heavy upload must be durably tracked before pass finishes"
    );
    assert!(
        store
            .get_tracked_item_by_rel_path(root.id, "unit_b/small_b.txt")
            .unwrap()
            .is_some(),
        "unit_b small upload must be durably tracked before pass finishes"
    );
    assert!(
        store
            .get_meta(&backup_checkpoint_meta_key(root.id))
            .unwrap()
            .is_none(),
        "checkpoint must be cleared once all cross-unit heavy uploads finish"
    );
}
