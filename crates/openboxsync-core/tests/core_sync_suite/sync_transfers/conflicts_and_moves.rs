use super::*;

#[tokio::test]
async fn test_local_inode_move_and_remote_move_without_reupload() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let sub_dir = sync_dir.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let src_file = sync_dir.join("alpha.txt");
    let content = b"hello move detector!";
    fs::write(&src_file, content).unwrap();

    // Seed baseline with folder `sub` and file `alpha.txt`
    let (sub_dev, sub_ino) = dev_ino_for_path(&sub_dir);
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "fld-sub".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "sub".to_string(),
            name: "sub".to_string(),
            size: 0,
            sha1: None,
            etag: Some("ef1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: sub_dev,
            local_ino: sub_ino,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();
    let base_file =
        tracked_from_local_file(&root, "file-mv-1", "alpha.txt", &src_file, content, "e1");
    store.upsert_tracked_item(&base_file).unwrap();

    // Move locally via rename (preserves dev+ino)
    let dst_file = sub_dir.join("beta.txt");
    fs::rename(&src_file, &dst_file).unwrap();

    // Remote still has alpha.txt at root
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-sub", "type": "folder", "name": "sub", "etag": "ef1" },
                { "id": "file-mv-1", "type": "file", "name": "alpha.txt", "size": content.len(), "sha1": base_file.sha1, "etag": "e1" }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/2.0/files/file-mv-1"))
        .respond_with(|req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["name"], "beta.txt");
            assert_eq!(body["parent"]["id"], "fld-sub");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "file-mv-1",
                "type": "file",
                "name": "beta.txt",
                "size": 20,
                "sha1": hex::encode(Sha1::digest(b"hello move detector!")),
                "etag": "e2",
                "parent": { "id": "fld-sub", "type": "folder" }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    // Must NOT upload content or delete
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file-mv-1"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let report = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            remote_deletes: 0,
            ..
        }
    ));
    let updated = store
        .get_tracked_item_by_box_id("file-mv-1")
        .unwrap()
        .unwrap();
    assert_eq!(updated.rel_path, "sub/beta.txt");

    // Part 2: Remote move (sub/beta.txt -> sub/gamma.txt) triggers local rename without download
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{ "id": "fld-sub", "type": "folder", "name": "sub", "etag": "ef1" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-mv-1",
                "type": "file",
                "name": "gamma.txt",
                "size": content.len(),
                "sha1": base_file.sha1,
                "etag": "e2",
                "parent": { "id": "fld-sub", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-mv-1/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let report2 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report2,
        SyncRunReport::Completed {
            local_moves: 1,
            downloads: 0,
            ..
        }
    ));
    assert!(!dst_file.exists());
    assert_eq!(fs::read(sub_dir.join("gamma.txt")).unwrap(), content);
}

#[tokio::test]
async fn test_small_vs_large_conflict_and_resolution_end_to_end() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Small file conflict (< threshold): both sides edited
    let small_path = sync_dir.join("notes.txt");
    fs::write(&small_path, b"v1").unwrap();
    let small_base = tracked_from_local_file(&root, "f-sm", "notes.txt", &small_path, b"v1", "e1");
    store.upsert_tracked_item(&small_base).unwrap();
    fs::write(&small_path, b"local-edited-version").unwrap();

    // Large file conflict (>= threshold = 512 bytes for this test): both sides edited
    let large_path = sync_dir.join("archive.bin");
    let large_v1 = vec![1u8; 600];
    fs::write(&large_path, &large_v1).unwrap();
    let large_base =
        tracked_from_local_file(&root, "f-lg", "archive.bin", &large_path, &large_v1, "el1");
    store.upsert_tracked_item(&large_base).unwrap();
    let large_local = vec![2u8; 700];
    fs::write(&large_path, &large_local).unwrap();

    let remote_small_bytes = b"remote-edited-notes";
    let remote_small_sha1 = hex::encode(Sha1::digest(remote_small_bytes));
    let remote_large_bytes = vec![3u8; 800];
    let remote_large_sha1 = hex::encode(Sha1::digest(&remote_large_bytes));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "f-sm",
                    "type": "file",
                    "name": "notes.txt",
                    "size": remote_small_bytes.len(),
                    "sha1": remote_small_sha1,
                    "etag": "e2"
                },
                {
                    "id": "f-lg",
                    "type": "file",
                    "name": "archive.bin",
                    "size": remote_large_bytes.len(),
                    "sha1": remote_large_sha1,
                    "etag": "el2"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-sm/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_small_bytes.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    // Large file content must NOT be downloaded automatically!
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-lg/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-sm-conflict",
                "type": "file",
                "name": "notes (conflicted copy 2026-11-26 testbox).txt",
                "size": 20,
                "sha1": hex::encode(Sha1::digest(b"local-edited-version")),
                "etag": "ec1"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let mut policy = test_policy();
    policy.large_conflict_threshold_bytes = 512;
    let engine = make_engine(&server, store.clone(), policy);

    let report = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report,
        SyncRunReport::Completed {
            small_conflicts_resolved: 1,
            large_conflicts_flagged: 1,
            ..
        }
    ));

    // Small conflict produced conflicted copy + downloaded Box version
    let conflict_copy = sync_dir.join("notes (conflicted copy 2026-11-26 testbox).txt");
    assert_eq!(fs::read(&conflict_copy).unwrap(), b"local-edited-version");
    assert_eq!(fs::read(&small_path).unwrap(), remote_small_bytes);

    // Large conflict paused as ConflictPendingUser and left local archive.bin untouched
    let pending = store
        .list_tracked_items_by_state(root.id, SyncState::ConflictPendingUser)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].box_id, "f-lg");
    assert_eq!(fs::read(&large_path).unwrap(), large_local);

    // Now resolve the large conflict with KeepBox
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-lg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-lg",
            "type": "file",
            "name": "archive.bin",
            "size": remote_large_bytes.len(),
            "sha1": remote_large_sha1,
            "etag": "el2",
            "parent": { "id": "0", "type": "folder" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-lg/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_large_bytes.clone()))
        .mount(&server)
        .await;

    let resolved = engine
        .resolve_large_conflict(&root, "f-lg", ConflictResolutionChoice::KeepBox)
        .await
        .unwrap();
    assert_eq!(resolved.sync_state, SyncState::Synced);
    assert_eq!(fs::read(&large_path).unwrap(), remote_large_bytes);
}

#[tokio::test]
async fn test_non_empty_folder_rename_local_and_remote_without_retransfer() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let old_dir = sync_dir.join("OldFolder");
    fs::create_dir_all(&old_dir).unwrap();
    let child_path = old_dir.join("nested.txt");
    let payload = b"nested folder contents";
    fs::write(&child_path, payload).unwrap();

    let (dir_dev, dir_ino) = dev_ino_for_path(&old_dir);
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "fld-1".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "OldFolder".to_string(),
            name: "OldFolder".to_string(),
            size: 0,
            sha1: None,
            etag: Some("ef1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: dir_dev,
            local_ino: dir_ino,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();
    let child_base = tracked_from_local_file(
        &root,
        "fil-1",
        "OldFolder/nested.txt",
        &child_path,
        payload,
        "e1",
    );
    store.upsert_tracked_item(&child_base).unwrap();

    // 1. Local non-empty folder rename (OldFolder -> NewFolder) must issue 1 folder PUT and 0 file PUTs
    let new_dir = sync_dir.join("NewFolder");
    fs::rename(&old_dir, &new_dir).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{ "id": "fld-1", "type": "folder", "name": "OldFolder", "etag": "ef1" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fil-1",
                "type": "file",
                "name": "nested.txt",
                "size": payload.len(),
                "sha1": child_base.sha1,
                "etag": "e1",
                "parent": { "id": "fld-1", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/fld-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-1",
            "type": "folder",
            "name": "NewFolder",
            "etag": "ef2",
            "parent": { "id": "0", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/fil-1"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep1 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(
        store
            .get_tracked_item_by_box_id("fil-1")
            .unwrap()
            .unwrap()
            .rel_path,
        "NewFolder/nested.txt"
    );

    // 2. Remote non-empty folder rename (NewFolder -> FinalFolder) must rename once locally with 0 downloads
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{ "id": "fld-1", "type": "folder", "name": "FinalFolder", "etag": "ef3" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fil-1",
                "type": "file",
                "name": "nested.txt",
                "size": payload.len(),
                "sha1": child_base.sha1,
                "etag": "e1",
                "parent": { "id": "fld-1", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/fil-1/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let rep2 = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            local_moves: 1,
            downloads: 0,
            ..
        }
    ));
    assert!(!new_dir.exists());
    assert_eq!(
        fs::read(sync_dir.join("FinalFolder/nested.txt")).unwrap(),
        payload
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("fil-1")
            .unwrap()
            .unwrap()
            .rel_path,
        "FinalFolder/nested.txt"
    );
}

#[tokio::test]
async fn test_download_preserves_content_modified_at_and_avoids_false_dirty_hash_on_rescan() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);

    let payload = b"remote-dataset-with-historical-mtime";
    let sha1 = hex::encode(Sha1::digest(payload));
    // Prefer content_modified_at (2022-05-01T10:20:30Z = 1651400430) over modified_at
    let content_ts = "2022-05-01T10:20:30Z";
    let modified_ts = "2026-11-26T00:00:00Z";

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "f-hist-1",
                    "type": "file",
                    "name": "historical.dat",
                    "size": payload.len(),
                    "sha1": sha1,
                    "etag": "e1",
                    "modified_at": modified_ts,
                    "content_modified_at": content_ts
                },
                {
                    "id": "f-fallback-1",
                    "type": "file",
                    "name": "fallback.dat",
                    "size": payload.len(),
                    "sha1": sha1,
                    "etag": "e2",
                    "modified_at": "2024-02-03T04:05:06Z"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-hist-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.as_slice()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-fallback-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, false).await.unwrap();
    assert!(matches!(rep, SyncRunReport::Completed { downloads: 2, .. }));

    let hist_meta = fs::metadata(sync_dir.join("historical.dat")).unwrap();
    let hist_secs = hist_meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(hist_secs, 1_651_400_430);

    let fallback_meta = fs::metadata(sync_dir.join("fallback.dat")).unwrap();
    let fallback_secs = fallback_meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(fallback_secs, 1_706_933_106);

    // Verify TrackedItem.local_mtime_ns matches disk mtime_ns and a subsequent full local scan
    // triggers 0 SHA-1 hash callbacks and 0 actions (preventing false dirty hashes on LowFreqClone 24h scans).
    let baseline = store.list_tracked_items_for_root(root.id).unwrap();
    let ignore = IgnoreFilter::load_from_root(&sync_dir, &[]);
    let local = scan_local_tree(&sync_dir, &ignore).unwrap();
    let remote = fetch_remote_tree(&engine.client, &root.box_folder_id, &ignore)
        .await
        .unwrap();

    let hash_calls = AtomicUsize::new(0);
    let outcome = openboxsync_core::reconciler::reconcile_three_way(
        root.id,
        &baseline,
        &local,
        &remote,
        &test_policy(),
        |_rel| {
            hash_calls.fetch_add(1, Ordering::SeqCst);
            None
        },
    );
    assert!(matches!(
        outcome,
        openboxsync_core::reconciler::ReconcileOutcome::Planned { ref actions } if actions.is_empty()
    ));
    assert_eq!(
        hash_calls.load(Ordering::SeqCst),
        0,
        "matching disk mtime_ns must prevent SHA-1 re-hashing on subsequent local scan"
    );
}

#[tokio::test]
async fn test_folder_rename_with_50_subfolders_and_200_files_on_non_posix_mount_executes_single_put(
) {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join(".AppImage.home");
    let store = Arc::new(StateStore::open(&home.join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("VeraCryptBox");
    fs::create_dir_all(&root_dir).unwrap();

    // Simulate a non-POSIX-inode `fuseblk` mount (`supports_reliable_posix_inodes == false`).
    let mount_table = MountTable::from_entries([(tmp.path().to_path_buf(), Some("fuseblk"))]);
    assert!(!mount_table.supports_reliable_posix_inodes(&root_dir));

    let root = initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    // Populate `FolderA` locally and in SQLite with 50 subfolders and 200 files (4 files per subfolder).
    let folder_a = root_dir.join("FolderA");
    fs::create_dir_all(&folder_a).unwrap();
    let now = format_utc(Utc::now());
    let mut tracked_batch = Vec::with_capacity(251);
    tracked_batch.push(TrackedItem {
        box_id: "fld-a-root".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::Folder,
        rel_path: "FolderA".to_string(),
        name: "FolderA".to_string(),
        size: 0,
        sha1: None,
        etag: Some("stale-etag-0".to_string()),
        remote_modified_at: None,
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    });

    for s in 0..50usize {
        let sub_rel = format!("FolderA/sub_{s:02}");
        let sub_dir = root_dir.join(&sub_rel);
        fs::create_dir_all(&sub_dir).unwrap();
        let sub_box_id = format!("fld-sub-{s:02}");
        tracked_batch.push(TrackedItem {
            box_id: sub_box_id.clone(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-a-root".to_string()),
            item_type: ItemType::Folder,
            rel_path: sub_rel.clone(),
            name: format!("sub_{s:02}"),
            size: 0,
            sha1: None,
            etag: Some("e-sub".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });

        for f in 0..4usize {
            let file_idx = s * 4 + f;
            let file_name = format!("doc_{file_idx:03}.txt");
            let file_rel = format!("{sub_rel}/{file_name}");
            let file_path = root_dir.join(&file_rel);
            let payload = format!("folder-coalesce-payload-{s:02}-{f:02}-unique-bytes");
            fs::write(&file_path, payload.as_bytes()).unwrap();
            let sha1 = hex::encode(Sha1::digest(payload.as_bytes()));
            let mtime_ns = openboxsync_core::transfers::metadata_mtime_ns(
                &fs::symlink_metadata(&file_path).unwrap(),
            );
            tracked_batch.push(TrackedItem {
                box_id: format!("file-{file_idx:03}"),
                sync_root_id: root.id,
                parent_box_id: Some(sub_box_id.clone()),
                item_type: ItemType::File,
                rel_path: file_rel,
                name: file_name,
                size: payload.len() as i64,
                sha1: Some(sha1),
                etag: Some("e-file".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_ns,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            });
        }
    }
    assert_eq!(tracked_batch.len(), 251);
    store.bulk_upsert_tracked_items(&tracked_batch).unwrap();

    // Rename `FolderA` -> `FolderB` locally on the simulated `fuseblk` drive.
    fs::rename(root_dir.join("FolderA"), root_dir.join("FolderB")).unwrap();

    // Also exercise Box's stale-folder-etag `412 Precondition Failed` retry on folder rename:
    // First PUT with `If-Match: stale-etag-0` returns 412 -> `GET /2.0/folders/fld-a-root` returns
    // fresh `etag: fresh-etag-9` (still named `FolderA` under `0`) -> second PUT succeeds!
    let put_calls = Arc::new(AtomicUsize::new(0));
    let put_calls_srv = Arc::clone(&put_calls);
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/fld-a-root"))
        .respond_with(move |req: &Request| {
            let call = put_calls_srv.fetch_add(1, Ordering::SeqCst);
            let if_match = req
                .headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if call == 0 {
                assert_eq!(if_match, "stale-etag-0");
                ResponseTemplate::new(412).set_body_json(serde_json::json!({
                    "type": "error",
                    "status": 412,
                    "code": "precondition_failed",
                    "message": "Folder etag incremented by earlier child uploads"
                }))
            } else {
                assert_eq!(if_match, "fresh-etag-9");
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["name"], "FolderB");
                assert_eq!(body["parent"]["id"], "0");
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "fld-a-root",
                    "type": "folder",
                    "name": "FolderB",
                    "etag": "renamed-etag-10",
                    "parent": { "id": "0", "type": "folder" }
                }))
            }
        })
        .expect(2)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a-root"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-a-root",
            "type": "folder",
            "name": "FolderA",
            "etag": "fresh-etag-9",
            "parent": { "id": "0", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Strict O(1) gate: ZERO folder-items crawls, ZERO folder creates, ZERO file uploads/moves, ZERO deletes!
    for forbidden_method in ["POST", "DELETE"] {
        Mock::given(method(forbidden_method))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy()).with_mount_table(mount_table);
    let report = engine
        .reconcile_local_scoped_with_hooks(
            &root,
            &["FolderA".to_string(), "FolderB".to_string()],
            true,
            None,
            None,
        )
        .await
        .unwrap();

    match report {
        SyncRunReport::Completed {
            remote_moves,
            uploads,
            downloads,
            remote_deletes,
            local_deletes,
            ..
        } => {
            assert_eq!(remote_moves, 1, "must execute a single folder move");
            assert_eq!(uploads, 0);
            assert_eq!(downloads, 0);
            assert_eq!(remote_deletes, 0);
            assert_eq!(local_deletes, 0);
        }
        other => panic!("expected Completed report, got {other:?}"),
    }

    let all_rows = store.list_tracked_items_for_root(root.id).unwrap();
    assert_eq!(all_rows.len(), 251);
    assert!(
        all_rows
            .iter()
            .all(|r| r.rel_path == "FolderB" || r.rel_path.starts_with("FolderB/")),
        "every single tracked subfolder and file must be rewritten under FolderB/*"
    );
    let sample_file = store
        .get_tracked_item_by_box_id("file-199")
        .unwrap()
        .unwrap();
    assert_eq!(sample_file.rel_path, "FolderB/sub_49/doc_199.txt");
}

#[tokio::test]
async fn test_zero_byte_files_never_paired_as_moves_on_non_posix_mount() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join(".AppImage.home");
    let store = Arc::new(StateStore::open(&home.join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("FuseblkBox");
    fs::create_dir_all(root_dir.join("FolderA")).unwrap();
    fs::create_dir_all(root_dir.join("FolderB")).unwrap();

    let mount_table = MountTable::from_entries([(tmp.path().to_path_buf(), Some("fuseblk"))]);
    assert!(!mount_table.supports_reliable_posix_inodes(&root_dir));

    let root = initialize_sync_root(
        &store,
        &mount_table,
        "0",
        "FuseblkBox",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    let now = format_utc(Utc::now());
    let empty_sha1 = hex::encode(Sha1::digest(b""));
    let fld_a_mtime = fs::metadata(root_dir.join("FolderA"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    let fld_b_mtime = fs::metadata(root_dir.join("FolderB"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;

    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-a".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "FolderA".to_string(),
                name: "FolderA".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: Some(fld_a_mtime),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-b".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "FolderB".to_string(),
                name: "FolderB".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: Some(fld_b_mtime),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "empty-old-id".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-a".to_string()),
                item_type: ItemType::File,
                rel_path: "FolderA/old_empty.flag".to_string(),
                name: "old_empty.flag".to_string(),
                size: 0,
                sha1: Some(empty_sha1.clone()),
                etag: Some("etag-empty-1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: Some(fld_a_mtime),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();

    // `FolderA/old_empty.flag` is deleted locally while an unrelated 0-byte `FolderB/new_empty.lock` is created.
    fs::write(root_dir.join("FolderB/new_empty.lock"), b"").unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/empty-old-id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "type": "file",
            "id": "empty-old-id",
            "name": "old_empty.flag",
            "etag": "etag-empty-1",
            "sha1": empty_sha1,
            "size": 0,
            "item_status": "active",
            "parent": { "id": "fld-a", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 0,
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Must NEVER move/rename `empty-old-id` via PUT!
    Mock::given(method("PUT"))
        .and(path("/2.0/files/empty-old-id"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Must delete `empty-old-id` and upload `new_empty.lock` as a brand-new Box file!
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/empty-old-id"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "empty-new-id",
                "name": "new_empty.lock",
                "etag": "etag-new-1",
                "sha1": empty_sha1,
                "size": 0,
                "parent": { "id": "fld-b", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy()).with_mount_table(mount_table);
    let report = engine
        .reconcile_local_scoped_with_shallow_dirs(
            &root,
            &[],
            &["FolderA".to_string(), "FolderB".to_string()],
            false,
            None,
            None,
        )
        .await
        .unwrap();

    match report {
        SyncRunReport::Completed {
            remote_moves,
            remote_deletes,
            uploads,
            ..
        } => {
            assert_eq!(
                remote_moves, 0,
                "0-byte files must never be paired as moves"
            );
            assert_eq!(remote_deletes, 1);
            assert_eq!(uploads, 1);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(store
        .get_tracked_item_by_box_id("empty-old-id")
        .unwrap()
        .is_none());
    let new_item = store
        .get_tracked_item_by_box_id("empty-new-id")
        .unwrap()
        .unwrap();
    assert_eq!(new_item.rel_path, "FolderB/new_empty.lock");
}

#[tokio::test]
async fn test_remote_deleted_and_locally_modified_file_untracks_old_box_id_before_reupload() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let file_path = root_dir.join("notes.txt");
    fs::write(&file_path, b"updated local content after remote delete").unwrap();

    // Seed baseline with an older Box ID and older size.
    let now = format_utc(Utc::now());
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "box-old-gone".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: "notes.txt".to_string(),
            name: "notes.txt".to_string(),
            size: 5,
            sha1: Some("oldsha1".to_string()),
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(123),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now,
            remote_name: None,
        })
        .unwrap();

    let server = MockServer::start().await;
    // Remote file was deleted on Box (404).
    Mock::given(method("GET"))
        .and(path("/2.0/files/box-old-gone"))
        .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "type": "error",
            "status": 404,
            "code": "not_found"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Fresh upload returns a brand-new Box ID for the same `rel_path`.
    let new_len = b"updated local content after remote delete".len();
    let new_sha1 = hex::encode(Sha1::digest(b"updated local content after remote delete"));
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "box-new-fresh",
                "name": "notes.txt",
                "size": new_len,
                "etag": "1",
                "sha1": new_sha1,
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = SyncEngine::new(
        make_client(&server),
        store.clone(),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        test_policy(),
    );
    let rep = engine.reconcile_local_full_disk_diff(&root).await.expect(
        "re-uploading locally modified file after remote delete must not hit UNIQUE constraint",
    );
    match rep {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
        other => panic!("expected Completed, got {other:?}"),
    }
    assert!(store
        .get_tracked_item_by_box_id("box-old-gone")
        .unwrap()
        .is_none());
    let fresh = store
        .get_tracked_item_by_box_id("box-new-fresh")
        .unwrap()
        .expect("new Box ID should now be tracked");
    assert_eq!(fresh.rel_path, "notes.txt");
}

#[tokio::test]
async fn test_remote_rename_same_local_rename_local_delete_and_destination_collision() {
    use openboxsync_core::reconciler::{
        reconcile_three_way, LocalSnapshotEntry, ReconcileOutcome, RemoteSnapshotEntry, SyncAction,
    };

    let policy = test_policy();
    let now = format_utc(Utc::now());
    let sha_a = hex::encode(Sha1::digest(b"file-a-content"));
    let sha_b_diff = hex::encode(Sha1::digest(b"different-local-b-content"));

    // --- Trigger A1: Both sides renamed `dirA -> dirB` (and `dirA/note.txt -> dirB/note.txt`) ---
    let base_a1 = vec![
        TrackedItem {
            box_id: "fld-1".to_string(),
            sync_root_id: 1,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "dirA".to_string(),
            name: "dirA".to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(10),
            local_dev: Some(1),
            local_ino: Some(100),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "file-1".to_string(),
            sync_root_id: 1,
            parent_box_id: Some("fld-1".to_string()),
            item_type: ItemType::File,
            rel_path: "dirA/note.txt".to_string(),
            name: "note.txt".to_string(),
            size: 14,
            sha1: Some(sha_a.clone()),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(20),
            local_dev: Some(1),
            local_ino: Some(101),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
    ];
    let local_a1 = vec![
        LocalSnapshotEntry {
            rel_path: "dirB".to_string(),
            name: "dirB".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns: 10,
            dev: Some(1),
            ino: Some(100),
            sha1: None,
            remote_name: None,
        },
        LocalSnapshotEntry {
            rel_path: "dirB/note.txt".to_string(),
            name: "note.txt".to_string(),
            item_type: ItemType::File,
            size: 14,
            mtime_ns: 20,
            dev: Some(1),
            ino: Some(101),
            sha1: Some(sha_a.clone()),
            remote_name: None,
        },
    ];
    let remote_a1 = vec![
        RemoteSnapshotEntry {
            box_id: "fld-1".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "dirB".to_string(),
            name: "dirB".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            sha1: None,
            etag: Some("2".to_string()),
            modified_at: None,
            content_modified_at: None,
        },
        RemoteSnapshotEntry {
            box_id: "file-1".to_string(),
            parent_box_id: Some("fld-1".to_string()),
            rel_path: "dirB/note.txt".to_string(),
            name: "note.txt".to_string(),
            item_type: ItemType::File,
            size: 14,
            sha1: Some(sha_a.clone()),
            etag: Some("1".to_string()),
            modified_at: None,
            content_modified_at: None,
        },
    ];
    let ReconcileOutcome::Planned { actions: acts_a1 } =
        reconcile_three_way(1, &base_a1, &local_a1, &remote_a1, &policy, |_| None)
    else {
        panic!("expected Planned");
    };
    assert!(
        acts_a1
            .iter()
            .all(|a| matches!(a, SyncAction::AdoptExisting { .. })),
        "both-sides identical rename dirA -> dirB must emit strictly AdoptExisting (zero DeleteRemote / CreateRemoteFolder), got {acts_a1:?}"
    );
    assert_eq!(acts_a1.len(), 2);

    // --- Trigger A2: Remote renamed `dirA -> dirB` + `dirA/note.txt -> dirB/note.txt`, while local deleted `dirA` ---
    let ReconcileOutcome::Planned { actions: acts_a2 } =
        reconcile_three_way(1, &base_a1, &[], &remote_a1, &policy, |_| None)
    else {
        panic!("expected Planned");
    };
    assert!(
        !acts_a2
            .iter()
            .any(|a| matches!(a, SyncAction::DeleteRemote { .. })),
        "remote rename + local delete of old path must NEVER emit DeleteRemote against the moved Box IDs: {acts_a2:?}"
    );
    assert!(acts_a2.iter().any(|a| matches!(
        a,
        SyncAction::CreateLocalFolder { remote } if remote.rel_path == "dirB" && remote.box_id == "fld-1"
    )));
    assert!(acts_a2.iter().any(|a| matches!(
        a,
        SyncAction::DownloadFile { remote } if remote.rel_path == "dirB/note.txt" && remote.box_id == "file-1"
    )));

    // --- Trigger B: Remote renamed `a.txt -> b.txt` while local ALSO has a different `b.txt` ---
    let base_b = vec![TrackedItem {
        box_id: "file-a".to_string(),
        sync_root_id: 1,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::File,
        rel_path: "a.txt".to_string(),
        name: "a.txt".to_string(),
        size: 14,
        sha1: Some(sha_a.clone()),
        etag: Some("1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(20),
        local_dev: Some(1),
        local_ino: Some(200),
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
        remote_name: None,
    }];
    let local_b = vec![LocalSnapshotEntry {
        rel_path: "b.txt".to_string(),
        name: "b.txt".to_string(),
        item_type: ItemType::File,
        size: 25,
        mtime_ns: 30,
        dev: Some(1),
        ino: Some(201),
        sha1: Some(sha_b_diff),
        remote_name: None,
    }];
    let remote_b = vec![RemoteSnapshotEntry {
        box_id: "file-a".to_string(),
        parent_box_id: Some("0".to_string()),
        rel_path: "b.txt".to_string(),
        name: "b.txt".to_string(),
        item_type: ItemType::File,
        size: 14,
        sha1: Some(sha_a),
        etag: Some("2".to_string()),
        modified_at: None,
        content_modified_at: None,
    }];
    let ReconcileOutcome::Planned { actions: acts_b } =
        reconcile_three_way(1, &base_b, &local_b, &remote_b, &policy, |_| None)
    else {
        panic!("expected Planned");
    };
    assert_eq!(
        acts_b.len(),
        1,
        "remote file rename a.txt -> b.txt colliding with local b.txt must emit exactly one conflict action (never DownloadFile + UploadNewFile): {acts_b:?}"
    );
    assert!(matches!(
        &acts_b[0],
        SyncAction::ResolveSmallConflict { box_id, rel_path, .. } if box_id == "file-a" && rel_path == "b.txt"
    ));
}

#[tokio::test]
async fn test_local_moves_extracted_descendant_vacancy_chain_and_cyclic_swap() {
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Create local state before remote moves:
    // 1. Extracted descendant: `A/sub/child.txt` + `A/keep.txt` -> Box moves `A -> X` and `A/sub -> sub`
    // 2. Vacancy chain: `ChainA/a.txt`, `ChainB/b.txt` -> Box moves `ChainB -> ChainC`, `ChainA -> ChainB`
    // 3. 2-cycle folder swap: `SwapP/p.txt`, `SwapQ/q.txt` -> Box swaps `SwapP <-> SwapQ`
    // 4. 2-cycle file swap: `f1.txt`, `f2.txt` -> Box swaps `f1.txt <-> f2.txt`
    fs::create_dir_all(sync_dir.join("A/sub")).unwrap();
    fs::create_dir_all(sync_dir.join("ChainA")).unwrap();
    fs::create_dir_all(sync_dir.join("ChainB")).unwrap();
    fs::create_dir_all(sync_dir.join("SwapP")).unwrap();
    fs::create_dir_all(sync_dir.join("SwapQ")).unwrap();

    let files = [
        (
            "A/keep.txt",
            "file-a-keep",
            "fld-a",
            b"keep-in-x".as_slice(),
        ),
        (
            "A/sub/child.txt",
            "file-a-child",
            "fld-a-sub",
            b"extracted-sub".as_slice(),
        ),
        ("ChainA/a.txt", "file-ca", "fld-ca", b"chain-a".as_slice()),
        ("ChainB/b.txt", "file-cb", "fld-cb", b"chain-b".as_slice()),
        ("SwapP/p.txt", "file-sp", "fld-sp", b"payload-p".as_slice()),
        ("SwapQ/q.txt", "file-sq", "fld-sq", b"payload-q".as_slice()),
        ("f1.txt", "file-f1", "0", b"file-one".as_slice()),
        ("f2.txt", "file-f2", "0", b"file-two".as_slice()),
    ];
    let now = format_utc(Utc::now());
    let mut tracked = vec![];
    for (rel, fid, pid) in [
        ("A", "fld-a", "0"),
        ("A/sub", "fld-a-sub", "fld-a"),
        ("ChainA", "fld-ca", "0"),
        ("ChainB", "fld-cb", "0"),
        ("SwapP", "fld-sp", "0"),
        ("SwapQ", "fld-sq", "0"),
    ] {
        let name = rel.rsplit('/').next().unwrap();
        tracked.push(TrackedItem {
            box_id: fid.to_string(),
            sync_root_id: root.id,
            parent_box_id: Some(pid.to_string()),
            item_type: ItemType::Folder,
            rel_path: rel.to_string(),
            name: name.to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(10),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    for (rel, fid, pid, bytes) in files {
        let p = sync_dir.join(rel);
        fs::write(&p, bytes).unwrap();
        let mtime = fs::symlink_metadata(&p)
            .ok()
            .and_then(|m| openboxsync_core::transfers::metadata_mtime_ns(&m));
        let (dev, ino) = dev_ino_for_path(&p);
        let name = rel.rsplit('/').next().unwrap();
        tracked.push(TrackedItem {
            box_id: fid.to_string(),
            sync_root_id: root.id,
            parent_box_id: Some(pid.to_string()),
            item_type: ItemType::File,
            rel_path: rel.to_string(),
            name: name.to_string(),
            size: bytes.len() as i64,
            sha1: Some(hex::encode(Sha1::digest(bytes))),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: mtime,
            local_dev: dev,
            local_ino: ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&tracked).unwrap();

    // Mock Box returning the moved/swapped remote tree (0 downloads expected!).
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-a", "type": "folder", "name": "X", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-a-sub", "type": "folder", "name": "sub", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-cb", "type": "folder", "name": "ChainC", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-ca", "type": "folder", "name": "ChainB", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-sp", "type": "folder", "name": "SwapQ", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-sq", "type": "folder", "name": "SwapP", "etag": "2", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "file-f1", "type": "file", "name": "f2.txt", "size": 8, "sha1": hex::encode(Sha1::digest(b"file-one")), "etag": "1", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "file-f2", "type": "file", "name": "f1.txt", "size": 8, "sha1": hex::encode(Sha1::digest(b"file-two")), "etag": "1", "item_status": "active", "parent": { "id": "0", "type": "folder" } }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-a-keep", "type": "file", "name": "keep.txt", "size": 9,
                "sha1": hex::encode(Sha1::digest(b"keep-in-x")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-a-child", "type": "file", "name": "child.txt", "size": 13,
                "sha1": hex::encode(Sha1::digest(b"extracted-sub")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-a-sub", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-ca/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-ca", "type": "file", "name": "a.txt", "size": 7,
                "sha1": hex::encode(Sha1::digest(b"chain-a")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-ca", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-cb/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-cb", "type": "file", "name": "b.txt", "size": 7,
                "sha1": hex::encode(Sha1::digest(b"chain-b")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-cb", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sp/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-sp", "type": "file", "name": "p.txt", "size": 9,
                "sha1": hex::encode(Sha1::digest(b"payload-p")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-sp", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sq/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-sq", "type": "file", "name": "q.txt", "size": 9,
                "sha1": hex::encode(Sha1::digest(b"payload-q")), "etag": "1",
                "item_status": "active", "parent": { "id": "fld-sq", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(
        matches!(rep, SyncRunReport::Completed { downloads: 0, .. }),
        "all local moves/extractions/chains/swaps must complete with 0 re-downloads, got {rep:?}"
    );

    assert!(!sync_dir.join("A").exists());
    assert!(!sync_dir.join("X/sub").exists());
    assert_eq!(fs::read(sync_dir.join("X/keep.txt")).unwrap(), b"keep-in-x");
    assert_eq!(
        fs::read(sync_dir.join("sub/child.txt")).unwrap(),
        b"extracted-sub"
    );
    assert!(!sync_dir.join("ChainA").exists());
    assert_eq!(fs::read(sync_dir.join("ChainB/a.txt")).unwrap(), b"chain-a");
    assert_eq!(fs::read(sync_dir.join("ChainC/b.txt")).unwrap(), b"chain-b");
    assert_eq!(
        fs::read(sync_dir.join("SwapQ/p.txt")).unwrap(),
        b"payload-p"
    );
    assert_eq!(
        fs::read(sync_dir.join("SwapP/q.txt")).unwrap(),
        b"payload-q"
    );
    assert_eq!(fs::read(sync_dir.join("f2.txt")).unwrap(), b"file-one");
    assert_eq!(fs::read(sync_dir.join("f1.txt")).unwrap(), b"file-two");

    assert_eq!(
        store
            .get_tracked_item_by_box_id("fld-a-sub")
            .unwrap()
            .unwrap()
            .rel_path,
        "sub"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("fld-sp")
            .unwrap()
            .unwrap()
            .rel_path,
        "SwapQ"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("fld-sq")
            .unwrap()
            .unwrap()
            .rel_path,
        "SwapP"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("file-f1")
            .unwrap()
            .unwrap()
            .rel_path,
        "f2.txt"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("file-f2")
            .unwrap()
            .unwrap()
            .rel_path,
        "f1.txt"
    );
}
