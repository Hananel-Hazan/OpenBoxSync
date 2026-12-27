use super::*;

#[tokio::test]
async fn test_circuit_breaker_missing_marker_and_direct_unlink_on_remote_delete() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Seed 51 tracked files that are all absent from local disk -> trips >50 circuit breaker
    let mut remote_entries = Vec::new();
    for i in 0..51 {
        let name = format!("f_{i:02}.txt");
        let p = sync_dir.join(&name);
        fs::write(&p, b"data").unwrap();
        let item = tracked_from_local_file(&root, &format!("box-{i}"), &name, &p, b"data", "e1");
        store.upsert_tracked_item(&item).unwrap();
        fs::remove_file(&p).unwrap();
        remote_entries.push(serde_json::json!({
            "id": format!("box-{i}"),
            "type": "file",
            "name": name,
            "size": 4,
            "sha1": item.sha1,
            "etag": "e1"
        }));
    }

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": remote_entries
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let report = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report,
        SyncRunReport::CircuitBreakerTripped {
            detected_file_deletes: 51,
            limit: 50,
            ..
        }
    ));

    // Missing .boxsync-root marker also blocks sync
    fs::remove_file(sync_dir.join(ROOT_MARKER_FILENAME)).unwrap();
    let err = engine
        .reconcile_and_sync_root(&root, true)
        .await
        .unwrap_err();
    assert!(matches!(err, ReconcileError::RootSafetyFailed { .. }));

    // Re-test remote delete -> direct Linux unlink (never Trash)
    let tmp2 = TempDir::new().unwrap();
    let (store2, root2, sync_dir2) = setup_root(&tmp2, SyncMode::ActiveTwoWay);
    let victim = sync_dir2.join("gone_on_box.txt");
    fs::write(&victim, b"bye").unwrap();
    store2
        .upsert_tracked_item(&tracked_from_local_file(
            &root2,
            "box-victim",
            "gone_on_box.txt",
            &victim,
            b"bye",
            "e1",
        ))
        .unwrap();

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .mount(&server)
        .await;

    let engine2 = make_engine(&server, store2.clone(), test_policy());
    let rep2 = engine2.reconcile_and_sync_root(&root2, true).await.unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            local_deletes: 1,
            ..
        }
    ));
    assert!(!victim.exists());
    assert!(!tmp2
        .path()
        .join(".AppImage.home/.local/share/Trash")
        .exists());
}

#[tokio::test]
async fn test_deselect_root_strict_blocks_dirty_and_cleans_local_without_touching_box() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let file_a = sync_dir.join("clean.txt");
    fs::write(&file_a, b"v1").unwrap();
    store
        .upsert_tracked_item(&tracked_from_local_file(
            &root,
            "f-root-clean",
            "clean.txt",
            &file_a,
            b"v1",
            "ec1",
        ))
        .unwrap();

    // Dirty local edit blocks AbortIfDirty
    fs::write(&file_a, b"dirty-edit").unwrap();
    let engine = make_engine(&server, store.clone(), test_policy());
    let err = engine
        .deselect_root_strict(&root, DeselectDirtyPolicy::AbortIfDirty, true)
        .await
        .unwrap_err();
    assert!(matches!(err, ReconcileError::DirtyLocalEdits { .. }));
    assert!(sync_dir.exists());

    // Box DELETE must never be called
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // DiscardLocalEdits removes local dir directly and removes root + rows from SQLite
    let rep = engine
        .deselect_root_strict(&root, DeselectDirtyPolicy::DiscardLocalEdits, true)
        .await
        .unwrap();
    assert_eq!(rep.deleted_items, 1);
    assert!(!sync_dir.exists());
    assert!(store.get_sync_root(root.id).unwrap().is_none());
    assert_eq!(store.count_tracked_items().unwrap(), 0);
}

#[tokio::test]
async fn test_legacy_boxsync_root_marker_allows_safe_sync_and_deletes_without_reupload() {
    use openboxsync_core::startup::LEGACY_ROOT_MARKER_FILENAME;

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Replace `.openboxsync-root` with legacy `.boxsync-root` on disk to simulate an upgraded v0.1.0 sync folder
    let new_marker_path = sync_dir.join(ROOT_MARKER_FILENAME);
    let legacy_marker_path = sync_dir.join(LEGACY_ROOT_MARKER_FILENAME);
    fs::rename(&new_marker_path, &legacy_marker_path).unwrap();
    assert!(!new_marker_path.exists());
    assert!(legacy_marker_path.is_file());

    // Seed a tracked file that was deleted locally -> pre-delete verify_root_marker must accept `.boxsync-root`
    // and `.boxsync-root` itself must never be uploaded as a new local file.
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "f-legacy-del".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: "old_note.txt".to_string(),
            name: "old_note.txt".to_string(),
            size: 5,
            sha1: Some("a".repeat(40)),
            etag: Some("el1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1234),
            local_dev: Some(1),
            local_ino: Some(1),
            sync_state: SyncState::Synced,
            last_synced_at: Some(format_utc(Utc::now())),
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-legacy-del",
                "type": "file",
                "name": "old_note.txt",
                "size": 5,
                "sha1": "a".repeat(40),
                "etag": "el1",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-legacy-del"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        rep,
        SyncRunReport::Completed {
            remote_deletes: 1,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 0);
}

#[tokio::test]
async fn test_local_first_delete_and_move_on_non_posix_fuseblk_never_crawls_untouched_folders() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let root_dir = tmp.path().join("BoxSync");
    fs::create_dir_all(root_dir.join("UntouchedA")).unwrap();
    fs::create_dir_all(root_dir.join("UntouchedB")).unwrap();
    fs::create_dir_all(root_dir.join("Active")).unwrap();
    fs::create_dir_all(root_dir.join("Dest")).unwrap();

    let untouched_file = root_dir.join("UntouchedA/keep.txt");
    let remove_file = root_dir.join("remove_me.txt");
    let move_src = root_dir.join("Active/big_move.bin");
    let move_payload = b"unique payload for non-posix fuseblk size+sha1 move detection!";
    let move_sha1 = hex::encode(Sha1::digest(move_payload));
    fs::write(&untouched_file, b"untouched").unwrap();
    fs::write(&remove_file, b"delete me").unwrap();
    fs::write(&move_src, move_payload).unwrap();

    // Simulate a VeraCrypt / NTFS `fuseblk` mount where `supports_reliable_posix_inodes() == false`.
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

    let now = format_utc(Utc::now());
    let mtime_of = |p: &std::path::Path| {
        openboxsync_core::transfers::metadata_mtime_ns(&fs::symlink_metadata(p).unwrap())
    };
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-ua".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "UntouchedA".to_string(),
                name: "UntouchedA".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-ua".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-ua-keep".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-ua".to_string()),
                item_type: ItemType::File,
                rel_path: "UntouchedA/keep.txt".to_string(),
                name: "keep.txt".to_string(),
                size: 9,
                sha1: Some(hex::encode(Sha1::digest(b"untouched"))),
                etag: Some("e-keep".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_of(&untouched_file),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-ub".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "UntouchedB".to_string(),
                name: "UntouchedB".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-ub".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-active".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Active".to_string(),
                name: "Active".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-act".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-dest".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Dest".to_string(),
                name: "Dest".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-dest".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-del".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::File,
                rel_path: "remove_me.txt".to_string(),
                name: "remove_me.txt".to_string(),
                size: 9,
                sha1: Some(hex::encode(Sha1::digest(b"delete me"))),
                etag: Some("e-del".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_of(&remove_file),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-move".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-active".to_string()),
                item_type: ItemType::File,
                rel_path: "Active/big_move.bin".to_string(),
                name: "big_move.bin".to_string(),
                size: move_payload.len() as i64,
                sha1: Some(move_sha1.clone()),
                etag: Some("e-mv".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_of(&move_src),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();

    // Perform local delete + cross-folder move on the `fuseblk` volume!
    fs::remove_file(&remove_file).unwrap();
    fs::rename(&move_src, root_dir.join("Dest/big_move.bin")).unwrap();

    let server = MockServer::start().await;

    // Untouched remote folders and root "0" MUST NEVER be crawled!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-ua/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-ub/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Only the 2 changed items + destination parent `fld-dest` are queried!
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-del"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "file-del",
            "type": "file",
            "name": "remove_me.txt",
            "size": 9,
            "sha1": hex::encode(Sha1::digest(b"delete me")),
            "etag": "e-del",
            "item_status": "active",
            "parent": { "id": "0", "type": "folder" }
        })))
        .expect(1..)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file-move"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "file-move",
            "type": "file",
            "name": "big_move.bin",
            "size": move_payload.len(),
            "sha1": move_sha1,
            "etag": "e-mv",
            "item_status": "active",
            "parent": { "id": "fld-active", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-dest/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file-del"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/2.0/files/file-move"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "file-move",
            "type": "file",
            "name": "big_move.bin",
            "size": move_payload.len(),
            "sha1": move_sha1,
            "etag": "e-mv-2",
            "item_status": "active",
            "parent": { "id": "fld-dest", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy()).with_mount_table(mount_table);

    // Calling scoped `reconcile_local_subtrees` for ONLY `remove_me.txt` triggers the `!trust_inodes`
    // fallback -> MUST run `reconcile_local_full_disk_diff` (0 untouched remote folders crawled!),
    // delete `file-del`, and server-side move `file-move` to `Dest/big_move.bin` with 0 re-uploads!
    let report = engine
        .reconcile_local_subtrees(&root, &["remove_me.txt".to_string()])
        .await
        .unwrap();
    assert!(
        matches!(
            report,
            SyncRunReport::Completed {
                remote_deletes: 1,
                remote_moves: 1,
                uploads: 0,
                ..
            }
        ),
        "unexpected report: {report:?}"
    );
    assert!(store
        .get_tracked_item_by_box_id("file-del")
        .unwrap()
        .is_none());
    let moved_item = store
        .get_tracked_item_by_box_id("file-move")
        .unwrap()
        .unwrap();
    assert_eq!(moved_item.rel_path, "Dest/big_move.bin");
}

#[tokio::test]
async fn test_clean_folder_delete_collapses_to_single_recursive_box_delete_and_circuit_breaker_report(
) {
    use openboxsync_core::ipc::load_circuit_breaker_report;

    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let exp_dir = sync_dir.join("Exp-Results");
    let run_dir = exp_dir.join("RunA");
    fs::create_dir_all(&run_dir).unwrap();

    let now = format_utc(Utc::now());
    let mut tracked = vec![
        TrackedItem {
            box_id: "fld-exp".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Exp-Results".to_string(),
            name: "Exp-Results".to_string(),
            size: 0,
            sha1: None,
            etag: Some("e-exp".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "fld-run".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-exp".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Exp-Results/RunA".to_string(),
            name: "RunA".to_string(),
            size: 0,
            sha1: None,
            etag: Some("e-run".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
    ];

    let mut run_entries = Vec::new();
    let mut expected_bytes = 0u64;
    for i in 0..55usize {
        let name = format!("sample_{i:02}.csv");
        let payload = format!("row-{i:02}-payload-data").into_bytes();
        expected_bytes += payload.len() as u64;
        let sha1_hex = hex::encode(Sha1::digest(&payload));
        let fpath = run_dir.join(&name);
        fs::write(&fpath, &payload).unwrap();
        let meta = fs::symlink_metadata(&fpath).unwrap();
        let mtime = openboxsync_core::transfers::metadata_mtime_ns(&meta);
        tracked.push(TrackedItem {
            box_id: format!("file-exp-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("fld-run".to_string()),
            item_type: ItemType::File,
            rel_path: format!("Exp-Results/RunA/{name}"),
            name: name.clone(),
            size: payload.len() as i64,
            sha1: Some(sha1_hex.clone()),
            etag: Some(format!("ef-{i}")),
            remote_modified_at: None,
            local_mtime_ns: mtime,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
        run_entries.push(serde_json::json!({
            "id": format!("file-exp-{i}"),
            "type": "file",
            "name": name,
            "size": payload.len(),
            "sha1": sha1_hex,
            "etag": format!("ef-{i}"),
            "item_status": "active",
            "parent": { "id": "fld-run", "type": "folder" }
        }));
    }
    store.bulk_upsert_tracked_items(&tracked).unwrap();

    // Remove the entire local folder `Exp-Results/` (> 50 files).
    fs::remove_dir_all(&exp_dir).unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-exp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-exp",
            "type": "folder",
            "name": "Exp-Results",
            "etag": "e-exp",
            "item_status": "active",
            "parent": { "id": "0", "type": "folder" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-exp/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-run",
                "type": "folder",
                "name": "RunA",
                "etag": "e-run",
                "item_status": "active",
                "parent": { "id": "fld-exp", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-run/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": run_entries
        })))
        .mount(&server)
        .await;
    // Per-file DELETE must NEVER be called once recursive folder delete runs (nor when tripped)!
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file-exp-0"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());

    // 1. Default 50-file circuit breaker trips and persists rich CircuitBreakerReport in SQLite!
    let rep1 = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::CircuitBreakerTripped {
            detected_file_deletes: 55,
            limit: 50,
            ..
        }
    ));
    let cb = load_circuit_breaker_report(&store).expect("persisted circuit breaker report");
    assert_eq!(cb.sync_root_id, root.id);
    assert_eq!(cb.detected_file_deletes, 55);
    assert_eq!(cb.total_bytes, expected_bytes);
    assert_eq!(cb.topmost_missing_prefixes, vec!["Exp-Results".to_string()]);
    assert_eq!(cb.folder_summaries.len(), 1);
    assert_eq!(cb.folder_summaries[0].folder_path, "Exp-Results/RunA");
    assert_eq!(cb.folder_summaries[0].file_count, 55);
    assert_eq!(cb.folder_summaries[0].total_bytes, expected_bytes);
    assert_eq!(cb.sample_paths.len(), 50);

    // 2. One-shot approved delete collapses all 57 items (2 folders + 55 files) into ONE recursive
    //    `DELETE /2.0/folders/fld-exp?recursive=true` Box API call and clears SQLite cleanly!
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-exp"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let mut approved_policy = engine.policy().clone();
    approved_policy.max_local_deletes_per_batch = usize::MAX;
    let approved_engine = engine.with_policy_override(approved_policy);
    let rep2 = approved_engine
        .reconcile_local_full_disk_diff(&root)
        .await
        .unwrap();
    assert!(
        matches!(
            rep2,
            SyncRunReport::Completed {
                remote_deletes: 57,
                ..
            }
        ),
        "expected 57 collapsed remote deletes, got {rep2:?}"
    );
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 0);
}

#[tokio::test]
async fn test_parallel_level_by_level_remote_folder_creation_and_403_descendant_skip() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    // Build 6 top-level folders (depth 0), each with 2 child folders (depth 1) = 18 valid folders,
    // plus 1 read-only top-level folder (`ro_parent`) with 2 children that MUST NOT be POSTed.
    for i in 0..6usize {
        for j in 0..2usize {
            fs::create_dir_all(sync_dir.join(format!("grp_{i}/sub_{j}"))).unwrap();
        }
    }
    fs::create_dir_all(sync_dir.join("ro_parent/child_a")).unwrap();
    fs::create_dir_all(sync_dir.join("ro_parent/child_b")).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .mount(&server)
        .await;

    let seen_calls = Arc::new(AtomicUsize::new(0));
    let seen_calls_srv = Arc::clone(&seen_calls);
    let created_pairs = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let created_pairs_srv = Arc::clone(&created_pairs);

    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(move |req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let name = body["name"].as_str().unwrap().to_string();
            let parent_id = body["parent"]["id"].as_str().unwrap().to_string();
            seen_calls_srv.fetch_add(1, Ordering::SeqCst);
            if name == "ro_parent" {
                return ResponseTemplate::new(403)
                    .set_delay(Duration::from_millis(120))
                    .set_body_json(serde_json::json!({
                        "type": "error",
                        "status": 403,
                        "code": "access_denied_insufficient_permissions",
                        "message": "Read-only parent"
                    }));
            }
            assert_ne!(
                name, "child_a",
                "descendant of 403 folder must be skipped without API call"
            );
            assert_ne!(
                name, "child_b",
                "descendant of 403 folder must be skipped without API call"
            );
            let box_id = if parent_id == "0" {
                format!("box-{name}")
            } else {
                assert!(
                    parent_id.starts_with("box-grp_"),
                    "depth-1 folder '{name}' must reference its created parent ID, got '{parent_id}'"
                );
                format!("{parent_id}-{name}")
            };
            created_pairs_srv
                .lock()
                .unwrap()
                .push((parent_id.clone(), name.clone()));
            ResponseTemplate::new(201)
                .set_delay(Duration::from_millis(120))
                .set_body_json(serde_json::json!({
                    "type": "folder",
                    "id": box_id,
                    "name": name,
                    "etag": "1",
                    "parent": { "id": parent_id, "type": "folder" }
                }))
        })
        .expect(19) // 6 grp + 1 ro_parent + 12 sub = 19 calls (0 calls for child_a / child_b)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let started = std::time::Instant::now();
    let rep = engine.reconcile_local_full_disk_diff(&root).await.unwrap();
    let elapsed = started.elapsed();

    // Sequential 19 * 120ms = 2,280ms; parallel depth waves (7 + 12 at conc=8 => 3 waves) ~360ms.
    assert!(
        elapsed < Duration::from_millis(1500),
        "expected parallel level-by-level folder creation (< 1500ms), took {elapsed:?}"
    );
    assert_eq!(seen_calls.load(Ordering::SeqCst), 19);
    match rep {
        SyncRunReport::Completed {
            actions_executed,
            uploads_rejected,
            ..
        } => {
            assert_eq!(actions_executed, 18);
            assert_eq!(uploads_rejected, 1);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 18);
    let rejected = store.list_rejected_uploads_for_root(root.id).unwrap();
    assert_eq!(rejected.len(), 3); // ro_parent + child_a + child_b
}

#[tokio::test]
async fn test_vanished_or_non_regular_local_files_skip_cleanly_without_aborting_sync() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    fs::create_dir_all(root_dir.join("work")).unwrap();
    let vanished_path = root_dir.join("work/ephemeral.tmp");
    let became_dir_path = root_dir.join("work/replaced_with_dir");
    let keeper_path = root_dir.join("work/keeper.txt");
    fs::write(&vanished_path, b"short-lived temp file").unwrap();
    fs::write(&became_dir_path, b"will become a directory").unwrap();
    fs::write(&keeper_path, b"important lab result").unwrap();

    let server = MockServer::start().await;
    // Empty remote root listing so `work/` must be created first before file uploads start.
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;

    // Simulate a live multi-user server mutating files between scan and upload while folder
    // creation runs: `ephemeral.tmp` vanishes (ENOENT) and `replaced_with_dir` becomes a folder.
    let vanished_c = vanished_path.clone();
    let became_dir_c = became_dir_path.clone();
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(move |_req: &wiremock::Request| {
            let _ = fs::remove_file(&vanished_c);
            let _ = fs::remove_file(&became_dir_c);
            let _ = fs::create_dir_all(&became_dir_c);
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "type": "folder",
                "id": "box-work",
                "name": "work",
                "etag": "1",
                "parent": { "id": "0", "type": "folder" }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    // Only `keeper.txt` should be uploaded to Box!
    let uploaded_names = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let uploaded_names_srv = Arc::clone(&uploaded_names);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |req: &wiremock::Request| {
            let body = String::from_utf8_lossy(&req.body);
            assert!(
                body.contains("keeper.txt"),
                "only keeper.txt should upload after vanished/replaced siblings skip, got: {body}"
            );
            uploaded_names_srv
                .lock()
                .unwrap()
                .push("keeper.txt".to_string());
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": "box-keeper",
                    "name": "keeper.txt",
                    "size": 20,
                    "etag": "1",
                    "sha1": hex::encode(Sha1::digest(b"important lab result")),
                    "parent": { "id": "box-work", "type": "folder" }
                }]
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine
        .reconcile_local_full_disk_diff(&root)
        .await
        .expect("vanished or replaced local files must not abort the root sync");
    match rep {
        SyncRunReport::Completed {
            uploads,
            uploads_rejected,
            ..
        } => {
            assert_eq!(uploads, 1);
            assert_eq!(uploads_rejected, 0);
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    assert_eq!(uploaded_names.lock().unwrap().as_slice(), &["keeper.txt"]);
    // Ephemeral/raced local skips must NOT create permanent rejected_uploads rows.
    assert!(store
        .list_rejected_uploads_for_root(root.id)
        .unwrap()
        .is_empty());
    // Both skipped files must be recorded clearly in activity_log.
    let skipped_logs = store
        .recent_activity_by_categories(&["upload_skipped_local"], 10)
        .unwrap();
    assert_eq!(skipped_logs.len(), 2);
}

#[tokio::test]
async fn test_transfer_batch_aborts_early_on_consecutive_outage_errors() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("BoxRoot")).unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::BackupUploadOnly);

    for idx in 0..40usize {
        fs::write(root_dir.join(format!("file_{idx:02}.txt")), b"payload").unwrap();
    }

    let server = MockServer::start().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |_req: &wiremock::Request| {
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(503).set_body_json(serde_json::json!({
                "type": "error",
                "status": 503,
                "message": "upstream outage"
            }))
        })
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(DummyAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let engine = SyncEngine::new(
        client,
        store.clone(),
        TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 1,
            heavy_threshold_bytes: 20 * 1024 * 1024,
        }),
        TransferConfig::default(),
        test_policy(),
    );

    let err = engine
        .reconcile_local_full_disk_diff(&root)
        .await
        .expect_err("persistent 503 outage must fail the batch");
    assert!(
        !matches!(err, ReconcileError::Cancelled),
        "outage abort must return the real API error, not Cancelled: {err:?}"
    );
    let total_attempts = attempts.load(Ordering::SeqCst);
    assert!(
        (5..20).contains(&total_attempts),
        "expected batch to abort early after ~5 consecutive 503 failures instead of hammering all 40 files; got {total_attempts}"
    );
}

#[tokio::test]
async fn test_local_folder_delete_preserves_relpath_excluded_subfolder_and_handles_folder_not_empty(
) {
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let proj_dir = sync_dir.join("Projects");
    let sub_dir = proj_dir.join("Sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let f1 = proj_dir.join("top.txt");
    let f2 = sub_dir.join("a.txt");
    let f3 = sub_dir.join("b.txt");
    fs::write(&f1, b"top-payload").unwrap();
    fs::write(&f2, b"sub-a-payload").unwrap();
    fs::write(&f3, b"sub-b-payload").unwrap();

    let now = format_utc(Utc::now());
    let mk_tracked = |box_id: &str,
                      parent_box_id: &str,
                      item_type: ItemType,
                      rel_path: &str,
                      name: &str,
                      bytes: &[u8],
                      etag: &str| TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some(parent_box_id.to_string()),
        item_type,
        rel_path: rel_path.to_string(),
        name: name.to_string(),
        size: bytes.len() as i64,
        sha1: (item_type == ItemType::File).then(|| hex::encode(Sha1::digest(bytes))),
        etag: Some(etag.to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(100),
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    };

    store
        .bulk_upsert_tracked_items(&[
            mk_tracked(
                "fld-proj",
                "0",
                ItemType::Folder,
                "Projects",
                "Projects",
                b"",
                "e-proj",
            ),
            mk_tracked(
                "fld-sub",
                "fld-proj",
                ItemType::Folder,
                "Projects/Sub",
                "Sub",
                b"",
                "e-sub",
            ),
            mk_tracked(
                "file-top",
                "fld-proj",
                ItemType::File,
                "Projects/top.txt",
                "top.txt",
                b"top-payload",
                "e-top",
            ),
            mk_tracked(
                "file-a",
                "fld-sub",
                ItemType::File,
                "Projects/Sub/a.txt",
                "a.txt",
                b"sub-a-payload",
                "e-a",
            ),
            mk_tracked(
                "file-b",
                "fld-sub",
                ItemType::File,
                "Projects/Sub/b.txt",
                "b.txt",
                b"sub-b-payload",
                "e-b",
            ),
        ])
        .unwrap();

    // Deselect `Projects/Secret` via RelPath exclusion rule (must NEVER be trashed on Box when
    // the user deletes local `Projects/`!).
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "Projects/Secret")
        .unwrap();

    // User deletes local `Projects/` completely.
    fs::remove_dir_all(&proj_dir).unwrap();

    let server = MockServer::start().await;
    // Root listing returns `Projects` -> `top.txt`, `Sub`, `Secret` (excluded).
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-proj", "type": "folder", "name": "Projects",
                "etag": "e-proj", "item_status": "active", "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-proj/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "file-top", "type": "file", "name": "top.txt", "size": 11,
                    "sha1": hex::encode(Sha1::digest(b"top-payload")), "etag": "e-top",
                    "item_status": "active", "parent": { "id": "fld-proj", "type": "folder" }
                },
                {
                    "id": "fld-sub", "type": "folder", "name": "Sub",
                    "etag": "e-sub", "item_status": "active", "parent": { "id": "fld-proj", "type": "folder" }
                },
                {
                    "id": "fld-secret", "type": "folder", "name": "Secret",
                    "etag": "e-secret", "item_status": "active", "parent": { "id": "fld-proj", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "file-a", "type": "file", "name": "a.txt", "size": 13,
                    "sha1": hex::encode(Sha1::digest(b"sub-a-payload")), "etag": "e-a",
                    "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
                },
                {
                    "id": "file-b", "type": "file", "name": "b.txt", "size": 13,
                    "sha1": hex::encode(Sha1::digest(b"sub-b-payload")), "etag": "e-b",
                    "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;

    // `fld-proj` encloses `Projects/Secret`, so DELETE on `fld-proj` MUST NEVER be called!
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-proj"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    // `fld-secret` is excluded, so DELETE on `fld-secret` MUST NEVER be called!
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-secret"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    // Tracked files inside `Projects` and `Projects/Sub` ARE deleted individually.
    for fid in ["file-top", "file-a", "file-b"] {
        Mock::given(method("DELETE"))
            .and(path(format!("/2.0/files/{fid}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
    }
    // `fld-sub` MUST be deleted ONLY with `recursive=false` (never `recursive=true`!), and
    // returning `400 folder_not_empty` (simulating a remote-only untracked child on Box) must be
    // handled cleanly by untracking locally and preserving `fld-sub` on Box.
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-sub"))
        .and(query_param("recursive", "false"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "type": "error",
            "status": 400,
            "code": "folder_not_empty",
            "message": "Folder is not empty"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Any recursive=true delete on `fld-sub` must NEVER happen!
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-sub"))
        .and(query_param("recursive", "true"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Add a `Glob` exclusion rule? No — test pure `RelPath` here, which disables recursive fast
    // path on `Projects`, deletes `Projects/Sub`'s tracked files, and calls `recursive=false` on
    // `Projects/Sub`! (Note: `Projects/Sub` has 2 deleted files, so to exercise the per-item
    // `recursive=false` path on `fld-sub` specifically, add a `BoxItemId` rule or keep only 1
    // deleted file in `Sub` — wait: let's add a `BoxItemId` exclusion rule for `fld-secret` too,
    // just like real selective-sync deselect does, OR verify both!)
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "fld-secret")
        .unwrap();

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(
        matches!(
            rep,
            SyncRunReport::Completed {
                remote_deletes: 3,
                ..
            }
        ),
        "expected only the 3 tracked files to be deleted on Box while both protected/non-empty folders are preserved, got {rep:?}"
    );
    assert_eq!(
        store.count_tracked_items_for_root(root.id).unwrap(),
        0,
        "all locally deleted items must be cleanly untracked after preserving non-empty/protected Box folders"
    );
}
