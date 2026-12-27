use super::*;

#[tokio::test]
async fn test_low_freq_clone_live_events_and_strict_deselect_with_vacuum() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, mut root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);

    // Mark LowFreqClone local scan as recent, and put an untracked local file on disk
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    root = store.get_sync_root(root.id).unwrap().unwrap();
    fs::write(sync_dir.join("unscanned_local.txt"), b"local draft").unwrap();
    store.set_event_stream_position("100").unwrap();

    let remote_bytes = b"live-from-events";
    let remote_sha1 = hex::encode(Sha1::digest(remote_bytes));

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "101",
            "entries": [{
                "event_id": "ev-1",
                "event_type": "ITEM_CREATE",
                "source": { "id": "f-ev-1", "type": "file", "name": "remote_new.txt" }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "101"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "101",
            "entries": []
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "f-ev-1",
                    "type": "file",
                    "name": "remote_new.txt",
                    "size": remote_bytes.len(),
                    "sha1": remote_sha1,
                    "etag": "ev1"
                },
                { "id": "wl-1", "type": "web_link", "name": "CourseLink" },
                { "id": "bn-1", "type": "file", "name": "Meeting.boxnote" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f-ev-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_bytes.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    // LowFreqClone live event apply must NOT upload unscanned_local.txt
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let ev_report = engine.apply_remote_events(&root).await.unwrap();
    assert!(matches!(
        ev_report,
        SyncRunReport::Completed {
            downloads: 1,
            uploads: 0,
            ..
        }
    ));
    assert_eq!(
        fs::read(sync_dir.join("remote_new.txt")).unwrap(),
        remote_bytes
    );
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("101")
    );
    // Virtual items must never enter SQLite
    assert!(store.get_tracked_item_by_box_id("wl-1").unwrap().is_none());
    assert!(store.get_tracked_item_by_box_id("bn-1").unwrap().is_none());

    // Strict Dropbox-style deselect test on a subtree with dirty edit + clean file
    let proj_dir = sync_dir.join("Projects");
    fs::create_dir_all(&proj_dir).unwrap();
    let file_a = proj_dir.join("a.txt");
    fs::write(&file_a, b"v1").unwrap();
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "fld-proj".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Projects".to_string(),
            name: "Projects".to_string(),
            size: 0,
            sha1: None,
            etag: Some("ep1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();
    store
        .upsert_tracked_item(&tracked_from_local_file(
            &root,
            "f-proj-a",
            "Projects/a.txt",
            &file_a,
            b"v1",
            "ea1",
        ))
        .unwrap();

    // Modify a.txt locally -> AbortIfDirty refuses deselect
    fs::write(&file_a, b"unsynced local edit").unwrap();
    let abort_err = engine
        .deselect_subtree_strict(&root, "Projects", DeselectDirtyPolicy::AbortIfDirty)
        .await
        .unwrap_err();
    assert!(matches!(abort_err, ReconcileError::DirtyLocalEdits { .. }));
    assert!(file_a.exists());

    // UploadDirtyThenRemove uploads dirty edit first, never calls Box DELETE, deletes local disk, vacuums DB
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-proj-a/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-proj-a",
                "type": "file",
                "name": "a.txt",
                "size": 19,
                "etag": "ea2"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let deselect_rep = engine
        .deselect_subtree_strict(
            &root,
            "Projects",
            DeselectDirtyPolicy::UploadDirtyThenRemove,
        )
        .await
        .unwrap();
    assert_eq!(deselect_rep.deleted_items, 2);
    assert!(!proj_dir.exists());
    assert!(store
        .list_tracked_items_under_prefix(root.id, "Projects")
        .unwrap()
        .is_empty());

    // Ensure `.git` is synced by default unless listed in `.boxignore`
    let git_dir = sync_dir.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let default_scan = scan_local_tree(&sync_dir, &IgnoreFilter::empty()).unwrap();
    assert!(default_scan.iter().any(|e| e.rel_path == ".git/HEAD"));

    // And remote fetch skips excluded `Projects` completely
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-proj", "type": "folder", "name": "Projects", "etag": "ep1" },
                { "id": "f-ev-1", "type": "file", "name": "remote_new.txt", "size": 16, "etag": "ev1" }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-proj/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let exclusions = store.list_exclusion_rules(root.id).unwrap();
    let ignore = IgnoreFilter::load_from_root(&sync_dir, &exclusions);
    let remote_after = fetch_remote_tree(&make_client(&server), "0", &ignore)
        .await
        .unwrap();
    assert_eq!(remote_after.len(), 1);
    assert_eq!(remote_after[0].rel_path, "remote_new.txt");
}

#[tokio::test]
async fn test_multipage_events_drain_and_circuit_breaker_preserves_cursor() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);
    store.set_event_stream_position("200").unwrap();

    // Two pages of events
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "201",
            "entries": [{ "event_id": "e1", "event_type": "ITEM_CREATE" }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "201"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "202",
            "entries": [{ "event_id": "e2", "event_type": "ITEM_CREATE" }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "202"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "202",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    let remote_bytes = b"page2-file";
    let sha1 = hex::encode(Sha1::digest(remote_bytes));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-page2",
                "type": "file",
                "name": "page2.txt",
                "size": remote_bytes.len(),
                "sha1": sha1,
                "etag": "e1"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-page2/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_bytes.as_slice()))
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.apply_remote_events(&root).await.unwrap();
    assert!(matches!(rep, SyncRunReport::Completed { downloads: 1, .. }));
    assert_eq!(fs::read(sync_dir.join("page2.txt")).unwrap(), remote_bytes);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("202")
    );

    // Now test circuit breaker preserves cursor when an ActiveTwoWay root trips >50 deletes
    let tmp2 = TempDir::new().unwrap();
    let (store2, root2, sync_dir2) = setup_root(&tmp2, SyncMode::ActiveTwoWay);
    store2.set_event_stream_position("300").unwrap();
    let mut remote_entries = Vec::new();
    for i in 0..51 {
        let name = format!("cb_{i:02}.txt");
        let p = sync_dir2.join(&name);
        fs::write(&p, b"x").unwrap();
        let item = tracked_from_local_file(&root2, &format!("cb-{i}"), &name, &p, b"x", "e1");
        store2.upsert_tracked_item(&item).unwrap();
        fs::remove_file(&p).unwrap();
        remote_entries.push(serde_json::json!({
            "id": format!("cb-{i}"),
            "type": "file",
            "name": name,
            "size": 1,
            "sha1": item.sha1,
            "etag": "e1"
        }));
    }

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "300"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "301",
            "entries": [{ "event_id": "e3", "event_type": "ITEM_CREATE" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "301"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "301",
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": remote_entries
        })))
        .mount(&server)
        .await;

    let engine2 = make_engine(&server, store2.clone(), test_policy());
    let rep2 = engine2.apply_remote_events(&root2).await.unwrap();
    assert!(matches!(rep2, SyncRunReport::CircuitBreakerTripped { .. }));
    assert_eq!(
        store2.event_stream_position().unwrap().as_deref(),
        Some("300")
    );
}

#[tokio::test]
async fn test_reconcile_local_subtrees_single_subfolder_edit_never_lists_or_touches_siblings() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let dir_a = sync_dir.join("sub_a");
    let dir_b = sync_dir.join("sub_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let file_a = dir_a.join("note.txt");
    let file_b = dir_b.join("sibling_huge.bin");
    fs::write(&file_a, b"v1-note").unwrap();
    fs::write(&file_b, b"sibling-v1").unwrap();

    for (box_id, rel, name, dir_path) in [
        ("fld-a", "sub_a", "sub_a", &dir_a),
        ("fld-b", "sub_b", "sub_b", &dir_b),
    ] {
        let (dev, ino) = dev_ino_for_path(dir_path);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: name.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: dev,
                local_ino: ino,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }

    let mut base_a =
        tracked_from_local_file(&root, "f-a", "sub_a/note.txt", &file_a, b"v1-note", "ea1");
    base_a.parent_box_id = Some("fld-a".to_string());
    store.upsert_tracked_item(&base_a).unwrap();

    let mut base_b = tracked_from_local_file(
        &root,
        "f-b",
        "sub_b/sibling_huge.bin",
        &file_b,
        b"sibling-v1",
        "eb1",
    );
    base_b.parent_box_id = Some("fld-b".to_string());
    store.upsert_tracked_item(&base_b).unwrap();

    // Edit note.txt in sub_a AND also modify sibling_huge.bin in sub_b (if sub_b were scanned it would upload!).
    let new_a = b"v2-updated-note";
    fs::write(&file_a, new_a).unwrap();
    fs::write(&file_b, b"sibling-dirty-should-not-be-scanned").unwrap();

    // Root "0" and sibling "fld-b" MUST NOT be listed!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-b/content"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // ONLY fld-a is listed and f-a is uploaded!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-a",
                "type": "file",
                "name": "note.txt",
                "size": 7,
                "sha1": base_a.sha1,
                "etag": "ea1",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-a/content"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-a",
                "type": "file",
                "name": "note.txt",
                "size": new_a.len(),
                "sha1": hex::encode(Sha1::digest(new_a)),
                "etag": "ea2",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine
        .reconcile_local_subtrees(&root, &["sub_a".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep,
        SyncRunReport::Completed {
            uploads: 1,
            downloads: 0,
            ..
        }
    ));
    assert_eq!(
        store
            .get_tracked_item_by_box_id("f-a")
            .unwrap()
            .unwrap()
            .etag
            .as_deref(),
        Some("ea2")
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("f-b")
            .unwrap()
            .unwrap()
            .etag
            .as_deref(),
        Some("eb1")
    );
}

#[tokio::test]
async fn test_reconcile_local_subtrees_cross_subfolder_move_and_safety_guard() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let dir_a = sync_dir.join("sub_a");
    let dir_b = sync_dir.join("sub_b");
    let dir_c = sync_dir.join("sub_c");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_c).unwrap();

    for (box_id, rel, dir_path) in [
        ("fld-a", "sub_a", &dir_a),
        ("fld-b", "sub_b", &dir_b),
        ("fld-c", "sub_c", &dir_c),
    ] {
        let (dev, ino) = dev_ino_for_path(dir_path);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: rel.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: dev,
                local_ino: ino,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }

    let payload = b"8gb-simulated-dataset-payload";
    let path_a = dir_a.join("big.bin");
    fs::write(&path_a, payload).unwrap();
    let mut base_big =
        tracked_from_local_file(&root, "f-big", "sub_a/big.bin", &path_a, payload, "e1");
    base_big.parent_box_id = Some("fld-a".to_string());
    store.upsert_tracked_item(&base_big).unwrap();

    // Part 1: Cross-subfolder `mv sub_a/big.bin sub_b/big.bin` with dirty_prefixes = ["sub_a", "sub_b"].
    // Must execute ONE PUT without listing root "0" or untouched sibling "fld-c", and zero uploads/deletes!
    let path_b = dir_b.join("big.bin");
    fs::rename(&path_a, &path_b).unwrap();

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-c/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": payload.len(),
                "sha1": base_big.sha1,
                "etag": "e1",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/f-big"))
        .respond_with(|req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["parent"]["id"], "fld-b");
            assert_eq!(body["name"], "big.bin");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": 29,
                "sha1": hex::encode(Sha1::digest(b"8gb-simulated-dataset-payload")),
                "etag": "e2",
                "parent": { "id": "fld-b", "type": "folder" }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-big"))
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
    let rep1 = engine
        .reconcile_local_subtrees(&root, &["sub_a".to_string(), "sub_b".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep1,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            remote_deletes: 0,
            ..
        }
    ));
    assert_eq!(
        store
            .get_tracked_item_by_box_id("f-big")
            .unwrap()
            .unwrap()
            .rel_path,
        "sub_b/big.bin"
    );

    // Part 2: Cross-folder move safety guard when ONLY source prefix ["sub_b"] is passed
    // after `mv sub_b/big.bin sub_c/big.bin` (destination sub_c was NOT in dirty_prefixes!).
    // Must detect moved inode, fall back to full root scan, and execute ONE PUT with ZERO DELETE!
    server.reset().await;
    let path_c = dir_c.join("big.bin");
    fs::rename(&path_b, &path_c).unwrap();

    // Local-first delta fallback MUST NOT crawl untouched Box root "0" or untouched sibling "sub_a"!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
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
            "entries": [{
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": payload.len(),
                "sha1": base_big.sha1,
                "etag": "e2",
                "parent": { "id": "fld-b", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-big"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "f-big",
            "type": "file",
            "name": "big.bin",
            "size": payload.len(),
            "sha1": base_big.sha1,
            "etag": "e2",
            "item_status": "active",
            "parent": { "id": "fld-b", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-c/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/files/f-big"))
        .respond_with(|req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["parent"]["id"], "fld-c");
            assert_eq!(body["name"], "big.bin");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": 29,
                "sha1": hex::encode(Sha1::digest(b"8gb-simulated-dataset-payload")),
                "etag": "e3",
                "parent": { "id": "fld-c", "type": "folder" }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-big"))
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

    let rep2 = engine
        .reconcile_local_subtrees(&root, &["sub_b".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep2,
        SyncRunReport::Completed {
            remote_moves: 1,
            uploads: 0,
            remote_deletes: 0,
            ..
        }
    ));
    assert_eq!(
        store
            .get_tracked_item_by_box_id("f-big")
            .unwrap()
            .unwrap()
            .rel_path,
        "sub_c/big.bin"
    );

    // Part 3: Genuine deletion (`rm sub_c/big.bin`) with ["sub_c"] deletes remotely without listing siblings!
    server.reset().await;
    fs::remove_file(&path_c).unwrap();
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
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
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-c/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-big",
                "type": "file",
                "name": "big.bin",
                "size": payload.len(),
                "sha1": base_big.sha1,
                "etag": "e3",
                "parent": { "id": "fld-c", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/f-big"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let rep3 = engine
        .reconcile_local_subtrees(&root, &["sub_c".to_string()])
        .await
        .unwrap();
    assert!(matches!(
        rep3,
        SyncRunReport::Completed {
            remote_deletes: 1,
            ..
        }
    ));
    assert!(store.get_tracked_item_by_box_id("f-big").unwrap().is_none());
}

#[tokio::test]
async fn test_apply_remote_events_skips_unselected_folders_and_scopes_affected_folder() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);

    let dir_a = sync_dir.join("sub_a");
    let dir_b = sync_dir.join("sub_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    for (box_id, rel, dir_path) in [("fld-a", "sub_a", &dir_a), ("fld-b", "sub_b", &dir_b)] {
        let (dev, ino) = dev_ino_for_path(dir_path);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: rel.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: dev,
                local_ino: ino,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }
    store.set_event_stream_position("500").unwrap();

    // 1. Events strictly inside an unselected Box folder ("unselected-999") -> ZERO folder listings!
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "500"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "501",
            "entries": [
                {
                    "event_id": "ev-unselected-1",
                    "event_type": "ITEM_UPLOAD",
                    "source": {
                        "id": "f-unselected-1",
                        "type": "file",
                        "name": "other.pdf",
                        "parent": { "id": "unselected-999", "type": "folder" }
                    }
                },
                {
                    "event_id": "ev-comment-1",
                    "event_type": "COMMENT_CREATE",
                    "source": { "id": "c-1", "type": "comment" }
                }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "501"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "501",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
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
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let reports1 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(reports1.is_empty(), "untouched roots must be skipped");
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("501")
    );

    // 2. Event inside tracked subfolder `fld-a` -> ONLY `fld-a` is listed (0 calls to `0` or `fld-b`)!
    server.reset().await;
    let fresh_bytes = b"fresh-in-sub-a";
    let fresh_sha1 = hex::encode(Sha1::digest(fresh_bytes));
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "501"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "502",
            "entries": [{
                "event_id": "ev-sub-a-1",
                "event_type": "ITEM_CREATE",
                "source": {
                    "id": "f-fresh-a",
                    "type": "file",
                    "name": "fresh.txt",
                    "parent": { "id": "fld-a", "type": "folder" }
                }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "502"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "502",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-fresh-a",
                "type": "file",
                "name": "fresh.txt",
                "size": fresh_bytes.len(),
                "sha1": fresh_sha1,
                "etag": "efresh1",
                "content_modified_at": "2024-07-04T12:00:00Z",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-fresh-a/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(fresh_bytes.as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let reports2 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert_eq!(reports2.len(), 1);
    assert!(matches!(
        reports2[0].1,
        SyncRunReport::Completed { downloads: 1, .. }
    ));
    assert_eq!(fs::read(dir_a.join("fresh.txt")).unwrap(), fresh_bytes);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("502")
    );

    // 3. Folder-tree rename (`ITEM_RENAME` on `fld-b`) falls back cleanly to full `fetch_remote_tree`!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "502"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "503",
            "entries": [{
                "event_id": "ev-fld-rename",
                "event_type": "ITEM_RENAME",
                "source": {
                    "id": "fld-b",
                    "type": "folder",
                    "name": "sub_b_renamed",
                    "parent": { "id": "0", "type": "folder" }
                }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "503"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "503",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-a", "type": "folder", "name": "sub_a", "etag": "ef1" },
                { "id": "fld-b", "type": "folder", "name": "sub_b_renamed", "etag": "ef2" }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-fresh-a",
                "type": "file",
                "name": "fresh.txt",
                "size": fresh_bytes.len(),
                "sha1": fresh_sha1,
                "etag": "efresh1",
                "content_modified_at": "2024-07-04T12:00:00Z",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let reports3 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert_eq!(reports3.len(), 1);
    assert!(matches!(
        reports3[0].1,
        SyncRunReport::Completed { local_moves: 1, .. }
    ));
    assert!(!dir_b.exists());
    assert!(sync_dir.join("sub_b_renamed").is_dir());
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("503")
    );
}

#[tokio::test]
async fn test_remote_events_in_excluded_subfolders_skip_full_crawl_and_nested_new_folders_scope_to_anchor(
) {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::LowFreqClone);

    let dir_a = sync_dir.join("sub_a");
    let dir_b = sync_dir.join("sub_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    for (box_id, rel, dir_path) in [("fld-a", "sub_a", &dir_a), ("fld-b", "sub_b", &dir_b)] {
        let (dev, ino) = dev_ino_for_path(dir_path);
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: rel.to_string(),
                name: rel.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: dev,
                local_ino: ino,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }

    // Register top-level and nested selective-sync exclusion rules on root "0".
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "excl-top-id")
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "ExcludedTop")
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "sub_a/ExcludedNested")
        .unwrap();
    store.set_event_stream_position("900").unwrap();

    // 1. Events inside excluded subfolders (with root "0" in `path_collection`) plus structural
    //    folder rename/trash on an excluded top-level folder -> ZERO folder listing calls!
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "900"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "901",
            "entries": [
                {
                    "event_id": "ev-excl-deep-file",
                    "event_type": "ITEM_UPLOAD",
                    "source": {
                        "id": "f-excl-1",
                        "type": "file",
                        "name": "secret.bin",
                        "parent": { "id": "excl-child-1", "type": "folder", "name": "Nested" },
                        "path_collection": {
                            "entries": [
                                { "id": "0", "type": "folder", "name": "All Files" },
                                { "id": "excl-top-id", "type": "folder", "name": "ExcludedTop" },
                                { "id": "excl-child-1", "type": "folder", "name": "Nested" }
                            ]
                        }
                    }
                },
                {
                    "event_id": "ev-excl-top-rename",
                    "event_type": "ITEM_RENAME",
                    "source": {
                        "id": "excl-top-id",
                        "type": "folder",
                        "name": "ExcludedTopRenamed",
                        "parent": { "id": "0", "type": "folder", "name": "All Files" },
                        "path_collection": {
                            "entries": [
                                { "id": "0", "type": "folder", "name": "All Files" }
                            ]
                        }
                    }
                },
                {
                    "event_id": "ev-excl-nested-rel",
                    "event_type": "ITEM_CREATE",
                    "source": {
                        "id": "f-excl-2",
                        "type": "file",
                        "name": "report.pdf",
                        "parent": { "id": "excl-nested-leaf", "type": "folder", "name": "Deep" },
                        "path_collection": {
                            "entries": [
                                { "id": "0", "type": "folder", "name": "All Files" },
                                { "id": "fld-a", "type": "folder", "name": "sub_a" },
                                { "id": "excl-nested-mid", "type": "folder", "name": "ExcludedNested" },
                                { "id": "excl-nested-leaf", "type": "folder", "name": "Deep" }
                            ]
                        }
                    }
                }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "901"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "901",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    for forbidden in ["0", "fld-a", "fld-b"] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/{forbidden}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep1 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(
        rep1.is_empty(),
        "events inside excluded folders must never trigger root or folder sync"
    );
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("901")
    );

    // 2. Event inside a newly created non-excluded nested subfolder under `fld-a` (`sub_a`) ->
    //    scopes strictly to deepest tracked ancestor `fld-a` and fetches ONLY the new subtree
    //    (0 calls to root `0` or sibling `fld-b`)!
    server.reset().await;
    let note_bytes = b"nested-new-folder-note";
    let note_sha1 = hex::encode(Sha1::digest(note_bytes));
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "901"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "902",
            "entries": [{
                "event_id": "ev-new-nested-file",
                "event_type": "ITEM_UPLOAD",
                "source": {
                    "id": "f-nested-note",
                    "type": "file",
                    "name": "note.txt",
                    "parent": { "id": "fld-grandchild", "type": "folder", "name": "grandchild" },
                    "path_collection": {
                        "entries": [
                            { "id": "0", "type": "folder", "name": "All Files" },
                            { "id": "fld-a", "type": "folder", "name": "sub_a" },
                            { "id": "fld-new-child", "type": "folder", "name": "new_child" },
                            { "id": "fld-grandchild", "type": "folder", "name": "grandchild" }
                        ]
                    }
                }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "902"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "902",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    for forbidden in ["0", "fld-b"] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/{forbidden}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-new-child",
                "type": "folder",
                "name": "new_child",
                "etag": "e-nc",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-new-child/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-grandchild",
                "type": "folder",
                "name": "grandchild",
                "etag": "e-gc",
                "parent": { "id": "fld-new-child", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-grandchild/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "f-nested-note",
                "type": "file",
                "name": "note.txt",
                "size": note_bytes.len(),
                "sha1": note_sha1,
                "etag": "e-note",
                "parent": { "id": "fld-grandchild", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-nested-note/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "e-note")
                .set_body_bytes(note_bytes.to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let rep2 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert_eq!(rep2.len(), 1);
    assert_eq!(
        fs::read(sync_dir.join("sub_a/new_child/grandchild/note.txt")).unwrap(),
        note_bytes
    );
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("902")
    );

    // 3. Non-structural ITEM_MODIFY on already-tracked folder `fld-a` must NOT crawl root `0`
    //    or sibling `fld-b`!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "902"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "903",
            "entries": [{
                "event_id": "ev-tracked-folder-mod",
                "event_type": "ITEM_MODIFY",
                "source": {
                    "id": "fld-a",
                    "type": "folder",
                    "name": "sub_a",
                    "parent": { "id": "0", "type": "folder", "name": "All Files" }
                }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "903"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "903",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    for forbidden in ["0", "fld-b", "fld-new-child", "fld-grandchild"] {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/{forbidden}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "fld-new-child",
                "type": "folder",
                "name": "new_child",
                "etag": "e-nc",
                "parent": { "id": "fld-a", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let rep3 = engine
        .apply_remote_events_for_roots(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert_eq!(rep3.len(), 1);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("903")
    );
}

#[tokio::test]
async fn test_reconcile_subtree_from_box_hydrates_only_target_without_crawling_siblings() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);
    fs::create_dir_all(root_dir.join("UntouchedSibling")).unwrap();

    // Seed an already-tracked sibling folder that MUST NOT be listed during subtree hydration.
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "fld-untouched".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            rel_path: "UntouchedSibling".to_string(),
            name: "UntouchedSibling".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            sha1: None,
            etag: Some("e-u".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();

    // UntouchedSibling must receive ZERO Box API calls!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-untouched/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let doc_bytes = b"scoped-folder-doc";
    let doc_sha1 = hex::encode(Sha1::digest(doc_bytes));
    let single_bytes = b"scoped-single-file";
    let single_sha1 = hex::encode(Sha1::digest(single_bytes));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "fld-untouched",
                    "type": "folder",
                    "name": "UntouchedSibling",
                    "etag": "e-u",
                    "parent": { "id": "0", "type": "folder" }
                },
                {
                    "id": "fld-wanted",
                    "type": "folder",
                    "name": "Wanted",
                    "etag": "e-w",
                    "parent": { "id": "0", "type": "folder" }
                },
                {
                    "id": "file-single",
                    "type": "file",
                    "name": "Single.txt",
                    "size": single_bytes.len(),
                    "sha1": single_sha1,
                    "etag": "e-s",
                    "parent": { "id": "0", "type": "folder" }
                }
            ]
        })))
        .expect(2)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-wanted/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-wanted-doc",
                "type": "file",
                "name": "doc.txt",
                "size": doc_bytes.len(),
                "sha1": doc_sha1,
                "etag": "e-wd",
                "parent": { "id": "fld-wanted", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file-wanted-doc/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(doc_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file-single/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(single_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());

    // 1. Hydrate strictly the `Wanted` subfolder -> downloads `Wanted/doc.txt`, does not download
    //    `Single.txt` or list `UntouchedSibling`!
    let rep_dir = engine
        .reconcile_subtree_from_box(&root, "Wanted", true)
        .await
        .unwrap();
    assert!(matches!(
        rep_dir,
        SyncRunReport::Completed { downloads: 1, .. }
    ));
    assert_eq!(
        fs::read(root_dir.join("Wanted/doc.txt")).unwrap(),
        doc_bytes
    );
    assert!(!root_dir.join("Single.txt").exists());

    // 2. Hydrate strictly the single top-level file `Single.txt` -> downloads ONLY `Single.txt`!
    let rep_file = engine
        .reconcile_subtree_from_box(&root, "Single.txt", true)
        .await
        .unwrap();
    assert!(matches!(
        rep_file,
        SyncRunReport::Completed { downloads: 1, .. }
    ));
    assert_eq!(fs::read(root_dir.join("Single.txt")).unwrap(), single_bytes);
}

#[tokio::test]
async fn test_untracked_remote_item_trash_without_parent_skips_full_crawl_and_advances_cursor() {
    let tmp = TempDir::new().unwrap();
    let (store, root, _sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);
    store.set_event_stream_position("pos-100").unwrap();

    // Box strips `parent` and `path_collection` from `ITEM_TRASH` events inside a deleted folder.
    // Because none of these `box_id`s are tracked locally, `apply_remote_events` MUST treat them
    // as no-ops (0 folder listings) and advance `event_stream_position` cleanly to `pos-200`.
    let mut entries = Vec::new();
    for i in 0..25 {
        entries.push(serde_json::json!({
            "event_id": format!("ev-folder-{i}"),
            "event_type": "ITEM_TRASH",
            "source": {
                "id": format!("trashed-fld-{i}"),
                "type": "folder",
                "name": format!("DeletedSub_{i}")
            }
        }));
        entries.push(serde_json::json!({
            "event_id": format!("ev-file-{i}"),
            "event_type": "ITEM_TRASH",
            "source": {
                "id": format!("trashed-file-{i}"),
                "type": "file",
                "name": format!("deleted_{i}.csv")
            }
        }));
    }

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "pos-100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "pos-200",
            "entries": entries
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "pos-200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "pos-200",
            "entries": []
        })))
        .mount(&server)
        .await;
    // Full-root Box crawl MUST NOT be triggered!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.apply_remote_events(&root).await.unwrap();
    assert_eq!(rep, SyncRunReport::empty_completed());
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("pos-200")
    );
}

#[tokio::test]
async fn test_event_stream_page_cap_classifies_incrementally_without_full_root_crawl_and_signals_more_pages(
) {
    let tmp = TempDir::new().unwrap();
    let (store, root, _sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    // Exclude the noisy shared folder generating 55 small pages of Box events.
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "noisy-excl-folder")
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "NoisyShared")
        .unwrap();
    store.set_event_stream_position("p0").unwrap();

    let server = MockServer::start().await;
    for p in 0..55 {
        let cur = format!("p{p}");
        let next = format!("p{}", p + 1);
        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .and(query_param("stream_position", cur.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "next_stream_position": next,
                "entries": [{
                    "event_id": format!("ev-p{p}"),
                    "event_type": "ITEM_UPLOAD",
                    "source": {
                        "id": format!("f-excl-{p}"),
                        "type": "file",
                        "name": format!("batch_{p}.txt"),
                        "parent": { "id": "noisy-excl-folder", "type": "folder", "name": "NoisyShared" },
                        "path_collection": {
                            "entries": [
                                { "id": "0", "type": "folder", "name": "All Files" },
                                { "id": "noisy-excl-folder", "type": "folder", "name": "NoisyShared" }
                            ]
                        }
                    }
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .and(query_param("stream_position", "p55"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "p55",
            "entries": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Must NEVER escalate to a full-root Box folder crawl when hitting MAX_EVENT_PAGES!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());

    // Batch 1 drains pages 0..50, skips excluded events with 0 folder API calls, advances cursor to p50,
    // and sets `has_more_pages = true` without triggering `full_invalidation`.
    let out1 = engine
        .consume_remote_events(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(out1.reports.is_empty());
    assert_eq!(out1.events.len(), 50);
    assert!(!out1.full_invalidation);
    assert!(out1.has_more_pages);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("p50")
    );

    // Batch 2 drains remaining pages 50..55, advances cursor to p55, and settles with `has_more_pages = false`.
    let out2 = engine
        .consume_remote_events(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(out2.reports.is_empty());
    assert_eq!(out2.events.len(), 5);
    assert!(!out2.full_invalidation);
    assert!(!out2.has_more_pages);
    assert_eq!(
        store.event_stream_position().unwrap().as_deref(),
        Some("p55")
    );
}

#[tokio::test]
async fn test_scoped_sync_with_shallow_dirs_skips_untouched_nested_subfolders() {
    let tmp = TempDir::new().unwrap();
    let (store, root, root_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let proj_dir = root_dir.join("Project");
    fs::create_dir_all(&proj_dir).unwrap();
    let notes_path = proj_dir.join("notes.md");
    let v1 = b"initial project notes";
    fs::write(&notes_path, v1).unwrap();

    let now = format_utc(Utc::now());
    let mtime_of = |p: &Path| -> i64 {
        fs::metadata(p)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i64
    };

    let mut seeded: Vec<TrackedItem> = vec![
        TrackedItem {
            box_id: "fld-proj".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Project".to_string(),
            name: "Project".to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_of(&proj_dir)),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "file-notes".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-proj".to_string()),
            item_type: ItemType::File,
            rel_path: "Project/notes.md".to_string(),
            name: "notes.md".to_string(),
            size: v1.len() as i64,
            sha1: Some(hex::encode(Sha1::digest(v1))),
            etag: Some("etag-notes-1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_of(&notes_path)),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
    ];

    let mut sub_entries_json = Vec::new();
    for s in 0..8 {
        let sub_name = format!("Sub_{s:02}");
        let sub_rel = format!("Project/{sub_name}");
        let sub_id = format!("fld-sub-{s:02}");
        let sub_dir = root_dir.join(&sub_rel);
        fs::create_dir_all(&sub_dir).unwrap();
        let child_file = sub_dir.join("data.txt");
        let child_bytes = format!("clean-child-{s}").into_bytes();
        fs::write(&child_file, &child_bytes).unwrap();

        sub_entries_json.push(serde_json::json!({
            "type": "folder",
            "id": sub_id,
            "name": sub_name,
            "etag": "1",
            "parent": { "id": "fld-proj", "type": "folder" }
        }));
        seeded.push(TrackedItem {
            box_id: sub_id.clone(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-proj".to_string()),
            item_type: ItemType::Folder,
            rel_path: sub_rel.clone(),
            name: sub_name,
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_of(&sub_dir)),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
        seeded.push(TrackedItem {
            box_id: format!("file-sub-{s:02}"),
            sync_root_id: root.id,
            parent_box_id: Some(sub_id),
            item_type: ItemType::File,
            rel_path: format!("{sub_rel}/data.txt"),
            name: "data.txt".to_string(),
            size: child_bytes.len() as i64,
            sha1: Some(hex::encode(Sha1::digest(&child_bytes))),
            etag: Some("1".to_string()),
            remote_modified_at: Some(now.clone()),
            local_mtime_ns: Some(mtime_of(&child_file)),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&seeded).unwrap();

    // Edit `Project/notes.md` while leaving all 8 nested subfolders untouched.
    let v2 = b"updated project notes without touching child trees";
    fs::write(&notes_path, v2).unwrap();
    let v2_sha1 = hex::encode(Sha1::digest(v2));

    let server = MockServer::start().await;
    let mut proj_entries = sub_entries_json;
    proj_entries.push(serde_json::json!({
        "type": "file",
        "id": "file-notes",
        "name": "notes.md",
        "etag": "etag-notes-2",
        "sha1": v2_sha1,
        "size": v2.len(),
        "parent": { "id": "fld-proj", "type": "folder" }
    }));

    // Pass A (`shallow_dirs = ["Project"]`): narrows directly to `Project/notes.md` via O(1)
    // `GET /2.0/files/file-notes` without listing ANY folder!
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-notes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "type": "file",
            "id": "file-notes",
            "name": "notes.md",
            "etag": "etag-notes-1",
            "sha1": hex::encode(Sha1::digest(v1)),
            "size": v1.len(),
            "item_status": "active",
            "parent": { "id": "fld-proj", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Pass B (deep `prefixes = ["Project"]`): lists `fld-proj` once while pruning all 8 clean
    // nested subfolders (`fld-sub-00..07`)!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-proj/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": proj_entries.len(),
            "entries": proj_entries
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Forbid ANY Box API folder-items call to `0` or to ANY untouched child subfolder `fld-sub-00..07`!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    for s in 0..8 {
        Mock::given(method("GET"))
            .and(path(format!("/2.0/folders/fld-sub-{s:02}/items")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }

    let v3 = b"third revision via deep prefix with child subfolder pruning";
    let v3_sha1 = hex::encode(Sha1::digest(v3));
    let upload_calls = Arc::new(AtomicUsize::new(0));
    let upload_calls_srv = Arc::clone(&upload_calls);
    let v2_sha1_srv = v2_sha1.clone();
    let v3_sha1_srv = v3_sha1.clone();
    let v2_len = v2.len();
    let v3_len = v3.len();
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/file-notes/content"))
        .respond_with(move |_req: &Request| {
            let call = upload_calls_srv.fetch_add(1, Ordering::SeqCst);
            let (etag, sha, sz) = if call == 0 {
                ("etag-notes-2", v2_sha1_srv.as_str(), v2_len)
            } else {
                ("etag-notes-3", v3_sha1_srv.as_str(), v3_len)
            };
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": "file-notes",
                    "name": "notes.md",
                    "etag": etag,
                    "sha1": sha,
                    "size": sz,
                    "parent": { "id": "fld-proj", "type": "folder" }
                }]
            }))
        })
        .expect(2)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep_shallow = engine
        .reconcile_local_scoped_with_shallow_dirs(
            &root,
            &[],
            &["Project".to_string()],
            false,
            None,
            None,
        )
        .await
        .unwrap();

    match rep_shallow {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
        other => panic!("expected Completed, got {other:?}"),
    }

    fs::write(&notes_path, v3).unwrap();
    let rep_deep = engine
        .reconcile_local_scoped_with_hooks(&root, &["Project".to_string()], false, None, None)
        .await
        .unwrap();
    match rep_deep {
        SyncRunReport::Completed { uploads, .. } => assert_eq!(uploads, 1),
        other => panic!("expected Completed, got {other:?}"),
    }
    assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 18);
}

#[tokio::test]
async fn test_scoped_remote_events_fallback_downloads_remote_changes_and_preserves_warnings() {
    let tmp = TempDir::new().unwrap();
    let (store, root, sync_dir) = setup_root(&tmp, SyncMode::ActiveTwoWay);

    let sub_dir = sync_dir.join("Sub");
    let other_dir = sync_dir.join("Other");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    // Create `Sub/moved.txt`, record its `(dev, ino)` in SQLite, then move it locally to
    // `Other/moved.txt` so scoped reconciliation on `Sub` triggers `should_fallback_for_scoped_deletes`.
    let moved_bytes = b"moved-across-folders-content";
    let moved_sha1 = hex::encode(Sha1::digest(moved_bytes));
    let src_path = sub_dir.join("moved.txt");
    fs::write(&src_path, moved_bytes).unwrap();
    let (m_dev, m_ino) = dev_ino_for_path(&src_path);
    let m_mtime = fs::symlink_metadata(&src_path)
        .ok()
        .and_then(|m| openboxsync_core::transfers::metadata_mtime_ns(&m));
    let dst_path = other_dir.join("moved.txt");
    fs::rename(&src_path, &dst_path).unwrap();

    let now = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-sub".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Sub".to_string(),
                name: "Sub".to_string(),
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
            },
            TrackedItem {
                box_id: "fld-other".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Other".to_string(),
                name: "Other".to_string(),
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
            },
            TrackedItem {
                box_id: "file-moved".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-sub".to_string()),
                item_type: ItemType::File,
                rel_path: "Sub/moved.txt".to_string(),
                name: "moved.txt".to_string(),
                size: moved_bytes.len() as i64,
                sha1: Some(moved_sha1.clone()),
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: m_mtime,
                local_dev: m_dev,
                local_ino: m_ino,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();
    store
        .set_meta("event_stream_position", "pos-initial")
        .unwrap();

    // On POSIX, also create a trailing-space invalid filename inside `Other/` and verify
    // scoped remote events preserve `InvalidName` warnings instead of wiping them.
    #[cfg(not(windows))]
    {
        fs::write(other_dir.join("bad_name "), b"invalid-trailing-space").unwrap();
    }

    let remote_new_bytes = b"brand-new-remote-file-in-sub";
    let remote_new_sha1 = hex::encode(Sha1::digest(remote_new_bytes));

    let server = MockServer::start().await;
    // `/2.0/events` returns a remote ITEM_UPLOAD inside `Sub` (`fld-sub`).
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "next_stream_position": "pos-after-upload",
            "entries": [{
                "event_id": "evt-new-sub",
                "event_type": "ITEM_UPLOAD",
                "source": {
                    "id": "file-from-box",
                    "type": "file",
                    "name": "from_box.txt",
                    "parent": { "id": "fld-sub", "type": "folder" }
                }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                { "id": "fld-sub", "type": "folder", "name": "Sub", "etag": "1", "item_status": "active", "parent": { "id": "0", "type": "folder" } },
                { "id": "fld-other", "type": "folder", "name": "Other", "etag": "1", "item_status": "active", "parent": { "id": "0", "type": "folder" } }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "id": "file-moved", "type": "file", "name": "moved.txt",
                    "size": moved_bytes.len(), "sha1": moved_sha1, "etag": "1",
                    "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
                },
                {
                    "id": "file-from-box", "type": "file", "name": "from_box.txt",
                    "size": remote_new_bytes.len(), "sha1": remote_new_sha1, "etag": "1",
                    "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-other/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": []
        })))
        .mount(&server)
        .await;
    // Full reconciliation fallback must move `file-moved` from `fld-sub` -> `fld-other` AND
    // download `file-from-box` into `Sub/from_box.txt`!
    Mock::given(method("PUT"))
        .and(path("/2.0/files/file-moved"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "file-moved", "type": "file", "name": "moved.txt",
            "size": moved_bytes.len(), "sha1": moved_sha1, "etag": "2",
            "item_status": "active", "parent": { "id": "fld-other", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-from-box/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_new_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let engine = make_engine(&server, store.clone(), test_policy());
    let rep = engine.apply_remote_events(&root).await.unwrap();
    assert!(matches!(rep, SyncRunReport::Completed { .. }));
    assert_eq!(
        fs::read(sub_dir.join("from_box.txt")).unwrap(),
        remote_new_bytes,
        "scoped event fallback must run full remote+local reconcile so remote file is downloaded, not dropped"
    );
    assert_eq!(
        store
            .get_tracked_item_by_box_id("file-moved")
            .unwrap()
            .unwrap()
            .rel_path,
        "Other/moved.txt"
    );

    // On POSIX, verify a subsequent scoped event on `Other` preserves `InvalidName` warning for
    // `Other/bad_name ` instead of wiping it!
    #[cfg(not(windows))]
    {
        let rej_before = store
            .get_rejected_upload(root.id, "Other/bad_name ")
            .unwrap()
            .expect("full scan should record InvalidName warning for Other/bad_name ");
        assert_eq!(
            rej_before.reason,
            openboxsync_core::db::UploadRejectionReason::InvalidName
        );
        let scoped_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "next_stream_position": "pos-after-other",
                "entries": [{
                    "event_id": "evt-other-touch",
                    "event_type": "ITEM_MODIFY",
                    "source": {
                        "id": "file-moved",
                        "type": "file",
                        "name": "moved.txt",
                        "parent": { "id": "fld-other", "type": "folder" }
                    }
                }]
            })))
            .mount(&scoped_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/fld-other/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{
                    "id": "file-moved", "type": "file", "name": "moved.txt",
                    "size": moved_bytes.len(), "sha1": moved_sha1, "etag": "2",
                    "item_status": "active", "parent": { "id": "fld-other", "type": "folder" }
                }]
            })))
            .mount(&scoped_server)
            .await;
        let scoped_engine = make_engine(&scoped_server, store.clone(), test_policy());
        scoped_engine.apply_remote_events(&root).await.unwrap();
        let rej_after = store
            .get_rejected_upload(root.id, "Other/bad_name ")
            .unwrap()
            .expect("scoped remote event must preserve InvalidName rejection warning");
        assert_eq!(
            rej_after.reason,
            openboxsync_core::db::UploadRejectionReason::InvalidName
        );
    }

    // Verify `reconcile_subtree_from_box` on a readable subtree does NOT wipe a root-wide
    // `unreadable_scan_dirs` alert incident belonging to a sibling folder!
    // (The alert opens when the same folder cannot be read for the second time.)
    for _ in 0..2 {
        let problem = SkipProblem::NotReadable;
        store
            .note_skipped_path(root.id, "LockedSibling", problem, "locked", Utc::now())
            .unwrap();
    }
    let incidents_before = store.list_open_alert_incidents().unwrap();
    assert!(
        incidents_before.iter().any(|i| {
            i.kind == openboxsync_core::alerts::AlertIncidentKind::UnreadableScanDirs
                && i.sync_root_id == Some(root.id)
        }),
        "expected open unreadable_scan_dirs incident before subtree reconcile"
    );
    let subtree_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-sub", "type": "folder", "name": "Sub",
            "etag": "1", "item_status": "active",
            "parent": { "id": "0", "type": "folder" }
        })))
        .mount(&subtree_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [{
                "id": "file-from-box", "type": "file", "name": "from_box.txt",
                "size": remote_new_bytes.len(), "sha1": remote_new_sha1, "etag": "1",
                "item_status": "active", "parent": { "id": "fld-sub", "type": "folder" }
            }]
        })))
        .mount(&subtree_server)
        .await;
    let subtree_engine = make_engine(&subtree_server, store.clone(), test_policy());
    let _ = subtree_engine
        .reconcile_subtree_from_box(&root, "Sub", true)
        .await
        .unwrap();
    let incidents_after = store.list_open_alert_incidents().unwrap();
    assert!(
        incidents_after.iter().any(|i| {
            i.kind == openboxsync_core::alerts::AlertIncidentKind::UnreadableScanDirs
                && i.sync_root_id == Some(root.id)
        }),
        "scoped reconcile_subtree_from_box must NOT clear root-wide unreadable_scan_dirs alert"
    );
}
