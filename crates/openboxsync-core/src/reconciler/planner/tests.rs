use super::*;

mod step1_chain_tests {
    use super::*;

    fn mk_baseline_file(box_id: &str, rel_path: &str, sha1: &str) -> TrackedItem {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        TrackedItem {
            box_id: box_id.to_string(),
            sync_root_id: 1,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: rel_path.to_string(),
            name,
            size: 10,
            sha1: Some(sha1.to_string()),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_000_000),
            local_dev: Some(1),
            local_ino: Some(box_id.len() as i64),
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            remote_name: None,
        }
    }

    fn mk_remote_file(box_id: &str, rel_path: &str, sha1: &str) -> RemoteSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        RemoteSnapshotEntry {
            box_id: box_id.to_string(),
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: rel_path.to_string(),
            name,
            size: 10,
            sha1: Some(sha1.to_string()),
            etag: Some("2".to_string()),
            modified_at: None,
            content_modified_at: None,
        }
    }

    fn mk_local_file(rel_path: &str, ino: i64, sha1: &str) -> LocalSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        LocalSnapshotEntry {
            rel_path: rel_path.to_string(),
            name,
            item_type: ItemType::File,
            size: 10,
            mtime_ns: 1_000_000,
            sha1: Some(sha1.to_string()),
            dev: Some(1),
            ino: Some(ino),
            remote_name: None,
        }
    }

    #[test]
    fn test_remote_rename_chain_into_occupied_local_path_defers_follower_without_collision() {
        let sha_a = "a".repeat(40);
        let sha_b = "b".repeat(40);
        let sha_c = "c".repeat(40);

        let baseline = vec![
            mk_baseline_file("1", "a.txt", &sha_a),
            mk_baseline_file("2", "b.txt", &sha_b),
        ];
        // Remote moved `b.txt -> c.txt` AND `a.txt -> b.txt`, while local also has untracked `c.txt`.
        let remote = vec![
            mk_remote_file("2", "c.txt", &sha_b),
            mk_remote_file("1", "b.txt", &sha_a),
        ];
        let local = vec![
            mk_local_file("a.txt", 1, &sha_a),
            mk_local_file("b.txt", 2, &sha_b),
            mk_local_file("c.txt", 3, &sha_c),
        ];
        let policy = ReconcilePolicy::default();
        let outcome = reconcile_three_way_with_inode_policy(
            1,
            &baseline,
            Some(&local),
            &remote,
            &policy,
            true,
            |rel| match rel {
                "a.txt" => Some(sha_a.clone()),
                "b.txt" => Some(sha_b.clone()),
                "c.txt" => Some(sha_c.clone()),
                _ => None,
            },
        );
        let ReconcileOutcome::Planned { actions } = outcome else {
            panic!("expected Planned outcome");
        };
        // Pass 1 must resolve `b.txt -> c.txt` cleanly without ALSO moving `a.txt -> b.txt`
        // into the same pass where `DeleteLocal("b.txt")` would delete it or collide in SQLite.
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                SyncAction::LocalMoveRename { from_rel_path, .. } if from_rel_path == "a.txt"
            )),
            "follower move a.txt -> b.txt must defer while b.txt is still transitioning out: {actions:?}"
        );
        assert!(
            actions.iter().any(|a| matches!(
                a,
                SyncAction::ResolveSmallConflict { rel_path, .. } if rel_path == "c.txt"
            )),
            "leader b.txt -> c.txt must resolve collision at c.txt: {actions:?}"
        );
        assert!(
            actions.iter().any(|a| matches!(
                a,
                SyncAction::DeleteLocal { rel_path, .. } if rel_path == "b.txt"
            )),
            "leader b.txt -> c.txt must clean up old clean b.txt so pass 2 can cleanly move a.txt -> b.txt: {actions:?}"
        );
    }
}
