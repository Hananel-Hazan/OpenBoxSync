use super::root_ops::move_sync_root_local_dir_with_rename;
use super::*;
use crate::db::{
    format_utc, ItemType, NewSyncRoot, StateStore, SyncMode, SyncState, TrackedItem,
};
use crate::paths::{AppPaths, RealUserHome};
use crate::transfers::metadata_mtime_ns;
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    #[test]
    fn test_mountinfo_parse_unescapes_spaces_and_matches_deepest_mount() {
        let sample = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
55 24 8:17 / /mnt/Box\\040Drive rw,relatime shared:2 - ext4 /dev/sdb1 rw\n\
56 55 8:18 / /mnt/Box\\040Drive/sub rw,relatime shared:3 - ext4 /dev/sdb2 rw\n";

        let table = MountTable::parse(sample);
        assert!(table.is_mounted(Path::new("/")));
        assert!(table.is_mounted(Path::new("/mnt/Box Drive")));
        assert!(table.is_mounted(Path::new("/mnt/Box Drive/sub")));
        assert!(!table.is_mounted(Path::new("/mnt/Missing")));

        assert_eq!(
            table.mount_point_for(Path::new("/mnt/Box Drive/sub/data/file.bin")),
            Some(Path::new("/mnt/Box Drive/sub"))
        );
        assert_eq!(
            table.mount_point_for(Path::new("/mnt/Box Drive/other")),
            Some(Path::new("/mnt/Box Drive"))
        );
        assert_eq!(
            table.mount_point_for(Path::new("/home/user/Box")),
            Some(Path::new("/"))
        );
    }

    #[test]
    fn test_root_marker_roundtrip_without_altering_sync_dir_permissions() {
        let tmp = TempDir::new().unwrap();
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sync_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let marker = RootMarker::new("0");
        write_root_marker(&sync_dir, &marker).unwrap();
        let loaded = read_root_marker(&sync_dir).unwrap();
        assert_eq!(loaded, marker);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&sync_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
    }

    #[test]
    fn test_render_autostart_desktop_quotes_spaces() {
        let content =
            render_autostart_desktop(Path::new("/home/user/My Apps/OpenBoxSync-x86_64.AppImage"));
        assert!(content.contains("Exec=\"/home/user/My Apps/OpenBoxSync-x86_64.AppImage\"\n"));
        assert!(content.contains("Name=OpenBoxSync\n"));

        let app_content = render_application_desktop_with_icon(
            Path::new("/home/user/My Apps/OpenBoxSync-x86_64.AppImage"),
            Some(Path::new(
                "/home/user/My Apps/OpenBoxSync-x86_64.AppImage.home/openboxsync.svg",
            )),
        );
        assert!(app_content
            .contains("Exec=\"/home/user/My Apps/OpenBoxSync-x86_64.AppImage\" --ui --folders\n"));
        assert!(app_content.contains(
            "Icon=/home/user/My Apps/OpenBoxSync-x86_64.AppImage.home/openboxsync.svg\n"
        ));
        assert!(app_content.contains("StartupWMClass=openboxsync\n"));
    }

    #[test]
    fn test_legacy_boxsync_root_marker_fallback_on_read_move_and_relink() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);

        // Simulate an existing v0.1.0 sync root on disk with ONLY `.boxsync-root`
        let legacy_dir = tmp.path().join("LegacyBox");
        fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_marker = RootMarker::new("42");
        let legacy_path = legacy_dir.join(LEGACY_ROOT_MARKER_FILENAME);
        fs::write(
            &legacy_path,
            serde_json::to_vec_pretty(&legacy_marker).unwrap(),
        )
        .unwrap();
        assert!(!legacy_dir.join(ROOT_MARKER_FILENAME).exists());

        // 1. read_root_marker seamlessly reads `.boxsync-root`
        let read_back = read_root_marker(&legacy_dir).unwrap();
        assert_eq!(read_back, legacy_marker);

        // Register in SQLite and move root -> preserves legacy marker UUID cleanly
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "42".to_string(),
                name: "LegacyBox".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: legacy_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: legacy_marker.uuid.clone(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let moved_dir = tmp.path().join("MovedLegacyBox");
        let moved = move_sync_root_local_dir(
            &store, &mounts, &app_paths, root.id, &moved_dir, false, true,
        )
        .unwrap();
        assert_eq!(moved.root_marker_uuid, legacy_marker.uuid);
        assert_eq!(
            read_root_marker(&moved_dir).unwrap().uuid,
            legacy_marker.uuid
        );

        // Relink to another pre-existing `.boxsync-root` directory adopts its UUID
        let second_legacy = tmp.path().join("SecondLegacyBox");
        fs::create_dir_all(&second_legacy).unwrap();
        let second_marker = RootMarker::new("42");
        fs::write(
            second_legacy.join(LEGACY_ROOT_MARKER_FILENAME),
            serde_json::to_vec_pretty(&second_marker).unwrap(),
        )
        .unwrap();
        let relinked = relink_or_recreate_root_marker(
            &store,
            &mounts,
            &app_paths,
            root.id,
            Some(&second_legacy),
        )
        .unwrap();
        assert_eq!(relinked.root_marker_uuid, second_marker.uuid);
    }

    #[test]
    fn test_move_sync_root_rejects_state_dir_and_moves_files_with_marker() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("BoxSync.AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);

        let initial_dir = tmp.path().join("Box");
        let root = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "Box",
            SyncMode::ActiveTwoWay,
            &initial_dir,
            None,
        )
        .unwrap();
        fs::write(initial_dir.join("hello.txt"), b"world").unwrap();

        // Reject destination inside .AppImage.home
        let forbidden = app_paths.root().join("Box");
        let err = move_sync_root_local_dir(
            &store, &mounts, &app_paths, root.id, &forbidden, false, true,
        )
        .unwrap_err();
        assert!(
            matches!(err, StartupError::Io(ref io_e) if io_e.kind() == io::ErrorKind::InvalidInput)
        );

        // Move to secondary path preserving files and marker
        let moved_dir = tmp.path().join("SecondaryDrive/BoxData");
        let moved =
            move_sync_root_local_dir(&store, &mounts, &app_paths, root.id, &moved_dir, true, true)
                .unwrap();
        assert_eq!(
            moved.local_override_path.as_deref(),
            Some(moved_dir.to_string_lossy().as_ref())
        );
        assert!(!initial_dir.exists());
        assert_eq!(fs::read(moved_dir.join("hello.txt")).unwrap(), b"world");
        assert_eq!(
            read_root_marker(&moved_dir).unwrap().uuid,
            root.root_marker_uuid
        );
    }

    #[test]
    fn test_relink_or_recreate_root_marker_adopts_or_writes_marker() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);

        let orig = tmp.path().join("Box");
        let root = initialize_sync_root(
            &store,
            &mounts,
            "123",
            "Datasets",
            SyncMode::LowFreqClone,
            &orig,
            None,
        )
        .unwrap();

        // Delete marker and recreate
        fs::remove_file(orig.join(ROOT_MARKER_FILENAME)).unwrap();
        let recreated =
            relink_or_recreate_root_marker(&store, &mounts, &app_paths, root.id, None).unwrap();
        assert_eq!(recreated.root_marker_uuid, root.root_marker_uuid);
        assert_eq!(read_root_marker(&orig).unwrap().uuid, root.root_marker_uuid);

        // Relink to a new directory that already has a valid marker for the same box_folder_id
        let relocated = tmp.path().join("RelocatedDatasets");
        fs::create_dir_all(&relocated).unwrap();
        let existing_marker = RootMarker::new("123");
        write_root_marker(&relocated, &existing_marker).unwrap();

        let relinked =
            relink_or_recreate_root_marker(&store, &mounts, &app_paths, root.id, Some(&relocated))
                .unwrap();
        assert_eq!(relinked.local_path, relocated.to_string_lossy());
        assert_eq!(relinked.root_marker_uuid, existing_marker.uuid);
    }

    #[test]
    fn test_lost_marker_forgets_only_files_that_are_not_as_recorded() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);
        let dir = tmp.path().join("Box");
        let mode = SyncMode::ActiveTwoWay;
        let root = initialize_sync_root(&store, &mounts, "1", "Box", mode, &dir, None).unwrap();

        fs::create_dir_all(dir.join("sub")).unwrap();
        let record = |rel_path: &str, item_type: ItemType, sync_state: SyncState| {
            let path = dir.join(rel_path);
            if item_type == ItemType::File {
                fs::write(&path, b"synced").unwrap();
            }
            let meta = fs::metadata(&path).unwrap();
            store
                .upsert_tracked_item(&TrackedItem {
                    box_id: rel_path.to_string(),
                    sync_root_id: root.id,
                    parent_box_id: Some("1".to_string()),
                    item_type,
                    rel_path: rel_path.to_string(),
                    name: rel_path.rsplit('/').next().unwrap().to_string(),
                    size: 6,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: metadata_mtime_ns(&meta),
                    local_dev: None,
                    local_ino: None,
                    sync_state,
                    last_synced_at: None,
                    updated_at: format_utc(Utc::now()),
                    remote_name: None,
                })
                .unwrap();
        };
        record("sub", ItemType::Folder, SyncState::Synced);
        for name in ["sub/same.txt", "sub/other.txt", "sub/gone.txt"] {
            record(name, ItemType::File, SyncState::Synced);
        }
        record("asked.bin", ItemType::File, SyncState::ConflictPendingUser);
        fs::write(dir.join("sub/other.txt"), b"another version").unwrap();
        fs::write(dir.join("asked.bin"), b"another version").unwrap();
        fs::remove_file(dir.join("sub/gone.txt")).unwrap();
        store
            .update_sync_root_last_full_scan(root.id, Utc::now())
            .unwrap();

        // With its marker in place it is the same folder, so the changes are the user's.
        relink_or_recreate_root_marker(&store, &mounts, &app_paths, root.id, None).unwrap();
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 5);

        fs::remove_file(dir.join(ROOT_MARKER_FILENAME)).unwrap();
        relink_or_recreate_root_marker(&store, &mounts, &app_paths, root.id, None).unwrap();
        let known: Vec<String> = store
            .list_tracked_items_for_root(root.id)
            .unwrap()
            .into_iter()
            .map(|item| item.rel_path)
            .collect();
        assert_eq!(known, ["asked.bin", "sub", "sub/same.txt"]);
        let root = store.get_sync_root(root.id).unwrap().unwrap();
        assert!(root.last_full_scan_at.is_none());
    }

    #[test]
    fn test_mountinfo_utf8_paths_and_machine_id_validation() {
        let sample = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
55 24 8:17 / /mnt/Données\\040Box rw,relatime shared:2 - ext4 /dev/sdb1 rw\n";
        let table = MountTable::parse(sample);
        assert!(table.is_mounted(Path::new("/mnt/Données Box")));
        assert_eq!(
            table.mount_point_for(Path::new("/mnt/Données Box/Archive")),
            Some(Path::new("/mnt/Données Box"))
        );

        let tmp = TempDir::new().unwrap();
        let empty_mid = tmp.path().join("machine-id");
        fs::write(&empty_mid, "   \n").unwrap();
        assert!(matches!(
            read_machine_id_from(&empty_mid),
            Err(e) if e.kind() == io::ErrorKind::InvalidData
        ));

        let valid_mid = tmp.path().join("machine-id-ok");
        fs::write(&valid_mid, "abc123def456\n").unwrap();
        assert_eq!(read_machine_id_from(&valid_mid).unwrap(), "abc123def456");
    }

    #[test]
    fn test_move_sync_root_into_existing_empty_dir_and_reject_non_empty_or_self_subdir() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);

        let orig = tmp.path().join("BoxOrig");
        let root = initialize_sync_root(
            &store,
            &mounts,
            "10",
            "BoxOrig",
            SyncMode::ActiveTwoWay,
            &orig,
            None,
        )
        .unwrap();
        fs::write(orig.join("data.bin"), b"important-data").unwrap();

        // 1. Reject moving into own subdirectory
        let self_sub = orig.join("nested");
        let err_sub =
            move_sync_root_local_dir(&store, &mounts, &app_paths, root.id, &self_sub, false, true)
                .unwrap_err();
        assert!(
            matches!(err_sub, StartupError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput)
        );

        // 2. Reject moving into non-empty destination directory
        let non_empty = tmp.path().join("NonEmptyDest");
        fs::create_dir_all(&non_empty).unwrap();
        fs::write(non_empty.join("existing.txt"), b"keep").unwrap();
        let err_non_empty = move_sync_root_local_dir(
            &store, &mounts, &app_paths, root.id, &non_empty, false, true,
        )
        .unwrap_err();
        assert!(
            matches!(err_non_empty, StartupError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists)
        );
        assert!(orig.join("data.bin").exists());

        // 3. Moving into an existing EMPTY directory (e.g., created in kdialog/zenity) moves files + marker
        let empty_dest = tmp.path().join("PickedEmptyDir");
        fs::create_dir_all(&empty_dest).unwrap();
        let moved = move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            root.id,
            &empty_dest,
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            moved.local_override_path.as_deref(),
            Some(empty_dest.to_string_lossy().as_ref())
        );
        assert!(!orig.exists());
        assert_eq!(
            fs::read(empty_dest.join("data.bin")).unwrap(),
            b"important-data"
        );
        assert_eq!(
            read_root_marker(&empty_dest).unwrap().uuid,
            root.root_marker_uuid
        );
    }

    #[test]
    fn test_mountinfo_fstype_detection_and_posix_inode_support() {
        let sample = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
55 24 8:17 / /mnt/External\\040SSD rw,nosuid,nodev - exfat /dev/sda1 rw,uid=1000,gid=1000\n\
56 24 0:42 / /mnt/WindowsShare rw,relatime - cifs //nas/box rw\n\
57 24 8:33 / /mnt/WinNTFS rw,relatime - fuseblk /dev/sdb1 rw\n\
58 24 0:55 / /mnt/Rclone rw,nosuid - fuse.rclone rclone:box rw\n\
59 24 8:49 / /mnt/Stacked rw,relatime - btrfs /dev/sdc1 rw\n\
60 59 0:66 / /mnt/Stacked rw,nosuid - fuse.sshfs user@host:/data rw\n";

        let table = MountTable::parse(sample);
        assert_eq!(table.fstype_for(Path::new("/home/alice/Box")), Some("ext4"));
        assert!(table.supports_reliable_posix_inodes(Path::new("/home/alice/Box")));

        assert_eq!(
            table.fstype_for(Path::new("/mnt/External SSD/BoxArchive")),
            Some("exfat")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/External SSD/BoxArchive")));

        assert_eq!(
            table.fstype_for(Path::new("/mnt/WindowsShare/Team")),
            Some("cifs")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/WindowsShare/Team")));

        assert_eq!(
            table.fstype_for(Path::new("/mnt/WinNTFS/Data")),
            Some("fuseblk")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/WinNTFS/Data")));

        assert_eq!(
            table.fstype_for(Path::new("/mnt/Rclone/Sub")),
            Some("fuse.rclone")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/Rclone/Sub")));

        // Stacked mount at `/mnt/Stacked`: topmost `fuse.sshfs` shadows underlying `btrfs`
        assert_eq!(
            table.fstype_for(Path::new("/mnt/Stacked/Project")),
            Some("fuse.sshfs")
        );
        assert!(!table.supports_reliable_posix_inodes(Path::new("/mnt/Stacked/Project")));
    }

    #[tokio::test]
    async fn test_exfat_sync_root_skips_volatile_device_id_check_while_enforcing_mount_and_uuid_marker(
    ) {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
        fs::create_dir_all(real_home.path()).unwrap();

        let exfat_mount = tmp.path().join("media/ExfatDrive");
        let sync_dir = exfat_mount.join("BoxClone");
        fs::create_dir_all(&exfat_mount).unwrap();

        let mounts = MountTable::from_entries([
            (PathBuf::from("/"), Some("ext4".to_string())),
            (exfat_mount.clone(), Some("exfat".to_string())),
        ]);

        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        store.set_initialized(true).unwrap();
        store.set_machine_id("mach-exfat-1").unwrap();

        let root = initialize_sync_root(
            &store,
            &mounts,
            "777",
            "BoxClone",
            SyncMode::LowFreqClone,
            &sync_dir,
            None,
        )
        .unwrap();
        assert_eq!(
            root.expected_mount_point.as_deref(),
            Some(exfat_mount.to_string_lossy().as_ref())
        );
        // exFAT roots do not pin volatile anonymous block device IDs:
        assert_eq!(root.expected_device_id, None);

        // Even if an older DB row recorded a stale synthetic device_id (`999_999_999`),
        // StartupValidator must succeed when the exFAT mount is present and `.openboxsync-root` matches:
        store
            .update_sync_root_paths(
                root.id,
                &root.local_path,
                root.local_override_path.as_deref(),
                root.expected_mount_point.as_deref(),
                Some(999_999_999),
            )
            .unwrap();

        let env = StartupEnvironment {
            app_paths: app_paths.clone(),
            real_user_home: real_home.clone(),
            machine_id: "mach-exfat-1".to_string(),
            mount_table: mounts,
            current_exec: None,
            now: Utc::now(),
            now_system: SystemTime::now(),
            stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
        };
        let ok_report = StartupValidator::validate(&store, &env, None, None)
            .await
            .unwrap();
        assert_eq!(ok_report.mode, StartupMode::Ready);
        assert_eq!(ok_report.healthy_roots, vec![root.id]);

        // Unmounting the exFAT drive MUST still trip `SyncRootUnmounted`!
        let unmounted_env = StartupEnvironment {
            mount_table: MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]),
            ..env
        };
        let unmounted_report = StartupValidator::validate(&store, &unmounted_env, None, None)
            .await
            .unwrap();
        assert!(matches!(
            unmounted_report.mode,
            StartupMode::PausedNeedsRecovery(ref issues)
                if matches!(issues.as_slice(), [RecoveryIssue::SyncRootUnmounted { root_id, .. }] if *root_id == root.id)
        ));
    }

    #[test]
    fn test_paths_overlap_rejects_nested_and_enclosing_sync_roots() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]);
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();

        let parent_dir = tmp.path().join("Box");
        let nested_dir = parent_dir.join("Datasets");
        let sibling_dir = tmp.path().join("ExternalDatasets");

        let root_parent = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "All Files",
            SyncMode::ActiveTwoWay,
            &parent_dir,
            None,
        )
        .unwrap();

        // Child nested inside parent must fail:
        let nested_err = initialize_sync_root(
            &store,
            &mounts,
            "555",
            "Datasets",
            SyncMode::LowFreqClone,
            &nested_dir,
            None,
        )
        .unwrap_err();
        assert!(nested_err
            .to_string()
            .contains("overlaps existing sync root"));

        // Non-overlapping sibling directory succeeds:
        let root_sib = initialize_sync_root(
            &store,
            &mounts,
            "555",
            "Datasets",
            SyncMode::LowFreqClone,
            &sibling_dir,
            None,
        )
        .unwrap();

        // Moving or relinking sibling inside parent (or enclosing both) must also fail:
        assert!(move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            root_sib.id,
            &nested_dir,
            false,
            false,
        )
        .is_err());
        assert!(move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            root_sib.id,
            tmp.path(),
            false,
            false,
        )
        .is_err());
        assert!(relink_or_recreate_root_marker(
            &store,
            &mounts,
            &app_paths,
            root_sib.id,
            Some(&parent_dir.join("Sub")),
        )
        .is_err());
        assert_eq!(root_parent.box_folder_id, "0");
    }

    #[tokio::test]
    async fn test_refresh_healthy_roots_for_new_machine_and_tracked_inode_refresh() {
        use crate::db::{SyncState, TrackedItem};

        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
        fs::create_dir_all(real_home.path()).unwrap();

        let ext4_mounts =
            MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]);
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();
        store.set_initialized(true).unwrap();
        store.set_machine_id("old-machine").unwrap();

        let healthy_dir = tmp.path().join("HealthyRoot");
        let missing_marker_dir = tmp.path().join("TamperedRoot");
        let r_ok = initialize_sync_root(
            &store,
            &ext4_mounts,
            "10",
            "Healthy",
            SyncMode::ActiveTwoWay,
            &healthy_dir,
            None,
        )
        .unwrap();
        let r_bad = initialize_sync_root(
            &store,
            &ext4_mounts,
            "20",
            "Tampered",
            SyncMode::ActiveTwoWay,
            &missing_marker_dir,
            None,
        )
        .unwrap();

        fs::write(healthy_dir.join("doc.txt"), b"hello").unwrap();
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: "f-doc".to_string(),
                sync_root_id: r_ok.id,
                parent_box_id: Some("10".to_string()),
                item_type: ItemType::File,
                rel_path: "doc.txt".to_string(),
                name: "doc.txt".to_string(),
                size: 5,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(123),
                local_dev: Some(999_888),
                local_ino: Some(777_666),
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();

        // Simulate stale old-machine `expected_device_id` on `r_ok` AND deleted marker on `r_bad`:
        store
            .update_sync_root_marker(
                r_ok.id,
                &r_ok.root_marker_uuid,
                r_ok.expected_mount_point.as_deref(),
                Some(999_888),
            )
            .unwrap();
        fs::remove_file(missing_marker_dir.join(ROOT_MARKER_FILENAME)).unwrap();

        // Accept new machine: `r_ok` refreshes its device_id + tracked `(local_dev, local_ino)`,
        // while `r_bad` stays untouched so StartupValidator still flags it and lets only it wait.
        store.set_machine_id("new-machine").unwrap();
        let refreshed = refresh_healthy_roots_for_new_machine(&store, &ext4_mounts).unwrap();
        assert_eq!(refreshed, 1);

        let item_after = store.get_tracked_item_by_box_id("f-doc").unwrap().unwrap();
        assert_ne!(item_after.local_dev, Some(999_888));
        assert_ne!(item_after.local_ino, Some(777_666));
        assert!(item_after.local_dev.is_some() && item_after.local_ino.is_some());

        let env = StartupEnvironment {
            app_paths: app_paths.clone(),
            real_user_home: real_home,
            machine_id: "new-machine".to_string(),
            mount_table: ext4_mounts,
            current_exec: None,
            now: Utc::now(),
            now_system: SystemTime::now(),
            stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
        };
        let report = StartupValidator::validate(&store, &env, None, None)
            .await
            .unwrap();
        assert_eq!(report.healthy_roots, vec![r_ok.id]);
        assert_eq!(report.mode, StartupMode::Ready);
        assert!(matches!(
            report.waiting_folders.as_slice(),
            [RecoveryIssue::RootMarkerMissing { root_id, .. }] if *root_id == r_bad.id
        ));

        // Moving `r_ok` onto an exFAT mount clears `local_dev`/`local_ino` to `(None, None)`:
        let exfat_mount = tmp.path().join("media/ExfatMove");
        fs::create_dir_all(&exfat_mount).unwrap();
        let mixed_mounts = MountTable::from_entries([
            (PathBuf::from("/"), Some("ext4".to_string())),
            (exfat_mount.clone(), Some("exfat".to_string())),
        ]);
        move_sync_root_local_dir(
            &store,
            &mixed_mounts,
            &app_paths,
            r_ok.id,
            &exfat_mount.join("HealthyMoved"),
            true,
            true,
        )
        .unwrap();
        let item_exfat = store.get_tracked_item_by_box_id("f-doc").unwrap().unwrap();
        assert_eq!(item_exfat.local_dev, None);
        assert_eq!(item_exfat.local_ino, None);
    }

    #[test]
    fn mount_table_underlying_mount_point_ignores_stacked_openboxsync_fuse() {
        let tmp = TempDir::new().unwrap();
        let ssd_mount = tmp.path().join("mnt/ssd");
        let fuse_root = ssd_mount.join("BoxOnline");
        let other_fuse = ssd_mount.join("RcloneMount");
        fs::create_dir_all(&fuse_root).unwrap();
        fs::create_dir_all(&other_fuse).unwrap();

        let mt = MountTable::from_entries([
            (PathBuf::from("/"), Some("ext4".to_string())),
            (ssd_mount.clone(), Some("ext4".to_string())),
            (fuse_root.clone(), Some(FUSE_OPENBOXSYNC_FSTYPE.to_string())),
            (other_fuse.clone(), Some("fuse.rclone".to_string())),
        ]);

        assert!(mt.has_openboxsync_fuse_mount_at(&fuse_root));
        assert!(!mt.has_openboxsync_fuse_mount_at(&ssd_mount));
        assert!(!mt.has_openboxsync_fuse_mount_at(&other_fuse));

        // `mount_point_for` returns the deepest entry (`fuse_root`), whereas
        // `underlying_mount_point_for` skips stacked `fuse.openboxsync` and resolves `/mnt/ssd`
        // so unmounting `OnlineOnly` folders on shutdown never triggers a false missing-drive lock.
        assert_eq!(mt.mount_point_for(&fuse_root), Some(fuse_root.as_path()));
        assert_eq!(
            mt.underlying_mount_point_for(&fuse_root),
            Some(ssd_mount.as_path())
        );
        assert_eq!(
            mt.underlying_mount_point_for(&fuse_root.join("nested/file.txt")),
            Some(ssd_mount.as_path())
        );

        // Non-OpenBoxSync FUSE mounts (e.g. an external user mount) are still treated as real mounts.
        assert_eq!(
            mt.underlying_mount_point_for(&other_fuse),
            Some(other_fuse.as_path())
        );
        assert!(!mt.supports_reliable_posix_inodes(&fuse_root));
        assert!(mt.is_under_fuse_mount_lexical(&fuse_root.join("sub/a.bin")));
        assert!(mt.is_under_fuse_mount_lexical(&other_fuse));
        assert!(!mt.is_under_fuse_mount_lexical(&ssd_mount));
    }

    #[test]
    fn test_carved_out_online_only_overlap_policy_and_parent_move_relocation() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
        app_paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]);
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();

        let parent_dir = tmp.path().join("Box");
        let child_a_dir = parent_dir.join("Archive");
        let child_b_dir = parent_dir.join("Projects/DeepMedia");

        let parent = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "Box",
            SyncMode::ActiveTwoWay,
            &parent_dir,
            None,
        )
        .unwrap();

        // Disk-vs-disk nested overlap MUST stay forbidden:
        assert!(initialize_sync_root(
            &store,
            &mounts,
            "100",
            "Work",
            SyncMode::LowFreqClone,
            &parent_dir.join("Work"),
            None,
        )
        .is_err());

        // Strict child OnlineOnly carve-outs inside disk parent ARE permitted:
        let child_a = initialize_sync_root(
            &store,
            &mounts,
            "200",
            "Archive",
            SyncMode::OnlineOnly,
            &child_a_dir,
            None,
        )
        .unwrap();
        let child_b = initialize_sync_root(
            &store,
            &mounts,
            "300",
            "DeepMedia",
            SyncMode::OnlineOnly,
            &child_b_dir,
            None,
        )
        .unwrap();

        // OnlineOnly-inside-OnlineOnly and disk-inside-OnlineOnly MUST stay forbidden:
        assert!(initialize_sync_root(
            &store,
            &mounts,
            "201",
            "SubArchive",
            SyncMode::OnlineOnly,
            &child_a_dir.join("SubArchive"),
            None,
        )
        .is_err());
        assert!(initialize_sync_root(
            &store,
            &mounts,
            "202",
            "DiskInFuse",
            SyncMode::ActiveTwoWay,
            &child_a_dir.join("DiskInFuse"),
            None,
        )
        .is_err());

        // Deepest-first child ordering: `Projects/DeepMedia` before `Archive`.
        let roots = store.list_sync_roots().unwrap();
        let nested = nested_online_only_children(&roots, &parent);
        assert_eq!(nested.len(), 2);
        assert_eq!(nested[0].id, child_b.id);
        assert_eq!(nested[1].id, child_a.id);

        // Moving parent relocates nested OnlineOnly child roots and preserves their UUID markers.
        let moved_parent_dir = tmp.path().join("MovedBox");
        let moved_parent = move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            parent.id,
            &moved_parent_dir,
            false,
            true,
        )
        .unwrap();
        assert_eq!(effective_sync_root_path(&moved_parent), moved_parent_dir);

        let child_a_after = store.get_sync_root(child_a.id).unwrap().unwrap();
        let child_b_after = store.get_sync_root(child_b.id).unwrap().unwrap();
        assert_eq!(
            effective_sync_root_path(&child_a_after),
            moved_parent_dir.join("Archive")
        );
        assert_eq!(
            effective_sync_root_path(&child_b_after),
            moved_parent_dir.join("Projects/DeepMedia")
        );
        assert_eq!(
            read_root_marker(&moved_parent_dir.join("Archive"))
                .unwrap()
                .uuid,
            child_a.root_marker_uuid
        );
        assert_eq!(
            read_root_marker(&moved_parent_dir.join("Projects/DeepMedia"))
                .unwrap()
                .uuid,
            child_b.root_marker_uuid
        );

        // Relinking parent marker in-place must succeed even with nested OnlineOnly children.
        relink_or_recreate_root_marker(&store, &mounts, &app_paths, moved_parent.id, None).unwrap();
    }

    #[test]
    fn test_mount_table_deepest_lexical_entry_and_virtual_fuse_vs_fuseblk() {
        let mountinfo = "\
10 1 0:20 / / rw,relatime - fuse.overlayfs overlay rw
11 10 8:1 / /home rw,relatime - ext4 /dev/sda1 rw
12 10 8:2 / /mnt/win rw,relatime - fuseblk /dev/sdb1 rw
13 11 0:42 / /home/alice/Box/Archive rw,nosuid,nodev - fuse.openboxsync openboxsync rw
";
        let mt = MountTable::parse(mountinfo);

        // Deepest mount for `/home/alice/Box` is `/home` (ext4), NOT `/` (fuse.overlayfs)!
        assert!(!mt.is_under_fuse_mount_lexical(Path::new("/home/alice/Box")));
        assert!(!mt.is_under_virtual_fuse_mount_lexical(Path::new("/home/alice/Box")));

        // `ntfs-3g` / `fuseblk` is a real block device, NOT a virtual FUSE mount!
        assert!(mt.is_under_fuse_mount_lexical(Path::new("/mnt/win/Box")));
        assert!(!mt.is_under_virtual_fuse_mount_lexical(Path::new("/mnt/win/Box")));

        // Active `fuse.openboxsync` mount IS a virtual FUSE mount.
        assert!(mt.is_under_fuse_mount_lexical(Path::new("/home/alice/Box/Archive")));
        assert!(
            mt.is_under_virtual_fuse_mount_lexical(Path::new("/home/alice/Box/Archive/doc.pdf"))
        );
        assert!(mt.has_openboxsync_fuse_mount_at(Path::new("/home/alice/Box/Archive")));

        // Virtual FUSE mount points exclude `fuseblk` but include `fuse.overlayfs` & `fuse.openboxsync`.
        let v_mps = mt.virtual_fuse_mount_points();
        assert!(v_mps.contains(&PathBuf::from("/home/alice/Box/Archive")));
        assert!(!v_mps.contains(&PathBuf::from("/mnt/win")));
    }

    #[test]
    fn test_cross_device_move_preserves_symlinks_commits_db_before_delete_and_guards_local_path() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("state"));
        app_paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_mount_points([tmp.path().to_path_buf()]);
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();

        let root_a_dir = tmp.path().join("RootA");
        let root_a = initialize_sync_root(
            &store,
            &mounts,
            "100",
            "RootA",
            SyncMode::ActiveTwoWay,
            &root_a_dir,
            None,
        )
        .unwrap();
        fs::create_dir_all(root_a_dir.join("sub")).unwrap();
        fs::write(root_a_dir.join("sub/data.txt"), b"important-payload").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("sub/data.txt", root_a_dir.join("data_link")).unwrap();
            std::os::unix::fs::symlink("sub", root_a_dir.join("dir_link")).unwrap();
        }

        // 1. Cross-device move MUST preserve symlinks, commit DB, and remove old_dir only afterward.
        let dest_empty = tmp.path().join("CrossDeviceDest");
        fs::create_dir_all(&dest_empty).unwrap();
        let moved = move_sync_root_local_dir_with_rename(
            &store,
            &mounts,
            &app_paths,
            root_a.id,
            &dest_empty,
            false,
            true,
            |_src, _dst| Err(io::Error::from(io::ErrorKind::CrossesDevices)),
        )
        .unwrap();
        assert_eq!(effective_sync_root_path(&moved), dest_empty);
        assert!(
            !root_a_dir.exists(),
            "old_dir should be removed after DB commit"
        );
        assert_eq!(
            fs::read(dest_empty.join("sub/data.txt")).unwrap(),
            b"important-payload"
        );
        assert_eq!(
            read_root_marker(&dest_empty).unwrap().uuid,
            root_a.root_marker_uuid
        );
        #[cfg(unix)]
        {
            let file_link_meta = fs::symlink_metadata(dest_empty.join("data_link")).unwrap();
            assert!(file_link_meta.file_type().is_symlink());
            assert_eq!(
                fs::read_link(dest_empty.join("data_link")).unwrap(),
                PathBuf::from("sub/data.txt")
            );
            let dir_link_meta = fs::symlink_metadata(dest_empty.join("dir_link")).unwrap();
            assert!(dir_link_meta.file_type().is_symlink());
            assert_eq!(
                fs::read_link(dest_empty.join("dir_link")).unwrap(),
                PathBuf::from("sub")
            );
        }

        // 2. Upfront `other.local_path` uniqueness check rejects moving into another root's base
        //    `local_path` even when that other root has an active `local_override_path`, without
        //    touching files on disk.
        let root_b_base = tmp.path().join("RootBBase");
        let root_b_override = tmp.path().join("RootBOverride");
        let root_b = initialize_sync_root(
            &store,
            &mounts,
            "200",
            "RootB",
            SyncMode::ActiveTwoWay,
            &root_b_base,
            None,
        )
        .unwrap();
        move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            root_b.id,
            &root_b_override,
            true,
            true,
        )
        .unwrap();
        let collide_err = move_sync_root_local_dir(
            &store,
            &mounts,
            &app_paths,
            moved.id,
            &root_b_base,
            false,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            collide_err,
            StartupError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert!(
            dest_empty.join("sub/data.txt").is_file(),
            "rejected move must leave source directory intact"
        );

        // 3. If SQLite update fails mid cross-device move, copied destination is cleaned up and
        //    source directory (with all files & symlinks) is preserved untouched.
        let fail_db_dir = tmp.path().join("FailDbState");
        let fail_paths = AppPaths::from_root(fail_db_dir);
        fail_paths.ensure_dirs().unwrap();
        let fail_store = StateStore::open_in_app_paths(&fail_paths).unwrap();
        let src_dir = tmp.path().join("RollbackSrc");
        let rollback_root = initialize_sync_root(
            &fail_store,
            &mounts,
            "300",
            "RollbackRoot",
            SyncMode::ActiveTwoWay,
            &src_dir,
            None,
        )
        .unwrap();
        fs::write(src_dir.join("precious.txt"), b"do-not-lose").unwrap();
        // Install a SQLite trigger that forces `update_sync_root_paths` to fail cleanly.
        {
            let conn = rusqlite::Connection::open(fail_paths.db_path()).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_root_path_update BEFORE UPDATE ON sync_roots
                 BEGIN SELECT RAISE(ABORT, 'simulated db failure'); END;",
            )
            .unwrap();
        }
        let aborted_dst = tmp.path().join("AbortedCrossDeviceDst");
        let move_err = move_sync_root_local_dir_with_rename(
            &fail_store,
            &mounts,
            &fail_paths,
            rollback_root.id,
            &aborted_dst,
            false,
            true,
            |_src, _dst| Err(io::Error::from(io::ErrorKind::CrossesDevices)),
        )
        .unwrap_err();
        assert!(matches!(move_err, StartupError::Db(_)));
        assert!(
            src_dir.join("precious.txt").is_file(),
            "source directory must be preserved when DB commit fails on cross-device move"
        );
        assert!(
            !aborted_dst.exists(),
            "partially copied destination must be cleaned up when DB commit fails"
        );

        // 4. Same-device move into a pre-existing empty target directory succeeds cleanly.
        let pre_empty = tmp.path().join("PreExistingEmptyTarget");
        fs::create_dir_all(&pre_empty).unwrap();
        let moved2 = move_sync_root_local_dir(
            &store, &mounts, &app_paths, moved.id, &pre_empty, false, true,
        )
        .unwrap();
        assert_eq!(effective_sync_root_path(&moved2), pre_empty);
        assert_eq!(
            fs::read(pre_empty.join("sub/data.txt")).unwrap(),
            b"important-payload"
        );
    }

    #[test]
    fn test_is_waiting_for_drive_only_rejects_other_drive_and_waf_tmp_swept() {
        let issues_other = vec![RecoveryIssue::SyncRootUnmounted {
            root_id: 1,
            path: PathBuf::from("/mnt/ext/Ext"),
            expected_mount_point: Some(PathBuf::from("/mnt/ext")),
            other_drive: true,
        }];
        assert!(
            !is_waiting_for_drive_only(&issues_other),
            "other_drive=true must require recovery and never be classified as waiting_for_drive_only"
        );
        let issues_missing = vec![RecoveryIssue::SyncRootUnmounted {
            root_id: 1,
            path: PathBuf::from("/mnt/ext/Ext"),
            expected_mount_point: Some(PathBuf::from("/mnt/ext")),
            other_drive: false,
        }];
        assert!(is_waiting_for_drive_only(&issues_missing));

        let tmp = TempDir::new().unwrap();
        let waf_tmp = tmp.path().join("openboxsync-waf-12345.gz.tmp");
        fs::write(&waf_tmp, b"partial-gzip").unwrap();
        let swept = sweep_stale_boxparts_with_ignores(
            &[tmp.path().to_path_buf()],
            &[],
            &[],
            &HashSet::new(),
            SystemTime::now(),
            Duration::ZERO,
        );
        assert_eq!(swept.removed_files.len(), 1);
        assert!(swept.errors.is_empty());
        assert!(
            !waf_tmp.exists(),
            "stale openboxsync-waf-*.gz.tmp must be swept"
        );
    }
