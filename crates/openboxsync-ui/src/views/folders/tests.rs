#[cfg(test)]
use super::tree::flatten_mount_inline_rows;
use super::*;
use crate::state::MountTreeFilter;

fn make_badge(status: PathBadgeStatus, mode: Option<SyncMode>, pinned: bool) -> PathBadgeEntry {
    PathBadgeEntry {
        path: "/tmp/Box/sample.txt".to_string(),
        status,
        pinned,
        sync_mode: mode,
        sync_root_id: Some(1),
        is_dir: false,
        detail: None,
    }
}

#[test]
fn test_local_copy_pinned_online_only_and_fallback_badge_pills() {
    // Locally synced copies in ActiveTwoWay & LowFreqClone show "✔ Local Copy"
    let active_local = make_badge(PathBadgeStatus::Offline, Some(SyncMode::ActiveTwoWay), true);
    let (lbl, tone, tip) = describe_inline_badge_pill(&active_local).unwrap();
    assert_eq!(lbl, "✔ Local Copy");
    assert_eq!(tone, Tone::Success);
    assert!(tip.contains("local copy"));

    let clone_local = make_badge(PathBadgeStatus::Offline, Some(SyncMode::LowFreqClone), true);
    assert_eq!(
        describe_inline_badge_pill(&clone_local).unwrap().0,
        "✔ Local Copy"
    );

    // OnlineOnly distinguishes Pinned Offline vs temporarily Cached vs 0 B Online-Only
    let pinned_oo = make_badge(PathBadgeStatus::Offline, Some(SyncMode::OnlineOnly), true);
    assert_eq!(
        describe_inline_badge_pill(&pinned_oo).unwrap().0,
        "📌 Pinned Offline"
    );

    let cached_oo = make_badge(PathBadgeStatus::Offline, Some(SyncMode::OnlineOnly), false);
    assert_eq!(
        describe_inline_badge_pill(&cached_oo).unwrap().0,
        "✔ Cached"
    );

    let cloud_oo = make_badge(
        PathBadgeStatus::OnlineOnly,
        Some(SyncMode::OnlineOnly),
        false,
    );
    assert_eq!(
        describe_inline_badge_pill(&cloud_oo).unwrap().0,
        "☁ Online-Only"
    );

    // Syncing, Mixed, Error (with custom detail), and Ignored/Untracked suppression
    assert_eq!(
        describe_inline_badge_pill(&make_badge(
            PathBadgeStatus::Syncing,
            Some(SyncMode::ActiveTwoWay),
            true
        ))
        .unwrap()
        .0,
        "↻ Syncing"
    );
    assert_eq!(
        describe_inline_badge_pill(&make_badge(
            PathBadgeStatus::PartialOffline,
            Some(SyncMode::ActiveTwoWay),
            true
        ))
        .unwrap()
        .0,
        "⛅ Mixed"
    );
    let mut err_badge = make_badge(PathBadgeStatus::Error, Some(SyncMode::ActiveTwoWay), true);
    err_badge.detail = Some("Read-only folder".to_string());
    let (err_lbl, err_tone, err_tip) = describe_inline_badge_pill(&err_badge).unwrap();
    assert_eq!(err_lbl, "⚠ Attention");
    assert_eq!(err_tone, Tone::Danger);
    assert_eq!(err_tip, "Read-only folder");

    assert!(describe_inline_badge_pill(&make_badge(
        PathBadgeStatus::Ignored,
        Some(SyncMode::ActiveTwoWay),
        false
    ))
    .is_none());
    assert!(
        describe_inline_badge_pill(&make_badge(PathBadgeStatus::Untracked, None, false)).is_none()
    );

    // Fallback pills for >256-item folders before async badge batch arrives
    assert_eq!(
        describe_fallback_enclosing_sync_pill(SyncMode::ActiveTwoWay).0,
        "✔ Local Copy"
    );
    assert_eq!(
        describe_fallback_enclosing_sync_pill(SyncMode::LowFreqClone).0,
        "✔ Local Copy"
    );
    assert_eq!(
        describe_fallback_enclosing_sync_pill(SyncMode::OnlineOnly).0,
        "☁ Online-Only"
    );
}

#[test]
fn test_flatten_mount_inline_rows_handles_2000_entries_quickly() {
    let tmp = tempfile::TempDir::new().unwrap();
    let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
    let mut state = UiAppState::new(paths, crate::state::ActiveTab::Folders);
    let root = RootStatusSummary {
        id: 1,
        box_folder_id: "100".to_string(),
        name: "HugeRoot".to_string(),
        sync_mode: SyncMode::ActiveTwoWay,
        effective_path: tmp.path().join("Box/HugeRoot").display().to_string(),
        enabled: true,
        watched_by_inotify: true,
        tracked_items: 2_000,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        backup_delete_policy: None,
        oversized_file_policy: None,
        incompatible_name_policy: None,
        backup_progress: None,
        excluded_rel_paths: vec!["ExcludedFolder".to_string()],
        excluded_box_ids: Vec::new(),
    };

    let mut entries = Vec::with_capacity(2_000);
    for i in 0..2_000usize {
        entries.push(BoxFolderItemDto {
            id: format!("f_{i}"),
            item_type: if i % 20 == 0 {
                "folder".to_string()
            } else {
                "file".to_string()
            },
            name: format!("item_{i:04}.dat"),
            size: Some(1024),
            modified_at: None,
            selected_root_id: None,
            sync_mode: None,
        });
    }
    state.folder_cache.apply_listing(
        openboxsync_core::ipc::BoxFolderListing {
            folder_id: "100".to_string(),
            entries,
            next_marker: None,
            total_count: Some(2_000),
        },
        false,
    );
    state.expanded_folders.insert("100".to_string());

    let started = std::time::Instant::now();
    let rows = flatten_mount_inline_rows(&state, &root, MountTreeFilter::All, "");
    let elapsed = started.elapsed();

    assert_eq!(rows.len(), 2_000);
    assert!(
        elapsed < std::time::Duration::from_millis(100),
        "flattening 2,000 rows took {elapsed:?}, exceeding 100ms budget"
    );
}
