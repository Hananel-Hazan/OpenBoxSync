use super::*;
use crate::db::ItemType;
use crate::reconciler::{LocalScanOutput, LocalSnapshotEntry, RemoteSnapshotEntry};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::path::Path;

/// Simulated case-insensitive filesystem (reproducing `vfat`/`exFAT`/`NTFS` quirks):
/// - Lookups are case-insensitive (`"Report.PDF"` and `"report.pdf"` collide in the same slot).
/// - A direct single-step rename `"Report.PDF" -> "report.pdf"` is a no-op (retains `"Report.PDF"`),
///   so ONLY a 2-step rename through `.obs-case-tmp-<uuid>` actually updates the stored entry case!
struct SimulatedCaseInsensitiveFs {
    entries: RefCell<Vec<String>>,
    fail_second_step: bool,
    rename_calls: RefCell<Vec<(String, String)>>,
}

impl SimulatedCaseInsensitiveFs {
    fn new(initial: &[&str], fail_second_step: bool) -> Self {
        Self {
            entries: RefCell::new(initial.iter().map(|s| (*s).to_string()).collect()),
            fail_second_step,
            rename_calls: RefCell::new(Vec::new()),
        }
    }

    fn current_entries(&self) -> Vec<String> {
        self.entries.borrow().clone()
    }
}

impl CaseRenameFs for SimulatedCaseInsensitiveFs {
    fn list_entry_names(&self, _dir: &Path) -> io::Result<Vec<String>> {
        Ok(self.entries.borrow().clone())
    }

    fn rename_in_dir(&self, _dir: &Path, from_name: &str, to_name: &str) -> io::Result<()> {
        self.rename_calls
            .borrow_mut()
            .push((from_name.to_string(), to_name.to_string()));
        let mut entries = self.entries.borrow_mut();
        let Some(pos) = entries
            .iter()
            .position(|e| e.to_lowercase() == from_name.to_lowercase())
        else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "source missing"));
        };

        // Simulate FAT/NTFS quirk: direct case-only rename without changing case-folded key is a no-op!
        if from_name.to_lowercase() == to_name.to_lowercase() {
            return Ok(());
        }

        if self.fail_second_step
            && from_name.starts_with(CASE_RENAME_TEMP_PREFIX)
            && to_name != "Report.PDF"
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated step-2 failure",
            ));
        }

        if entries
            .iter()
            .enumerate()
            .any(|(idx, e)| idx != pos && e.to_lowercase() == to_name.to_lowercase())
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "case-insensitive collision",
            ));
        }

        entries[pos] = to_name.to_string();
        Ok(())
    }
}

#[test]
fn test_two_step_case_rename_on_simulated_case_insensitive_fs_and_rollback() {
    let sim_ok = SimulatedCaseInsensitiveFs::new(&["Report.PDF", "notes.txt"], false);
    let changed =
        rename_case_two_step_with_fs(&sim_ok, Path::new("/mnt/ntfs"), "Report.PDF", "report.pdf")
            .unwrap();
    assert!(changed);
    assert_eq!(sim_ok.current_entries(), vec!["report.pdf", "notes.txt"]);
    let calls = sim_ok.rename_calls.borrow().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "Report.PDF");
    assert!(calls[0].1.starts_with(CASE_RENAME_TEMP_PREFIX));
    assert_eq!(calls[1].0, calls[0].1);
    assert_eq!(calls[1].1, "report.pdf");

    // Already exact case -> zero rename calls
    let noop =
        rename_case_two_step_with_fs(&sim_ok, Path::new("/mnt/ntfs"), "report.pdf", "report.pdf")
            .unwrap();
    assert!(!noop);
    assert_eq!(sim_ok.rename_calls.borrow().len(), 2);

    // Step-2 failure rolls back `.obs-case-tmp-*` -> `"Report.PDF"` cleanly!
    let sim_fail = SimulatedCaseInsensitiveFs::new(&["Report.PDF"], true);
    let err = rename_case_two_step_with_fs(
        &sim_fail,
        Path::new("/mnt/ntfs"),
        "Report.PDF",
        "report.pdf",
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(sim_fail.current_entries(), vec!["Report.PDF"]);
}

#[test]
fn test_size_gating_skips_hashing_non_matching_sizes_and_ambiguous_moves() {
    let locals = LocalScanOutput {
        entries: vec![
            // 1. Exact path, DIFFERENT size -> Modified WITHOUT hashing!
            LocalSnapshotEntry {
                rel_path: "diff_size.txt".to_string(),
                name: "diff_size.txt".to_string(),
                item_type: ItemType::File,
                size: 500,
                mtime_ns: 1_700_000_010_000_000_000,
                dev: Some(1),
                ino: Some(1),
                sha1: None,
                remote_name: None,
            },
            // 2. LocalOnly with unique size 9999 -> NEVER hashed!
            LocalSnapshotEntry {
                rel_path: "huge_unique.bin".to_string(),
                name: "huge_unique.bin".to_string(),
                item_type: ItemType::File,
                size: 9_999,
                mtime_ns: 1_700_000_010_000_000_000,
                dev: Some(1),
                ino: Some(2),
                sha1: None,
                remote_name: None,
            },
            // 3. Unique (size=42, sha1="aaaa...") moved locally -> MovedMatch!
            LocalSnapshotEntry {
                rel_path: "sorted/moved.pdf".to_string(),
                name: "moved.pdf".to_string(),
                item_type: ItemType::File,
                size: 42,
                mtime_ns: 1_700_000_000_000_000_000,
                dev: Some(1),
                ino: Some(3),
                sha1: None,
                remote_name: None,
            },
            // 4 & 5. Two duplicate 77-byte files with same SHA-1 -> ambiguous, must stay LocalOnly!
            LocalSnapshotEntry {
                rel_path: "dup_a.dat".to_string(),
                name: "dup_a.dat".to_string(),
                item_type: ItemType::File,
                size: 77,
                mtime_ns: 1_700_000_000_000_000_000,
                dev: Some(1),
                ino: Some(4),
                sha1: None,
                remote_name: None,
            },
            LocalSnapshotEntry {
                rel_path: "dup_b.dat".to_string(),
                name: "dup_b.dat".to_string(),
                item_type: ItemType::File,
                size: 77,
                mtime_ns: 1_700_000_000_000_000_000,
                dev: Some(1),
                ino: Some(5),
                sha1: None,
                remote_name: None,
            },
        ],
        case_collisions: Vec::new(),
        invalid_names: Vec::new(),
        unreadable_prefixes: Vec::new(),
    };

    let remotes = vec![
        RemoteSnapshotEntry {
            box_id: "r1".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "diff_size.txt".to_string(),
            name: "diff_size.txt".to_string(),
            item_type: ItemType::File,
            size: 120,
            sha1: Some("1".repeat(40)),
            etag: Some("0".to_string()),
            modified_at: Some("2023-11-14T22:13:20Z".to_string()),
            content_modified_at: Some("2023-11-14T22:13:20Z".to_string()),
        },
        RemoteSnapshotEntry {
            box_id: "r_moved".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "inbox/moved.pdf".to_string(),
            name: "moved.pdf".to_string(),
            item_type: ItemType::File,
            size: 42,
            sha1: Some("a".repeat(40)),
            etag: Some("0".to_string()),
            modified_at: Some("2023-11-14T22:13:20Z".to_string()),
            content_modified_at: Some("2023-11-14T22:13:20Z".to_string()),
        },
        RemoteSnapshotEntry {
            box_id: "r_dup".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "orig_dup.dat".to_string(),
            name: "orig_dup.dat".to_string(),
            item_type: ItemType::File,
            size: 77,
            sha1: Some("b".repeat(40)),
            etag: Some("0".to_string()),
            modified_at: Some("2023-11-14T22:13:20Z".to_string()),
            content_modified_at: Some("2023-11-14T22:13:20Z".to_string()),
        },
    ];

    let mut hashed_paths = Vec::new();
    let preview = build_adoption_preview(
        AdoptionPreviewInput {
            local_dir: Path::new("/tmp/adopt"),
            box_folder_id: "0",
            trust_posix_inodes: true,
            local_scan: locals,
            remote_entries: remotes,
            excluded_absent_top_folders: Vec::new(),
            options: AdoptionScanOptions::default(),
        },
        |rel| {
            hashed_paths.push(rel.to_string());
            match rel {
                "sorted/moved.pdf" => Ok("a".repeat(40)),
                "dup_a.dat" | "dup_b.dat" => Ok("b".repeat(40)),
                other => panic!("unexpected SHA-1 computation on size-mismatched `{other}`"),
            }
        },
    )
    .unwrap();

    assert_eq!(preview.summary.local_files_hashed, 3);
    assert!(!hashed_paths.contains(&"diff_size.txt".to_string()));
    assert!(!hashed_paths.contains(&"huge_unique.bin".to_string()));
    assert_eq!(preview.summary.moved_matches, 1);
    assert_eq!(preview.summary.modified_items, 1);
    // huge_unique.bin + dup_a.dat + dup_b.dat = 3 LocalOnly; orig_dup.dat = 1 CloudOnly
    assert_eq!(preview.summary.local_only_items, 3);
    assert_eq!(preview.summary.cloud_only_items, 1);
}

#[test]
fn test_smart_recommendations_2s_tolerance_zero_byte_guard_and_bulk_cp_anomaly() {
    // Base cloud timestamp: 2023-11-14T22:13:20Z == 1_700_000_000 unix secs
    let base_secs = 1_700_000_000i64;
    let base_iso = "2023-11-14T22:13:20Z";

    // Part A: Normal scan (identical files have matching mtimes -> anomaly = false)
    let locals_normal = LocalScanOutput {
        entries: vec![
            // 2 identical files with matching timestamps
            LocalSnapshotEntry {
                rel_path: "same1.txt".to_string(),
                name: "same1.txt".to_string(),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: (base_secs + 1) * 1_000_000_000, // +1s within ±2s FAT tolerance!
                dev: None,
                ino: None,
                sha1: Some("1".repeat(40)),
                remote_name: None,
            },
            LocalSnapshotEntry {
                rel_path: "same2.txt".to_string(),
                name: "same2.txt".to_string(),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: (base_secs - 2) * 1_000_000_000, // -2s within ±2s FAT tolerance!
                dev: None,
                ino: None,
                sha1: Some("2".repeat(40)),
                remote_name: None,
            },
            // Modified within ±2s tolerance -> KeepBoth!
            LocalSnapshotEntry {
                rel_path: "mod_within_2s.txt".to_string(),
                name: "mod_within_2s.txt".to_string(),
                item_type: ItemType::File,
                size: 20,
                mtime_ns: (base_secs + 2) * 1_000_000_000,
                dev: None,
                ino: None,
                sha1: None,
                remote_name: None,
            },
            // Modified +10s newer locally -> UseLocal!
            LocalSnapshotEntry {
                rel_path: "mod_local_newer.txt".to_string(),
                name: "mod_local_newer.txt".to_string(),
                item_type: ItemType::File,
                size: 30,
                mtime_ns: (base_secs + 10) * 1_000_000_000,
                dev: None,
                ino: None,
                sha1: None,
                remote_name: None,
            },
            // Modified 0-byte truncated locally (+100s newer!) vs 500 B on Box -> 0-byte guard -> UseCloud!
            LocalSnapshotEntry {
                rel_path: "truncated_local.txt".to_string(),
                name: "truncated_local.txt".to_string(),
                item_type: ItemType::File,
                size: 0,
                mtime_ns: (base_secs + 100) * 1_000_000_000,
                dev: None,
                ino: None,
                sha1: None,
                remote_name: None,
            },
            // Modified non-empty locally vs 0-byte on Box (+100s newer on Box!) -> 0-byte guard -> UseLocal!
            LocalSnapshotEntry {
                rel_path: "truncated_cloud.txt".to_string(),
                name: "truncated_cloud.txt".to_string(),
                item_type: ItemType::File,
                size: 250,
                mtime_ns: (base_secs - 100) * 1_000_000_000,
                dev: None,
                ino: None,
                sha1: None,
                remote_name: None,
            },
        ],
        case_collisions: Vec::new(),
        invalid_names: Vec::new(),
        unreadable_prefixes: Vec::new(),
    };

    let remotes = vec![
        RemoteSnapshotEntry {
            box_id: "s1".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "same1.txt".to_string(),
            name: "same1.txt".to_string(),
            item_type: ItemType::File,
            size: 10,
            sha1: Some("1".repeat(40)),
            etag: Some("0".to_string()),
            modified_at: Some(base_iso.to_string()),
            content_modified_at: Some(base_iso.to_string()),
        },
        RemoteSnapshotEntry {
            box_id: "s2".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "same2.txt".to_string(),
            name: "same2.txt".to_string(),
            item_type: ItemType::File,
            size: 10,
            sha1: Some("2".repeat(40)),
            etag: Some("0".to_string()),
            modified_at: Some(base_iso.to_string()),
            content_modified_at: Some(base_iso.to_string()),
        },
        RemoteSnapshotEntry {
            box_id: "m_tol".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "mod_within_2s.txt".to_string(),
            name: "mod_within_2s.txt".to_string(),
            item_type: ItemType::File,
            size: 15,
            sha1: Some("3".repeat(40)),
            etag: Some("0".to_string()),
            modified_at: Some(base_iso.to_string()),
            content_modified_at: Some(base_iso.to_string()),
        },
        RemoteSnapshotEntry {
            box_id: "m_ln".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "mod_local_newer.txt".to_string(),
            name: "mod_local_newer.txt".to_string(),
            item_type: ItemType::File,
            size: 15,
            sha1: Some("4".repeat(40)),
            etag: Some("0".to_string()),
            modified_at: Some(base_iso.to_string()),
            content_modified_at: Some(base_iso.to_string()),
        },
        RemoteSnapshotEntry {
            box_id: "t_loc".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "truncated_local.txt".to_string(),
            name: "truncated_local.txt".to_string(),
            item_type: ItemType::File,
            size: 500,
            sha1: Some("5".repeat(40)),
            etag: Some("0".to_string()),
            modified_at: Some(base_iso.to_string()),
            content_modified_at: Some(base_iso.to_string()),
        },
        RemoteSnapshotEntry {
            box_id: "t_cld".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "truncated_cloud.txt".to_string(),
            name: "truncated_cloud.txt".to_string(),
            item_type: ItemType::File,
            size: 0,
            sha1: Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string()),
            etag: Some("0".to_string()),
            modified_at: Some(base_iso.to_string()),
            content_modified_at: Some(base_iso.to_string()),
        },
    ];

    let prev_normal = build_adoption_preview(
        AdoptionPreviewInput {
            local_dir: Path::new("/tmp/adopt"),
            box_folder_id: "0",
            trust_posix_inodes: true,
            local_scan: locals_normal.clone(),
            remote_entries: remotes.clone(),
            excluded_absent_top_folders: Vec::new(),
            options: AdoptionScanOptions::default(),
        },
        |_| unreachable!(),
    )
    .unwrap();

    assert!(!prev_normal.bulk_copy_anomaly.detected);
    let by_key: HashMap<&str, &AdoptionItem> = prev_normal
        .items
        .iter()
        .map(|i| (i.item_key.as_str(), i))
        .collect();

    assert_eq!(
        by_key["mod_within_2s.txt"].timestamp_relation,
        TimestampRelation::WithinTolerance
    );
    assert_eq!(
        by_key["mod_within_2s.txt"].recommended_action,
        AdoptionAction::KeepBoth
    );
    assert_eq!(
        by_key["mod_local_newer.txt"].recommended_action,
        AdoptionAction::UseLocal
    );
    assert_eq!(by_key["mod_local_newer.txt"].delta_time_secs, Some(10));
    assert_eq!(by_key["mod_local_newer.txt"].delta_size_bytes, Some(15));

    assert!(by_key["truncated_local.txt"].zero_byte_truncation_guard_triggered);
    assert_eq!(
        by_key["truncated_local.txt"].recommended_action,
        AdoptionAction::UseCloud
    );
    assert!(by_key["truncated_cloud.txt"].zero_byte_truncation_guard_triggered);
    assert_eq!(
        by_key["truncated_cloud.txt"].recommended_action,
        AdoptionAction::UseLocal
    );

    // Part B: Simulate `cp -r` without `-p` where ALL local mtimes were reset to `base_secs + 3600`!
    let mut locals_cp_r = locals_normal;
    for e in &mut locals_cp_r.entries {
        e.mtime_ns = (base_secs + 3600) * 1_000_000_000;
    }
    let prev_cp_r = build_adoption_preview(
        AdoptionPreviewInput {
            local_dir: Path::new("/tmp/adopt"),
            box_folder_id: "0",
            trust_posix_inodes: true,
            local_scan: locals_cp_r,
            remote_entries: remotes,
            excluded_absent_top_folders: Vec::new(),
            options: AdoptionScanOptions::default(),
        },
        |_| unreachable!(),
    )
    .unwrap();

    assert!(prev_cp_r.bulk_copy_anomaly.detected);
    assert_eq!(prev_cp_r.bulk_copy_anomaly.identical_files_checked, 2);
    assert_eq!(prev_cp_r.bulk_copy_anomaly.local_newer_identical_files, 2);

    let cp_by_key: HashMap<&str, &AdoptionItem> = prev_cp_r
        .items
        .iter()
        .map(|i| (i.item_key.as_str(), i))
        .collect();
    // False `UseLocal` on `mod_local_newer.txt` is now suppressed -> `KeepBoth`!
    assert_eq!(
        cp_by_key["mod_local_newer.txt"].recommended_action,
        AdoptionAction::KeepBoth
    );
    assert_eq!(
        cp_by_key["mod_local_newer.txt"].recommendation_reason,
        RecommendationReason::BulkCopyTimestampAnomalyKeepBoth
    );
    // 0-byte local truncation guard STILL recommends `UseCloud`!
    assert_eq!(
        cp_by_key["truncated_local.txt"].recommended_action,
        AdoptionAction::UseCloud
    );
}
