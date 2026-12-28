//! Deterministic release-mode hot-path benchmark harness used by `.github/scripts/bench_ab.py`
//! to detect performance degradations on pull requests before merging to `main`.

use chrono::Utc;
use openboxsync_core::adopt::{build_adoption_preview, AdoptionPreviewInput, AdoptionScanOptions};
use openboxsync_core::db::{
    ExclusionRule, ExclusionRuleType, ItemType, PinnedItem, StateStore, SyncMode, SyncState,
    TrackedItem,
};
use openboxsync_core::ignore::{GlobalIgnoreConfig, IgnoreFilter, IgnorePresetId, IgnoreRuleLayer};
use openboxsync_core::reconciler::planner::reconcile_three_way;
use openboxsync_core::reconciler::scanner::scan_local_tree;
use openboxsync_core::reconciler::{
    LocalScanOutput, LocalSnapshotEntry, ReconcileOutcome, ReconcilePolicy, RemoteSnapshotEntry,
};
use openboxsync_core::safe_namemap::{encode_safe_box_name, encode_safe_waf_gzip_box_name};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::virtual_fs::{
    eval_dir_rollup_in_meta, MetadataTable, NodeBacking, OnlineOverlayIndex,
};
use ring::digest;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn measure<F: FnMut()>(min_secs: f64, mut f: F) -> (f64, u64) {
    // One warm-up run so lazy caches / page tables settle before timing.
    f();
    let min_dur = Duration::from_secs_f64(min_secs.max(0.05));
    let start = Instant::now();
    let mut iters = 0u64;
    loop {
        f();
        iters += 1;
        let elapsed = start.elapsed();
        if elapsed >= min_dur && iters >= 2 {
            return (elapsed.as_secs_f64() / iters as f64, iters);
        }
    }
}

fn bench_scan_and_plan_1k(min_secs: f64) -> (f64, u64) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();

    let mut baseline = Vec::with_capacity(1050);
    let mut remote = Vec::with_capacity(1050);
    let now_s = "2026-12-20T12:00:00Z".to_string();

    for dir_i in 0..20usize {
        let dir_rel = format!("dept_{dir_i:02}");
        let dir_disk = root.join(&dir_rel);
        fs::create_dir_all(&dir_disk).unwrap();
        let dir_box_id = format!("d-{dir_i:04}");
        baseline.push(TrackedItem {
            box_id: dir_box_id.clone(),
            sync_root_id: 1,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: dir_rel.clone(),
            name: dir_rel.clone(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: Some(now_s.clone()),
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        });
        remote.push(RemoteSnapshotEntry {
            box_id: dir_box_id.clone(),
            parent_box_id: Some("0".to_string()),
            rel_path: dir_rel.clone(),
            name: dir_rel.clone(),
            item_type: ItemType::Folder,
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            modified_at: Some(now_s.clone()),
            content_modified_at: Some(now_s.clone()),
        });

        for file_i in 0..50usize {
            let name = format!("report_{file_i:03}.txt");
            let rel = format!("{dir_rel}/{name}");
            let payload = format!("dept={dir_i} file={file_i} data");
            let disk_p = dir_disk.join(&name);
            fs::write(&disk_p, payload.as_bytes()).unwrap();
            let meta = fs::metadata(&disk_p).unwrap();
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64);
            let box_id = format!("f-{dir_i:02}-{file_i:03}");
            let size = payload.len() as i64;
            baseline.push(TrackedItem {
                box_id: box_id.clone(),
                sync_root_id: 1,
                parent_box_id: Some(dir_box_id.clone()),
                item_type: ItemType::File,
                rel_path: rel.clone(),
                name: name.clone(),
                size,
                sha1: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: mtime_ns,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
            remote.push(RemoteSnapshotEntry {
                box_id,
                parent_box_id: Some(dir_box_id.clone()),
                rel_path: rel,
                name,
                size: size as u64,
                item_type: ItemType::File,
                sha1: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
                etag: Some(if file_i == 0 { "2" } else { "1" }.to_string()),
                modified_at: Some(now_s.clone()),
                content_modified_at: Some(now_s.clone()),
            });
        }
    }

    let ignore = IgnoreFilter::empty();
    let policy = ReconcilePolicy::default();

    measure(min_secs, || {
        let local = scan_local_tree(&root, &ignore).unwrap();
        let outcome = reconcile_three_way(1, &baseline, &local, &remote, &policy, |_| None);
        let n = match outcome {
            ReconcileOutcome::Planned { actions } => actions.len(),
            ReconcileOutcome::CircuitBreakerTripped {
                detected_file_deletes,
                ..
            } => detected_file_deletes,
        };
        black_box(n);
    })
}

fn bench_sqlite_10k_badges_and_prefix(min_secs: f64) -> (f64, u64) {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("bench.sqlite");
    let store = StateStore::open(&db_path).unwrap();
    let root_dir = tmp.path().join("SyncRoot");
    fs::create_dir_all(&root_dir).unwrap();
    let mounts = MountTable::from_mount_points([root_dir
        .ancestors()
        .last()
        .unwrap()
        .to_string_lossy()
        .into_owned()]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "1000",
        "SyncRoot",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    let now_s = "2026-12-20T12:00:00Z".to_string();
    let mut batch = Vec::with_capacity(10_200);
    for d in 0..100usize {
        let dir_rel = format!("project_{d:03}");
        let dir_id = format!("bd-{d:04}");
        batch.push(TrackedItem {
            box_id: dir_id.clone(),
            sync_root_id: root.id,
            parent_box_id: Some("1000".to_string()),
            item_type: ItemType::Folder,
            rel_path: dir_rel.clone(),
            name: dir_rel.clone(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        });
        for f in 0..100usize {
            let name = format!("item_{f:03}.bin");
            batch.push(TrackedItem {
                box_id: format!("bf-{d:03}-{f:03}"),
                sync_root_id: root.id,
                parent_box_id: Some(dir_id.clone()),
                item_type: ItemType::File,
                rel_path: format!("{dir_rel}/{name}"),
                name,
                size: 4096,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            });
        }
    }
    store.bulk_upsert_tracked_items(&batch).unwrap();

    let exact: Vec<String> = (0..50)
        .map(|i| format!("project_{i:03}/item_010.bin"))
        .collect();
    let prefixes: Vec<String> = (0..50).map(|i| format!("project_{i:03}")).collect();
    let now = Utc::now();

    measure(min_secs, || {
        let snap = store
            .load_disk_root_badge_batch(root.id, &exact, &prefixes, &prefixes, 128, now)
            .unwrap();
        let children = store
            .list_direct_tracked_children(root.id, "bd-0042", "project_042")
            .unwrap();
        let summary = store
            .summarize_tracked_files_under_prefix(root.id, "project_042", 16)
            .unwrap();
        black_box((snap.exact_tracked.len(), children.len(), summary.0));
    })
}

fn bench_ignore_filter_20k(min_secs: f64) -> (f64, u64) {
    let global = GlobalIgnoreConfig {
        enabled_presets: vec![
            IgnorePresetId::EnvAndSystemCaches,
            IgnorePresetId::PythonMlCaches,
            IgnorePresetId::BuildOutputs,
            IgnorePresetId::IdeMetadata,
            IgnorePresetId::LogsAndTemp,
            IgnorePresetId::AiCodingAgents,
        ],
        ..GlobalIgnoreConfig::default()
    };
    let exclusions = vec![ExclusionRule {
        id: 1,
        sync_root_id: 1,
        rule_type: ExclusionRuleType::RelPath,
        pattern: "Archive/2020".to_string(),
        created_at: "2026-12-20T00:00:00Z".to_string(),
    }];
    let mut filter = IgnoreFilter::from_global_and_exclusion_rules(&global, &exclusions);
    for pat in ["*.tmp", "build-artifacts/", "scratch/**/*.bak"] {
        filter.add_custom_pattern(pat, IgnoreRuleLayer::GlobalRule);
    }
    filter.add_boxignore_file("repo", "*.pyc\ndist/\n*.swp\n");

    let paths: Vec<(String, bool)> = (0..20_000usize)
        .map(|i| match i % 8 {
            0 => (format!("repo/src/mod_{}/file_{i}.rs", i % 50), false),
            1 => (format!("repo/node_modules/pkg_{}/index.js", i % 50), false),
            2 => (format!("repo/__pycache__/mod_{i}.cpython-312.pyc"), false),
            3 => (format!("Archive/2020/data_{i}.csv"), false),
            4 => (format!("docs/notes/paper_{i}.pdf"), false),
            5 => (format!("scratch/run_{}/out_{i}.bak", i % 20), false),
            6 => (format!("repo/target/debug/deps/lib_{i}.rlib"), false),
            _ => (format!("repo/subdir_{}", i % 200), true),
        })
        .collect();

    measure(min_secs, || {
        let mut ignored = 0usize;
        for (p, is_dir) in &paths {
            if filter.should_ignore_local(p, *is_dir) {
                ignored += 1;
            }
        }
        black_box(ignored);
    })
}

fn bench_vfs_meta_and_rollup_5k(min_secs: f64) -> (f64, u64) {
    let overlay = Arc::new(OnlineOverlayIndex::new(1));
    let mut table = MetadataTable::new("0", 12_000);
    table.set_overlay(Arc::clone(&overlay));

    let mut dir_inos = Vec::with_capacity(50);
    for d in 0..50usize {
        let name = format!("folder_{d:02}");
        let ino = table.upsert_node(
            1,
            name.clone(),
            name.clone(),
            NodeBacking::RemoteFolder {
                box_id: format!("fd-{d:04}"),
                etag: Some("1".to_string()),
                modified_ns: 1_700_000_000_000_000_000,
            },
        );
        dir_inos.push((ino, name));
        for f in 0..100usize {
            let fname = format!("file_{f:03}.dat");
            let rel = format!("folder_{d:02}/{fname}");
            table.upsert_node(
                ino,
                fname,
                rel,
                NodeBacking::RemoteFile {
                    box_id: format!("ff-{d:02}-{f:03}"),
                    parent_box_id: format!("fd-{d:04}"),
                    size: 16_384,
                    sha1: None,
                    etag: Some("1".to_string()),
                    content_modified_at: None,
                    modified_ns: 1_700_000_000_000_000_000,
                },
            );
        }
    }

    let pinned_rows: Vec<PinnedItem> = (0..50usize)
        .map(|d| PinnedItem {
            id: (d + 1) as i64,
            sync_root_id: 1,
            box_id: format!("ff-{d:02}-005"),
            item_type: ItemType::File,
            rel_path: format!("folder_{d:02}/file_005.dat"),
            pinned_path: None,
            expected_size: Some(16_384),
            expected_sha1: None,
            expected_etag: Some("1".to_string()),
            hydrated: true,
            created_at: "2026-12-20T00:00:00Z".to_string(),
            updated_at: "2026-12-20T00:00:00Z".to_string(),
        })
        .collect();
    let resident_map: HashMap<String, u64> = (0..200usize)
        .map(|i| (format!("ff-{:02}-{:03}", i % 50, i % 100), 16_384))
        .collect();
    measure(min_secs, || {
        let mut acc = 0usize;
        for (ino, rel) in &dir_inos {
            let b = eval_dir_rollup_in_meta(&table, *ino, rel, false, &pinned_rows, &resident_map);
            acc += b as usize;
            if let Some(rec) = table.get(*ino) {
                acc += rec.rel_path.len();
            }
        }
        black_box(acc);
    })
}

fn bench_chunked_sha1_and_namemap_16m(min_secs: f64) -> (f64, u64) {
    let payload: Vec<u8> = (0..(16 * 1024 * 1024))
        .map(|i| ((i * 31 + 17) & 0xFF) as u8)
        .collect();
    let sample_names: Vec<String> = (0..500usize)
        .map(|i| match i % 4 {
            0 => format!("trailing space {i} "),
            1 => format!("emoji_🚀_report_{i}.pdf"),
            2 => format!("CaseFile_{i}.txt"),
            _ => format!("script_{i}.sh"),
        })
        .collect();
    let occupied: HashSet<String> = HashSet::new();

    measure(min_secs, || {
        let s1 = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &payload);
        let s2 = digest::digest(&digest::SHA256, &payload);
        let mut encoded_len = s1.as_ref()[0] as usize + s2.as_ref()[0] as usize;
        for (idx, name) in sample_names.iter().enumerate() {
            let e = if idx % 4 == 3 {
                encode_safe_waf_gzip_box_name(name, &occupied)
            } else {
                encode_safe_box_name(name, ItemType::File, &occupied)
            };
            encoded_len += e.len();
        }
        black_box(encoded_len);
    })
}

fn bench_adopt_preview_3k(min_secs: f64) -> (f64, u64) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("AdoptRoot");
    fs::create_dir_all(&root).unwrap();

    let mut local_entries = Vec::with_capacity(3000);
    let mut remote_entries = Vec::with_capacity(3000);
    let now_s = "2026-12-20T12:00:00Z".to_string();

    for d in 0..30usize {
        let dir_rel = format!("group_{d:02}");
        let dir_id = format!("ad-{d:03}");
        local_entries.push(LocalSnapshotEntry {
            rel_path: dir_rel.clone(),
            name: dir_rel.clone(),
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns: 1_700_000_000_000_000_000,
            dev: Some(1),
            ino: Some((d + 10) as i64),
            sha1: None,
            remote_name: None,
        });
        remote_entries.push(RemoteSnapshotEntry {
            box_id: dir_id.clone(),
            parent_box_id: Some("0".to_string()),
            rel_path: dir_rel.clone(),
            name: dir_rel.clone(),
            item_type: ItemType::Folder,
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            modified_at: Some(now_s.clone()),
            content_modified_at: Some(now_s.clone()),
        });
        for f in 0..100usize {
            let name = format!("doc_{f:03}.txt");
            let rel = format!("{dir_rel}/{name}");
            let sz = (1000 + d * 100 + f) as u64;
            let fake_sha1 = format!("{d:020x}{f:020x}");
            local_entries.push(LocalSnapshotEntry {
                rel_path: rel.clone(),
                name: name.clone(),
                item_type: ItemType::File,
                size: sz,
                mtime_ns: 1_700_000_000_000_000_000,
                dev: Some(1),
                ino: Some((1000 + d * 100 + f) as i64),
                sha1: None,
                remote_name: None,
            });
            remote_entries.push(RemoteSnapshotEntry {
                box_id: format!("af-{d:02}-{f:03}"),
                parent_box_id: Some(dir_id.clone()),
                rel_path: rel,
                name,
                item_type: ItemType::File,
                size: sz,
                sha1: Some(fake_sha1),
                etag: Some("1".to_string()),
                modified_at: Some(now_s.clone()),
                content_modified_at: Some(now_s.clone()),
            });
        }
    }

    measure(min_secs, || {
        let local_scan = LocalScanOutput {
            entries: local_entries.clone(),
            case_collisions: Vec::new(),
            invalid_names: Vec::new(),
            unreadable_prefixes: Vec::new(),
        };
        let preview = build_adoption_preview(
            AdoptionPreviewInput {
                local_dir: &root,
                box_folder_id: "0",
                trust_posix_inodes: true,
                local_scan,
                remote_entries: remote_entries.clone(),
                excluded_absent_top_folders: Vec::new(),
                options: AdoptionScanOptions::default(),
            },
            |rel| {
                // Deterministic O(1) hash lookup mirroring cached size-gated SHA-1.
                let mut parts = rel.split('/');
                let d: usize = parts
                    .next()
                    .and_then(|s| s.strip_prefix("group_"))
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
                let f: usize = parts
                    .next()
                    .and_then(|s| s.strip_prefix("doc_"))
                    .and_then(|s| s.strip_suffix(".txt"))
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
                Ok(format!("{d:020x}{f:020x}"))
            },
        )
        .unwrap();
        black_box(preview.items.len());
    })
}

fn main() {
    let mut min_secs = 0.35f64;
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--min-seconds" && i + 1 < args.len() {
            min_secs = args[i + 1].parse().unwrap_or(0.35);
            i += 2;
        } else {
            i += 1;
        }
    }

    type BenchFn = fn(f64) -> (f64, u64);
    let mut results: BTreeMap<&'static str, serde_json::Value> = BTreeMap::new();
    let workloads: Vec<(&'static str, BenchFn)> = vec![
        ("scan_and_plan_1k", bench_scan_and_plan_1k),
        (
            "sqlite_10k_badges_and_prefix",
            bench_sqlite_10k_badges_and_prefix,
        ),
        ("ignore_filter_20k", bench_ignore_filter_20k),
        ("vfs_meta_and_rollup_5k", bench_vfs_meta_and_rollup_5k),
        (
            "chunked_sha1_and_namemap_16m",
            bench_chunked_sha1_and_namemap_16m,
        ),
        ("adopt_preview_3k", bench_adopt_preview_3k),
    ];

    for (name, func) in workloads {
        let (mean_secs, iters) = func(min_secs);
        results.insert(
            name,
            serde_json::json!({
                "mean_secs": mean_secs,
                "iters": iters,
            }),
        );
    }

    let output = serde_json::json!({
        "workloads": results,
    });
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
