//! Read-only heavy-directory & ignore-hygiene auditor (`openboxsync ignore audit`).
//!
//! Scans a configured sync root or arbitrary local directory (bounded by `--max-entries`) using
//! the active ignore rules + `.boxignore` files and highlights:
//! - The heaviest non-ignored directories by file count and total size (flagging tiny-file storms
//!   that consume days of Box's ~240 uploads/min write quota).
//! - Heavy directories already listed in a repository's `.gitignore` (with copy-pasteable
//!   `.boxignore` / `openboxsync ignore add` suggestions; never mutating anything automatically).
//! - Auto-detectable cache/environment directories (`CACHEDIR.TAG`, Python/Conda venvs, Docker,
//!   Singularity/Apptainer, `pip --target`) that would be skipped if `env_and_system_caches` is
//!   enabled.

use anyhow::{bail, Result};
use clap::Args;
use openboxsync_core::db::{StateStore, SyncMode, SyncRoot};
use openboxsync_core::ignore::{
    detected_env_or_cache_reason, GlobalIgnoreConfig, IgnoreFilter, IgnorePresetId,
    BOXIGNORE_FILENAME,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::platform::to_os_fs_path;
use openboxsync_core::startup::{active_openboxsync_fuse_mounts, effective_sync_root_path};
use openboxsync_core::transfers::format_human_bytes;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Minimum file count to flag a directory as a tiny-file upload storm.
const TINY_FILE_STORM_MIN_FILES: u64 = 25_000;
/// Maximum average file size (256 KiB) to classify a high-count folder as a tiny-file storm.
const TINY_FILE_STORM_MAX_AVG_BYTES: u64 = 256 * 1024;
/// Conservative reference small-file throughput (~2.5 files/sec) for rough upload-time estimates.
const ESTIMATE_SMALL_FILES_PER_SEC: f64 = 2.5;

#[derive(Args, Debug)]
pub struct IgnoreAuditArgs {
    /// Sync root ID, sync root name, or local directory path to inspect (omitted: all enabled local roots)
    pub target: Option<String>,

    /// Maximum number of heaviest non-ignored directories to display per target
    #[arg(long, default_value_t = 12)]
    pub top: usize,

    /// Maximum directory entries to scan per target so multi-million-file drives stay fast
    #[arg(long, default_value_t = 500_000)]
    pub max_entries: usize,

    /// Maximum relative folder depth (`1..=6`) used for top-directory rollups
    #[arg(long, default_value_t = 3)]
    pub depth: usize,

    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditHeavyDir {
    pub rel_path: String,
    pub files: u64,
    pub bytes: u64,
    pub avg_file_bytes: u64,
    pub tiny_file_storm: bool,
    pub matched_by_gitignore: bool,
    pub estimated_small_file_hours: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditCacheCandidate {
    pub rel_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IgnoreAuditReport {
    pub label: String,
    pub path: String,
    pub root_id: Option<i64>,
    pub loaded_saved_rules: bool,
    pub env_cache_preset_enabled: bool,
    pub entries_scanned: usize,
    pub truncated_at_max_entries: bool,
    pub total_non_ignored_files: u64,
    pub total_non_ignored_bytes: u64,
    pub skipped_dirs_by_active_rules: u64,
    pub skipped_files_by_active_rules: u64,
    pub heaviest_dirs: Vec<AuditHeavyDir>,
    pub unignored_cache_candidates: Vec<AuditCacheCandidate>,
}

struct AuditTarget {
    label: String,
    root_id: Option<i64>,
    path: PathBuf,
    filter: IgnoreFilter,
    loaded_saved_rules: bool,
    env_cache_preset_enabled: bool,
}

#[derive(Default)]
struct DirAcc {
    files: u64,
    bytes: u64,
}

pub fn run_ignore_audit_command(
    paths: &AppPaths,
    system_mode: bool,
    args: IgnoreAuditArgs,
) -> Result<()> {
    let top = args.top.clamp(1, 100);
    let max_entries = args.max_entries.clamp(1_000, 10_000_000);
    let rollup_depth = args.depth.clamp(1, 6);

    let targets = resolve_audit_targets(paths, system_mode, args.target.as_deref())?;
    let fuse_mounts: HashSet<PathBuf> = active_openboxsync_fuse_mounts().into_iter().collect();

    let mut reports = Vec::with_capacity(targets.len());
    for target in targets {
        let rep = audit_directory_tree(
            &target.label,
            target.root_id,
            &target.path,
            &target.filter,
            target.loaded_saved_rules,
            target.env_cache_preset_enabled,
            top,
            max_entries,
            rollup_depth,
            &fuse_mounts,
        );
        reports.push(rep);
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        let admin_prefix = if system_mode {
            "sudo openboxsync --system"
        } else {
            "openboxsync"
        };
        for (idx, rep) in reports.iter().enumerate() {
            if idx > 0 {
                println!();
            }
            print_audit_report(rep, admin_prefix);
        }
    }
    Ok(())
}

fn resolve_audit_targets(
    paths: &AppPaths,
    system_mode: bool,
    raw_target: Option<&str>,
) -> Result<Vec<AuditTarget>> {
    let store_opt = if paths.db_path().exists() {
        StateStore::open_in_app_paths_for_mode(paths, system_mode).ok()
    } else {
        None
    };
    let (global_cfg, roots, loaded_saved_rules) = match store_opt.as_ref() {
        Some(store) => (
            store.load_global_ignore_config().unwrap_or_default(),
            store.list_sync_roots().unwrap_or_default(),
            true,
        ),
        None => (GlobalIgnoreConfig::default(), Vec::new(), false),
    };
    let env_preset_enabled = global_cfg
        .enabled_presets
        .contains(&IgnorePresetId::EnvAndSystemCaches)
        || global_cfg
            .enabled_presets
            .contains(&IgnorePresetId::ScientificAndDataTools);

    let make_root_target = |root: &SyncRoot| -> AuditTarget {
        let exclusions = store_opt
            .as_ref()
            .and_then(|s| s.list_exclusion_rules(root.id).ok())
            .unwrap_or_default();
        let filter = IgnoreFilter::from_global_and_exclusion_rules(&global_cfg, &exclusions);
        AuditTarget {
            label: root.name.clone(),
            root_id: Some(root.id),
            path: effective_sync_root_path(root).to_path_buf(),
            filter,
            loaded_saved_rules,
            env_cache_preset_enabled: env_preset_enabled,
        }
    };

    if let Some(raw) = raw_target {
        let trimmed = raw.trim();
        if let Ok(id) = trimmed.parse::<i64>() {
            if let Some(root) = roots.iter().find(|r| r.id == id) {
                return Ok(vec![make_root_target(root)]);
            }
        }
        if let Some(root) = roots.iter().find(|r| r.name.eq_ignore_ascii_case(trimmed)) {
            return Ok(vec![make_root_target(root)]);
        }
        let candidate_path = PathBuf::from(trimmed);
        if let Some(root) = roots
            .iter()
            .find(|r| effective_sync_root_path(r) == candidate_path.as_path())
        {
            return Ok(vec![make_root_target(root)]);
        }
        if candidate_path.is_dir() {
            let filter = IgnoreFilter::from_global_and_exclusion_rules(&global_cfg, &[]);
            let label = candidate_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(trimmed)
                .to_string();
            return Ok(vec![AuditTarget {
                label,
                root_id: None,
                path: candidate_path,
                filter,
                loaded_saved_rules,
                env_cache_preset_enabled: env_preset_enabled,
            }]);
        }
        bail!(
            "Target '{trimmed}' is neither a configured sync root (by ID, name, or path) nor an existing local directory."
        );
    }

    let local_roots: Vec<AuditTarget> = roots
        .iter()
        .filter(|r| r.enabled && r.sync_mode != SyncMode::OnlineOnly)
        .map(make_root_target)
        .collect();
    if local_roots.is_empty() {
        if system_mode && !loaded_saved_rules {
            bail!(
                "Could not read saved system backup roots (administrator access required). Pass a local folder path directly (e.g. `openboxsync ignore audit /path/to/folder`) or run with `sudo openboxsync --system ignore audit`."
            );
        }
        bail!(
            "No enabled local sync or backup roots found. Pass a local directory path to audit directly (e.g. `openboxsync ignore audit /path/to/folder`)."
        );
    }
    Ok(local_roots)
}

#[allow(clippy::too_many_arguments)]
pub fn audit_directory_tree(
    label: &str,
    root_id: Option<i64>,
    root_dir: &Path,
    base_filter: &IgnoreFilter,
    loaded_saved_rules: bool,
    env_cache_preset_enabled: bool,
    top: usize,
    max_entries: usize,
    rollup_depth: usize,
    fuse_mounts: &HashSet<PathBuf>,
) -> IgnoreAuditReport {
    let mut entries_scanned: usize = 0;
    let mut truncated = false;
    let mut total_files: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut skipped_dirs: u64 = 0;
    let mut skipped_files: u64 = 0;
    let mut dir_totals: HashMap<String, DirAcc> = HashMap::new();
    let mut gitignore_matched_dirs: HashSet<String> = HashSet::new();
    let mut cache_candidates: Vec<AuditCacheCandidate> = Vec::new();
    let mut seen_cache_paths: HashSet<String> = HashSet::new();

    // Iterative DFS stack: `(disk_path, rel_path, effective_boxignore_filter, optional_gitignore_filter)`.
    let mut root_filter = base_filter.clone();
    if let Ok(content) = fs::read_to_string(to_os_fs_path(&root_dir.join(BOXIGNORE_FILENAME))) {
        root_filter.add_boxignore_file("", &content);
    }
    let root_gitignore = load_gitignore_filter(root_dir, "", None);
    let mut stack: Vec<(PathBuf, String, IgnoreFilter, Option<IgnoreFilter>)> = vec![(
        root_dir.to_path_buf(),
        String::new(),
        root_filter,
        root_gitignore,
    )];

    while let Some((dir_path, dir_rel, dir_filter, dir_gitignore)) = stack.pop() {
        let os_dir = to_os_fs_path(&dir_path);
        let Ok(read_dir) = fs::read_dir(&os_dir) else {
            continue;
        };
        let mut child_dirs: Vec<(PathBuf, String)> = Vec::new();
        for entry in read_dir.flatten() {
            if entries_scanned >= max_entries {
                truncated = true;
                break;
            }
            entries_scanned += 1;

            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let rel = if dir_rel.is_empty() {
                name_str.to_string()
            } else {
                format!("{dir_rel}/{name_str}")
            };
            let entry_path = dir_path.join(&file_name);

            if ft.is_dir() {
                if fuse_mounts.contains(&entry_path) {
                    continue;
                }
                if dir_filter.should_ignore_local_dir_on_disk(&rel, &entry_path) {
                    skipped_dirs += 1;
                    continue;
                }
                if !env_cache_preset_enabled && cache_candidates.len() < 25 {
                    if let Some(reason) = detected_env_or_cache_reason(&entry_path) {
                        if seen_cache_paths.insert(rel.clone()) {
                            cache_candidates.push(AuditCacheCandidate {
                                rel_path: rel.clone(),
                                reason: reason.to_string(),
                            });
                        }
                    }
                }
                if let Some(ref gi) = dir_gitignore {
                    if gi.should_ignore_local(&rel, true) {
                        gitignore_matched_dirs.insert(rel.clone());
                    }
                }
                child_dirs.push((entry_path, rel));
            } else if ft.is_file() {
                if dir_filter.should_ignore_local(&rel, false) {
                    skipped_files += 1;
                    continue;
                }
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                total_files += 1;
                total_bytes = total_bytes.saturating_add(size);

                // Attribute this file to each enclosing relative directory prefix up to `rollup_depth`.
                if !dir_rel.is_empty() {
                    let mut prefix = String::new();
                    for (depth_idx, seg) in dir_rel.split('/').enumerate() {
                        if depth_idx >= rollup_depth {
                            break;
                        }
                        if !prefix.is_empty() {
                            prefix.push('/');
                        }
                        prefix.push_str(seg);
                        let acc = dir_totals.entry(prefix.clone()).or_default();
                        acc.files += 1;
                        acc.bytes = acc.bytes.saturating_add(size);
                    }
                }
            }
        }
        if truncated {
            break;
        }
        // Sort reverse so popping traverses lexically in deterministic order.
        child_dirs.sort_by(|a, b| b.1.cmp(&a.1));
        for (c_path, c_rel) in child_dirs {
            let mut next_filter = dir_filter.clone();
            if let Ok(content) = fs::read_to_string(to_os_fs_path(&c_path.join(BOXIGNORE_FILENAME)))
            {
                next_filter.add_boxignore_file(&c_rel, &content);
            }
            let next_gitignore = load_gitignore_filter(&c_path, &c_rel, dir_gitignore.as_ref());
            stack.push((c_path, c_rel, next_filter, next_gitignore));
        }
    }

    let mut heaviest_dirs: Vec<AuditHeavyDir> = dir_totals
        .into_iter()
        .filter(|(_, acc)| acc.files > 0)
        .map(|(rel_path, acc)| {
            let avg_file_bytes = acc.bytes / acc.files.max(1);
            let tiny_file_storm = acc.files >= TINY_FILE_STORM_MIN_FILES
                && avg_file_bytes <= TINY_FILE_STORM_MAX_AVG_BYTES;
            let matched_by_gitignore =
                is_equal_or_under_gitignore(&rel_path, &gitignore_matched_dirs);
            let estimated_small_file_hours = if acc.files >= 10_000 {
                Some(((acc.files as f64) / ESTIMATE_SMALL_FILES_PER_SEC) / 3600.0)
            } else {
                None
            };
            AuditHeavyDir {
                rel_path,
                files: acc.files,
                bytes: acc.bytes,
                avg_file_bytes,
                tiny_file_storm,
                matched_by_gitignore,
                estimated_small_file_hours,
            }
        })
        .collect();

    heaviest_dirs.sort_by(|a, b| {
        b.files
            .cmp(&a.files)
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    heaviest_dirs.truncate(top);

    IgnoreAuditReport {
        label: label.to_string(),
        path: root_dir.display().to_string(),
        root_id,
        loaded_saved_rules,
        env_cache_preset_enabled,
        entries_scanned,
        truncated_at_max_entries: truncated,
        total_non_ignored_files: total_files,
        total_non_ignored_bytes: total_bytes,
        skipped_dirs_by_active_rules: skipped_dirs,
        skipped_files_by_active_rules: skipped_files,
        heaviest_dirs,
        unignored_cache_candidates: cache_candidates,
    }
}

fn load_gitignore_filter(
    dir_path: &Path,
    dir_rel: &str,
    parent: Option<&IgnoreFilter>,
) -> Option<IgnoreFilter> {
    let gi_path = to_os_fs_path(&dir_path.join(".gitignore"));
    let Ok(meta) = fs::symlink_metadata(&gi_path) else {
        return parent.cloned();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 * 1024 {
        return parent.cloned();
    }
    let Ok(content) = fs::read_to_string(&gi_path) else {
        return parent.cloned();
    };
    let mut filter = parent.cloned().unwrap_or_else(IgnoreFilter::empty);
    filter.add_boxignore_file(dir_rel, &content);
    Some(filter)
}

fn is_equal_or_under_gitignore(rel_path: &str, matched: &HashSet<String>) -> bool {
    if matched.contains(rel_path) {
        return true;
    }
    for (idx, b) in rel_path.bytes().enumerate() {
        if b == b'/' && matched.contains(&rel_path[..idx]) {
            return true;
        }
    }
    false
}

fn print_audit_report(rep: &IgnoreAuditReport, admin_prefix: &str) {
    let id_suffix = rep
        .root_id
        .map(|id| format!(" (root_id={id})"))
        .unwrap_or_default();
    println!("Ignore Audit: {}{id_suffix}", rep.label);
    println!("  Path:                 {}", rep.path);
    println!(
        "  Active Rules Loaded:  {}{}",
        if rep.loaded_saved_rules {
            "yes"
        } else {
            "no (built-in + .boxignore only)"
        },
        if rep.env_cache_preset_enabled {
            " [env_and_system_caches enabled]"
        } else {
            " [env_and_system_caches disabled]"
        }
    );
    println!(
        "  Scanned Entries:      {}{}",
        rep.entries_scanned,
        if rep.truncated_at_max_entries {
            " (reached --max-entries limit; counts are lower bounds)"
        } else {
            ""
        }
    );
    println!(
        "  Non-Ignored Totals:   {} file(s), {} (skipped {} dir(s), {} file(s) by active rules)",
        rep.total_non_ignored_files,
        format_human_bytes(rep.total_non_ignored_bytes),
        rep.skipped_dirs_by_active_rules,
        rep.skipped_files_by_active_rules
    );

    if rep.heaviest_dirs.is_empty() {
        println!("  Heaviest Folders:     none");
    } else {
        println!("  Heaviest Non-Ignored Folders:");
        for d in &rep.heaviest_dirs {
            let mut flags = Vec::new();
            if d.tiny_file_storm {
                flags.push("TINY-FILE STORM");
            }
            if d.matched_by_gitignore {
                flags.push(".gitignore match");
            }
            let est = d
                .estimated_small_file_hours
                .map(|h| {
                    if h >= 24.0 {
                        format!(", ~{:.1}d at ~2.5 files/s", h / 24.0)
                    } else {
                        format!(", ~{h:.1}h at ~2.5 files/s")
                    }
                })
                .unwrap_or_default();
            let flag_txt = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", flags.join(", "))
            };
            println!(
                "    - {:>9} files | {:>9} (avg {:>8}) | {}{}{}",
                d.files,
                format_human_bytes(d.bytes),
                format_human_bytes(d.avg_file_bytes),
                d.rel_path,
                est,
                flag_txt
            );
        }
    }

    if !rep.unignored_cache_candidates.is_empty() {
        println!(
            "  Detected Regenerable Caches (currently NOT skipped because `env_and_system_caches` is off):"
        );
        for c in &rep.unignored_cache_candidates {
            println!("    - {} ({})", c.rel_path, c.reason);
        }
        println!(
            "  Tip: enable the server/lab cache preset with `{admin_prefix} ignore preset env_and_system_caches --enable`"
        );
    }

    let gitignore_heavy: Vec<&AuditHeavyDir> = rep
        .heaviest_dirs
        .iter()
        .filter(|d| d.matched_by_gitignore)
        .take(5)
        .collect();
    if !gitignore_heavy.is_empty() {
        println!("  Optional Suggestions (heavy directories already ignored by Git):");
        for d in gitignore_heavy {
            if let Some(rid) = rep.root_id {
                println!(
                    "    - `{admin_prefix} ignore add --root-id {rid} \"{}/\"`",
                    d.rel_path
                );
            } else {
                println!("    - Add `{}/` to `.boxignore`", d.rel_path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openboxsync_core::ignore::CACHEDIR_TAG_SIGNATURE;
    use tempfile::TempDir;

    #[test]
    fn test_ignore_audit_flags_gitignore_heavy_dirs_and_cachedir_candidates() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Simulate a Git repo with a `.gitignore`-listed `.work/` scratch directory and a
        // `CACHEDIR.TAG` directory alongside normal user source code.
        let repo = root.join("project_alpha");
        fs::create_dir_all(repo.join(".work/batch")).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join(".gitignore"), ".work/\n").unwrap();
        for i in 0..12 {
            fs::write(repo.join(format!(".work/batch/tmp_{i}.txt")), b"scratch").unwrap();
        }
        fs::write(repo.join("src/main.rs"), b"fn main() {}\n").unwrap();

        let cache = root.join("tool_cache");
        fs::create_dir_all(&cache).unwrap();
        let mut tag = CACHEDIR_TAG_SIGNATURE.to_vec();
        tag.extend_from_slice(b"\n# cache\n");
        fs::write(cache.join("CACHEDIR.TAG"), &tag).unwrap();
        fs::write(cache.join("blob.bin"), vec![0u8; 4096]).unwrap();

        // 1. With `EnvAndSystemCaches` disabled: `tool_cache` is flagged as a cache candidate,
        //    and `project_alpha/.work` is flagged as a `.gitignore` match.
        let empty_filter = IgnoreFilter::empty();
        let rep_off = audit_directory_tree(
            "demo",
            Some(7),
            root,
            &empty_filter,
            true,
            false,
            10,
            10_000,
            3,
            &HashSet::new(),
        );
        assert!(!rep_off.truncated_at_max_entries);
        assert!(
            rep_off
                .unignored_cache_candidates
                .iter()
                .any(|c| c.rel_path == "tool_cache" && c.reason == "CACHEDIR.TAG"),
            "expected CACHEDIR.TAG candidate when preset is off: {:?}",
            rep_off.unignored_cache_candidates
        );
        let work_row = rep_off
            .heaviest_dirs
            .iter()
            .find(|d| d.rel_path == "project_alpha/.work")
            .expect("expected project_alpha/.work in heaviest_dirs");
        assert_eq!(work_row.files, 12);
        assert!(work_row.matched_by_gitignore);

        // 2. With `EnvAndSystemCaches` enabled: `tool_cache` is cleanly skipped by active rules.
        let preset_filter = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: vec![IgnorePresetId::EnvAndSystemCaches],
                custom_rules: Vec::new(),
            },
            &[],
        );
        let rep_on = audit_directory_tree(
            "demo",
            Some(7),
            root,
            &preset_filter,
            true,
            true,
            10,
            10_000,
            3,
            &HashSet::new(),
        );
        assert!(rep_on.skipped_dirs_by_active_rules >= 1);
        assert!(rep_on.unignored_cache_candidates.is_empty());
        assert!(
            !rep_on
                .heaviest_dirs
                .iter()
                .any(|d| d.rel_path == "tool_cache"),
            "CACHEDIR.TAG dir must be skipped when env_and_system_caches is active"
        );
    }

    #[test]
    fn test_ignore_audit_respects_max_entries_budget() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("many");
        fs::create_dir_all(&dir).unwrap();
        for i in 0..30 {
            fs::write(dir.join(format!("f_{i:02}.txt")), b"x").unwrap();
        }
        let rep = audit_directory_tree(
            "bounded",
            None,
            tmp.path(),
            &IgnoreFilter::empty(),
            false,
            false,
            5,
            10,
            2,
            &HashSet::new(),
        );
        assert!(rep.truncated_at_max_entries);
        assert_eq!(rep.entries_scanned, 10);
    }
}
