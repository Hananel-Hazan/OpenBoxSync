use crate::box_api::BoxApiClient;
use crate::db::{ExclusionRule, ItemType};
use crate::ignore::{normalize_rel_path, GlobalIgnoreConfig, IgnoreFilter, BOXIGNORE_FILENAME};
use crate::reconciler::{
    compute_sha1_hex_cancellable, compute_sha1_hex_sync,
    fetch_remote_subtrees_concurrent_with_folder_filter, scan_local_subtree_checked_with_progress,
    CancelSignal, LocalSnapshotEntry, ReconcileError, RemoteSnapshotEntry,
    DEFAULT_REMOTE_CRAWL_CONCURRENCY,
};
use crate::startup::MountTable;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use super::helpers::map_reconcile_err;
use super::recommend::{build_adoption_preview, AdoptionPreviewInput};
use super::types::{
    AdoptionError, AdoptionJobPhase, AdoptionJobProgress, AdoptionPreview, AdoptionScanOptions,
    ExcludedTopFolder,
};

/// Maximum worker threads used for parallel local SHA-1 verification during adoption scans.
const MAX_ADOPTION_HASH_WORKERS: usize = 4;

struct AdoptionScanRequest<'a, F> {
    client: &'a BoxApiClient,
    local_dir: &'a Path,
    box_folder_id: &'a str,
    global_ignore: &'a GlobalIgnoreConfig,
    existing_exclusions: &'a [ExclusionRule],
    mount_table: &'a MountTable,
    options: AdoptionScanOptions,
    cancel: Option<CancelSignal>,
    on_progress: F,
}

struct HashCandidatesContext<'a, F> {
    local_dir: &'a Path,
    local_entries: &'a [LocalSnapshotEntry],
    candidates: &'a [usize],
    bytes_to_hash: u64,
    cancel: Option<&'a CancelSignal>,
    started_at: Instant,
    shared_progress: &'a Arc<StdMutex<AdoptionJobProgress>>,
    on_progress: &'a Arc<F>,
}

/// Read-only pre-flight folder adoption scanner.
/// Never modifies local files, never writes `.openboxsync-root`, never mutates SQLite, and never
/// issues write calls to Box.
pub struct AdoptionScanner;

impl AdoptionScanner {
    pub async fn scan(
        client: &BoxApiClient,
        local_dir: &Path,
        box_folder_id: &str,
        existing_exclusions: &[ExclusionRule],
        mount_table: &MountTable,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionPreview, AdoptionError> {
        Self::scan_with_global(
            client,
            local_dir,
            box_folder_id,
            &GlobalIgnoreConfig::default(),
            existing_exclusions,
            mount_table,
            options,
        )
        .await
    }

    pub async fn scan_with_global(
        client: &BoxApiClient,
        local_dir: &Path,
        box_folder_id: &str,
        global_ignore: &GlobalIgnoreConfig,
        existing_exclusions: &[ExclusionRule],
        mount_table: &MountTable,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionPreview, AdoptionError> {
        Self::scan_with_request(AdoptionScanRequest {
            client,
            local_dir,
            box_folder_id,
            global_ignore,
            existing_exclusions,
            mount_table,
            options,
            cancel: None,
            on_progress: |_| {},
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn scan_with_progress<F>(
        client: &BoxApiClient,
        local_dir: &Path,
        box_folder_id: &str,
        existing_exclusions: &[ExclusionRule],
        mount_table: &MountTable,
        options: AdoptionScanOptions,
        cancel: Option<CancelSignal>,
        on_progress: F,
    ) -> Result<AdoptionPreview, AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        Self::scan_with_request(AdoptionScanRequest {
            client,
            local_dir,
            box_folder_id,
            global_ignore: &GlobalIgnoreConfig::default(),
            existing_exclusions,
            mount_table,
            options,
            cancel,
            on_progress,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn scan_with_progress_and_global<F>(
        client: &BoxApiClient,
        local_dir: &Path,
        box_folder_id: &str,
        global_ignore: &GlobalIgnoreConfig,
        existing_exclusions: &[ExclusionRule],
        mount_table: &MountTable,
        options: AdoptionScanOptions,
        cancel: Option<CancelSignal>,
        on_progress: F,
    ) -> Result<AdoptionPreview, AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        Self::scan_with_request(AdoptionScanRequest {
            client,
            local_dir,
            box_folder_id,
            global_ignore,
            existing_exclusions,
            mount_table,
            options,
            cancel,
            on_progress,
        })
        .await
    }

    async fn scan_with_request<F>(
        req: AdoptionScanRequest<'_, F>,
    ) -> Result<AdoptionPreview, AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        let AdoptionScanRequest {
            client,
            local_dir,
            box_folder_id,
            global_ignore,
            existing_exclusions,
            mount_table,
            options,
            cancel,
            on_progress,
        } = req;

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(AdoptionError::Cancelled);
        }
        if local_dir.as_os_str().is_empty() {
            return Err(AdoptionError::InvalidDirectory(
                "local directory path cannot be empty".to_string(),
            ));
        }
        let dir_meta = fs::symlink_metadata(local_dir).map_err(|e| {
            AdoptionError::InvalidDirectory(format!(
                "cannot inspect local directory {}: {e}",
                local_dir.display()
            ))
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(AdoptionError::InvalidDirectory(format!(
                "{} must be an existing non-symlink directory",
                local_dir.display()
            )));
        }

        let started_at = Instant::now();
        let on_progress = Arc::new(on_progress);
        let shared_progress = Arc::new(StdMutex::new(AdoptionJobProgress {
            phase: AdoptionJobPhase::ScanningLocal,
            message: "Scanning local directory...".to_string(),
            ..AdoptionJobProgress::default()
        }));
        let emit_progress = {
            let on_progress = Arc::clone(&on_progress);
            let shared_progress = Arc::clone(&shared_progress);
            move |mutate: &dyn Fn(&mut AdoptionJobProgress)| {
                let snap = {
                    let mut guard = shared_progress.lock().unwrap_or_else(|e| e.into_inner());
                    mutate(&mut guard);
                    guard.elapsed_secs = started_at.elapsed().as_secs();
                    guard.clone()
                };
                on_progress(snap);
            }
        };
        emit_progress(&|_| {});

        let trust_posix_inodes = mount_table.supports_reliable_posix_inodes(local_dir);
        let local_dir_owned = local_dir.to_path_buf();
        let global_ignore_owned = global_ignore.clone();
        let existing_exclusions_owned = existing_exclusions.to_vec();
        let cancel_local = cancel.clone();
        let on_progress_local = Arc::clone(&on_progress);
        let shared_local = Arc::clone(&shared_progress);

        let (local_scan, remote_ignore) = tokio::task::spawn_blocking(move || {
            let base_ignore = IgnoreFilter::load_from_root_with_global(
                &local_dir_owned,
                &global_ignore_owned,
                &existing_exclusions_owned,
            );
            let mut last_emit = Instant::now() - Duration::from_secs(1);
            let local_scan = scan_local_subtree_checked_with_progress(
                &local_dir_owned,
                "",
                &base_ignore,
                None,
                trust_posix_inodes,
                cancel_local.as_ref(),
                |lp| {
                    if last_emit.elapsed() >= Duration::from_millis(120)
                        || lp.dirs_scanned <= 1
                        || lp.dirs_scanned.is_multiple_of(32)
                    {
                        last_emit = Instant::now();
                        let snap = {
                            let mut guard = shared_local.lock().unwrap_or_else(|e| e.into_inner());
                            guard.phase = AdoptionJobPhase::ScanningLocal;
                            guard.local_dirs_scanned = lp.dirs_scanned;
                            guard.local_entries_found = lp.entries_found;
                            guard.local_bytes_found = lp.total_bytes;
                            guard.current_path = lp.current_path;
                            guard.elapsed_secs = started_at.elapsed().as_secs();
                            guard.message = format!(
                                "Scanning local directory... ({} folders, {} items)",
                                lp.dirs_scanned, lp.entries_found
                            );
                            guard.clone()
                        };
                        on_progress_local(snap);
                    }
                },
            )?;

            // Collect nested `.boxignore` rules discovered inside local subdirectories so remote
            // filtering honors subdirectory `.boxignore` files identically to `scan_local_tree_checked`.
            let mut remote_ignore = base_ignore;
            for entry in &local_scan.entries {
                if cancel_local
                    .as_ref()
                    .is_some_and(CancelSignal::is_cancelled)
                {
                    return Err(ReconcileError::Cancelled);
                }
                if entry.item_type == ItemType::Folder {
                    let sub_boxignore = local_dir_owned
                        .join(&entry.rel_path)
                        .join(BOXIGNORE_FILENAME);
                    if let Ok(content) = fs::read_to_string(&sub_boxignore) {
                        remote_ignore.add_boxignore_file(&entry.rel_path, &content);
                    }
                }
            }
            Ok::<_, ReconcileError>((local_scan, remote_ignore))
        })
        .await
        .map_err(|e| AdoptionError::Io(io::Error::other(format!("scan task failed: {e}"))))?
        .map_err(map_reconcile_err)?;

        let local_dirs_total = local_scan
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::Folder)
            .count()
            + 1;
        let local_bytes_total: u64 = local_scan
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::File)
            .map(|e| e.size)
            .sum();
        emit_progress(&|p| {
            p.phase = AdoptionJobPhase::FetchingRemote;
            p.local_dirs_scanned = local_dirs_total;
            p.local_entries_found = local_scan.entries.len();
            p.local_bytes_found = local_bytes_total;
            p.current_path = None;
            p.message = "Fetching top-level Box folder listing...".to_string();
        });

        let local_folders_lower: HashSet<String> = local_scan
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::Folder)
            .map(|e| normalize_rel_path(&e.rel_path).to_lowercase())
            .collect();

        // Fetch top-level Box items first, and prune any remote folder (at depth 1 OR nested
        // depths) that does not exist on local disk BEFORE crawling into its subtree when
        // `exclude_absent_top_folders == true`.
        let top_items = if let Some(ref sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(AdoptionError::Cancelled),
                res = client.list_all_folder_items(box_folder_id) => res?,
            }
        } else {
            client.list_all_folder_items(box_folder_id).await?
        };

        let mut remote_entries: Vec<RemoteSnapshotEntry> = Vec::new();
        let mut excluded_absent_top_folders: Vec<ExcludedTopFolder> = Vec::new();
        let mut crawl_seeds: Vec<(String, String)> = Vec::new();

        for entry in top_items {
            if entry.item_status.as_deref().is_some_and(|s| s != "active") {
                continue;
            }
            let rel_path = entry.name.clone();
            if remote_ignore.should_ignore_remote(
                &entry.id,
                &entry.item_type,
                &rel_path,
                &entry.name,
            ) {
                continue;
            }

            match entry.item_type.as_str() {
                "folder" => {
                    if options.exclude_absent_top_folders
                        && !local_folders_lower
                            .contains(&normalize_rel_path(&rel_path).to_lowercase())
                    {
                        excluded_absent_top_folders.push(ExcludedTopFolder {
                            box_id: entry.id,
                            name: entry.name,
                            rel_path,
                        });
                        continue;
                    }

                    let folder_id = entry.id.clone();
                    remote_entries.push(RemoteSnapshotEntry {
                        box_id: entry.id,
                        parent_box_id: entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(box_folder_id.to_string())),
                        rel_path: rel_path.clone(),
                        name: entry.name,
                        item_type: ItemType::Folder,
                        size: 0,
                        sha1: None,
                        etag: entry.etag,
                        modified_at: entry.modified_at,
                        content_modified_at: entry.content_modified_at,
                    });

                    crawl_seeds.push((folder_id, rel_path));
                }
                "file" => {
                    remote_entries.push(RemoteSnapshotEntry {
                        box_id: entry.id,
                        parent_box_id: entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(box_folder_id.to_string())),
                        rel_path,
                        name: entry.name,
                        item_type: ItemType::File,
                        size: entry.size.unwrap_or(0),
                        sha1: entry.sha1,
                        etag: entry.etag,
                        modified_at: entry.modified_at,
                        content_modified_at: entry.content_modified_at,
                    });
                }
                _ => {}
            }
        }

        let top_entries_count = remote_entries.len();
        if !crawl_seeds.is_empty() {
            let on_progress_remote = Arc::clone(&on_progress);
            let shared_remote = Arc::clone(&shared_progress);
            let exclude_absent = options.exclude_absent_top_folders;
            let children = fetch_remote_subtrees_concurrent_with_folder_filter(
                client,
                crawl_seeds,
                &remote_ignore,
                DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                cancel.as_ref(),
                |entry, rel_path| {
                    if exclude_absent
                        && !local_folders_lower
                            .contains(&normalize_rel_path(rel_path).to_lowercase())
                    {
                        excluded_absent_top_folders.push(ExcludedTopFolder {
                            box_id: entry.id.clone(),
                            name: entry.name.clone(),
                            rel_path: rel_path.to_string(),
                        });
                        return false;
                    }
                    true
                },
                move |rp| {
                    let total_remote = top_entries_count + rp.items_discovered;
                    let folders_done = rp.folders_completed + 1;
                    let snap = {
                        let mut guard = shared_remote.lock().unwrap_or_else(|e| e.into_inner());
                        guard.phase = AdoptionJobPhase::FetchingRemote;
                        guard.remote_folders_scanned = folders_done;
                        guard.remote_folders_queued = rp.folders_queued;
                        guard.remote_entries_found = total_remote;
                        guard.current_path = rp.current_path;
                        guard.elapsed_secs = started_at.elapsed().as_secs();
                        guard.message = format!(
                            "Listing Box folders... ({} listed, {} remaining, {} items found)",
                            folders_done, rp.folders_queued, total_remote
                        );
                        guard.clone()
                    };
                    on_progress_remote(snap);
                },
            )
            .await
            .map_err(map_reconcile_err)?;
            remote_entries.extend(children);
        } else {
            emit_progress(&|p| {
                p.phase = AdoptionJobPhase::FetchingRemote;
                p.remote_folders_scanned = 1;
                p.remote_folders_queued = 0;
                p.remote_entries_found = top_entries_count;
                p.current_path = None;
            });
        }

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(AdoptionError::Cancelled);
        }

        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        excluded_absent_top_folders.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let local_dir_for_build = local_dir.to_path_buf();
        let box_folder_id_owned = box_folder_id.to_string();
        let cancel_hash = cancel.clone();
        let on_progress_hash = Arc::clone(&on_progress);
        let shared_hash = Arc::clone(&shared_progress);

        tokio::task::spawn_blocking(move || {
            let candidates = collect_hash_candidate_indices(&local_scan.entries, &remote_entries);
            let files_to_hash = candidates.len();
            let bytes_to_hash: u64 = candidates
                .iter()
                .map(|&idx| local_scan.entries[idx].size)
                .sum();

            let precomputed_hashes: HashMap<String, String> = if files_to_hash > 0 {
                let snap = {
                    let mut guard = shared_hash.lock().unwrap_or_else(|e| e.into_inner());
                    guard.phase = AdoptionJobPhase::HashingFiles;
                    guard.files_hashed = 0;
                    guard.files_to_hash = files_to_hash;
                    guard.bytes_hashed = 0;
                    guard.bytes_to_hash = bytes_to_hash;
                    guard.current_path = None;
                    guard.elapsed_secs = started_at.elapsed().as_secs();
                    guard.message =
                        format!("Verifying local SHA-1 hashes... (0 / {files_to_hash} files)");
                    guard.clone()
                };
                on_progress_hash(snap);

                hash_candidates_parallel(HashCandidatesContext {
                    local_dir: &local_dir_for_build,
                    local_entries: &local_scan.entries,
                    candidates: &candidates,
                    bytes_to_hash,
                    cancel: cancel_hash.as_ref(),
                    started_at,
                    shared_progress: &shared_hash,
                    on_progress: &on_progress_hash,
                })?
            } else {
                HashMap::new()
            };

            if cancel_hash.as_ref().is_some_and(CancelSignal::is_cancelled) {
                return Err(AdoptionError::Cancelled);
            }

            {
                let snap = {
                    let mut guard = shared_hash.lock().unwrap_or_else(|e| e.into_inner());
                    guard.phase = AdoptionJobPhase::BuildingPreview;
                    guard.current_path = None;
                    guard.elapsed_secs = started_at.elapsed().as_secs();
                    guard.message = "Comparing local & Box snapshots...".to_string();
                    guard.clone()
                };
                on_progress_hash(snap);
            }

            let hash_root = local_dir_for_build.clone();
            build_adoption_preview(
                AdoptionPreviewInput {
                    local_dir: &local_dir_for_build,
                    box_folder_id: &box_folder_id_owned,
                    trust_posix_inodes,
                    local_scan,
                    remote_entries,
                    excluded_absent_top_folders,
                    options,
                },
                move |rel_path| {
                    if let Some(digest) = precomputed_hashes.get(rel_path) {
                        return Ok(digest.clone());
                    }
                    compute_sha1_hex_sync(&hash_root.join(rel_path))
                },
            )
        })
        .await
        .map_err(|e| AdoptionError::Io(io::Error::other(format!("preview task failed: {e}"))))?
    }
}

/// Computes the exact deterministic set of local entry indices that `build_adoption_preview`
/// will hash across Passes 1–3, scheduled largest-first to minimize parallel worker tail latency.
fn collect_hash_candidate_indices(
    local_entries: &[LocalSnapshotEntry],
    remote_entries: &[RemoteSnapshotEntry],
) -> Vec<usize> {
    let mut local_matched = vec![false; local_entries.len()];
    let mut remote_matched = vec![false; remote_entries.len()];
    let mut seen: HashSet<usize> = HashSet::new();
    let mut candidates: Vec<usize> = Vec::new();

    let mut push_if_candidate = |l_idx: usize| {
        if seen.insert(l_idx) {
            candidates.push(l_idx);
        }
    };

    let local_idx_by_exact: HashMap<&str, usize> = local_entries
        .iter()
        .enumerate()
        .map(|(i, l)| (l.rel_path.as_str(), i))
        .collect();

    // Pass 1: exact rel_path
    for (r_idx, r) in remote_entries.iter().enumerate() {
        let Some(&l_idx) = local_idx_by_exact.get(r.rel_path.as_str()) else {
            continue;
        };
        let l = &local_entries[l_idx];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;
        if l.item_type == ItemType::File
            && r.item_type == ItemType::File
            && l.size == r.size
            && l.size > 0
            && l.sha1.is_none()
            && r.sha1.as_deref().is_some_and(|s| !s.is_empty())
        {
            push_if_candidate(l_idx);
        }
    }

    // Pass 2: case-insensitive rel_path
    let mut unmatched_local_by_lower: HashMap<String, usize> = HashMap::new();
    for (l_idx, l) in local_entries.iter().enumerate() {
        if !local_matched[l_idx] {
            unmatched_local_by_lower
                .entry(l.rel_path.to_lowercase())
                .or_insert(l_idx);
        }
    }
    for (r_idx, r) in remote_entries.iter().enumerate() {
        if remote_matched[r_idx] {
            continue;
        }
        let Some(&l_idx) = unmatched_local_by_lower.get(&r.rel_path.to_lowercase()) else {
            continue;
        };
        if local_matched[l_idx] {
            continue;
        }
        let l = &local_entries[l_idx];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;
        if l.item_type == ItemType::File
            && r.item_type == ItemType::File
            && l.size == r.size
            && l.size > 0
            && l.sha1.is_none()
            && r.sha1.as_deref().is_some_and(|s| !s.is_empty())
        {
            push_if_candidate(l_idx);
        }
    }

    // Pass 3: unmatched files with matching byte size > 0
    let mut unmatched_remote_sizes: HashSet<u64> = HashSet::new();
    for (r_idx, r) in remote_entries.iter().enumerate() {
        if remote_matched[r_idx] || r.item_type != ItemType::File || r.size == 0 {
            continue;
        }
        if r.sha1.as_deref().is_some_and(|s| !s.is_empty()) {
            unmatched_remote_sizes.insert(r.size);
        }
    }
    for (l_idx, l) in local_entries.iter().enumerate() {
        if local_matched[l_idx] || l.item_type != ItemType::File || l.size == 0 || l.sha1.is_some()
        {
            continue;
        }
        if unmatched_remote_sizes.contains(&l.size) {
            push_if_candidate(l_idx);
        }
    }

    candidates.sort_by(|&a, &b| {
        local_entries[b]
            .size
            .cmp(&local_entries[a].size)
            .then_with(|| local_entries[a].rel_path.cmp(&local_entries[b].rel_path))
    });
    candidates
}

fn hash_candidates_parallel<F>(
    ctx: HashCandidatesContext<'_, F>,
) -> Result<HashMap<String, String>, AdoptionError>
where
    F: Fn(AdoptionJobProgress) + Send + Sync,
{
    let total_files = ctx.candidates.len();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(1, MAX_ADOPTION_HASH_WORKERS)
        .min(total_files.max(1));

    let next_idx = AtomicUsize::new(0);
    let files_done = AtomicUsize::new(0);
    let bytes_done = AtomicU64::new(0);
    let last_emit = StdMutex::new(Instant::now() - Duration::from_secs(1));
    let results: StdMutex<HashMap<String, String>> =
        StdMutex::new(HashMap::with_capacity(total_files));
    let first_err: StdMutex<Option<AdoptionError>> = StdMutex::new(None);
    let local_abort = CancelSignal::new();

    let report_progress = |cur_path: Option<String>, force: bool| {
        let should_emit = if force {
            true
        } else if let Ok(mut guard) = last_emit.try_lock() {
            if guard.elapsed() >= Duration::from_millis(150) {
                *guard = Instant::now();
                true
            } else {
                false
            }
        } else {
            false
        };
        if !should_emit {
            return;
        }
        let f_done = files_done.load(Ordering::Relaxed);
        let b_done = bytes_done.load(Ordering::Relaxed);
        let snap = {
            let mut guard = ctx
                .shared_progress
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.phase = AdoptionJobPhase::HashingFiles;
            guard.files_hashed = f_done;
            guard.files_to_hash = total_files;
            guard.bytes_hashed = b_done.min(ctx.bytes_to_hash);
            guard.bytes_to_hash = ctx.bytes_to_hash;
            if cur_path.is_some() {
                guard.current_path = cur_path;
            }
            guard.elapsed_secs = ctx.started_at.elapsed().as_secs();
            guard.message =
                format!("Verifying local SHA-1 hashes... ({f_done} / {total_files} files)");
            guard.clone()
        };
        (ctx.on_progress)(snap);
    };

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if ctx.cancel.is_some_and(CancelSignal::is_cancelled) || local_abort.is_cancelled()
                {
                    break;
                }
                let pos = next_idx.fetch_add(1, Ordering::Relaxed);
                if pos >= total_files {
                    break;
                }
                let entry = &ctx.local_entries[ctx.candidates[pos]];
                let full_path = ctx.local_dir.join(&entry.rel_path);
                let rel_owned = entry.rel_path.clone();

                let mut pending_bytes = 0u64;
                let hash_res = compute_sha1_hex_cancellable(
                    &full_path,
                    || {
                        ctx.cancel.is_some_and(CancelSignal::is_cancelled)
                            || local_abort.is_cancelled()
                    },
                    |chunk_bytes| {
                        pending_bytes += chunk_bytes;
                        if pending_bytes >= 2 * 1024 * 1024 {
                            bytes_done.fetch_add(pending_bytes, Ordering::Relaxed);
                            pending_bytes = 0;
                            report_progress(Some(rel_owned.clone()), false);
                        }
                    },
                );
                if pending_bytes > 0 {
                    bytes_done.fetch_add(pending_bytes, Ordering::Relaxed);
                }

                match hash_res {
                    Ok(Some(digest)) => {
                        results
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(entry.rel_path.clone(), digest);
                        let done = files_done.fetch_add(1, Ordering::Relaxed) + 1;
                        report_progress(Some(entry.rel_path.clone()), done == total_files);
                    }
                    Ok(None) => {
                        local_abort.cancel();
                        break;
                    }
                    Err(err) => {
                        let mut err_guard = first_err.lock().unwrap_or_else(|e| e.into_inner());
                        if err_guard.is_none() {
                            *err_guard = Some(AdoptionError::Io(err));
                        }
                        local_abort.cancel();
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    if ctx.cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(AdoptionError::Cancelled);
    }
    Ok(results.into_inner().unwrap_or_else(|e| e.into_inner()))
}
