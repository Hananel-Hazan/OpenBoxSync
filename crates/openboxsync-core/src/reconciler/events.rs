use super::executor::{leave_out_unreadable, ExecutePlanRequest, FolderMapScope};
use super::planner::{parent_rel_of, CircuitBreakerTripInput, ThreeWayBlockingRequest};
use super::scanner::{
    ignore_for_rel_prefix, scan_local_direct_children_checked_with_context,
    should_fallback_for_scoped_deletes_async,
};
use super::*;

/// Raw `/2.0/events` batch fetched prior to mutating local disk roots.
#[derive(Debug, Clone, Default)]
pub struct RemoteEventsFetch {
    pub initial_pos: Option<String>,
    pub next_cursor: String,
    pub events: Vec<BoxEvent>,
    pub hit_page_cap: bool,
}

/// Result of polling `/2.0/events` across both disk-synced roots (`ActiveTwoWay`/`LowFreqClone`)
/// and virtual `OnlineOnly` mounts.
#[derive(Debug, Clone, Default)]
pub struct RemoteEventsCycleOutcome {
    pub reports: Vec<(i64, SyncRunReport)>,
    pub events: Vec<BoxEvent>,
    pub full_invalidation: bool,
    /// `true` when pagination stopped at the per-batch cap and successfully advanced
    /// `event_stream_position`, signalling the caller to schedule another incremental batch.
    pub has_more_pages: bool,
    /// `true` when at least one event in this batch matched a locally disk-synced root (either
    /// scoped folder or full-root reconciliation), vs. `false` when all events belonged to
    /// unselected folders or background sibling-host traffic.
    pub any_disk_scope_matched: bool,
    /// Folders that could not be updated, each with the reason. They are marked for a full
    /// comparison with Box, so the events of the other folders need not wait for them.
    pub failed_roots: Vec<(i64, String)>,
}

const LIVE_TRICKLE_TAIL_MAX_ENTRIES: usize = 64;
const LIVE_TRICKLE_TAIL_BUDGET: Duration = Duration::from_millis(1500);
const LIVE_TRICKLE_PREV_PAGE_BELOW: usize = 350;
const LIVE_TRICKLE_FAST_BUDGET: Duration = Duration::from_millis(250);

/// Lightweight projection of a tracked SQLite row cached per event batch so repeated lookups of
/// shared parent folders and `path_collection` ancestors hit SQLite at most once per batch.
#[derive(Debug, Clone)]
struct TrackedLookupHit {
    sync_root_id: i64,
    item_type: ItemType,
    rel_path: String,
    parent_box_id: Option<String>,
}

/// Returns `true` when `/2.0/events?limit=500` has clearly reached the live stream tip: after
/// spending at least `1.5s` draining pages, a partial page with `<= 64` entries (`< 13%` of
/// `limit = 500`) represents live trickle traffic (for example, 1..5 sibling servers uploading to
/// the same Box account) rather than an offline backlog.
pub(super) fn should_stop_event_pagination_at_live_tip(page_len: usize, elapsed: Duration) -> bool {
    page_len <= LIVE_TRICKLE_TAIL_MAX_ENTRIES && elapsed >= LIVE_TRICKLE_TAIL_BUDGET
}

/// Fast live-tip stop after a sub-full page (`prev_page_len < 350` out of `limit = 500`) is
/// followed by a trickle page (`page_len <= 64`) once at least `250ms` of real network time has
/// elapsed. Stops shared-account tail-chasing after 2 pages while never truncating full 500-entry
/// backlogs or `< 10ms` local multi-page mock tests.
pub(super) fn should_stop_event_pagination_after_subfull_page(
    page_idx: usize,
    prev_page_len: Option<usize>,
    page_len: usize,
    elapsed: Duration,
) -> bool {
    page_idx >= 1
        && prev_page_len.is_some_and(|prev| prev < LIVE_TRICKLE_PREV_PAGE_BELOW)
        && page_len <= LIVE_TRICKLE_TAIL_MAX_ENTRIES
        && elapsed >= LIVE_TRICKLE_FAST_BUDGET
}

fn lookup_tracked_by_box_id_cached(
    store: &StateStore,
    cache: &mut HashMap<String, Option<TrackedLookupHit>>,
    box_id: &str,
) -> Result<Option<TrackedLookupHit>, ReconcileError> {
    if box_id.is_empty() || box_id == "0" {
        return Ok(None);
    }
    if let Some(cached) = cache.get(box_id) {
        return Ok(cached.clone());
    }
    let hit = store
        .get_tracked_item_by_box_id(box_id)?
        .map(|item| TrackedLookupHit {
            sync_root_id: item.sync_root_id,
            item_type: item.item_type,
            rel_path: item.rel_path,
            parent_box_id: item.parent_box_id,
        });
    cache.insert(box_id.to_string(), hit.clone());
    Ok(hit)
}

fn lookup_tracked_box_id_by_rel_path_cached(
    store: &StateStore,
    cache: &mut HashMap<(i64, String), Option<String>>,
    sync_root_id: i64,
    rel_path: &str,
) -> Result<Option<String>, ReconcileError> {
    let key = (sync_root_id, rel_path.to_string());
    if let Some(cached) = cache.get(&key) {
        return Ok(cached.clone());
    }
    let hit = store
        .get_tracked_item_by_rel_path(sync_root_id, rel_path)?
        .map(|f| f.box_id);
    cache.insert(key, hit.clone());
    Ok(hit)
}

impl SyncEngine {
    /// Consumes Box User Event Stream updates since the persisted cursor and applies changes live
    /// for both `ActiveTwoWay` and `LowFreqClone` roots.
    pub async fn apply_remote_events(
        &self,
        root: &SyncRoot,
    ) -> Result<SyncRunReport, ReconcileError> {
        let reports = self
            .apply_remote_events_for_roots(std::slice::from_ref(root))
            .await?;
        Ok(reports
            .into_iter()
            .next()
            .map(|(_, rep)| rep)
            .unwrap_or_else(SyncRunReport::empty_completed))
    }

    /// Consumes Box User Event Stream updates once for all enabled `roots`, inspecting
    /// `BoxEvent { event_type, source }` so:
    /// - Enabled roots untouched by the event batch are skipped with zero folder listings.
    /// - Affected selected parent folders are reconciled incrementally without listing siblings.
    /// - Folder-tree structural events (move/rename/trash/restore/copy), missing event sources,
    ///   page-cap truncation, or missing stream cursors fall back cleanly to full `fetch_remote_tree`.
    pub async fn apply_remote_events_for_roots(
        &self,
        roots: &[SyncRoot],
    ) -> Result<Vec<(i64, SyncRunReport)>, ReconcileError> {
        let disk_only: Vec<SyncRoot> = roots
            .iter()
            .filter(|r| r.sync_mode != SyncMode::OnlineOnly)
            .cloned()
            .collect();
        if disk_only.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.consume_remote_events(&disk_only).await?.reports)
    }

    /// Fetches pending Box User Event Stream pages without mutating disk roots yet, enabling
    /// callers (such as `openboxsync-daemon`) to safely unmount affected nested `OnlineOnly`
    /// carve-outs before local folder deletes or renames run.
    pub async fn fetch_remote_events_batch(&self) -> Result<RemoteEventsFetch, ReconcileError> {
        self.fetch_remote_events_batch_cancellable(None).await
    }

    /// Cancellable variant of `fetch_remote_events_batch` so interactive operations or shutdown
    /// can preempt event pagination immediately.
    pub async fn fetch_remote_events_batch_cancellable(
        &self,
        cancel: Option<&CancelSignal>,
    ) -> Result<RemoteEventsFetch, ReconcileError> {
        check_cancelled(cancel)?;
        let Some(initial_pos) = self
            .store
            .usable_event_stream_position(chrono::Utc::now())?
        else {
            return self.start_reading_events_from_now(cancel).await;
        };

        const MAX_EVENT_PAGES: usize = 50;
        const MAX_BATCH_EVENTS: usize = 2_000;
        let fetch_start = std::time::Instant::now();
        let mut cursor = initial_pos.clone();
        let mut all_events: Vec<BoxEvent> = Vec::new();
        let mut hit_page_cap = false;
        let mut prev_page_len: Option<usize> = None;

        for page_idx in 0..MAX_EVENT_PAGES {
            check_cancelled(cancel)?;
            let events = match await_cancellable_api(cancel, self.client.get_events(&cursor, 500))
                .await
            {
                Err(ReconcileError::Api(BoxApiError::Api {
                    status: 400,
                    message,
                    ..
                })) => {
                    tracing::warn!(%message, "Box does not know the position in its list of changes any more; comparing in full");
                    return self.start_reading_events_from_now(cancel).await;
                }
                answer => answer?,
            };
            let page_len = events.entries.len();
            let has_entries = page_len > 0;
            all_events.extend(events.entries);
            let next_pos = events.next_stream_position;
            let unchanged = next_pos == cursor;
            cursor = next_pos;
            if !has_entries || unchanged {
                break;
            }
            // When sibling hosts on the same Box account (e.g. 2+ continuous server backups) are
            // uploading several files per second, Box emits ~10..30 trickle events per ~170ms
            // `limit=500` page. Stop cleanly with `hit_page_cap = false` once we have reached the
            // live stream tip (either >= 1.5s elapsed on a trickle page, or a sub-full page
            // `< 350` followed by a trickle page `<= 64` after >= 250ms) so desktop daemons return
            // to `Idle` instead of tail-chasing pages forever.
            let elapsed = fetch_start.elapsed();
            if should_stop_event_pagination_at_live_tip(page_len, elapsed)
                || should_stop_event_pagination_after_subfull_page(
                    page_idx,
                    prev_page_len,
                    page_len,
                    elapsed,
                )
            {
                break;
            }
            prev_page_len = Some(page_len);
            if page_idx + 1 == MAX_EVENT_PAGES || all_events.len() >= MAX_BATCH_EVENTS {
                hit_page_cap = true;
                break;
            }
        }

        if cursor == initial_pos {
            self.store.note_event_stream_read(chrono::Utc::now())?;
        }
        self.add_blocked_changes_to_retry(&mut all_events)?;
        Ok(RemoteEventsFetch {
            initial_pos: Some(initial_pos),
            next_cursor: cursor,
            events: all_events,
            hit_page_cap,
        })
    }

    /// Without a position everything has to be compared once.
    async fn start_reading_events_from_now(
        &self,
        cancel: Option<&CancelSignal>,
    ) -> Result<RemoteEventsFetch, ReconcileError> {
        let next_cursor =
            await_cancellable_api(cancel, self.client.get_current_stream_position()).await?;
        Ok(RemoteEventsFetch {
            initial_pos: None,
            next_cursor,
            events: Vec::new(),
            hit_page_cap: false,
        })
    }

    /// Applies a previously fetched Box event batch across `roots` and advances
    /// `event_stream_position` when no circuit breaker trips and `advance_cursor` is `true`.
    pub async fn apply_fetched_remote_events(
        &self,
        roots: &[SyncRoot],
        fetched: RemoteEventsFetch,
        advance_cursor: bool,
    ) -> Result<RemoteEventsCycleOutcome, ReconcileError> {
        self.apply_fetched_remote_events_with_hooks(roots, fetched, advance_cursor, None, None)
            .await
    }

    /// Applies a previously fetched Box event batch across `roots` with cooperative cancellation
    /// and live progress reporting. When cancelled, `event_stream_position` is NOT advanced so
    /// unapplied events replay cleanly on resume or after a daemon restart.
    pub async fn apply_fetched_remote_events_with_hooks(
        &self,
        roots: &[SyncRoot],
        fetched: RemoteEventsFetch,
        advance_cursor: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<RemoteEventsCycleOutcome, ReconcileError> {
        self.apply_fetched_remote_events_with_work_signal(
            roots,
            fetched,
            advance_cursor,
            cancel,
            progress,
            || async {},
        )
        .await
    }

    /// Variant of [`Self::apply_fetched_remote_events_with_hooks`] that invokes `on_disk_work`
    /// right after event classification detects at least one non-`Untouched` disk root and BEFORE
    /// running scoped or full reconciliation, so callers can keep zero-work batches quiet while
    /// still entering `Syncing` promptly during real remote downloads.
    pub async fn apply_fetched_remote_events_with_work_signal<F, Fut>(
        &self,
        roots: &[SyncRoot],
        fetched: RemoteEventsFetch,
        advance_cursor: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
        on_disk_work: F,
    ) -> Result<RemoteEventsCycleOutcome, ReconcileError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        check_cancelled(cancel)?;
        if roots.is_empty() {
            return Ok(RemoteEventsCycleOutcome::default());
        }
        let disk_roots: Vec<SyncRoot> = roots
            .iter()
            .filter(|r| r.sync_mode.brings_box_changes())
            .cloned()
            .collect();
        let mut failed_roots = Vec::new();

        if fetched.initial_pos.is_none() {
            let mut reports = Vec::with_capacity(disk_roots.len());
            for root in &disk_roots {
                check_cancelled(cancel)?;
                let scan_local = root.sync_mode.uses_inotify();
                let result = self
                    .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                    .await;
                self.keep_report_or_note_failed_root(
                    root,
                    result,
                    &mut reports,
                    &mut failed_roots,
                )?;
            }
            if advance_cursor
                && !reports
                    .iter()
                    .any(|(_, rep)| matches!(rep, SyncRunReport::CircuitBreakerTripped { .. }))
            {
                self.store.set_event_stream_position(&fetched.next_cursor)?;
            }
            return Ok(RemoteEventsCycleOutcome {
                reports,
                events: Vec::new(),
                full_invalidation: true,
                has_more_pages: false,
                any_disk_scope_matched: !disk_roots.is_empty(),
                failed_roots,
            });
        }

        let initial_pos = fetched.initial_pos.as_deref().unwrap_or_default();
        let mut events = fetched.events;
        let mut disk_roots = disk_roots;
        let mut reports = Vec::new();
        let mut any_disk_scope_matched = false;
        if !disk_roots.is_empty() {
            if fetched.hit_page_cap {
                tracing::info!(
                    events_count = events.len(),
                    "applying bounded remote Box event batch before continuing pagination"
                );
            }
            // Box's `next_stream_position` cursor is lossless across pages, so even when we pause
            // at the per-batch page/event cap we classify and apply the fetched batch incrementally
            // (avoiding unnecessary 30K-folder full-root crawls) and continue draining the stream
            // from `next_cursor` on the follow-up cycle.
            let scopes = if events.is_empty() {
                vec![RootEventScope::Untouched; disk_roots.len()]
            } else {
                let store = Arc::clone(&self.store);
                let (computed_scopes, returned_roots, returned_events) =
                    tokio::task::spawn_blocking(move || {
                        let scopes =
                            classify_events_for_roots_with_store(&store, &disk_roots, &events)?;
                        Ok::<_, ReconcileError>((scopes, disk_roots, events))
                    })
                    .await
                    .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
                disk_roots = returned_roots;
                events = returned_events;
                computed_scopes
            };

            if scopes
                .iter()
                .any(|scope| !matches!(scope, RootEventScope::Untouched))
            {
                on_disk_work().await;
            }

            for (root, scope) in disk_roots.iter().zip(scopes) {
                check_cancelled(cancel)?;
                let scan_local = root.sync_mode.uses_inotify();
                match scope {
                    RootEventScope::Untouched => {
                        self.store.forget_solved_blocked_changes(root.id)?;
                    }
                    RootEventScope::FullRoot => {
                        any_disk_scope_matched = true;
                        tracing::info!(
                            root_id = root.id,
                            root_name = %root.name,
                            events_count = events.len(),
                            hit_page_cap = fetched.hit_page_cap,
                            "remote Box events triggered full-root reconciliation"
                        );
                        let result = self
                            .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                            .await;
                        self.keep_report_or_note_failed_root(
                            root,
                            result,
                            &mut reports,
                            &mut failed_roots,
                        )?;
                    }
                    RootEventScope::Folders(affected_folders) => {
                        any_disk_scope_matched = true;
                        tracing::info!(
                            root_id = root.id,
                            root_name = %root.name,
                            affected_folder_count = affected_folders.len(),
                            "remote Box events triggered scoped folder reconciliation"
                        );
                        let result = self
                            .reconcile_remote_folders_with_hooks(
                                root,
                                &affected_folders,
                                scan_local,
                                cancel,
                                progress,
                            )
                            .await;
                        self.keep_report_or_note_failed_root(
                            root,
                            result,
                            &mut reports,
                            &mut failed_roots,
                        )?;
                    }
                }
            }
        }

        let mut cursor_advanced = false;
        if advance_cursor
            && !reports
                .iter()
                .any(|(_, rep)| matches!(rep, SyncRunReport::CircuitBreakerTripped { .. }))
            && fetched.next_cursor != initial_pos
        {
            self.store.set_event_stream_position(&fetched.next_cursor)?;
            cursor_advanced = true;
        }

        Ok(RemoteEventsCycleOutcome {
            reports,
            events,
            full_invalidation: false,
            has_more_pages: fetched.hit_page_cap && cursor_advanced,
            any_disk_scope_matched,
            failed_roots,
        })
    }

    /// Files the result of one folder's update. An error that concerns only this folder must not
    /// hold back the others, and Box reports each change once: the folder is marked for a full
    /// comparison instead. Only an error that would meet every folder is returned.
    fn keep_report_or_note_failed_root(
        &self,
        root: &SyncRoot,
        result: Result<SyncRunReport, ReconcileError>,
        reports: &mut Vec<(i64, SyncRunReport)>,
        failed_roots: &mut Vec<(i64, String)>,
    ) -> Result<(), ReconcileError> {
        match result {
            Ok(report) => {
                if matches!(report, SyncRunReport::Completed { .. }) {
                    self.store.forget_solved_blocked_changes(root.id)?;
                }
                reports.push((root.id, report));
            }
            Err(err) if err.concerns_every_folder() => return Err(err),
            Err(err) => {
                tracing::warn!(
                    root_id = root.id,
                    root_name = %root.name,
                    error = %err,
                    "changes from Box could not be applied to this folder; it will be compared in full"
                );
                self.store.request_full_comparison(root.id)?;
                failed_roots.push((root.id, err.to_string()));
            }
        }
        Ok(())
    }

    /// Consumes Box User Event Stream updates across both disk-synced roots (`ActiveTwoWay` /
    /// `LowFreqClone`) and virtual `OnlineOnly` roots, advancing `event_stream_position` once and
    /// returning the raw `BoxEvent` batch + `full_invalidation` flag so mounted `OnlineOnly` FUSE
    /// filesystems invalidate stale directory and block caches live.
    pub async fn consume_remote_events(
        &self,
        roots: &[SyncRoot],
    ) -> Result<RemoteEventsCycleOutcome, ReconcileError> {
        if roots.is_empty() {
            return Ok(RemoteEventsCycleOutcome::default());
        }
        let fetched = self.fetch_remote_events_batch().await?;
        self.apply_fetched_remote_events(roots, fetched, true).await
    }

    /// Reconciles ONLY the specified affected parent folders inside `root` without listing
    /// untouched sibling or descendant folders.
    pub(super) async fn reconcile_remote_folders_with_hooks(
        &self,
        root: &SyncRoot,
        affected_folders: &HashMap<String, String>,
        scan_local: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        check_cancelled(cancel)?;
        if affected_folders.is_empty() {
            return Ok(SyncRunReport::empty_completed());
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);
        self.settle_unfinished_work(root, &root_dir, trust_inodes, cancel)
            .await?;

        // Untrack newly-ignored baseline items first so `LowFreqClone` (`scan_local == false`)
        // never emits `DeleteLocal` when `.boxignore` or exclusion rules exclude tracked rows.
        let _ = self
            .untrack_ignored_async(root.id, &root_dir, None, &[])
            .await?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        let mut baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
        let mut direct_collisions: HashMap<String, CaseCollisionWarning> = HashMap::new();
        let mut direct_invalid_names: HashMap<String, InvalidNameWarning> = HashMap::new();
        let mut direct_existing_rejected: HashMap<String, RejectedUpload> = HashMap::new();
        let mut unreadable_prefixes: Vec<String> = Vec::new();

        let total_folders = affected_folders.len();
        for (idx, (folder_box_id, folder_rel)) in affected_folders.iter().enumerate() {
            check_cancelled(cancel)?;
            emit_progress(
                progress,
                format!(
                    "Checking remote folder ({}/{total_folders}) in '{}'",
                    idx + 1,
                    root.name
                ),
                Some(idx + 1),
                Some(total_folders),
            );
            let norm_folder_rel = normalize_rel_path(folder_rel);
            let mut folder_ignore =
                ignore_for_rel_prefix(&root_dir, &norm_folder_rel, &base_ignore);
            if !norm_folder_rel.is_empty() {
                if let Ok(content) =
                    fs::read_to_string(root_dir.join(&norm_folder_rel).join(BOXIGNORE_FILENAME))
                {
                    folder_ignore.add_boxignore_file(&norm_folder_rel, &content);
                }
            }

            // 1. Direct tracked children of this affected folder.
            let direct_baseline = self.store.list_direct_tracked_children(
                root.id,
                folder_box_id,
                &norm_folder_rel,
            )?;
            let tracked_child_folders: HashSet<String> = direct_baseline
                .iter()
                .filter(|b| b.item_type == ItemType::Folder)
                .map(|b| b.box_id.clone())
                .collect();
            let direct_tracked_rels: HashSet<String> =
                direct_baseline.iter().map(|b| b.rel_path.clone()).collect();
            for item in direct_baseline {
                baseline_by_id.insert(item.box_id.clone(), item);
            }

            // 2. Direct remote items of this affected folder (single GET /folders/{id}/items).
            let items = match await_cancellable_api(
                cancel,
                self.client.list_all_folder_items(folder_box_id),
            )
            .await
            {
                Ok(it) => it,
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                    return self
                        .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                        .await;
                }
                Err(err) => return Err(err),
            };

            let mut seen_remote_folder_ids: HashSet<String> = HashSet::new();
            for entry in items {
                if entry.item_status.as_deref().is_some_and(|s| s != "active") {
                    continue;
                }
                let rel_path = if norm_folder_rel.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{norm_folder_rel}/{}", entry.name)
                };
                if folder_ignore.should_ignore_remote(
                    &entry.id,
                    &entry.item_type,
                    &rel_path,
                    &entry.name,
                ) {
                    continue;
                }
                let item_type = match entry.item_type.as_str() {
                    "folder" => ItemType::Folder,
                    "file" => ItemType::File,
                    _ => continue,
                };
                let box_id = entry.id.clone();
                remote_by_id.insert(
                    box_id.clone(),
                    RemoteSnapshotEntry {
                        box_id: entry.id,
                        parent_box_id: entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(folder_box_id.clone())),
                        rel_path: rel_path.clone(),
                        name: entry.name,
                        item_type,
                        size: entry.size.unwrap_or(0),
                        sha1: entry.sha1,
                        etag: entry.etag,
                        modified_at: entry.modified_at,
                        content_modified_at: entry.content_modified_at,
                    },
                );

                if item_type == ItemType::Folder {
                    seen_remote_folder_ids.insert(box_id.clone());
                    // Only recurse into newly-discovered remote folders; leave already-tracked
                    // untouched child subfolders unqueried!
                    if !tracked_child_folders.contains(&box_id) {
                        let sub_items = fetch_remote_subtrees_with_options(
                            &self.client,
                            vec![(box_id, rel_path)],
                            RemoteCrawlOptions {
                                ignore: &folder_ignore,
                                local_root_for_sub_boxignore: Some(&root_dir),
                                concurrency: DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                cancel,
                            },
                            |_, _| true,
                            |_| {},
                        )
                        .await?;
                        for sub in sub_items {
                            remote_by_id.insert(sub.box_id.clone(), sub);
                        }
                    }
                }
            }

            // If any previously-tracked child folder vanished or changed name/location here,
            // fall back to full tree reconciliation so its descendants stay consistent.
            for old_folder_id in &tracked_child_folders {
                let vanished = !seen_remote_folder_ids.contains(old_folder_id);
                let renamed = remote_by_id
                    .get(old_folder_id)
                    .zip(baseline_by_id.get(old_folder_id))
                    .is_some_and(|(r, b)| r.rel_path != b.rel_path);
                if vanished || renamed {
                    return self
                        .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                        .await;
                }
            }

            // 3. Direct local children (only for ActiveTwoWay).
            if scan_local {
                let root_dir_scan = root_dir.clone();
                let norm_folder_rel_scan = norm_folder_rel.clone();
                let base_ignore_scan = base_ignore.clone();
                let missing_disks_scan = self.store.missing_disks(root.id)?;
                let direct_tracked_rels_scan = direct_tracked_rels.clone();
                let direct_scan = tokio::task::spawn_blocking(move || {
                    scan_local_direct_children_checked_with_context(
                        &root_dir_scan,
                        &norm_folder_rel_scan,
                        ScanContext::new(&base_ignore_scan, &missing_disks_scan),
                        Some(&direct_tracked_rels_scan),
                        trust_inodes,
                    )
                })
                .await
                .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
                for l in direct_scan.entries {
                    local_by_rel.insert(l.rel_path.clone(), l);
                }
                for col in direct_scan.case_collisions {
                    direct_collisions.insert(col.skipped_rel_path.clone(), col);
                }
                for inv in direct_scan.invalid_names {
                    direct_invalid_names.insert(inv.skipped_rel_path.clone(), inv);
                }
                unreadable_prefixes.extend(direct_scan.unreadable_prefixes);
                for rej in self.store.list_rejected_uploads_for_root(root.id)? {
                    if parent_rel_of(&rej.rel_path) == norm_folder_rel {
                        direct_existing_rejected.insert(rej.rel_path.clone(), rej);
                    }
                }
            }
        }

        let case_collisions_skipped = if scan_local {
            let existing_vec: Vec<RejectedUpload> =
                direct_existing_rejected.into_values().collect();
            let col_vec: Vec<CaseCollisionWarning> = direct_collisions.into_values().collect();
            let inv_vec: Vec<InvalidNameWarning> = direct_invalid_names.into_values().collect();
            self.sync_scan_warnings(root.id, &existing_vec, &col_vec, &inv_vec)?
        } else {
            0
        };

        let mut baseline: Vec<TrackedItem> = baseline_by_id.into_values().collect();
        baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        if !unreadable_prefixes.is_empty() {
            unreadable_prefixes.sort();
            unreadable_prefixes.dedup();
            log_unreadable_scan_prefixes(&self.store, root.id, &unreadable_prefixes);
            leave_out_unreadable(
                &self.store,
                root.id,
                &mut baseline,
                &mut remote_entries,
                &unreadable_prefixes,
            )?;
        }
        let local_opt = if scan_local {
            let mut v: Vec<LocalSnapshotEntry> = local_by_rel.into_values().collect();
            v.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            Some(v)
        } else {
            None
        };

        let (outcome, baseline, local_opt, _remote_entries) = self
            .reconcile_three_way_blocking_with_request(ThreeWayBlockingRequest {
                root_id: root.id,
                root_dir: &root_dir,
                trust_inodes,
                baseline,
                local_entries: local_opt,
                remote_entries,
                shared_sha1_cache: HashMap::new(),
                policy: self.policy.clone(),
                cancel,
            })
            .await?;

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => self.record_circuit_breaker_trip(CircuitBreakerTripInput {
                root,
                detected_file_deletes,
                already_deleted_before_trip: 0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            }),
            ReconcileOutcome::Planned { actions } => {
                if scan_local
                    && should_fallback_for_scoped_deletes_async(
                        &root_dir,
                        &base_ignore,
                        &baseline,
                        &actions,
                        trust_inodes,
                    )
                    .await
                {
                    return self
                        .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                        .await;
                }
                let filtered_actions = if let Some(ref local_entries) = local_opt {
                    let affected_parent_rels: HashSet<String> = affected_folders
                        .values()
                        .map(|r| normalize_rel_path(r))
                        .collect();
                    let scoped_rej: Vec<RejectedUpload> = self
                        .store
                        .list_rejected_uploads_for_root(root.id)?
                        .into_iter()
                        .filter(|r| affected_parent_rels.contains(parent_rel_of(&r.rel_path)))
                        .collect();
                    self.filter_unchanged_rejected_actions(
                        root.id,
                        local_entries,
                        &scoped_rej,
                        actions,
                    )?
                } else {
                    actions
                };
                self.execute_plan_with_request(ExecutePlanRequest {
                    root,
                    root_dir: &root_dir,
                    trust_inodes,
                    case_collisions_skipped,
                    actions: filtered_actions,
                    folder_map_scope: FolderMapScope::AllForRoot,
                    deferred_heavy_sink: None,
                    yield_probe: None,
                    cancel,
                    progress,
                })
                .await
            }
        }
    }
}

fn classify_events_for_roots_with_store(
    store: &StateStore,
    roots: &[SyncRoot],
    events: &[BoxEvent],
) -> Result<Vec<RootEventScope>, ReconcileError> {
    let mut scopes = vec![RootEventScope::Untouched; roots.len()];
    let root_idx_by_id: HashMap<i64, usize> =
        roots.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
    let root_idx_by_box_folder_id: HashMap<&str, usize> = roots
        .iter()
        .enumerate()
        .map(|(i, r)| (r.box_folder_id.as_str(), i))
        .collect();

    // Pre-load per-root IgnoreFilters (including SQLite selective-sync exclusion rules)
    // so remote events inside excluded/skipped folders NEVER trigger full-root crawls.
    let mut root_ignores: Vec<IgnoreFilter> = Vec::with_capacity(roots.len());
    for root in roots {
        let root_dir = effective_sync_root_path(root);
        root_ignores.push(store.load_root_ignore_filter(root.id, root_dir)?);
    }

    // Memoize SQLite lookups across the entire event batch so shared parent folders and
    // `path_collection` ancestors are queried at most once instead of once per event.
    let mut tracked_by_box_id_cache: HashMap<String, Option<TrackedLookupHit>> =
        HashMap::with_capacity(events.len().min(512));
    let mut parent_by_rel_cache: HashMap<(i64, String), Option<String>> = HashMap::new();

    for ev in events {
        if scopes.iter().all(|s| matches!(s, RootEventScope::FullRoot)) {
            break;
        }
        if !is_sync_relevant_event_type(&ev.event_type) {
            continue;
        }
        let Some(src) = ev.source.as_ref() else {
            scopes.fill(RootEventScope::FullRoot);
            break;
        };

        if src.item_type != "file" && src.item_type != "folder" {
            continue;
        }

        let src_tracked =
            lookup_tracked_by_box_id_cached(store, &mut tracked_by_box_id_cache, &src.id)?;
        let parent_id = src
            .parent
            .as_ref()
            .map(|p| p.id.as_str())
            .filter(|id| !id.is_empty());

        let parent_match: Option<(usize, String, String)> = match parent_id {
            Some(pid) => {
                if let Some(&r_idx) = root_idx_by_box_folder_id.get(pid) {
                    Some((r_idx, pid.to_string(), String::new()))
                } else if let Some(pf) =
                    lookup_tracked_by_box_id_cached(store, &mut tracked_by_box_id_cache, pid)?
                {
                    if pf.item_type == ItemType::Folder {
                        root_idx_by_id
                            .get(&pf.sync_root_id)
                            .map(|&r_idx| (r_idx, pid.to_string(), pf.rel_path))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            None => None,
        };

        let is_ignored_under_parent = |r_idx: usize, parent_rel: &str| -> bool {
            let rel = if parent_rel.is_empty() {
                src.name.clone()
            } else {
                format!("{parent_rel}/{}", src.name)
            };
            root_ignores[r_idx].should_ignore_remote(&src.id, &src.item_type, &rel, &src.name)
        };

        if src.item_type == "folder" {
            let mut matched_any = false;
            if let Some(&r_idx) = root_idx_by_box_folder_id.get(src.id.as_str()) {
                matched_any = true;
                if is_folder_tree_structural_event(&ev.event_type) {
                    tracing::info!(
                        root_id = roots[r_idx].id,
                        event_type = %ev.event_type,
                        box_id = %src.id,
                        name = %src.name,
                        "escalating remote event to full-root reconciliation (structural event on root folder)"
                    );
                    scopes[r_idx] = RootEventScope::FullRoot;
                } else {
                    scopes[r_idx].add_folder(src.id.clone(), String::new());
                }
            }
            if let Some(ref st) = src_tracked {
                if let Some(&r_idx) = root_idx_by_id.get(&st.sync_root_id) {
                    matched_any = true;
                    if is_folder_tree_structural_event(&ev.event_type) {
                        tracing::info!(
                            root_id = roots[r_idx].id,
                            event_type = %ev.event_type,
                            box_id = %src.id,
                            rel_path = %st.rel_path,
                            "escalating remote event to full-root reconciliation (structural event on tracked folder)"
                        );
                        scopes[r_idx] = RootEventScope::FullRoot;
                    } else {
                        scopes[r_idx].add_folder(src.id.clone(), st.rel_path.clone());
                    }
                }
            }
            if let Some((r_idx, pid, prel)) = parent_match {
                let already_scoped_tracked_folder = src_tracked
                    .as_ref()
                    .is_some_and(|st| st.sync_root_id == roots[r_idx].id);
                matched_any = true;
                if !already_scoped_tracked_folder && !is_ignored_under_parent(r_idx, &prel) {
                    // Tracked folder structural events are already handled via `src_tracked`
                    // above; newly created/copied/moved-in folders under `pid` are discovered
                    // and fetched strictly by `reconcile_remote_folders` (which also falls back
                    // to full-root if any tracked child folder vanished or changed name).
                    scopes[r_idx].add_folder(pid, prel);
                }
            }
            if !matched_any {
                let has_path_collection = src
                    .path_collection
                    .as_ref()
                    .is_some_and(|pc| !pc.entries.is_empty());
                if has_path_collection {
                    mark_roots_from_path_collection_cached(
                        store,
                        &mut tracked_by_box_id_cache,
                        src,
                        &root_ignores,
                        &root_idx_by_id,
                        &root_idx_by_box_folder_id,
                        &mut scopes,
                    )?;
                } else if parent_id.is_none() {
                    // Box strips `parent` and `path_collection` from `ITEM_TRASH`/`ITEM_DELETE`
                    // events inside deleted folders. If `src.id` is neither a sync root nor
                    // present in SQLite `tracked_items`, it is already absent locally and
                    // deleting it is a no-op — never escalate to a full-root Box crawl!
                    if is_remote_delete_event_type(&ev.event_type) {
                        continue;
                    }
                    for (r_idx, scope) in scopes.iter_mut().enumerate() {
                        if !matches!(*scope, RootEventScope::FullRoot)
                            && !root_ignores[r_idx].should_ignore_remote(
                                &src.id,
                                &src.item_type,
                                &src.name,
                                &src.name,
                            )
                        {
                            tracing::info!(
                                root_id = roots[r_idx].id,
                                event_type = %ev.event_type,
                                box_id = %src.id,
                                name = %src.name,
                                "escalating remote folder event without parent/path_collection to full-root reconciliation"
                            );
                            *scope = RootEventScope::FullRoot;
                        }
                    }
                }
            }
            continue;
        }

        // File event
        let mut matched_any = false;
        if let Some(ref st) = src_tracked {
            if let Some(&r_idx) = root_idx_by_id.get(&st.sync_root_id) {
                matched_any = true;
                let old_parent_rel = parent_rel_of(&st.rel_path).to_string();
                let old_parent_id = if let Some(ref pid) = st.parent_box_id {
                    Some(pid.clone())
                } else if old_parent_rel.is_empty() {
                    Some(roots[r_idx].box_folder_id.clone())
                } else {
                    lookup_tracked_box_id_by_rel_path_cached(
                        store,
                        &mut parent_by_rel_cache,
                        roots[r_idx].id,
                        &old_parent_rel,
                    )?
                };
                if let Some(pid) = old_parent_id {
                    scopes[r_idx].add_folder(pid, old_parent_rel);
                } else {
                    tracing::info!(
                        root_id = roots[r_idx].id,
                        event_type = %ev.event_type,
                        box_id = %src.id,
                        rel_path = %st.rel_path,
                        "escalating remote file event to full-root reconciliation (missing tracked parent folder)"
                    );
                    scopes[r_idx] = RootEventScope::FullRoot;
                }
            }
        }
        if let Some((r_idx, pid, prel)) = parent_match {
            matched_any = true;
            if !is_ignored_under_parent(r_idx, &prel) {
                scopes[r_idx].add_folder(pid, prel);
            }
        }

        if !matched_any {
            let has_path_collection = src
                .path_collection
                .as_ref()
                .is_some_and(|pc| !pc.entries.is_empty());
            if has_path_collection {
                mark_roots_from_path_collection_cached(
                    store,
                    &mut tracked_by_box_id_cache,
                    src,
                    &root_ignores,
                    &root_idx_by_id,
                    &root_idx_by_box_folder_id,
                    &mut scopes,
                )?;
            } else if parent_id.is_none() {
                if is_remote_delete_event_type(&ev.event_type) {
                    continue;
                }
                for (r_idx, scope) in scopes.iter_mut().enumerate() {
                    if !matches!(*scope, RootEventScope::FullRoot)
                        && !root_ignores[r_idx].should_ignore_remote(
                            &src.id,
                            &src.item_type,
                            &src.name,
                            &src.name,
                        )
                    {
                        tracing::info!(
                            root_id = roots[r_idx].id,
                            event_type = %ev.event_type,
                            box_id = %src.id,
                            name = %src.name,
                            "escalating remote file event without parent/path_collection to full-root reconciliation"
                        );
                        *scope = RootEventScope::FullRoot;
                    }
                }
            }
        }
    }

    Ok(scopes)
}

fn mark_roots_from_path_collection_cached(
    store: &StateStore,
    tracked_cache: &mut HashMap<String, Option<TrackedLookupHit>>,
    src: &BoxEntry,
    root_ignores: &[IgnoreFilter],
    root_idx_by_id: &HashMap<i64, usize>,
    root_idx_by_box_folder_id: &HashMap<&str, usize>,
    scopes: &mut [RootEventScope],
) -> Result<(), ReconcileError> {
    let Some(ref pc) = src.path_collection else {
        return Ok(());
    };
    let entries = &pc.entries;

    // Track which roots match somewhere in `path_collection`, remembering the anchor index
    // and the deepest already-tracked ancestor folder inside that root so we can:
    //   1. Check exclusion rules along the exact relative path under that root (skipping
    //      events inside excluded subfolders with 0 API calls!), and
    //   2. Reconcile ONLY the deepest tracked ancestor folder (letting `reconcile_remote_folders`
    //      discover any newly-created child subfolder) instead of crawling the entire root.
    let mut root_anchors: HashMap<usize, (usize, String, String)> = HashMap::new();
    for (idx, anc) in entries.iter().enumerate() {
        if anc.id.is_empty() {
            continue;
        }
        if let Some(&r_idx) = root_idx_by_box_folder_id.get(anc.id.as_str()) {
            root_anchors.insert(r_idx, (idx, anc.id.clone(), String::new()));
        } else if anc.id == "0"
            || (!root_ignores.is_empty()
                && root_ignores.iter().all(|ig| ig.is_box_id_excluded(&anc.id)))
        {
            continue;
        } else if let Some(tracked) =
            lookup_tracked_by_box_id_cached(store, tracked_cache, &anc.id)?
        {
            if tracked.item_type == ItemType::Folder {
                if let Some(&r_idx) = root_idx_by_id.get(&tracked.sync_root_id) {
                    root_anchors.insert(r_idx, (idx, anc.id.clone(), tracked.rel_path));
                }
            }
        }
    }

    for (r_idx, (anchor_idx, anchor_box_id, anchor_rel)) in root_anchors {
        let ignore = &root_ignores[r_idx];
        let mut rel = anchor_rel.clone();
        let mut excluded = false;

        // Walk all intermediate path_collection folders below the anchor and check exclusions.
        for anc in &entries[(anchor_idx + 1)..] {
            if anc.id.is_empty() {
                continue;
            }
            let anc_name = anc.name.as_deref().unwrap_or("");
            if !anc_name.is_empty() {
                if rel.is_empty() {
                    rel = anc_name.to_string();
                } else {
                    rel = format!("{rel}/{anc_name}");
                }
            }
            if ignore.should_ignore_remote(&anc.id, "folder", &rel, anc_name) {
                excluded = true;
                break;
            }
        }
        if excluded {
            continue;
        }

        // Also handle abbreviated `path_collection` payloads where `src.parent` is omitted
        // from the tail of `path_collection.entries`.
        if let Some(ref parent) = src.parent {
            if !parent.id.is_empty()
                && parent.id != anchor_box_id
                && entries.last().map(|e| e.id.as_str()) != Some(parent.id.as_str())
            {
                let parent_name = parent.name.as_deref().unwrap_or("");
                if !parent_name.is_empty() {
                    if rel.is_empty() {
                        rel = parent_name.to_string();
                    } else {
                        rel = format!("{rel}/{parent_name}");
                    }
                }
                if ignore.should_ignore_remote(&parent.id, "folder", &rel, parent_name) {
                    continue;
                }
            }
        }

        // Check `src` itself against exclusions under this root.
        let src_rel = if rel.is_empty() {
            src.name.clone()
        } else if !src.name.is_empty() {
            format!("{rel}/{}", src.name)
        } else {
            rel.clone()
        };
        if ignore.should_ignore_remote(&src.id, &src.item_type, &src_rel, &src.name) {
            continue;
        }

        // Scoping to the deepest tracked ancestor folder causes `reconcile_remote_folders`
        // to list only that folder and recurse strictly into newly-created subfolders —
        // avoiding a full-root crawl of untouched sibling folders.
        scopes[r_idx].add_folder(anchor_box_id, anchor_rel);
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(super) enum RootEventScope {
    Untouched,
    Folders(HashMap<String, String>),
    FullRoot,
}

impl RootEventScope {
    pub(super) fn add_folder(&mut self, folder_box_id: String, rel_path: String) {
        match self {
            Self::Untouched => {
                let mut map = HashMap::new();
                map.insert(folder_box_id, rel_path);
                *self = Self::Folders(map);
            }
            Self::Folders(map) => {
                map.entry(folder_box_id).or_insert(rel_path);
            }
            Self::FullRoot => {}
        }
    }
}

pub(super) fn is_sync_relevant_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        "ITEM_CREATE"
            | "ITEM_UPLOAD"
            | "ITEM_MOVE"
            | "ITEM_RENAME"
            | "ITEM_COPY"
            | "ITEM_TRASH"
            | "ITEM_UNDELETE_VIA_TRASH"
            | "ITEM_MAKE_CURRENT_VERSION"
            | "ITEM_MODIFY"
            | "ITEM_SYNC"
            | "ITEM_UNSYNC"
    )
}

pub(super) fn is_remote_delete_event_type(event_type: &str) -> bool {
    matches!(event_type, "ITEM_TRASH" | "ITEM_DELETE" | "ITEM_PURGE")
}

pub(super) fn is_folder_tree_structural_event(event_type: &str) -> bool {
    matches!(
        event_type,
        "ITEM_MOVE"
            | "ITEM_RENAME"
            | "ITEM_TRASH"
            | "ITEM_UNDELETE_VIA_TRASH"
            | "ITEM_COPY"
            | "ITEM_SYNC"
            | "ITEM_UNSYNC"
    )
}

#[cfg(test)]
mod event_pagination_tests {
    use super::*;

    #[test]
    fn test_live_tip_trickle_stop_handles_multi_server_upload_rates_without_truncating_backlogs() {
        // Under 1.5s elapsed: never cut off fast multi-page catch-up or local mock sequences.
        assert!(!should_stop_event_pagination_at_live_tip(
            16,
            Duration::from_millis(900)
        ));
        // Past 1.5s elapsed: ~16..64 events/page out of limit=500 (2+ backup servers uploading
        // continuously to the same Box account) stops cleanly at the live tip.
        assert!(should_stop_event_pagination_at_live_tip(
            16,
            Duration::from_millis(1600)
        ));
        assert!(should_stop_event_pagination_at_live_tip(
            64,
            Duration::from_millis(1600)
        ));
        // Full/large backlog pages (> 64 entries out of limit=500) continue draining at full speed.
        assert!(!should_stop_event_pagination_at_live_tip(
            200,
            Duration::from_millis(3000)
        ));
        assert!(!should_stop_event_pagination_at_live_tip(
            500,
            Duration::from_millis(5000)
        ));
    }

    #[test]
    fn test_live_tip_subfull_page_fast_stop() {
        // Page 0 never triggers the sub-full follow-up stop.
        assert!(!should_stop_event_pagination_after_subfull_page(
            0,
            None,
            12,
            Duration::from_millis(400)
        ));
        // Fast local mock suites (< 250ms elapsed) never cut off multi-page draining.
        assert!(!should_stop_event_pagination_after_subfull_page(
            1,
            Some(120),
            12,
            Duration::from_millis(10)
        ));
        // A full/large previous page (>= 350 entries) keeps draining backlog pages.
        assert!(!should_stop_event_pagination_after_subfull_page(
            1,
            Some(350),
            12,
            Duration::from_millis(400)
        ));
        assert!(!should_stop_event_pagination_after_subfull_page(
            1,
            Some(500),
            12,
            Duration::from_millis(400)
        ));
        // After a sub-full page (< 350) and >= 250ms real elapsed time, a trickle page (<= 64)
        // stops cleanly at the live tip on page 2 instead of chasing 9+ pages.
        assert!(should_stop_event_pagination_after_subfull_page(
            1,
            Some(200),
            16,
            Duration::from_millis(250)
        ));
        assert!(should_stop_event_pagination_after_subfull_page(
            1,
            Some(349),
            64,
            Duration::from_millis(320)
        ));
        // A large follow-up page (> 64 entries) continues draining.
        assert!(!should_stop_event_pagination_after_subfull_page(
            1,
            Some(200),
            65,
            Duration::from_millis(400)
        ));
    }

    #[test]
    fn test_classify_events_batch_memoization_and_excluded_fast_skip() {
        use crate::box_api::{BoxMiniRef, BoxPathCollection};
        use crate::db::NewSyncRoot;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let store = StateStore::open_in_memory().unwrap();
        let root_dir = tmp.path().join("SyncedRoot");
        fs::create_dir_all(&root_dir).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "100".to_string(),
                name: "SyncedRoot".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: root_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        store
            .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "900")
            .unwrap();
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: "200".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("100".to_string()),
                item_type: ItemType::Folder,
                rel_path: "sub".to_string(),
                name: "sub".to_string(),
                size: 0,
                sha1: None,
                etag: Some("0".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(1),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: "2026-01-01T00:00:00Z".to_string(),
                remote_name: None,
            })
            .unwrap();

        let make_mini = |id: &str, name: &str| BoxMiniRef {
            id: id.to_string(),
            item_type: "folder".to_string(),
            name: Some(name.to_string()),
        };

        let mut unselected_and_excluded: Vec<BoxEvent> = Vec::with_capacity(500);
        for i in 0..495 {
            unselected_and_excluded.push(BoxEvent {
                event_id: format!("ev-unselected-{i}"),
                event_type: "ITEM_UPLOAD".to_string(),
                created_at: None,
                source: Some(BoxEntry {
                    id: format!("other-file-{i}"),
                    item_type: "file".to_string(),
                    name: format!("file_{i}.bin"),
                    size: Some(42),
                    sha1: None,
                    etag: None,
                    modified_at: None,
                    content_modified_at: None,
                    parent: Some(make_mini("other-d5", "d5")),
                    path_collection: Some(BoxPathCollection {
                        total_count: Some(6),
                        entries: vec![
                            make_mini("0", "All Files"),
                            make_mini("other-root", "ServerBackup"),
                            make_mini("other-d2", "d2"),
                            make_mini("other-d3", "d3"),
                            make_mini("other-d4", "d4"),
                            make_mini("other-d5", "d5"),
                        ],
                    }),
                    item_status: Some("active".to_string()),
                }),
            });
        }
        for i in 0..5 {
            unselected_and_excluded.push(BoxEvent {
                event_id: format!("ev-excluded-{i}"),
                event_type: "ITEM_UPLOAD".to_string(),
                created_at: None,
                source: Some(BoxEntry {
                    id: format!("excl-file-{i}"),
                    item_type: "file".to_string(),
                    name: format!("skip_{i}.bin"),
                    size: Some(10),
                    sha1: None,
                    etag: None,
                    modified_at: None,
                    content_modified_at: None,
                    parent: Some(make_mini("901", "deep")),
                    path_collection: Some(BoxPathCollection {
                        total_count: Some(4),
                        entries: vec![
                            make_mini("0", "All Files"),
                            make_mini("100", "SyncedRoot"),
                            make_mini("900", "ExcludedDir"),
                            make_mini("901", "deep"),
                        ],
                    }),
                    item_status: Some("active".to_string()),
                }),
            });
        }

        let scopes = classify_events_for_roots_with_store(
            &store,
            std::slice::from_ref(&root),
            &unselected_and_excluded,
        )
        .unwrap();
        assert_eq!(scopes.len(), 1);
        assert!(matches!(scopes[0], RootEventScope::Untouched));

        // Now append an event under a nested newly-created child of tracked folder `200` (`sub`).
        unselected_and_excluded.push(BoxEvent {
            event_id: "ev-tracked-nested".to_string(),
            event_type: "ITEM_UPLOAD".to_string(),
            created_at: None,
            source: Some(BoxEntry {
                id: "new-file-1".to_string(),
                item_type: "file".to_string(),
                name: "hello.txt".to_string(),
                size: Some(5),
                sha1: None,
                etag: None,
                modified_at: None,
                content_modified_at: None,
                parent: Some(make_mini("201", "new_child")),
                path_collection: Some(BoxPathCollection {
                    total_count: Some(4),
                    entries: vec![
                        make_mini("0", "All Files"),
                        make_mini("100", "SyncedRoot"),
                        make_mini("200", "sub"),
                        make_mini("201", "new_child"),
                    ],
                }),
                item_status: Some("active".to_string()),
            }),
        });
        let scopes2 = classify_events_for_roots_with_store(
            &store,
            std::slice::from_ref(&root),
            &unselected_and_excluded,
        )
        .unwrap();
        match &scopes2[0] {
            RootEventScope::Folders(map) => {
                assert_eq!(map.len(), 1);
                assert_eq!(map.get("200").map(String::as_str), Some("sub"));
            }
            other => panic!("expected scoped Folders({{\"200\": \"sub\"}}), got {other:?}"),
        }
    }
}
