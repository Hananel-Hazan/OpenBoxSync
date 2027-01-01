use super::ipc_handlers::validate_folder_basename;
use super::*;
use openboxsync_core::platform::rename_with_lock_retry;

pub(super) enum RemoteEventsExecResult {
    /// Completed background remote-events check that touched zero local disk roots, healed zero
    /// `OnlineOnly` roots, needed no full invalidation, and found the daemon already healthy.
    BackgroundNoOp,
    BackgroundCompleted,
    PreemptedOrCancelled,
    BackgroundTransientError(WorkFailure),
}

impl DaemonController {
    pub(super) async fn run_remote_event_loop(
        &self,
        shutdown_rx: &mut watch::Receiver<bool>,
        poll_fallback: Duration,
    ) {
        let mut backoff = Duration::from_secs(2);
        // Box announces only what changes from now on, so ask once for what was missed while the
        // program was off, paused, or waiting for a drive.
        let mut may_have_missed_events = true;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let has_remote_event_roots = self
                .store
                .list_sync_roots()
                .ok()
                .is_some_and(|roots| roots.iter().any(root_needs_remote_events));
            if !has_remote_event_roots {
                tokio::select! {
                    _ = shutdown_rx.wait_for(|v| *v) => break,
                    _ = self.events_wake.notified() => continue,
                }
            }

            let engine = match self.ensure_sync_allowed().await {
                Ok(e) => e,
                Err(_) => {
                    may_have_missed_events = true;
                    tokio::select! {
                        _ = shutdown_rx.wait_for(|v| *v) => break,
                        _ = self.events_wake.notified() => continue,
                        _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                    }
                }
            };

            // Never spin `OPTIONS /2.0/events` + realtime long-poll handshakes while a
            // `RemoteEventsSync` batch is already active or queued on the coordinator.
            if self.ops.is_remote_events_sync_active_or_queued() {
                tokio::select! {
                    _ = shutdown_rx.wait_for(|v| *v) => break,
                    _ = self.events_wake.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                }
            }

            if std::mem::take(&mut may_have_missed_events) {
                self.apply_remote_events_cycle().await;
                continue;
            }

            // When sibling hosts (e.g. headless backup servers) continuously upload to unrelated
            // folders on the same Box account, coalesce re-entry up to 30s and poll `/2.0/events`
            // directly instead of spinning wasted `OPTIONS` + instant-firing realtime handshakes.
            let untouched_cycles = self
                .consecutive_untouched_remote_event_cycles
                .load(Ordering::Acquire);
            let coalesce_delay = remote_event_untouched_coalesce_delay(untouched_cycles);
            if !coalesce_delay.is_zero() {
                tokio::select! {
                    _ = shutdown_rx.wait_for(|v| *v) => break,
                    _ = tokio::time::sleep(coalesce_delay) => {}
                }
                if *shutdown_rx.borrow() {
                    break;
                }
                self.apply_remote_events_cycle().await;
                continue;
            }

            let long_poll_res = tokio::select! {
                _ = shutdown_rx.wait_for(|v| *v) => break,
                res = async {
                    let server = engine.client.get_long_poll_server().await?;
                    let poll_timeout = Duration::from_secs(
                        server
                            .retry_timeout
                            .unwrap_or(610)
                            .clamp(30, 900)
                            .saturating_add(30),
                    );
                    engine
                        .client
                        .poll_realtime_server_with_timeout(&server.url, poll_timeout)
                        .await
                } => res,
            };

            match long_poll_res {
                Ok(msg) => {
                    backoff = Duration::from_secs(2);
                    match msg.message.as_str() {
                        "new_change" => {
                            self.apply_remote_events_cycle().await;
                        }
                        "reconnect" | "max_retries" => {
                            tracing::debug!(
                                message = %msg.message,
                                "Box realtime long-poll channel refreshing; running catch-up check"
                            );
                            self.apply_remote_events_cycle().await;
                        }
                        other => {
                            tracing::debug!(
                                message = %other,
                                "Box realtime long-poll returned non-change message"
                            );
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "Box long-poll unavailable; falling back to periodic poll");
                    tokio::select! {
                        _ = shutdown_rx.wait_for(|v| *v) => break,
                        _ = tokio::time::sleep(backoff.min(poll_fallback)) => {}
                    }
                    backoff = (backoff * 2).min(poll_fallback);
                    self.apply_remote_events_cycle().await;
                }
            }
        }
    }

    pub(super) async fn apply_remote_events_cycle(&self) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        if !roots.iter().any(root_needs_remote_events) {
            return;
        }
        let _ = self.ops.enqueue_remote_events_sync();
    }

    pub(super) async fn execute_remote_events_sync(
        &self,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> RemoteEventsExecResult {
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return RemoteEventsExecResult::PreemptedOrCancelled;
        };
        let Ok(roots) = self.store.list_sync_roots() else {
            return RemoteEventsExecResult::BackgroundNoOp;
        };
        let held_ids = self.held_folder_ids();
        let enabled: Vec<SyncRoot> = roots
            .into_iter()
            .filter(|r| !held_ids.contains(&r.id) && root_needs_remote_events(r))
            .collect();
        if enabled.is_empty() {
            return RemoteEventsExecResult::BackgroundNoOp;
        }

        let was_in_error = {
            let st = self.state.lock().await;
            st.phase == DaemonPhase::Error || st.last_error.is_some()
        };

        // Do NOT flip `Idle -> Syncing -> Idle` or write `last_sync_at` before classifying remote
        // events: sustained unrelated sibling-host batches stay completely quiet with zero tray
        // churn, zero SQLite WAL writes, and zero alert/memory-eviction thrash.
        match self
            .consume_remote_events_with_fuse_safety_inner(
                &engine,
                &enabled,
                Some(cancel),
                Some(progress),
                true,
            )
            .await
        {
            Ok((outcome, healed, entered_syncing)) => {
                let has_more_pages = outcome.has_more_pages;
                let cur_untouched = self
                    .consecutive_untouched_remote_event_cycles
                    .load(Ordering::Acquire);
                let next_untouched = next_untouched_remote_event_cycles(
                    cur_untouched,
                    outcome.any_disk_scope_matched,
                    healed,
                    outcome.full_invalidation,
                    outcome.events.is_empty(),
                );
                self.consecutive_untouched_remote_event_cycles
                    .store(next_untouched, Ordering::Release);

                let did_work = outcome.any_disk_scope_matched
                    || healed > 0
                    || outcome.full_invalidation
                    || !outcome.reports.is_empty();

                if has_more_pages && self.ensure_sync_allowed().await.is_ok() {
                    let _ = self.ops.enqueue_remote_events_sync();
                }

                if !did_work && !was_in_error && !entered_syncing {
                    return RemoteEventsExecResult::BackgroundNoOp;
                }

                if !entered_syncing {
                    self.set_syncing_phase(true).await;
                }
                for (rid, rep) in outcome.reports {
                    self.process_sync_report(rid, rep).await;
                }
                self.finish_sync_cycle().await;
                self.report_failed_event_roots(&outcome.failed_roots).await;
                RemoteEventsExecResult::BackgroundCompleted
            }
            Err(ReconcileError::Cancelled) => {
                self.clear_syncing_phase_without_error().await;
                RemoteEventsExecResult::PreemptedOrCancelled
            }
            Err(err) => {
                tracing::warn!(error = %err, "event stream sync failed");
                RemoteEventsExecResult::BackgroundTransientError((&err).into())
            }
        }
    }

    /// Consumes `/2.0/events` safely in the presence of carved-out nested `OnlineOnly` FUSE
    /// mounts:
    /// 1. Fetches the raw `/2.0/events` batch before mutating any disk root.
    /// 2. If any remote folder rename/move/trash/delete could affect an ancestor of a mounted
    ///    carved-out `OnlineOnly` child, unmounts affected nested children deepest-first BEFORE
    ///    disk-root `DeleteLocal` / `LocalMoveRename` runs (deferring disk roots whose nested
    ///    child currently has open writers so live FUSE mounts are never corrupted or deleted).
    /// 3. Applies the fetched events to safe roots, heals renamed/moved/trashed `OnlineOnly`
    ///    roots, invalidates FUSE caches, and remounts any temporarily detached `OnlineOnly` roots.
    pub(super) async fn consume_remote_events_with_fuse_safety(
        &self,
        engine: &SyncEngine,
        targets: &[SyncRoot],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(RemoteEventsCycleOutcome, usize), ReconcileError> {
        let (out, healed, _) = self
            .consume_remote_events_with_fuse_safety_inner(engine, targets, cancel, progress, false)
            .await?;
        Ok((out, healed))
    }

    async fn consume_remote_events_with_fuse_safety_inner(
        &self,
        engine: &SyncEngine,
        targets: &[SyncRoot],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
        quiet_until_work: bool,
    ) -> Result<(RemoteEventsCycleOutcome, usize, bool), ReconcileError> {
        let fetched = engine.fetch_remote_events_batch_cancellable(cancel).await?;
        let folder_mutation_events: Vec<&BoxEvent> = fetched
            .events
            .iter()
            .filter(|ev| {
                matches!(
                    ev.event_type.as_str(),
                    "ITEM_RENAME"
                        | "ITEM_MOVE"
                        | "ITEM_TRASH"
                        | "ITEM_DELETE"
                        | "ITEM_UNDELETE_VIA_TRASH"
                ) && ev
                    .source
                    .as_ref()
                    .is_none_or(|src| src.item_type == "folder")
            })
            .collect();
        let structural_heal_events: Vec<&BoxEvent> = folder_mutation_events
            .iter()
            .copied()
            .filter(|ev| {
                matches!(
                    ev.event_type.as_str(),
                    "ITEM_RENAME" | "ITEM_MOVE" | "ITEM_TRASH" | "ITEM_DELETE"
                )
            })
            .collect();
        let conservative_unmount_all = fetched.initial_pos.is_none()
            || folder_mutation_events
                .iter()
                .any(|ev| ev.source.as_ref().is_none_or(|src| src.id.is_empty()));
        let mutated_folder_ids: std::collections::HashSet<&str> = folder_mutation_events
            .iter()
            .filter_map(|ev| ev.source.as_ref().map(|s| s.id.as_str()))
            .filter(|id| !id.is_empty())
            .collect();

        let mut safe_targets = targets.to_vec();
        let mut deferred_any_disk_root = false;
        let mut pre_unmounted_any = false;
        let mut entered_syncing = false;
        let mut ancestor_heal_candidate_ids: std::collections::HashSet<i64> =
            std::collections::HashSet::new();
        let mut deferred_disk_root_ids: std::collections::HashSet<i64> =
            std::collections::HashSet::new();
        let mut cached_all_roots: Option<Vec<SyncRoot>> = None;

        if conservative_unmount_all || !mutated_folder_ids.is_empty() {
            let all_roots = self.store.list_sync_roots().unwrap_or_default();
            let hyd_opt = self.current_hydration().await;
            let target_disk_ids: std::collections::HashSet<i64> = targets
                .iter()
                .filter(|r| r.enabled && r.sync_mode != SyncMode::OnlineOnly)
                .map(|r| r.id)
                .collect();

            for disk_root in all_roots
                .iter()
                .filter(|r| r.enabled && r.sync_mode != SyncMode::OnlineOnly)
            {
                let nested = nested_online_only_children(&all_roots, disk_root);
                if nested.is_empty() {
                    continue;
                }
                let disk_root_dir = effective_sync_root_path(disk_root);
                let disk_root_mutated =
                    mutated_folder_ids.contains(disk_root.box_folder_id.as_str());
                let mut anc_box_id_cache: HashMap<String, Option<String>> = HashMap::new();
                let mut excluded_box_ids_cache: Option<std::collections::HashSet<String>> = None;

                // Scope both pre-unmounts and post-sync ancestor healing strictly to nested
                // `OnlineOnly` mounts whose own `box_folder_id`, enclosing `disk_root`, or
                // strict tracked ancestor folder (captured BEFORE `apply_fetched_remote_events`
                // updates `tracked_items`) was targeted by a structural folder event.
                let mut affected_nested: Vec<&SyncRoot> = Vec::new();
                let mut root_ancestor_candidates: Vec<i64> = Vec::new();
                for child in &nested {
                    let direct_match = mutated_folder_ids.contains(child.box_folder_id.as_str());
                    let mut tracked_ancestor_match = false;
                    let mut all_strict_ancestors_resolved = true;
                    let child_dir = effective_sync_root_path(child);
                    let rel_opt = relative_subpath_str(disk_root_dir, child_dir);

                    if !conservative_unmount_all && !disk_root_mutated {
                        if let Some(ref rel) = rel_opt {
                            // Depth-1 carved-out mounts (`rel` has no `/`) have zero intermediate
                            // folders between `disk_root` and `child`, so they execute 0 SQLite
                            // lookups and cannot be affected by unrelated sibling-host renames.
                            if let Some((anc_prefix, _leaf)) = rel.rsplit_once('/') {
                                let mut cur = String::new();
                                for seg in anc_prefix.split('/').filter(|s| !s.is_empty()) {
                                    if !cur.is_empty() {
                                        cur.push('/');
                                    }
                                    cur.push_str(seg);
                                    let anc_bid =
                                        anc_box_id_cache.entry(cur.clone()).or_insert_with(|| {
                                            self.store
                                                .get_tracked_item_by_rel_path(disk_root.id, &cur)
                                                .ok()
                                                .flatten()
                                                .map(|item| item.box_id)
                                        });
                                    match anc_bid.as_deref() {
                                        Some(bid) => {
                                            if mutated_folder_ids.contains(bid) {
                                                tracked_ancestor_match = true;
                                            }
                                        }
                                        None => {
                                            all_strict_ancestors_resolved = false;
                                        }
                                    }
                                }
                            }
                        } else {
                            all_strict_ancestors_resolved = false;
                        }
                    }

                    let unresolved_ancestor_plausible = !conservative_unmount_all
                        && !disk_root_mutated
                        && !tracked_ancestor_match
                        && !all_strict_ancestors_resolved
                        && !structural_heal_events.is_empty()
                        && {
                            let first_seg = rel_opt
                                .as_deref()
                                .and_then(|r| r.split('/').find(|s| !s.is_empty()));
                            let excluded_box_ids =
                                excluded_box_ids_cache.get_or_insert_with(|| {
                                    self.store
                                        .list_exclusion_rules(disk_root.id)
                                        .unwrap_or_default()
                                        .into_iter()
                                        .filter(|r| r.rule_type == ExclusionRuleType::BoxItemId)
                                        .map(|r| r.pattern)
                                        .collect()
                                });
                            structural_heal_events.iter().any(|ev| {
                                event_could_affect_unresolved_carved_out_ancestor(
                                    ev,
                                    disk_root.box_folder_id.as_str(),
                                    child.box_folder_id.as_str(),
                                    first_seg,
                                    excluded_box_ids,
                                )
                            })
                        };

                    let ancestor_affected = conservative_unmount_all
                        || disk_root_mutated
                        || tracked_ancestor_match
                        || unresolved_ancestor_plausible;
                    if ancestor_affected {
                        root_ancestor_candidates.push(child.id);
                    }
                    if target_disk_ids.contains(&disk_root.id)
                        && (direct_match || ancestor_affected)
                    {
                        affected_nested.push(child);
                    }
                }

                if affected_nested.is_empty() {
                    ancestor_heal_candidate_ids.extend(root_ancestor_candidates);
                    continue;
                }

                let any_open_writer = hyd_opt.as_ref().is_some_and(|h| {
                    affected_nested
                        .iter()
                        .any(|c| h.has_open_writers_for_root(c.id))
                });
                if any_open_writer {
                    tracing::warn!(
                        parent_root_id = disk_root.id,
                        "deferring disk-root remote folder events while nested Online-Only child has open writers"
                    );
                    deferred_disk_root_ids.insert(disk_root.id);
                    deferred_any_disk_root = true;
                    continue;
                }
                let mut unmount_failed = false;
                for child in &affected_nested {
                    if self
                        .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                        .await
                        .is_ok()
                    {
                        pre_unmounted_any = true;
                    } else {
                        deferred_disk_root_ids.insert(disk_root.id);
                        deferred_any_disk_root = true;
                        unmount_failed = true;
                        break;
                    }
                }
                if !unmount_failed {
                    ancestor_heal_candidate_ids.extend(root_ancestor_candidates);
                }
            }

            if !deferred_disk_root_ids.is_empty() {
                safe_targets.retain(|r| !deferred_disk_root_ids.contains(&r.id));
            }
            cached_all_roots = Some(all_roots);
        }

        if quiet_until_work && (fetched.initial_pos.is_none() || pre_unmounted_any) {
            self.set_syncing_phase(true).await;
            entered_syncing = true;
        }

        let entered_syncing_flag = AtomicBool::new(entered_syncing);
        let outcome = engine
            .apply_fetched_remote_events_with_work_signal(
                &safe_targets,
                fetched,
                !deferred_any_disk_root,
                cancel,
                progress,
                || async {
                    if quiet_until_work && !entered_syncing_flag.swap(true, Ordering::AcqRel) {
                        self.set_syncing_phase(true).await;
                    }
                },
            )
            .await;
        entered_syncing = entered_syncing_flag.load(Ordering::Acquire);

        match outcome {
            Ok(out) => {
                let mut healed = 0usize;
                if !out.events.is_empty() {
                    healed += self
                        .heal_remote_renamed_online_only_roots(
                            engine,
                            &out.events,
                            &ancestor_heal_candidate_ids,
                            &deferred_disk_root_ids,
                            cached_all_roots,
                        )
                        .await;
                }
                if pre_unmounted_any {
                    let _ = self.sync_online_only_mounts().await;
                }
                if !out.events.is_empty() || out.full_invalidation {
                    self.mount_manager
                        .apply_remote_events(&out.events, out.full_invalidation)
                        .await;
                    #[cfg(target_os = "linux")]
                    self.note_kept_offline_changes(&out.events, out.full_invalidation);
                }
                Ok((out, healed, entered_syncing))
            }
            Err(err) => {
                if pre_unmounted_any {
                    let _ = self.sync_online_only_mounts().await;
                }
                Err(err)
            }
        }
    }

    pub(super) async fn relocate_unmounted_online_only_root(
        &self,
        root: &SyncRoot,
        new_name: &str,
        new_dir: &Path,
        old_parent_root: Option<&SyncRoot>,
        new_parent_root: Option<&SyncRoot>,
        moved_out_of_old_box_subtree: bool,
    ) -> Result<SyncRoot, (&'static str, String)> {
        self.relocate_unmounted_online_only_root_inner(
            root,
            new_name,
            new_dir,
            old_parent_root,
            new_parent_root,
            moved_out_of_old_box_subtree,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn relocate_unmounted_online_only_root_inner(
        &self,
        root: &SyncRoot,
        new_name: &str,
        new_dir: &Path,
        old_parent_root: Option<&SyncRoot>,
        new_parent_root: Option<&SyncRoot>,
        moved_out_of_old_box_subtree: bool,
        remount_immediately: bool,
    ) -> Result<SyncRoot, (&'static str, String)> {
        let old_dir = effective_sync_root_path(root).to_path_buf();
        let old_rel_in_parent = old_parent_root
            .and_then(|p| relative_subpath_str(effective_sync_root_path(p), &old_dir));
        let new_rel_in_parent = new_parent_root
            .and_then(|p| relative_subpath_str(effective_sync_root_path(p), new_dir));

        // 1. Add new parent ExclusionRule BEFORE renaming on disk so parent watcher/reconciler
        //    immediately ignore the destination path; remember newly added rules for rollback.
        let mut added_new_parent_box_id = false;
        let mut added_new_parent_rel = false;
        if let Some(new_p) = new_parent_root {
            let existing_new_rules = self
                .store
                .list_exclusion_rules(new_p.id)
                .unwrap_or_default();
            let had_box_id = existing_new_rules.iter().any(|r| {
                r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == root.box_folder_id
            });
            if !had_box_id
                && self
                    .store
                    .add_exclusion_rule(new_p.id, ExclusionRuleType::BoxItemId, &root.box_folder_id)
                    .is_ok()
            {
                added_new_parent_box_id = true;
            }
            if let Some(ref new_rel) = new_rel_in_parent {
                let norm_new_rel = normalize_rel_path(new_rel);
                let had_rel = existing_new_rules.iter().any(|r| {
                    r.rule_type == ExclusionRuleType::RelPath
                        && normalize_rel_path(&r.pattern) == norm_new_rel
                });
                if !had_rel
                    && self
                        .store
                        .add_exclusion_rule(new_p.id, ExclusionRuleType::RelPath, &norm_new_rel)
                        .is_ok()
                {
                    added_new_parent_rel = true;
                }
            }
            self.sync_watcher_root_unwatch_async(new_p.id).await;
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(new_p.id, Duration::from_secs(3));
        }

        // 2. Rename/move local mountpoint directory (2-step safe on case-only renames).
        let old_dir_for_move = old_dir.clone();
        let new_dir_for_move = new_dir.to_path_buf();
        let marker_uuid = root.root_marker_uuid.clone();
        let marker_box_folder_id = root.box_folder_id.clone();
        let rename_res: Result<(), (&'static str, String)> =
            tokio::task::spawn_blocking(move || {
                if normalize_lexical_path(&old_dir_for_move)
                    != normalize_lexical_path(&new_dir_for_move)
                {
                    if let Some(parent) = new_dir_for_move.parent() {
                        std::fs::create_dir_all(parent).map_err(|e| ("io_error", e.to_string()))?;
                    }
                    let is_case_only_same_parent = old_dir_for_move.parent()
                        == new_dir_for_move.parent()
                        && old_dir_for_move
                            .file_name()
                            .and_then(|n| n.to_str())
                            .zip(new_dir_for_move.file_name().and_then(|n| n.to_str()))
                            .is_some_and(|(a, b)| a != b && a.to_lowercase() == b.to_lowercase());

                    if old_dir_for_move.is_dir() {
                        if is_case_only_same_parent {
                            let parent = old_dir_for_move.parent().unwrap();
                            let old_base = old_dir_for_move
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap();
                            let new_base = new_dir_for_move
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap();
                            rename_case_two_step(parent, old_base, new_base)
                                .map_err(|e| ("io_error", e.to_string()))?;
                        } else {
                            match rename_with_lock_retry(&old_dir_for_move, &new_dir_for_move) {
                                Ok(()) => {}
                                Err(err) if err.kind() == std::io::ErrorKind::CrossesDevices => {
                                    std::fs::create_dir_all(&new_dir_for_move)
                                        .map_err(|e| ("io_error", e.to_string()))?;
                                    let _ = unlink_local_path(&old_dir_for_move);
                                }
                                Err(err) => return Err(("io_error", err.to_string())),
                            }
                        }
                    } else {
                        std::fs::create_dir_all(&new_dir_for_move)
                            .map_err(|e| ("io_error", e.to_string()))?;
                    }
                } else {
                    std::fs::create_dir_all(&new_dir_for_move)
                        .map_err(|e| ("io_error", e.to_string()))?;
                }

                // Preserve `.openboxsync-root` UUID marker in `new_dir`.
                match read_root_marker(&new_dir_for_move) {
                    Ok(m) if m.uuid == marker_uuid => {}
                    _ => {
                        let marker = RootMarker {
                            version: 1,
                            uuid: marker_uuid,
                            box_folder_id: marker_box_folder_id,
                            created_at: format_utc(Utc::now()),
                        };
                        write_root_marker(&new_dir_for_move, &marker)
                            .map_err(|e| ("io_error", e.to_string()))?;
                    }
                }
                Ok(())
            })
            .await
            .map_err(|e| ("io_error", e.to_string()))
            .and_then(|r| r);
        if let Err(err) = rename_res {
            if let Some(new_p) = new_parent_root {
                if added_new_parent_rel {
                    if let Some(ref new_rel) = new_rel_in_parent {
                        let _ = self.store.remove_exclusion_rule_by_key(
                            new_p.id,
                            ExclusionRuleType::RelPath,
                            &normalize_rel_path(new_rel),
                        );
                    }
                }
                if added_new_parent_box_id {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        new_p.id,
                        ExclusionRuleType::BoxItemId,
                        &root.box_folder_id,
                    );
                }
                if let Some(ref new_rel) = new_rel_in_parent {
                    self.sync_watcher_root_watch_subtree_async(new_p.id, new_rel)
                        .await;
                } else {
                    self.sync_watcher_root_unwatch_async(new_p.id).await;
                }
            }
            return Err(err);
        }

        // 3. Remove stale old `RelPath` (and `BoxItemId` ONLY when moved out of a non-"0" Box parent subtree).
        if let Some(old_p) = old_parent_root {
            let stayed_in_same_parent = new_parent_root.is_some_and(|np| np.id == old_p.id);
            if let Some(ref old_rel) = old_rel_in_parent {
                let changed_rel = !stayed_in_same_parent
                    || new_rel_in_parent.as_deref() != Some(old_rel.as_str());
                if changed_rel {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        old_p.id,
                        ExclusionRuleType::RelPath,
                        old_rel,
                    );
                }
            }
            if moved_out_of_old_box_subtree && !stayed_in_same_parent && old_p.box_folder_id != "0"
            {
                let _ = self.store.remove_exclusion_rule_by_key(
                    old_p.id,
                    ExclusionRuleType::BoxItemId,
                    &root.box_folder_id,
                );
            }
        }

        // 4. Update SQLite `sync_roots` name, path, mount point, and device ID.
        let mount_table = self.current_mount_table();
        let (expected_mount_point, expected_device_id) =
            capture_mount_and_device(&mount_table, new_dir)
                .map_err(|e| ("io_error", e.to_string()))?;
        self.store
            .update_sync_root_name(root.id, new_name)
            .map_err(|e| ("db_error", e.to_string()))?;
        let new_dir_str = new_dir.to_string_lossy().into_owned();
        let updated = if root.local_override_path.is_some() {
            self.store
                .update_sync_root_paths(
                    root.id,
                    &root.local_path,
                    Some(&new_dir_str),
                    expected_mount_point.as_deref(),
                    expected_device_id,
                )
                .map_err(|e| ("db_error", e.to_string()))?
        } else {
            self.store
                .update_sync_root_paths(
                    root.id,
                    &new_dir_str,
                    None,
                    expected_mount_point.as_deref(),
                    expected_device_id,
                )
                .map_err(|e| ("db_error", e.to_string()))?
        };

        // 5. Incrementally update enclosing parent watchers & remount FUSE at `new_dir`.
        if let Some(old_p) = old_parent_root {
            self.sync_watcher_root_unwatch_async(old_p.id).await;
        }
        if let Some(new_p) = new_parent_root {
            if old_parent_root.is_none_or(|op| op.id != new_p.id) {
                self.sync_watcher_root_unwatch_async(new_p.id).await;
            }
        }
        if remount_immediately {
            self.sync_online_only_mounts()
                .await
                .map_err(|e| ("fuse_mount_failed", e.to_string()))?;
        }

        Ok(updated)
    }

    pub(super) async fn handle_remotely_deleted_online_only_root(
        &self,
        online_root: &SyncRoot,
        old_parent_root: Option<&SyncRoot>,
    ) -> bool {
        if let Some(hyd) = self.current_hydration().await {
            if hyd.has_open_writers_for_root(online_root.id) {
                tracing::warn!(
                    root_id = online_root.id,
                    "deferring unmount of remotely deleted Online-Only root while files are open for writing"
                );
                return false;
            }
        }
        let has_dirty = self
            .store
            .list_dirty_staging_for_root(online_root.id)
            .map(|rows| !rows.is_empty())
            .unwrap_or(false);
        if has_dirty {
            tracing::warn!(
                root_id = online_root.id,
                "preserving remotely deleted Online-Only root while unsynced staged edits remain"
            );
            return false;
        }

        let old_dir = effective_sync_root_path(online_root).to_path_buf();
        if let Some(p) = old_parent_root {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(p.id, Duration::from_secs(3));
        }
        if let Err((_, msg)) = self.ensure_unmounted_root(online_root.id, &old_dir).await {
            tracing::warn!(
                root_id = online_root.id,
                error = %msg,
                "failed unmounting remotely deleted Online-Only root"
            );
            return false;
        }

        self.cleanup_pinned_disk_files_for_root(online_root.id, None)
            .await;
        self.cleanup_staging_disk_files_for_root(online_root.id, None)
            .await;

        if let Some(parent) = old_parent_root {
            if let Some(old_rel) = relative_subpath_str(effective_sync_root_path(parent), &old_dir)
            {
                let _ = self.store.remove_exclusion_rule_by_key(
                    parent.id,
                    ExclusionRuleType::RelPath,
                    &normalize_rel_path(&old_rel),
                );
            }
            let _ = self.store.remove_exclusion_rule_by_key(
                parent.id,
                ExclusionRuleType::BoxItemId,
                &online_root.box_folder_id,
            );
            let old_dir_rm = old_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = openboxsync_core::platform::remove_file_with_lock_retry(
                    &old_dir_rm.join(ROOT_MARKER_FILENAME),
                );
                let _ = openboxsync_core::platform::remove_file_with_lock_retry(
                    &old_dir_rm.join(LEGACY_ROOT_MARKER_FILENAME),
                );
                if let Ok(entries) =
                    std::fs::read_dir(openboxsync_core::platform::to_os_fs_path(&old_dir_rm))
                {
                    for entry in entries.flatten() {
                        if entry.file_type().is_ok_and(|t| t.is_file())
                            && entry
                                .file_name()
                                .to_str()
                                .is_some_and(openboxsync_core::ignore::is_worthless_leftover_name)
                        {
                            let _ = openboxsync_core::platform::remove_file_with_lock_retry(
                                &entry.path(),
                            );
                        }
                    }
                }
                if let Err(err) =
                    openboxsync_core::platform::remove_dir_with_lock_retry(&old_dir_rm)
                {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        tracing::debug!(
                            path = %old_dir_rm.display(),
                            error = %err,
                            "leaving remotely deleted Online-Only folder directory in place"
                        );
                    }
                }
            })
            .await;
            let _ = self.store.deselect_sync_root(online_root.id);
        } else {
            let _ = self.store.set_sync_root_enabled(online_root.id, false);
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Warn,
            category: "online_only_remote_deleted".to_string(),
            sync_root_id: Some(online_root.id),
            box_id: Some(online_root.box_folder_id.clone()),
            rel_path: None,
            message: format!(
                "Unmounted Online-Only folder '{}' because it was trashed or deleted on Box",
                online_root.name
            ),
            details_json: None,
        });
        if let Some(parent) = old_parent_root {
            self.sync_watcher_root_unwatch_async(parent.id).await;
        }
        true
    }

    /// Inspects incoming `/2.0/events` for remote folder renames/moves/deletes targeting any enabled
    /// `OnlineOnly` `SyncRoot` (or an ancestor folder of a carved-out `OnlineOnly` root) and
    /// heals them automatically via atomic unmount -> local rename/move & parent `ExclusionRule`
    /// update -> remount (or safe unmount on remote trash/delete).
    pub(super) async fn heal_remote_renamed_online_only_roots(
        &self,
        engine: &SyncEngine,
        events: &[BoxEvent],
        ancestor_heal_candidate_ids: &std::collections::HashSet<i64>,
        deferred_disk_root_ids: &std::collections::HashSet<i64>,
        cached_all_roots: Option<Vec<SyncRoot>>,
    ) -> usize {
        let has_structural_folder_event = events.iter().any(|ev| {
            matches!(
                ev.event_type.as_str(),
                "ITEM_RENAME" | "ITEM_MOVE" | "ITEM_TRASH" | "ITEM_DELETE"
            ) && ev
                .source
                .as_ref()
                .is_none_or(|src| src.item_type == "folder")
        });
        if !has_structural_folder_event {
            return 0;
        }

        let mut all_roots = match cached_all_roots {
            Some(roots) => roots,
            None => match self.store.list_sync_roots() {
                Ok(roots) => roots,
                Err(_) => return 0,
            },
        };
        if !all_roots
            .iter()
            .any(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
        {
            return 0;
        }

        let mut healed = 0usize;
        let mut needs_remount = false;
        let mut saw_other_folder_structural_event = false;
        let mut directly_healed_ids: std::collections::HashSet<i64> =
            std::collections::HashSet::new();

        for ev in events {
            let is_rename_or_move = matches!(ev.event_type.as_str(), "ITEM_RENAME" | "ITEM_MOVE");
            let is_trash_or_delete = matches!(ev.event_type.as_str(), "ITEM_TRASH" | "ITEM_DELETE");
            if !is_rename_or_move && !is_trash_or_delete {
                continue;
            }
            let Some(src) = ev.source.as_ref() else {
                saw_other_folder_structural_event = true;
                continue;
            };
            if src.item_type != "folder" || src.id == "0" {
                continue;
            }
            if src.id.is_empty() {
                saw_other_folder_structural_event = true;
                continue;
            }

            let Some(online_root) = all_roots
                .iter()
                .find(|r| {
                    r.enabled && r.sync_mode == SyncMode::OnlineOnly && r.box_folder_id == src.id
                })
                .cloned()
            else {
                saw_other_folder_structural_event = true;
                continue;
            };

            let old_dir = effective_sync_root_path(&online_root).to_path_buf();
            let old_parent_root = find_enclosing_disk_root(&all_roots, &old_dir);
            if old_parent_root
                .as_ref()
                .is_some_and(|p| deferred_disk_root_ids.contains(&p.id))
            {
                tracing::debug!(
                    root_id = online_root.id,
                    "deferring direct Online-Only remote heal while enclosing disk root events are deferred"
                );
                continue;
            }

            if is_trash_or_delete {
                if self
                    .handle_remotely_deleted_online_only_root(
                        &online_root,
                        old_parent_root.as_ref(),
                    )
                    .await
                {
                    healed += 1;
                    directly_healed_ids.insert(online_root.id);
                    if let Ok(refreshed) = self.store.list_sync_roots() {
                        all_roots = refreshed;
                    }
                }
                continue;
            }

            let Ok(clean_name) = validate_folder_basename(&src.name) else {
                continue;
            };

            let (desired_dir, new_parent_root) = self
                .compute_remote_online_only_destination(
                    engine,
                    &all_roots,
                    &online_root,
                    old_parent_root.as_ref(),
                    src,
                    &ev.event_type,
                    &clean_name,
                )
                .await;
            if new_parent_root
                .as_ref()
                .is_some_and(|p| deferred_disk_root_ids.contains(&p.id))
            {
                tracing::debug!(
                    root_id = online_root.id,
                    "deferring direct Online-Only remote heal targeting deferred disk root"
                );
                continue;
            }

            // Self-echo idempotency: already at the desired name & path -> zero-op!
            if normalize_lexical_path(&old_dir) == normalize_lexical_path(&desired_dir)
                && online_root.name == clean_name
            {
                continue;
            }

            if let Some(hyd) = self.current_hydration().await {
                if hyd.has_open_writers_for_root(online_root.id) {
                    tracing::warn!(
                        root_id = online_root.id,
                        old = %old_dir.display(),
                        desired = %desired_dir.display(),
                        "deferring remote Online-Only rename heal while files are open for writing"
                    );
                    continue;
                }
            }

            if let Err((_, msg)) = self.validate_online_only_rename_destination(
                &all_roots,
                &online_root,
                &old_dir,
                &desired_dir,
            ) {
                tracing::warn!(
                    root_id = online_root.id,
                    desired = %desired_dir.display(),
                    reason = %msg,
                    "skipping remote Online-Only rename heal due to path conflict"
                );
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "online_only_rename_skipped".to_string(),
                    sync_root_id: Some(online_root.id),
                    box_id: Some(online_root.box_folder_id.clone()),
                    rel_path: None,
                    message: format!(
                        "Could not auto-rename Online-Only folder '{}' to '{}': {msg}",
                        online_root.name,
                        desired_dir.display()
                    ),
                    details_json: None,
                });
                continue;
            }

            for p in old_parent_root.iter().chain(new_parent_root.iter()) {
                let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                guard.suppress_root(p.id, Duration::from_secs(3));
            }
            if let Err((_, msg)) = self.ensure_unmounted_root(online_root.id, &old_dir).await {
                tracing::warn!(
                    root_id = online_root.id,
                    error = %msg,
                    "skipping remote Online-Only rename heal because unmount failed"
                );
                continue;
            }

            let moved_out_of_old_box_subtree = old_parent_root.as_ref().is_some_and(|op| {
                op.box_folder_id != "0" && new_parent_root.as_ref().is_none_or(|np| np.id != op.id)
            });

            match self
                .relocate_unmounted_online_only_root_inner(
                    &online_root,
                    &clean_name,
                    &desired_dir,
                    old_parent_root.as_ref(),
                    new_parent_root.as_ref(),
                    moved_out_of_old_box_subtree,
                    false,
                )
                .await
            {
                Ok(updated) => {
                    healed += 1;
                    needs_remount = true;
                    directly_healed_ids.insert(updated.id);
                    if let Ok(refreshed) = self.store.list_sync_roots() {
                        all_roots = refreshed;
                    }
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "online_only_remote_renamed".to_string(),
                        sync_root_id: Some(updated.id),
                        box_id: Some(updated.box_folder_id.clone()),
                        rel_path: None,
                        message: format!(
                            "Auto-healed remotely renamed/moved Online-Only folder '{}' -> '{}' ({})",
                            online_root.name,
                            updated.name,
                            desired_dir.display()
                        ),
                        details_json: None,
                    });
                }
                Err((_, msg)) => {
                    tracing::warn!(
                        root_id = online_root.id,
                        error = %msg,
                        "failed healing remotely renamed/moved Online-Only folder; remounting at previous path"
                    );
                    needs_remount = true;
                }
            }
        }

        // Heal ONLY carved-out `OnlineOnly` children whose enclosing ancestor folder was actually
        // targeted (or plausibly affected when an intermediate ancestor wasn't tracked yet),
        // firing 0 `GET /2.0/folders/{id}` calls on unrelated sibling-host folder renames.
        if saw_other_folder_structural_event {
            let mut effective_candidates = ancestor_heal_candidate_ids.clone();
            if healed > 0 {
                effective_candidates.extend(directly_healed_ids);
            }
            if !effective_candidates.is_empty() {
                // Start the second pass from fresh DB roots and iterate by root ID so every
                // deletion or relocation inside this pass refreshes `all_roots` immediately for
                // subsequent candidates.
                if let Ok(refreshed) = self.store.list_sync_roots() {
                    all_roots = refreshed;
                }
                let candidate_ids: Vec<i64> = all_roots
                    .iter()
                    .filter(|r| {
                        r.enabled
                            && r.sync_mode == SyncMode::OnlineOnly
                            && r.box_folder_id != "0"
                            && effective_candidates.contains(&r.id)
                    })
                    .map(|r| r.id)
                    .collect();

                for candidate_id in candidate_ids {
                    let Some(online_root) = all_roots
                        .iter()
                        .find(|r| {
                            r.id == candidate_id
                                && r.enabled
                                && r.sync_mode == SyncMode::OnlineOnly
                                && r.box_folder_id != "0"
                        })
                        .cloned()
                    else {
                        continue;
                    };
                    let old_dir = effective_sync_root_path(&online_root).to_path_buf();
                    let Some(old_parent_root) = find_enclosing_disk_root(&all_roots, &old_dir)
                    else {
                        continue;
                    };
                    if deferred_disk_root_ids.contains(&old_parent_root.id) {
                        continue;
                    }
                    let info = match engine
                        .client
                        .get_folder_info(&online_root.box_folder_id)
                        .await
                    {
                        Ok(info) => info,
                        Err(openboxsync_core::box_api::BoxApiError::NotFound(_)) => {
                            if self
                                .handle_remotely_deleted_online_only_root(
                                    &online_root,
                                    Some(&old_parent_root),
                                )
                                .await
                            {
                                healed += 1;
                                if let Ok(refreshed) = self.store.list_sync_roots() {
                                    all_roots = refreshed;
                                }
                            }
                            continue;
                        }
                        Err(_) => continue,
                    };

                    if matches!(info.item_status.as_deref(), Some("trashed" | "deleted")) {
                        if self
                            .handle_remotely_deleted_online_only_root(
                                &online_root,
                                Some(&old_parent_root),
                            )
                            .await
                        {
                            healed += 1;
                            if let Ok(refreshed) = self.store.list_sync_roots() {
                                all_roots = refreshed;
                            }
                        }
                        continue;
                    }

                    let Ok(clean_name) = validate_folder_basename(&info.name) else {
                        continue;
                    };

                    let resolved_dest: Option<(PathBuf, Option<SyncRoot>, bool)> =
                        if let Some(new_rel) =
                            rel_path_from_box_entry_in_parent(&self.store, &old_parent_root, &info)
                        {
                            Some((
                                effective_sync_root_path(&old_parent_root).join(&new_rel),
                                Some(old_parent_root.clone()),
                                false,
                            ))
                        } else {
                            // Check if ancestor move relocated this folder into a DIFFERENT enclosing disk root.
                            all_roots
                                .iter()
                                .filter(|r| {
                                    r.enabled
                                        && r.sync_mode != SyncMode::OnlineOnly
                                        && r.id != old_parent_root.id
                                })
                                .find_map(|other_disk| {
                                    rel_path_from_box_entry_in_parent(
                                        &self.store,
                                        other_disk,
                                        &info,
                                    )
                                    .map(|rel| {
                                        (
                                            effective_sync_root_path(other_disk).join(&rel),
                                            Some(other_disk.clone()),
                                            old_parent_root.box_folder_id != "0",
                                        )
                                    })
                                })
                        };

                    let Some((desired_dir, new_parent_root, moved_out_of_old_box_subtree)) =
                        resolved_dest
                    else {
                        continue;
                    };
                    if new_parent_root
                        .as_ref()
                        .is_some_and(|p| deferred_disk_root_ids.contains(&p.id))
                    {
                        continue;
                    }

                    if normalize_lexical_path(&old_dir) == normalize_lexical_path(&desired_dir)
                        && online_root.name == clean_name
                    {
                        continue;
                    }
                    if let Some(hyd) = self.current_hydration().await {
                        if hyd.has_open_writers_for_root(online_root.id) {
                            continue;
                        }
                    }
                    if let Err((code, msg)) = self.validate_online_only_rename_destination(
                        &all_roots,
                        &online_root,
                        &old_dir,
                        &desired_dir,
                    ) {
                        // When an enclosing disk root already renamed/moved the ancestor folder on
                        // disk, this child's own unmounted mountpoint directory (with matching
                        // `.openboxsync-root` UUID & Box folder ID and zero user files) was carried
                        // into `desired_dir` intact — adopt it rather than treating it as a conflict.
                        let own_moved_mountpoint = code == "already_exists"
                            && is_already_moved_own_online_only_mountpoint(
                                &online_root,
                                &old_dir,
                                &desired_dir,
                            );
                        if !own_moved_mountpoint {
                            tracing::warn!(
                                root_id = online_root.id,
                                desired = %desired_dir.display(),
                                reason = %msg,
                                "skipping ancestor-triggered Online-Only heal due to path conflict"
                            );
                            continue;
                        }
                    }
                    if let Err((_, msg)) =
                        self.ensure_unmounted_root(online_root.id, &old_dir).await
                    {
                        tracing::warn!(
                            root_id = online_root.id,
                            error = %msg,
                            "skipping ancestor-triggered Online-Only heal because unmount failed"
                        );
                        continue;
                    }
                    let desired_for_unmount = desired_dir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        if MountTable::from_proc_mountinfo()
                            .is_ok_and(|mt| mt.has_openboxsync_fuse_mount_at(&desired_for_unmount))
                        {
                            let _ = openboxsync_core::startup::unmount_fuse_mountpoint(
                                &desired_for_unmount,
                            );
                        }
                    })
                    .await;
                    match self
                        .relocate_unmounted_online_only_root_inner(
                            &online_root,
                            &clean_name,
                            &desired_dir,
                            Some(&old_parent_root),
                            new_parent_root.as_ref(),
                            moved_out_of_old_box_subtree,
                            false,
                        )
                        .await
                    {
                        Ok(_) => {
                            healed += 1;
                            needs_remount = true;
                            if let Ok(refreshed) = self.store.list_sync_roots() {
                                all_roots = refreshed;
                            }
                        }
                        Err((code, msg)) => {
                            tracing::warn!(
                                root_id = online_root.id,
                                desired = %desired_dir.display(),
                                code,
                                error = %msg,
                                "failed relocating Online-Only folder during ancestor heal"
                            );
                            needs_remount = true;
                        }
                    }
                }
            }
        }

        if needs_remount {
            let _ = self.sync_online_only_mounts().await;
        }
        if healed > 0 {
            self.refresh_tray().await;
        }
        healed
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn compute_remote_online_only_destination(
        &self,
        engine: &SyncEngine,
        all_roots: &[SyncRoot],
        online_root: &SyncRoot,
        old_parent_root: Option<&SyncRoot>,
        src: &openboxsync_core::box_api::BoxEntry,
        event_type: &str,
        clean_name: &str,
    ) -> (PathBuf, Option<SyncRoot>) {
        let old_dir = effective_sync_root_path(online_root).to_path_buf();

        if let Some(parent) = old_parent_root {
            if let Some(rel) = rel_path_from_box_entry_in_parent(&self.store, parent, src) {
                return (
                    effective_sync_root_path(parent).join(&rel),
                    Some(parent.clone()),
                );
            }
            // If `ITEM_RENAME` carried no `parent` / `path_collection`, rename in place inside same dir.
            if event_type == "ITEM_RENAME" && src.parent.is_none() && src.path_collection.is_none()
            {
                let renamed = old_dir
                    .parent()
                    .map(|p| p.join(clean_name))
                    .unwrap_or_else(|| old_dir.clone());
                return (renamed, Some(parent.clone()));
            }
            // Fetch full folder metadata (including `path_collection`) on `ITEM_MOVE` when event omitted it.
            if let Ok(full_info) = engine
                .client
                .get_folder_info(&online_root.box_folder_id)
                .await
            {
                if let Some(rel) =
                    rel_path_from_box_entry_in_parent(&self.store, parent, &full_info)
                {
                    return (
                        effective_sync_root_path(parent).join(&rel),
                        Some(parent.clone()),
                    );
                }
                // Check if moved into a DIFFERENT enclosing disk root on Box.
                for other_disk in all_roots.iter().filter(|r| {
                    r.enabled && r.sync_mode != SyncMode::OnlineOnly && r.id != parent.id
                }) {
                    if let Some(rel) =
                        rel_path_from_box_entry_in_parent(&self.store, other_disk, &full_info)
                    {
                        return (
                            effective_sync_root_path(other_disk).join(&rel),
                            Some(other_disk.clone()),
                        );
                    }
                }
            }
            let renamed = old_dir
                .parent()
                .map(|p| p.join(clean_name))
                .unwrap_or_else(|| old_dir.clone());
            return (renamed, Some(parent.clone()));
        }

        // Standalone Online-Only root: rename mountpoint directory in place inside its parent dir.
        let renamed = old_dir
            .parent()
            .map(|p| p.join(clean_name))
            .unwrap_or_else(|| old_dir.clone());
        (renamed, None)
    }
}

/// Returns `true` when `desired_dir` already holds this exact `OnlineOnly` root's own unmounted
/// mountpoint directory because an enclosing disk-root folder rename/move carried it there.
fn is_already_moved_own_online_only_mountpoint(
    root: &SyncRoot,
    old_dir: &Path,
    desired_dir: &Path,
) -> bool {
    if old_dir.exists() || !desired_dir.is_dir() {
        return false;
    }
    let Ok(marker) = read_root_marker(desired_dir) else {
        return false;
    };
    if marker.uuid != root.root_marker_uuid || marker.box_folder_id != root.box_folder_id {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(desired_dir) else {
        return false;
    };
    entries.filter_map(|e| e.ok()).all(|e| {
        let name = e.file_name();
        let s = name.to_string_lossy();
        s == ROOT_MARKER_FILENAME || s == LEGACY_ROOT_MARKER_FILENAME
    })
}

pub(super) fn rel_path_from_box_entry_in_parent(
    store: &StateStore,
    parent_root: &SyncRoot,
    entry: &openboxsync_core::box_api::BoxEntry,
) -> Option<String> {
    let name = entry.name.trim();
    if name.is_empty() {
        return None;
    }

    if let Some(ref pc) = entry.path_collection {
        if let Some(idx) = pc
            .entries
            .iter()
            .position(|anc| anc.id == parent_root.box_folder_id)
        {
            let mut segments: Vec<String> = Vec::new();
            let mut complete = true;
            for anc in &pc.entries[idx + 1..] {
                match anc.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(seg) => segments.push(seg.to_string()),
                    None => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                segments.push(name.to_string());
                return Some(segments.join("/"));
            }
        }
    }

    if let Some(ref p) = entry.parent {
        if p.id == parent_root.box_folder_id {
            return Some(name.to_string());
        }
        if !p.id.is_empty() {
            if let Ok(Some(tracked_parent)) = store.get_tracked_item_by_box_id(&p.id) {
                if tracked_parent.sync_root_id == parent_root.id
                    && tracked_parent.item_type == ItemType::Folder
                {
                    let p_rel = normalize_rel_path(&tracked_parent.rel_path);
                    if p_rel.is_empty() {
                        return Some(name.to_string());
                    }
                    return Some(format!("{p_rel}/{name}"));
                }
            }
        }
    }

    None
}

/// Returns `true` when structural folder event `ev` could plausibly be an ancestor of a
/// carved-out `OnlineOnly` root whose intermediate ancestor folders were not all found in
/// `tracked_items` yet. Rules out events inside excluded branches (e.g. `Machine Backups`) or
/// disjoint sibling branches so idle desktops never issue wasted `GET /2.0/folders/{id}` probes.
pub(super) fn event_could_affect_unresolved_carved_out_ancestor(
    ev: &BoxEvent,
    enclosing_disk_box_id: &str,
    online_root_box_id: &str,
    child_first_rel_seg: Option<&str>,
    enclosing_excluded_box_ids: &std::collections::HashSet<String>,
) -> bool {
    let Some(src) = ev.source.as_ref() else {
        return true;
    };
    if src.id.is_empty() {
        return true;
    }
    if src.id == online_root_box_id {
        return false;
    }
    if src.id == enclosing_disk_box_id {
        return true;
    }
    if enclosing_excluded_box_ids.contains(&src.id) {
        return false;
    }
    if let Some(ref pc) = src.path_collection {
        if !pc.entries.is_empty() {
            let is_move = ev.event_type == "ITEM_MOVE";
            if let Some(idx) = pc
                .entries
                .iter()
                .position(|e| e.id == enclosing_disk_box_id)
            {
                let after = &pc.entries[idx + 1..];
                if !is_move
                    && after.iter().any(|e| {
                        e.id != online_root_box_id && enclosing_excluded_box_ids.contains(&e.id)
                    })
                {
                    return false;
                }
                if !is_move {
                    if let (Some(first_entry), Some(want_first)) =
                        (after.first(), child_first_rel_seg)
                    {
                        if let Some(ref entry_name) = first_entry.name {
                            if !entry_name.is_empty()
                                && !entry_name.eq_ignore_ascii_case(want_first)
                            {
                                return false;
                            }
                        }
                    }
                }
            } else if ev.event_type == "ITEM_RENAME" {
                // `ITEM_RENAME` never changes parent folders: a folder whose `path_collection`
                // does not contain `enclosing_disk_box_id` cannot be inside its subtree.
                // (`ITEM_MOVE` / `ITEM_TRASH` / `ITEM_DELETE` may already reflect the post-move
                // or Trash path, so we keep those conservatively.)
                return false;
            }
        }
    }
    true
}

/// Returns `true` when `root` consumes Box remote events (strictly `ActiveTwoWay`, `LowFreqClone`,
/// and `OnlineOnly`). `BackupUploadOnly` roots are strictly one-way (`local -> Box`) and never
/// poll or reconcile remote Box event notifications.
pub(super) fn root_needs_remote_events(root: &SyncRoot) -> bool {
    root.enabled && root.sync_mode != SyncMode::BackupUploadOnly
}

/// Adaptive coalescing delay for `run_remote_event_loop` when consecutive Box event batches carry
/// events that affect zero locally synced disk roots (for example, sibling backup servers uploading
/// continuously into `Machine Backups` on the same Box account). Keeps normal edits sub-second
/// (`0..=2` cycles -> `0s`) while coalescing sustained idle shared-account traffic up to `30s`
/// using direct event polls (skipping wasted `OPTIONS` + instant-firing realtime long-polls).
pub(super) fn remote_event_untouched_coalesce_delay(consecutive_untouched: u32) -> Duration {
    match consecutive_untouched {
        0..=2 => Duration::ZERO,
        3 => Duration::from_secs(3),
        4 => Duration::from_secs(6),
        5 => Duration::from_secs(15),
        _ => Duration::from_secs(30),
    }
}

/// Computes the updated consecutive-untouched remote event cycle counter, snapping back
/// immediately to `0` (realtime long-poll) whenever any event matches a local root, heals an
/// `OnlineOnly` root, forces full invalidation, or returns an empty batch (sibling burst ended).
pub(super) fn next_untouched_remote_event_cycles(
    current: u32,
    any_disk_scope_matched: bool,
    healed: usize,
    full_invalidation: bool,
    events_empty: bool,
) -> u32 {
    if any_disk_scope_matched || healed > 0 || full_invalidation || events_empty {
        0
    } else {
        current.saturating_add(1).min(10)
    }
}

#[cfg(test)]
mod remote_event_coalesce_tests {
    use super::*;
    use openboxsync_core::box_api::{BoxEntry, BoxMiniRef, BoxPathCollection};

    #[test]
    fn test_untouched_remote_event_coalesce_delay_ramp_and_cap() {
        assert_eq!(remote_event_untouched_coalesce_delay(0), Duration::ZERO);
        assert_eq!(remote_event_untouched_coalesce_delay(1), Duration::ZERO);
        assert_eq!(remote_event_untouched_coalesce_delay(2), Duration::ZERO);
        assert_eq!(
            remote_event_untouched_coalesce_delay(3),
            Duration::from_secs(3)
        );
        assert_eq!(
            remote_event_untouched_coalesce_delay(4),
            Duration::from_secs(6)
        );
        assert_eq!(
            remote_event_untouched_coalesce_delay(5),
            Duration::from_secs(15)
        );
        assert_eq!(
            remote_event_untouched_coalesce_delay(6),
            Duration::from_secs(30)
        );
        assert_eq!(
            remote_event_untouched_coalesce_delay(99),
            Duration::from_secs(30)
        );
    }

    #[test]
    fn test_untouched_remote_event_direct_poll_threshold_and_snap_back() {
        // Sustained untouched batches ramp from 0 -> 1 -> 2 (long-poll) -> 3+ (direct poll).
        let mut cycles = 0;
        for _ in 0..2 {
            cycles = next_untouched_remote_event_cycles(cycles, false, 0, false, false);
            assert!(remote_event_untouched_coalesce_delay(cycles).is_zero());
        }
        cycles = next_untouched_remote_event_cycles(cycles, false, 0, false, false);
        assert_eq!(cycles, 3);
        assert_eq!(
            remote_event_untouched_coalesce_delay(cycles),
            Duration::from_secs(3)
        );

        // Snap back immediately to 0 (realtime long-poll) on empty batch (sibling burst paused),
        // disk scope match, Online-Only heal, or full invalidation.
        assert_eq!(
            next_untouched_remote_event_cycles(6, false, 0, false, true),
            0
        );
        assert_eq!(
            next_untouched_remote_event_cycles(6, true, 0, false, false),
            0
        );
        assert_eq!(
            next_untouched_remote_event_cycles(6, false, 1, false, false),
            0
        );
        assert_eq!(
            next_untouched_remote_event_cycles(6, false, 0, true, false),
            0
        );
    }

    #[test]
    fn test_unresolved_ancestor_filter_skips_excluded_sibling_and_keeps_genuine_ancestor() {
        let excluded: std::collections::HashSet<String> = ["unrel_root_88".to_string()].into();

        // Unrelated sibling-host rename under excluded `Machine Backups` -> ruled out!
        let unrelated_ev = BoxEvent {
            event_id: "ev1".to_string(),
            event_type: "ITEM_RENAME".to_string(),
            created_at: None,
            source: Some(BoxEntry {
                id: "unrel_dir_1".to_string(),
                item_type: "folder".to_string(),
                name: "renamed_backup".to_string(),
                size: None,
                sha1: None,
                etag: None,
                modified_at: None,
                content_modified_at: None,
                parent: Some(BoxMiniRef {
                    id: "unrel_host_77".to_string(),
                    item_type: "folder".to_string(),
                    name: Some("ServerA".to_string()),
                }),
                path_collection: Some(BoxPathCollection {
                    total_count: Some(2),
                    entries: vec![
                        BoxMiniRef {
                            id: "0".to_string(),
                            item_type: "folder".to_string(),
                            name: Some("All Files".to_string()),
                        },
                        BoxMiniRef {
                            id: "unrel_root_88".to_string(),
                            item_type: "folder".to_string(),
                            name: Some("Machine Backups".to_string()),
                        },
                    ],
                }),
                item_status: Some("active".to_string()),
            }),
        };
        assert!(!event_could_affect_unresolved_carved_out_ancestor(
            &unrelated_ev,
            "0",
            "oo_301",
            Some("Projects"),
            &excluded,
        ));

        // Genuine top-level ancestor rename under `"0"` (`Projects` -> `Projects2`) -> kept!
        let ancestor_ev = BoxEvent {
            event_id: "ev2".to_string(),
            event_type: "ITEM_RENAME".to_string(),
            created_at: None,
            source: Some(BoxEntry {
                id: "300".to_string(),
                item_type: "folder".to_string(),
                name: "Projects2".to_string(),
                size: None,
                sha1: None,
                etag: None,
                modified_at: None,
                content_modified_at: None,
                parent: Some(BoxMiniRef {
                    id: "0".to_string(),
                    item_type: "folder".to_string(),
                    name: Some("All Files".to_string()),
                }),
                path_collection: Some(BoxPathCollection {
                    total_count: Some(1),
                    entries: vec![BoxMiniRef {
                        id: "0".to_string(),
                        item_type: "folder".to_string(),
                        name: Some("All Files".to_string()),
                    }],
                }),
                item_status: Some("active".to_string()),
            }),
        };
        assert!(event_could_affect_unresolved_carved_out_ancestor(
            &ancestor_ev,
            "0",
            "oo_301",
            Some("Projects"),
            &excluded,
        ));
    }

    struct DummyEventAuth;

    #[async_trait::async_trait]
    impl openboxsync_core::auth::AuthProvider for DummyEventAuth {
        fn provider_name(&self) -> &'static str {
            "dummy-events"
        }
        async fn access_token(&self) -> Result<String, openboxsync_core::auth::AuthError> {
            Ok("test-token".to_string())
        }
        async fn force_refresh(&self) -> Result<String, openboxsync_core::auth::AuthError> {
            Ok("test-token".to_string())
        }
        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_ancestor_healing_second_pass_refreshes_all_roots_between_candidates() {
        use openboxsync_core::db::{ItemType, StateStore, SyncState, TrackedItem};
        use openboxsync_core::startup::{initialize_sync_root, MountTable, StartupEnvironment};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("OPTIONS"))
            .and(path("/2.0/events"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "chunk_size": 0,
                "next_stream_position": "1",
                "entries": []
            })))
            .mount(&server)
            .await;
        // Candidate A ("201") was deleted on Box, vacating `Box/Parent/SlotA`.
        Mock::given(method("GET"))
            .and(path("/2.0/folders/201"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "type": "error",
                "status": 404,
                "code": "not_found",
                "message": "Not Found"
            })))
            .mount(&server)
            .await;
        // Candidate B ("202") moved into `Box/Parent/SlotA` (the exact path A vacated).
        Mock::given(method("GET"))
            .and(path("/2.0/folders/202"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "folder",
                "id": "202",
                "name": "SlotA",
                "item_status": "active",
                "parent": { "type": "folder", "id": "100", "name": "Parent" },
                "path_collection": {
                    "total_count": 2,
                    "entries": [
                        { "type": "folder", "id": "0", "name": "All Files" },
                        { "type": "folder", "id": "100", "name": "Parent" }
                    ]
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/202/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 0,
                "entries": []
            })))
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let paths = openboxsync_core::paths::AppPaths::from_root(dir.path().join("state"));
        paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_mount_points(["/"]);
        let box_dir = dir.path().join("Box");
        let slot_a_dir = box_dir.join("Parent/SlotA");
        let slot_b_dir = box_dir.join("Parent/SlotB");

        let (root_a, root_b) = {
            let store = StateStore::open_in_app_paths(&paths).unwrap();
            store.set_initialized(true).unwrap();
            store.set_machine_id("ancestor-heal-refresh-test").unwrap();
            let parent_root = initialize_sync_root(
                &store,
                &mounts,
                "0",
                "Box",
                SyncMode::ActiveTwoWay,
                &box_dir,
                None,
            )
            .unwrap();
            let now_s = openboxsync_core::db::format_utc(Utc::now());
            store
                .upsert_tracked_item(&TrackedItem {
                    box_id: "100".to_string(),
                    sync_root_id: parent_root.id,
                    parent_box_id: Some("0".to_string()),
                    item_type: ItemType::Folder,
                    rel_path: "Parent".to_string(),
                    name: "Parent".to_string(),
                    size: 0,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now_s.clone()),
                    updated_at: now_s,
                    remote_name: None,
                })
                .unwrap();

            let root_a = initialize_sync_root(
                &store,
                &mounts,
                "201",
                "SlotA",
                SyncMode::OnlineOnly,
                &slot_a_dir,
                None,
            )
            .unwrap();
            let root_b = initialize_sync_root(
                &store,
                &mounts,
                "202",
                "SlotB",
                SyncMode::OnlineOnly,
                &slot_b_dir,
                None,
            )
            .unwrap();
            for (bid, rel) in [("201", "Parent/SlotA"), ("202", "Parent/SlotB")] {
                store
                    .add_exclusion_rule(parent_root.id, ExclusionRuleType::BoxItemId, bid)
                    .unwrap();
                store
                    .add_exclusion_rule(parent_root.id, ExclusionRuleType::RelPath, rel)
                    .unwrap();
            }
            (root_a, root_b)
        };

        let mut env = StartupEnvironment::from_host(paths.clone()).unwrap();
        env.real_user_home =
            openboxsync_core::paths::RealUserHome::from_path(paths.root().join("real-home"));
        env.mount_table = mounts;
        env.machine_id = "ancestor-heal-refresh-test".to_string();
        let mut cfg = DaemonConfig::new(paths.clone(), env);
        cfg.enable_tray = false;
        cfg.enable_notifications = false;
        cfg.enable_background_update_checks = false;
        cfg.use_live_mount_table = false;
        cfg.low_freq_check_interval = Duration::from_secs(3600);
        cfg.event_poll_fallback_interval = Duration::from_secs(3600);
        cfg.api_base_url = server.uri();
        cfg.upload_base_url = server.uri();
        cfg.auth_override = Some(Arc::new(DummyEventAuth));

        let handle = start_daemon(cfg).await.unwrap();
        let ctrl = Arc::clone(&handle.controller);
        let engine = ctrl.current_engine().await.expect("engine initialized");

        let events = vec![BoxEvent {
            event_id: "ev-ancestor".to_string(),
            event_type: "ITEM_MOVE".to_string(),
            created_at: None,
            source: Some(BoxEntry {
                id: "100".to_string(),
                item_type: "folder".to_string(),
                name: "Parent".to_string(),
                size: None,
                sha1: None,
                etag: None,
                modified_at: None,
                content_modified_at: None,
                parent: Some(BoxMiniRef {
                    id: "0".to_string(),
                    item_type: "folder".to_string(),
                    name: Some("All Files".to_string()),
                }),
                path_collection: None,
                item_status: Some("active".to_string()),
            }),
        }];
        let candidates: std::collections::HashSet<i64> = [root_a.id, root_b.id].into();

        // Both candidates must heal in one pass: deleting A refreshes `all_roots` so B does NOT
        // hit a phantom path conflict against A's deleted `Parent/SlotA` entry.
        let healed = ctrl
            .heal_remote_renamed_online_only_roots(
                &engine,
                &events,
                &candidates,
                &std::collections::HashSet::new(),
                None,
            )
            .await;
        assert_eq!(
            healed, 2,
            "both deleted root A and relocated root B must heal in a single ancestor pass"
        );

        let store = StateStore::open_in_app_paths(&paths).unwrap();
        assert!(
            store.get_sync_root(root_a.id).unwrap().is_none(),
            "deleted Online-Only child A must be deselected"
        );
        let updated_b = store
            .get_sync_root(root_b.id)
            .unwrap()
            .expect("relocated Online-Only child B must still exist");
        assert_eq!(updated_b.name, "SlotA");
        assert_eq!(
            normalize_lexical_path(effective_sync_root_path(&updated_b)),
            normalize_lexical_path(&slot_a_dir),
            "root B must relocate cleanly into A's vacated path"
        );

        let _ = ctrl.mount_manager.unmount_root(root_b.id).await;
        handle.shutdown();
        handle.wait().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_deferred_disk_root_rename_blocks_sibling_ancestor_heal_and_retries_without_enotempty(
    ) {
        use openboxsync_core::db::{ItemType, StateStore, SyncState, TrackedItem};
        use openboxsync_core::startup::{initialize_sync_root, MountTable, StartupEnvironment};
        use sha1::{Digest, Sha1};
        use std::sync::atomic::AtomicBool;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct ToggleEventsResponder {
            serve_rename: Arc<AtomicBool>,
        }
        impl Respond for ToggleEventsResponder {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                if self.serve_rename.load(Ordering::SeqCst) {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "chunk_size": 1,
                        "next_stream_position": "101",
                        "entries": [{
                            "event_id": "ev-rename-projects",
                            "event_type": "ITEM_RENAME",
                            "source": {
                                "id": "100",
                                "type": "folder",
                                "name": "ProjectsRenamed",
                                "parent": { "type": "folder", "id": "0", "name": "All Files" },
                                "path_collection": {
                                    "total_count": 1,
                                    "entries": [
                                        { "type": "folder", "id": "0", "name": "All Files" }
                                    ]
                                },
                                "item_status": "active"
                            }
                        }]
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "chunk_size": 0,
                        "next_stream_position": "100",
                        "entries": []
                    }))
                }
            }
        }

        let readme_bytes = b"keep this native file intact across deferred rename\n".to_vec();
        let readme_sha1 = format!("{:x}", Sha1::digest(&readme_bytes));
        let serve_rename = Arc::new(AtomicBool::new(false));
        let server = MockServer::start().await;

        Mock::given(method("OPTIONS"))
            .and(path("/2.0/events"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .respond_with(ToggleEventsResponder {
                serve_rename: Arc::clone(&serve_rename),
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/0/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "folder",
                    "id": "100",
                    "name": "ProjectsRenamed",
                    "etag": "2",
                    "parent": { "type": "folder", "id": "0", "name": "All Files" }
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/100"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "folder",
                "id": "100",
                "name": "ProjectsRenamed",
                "etag": "2",
                "item_status": "active",
                "parent": { "type": "folder", "id": "0", "name": "All Files" },
                "path_collection": {
                    "total_count": 1,
                    "entries": [
                        { "type": "folder", "id": "0", "name": "All Files" }
                    ]
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/100/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 3,
                "entries": [
                    {
                        "type": "file",
                        "id": "101",
                        "name": "readme.txt",
                        "size": readme_bytes.len(),
                        "sha1": readme_sha1,
                        "etag": "1",
                        "modified_at": "2026-10-01T12:00:00Z",
                        "content_modified_at": "2026-10-01T12:00:00Z",
                        "parent": { "type": "folder", "id": "100", "name": "ProjectsRenamed" }
                    },
                    {
                        "type": "folder",
                        "id": "201",
                        "name": "ChildA",
                        "parent": { "type": "folder", "id": "100", "name": "ProjectsRenamed" }
                    },
                    {
                        "type": "folder",
                        "id": "202",
                        "name": "ChildB",
                        "parent": { "type": "folder", "id": "100", "name": "ProjectsRenamed" }
                    }
                ]
            })))
            .mount(&server)
            .await;
        for (fid, fname) in [("201", "ChildA"), ("202", "ChildB")] {
            Mock::given(method("GET"))
                .and(path(format!("/2.0/folders/{fid}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "type": "folder",
                    "id": fid,
                    "name": fname,
                    "item_status": "active",
                    "parent": { "type": "folder", "id": "100", "name": "ProjectsRenamed" },
                    "path_collection": {
                        "total_count": 2,
                        "entries": [
                            { "type": "folder", "id": "0", "name": "All Files" },
                            { "type": "folder", "id": "100", "name": "ProjectsRenamed" }
                        ]
                    }
                })))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/2.0/folders/{fid}/items")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "total_count": 0,
                    "entries": []
                })))
                .mount(&server)
                .await;
        }

        let dir = tempfile::tempdir().unwrap();
        let paths = openboxsync_core::paths::AppPaths::from_root(dir.path().join("state"));
        paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_mount_points(["/"]);
        let box_dir = dir.path().join("Box");
        let projects_dir = box_dir.join("Projects");
        let projects_renamed_dir = box_dir.join("ProjectsRenamed");
        let child_a_dir = projects_dir.join("ChildA");
        let child_b_dir = projects_dir.join("ChildB");

        let (parent_root, root_a, root_b) = {
            let store = StateStore::open_in_app_paths(&paths).unwrap();
            store.set_initialized(true).unwrap();
            store
                .set_machine_id("deferred-rename-sibling-test")
                .unwrap();
            let parent_root = initialize_sync_root(
                &store,
                &mounts,
                "0",
                "Box",
                SyncMode::ActiveTwoWay,
                &box_dir,
                None,
            )
            .unwrap();
            std::fs::create_dir_all(&projects_dir).unwrap();
            let readme_path = projects_dir.join("readme.txt");
            std::fs::write(&readme_path, &readme_bytes).unwrap();
            let meta = std::fs::metadata(&readme_path).unwrap();
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64);
            let now_s = openboxsync_core::db::format_utc(Utc::now());
            store
                .upsert_tracked_item(&TrackedItem {
                    box_id: "100".to_string(),
                    sync_root_id: parent_root.id,
                    parent_box_id: Some("0".to_string()),
                    item_type: ItemType::Folder,
                    rel_path: "Projects".to_string(),
                    name: "Projects".to_string(),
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
                })
                .unwrap();
            store
                .upsert_tracked_item(&TrackedItem {
                    box_id: "101".to_string(),
                    sync_root_id: parent_root.id,
                    parent_box_id: Some("100".to_string()),
                    item_type: ItemType::File,
                    rel_path: "Projects/readme.txt".to_string(),
                    name: "readme.txt".to_string(),
                    size: readme_bytes.len() as i64,
                    sha1: Some(readme_sha1.clone()),
                    etag: Some("1".to_string()),
                    remote_modified_at: Some("2026-10-01T12:00:00Z".to_string()),
                    local_mtime_ns: mtime_ns,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now_s.clone()),
                    updated_at: now_s,
                    remote_name: None,
                })
                .unwrap();

            let root_a = initialize_sync_root(
                &store,
                &mounts,
                "201",
                "ChildA",
                SyncMode::OnlineOnly,
                &child_a_dir,
                None,
            )
            .unwrap();
            let root_b = initialize_sync_root(
                &store,
                &mounts,
                "202",
                "ChildB",
                SyncMode::OnlineOnly,
                &child_b_dir,
                None,
            )
            .unwrap();
            for (bid, rel) in [("201", "Projects/ChildA"), ("202", "Projects/ChildB")] {
                store
                    .add_exclusion_rule(parent_root.id, ExclusionRuleType::BoxItemId, bid)
                    .unwrap();
                store
                    .add_exclusion_rule(parent_root.id, ExclusionRuleType::RelPath, rel)
                    .unwrap();
            }
            store.set_event_stream_position("100").unwrap();
            (parent_root, root_a, root_b)
        };

        let mut env = StartupEnvironment::from_host(paths.clone()).unwrap();
        env.real_user_home =
            openboxsync_core::paths::RealUserHome::from_path(paths.root().join("real-home"));
        env.mount_table = mounts;
        env.machine_id = "deferred-rename-sibling-test".to_string();
        let mut cfg = DaemonConfig::new(paths.clone(), env);
        cfg.enable_tray = false;
        cfg.enable_notifications = false;
        cfg.enable_background_update_checks = false;
        cfg.use_live_mount_table = false;
        cfg.low_freq_check_interval = Duration::from_secs(3600);
        cfg.event_poll_fallback_interval = Duration::from_secs(3600);
        cfg.api_base_url = server.uri();
        cfg.upload_base_url = server.uri();
        cfg.auth_override = Some(Arc::new(DummyEventAuth));

        let handle = start_daemon(cfg).await.unwrap();
        let ctrl = Arc::clone(&handle.controller);
        // Pause background loops so ONLY our explicit `consume_remote_events_with_fuse_safety`
        // calls consume the mocked event stream deterministically.
        ctrl.pause_sync().await;
        let engine = ctrl.current_engine().await.expect("engine initialized");
        let hyd = ctrl
            .current_hydration()
            .await
            .expect("hydration initialized for OnlineOnly roots");

        // Hold an active open writer on ChildA while sibling ChildB stays completely idle.
        let writer = hyd
            .open_writable_new(root_a.id, "201", "draft.txt", true)
            .await
            .expect("open writer on ChildA");
        assert!(hyd.has_open_writers_for_root(root_a.id));
        assert!(!hyd.has_open_writers_for_root(root_b.id));

        let targets = vec![parent_root.clone(), root_a.clone(), root_b.clone()];
        serve_rename.store(true, Ordering::SeqCst);

        // Pass 1 (deferred): disk_root rename is deferred because ChildA has an open writer.
        // Idle sibling ChildB must NOT prematurely ancestor-heal or pre-create `ProjectsRenamed`.
        let (_deferred_out, deferred_healed) = ctrl
            .consume_remote_events_with_fuse_safety(&engine, &targets, None, None)
            .await
            .expect("deferred remote events pass succeeds");
        assert_eq!(
            deferred_healed, 0,
            "idle sibling ChildB must not ancestor-heal while enclosing disk_root is deferred"
        );
        assert!(
            !projects_renamed_dir.exists(),
            "deferred ancestor rename must NOT pre-create ProjectsRenamed on disk"
        );
        assert!(
            projects_dir.join("readme.txt").exists(),
            "original Projects/readme.txt must remain intact while deferred"
        );
        {
            let store = StateStore::open_in_app_paths(&paths).unwrap();
            let b_now = store.get_sync_root(root_b.id).unwrap().unwrap();
            assert_eq!(
                normalize_lexical_path(effective_sync_root_path(&b_now)),
                normalize_lexical_path(&child_b_dir),
                "idle sibling ChildB must remain at Projects/ChildB while deferred"
            );
            assert_eq!(
                store.event_stream_position().unwrap().as_deref(),
                Some("100"),
                "stream cursor must NOT advance while disk_root is deferred"
            );
        }

        // Release ChildA's open writer and retry the exact same remote rename event.
        let _ = writer.sync_and_close().unwrap();
        assert!(!hyd.has_open_writers_for_root(root_a.id));

        let (retry_out, retry_healed) = ctrl
            .consume_remote_events_with_fuse_safety(&engine, &targets, None, None)
            .await
            .expect("retry remote events pass succeeds without ENOTEMPTY");
        assert!(
            retry_out.failed_roots.is_empty(),
            "retried parent rename must succeed with zero root errors (no ENOTEMPTY), got {:?}",
            retry_out.failed_roots
        );
        assert_eq!(
            retry_healed, 2,
            "both ChildA and ChildB must heal once deferred parent rename applies"
        );
        assert!(
            !projects_dir.exists(),
            "old Projects directory must be renamed away cleanly"
        );
        assert_eq!(
            std::fs::read(projects_renamed_dir.join("readme.txt")).unwrap(),
            readme_bytes,
            "native ProjectsRenamed/readme.txt must remain intact after rename"
        );

        let store = StateStore::open_in_app_paths(&paths).unwrap();
        let a_after = store.get_sync_root(root_a.id).unwrap().unwrap();
        let b_after = store.get_sync_root(root_b.id).unwrap().unwrap();
        assert_eq!(
            normalize_lexical_path(effective_sync_root_path(&a_after)),
            normalize_lexical_path(&projects_renamed_dir.join("ChildA"))
        );
        assert_eq!(
            normalize_lexical_path(effective_sync_root_path(&b_after)),
            normalize_lexical_path(&projects_renamed_dir.join("ChildB"))
        );
        let rules = store.list_exclusion_rules(parent_root.id).unwrap();
        assert!(rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::RelPath
                && r.pattern == "ProjectsRenamed/ChildA"));
        assert!(rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::RelPath
                && r.pattern == "ProjectsRenamed/ChildB"));
        assert!(!rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "Projects/ChildA"));
        assert!(!rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "Projects/ChildB"));
        assert_eq!(
            store.event_stream_position().unwrap().as_deref(),
            Some("101"),
            "stream cursor must advance once deferred rename completes"
        );

        let _ = ctrl.mount_manager.unmount_root(root_a.id).await;
        let _ = ctrl.mount_manager.unmount_root(root_b.id).await;
        handle.shutdown();
        handle.wait().await;
    }
}
