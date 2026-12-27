use super::ipc_err;
use crate::daemon::*;

pub(in crate::daemon) const ADOPTION_PREVIEW_CACHE_TTL: Duration = Duration::from_secs(1800);
const MAX_IPC_ADOPTION_PREVIEW_ITEMS: usize = 8_000;
const MAX_IPC_ADOPTION_DIFF_ITEMS: usize = 8_000;
const MAX_IPC_ADOPTION_PAYLOAD_BYTES: usize = MAX_IPC_MESSAGE_BYTES - 1024 * 1024;

pub(super) struct AdoptionExecuteParams {
    pub(super) local_dir: String,
    pub(super) box_folder_id: String,
    pub(super) root_name: Option<String>,
    pub(super) sync_mode: SyncMode,
    pub(super) local_override_path: Option<String>,
    pub(super) options: AdoptionScanOptions,
    pub(super) plan: AdoptionPlan,
    pub(super) reuse_cached_preview: bool,
}

#[derive(Default)]
struct AdoptionExecutionHooks {
    job_id: Option<String>,
    cancel: Option<CancelSignal>,
    mutations_started: Option<Arc<AtomicBool>>,
    progress_slot: Option<Arc<StdMutex<AdoptionJobProgress>>>,
}

fn compact_preview_within_ipc_limit(preview: &AdoptionPreview) -> AdoptionPreview {
    let mut cap = MAX_IPC_ADOPTION_DIFF_ITEMS;
    loop {
        let candidate = preview.compact_for_ipc_bounded(MAX_IPC_ADOPTION_PREVIEW_ITEMS, cap);
        let serialized_len = serde_json::to_vec(&candidate).map(|v| v.len()).unwrap_or(0);
        if serialized_len <= MAX_IPC_ADOPTION_PAYLOAD_BYTES || cap <= 128 {
            return candidate;
        }
        cap /= 2;
    }
}

impl DaemonController {
    pub(super) async fn ipc_scan_adoption(
        &self,
        local_dir: &str,
        box_folder_id: &str,
        options: AdoptionScanOptions,
    ) -> IpcResponse {
        match self.scan_adoption(local_dir, box_folder_id, options).await {
            Ok(preview) => IpcResponse::Ok(IpcPayload::AdoptionPreview(Box::new(preview))),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_start_adoption_scan(
        self: &Arc<Self>,
        local_dir: &str,
        box_folder_id: &str,
        options: AdoptionScanOptions,
    ) -> IpcResponse {
        match self
            .start_adoption_scan(local_dir, box_folder_id, options)
            .await
        {
            Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_execute_adoption(&self, params: AdoptionExecuteParams) -> IpcResponse {
        match self.execute_adoption(params).await {
            Ok(report) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::AdoptionCompleted {
                    report: Box::new(report),
                    status,
                })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_start_adoption_execute(
        self: &Arc<Self>,
        params: AdoptionExecuteParams,
    ) -> IpcResponse {
        match self.start_adoption_execute(params).await {
            Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_get_adoption_job(&self, job_id: Option<&str>) -> IpcResponse {
        match self.get_adoption_job(job_id).await {
            Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_cancel_adoption_job(&self, job_id: &str) -> IpcResponse {
        match self.cancel_adoption_job(job_id).await {
            Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
            Err(err) => ipc_err(err),
        }
    }

    #[allow(clippy::type_complexity)]
    fn validate_adoption_target_and_exclusions(
        &self,
        target_dir: &Path,
        box_folder_id: &str,
        sync_mode: SyncMode,
        mount_table: &MountTable,
    ) -> Result<(Vec<SyncRoot>, Vec<ExclusionRule>), (&'static str, String)> {
        if is_path_inside(target_dir, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' cannot be inside OpenBoxSync state directory '{}'",
                    target_dir.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Ok(Some(custom_cache)) = self.store.custom_hydration_cache_dir() {
            if openboxsync_core::startup::paths_overlap(target_dir, &custom_cache) {
                return Err((
                    "invalid_path",
                    format!(
                        "Target directory '{}' cannot overlap hydration cache directory '{}'",
                        target_dir.display(),
                        custom_cache.display()
                    ),
                ));
            }
        }
        if mount_table.is_under_virtual_fuse_mount_lexical(target_dir) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' is inside an active FUSE virtual mount and cannot be adopted",
                    target_dir.display()
                ),
            ));
        }
        // Mount points are real paths already. Looking them up again would touch every mount of
        // every program, and wait for a network drive that does not answer.
        let real_target_dir = openboxsync_core::startup::resolve_existing_prefix(target_dir);
        if let Some(mp) = mount_table
            .virtual_fuse_mount_points()
            .into_iter()
            .find(|mp| mp.starts_with(&real_target_dir))
        {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' encloses active FUSE virtual mount '{}'; unmount or move it before adopting",
                    target_dir.display(),
                    mp.display()
                ),
            ));
        }

        let existing_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        if let Some(existing) = existing_roots
            .iter()
            .find(|r| r.box_folder_id == box_folder_id)
        {
            if existing.sync_mode == SyncMode::OnlineOnly {
                return Err((
                    "already_online_only",
                    format!(
                        "Box folder '{}' ({box_folder_id}) is already registered as an Online-Only mount at '{}'; switch its mode or restore it locally instead of adopting",
                        existing.name,
                        effective_sync_root_path(existing).display()
                    ),
                ));
            }
            if existing.enabled
                && self
                    .store
                    .count_tracked_items_for_root(existing.id)
                    .unwrap_or(0)
                    > 0
            {
                return Err((
                    "already_synced",
                    format!(
                        "Box folder '{}' ({box_folder_id}) is already actively synced at '{}'",
                        existing.name,
                        effective_sync_root_path(existing).display()
                    ),
                ));
            }
        }

        if let Some(other) = existing_roots.iter().find(|other| {
            other.box_folder_id != box_folder_id
                && sync_root_paths_conflict(
                    sync_mode,
                    target_dir,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' overlaps existing sync root '{}' ({})",
                    target_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        let mut exclusions: Vec<ExclusionRule> = Vec::new();
        if let Some(existing) = existing_roots
            .iter()
            .find(|r| r.box_folder_id == box_folder_id)
        {
            if let Ok(rules) = self.store.list_exclusion_rules(existing.id) {
                exclusions.extend(rules);
            }
        }
        if box_folder_id == "0" {
            for other in &existing_roots {
                if other.box_folder_id != "0" {
                    exclusions.push(ExclusionRule {
                        id: 0,
                        sync_root_id: 0,
                        rule_type: ExclusionRuleType::BoxItemId,
                        pattern: other.box_folder_id.clone(),
                        created_at: String::new(),
                    });
                }
            }
        }

        Ok((existing_roots, exclusions))
    }

    fn next_adoption_job_id(&self) -> String {
        let seq = self.adoption_job_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("adopt-{}-{seq}", std::process::id())
    }

    async fn start_adoption_scan(
        self: &Arc<Self>,
        local_dir: &str,
        box_folder_id: &str,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before scanning a folder for adoption".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let target_dir = PathBuf::from(trimmed_dir);
        let (_existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            &target_dir,
            trimmed_fid,
            SyncMode::ActiveTwoWay,
            &mount_table,
        )?;

        let job_id = self.next_adoption_job_id();
        let cancel = CancelSignal::new();
        let progress = Arc::new(StdMutex::new(AdoptionJobProgress {
            phase: AdoptionJobPhase::ScanningLocal,
            message: "Starting pre-flight adoption scan...".to_string(),
            ..AdoptionJobProgress::default()
        }));

        let initial_state = {
            let mut guard = self.adoption_job.lock().await;
            if let Some(ref existing) = *guard {
                if matches!(existing.outcome, AdoptionJobOutcome::Running) {
                    if existing.kind == AdoptionJobKind::Execute {
                        return Err((
                            "adoption_busy",
                            "An adoption execution is currently in progress; wait for it to finish before scanning again."
                                .to_string(),
                        ));
                    }
                    existing.cancel.cancel();
                }
            }
            let job = ActiveAdoptionJob {
                job_id: job_id.clone(),
                kind: AdoptionJobKind::Scan,
                started_at: Instant::now(),
                cancel: cancel.clone(),
                mutations_started: Arc::new(AtomicBool::new(false)),
                progress: Arc::clone(&progress),
                outcome: AdoptionJobOutcome::Running,
                finished_at: None,
            };
            let state = job.to_state();
            *guard = Some(job);
            state
        };

        tracing::info!(
            job_id = %job_id,
            local_dir = %target_dir.display(),
            box_folder_id = trimmed_fid,
            exclude_absent_top_folders = options.exclude_absent_top_folders,
            "starting background adoption dry-run scan"
        );

        let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
        let ctrl = Arc::clone(self);
        let job_id_bg = job_id.clone();
        let fid_bg = trimmed_fid.to_string();
        let progress_bg = Arc::clone(&progress);
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let progress_cb = Arc::clone(&progress_bg);
            let res = AdoptionScanner::scan_with_progress_and_global(
                &engine.client,
                &target_dir,
                &fid_bg,
                &global_ignore,
                &scan_exclusions,
                &mount_table,
                options,
                Some(cancel_bg.clone()),
                move |prog| {
                    let mut p = progress_cb.lock().unwrap_or_else(|e| e.into_inner());
                    *p = prog;
                },
            )
            .await;

            match res {
                Ok(preview) => {
                    if cancel_bg.is_cancelled() {
                        tracing::info!(
                            job_id = %job_id_bg,
                            elapsed_secs = started.elapsed().as_secs(),
                            "adoption dry-run scan cancelled"
                        );
                        let mut guard = ctrl.adoption_job.lock().await;
                        if let Some(ref mut job) = *guard {
                            if job.job_id == job_id_bg {
                                job.outcome = AdoptionJobOutcome::Cancelled;
                                job.finished_at = Some(Instant::now());
                            }
                        }
                        return;
                    }
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        exact_matches = preview.summary.exact_matches,
                        case_renames = preview.summary.case_rename_matches,
                        moved = preview.summary.moved_matches,
                        modified = preview.summary.modified_items,
                        local_only = preview.summary.local_only_items,
                        cloud_only = preview.summary.cloud_only_items,
                        files_hashed = preview.summary.local_files_hashed,
                        "adoption dry-run scan completed"
                    );
                    let compacted = compact_preview_within_ipc_limit(&preview);
                    let mut guard = ctrl.adoption_job.lock().await;
                    let is_current = guard.as_ref().is_some_and(|job| {
                        job.job_id == job_id_bg
                            && matches!(job.outcome, AdoptionJobOutcome::Running)
                    });
                    if is_current {
                        {
                            let mut cache = ctrl.last_adoption_preview.lock().await;
                            *cache = Some((Instant::now(), preview));
                        }
                        ctrl.hydration_wake.notify_one();
                        if let Some(ref mut job) = *guard {
                            job.outcome = AdoptionJobOutcome::ScanCompleted(Box::new(compacted));
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(AdoptionError::Cancelled) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        "adoption dry-run scan cancelled"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::Cancelled;
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        error = %err,
                        "adoption dry-run scan failed"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg
                            && matches!(job.outcome, AdoptionJobOutcome::Running)
                        {
                            job.outcome = AdoptionJobOutcome::Failed {
                                code: "adoption_scan_failed".to_string(),
                                message: err.to_string(),
                            };
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
            }
        });

        Ok(initial_state)
    }

    async fn start_adoption_execute(
        self: &Arc<Self>,
        params: AdoptionExecuteParams,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    "Resolve startup recovery issues before adopting a folder".to_string(),
                ));
            }
            if st.paused {
                return Err((
                    "paused",
                    "Sync is currently paused; resume before adopting a folder".to_string(),
                ));
            }
        }
        if params.sync_mode == SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                "In-place folder adoption requires ActiveTwoWay or LowFreqClone mode".to_string(),
            ));
        }
        let trimmed_dir = params.local_dir.trim().to_string();
        let trimmed_fid = params.box_folder_id.trim().to_string();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let effective_path = params
            .local_override_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(&trimmed_dir));

        let _engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before adopting a folder".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let _ = self.validate_adoption_target_and_exclusions(
            &effective_path,
            &trimmed_fid,
            params.sync_mode,
            &mount_table,
        )?;

        let job_id = self.next_adoption_job_id();
        let cancel = CancelSignal::new();
        let mutations_started = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(StdMutex::new(AdoptionJobProgress {
            phase: AdoptionJobPhase::WaitingForSyncLock,
            message: "Preparing folder adoption execution...".to_string(),
            ..AdoptionJobProgress::default()
        }));

        let initial_state = {
            let mut guard = self.adoption_job.lock().await;
            if let Some(ref existing) = *guard {
                if matches!(existing.outcome, AdoptionJobOutcome::Running) {
                    if existing.kind == AdoptionJobKind::Execute {
                        return Err((
                            "adoption_busy",
                            "An adoption execution is already in progress.".to_string(),
                        ));
                    }
                    existing.cancel.cancel();
                }
            }
            let job = ActiveAdoptionJob {
                job_id: job_id.clone(),
                kind: AdoptionJobKind::Execute,
                started_at: Instant::now(),
                cancel: cancel.clone(),
                mutations_started: Arc::clone(&mutations_started),
                progress: Arc::clone(&progress),
                outcome: AdoptionJobOutcome::Running,
                finished_at: None,
            };
            let state = job.to_state();
            *guard = Some(job);
            state
        };

        tracing::info!(
            job_id = %job_id,
            local_dir = %trimmed_dir,
            box_folder_id = %trimmed_fid,
            sync_mode = ?params.sync_mode,
            reuse_cached_preview = params.reuse_cached_preview,
            "starting background folder adoption execution"
        );

        let ctrl = Arc::clone(self);
        let job_id_bg = job_id.clone();
        let bg_params = AdoptionExecuteParams {
            local_dir: trimmed_dir,
            box_folder_id: trimmed_fid,
            ..params
        };
        let hooks = AdoptionExecutionHooks {
            job_id: Some(job_id.clone()),
            cancel: Some(cancel),
            mutations_started: Some(mutations_started),
            progress_slot: Some(progress),
        };

        tokio::spawn(async move {
            let started = Instant::now();
            let res = ctrl.execute_adoption_inner(bg_params, hooks).await;

            match res {
                Ok(report) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        root_id = report.sync_root.id,
                        adopted_matched = report.adopted_matched,
                        uploads = report.uploads,
                        downloads = report.downloads,
                        "folder adoption execution completed"
                    );
                    let status = ctrl.build_status().await;
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg
                            && matches!(job.outcome, AdoptionJobOutcome::Running)
                        {
                            job.outcome = AdoptionJobOutcome::ExecuteCompleted(
                                Box::new(report),
                                Box::new(status),
                            );
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(("cancelled", _)) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        "folder adoption execution cancelled before mutations"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::Cancelled;
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err((code, message)) => {
                    tracing::warn!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        code,
                        error = %message,
                        "folder adoption execution failed"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg
                            && matches!(job.outcome, AdoptionJobOutcome::Running)
                        {
                            job.outcome = AdoptionJobOutcome::Failed {
                                code: code.to_string(),
                                message,
                            };
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
            }
        });

        Ok(initial_state)
    }

    async fn get_adoption_job(
        &self,
        job_id: Option<&str>,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let guard = self.adoption_job.lock().await;
        let Some(ref job) = *guard else {
            return Err((
                "job_not_found",
                "No adoption job is currently tracked by the daemon".to_string(),
            ));
        };
        if let Some(expected) = job_id {
            if job.job_id != expected {
                return Err((
                    "job_not_found",
                    format!("Adoption job `{expected}` is no longer active"),
                ));
            }
        }
        Ok(job.to_state())
    }

    async fn cancel_adoption_job(
        &self,
        job_id: &str,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let mut guard = self.adoption_job.lock().await;
        let Some(ref mut job) = *guard else {
            return Err((
                "job_not_found",
                format!("Adoption job `{job_id}` was not found"),
            ));
        };
        if job.job_id != job_id {
            return Err((
                "job_not_found",
                format!("Adoption job `{job_id}` is no longer active"),
            ));
        }

        match job.outcome {
            AdoptionJobOutcome::Running => {
                if job.kind == AdoptionJobKind::Execute
                    && job.mutations_started.load(Ordering::SeqCst)
                {
                    return Err((
                        "cannot_cancel",
                        "Adoption is already applying changes to disk and Box; wait for safe completion."
                            .to_string(),
                    ));
                }
                job.cancel.cancel();
                job.outcome = AdoptionJobOutcome::Cancelled;
                job.finished_at = Some(Instant::now());
                Ok(job.to_state())
            }
            AdoptionJobOutcome::ScanCompleted(_) => {
                {
                    let mut cache = self.last_adoption_preview.lock().await;
                    *cache = None;
                }
                job.outcome = AdoptionJobOutcome::Cancelled;
                job.finished_at = Some(Instant::now());
                Ok(job.to_state())
            }
            AdoptionJobOutcome::ExecuteCompleted(_, _)
            | AdoptionJobOutcome::Failed { .. }
            | AdoptionJobOutcome::Cancelled => Ok(job.to_state()),
        }
    }

    async fn scan_adoption(
        &self,
        local_dir: &str,
        box_folder_id: &str,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionPreview, (&'static str, String)> {
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before scanning a folder for adoption".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let target_dir = Path::new(trimmed_dir);
        let (_existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            target_dir,
            trimmed_fid,
            SyncMode::ActiveTwoWay,
            &mount_table,
        )?;
        let started = Instant::now();
        tracing::info!(
            local_dir = %target_dir.display(),
            box_folder_id = trimmed_fid,
            exclude_absent_top_folders = options.exclude_absent_top_folders,
            "starting adoption dry-run scan"
        );
        let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
        let preview = AdoptionScanner::scan_with_global(
            &engine.client,
            target_dir,
            trimmed_fid,
            &global_ignore,
            &scan_exclusions,
            &mount_table,
            options,
        )
        .await
        .map_err(|e| ("adoption_scan_failed", e.to_string()))?;

        tracing::info!(
            elapsed_secs = started.elapsed().as_secs(),
            exact_matches = preview.summary.exact_matches,
            modified = preview.summary.modified_items,
            local_only = preview.summary.local_only_items,
            cloud_only = preview.summary.cloud_only_items,
            files_hashed = preview.summary.local_files_hashed,
            "adoption dry-run scan completed"
        );

        let compacted = compact_preview_within_ipc_limit(&preview);
        {
            let mut guard = self.last_adoption_preview.lock().await;
            *guard = Some((Instant::now(), preview));
        }
        Ok(compacted)
    }

    async fn execute_adoption(
        &self,
        params: AdoptionExecuteParams,
    ) -> Result<AdoptionReport, (&'static str, String)> {
        self.execute_adoption_inner(params, AdoptionExecutionHooks::default())
            .await
    }

    async fn execute_adoption_inner(
        &self,
        params: AdoptionExecuteParams,
        hooks: AdoptionExecutionHooks,
    ) -> Result<AdoptionReport, (&'static str, String)> {
        let AdoptionExecuteParams {
            local_dir,
            box_folder_id,
            root_name,
            sync_mode,
            local_override_path,
            options,
            plan,
            reuse_cached_preview,
        } = params;
        let AdoptionExecutionHooks {
            job_id,
            cancel,
            mutations_started,
            progress_slot,
        } = hooks;

        let update_prog = |prog: AdoptionJobProgress| {
            if let Some(ref slot) = progress_slot {
                let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
                *guard = prog;
            }
        };

        update_prog(AdoptionJobProgress {
            phase: AdoptionJobPhase::WaitingForSyncLock,
            message: "Waiting for active sync cycle to finish...".to_string(),
            ..AdoptionJobProgress::default()
        });

        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let _sync_guard = if let Some(ref sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(("cancelled", "Adoption execution cancelled".to_string())),
                guard = self.sync_lock.lock() => guard,
            }
        } else {
            self.sync_lock.lock().await
        };

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(("cancelled", "Adoption execution cancelled".to_string()));
        }

        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    "Resolve startup recovery issues before adopting a folder".to_string(),
                ));
            }
            if st.paused {
                return Err((
                    "paused",
                    "Sync is currently paused; resume before adopting a folder".to_string(),
                ));
            }
        }
        if sync_mode == SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                "In-place folder adoption requires ActiveTwoWay or LowFreqClone mode".to_string(),
            ));
        }
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let effective_path = local_override_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(trimmed_dir));

        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before adopting a folder".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let (existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            &effective_path,
            trimmed_fid,
            sync_mode,
            &mount_table,
        )?;

        let preview = {
            let cached = if reuse_cached_preview {
                let guard = self.last_adoption_preview.lock().await;
                guard
                    .as_ref()
                    .filter(|(ts, p)| {
                        ts.elapsed() <= ADOPTION_PREVIEW_CACHE_TTL
                            && p.box_folder_id == trimmed_fid
                            && normalize_lexical_path(&p.local_dir)
                                == normalize_lexical_path(&effective_path)
                            && p.options == options
                    })
                    .map(|(_, p)| p.clone())
            } else {
                None
            };
            match cached {
                Some(p) => p,
                None => {
                    let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
                    let slot_scan = progress_slot.clone();
                    AdoptionScanner::scan_with_progress_and_global(
                        &engine.client,
                        &effective_path,
                        trimmed_fid,
                        &global_ignore,
                        &scan_exclusions,
                        &mount_table,
                        options,
                        cancel.clone(),
                        move |prog| {
                            if let Some(ref slot) = slot_scan {
                                let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
                                *g = prog;
                            }
                        },
                    )
                    .await
                    .map_err(|e| match e {
                        AdoptionError::Cancelled => {
                            ("cancelled", "Adoption execution cancelled".to_string())
                        }
                        other => ("adoption_scan_failed", other.to_string()),
                    })?
                }
            }
        };

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(("cancelled", "Adoption execution cancelled".to_string()));
        }

        let resolved_name = match root_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => explicit.to_string(),
            None if trimmed_fid == "0" => "Box".to_string(),
            None => {
                let info_res = if let Some(ref sig) = cancel {
                    tokio::select! {
                        biased;
                        _ = sig.cancelled() => {
                            return Err(("cancelled", "Adoption execution cancelled".to_string()));
                        }
                        res = engine.client.get_folder_info(trimmed_fid) => res,
                    }
                } else {
                    engine.client.get_folder_info(trimmed_fid).await
                };
                match info_res {
                    Ok(entry) if !entry.name.trim().is_empty() => entry.name,
                    _ => effective_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Box")
                        .to_string(),
                }
            }
        };

        // Atomically check cancellation and cross the point-of-no-return under `adoption_job`
        // so `cancel_adoption_job` can never return `Cancelled` while mutations proceed.
        if cancel.is_some() || mutations_started.is_some() || job_id.is_some() {
            let guard = self.adoption_job.lock().await;
            if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
                return Err(("cancelled", "Adoption execution cancelled".to_string()));
            }
            if let Some(ref expected_job_id) = job_id {
                let still_running = guard.as_ref().is_some_and(|job| {
                    job.job_id == *expected_job_id
                        && matches!(job.outcome, AdoptionJobOutcome::Running)
                });
                if !still_running {
                    return Err(("cancelled", "Adoption execution cancelled".to_string()));
                }
            }
            if let Some(ref flag) = mutations_started {
                flag.store(true, Ordering::SeqCst);
            }
        }

        let executor = AdoptionExecutor::new(
            engine.client.clone(),
            Arc::clone(&self.store),
            self.paths.clone(),
            self.executor.clone(),
            TransferConfig::default(),
            self.reconcile_policy.clone(),
            mount_table,
        );
        let exec_req = AdoptionExecuteRequest {
            box_folder_id: trimmed_fid.to_string(),
            root_name: resolved_name,
            sync_mode,
            local_path: PathBuf::from(trimmed_dir),
            local_override_path: local_override_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            plan,
        };

        let slot_exec = progress_slot.clone();
        let report = executor
            .execute_with_progress(&preview, &exec_req, move |prog| {
                if let Some(ref slot) = slot_exec {
                    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
                    *g = prog;
                }
            })
            .await
            .map_err(|e| ("adoption_failed", e.to_string()))?;

        {
            let mut guard = self.last_adoption_preview.lock().await;
            *guard = None;
        }

        self.ensure_disjoint_multi_root_exclusions(
            report.sync_root.id,
            trimmed_fid,
            &existing_roots,
        )
        .await;
        self.auto_complete_first_run_if_authenticated().await;

        self.sync_watcher_from_store_async().await;
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(report.sync_root.id, Duration::from_secs(2));
        }
        let _ = self.sync_online_only_mounts().await;
        self.refresh_tray().await;
        Ok(report)
    }
}
