//! Folders that wait while the others go on: paused by the mass-deletion guard, or on a drive that
//! is not connected. Everything that chooses folders to work on asks here.

use super::lifecycle::compute_active_phase;
use super::*;
use openboxsync_core::startup::{
    detect_unmounted_roots, is_folder_gone, recovery_issue_root_ids, RootValidationResult,
};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

/// Why folder validation ran — controls notification vs. IPC-reply formatting while keeping all
/// state, circuit-breaker, watcher, FUSE-mount, and alert transitions in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::daemon) enum ValidationTrigger {
    /// Background mount monitor, periodic folder watch, or post-root-mutation recheck.
    MonitorOrRecheck,
    /// Explicit recovery IPC action (`ApplyRecovery`); returns a human-readable summary string.
    RecoveryAction,
}

/// Normalized input to [`FolderHealthController::apply_validation_result`].
pub(in crate::daemon) struct FolderValidationOutcome {
    pub(in crate::daemon) issues: Vec<RecoveryIssue>,
    pub(in crate::daemon) waiting_folders: Vec<RecoveryIssue>,
    pub(in crate::daemon) healthy_root_count: usize,
    pub(in crate::daemon) auth_health: Option<AuthHealth>,
}

impl From<RootValidationResult> for FolderValidationOutcome {
    fn from(val: RootValidationResult) -> Self {
        Self {
            issues: val.issues,
            waiting_folders: val.waiting_folders,
            healthy_root_count: val.healthy_roots.len(),
            auth_health: None,
        }
    }
}

/// Single state machine for folder/drive health transitions.
///
/// Lock-ordering invariant: callers of [`Self::apply_validation_result`] MUST already hold
/// `sync_lock` before acquiring `folder_check` (`sync_lock` -> `folder_check`).
pub(in crate::daemon) struct FolderHealthController<'a>(&'a DaemonController);

impl<'a> FolderHealthController<'a> {
    pub(in crate::daemon) fn phase_for_issues(issues: &[RecoveryIssue]) -> DaemonPhase {
        if is_waiting_for_drive_only(issues) {
            DaemonPhase::WaitingForDrive
        } else {
            DaemonPhase::PausedNeedsRecovery
        }
    }

    pub(in crate::daemon) async fn apply_boot_waiting_folders(
        &self,
        waiting_folders: Vec<RecoveryIssue>,
        mounts: &MountTable,
    ) {
        if waiting_folders.is_empty() {
            return;
        }
        tracing::warn!(
            waiting = ?waiting_folders,
            "some folders wait; the others are synced"
        );
        self.0.hold_folders(waiting_folders, mounts).await;
    }

    /// Applies a completed folder/drive validation under `sync_lock` -> `folder_check`.
    ///
    /// Returns a human-readable summary string (used by `ApplyRecovery` IPC responses; empty for
    /// background monitor/recheck runs, which emit desktop notifications instead).
    pub(in crate::daemon) async fn apply_validation_result(
        &self,
        outcome: FolderValidationOutcome,
        mounts: &MountTable,
        trigger: ValidationTrigger,
    ) -> String {
        let everything_waited = {
            let st = self.0.state.lock().await;
            !st.recovery_issues.is_empty()
                || matches!(
                    st.phase,
                    DaemonPhase::WaitingForDrive | DaemonPhase::PausedNeedsRecovery
                )
        };

        if outcome.issues.is_empty() {
            if trigger == ValidationTrigger::MonitorOrRecheck && !everything_waited {
                self.go_on_without_waiting_folders(outcome.waiting_folders, mounts)
                    .await;
                return String::new();
            }

            let still_waiting = tell_about_waiting(&outcome.waiting_folders).text;
            let all_connected = outcome.waiting_folders.is_empty();
            self.0.hold_folders(outcome.waiting_folders, mounts).await;

            let sweep_reason = match trigger {
                ValidationTrigger::RecoveryAction => "recovery check",
                ValidationTrigger::MonitorOrRecheck => "drive reconnect",
            };
            let (active_cbs, _) = self
                .0
                .sweep_and_partition_circuit_breakers(sweep_reason)
                .await;
            let active_ids: Vec<i64> = active_cbs
                .iter()
                .map(|(cb, _, _)| cb.sync_root_id)
                .collect();
            let global_cb_pause = crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
                &self.0.store,
                &active_ids,
            );
            let (next_phase, user_paused) = {
                let mut st = self.0.state.lock().await;
                st.recovery_issues.clear();
                if let Some(auth_health) = outcome.auth_health {
                    st.auth_health = auth_health;
                }
                if global_cb_pause {
                    if let Some((cb, _, eff_limit)) = active_cbs.first() {
                        st.paused = true;
                        st.phase = DaemonPhase::Error;
                        st.last_error = Some(format!(
                            "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                            cb.detected_file_deletes, eff_limit
                        ));
                    }
                } else {
                    st.paused = st.user_paused;
                    st.last_error = None;
                    st.phase = compute_active_phase(&st.auth_health, true, st.paused);
                }
                (st.phase, st.user_paused)
            };

            if !global_cb_pause && !user_paused {
                self.0.executor.resume();
            } else if trigger == ValidationTrigger::RecoveryAction {
                self.0.executor.pause();
            }
            self.0.sync_watcher_from_store_async().await;
            let _ = self.0.sync_online_only_mounts().await;
            self.0.reconcile_alert_incidents().await;
            if !global_cb_pause {
                self.0.queue_owed_comparisons().await;
                if !user_paused || trigger == ValidationTrigger::RecoveryAction {
                    self.0.ops.wake();
                }
            }

            match trigger {
                ValidationTrigger::RecoveryAction => {
                    self.0.refresh_tray().await;
                    if global_cb_pause {
                        "Drive checks passed, but syncing remains paused for pending mass-deletion review"
                            .to_string()
                    } else if user_paused {
                        "All recovery checks passed; syncing stays paused until you resume it"
                            .to_string()
                    } else if !all_connected {
                        still_waiting
                    } else if active_cbs.is_empty() {
                        "All recovery checks passed; syncing resumed".to_string()
                    } else {
                        format!(
                            "Drive checks passed; healthy folders resumed while {} folder(s) remain paused for mass-deletion review",
                            active_cbs.len()
                        )
                    }
                }
                ValidationTrigger::MonitorOrRecheck => {
                    let _ = self.0.evaluate_and_apply_pacing().await;
                    self.0.refresh_tray().await;
                    tracing::info!(
                        phase = ?next_phase,
                        healthy_roots = outcome.healthy_root_count,
                        "the synced folders are there again"
                    );
                    self.0
                        .notifier
                        .notify(
                            "OpenBoxSync — Folders Connected",
                            if global_cb_pause {
                                "The synced folders are there again, but syncing remains paused for pending mass-deletion review."
                            } else if !active_cbs.is_empty() {
                                "The synced folders are there again; healthy folders resumed while affected folder(s) remain paused for mass-deletion review."
                            } else if user_paused {
                                "The synced folders are there again. Syncing remains paused at your request."
                            } else if all_connected {
                                "The synced folders are there again. Syncing has resumed automatically."
                            } else {
                                &still_waiting
                            },
                            NotificationUrgency::Normal,
                        )
                        .await;
                    String::new()
                }
            }
        } else {
            let waiting_only = is_waiting_for_drive_only(&outcome.issues);
            let phase = Self::phase_for_issues(&outcome.issues);
            let issue_count = outcome.issues.len();

            match trigger {
                ValidationTrigger::RecoveryAction => {
                    let waiting_mounts = format_waiting_mount_points(&outcome.issues);
                    self.0.executor.pause();
                    self.0.hold_folders(Vec::new(), mounts).await;
                    {
                        let mut st = self.0.state.lock().await;
                        st.recovery_issues = outcome.issues;
                        st.paused = true;
                        st.phase = phase;
                    }
                    self.0.mount_manager.unmount_all_temporary().await;
                    self.0.sync_watcher_from_store_async().await;
                    self.0.reconcile_alert_incidents().await;
                    self.0.refresh_tray().await;
                    if waiting_only {
                        let label = if waiting_mounts.is_empty() {
                            "sync drive".to_string()
                        } else {
                            waiting_mounts.join(", ")
                        };
                        format!(
                            "Still waiting for {label} to be mounted; syncing will resume automatically once connected"
                        )
                    } else {
                        format!(
                            "Recovery action applied; {issue_count} issue(s) still require attention"
                        )
                    }
                }
                ValidationTrigger::MonitorOrRecheck => {
                    if waiting_only && !everything_waited {
                        self.wait_for_drives(outcome.issues, mounts).await;
                        return String::new();
                    }
                    if !everything_waited {
                        self.0.executor.pause();
                        self.0.mount_manager.unmount_all_temporary().await;
                        self.0.hold_folders(Vec::new(), mounts).await;
                    }
                    let (is_news, is_worse) = {
                        let mut st = self.0.state.lock().await;
                        let is_news = st.recovery_issues != outcome.issues;
                        let is_worse = st.phase != phase && !waiting_only;
                        st.recovery_issues = outcome.issues;
                        st.paused = true;
                        st.phase = phase;
                        (is_news, is_worse)
                    };
                    if !everything_waited {
                        self.0.sync_watcher_from_store_async().await;
                    }
                    if is_news || is_worse {
                        self.0.reconcile_alert_incidents().await;
                        self.0.refresh_tray().await;
                    }
                    if !is_worse {
                        return String::new();
                    }
                    tracing::warn!(
                        issue_count,
                        "safety verification of the folders failed; escalated to PausedNeedsRecovery"
                    );
                    self.0
                        .notifier
                        .notify(
                            "OpenBoxSync Paused — Recovery Needed",
                            &format!(
                                "{issue_count} safety check(s) failed, for example because a folder is missing or is not the one that was synced. Syncing is paused to protect Box data, and goes on by itself when they are in order again."
                            ),
                            NotificationUrgency::Critical,
                        )
                        .await;
                    String::new()
                }
            }
        }
    }

    /// Only these folders wait. What is paused for another reason stays paused.
    async fn go_on_without_waiting_folders(
        &self,
        waiting: Vec<RecoveryIssue>,
        mounts: &MountTable,
    ) {
        let before = self.0.waiting_folder_ids();
        if !self.0.hold_folders(waiting, mounts).await {
            return;
        }
        let now = self.0.waiting_folder_ids();
        let mut back = Vec::new();
        for root_id in before.difference(&now) {
            if let Ok(Some(root)) = self.0.store.get_sync_root(*root_id) {
                back.extend(root.enabled.then_some(root.name));
            }
        }
        if !back.is_empty() {
            // Files that were only out of sight with their drive may count as deleted.
            self.0.reconcile_circuit_breaker_state().await;
        }
        self.0.sync_watcher_from_store_async().await;
        let _ = self.0.sync_online_only_mounts().await;
        self.0.queue_owed_comparisons().await;
        self.0.ops.wake();
        self.0.reconcile_alert_incidents().await;
        self.0.refresh_tray().await;
        tracing::info!(
            waiting = now.len(),
            "a synced folder or its drive came or went"
        );
        if before == now || now.difference(&before).next().is_some() {
            self.0.notify_about_waiting_folders().await;
        } else if !back.is_empty() {
            let user_paused = self.0.state.lock().await.user_paused;
            let names = back.join(", ");
            self.0
                .notifier
                .notify(
                    "OpenBoxSync — Folder Connected",
                    &if user_paused {
                        format!("{names}: there again. Syncing stays paused at your request.")
                    } else {
                        format!("{names}: there again, and synced as before.")
                    },
                    NotificationUrgency::Normal,
                )
                .await;
        }
    }

    /// No folder is left that could be synced.
    async fn wait_for_drives(&self, issues: Vec<RecoveryIssue>, mounts: &MountTable) {
        let missing = name_missing_drives(&issues);
        self.0.executor.pause();
        self.0.mount_manager.unmount_all_temporary().await;
        self.0.hold_folders(Vec::new(), mounts).await;
        {
            let mut st = self.0.state.lock().await;
            st.recovery_issues = issues;
            st.paused = true;
            st.phase = DaemonPhase::WaitingForDrive;
        }
        self.0.sync_watcher_from_store_async().await;
        self.0.reconcile_alert_incidents().await;
        self.0.refresh_tray().await;
        tracing::info!(
            drives = %missing,
            "sync drive unmounted; paused cleanly until drive reconnects"
        );
        self.0
            .notifier
            .notify(
                "OpenBoxSync — Drive Disconnected",
                &format!(
                    "Drive {missing} was unmounted. Syncing is paused and will resume automatically when mounted."
                ),
                NotificationUrgency::Low,
            )
            .await;
    }
}

#[derive(Default)]
pub(super) struct WaitingFolders {
    issues: Vec<RecoveryIssue>,
    /// Those of them that had nothing mounted. The others had another drive in their place.
    not_mounted: HashSet<i64>,
}

fn not_mounted(unmounted: &[RecoveryIssue]) -> HashSet<i64> {
    recovery_issue_root_ids(unmounted)
}

/// The missing drives as a list for a message.
pub(super) fn name_missing_drives(issues: &[RecoveryIssue]) -> String {
    let mounts = format_waiting_mount_points(issues);
    if mounts.is_empty() {
        "sync drive".to_string()
    } else {
        mounts.join(", ")
    }
}

pub(super) struct WaitingNotice {
    pub(super) title: &'static str,
    pub(super) text: String,
    /// It does not end by itself.
    pub(super) needs_a_person: bool,
}

/// What to tell the user about folders that wait while the others go on.
pub(super) fn tell_about_waiting(issues: &[RecoveryIssue]) -> WaitingNotice {
    let (mut broken, mut replaced, mut missing) = (Vec::new(), Vec::new(), Vec::new());
    for issue in issues {
        match issue {
            RecoveryIssue::SyncRootMissing { path, .. }
            | RecoveryIssue::RootMarkerMissing { path, .. }
            | RecoveryIssue::RootMarkerCorrupted { path, .. }
            | RecoveryIssue::RootMarkerMismatch { path, .. } => {
                broken.push(path.display().to_string());
            }
            RecoveryIssue::SyncRootUnmounted {
                other_drive: true, ..
            } => replaced.push(issue.clone()),
            _ => missing.push(issue.clone()),
        }
    }
    let mut sentences = Vec::new();
    if !broken.is_empty() {
        sentences.push(format!(
            "{} is missing or is not the folder that was synced. Bring it back, or open OpenBoxSync to choose what to do.",
            broken.join(", ")
        ));
    }
    if !replaced.is_empty() {
        sentences.push(format!(
            "The drive at {} is not the one that was backed up. Connect the old drive, or open OpenBoxSync and relink the folder to go on with the new one.",
            name_missing_drives(&replaced)
        ));
    }
    if !missing.is_empty() {
        sentences.push(format!(
            "Drive {} is not connected. Its folders go on by themselves when it is back.",
            name_missing_drives(&missing)
        ));
    }
    sentences.push(
        "Until then nothing of them is changed on Box, and the others are synced as usual."
            .to_string(),
    );
    WaitingNotice {
        title: if !broken.is_empty() {
            "OpenBoxSync — A Folder Needs Your Attention"
        } else if !replaced.is_empty() {
            "OpenBoxSync — A Different Drive Is Connected"
        } else {
            "OpenBoxSync — Drive Disconnected"
        },
        text: sentences.join(" "),
        needs_a_person: !broken.is_empty() || !replaced.is_empty(),
    }
}

/// How long to wait for the drives when looking at the folders. One that hangs must not hold up the
/// others.
const LOOK_AT_FOLDERS_LIMIT: Duration = Duration::from_secs(30);

/// Set while somebody looks at the folders, also when nobody waits for the answer any longer.
struct Looking(Arc<AtomicBool>);

impl Drop for Looking {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl DaemonController {
    pub(in crate::daemon) fn folder_health(&self) -> FolderHealthController<'_> {
        FolderHealthController(self)
    }

    pub(super) fn waiting_folders(&self) -> Vec<RecoveryIssue> {
        let held = self.waiting_folders.lock();
        held.unwrap_or_else(|e| e.into_inner()).issues.clone()
    }

    pub(super) fn waiting_folder_ids(&self) -> HashSet<i64> {
        recovery_issue_root_ids(&self.waiting_folders())
    }

    pub(super) fn held_folder_ids(&self) -> HashSet<i64> {
        let mut held = self.waiting_folder_ids();
        let paused = load_circuit_breaker_reports(&self.store);
        held.extend(paused.into_iter().map(|report| report.sync_root_id));
        held
    }

    pub(super) fn is_folder_held(&self, root_id: i64) -> bool {
        self.waiting_folder_ids().contains(&root_id)
            || load_circuit_breaker_report_for_root(&self.store, root_id).is_some()
    }

    /// Refuses work that a person asked for on a waiting folder.
    pub(super) fn ensure_folder_not_waiting(
        &self,
        root_id: i64,
    ) -> Result<(), (&'static str, String)> {
        let mut issues = self.waiting_folders();
        issues.retain(|issue| {
            recovery_issue_root_ids(std::slice::from_ref(issue)).contains(&root_id)
        });
        if issues.is_empty() {
            return Ok(());
        }
        if !is_waiting_for_drive_only(&issues) {
            return Err(("recovery_required", tell_about_waiting(&issues).text));
        }
        let drive = name_missing_drives(&issues);
        Err((
            "waiting_for_drive",
            format!("Waiting for {drive} to be mounted"),
        ))
    }

    /// Whether the drives of the folders are connected or missing as they were at the last check.
    pub(super) fn drives_are_as_before(&self, unmounted: &[RecoveryIssue]) -> bool {
        let held = self.waiting_folders.lock();
        held.unwrap_or_else(|e| e.into_inner()).not_mounted == not_mounted(unmounted)
    }

    /// Runs `look` on the disks of the folders. `None` if there is no answer, because a drive hangs.
    async fn look_at_disks<T: Send + 'static>(
        &self,
        look: impl FnOnce(&StateStore) -> T + Send + 'static,
    ) -> Option<T> {
        if self.looking_at_folders.swap(true, Ordering::AcqRel) {
            tracing::warn!("a drive still does not answer; the folders are looked at later");
            return None;
        }
        let looking = Looking(Arc::clone(&self.looking_at_folders));
        let store = Arc::clone(&self.store);
        let answer = tokio::task::spawn_blocking(move || {
            let _looking = looking;
            look(&store)
        });
        match tokio::time::timeout(LOOK_AT_FOLDERS_LIMIT, answer).await {
            Ok(answer) => answer.ok(),
            Err(_) => {
                tracing::warn!("a drive does not answer; the folders are looked at later");
                None
            }
        }
    }

    /// Whether somebody gave up on a drive that still does not answer.
    pub(super) async fn is_a_drive_hanging(&self) -> bool {
        let _nobody_waits_for_the_answer = self.folder_check.lock().await;
        self.looking_at_folders.load(Ordering::Acquire)
    }

    /// Call it with `folder_check` held.
    pub(super) async fn look_at_folders(
        &self,
        mounts: &MountTable,
    ) -> Option<RootValidationResult> {
        let mut env = self.env.clone();
        env.mount_table = mounts.clone();
        env.now = Utc::now();
        env.now_system = std::time::SystemTime::now();
        let look =
            move |store: &StateStore| StartupValidator::validate_roots_and_machine(store, &env);
        match self.look_at_disks(look).await? {
            Ok(found) => Some(found),
            Err(err) => {
                tracing::warn!(error = %err, "could not look at the synced folders");
                None
            }
        }
    }

    /// Notices what no change of the mounts tells: a folder that was deleted, put back or put
    /// somewhere else. Performs at most ONE disk walk per tick (avoiding running both
    /// `a_folder_is_gone` and `recheck_waiting_folders` back-to-back).
    pub(super) async fn look_after_folders(&self, shutdown_rx: &mut watch::Receiver<bool>) {
        let all_wait = {
            let st = self.state.lock().await;
            !st.recovery_issues.is_empty()
        };
        let has_waiting = !self.waiting_folder_ids().is_empty();
        if !all_wait && !has_waiting {
            let has_disk_roots = self.store.list_sync_roots().ok().is_some_and(|roots| {
                roots
                    .iter()
                    .any(|r| r.enabled && r.sync_mode != SyncMode::OnlineOnly)
            });
            if !has_disk_roots {
                return;
            }
        }
        let mounts = self.current_mount_table();
        let as_before = detect_unmounted_roots(&self.store, &mounts)
            .is_ok_and(|unmounted| self.drives_are_as_before(&unmounted));
        if !as_before || all_wait {
            self.check_folders(mounts, false, shutdown_rx).await;
            return;
        }
        if has_waiting {
            // Single combined disk walk validates both waiting folders AND active folders together.
            // Release `folder_check` before calling `check_folders` so lock order stays strictly
            // `sync_lock` -> `folder_check`.
            let found = {
                let _one_at_a_time = self.folder_check.lock().await;
                self.look_at_folders(&mounts).await
            };
            if let Some(found) = found {
                let before_waiting = self.waiting_folders();
                if !found.issues.is_empty() || found.waiting_folders != before_waiting {
                    self.check_folders(mounts, true, shutdown_rx).await;
                }
            }
            return;
        }
        if self.a_folder_is_gone().await {
            self.check_folders(mounts, true, shutdown_rx).await;
        }
    }

    /// Whether a folder is no longer there, or is another one now, that nobody waits for yet.
    async fn a_folder_is_gone(&self) -> bool {
        let waiting = self.waiting_folder_ids();
        let look = move |store: &StateStore| {
            let state_root = store.state_root_dir();
            let roots = store.list_sync_roots().unwrap_or_default();
            roots.iter().any(|root| {
                root.enabled
                    && root.sync_mode != SyncMode::OnlineOnly
                    && !waiting.contains(&root.id)
                    && is_folder_gone(store, root, state_root.as_deref())
            })
        };
        let _one_at_a_time = self.folder_check.lock().await;
        self.look_at_disks(look).await.unwrap_or(false)
    }

    /// Re-validates folders after a root mutation while `sync_lock` is already held by the
    /// operation coordinator (`sync_lock` -> `folder_check`). Routes both waiting-folder updates
    /// and global validation issues through [`FolderHealthController::apply_validation_result`].
    pub(super) async fn recheck_waiting_folders(&self) {
        if self.waiting_folder_ids().is_empty() {
            return;
        }
        let _one_at_a_time = self.folder_check.lock().await;
        let mounts = self.current_mount_table();
        if let Some(found) = self.look_at_folders(&mounts).await {
            self.folder_health()
                .apply_validation_result(found.into(), &mounts, ValidationTrigger::MonitorOrRecheck)
                .await;
        }
    }

    /// Returns whether something changed.
    pub(super) async fn hold_folders(
        &self,
        issues: Vec<RecoveryIssue>,
        mount_table: &MountTable,
    ) -> bool {
        let before = self.waiting_folder_ids();
        let now = recovery_issue_root_ids(&issues);
        for root_id in now.symmetric_difference(&before) {
            // Nobody follows its changes on Box while it waits. A pass that was just ending when the
            // wait began may have noted the folder as compared, so this is said again at the end.
            let marked = match self.store.get_sync_root(*root_id) {
                Ok(Some(root)) if root.sync_mode.brings_box_changes() => {
                    self.store.request_full_comparison(*root_id)
                }
                Ok(_) => Ok(()),
                Err(err) => Err(err),
            };
            if let Err(err) = marked {
                tracing::warn!(root_id, error = %err, "could not note that a folder must be compared when its drive is back");
            }
            self.consecutive_root_failures
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(root_id);
            self.clear_persistent_sync_failure(Some(*root_id)).await;
        }
        let unmounted = detect_unmounted_roots(&self.store, mount_table).unwrap_or_default();
        let held = self.waiting_folders.lock();
        let mut held = held.unwrap_or_else(|e| e.into_inner());
        let changed = held.issues != issues;
        held.not_mounted = if issues.is_empty() {
            HashSet::new()
        } else {
            not_mounted(&unmounted)
        };
        held.issues = issues;
        changed
    }
}
