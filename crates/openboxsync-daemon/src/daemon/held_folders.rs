//! Folders that wait while the others go on: paused by the mass-deletion guard, or on a drive that
//! is not connected. Everything that chooses folders to work on asks here.

use super::*;
use openboxsync_core::startup::{
    detect_unmounted_roots, is_folder_gone, recovery_issue_root_ids, RootValidationResult,
};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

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
            let found = {
                let _one_at_a_time = self.folder_check.lock().await;
                self.look_at_folders(&mounts).await
            };
            if let Some(found) = found {
                let before_waiting = self.waiting_folder_ids();
                let now_waiting = recovery_issue_root_ids(&found.waiting_folders);
                if !found.issues.is_empty()
                    || now_waiting.iter().any(|id| !before_waiting.contains(id))
                {
                    self.check_folders(mounts, true, shutdown_rx).await;
                } else {
                    self.go_on_without_waiting_folders(found.waiting_folders, &mounts)
                        .await;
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

    /// A folder that waited may be somewhere else now, or have been put back.
    pub(super) async fn recheck_waiting_folders(&self) {
        if self.waiting_folder_ids().is_empty() {
            return;
        }
        let _one_at_a_time = self.folder_check.lock().await;
        let mounts = self.current_mount_table();
        if let Some(found) = self.look_at_folders(&mounts).await {
            if found.issues.is_empty() {
                self.go_on_without_waiting_folders(found.waiting_folders, &mounts)
                    .await;
            }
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
