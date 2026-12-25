use crate::watcher::{coalesce_dirty_and_shallow_prefixes, PendingWatchSummary};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use openboxsync_core::db::{
    NewPendingOperation, PendingOpStatus, PendingOperation, StateStore, SyncMode,
    LONGEST_OPERATION_WAIT_SECS, OP_PRIORITY_HEAVY_BACKGROUND, OP_PRIORITY_INCREMENTAL_SYNC,
    OP_PRIORITY_INTERACTIVE,
};
use openboxsync_core::ipc::{
    ConflictResolutionDto, DaemonOperationSummary, DeselectDirtyPolicyDto, IgnoreRuleMutation,
    IpcResponse, RecoveryAction,
};
use openboxsync_core::reconciler::{CancelSignal, SyncProgressCallback, SyncProgressUpdate};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{oneshot, Notify};

/// Maximum queued operation summaries returned in `DaemonStatus` snapshots.
pub const MAX_STATUS_QUEUED_OPS: usize = 25;
/// Maximum dirty prefixes merged into a single `LocalWatchSync` before promoting to full local diff.
const MAX_MERGED_WATCH_PREFIXES: usize = 64;
/// Tries of a failing background operation that follow each other within a minute. It is never
/// given up, since nothing would report its change again; later tries only wait longer.
pub const QUICK_BACKGROUND_OP_TRIES: i64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreemptReason {
    HigherPriority,
    Paused,
    Shutdown,
}

/// Typed durable payload persisted in SQLite `pending_operations.payload_json` so queued and
/// interrupted operations across local files, Online-Only FUSE mounts, remote Box events, and
/// interactive UI/CLI tree changes coordinate cleanly and survive daemon restarts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DurableOpPayload {
    // Priority 2: Incremental sync (local inotify, remote Box events, FUSE dirty staging uploads)
    LocalWatchSync {
        root_id: i64,
        #[serde(default)]
        dirty_prefixes: Vec<String>,
        #[serde(default)]
        shallow_dirs: Vec<String>,
        #[serde(default)]
        boxignore_dirs: Vec<String>,
        #[serde(default)]
        shallow_root_scan: bool,
        #[serde(default)]
        full_root_scan: bool,
    },
    RemoteEventsSync,
    FlushOnlineDirty,

    // Priority 3: Heavy background work (preemptible by Priority 1 interactive ops)
    LowFreqScan {
        root_id: i64,
    },
    SyncNow {
        root_id: Option<i64>,
    },
    ScanLocalNow {
        root_id: Option<i64>,
    },

    // Priority 1: Interactive user operations (preempt Priority 2/3 within <1s)
    MakeSubtreeOnlineOnly {
        path: String,
    },
    RestoreSubtreeLocal {
        path: String,
    },
    DeselectSubtree {
        root_id: i64,
        rel_path_prefix: String,
        dirty_policy: DeselectDirtyPolicyDto,
    },
    IncludeSubtree {
        root_id: i64,
        rel_path_prefix: String,
        box_item_id: Option<String>,
        hydrate: bool,
    },
    UpsertSyncRoot {
        box_folder_id: String,
        name: String,
        sync_mode: SyncMode,
        local_path: String,
        local_override_path: Option<String>,
    },
    MoveSyncRoot {
        root_id: i64,
        new_path: String,
        as_override: bool,
        move_existing_files: bool,
    },
    DeselectSyncRoot {
        root_id: i64,
        dirty_policy: DeselectDirtyPolicyDto,
        delete_local_files: bool,
    },
    RenameOnlineOnlyRoot {
        root_or_path: String,
        new_name: String,
        new_parent_path: Option<String>,
    },
    SetPathPinned {
        path: String,
        pinned: bool,
    },
    ResolveConflict {
        box_id: String,
        choice: ConflictResolutionDto,
    },
    ApplyRecovery {
        action: RecoveryAction,
    },
    UpdateIgnoreRules {
        mutation: IgnoreRuleMutation,
    },
    /// Deferred background untrack & relaxation scan for large roots (`> 50,000` tracked items)
    /// scheduled after `IpcRequest::UpdateIgnoreRules` persists the rule immediately.
    ApplyIgnoreRuleEffects {
        target_root_id: Option<i64>,
        is_relaxing: bool,
        concrete_prefix: Option<String>,
    },
}

impl DurableOpPayload {
    pub fn op_kind(&self) -> &'static str {
        match self {
            Self::LocalWatchSync { .. } => "local_watch_sync",
            Self::RemoteEventsSync => "remote_events_sync",
            Self::FlushOnlineDirty => "flush_online_dirty",
            Self::LowFreqScan { .. } => "low_freq_scan",
            Self::SyncNow { .. } => "sync_now",
            Self::ScanLocalNow { .. } => "scan_local_now",
            Self::MakeSubtreeOnlineOnly { .. } => "make_subtree_online_only",
            Self::RestoreSubtreeLocal { .. } => "restore_subtree_local",
            Self::DeselectSubtree { .. } => "deselect_subtree",
            Self::IncludeSubtree { .. } => "include_subtree",
            Self::UpsertSyncRoot { .. } => "upsert_sync_root",
            Self::MoveSyncRoot { .. } => "move_sync_root",
            Self::DeselectSyncRoot { .. } => "deselect_sync_root",
            Self::RenameOnlineOnlyRoot { .. } => "rename_online_only_root",
            Self::SetPathPinned { .. } => "set_path_pinned",
            Self::ResolveConflict { .. } => "resolve_conflict",
            Self::ApplyRecovery { .. } => "apply_recovery",
            Self::UpdateIgnoreRules { .. } => "update_ignore_rules",
            Self::ApplyIgnoreRuleEffects { .. } => "apply_ignore_rule_effects",
        }
    }

    pub fn priority(&self) -> i32 {
        match self {
            Self::MakeSubtreeOnlineOnly { .. }
            | Self::RestoreSubtreeLocal { .. }
            | Self::DeselectSubtree { .. }
            | Self::IncludeSubtree { .. }
            | Self::UpsertSyncRoot { .. }
            | Self::MoveSyncRoot { .. }
            | Self::DeselectSyncRoot { .. }
            | Self::RenameOnlineOnlyRoot { .. }
            | Self::SetPathPinned { .. }
            | Self::ResolveConflict { .. }
            | Self::ApplyRecovery { .. }
            | Self::UpdateIgnoreRules { .. } => OP_PRIORITY_INTERACTIVE,
            Self::LocalWatchSync { .. }
            | Self::RemoteEventsSync
            | Self::FlushOnlineDirty
            | Self::ApplyIgnoreRuleEffects { .. } => OP_PRIORITY_INCREMENTAL_SYNC,
            Self::LowFreqScan { .. } | Self::SyncNow { .. } | Self::ScanLocalNow { .. } => {
                OP_PRIORITY_HEAVY_BACKGROUND
            }
        }
    }

    pub fn sync_root_id(&self) -> Option<i64> {
        match self {
            Self::LocalWatchSync { root_id, .. }
            | Self::LowFreqScan { root_id }
            | Self::DeselectSubtree { root_id, .. }
            | Self::IncludeSubtree { root_id, .. }
            | Self::MoveSyncRoot { root_id, .. }
            | Self::DeselectSyncRoot { root_id, .. } => Some(*root_id),
            Self::SyncNow { root_id } | Self::ScanLocalNow { root_id } => *root_id,
            Self::UpdateIgnoreRules {
                mutation:
                    IgnoreRuleMutation::AddRootRule { root_id, .. }
                    | IgnoreRuleMutation::RemoveRootRule { root_id, .. }
                    | IgnoreRuleMutation::SaveRootBoxignore { root_id, .. },
            } => Some(*root_id),
            Self::ApplyIgnoreRuleEffects { target_root_id, .. } => *target_root_id,
            _ => None,
        }
    }

    pub fn default_label(&self) -> String {
        match self {
            Self::LocalWatchSync {
                dirty_prefixes,
                full_root_scan,
                ..
            } => {
                if *full_root_scan || dirty_prefixes.is_empty() {
                    "Sync local changes".to_string()
                } else if dirty_prefixes.len() == 1 {
                    format!("Sync local changes in '{}'", dirty_prefixes[0])
                } else {
                    format!("Sync local changes ({} folders)", dirty_prefixes.len())
                }
            }
            Self::RemoteEventsSync => "Sync remote Box updates".to_string(),
            Self::FlushOnlineDirty => "Upload Online-Only edits".to_string(),
            Self::LowFreqScan { .. } => "Scheduled local scan".to_string(),
            Self::SyncNow { .. } => "Sync now".to_string(),
            Self::ScanLocalNow { .. } => "Scan local folder".to_string(),
            Self::MakeSubtreeOnlineOnly { path } => {
                format!("Make '{}' Online-Only", leaf_name(path))
            }
            Self::RestoreSubtreeLocal { path } => {
                format!("Restore '{}' to Local Sync", leaf_name(path))
            }
            Self::DeselectSubtree {
                rel_path_prefix, ..
            } => format!("Skip '{}'", leaf_name(rel_path_prefix)),
            Self::IncludeSubtree {
                rel_path_prefix, ..
            } => format!("Sync '{}' locally", leaf_name(rel_path_prefix)),
            Self::UpsertSyncRoot { name, .. } => format!("Update folder '{name}'"),
            Self::MoveSyncRoot { .. } => "Change folder location".to_string(),
            Self::DeselectSyncRoot { .. } => "Stop syncing folder".to_string(),
            Self::RenameOnlineOnlyRoot { new_name, .. } => {
                format!("Rename Online-Only folder to '{new_name}'")
            }
            Self::SetPathPinned { path, pinned } => {
                if *pinned {
                    format!("Keep '{}' offline", leaf_name(path))
                } else {
                    format!("Make '{}' Online-Only", leaf_name(path))
                }
            }
            Self::ResolveConflict { .. } => "Resolve file conflict".to_string(),
            Self::ApplyRecovery { action } => match action {
                RecoveryAction::ApproveCircuitBreakerDeletes { .. } => {
                    "Delete confirmed missing files on Box".to_string()
                }
                RecoveryAction::RestoreCircuitBreakerFiles { .. } => {
                    "Restore missing files from Box".to_string()
                }
                RecoveryAction::SkipCircuitBreakerPaths { .. } => {
                    "Keep missing folders on Box (skip locally)".to_string()
                }
                _ => "Apply recovery action".to_string(),
            },
            Self::UpdateIgnoreRules { .. } => "Update ignore rules".to_string(),
            Self::ApplyIgnoreRuleEffects { .. } => {
                "Apply ignore rules to tracked items".to_string()
            }
        }
    }

    pub fn is_background_retrying_op(&self) -> bool {
        matches!(
            self,
            Self::LocalWatchSync { .. }
                | Self::RemoteEventsSync
                | Self::FlushOnlineDirty
                | Self::LowFreqScan { .. }
                | Self::SyncNow { .. }
        )
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }
}

fn leaf_name(path: &str) -> &str {
    Path::new(path.trim_end_matches('/'))
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(path)
}

#[derive(Debug, Clone)]
struct ActiveOperationState {
    id: i64,
    op_kind: String,
    priority: i32,
    label: String,
    payload: Option<DurableOpPayload>,
    detail: Option<String>,
    completed: Option<usize>,
    total: Option<usize>,
    attempts: i64,
    cancel: CancelSignal,
    preempt_reason: Option<PreemptReason>,
}

/// Coordinates all mutating daemon operations across local disk changes, remote Box events,
/// Online-Only FUSE dirty uploads, scheduled scans, and interactive GUI/CLI mutations.
///
/// Backed by SQLite `pending_operations` so queued and interrupted operations survive restarts,
/// while Priority 1 interactive commands cooperatively preempt Priority 2/3 background work in
/// under a second instead of failing with `[sync_busy]`.
pub struct OperationCoordinator {
    store: Arc<StateStore>,
    wake_notify: Notify,
    active: StdMutex<Option<ActiveOperationState>>,
    waiters: StdMutex<HashMap<String, oneshot::Sender<IpcResponse>>>,
    seq: AtomicU64,
}

impl OperationCoordinator {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self {
            store,
            wake_notify: Notify::new(),
            active: StdMutex::new(None),
            waiters: StdMutex::new(HashMap::new()),
            seq: AtomicU64::new(1),
        }
    }

    /// Wakes the coordinator loop immediately (e.g. after `Resume`, drive mount, or new enqueue).
    pub fn wake(&self) {
        self.wake_notify.notify_one();
    }

    /// Waits for a wakeup notification from `wake()`.
    pub async fn wait_for_wake(&self) {
        self.wake_notify.notified().await;
    }

    /// Recovers interrupted SQLite operations and Online-Only dirty uploads after a daemon
    /// restart or crash, automatically enqueueing follow-up work for any unfinished uploads/syncs.
    pub fn recover_on_startup(&self) -> (usize, usize) {
        let reset_ops = self
            .store
            .reset_interrupted_pending_operations_on_startup()
            .unwrap_or(0);
        let reset_dirty = self.store.reset_interrupted_dirty_uploads().unwrap_or(0);

        // If any Online-Only dirty staging files are pending upload (either newly reset from
        // `uploading` or already `pending_upload`), ensure a durable FlushOnlineDirty op exists.
        if let Ok(dirty_rows) = self.store.list_all_dirty_staging_files() {
            if dirty_rows
                .iter()
                .any(|d| d.dirty_state == openboxsync_core::db::DirtyStagingState::PendingUpload)
            {
                let _ = self.enqueue_flush_online_dirty();
            }
        }

        // If any enabled disk root has tracked_items left in pending_upload / pending_download
        // from an interrupted sync, enqueue a scoped LocalWatchSync for those paths.
        if let Ok(pending_roots) = self
            .store
            .list_roots_with_pending_tracked_items(MAX_MERGED_WATCH_PREFIXES)
        {
            for (root_id, rel_paths) in pending_roots {
                let full_scan = rel_paths.len() >= MAX_MERGED_WATCH_PREFIXES;
                let _ = self.enqueue_local_watch_sync(root_id, rel_paths, false, full_scan, None);
            }
        }

        if reset_ops > 0 || reset_dirty > 0 {
            tracing::info!(
                reset_ops,
                reset_dirty,
                "recovered interrupted durable operations on daemon startup"
            );
        }
        (reset_ops, reset_dirty)
    }

    /// Enqueues (or coalesces) a durable local `inotify` watch sync for `root_id`.
    pub fn enqueue_local_watch_sync(
        &self,
        root_id: i64,
        dirty_prefixes: Vec<String>,
        shallow_root_scan: bool,
        full_root_scan: bool,
        root_name: Option<&str>,
    ) -> Result<PendingOperation, String> {
        self.enqueue_local_watch_sync_with_shallow(
            root_id,
            dirty_prefixes,
            Vec::new(),
            shallow_root_scan,
            full_root_scan,
            root_name,
        )
    }

    /// Enqueues (or coalesces) a durable local `inotify` watch sync preserving `shallow_dirs`
    /// for single-directory file events that do not require recursive subtree crawling.
    pub fn enqueue_local_watch_sync_with_shallow(
        &self,
        root_id: i64,
        dirty_prefixes: Vec<String>,
        shallow_dirs: Vec<String>,
        shallow_root_scan: bool,
        full_root_scan: bool,
        root_name: Option<&str>,
    ) -> Result<PendingOperation, String> {
        self.enqueue_local_watch_sync_with_boxignore(
            root_id,
            dirty_prefixes,
            shallow_dirs,
            Vec::new(),
            shallow_root_scan,
            full_root_scan,
            root_name,
        )
    }

    /// Enqueues (or coalesces) a durable targeted `LocalWatchSync` for `root_id` WITHOUT
    /// interrupting an in-flight background transfer (used by periodic background sweepers so
    /// active backup slices yield cleanly at their next checkpoint boundary instead of aborting
    /// mid-transfer HTTP requests).
    pub fn enqueue_local_watch_sync_deferred(
        &self,
        root_id: i64,
        dirty_prefixes: Vec<String>,
        full_root_scan: bool,
        root_name: Option<&str>,
    ) -> Result<PendingOperation, String> {
        let row = enqueue_local_watch_sync_in_store(
            &self.store,
            root_id,
            dirty_prefixes,
            Vec::new(),
            Vec::new(),
            false,
            full_root_scan,
            root_name,
        )?;
        self.wake();
        Ok(row)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_local_watch_sync_with_boxignore(
        &self,
        root_id: i64,
        dirty_prefixes: Vec<String>,
        shallow_dirs: Vec<String>,
        boxignore_dirs: Vec<String>,
        shallow_root_scan: bool,
        full_root_scan: bool,
        root_name: Option<&str>,
    ) -> Result<PendingOperation, String> {
        let row = enqueue_local_watch_sync_in_store(
            &self.store,
            root_id,
            dirty_prefixes,
            shallow_dirs,
            boxignore_dirs,
            shallow_root_scan,
            full_root_scan,
            root_name,
        )?;
        self.preempt_if_lower_priority_active(row.priority, PreemptReason::HigherPriority);
        self.wake();
        Ok(row)
    }

    /// Enqueues (or coalesces) a durable remote Box event stream sync pass.
    ///
    /// Deliberately does NOT preempt currently running Priority 3 background scans (`LowFreqScan`,
    /// `SyncNow`, `ScanLocalNow`): uploading folders/files during a large scan emits remote Box
    /// events for our own uploads within seconds, so preempting Priority 3 work on remote events
    /// would cause an infinite scan-cancel-restart loop. Because `RemoteEventsSync` is queued at
    /// `OP_PRIORITY_INCREMENTAL_SYNC` (Priority 2), it still runs immediately next ahead of any
    /// remaining Priority 3 roots as soon as the active operation finishes, while Priority 1
    /// interactive user actions continue to preempt both Priority 2 and Priority 3 immediately.
    pub fn enqueue_remote_events_sync(&self) -> Result<PendingOperation, String> {
        let payload = DurableOpPayload::RemoteEventsSync;
        let label = payload.default_label();
        let new_op = NewPendingOperation {
            priority: OP_PRIORITY_INCREMENTAL_SYNC,
            op_kind: payload.op_kind().to_string(),
            dedup_key: "remote_events".to_string(),
            sync_root_id: None,
            label: label.clone(),
            payload_json: payload.to_json(),
        };
        let row = self
            .store
            .enqueue_or_coalesce_pending_operation(&new_op, |_, incoming| {
                (incoming.to_string(), label.clone())
            })
            .map_err(|e| e.to_string())?;
        self.wake();
        Ok(row)
    }

    /// Enqueues (or coalesces) a durable flush of pending Online-Only FUSE dirty staging uploads.
    pub fn enqueue_flush_online_dirty(&self) -> Result<PendingOperation, String> {
        let payload = DurableOpPayload::FlushOnlineDirty;
        let label = payload.default_label();
        let new_op = NewPendingOperation {
            priority: OP_PRIORITY_INCREMENTAL_SYNC,
            op_kind: payload.op_kind().to_string(),
            dedup_key: "flush_online_dirty".to_string(),
            sync_root_id: None,
            label: label.clone(),
            payload_json: payload.to_json(),
        };
        let row = self
            .store
            .enqueue_or_coalesce_pending_operation(&new_op, |_, incoming| {
                (incoming.to_string(), label.clone())
            })
            .map_err(|e| e.to_string())?;
        self.preempt_if_lower_priority_active(row.priority, PreemptReason::HigherPriority);
        self.wake();
        Ok(row)
    }

    /// Enqueues (or coalesces) deferred untrack + relaxation processing for large roots after
    /// `UpdateIgnoreRules` has already persisted the rule and invalidated FUSE/watchers.
    pub fn enqueue_apply_ignore_rule_effects(
        &self,
        target_root_id: Option<i64>,
        is_relaxing: bool,
        concrete_prefix: Option<String>,
    ) -> Result<PendingOperation, String> {
        let payload = DurableOpPayload::ApplyIgnoreRuleEffects {
            target_root_id,
            is_relaxing,
            concrete_prefix: concrete_prefix.clone(),
        };
        let label = payload.default_label();
        let dedup_key = match target_root_id {
            Some(rid) => format!("apply_ignore_effects:root={rid}"),
            None => "apply_ignore_effects:all".to_string(),
        };
        let new_op = NewPendingOperation {
            priority: payload.priority(),
            op_kind: payload.op_kind().to_string(),
            dedup_key,
            sync_root_id: target_root_id,
            label: label.clone(),
            payload_json: payload.to_json(),
        };
        let row = self
            .store
            .enqueue_or_coalesce_pending_operation(&new_op, |existing_json, incoming| {
                let merged = if let Ok(DurableOpPayload::ApplyIgnoreRuleEffects {
                    target_root_id: ex_root,
                    is_relaxing: ex_relax,
                    concrete_prefix: ex_pfx,
                }) = DurableOpPayload::from_json(existing_json)
                {
                    let merged_pfx = if ex_pfx == concrete_prefix {
                        ex_pfx
                    } else {
                        None
                    };
                    DurableOpPayload::ApplyIgnoreRuleEffects {
                        target_root_id: if ex_root == target_root_id {
                            ex_root
                        } else {
                            None
                        },
                        is_relaxing: ex_relax || is_relaxing,
                        concrete_prefix: merged_pfx,
                    }
                    .to_json()
                } else {
                    incoming.to_string()
                };
                (merged, label.clone())
            })
            .map_err(|e| e.to_string())?;
        self.wake();
        Ok(row)
    }

    /// Enqueues (or coalesces) a scheduled `LowFreqClone` local scan for `root_id`.
    pub fn enqueue_low_freq_scan(
        &self,
        root_id: i64,
        root_name: &str,
    ) -> Result<PendingOperation, String> {
        self.enqueue_low_freq_scan_with_priority(root_id, root_name, OP_PRIORITY_HEAVY_BACKGROUND)
    }

    /// Enqueues (or coalesces) a scheduled `LowFreqClone` / `BackupUploadOnly` local scan for
    /// `root_id` at an explicit background priority tier (`>= OP_PRIORITY_HEAVY_BACKGROUND`).
    pub fn enqueue_low_freq_scan_with_priority(
        &self,
        root_id: i64,
        root_name: &str,
        priority: i32,
    ) -> Result<PendingOperation, String> {
        let clamped_priority = priority.max(OP_PRIORITY_HEAVY_BACKGROUND);
        let payload = DurableOpPayload::LowFreqScan { root_id };
        let label = format!("Scheduled local scan of '{root_name}'");
        let dedup_key = low_freq_scan_key(root_id);
        let _ = self
            .store
            .update_queued_pending_operation_priority(&dedup_key, clamped_priority);
        let new_op = NewPendingOperation {
            priority: clamped_priority,
            op_kind: payload.op_kind().to_string(),
            dedup_key,
            sync_root_id: Some(root_id),
            label: label.clone(),
            payload_json: payload.to_json(),
        };
        let row = self
            .store
            .enqueue_or_coalesce_pending_operation(&new_op, |_, incoming| {
                (incoming.to_string(), label.clone())
            })
            .map_err(|e| e.to_string())?;
        self.wake();
        Ok(row)
    }

    /// Enqueues (or coalesces) a background full cloud+local sync for `root_id` (e.g. after
    /// relaxing ignore rules when cloud-only previously-ignored items may need downloading).
    pub fn enqueue_background_sync_now(
        &self,
        root_id: i64,
        root_name: &str,
    ) -> Result<PendingOperation, String> {
        let payload = DurableOpPayload::SyncNow {
            root_id: Some(root_id),
        };
        let label = format!("Sync relaxed ignore rules in '{root_name}'");
        let new_op = NewPendingOperation {
            priority: OP_PRIORITY_HEAVY_BACKGROUND,
            op_kind: payload.op_kind().to_string(),
            dedup_key: format!("bg_sync_now:root={root_id}"),
            sync_root_id: Some(root_id),
            label: label.clone(),
            payload_json: payload.to_json(),
        };
        let row = self
            .store
            .enqueue_or_coalesce_pending_operation(&new_op, |_, incoming| {
                (incoming.to_string(), label.clone())
            })
            .map_err(|e| e.to_string())?;
        self.wake();
        Ok(row)
    }

    /// Persists an interactive (or explicit user-triggered) operation in SQLite, preempts any
    /// lower-priority background sync currently running, and awaits its `IpcResponse`.
    /// Even if the caller disconnects or the daemon restarts before execution, the persisted row
    /// survives in SQLite and resumes automatically.
    pub async fn submit_and_wait(
        &self,
        payload: DurableOpPayload,
        label_override: Option<String>,
    ) -> IpcResponse {
        let priority = payload.priority();
        let label = label_override.unwrap_or_else(|| payload.default_label());
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let unique_dedup = format!(
            "ipc:{}:{}:{}:{seq}",
            payload.op_kind(),
            std::process::id(),
            Utc::now().timestamp_millis(),
        );
        let new_op = NewPendingOperation {
            priority,
            op_kind: payload.op_kind().to_string(),
            dedup_key: unique_dedup.clone(),
            sync_root_id: payload.sync_root_id(),
            label,
            payload_json: payload.to_json(),
        };

        // Register the waiter keyed by `unique_dedup` BEFORE committing to SQLite so an
        // already-awake coordinator loop can never claim, execute, and resolve the operation
        // before the waiter entry exists (preventing lost-wakeup IPC hangs).
        struct WaiterCleanupGuard<'a> {
            waiters: &'a StdMutex<HashMap<String, oneshot::Sender<IpcResponse>>>,
            dedup_key: String,
        }

        impl Drop for WaiterCleanupGuard<'_> {
            fn drop(&mut self) {
                let mut w = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
                w.remove(&self.dedup_key);
            }
        }

        let (tx, rx) = oneshot::channel();
        {
            let mut w = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
            w.insert(unique_dedup.clone(), tx);
        }
        let _cleanup_guard = WaiterCleanupGuard {
            waiters: &self.waiters,
            dedup_key: unique_dedup,
        };

        if let Err(err) = self.store.enqueue_pending_operation(&new_op) {
            return IpcResponse::Error {
                code: "db_error".to_string(),
                message: format!("Failed to persist operation: {err}"),
            };
        }

        // If a lower-priority background op is running right now, preempt it immediately!
        self.preempt_if_lower_priority_active(priority, PreemptReason::HigherPriority);
        self.wake();

        match rx.await {
            Ok(resp) => resp,
            Err(_) => IpcResponse::Error {
                code: "daemon_shutting_down".to_string(),
                message: "OpenBoxSync daemon is restarting; this operation has been saved and will resume automatically.".to_string(),
            },
        }
    }

    /// Returns `true` if a scheduled `LowFreqScan` for `root_id` is currently active, or waits
    /// after a failure for its next try, so the periodic scheduler neither enqueues a duplicate
    /// row nor cuts that wait short.
    pub fn is_low_freq_scan_active(&self, root_id: i64) -> bool {
        let active = {
            let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            matches!(
                guard.as_ref().and_then(|act| act.payload.as_ref()),
                Some(DurableOpPayload::LowFreqScan { root_id: rid }) if *rid == root_id
            )
        };
        active
            || self
                .store
                .is_operation_waiting_after_failure(&low_freq_scan_key(root_id))
                .unwrap_or(false)
    }

    /// Queues a comparison of the whole folder unless one is already queued or running, so that a
    /// failing one keeps its growing waits. Returns `true` when it was queued now.
    pub fn enqueue_whole_folder_pass_once(
        &self,
        root_id: i64,
        root_name: &str,
    ) -> Result<bool, String> {
        if self
            .store
            .has_pending_operation_with_dedup_key(&local_watch_key(root_id))
            .map_err(|e| e.to_string())?
        {
            return Ok(false);
        }
        self.enqueue_local_watch_sync_deferred(root_id, Vec::new(), true, Some(root_name))
            .map(|_| true)
    }

    /// Returns `true` when a `RemoteEventsSync` operation is already active in-memory or queued in
    /// SQLite, preventing `run_remote_event_loop` from spinning `OPTIONS /2.0/events` long-poll
    /// handshakes while an existing event drain is still in flight.
    pub fn is_remote_events_sync_active_or_queued(&self) -> bool {
        {
            let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                guard.as_ref().and_then(|act| act.payload.as_ref()),
                Some(DurableOpPayload::RemoteEventsSync)
            ) {
                return true;
            }
        }
        self.store
            .has_pending_operation_with_dedup_key("remote_events")
            .unwrap_or(false)
    }

    /// Preempts any currently active operation whose priority is strictly worse (`> threshold`)
    /// than `threshold` (e.g., passing `OP_PRIORITY_INTERACTIVE` preempts Priority 2 and 3 work).
    pub fn preempt_if_lower_priority_active(&self, threshold: i32, reason: PreemptReason) -> bool {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut act) = *guard {
            if act.priority > threshold {
                if act.preempt_reason.is_none() {
                    act.preempt_reason = Some(reason);
                }
                act.cancel.cancel();
                return true;
            }
        }
        false
    }

    /// Signals cancellation to ANY currently active operation (used on daemon shutdown).
    pub fn cancel_active_for_shutdown(&self) {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut act) = *guard {
            act.preempt_reason = Some(PreemptReason::Shutdown);
            act.cancel.cancel();
        }
        self.wake();
    }

    /// Drops all pending IPC waiters during shutdown (leaving persisted rows safely in SQLite).
    pub fn drop_all_waiters_on_shutdown(&self) {
        let mut w = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        w.clear();
    }

    /// Marks `op` as the active running operation and returns `(CancelSignal, SyncProgressCallback)`.
    pub fn begin_active(
        self: &Arc<Self>,
        op: &PendingOperation,
    ) -> (CancelSignal, SyncProgressCallback) {
        let cancel = CancelSignal::new();
        let parsed_payload = DurableOpPayload::from_json(&op.payload_json).ok();
        {
            let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(ActiveOperationState {
                id: op.id,
                op_kind: op.op_kind.clone(),
                priority: op.priority,
                label: op.label.clone(),
                payload: parsed_payload,
                detail: None,
                completed: None,
                total: None,
                attempts: op.attempts,
                cancel: cancel.clone(),
                preempt_reason: None,
            });
        }

        // Check immediately whether a higher-priority op already arrived right after claim!
        if op.priority > OP_PRIORITY_INTERACTIVE
            && self
                .store
                .has_pending_operation_with_priority_lte(OP_PRIORITY_INTERACTIVE)
                .unwrap_or(false)
        {
            self.preempt_if_lower_priority_active(
                OP_PRIORITY_INTERACTIVE,
                PreemptReason::HigherPriority,
            );
        }

        let op_id = op.id;
        let coord = Arc::clone(self);
        let progress_cb: SyncProgressCallback = Arc::new(move |upd: SyncProgressUpdate| {
            let mut guard = coord.active.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut act) = *guard {
                if act.id == op_id {
                    act.detail = Some(upd.detail);
                    act.completed = upd.completed;
                    act.total = upd.total;
                }
            }
        });

        (cancel, progress_cb)
    }

    /// Updates the live detail string of the currently running operation (for short interactive ops).
    pub fn update_active_detail(&self, op_id: i64, detail: impl Into<String>) {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut act) = *guard {
            if act.id == op_id {
                act.detail = Some(detail.into());
            }
        }
    }

    /// Clears the active operation state and returns any recorded `PreemptReason`.
    pub fn finish_active(&self, op_id: i64) -> Option<PreemptReason> {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_some_and(|a| a.id == op_id) {
            guard.take().and_then(|a| a.preempt_reason)
        } else {
            None
        }
    }

    /// Delivers an `IpcResponse` to the live IPC caller waiting on `dedup_key` (if still connected).
    pub fn resolve_waiter(&self, dedup_key: &str, resp: IpcResponse) {
        let tx = {
            let mut w = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
            w.remove(dedup_key)
        };
        if let Some(sender) = tx {
            let _ = sender.send(resp);
        }
    }

    /// Answers callers whose request may not run now, because syncing was paused after they asked.
    /// They would otherwise wait until their own timeout.
    pub fn refuse_waiting_requests(&self, max_priority: i32, code: &str, message: &str) {
        let waiting: Vec<String> = {
            let w = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
            w.keys().cloned().collect()
        };
        if waiting.is_empty() {
            return;
        }
        let queued = self.store.list_pending_operations(10_000);
        for op in queued.unwrap_or_default() {
            if op.priority > max_priority && waiting.contains(&op.dedup_key) {
                let _ = self.store.complete_pending_operation(op.id);
                self.resolve_waiter(
                    &op.dedup_key,
                    IpcResponse::Error {
                        code: code.to_string(),
                        message: message.to_string(),
                    },
                );
            }
        }
    }

    /// Returns whether an IPC caller is currently awaiting `dedup_key`.
    pub fn has_live_waiter(&self, dedup_key: &str) -> bool {
        let w = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        w.contains_key(dedup_key)
    }

    /// Returns a lock-free snapshot of the currently running operation for `DaemonStatus`.
    pub fn active_operation_summary(&self) -> Option<DaemonOperationSummary> {
        let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|a| DaemonOperationSummary {
            id: a.id,
            op_kind: a.op_kind.clone(),
            priority: a.priority,
            label: a.label.clone(),
            status: "running".to_string(),
            detail: a.detail.clone(),
            completed: a.completed,
            total: a.total,
            attempts: a.attempts,
            last_error: None,
        })
    }

    /// Collects `(active_operation, queued_operations, queued_operations_total)` for `DaemonStatus`.
    pub fn status_snapshot(
        &self,
    ) -> (
        Option<DaemonOperationSummary>,
        Vec<DaemonOperationSummary>,
        usize,
    ) {
        let active = self.active_operation_summary();
        let active_id = active.as_ref().map(|a| a.id);
        let queued_total = self.store.count_queued_pending_operations().unwrap_or(0);
        let queued: Vec<DaemonOperationSummary> = self
            .store
            .list_pending_operations(MAX_STATUS_QUEUED_OPS + 1)
            .unwrap_or_default()
            .into_iter()
            .filter(|row| Some(row.id) != active_id && row.status != PendingOpStatus::Running)
            .take(MAX_STATUS_QUEUED_OPS)
            .map(|row| DaemonOperationSummary {
                id: row.id,
                op_kind: row.op_kind,
                priority: row.priority,
                label: row.label,
                status: row.status.as_str().to_string(),
                detail: None,
                completed: None,
                total: None,
                attempts: row.attempts,
                last_error: row.last_error,
            })
            .collect();
        (active, queued, queued_total)
    }

    /// Returns dirty watch summaries for any currently running, queued, or preempted
    /// `LocalWatchSync` operations so file-manager badges stay continuously `Syncing` after
    /// the `inotify` settle window hands off to `OperationCoordinator`.
    /// Performs zero SQLite queries when `pending_operations` is empty.
    pub fn active_or_queued_dirty_by_root(&self) -> HashMap<i64, PendingWatchSummary> {
        let mut out: HashMap<i64, PendingWatchSummary> = HashMap::new();
        let active_payload = {
            let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().and_then(|a| a.payload.clone())
        };
        if let Some(payload) = active_payload {
            accumulate_watch_summary_from_payload(&mut out, payload);
        }
        if self.store.may_have_pending_operations() {
            if let Ok(rows) = self.store.list_pending_operations(512) {
                for row in rows {
                    if let Ok(payload) = DurableOpPayload::from_json(&row.payload_json) {
                        accumulate_watch_summary_from_payload(&mut out, payload);
                    }
                }
            }
        }
        out
    }

    /// When to try a background operation again after its `attempts`-th failure: 5 seconds to one
    /// minute for the first tries, then 5 minutes to one hour. Work for all folders together
    /// (changes from Box, unsent online-only files) is cheap to try and never waits longer than a
    /// minute.
    pub fn compute_retry_not_before(attempts: i64, one_folder: bool) -> DateTime<Utc> {
        let doubled = |first: i64, times: i64| first << times.clamp(0, 10);
        let secs = if attempts <= QUICK_BACKGROUND_OP_TRIES || !one_folder {
            doubled(5, attempts - 1).min(60)
        } else {
            doubled(5 * 60, attempts - QUICK_BACKGROUND_OP_TRIES - 1)
                .min(LONGEST_OPERATION_WAIT_SECS)
        };
        Utc::now() + ChronoDuration::seconds(secs)
    }
}

fn local_watch_key(root_id: i64) -> String {
    format!("local_watch:root={root_id}")
}

pub fn low_freq_scan_key(root_id: i64) -> String {
    format!("low_freq_scan:root={root_id}")
}

/// Persists (or coalesces) a durable `LocalWatchSync` operation directly in SQLite
/// `pending_operations`, usable both from live [`OperationCoordinator`] calls and offline CLI
/// commands (so cleared rejections retry immediately on the next daemon start).
#[allow(clippy::too_many_arguments)]
pub fn enqueue_local_watch_sync_in_store(
    store: &StateStore,
    root_id: i64,
    dirty_prefixes: Vec<String>,
    shallow_dirs: Vec<String>,
    boxignore_dirs: Vec<String>,
    shallow_root_scan: bool,
    full_root_scan: bool,
    root_name: Option<&str>,
) -> Result<PendingOperation, String> {
    let promote_full = full_root_scan || dirty_prefixes.len() > MAX_MERGED_WATCH_PREFIXES;
    let payload = DurableOpPayload::LocalWatchSync {
        root_id,
        dirty_prefixes: if promote_full {
            Vec::new()
        } else {
            dirty_prefixes
        },
        shallow_dirs: if promote_full {
            Vec::new()
        } else {
            shallow_dirs
        },
        boxignore_dirs: if promote_full {
            Vec::new()
        } else {
            boxignore_dirs
        },
        shallow_root_scan: if promote_full {
            false
        } else {
            shallow_root_scan
        },
        full_root_scan: promote_full,
    };
    let label = match root_name {
        Some(name) => format!("Sync local changes in '{name}'"),
        None => payload.default_label(),
    };
    let new_op = NewPendingOperation {
        priority: OP_PRIORITY_INCREMENTAL_SYNC,
        op_kind: payload.op_kind().to_string(),
        dedup_key: local_watch_key(root_id),
        sync_root_id: Some(root_id),
        label: label.clone(),
        payload_json: payload.to_json(),
    };
    store
        .enqueue_or_coalesce_pending_operation(&new_op, |existing_raw, incoming_raw| {
            let merged = merge_local_watch_payloads(existing_raw, incoming_raw);
            (merged.to_json(), label.clone())
        })
        .map_err(|e| e.to_string())
}

fn accumulate_watch_summary_from_payload(
    out: &mut HashMap<i64, PendingWatchSummary>,
    payload: DurableOpPayload,
) {
    if let DurableOpPayload::LocalWatchSync {
        root_id,
        dirty_prefixes,
        shallow_dirs,
        boxignore_dirs,
        shallow_root_scan,
        full_root_scan,
    } = payload
    {
        let mut prefixes: HashSet<String> = dirty_prefixes.into_iter().collect();
        let shallow_set: HashSet<String> = shallow_dirs.into_iter().collect();
        for bd in boxignore_dirs {
            if bd.is_empty() {
                prefixes.insert(openboxsync_core::ignore::BOXIGNORE_FILENAME.to_string());
            } else {
                prefixes.insert(format!(
                    "{bd}/{}",
                    openboxsync_core::ignore::BOXIGNORE_FILENAME
                ));
            }
        }
        let incoming = PendingWatchSummary {
            prefixes,
            shallow_dirs: shallow_set,
            shallow_root_scan,
            full_root_scan,
        };
        out.entry(root_id).or_default().merge_from(&incoming);
    }
}

fn merge_local_watch_payloads(existing_raw: &str, incoming_raw: &str) -> DurableOpPayload {
    let existing = DurableOpPayload::from_json(existing_raw).ok();
    let incoming = DurableOpPayload::from_json(incoming_raw).ok();
    match (existing, incoming) {
        (
            Some(DurableOpPayload::LocalWatchSync {
                root_id,
                dirty_prefixes: p1,
                shallow_dirs: sd1,
                boxignore_dirs: bi1,
                shallow_root_scan: s1,
                full_root_scan: f1,
            }),
            Some(DurableOpPayload::LocalWatchSync {
                dirty_prefixes: p2,
                shallow_dirs: sd2,
                boxignore_dirs: bi2,
                shallow_root_scan: s2,
                full_root_scan: f2,
                ..
            }),
        ) => {
            let mut merged_bi: Vec<String> = bi1.into_iter().chain(bi2).collect();
            merged_bi.sort();
            merged_bi.dedup();

            if f1 || f2 {
                DurableOpPayload::LocalWatchSync {
                    root_id,
                    dirty_prefixes: Vec::new(),
                    shallow_dirs: Vec::new(),
                    boxignore_dirs: merged_bi,
                    shallow_root_scan: false,
                    full_root_scan: true,
                }
            } else {
                let sd1_set: HashSet<&str> = sd1.iter().map(String::as_str).collect();
                let sd2_set: HashSet<&str> = sd2.iter().map(String::as_str).collect();
                let mut deep_prefixes: Vec<String> = Vec::new();
                for p in &p1 {
                    if !sd1_set.contains(p.as_str()) {
                        deep_prefixes.push(p.clone());
                    }
                }
                for p in &p2 {
                    if !sd2_set.contains(p.as_str()) {
                        deep_prefixes.push(p.clone());
                    }
                }

                let shallow = s1 || s2;
                let (merged, shallow_dirs) =
                    coalesce_dirty_and_shallow_prefixes(deep_prefixes, sd1.into_iter().chain(sd2));
                if merged.len() > MAX_MERGED_WATCH_PREFIXES
                    || (merged.is_empty() && !shallow && merged_bi.is_empty())
                {
                    DurableOpPayload::LocalWatchSync {
                        root_id,
                        dirty_prefixes: Vec::new(),
                        shallow_dirs: Vec::new(),
                        boxignore_dirs: merged_bi,
                        shallow_root_scan: false,
                        full_root_scan: true,
                    }
                } else {
                    DurableOpPayload::LocalWatchSync {
                        root_id,
                        dirty_prefixes: merged,
                        shallow_dirs,
                        boxignore_dirs: merged_bi,
                        shallow_root_scan: shallow,
                        full_root_scan: false,
                    }
                }
            }
        }
        (_, Some(inc)) => inc,
        (Some(ex), None) => ex,
        (None, None) => DurableOpPayload::RemoteEventsSync,
    }
}
