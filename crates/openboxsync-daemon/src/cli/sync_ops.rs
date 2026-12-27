//! Sync, pin/unpin (smart offline/online-only), unsync, cloud-here, and refresh CLI subcommands,
//! plus shared desktop-notification and delayed-progress IPC helpers.

use super::status::print_status;
use super::{decode_and_resolve_cli_path, TargetRootArgs, LONG_IPC_TIMEOUT};
use anyhow::{bail, Context, Result};
use clap::Args;
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{
    IpcClient, IpcPayload, IpcRequest, IpcResponse, PathBadgeEntry, PathBadgeStatus,
    RootStatusSummary, UnsyncedRemoteFoldersDto,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{
    active_openboxsync_fuse_mounts, is_strict_subpath, normalize_lexical_path,
    resolve_existing_prefix_with_fuse_mounts,
};
use openboxsync_daemon::notifications::{
    DesktopNotifier, NoopNotifier, NotificationUrgency, Notifier,
};
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::Duration;

// ============================================================================
// CLI Args
// ============================================================================

#[derive(Args, Debug)]
pub struct PinPathsArgs {
    /// One or more local file or folder paths (or `file://` URIs) inside a configured sync root
    #[arg(required = true, allow_hyphen_values = true)]
    pub paths: Vec<String>,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    pub notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct UnsyncPathsArgs {
    /// One or more local file or folder paths (or `file://` URIs) inside a configured sync root
    #[arg(required = true, allow_hyphen_values = true)]
    pub paths: Vec<String>,

    /// Explicitly confirm stopping sync and removing clean local copies when targeting an entire top-level sync root
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    pub notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct CloudHereArgs {
    /// Target synced local directory (or `file://` URI; defaults to current directory)
    #[arg(allow_hyphen_values = true)]
    pub dir: Option<String>,

    /// Re-include the matching unsynced Box folder (by name or Box folder ID) and keep it offline on this PC
    #[arg(
        long,
        value_name = "NAME_OR_BOX_ID",
        conflicts_with = "keep_online_only",
        allow_hyphen_values = true
    )]
    pub keep_offline: Option<String>,

    /// Re-include the matching unsynced Box folder (by name or Box folder ID) as Online-Only (0 B)
    #[arg(
        long,
        value_name = "NAME_OR_BOX_ID",
        conflicts_with = "keep_offline",
        allow_hyphen_values = true
    )]
    pub keep_online_only: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RefreshPathsArgs {
    /// Optional local file or folder paths (or `file://` URIs) to refresh from Box
    #[arg(allow_hyphen_values = true)]
    pub paths: Vec<String>,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    pub notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

// ============================================================================
// Shared Notification & Smart-Offline Planning Helpers
// ============================================================================

const CLI_PROGRESS_NOTICE_DELAY: Duration = Duration::from_millis(1500);

pub(super) struct DelayedNotice<'a> {
    pub notifier: &'a Arc<dyn Notifier>,
    pub enabled: bool,
    pub title: &'a str,
    pub body: &'a str,
}

pub(super) fn build_cli_notifier(
    notify: bool,
    no_notifications: bool,
    headless_mode: bool,
) -> (Arc<dyn Notifier>, bool) {
    if notify && !no_notifications && !headless_mode {
        (Arc::new(DesktopNotifier::new_cli_direct()), true)
    } else {
        (Arc::new(NoopNotifier), false)
    }
}

pub(super) fn display_item_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

pub(super) fn format_friendly_daemon_error(code: &str, message: &str, item_name: &str) -> String {
    match code {
        "paused" => "OpenBoxSync is paused. Resume syncing and try again.".to_string(),
        "auth_missing" => {
            "OpenBoxSync is not signed in. Open OpenBoxSync to sign in to Box first.".to_string()
        }
        "fuse_unavailable" => {
            "Online-Only mode requires Linux fuse3 to be installed on this computer.".to_string()
        }
        "not_on_box" => format!(
            "'{item_name}' is not synced to Box yet. Wait for sync to finish and try again."
        ),
        "dirty_local_edits" => format!(
            "'{item_name}' has open or unsynced files. Save and close them, wait for sync to finish, and try again."
        ),
        "confirmation_required" | "confirm_root_unsync_required" => format!(
            "'{item_name}' is an entire top-level synced folder. Open OpenBoxSync Folders (or pass --yes on the CLI) to stop syncing the whole folder."
        ),
        "unsupported_mode" => message.to_string(),
        "invalid_path" if message.contains("overlaps existing sync root") => format!(
            "'{item_name}' already contains an Online-Only subfolder inside it, so it cannot be converted as a whole."
        ),
        _ => message.to_string(),
    }
}

pub(super) fn format_dirty_blocked_message(
    item_name: &str,
    dirty_paths: &[String],
    restoring_local: bool,
) -> String {
    let sample = dirty_paths
        .first()
        .map(|s| s.as_str())
        .unwrap_or("unsynced item");
    match (dirty_paths.len(), restoring_local) {
        (1, false) => format!(
            "'{item_name}' has 1 unsynced local file ({sample}). Wait for sync to finish and try again."
        ),
        (n, false) => format!(
            "'{item_name}' has {n} unsynced local files (including {sample}). Wait for sync to finish and try again."
        ),
        (1, true) => format!(
            "'{item_name}' has 1 unsynced change waiting to upload ({sample}). Wait for upload to finish and try again."
        ),
        (n, true) => format!(
            "'{item_name}' has {n} unsynced changes waiting to upload (including {sample}). Wait for upload to finish and try again."
        ),
    }
}

fn normalize_rel_components(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn match_path_to_root_summaries<'a>(
    target: &Path,
    roots: &'a [RootStatusSummary],
) -> Option<(&'a RootStatusSummary, String)> {
    let lex_target = normalize_lexical_path(target);
    let mut best_lex: Option<(&RootStatusSummary, String, usize)> = None;
    for root in roots {
        let lex_root = normalize_lexical_path(Path::new(&root.effective_path));
        if let Ok(rel) = lex_target.strip_prefix(&lex_root) {
            let depth = lex_root.components().count();
            if best_lex.as_ref().is_none_or(|(_, _, d)| depth > *d) {
                best_lex = Some((root, normalize_rel_components(rel), depth));
            }
        }
    }
    if let Some((root, rel, _)) = best_lex {
        return Some((root, rel));
    }

    let fuse_mounts = active_openboxsync_fuse_mounts();
    let res_target = resolve_existing_prefix_with_fuse_mounts(target, &fuse_mounts);
    let mut best_res: Option<(&RootStatusSummary, String, usize)> = None;
    for root in roots {
        let res_root =
            resolve_existing_prefix_with_fuse_mounts(Path::new(&root.effective_path), &fuse_mounts);
        if let Ok(rel) = res_target.strip_prefix(&res_root) {
            let depth = res_root.components().count();
            if best_res.as_ref().is_none_or(|(_, _, d)| depth > *d) {
                best_res = Some((root, normalize_rel_components(rel), depth));
            }
        }
    }
    best_res.map(|(root, rel, _)| (root, rel))
}

fn has_enclosing_disk_root_summary(
    root: &RootStatusSummary,
    all_roots: &[RootStatusSummary],
) -> bool {
    let root_path = Path::new(&root.effective_path);
    all_roots.iter().any(|other| {
        other.id != root.id
            && matches!(
                other.sync_mode,
                SyncMode::ActiveTwoWay | SyncMode::LowFreqClone
            )
            && is_strict_subpath(root_path, Path::new(&other.effective_path))
    })
}

fn rel_path_matches_exclusion(rel_path: &str, excluded_rel_paths: &[String]) -> bool {
    let norm = openboxsync_core::ignore::normalize_rel_path(rel_path);
    if norm.is_empty() {
        return false;
    }
    excluded_rel_paths.iter().any(|raw| {
        let ex = openboxsync_core::ignore::normalize_rel_path(raw);
        !ex.is_empty() && (norm == ex || norm.starts_with(&format!("{ex}/")))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SmartOfflineAction {
    SetPinned { pinned: bool },
    ConvertSubtreeToOnlineOnly,
    RestoreSubtreeToLocal,
    AlreadyOffline { root_name: String },
    Rejected { code: &'static str, message: String },
}

pub(super) fn plan_smart_offline_action(
    target: &Path,
    roots: &[RootStatusSummary],
    pinned: bool,
    is_dir: bool,
    is_symlink: bool,
    exists: bool,
) -> SmartOfflineAction {
    let item_name = display_item_name(target);
    let Some((root, rel_path)) = match_path_to_root_summaries(target, roots) else {
        return SmartOfflineAction::Rejected {
            code: "not_in_sync_root",
            message: format!("'{item_name}' is not inside any synced OpenBoxSync folder."),
        };
    };

    if root.sync_mode == SyncMode::OnlineOnly {
        if pinned && rel_path.is_empty() && has_enclosing_disk_root_summary(root, roots) {
            return SmartOfflineAction::RestoreSubtreeToLocal;
        }
        return SmartOfflineAction::SetPinned { pinned };
    }

    if pinned {
        if !rel_path.is_empty() && rel_path_matches_exclusion(&rel_path, &root.excluded_rel_paths) {
            return SmartOfflineAction::Rejected {
                code: "excluded_subtree",
                message: format!(
                    "'{item_name}' is currently skipped in selective sync. Re-include it in OpenBoxSync Folders to keep it offline."
                ),
            };
        }
        return SmartOfflineAction::AlreadyOffline {
            root_name: root.name.clone(),
        };
    }

    if root.sync_mode == SyncMode::BackupUploadOnly {
        return SmartOfflineAction::Rejected {
            code: "unsupported_mode",
            message: format!(
                "'{}' is a read-only One-Way Backup folder and cannot be made Online-Only.",
                root.name
            ),
        };
    }
    if rel_path.is_empty() {
        return SmartOfflineAction::Rejected {
            code: "top_level_root",
            message: format!(
                "'{}' is a top-level synced folder. Open OpenBoxSync Folders to switch the whole folder to Online-Only, or right-click a subfolder inside it.",
                root.name
            ),
        };
    }
    if !exists {
        return SmartOfflineAction::Rejected {
            code: "not_found",
            message: format!("'{item_name}' was not found on disk."),
        };
    }
    if is_symlink {
        return SmartOfflineAction::Rejected {
            code: "invalid_path",
            message: format!("'{item_name}' is a symbolic link and cannot be made Online-Only."),
        };
    }
    if !is_dir {
        return SmartOfflineAction::Rejected {
            code: "single_file_in_local_root",
            message: format!(
                "'{item_name}' is a single file inside regular synced folder '{}'. Individual files cannot be made Online-Only on their own; right-click its folder instead.",
                root.name
            ),
        };
    }

    SmartOfflineAction::ConvertSubtreeToOnlineOnly
}

pub(super) fn summarize_pin_batch_notification(
    pinned: bool,
    changed: &[String],
    already: &[String],
    errors: &[String],
) -> (String, String, NotificationUrgency) {
    let ok_verb = if pinned {
        "Kept Offline"
    } else {
        "Made Online-Only"
    };
    let fail_verb = if pinned {
        "Could Not Keep Offline"
    } else {
        "Could Not Make Online-Only"
    };
    let partial_verb = if pinned {
        "Keep Offline Partially Completed"
    } else {
        "Make Online-Only Partially Completed"
    };

    if errors.is_empty() {
        if changed.len() == 1 && already.is_empty() {
            return (
                ok_verb.to_string(),
                changed[0].clone(),
                NotificationUrgency::Normal,
            );
        }
        if changed.is_empty() && already.len() == 1 {
            return (
                "Already Kept Offline".to_string(),
                already[0].clone(),
                NotificationUrgency::Low,
            );
        }
        if changed.is_empty() {
            return (
                "Already Kept Offline".to_string(),
                format!(
                    "All {} selected items are already kept offline.",
                    already.len()
                ),
                NotificationUrgency::Low,
            );
        }
        let body = if already.is_empty() {
            format!("Updated {} items.", changed.len())
        } else {
            format!(
                "Updated {} item(s) ({} already kept offline).",
                changed.len(),
                already.len()
            )
        };
        return (ok_verb.to_string(), body, NotificationUrgency::Normal);
    }

    let ok_total = changed.len() + already.len();
    if ok_total == 0 {
        let body = if errors.len() == 1 {
            errors[0].clone()
        } else {
            format!("Could not update {} items: {}", errors.len(), errors[0])
        };
        return (fail_verb.to_string(), body, NotificationUrgency::Normal);
    }

    let body = format!(
        "Updated {ok_total} item(s), but {} failed: {}",
        errors.len(),
        errors[0]
    );
    (partial_verb.to_string(), body, NotificationUrgency::Normal)
}

pub(super) async fn notify_cli_ipc_error(
    notifier: &Arc<dyn Notifier>,
    notify_enabled: bool,
    err: &anyhow::Error,
    not_running_body: &str,
) {
    if !notify_enabled {
        return;
    }
    let timeout = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<openboxsync_core::ipc::IpcError>())
        .filter(|ipc_err| ipc_err.is_timeout());
    if let Some(timeout) = timeout {
        notifier
            .notify(
                "OpenBoxSync Is Busy",
                &format!("{timeout}."),
                NotificationUrgency::Normal,
            )
            .await;
    } else {
        notifier
            .notify(
                "OpenBoxSync Is Not Running",
                not_running_body,
                NotificationUrgency::Normal,
            )
            .await;
    }
}

pub(super) async fn send_ipc_with_delayed_notice(
    sock: &Path,
    req: &IpcRequest,
    timeout: Duration,
    notice: DelayedNotice<'_>,
) -> Result<IpcResponse> {
    let progress_task = if notice.enabled {
        let notifier_bg = Arc::clone(notice.notifier);
        let title_bg = notice.title.to_string();
        let body_bg = notice.body.to_string();
        Some(tokio::spawn(async move {
            tokio::time::sleep(CLI_PROGRESS_NOTICE_DELAY).await;
            notifier_bg
                .notify(&title_bg, &body_bg, NotificationUrgency::Low)
                .await;
        }))
    } else {
        None
    };

    let res = IpcClient::send_with_timeout(sock, req, timeout).await;
    if let Some(handle) = progress_task {
        handle.abort();
        let _ = handle.await;
    }
    res.with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))
}

async fn query_badge_after_subtree_change(
    sock: &Path,
    abs_str: &str,
    fallback_mode: SyncMode,
    fallback_status: PathBadgeStatus,
    fallback_pinned: bool,
    root_id: Option<i64>,
) -> PathBadgeEntry {
    if let Ok(IpcResponse::Ok(IpcPayload::PathBadges(mut entries))) = IpcClient::send(
        sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![abs_str.to_string()],
        },
    )
    .await
    {
        if let Some(entry) = entries.pop() {
            return entry;
        }
    }
    PathBadgeEntry {
        path: abs_str.to_string(),
        status: fallback_status,
        pinned: fallback_pinned,
        sync_mode: Some(fallback_mode),
        sync_root_id: root_id,
        is_dir: true,
        detail: None,
    }
}

// ============================================================================
// Sync, Pin/Unpin, Unsync, Cloud-Here, Refresh Runners
// ============================================================================

pub async fn run_sync_command(
    paths: &AppPaths,
    args: TargetRootArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    if !args.paths.is_empty() && args.root_id.is_none() {
        return run_refresh_paths_nonempty(
            paths,
            &args.paths,
            args.notify,
            args.json,
            no_notifications,
            headless_mode,
        )
        .await;
    }
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let sock = paths.socket_path();
    let req = IpcRequest::SyncNow {
        root_id: args.root_id,
    };
    let resp = match IpcClient::send(&sock, &req).await {
        Ok(r) => r,
        Err(err) => {
            let wrapped = anyhow::Error::new(err).context(format!(
                "failed to contact OpenBoxSync daemon at {}",
                sock.display()
            ));
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &wrapped,
                "Start OpenBoxSync first, then try syncing again.",
            )
            .await;
            return Err(wrapped);
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if let IpcResponse::Error { code, message } = &resp {
            if notify_enabled {
                let body = format_friendly_daemon_error(code, message, "OpenBoxSync");
                notifier
                    .notify("Could Not Sync", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::Ack { message, status }) => {
            println!("{message}");
            print_status(&status);
            if notify_enabled {
                notifier
                    .notify("Sync Started", &message, NotificationUrgency::Low)
                    .await;
            }
            Ok(())
        }
        IpcResponse::Error { code, message } => {
            if notify_enabled {
                let body = format_friendly_daemon_error(&code, &message, "OpenBoxSync");
                notifier
                    .notify("Could Not Sync", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
    }
}

struct PinBatchState<'a> {
    sock: &'a Path,
    notifier: &'a Arc<dyn Notifier>,
    notify_enabled: bool,
    as_json: bool,
    roots: Vec<RootStatusSummary>,
    results: Vec<PathBadgeEntry>,
    changed_messages: Vec<String>,
    already_messages: Vec<String>,
    error_messages: Vec<String>,
    first_raw_error: Option<String>,
}

impl<'a> PinBatchState<'a> {
    fn record_error(&mut self, friendly: String, raw: String) {
        self.error_messages.push(friendly);
        if self.first_raw_error.is_none() {
            self.first_raw_error = Some(raw);
        }
    }

    async fn refresh_roots(&mut self) {
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
            IpcClient::send(self.sock, &IpcRequest::Status).await
        {
            self.roots = st.roots;
        }
    }

    async fn handle_set_pinned(&mut self, abs_str: String, item_name: &str, want_pin: bool) {
        let (progress_title, progress_body) = if want_pin {
            (
                "Keeping Offline...",
                format!("Downloading '{item_name}' for offline use..."),
            )
        } else {
            (
                "Making Online-Only...",
                format!("Clearing local cached copy of '{item_name}'..."),
            )
        };
        match send_ipc_with_delayed_notice(
            self.sock,
            &IpcRequest::SetPathPinned {
                path: abs_str,
                pinned: want_pin,
            },
            LONG_IPC_TIMEOUT,
            DelayedNotice {
                notifier: self.notifier,
                enabled: self.notify_enabled,
                title: progress_title,
                body: &progress_body,
            },
        )
        .await
        {
            Ok(IpcResponse::Ok(IpcPayload::PathPinUpdated { entry, message })) => {
                if !self.as_json {
                    println!(
                        "{message} (status={}, pinned={})",
                        entry.status.as_str(),
                        entry.pinned
                    );
                }
                let friendly = if want_pin {
                    format!("'{item_name}' is now kept offline.")
                } else {
                    format!("'{item_name}' is now Online-Only.")
                };
                self.changed_messages.push(friendly);
                self.results.push(entry);
            }
            Ok(IpcResponse::Error { code, message }) => {
                let friendly = format_friendly_daemon_error(&code, &message, item_name);
                eprintln!("Error [{code}]: {friendly}");
                self.record_error(friendly, format!("daemon error [{code}]: {message}"));
            }
            Ok(other) => {
                let raw = format!("unexpected response payload: {other:?}");
                eprintln!("Error: {raw}");
                self.record_error(raw.clone(), raw);
            }
            Err(err) => {
                let raw = err.to_string();
                eprintln!("Error: {raw}");
                self.record_error(
                    "Lost connection to OpenBoxSync while updating this item.".to_string(),
                    raw,
                );
            }
        }
    }

    async fn handle_convert_online_only(&mut self, abs_str: String, item_name: &str) {
        let progress_body = format!("Converting '{item_name}' to Online-Only (0 B)...");
        match send_ipc_with_delayed_notice(
            self.sock,
            &IpcRequest::MakeSubtreeOnlineOnly {
                path: abs_str.clone(),
            },
            LONG_IPC_TIMEOUT,
            DelayedNotice {
                notifier: self.notifier,
                enabled: self.notify_enabled,
                title: "Making Online-Only...",
                body: &progress_body,
            },
        )
        .await
        {
            Ok(IpcResponse::Ok(IpcPayload::RootUpdated { root, .. })) => {
                let msg = format!("'{item_name}' is now Online-Only (0 B).");
                if !self.as_json {
                    println!(
                        "Converted '{}' to Online-Only (0 B) (root_id={}, box_folder_id={}).",
                        root.effective_path, root.id, root.box_folder_id
                    );
                }
                self.changed_messages.push(msg);
                let badge = query_badge_after_subtree_change(
                    self.sock,
                    &abs_str,
                    SyncMode::OnlineOnly,
                    PathBadgeStatus::OnlineOnly,
                    false,
                    Some(root.id),
                )
                .await;
                self.results.push(badge);
                self.refresh_roots().await;
            }
            Ok(IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                rel_path_prefix,
                dirty_paths,
            })) => {
                let friendly = format_dirty_blocked_message(item_name, &dirty_paths, false);
                eprintln!("Cannot convert '{rel_path_prefix}' to Online-Only: {friendly}");
                self.record_error(friendly.clone(), friendly);
            }
            Ok(IpcResponse::Error { code, message }) => {
                let friendly = format_friendly_daemon_error(&code, &message, item_name);
                eprintln!("Error [{code}]: {friendly}");
                self.record_error(friendly, format!("daemon error [{code}]: {message}"));
            }
            Ok(other) => {
                let raw = format!("unexpected response payload: {other:?}");
                eprintln!("Error: {raw}");
                self.record_error(raw.clone(), raw);
            }
            Err(err) => {
                let raw = err.to_string();
                eprintln!("Error: {raw}");
                self.record_error(
                    "Lost connection to OpenBoxSync while converting this folder.".to_string(),
                    raw,
                );
            }
        }
    }

    async fn handle_restore_local(&mut self, abs: &Path, abs_str: String, item_name: &str) {
        let progress_body = format!("Restoring '{item_name}' to local offline sync...");
        match send_ipc_with_delayed_notice(
            self.sock,
            &IpcRequest::RestoreSubtreeLocal {
                path: abs_str.clone(),
            },
            LONG_IPC_TIMEOUT,
            DelayedNotice {
                notifier: self.notifier,
                enabled: self.notify_enabled,
                title: "Keeping Offline...",
                body: &progress_body,
            },
        )
        .await
        {
            Ok(IpcResponse::Ok(IpcPayload::RootUpdated { root, .. })) => {
                let msg = format!("'{item_name}' is now kept offline (local sync restored).");
                if !self.as_json {
                    println!(
                        "Restored '{}' to local sync inside '{}' (root_id={}, tracked_items={}).",
                        abs.display(),
                        root.name,
                        root.id,
                        root.tracked_items
                    );
                }
                self.changed_messages.push(msg);
                let badge = query_badge_after_subtree_change(
                    self.sock,
                    &abs_str,
                    root.sync_mode,
                    PathBadgeStatus::Offline,
                    true,
                    Some(root.id),
                )
                .await;
                self.results.push(badge);
                self.refresh_roots().await;
            }
            Ok(IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                rel_path_prefix,
                dirty_paths,
            })) => {
                let friendly = format_dirty_blocked_message(item_name, &dirty_paths, true);
                eprintln!("Cannot restore '{rel_path_prefix}' to local sync: {friendly}");
                self.record_error(friendly.clone(), friendly);
            }
            Ok(IpcResponse::Error { code, message }) => {
                let friendly = format_friendly_daemon_error(&code, &message, item_name);
                eprintln!("Error [{code}]: {friendly}");
                self.record_error(friendly, format!("daemon error [{code}]: {message}"));
            }
            Ok(other) => {
                let raw = format!("unexpected response payload: {other:?}");
                eprintln!("Error: {raw}");
                self.record_error(raw.clone(), raw);
            }
            Err(err) => {
                let raw = err.to_string();
                eprintln!("Error: {raw}");
                self.record_error(
                    "Lost connection to OpenBoxSync while restoring this folder.".to_string(),
                    raw,
                );
            }
        }
    }
}

pub async fn run_pin_command(
    paths: &AppPaths,
    args: PinPathsArgs,
    pinned: bool,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let sock = paths.socket_path();

    let status_resp = match IpcClient::send(&sock, &IpcRequest::Status).await {
        Ok(r) => r,
        Err(err) => {
            let wrapped = anyhow::Error::new(err).context(format!(
                "failed to contact OpenBoxSync daemon at {}",
                sock.display()
            ));
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &wrapped,
                "Start OpenBoxSync first, then try again.",
            )
            .await;
            return Err(wrapped);
        }
    };
    let roots = match status_resp {
        IpcResponse::Ok(IpcPayload::Status(st)) => st.roots,
        IpcResponse::Error { code, message } => {
            let body = format_friendly_daemon_error(&code, &message, "OpenBoxSync");
            if notify_enabled {
                let title = if pinned {
                    "Could Not Keep Offline"
                } else {
                    "Could Not Make Online-Only"
                };
                notifier
                    .notify(title, &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => bail!("unexpected status response payload: {other:?}"),
    };

    let mut batch = PinBatchState {
        sock: &sock,
        notifier: &notifier,
        notify_enabled,
        as_json: args.json,
        roots,
        results: Vec::with_capacity(args.paths.len()),
        changed_messages: Vec::new(),
        already_messages: Vec::new(),
        error_messages: Vec::new(),
        first_raw_error: None,
    };

    let real_home = RealUserHome::resolve().ok();
    for raw_p in &args.paths {
        let abs = decode_and_resolve_cli_path(raw_p, real_home.as_ref())?;
        let abs_str = abs.display().to_string();
        let item_name = display_item_name(&abs);
        let (exists, is_symlink, is_dir) = match std::fs::symlink_metadata(&abs) {
            Ok(meta) => {
                let sym = meta.file_type().is_symlink();
                (true, sym, !sym && meta.is_dir())
            }
            Err(_) => (false, false, false),
        };

        let action =
            plan_smart_offline_action(&abs, &batch.roots, pinned, is_dir, is_symlink, exists);

        match action {
            SmartOfflineAction::SetPinned { pinned: want_pin } => {
                batch.handle_set_pinned(abs_str, &item_name, want_pin).await;
            }
            SmartOfflineAction::ConvertSubtreeToOnlineOnly => {
                batch.handle_convert_online_only(abs_str, &item_name).await;
            }
            SmartOfflineAction::RestoreSubtreeToLocal => {
                batch.handle_restore_local(&abs, abs_str, &item_name).await;
            }
            SmartOfflineAction::AlreadyOffline { root_name } => {
                let msg = format!("'{item_name}' is already kept offline inside '{root_name}'.");
                if !batch.as_json {
                    println!("{msg}");
                }
                batch.already_messages.push(msg);
                let matched_root = match_path_to_root_summaries(&abs, &batch.roots).map(|(r, _)| r);
                batch.results.push(PathBadgeEntry {
                    path: abs_str,
                    status: PathBadgeStatus::Offline,
                    pinned: true,
                    sync_mode: matched_root.map(|r| r.sync_mode),
                    sync_root_id: matched_root.map(|r| r.id),
                    is_dir,
                    detail: Some("already_offline".to_string()),
                });
            }
            SmartOfflineAction::Rejected { code, message } => {
                eprintln!("Error [{code}]: {message}");
                batch.record_error(message.clone(), format!("daemon error [{code}]: {message}"));
            }
        }
    }

    if notify_enabled {
        let (title, body, urgency) = summarize_pin_batch_notification(
            pinned,
            &batch.changed_messages,
            &batch.already_messages,
            &batch.error_messages,
        );
        notifier.notify(&title, &body, urgency).await;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&batch.results)?);
    }

    if let Some(err_msg) = batch.first_raw_error {
        bail!("{err_msg}");
    }
    Ok(())
}

pub async fn run_unsync_command(
    paths: &AppPaths,
    args: UnsyncPathsArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let mut resolved_paths = Vec::with_capacity(args.paths.len());
    for raw in &args.paths {
        let abs = decode_and_resolve_cli_path(raw, real_home.as_ref())?;
        resolved_paths.push(abs.display().to_string());
    }
    let label = if resolved_paths.len() == 1 {
        display_item_name(Path::new(&resolved_paths[0]))
    } else {
        format!("{} items", resolved_paths.len())
    };
    let sock = paths.socket_path();
    let req = IpcRequest::UnsyncPaths {
        paths: resolved_paths,
        confirm_entire_root: args.yes,
    };
    let progress_body = format!("Removing local copies of '{label}' (kept safe on Box)...");
    let resp = match send_ipc_with_delayed_notice(
        &sock,
        &req,
        LONG_IPC_TIMEOUT,
        DelayedNotice {
            notifier: &notifier,
            enabled: notify_enabled,
            title: "Unsyncing from This PC...",
            body: &progress_body,
        },
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &err,
                "Start OpenBoxSync first, then try again.",
            )
            .await;
            return Err(err);
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(
            resp,
            IpcResponse::Error { .. } | IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { .. })
        ) {
            bail!("unsync blocked or failed");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::PathsUnsynced { message, .. }) => {
            println!("{message}");
            if notify_enabled {
                notifier
                    .notify(
                        "Unsynced from This PC",
                        &message,
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            let body = format_dirty_blocked_message(&label, &dirty_paths, false);
            if notify_enabled {
                notifier
                    .notify("Could Not Unsync", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!(
                "Cannot unsync '{rel_path_prefix}' because {} unsynced local file(s) exist:\n  - {}",
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Error { code, message } => {
            let friendly = format_friendly_daemon_error(&code, &message, &label);
            if notify_enabled {
                notifier
                    .notify("Could Not Unsync", &friendly, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

fn print_unsynced_remote_folders(dto: &UnsyncedRemoteFoldersDto) {
    println!(
        "Unsynced Box Folders at '{}' (root='{}', box_folder_id={}):",
        dto.target_dir, dto.root_name, dto.box_folder_id
    );
    if dto.unsynced_folders.is_empty() {
        println!("  All Box cloud folders at this location are already visible on this PC.");
        return;
    }
    for entry in &dto.unsynced_folders {
        let mod_str = entry
            .modified_at
            .as_deref()
            .map(|m| format!(", modified={m}"))
            .unwrap_or_default();
        println!(
            "  - {} (box_id={}{mod_str}, web={})",
            entry.name, entry.box_id, entry.web_url
        );
    }
}

pub async fn run_cloud_here_command(paths: &AppPaths, args: CloudHereArgs) -> Result<()> {
    let real_home = RealUserHome::resolve().ok();
    let abs_dir = match args.dir.as_deref() {
        Some(raw) => decode_and_resolve_cli_path(raw, real_home.as_ref())?,
        None => std::env::current_dir()?,
    };
    let sock = paths.socket_path();
    let resp = IpcClient::send_with_timeout(
        &sock,
        &IpcRequest::ListUnsyncedRemoteFolders {
            path: abs_dir.display().to_string(),
        },
        Duration::from_secs(60),
    )
    .await
    .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;

    let want_action = args
        .keep_offline
        .as_ref()
        .map(|t| (t.as_str(), true))
        .or_else(|| args.keep_online_only.as_ref().map(|t| (t.as_str(), false)));

    if want_action.is_none() {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, IpcResponse::Error { .. }) {
                bail!("daemon returned an error");
            }
            return Ok(());
        }
        return match resp {
            IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(dto)) => {
                print_unsynced_remote_folders(&dto);
                Ok(())
            }
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
        };
    }

    let (target_query, keep_offline) = want_action.unwrap();
    let dto = match resp {
        IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(dto)) => dto,
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    };

    let matched = dto
        .unsynced_folders
        .iter()
        .find(|e| e.box_id == target_query || e.name == target_query)
        .or_else(|| {
            dto.unsynced_folders
                .iter()
                .find(|e| e.name.eq_ignore_ascii_case(target_query))
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "No unsynced Box folder matching '{}' found at '{}'",
                target_query,
                dto.target_dir
            )
        })?;

    let child_local_path = Path::new(&dto.target_dir)
        .join(&matched.name)
        .display()
        .to_string();
    let final_resp = if dto.sync_mode != SyncMode::OnlineOnly && !keep_offline {
        IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::MakeSubtreeOnlineOnly {
                path: child_local_path.clone(),
            },
            LONG_IPC_TIMEOUT,
        )
        .await?
    } else {
        let hydrate_in_parent = keep_offline && dto.sync_mode != SyncMode::OnlineOnly;
        let inc_resp = IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::IncludeSubtree {
                root_id: dto.sync_root_id,
                rel_path_prefix: matched.rel_path_in_root.clone(),
                box_item_id: Some(matched.box_id.clone()),
                hydrate: hydrate_in_parent,
            },
            LONG_IPC_TIMEOUT,
        )
        .await?;
        if matches!(inc_resp, IpcResponse::Error { .. }) {
            inc_resp
        } else if dto.sync_mode == SyncMode::OnlineOnly && keep_offline {
            IpcClient::send_with_timeout(
                &sock,
                &IpcRequest::SetPathPinned {
                    path: child_local_path.clone(),
                    pinned: true,
                },
                LONG_IPC_TIMEOUT,
            )
            .await?
        } else {
            inc_resp
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&final_resp)?);
        if matches!(
            final_resp,
            IpcResponse::Error { .. } | IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { .. })
        ) {
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match final_resp {
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            bail!(
                "Cannot make '{}' Online-Only while {} unsynced local file(s) exist:\n  - {}",
                rel_path_prefix,
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Ok(
            IpcPayload::RootUpdated { .. }
            | IpcPayload::Ack { .. }
            | IpcPayload::PathPinUpdated { .. },
        ) => {
            if keep_offline {
                println!(
                    "Added '{}' on this PC (kept offline at '{}').",
                    matched.name, child_local_path
                );
            } else {
                println!(
                    "Added '{}' as Online-Only (0 B) at '{}'.",
                    matched.name, child_local_path
                );
            }
            Ok(())
        }
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

pub async fn run_refresh_command(
    paths: &AppPaths,
    args: RefreshPathsArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    if args.paths.is_empty() {
        return run_sync_command(
            paths,
            TargetRootArgs {
                root_id: None,
                paths: Vec::new(),
                notify: args.notify,
                json: args.json,
            },
            no_notifications,
            headless_mode,
        )
        .await;
    }

    run_refresh_paths_nonempty(
        paths,
        &args.paths,
        args.notify,
        args.json,
        no_notifications,
        headless_mode,
    )
    .await
}

async fn run_refresh_paths_nonempty(
    paths: &AppPaths,
    raw_paths: &[String],
    notify: bool,
    as_json: bool,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) = build_cli_notifier(notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let mut resolved = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let abs = decode_and_resolve_cli_path(raw, real_home.as_ref())?;
        resolved.push(abs.display().to_string());
    }
    let label = if resolved.len() == 1 {
        display_item_name(Path::new(&resolved[0]))
    } else {
        format!("{} items", resolved.len())
    };
    let sock = paths.socket_path();
    let req = IpcRequest::RefreshPaths { paths: resolved };
    let progress_body = format!("Checking Box for updates in '{label}'...");
    let resp = match send_ipc_with_delayed_notice(
        &sock,
        &req,
        LONG_IPC_TIMEOUT,
        DelayedNotice {
            notifier: &notifier,
            enabled: notify_enabled,
            title: "Refreshing from Box...",
            body: &progress_body,
        },
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &err,
                "Start OpenBoxSync first, then try again.",
            )
            .await;
            return Err(err);
        }
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if let IpcResponse::Error { code, message } = &resp {
            if notify_enabled {
                let body = format_friendly_daemon_error(code, message, &label);
                notifier
                    .notify("Could Not Refresh", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
            println!("{message}");
            if notify_enabled {
                notifier
                    .notify("Refreshed from Box", &message, NotificationUrgency::Low)
                    .await;
            }
            Ok(())
        }
        IpcResponse::Error { code, message } => {
            let friendly = format_friendly_daemon_error(&code, &message, &label);
            if notify_enabled {
                notifier
                    .notify("Could Not Refresh", &friendly, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
    }
}
