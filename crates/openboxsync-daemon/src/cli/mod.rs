//! Modular CLI command definitions and runners for `openboxsync`.

pub mod alerts;
pub mod auth_setup;
pub mod config;
pub mod disks;
pub mod ignore;
pub mod ignore_audit;
pub mod metrics;
pub mod mount_adopt;
pub mod ops;
pub mod recipe;
pub mod report;
pub mod roots;
pub mod service;
pub mod share;
pub mod split;
pub mod status;
pub mod sync_ops;

#[cfg(test)]
mod tests;

use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};
use openboxsync_core::auth::server_auth::BoxSubjectType;
use openboxsync_core::auth::{resolve_configured_api_urls, BoxCloudPreset};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{ExclusionRuleType, StateStore, SyncMode, SyncRoot, SyncState};
use openboxsync_core::desktop_args::decode_cli_path_or_file_uri;
use openboxsync_core::ignore::normalize_rel_path;
use openboxsync_core::ipc::{
    ConflictResolutionDto, DeselectDirtyPolicyDto, IpcClient, IpcPayload, IpcRequest, IpcResponse,
    RootStatusSummary,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{effective_sync_root_path, normalize_lexical_path};
use openboxsync_daemon::daemon::resolve_auth_provider;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use self::alerts::{run_alerts_command, AlertsCommandArgs};
pub use self::auth_setup::{
    run_auth_test_command, run_setup_command, AuthTestCommandArgs, SetupCommandArgs,
    SetupRuntimeContext,
};
pub use self::config::{
    run_bandwidth_command, run_update_command, BandwidthCommandArgs, UpdateCommandArgs,
};
pub use self::disks::{run_disks_command, DisksCommandArgs};
pub use self::ignore::{
    run_analyze_root_command, run_ignore_command, AnalyzeRootArgs, IgnoreCommandArgs,
};
pub use self::metrics::{run_metrics_command, MetricsCommandArgs};
pub use self::mount_adopt::{
    run_adopt_command, run_badges_command, run_cache_command, run_make_online_only_command,
    run_query_badges_command, run_restore_local_command, AdoptArgs, BadgesCommandArgs,
    CacheCommandArgs, QueryBadgesArgs, SubtreePathArgs,
};
pub use self::ops::{
    run_activity_command, run_config_command, run_diagnostics_command, ActivityCommandArgs,
    ConfigCommandArgs, DiagnosticsCommandArgs,
};
pub use self::recipe::{run_recipe_command, RecipeCommandArgs};
pub use self::report::{run_report_command, ReportCommandArgs};
pub use self::roots::{
    run_deselect_subtree_command, run_include_subtree_command, run_ls_command,
    run_rename_root_command, run_roots_command, DeselectSubtreeArgs, IncludeSubtreeArgs,
    LsCommandArgs, RenameRootArgs, RootsCommandArgs,
};
pub use self::service::{
    run_circuit_breaker_command, run_conflicts_command, run_recovery_command, run_restore_command,
    run_service_command, CircuitBreakerArgs, ConflictsCommandArgs, RecoveryCommandArgs,
    RestoreCommandArgs, ServiceCommandArgs, ServiceRuntimeContext,
};
pub use self::share::{
    run_open_web_command, run_share_command, run_share_link_command, OpenWebArgs, ShareCommandArgs,
    ShareLinkArgs,
};
pub use self::split::{run_restore_split, RestoreSplitArgs};
pub use self::status::{print_status, run_health_check, run_status_command, StatusCommandArgs};
pub use self::sync_ops::{
    run_cloud_here_command, run_pin_command, run_refresh_command, run_sync_command,
    run_unsync_command, CloudHereArgs, PinPathsArgs, RefreshPathsArgs, UnsyncPathsArgs,
};

pub(crate) const LONG_IPC_TIMEOUT: Duration = Duration::from_secs(600);

// ============================================================================
// Shared CLI Args & ValueEnums
// ============================================================================

#[derive(Args, Debug)]
pub struct OutputArgs {
    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct TargetRootArgs {
    /// Optional sync_root ID to target (defaults to all enabled roots)
    #[arg(long)]
    pub root_id: Option<i64>,

    /// Optional local file or folder paths (or `file://` URIs) for a targeted refresh
    #[arg(allow_hyphen_values = true)]
    pub paths: Vec<String>,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    pub notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKindArg {
    Native,
    Cli,
    Ccg,
    Jwt,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubjectTypeArg {
    Enterprise,
    User,
}

impl From<SubjectTypeArg> for BoxSubjectType {
    fn from(arg: SubjectTypeArg) -> Self {
        match arg {
            SubjectTypeArg::Enterprise => Self::Enterprise,
            SubjectTypeArg::User => Self::User,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloudPresetCliArg {
    Standard,
    #[value(alias = "govcloud")]
    GovCloud,
}

impl From<CloudPresetCliArg> for BoxCloudPreset {
    fn from(arg: CloudPresetCliArg) -> Self {
        match arg {
            CloudPresetCliArg::Standard => Self::Standard,
            CloudPresetCliArg::GovCloud => Self::GovCloud,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncModeCliArg {
    #[value(alias = "active", alias = "active_two_way")]
    ActiveTwoWay,
    #[value(alias = "clone", alias = "low_freq_clone")]
    LowFreqClone,
    #[value(alias = "online", alias = "online_only")]
    OnlineOnly,
    #[value(
        alias = "backup",
        alias = "backup-only",
        alias = "backup_only",
        alias = "backup_upload_only"
    )]
    BackupUploadOnly,
}

impl From<SyncModeCliArg> for SyncMode {
    fn from(arg: SyncModeCliArg) -> Self {
        match arg {
            SyncModeCliArg::ActiveTwoWay => Self::ActiveTwoWay,
            SyncModeCliArg::LowFreqClone => Self::LowFreqClone,
            SyncModeCliArg::OnlineOnly => Self::OnlineOnly,
            SyncModeCliArg::BackupUploadOnly => Self::BackupUploadOnly,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirtyPolicyCliArg {
    #[value(alias = "abort-if-dirty", alias = "abort_if_dirty")]
    Abort,
    #[value(alias = "upload-dirty-then-remove", alias = "upload_dirty_then_remove")]
    Upload,
    #[value(alias = "discard-local-edits", alias = "discard_local_edits")]
    Discard,
}

impl From<DirtyPolicyCliArg> for DeselectDirtyPolicyDto {
    fn from(arg: DirtyPolicyCliArg) -> Self {
        match arg {
            DirtyPolicyCliArg::Abort => Self::AbortIfDirty,
            DirtyPolicyCliArg::Upload => Self::UploadDirtyThenRemove,
            DirtyPolicyCliArg::Discard => Self::DiscardLocalEdits,
        }
    }
}

#[allow(clippy::enum_variant_names)]
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictChoiceCliArg {
    #[value(alias = "local", alias = "keep_local")]
    KeepLocal,
    #[value(alias = "box", alias = "remote", alias = "keep_box")]
    KeepBox,
    #[value(alias = "both", alias = "keep_both")]
    KeepBoth,
}

impl From<ConflictChoiceCliArg> for ConflictResolutionDto {
    fn from(arg: ConflictChoiceCliArg) -> Self {
        match arg {
            ConflictChoiceCliArg::KeepLocal => Self::KeepLocal,
            ConflictChoiceCliArg::KeepBox => Self::KeepBox,
            ConflictChoiceCliArg::KeepBoth => Self::KeepBoth,
        }
    }
}

// ============================================================================
// Shared CLI Helpers
// ============================================================================

pub(crate) fn resolve_abs_path(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

pub(crate) fn decode_and_resolve_cli_path(
    raw: &str,
    real_home: Option<&RealUserHome>,
) -> Result<PathBuf> {
    let decoded = decode_cli_path_or_file_uri(raw, real_home).map_err(|e| anyhow::anyhow!(e))?;
    resolve_abs_path(&decoded)
}

pub(crate) async fn run_ipc_command(
    paths: &AppPaths,
    req: IpcRequest,
    as_json: bool,
) -> Result<()> {
    let sock = paths.socket_path();
    let resp = IpcClient::send(&sock, &req)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(resp, IpcResponse::Error { .. }) {
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::Status(status)) => {
            status::print_status(&status);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::Ack { message, status }) => {
            println!("{message}");
            status::print_status(&status);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::Pong { pid }) => {
            println!("OpenBoxSync daemon alive (PID {pid})");
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::HydrationStatus(dto)) => {
            mount_adopt::print_hydration_status(&dto);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::HydrationCacheEmptied {
            evicted_blocks,
            evicted_bytes,
            hydration,
        }) => {
            println!(
                "Purged {evicted_blocks} clean cache block(s) ({evicted_bytes} bytes reclaimed)."
            );
            mount_adopt::print_hydration_status(&hydration);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::PathBadges(entries)) => {
            mount_adopt::print_path_badges(&entries);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::BadgesStatus(dto)) => {
            mount_adopt::print_badges_status(&dto);
            Ok(())
        }
        IpcResponse::Ok(other) => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
        IpcResponse::Error { code, message } => {
            bail!("daemon error [{code}]: {message}");
        }
    }
}

pub(crate) fn resolve_current_executable() -> Result<PathBuf> {
    if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(appimage));
    }
    let exe = std::env::current_exe()
        .context("failed to determine current OpenBoxSync executable path")?;
    if openboxsync_core::startup::is_runtime_copy_executable(&exe, None) {
        bail!(
            "cannot use ephemeral runtime copy '{}' as a permanent executable target",
            exe.display()
        );
    }
    Ok(exe)
}

pub(crate) fn build_offline_box_client(
    paths: &AppPaths,
    api_base_url: &str,
    upload_base_url: &str,
) -> Result<BoxApiClient> {
    let provider = resolve_auth_provider(paths).ok_or_else(|| {
        anyhow::anyhow!(
            "Box authentication is not configured in {}; run `openboxsync auth-test --login` (or `--provider ccg` / `--provider jwt`) first",
            paths.root().display()
        )
    })?;
    let (eff_api, eff_up) = resolve_configured_api_urls(paths, api_base_url, upload_base_url);
    let cfg = BoxApiConfig {
        api_base_url: eff_api,
        upload_base_url: eff_up,
        ..BoxApiConfig::default()
    };
    Ok(BoxApiClient::new(provider, cfg)?)
}

pub(crate) async fn fetch_box_folder_name_or_fallback(
    paths: &AppPaths,
    api_base_url: &str,
    upload_base_url: &str,
    box_folder_id: &str,
    local_dir: &Path,
) -> String {
    if box_folder_id == "0" {
        return "Box".to_string();
    }
    if let Ok(client) = build_offline_box_client(paths, api_base_url, upload_base_url) {
        if let Ok(info) = client.get_folder_info(box_folder_id).await {
            if !info.name.trim().is_empty() {
                return info.name;
            }
        }
    }
    local_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Box")
        .to_string()
}

pub(crate) fn offline_root_summary(store: &StateStore, r: &SyncRoot) -> RootStatusSummary {
    let mut excluded_rel_paths = Vec::new();
    let mut excluded_box_ids = Vec::new();
    if let Ok(rules) = store.list_exclusion_rules(r.id) {
        for rule in rules {
            match rule.rule_type {
                ExclusionRuleType::RelPath => excluded_rel_paths.push(rule.pattern),
                ExclusionRuleType::BoxItemId => excluded_box_ids.push(rule.pattern),
                ExclusionRuleType::Glob => {}
            }
        }
    }
    let scan_priority = store
        .get_root_scan_priority(r.id)
        .unwrap_or(openboxsync_core::db::RootScanPriority::Normal);
    let backup_delete_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_backup_delete_policy(r.id)
                .unwrap_or(openboxsync_core::db::BackupDeletePolicy::MirrorWithGuard)
                .as_meta_string(),
        )
    } else {
        None
    };
    let oversized_file_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_oversized_file_policy(r.id)
                .unwrap_or_default()
                .as_meta_string(),
        )
    } else {
        None
    };
    let incompatible_name_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_incompatible_name_policy(r.id)
                .unwrap_or_default()
                .as_meta_string()
                .to_string(),
        )
    } else {
        None
    };
    let backup_progress = if matches!(
        r.sync_mode,
        SyncMode::BackupUploadOnly | SyncMode::LowFreqClone
    ) {
        openboxsync_core::reconciler::read_backup_checkpoint_progress(store, r.id)
    } else {
        None
    };
    RootStatusSummary {
        id: r.id,
        box_folder_id: r.box_folder_id.clone(),
        name: r.name.clone(),
        sync_mode: r.sync_mode,
        effective_path: effective_sync_root_path(r).display().to_string(),
        enabled: r.enabled,
        watched_by_inotify: false,
        tracked_items: store.count_tracked_items_for_root(r.id).unwrap_or(0),
        last_full_scan_at: r.last_full_scan_at.clone(),
        scan_priority,
        backup_delete_policy,
        oversized_file_policy,
        incompatible_name_policy,
        backup_progress,
        excluded_rel_paths,
        excluded_box_ids,
    }
}

pub(crate) fn resolve_root_by_id_or_path(
    paths: &AppPaths,
    system_mode: bool,
    raw: &str,
) -> Result<SyncRoot> {
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let trimmed = raw.trim();
    if let Ok(id) = trimmed.parse::<i64>() {
        if let Some(root) = store.get_sync_root(id)? {
            return Ok(root);
        }
    }
    let target = normalize_lexical_path(Path::new(trimmed));
    for root in store.list_sync_roots()? {
        if normalize_lexical_path(effective_sync_root_path(&root)) == target
            || normalize_lexical_path(Path::new(&root.local_path)) == target
        {
            return Ok(root);
        }
    }
    bail!("sync root '{trimmed}' not found")
}

pub(crate) fn resolve_subtree_root_and_rel(
    paths: &AppPaths,
    system_mode: bool,
    explicit_root_id: Option<i64>,
    raw_path: &str,
) -> Result<(SyncRoot, String)> {
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let roots = store.list_sync_roots()?;
    let trimmed = raw_path.trim();

    if let Some(rid) = explicit_root_id {
        let root = roots
            .into_iter()
            .find(|r| r.id == rid)
            .ok_or_else(|| anyhow::anyhow!("Sync root #{rid} not found"))?;
        let eff = normalize_lexical_path(effective_sync_root_path(&root));
        let p = Path::new(trimmed);
        let rel = if p.is_absolute() {
            let norm_p = normalize_lexical_path(p);
            norm_p
                .strip_prefix(&eff)
                .ok()
                .and_then(|s| s.to_str())
                .map(normalize_rel_path)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Path '{}' is not a strict subpath inside sync root '{}' ({})",
                        trimmed,
                        root.name,
                        eff.display()
                    )
                })?
        } else {
            normalize_rel_path(trimmed)
        };
        if rel.is_empty() {
            bail!("subtree relative path cannot be empty; use `openboxsync roots remove` to deselect an entire root");
        }
        return Ok((root, rel));
    }

    let candidate = if Path::new(trimmed).is_absolute() {
        normalize_lexical_path(Path::new(trimmed))
    } else {
        normalize_lexical_path(&std::env::current_dir()?.join(trimmed))
    };

    let matched = roots
        .into_iter()
        .filter_map(|r| {
            let eff = normalize_lexical_path(effective_sync_root_path(&r));
            candidate
                .strip_prefix(&eff)
                .ok()
                .and_then(|s| s.to_str())
                .map(normalize_rel_path)
                .filter(|s| !s.is_empty())
                .map(|rel| (eff.as_os_str().len(), r, rel))
        })
        .max_by_key(|(depth, _, _)| *depth);

    match matched {
        Some((_, root, rel)) => Ok((root, rel)),
        None => bail!(
            "Path '{trimmed}' is not a strict subpath inside any configured sync root (or pass `--root-id <ID>`)"
        ),
    }
}

pub(crate) fn resolve_conflict_box_id(
    paths: &AppPaths,
    system_mode: bool,
    target: &str,
) -> Result<String> {
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let trimmed = target.trim();
    let conflicts = store.list_all_tracked_items_by_state(SyncState::ConflictPendingUser)?;
    if let Some(exact_id) = conflicts.iter().find(|c| c.box_id == trimmed) {
        return Ok(exact_id.box_id.clone());
    }
    let norm_rel = normalize_rel_path(trimmed);
    if let Some(by_rel) = conflicts.iter().find(|c| c.rel_path == norm_rel) {
        return Ok(by_rel.box_id.clone());
    }
    if Path::new(trimmed).is_absolute() {
        let norm_abs = normalize_lexical_path(Path::new(trimmed));
        let roots = store.list_sync_roots()?;
        for c in &conflicts {
            if let Some(r) = roots.iter().find(|r| r.id == c.sync_root_id) {
                let full = normalize_lexical_path(&effective_sync_root_path(r).join(&c.rel_path));
                if full == norm_abs {
                    return Ok(c.box_id.clone());
                }
            }
        }
    }
    Ok(trimmed.to_string())
}

pub(crate) fn handle_root_ipc_response(resp: IpcResponse, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(
            resp,
            IpcResponse::Error { .. } | IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { .. })
        ) {
            bail!("operation returned an error or dirty-file block");
        }
        return Ok(());
    }
    match resp {
        IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
            println!(
                "Updated sync root #{} '{}' (mode={}, path={})",
                root.id,
                root.name,
                root.sync_mode.as_str(),
                root.effective_path
            );
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
            println!("{message}");
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            bail!(
                "refusing to remove '{}' while {} unsynced local file(s) exist (pass `--dirty-policy upload` or `--dirty-policy discard`): {}",
                rel_path_prefix,
                dirty_paths.len(),
                dirty_paths.join(", ")
            );
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
    }
}
