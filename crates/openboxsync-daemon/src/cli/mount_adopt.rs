//! Hydration cache (`cache`), file-manager badges (`badges`, `query-badges`),
//! in-place folder adoption (`adopt`), and Online-Only subtree transitions
//! (`make-online-only`, `restore-local`).

use super::status::print_status;
use super::sync_ops::{
    build_cli_notifier, display_item_name, format_dirty_blocked_message,
    format_friendly_daemon_error, notify_cli_ipc_error, send_ipc_with_delayed_notice,
    DelayedNotice,
};
use super::{
    decode_and_resolve_cli_path, resolve_abs_path, run_ipc_command, OutputArgs, LONG_IPC_TIMEOUT,
};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use openboxsync_core::adopt::{
    AdoptionAction, AdoptionPlan, AdoptionPolicyPreset, AdoptionPreview, AdoptionReport,
    AdoptionScanOptions,
};
use openboxsync_core::badges::{
    install_file_manager_badges, query_file_manager_badges_status, uninstall_file_manager_badges,
    BadgesInstallOptions,
};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{
    is_socket_alive, AdoptionJobState, BadgesStatusDto, HydrationStatusDto, IpcClient, IpcPayload,
    IpcRequest, IpcResponse, PathBadgeEntry,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{effective_sync_root_path, validate_cache_path_not_in_sync_roots};
use openboxsync_core::UNOFFICIAL_NOTICE;
use openboxsync_daemon::notifications::NotificationUrgency;
use std::path::{Path, PathBuf};
use std::time::Duration;

// ============================================================================
// 1. `openboxsync cache status|set|move|empty`
// ============================================================================

#[derive(Args, Debug)]
pub struct CacheCommandArgs {
    #[command(subcommand)]
    pub action: CacheSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum CacheSubcommand {
    /// Display hydration cache location, limits, and live disk usage
    Status(OutputArgs),
    /// Update Max Cache Size, Idle Clean-Up Timeout, or Thumbnailer Guard threshold
    Set(CacheSetArgs),
    /// Move the hydration cache directory to another path or drive outside sync roots
    Move(CacheMoveArgs),
    /// Immediately purge all closed clean unpinned blocks back to 0 B (keeping dirty & pinned files safe)
    #[command(alias = "purge", alias = "clear")]
    Empty(OutputArgs),
}

#[derive(Args, Debug)]
pub struct CacheSetArgs {
    /// Maximum clean cache size in bytes (mutually exclusive with --max-mb / --max-gb)
    #[arg(long, conflicts_with_all = ["max_mb", "max_gb"])]
    pub max_bytes: Option<u64>,

    /// Maximum clean cache size in MiB
    #[arg(long, conflicts_with_all = ["max_bytes", "max_gb"])]
    pub max_mb: Option<u64>,

    /// Maximum clean cache size in GiB
    #[arg(long, conflicts_with_all = ["max_bytes", "max_mb"])]
    pub max_gb: Option<u64>,

    /// Idle clean-up timeout in seconds (sweeps unused clean blocks to 0 B after this idle duration)
    #[arg(long)]
    pub idle_evict_secs: Option<u64>,

    /// Unpinned file size threshold in bytes above which background thumbnailers/indexers are blocked
    #[arg(long)]
    pub thumbnailer_guard_bytes: Option<u64>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct CacheMoveArgs {
    /// New absolute directory path for the hydration cache (must not overlap any sync folder)
    pub new_path: PathBuf,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

fn print_offline_cache_status(paths: &AppPaths, as_json: bool) -> Result<()> {
    paths.ensure_dirs()?;
    let store = StateStore::open_in_app_paths(paths)?;
    let settings = store.load_hydration_settings(paths)?;
    let default_dir = paths.default_hydration_cache_dir();
    let dto = HydrationStatusDto {
        is_default_cache_dir: settings.cache_dir == default_dir,
        cache_dir: settings.cache_dir.display().to_string(),
        default_cache_dir: default_dir.display().to_string(),
        max_cache_bytes: settings.max_cache_bytes,
        idle_evict_secs: settings.idle_evict_secs,
        thumbnailer_guard_bytes: settings.thumbnailer_guard_bytes,
        clean_block_count: 0,
        clean_cache_bytes: 0,
        active_read_blocks: 0,
        dirty_file_count: store.count_dirty_staging_files()?.max(0) as usize,
        dirty_locked_bytes: 0,
        pinned_file_count: store.count_pinned_items()?.max(0) as usize,
        pinned_bytes: 0,
        mounted_online_only_roots: 0,
    };
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&IpcResponse::Ok(IpcPayload::HydrationStatus(dto)))?
        );
    } else {
        print_hydration_status(&dto);
    }
    Ok(())
}

pub async fn run_cache_command(paths: &AppPaths, args: CacheCommandArgs) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_alive = is_socket_alive(&sock).await;

    match args.action {
        CacheSubcommand::Status(out) => {
            if daemon_alive {
                return run_ipc_command(paths, IpcRequest::GetHydrationStatus, out.json).await;
            }
            print_offline_cache_status(paths, out.json)
        }
        CacheSubcommand::Set(set_args) => {
            let requested_max = set_args
                .max_bytes
                .or_else(|| set_args.max_mb.map(|mb| mb.saturating_mul(1024 * 1024)))
                .or_else(|| {
                    set_args
                        .max_gb
                        .map(|gb| gb.saturating_mul(1024 * 1024 * 1024))
                });
            if requested_max.is_none()
                && set_args.idle_evict_secs.is_none()
                && set_args.thumbnailer_guard_bytes.is_none()
            {
                bail!(
                    "pass at least one setting to update (--max-bytes/--max-mb/--max-gb, --idle-evict-secs, or --thumbnailer-guard-bytes)"
                );
            }

            if daemon_alive {
                let current = match IpcClient::send(&sock, &IpcRequest::GetHydrationStatus).await? {
                    IpcResponse::Ok(IpcPayload::HydrationStatus(dto)) => dto,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected hydration status payload: {other:?}"),
                };
                let max_cache_bytes = requested_max.unwrap_or(current.max_cache_bytes);
                let idle_evict_secs = set_args.idle_evict_secs.unwrap_or(current.idle_evict_secs);
                return run_ipc_command(
                    paths,
                    IpcRequest::UpdateHydrationSettings {
                        max_cache_bytes,
                        idle_evict_secs,
                        thumbnailer_guard_bytes: set_args.thumbnailer_guard_bytes,
                    },
                    set_args.json,
                )
                .await;
            }

            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let mut next = store.load_hydration_settings(paths)?;
            if let Some(m) = requested_max {
                next.max_cache_bytes = m;
            }
            if let Some(secs) = set_args.idle_evict_secs {
                next.idle_evict_secs = secs;
            }
            if let Some(gb) = set_args.thumbnailer_guard_bytes {
                next.thumbnailer_guard_bytes = gb;
            }
            store.save_hydration_settings(paths, &next)?;
            print_offline_cache_status(paths, set_args.json)
        }
        CacheSubcommand::Move(mv) => {
            if daemon_alive {
                return run_ipc_command(
                    paths,
                    IpcRequest::MoveHydrationCache {
                        new_cache_dir: mv.new_path.display().to_string(),
                    },
                    mv.json,
                )
                .await;
            }
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let roots = store.list_sync_roots()?;
            validate_cache_path_not_in_sync_roots(&mv.new_path, paths, &roots)?;
            std::fs::create_dir_all(&mv.new_path)?;
            let mut next = store.load_hydration_settings(paths)?;
            next.cache_dir = mv.new_path;
            store.save_hydration_settings(paths, &next)?;
            print_offline_cache_status(paths, mv.json)
        }
        CacheSubcommand::Empty(out) => {
            run_ipc_command(paths, IpcRequest::EmptyHydrationCache, out.json).await
        }
    }
}

pub(super) fn print_hydration_status(dto: &HydrationStatusDto) {
    println!("OpenBoxSync Hydration Cache ({UNOFFICIAL_NOTICE})");
    println!(
        "  Cache Location:    {} ({})",
        dto.cache_dir,
        if dto.is_default_cache_dir {
            "default portable"
        } else {
            "custom"
        }
    );
    println!("  Max Cache Size:    {} bytes", dto.max_cache_bytes);
    println!("  Idle Evict Timeout:{}s", dto.idle_evict_secs);
    println!(
        "  Clean Cache Used:  {} bytes ({} block(s), active_readers={}, 0 B when idle)",
        dto.clean_cache_bytes, dto.clean_block_count, dto.active_read_blocks
    );
    println!(
        "  Pinned Offline:    {} bytes ({} file(s))",
        dto.pinned_bytes, dto.pinned_file_count
    );
    println!(
        "  Dirty Unsynced:    {} bytes ({} locked file(s))",
        dto.dirty_locked_bytes, dto.dirty_file_count
    );
    println!("  Mounted FUSE Roots:{}", dto.mounted_online_only_roots);
}

// ============================================================================
// 2. `openboxsync query-badges` & `openboxsync badges install|uninstall|status`
// ============================================================================

#[derive(Args, Debug)]
pub struct QueryBadgesArgs {
    /// One or more local file or folder paths (or `file://` URIs) to inspect
    #[arg(required = true, allow_hyphen_values = true)]
    pub paths: Vec<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct BadgesCommandArgs {
    #[command(subcommand)]
    pub action: BadgesSubcommand,

    /// Internal test override for RealUserHome (used by isolated integration tests)
    #[arg(long, hide = true, global = true)]
    pub real_home_override: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum BadgesSubcommand {
    /// Install opt-in file manager status badges & context menus (Dolphin, Nautilus, Nemo, Caja, Thunar)
    Install(BadgesInstallArgs),
    /// Cleanly remove all OpenBoxSync file manager badge plugins, icons, and context menus
    Uninstall(BadgesUninstallArgs),
    /// Show current file manager badge & context menu installation status
    Status(OutputArgs),
}

#[derive(Args, Debug)]
pub struct BadgesInstallArgs {
    /// Optional path to a compiled `openboxsync-dolphin-badges.so` KF6 KOverlayIconPlugin binary
    #[arg(long)]
    pub dolphin_plugin_so: Option<PathBuf>,

    /// Skip best-effort desktop service-menu cache refresh (`kbuildsycoca6` / Explorer `SHChangeNotify`)
    #[arg(long)]
    pub no_refresh_caches: bool,

    /// Install integrations for all supported Linux file managers (instead of only detected ones)
    #[arg(long)]
    pub all: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct BadgesUninstallArgs {
    /// Skip best-effort desktop service-menu cache refresh (`kbuildsycoca6` / Explorer `SHChangeNotify`)
    #[arg(long)]
    pub no_refresh_caches: bool,

    /// Also cleanly unregister all configured Online-Only cloud sync roots (`CfUnregisterSyncRoot` on Windows / `fusermount3 -uz` on Linux)
    #[arg(long)]
    pub unregister_cloud_roots: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_query_badges_command(paths: &AppPaths, args: QueryBadgesArgs) -> Result<()> {
    let real_home = RealUserHome::resolve().ok();
    let mut norm_paths = Vec::with_capacity(args.paths.len());
    for raw in &args.paths {
        let abs = decode_and_resolve_cli_path(raw, real_home.as_ref())?;
        norm_paths.push(abs.display().to_string());
    }
    run_ipc_command(
        paths,
        IpcRequest::QueryPathBadges { paths: norm_paths },
        args.json,
    )
    .await
}

pub async fn run_badges_command(paths: &AppPaths, args: BadgesCommandArgs) -> Result<()> {
    let sock = paths.socket_path();
    let use_daemon_ipc = args.real_home_override.is_none() && is_socket_alive(&sock).await;

    let real_home = match args.real_home_override {
        Some(ref custom) => RealUserHome::from_path(custom),
        None => RealUserHome::resolve()?,
    };
    let current_exec = std::env::var_os("APPIMAGE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::current_exe().ok());

    match args.action {
        BadgesSubcommand::Status(out) => {
            if use_daemon_ipc {
                return run_ipc_command(paths, IpcRequest::GetBadgesStatus, out.json).await;
            }
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let dto = query_file_manager_badges_status(Some(&store), paths, &real_home);
            if out.json {
                println!("{}", serde_json::to_string_pretty(&dto)?);
            } else {
                print_badges_status(&dto);
            }
            Ok(())
        }
        BadgesSubcommand::Install(inst) => {
            if use_daemon_ipc
                && inst.dolphin_plugin_so.is_none()
                && !inst.no_refresh_caches
                && !inst.all
            {
                return run_ipc_command(
                    paths,
                    IpcRequest::SetFileManagerBadges { enabled: true },
                    inst.json,
                )
                .await;
            }
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let exec_path = current_exec.context("cannot resolve current executable path")?;
            let rep = install_file_manager_badges(
                Some(&store),
                paths,
                &real_home,
                &exec_path,
                &BadgesInstallOptions {
                    refresh_desktop_caches: !inst.no_refresh_caches,
                    dolphin_plugin_so_override: inst.dolphin_plugin_so,
                    install_all_targets: inst.all,
                },
            )?;
            if inst.json {
                println!("{}", serde_json::to_string_pretty(&rep.status)?);
            } else {
                println!(
                    "Installed OpenBoxSync file manager badges ({} file(s) written).",
                    rep.written_files.len()
                );
                print_badges_status(&rep.status);
            }
            Ok(())
        }
        BadgesSubcommand::Uninstall(uninst) => {
            if uninst.unregister_cloud_roots {
                paths.ensure_dirs()?;
                let store = StateStore::open_in_app_paths(paths)?;
                if let Ok(roots) = store.list_sync_roots() {
                    let mut online_roots: Vec<_> = roots
                        .into_iter()
                        .filter(|r| r.sync_mode == SyncMode::OnlineOnly)
                        .collect();
                    online_roots.sort_by(|a, b| {
                        effective_sync_root_path(b)
                            .components()
                            .count()
                            .cmp(&effective_sync_root_path(a).components().count())
                    });
                    for r in online_roots {
                        let mp = effective_sync_root_path(&r);
                        let _ = openboxsync_core::startup::unmount_fuse_mountpoint(mp);
                    }
                }
            }
            if use_daemon_ipc && !uninst.no_refresh_caches {
                return run_ipc_command(
                    paths,
                    IpcRequest::SetFileManagerBadges { enabled: false },
                    uninst.json,
                )
                .await;
            }
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let rep = uninstall_file_manager_badges(
                Some(&store),
                paths,
                &real_home,
                !uninst.no_refresh_caches,
            )?;
            if uninst.json {
                println!("{}", serde_json::to_string_pretty(&rep.status)?);
            } else {
                println!(
                    "Removed OpenBoxSync file manager badges ({} file(s) removed).",
                    rep.removed_files.len()
                );
                print_badges_status(&rep.status);
            }
            Ok(())
        }
    }
}

pub(super) fn print_path_badges(entries: &[PathBadgeEntry]) {
    for entry in entries {
        println!(
            "{}\tstatus={}\tpinned={}\tmode={:?}\tis_dir={}",
            entry.path,
            entry.status.as_str(),
            entry.pinned,
            entry.sync_mode,
            entry.is_dir
        );
    }
}

pub(super) fn print_badges_status(dto: &BadgesStatusDto) {
    println!("OpenBoxSync File Manager Badges ({UNOFFICIAL_NOTICE})");
    println!("  Enabled:           {}", dto.enabled);
    println!("  Real User Home:    {}", dto.real_user_home);
    println!("  Daemon Socket:     {}", dto.socket_path);
    println!(
        "  Dolphin KF6 .so:   {}",
        dto.dolphin_plugin_binary_installed
    );
    for t in &dto.targets {
        let state_lbl = if t.installed && t.ready {
            "ready"
        } else if t.installed {
            "installed"
        } else if t.detected {
            "detected, not installed"
        } else {
            "not detected"
        };
        println!("  - [{state_lbl}] {}", t.label);
        if (t.installed || t.detected) && t.note.is_some() {
            if let Some(ref note) = t.note {
                println!("      {note}");
            }
        }
    }
}

// ============================================================================
// 3. `openboxsync adopt`, `make-online-only`, `restore-local`
// ============================================================================

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptionPolicyArg {
    #[value(alias = "smart", alias = "recommended")]
    SmartRecommended,
    #[value(alias = "cloud")]
    CloudAuthoritative,
    #[value(alias = "local")]
    LocalAuthoritative,
    #[value(alias = "keep-both")]
    SafeKeepBoth,
}

impl From<AdoptionPolicyArg> for AdoptionPolicyPreset {
    fn from(arg: AdoptionPolicyArg) -> Self {
        match arg {
            AdoptionPolicyArg::SmartRecommended => Self::SmartRecommended,
            AdoptionPolicyArg::CloudAuthoritative => Self::CloudAuthoritative,
            AdoptionPolicyArg::LocalAuthoritative => Self::LocalAuthoritative,
            AdoptionPolicyArg::SafeKeepBoth => Self::SafeKeepBoth,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptionModeArg {
    #[value(alias = "active")]
    ActiveTwoWay,
    #[value(alias = "clone")]
    LowFreqClone,
}

impl From<AdoptionModeArg> for SyncMode {
    fn from(arg: AdoptionModeArg) -> Self {
        match arg {
            AdoptionModeArg::ActiveTwoWay => Self::ActiveTwoWay,
            AdoptionModeArg::LowFreqClone => Self::LowFreqClone,
        }
    }
}

#[derive(Args, Debug)]
pub struct AdoptArgs {
    /// Existing local directory to adopt in-place (e.g. a migrated Box Sync folder)
    pub dir: PathBuf,

    /// Target Box folder ID (e.g. "0" for All Files, or a specific folder ID)
    #[arg(long)]
    pub box_folder_id: String,

    /// Perform a read-only pre-flight scan without modifying disk, SQLite, or Box
    #[arg(long)]
    pub dry_run: bool,

    /// Bulk resolution policy preset (`smart-recommended`, `cloud-authoritative`, `local-authoritative`, `safe-keep-both`)
    #[arg(long, value_enum, default_value_t = AdoptionPolicyArg::SmartRecommended)]
    pub policy: AdoptionPolicyArg,

    /// Sync mode for the adopted folder (`active-two-way` or `low-freq-clone`)
    #[arg(long, value_enum, default_value_t = AdoptionModeArg::ActiveTwoWay)]
    pub mode: AdoptionModeArg,

    /// Optional display name for the sync root (defaults to the Box folder name)
    #[arg(long)]
    pub name: Option<String>,

    /// Also crawl and download remote Box folders/subdirectories absent from this local directory (excluded at all depths by default)
    #[arg(long)]
    pub include_absent_folders: bool,

    /// Exclude all remaining cloud-only items (files/folders only on Box) unless explicitly overridden
    #[arg(long)]
    pub exclude_cloud_only: bool,

    /// Per-item action override in `KEY=ACTION` form (repeatable; e.g. `--override notes.txt=use_local`)
    #[arg(long = "override", value_name = "KEY=ACTION")]
    pub overrides: Vec<String>,

    /// Explicitly confirm deleting >50 cloud-only files when overridden with `delete_from_box`
    #[arg(long)]
    pub confirm_mass_remote_delete: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct SubtreePathArgs {
    /// Local path (or `file://` URI) of the target subfolder
    #[arg(allow_hyphen_values = true)]
    pub path: String,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    pub notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

const ADOPTION_JOB_POLL_INTERVAL: Duration = Duration::from_millis(350);

async fn poll_adoption_job(
    sock: &Path,
    start_req: &IpcRequest,
    print_progress: bool,
) -> Result<IpcResponse> {
    let start_resp = IpcClient::send(sock, start_req)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
    let mut state = match start_resp {
        IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => *job,
        IpcResponse::Error { code, message } => return Ok(IpcResponse::Error { code, message }),
        IpcResponse::Ok(other) => bail!("unexpected start adoption response payload: {other:?}"),
    };

    let job_id = state.job_id().to_string();
    let mut last_line = String::new();

    loop {
        match state {
            AdoptionJobState::Running { progress, .. } => {
                if print_progress {
                    let line = format!("[{}s] {}", progress.elapsed_secs, progress.message);
                    if line != last_line {
                        eprintln!("{line}");
                        last_line = line;
                    }
                }
            }
            AdoptionJobState::ScanCompleted { preview, .. } => {
                return Ok(IpcResponse::Ok(IpcPayload::AdoptionPreview(preview)));
            }
            AdoptionJobState::ExecuteCompleted { report, status, .. } => {
                return Ok(IpcResponse::Ok(IpcPayload::AdoptionCompleted {
                    report,
                    status,
                }));
            }
            AdoptionJobState::Failed { code, message, .. } => {
                return Ok(IpcResponse::Error { code, message });
            }
            AdoptionJobState::Cancelled { .. } => {
                return Ok(IpcResponse::Error {
                    code: "cancelled".to_string(),
                    message: "Adoption operation was cancelled".to_string(),
                });
            }
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = IpcClient::send(
                    sock,
                    &IpcRequest::CancelAdoptionJob {
                        job_id: job_id.clone(),
                    },
                )
                .await;
                return Ok(IpcResponse::Error {
                    code: "cancelled".to_string(),
                    message: "Adoption operation cancelled by user".to_string(),
                });
            }
            _ = tokio::time::sleep(ADOPTION_JOB_POLL_INTERVAL) => {}
        }

        let poll_resp = IpcClient::send(
            sock,
            &IpcRequest::GetAdoptionJob {
                job_id: Some(job_id.clone()),
            },
        )
        .await
        .with_context(|| format!("failed to poll OpenBoxSync daemon at {}", sock.display()))?;
        state = match poll_resp {
            IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => *job,
            IpcResponse::Error { code, message } => {
                return Ok(IpcResponse::Error { code, message })
            }
            IpcResponse::Ok(other) => bail!("unexpected adoption poll payload: {other:?}"),
        };
    }
}

pub async fn run_adopt_command(paths: &AppPaths, args: AdoptArgs) -> Result<()> {
    let abs_dir = resolve_abs_path(&args.dir)?;
    let options = AdoptionScanOptions {
        exclude_absent_top_folders: !args.include_absent_folders,
        ..AdoptionScanOptions::default()
    };
    let sock = paths.socket_path();

    if args.dry_run {
        let req = IpcRequest::StartAdoptionScan {
            local_dir: abs_dir.display().to_string(),
            box_folder_id: args.box_folder_id,
            options,
        };
        let resp = poll_adoption_job(&sock, &req, !args.json).await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, IpcResponse::Error { .. }) {
                bail!("daemon returned an error");
            }
            return Ok(());
        }
        match resp {
            IpcResponse::Ok(IpcPayload::AdoptionPreview(preview)) => {
                print_adoption_preview(&preview);
                Ok(())
            }
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
        }
    } else {
        let mut plan = AdoptionPlan::new(args.policy.into())
            .with_confirm_mass_remote_delete(args.confirm_mass_remote_delete)
            .with_exclude_all_cloud_only(args.exclude_cloud_only);
        for spec in &args.overrides {
            let Some((raw_key, raw_action)) = spec.rsplit_once('=') else {
                bail!("invalid --override '{spec}': expected KEY=ACTION");
            };
            let action = AdoptionAction::parse(raw_action).with_context(|| {
                format!("unknown adoption action '{raw_action}' in --override '{spec}'")
            })?;
            plan = plan.with_override(raw_key.trim(), action);
        }
        let req = IpcRequest::StartAdoptionExecute {
            local_dir: abs_dir.display().to_string(),
            box_folder_id: args.box_folder_id,
            root_name: args.name,
            sync_mode: args.mode.into(),
            local_override_path: None,
            options,
            plan,
            reuse_cached_preview: false,
        };
        let resp = poll_adoption_job(&sock, &req, !args.json).await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, IpcResponse::Error { .. }) {
                bail!("daemon returned an error");
            }
            return Ok(());
        }
        match resp {
            IpcResponse::Ok(IpcPayload::AdoptionCompleted { report, status }) => {
                print_adoption_report(&report);
                println!();
                print_status(&status);
                Ok(())
            }
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
        }
    }
}

pub async fn run_make_online_only_command(
    paths: &AppPaths,
    args: SubtreePathArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let abs_path = decode_and_resolve_cli_path(&args.path, real_home.as_ref())?;
    let item_name = display_item_name(&abs_path);
    let sock = paths.socket_path();
    let req = IpcRequest::MakeSubtreeOnlineOnly {
        path: abs_path.display().to_string(),
    };
    let progress_body = format!("Converting '{item_name}' to Online-Only (0 B)...");
    let resp = match send_ipc_with_delayed_notice(
        &sock,
        &req,
        LONG_IPC_TIMEOUT,
        DelayedNotice {
            notifier: &notifier,
            enabled: notify_enabled,
            title: "Making Online-Only...",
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
            bail!("make-online-only blocked or failed");
        }
        return Ok(());
    }
    match resp {
        IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
            println!(
                "Converted '{}' to Online-Only (0 B) (root_id={}, box_folder_id={}).",
                root.effective_path, root.id, root.box_folder_id
            );
            if notify_enabled {
                notifier
                    .notify(
                        "Made Online-Only",
                        &format!("'{item_name}' is now Online-Only (0 B)."),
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
            if notify_enabled {
                let body = format_dirty_blocked_message(&item_name, &dirty_paths, false);
                notifier
                    .notify(
                        "Could Not Make Online-Only",
                        &body,
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            bail!(
                "Cannot convert '{rel_path_prefix}' to Online-Only because {} unsynced local file(s) exist:\n  - {}",
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Error { code, message } => {
            if notify_enabled {
                let body = format_friendly_daemon_error(&code, &message, &item_name);
                notifier
                    .notify(
                        "Could Not Make Online-Only",
                        &body,
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

pub async fn run_restore_local_command(
    paths: &AppPaths,
    args: SubtreePathArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let abs_path = decode_and_resolve_cli_path(&args.path, real_home.as_ref())?;
    let item_name = display_item_name(&abs_path);
    let sock = paths.socket_path();
    let req = IpcRequest::RestoreSubtreeLocal {
        path: abs_path.display().to_string(),
    };
    let progress_body = format!("Restoring '{item_name}' to local offline sync...");
    let resp = match send_ipc_with_delayed_notice(
        &sock,
        &req,
        LONG_IPC_TIMEOUT,
        DelayedNotice {
            notifier: &notifier,
            enabled: notify_enabled,
            title: "Keeping Offline...",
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
            bail!("restore-local blocked or failed");
        }
        return Ok(());
    }
    match resp {
        IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
            println!(
                "Restored '{}' to local sync inside '{}' (root_id={}, tracked_items={}).",
                abs_path.display(),
                root.name,
                root.id,
                root.tracked_items
            );
            if notify_enabled {
                notifier
                    .notify(
                        "Kept Offline",
                        &format!("'{item_name}' is now kept offline (local sync restored)."),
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
            if notify_enabled {
                let body = format_dirty_blocked_message(&item_name, &dirty_paths, true);
                notifier
                    .notify("Could Not Keep Offline", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!(
                "Cannot restore '{rel_path_prefix}' to local sync because {} unsynced staged file(s) exist:\n  - {}",
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Error { code, message } => {
            if notify_enabled {
                let body = format_friendly_daemon_error(&code, &message, &item_name);
                notifier
                    .notify("Could Not Keep Offline", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

fn print_adoption_preview(preview: &AdoptionPreview) {
    println!("OpenBoxSync Folder Adoption Dry-Run Preview ({UNOFFICIAL_NOTICE})");
    println!("  Local Directory:     {}", preview.local_dir.display());
    println!("  Box Folder ID:       {}", preview.box_folder_id);
    println!(
        "  Zero-Transfer Match: {} exact, {} case-rename, {} moved ({} bytes matched, {} hashed)",
        preview.summary.exact_matches,
        preview.summary.case_rename_matches,
        preview.summary.moved_matches,
        preview.summary.zero_transfer_bytes_matched,
        preview.summary.local_files_hashed
    );
    println!(
        "  Differences:         {} modified, {} local-only, {} cloud-only",
        preview.summary.modified_items,
        preview.summary.local_only_items,
        preview.summary.cloud_only_items
    );
    println!(
        "  Absent Folders Excl: {} (use --include-absent-folders to crawl/download absent remote folders)",
        preview.summary.excluded_top_folders
    );
    if preview.bulk_copy_anomaly.detected {
        println!(
            "  WARNING:             Bulk copy timestamp reset detected ({}/{} identical files have newer local mtime); Smart Recommended defaults Modified items to Keep Both.",
            preview.bulk_copy_anomaly.local_newer_identical_files,
            preview.bulk_copy_anomaly.identical_files_checked
        );
    }
    if !preview.subfolder_summaries.is_empty() {
        println!("  Subfolder Disk Usage:");
        for sf in &preview.subfolder_summaries {
            println!(
                "    - {} (local={} B [{} file(s)], cloud={} B [{} file(s)])",
                sf.rel_path,
                sf.local_bytes,
                sf.local_file_count,
                sf.cloud_bytes,
                sf.cloud_file_count
            );
        }
    }
    let diffs: Vec<_> = preview
        .items
        .iter()
        .filter(|it| !it.match_kind.is_zero_transfer_match())
        .collect();
    if !diffs.is_empty() {
        println!("  Items Requiring Action ({}):", diffs.len());
        for it in diffs.iter().take(25) {
            println!(
                "    - [{}] {} -> recommended: {}",
                it.match_kind.label(),
                it.item_key,
                it.recommended_action.label()
            );
        }
        if diffs.len() > 25 {
            println!("    ... and {} more item(s)", diffs.len() - 25);
        }
    }
}

fn print_adoption_report(report: &AdoptionReport) {
    println!("OpenBoxSync Folder Adoption Completed ({UNOFFICIAL_NOTICE})");
    println!(
        "  Sync Root:           {} (id={}, mode={:?}, path={})",
        report.sync_root.name,
        report.sync_root.id,
        report.sync_root.sync_mode,
        effective_sync_root_path(&report.sync_root).display()
    );
    println!(
        "  Zero-Transfer:       {} adopted, {} case-renamed, {} local moves, {} remote moves",
        report.adopted_matched,
        report.case_renames_applied,
        report.local_moves_applied,
        report.remote_moves_applied
    );
    println!(
        "  Transfers/Conflicts: {} uploaded, {} downloaded, {} kept-both",
        report.uploads, report.downloads, report.conflicts_kept_both
    );
    println!(
        "  Exclusions/Deletes:  {} left-alone, {} cloud-excluded, {} absent-folders-excluded, {} local deletes, {} remote deletes",
        report.left_alone_excluded,
        report.cloud_excluded,
        report.absent_top_folders_excluded,
        report.local_deletes,
        report.remote_deletes
    );
    if !report.subfolder_summaries.is_empty() {
        println!(
            "  Subfolder Disk Usage (use `openboxsync make-online-only <PATH>` to free space):"
        );
        for sf in &report.subfolder_summaries {
            println!(
                "    - {} (local={} B, {} file(s))",
                sf.rel_path, sf.local_bytes, sf.local_file_count
            );
        }
    }
}
