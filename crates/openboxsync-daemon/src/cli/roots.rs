//! Cloud listing (`ls`), sync root management (`roots`), subtree exclusion/inclusion
//! (`deselect-subtree`, `include-subtree`), and Online-Only root renaming (`rename-root`).

use super::{
    build_offline_box_client, decode_and_resolve_cli_path, fetch_box_folder_name_or_fallback,
    handle_root_ipc_response, offline_root_summary, resolve_abs_path, resolve_root_by_id_or_path,
    resolve_subtree_root_and_rel, DirtyPolicyCliArg, SyncModeCliArg, LONG_IPC_TIMEOUT,
};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{
    clear_stale_circuit_breaker_report, is_socket_alive, BoxFolderItemDto, BoxFolderListing,
    DeselectDirtyPolicyDto, IpcClient, IpcPayload, IpcRequest, IpcResponse, RootStatusSummary,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    clear_backup_scan_checkpoint, DeselectDirtyPolicy, ReconcilePolicy, SyncEngine,
};
use openboxsync_core::startup::{
    effective_sync_root_path, initialize_sync_root, move_sync_root_local_dir, probe_fuse_available,
    MountTable, StartupEnvironment,
};
use openboxsync_core::transfers::{format_human_bytes, TransferConfig};
use openboxsync_core::UNOFFICIAL_NOTICE;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// ============================================================================
// 1. `openboxsync ls [<FOLDER_ID>] [--all] [--limit <N>] [--marker <M>] [--json]`
// ============================================================================

#[derive(Args, Debug)]
pub struct LsCommandArgs {
    /// Box folder ID to list (`"0"` = root All Files)
    #[arg(default_value = "0")]
    pub folder_id: String,

    /// Fetch all pages automatically
    #[arg(long)]
    pub all: bool,

    /// Page size per Box API call (1..=1000)
    #[arg(long, default_value_t = 200)]
    pub limit: u64,

    /// Optional pagination marker from a previous `ls` call
    #[arg(long)]
    pub marker: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_ls_command(
    paths: &AppPaths,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    args: LsCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    let limit = args.limit.clamp(1, 1000);
    let listing = if is_socket_alive(&sock).await {
        let mut entries = Vec::new();
        let mut next_marker = args.marker.clone();
        let mut total_count = None;
        loop {
            match IpcClient::send(
                &sock,
                &IpcRequest::ListBoxFolder {
                    folder_id: args.folder_id.clone(),
                    marker: next_marker.clone(),
                    limit,
                },
            )
            .await?
            {
                IpcResponse::Ok(IpcPayload::FolderListing(page)) => {
                    total_count = page.total_count.or(total_count);
                    entries.extend(page.entries);
                    next_marker = page.next_marker;
                    if !args.all || next_marker.is_none() {
                        break;
                    }
                }
                IpcResponse::Error { code, message } => {
                    bail!("failed to list Box folder [{code}]: {message}");
                }
                other => bail!("unexpected IPC payload: {other:?}"),
            }
        }
        BoxFolderListing {
            folder_id: args.folder_id.clone(),
            entries,
            next_marker,
            total_count,
        }
    } else {
        let client = build_offline_box_client(paths, api_base_url, upload_base_url)?;
        let roots = if paths.db_path().exists() {
            StateStore::open_in_app_paths_for_mode(paths, system_mode)
                .and_then(|s| s.list_sync_roots())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut entries = Vec::new();
        let mut cur_marker = args.marker.clone();
        let mut total_count = None;
        loop {
            let page = client
                .list_folder_items_page(&args.folder_id, cur_marker.as_deref(), None, limit)
                .await?;
            total_count = page.total_count.or(total_count);
            for item in page.entries {
                let matched = roots.iter().find(|r| r.box_folder_id == item.id);
                entries.push(BoxFolderItemDto {
                    id: item.id,
                    name: item.name,
                    item_type: item.item_type,
                    size: item.size.map(|v| v as i64),
                    modified_at: item.content_modified_at.or(item.modified_at),
                    selected_root_id: matched.map(|r| r.id),
                    sync_mode: matched.map(|r| r.sync_mode),
                });
            }
            cur_marker = page
                .next_marker
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty());
            if !args.all || cur_marker.is_none() {
                break;
            }
        }
        BoxFolderListing {
            folder_id: args.folder_id.clone(),
            entries,
            next_marker: cur_marker,
            total_count,
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&listing)?);
        return Ok(());
    }

    println!(
        "Box Folder {} ({} item(s){}):",
        listing.folder_id,
        listing.entries.len(),
        listing
            .next_marker
            .as_deref()
            .map(|m| format!(", next_marker={m}"))
            .unwrap_or_default()
    );
    for item in &listing.entries {
        let sz = item
            .size
            .filter(|&v| v >= 0 && item.item_type == "file")
            .map(|v| format!(" ({})", format_human_bytes(v as u64)))
            .unwrap_or_default();
        let root_tag = match (item.selected_root_id, item.sync_mode) {
            (Some(rid), Some(m)) => format!(" [synced root #{rid}: {}]", m.as_str()),
            _ => String::new(),
        };
        println!(
            "  {:7} {:>14}  {}{}{}",
            format!("[{}]", item.item_type),
            item.id,
            item.name,
            sz,
            root_tag
        );
    }
    Ok(())
}

// ============================================================================
// 2. `openboxsync roots list|add|move|remove|set-mode|...`
// ============================================================================

#[derive(Args, Debug)]
pub struct RootsCommandArgs {
    #[command(subcommand)]
    pub action: RootsSubcommand,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootPriorityCliArg {
    High,
    Normal,
    Low,
}

impl From<RootPriorityCliArg> for openboxsync_core::db::RootScanPriority {
    fn from(v: RootPriorityCliArg) -> Self {
        match v {
            RootPriorityCliArg::High => Self::High,
            RootPriorityCliArg::Normal => Self::Normal,
            RootPriorityCliArg::Low => Self::Low,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum RootsSubcommand {
    /// List configured sync roots
    List(RootsListArgs),
    /// Add or update a sync root (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
    Add(RootsAddArgs),
    /// Move or remap an existing sync root to a new local directory
    Move(RootsMoveArgs),
    /// Deselect and remove a sync root (never deletes Box cloud files)
    #[command(visible_alias = "deselect")]
    Remove(RootsRemoveArgs),
    /// Switch the sync mode of an existing sync root
    SetMode(RootsSetModeArgs),
    /// Set scheduled backup/scan priority (`high`, `normal`, or `low`) for a sync root
    SetPriority(RootsSetPriorityArgs),
    /// Set local deletion policy for a `backup-upload-only` root (`mirror`, `smart`, `smart:<MAX>:<PCT>%`, `keep-on-box`, or `limit:<N>`)
    #[command(visible_alias = "delete-policy")]
    SetDeletePolicy(RootsSetDeletePolicyArgs),
    /// Set oversized-file handling policy for a `backup-upload-only` root (`skip` default, `split` adaptive, or `split:<SIZE>` / `--part-size <SIZE>`)
    #[command(visible_alias = "oversized-policy")]
    SetOversizedPolicy(crate::cli_split::SetOversizedPolicyArgs),
    /// Set Box-incompatible filename handling policy for a `backup-upload-only` root (`skip` default, or `safe-map`)
    #[command(visible_alias = "name-policy")]
    SetNamePolicy(crate::cli_split::SetNamePolicyArgs),
}

#[derive(Args, Debug)]
pub struct RootsListArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsAddArgs {
    /// Box folder ID (`"0"` for All Files, or a specific Box folder ID)
    #[arg(long)]
    pub box_folder_id: String,

    /// Local directory path for this sync root
    #[arg(long)]
    pub path: PathBuf,

    /// Sync mode (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
    #[arg(long, value_enum, default_value_t = SyncModeCliArg::ActiveTwoWay)]
    pub mode: SyncModeCliArg,

    /// Optional display name (fetched from Box API when omitted)
    #[arg(long)]
    pub name: Option<String>,

    /// Optional secondary-drive override path
    #[arg(long)]
    pub override_path: Option<PathBuf>,

    /// Optional scheduled scan priority (`high`, `normal`, `low`) for backup/low-freq roots
    #[arg(long, value_enum, default_value_t = RootPriorityCliArg::Normal)]
    pub priority: RootPriorityCliArg,

    /// Optional deletion policy for `backup-upload-only` roots (`mirror`, `smart`, `smart:<MAX>:<PCT>%`, `keep-on-box`, `limit:<N>`, or `unlimited`)
    #[arg(long)]
    pub delete_policy: Option<String>,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsMoveArgs {
    /// Sync root ID (e.g. `1`) or current local path
    pub root: String,

    /// New local directory path
    pub new_path: PathBuf,

    /// Store `new_path` as `local_override_path` instead of replacing `local_path`
    #[arg(long)]
    pub as_override: bool,

    /// Do not move existing local files from old path to `new_path`
    #[arg(long)]
    pub no_move_files: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsRemoveArgs {
    /// Sync root ID (e.g. `1`) or local path
    pub root: String,

    /// Policy if unsynced local edits exist (`abort`, `upload`, or `discard`)
    #[arg(long, value_enum, default_value_t = DirtyPolicyCliArg::Abort)]
    pub dirty_policy: DirtyPolicyCliArg,

    /// Also delete clean local copies from disk (always ignored for `backup-upload-only` roots)
    #[arg(long)]
    pub delete_local_files: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsSetModeArgs {
    /// Sync root ID (e.g. `1`) or local path
    pub root: String,

    /// Target sync mode (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
    #[arg(value_enum)]
    pub mode: SyncModeCliArg,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsSetPriorityArgs {
    /// Sync root ID (e.g. `1`) or local path
    pub root: String,

    /// Scheduled scan priority (`high`, `normal`, or `low`)
    #[arg(value_enum)]
    pub priority: RootPriorityCliArg,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsSetDeletePolicyArgs {
    /// Sync root ID (e.g. `1`), local path, or `all` (applies to every `backup-upload-only` root)
    pub root: String,

    /// Backup deletion policy: `mirror` (default 50-file guard), `smart` (size-aware: up to 5%, max 2000 files; or `smart:<MAX>:<PCT>%`), `keep-on-box` (append-only archive), `limit:<N>` (custom delete limit), or `unlimited` (mirror all deletes to Box Trash without a file-count limit; mount safety checks stay active)
    pub policy: String,

    #[arg(long)]
    pub json: bool,
}

pub async fn run_roots_command(
    paths: &AppPaths,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    args: RootsCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    match args.action {
        RootsSubcommand::List(list_args) => {
            run_roots_list(paths, &sock, system_mode, list_args).await
        }
        RootsSubcommand::Add(add_args) => {
            run_roots_add(
                paths,
                &sock,
                system_mode,
                api_base_url,
                upload_base_url,
                add_args,
            )
            .await
        }
        RootsSubcommand::Move(mv_args) => run_roots_move(paths, &sock, system_mode, mv_args).await,
        RootsSubcommand::Remove(rm_args) => {
            run_roots_remove(
                paths,
                &sock,
                system_mode,
                api_base_url,
                upload_base_url,
                rm_args,
            )
            .await
        }
        RootsSubcommand::SetMode(sm_args) => {
            run_roots_set_mode(paths, &sock, system_mode, sm_args).await
        }
        RootsSubcommand::SetPriority(sp_args) => {
            run_roots_set_priority(paths, &sock, system_mode, sp_args).await
        }
        RootsSubcommand::SetDeletePolicy(dp_args) => {
            run_roots_set_delete_policy(paths, &sock, system_mode, dp_args).await
        }
        RootsSubcommand::SetOversizedPolicy(op_args) => {
            Box::pin(crate::cli_split::run_set_oversized_policy(
                paths,
                system_mode,
                op_args,
            ))
            .await
        }
        RootsSubcommand::SetNamePolicy(np_args) => {
            Box::pin(crate::cli_split::run_set_name_policy(
                paths,
                system_mode,
                np_args,
            ))
            .await
        }
    }
}

async fn run_roots_list(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    list_args: RootsListArgs,
) -> Result<()> {
    if is_socket_alive(sock).await {
        if let IpcResponse::Ok(IpcPayload::Status(st)) =
            IpcClient::send(sock, &IpcRequest::Status).await?
        {
            if list_args.json {
                println!("{}", serde_json::to_string_pretty(&st.roots)?);
            } else {
                print_root_summaries(&st.roots);
            }
            return Ok(());
        }
    }
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let roots = store.list_sync_roots()?;
    let summaries: Vec<RootStatusSummary> = roots
        .iter()
        .map(|r| offline_root_summary(&store, r))
        .collect();
    if list_args.json {
        println!("{}", serde_json::to_string_pretty(&summaries)?);
    } else {
        print_root_summaries(&summaries);
    }
    Ok(())
}

async fn run_roots_add(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    add_args: RootsAddArgs,
) -> Result<()> {
    let mode: SyncMode = add_args.mode.into();
    let folder_name = match add_args.name.clone() {
        Some(n) => n,
        None => {
            fetch_box_folder_name_or_fallback(
                paths,
                api_base_url,
                upload_base_url,
                &add_args.box_folder_id,
                &add_args.path,
            )
            .await
        }
    };
    if is_socket_alive(sock).await {
        let resp = IpcClient::send(
            sock,
            &IpcRequest::UpsertSyncRoot {
                box_folder_id: add_args.box_folder_id,
                name: folder_name,
                sync_mode: mode,
                local_path: add_args.path.to_string_lossy().into_owned(),
                local_override_path: add_args
                    .override_path
                    .map(|p| p.to_string_lossy().into_owned()),
            },
        )
        .await?;
        if let IpcResponse::Ok(IpcPayload::RootUpdated { ref root, .. }) = resp {
            let prio: openboxsync_core::db::RootScanPriority = add_args.priority.into();
            let del_policy = if let Some(ref raw_pol) = add_args.delete_policy {
                Some(
                    openboxsync_core::db::BackupDeletePolicy::parse(raw_pol).ok_or_else(|| {
                        anyhow::anyhow!(
                            "Invalid --delete-policy '{raw_pol}'. Use `mirror`, `smart`, `smart:<MAX>:<PCT>%`, `keep-on-box`, `limit:<N>`, or `unlimited`."
                        )
                    })?,
                )
            } else {
                None
            };
            if prio != openboxsync_core::db::RootScanPriority::Normal || del_policy.is_some() {
                if let Ok(store) = StateStore::open_in_app_paths_for_mode(paths, system_mode) {
                    if prio != openboxsync_core::db::RootScanPriority::Normal {
                        let _ = store.set_root_scan_priority(root.id, prio);
                    }
                    if let Some(pol) = del_policy {
                        let _ = store.set_root_backup_delete_policy(root.id, pol);
                    }
                }
            }
            if mode == SyncMode::BackupUploadOnly {
                let _ = IpcClient::send(
                    sock,
                    &IpcRequest::Scan {
                        root_id: Some(root.id),
                    },
                )
                .await;
            } else if mode != SyncMode::OnlineOnly {
                let _ = IpcClient::send(
                    sock,
                    &IpcRequest::SyncNow {
                        root_id: Some(root.id),
                    },
                )
                .await;
            }
        }
        return handle_root_ipc_response(resp, add_args.json);
    }

    if mode == SyncMode::OnlineOnly && !probe_fuse_available() {
        bail!(
            "{}",
            openboxsync_core::startup::online_only_unavailable_message()
        );
    }
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    if !store.is_initialized()? {
        let env = StartupEnvironment::from_host(paths.clone())?;
        store.set_machine_id(&env.machine_id)?;
        store.set_initialized(true)?;
    }
    let mt = MountTable::from_proc_mountinfo().unwrap_or_default();
    let root = initialize_sync_root(
        &store,
        &mt,
        &add_args.box_folder_id,
        &folder_name,
        mode,
        &add_args.path,
        add_args.override_path,
    )?;
    let prio: openboxsync_core::db::RootScanPriority = add_args.priority.into();
    if prio != openboxsync_core::db::RootScanPriority::Normal {
        store.set_root_scan_priority(root.id, prio)?;
    }
    if let Some(ref raw_pol) = add_args.delete_policy {
        let pol = openboxsync_core::db::BackupDeletePolicy::parse(raw_pol).ok_or_else(|| {
            anyhow::anyhow!(
                "Invalid --delete-policy '{raw_pol}'. Use `mirror`, `smart`, `smart:<MAX>:<PCT>%`, `keep-on-box`, `limit:<N>`, or `unlimited`."
            )
        })?;
        store.set_root_backup_delete_policy(root.id, pol)?;
    }
    let summary = offline_root_summary(&store, &root);
    if add_args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Registered sync root #{} '{}' ({}) -> {}",
            summary.id,
            summary.name,
            summary.sync_mode.as_str(),
            summary.effective_path
        );
    }
    Ok(())
}

async fn run_roots_move(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    mv_args: RootsMoveArgs,
) -> Result<()> {
    let root = resolve_root_by_id_or_path(paths, system_mode, &mv_args.root)?;
    let move_files = !mv_args.no_move_files
        && !matches!(
            root.sync_mode,
            SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
        );
    if is_socket_alive(sock).await {
        let resp = IpcClient::send(
            sock,
            &IpcRequest::MoveSyncRoot {
                root_id: root.id,
                new_path: mv_args.new_path.to_string_lossy().into_owned(),
                as_override: mv_args.as_override,
                move_existing_files: move_files,
            },
        )
        .await?;
        return handle_root_ipc_response(resp, mv_args.json);
    }
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let mt = MountTable::from_proc_mountinfo().unwrap_or_default();
    let moved = move_sync_root_local_dir(
        &store,
        &mt,
        paths,
        root.id,
        &mv_args.new_path,
        mv_args.as_override,
        move_files,
    )?;
    clear_backup_scan_checkpoint(&store, moved.id);
    let _ = clear_stale_circuit_breaker_report(
        &store,
        ReconcilePolicy::default().max_local_deletes_per_batch,
    );
    let summary = offline_root_summary(&store, &moved);
    if mv_args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Moved sync root #{} '{}' -> {}",
            summary.id, summary.name, summary.effective_path
        );
    }
    Ok(())
}

async fn run_roots_remove(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    rm_args: RootsRemoveArgs,
) -> Result<()> {
    let root = resolve_root_by_id_or_path(paths, system_mode, &rm_args.root)?;
    let policy_dto: DeselectDirtyPolicyDto = rm_args.dirty_policy.into();
    if is_socket_alive(sock).await {
        let resp = IpcClient::send(
            sock,
            &IpcRequest::DeselectSyncRoot {
                root_id: root.id,
                dirty_policy: policy_dto,
                delete_local_files: rm_args.delete_local_files,
            },
        )
        .await?;
        return handle_root_ipc_response(resp, rm_args.json);
    }
    let store = Arc::new(StateStore::open_in_app_paths_for_mode(paths, system_mode)?);
    let rep = if let Ok(client) = build_offline_box_client(paths, api_base_url, upload_base_url) {
        let engine = SyncEngine::new(
            client,
            Arc::clone(&store),
            TwoLaneExecutor::new(QueueConfig::default()),
            TransferConfig::default(),
            ReconcilePolicy::default(),
        );
        let policy: DeselectDirtyPolicy = policy_dto.into();
        engine
            .deselect_root_strict(&root, policy, rm_args.delete_local_files)
            .await?
    } else {
        if rm_args.delete_local_files && root.sync_mode != SyncMode::BackupUploadOnly {
            bail!(
                "Box authentication is required to verify unsynced local edits before deleting local files"
            );
        }
        if let Some(sr) = store.state_root_dir() {
            openboxsync_core::startup::remove_detached_backup_marker(&sr, &root.root_marker_uuid);
        }
        store.deselect_sync_root(root.id)?
    };
    if rm_args.json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "Removed sync root #{} '{}' ({} tracked rows removed, {} DB pages reclaimed).",
            root.id, root.name, rep.deleted_items, rep.reclaimed_pages
        );
    }
    Ok(())
}

async fn run_roots_set_mode(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    sm_args: RootsSetModeArgs,
) -> Result<()> {
    let root = resolve_root_by_id_or_path(paths, system_mode, &sm_args.root)?;
    let mode: SyncMode = sm_args.mode.into();
    if is_socket_alive(sock).await {
        let resp = IpcClient::send(
            sock,
            &IpcRequest::SetSyncRootMode {
                root_id: root.id,
                sync_mode: mode,
            },
        )
        .await?;
        return handle_root_ipc_response(resp, sm_args.json);
    }
    if root.sync_mode == SyncMode::OnlineOnly || mode == SyncMode::OnlineOnly {
        bail!(
            "Switching to or from Online-Only mode requires the running OpenBoxSync daemon so FUSE mounts and dehydration run safely"
        );
    }
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let updated = store.update_sync_root_mode(root.id, mode)?;
    if root.sync_mode == SyncMode::BackupUploadOnly && mode != SyncMode::BackupUploadOnly {
        let _ = store.set_root_oversized_file_policy(
            updated.id,
            openboxsync_core::split_backup::OversizedFilePolicy::Skip,
        );
        let _ = store.set_root_incompatible_name_policy(
            updated.id,
            openboxsync_core::safe_namemap::IncompatibleNamePolicy::Skip,
        );
    }
    if root.sync_mode != mode {
        clear_backup_scan_checkpoint(&store, updated.id);
    }
    let _ = clear_stale_circuit_breaker_report(
        &store,
        ReconcilePolicy::default().max_local_deletes_per_batch,
    );
    if mode == SyncMode::BackupUploadOnly {
        let marker = openboxsync_core::startup::RootMarker {
            version: 1,
            uuid: updated.root_marker_uuid.clone(),
            box_folder_id: updated.box_folder_id.clone(),
            created_at: openboxsync_core::db::format_utc(chrono::Utc::now()),
        };
        openboxsync_core::startup::write_detached_backup_marker(
            paths.root(),
            effective_sync_root_path(&updated),
            &marker,
        )?;
    }
    let summary = offline_root_summary(&store, &updated);
    if sm_args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Updated sync root #{} '{}' -> mode {}",
            summary.id,
            summary.name,
            summary.sync_mode.as_str()
        );
    }
    Ok(())
}

async fn run_roots_set_priority(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    sp_args: RootsSetPriorityArgs,
) -> Result<()> {
    let root = resolve_root_by_id_or_path(paths, system_mode, &sp_args.root)?;
    let prio: openboxsync_core::db::RootScanPriority = sp_args.priority.into();
    if is_socket_alive(sock).await {
        let resp = IpcClient::send(
            sock,
            &IpcRequest::SetRootScanPriority {
                root_id: root.id,
                priority: prio,
            },
        )
        .await?;
        return handle_root_ipc_response(resp, sp_args.json);
    }
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    store.set_root_scan_priority(root.id, prio)?;
    let dedup_key = format!("low_freq_scan:root={}", root.id);
    let _ = store
        .update_queued_pending_operation_priority(&dedup_key, prio.to_background_op_priority());
    if sp_args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "root_id": root.id,
                "name": root.name,
                "priority": prio.as_str(),
            }))?
        );
    } else {
        println!(
            "Updated sync root #{} '{}' -> scan priority {}",
            root.id,
            root.name,
            prio.as_str()
        );
    }
    Ok(())
}

async fn run_roots_set_delete_policy_all(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    policy: openboxsync_core::db::BackupDeletePolicy,
    as_json: bool,
) -> Result<()> {
    if is_socket_alive(sock).await {
        let backup_roots: Vec<RootStatusSummary> =
            match IpcClient::send(sock, &IpcRequest::Status).await? {
                IpcResponse::Ok(IpcPayload::Status(st)) => st
                    .roots
                    .into_iter()
                    .filter(|r| r.sync_mode == SyncMode::BackupUploadOnly)
                    .collect(),
                IpcResponse::Error { code, message } => {
                    bail!("IPC error [{code}]: {message}");
                }
                other => bail!("unexpected status response: {other:?}"),
            };
        if backup_roots.is_empty() {
            bail!("No `backup-upload-only` roots are configured.");
        }
        let mut json_rows = Vec::with_capacity(backup_roots.len());
        for root in backup_roots {
            let resp = IpcClient::send(
                sock,
                &IpcRequest::SetBackupDeletePolicy {
                    root_id: root.id,
                    policy,
                },
            )
            .await?;
            match resp {
                IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
                    if as_json {
                        json_rows.push(serde_json::json!({
                            "root_id": root.id,
                            "name": root.name,
                            "delete_policy": policy.as_meta_string(),
                            "label": policy.short_label(),
                            "message": message,
                        }));
                    } else {
                        println!("{message}");
                    }
                }
                IpcResponse::Error { code, message } => {
                    bail!(
                        "Failed updating root #{} '{}': [{code}] {message}",
                        root.id,
                        root.name
                    );
                }
                other => bail!("unexpected IPC response: {other:?}"),
            }
        }
        if as_json {
            println!("{}", serde_json::to_string_pretty(&json_rows)?);
        }
        return Ok(());
    }
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let backup_roots: Vec<openboxsync_core::db::SyncRoot> = store
        .list_sync_roots()?
        .into_iter()
        .filter(|r| r.sync_mode == SyncMode::BackupUploadOnly)
        .collect();
    if backup_roots.is_empty() {
        bail!("No `backup-upload-only` roots are configured.");
    }
    for root in &backup_roots {
        store.set_root_backup_delete_policy(root.id, policy)?;
    }
    let cleared_by_root: std::collections::HashMap<i64, String> =
        openboxsync_core::ipc::clear_stale_circuit_breaker_reports(
            &store,
            ReconcilePolicy::default().max_local_deletes_per_batch,
        )
        .into_iter()
        .map(|(rep, reason)| (rep.sync_root_id, reason))
        .collect();
    if as_json {
        let rows: Vec<_> = backup_roots
            .iter()
            .map(|root| {
                serde_json::json!({
                    "root_id": root.id,
                    "name": root.name,
                    "delete_policy": policy.as_meta_string(),
                    "label": policy.short_label(),
                    "cleared_stale_circuit_breaker": cleared_by_root.get(&root.id),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else {
        for root in &backup_roots {
            let cleared_note = cleared_by_root
                .get(&root.id)
                .map(|r| format!(" (cleared outdated safety pause: {r})"))
                .unwrap_or_default();
            println!(
                "Updated backup root #{} '{}' -> delete policy {}{cleared_note}",
                root.id,
                root.name,
                policy.short_label(),
            );
        }
    }
    Ok(())
}

async fn run_roots_set_delete_policy(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    dp_args: RootsSetDeletePolicyArgs,
) -> Result<()> {
    let policy = openboxsync_core::db::BackupDeletePolicy::parse(&dp_args.policy).ok_or_else(
        || {
            anyhow::anyhow!(
                "Invalid backup delete policy '{}'. Use `mirror` (default 50-file guard), `smart` (up to 5%, max 2000 files; or `smart:<MAX>:<PCT>%`), `keep-on-box` (append-only archive), `limit:<N>` (e.g. `limit:500`), or `unlimited` (no file-count limit; mount safety stays active).",
                dp_args.policy
            )
        },
    )?;
    if dp_args.root.trim().eq_ignore_ascii_case("all") {
        return run_roots_set_delete_policy_all(paths, sock, system_mode, policy, dp_args.json)
            .await;
    }

    let root = resolve_root_by_id_or_path(paths, system_mode, &dp_args.root)?;
    if root.sync_mode != SyncMode::BackupUploadOnly {
        bail!(
            "Root #{} '{}' is in {} mode; `roots set-delete-policy` applies only to `backup-upload-only` roots.",
            root.id,
            root.name,
            root.sync_mode.as_str()
        );
    }
    if is_socket_alive(sock).await {
        let resp = IpcClient::send(
            sock,
            &IpcRequest::SetBackupDeletePolicy {
                root_id: root.id,
                policy,
            },
        )
        .await?;
        return handle_root_ipc_response(resp, dp_args.json);
    }
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    store.set_root_backup_delete_policy(root.id, policy)?;
    let cleared = clear_stale_circuit_breaker_report(
        &store,
        ReconcilePolicy::default().max_local_deletes_per_batch,
    );
    if dp_args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "root_id": root.id,
                "name": root.name,
                "delete_policy": policy.as_meta_string(),
                "label": policy.short_label(),
                "cleared_stale_circuit_breaker": cleared.as_ref().map(|(_, r)| r),
            }))?
        );
    } else {
        println!(
            "Updated backup root #{} '{}' -> delete policy {}{}",
            root.id,
            root.name,
            policy.short_label(),
            cleared
                .as_ref()
                .map(|(_, r)| format!(" (cleared outdated safety pause: {r})"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

fn print_root_summaries(roots: &[RootStatusSummary]) {
    println!("OpenBoxSync Sync Roots ({UNOFFICIAL_NOTICE})");
    if roots.is_empty() {
        println!("  (no sync roots configured)");
        return;
    }
    for r in roots {
        let delete_policy_part = r
            .backup_delete_policy
            .as_deref()
            .map(|p| format!(", delete_policy={p}"))
            .unwrap_or_default();
        let oversized_policy_part = r
            .oversized_file_policy
            .as_deref()
            .map(|p| format!(", oversized_policy={p}"))
            .unwrap_or_default();
        let name_policy_part = r
            .incompatible_name_policy
            .as_deref()
            .map(|p| format!(", name_policy={p}"))
            .unwrap_or_default();
        println!(
            "  - #{} [{}] '{}' (box_id={}, mode={}, priority={}{delete_policy_part}{oversized_policy_part}{name_policy_part}, tracked={}, path={})",
            r.id,
            if r.enabled { "enabled" } else { "disabled" },
            r.name,
            r.box_folder_id,
            r.sync_mode.as_str(),
            r.scan_priority.as_str(),
            r.tracked_items,
            r.effective_path
        );
    }
}

// ============================================================================
// 3. `openboxsync deselect-subtree`, `include-subtree`, `rename-root`
// ============================================================================

#[derive(Args, Debug)]
pub struct DeselectSubtreeArgs {
    /// Local path (or relative path when `--root-id` is given) of the subfolder or file to skip locally
    pub path: String,

    /// Optional sync root ID (auto-detected when `<PATH>` is inside a configured sync root)
    #[arg(long)]
    pub root_id: Option<i64>,

    /// Policy if unsynced local edits exist (`abort`, `upload`, or `discard`)
    #[arg(long, value_enum, default_value_t = DirtyPolicyCliArg::Abort)]
    pub dirty_policy: DirtyPolicyCliArg,

    #[arg(long)]
    pub json: bool,
}

pub async fn run_deselect_subtree_command(
    paths: &AppPaths,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    args: DeselectSubtreeArgs,
) -> Result<()> {
    let (root, rel_prefix) =
        resolve_subtree_root_and_rel(paths, system_mode, args.root_id, &args.path)?;
    let policy_dto: DeselectDirtyPolicyDto = args.dirty_policy.into();
    let sock = paths.socket_path();

    if is_socket_alive(&sock).await {
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::DeselectSubtree {
                root_id: root.id,
                rel_path_prefix: rel_prefix.clone(),
                dirty_policy: policy_dto,
            },
        )
        .await?;
        return handle_root_ipc_response(resp, args.json);
    }

    let store = Arc::new(StateStore::open_in_app_paths_for_mode(paths, system_mode)?);
    let client = build_offline_box_client(paths, api_base_url, upload_base_url)?;
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    );
    let policy: DeselectDirtyPolicy = policy_dto.into();
    let rep = engine
        .deselect_subtree_strict(&root, &rel_prefix, policy)
        .await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "Deselected '{}' in '{}' ({} tracked items removed, {} DB pages reclaimed).",
            rel_prefix, root.name, rep.deleted_items, rep.reclaimed_pages
        );
    }
    Ok(())
}

#[derive(Args, Debug)]
pub struct IncludeSubtreeArgs {
    /// Local path (or `file://` URI) of the previously excluded subfolder inside a configured sync root
    #[arg(allow_hyphen_values = true)]
    pub path: String,

    /// Optional Box folder/file ID to also remove paired BoxItemId exclusion rules offline
    #[arg(long)]
    pub box_item_id: Option<String>,

    /// Trigger an immediate sync on the parent root after removing exclusions
    #[arg(long)]
    pub sync: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_include_subtree_command(paths: &AppPaths, args: IncludeSubtreeArgs) -> Result<()> {
    let real_home = RealUserHome::resolve().ok();
    let abs_path = decode_and_resolve_cli_path(&args.path, real_home.as_ref())?;
    let sock = paths.socket_path();
    let status_resp = IpcClient::send(&sock, &IpcRequest::Status)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
    let status = match status_resp {
        IpcResponse::Ok(IpcPayload::Status(s)) => s,
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected status response: {other:?}"),
    };

    let matched = status
        .roots
        .iter()
        .filter_map(|r| {
            let root_p = PathBuf::from(&r.effective_path);
            let rel = abs_path.strip_prefix(&root_p).ok()?;
            let rel_str = openboxsync_core::ignore::normalize_rel_path(rel.to_str()?);
            if rel_str.is_empty() {
                None
            } else {
                Some((r, rel_str, root_p.components().count()))
            }
        })
        .max_by_key(|(_, _, depth)| *depth);

    let Some((parent_root, rel_path_prefix, _)) = matched else {
        bail!(
            "Path '{}' is not a subfolder inside any configured OpenBoxSync sync root",
            abs_path.display()
        );
    };

    let req = IpcRequest::IncludeSubtree {
        root_id: parent_root.id,
        rel_path_prefix: rel_path_prefix.clone(),
        box_item_id: args.box_item_id,
        hydrate: args.sync,
    };
    let resp = if args.sync {
        IpcClient::send_with_timeout(&sock, &req, LONG_IPC_TIMEOUT).await
    } else {
        IpcClient::send(&sock, &req).await
    }
    .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(resp, IpcResponse::Error { .. }) {
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
            println!("{message}");
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

#[derive(Args, Debug)]
pub struct RenameRootArgs {
    /// Sync root ID (e.g. `2`) or local mountpoint path of the Online-Only folder
    pub root_or_path: String,

    /// New folder name (single basename, no `/`)
    pub new_name: String,

    /// Optional destination parent directory to move the Online-Only root into
    #[arg(long)]
    pub new_parent: Option<PathBuf>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_rename_root_command(paths: &AppPaths, args: RenameRootArgs) -> Result<()> {
    let target_spec = if args.root_or_path.trim().chars().all(|c| c.is_ascii_digit())
        && !args.root_or_path.trim().is_empty()
    {
        args.root_or_path.trim().to_string()
    } else {
        resolve_abs_path(&PathBuf::from(&args.root_or_path))?
            .display()
            .to_string()
    };
    let new_parent_path = match args.new_parent {
        Some(ref p) => Some(resolve_abs_path(p)?.display().to_string()),
        None => None,
    };

    let sock = paths.socket_path();
    let req = IpcRequest::RenameOnlineOnlyRoot {
        root_or_path: target_spec,
        new_name: args.new_name,
        new_parent_path,
    };
    let resp = IpcClient::send_with_timeout(&sock, &req, LONG_IPC_TIMEOUT)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(resp, IpcResponse::Error { .. }) {
            bail!("daemon returned an error");
        }
        return Ok(());
    }
    match resp {
        IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
            println!(
                "Renamed Online-Only root '{}' (id={}, path={}).",
                root.name, root.id, root.effective_path
            );
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}
