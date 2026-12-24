//! CLI handlers for opt-in `BackupUploadOnly` policies and split recovery:
//! `openboxsync roots set-oversized-policy`, `openboxsync roots set-name-policy`,
//! and `openboxsync restore-split`.

use anyhow::{bail, Result};
use clap::Args;
use openboxsync_core::auth::resolve_configured_api_urls;
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{StateStore, SyncMode, SyncRoot, UploadRejectionReason};
use openboxsync_core::ipc::{
    is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse, RootStatusSummary,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::reconciler::invalidate_backup_checkpoint_for_prefixes;
use openboxsync_core::safe_namemap::IncompatibleNamePolicy;
use openboxsync_core::split_backup::{
    parse_byte_size_spec, restore_split_backup, OversizedFilePolicy, SplitRestoreOptions,
    SplitRestoreSource, MIN_USER_SPLIT_PART_SIZE_BYTES,
};
use openboxsync_core::startup::{effective_sync_root_path, normalize_lexical_path};
use openboxsync_core::transfers::format_human_bytes;
use openboxsync_daemon::daemon::resolve_auth_provider;
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct SetOversizedPolicyArgs {
    /// Sync root ID (e.g. `1`), local path, display name, or `all` (applies to every `backup-upload-only` root)
    pub root: String,

    /// Oversized-file policy: `skip` (default), `split` (adaptive per-account part size), or `split:<SIZE>` (e.g. `split:2GiB`)
    pub policy: String,

    /// Optional explicit part size when enabling `split` (e.g. `2GiB`, `512MiB`; minimum `1MiB`, auto-clamped to <= 80% of Box upload cap)
    #[arg(long)]
    pub part_size: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct SetNamePolicyArgs {
    /// Sync root ID (e.g. `1`), local path, display name, or `all` (applies to every `backup-upload-only` root)
    pub root: String,

    /// Box-incompatible filename policy: `skip` (default) or `safe-map` (maps invalid Box names & losing case-collision siblings with `.openboxsync-namemap.json`)
    pub policy: String,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RestoreSplitArgs {
    /// Local path to a `<name>.openboxsync-split/` directory, OR `box:<FOLDER_ID>` to stream directly from Box
    pub source: String,

    /// Destination file path (or destination directory; required unless `--verify-only` is set)
    #[arg(short = 'o', long)]
    pub output: Option<PathBuf>,

    /// Verify MANIFEST.json and per-part + whole-file SHA-256 checksums without writing any output file
    #[arg(long)]
    pub verify_only: bool,

    /// Overwrite an existing output file if its contents differ from the manifest
    #[arg(long)]
    pub overwrite: bool,

    /// Emit raw JSON report
    #[arg(long)]
    pub json: bool,
}

pub fn parse_oversized_policy_args(
    raw_policy: &str,
    part_size_flag: Option<&str>,
) -> Result<OversizedFilePolicy> {
    let parsed = OversizedFilePolicy::parse(raw_policy).ok_or_else(|| {
        anyhow::anyhow!(
            "Invalid oversized-file policy '{raw_policy}'. Use `skip` (default), `split` (adaptive from your Box account limit), or `split:<SIZE>` (e.g. `split:2GiB`)."
        )
    })?;

    let policy = match (parsed, part_size_flag) {
        (OversizedFilePolicy::Skip, Some(_)) => {
            bail!("`--part-size` can only be used with `split` policy, not `skip`.");
        }
        (
            OversizedFilePolicy::Split {
                part_size_bytes: Some(_),
            },
            Some(_),
        ) => {
            bail!("Specify custom part size either in `split:<SIZE>` or via `--part-size <SIZE>`, not both.");
        }
        (
            OversizedFilePolicy::Split {
                part_size_bytes: None,
            },
            Some(raw_sz),
        ) => {
            let bytes = parse_byte_size_spec(raw_sz).ok_or_else(|| {
                anyhow::anyhow!(
                    "Invalid `--part-size` value '{raw_sz}'. Examples: `512MiB`, `2GiB`, `10G`."
                )
            })?;
            OversizedFilePolicy::Split {
                part_size_bytes: Some(bytes),
            }
        }
        (other, None) => other,
    };

    if let Some(bytes) = policy.override_part_size_bytes() {
        if bytes < MIN_USER_SPLIT_PART_SIZE_BYTES {
            bail!(
                "Custom split part size ({}) must be at least 1 MiB ({MIN_USER_SPLIT_PART_SIZE_BYTES} bytes).",
                format_human_bytes(bytes)
            );
        }
    }

    Ok(policy)
}

pub fn parse_name_policy_arg(raw_policy: &str) -> Result<IncompatibleNamePolicy> {
    IncompatibleNamePolicy::parse(raw_policy).ok_or_else(|| {
        anyhow::anyhow!(
            "Invalid Box-incompatible filename policy '{raw_policy}'. Use `skip` (default) or `safe-map`."
        )
    })
}

fn resolve_root_by_id_path_or_name(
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
    let roots = store.list_sync_roots()?;
    let target = normalize_lexical_path(Path::new(trimmed));
    if let Some(found) = roots.iter().find(|r| {
        normalize_lexical_path(effective_sync_root_path(r)) == target
            || normalize_lexical_path(Path::new(&r.local_path)) == target
    }) {
        return Ok(found.clone());
    }
    let exact_name_matches: Vec<&SyncRoot> = roots.iter().filter(|r| r.name == trimmed).collect();
    if exact_name_matches.len() == 1 {
        return Ok(exact_name_matches[0].clone());
    }
    if exact_name_matches.len() > 1 {
        bail!("Multiple sync roots match name '{trimmed}'; specify the numeric root ID or full local path.");
    }
    let ci_matches: Vec<&SyncRoot> = roots
        .iter()
        .filter(|r| r.name.eq_ignore_ascii_case(trimmed))
        .collect();
    if ci_matches.len() == 1 {
        return Ok(ci_matches[0].clone());
    }
    bail!("sync root '{trimmed}' not found");
}

fn apply_offline_oversized_policy(
    store: &StateStore,
    root: &SyncRoot,
    policy: OversizedFilePolicy,
) -> Result<usize> {
    store.set_root_oversized_file_policy(root.id, policy)?;
    if policy.is_split() {
        let cleared = store.delete_rejected_uploads_by_reason(
            root.id,
            UploadRejectionReason::FileSizeLimitExceeded,
        )?;
        if !cleared.is_empty() {
            invalidate_backup_checkpoint_for_prefixes(store, root.id, &cleared);
            let _ = openboxsync_daemon::ops::enqueue_local_watch_sync_in_store(
                store,
                root.id,
                cleared.clone(),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Some(&root.name),
            );
        }
        return Ok(cleared.len());
    }
    Ok(0)
}

pub async fn run_set_oversized_policy(
    paths: &AppPaths,
    system_mode: bool,
    args: SetOversizedPolicyArgs,
) -> Result<()> {
    let policy = parse_oversized_policy_args(&args.policy, args.part_size.as_deref())?;
    let sock = paths.socket_path();

    if args.root.trim().eq_ignore_ascii_case("all") {
        if is_socket_alive(&sock).await {
            let backup_roots: Vec<RootStatusSummary> =
                match IpcClient::send(&sock, &IpcRequest::Status).await? {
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
                    &sock,
                    &IpcRequest::SetOversizedFilePolicy {
                        root_id: root.id,
                        policy,
                    },
                )
                .await?;
                match resp {
                    IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
                        if args.json {
                            json_rows.push(serde_json::json!({
                                "root_id": root.id,
                                "name": root.name,
                                "oversized_file_policy": policy.as_meta_string(),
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
            if args.json {
                println!("{}", serde_json::to_string_pretty(&json_rows)?);
            }
            return Ok(());
        }

        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let backup_roots: Vec<SyncRoot> = store
            .list_sync_roots()?
            .into_iter()
            .filter(|r| r.sync_mode == SyncMode::BackupUploadOnly)
            .collect();
        if backup_roots.is_empty() {
            bail!("No `backup-upload-only` roots are configured.");
        }
        let mut results = Vec::with_capacity(backup_roots.len());
        for root in &backup_roots {
            let cleared = apply_offline_oversized_policy(&store, root, policy)?;
            results.push((root, cleared));
        }
        if args.json {
            let rows: Vec<_> = results
                .iter()
                .map(|(root, cleared)| {
                    serde_json::json!({
                        "root_id": root.id,
                        "name": root.name,
                        "oversized_file_policy": policy.as_meta_string(),
                        "label": policy.short_label(),
                        "cleared_file_size_rejections": cleared,
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&rows)?);
        } else {
            for (root, cleared) in results {
                let cleared_note = if cleared > 0 {
                    format!(
                        " (cleared {cleared} previous file-size-limit skip(s) for re-upload on next scan)"
                    )
                } else {
                    String::new()
                };
                println!(
                    "Updated backup root #{} '{}' -> oversized-file policy {}{cleared_note}",
                    root.id,
                    root.name,
                    policy.short_label()
                );
            }
        }
        return Ok(());
    }

    let root = resolve_root_by_id_path_or_name(paths, system_mode, &args.root)?;
    if root.sync_mode != SyncMode::BackupUploadOnly {
        bail!(
            "Root #{} '{}' is in {} mode; `roots set-oversized-policy` applies strictly to `backup-upload-only` roots.",
            root.id,
            root.name,
            root.sync_mode.as_str()
        );
    }

    if is_socket_alive(&sock).await {
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::SetOversizedFilePolicy {
                root_id: root.id,
                policy,
            },
        )
        .await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, IpcResponse::Error { .. }) {
                bail!("daemon returned an error");
            }
            return Ok(());
        }
        return match resp {
            IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
                println!("{message}");
                Ok(())
            }
            IpcResponse::Error { code, message } => {
                bail!("daemon error [{code}]: {message}");
            }
            other => {
                println!("{}", serde_json::to_string_pretty(&other)?);
                Ok(())
            }
        };
    }

    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let cleared = apply_offline_oversized_policy(&store, &root, policy)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "root_id": root.id,
                "name": root.name,
                "oversized_file_policy": policy.as_meta_string(),
                "label": policy.short_label(),
                "cleared_file_size_rejections": cleared,
            }))?
        );
    } else {
        let cleared_note = if cleared > 0 {
            format!(
                " (cleared {cleared} previous file-size-limit skip(s) for re-upload on next scan)"
            )
        } else {
            String::new()
        };
        println!(
            "Updated backup root #{} '{}' -> oversized-file policy {}{cleared_note}",
            root.id,
            root.name,
            policy.short_label()
        );
    }
    Ok(())
}

fn apply_offline_name_policy(
    store: &StateStore,
    root: &SyncRoot,
    policy: IncompatibleNamePolicy,
) -> Result<usize> {
    store.set_root_incompatible_name_policy(root.id, policy)?;
    if policy.is_safe_map() {
        let mut cleared =
            store.delete_rejected_uploads_by_reason(root.id, UploadRejectionReason::InvalidName)?;
        let cleared_case = store
            .delete_rejected_uploads_by_reason(root.id, UploadRejectionReason::CaseCollision)?;
        let cleared_waf = store.delete_retryable_waf_rejected_uploads_for_root(root.id)?;
        cleared.extend(cleared_case);
        cleared.extend(cleared_waf);
        if !cleared.is_empty() {
            invalidate_backup_checkpoint_for_prefixes(store, root.id, &cleared);
            let _ = openboxsync_daemon::ops::enqueue_local_watch_sync_in_store(
                store,
                root.id,
                cleared.clone(),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Some(&root.name),
            );
        }
        return Ok(cleared.len());
    }
    Ok(0)
}

pub async fn run_set_name_policy(
    paths: &AppPaths,
    system_mode: bool,
    args: SetNamePolicyArgs,
) -> Result<()> {
    let policy = parse_name_policy_arg(&args.policy)?;
    let sock = paths.socket_path();

    if args.root.trim().eq_ignore_ascii_case("all") {
        if is_socket_alive(&sock).await {
            let backup_roots: Vec<RootStatusSummary> =
                match IpcClient::send(&sock, &IpcRequest::Status).await? {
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
                    &sock,
                    &IpcRequest::SetIncompatibleNamePolicy {
                        root_id: root.id,
                        policy,
                    },
                )
                .await?;
                match resp {
                    IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
                        if args.json {
                            json_rows.push(serde_json::json!({
                                "root_id": root.id,
                                "name": root.name,
                                "incompatible_name_policy": policy.as_meta_string(),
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
            if args.json {
                println!("{}", serde_json::to_string_pretty(&json_rows)?);
            }
            return Ok(());
        }

        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let backup_roots: Vec<SyncRoot> = store
            .list_sync_roots()?
            .into_iter()
            .filter(|r| r.sync_mode == SyncMode::BackupUploadOnly)
            .collect();
        if backup_roots.is_empty() {
            bail!("No `backup-upload-only` roots are configured.");
        }
        let mut results = Vec::with_capacity(backup_roots.len());
        for root in &backup_roots {
            let cleared = apply_offline_name_policy(&store, root, policy)?;
            results.push((root, cleared));
        }
        if args.json {
            let rows: Vec<_> = results
                .iter()
                .map(|(root, cleared)| {
                    serde_json::json!({
                        "root_id": root.id,
                        "name": root.name,
                        "incompatible_name_policy": policy.as_meta_string(),
                        "label": policy.short_label(),
                        "cleared_name_rejections": cleared,
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&rows)?);
        } else {
            for (root, cleared) in results {
                let cleared_note = if cleared > 0 {
                    format!(
                        " (cleared {cleared} previous filename/case-collision/security-filter skip(s) for re-upload on next scan)"
                    )
                } else {
                    String::new()
                };
                println!(
                    "Updated backup root #{} '{}' -> Box-incompatible filename policy {}{cleared_note}",
                    root.id,
                    root.name,
                    policy.short_label()
                );
            }
        }
        return Ok(());
    }

    let root = resolve_root_by_id_path_or_name(paths, system_mode, &args.root)?;
    if root.sync_mode != SyncMode::BackupUploadOnly {
        bail!(
            "Root #{} '{}' is in {} mode; `roots set-name-policy` applies strictly to `backup-upload-only` roots.",
            root.id,
            root.name,
            root.sync_mode.as_str()
        );
    }

    if is_socket_alive(&sock).await {
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::SetIncompatibleNamePolicy {
                root_id: root.id,
                policy,
            },
        )
        .await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, IpcResponse::Error { .. }) {
                bail!("daemon returned an error");
            }
            return Ok(());
        }
        return match resp {
            IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
                println!("{message}");
                Ok(())
            }
            IpcResponse::Error { code, message } => {
                bail!("daemon error [{code}]: {message}");
            }
            other => {
                println!("{}", serde_json::to_string_pretty(&other)?);
                Ok(())
            }
        };
    }

    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let cleared = apply_offline_name_policy(&store, &root, policy)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "root_id": root.id,
                "name": root.name,
                "incompatible_name_policy": policy.as_meta_string(),
                "label": policy.short_label(),
                "cleared_name_rejections": cleared,
            }))?
        );
    } else {
        let cleared_note = if cleared > 0 {
            format!(
                " (cleared {cleared} previous filename/case-collision skip(s) for re-upload on next scan)"
            )
        } else {
            String::new()
        };
        println!(
            "Updated backup root #{} '{}' -> Box-incompatible filename policy {}{cleared_note}",
            root.id,
            root.name,
            policy.short_label()
        );
    }
    Ok(())
}

fn parse_box_folder_source(raw: &str) -> Option<&str> {
    let prefix = raw.get(..4)?;
    if prefix.eq_ignore_ascii_case("box:") {
        Some(&raw[4..])
    } else {
        None
    }
}

pub async fn run_restore_split(
    paths: &AppPaths,
    _system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    args: RestoreSplitArgs,
) -> Result<()> {
    let trimmed_src = args.source.trim();
    if trimmed_src.is_empty() {
        bail!("split backup source cannot be empty");
    }
    if !args.verify_only && args.output.is_none() {
        bail!("--output <FILE_OR_DIR> is required unless --verify-only is passed");
    }

    if let Some(ref out_path) = args.output {
        let abs_out = if out_path.is_absolute() {
            out_path.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(out_path))
                .unwrap_or_else(|_| out_path.clone())
        };
        let norm_out = normalize_lexical_path(&abs_out);
        let norm_state = normalize_lexical_path(paths.root());
        if norm_out == norm_state
            || norm_out.starts_with(&norm_state)
            || norm_state.starts_with(&norm_out)
        {
            bail!(
                "refusing to write restored output to '{}' because it overlaps OpenBoxSync state directory '{}'",
                norm_out.display(),
                norm_state.display()
            );
        }
    }

    let (source, client_opt) = if let Some(rest) = parse_box_folder_source(trimmed_src) {
        let folder_id = rest.trim();
        if folder_id.is_empty() {
            bail!("Box folder ID after `box:` cannot be empty (example: `box:123456789`)");
        }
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
        let client = BoxApiClient::new(provider, cfg)?;
        (
            SplitRestoreSource::BoxFolder {
                folder_id: folder_id.to_string(),
            },
            Some(client),
        )
    } else {
        (
            SplitRestoreSource::LocalDir(PathBuf::from(trimmed_src)),
            None,
        )
    };

    let opts = SplitRestoreOptions {
        source,
        output_path: args.output,
        verify_only: args.verify_only,
        overwrite: args.overwrite,
        cancel: None,
    };

    let report = restore_split_backup(client_opt.as_ref(), &opts).await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mode_label = if !report.verified_ok {
            "VERIFICATION FAILED"
        } else if report.verify_only {
            "VERIFY-ONLY OK"
        } else if report.skipped_already_verified {
            "ALREADY VERIFIED"
        } else {
            "RESTORE COMPLETE"
        };
        println!("OpenBoxSync Split Backup Restore ({mode_label})");
        println!("  Original File:    {}", report.original_name);
        if let Some(ref out) = report.output_path {
            println!("  Output Path:      {out}");
        }
        println!(
            "  Total Size:       {} ({} bytes)",
            format_human_bytes(report.total_size),
            report.total_size
        );
        println!(
            "  Parts:            {} x {}",
            report.part_count,
            format_human_bytes(report.part_size)
        );
        println!("  Whole-File SHA256:{}", report.whole_file_sha256);
        println!(
            "  Verified OK:      {}",
            if report.verified_ok { "yes" } else { "NO" }
        );
        if !report.verify_only {
            println!(
                "  Bytes Restored:   {}",
                format_human_bytes(report.bytes_restored)
            );
            if report.skipped_already_verified {
                println!(
                    "  Action:           Skipped write (existing file already matches SHA-256)"
                );
            }
        }
        if !report.warnings.is_empty() {
            println!("  Warnings ({}):", report.warnings.len());
            for w in report.warnings.iter().take(10) {
                println!("    - {w}");
            }
        }
    }

    if !report.verified_ok {
        bail!(
            "split backup verification failed for '{}'",
            report.original_name
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openboxsync_core::db::{ItemType, NewRejectedUpload, NewSyncRoot};
    use openboxsync_core::reconciler::backup_checkpoint_meta_key;

    #[test]
    fn test_parse_oversized_policy_args_valid_and_invalid_cases() {
        assert_eq!(
            parse_oversized_policy_args("skip", None).unwrap(),
            OversizedFilePolicy::Skip
        );
        assert_eq!(
            parse_oversized_policy_args("split", None).unwrap(),
            OversizedFilePolicy::Split {
                part_size_bytes: None
            }
        );
        assert_eq!(
            parse_oversized_policy_args("split", Some("2GiB")).unwrap(),
            OversizedFilePolicy::Split {
                part_size_bytes: Some(2 * 1024 * 1024 * 1024)
            }
        );
        assert_eq!(
            parse_oversized_policy_args("split:512MiB", None).unwrap(),
            OversizedFilePolicy::Split {
                part_size_bytes: Some(512 * 1024 * 1024)
            }
        );

        // Reject invalid combinations and tiny overrides < 1 MiB.
        assert!(parse_oversized_policy_args("skip", Some("2GiB")).is_err());
        assert!(parse_oversized_policy_args("split:2GiB", Some("1GiB")).is_err());
        assert!(parse_oversized_policy_args("split", Some("512KiB")).is_err());
        assert!(parse_oversized_policy_args("split:65536", None).is_err());
        assert!(parse_oversized_policy_args("bogus", None).is_err());
    }

    #[test]
    fn test_parse_box_folder_source_case_insensitive() {
        assert_eq!(parse_box_folder_source("box:12345"), Some("12345"));
        assert_eq!(parse_box_folder_source("BOX:999"), Some("999"));
        assert_eq!(parse_box_folder_source("Box: 42"), Some(" 42"));
        assert_eq!(parse_box_folder_source("/tmp/foo.openboxsync-split"), None);
    }

    #[tokio::test]
    async fn test_set_oversized_policy_offline_clears_413_rejections_and_invalidates_checkpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();

        let b1 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-b1".to_string(),
                name: "data0".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("data0").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-ov-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let tw = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-tw".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Box").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-ov-2".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Record a FileSizeLimitExceeded rejection and an unrelated Forbidden rejection.
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: b1.id,
                rel_path: "Simulations/huge.zip".to_string(),
                item_type: ItemType::File,
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                size: 79_000_000_000,
                mtime_ns: 100,
                message: "exceeds 50 GB limit".to_string(),
            })
            .unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: b1.id,
                rel_path: "Other/blocked.bin".to_string(),
                item_type: ItemType::File,
                reason: UploadRejectionReason::Forbidden,
                size: 100,
                mtime_ns: 200,
                message: "WAF blocked".to_string(),
            })
            .unwrap();
        store
            .set_meta(
                &backup_checkpoint_meta_key(b1.id),
                r#"{"completed_units":["Simulations","AlreadyDone"],"started_at":"2026-12-22T00:00:00Z","total_units":2}"#,
            )
            .unwrap();
        drop(store);

        // Non-backup root is rejected explicitly.
        assert!(run_set_oversized_policy(
            &paths,
            false,
            SetOversizedPolicyArgs {
                root: tw.id.to_string(),
                policy: "split".to_string(),
                part_size: None,
                json: true,
            },
        )
        .await
        .is_err());

        // `all` updates only BackupUploadOnly roots, clears 413 rejections, and selectively
        // invalidates `Simulations` while keeping `AlreadyDone` intact!
        run_set_oversized_policy(
            &paths,
            false,
            SetOversizedPolicyArgs {
                root: "all".to_string(),
                policy: "split".to_string(),
                part_size: Some("2GiB".to_string()),
                json: true,
            },
        )
        .await
        .unwrap();

        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();
        assert_eq!(
            store.get_root_oversized_file_policy(b1.id).unwrap(),
            OversizedFilePolicy::Split {
                part_size_bytes: Some(2 * 1024 * 1024 * 1024)
            }
        );
        assert_eq!(
            store.get_root_oversized_file_policy(tw.id).unwrap(),
            OversizedFilePolicy::Skip
        );
        let remaining_rej = store.list_rejected_uploads_for_root(b1.id).unwrap();
        assert_eq!(remaining_rej.len(), 1);
        assert_eq!(remaining_rej[0].rel_path, "Other/blocked.bin");

        let ckpt_raw = store
            .get_meta(&backup_checkpoint_meta_key(b1.id))
            .unwrap()
            .unwrap();
        assert!(!ckpt_raw.contains("Simulations"));
        assert!(ckpt_raw.contains("AlreadyDone"));
        drop(store);

        // Lookup by display name works cleanly to reset back to `skip`.
        run_set_oversized_policy(
            &paths,
            false,
            SetOversizedPolicyArgs {
                root: "data0".to_string(),
                policy: "skip".to_string(),
                part_size: None,
                json: false,
            },
        )
        .await
        .unwrap();

        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();
        assert_eq!(
            store.get_root_oversized_file_policy(b1.id).unwrap(),
            OversizedFilePolicy::Skip
        );
    }

    #[test]
    fn test_parse_name_policy_arg_valid_and_invalid_cases() {
        assert_eq!(
            parse_name_policy_arg("skip").unwrap(),
            IncompatibleNamePolicy::Skip
        );
        assert_eq!(
            parse_name_policy_arg("safe-map").unwrap(),
            IncompatibleNamePolicy::SafeMap
        );
        assert_eq!(
            parse_name_policy_arg("safe_map").unwrap(),
            IncompatibleNamePolicy::SafeMap
        );
        assert!(parse_name_policy_arg("bogus").is_err());
        assert!(parse_name_policy_arg("").is_err());
    }

    #[tokio::test]
    async fn test_set_name_policy_offline_clears_invalid_and_case_rejections_and_invalidates_checkpoint(
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();

        let b1 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-b1".to_string(),
                name: "data0".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("data0").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-np-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let tw = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-tw".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Box").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-np-2".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: b1.id,
                rel_path: "BadNames/trail .txt".to_string(),
                item_type: ItemType::File,
                reason: UploadRejectionReason::InvalidName,
                size: 128,
                mtime_ns: 100,
                message: "trailing space".to_string(),
            })
            .unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: b1.id,
                rel_path: "CaseDirs/Report.pdf".to_string(),
                item_type: ItemType::File,
                reason: UploadRejectionReason::CaseCollision,
                size: 256,
                mtime_ns: 150,
                message: "case collision with report.pdf".to_string(),
            })
            .unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: b1.id,
                rel_path: "Other/blocked.bin".to_string(),
                item_type: ItemType::File,
                reason: UploadRejectionReason::Forbidden,
                size: 100,
                mtime_ns: 200,
                message: "WAF blocked".to_string(),
            })
            .unwrap();
        store
            .set_meta(
                &backup_checkpoint_meta_key(b1.id),
                r#"{"completed_units":["BadNames","CaseDirs","AlreadyDone"],"started_at":"2026-12-23T00:00:00Z","total_units":3}"#,
            )
            .unwrap();
        drop(store);

        // Non-backup root is rejected explicitly.
        assert!(run_set_name_policy(
            &paths,
            false,
            SetNamePolicyArgs {
                root: tw.id.to_string(),
                policy: "safe-map".to_string(),
                json: true,
            },
        )
        .await
        .is_err());

        // `all` updates only BackupUploadOnly roots, clears BOTH InvalidName and CaseCollision,
        // preserves unrelated Forbidden rejections, and selectively invalidates affected units.
        run_set_name_policy(
            &paths,
            false,
            SetNamePolicyArgs {
                root: "all".to_string(),
                policy: "safe-map".to_string(),
                json: true,
            },
        )
        .await
        .unwrap();

        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();
        assert_eq!(
            store.get_root_incompatible_name_policy(b1.id).unwrap(),
            IncompatibleNamePolicy::SafeMap
        );
        assert_eq!(
            store.get_root_incompatible_name_policy(tw.id).unwrap(),
            IncompatibleNamePolicy::Skip
        );
        let remaining_rej = store.list_rejected_uploads_for_root(b1.id).unwrap();
        assert_eq!(remaining_rej.len(), 1);
        assert_eq!(remaining_rej[0].rel_path, "Other/blocked.bin");

        let ckpt_raw = store
            .get_meta(&backup_checkpoint_meta_key(b1.id))
            .unwrap()
            .unwrap();
        assert!(!ckpt_raw.contains("BadNames"));
        assert!(!ckpt_raw.contains("CaseDirs"));
        assert!(ckpt_raw.contains("AlreadyDone"));

        // Offline policy opt-in must ALSO persist a durable priority-2 targeted `LocalWatchSync`
        // so the very next daemon boot immediately retries the cleared paths ahead of full scans.
        let pending_ops = store.list_pending_operations(16).unwrap();
        let targeted = pending_ops
            .iter()
            .find(|op| op.op_kind == "local_watch_sync" && op.sync_root_id == Some(b1.id))
            .expect("expected durable targeted retry op queued for cleared rejections");
        assert_eq!(
            targeted.priority,
            openboxsync_core::db::OP_PRIORITY_INCREMENTAL_SYNC
        );
        assert!(targeted.payload_json.contains("BadNames/trail .txt"));
        assert!(targeted.payload_json.contains("CaseDirs/Report.pdf"));
        drop(store);

        // Lookup by display name resets back to `skip` cleanly.
        run_set_name_policy(
            &paths,
            false,
            SetNamePolicyArgs {
                root: "data0".to_string(),
                policy: "skip".to_string(),
                json: false,
            },
        )
        .await
        .unwrap();

        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();
        assert_eq!(
            store.get_root_incompatible_name_policy(b1.id).unwrap(),
            IncompatibleNamePolicy::Skip
        );
    }
}
