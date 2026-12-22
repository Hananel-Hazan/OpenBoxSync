//! CLI subcommands for operational resilience & troubleshooting:
//! - `openboxsync config export <FILE> [--json]`
//! - `openboxsync config import <FILE> [--dry-run] [--no-roots] [--json]`
//! - `openboxsync diagnostics export <ZIP> [--include-perf] [--json]`
//! - `openboxsync activity [--filter all|uploads|downloads|errors|skipped] [--search <TEXT>] [--limit 100] [--retry-failed] [--root-id <ID>] [--json]`

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use openboxsync_core::alerts::sanitize_single_line_display;
use openboxsync_core::db::{
    ActivityHistoryFilter, ActivityHistorySnapshotDto, AppConfigSnapshot, ConfigImportDryRunReport,
    ConfigImportIssueSeverity, ConfigImportRootAction, DirtyStagingState, StateStore,
};
use openboxsync_core::diagnostics::{
    export_diagnostic_bundle_zip, DiagnosticBundleOptions, DiagnosticBundleReport,
};
use openboxsync_core::ipc::{is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{write_file_atomic_preserve_dir, AppPaths};
use openboxsync_core::transfers::format_human_bytes;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

const OPS_IPC_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Args, Debug)]
pub struct ConfigCommandArgs {
    #[command(subcommand)]
    pub action: ConfigSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum ConfigSubcommand {
    /// Export a versioned, strictly non-secret settings profile JSON (excludes all tokens, passwords, and secrets)
    Export(ConfigExportArgs),
    /// Validate (`--dry-run`) or import a non-secret settings profile JSON
    Import(ConfigImportArgs),
}

#[derive(Args, Debug)]
pub struct ConfigExportArgs {
    /// Destination JSON file path
    pub file: PathBuf,
    /// Output machine-readable JSON summary to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ConfigImportArgs {
    /// Source profile JSON file path
    pub file: PathBuf,
    /// Validate path overlaps, missing parents, and preference changes without writing SQLite
    #[arg(long)]
    pub dry_run: bool,
    /// Import preferences/ignore/hydration settings only without modifying sync folders
    #[arg(long)]
    pub no_roots: bool,
    /// Output machine-readable JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct DiagnosticsCommandArgs {
    #[command(subcommand)]
    pub action: DiagnosticsSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum DiagnosticsSubcommand {
    /// Export a privacy-scrubbed diagnostic `.zip` bundle (redacts tokens, passwords, emails, signed URLs, and private filenames)
    Export(DiagnosticsExportArgs),
}

#[derive(Args, Debug)]
pub struct DiagnosticsExportArgs {
    /// Destination `.zip` path
    pub zip_file: PathBuf,
    /// Include strictly path-free performance & queue counters (`perf_telemetry.json`)
    #[arg(long)]
    pub include_perf: bool,
    /// Output machine-readable JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivityFilterArg {
    All,
    Uploads,
    Downloads,
    Errors,
    Skipped,
}

impl From<ActivityFilterArg> for ActivityHistoryFilter {
    fn from(value: ActivityFilterArg) -> Self {
        match value {
            ActivityFilterArg::All => Self::All,
            ActivityFilterArg::Uploads => Self::Uploads,
            ActivityFilterArg::Downloads => Self::Downloads,
            ActivityFilterArg::Errors => Self::Errors,
            ActivityFilterArg::Skipped => Self::Skipped,
        }
    }
}

#[derive(Args, Debug)]
pub struct ActivityCommandArgs {
    /// Filter entries by category (`all`, `uploads`, `downloads`, `errors`, `skipped`)
    #[arg(long, value_enum, default_value_t = ActivityFilterArg::All)]
    pub filter: ActivityFilterArg,
    /// Case-insensitive text search across messages, categories, folder names, and paths
    #[arg(long)]
    pub search: Option<String>,
    /// Maximum rows to return (1..=1000)
    #[arg(long, default_value_t = 100)]
    pub limit: usize,
    /// Clear failed/rejected items and queue targeted scoped retries without full-root recrawls
    #[arg(long)]
    pub retry_failed: bool,
    /// Optional sync root ID to scope `--retry-failed`
    #[arg(long)]
    pub root_id: Option<i64>,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

pub async fn run_config_command(
    paths: &AppPaths,
    system_mode: bool,
    args: ConfigCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;

    match args.action {
        ConfigSubcommand::Export(export_args) => {
            let snapshot: AppConfigSnapshot = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::ExportConfigSnapshot,
                    OPS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::ConfigSnapshot(snap)) => *snap,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                paths.ensure_dirs_for_mode(system_mode)?;
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                store.export_config_snapshot(paths)?
            };

            let json_bytes = serde_json::to_vec_pretty(&snapshot)?;
            write_file_atomic_preserve_dir(&export_args.file, &json_bytes, 0o600).with_context(
                || {
                    format!(
                        "failed to write config profile to '{}'",
                        export_args.file.display()
                    )
                },
            )?;

            if export_args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "exported": true,
                        "path": export_args.file.display().to_string(),
                        "snapshot_version": snapshot.snapshot_version,
                        "roots": snapshot.roots.len(),
                        "global_ignore_patterns": snapshot.global_ignore_patterns.len(),
                        "secrets_included": false,
                    }))?
                );
            } else {
                println!(
                    "Exported non-secret settings profile (v{}, {} folder(s), {} custom ignore rule(s)) to '{}'.",
                    snapshot.snapshot_version,
                    snapshot.roots.len(),
                    snapshot.global_ignore_patterns.len(),
                    export_args.file.display()
                );
                println!("No OAuth/CCG/JWT tokens, passwords, or machine markers were exported.");
            }
            Ok(())
        }
        ConfigSubcommand::Import(import_args) => {
            let raw = fs::read_to_string(&import_args.file).with_context(|| {
                format!(
                    "failed to read config profile '{}'",
                    import_args.file.display()
                )
            })?;
            let snapshot: AppConfigSnapshot = serde_json::from_str(&raw).with_context(|| {
                format!(
                    "invalid OpenBoxSync config profile JSON in '{}'",
                    import_args.file.display()
                )
            })?;

            let include_roots = !import_args.no_roots;
            let report: ConfigImportDryRunReport = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::ImportConfigSnapshot {
                        snapshot: Box::new(snapshot),
                        dry_run: import_args.dry_run,
                        include_roots,
                    },
                    OPS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::ConfigImportReport(r)) => *r,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                paths.ensure_dirs_for_mode(system_mode)?;
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                store.validate_and_import_config_snapshot(
                    paths,
                    &snapshot,
                    import_args.dry_run,
                    include_roots,
                )?
            };

            if import_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_config_import_report(&report);
            }

            if !report.valid {
                bail!(
                    "Config profile validation failed with {} error(s); no changes were written.",
                    report.error_count()
                );
            }
            Ok(())
        }
    }
}

fn print_config_import_report(report: &ConfigImportDryRunReport) {
    let mode_label = if report.dry_run {
        "DRY RUN (no changes written)"
    } else if report.applied {
        "APPLIED"
    } else {
        "REJECTED (no changes written)"
    };
    println!(
        "Config Profile Import [{}] — v{} (from OpenBoxSync v{})",
        mode_label, report.snapshot_version, report.source_app_version
    );
    println!(
        "Validation: {} ({} error(s), {} warning(s))",
        if report.valid { "PASS" } else { "FAIL" },
        report.error_count(),
        report.warning_count()
    );
    if !report.preferences_changed.is_empty() {
        println!(
            "\nPreference changes ({}):",
            report.preferences_changed.len()
        );
        for ch in &report.preferences_changed {
            println!("  - {ch}");
        }
    } else {
        println!("\nPreference changes: none");
    }
    if report.include_roots {
        println!("\nSync folders ({}):", report.root_plans.len());
        for rp in &report.root_plans {
            let action = match rp.action {
                ConfigImportRootAction::CreateNew => "CREATE".to_string(),
                ConfigImportRootAction::UpdateExisting { existing_root_id } => {
                    format!("UPDATE #{existing_root_id}")
                }
                ConfigImportRootAction::SkippedConflict => "CONFLICT/ERROR".to_string(),
            };
            println!(
                "  - [{}] {} ({:?}) -> {} ({} exclusion rule(s))",
                action, rp.name, rp.sync_mode, rp.effective_local_path, rp.exclusion_rule_count
            );
        }
    }
    if !report.issues.is_empty() {
        println!("\nValidation issues:");
        for issue in &report.issues {
            let tag = match issue.severity {
                ConfigImportIssueSeverity::Error => "ERROR",
                ConfigImportIssueSeverity::Warning => "WARN ",
            };
            println!("  [{tag}] {}: {}", issue.field, issue.message);
        }
    }
}

pub async fn run_diagnostics_command(
    paths: &AppPaths,
    system_mode: bool,
    args: DiagnosticsCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;

    match args.action {
        DiagnosticsSubcommand::Export(export_args) => {
            let report: DiagnosticBundleReport = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::ExportDiagnosticBundle {
                        output_path: export_args.zip_file.display().to_string(),
                        include_perf: export_args.include_perf,
                    },
                    OPS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::DiagnosticBundleExported(rep)) => rep,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                paths.ensure_dirs_for_mode(system_mode)?;
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                export_diagnostic_bundle_zip(
                    paths,
                    &store,
                    None,
                    &export_args.zip_file,
                    &DiagnosticBundleOptions {
                        include_perf: export_args.include_perf,
                    },
                )?
            };

            if export_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Exported privacy-safe diagnostic bundle to '{}' ({}, {} file(s)).",
                    report.output_path,
                    format_human_bytes(report.bytes_written),
                    report.included_files.len()
                );
                println!("Included entries: {}", report.included_files.join(", "));
                println!(
                    "Redacted: OAuth/CCG/JWT tokens, passwords, signed URLs, email addresses, and private filenames."
                );
            }
            Ok(())
        }
    }
}

pub async fn run_activity_command(
    paths: &AppPaths,
    system_mode: bool,
    args: ActivityCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;

    if args.retry_failed {
        if daemon_live {
            match IpcClient::send_with_timeout(
                &sock,
                &IpcRequest::RetryFailedItems {
                    root_id: args.root_id,
                    rel_paths: Vec::new(),
                },
                OPS_IPC_TIMEOUT,
            )
            .await?
            {
                IpcResponse::Ok(
                    ref payload @ IpcPayload::RetryFailedItemsResult {
                        retried_items,
                        roots_queued,
                        ref message,
                    },
                ) => {
                    if args.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&IpcResponse::Ok(payload.clone()))?
                        );
                    } else {
                        println!("{message} ({retried_items} item(s), {roots_queued} root(s))");
                    }
                    return Ok(());
                }
                IpcResponse::Error { code, message } => {
                    bail!("daemon error [{code}]: {message}");
                }
                other => bail!("unexpected IPC response: {other:?}"),
            }
        } else {
            paths.ensure_dirs_for_mode(system_mode)?;
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            let rejected = store.list_recent_rejected_uploads(500)?;
            let mut cleared = 0usize;
            for r in rejected {
                if args.root_id.is_some_and(|want| want != r.sync_root_id) {
                    continue;
                }
                if r.is_non_retryable_permanent_skip() {
                    continue;
                }
                if store.delete_rejected_upload(r.sync_root_id, &r.rel_path)? {
                    cleared += 1;
                }
            }
            for root in store.list_sync_roots()? {
                if args.root_id.is_some_and(|want| want != root.id) {
                    continue;
                }
                for df in store.list_dirty_staging_for_root(root.id)? {
                    if df.last_error.is_some() || df.dirty_state == DirtyStagingState::Rejected {
                        let _ = store.update_dirty_staging_state(
                            df.id,
                            DirtyStagingState::PendingUpload,
                            None,
                            None,
                        )?;
                        cleared += 1;
                    }
                }
            }
            let message = if cleared == 0 {
                "No failed or rejected items to retry.".to_string()
            } else {
                format!(
                    "Cleared {cleared} failed/rejected item(s) offline; start the daemon to sync them."
                )
            };
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "daemon_running": false,
                        "cleared_items": cleared,
                        "message": message,
                    }))?
                );
            } else {
                println!("{message}");
            }
            return Ok(());
        }
    }

    let filter: ActivityHistoryFilter = args.filter.into();
    let snapshot: ActivityHistorySnapshotDto = if daemon_live {
        match IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::QueryActivityHistory {
                filter,
                search: args.search.clone(),
                limit: args.limit,
            },
            OPS_IPC_TIMEOUT,
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::ActivityHistory(snap)) => *snap,
            IpcResponse::Error { code, message } => {
                bail!("daemon error [{code}]: {message}");
            }
            other => bail!("unexpected IPC response: {other:?}"),
        }
    } else {
        paths.ensure_dirs_for_mode(system_mode)?;
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        store.query_activity_history(filter, args.search.as_deref(), args.limit)?
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
    } else {
        println!(
            "Activity History [filter: {} | showing {}/{} | all: {}, uploads: {}, downloads: {}, errors: {}, skipped: {}, retryable: {}]",
            snapshot.filter.as_str(),
            snapshot.items.len(),
            snapshot.total_matching,
            snapshot.counts_all,
            snapshot.counts_uploads,
            snapshot.counts_downloads,
            snapshot.counts_errors,
            snapshot.counts_skipped,
            snapshot.retryable_failed_count,
        );
        if snapshot.items.is_empty() {
            println!("  (no matching entries)");
        } else {
            for item in &snapshot.items {
                let root_tag = item
                    .root_name
                    .as_deref()
                    .map(|r| format!("[{}] ", sanitize_single_line_display(r)))
                    .unwrap_or_default();
                let path_tag = item
                    .rel_path
                    .as_deref()
                    .map(|p| format!(" ({})", sanitize_single_line_display(p)))
                    .unwrap_or_default();
                println!(
                    "  {} {:<5} {:<24} {}{}{}",
                    item.timestamp,
                    item.level.as_str().to_uppercase(),
                    item.category,
                    root_tag,
                    sanitize_single_line_display(&item.message),
                    path_tag
                );
            }
        }
    }
    Ok(())
}
