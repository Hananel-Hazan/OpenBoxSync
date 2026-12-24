//! Ignore rules, presets, profiles, live path testing (`ignore`), and heavy/noisy folder advisor (`analyze-root`).

use super::LONG_IPC_TIMEOUT;
use crate::cli_ignore_audit::{run_ignore_audit_command_async, IgnoreAuditArgs};
use anyhow::{bail, Result};
use clap::{Args, Subcommand};
use openboxsync_core::db::StateStore;
use openboxsync_core::ignore::{IgnorePresetId, IgnoreProfileBundle};
use openboxsync_core::ipc::{
    apply_offline_ignore_mutation, build_ignore_rules_snapshot, evaluate_ignore_path_test,
    is_socket_alive, IgnorePathTestResultDto, IgnoreRuleMutation, IgnoreRulesSnapshotDto,
    IpcClient, IpcPayload, IpcRequest, IpcResponse, NoisyFolderAdvisorDto,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{effective_sync_root_path, normalize_lexical_path};
use openboxsync_core::transfers::format_human_bytes;
use openboxsync_core::UNOFFICIAL_NOTICE;
use std::path::Path;
use std::time::Duration;

#[derive(Args, Debug)]
pub struct IgnoreCommandArgs {
    #[command(subcommand)]
    pub action: IgnoreSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum IgnoreSubcommand {
    /// List active ignore presets, global rules, per-folder rules, and root .boxignore status
    List(IgnoreListArgs),
    /// Add a global or per-folder ignore rule (untracking newly ignored items non-destructively)
    Add(IgnoreAddArgs),
    /// Remove a global or per-folder ignore rule by ID or pattern
    Remove(IgnoreRemoveArgs),
    /// List or toggle curated ignore preset packs (`ai_coding_agents`, `scientific_and_data_tools`, `local_llm_model_caches`, `ml_experiment_logs`, `python_ml_caches`, `build_outputs`, `ide_metadata`, `logs_and_temp`, `git_repositories`, `env_and_system_caches`)
    Preset(IgnorePresetArgs),
    /// List or apply curated multi-preset bundles (`developer`, `research`, `server`) that keep configs and skip reinstallable bloat
    Profile(IgnoreProfileArgs),
    /// Test whether a sample path is ignored (and optionally preview a draft pattern before saving)
    Test(IgnoreTestArgs),
    /// Audit a sync root or local directory for heavy tiny-file folders, .gitignore overlaps, and cache candidates
    Audit(IgnoreAuditArgs),
}

#[derive(Args, Debug)]
pub struct IgnoreListArgs {
    /// Filter output to a specific sync root ID
    #[arg(long)]
    pub root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct IgnoreAddArgs {
    /// Ignore pattern (e.g. `*.pyc`, `build/`, `/Logs/*.txt`, `!keep.log`)
    #[arg(allow_hyphen_values = true)]
    pub pattern: String,

    /// Apply only to a specific sync root ID (global across all folders when omitted)
    #[arg(long)]
    pub root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct IgnoreRemoveArgs {
    /// Rule ID or exact pattern string to remove
    #[arg(allow_hyphen_values = true)]
    pub id_or_pattern: String,

    /// Remove from a specific sync root ID (removes a global rule when omitted)
    #[arg(long)]
    pub root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct IgnorePresetArgs {
    /// Preset ID or alias (`ai`, `science`, `llm`, `ml-logs`, `python`, `build`, `ide`, `logs`, `git`, `server`); omit to list all presets
    pub preset: Option<String>,

    /// Enable the specified preset pack
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,

    /// Disable the specified preset pack
    #[arg(long, conflicts_with = "enable")]
    pub disable: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct IgnoreProfileArgs {
    /// Profile bundle name (`developer`, `research`, `server`); omit to list available bundles
    pub profile: Option<String>,

    /// Enable all presets in the named profile bundle (additive; never touches `.git/` or custom rules)
    #[arg(long)]
    pub apply: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct IgnoreTestArgs {
    /// Relative or absolute file/folder path to test
    pub sample_path: String,

    /// Evaluate within a specific sync root ID
    #[arg(long)]
    pub root_id: Option<i64>,

    /// Treat the tested path as a directory (also auto-detected when path ends with `/`)
    #[arg(long)]
    pub dir: bool,

    /// Optional candidate pattern to preview before saving (counts matching tracked items too)
    #[arg(long, allow_hyphen_values = true)]
    pub pattern: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct AnalyzeRootArgs {
    /// Optional sync root ID or local folder path (analyzes all enabled local roots when omitted)
    pub root: Option<String>,

    /// Maximum number of heavy/noisy subfolders to display
    #[arg(long, default_value_t = 20)]
    pub limit: usize,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

async fn load_ignore_snapshot(
    paths: &AppPaths,
    system_mode: bool,
    sock: &Path,
    daemon_live: bool,
) -> Result<IgnoreRulesSnapshotDto> {
    if daemon_live {
        match IpcClient::send(sock, &IpcRequest::GetIgnoreRules).await? {
            IpcResponse::Ok(IpcPayload::IgnoreRules(s)) => Ok(s),
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC response: {other:?}"),
        }
    } else {
        paths.ensure_dirs_for_mode(system_mode)?;
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        Ok(build_ignore_rules_snapshot(&store)?)
    }
}

pub async fn run_ignore_command(
    paths: &AppPaths,
    system_mode: bool,
    args: IgnoreCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;

    match args.action {
        IgnoreSubcommand::List(list_args) => {
            let mut snap = load_ignore_snapshot(paths, system_mode, &sock, daemon_live).await?;
            if let Some(rid) = list_args.root_id {
                snap.per_root_rules.retain(|r| r.root_id == rid);
            }
            if list_args.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                print_ignore_rules_snapshot(&snap, list_args.root_id);
            }
            Ok(())
        }
        IgnoreSubcommand::Add(add_args) => {
            let mutation = match add_args.root_id {
                Some(rid) => IgnoreRuleMutation::AddRootRule {
                    root_id: rid,
                    pattern: add_args.pattern,
                },
                None => IgnoreRuleMutation::AddGlobalRule {
                    pattern: add_args.pattern,
                },
            };
            run_ignore_mutation(
                paths,
                system_mode,
                &sock,
                daemon_live,
                mutation,
                add_args.json,
            )
            .await
        }
        IgnoreSubcommand::Remove(rem_args) => {
            let mutation = match rem_args.root_id {
                Some(rid) => IgnoreRuleMutation::RemoveRootRule {
                    root_id: rid,
                    id_or_pattern: rem_args.id_or_pattern,
                },
                None => IgnoreRuleMutation::RemoveGlobalRule {
                    id_or_pattern: rem_args.id_or_pattern,
                },
            };
            run_ignore_mutation(
                paths,
                system_mode,
                &sock,
                daemon_live,
                mutation,
                rem_args.json,
            )
            .await
        }
        IgnoreSubcommand::Preset(p_args) => {
            run_ignore_preset(paths, system_mode, &sock, daemon_live, p_args).await
        }
        IgnoreSubcommand::Profile(prof_args) => {
            run_ignore_profile(paths, system_mode, &sock, daemon_live, prof_args).await
        }
        IgnoreSubcommand::Test(t_args) => {
            run_ignore_test(paths, system_mode, &sock, daemon_live, t_args).await
        }
        IgnoreSubcommand::Audit(audit_args) => {
            Box::pin(run_ignore_audit_command_async(
                paths,
                system_mode,
                audit_args,
            ))
            .await
        }
    }
}

async fn run_ignore_preset(
    paths: &AppPaths,
    system_mode: bool,
    sock: &Path,
    daemon_live: bool,
    p_args: IgnorePresetArgs,
) -> Result<()> {
    let Some(ref raw_preset) = p_args.preset else {
        let snap = load_ignore_snapshot(paths, system_mode, sock, daemon_live).await?;
        if p_args.json {
            println!("{}", serde_json::to_string_pretty(&snap.presets)?);
        } else {
            println!("OpenBoxSync Ignore Presets:");
            for p in &snap.presets {
                println!(
                    "  - [{}] {} ({}) — {}",
                    if p.enabled { "enabled " } else { "disabled" },
                    p.id.as_str(),
                    p.label,
                    p.description
                );
                println!("      Patterns: {}", p.patterns.join(", "));
            }
        }
        return Ok(());
    };

    let preset = IgnorePresetId::parse(raw_preset).ok_or_else(|| {
        let valid = IgnorePresetId::ALL
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        anyhow::anyhow!("Unknown ignore preset '{raw_preset}'. Valid presets: {valid}")
    })?;
    if !p_args.enable && !p_args.disable {
        bail!(
            "Specify either --enable or --disable when naming a preset (`{}`)",
            preset.as_str()
        );
    }
    let mutation = IgnoreRuleMutation::SetPreset {
        preset,
        enabled: p_args.enable,
    };
    run_ignore_mutation(paths, system_mode, sock, daemon_live, mutation, p_args.json).await
}

async fn run_ignore_profile(
    paths: &AppPaths,
    system_mode: bool,
    sock: &Path,
    daemon_live: bool,
    prof_args: IgnoreProfileArgs,
) -> Result<()> {
    let Some(ref raw_profile) = prof_args.profile else {
        let snap = load_ignore_snapshot(paths, system_mode, sock, daemon_live).await?;
        if prof_args.json {
            println!("{}", serde_json::to_string_pretty(&snap.profile_bundles)?);
        } else {
            println!("OpenBoxSync Ignore Profile Bundles (Keep Config, Skip Bloat):");
            for b in &snap.profile_bundles {
                let preset_names: Vec<&str> = b.presets.iter().map(|p| p.as_str()).collect();
                println!(
                    "  - [{}] {} ({}) — {}",
                    if b.all_enabled {
                        "active  "
                    } else {
                        "inactive"
                    },
                    b.id.as_str(),
                    b.label,
                    b.description
                );
                println!("      Presets: {}", preset_names.join(", "));
            }
            println!(
                "\nApply a bundle with: openboxsync ignore profile <developer|research|server> --apply"
            );
        }
        return Ok(());
    };

    let bundle = IgnoreProfileBundle::parse(raw_profile).ok_or_else(|| {
        let valid = IgnoreProfileBundle::ALL
            .iter()
            .map(|b| b.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        anyhow::anyhow!("Unknown ignore profile bundle '{raw_profile}'. Valid profiles: {valid}")
    })?;
    if !prof_args.apply {
        if prof_args.json {
            let preset_names: Vec<&str> = bundle.presets().iter().map(|p| p.as_str()).collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "profile": bundle.as_str(),
                    "label": bundle.label(),
                    "description": bundle.description(),
                    "presets": preset_names,
                    "applied": false,
                }))?
            );
        } else {
            let preset_names: Vec<&str> = bundle.presets().iter().map(|p| p.as_str()).collect();
            println!("Profile '{}' ({}):", bundle.as_str(), bundle.label());
            println!("  Description: {}", bundle.description());
            println!("  Presets:     {}", preset_names.join(", "));
            println!(
                "  Apply with:  openboxsync ignore profile {} --apply",
                bundle.as_str()
            );
        }
        return Ok(());
    }
    let mutation = IgnoreRuleMutation::ApplyProfileBundle { bundle };
    run_ignore_mutation(
        paths,
        system_mode,
        sock,
        daemon_live,
        mutation,
        prof_args.json,
    )
    .await
}

async fn run_ignore_test(
    paths: &AppPaths,
    system_mode: bool,
    sock: &Path,
    daemon_live: bool,
    t_args: IgnoreTestArgs,
) -> Result<()> {
    let res = if daemon_live {
        match IpcClient::send(
            sock,
            &IpcRequest::TestIgnorePath {
                root_id: t_args.root_id,
                sample_path: t_args.sample_path,
                is_dir: t_args.dir,
                draft_pattern: t_args.pattern,
                draft_root_id: t_args.root_id,
            },
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::IgnorePathTested(r)) => *r,
            IpcResponse::Error { code, message } => {
                bail!("daemon error [{code}]: {message}");
            }
            other => bail!("unexpected IPC response: {other:?}"),
        }
    } else {
        paths.ensure_dirs_for_mode(system_mode)?;
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        evaluate_ignore_path_test(
            &store,
            t_args.root_id,
            &t_args.sample_path,
            t_args.dir,
            t_args.pattern.as_deref(),
            t_args.root_id,
        )
        .map_err(|m| anyhow::anyhow!(m))?
    };
    if t_args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        print_ignore_test_result(&res);
    }
    Ok(())
}

async fn run_ignore_mutation(
    paths: &AppPaths,
    system_mode: bool,
    sock: &Path,
    daemon_live: bool,
    mutation: IgnoreRuleMutation,
    as_json: bool,
) -> Result<()> {
    let out = if daemon_live {
        let req = IpcRequest::UpdateIgnoreRules {
            mutation: mutation.clone(),
        };
        let mut ipc_res = IpcClient::send_with_timeout(sock, &req, LONG_IPC_TIMEOUT).await;
        if matches!(
            ipc_res,
            Err(openboxsync_core::ipc::IpcError::Connect { .. }
                | openboxsync_core::ipc::IpcError::UnexpectedEof)
        ) {
            for _ in 0..8 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                ipc_res = IpcClient::send_with_timeout(sock, &req, LONG_IPC_TIMEOUT).await;
                if !matches!(
                    ipc_res,
                    Err(openboxsync_core::ipc::IpcError::Connect { .. }
                        | openboxsync_core::ipc::IpcError::UnexpectedEof)
                ) {
                    break;
                }
            }
        }
        match ipc_res {
            Ok(IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(res))) => *res,
            Ok(IpcResponse::Error { code, message }) => bail!("daemon error [{code}]: {message}"),
            Ok(other) => bail!("unexpected IPC response: {other:?}"),
            Err(openboxsync_core::ipc::IpcError::Connect { .. })
                if !is_socket_alive(sock).await =>
            {
                paths.ensure_dirs_for_mode(system_mode)?;
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                apply_offline_ignore_mutation(&store, mutation).map_err(|e| anyhow::anyhow!(e))?
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        paths.ensure_dirs_for_mode(system_mode)?;
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        apply_offline_ignore_mutation(&store, mutation).map_err(|e| anyhow::anyhow!(e))?
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("{}", out.message);
        if out.untracked_files + out.untracked_folders > 0 {
            println!(
                "  Untracked locally: {} file(s), {} folder(s) ({})",
                out.untracked_files,
                out.untracked_folders,
                format_human_bytes(out.untracked_bytes)
            );
        }
    }
    Ok(())
}

pub async fn run_analyze_root_command(
    paths: &AppPaths,
    system_mode: bool,
    args: AnalyzeRootArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;

    let mut offline_store: Option<StateStore> = None;
    let target_root_id: Option<i64> = match args.root.as_deref() {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if let Ok(id) = trimmed.parse::<i64>() {
                Some(id)
            } else {
                paths.ensure_dirs_for_mode(system_mode)?;
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                let target_norm = normalize_lexical_path(Path::new(trimmed));
                let matched = store
                    .list_sync_roots()?
                    .into_iter()
                    .find(|r| {
                        r.name == trimmed
                            || normalize_lexical_path(effective_sync_root_path(r)) == target_norm
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("No configured sync root matches '{trimmed}'")
                    })?;
                let matched_id = matched.id;
                offline_store = Some(store);
                Some(matched_id)
            }
        }
    };

    let dto = if daemon_live {
        drop(offline_store);
        match IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::AnalyzeNoisyFolders {
                root_id: target_root_id,
                limit: args.limit,
            },
            LONG_IPC_TIMEOUT,
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::NoisyFolders(d)) => d,
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC response: {other:?}"),
        }
    } else {
        let store = match offline_store {
            Some(s) => s,
            None => {
                paths.ensure_dirs_for_mode(system_mode)?;
                StateStore::open_in_app_paths_for_mode(paths, system_mode)?
            }
        };
        let candidates = store.analyze_noisy_folders(target_root_id, args.limit.clamp(1, 100))?;
        NoisyFolderAdvisorDto {
            target_root_id,
            candidates,
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&dto)?);
    } else {
        print_noisy_folder_advisor(&dto, system_mode);
    }
    Ok(())
}

fn print_ignore_rules_snapshot(snap: &IgnoreRulesSnapshotDto, root_filter: Option<i64>) {
    println!("OpenBoxSync Ignore Rules ({UNOFFICIAL_NOTICE})");
    if root_filter.is_none() {
        println!("\n  Preset Packs:");
        for p in &snap.presets {
            println!(
                "    - [{}] {} ({})",
                if p.enabled { "enabled " } else { "disabled" },
                p.label,
                p.id.as_str()
            );
        }
        println!("\n  Global Rules ({}):", snap.global_rules.len());
        if snap.global_rules.is_empty() {
            println!("    (none)");
        } else {
            for r in &snap.global_rules {
                println!("    - [#{}] {}", r.id, r.pattern);
            }
        }
    }
    println!("\n  Per-Folder Rules:");
    for root in &snap.per_root_rules {
        println!(
            "    Root #{} '{}' ({}):",
            root.root_id, root.root_name, root.effective_path
        );
        if root.glob_rules.is_empty() && !root.has_root_boxignore {
            println!("      (no custom per-folder rules)");
        } else {
            for g in &root.glob_rules {
                println!("      - [#{}] {}", g.id, g.pattern);
            }
            if root.has_root_boxignore {
                let line_count = root
                    .root_boxignore_content
                    .as_deref()
                    .map(|c| {
                        c.lines()
                            .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
                            .count()
                    })
                    .unwrap_or(0);
                println!("      - .boxignore file present ({line_count} active rule line(s))");
            }
        }
    }
}

fn print_ignore_test_result(res: &IgnorePathTestResultDto) {
    let kind = if res.is_dir { "folder" } else { "file" };
    println!("Path Test: '{}' ({kind})", res.sample_path);
    if let Some(ref rname) = res.root_name {
        println!("  Sync Folder:   {rname}");
    }
    println!(
        "  Current State: {}",
        if res.current.ignored {
            "IGNORED"
        } else if res.current.kept_by_negation {
            "SYNCED (kept via !negation override)"
        } else {
            "SYNCED"
        }
    );
    if let Some(ref layer) = res.current.matched_layer {
        let pat = res
            .current
            .matched_pattern
            .as_deref()
            .map(|p| format!(" (`{p}`)"))
            .unwrap_or_default();
        let via = res
            .current
            .matched_ancestor_dir
            .as_deref()
            .map(|a| format!(" via folder `{a}`"))
            .unwrap_or_default();
        println!("  Matched Rule:  {}{pat}{via}", layer.friendly_label());
    }
    if let Some(ref dp) = res.draft_pattern {
        println!("\n  Draft Pattern Preview (`{dp}`):");
        if let Some(ref de) = res.draft_evaluation {
            println!(
                "    Sample Path: {}",
                if de.ignored { "IGNORED" } else { "SYNCED" }
            );
        }
        if let Some(ref prev) = res.draft_tracked_preview {
            println!(
                "    Tracked Items Matched: {} file(s), {} folder(s) ({})",
                prev.matched_files,
                prev.matched_folders,
                format_human_bytes(prev.matched_bytes)
            );
            for sp in &prev.sample_paths {
                println!("      - {sp}");
            }
        }
    }
}

fn format_advisor_tiny_file_hint(file_count: usize, total_bytes: u64) -> Option<String> {
    if file_count < 500 {
        return None;
    }
    let avg_bytes = total_bytes / (file_count as u64);
    if avg_bytes > 256 * 1024 {
        return None;
    }
    // Box caps upload creation at ~240 files/min per account across all machines.
    let min_mins = (file_count as u64).div_ceil(240);
    let dur_str = if min_mins >= 60 {
        format!("~{:.1} hr", min_mins as f64 / 60.0)
    } else {
        format!("~{min_mins} min")
    };
    Some(format!(
        "Many small files (avg {}/file) are paced by Box's ~240 uploads/min quota ({dur_str}+ initial upload time at single-host pace).",
        format_human_bytes(avg_bytes)
    ))
}

fn print_noisy_folder_advisor(dto: &NoisyFolderAdvisorDto, system_mode: bool) {
    let cli_prefix = if system_mode {
        "openboxsync --system"
    } else {
        "openboxsync"
    };
    println!("OpenBoxSync Heavy & Noisy Folder Advisor ({UNOFFICIAL_NOTICE})");
    if dto.candidates.is_empty() {
        println!("  No heavy or noisy tracked subfolders detected.");
        return;
    }
    for c in &dto.candidates {
        let avg_suffix = if c.file_count >= 100 {
            let avg_bytes = c.total_bytes / (c.file_count as u64);
            format!(", avg {}/file", format_human_bytes(avg_bytes))
        } else {
            String::new()
        };
        println!(
            "  - [{}] {}: {} ({} files{avg_suffix}, {} subfolders, {})",
            c.root_name,
            c.rel_path,
            c.reason,
            c.file_count,
            c.folder_count,
            format_human_bytes(c.total_bytes)
        );
        if let Some(hint) = format_advisor_tiny_file_hint(c.file_count, c.total_bytes) {
            println!("      Note: {hint}");
        }
        if let Some(ref gp) = c.suggested_global_pattern {
            println!("      Suggested ignore rule: {cli_prefix} ignore add '{gp}'");
        } else {
            println!(
                "      Suggested folder ignore: {cli_prefix} ignore add '{}' --root-id {}",
                c.suggested_root_pattern, c.sync_root_id
            );
        }
        if c.can_make_online_only {
            println!(
                "      Or free disk space (0 B): {cli_prefix} make-online-only '{}'",
                c.full_local_path
            );
        }
    }
}

#[cfg(test)]
mod advisor_format_tests {
    use super::format_advisor_tiny_file_hint;

    #[test]
    fn test_format_advisor_tiny_file_hint_thresholds() {
        assert!(format_advisor_tiny_file_hint(100, 100 * 1024).is_none());
        assert!(format_advisor_tiny_file_hint(1_000, 1_000 * 1024 * 1024).is_none());
        let hint = format_advisor_tiny_file_hint(14_400, 14_400 * 4 * 1024)
            .expect("expected tiny-file pacing hint for 14,400 x 4 KiB files");
        assert!(hint.contains("240 uploads/min"));
        assert!(hint.contains("~1.0 hr"));
    }
}
