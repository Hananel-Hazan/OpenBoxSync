//! CLI handler for `openboxsync recipe export` — exports tiny, secret-free plain-text
//! machine reconstruction manifests (Conda/Mamba, pip/uv/pipx, R, Julia, Rust/Node toolchains,
//! VS Code/Cursor/Windsurf extensions, OS packages, AI coding agent config inventory, and
//! credential-scrubbed Git repository remotes) alongside a tailored `RESTORE.md` guide.

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::recipe::{export_machine_recipe, MachineRecipeManifest, RecipeExportOptions};
use openboxsync_core::startup::effective_sync_root_path;
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct RecipeCommandArgs {
    #[command(subcommand)]
    pub action: RecipeSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum RecipeSubcommand {
    /// Export tiny plain-text reconstruction manifests (`RESTORE.md`, Conda, pip, editor extensions, Git remotes, OS packages) with zero secrets
    Export(RecipeExportArgs),
}

#[derive(Args, Debug)]
pub struct RecipeExportArgs {
    /// Target directory where recipe files will be written (required unless `--dry-run` is set)
    pub output_dir: Option<PathBuf>,

    /// Inspect tools and repositories and print the summary without writing files to disk
    #[arg(long)]
    pub dry_run: bool,

    /// Additional directory to scan shallowly (<= 3 levels) for Git repositories (repeatable)
    #[arg(long = "scan-git")]
    pub scan_git: Vec<PathBuf>,

    /// Skip scanning folders for Git repositories
    #[arg(long)]
    pub no_git_scan: bool,

    /// Emit raw JSON manifest
    #[arg(long)]
    pub json: bool,
}

pub async fn run_recipe_command(
    paths: &AppPaths,
    system_mode: bool,
    args: RecipeCommandArgs,
) -> Result<()> {
    match args.action {
        RecipeSubcommand::Export(exp_args) => {
            if !exp_args.dry_run && exp_args.output_dir.is_none() {
                bail!(
                    "Specify an output directory (e.g. `openboxsync recipe export ~/Box/machine-recipes/my-pc`) or pass `--dry-run`."
                );
            }
            let output_dir_display = exp_args.output_dir.clone();
            let state_root = paths.root().to_path_buf();
            let paths_clone = paths.clone();
            let emit_json = exp_args.json;
            let manifest = tokio::task::spawn_blocking(move || -> Result<MachineRecipeManifest> {
                let real_home =
                    RealUserHome::resolve().context("failed to resolve OS user home")?;
                let (enabled_presets, read_only_backup_roots, default_git_dirs) =
                    match StateStore::open_in_app_paths_for_mode(&paths_clone, system_mode) {
                        Ok(store) => {
                            let cfg = store.load_global_ignore_config().unwrap_or_default();
                            let roots = store.list_sync_roots().unwrap_or_default();
                            let mut ro_roots = Vec::new();
                            let mut git_dirs = Vec::new();
                            for r in &roots {
                                let eff = effective_sync_root_path(r).to_path_buf();
                                if r.sync_mode == SyncMode::BackupUploadOnly {
                                    ro_roots.push(eff.clone());
                                }
                                if r.enabled && r.sync_mode != SyncMode::OnlineOnly {
                                    git_dirs.push(eff);
                                }
                            }
                            (cfg.enabled_presets, ro_roots, git_dirs)
                        }
                        Err(_) => (Vec::new(), Vec::new(), Vec::new()),
                    };

                let git_scan_dirs = if exp_args.no_git_scan {
                    Vec::new()
                } else if !exp_args.scan_git.is_empty() {
                    exp_args.scan_git.clone()
                } else {
                    default_git_dirs
                };

                let opts = RecipeExportOptions {
                    output_dir: exp_args.output_dir.clone(),
                    user_home: real_home.path().to_path_buf(),
                    state_root: Some(state_root),
                    enabled_presets,
                    git_scan_dirs,
                    read_only_backup_roots,
                    dry_run: exp_args.dry_run,
                    skip_external_probes: false,
                };
                export_machine_recipe(&opts).context("failed to export machine recipe")
            })
            .await
            .context("recipe export worker panicked")??;

            if emit_json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                print_recipe_summary(&manifest, output_dir_display.as_deref());
            }
            Ok(())
        }
    }
}

fn print_recipe_summary(manifest: &MachineRecipeManifest, output_dir: Option<&std::path::Path>) {
    println!(
        "OpenBoxSync Machine Reconstruction Recipe{} ({})",
        if manifest.dry_run { " [DRY RUN]" } else { "" },
        manifest.hostname
    );
    if let Some(dir) = output_dir {
        println!(
            "  Target:          {}{}",
            dir.display(),
            if manifest.dry_run {
                " (not written)"
            } else {
                ""
            }
        );
    }
    println!(
        "  Files & Size:    {} file(s), {:.1} KiB total (zero secrets included)",
        manifest.generated_files.len(),
        (manifest.total_bytes_written as f64) / 1024.0
    );
    println!("  Collectors:");
    for c in &manifest.collectors {
        println!("    - [{}] {}: {}", c.status, c.collector, c.detail);
    }
    if !manifest.git_repositories.is_empty() {
        let local_only = manifest
            .git_repositories
            .iter()
            .filter(|r| r.needs_local_backup)
            .count();
        println!(
            "  Git Repos:       {} discovered ({} with uncommitted/unpushed/local-only work)",
            manifest.git_repositories.len(),
            local_only
        );
    }
    if !manifest.dry_run {
        println!("  Restore Guide:   see RESTORE.md inside the output directory.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser, Debug)]
    struct TestCli {
        #[command(subcommand)]
        cmd: TestTop,
    }

    #[derive(Subcommand, Debug)]
    enum TestTop {
        Recipe(RecipeCommandArgs),
    }

    #[test]
    fn test_recipe_cli_args_parse_export_flags() {
        let parsed = TestCli::try_parse_from([
            "openboxsync",
            "recipe",
            "export",
            "my_recipes",
            "--dry-run",
            "--scan-git",
            "repos_a",
            "--scan-git",
            "repos_b",
            "--json",
        ])
        .unwrap();
        let TestTop::Recipe(args) = parsed.cmd;
        let RecipeSubcommand::Export(exp) = args.action;
        assert_eq!(exp.output_dir, Some(PathBuf::from("my_recipes")));
        assert!(exp.dry_run);
        assert!(exp.json);
        assert!(!exp.no_git_scan);
        assert_eq!(
            exp.scan_git,
            vec![PathBuf::from("repos_a"), PathBuf::from("repos_b")]
        );
    }
}
