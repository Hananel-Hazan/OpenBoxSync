//! Privacy-safe Machine Reconstruction Recipe Exporter.
//!
//! When users skip gigabytes of reinstallable Conda environments, Python/Rust/Node/R/Julia
//! package caches, and IDE extension binaries during backup, this module exports a compact
//! (typically a few kilobytes) plain-text set of reconstruction manifests plus a tailored
//! `RESTORE.md` guide so the machine can be rebuilt cleanly after disk failure or OS reinstall.
//!
//! Safety invariants:
//! - Strictly read-only on all inspected environments, repositories, and system tools.
//! - Zero secrets exported: never copies `.env`, `.credentials.json`, tokens, or SSH keys, and
//!   scrubs embedded credentials/PATs from every Git remote URL.
//! - Subprocesses run with sanitized host environment (`sanitize_host_command_env`), `stdin`
//!   closed, bounded wall-clock timeouts, and bounded output buffers.
//! - Never writes into configured `BackupUploadOnly` sync roots.

use crate::ignore::IgnorePresetId;
use crate::paths::{sanitize_host_command_env, write_file_atomic_preserve_dir, RealUserHome};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use thiserror::Error;

const DEFAULT_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_GIT_SCAN_DEPTH: usize = 3;
const MAX_GIT_REPOS_SCANNED: usize = 250;

#[derive(Debug, Error)]
pub enum RecipeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Validation(String),
}

#[derive(Debug, Clone)]
pub struct RecipeExportOptions {
    /// Target directory where the recipe bundle will be written (`None` only when `dry_run` is true).
    pub output_dir: Option<PathBuf>,
    /// True OS user home directory to inspect (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.julia`, etc.).
    pub user_home: PathBuf,
    /// Optional OpenBoxSync state root passed to `sanitize_host_command_env` so portable `.AppImage.home`
    /// never leaks into host CLI probes (`conda`, `pip`, `code`, `git`, `dpkg`, etc.).
    pub state_root: Option<PathBuf>,
    /// Active ignore presets (included in `manifest.json` for context).
    pub enabled_presets: Vec<IgnorePresetId>,
    /// Directories to scan shallowly (`<= 3` levels) for Git repositories (remotes + dirty/unpushed status).
    pub git_scan_dirs: Vec<PathBuf>,
    /// Optional list of `BackupUploadOnly` root paths that must never be written into.
    pub read_only_backup_roots: Vec<PathBuf>,
    /// When `true`, runs collectors and builds the manifest without writing files to disk.
    pub dry_run: bool,
    /// When `true`, skips probing external CLI tools (useful for fast offline/unit checks).
    pub skip_external_probes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CondaEnvRecipeEntry {
    pub name: String,
    pub from_history_file: Option<String>,
    pub full_export_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRepoRecipeEntry {
    pub path: String,
    pub branch: Option<String>,
    pub origin_url: Option<String>,
    pub dirty: bool,
    pub ahead_count: Option<u32>,
    pub needs_local_backup: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiAgentsInventory {
    pub claude_md_present: bool,
    pub claude_settings_present: bool,
    pub claude_skills_count: usize,
    pub claude_agents_count: usize,
    pub claude_hooks_count: usize,
    pub claude_project_memory_dirs: usize,
    pub claude_installed_plugins: Vec<String>,
    pub codex_config_present: bool,
    pub gemini_md_present: bool,
    pub gemini_settings_present: bool,
    pub gemini_brain_dirs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorStatusEntry {
    pub collector: String,
    pub status: String,
    pub detail: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineRecipeManifest {
    pub schema_version: u32,
    pub generated_at_utc: String,
    pub openboxsync_version: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub enabled_ignore_presets: Vec<String>,
    pub conda_environments: Vec<CondaEnvRecipeEntry>,
    pub git_repositories: Vec<GitRepoRecipeEntry>,
    pub ai_agents: AiAgentsInventory,
    pub collectors: Vec<CollectorStatusEntry>,
    pub generated_files: Vec<String>,
    pub total_bytes_written: u64,
    pub dry_run: bool,
}

/// Scrubs embedded passwords, HTTP Basic auth credentials, and personal access tokens (PATs)
/// from Git remote URLs while preserving the repository host and path for reconstruction.
pub fn scrub_git_remote_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("://") {
        if let Ok(mut parsed) = url::Url::parse(trimmed) {
            let scheme = parsed.scheme().to_ascii_lowercase();
            let _ = parsed.set_password(None);
            if matches!(scheme.as_str(), "http" | "https") && !parsed.username().is_empty() {
                // HTTPS Git remotes frequently embed a PAT as the username (`https://ghp_xxx@github.com/...`).
                let _ = parsed.set_username("");
            }
            return parsed.to_string();
        }
    }
    // SCP-style SSH URL (`user:pass@host:org/repo.git` or `git@github.com:org/repo.git`)
    if let Some((userinfo, rest)) = trimmed.split_once('@') {
        if let Some((user, _pass)) = userinfo.split_once(':') {
            return format!("{user}@{rest}");
        }
    }
    trimmed.to_string()
}

/// Scrubs URL credentials (`scheme://user:pass@host` / `scheme://token@host`), YAML
/// `proxy_servers` values/credentials, and Anaconda `/t/<TOKEN>/` URL tokens from exported
/// `.condarc`, `conda env export`, and `pip freeze` text while preserving non-secret structure.
pub fn scrub_recipe_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut proxy_block_indent: Option<usize> = None;

    for raw_line in input.split_inclusive('\n') {
        let (line, eol) = if let Some(s) = raw_line.strip_suffix("\r\n") {
            (s, "\r\n")
        } else if let Some(s) = raw_line.strip_suffix('\n') {
            (s, "\n")
        } else {
            (raw_line, "")
        };

        let trimmed_start = line.trim_start();
        let leading = &line[..line.len() - trimmed_start.len()];
        let indent = leading.len();

        if let Some(base_indent) = proxy_block_indent {
            if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
                out.push_str(line);
                out.push_str(eol);
                continue;
            }
            if indent > base_indent {
                if let Some((key, _val)) = trimmed_start.split_once(':') {
                    out.push_str(leading);
                    out.push_str(key);
                    out.push_str(": [REDACTED]");
                    out.push_str(eol);
                } else if trimmed_start.starts_with('-') {
                    out.push_str(leading);
                    out.push_str("- [REDACTED]");
                    out.push_str(eol);
                } else {
                    out.push_str(leading);
                    out.push_str("[REDACTED]");
                    out.push_str(eol);
                }
                continue;
            }
            proxy_block_indent = None;
        }

        let proxy_key_rest = trimmed_start
            .strip_prefix("proxy_servers:")
            .or_else(|| trimmed_start.strip_prefix("\"proxy_servers\":"))
            .or_else(|| trimmed_start.strip_prefix("'proxy_servers':"));
        if let Some(after_key) = proxy_key_rest {
            let val_trimmed = after_key.trim();
            if val_trimmed.is_empty() || val_trimmed.starts_with('#') {
                proxy_block_indent = Some(indent);
                out.push_str(line);
                out.push_str(eol);
            } else {
                let key_len = trimmed_start.len() - after_key.len();
                out.push_str(leading);
                out.push_str(&trimmed_start[..key_len]);
                out.push_str(" [REDACTED]");
                out.push_str(eol);
            }
            continue;
        }

        out.push_str(&scrub_urls_in_line(line));
        out.push_str(eol);
    }

    out
}

fn is_recipe_url_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | b'"'
            | b'\''
            | b','
            | b';'
            | b')'
            | b']'
            | b'}'
            | b'>'
            | b'`'
    )
}

fn scrub_single_recipe_url(url: &str) -> String {
    let Some(sep_idx) = url.find("://") else {
        return url.to_string();
    };
    let after_sep = sep_idx + 3;
    let body = &url[after_sep..];
    let auth_end = body.find(['/', '?', '#']).unwrap_or(body.len());
    let authority = &body[..auth_end];
    let rest = &body[auth_end..];

    let clean_authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => host_port,
        None => authority,
    };

    // Scrub Anaconda private-channel tokens of the form `/t/<TOKEN>/...` or trailing `/t/<TOKEN>`.
    let mut clean_rest = String::with_capacity(rest.len());
    let mut cursor = rest;
    while let Some(tok_pos) = cursor.find("/t/") {
        let token_start = tok_pos + 3;
        let token_tail = &cursor[token_start..];
        let token_len = token_tail.find(['/', '?', '#']).unwrap_or(token_tail.len());
        if token_len == 0 {
            clean_rest.push_str(&cursor[..token_start]);
            cursor = token_tail;
            continue;
        }
        clean_rest.push_str(&cursor[..token_start]);
        clean_rest.push_str("[REDACTED]");
        cursor = &token_tail[token_len..];
    }
    clean_rest.push_str(cursor);

    let mut out = String::with_capacity(url.len());
    out.push_str(&url[..after_sep]);
    out.push_str(clean_authority);
    out.push_str(&clean_rest);
    out
}

fn scrub_urls_in_line(line: &str) -> String {
    if !line.contains("://") {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(sep_idx) = rest.find("://") {
        let bytes = rest.as_bytes();
        let mut scheme_start = sep_idx;
        while scheme_start > 0 {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let valid_scheme = scheme_start < sep_idx && bytes[scheme_start].is_ascii_alphabetic();
        if !valid_scheme {
            out.push_str(&rest[..sep_idx + 3]);
            rest = &rest[sep_idx + 3..];
            continue;
        }
        out.push_str(&rest[..scheme_start]);
        let after_scheme = &rest[scheme_start..];
        let url_end = after_scheme
            .bytes()
            .position(is_recipe_url_delim)
            .unwrap_or(after_scheme.len());
        let url = &after_scheme[..url_end];
        out.push_str(&scrub_single_recipe_url(url));
        rest = &after_scheme[url_end..];
    }
    out.push_str(rest);
    out
}

/// Rejects output directories located inside any configured `BackupUploadOnly` sync root so
/// OpenBoxSync never violates its zero-local-writes guarantee on read-only backup volumes.
/// Resolves relative paths against `current_dir()` and canonicalizes existing ancestor prefixes
/// so relative-path and symlink escapes into a read-only backup root are always blocked.
pub fn validate_recipe_output_dir(
    output_dir: &Path,
    read_only_backup_roots: &[PathBuf],
) -> Result<(), RecipeError> {
    if output_dir.as_os_str().is_empty() {
        return Err(RecipeError::Validation(
            "Recipe output directory cannot be empty".to_string(),
        ));
    }
    let cwd = std::env::current_dir()?;
    let abs_out = if output_dir.is_absolute() {
        output_dir.to_path_buf()
    } else {
        cwd.join(output_dir)
    };
    let lex_out = normalize_lexical_path(&abs_out);
    let res_out = crate::startup::resolve_existing_prefix(&abs_out);
    for ro_root in read_only_backup_roots {
        let abs_root = if ro_root.is_absolute() {
            ro_root.clone()
        } else {
            cwd.join(ro_root)
        };
        let lex_root = normalize_lexical_path(&abs_root);
        let res_root = crate::startup::resolve_existing_prefix(&abs_root);
        if lex_out == lex_root
            || lex_out.starts_with(&lex_root)
            || res_out == res_root
            || res_out.starts_with(&res_root)
        {
            return Err(RecipeError::Validation(format!(
                "Refusing to write recipe files inside read-only BackupUploadOnly root '{}'. Choose an output directory outside read-only backup roots.",
                ro_root.display()
            )));
        }
    }
    Ok(())
}

/// Runs all privacy-safe recipe collectors, renders `RESTORE.md` + `manifest.json`, and atomically
/// writes the bundle to `options.output_dir` (unless `options.dry_run` is true).
pub fn export_machine_recipe(
    options: &RecipeExportOptions,
) -> Result<MachineRecipeManifest, RecipeError> {
    if !options.dry_run {
        let out_dir = options.output_dir.as_deref().ok_or_else(|| {
            RecipeError::Validation(
                "An output directory is required unless --dry-run is specified".to_string(),
            )
        })?;
        validate_recipe_output_dir(out_dir, &options.read_only_backup_roots)?;
    }

    let real_home = RealUserHome::from_path(options.user_home.clone());
    let hostname = crate::alerts::local_hostname_label();
    let generated_at_utc = Utc::now().to_rfc3339();

    let mut staged_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut collectors: Vec<CollectorStatusEntry> = Vec::new();
    let mut conda_environments: Vec<CondaEnvRecipeEntry> = Vec::new();

    // 1. AI Coding Agents non-secret config & memory inventory (pure filesystem, no secrets).
    let ai_agents = collect_ai_agent_inventory(&options.user_home);
    let ai_json = serde_json::to_vec_pretty(&ai_agents)?;
    staged_files.insert("ai-agents.json".to_string(), ai_json);
    collectors.push(CollectorStatusEntry {
        collector: "ai_agents".to_string(),
        status: "ok".to_string(),
        detail: format!(
            "claude(md={}, skills={}, memories={}, plugins={}), codex(cfg={}), gemini(md={}, brains={})",
            ai_agents.claude_md_present,
            ai_agents.claude_skills_count,
            ai_agents.claude_project_memory_dirs,
            ai_agents.claude_installed_plugins.len(),
            ai_agents.codex_config_present,
            ai_agents.gemini_md_present,
            ai_agents.gemini_brain_dirs,
        ),
        files: vec!["ai-agents.json".to_string()],
    });

    // 2. Julia environment recipes (`~/.julia/environments/*/Project.toml` & `Manifest.toml`).
    let julia_files = collect_julia_environment_files(&options.user_home, &mut staged_files);
    collectors.push(CollectorStatusEntry {
        collector: "julia_environments".to_string(),
        status: if julia_files.is_empty() {
            "not_found"
        } else {
            "ok"
        }
        .to_string(),
        detail: if julia_files.is_empty() {
            "no ~/.julia/environments manifests found".to_string()
        } else {
            format!("captured {} Julia manifest file(s)", julia_files.len())
        },
        files: julia_files,
    });

    // 3. Non-secret `~/.condarc` config (if present, scrubbed of credentials/tokens/proxy creds).
    let condarc_path = options.user_home.join(".condarc");
    if let Ok(bytes) = fs::read(&condarc_path) {
        if bytes.len() <= 256 * 1024 {
            let scrubbed = scrub_recipe_secrets(&String::from_utf8_lossy(&bytes));
            staged_files.insert("conda/condarc.yml".to_string(), scrubbed.into_bytes());
        }
    }

    // 4. External tool probes (best-effort, sanitized env, bounded timeout).
    if !options.skip_external_probes {
        collect_conda_recipes(
            &real_home,
            options.state_root.as_deref(),
            &mut staged_files,
            &mut conda_environments,
            &mut collectors,
        );
        collect_python_recipes(
            &real_home,
            options.state_root.as_deref(),
            &mut staged_files,
            &mut collectors,
        );
        collect_r_packages(
            &real_home,
            options.state_root.as_deref(),
            &mut staged_files,
            &mut collectors,
        );
        collect_toolchain_recipes(
            &real_home,
            options.state_root.as_deref(),
            &mut staged_files,
            &mut collectors,
        );
        collect_editor_extensions(
            &real_home,
            options.state_root.as_deref(),
            &mut staged_files,
            &mut collectors,
        );
        collect_os_packages(
            &real_home,
            options.state_root.as_deref(),
            &mut staged_files,
            &mut collectors,
        );
    } else {
        collectors.push(CollectorStatusEntry {
            collector: "external_tools".to_string(),
            status: "skipped".to_string(),
            detail: "external CLI probes skipped by option".to_string(),
            files: Vec::new(),
        });
    }

    // 5. Git repositories inventory (remotes scrubbed + dirty/unpushed flags).
    let git_repositories = if options.git_scan_dirs.is_empty() {
        Vec::new()
    } else {
        scan_git_repositories_in_dirs(
            &options.git_scan_dirs,
            &real_home,
            options.state_root.as_deref(),
            !options.skip_external_probes,
        )
    };
    if !git_repositories.is_empty() {
        let json_bytes = serde_json::to_vec_pretty(&git_repositories)?;
        staged_files.insert("git-repos.json".to_string(), json_bytes);
        let mut tsv = String::from("path\tbranch\torigin_url\tdirty\tahead\tneeds_local_backup\n");
        for r in &git_repositories {
            tsv.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                r.path.replace('\t', " "),
                r.branch.as_deref().unwrap_or(""),
                r.origin_url.as_deref().unwrap_or(""),
                r.dirty,
                r.ahead_count.map(|n| n.to_string()).unwrap_or_default(),
                r.needs_local_backup
            ));
        }
        staged_files.insert("git-repos.tsv".to_string(), tsv.into_bytes());
        let local_only = git_repositories
            .iter()
            .filter(|r| r.needs_local_backup)
            .count();
        collectors.push(CollectorStatusEntry {
            collector: "git_repositories".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "{} repo(s) found ({} with uncommitted/unpushed/local-only work)",
                git_repositories.len(),
                local_only
            ),
            files: vec!["git-repos.json".to_string(), "git-repos.tsv".to_string()],
        });
    } else if !options.git_scan_dirs.is_empty() {
        collectors.push(CollectorStatusEntry {
            collector: "git_repositories".to_string(),
            status: "not_found".to_string(),
            detail: "no git repositories found in scanned folders".to_string(),
            files: Vec::new(),
        });
    }

    let enabled_ignore_presets: Vec<String> = options
        .enabled_presets
        .iter()
        .map(|p| p.as_str().to_string())
        .collect();

    // 6. Generate tailored human-readable `RESTORE.md` cheat sheet.
    let restore_md = render_restore_markdown(
        &hostname,
        &generated_at_utc,
        &conda_environments,
        &git_repositories,
        &ai_agents,
        &staged_files,
    );
    staged_files.insert("RESTORE.md".to_string(), restore_md.into_bytes());

    let mut generated_files: Vec<String> = staged_files.keys().cloned().collect();
    generated_files.push("manifest.json".to_string());
    generated_files.sort();

    let mut manifest = MachineRecipeManifest {
        schema_version: 1,
        generated_at_utc,
        openboxsync_version: crate::APP_VERSION.to_string(),
        hostname,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        enabled_ignore_presets,
        conda_environments,
        git_repositories,
        ai_agents,
        collectors,
        generated_files,
        total_bytes_written: 0,
        dry_run: options.dry_run,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let total_bytes: u64 =
        staged_files.values().map(|b| b.len() as u64).sum::<u64>() + manifest_bytes.len() as u64;
    manifest.total_bytes_written = total_bytes;

    // Re-serialize manifest with accurate `total_bytes_written`.
    let final_manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    staged_files.insert("manifest.json".to_string(), final_manifest_bytes);

    if !options.dry_run {
        let out_dir = options
            .output_dir
            .as_deref()
            .expect("validated output_dir above");
        fs::create_dir_all(out_dir)?;
        for (rel, bytes) in &staged_files {
            let dest = out_dir.join(rel);
            write_file_atomic_preserve_dir(&dest, bytes, 0o644)?;
        }
    }

    Ok(manifest)
}

/// Collects a strictly non-secret inventory of installed AI coding agent configurations, skills,
/// and persistent project memory folders under `user_home`.
pub fn collect_ai_agent_inventory(user_home: &Path) -> AiAgentsInventory {
    let mut inv = AiAgentsInventory::default();

    let claude_dir = user_home.join(".claude");
    if claude_dir.is_dir() {
        inv.claude_md_present = claude_dir.join("CLAUDE.md").is_file();
        inv.claude_settings_present = claude_dir.join("settings.json").is_file();
        inv.claude_skills_count = count_immediate_entries(&claude_dir.join("skills"));
        inv.claude_agents_count = count_immediate_entries(&claude_dir.join("agents"));
        inv.claude_hooks_count = count_immediate_entries(&claude_dir.join("hooks"));

        let projects_dir = claude_dir.join("projects");
        if let Ok(entries) = fs::read_dir(&projects_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() && (p.join("memory").is_dir() || p.join("MEMORY.md").is_file()) {
                    inv.claude_project_memory_dirs += 1;
                }
            }
        }

        let plugins_json = claude_dir.join("plugins").join("installed_plugins.json");
        if let Ok(raw) = fs::read_to_string(&plugins_json) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(map) = val.get("plugins").and_then(|v| v.as_object()) {
                    let mut names: Vec<String> = map.keys().cloned().collect();
                    names.sort();
                    inv.claude_installed_plugins = names;
                }
            }
        }
    }

    let codex_dir = user_home.join(".codex");
    if codex_dir.is_dir() {
        inv.codex_config_present = codex_dir.join("config.toml").is_file();
    }

    let gemini_dir = user_home.join(".gemini");
    if gemini_dir.is_dir() {
        inv.gemini_md_present = gemini_dir.join("GEMINI.md").is_file();
        inv.gemini_settings_present =
            gemini_dir.join("settings.json").is_file() || gemini_dir.join("config").is_dir();
        inv.gemini_brain_dirs = count_immediate_entries(&gemini_dir.join("antigravity/brain"));
    }

    inv
}

fn count_immediate_entries(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|rd| rd.flatten().count())
        .unwrap_or(0)
}

fn collect_julia_environment_files(
    user_home: &Path,
    staged: &mut BTreeMap<String, Vec<u8>>,
) -> Vec<String> {
    let mut files = Vec::new();
    let envs_dir = user_home.join(".julia").join("environments");
    let Ok(entries) = fs::read_dir(&envs_dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let env_path = entry.path();
        if !env_path.is_dir() {
            continue;
        }
        let env_name = sanitize_recipe_filename(&entry.file_name().to_string_lossy());
        for fname in ["Project.toml", "Manifest.toml"] {
            let p = env_path.join(fname);
            if let Ok(bytes) = fs::read(&p) {
                if bytes.len() <= MAX_SUBPROCESS_OUTPUT_BYTES {
                    let rel = format!("science/julia-{env_name}-{fname}");
                    staged.insert(rel.clone(), bytes);
                    files.push(rel);
                }
            }
        }
    }
    files.sort();
    files
}

fn discover_conda_binary(user_home: &Path) -> Option<PathBuf> {
    for bin_name in ["mamba", "conda", "micromamba"] {
        if let Some(found) = find_on_path(bin_name) {
            return Some(found);
        }
    }
    #[cfg(windows)]
    let subpaths = [
        "miniforge3/Scripts/conda.exe",
        "mambaforge/Scripts/conda.exe",
        "miniconda3/Scripts/conda.exe",
        "anaconda3/Scripts/conda.exe",
    ];
    #[cfg(not(windows))]
    let subpaths = [
        "miniforge3/bin/conda",
        "mambaforge/bin/conda",
        "miniconda3/bin/conda",
        "anaconda3/bin/conda",
        ".local/bin/micromamba",
    ];
    for rel in subpaths {
        let p = user_home.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn collect_conda_recipes(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    conda_envs_out: &mut Vec<CondaEnvRecipeEntry>,
    collectors: &mut Vec<CollectorStatusEntry>,
) {
    let Some(conda_bin) = discover_conda_binary(real_home.path()) else {
        collectors.push(CollectorStatusEntry {
            collector: "conda".to_string(),
            status: "not_installed".to_string(),
            detail: "conda/mamba/micromamba not found".to_string(),
            files: Vec::new(),
        });
        return;
    };

    let Some(info_json) = run_bounded_probe(
        &conda_bin,
        &["info", "--envs", "--json"],
        real_home,
        state_root,
        DEFAULT_SUBPROCESS_TIMEOUT,
    ) else {
        collectors.push(CollectorStatusEntry {
            collector: "conda".to_string(),
            status: "error".to_string(),
            detail: format!("failed to query `{}` environments", conda_bin.display()),
            files: Vec::new(),
        });
        return;
    };

    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&info_json) else {
        collectors.push(CollectorStatusEntry {
            collector: "conda".to_string(),
            status: "error".to_string(),
            detail: "could not parse conda environment list JSON".to_string(),
            files: Vec::new(),
        });
        return;
    };

    let mut env_paths: Vec<PathBuf> = parsed
        .get("envs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(PathBuf::from))
                .collect()
        })
        .unwrap_or_default();
    env_paths.truncate(20);

    let mut files = Vec::new();
    let mut seen_names = BTreeSet::new();
    for (idx, env_path) in env_paths.iter().enumerate() {
        let raw_name = if idx == 0 {
            "base".to_string()
        } else {
            env_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("env-{idx}"))
        };
        let mut clean_name = sanitize_recipe_filename(&raw_name);
        if !seen_names.insert(clean_name.clone()) {
            clean_name = format!("{clean_name}-{idx}");
            seen_names.insert(clean_name.clone());
        }
        let prefix_str = env_path.to_string_lossy().into_owned();

        let from_hist = run_bounded_probe(
            &conda_bin,
            &["env", "export", "-p", &prefix_str, "--from-history"],
            real_home,
            state_root,
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            let rel = format!("conda/{clean_name}.from-history.yml");
            staged.insert(rel.clone(), scrub_recipe_secrets(&s).into_bytes());
            files.push(rel.clone());
            rel
        });

        let full_exp = run_bounded_probe(
            &conda_bin,
            &["env", "export", "-p", &prefix_str, "--no-builds"],
            real_home,
            state_root,
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            let rel = format!("conda/{clean_name}.yml");
            staged.insert(rel.clone(), scrub_recipe_secrets(&s).into_bytes());
            files.push(rel.clone());
            rel
        });

        if from_hist.is_some() || full_exp.is_some() {
            conda_envs_out.push(CondaEnvRecipeEntry {
                name: clean_name,
                from_history_file: from_hist,
                full_export_file: full_exp,
            });
        }
    }

    collectors.push(CollectorStatusEntry {
        collector: "conda".to_string(),
        status: "ok".to_string(),
        detail: format!(
            "exported {} Conda/Mamba environment(s)",
            conda_envs_out.len()
        ),
        files,
    });
}

fn collect_python_recipes(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    collectors: &mut Vec<CollectorStatusEntry>,
) {
    let mut files = Vec::new();
    let py_cmd = if cfg!(windows) { "python" } else { "python3" };
    if let Some(out) = run_bounded_probe(
        Path::new(py_cmd),
        &["-m", "pip", "list", "--user", "--format=freeze"],
        real_home,
        state_root,
        DEFAULT_SUBPROCESS_TIMEOUT,
    ) {
        if !out.trim().is_empty() {
            let rel = "python/pip-user-freeze.txt".to_string();
            staged.insert(rel.clone(), scrub_recipe_secrets(&out).into_bytes());
            files.push(rel);
        }
    }
    if let Some(out) = run_bounded_probe(
        Path::new("uv"),
        &["tool", "list"],
        real_home,
        state_root,
        DEFAULT_SUBPROCESS_TIMEOUT,
    ) {
        if !out.trim().is_empty() {
            let rel = "python/uv-tools.txt".to_string();
            staged.insert(rel.clone(), out.into_bytes());
            files.push(rel);
        }
    }
    if let Some(out) = run_bounded_probe(
        Path::new("pipx"),
        &["list", "--short"],
        real_home,
        state_root,
        DEFAULT_SUBPROCESS_TIMEOUT,
    ) {
        if !out.trim().is_empty() {
            let rel = "python/pipx-list.txt".to_string();
            staged.insert(rel.clone(), out.into_bytes());
            files.push(rel);
        }
    }

    collectors.push(CollectorStatusEntry {
        collector: "python".to_string(),
        status: if files.is_empty() { "not_found" } else { "ok" }.to_string(),
        detail: if files.is_empty() {
            "no user-level pip/uv/pipx package lists detected".to_string()
        } else {
            format!("captured {} Python package list(s)", files.len())
        },
        files,
    });
}

fn collect_r_packages(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    collectors: &mut Vec<CollectorStatusEntry>,
) {
    let expr = "ip <- installed.packages(); ip <- ip[is.na(ip[,'Priority']), c('Package','Version'), drop=FALSE]; if (nrow(ip) > 0) write.csv(ip, stdout(), row.names=FALSE, quote=FALSE)";
    if let Some(out) = run_bounded_probe(
        Path::new("Rscript"),
        &["-e", expr],
        real_home,
        state_root,
        DEFAULT_SUBPROCESS_TIMEOUT,
    ) {
        if !out.trim().is_empty() {
            let pkg_count = out.lines().count().saturating_sub(1);
            let rel = "science/r-packages.csv".to_string();
            staged.insert(rel.clone(), out.into_bytes());
            collectors.push(CollectorStatusEntry {
                collector: "r_packages".to_string(),
                status: "ok".to_string(),
                detail: format!("captured {pkg_count} R package entries"),
                files: vec![rel],
            });
            return;
        }
    }
    collectors.push(CollectorStatusEntry {
        collector: "r_packages".to_string(),
        status: "not_installed".to_string(),
        detail: "Rscript not installed or no user R packages found".to_string(),
        files: Vec::new(),
    });
}

fn collect_toolchain_recipes(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    collectors: &mut Vec<CollectorStatusEntry>,
) {
    let mut files = Vec::new();
    if let Some(out) = run_bounded_probe(
        Path::new("rustup"),
        &["toolchain", "list"],
        real_home,
        state_root,
        DEFAULT_SUBPROCESS_TIMEOUT,
    ) {
        if !out.trim().is_empty() {
            let rel = "toolchains/rustup-toolchains.txt".to_string();
            staged.insert(rel.clone(), out.into_bytes());
            files.push(rel);
        }
    }
    if let Some(out) = run_bounded_probe(
        Path::new("cargo"),
        &["install", "--list"],
        real_home,
        state_root,
        DEFAULT_SUBPROCESS_TIMEOUT,
    ) {
        if !out.trim().is_empty() {
            let rel = "toolchains/cargo-installed.txt".to_string();
            staged.insert(rel.clone(), out.into_bytes());
            files.push(rel);
        }
    }
    if let Some(out) = run_bounded_probe(
        Path::new("npm"),
        &["list", "-g", "--depth=0"],
        real_home,
        state_root,
        DEFAULT_SUBPROCESS_TIMEOUT,
    ) {
        if !out.trim().is_empty() {
            let rel = "toolchains/npm-global.txt".to_string();
            staged.insert(rel.clone(), out.into_bytes());
            files.push(rel);
        }
    }
    collectors.push(CollectorStatusEntry {
        collector: "toolchains".to_string(),
        status: if files.is_empty() { "not_found" } else { "ok" }.to_string(),
        detail: format!("captured {} toolchain list(s)", files.len()),
        files,
    });
}

fn collect_editor_extensions(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    collectors: &mut Vec<CollectorStatusEntry>,
) {
    let mut files = Vec::new();
    for (bin, out_name) in [
        ("code", "editors/vscode-extensions.txt"),
        ("cursor", "editors/cursor-extensions.txt"),
        ("windsurf", "editors/windsurf-extensions.txt"),
    ] {
        if let Some(out) = run_bounded_probe(
            Path::new(bin),
            &["--list-extensions", "--show-versions"],
            real_home,
            state_root,
            DEFAULT_SUBPROCESS_TIMEOUT,
        ) {
            if !out.trim().is_empty() {
                staged.insert(out_name.to_string(), out.into_bytes());
                files.push(out_name.to_string());
            }
        }
    }
    collectors.push(CollectorStatusEntry {
        collector: "editors".to_string(),
        status: if files.is_empty() { "not_found" } else { "ok" }.to_string(),
        detail: format!("captured {} editor extension list(s)", files.len()),
        files,
    });
}

fn collect_os_packages(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    collectors: &mut Vec<CollectorStatusEntry>,
) {
    let mut files = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Some(out) = run_bounded_probe(
            Path::new("apt-mark"),
            &["showmanual"],
            real_home,
            state_root,
            DEFAULT_SUBPROCESS_TIMEOUT,
        ) {
            if !out.trim().is_empty() {
                let rel = "system/apt-manual-packages.txt".to_string();
                staged.insert(rel.clone(), out.into_bytes());
                files.push(rel);
            }
        } else if let Some(out) = run_bounded_probe(
            Path::new("dnf"),
            &["repoquery", "--userinstalled", "--qf", "%{name}"],
            real_home,
            state_root,
            DEFAULT_SUBPROCESS_TIMEOUT,
        ) {
            if !out.trim().is_empty() {
                let rel = "system/dnf-userinstalled.txt".to_string();
                staged.insert(rel.clone(), out.into_bytes());
                files.push(rel);
            }
        } else if let Some(out) = run_bounded_probe(
            Path::new("pacman"),
            &["-Qqe"],
            real_home,
            state_root,
            DEFAULT_SUBPROCESS_TIMEOUT,
        ) {
            if !out.trim().is_empty() {
                let rel = "system/pacman-explicit.txt".to_string();
                staged.insert(rel.clone(), out.into_bytes());
                files.push(rel);
            }
        }
        if let Some(out) = run_bounded_probe(
            Path::new("flatpak"),
            &["list", "--app", "--columns=application,origin"],
            real_home,
            state_root,
            DEFAULT_SUBPROCESS_TIMEOUT,
        ) {
            if !out.trim().is_empty() {
                let rel = "system/flatpak-apps.txt".to_string();
                staged.insert(rel.clone(), out.into_bytes());
                files.push(rel);
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(out) = run_bounded_probe(
            Path::new("winget"),
            &["list", "--accept-source-agreements"],
            real_home,
            state_root,
            DEFAULT_SUBPROCESS_TIMEOUT,
        ) {
            if !out.trim().is_empty() {
                let rel = "system/winget-packages.txt".to_string();
                staged.insert(rel.clone(), out.into_bytes());
                files.push(rel);
            }
        }
    }
    collectors.push(CollectorStatusEntry {
        collector: "os_packages".to_string(),
        status: if files.is_empty() { "not_found" } else { "ok" }.to_string(),
        detail: format!("captured {} OS package list(s)", files.len()),
        files,
    });
}

/// Discovers Git repositories shallowly (`<= MAX_GIT_SCAN_DEPTH`) inside `scan_dirs`, reads
/// credential-scrubbed `origin` URLs and active branches, and flags repos with uncommitted or
/// unpushed work.
pub fn scan_git_repositories_in_dirs(
    scan_dirs: &[PathBuf],
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    probe_git_status: bool,
) -> Vec<GitRepoRecipeEntry> {
    let mut repos = Vec::new();
    let mut visited = BTreeSet::new();
    for root in scan_dirs {
        if !root.is_dir() {
            continue;
        }
        collect_git_repos_recursive(
            root,
            0,
            &mut visited,
            &mut repos,
            real_home,
            state_root,
            probe_git_status,
        );
        if repos.len() >= MAX_GIT_REPOS_SCANNED {
            break;
        }
    }
    repos.sort_by(|a, b| a.path.cmp(&b.path));
    repos
}

fn collect_git_repos_recursive(
    dir: &Path,
    depth: usize,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut Vec<GitRepoRecipeEntry>,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    probe_git_status: bool,
) {
    if out.len() >= MAX_GIT_REPOS_SCANNED || depth > MAX_GIT_SCAN_DEPTH {
        return;
    }
    let norm = normalize_lexical_path(dir);
    if !visited.insert(norm) {
        return;
    }

    let dot_git = dir.join(".git");
    if dot_git.exists() {
        out.push(inspect_git_repo(
            dir,
            &dot_git,
            real_home,
            state_root,
            probe_git_status,
        ));
        return;
    }

    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs = Vec::new();
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git"
                | "node_modules"
                | "target"
                | ".venv"
                | "venv"
                | "miniconda3"
                | "anaconda3"
                | ".cache"
                | "__pycache__"
        ) {
            continue;
        }
        subdirs.push(entry.path());
    }
    subdirs.sort();
    for sub in subdirs {
        if out.len() >= MAX_GIT_REPOS_SCANNED {
            break;
        }
        collect_git_repos_recursive(
            &sub,
            depth + 1,
            visited,
            out,
            real_home,
            state_root,
            probe_git_status,
        );
    }
}

fn inspect_git_repo(
    repo_dir: &Path,
    dot_git: &Path,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    probe_git_status: bool,
) -> GitRepoRecipeEntry {
    let origin_url = read_git_origin_from_config(dot_git).map(|u| scrub_git_remote_url(&u));
    let mut branch = read_git_branch_from_head(dot_git);
    let mut dirty = false;
    let mut ahead_count: Option<u32> = None;

    if probe_git_status {
        let dir_str = repo_dir.to_string_lossy().into_owned();
        if let Some(porcelain) = run_bounded_probe(
            Path::new("git"),
            &[
                "-C",
                &dir_str,
                "status",
                "--porcelain=v1",
                "--branch",
                "--untracked-files=normal",
            ],
            real_home,
            state_root,
            Duration::from_secs(5),
        ) {
            let mut lines = porcelain.lines();
            if let Some(header) = lines.next() {
                if let Some(rest) = header.strip_prefix("## ") {
                    let b = rest.split("...").next().unwrap_or(rest).trim();
                    if !b.is_empty() && !b.starts_with("HEAD (") {
                        branch = Some(b.to_string());
                    }
                    if let Some(ahead_idx) = rest.find("ahead ") {
                        let digits: String = rest[ahead_idx + 6..]
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect();
                        if let Ok(n) = digits.parse::<u32>() {
                            ahead_count = Some(n);
                        }
                    }
                }
            }
            dirty = lines.any(|l| !l.trim().is_empty());
        }
    }

    let needs_local_backup = dirty || origin_url.is_none() || ahead_count.is_some_and(|n| n > 0);
    GitRepoRecipeEntry {
        path: repo_dir.display().to_string(),
        branch,
        origin_url,
        dirty,
        ahead_count,
        needs_local_backup,
    }
}

fn read_git_origin_from_config(dot_git: &Path) -> Option<String> {
    let cfg_path = if dot_git.is_dir() {
        dot_git.join("config")
    } else {
        return None;
    };
    let text = fs::read_to_string(&cfg_path).ok()?;
    let mut in_origin = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_origin = line.eq_ignore_ascii_case("[remote \"origin\"]");
            continue;
        }
        if in_origin {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("url") {
                    let val = v.trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

fn read_git_branch_from_head(dot_git: &Path) -> Option<String> {
    let head_path = if dot_git.is_dir() {
        dot_git.join("HEAD")
    } else {
        return None;
    };
    let raw = fs::read_to_string(&head_path).ok()?;
    let trimmed = raw.trim();
    if let Some(ref_name) = trimmed.strip_prefix("ref: refs/heads/") {
        Some(ref_name.to_string())
    } else if !trimmed.is_empty() {
        Some(trimmed.chars().take(12).collect())
    } else {
        None
    }
}

fn render_restore_markdown(
    hostname: &str,
    generated_at_utc: &str,
    conda_envs: &[CondaEnvRecipeEntry],
    git_repos: &[GitRepoRecipeEntry],
    ai_agents: &AiAgentsInventory,
    staged: &BTreeMap<String, Vec<u8>>,
) -> String {
    let mut md = String::new();
    md.push_str(&format!("# Machine Reconstruction Recipe — {hostname}\n\n"));
    md.push_str(&format!(
        "- **Generated (UTC):** `{generated_at_utc}`\n\
         - **OpenBoxSync Version:** `v{}`\n\
         - **Platform:** `{}/{}`\n\
         - **Secrets Included:** None (no `.env`, API keys, tokens, or SSH private keys are ever copied; Git remote URLs are credential-scrubbed)\n\n",
        crate::APP_VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH
    ));

    if !conda_envs.is_empty() {
        md.push_str("## 1. Conda / Mamba Environments\n\n```bash\n");
        for env in conda_envs {
            if let Some(ref f) = env.from_history_file {
                md.push_str(&format!(
                    "# Clean cross-platform rebuild for '{}':\nconda env create -n {} -f {}\n",
                    env.name, env.name, f
                ));
            } else if let Some(ref f) = env.full_export_file {
                md.push_str(&format!("conda env create -n {} -f {}\n", env.name, f));
            }
        }
        md.push_str("```\n\n");
    }

    if staged.contains_key("python/pip-user-freeze.txt")
        || staged.contains_key("python/uv-tools.txt")
    {
        md.push_str("## 2. Python Packages & Tools\n\n```bash\n");
        if staged.contains_key("python/pip-user-freeze.txt") {
            md.push_str("python3 -m pip install --user -r python/pip-user-freeze.txt\n");
        }
        if staged.contains_key("python/uv-tools.txt") {
            md.push_str("# Inspect python/uv-tools.txt and reinstall needed tools via `uv tool install <pkg>`\n");
        }
        md.push_str("```\n\n");
    }

    if staged.contains_key("editors/vscode-extensions.txt")
        || staged.contains_key("editors/cursor-extensions.txt")
    {
        md.push_str("## 3. Editor Extensions\n\n```bash\n");
        if staged.contains_key("editors/vscode-extensions.txt") {
            md.push_str("xargs -L 1 code --install-extension < editors/vscode-extensions.txt\n");
        }
        if staged.contains_key("editors/cursor-extensions.txt") {
            md.push_str("xargs -L 1 cursor --install-extension < editors/cursor-extensions.txt\n");
        }
        md.push_str("```\n\n");
    }

    if !git_repos.is_empty() {
        let local_only = git_repos.iter().filter(|r| r.needs_local_backup).count();
        md.push_str(&format!(
            "## 4. Git Repositories ({} found, {} with local-only / uncommitted work)\n\n",
            git_repos.len(),
            local_only
        ));
        md.push_str("See `git-repos.tsv` and `git-repos.json` for full list.\n\n");
        for repo in git_repos.iter().take(25) {
            let status_note = if repo.needs_local_backup {
                " [KEEP LOCAL BACKUP: dirty/unpushed/no-remote]"
            } else {
                ""
            };
            md.push_str(&format!(
                "- `{}` (branch `{}`) -> `{}`{}\n",
                repo.path,
                repo.branch.as_deref().unwrap_or("unknown"),
                repo.origin_url.as_deref().unwrap_or("(no remote)"),
                status_note
            ));
        }
        md.push('\n');
    }

    md.push_str("## 5. AI Coding Agents Config & Memory Inventory\n\n");
    md.push_str(&format!(
        "- Claude Code: `CLAUDE.md`={}, `settings.json`={}, skills={}, agents={}, hooks={}, project memory folders={}, installed plugins={}\n\
         - Codex CLI: `config.toml`={}\n\
         - Gemini / Antigravity: `GEMINI.md`={}, config={}, brain folders={}\n\n",
        ai_agents.claude_md_present,
        ai_agents.claude_settings_present,
        ai_agents.claude_skills_count,
        ai_agents.claude_agents_count,
        ai_agents.claude_hooks_count,
        ai_agents.claude_project_memory_dirs,
        ai_agents.claude_installed_plugins.len(),
        ai_agents.codex_config_present,
        ai_agents.gemini_md_present,
        ai_agents.gemini_settings_present,
        ai_agents.gemini_brain_dirs,
    ));

    md.push_str(
        "## 6. Re-Authenticate Secrets After Restore\n\n\
         Secrets are intentionally omitted from this recipe bundle. After restoring your files and packages, re-sign in as needed:\n\
         - GitHub CLI: `gh auth login`\n\
         - SSH keys & `.env` files: restore from your password manager or encrypted vault\n\
         - Hugging Face / Weights & Biases: `huggingface-cli login` / `wandb login`\n\n\
         ---\n",
    );
    md.push_str(crate::UNOFFICIAL_NOTICE);
    md.push('\n');
    md
}

fn run_bounded_probe(
    program: &Path,
    args: &[&str],
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    timeout: Duration,
) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    sanitize_host_command_env(&mut cmd, real_home, state_root);

    let mut child = cmd.spawn().ok()?;
    let mut stdout_pipe = child.stdout.take()?;

    // Read stdout on a short helper thread so large outputs never deadlock on the pipe buffer
    // while the main thread enforces `timeout`.
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = (&mut stdout_pipe).take(MAX_SUBPROCESS_OUTPUT_BYTES as u64);
        let _ = limited.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let bytes = reader.join().ok()?;
    let st = status?;
    if !st.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn find_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let win_cand = dir.join(format!("{bin}.{ext}"));
                if win_cand.is_file() {
                    return Some(win_cand);
                }
            }
        }
    }
    None
}

fn sanitize_recipe_filename(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() {
        "env".to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_lexical_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrub_git_remote_url_strips_tokens_and_passwords_preserving_repo() {
        assert_eq!(
            scrub_git_remote_url("https://ghp_secretToken123@github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
        assert_eq!(
            scrub_git_remote_url("https://alice:hunter2@gitlab.com/team/proj.git"),
            "https://gitlab.com/team/proj.git"
        );
        assert_eq!(
            scrub_git_remote_url("git@github.com:org/repo.git"),
            "git@github.com:org/repo.git"
        );
        assert_eq!(
            scrub_git_remote_url("alice:secretpass@git.example.org:team/app.git"),
            "alice@git.example.org:team/app.git"
        );
        assert_eq!(
            scrub_git_remote_url("ssh://git:pass123@github.com/org/repo.git"),
            "ssh://git@github.com/org/repo.git"
        );
    }

    #[test]
    fn test_recipe_export_captures_ai_julia_git_and_refuses_read_only_backup_root() {
        let tmp = tempfile::TempDir::new().unwrap();
        let fake_home = tmp.path().join("home_alice");
        let ro_backup = tmp.path().join("ro_backup");
        let out_dir = tmp.path().join("recipe_out");
        let git_parent = tmp.path().join("repos");
        fs::create_dir_all(&ro_backup).unwrap();

        // Populate mock AI agent configs + secrets (secrets must NEVER be copied!).
        fs::create_dir_all(fake_home.join(".claude/skills/writing")).unwrap();
        fs::create_dir_all(fake_home.join(".claude/projects/-repo-a/memory")).unwrap();
        fs::create_dir_all(fake_home.join(".claude/plugins")).unwrap();
        fs::write(fake_home.join(".claude/CLAUDE.md"), "# Rules\n").unwrap();
        fs::write(fake_home.join(".claude/settings.json"), "{}\n").unwrap();
        fs::write(
            fake_home.join(".claude/.credentials.json"),
            "{\"token\":\"SUPER_SECRET\"}\n",
        )
        .unwrap();
        fs::write(
            fake_home.join(".claude/plugins/installed_plugins.json"),
            "{\"plugins\":{\"example-plugin@official\":[]}}\n",
        )
        .unwrap();
        fs::create_dir_all(fake_home.join(".codex")).unwrap();
        fs::write(fake_home.join(".codex/config.toml"), "model = \"o3\"\n").unwrap();
        fs::create_dir_all(fake_home.join(".gemini/antigravity/brain/conv-1")).unwrap();
        fs::write(fake_home.join(".gemini/GEMINI.md"), "# Gemini\n").unwrap();

        // Populate mock Julia environment manifests.
        fs::create_dir_all(fake_home.join(".julia/environments/v1.11")).unwrap();
        fs::write(
            fake_home.join(".julia/environments/v1.11/Project.toml"),
            "[deps]\nPlots = \"1234\"\n",
        )
        .unwrap();

        // Populate mock Git repo with PAT embedded in `.git/config` + `.env` secret.
        let repo_a = git_parent.join("project_a");
        fs::create_dir_all(repo_a.join(".git")).unwrap();
        fs::write(repo_a.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            repo_a.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://ghp_NEVER_LEAK@github.com/example/project_a.git\n",
        )
        .unwrap();
        fs::write(repo_a.join(".env"), "API_KEY=DO_NOT_COPY\n").unwrap();

        // 1. Writing inside a `BackupUploadOnly` root must be refused.
        let bad = export_machine_recipe(&RecipeExportOptions {
            output_dir: Some(ro_backup.join("nested")),
            user_home: fake_home.clone(),
            state_root: None,
            enabled_presets: vec![IgnorePresetId::AiCodingAgents],
            git_scan_dirs: vec![git_parent.clone()],
            read_only_backup_roots: vec![ro_backup.clone()],
            dry_run: false,
            skip_external_probes: true,
        });
        assert!(bad.is_err());

        // 2. Dry-run succeeds without creating `out_dir`.
        let dry = export_machine_recipe(&RecipeExportOptions {
            output_dir: Some(out_dir.clone()),
            user_home: fake_home.clone(),
            state_root: None,
            enabled_presets: vec![IgnorePresetId::AiCodingAgents],
            git_scan_dirs: vec![git_parent.clone()],
            read_only_backup_roots: vec![ro_backup.clone()],
            dry_run: true,
            skip_external_probes: true,
        })
        .unwrap();
        assert!(dry.dry_run);
        assert!(!out_dir.exists());

        // 3. Real export writes manifest, RESTORE.md, ai-agents.json, julia Project.toml,
        //    and scrubbed git-repos.json with ZERO leaked secrets.
        let manifest = export_machine_recipe(&RecipeExportOptions {
            output_dir: Some(out_dir.clone()),
            user_home: fake_home,
            state_root: None,
            enabled_presets: vec![
                IgnorePresetId::AiCodingAgents,
                IgnorePresetId::ScientificAndDataTools,
            ],
            git_scan_dirs: vec![git_parent],
            read_only_backup_roots: vec![ro_backup],
            dry_run: false,
            skip_external_probes: true,
        })
        .unwrap();
        assert!(!manifest.dry_run);
        assert!(manifest.ai_agents.claude_md_present);
        assert_eq!(manifest.ai_agents.claude_project_memory_dirs, 1);
        assert_eq!(
            manifest.ai_agents.claude_installed_plugins,
            vec!["example-plugin@official".to_string()]
        );
        assert!(manifest.ai_agents.codex_config_present);
        assert!(manifest.ai_agents.gemini_md_present);
        assert_eq!(manifest.git_repositories.len(), 1);
        assert_eq!(
            manifest.git_repositories[0].origin_url.as_deref(),
            Some("https://github.com/example/project_a.git")
        );
        assert!(out_dir.join("manifest.json").is_file());
        assert!(out_dir.join("RESTORE.md").is_file());
        assert!(out_dir.join("science/julia-v1.11-Project.toml").is_file());

        // Verify zero secret tokens leaked anywhere in exported files!
        for rel in &manifest.generated_files {
            let content = fs::read_to_string(out_dir.join(rel)).unwrap();
            assert!(!content.contains("SUPER_SECRET"), "leaked secret in {rel}");
            assert!(!content.contains("ghp_NEVER_LEAK"), "leaked PAT in {rel}");
            assert!(!content.contains("DO_NOT_COPY"), "leaked .env in {rel}");
        }
    }

    #[test]
    fn test_validate_recipe_output_dir_rejects_relative_and_symlink_escapes_into_backup_root() {
        let cwd = std::env::current_dir().unwrap();

        // 1. Relative output path resolving into a BackupUploadOnly root under cwd must be rejected.
        let ro_under_cwd = cwd.join("__openboxsync_recipe_rel_backup_root");
        let err_rel = validate_recipe_output_dir(
            Path::new("__openboxsync_recipe_rel_backup_root/nested/out"),
            &[ro_under_cwd],
        )
        .unwrap_err();
        assert!(matches!(err_rel, RecipeError::Validation(_)));

        // 2. Symlink pointing into a BackupUploadOnly root must be rejected via canonical resolution.
        #[cfg(unix)]
        {
            let tmp = tempfile::TempDir::new().unwrap();
            let ro_backup = tmp.path().join("real_backup_root");
            fs::create_dir_all(&ro_backup).unwrap();
            let link_path = tmp.path().join("innocent_symlink");
            std::os::unix::fs::symlink(&ro_backup, &link_path).unwrap();

            let err_sym = validate_recipe_output_dir(
                &link_path.join("subdir/recipe"),
                std::slice::from_ref(&ro_backup),
            )
            .unwrap_err();
            assert!(matches!(err_sym, RecipeError::Validation(_)));

            let err_sym_exact = validate_recipe_output_dir(&link_path, &[ro_backup]).unwrap_err();
            assert!(matches!(err_sym_exact, RecipeError::Validation(_)));
        }
    }

    #[test]
    fn test_scrub_recipe_secrets_redacts_condarc_conda_and_pip_credentials_and_tokens() {
        let condarc = "\
channels:
  - https://conda.anaconda.org/t/an-secret-tok-999/private_channel
  - https://alice:hunter2@repo.internal.org/conda
  - conda-forge
proxy_servers:
  http: http://proxyuser:proxypass@proxy.corp:8080
  https: https://proxyuser:proxypass@proxy.corp:8443
ssl_verify: true
";
        let clean_condarc = scrub_recipe_secrets(condarc);
        for secret in [
            "an-secret-tok-999",
            "alice:hunter2",
            "proxyuser",
            "proxypass",
        ] {
            assert!(
                !clean_condarc.contains(secret),
                "scrubbed .condarc leaked `{secret}`:\n{clean_condarc}"
            );
        }
        assert!(clean_condarc.contains("https://conda.anaconda.org/t/[REDACTED]/private_channel"));
        assert!(clean_condarc.contains("https://repo.internal.org/conda"));
        assert!(clean_condarc.contains("http: [REDACTED]"));
        assert!(clean_condarc.contains("https: [REDACTED]"));
        assert!(clean_condarc.contains("ssl_verify: true"));

        let inline_proxy =
            "proxy_servers: {http: \"http://u:p@proxy:8080\"}\nchannels:\n  - defaults\n";
        let clean_inline = scrub_recipe_secrets(inline_proxy);
        assert!(!clean_inline.contains("u:p"));
        assert!(clean_inline.contains("proxy_servers: [REDACTED]"));
        assert!(clean_inline.contains("- defaults"));

        let pip_freeze = "\
numpy==2.1.0
private-pkg @ https://bob:s3cr3t@pypi.corp.local/simple/private_pkg-1.0.whl
git-pkg @ git+https://ghp_TopSecretPat@github.com/org/private.git@deadbeef
anaconda-pkg @ https://repo.anaconda.cloud/t/tok_abc123/pkg.tar.gz
";
        let clean_pip = scrub_recipe_secrets(pip_freeze);
        for secret in ["bob:s3cr3t", "ghp_TopSecretPat", "tok_abc123"] {
            assert!(
                !clean_pip.contains(secret),
                "scrubbed pip freeze leaked `{secret}`:\n{clean_pip}"
            );
        }
        assert!(clean_pip.contains("numpy==2.1.0"));
        assert!(clean_pip.contains("https://pypi.corp.local/simple/private_pkg-1.0.whl"));
        assert!(clean_pip.contains("git+https://github.com/org/private.git@deadbeef"));
        assert!(clean_pip.contains("https://repo.anaconda.cloud/t/[REDACTED]/pkg.tar.gz"));

        // Verify `export_machine_recipe` scrubs `~/.condarc` end-to-end when writing `conda/condarc.yml`.
        let tmp = tempfile::TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&fake_home).unwrap();
        fs::write(fake_home.join(".condarc"), condarc).unwrap();
        let _manifest = export_machine_recipe(&RecipeExportOptions {
            output_dir: Some(out_dir.clone()),
            user_home: fake_home,
            state_root: None,
            enabled_presets: Vec::new(),
            git_scan_dirs: Vec::new(),
            read_only_backup_roots: Vec::new(),
            dry_run: false,
            skip_external_probes: true,
        })
        .unwrap();
        let exported_condarc = fs::read_to_string(out_dir.join("conda/condarc.yml")).unwrap();
        assert!(!exported_condarc.contains("an-secret-tok-999"));
        assert!(!exported_condarc.contains("hunter2"));
        assert!(!exported_condarc.contains("proxypass"));
        assert!(exported_condarc.contains("conda-forge"));
    }
}
