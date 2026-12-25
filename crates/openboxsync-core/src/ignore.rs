use crate::db::{ExclusionRule, ExclusionRuleType};
use globset::{Candidate, Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use thiserror::Error;

pub const BOXIGNORE_FILENAME: &str = ".boxignore";

/// Monotonic generation stamp for built-in ignore preset definitions. When a binary upgrade
/// expands preset rules or auto-detected environment markers, `BackupUploadOnly` roots with an
/// active scan checkpoint run a one-time root-wide `untrack_ignored` sweep so already-completed
/// checkpoint subtrees immediately drop newly-ignored cache/environment rows from SQLite.
pub const CURRENT_IGNORE_PRESET_GENERATION: &str = "v14";

/// Built-in secret-file protection patterns automatically applied whenever a sync or backup root
/// points to Linux `/etc` (overridable via explicit `!negation` rules in global/root rules or
/// `.boxignore`). Prevents `--system` (`CAP_DAC_READ_SEARCH`) backups from uploading host password
/// hashes or private TLS/SSH keys by default.
pub const LINUX_ETC_SECRET_PATTERNS: &[&str] = &[
    "/shadow",
    "/shadow-",
    "/gshadow",
    "/gshadow-",
    "/ssh/ssh_host_*_key",
    "/ssl/private/",
    "/security/opasswd",
    "/security/opasswd.old",
];

/// Human-readable summary of permanently protected built-in safety, lock, and OS clutter patterns.
pub const PROTECTED_BUILTIN_PATTERNS: &[&str] = &[
    ".openboxsync-root",
    ".boxsync-root",
    "*.boxpart",
    ".obs-case-tmp-*",
    ".obs-adopt-dl-*",
    ".noindex",
    ".DS_Store",
    "desktop.ini",
    "Thumbs.db",
    "ehthumbs.db",
    "$RECYCLE.BIN/",
    "System Volume Information/",
    "~$*.doc* / ~$*.xls* / ~$*.ppt* / ~$*.vsd*",
    "*.swp / *.kate-swp / *~ / .~lock.* / .goutputstream-*",
    "*.boxnote / Box web_link items",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IgnorePatternError {
    #[error("Ignore pattern cannot be empty or a comment line")]
    EmptyOrComment,

    #[error("Ignore pattern cannot contain control characters or newlines")]
    InvalidCharacters,

    #[error("Protected built-in safety pattern '{0}' cannot be disabled or overridden")]
    ProtectedBuiltinCannotBeDisabled(String),

    #[error("Invalid wildcard/glob syntax in '{pattern}': {reason}")]
    InvalidGlob { pattern: String, reason: String },
}

/// Curated toggleable ignore preset packs (all disabled by default so existing sync behavior never
/// changes without explicit user opt-in).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnorePresetId {
    PythonMlCaches,
    BuildOutputs,
    IdeMetadata,
    LogsAndTemp,
    GitRepositories,
    EnvAndSystemCaches,
    AiCodingAgents,
    ScientificAndDataTools,
    LocalLlmModelCaches,
    MlExperimentLogs,
}

impl IgnorePresetId {
    pub const ALL: &'static [Self] = &[
        Self::PythonMlCaches,
        Self::BuildOutputs,
        Self::IdeMetadata,
        Self::LogsAndTemp,
        Self::GitRepositories,
        Self::EnvAndSystemCaches,
        Self::AiCodingAgents,
        Self::ScientificAndDataTools,
        Self::LocalLlmModelCaches,
        Self::MlExperimentLogs,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PythonMlCaches => "python_ml_caches",
            Self::BuildOutputs => "build_outputs",
            Self::IdeMetadata => "ide_metadata",
            Self::LogsAndTemp => "logs_and_temp",
            Self::GitRepositories => "git_repositories",
            Self::EnvAndSystemCaches => "env_and_system_caches",
            Self::AiCodingAgents => "ai_coding_agents",
            Self::ScientificAndDataTools => "scientific_and_data_tools",
            Self::LocalLlmModelCaches => "local_llm_model_caches",
            Self::MlExperimentLogs => "ml_experiment_logs",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "python_ml_caches" | "python" | "python-ml" | "ml" => Some(Self::PythonMlCaches),
            "build_outputs" | "build" | "builds" | "compiled" => Some(Self::BuildOutputs),
            "ide_metadata" | "ide" | "editor" => Some(Self::IdeMetadata),
            "logs_and_temp" | "logs" | "temp" | "tmp" => Some(Self::LogsAndTemp),
            "git_repositories" | "git" | ".git" => Some(Self::GitRepositories),
            "env_and_system_caches" | "server" | "conda" | "caches" | "env-caches" => {
                Some(Self::EnvAndSystemCaches)
            }
            "ai_coding_agents" | "ai" | "ai-agents" | "agents" | "claude" | "codex" | "gemini" => {
                Some(Self::AiCodingAgents)
            }
            "scientific_and_data_tools"
            | "science"
            | "research"
            | "r"
            | "julia"
            | "latex"
            | "pixi" => Some(Self::ScientificAndDataTools),
            "local_llm_model_caches"
            | "llm"
            | "llm-caches"
            | "ollama"
            | "huggingface"
            | "hf"
            | "models" => Some(Self::LocalLlmModelCaches),
            "ml_experiment_logs" | "ml-logs" | "wandb" | "mlflow" | "tensorboard" => {
                Some(Self::MlExperimentLogs)
            }
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::PythonMlCaches => "Python & ML Caches",
            Self::BuildOutputs => "Compiled & Package Build Outputs",
            Self::IdeMetadata => "IDE & Editor Workspace Metadata",
            Self::LogsAndTemp => "Logs, Backups & Temp Files",
            Self::GitRepositories => "Git Repository Internals (.git/)",
            Self::EnvAndSystemCaches => "Conda, Remote IDE & OS Caches (Server/Lab)",
            Self::AiCodingAgents => "AI Coding Tools (Keep Config & Memory, Skip Caches)",
            Self::ScientificAndDataTools => "Scientific & Data Toolchains (Conda/R/Julia/LaTeX)",
            Self::LocalLlmModelCaches => "Local LLM & Model Hub Caches (Ollama/HF/PyTorch)",
            Self::MlExperimentLogs => "ML Experiment Tracker Logs (W&B/MLflow/TensorBoard)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::PythonMlCaches => {
                "Skips Python bytecode, virtual environments, pytest/mypy/ruff caches, and Jupyter checkpoints."
            }
            Self::BuildOutputs => {
                "Skips heavy dependency and build folders such as node_modules/, target/, build/, dist/, and object files."
            }
            Self::IdeMetadata => {
                "Skips local IDE workspace state (.idea/, .vscode/, .vs/, .eclipse/, *.iml)."
            }
            Self::LogsAndTemp => {
                "Skips transient log, backup, partial download, and scratch files (*.log, *.tmp, *.temp, *.bak, *.orig, *.part, *.crdownload) and crash dumps (core.<PID>)."
            }
            Self::GitRepositories => {
                "Skips internal .git/ repository metadata folders (kept synced by default unless enabled here)."
            }
            Self::EnvAndSystemCaches => {
                "Skips reinstallable Conda/Mamba/Pixi/R/Julia/toolchain installs, CACHEDIR.TAG folders, auto-detected custom Python/Conda venvs and pip --target folders, Docker/Singularity/Apptainer caches & temps, ephemeral systemd snap mount units, user .cache/, GPU/ML caches, sync-client caches, remote & desktop IDE extension installs, package stores, browser/RStudio caches, and ephemeral AI-CLI caches/transcripts while keeping configs, skills, and Claude project memory."
            }
            Self::AiCodingAgents => {
                "Skips ephemeral caches, logs, binaries, and raw session transcripts for Claude Code, OpenAI Codex, Gemini/Antigravity, Aider, VS Code, Cursor, and Windsurf while preserving CLAUDE.md, skills, agents, hooks, Claude project memory/, Codex config.toml, GEMINI.md, brain artifacts, and Code/Cursor User settings."
            }
            Self::ScientificAndDataTools => {
                "Skips reinstallable Conda/Mamba/Pixi/uv environments, CACHEDIR.TAG and custom Python/Conda/pip-target folders, R renv/library/ and RStudio caches, Julia compiled/artifacts/packages/logs, and LaTeX auxiliary build files while keeping environment.yml, renv.lock, Project.toml, scripts, .tex, and .pdf files."
            }
            Self::LocalLlmModelCaches => {
                "Skips re-downloadable model hub caches for Ollama, LM Studio, Hugging Face, PyTorch Hub, Whisper, CLIP, timm, and KaggleHub (never skips project-local weights or fine-tuned checkpoints)."
            }
            Self::MlExperimentLogs => {
                "Skips local experiment tracker log folders (wandb/, mlruns/, lightning_logs/, tensorboard_logs/, tb_logs/, ray_results/, and tfevents files). Opt-in only: disable if local tracker runs are your primary results."
            }
        }
    }

    pub fn patterns(self) -> &'static [&'static str] {
        match self {
            Self::PythonMlCaches => &[
                "__pycache__/",
                ".pytest_cache/",
                ".mypy_cache/",
                ".ruff_cache/",
                ".ipynb_checkpoints/",
                ".tox/",
                ".venv/",
                "venv/",
                "*.pyc",
                "*.pyo",
            ],
            Self::BuildOutputs => &[
                "node_modules/",
                "target/",
                "build/",
                "dist/",
                ".gradle/",
                ".next/",
                ".nuxt/",
                ".cmake/",
                "CMakeFiles/",
                "*.o",
                "*.obj",
                "*.class",
            ],
            Self::IdeMetadata => &[
                ".idea/",
                ".vscode/",
                ".vs/",
                ".eclipse/",
                ".settings/",
                "*.iml",
            ],
            // Crash dumps are matched by a 4 to 7 digit process ID (`core.12345`), never by `core.*`,
            // which would silently skip source files such as `core.py`, `core.c` or `core.js`.
            Self::LogsAndTemp => &[
                "*.tmp",
                "*.temp",
                "*.bak",
                "*.orig",
                "*.log",
                "*.part",
                "*.crdownload",
                "core.[0-9][0-9][0-9][0-9]",
                "core.[0-9][0-9][0-9][0-9][0-9]",
                "core.[0-9][0-9][0-9][0-9][0-9][0-9]",
                "core.[0-9][0-9][0-9][0-9][0-9][0-9][0-9]",
                "**/systemd/coredump/",
            ],
            Self::GitRepositories => &[".git/"],
            Self::EnvAndSystemCaches => &[
                "miniconda3/",
                "anaconda3/",
                "mambaforge/",
                "miniforge3/",
                "micromamba/",
                ".conda/",
                "**/.pixi/",
                ".cache/",
                ".vscode-server/",
                ".antigravity-server/",
                ".antigravity-hub-server/",
                ".cursor-server/",
                ".dropbox-dist/",
                "**/.dropbox.cache/",
                ".pnpm-store/",
                ".npm/",
                "**/.yarn/cache/",
                "**/.bun/install/cache/",
                "**/go/pkg/mod/",
                ".Trash-*/",
                "lost+found/",
                "aquota.user",
                "aquota.group",
                "snap/",
                "**/systemd/system/snap-*.mount",
                "**/systemd/system/snap-*/**/*.mount",
                "**/systemd/system/*.wants/snap-*.mount",
                "**/systemd/system/*.wants/snap-*/**/*.mount",
                "**/.local/share/Trash/",
                "**/.local/share/uv/python/",
                "**/.local/share/uv/cache/",
                "**/.local/lib/python*/site-packages/",
                "**/.nv/ComputeCache/",
                "**/.triton/cache/",
                "**/.nimby/",
                "**/.cellpose/models/",
                "**/.local/share/docker/",
                "**/.local/share/containers/",
                "**/.apptainer/cache/",
                "**/.singularity/cache/",
                "singularity_tmp/",
                "apptainer_tmp/",
                "**/renv/library/",
                "**/.renv/",
                "**/.julia/compiled/",
                "**/.julia/artifacts/",
                "**/.julia/logs/",
                "**/.choosenim/toolchains/",
                "**/.rustup/toolchains/",
                "**/.pyenv/versions/",
                "**/.nvm/versions/",
                "**/.sdkman/candidates/",
                "**/.cargo/registry/cache/",
                "**/.cargo/registry/src/",
                "**/.cargo/git/",
                "**/.gradle/caches/",
                "**/.m2/repository/",
                "**/.nuget/packages/",
                "**/.sbt/boot/",
                "**/.ivy2/cache/",
                "**/.var/app/*/cache/",
                "**/.mozilla/firefox/*/cache2/",
                "**/.vscode/extensions/",
                "**/.vscode-insiders/extensions/",
                "**/.cursor/extensions/",
                "**/.windsurf/extensions/",
                "**/.antigravity/extensions/",
                "**/.config/Code/Cache/",
                "**/.config/Code/CachedData/",
                "**/.config/Code/CachedExtensionVSIXs/",
                "**/.config/Code/CachedProfilesData/",
                "**/.config/Code/Code Cache/",
                "**/.config/Code/DawnCache/",
                "**/.config/Code/GPUCache/",
                "**/.config/Code/logs/",
                "**/.config/Cursor/Cache/",
                "**/.config/Cursor/CachedData/",
                "**/.config/Cursor/CachedExtensionVSIXs/",
                "**/.config/Cursor/CachedProfilesData/",
                "**/.config/Cursor/Code Cache/",
                "**/.config/Cursor/DawnCache/",
                "**/.config/Cursor/GPUCache/",
                "**/.config/Cursor/logs/",
                "**/.config/rstudio/Cache/",
                "**/.config/rstudio/Code Cache/",
                "**/.config/rstudio/DawnCache/",
                "**/.config/rstudio/GPUCache/",
                "**/.config/rstudio/Crashpad/",
                "**/.config/cef_user_data/Cache/",
                "**/.config/cef_user_data/Code Cache/",
                "**/.config/cef_user_data/GPUCache/",
                "**/.config/chromium/*/Cache/",
                "**/.config/chromium/*/Code Cache/",
                "**/.config/chromium/*/GPUCache/",
                "**/.config/chromium/*/Service Worker/CacheStorage/",
                "**/.config/chromium/component_crx_cache/",
                "**/.config/chromium/Safe Browsing/",
                "**/.config/chromium/ShaderCache/",
                "**/.config/chromium/GrShaderCache/",
                "**/.config/google-chrome/*/Cache/",
                "**/.config/google-chrome/*/Code Cache/",
                "**/.config/google-chrome/*/GPUCache/",
                "**/.config/google-chrome/*/Service Worker/CacheStorage/",
                "**/.config/google-chrome/component_crx_cache/",
                "**/.config/google-chrome/Safe Browsing/",
                "**/.config/google-chrome/ShaderCache/",
                "**/.config/google-chrome/GrShaderCache/",
                "**/.claude/cache/",
                "**/.claude/downloads/",
                "**/.claude/file-history/",
                "**/.claude/backups/",
                "**/.claude/debug/",
                "**/.claude/shell-snapshots/",
                "**/.claude/session-env/",
                "**/.claude/sessions/",
                "**/.claude/statsig/",
                "**/.claude/todos/",
                "**/.claude/projects/*/*.jsonl",
                "**/.claude/projects/*/*/",
                "!**/.claude/projects/*/memory/",
                "**/.claude/paste-cache/",
                "**/.claude/telemetry/",
                "**/.claude/ide/",
                "**/.claude/tasks/",
                "**/.claude/state/",
                "**/.claude/remote/run/",
                "**/.claude/mcp-needs-auth-cache.json",
                "**/.claude/stats-cache.json",
                "**/.claude/scheduled_tasks.lock",
                "**/.claude/.last-cleanup",
                "**/.claude/.last-update-result.json",
                "**/.claude/*.tmp.*",
                "**/.claude/plugins/cache/",
                "**/.claude/plugins/marketplaces/",
                "**/.claude/plugins/.trash/",
                "**/.codex/sessions/",
                "**/.codex/log/",
                "**/.codex/tmp/",
                "**/.codex/shell_snapshots/",
                "**/.gemini/tmp/",
                "**/.gemini/bin/",
                "**/.gemini/cache/",
                "**/.gemini/logs/",
                "**/.gemini/antigravity/scratch/",
                "**/.gemini/antigravity/crashes/",
                "**/.gemini/antigravity/log/",
                "**/.gemini/antigravity/daemon/",
                "**/.gemini/antigravity/brain/*/.system_generated/",
            ],
            Self::AiCodingAgents => &[
                ".vscode-server/",
                ".antigravity-server/",
                ".antigravity-hub-server/",
                ".cursor-server/",
                "**/.vscode/extensions/",
                "**/.vscode-insiders/extensions/",
                "**/.cursor/extensions/",
                "**/.windsurf/extensions/",
                "**/.antigravity/extensions/",
                "**/.config/Code/Cache/",
                "**/.config/Code/CachedData/",
                "**/.config/Code/CachedExtensionVSIXs/",
                "**/.config/Code/CachedProfilesData/",
                "**/.config/Code/Code Cache/",
                "**/.config/Code/DawnCache/",
                "**/.config/Code/GPUCache/",
                "**/.config/Code/logs/",
                "**/.config/Cursor/Cache/",
                "**/.config/Cursor/CachedData/",
                "**/.config/Cursor/CachedExtensionVSIXs/",
                "**/.config/Cursor/CachedProfilesData/",
                "**/.config/Cursor/Code Cache/",
                "**/.config/Cursor/DawnCache/",
                "**/.config/Cursor/GPUCache/",
                "**/.config/Cursor/logs/",
                "**/.claude/cache/",
                "**/.claude/downloads/",
                "**/.claude/file-history/",
                "**/.claude/backups/",
                "**/.claude/debug/",
                "**/.claude/shell-snapshots/",
                "**/.claude/session-env/",
                "**/.claude/sessions/",
                "**/.claude/statsig/",
                "**/.claude/todos/",
                "**/.claude/projects/*/*.jsonl",
                "**/.claude/projects/*/*/",
                "!**/.claude/projects/*/memory/",
                "**/.claude/paste-cache/",
                "**/.claude/telemetry/",
                "**/.claude/ide/",
                "**/.claude/tasks/",
                "**/.claude/state/",
                "**/.claude/remote/run/",
                "**/.claude/mcp-needs-auth-cache.json",
                "**/.claude/stats-cache.json",
                "**/.claude/scheduled_tasks.lock",
                "**/.claude/.last-cleanup",
                "**/.claude/.last-update-result.json",
                "**/.claude/*.tmp.*",
                "**/.claude/plugins/cache/",
                "**/.claude/plugins/marketplaces/",
                "**/.claude/plugins/.trash/",
                "**/.codex/sessions/",
                "**/.codex/log/",
                "**/.codex/tmp/",
                "**/.codex/shell_snapshots/",
                "**/.gemini/tmp/",
                "**/.gemini/bin/",
                "**/.gemini/cache/",
                "**/.gemini/logs/",
                "**/.gemini/antigravity/scratch/",
                "**/.gemini/antigravity/crashes/",
                "**/.gemini/antigravity/log/",
                "**/.gemini/antigravity/daemon/",
                "**/.gemini/antigravity/brain/*/.system_generated/",
                ".aider.chat.history.md",
                ".aider.input.history",
                ".aider.tags.cache.v*/",
            ],
            Self::ScientificAndDataTools => &[
                "miniconda3/",
                "anaconda3/",
                "mambaforge/",
                "miniforge3/",
                "micromamba/",
                ".conda/",
                "**/.pixi/",
                "**/.local/share/uv/python/",
                "**/.local/share/uv/cache/",
                "**/.local/lib/python*/site-packages/",
                "**/renv/library/",
                "**/.renv/",
                "**/.Rproj.user/",
                "**/.config/rstudio/Cache/",
                "**/.config/rstudio/Code Cache/",
                "**/.config/rstudio/DawnCache/",
                "**/.config/rstudio/GPUCache/",
                "**/.config/rstudio/Crashpad/",
                "**/.julia/compiled/",
                "**/.julia/artifacts/",
                "**/.julia/packages/",
                "**/.julia/registries/",
                "**/.julia/logs/",
                "**/.julia/scratchspaces/",
                "**/.apptainer/cache/",
                "**/.singularity/cache/",
                "singularity_tmp/",
                "apptainer_tmp/",
                "*.aux",
                "*.bbl",
                "*.blg",
                "*.fdb_latexmk",
                "*.fls",
                "*.synctex.gz",
                "*.toc",
                "*.lof",
                "*.lot",
                "*.nav",
                "*.snm",
                "*.vrb",
                "*.bcf",
                "*.run.xml",
            ],
            Self::LocalLlmModelCaches => &[
                "**/.ollama/models/",
                "**/.cache/lm-studio/",
                "**/.lmstudio/models/",
                "**/.cache/huggingface/",
                "**/.huggingface/hub/",
                "**/.cache/torch/",
                "**/.torch/hub/",
                "**/.cache/whisper/",
                "**/.cache/clip/",
                "**/.cache/timm/",
                "**/.cache/kagglehub/",
            ],
            Self::MlExperimentLogs => &[
                "**/wandb/",
                "**/.wandb/",
                "**/.cache/wandb/",
                "**/.local/share/wandb/",
                "**/mlruns/",
                "**/lightning_logs/",
                "**/tensorboard_logs/",
                "**/tb_logs/",
                "**/events.out.tfevents.*",
                "**/ray_results/",
            ],
        }
    }
}

/// Curated one-click multi-preset bundles combining complementary "keep config, skip bloat"
/// ignore profiles without touching `.git/` or user source/datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreProfileBundle {
    DeveloperWorkstation,
    ResearchAndMl,
    ServerBackup,
}

impl IgnoreProfileBundle {
    pub const ALL: &'static [Self] = &[
        Self::DeveloperWorkstation,
        Self::ResearchAndMl,
        Self::ServerBackup,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeveloperWorkstation => "developer",
            Self::ResearchAndMl => "research",
            Self::ServerBackup => "server",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "developer" | "developer_workstation" | "dev" | "workstation" | "coding" => {
                Some(Self::DeveloperWorkstation)
            }
            "research" | "research_and_ml" | "ml-research" | "science" | "data-science" => {
                Some(Self::ResearchAndMl)
            }
            "server" | "server_backup" | "lab-server" | "headless" | "hpc" => {
                Some(Self::ServerBackup)
            }
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DeveloperWorkstation => "Developer Workstation",
            Self::ResearchAndMl => "Research & Machine Learning",
            Self::ServerBackup => "Server / Lab Backup",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::DeveloperWorkstation => {
                "Enables AI Coding Tools, Python & ML Caches, Compiled Build Outputs, and Logs/Temp while preserving .git/, project configs, Claude memory/, and source files."
            }
            Self::ResearchAndMl => {
                "Enables AI Coding Tools, Python & ML Caches, Scientific Toolchains (Conda/R/Julia/LaTeX), Compiled Builds, and Local LLM Hub Caches while preserving .git/, datasets, manuscripts, recipes, and Claude memory/."
            }
            Self::ServerBackup => {
                "Enables Server/Lab Caches, AI Coding Tools, Python & ML Caches, and Scientific Toolchains (Conda/R/Julia/LaTeX) while preserving .git/, user work, and configs."
            }
        }
    }

    pub fn presets(self) -> &'static [IgnorePresetId] {
        match self {
            Self::DeveloperWorkstation => &[
                IgnorePresetId::AiCodingAgents,
                IgnorePresetId::PythonMlCaches,
                IgnorePresetId::BuildOutputs,
                IgnorePresetId::LogsAndTemp,
            ],
            Self::ResearchAndMl => &[
                IgnorePresetId::AiCodingAgents,
                IgnorePresetId::PythonMlCaches,
                IgnorePresetId::ScientificAndDataTools,
                IgnorePresetId::BuildOutputs,
                IgnorePresetId::LocalLlmModelCaches,
            ],
            Self::ServerBackup => &[
                IgnorePresetId::EnvAndSystemCaches,
                IgnorePresetId::AiCodingAgents,
                IgnorePresetId::PythonMlCaches,
                IgnorePresetId::ScientificAndDataTools,
            ],
        }
    }
}

/// User-configured global ignore pattern persisted in SQLite `global_ignore_rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalIgnoreRule {
    pub id: i64,
    pub pattern: String,
    pub enabled: bool,
    pub created_at: String,
}

/// Combined global ignore configuration (enabled preset packs + custom global rules).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalIgnoreConfig {
    pub enabled_presets: Vec<IgnorePresetId>,
    pub custom_rules: Vec<GlobalIgnoreRule>,
}

/// Describes which rule layer decided whether a tested path is ignored or kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreRuleLayer {
    BuiltinSafety,
    BuiltinEditorOrOs,
    BuiltinSystemSecret,
    RemoteVirtualItem,
    SelectiveSyncBoxId,
    SelectiveSyncRelPath,
    Preset(IgnorePresetId),
    GlobalRule,
    RootGlobRule,
    Boxignore { dir_rel: String },
}

impl IgnoreRuleLayer {
    pub fn friendly_label(&self) -> String {
        match self {
            Self::BuiltinSafety => "Protected Sync Safety Guard (always active)".to_string(),
            Self::BuiltinEditorOrOs => {
                "Built-in Editor / OS Temp Filter (always active)".to_string()
            }
            Self::BuiltinSystemSecret => {
                "Built-in Linux /etc Secret Protection (overridable via !negation)".to_string()
            }
            Self::RemoteVirtualItem => "Box Virtual Item Filter (.boxnote / web link)".to_string(),
            Self::SelectiveSyncBoxId => "Skipped Folder / Item (Box ID)".to_string(),
            Self::SelectiveSyncRelPath => "Skipped Folder / Path".to_string(),
            Self::Preset(p) => format!("Preset: {}", p.label()),
            Self::GlobalRule => "Global Ignore Rule".to_string(),
            Self::RootGlobRule => "Folder Ignore Rule".to_string(),
            Self::Boxignore { dir_rel } => {
                if dir_rel.is_empty() {
                    ".boxignore (root)".to_string()
                } else {
                    format!("{dir_rel}/.boxignore")
                }
            }
        }
    }
}

/// Detailed result of evaluating a sample relative path against an [`IgnoreFilter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnorePathEvaluation {
    pub ignored: bool,
    pub matched_layer: Option<IgnoreRuleLayer>,
    pub matched_pattern: Option<String>,
    /// Populated when an ancestor directory rule (e.g. `build/`) caused a descendant file to be ignored.
    pub matched_ancestor_dir: Option<String>,
    /// True when the path matched an ignore rule earlier in precedence, then was explicitly kept by `!pattern`.
    pub kept_by_negation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxignoreDiffKind {
    /// Only comments or blank lines changed; compiled rule semantics are 100% identical.
    Unchanged,
    /// Only new non-negated ignore patterns were inserted/appended while keeping existing rules in order.
    StrictlyTightened,
    /// At least one previous rule was removed, reordered, or a `!negation` rule was added.
    RelaxedOrReordered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledRuleSig {
    basename_only: bool,
    dir_only: bool,
    negated: bool,
    final_pattern: String,
}

#[derive(Debug, Clone)]
struct CompiledPatternRule {
    glob: Glob,
    basename_only: bool,
    dir_only: bool,
    negated: bool,
    layer: IgnoreRuleLayer,
    raw_pattern: String,
}

/// Globs compiled together, with the position of each one's rule in its [`RuleLayer`].
#[derive(Debug)]
struct RuleSet {
    globs: GlobSet,
    rule_positions: Vec<usize>,
}

impl RuleSet {
    fn compile(globs: &[(usize, &Glob)]) -> Vec<Self> {
        if globs.is_empty() {
            return Vec::new();
        }
        let mut builder = GlobSetBuilder::new();
        for (_, glob) in globs {
            builder.add((*glob).clone());
        }
        match builder.build() {
            Ok(set) => vec![Self {
                globs: set,
                rule_positions: globs.iter().map(|(position, _)| *position).collect(),
            }],
            // Too many rules for one set: split them.
            Err(_) if globs.len() > 1 => {
                let (first, second) = globs.split_at(globs.len() / 2);
                let mut sets = Self::compile(first);
                sets.extend(Self::compile(second));
                sets
            }
            Err(err) => {
                tracing::warn!(error = %err, "skipping an ignore rule that cannot be compiled");
                Vec::new()
            }
        }
    }
}

#[derive(Debug)]
struct RuleLayerIndex {
    by_name: Vec<RuleSet>,
    by_path: Vec<RuleSet>,
}

/// Rules added together, in order. They are matched all at once: a scan asks about every folder
/// and file, and testing hundreds of rules one by one took most of its time.
#[derive(Debug)]
struct RuleLayer {
    /// Folder whose `.boxignore` holds these rules. They match nothing outside it.
    dir_rel: String,
    rules: Vec<CompiledPatternRule>,
    index: OnceLock<RuleLayerIndex>,
}

impl RuleLayer {
    fn index(&self) -> &RuleLayerIndex {
        self.index.get_or_init(|| {
            let (by_name, by_path): (Vec<_>, Vec<_>) = self
                .rules
                .iter()
                .enumerate()
                .partition(|(_, rule)| rule.basename_only);
            let compile = |rules: Vec<(usize, &CompiledPatternRule)>| {
                let globs: Vec<(usize, &Glob)> =
                    rules.into_iter().map(|(i, rule)| (i, &rule.glob)).collect();
                RuleSet::compile(&globs)
            };
            RuleLayerIndex {
                by_name: compile(by_name),
                by_path: compile(by_path),
            }
        })
    }

    fn covers(&self, norm_rel: &str) -> bool {
        self.dir_rel.is_empty()
            || norm_rel
                .strip_prefix(self.dir_rel.as_str())
                .is_some_and(|tail| tail.starts_with('/'))
    }
}

/// One path as the rules see it.
struct RuleTarget<'a> {
    norm_rel: &'a str,
    path: Candidate<'a>,
    name: Candidate<'a>,
    is_dir: bool,
}

impl<'a> RuleTarget<'a> {
    fn new(norm_rel: &'a str, name: &'a str, is_dir: bool) -> Self {
        Self {
            norm_rel,
            path: Candidate::new(norm_rel),
            name: Candidate::new(name),
            is_dir,
        }
    }

    /// The rule that decides: the last one that matches (zero heap allocations when no rule matches).
    fn deciding_rule<'r>(&self, layers: &'r [Arc<RuleLayer>]) -> Option<&'r CompiledPatternRule> {
        let mut matches = Vec::new();
        for layer in layers.iter().rev() {
            if !layer.covers(self.norm_rel) {
                continue;
            }
            let index = layer.index();
            let mut best: Option<usize> = None;
            for (sets, candidate) in [
                (index.by_name.as_slice(), &self.name),
                (index.by_path.as_slice(), &self.path),
            ] {
                for set in sets {
                    matches.clear();
                    set.globs.matches_candidate_into(candidate, &mut matches);
                    for &idx in &matches {
                        let pos = set.rule_positions[idx];
                        let rule = &layer.rules[pos];
                        if (self.is_dir || !rule.dir_only) && best.is_none_or(|b| pos > b) {
                            best = Some(pos);
                        }
                    }
                }
            }
            if let Some(pos) = best {
                return Some(&layer.rules[pos]);
            }
        }
        None
    }

    fn is_matched_by_ignore_rule(&self, layers: &[Arc<RuleLayer>]) -> bool {
        let mut matches = Vec::new();
        for layer in layers {
            if !layer.covers(self.norm_rel) {
                continue;
            }
            let index = layer.index();
            for (sets, candidate) in [
                (index.by_name.as_slice(), &self.name),
                (index.by_path.as_slice(), &self.path),
            ] {
                for set in sets {
                    matches.clear();
                    set.globs.matches_candidate_into(candidate, &mut matches);
                    for &idx in &matches {
                        let rule = &layer.rules[set.rule_positions[idx]];
                        if !rule.negated && (self.is_dir || !rule.dir_only) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }
}

/// Evaluates built-in safety/editor/virtual ignores, toggleable preset packs, global SQLite rules,
/// per-root SQLite `exclusion_rules` (`BoxItemId` / `RelPath` / `Glob`), and `.boxignore` files.
/// Intentionally keeps `.git` synced unless explicitly enabled via preset, rule, or `.boxignore`.
#[derive(Debug, Clone, Default)]
pub struct IgnoreFilter {
    /// Later layers win over earlier ones. Shared between a folder's filter and its subfolders'.
    rule_layers: Vec<Arc<RuleLayer>>,
    excluded_box_ids: HashSet<String>,
    excluded_rel_paths: HashSet<String>,
    skip_detected_python_conda_envs: bool,
}

impl IgnoreFilter {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Loads root `.boxignore` (if present) alongside SQLite `exclusion_rules` (no global config).
    pub fn load_from_root(root_dir: &Path, exclusion_rules: &[ExclusionRule]) -> Self {
        Self::load_from_root_with_global(root_dir, &GlobalIgnoreConfig::default(), exclusion_rules)
    }

    /// Loads global presets + global custom rules + per-root SQLite `exclusion_rules` + root `.boxignore`.
    /// When `root_dir` resolves to Linux `/etc`, automatically prepends [`LINUX_ETC_SECRET_PATTERNS`]
    /// before user/preset rules so host credentials and private keys are excluded by default while
    /// remaining overridable via explicit `!negation`.
    pub fn load_from_root_with_global(
        root_dir: &Path,
        global: &GlobalIgnoreConfig,
        exclusion_rules: &[ExclusionRule],
    ) -> Self {
        let mut filter =
            Self::from_global_and_exclusion_rules_for_root(Some(root_dir), global, exclusion_rules);
        let boxignore_path = root_dir.join(BOXIGNORE_FILENAME);
        if let Ok(content) = fs::read_to_string(&boxignore_path) {
            filter.add_boxignore_file("", &content);
        }
        filter
    }

    pub fn from_exclusion_rules(exclusion_rules: &[ExclusionRule]) -> Self {
        Self::from_global_and_exclusion_rules(&GlobalIgnoreConfig::default(), exclusion_rules)
    }

    pub fn from_global_and_exclusion_rules(
        global: &GlobalIgnoreConfig,
        exclusion_rules: &[ExclusionRule],
    ) -> Self {
        Self::from_global_and_exclusion_rules_for_root(None, global, exclusion_rules)
    }

    /// Builds an [`IgnoreFilter`] with optional root-directory awareness so Linux `/etc` roots
    /// automatically include [`LINUX_ETC_SECRET_PATTERNS`] ahead of user/preset rules (overridable
    /// via `!negation`).
    pub fn from_global_and_exclusion_rules_for_root(
        root_dir: Option<&Path>,
        global: &GlobalIgnoreConfig,
        exclusion_rules: &[ExclusionRule],
    ) -> Self {
        Self::build_filter(
            root_dir.is_some_and(is_linux_system_etc_root),
            global,
            exclusion_rules,
        )
    }

    /// Builds an [`IgnoreFilter`] with [`LINUX_ETC_SECRET_PATTERNS`] explicitly enabled
    /// (useful for deterministic cross-platform tests and previews).
    pub fn from_global_and_exclusion_rules_with_etc_secret_guard(
        global: &GlobalIgnoreConfig,
        exclusion_rules: &[ExclusionRule],
    ) -> Self {
        Self::build_filter(true, global, exclusion_rules)
    }

    fn build_filter(
        enable_linux_etc_secret_guard: bool,
        global: &GlobalIgnoreConfig,
        exclusion_rules: &[ExclusionRule],
    ) -> Self {
        let mut excluded_box_ids = HashSet::new();
        let mut excluded_rel_paths = HashSet::new();
        let mut pattern_rules = Vec::new();

        // 0. Built-in Linux `/etc` secret-file protection (prepended first so explicit user
        //    `!negation` rules in global rules, per-root rules, or `.boxignore` can override it).
        if enable_linux_etc_secret_guard {
            for &pat in LINUX_ETC_SECRET_PATTERNS {
                if let Some(rule) =
                    parse_pattern_rule("", pat, IgnoreRuleLayer::BuiltinSystemSecret)
                {
                    pattern_rules.push(rule);
                }
            }
        }

        // 1. Enabled preset packs (in deterministic canonical preset order).
        let enabled_set: HashSet<IgnorePresetId> = global.enabled_presets.iter().copied().collect();
        for &preset in IgnorePresetId::ALL {
            if enabled_set.contains(&preset) {
                for &pat in preset.patterns() {
                    if let Some(rule) = parse_pattern_rule("", pat, IgnoreRuleLayer::Preset(preset))
                    {
                        pattern_rules.push(rule);
                    }
                }
            }
        }

        // 2. User-configured global ignore rules (in user creation/ID order).
        for rule in &global.custom_rules {
            if !rule.enabled {
                continue;
            }
            let trimmed = rule.pattern.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(compiled) = parse_pattern_rule("", trimmed, IgnoreRuleLayer::GlobalRule) {
                pattern_rules.push(compiled);
            }
        }

        // 3. Per-root SQLite `exclusion_rules` (`BoxItemId`, `RelPath`, and `.gitignore`-compatible `Glob`).
        for rule in exclusion_rules {
            match rule.rule_type {
                ExclusionRuleType::BoxItemId => {
                    excluded_box_ids.insert(rule.pattern.clone());
                }
                ExclusionRuleType::RelPath => {
                    let norm = normalize_rel_path(&rule.pattern);
                    if !norm.is_empty() {
                        excluded_rel_paths.insert(norm);
                    }
                }
                ExclusionRuleType::Glob => {
                    let trimmed = rule.pattern.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if let Some(compiled) =
                        parse_pattern_rule("", trimmed, IgnoreRuleLayer::RootGlobRule)
                    {
                        pattern_rules.push(compiled);
                    } else if let Ok(glob) = build_literal_sep_glob(trimmed) {
                        pattern_rules.push(CompiledPatternRule {
                            glob,
                            basename_only: !trimmed.contains('/'),
                            dir_only: false,
                            negated: false,
                            layer: IgnoreRuleLayer::RootGlobRule,
                            raw_pattern: trimmed.to_string(),
                        });
                    }
                }
            }
        }

        let skip_detected_python_conda_envs = enabled_set
            .contains(&IgnorePresetId::EnvAndSystemCaches)
            || enabled_set.contains(&IgnorePresetId::ScientificAndDataTools);

        let mut filter = Self {
            rule_layers: Vec::new(),
            excluded_box_ids,
            excluded_rel_paths,
            skip_detected_python_conda_envs,
        };
        filter.add_rule_layer("", pattern_rules);
        filter
    }

    fn add_rule_layer(&mut self, dir_rel: &str, rules: Vec<CompiledPatternRule>) {
        if !rules.is_empty() {
            self.rule_layers.push(Arc::new(RuleLayer {
                dir_rel: dir_rel.to_string(),
                rules,
                index: OnceLock::new(),
            }));
        }
    }

    /// Returns true when marker-based detection of custom-named Python (`pyvenv.cfg`) and
    /// Conda/Mamba (`conda-meta/`) virtual environment directories is active.
    pub fn skips_detected_python_conda_envs(&self) -> bool {
        self.skip_detected_python_conda_envs
    }

    /// Returns true if `box_id` is explicitly excluded on this root via `ExclusionRuleType::BoxItemId`.
    pub fn is_box_id_excluded(&self, box_id: &str) -> bool {
        self.excluded_box_ids.contains(box_id)
    }

    /// Appends a single ad-hoc pattern rule (useful for unit tests and ad-hoc filters).
    pub fn add_custom_pattern(&mut self, raw_pattern: &str, layer: IgnoreRuleLayer) -> bool {
        let trimmed = raw_pattern.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return false;
        }
        if let Some(compiled) = parse_pattern_rule("", trimmed, layer) {
            self.add_rule_layer("", vec![compiled]);
            true
        } else {
            false
        }
    }

    /// Parses and appends rules from a `.boxignore` file located at `dir_rel_path` (`""` for root).
    pub fn add_boxignore_file(&mut self, dir_rel_path: &str, content: &str) {
        let prefix = normalize_rel_path(dir_rel_path);
        let mut rules = Vec::new();
        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let layer = IgnoreRuleLayer::Boxignore {
                dir_rel: prefix.clone(),
            };
            if let Some(rule) = parse_pattern_rule(&prefix, trimmed, layer) {
                rules.push(rule);
            }
        }
        self.add_rule_layer(&prefix, rules);
    }

    /// Returns `true` when marker-based environment/cache directory detection is active
    /// (`EnvAndSystemCaches` or `ScientificAndDataTools`).
    #[inline]
    pub fn skips_detected_envs(&self) -> bool {
        self.skip_detected_python_conda_envs
    }

    /// Fast O(1) pre-`stat` exclusion check for an immediate child in a top-down traversal whose
    /// parent directory was already verified non-ignored. Checks only built-in ignored names,
    /// `.boxnote` virtual items, and exact SQLite `RelPath` exclusions (such as nested FUSE
    /// carve-outs) without running `GlobSet` or allocating.
    #[inline]
    pub fn matches_fast_unconditional_direct_child(
        &self,
        norm_rel: &str,
        child_name: &str,
    ) -> bool {
        if is_builtin_local_ignored_name(child_name) || is_remote_virtual_item("file", child_name) {
            return true;
        }
        if !self.excluded_rel_paths.is_empty() {
            let norm = normalize_rel_path_cow(norm_rel);
            if self.excluded_rel_paths.contains(norm.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Evaluates ignore rules for an immediate child in a top-down scan whose ancestors were
    /// already verified non-ignored (`O(1)` single-target glob evaluation instead of `O(depth)`
    /// ancestor re-evaluation, with zero heap allocation on normalized paths).
    pub fn should_ignore_direct_child(
        &self,
        norm_rel: &str,
        child_name: &str,
        is_dir: bool,
    ) -> bool {
        if norm_rel.is_empty() {
            return false;
        }
        if norm_rel.as_bytes().contains(&b'\\') {
            return self.should_ignore_local(norm_rel, is_dir);
        }
        if is_builtin_local_ignored_name(child_name) {
            return true;
        }
        if !is_dir && is_remote_virtual_item("file", child_name) {
            return true;
        }
        if !self.excluded_rel_paths.is_empty() && self.excluded_rel_paths.contains(norm_rel) {
            return true;
        }
        if self.rule_layers.is_empty() {
            return false;
        }
        self.eval_single_target(norm_rel, child_name, is_dir)
    }

    /// Evaluates marker-based environment/cache skipping for a directory whose entries were
    /// already read via `fs::read_dir`, eliminating a second `read_dir` pass during top-down scans.
    pub fn is_skipped_env_with_dir_entries(
        &self,
        norm_rel: &str,
        child_name: &str,
        dir_disk_path: &Path,
        entries: &[fs::DirEntry],
    ) -> bool {
        if !self.skip_detected_python_conda_envs || norm_rel.is_empty() {
            return false;
        }
        let norm = normalize_rel_path_cow(norm_rel);
        let name = if matches!(norm, Cow::Borrowed(_)) {
            child_name
        } else {
            rel_basename(&norm)
        };
        if self.is_explicitly_unignored_by_negation(&norm, name, true) {
            return false;
        }
        FolderMarkers::from_dir_entries(dir_disk_path, entries)
            .detected_reason()
            .is_some()
    }

    /// Returns true if a local path is matched unconditionally regardless of whether it is a file
    /// or directory, without requiring `is_dir` or issuing any VFS `stat`.
    /// Callers scanning a disk root can invoke this BEFORE `symlink_metadata()` so excluded
    /// nested `fuse.openboxsync` mountpoints and unconditional file/glob rules are skipped with
    /// zero FUSE re-entrancy and zero extra `lstat` syscalls.
    pub fn matches_builtin_or_db_exclusion_local(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path_cow(rel_path);
        if norm.is_empty() {
            return false;
        }
        if norm.split('/').any(is_builtin_local_ignored_name) {
            return true;
        }
        let name = rel_basename(&norm);
        if is_remote_virtual_item("file", name) {
            return true;
        }
        if self.matches_rel_path_exclusion(&norm) {
            return true;
        }
        if !self.rule_layers.is_empty()
            && self.matches_pattern_rules(&norm, name, false)
            && self.matches_pattern_rules(&norm, name, true)
        {
            return true;
        }
        false
    }

    /// Returns true if a local path should never be synced (built-in temp/lock, presets, global
    /// rules, per-root SQLite rules, or `.boxignore`).
    pub fn should_ignore_local(&self, rel_path: &str, is_dir: bool) -> bool {
        let norm = normalize_rel_path_cow(rel_path);
        if norm.is_empty() {
            return false;
        }
        if norm.split('/').any(is_builtin_local_ignored_name) {
            return true;
        }
        let name = rel_basename(&norm);
        if !is_dir && is_remote_virtual_item("file", name) {
            return true;
        }
        if self.matches_rel_path_exclusion(&norm) {
            return true;
        }
        self.matches_pattern_rules(&norm, name, is_dir)
    }

    /// Evaluates whether a local directory at `dir_disk_path` (whose ancestor directories were
    /// already verified non-ignored during top-down traversal) should be skipped, combining
    /// pattern/DB rules with marker-based Python (`pyvenv.cfg`) and Conda (`conda-meta/`)
    /// virtual-environment detection when `EnvAndSystemCaches` is enabled.
    ///
    /// Explicit `!negation` rules matching `rel_path` (e.g. `!my_custom_env/` in `.boxignore`)
    /// override marker-based virtual-environment skipping.
    pub fn should_ignore_local_dir_on_disk(&self, rel_path: &str, dir_disk_path: &Path) -> bool {
        self.should_ignore_local(rel_path, true)
            || self.is_skipped_env_on_disk(rel_path, dir_disk_path)
    }

    /// The part of [`Self::should_ignore_local_dir_on_disk`] that has to look at the disk.
    pub fn is_skipped_env_on_disk(&self, rel_path: &str, dir_disk_path: &Path) -> bool {
        if !self.skip_detected_python_conda_envs {
            return false;
        }
        let norm = normalize_rel_path_cow(rel_path);
        if norm.is_empty() {
            return false;
        }
        let name = rel_basename(&norm);
        if self.is_explicitly_unignored_by_negation(&norm, name, true) {
            return false;
        }
        is_detected_env_or_cache_dir(dir_disk_path)
    }

    /// Evaluates whether an arbitrary scoped relative path `rel_path` inside `root_dir` should be
    /// skipped, checking both `rel_path` itself and any enclosing custom-named Python/Conda
    /// virtual-environment, `CACHEDIR.TAG`, or container-cache ancestor directory on disk when
    /// `EnvAndSystemCaches` is enabled.
    pub fn should_ignore_local_with_disk_root(
        &self,
        root_dir: &Path,
        rel_path: &str,
        is_dir: bool,
    ) -> bool {
        if self.should_ignore_local(rel_path, is_dir) {
            return true;
        }
        if !self.skip_detected_python_conda_envs {
            return false;
        }
        let norm = normalize_rel_path_cow(rel_path);
        if norm.is_empty() {
            return false;
        }
        for (idx, byte) in norm.bytes().enumerate() {
            if byte == b'/' {
                let anc = &norm[..idx];
                let anc_name = rel_basename(anc);
                if !self.is_explicitly_unignored_by_negation(anc, anc_name, true)
                    && is_detected_env_or_cache_dir(&root_dir.join(anc))
                {
                    return true;
                }
            }
        }
        if is_dir {
            let name = rel_basename(&norm);
            if !self.is_explicitly_unignored_by_negation(&norm, name, true)
                && is_detected_env_or_cache_dir(&root_dir.join(norm.as_ref()))
            {
                return true;
            }
        }
        false
    }

    /// Returns true if a remote Box item should never be downloaded or persisted in SQLite.
    pub fn should_ignore_remote(
        &self,
        box_id: &str,
        item_type: &str,
        rel_path: &str,
        name: &str,
    ) -> bool {
        if is_remote_virtual_item(item_type, name) {
            return true;
        }
        let norm = normalize_rel_path_cow(rel_path);
        if is_builtin_local_ignored_name(name) || norm.split('/').any(is_builtin_local_ignored_name)
        {
            return true;
        }
        if self.excluded_box_ids.contains(box_id) || self.matches_rel_path_exclusion(&norm) {
            return true;
        }
        self.matches_pattern_rules(&norm, name, item_type == "folder")
    }

    /// Evaluates `rel_path` with full rule provenance for the UI/CLI Live Pattern Tester.
    pub fn evaluate_local_detailed(&self, rel_path: &str, is_dir: bool) -> IgnorePathEvaluation {
        let norm = normalize_rel_path_cow(rel_path);
        if norm.is_empty() {
            return IgnorePathEvaluation {
                ignored: false,
                matched_layer: None,
                matched_pattern: None,
                matched_ancestor_dir: None,
                kept_by_negation: false,
            };
        }

        for seg in norm.split('/') {
            if is_critical_internal_safety_name(seg) {
                return IgnorePathEvaluation {
                    ignored: true,
                    matched_layer: Some(IgnoreRuleLayer::BuiltinSafety),
                    matched_pattern: Some(seg.to_string()),
                    matched_ancestor_dir: if seg != rel_basename(&norm) {
                        Some(seg.to_string())
                    } else {
                        None
                    },
                    kept_by_negation: false,
                };
            }
            if is_builtin_local_ignored_name(seg) {
                return IgnorePathEvaluation {
                    ignored: true,
                    matched_layer: Some(IgnoreRuleLayer::BuiltinEditorOrOs),
                    matched_pattern: Some(seg.to_string()),
                    matched_ancestor_dir: if seg != rel_basename(&norm) {
                        Some(seg.to_string())
                    } else {
                        None
                    },
                    kept_by_negation: false,
                };
            }
        }

        if !is_dir && is_remote_virtual_item("file", rel_basename(&norm)) {
            return IgnorePathEvaluation {
                ignored: true,
                matched_layer: Some(IgnoreRuleLayer::RemoteVirtualItem),
                matched_pattern: Some("*.boxnote".to_string()),
                matched_ancestor_dir: None,
                kept_by_negation: false,
            };
        }

        if self.excluded_rel_paths.contains(norm.as_ref()) {
            return IgnorePathEvaluation {
                ignored: true,
                matched_layer: Some(IgnoreRuleLayer::SelectiveSyncRelPath),
                matched_pattern: Some(norm.into_owned()),
                matched_ancestor_dir: None,
                kept_by_negation: false,
            };
        }
        for (idx, byte) in norm.bytes().enumerate() {
            if byte == b'/' {
                let anc = &norm[..idx];
                if self.excluded_rel_paths.contains(anc) {
                    return IgnorePathEvaluation {
                        ignored: true,
                        matched_layer: Some(IgnoreRuleLayer::SelectiveSyncRelPath),
                        matched_pattern: Some(anc.to_string()),
                        matched_ancestor_dir: Some(anc.to_string()),
                        kept_by_negation: false,
                    };
                }
            }
        }

        // Check ancestor directory segments first (matching Git/.boxignore directory semantics).
        for (idx, byte) in norm.bytes().enumerate() {
            if byte == b'/' {
                let anc = &norm[..idx];
                let anc_name = rel_basename(anc);
                let (anc_ignored, anc_rule, _) =
                    self.eval_single_target_detailed(anc, anc_name, true);
                if anc_ignored {
                    return IgnorePathEvaluation {
                        ignored: true,
                        matched_layer: anc_rule.map(|r| r.layer.clone()),
                        matched_pattern: anc_rule.map(|r| r.raw_pattern.clone()),
                        matched_ancestor_dir: Some(anc.to_string()),
                        kept_by_negation: false,
                    };
                }
            }
        }

        let name = rel_basename(&norm);
        let (ignored, winning_rule, saw_prior_ignore) =
            self.eval_single_target_detailed(&norm, name, is_dir);
        IgnorePathEvaluation {
            ignored,
            matched_layer: winning_rule.map(|r| r.layer.clone()),
            matched_pattern: winning_rule.map(|r| r.raw_pattern.clone()),
            matched_ancestor_dir: None,
            kept_by_negation: !ignored && saw_prior_ignore && winning_rule.is_some(),
        }
    }

    fn matches_rel_path_exclusion(&self, norm_rel: &str) -> bool {
        if self.excluded_rel_paths.is_empty() {
            return false;
        }
        if self.excluded_rel_paths.contains(norm_rel) {
            return true;
        }
        for (idx, byte) in norm_rel.bytes().enumerate() {
            if byte == b'/' && self.excluded_rel_paths.contains(&norm_rel[..idx]) {
                return true;
            }
        }
        false
    }

    fn matches_pattern_rules(&self, norm_rel: &str, name: &str, is_dir: bool) -> bool {
        if self.rule_layers.is_empty() {
            return false;
        }
        // If any ancestor directory of `norm_rel` is ignored as a directory, all of its
        // descendants are ignored too (even when `norm_rel` itself is a regular file).
        for (idx, byte) in norm_rel.bytes().enumerate() {
            if byte == b'/' {
                let anc = &norm_rel[..idx];
                let anc_name = rel_basename(anc);
                if self.eval_single_target(anc, anc_name, true) {
                    return true;
                }
            }
        }
        self.eval_single_target(norm_rel, name, is_dir)
    }

    fn eval_single_target(&self, norm_rel: &str, name: &str, is_dir: bool) -> bool {
        RuleTarget::new(norm_rel, name, is_dir)
            .deciding_rule(&self.rule_layers)
            .is_some_and(|rule| !rule.negated)
    }

    /// `(is ignored, deciding rule, whether any ignore rule matched)`.
    fn eval_single_target_detailed(
        &self,
        norm_rel: &str,
        name: &str,
        is_dir: bool,
    ) -> (bool, Option<&CompiledPatternRule>, bool) {
        let target = RuleTarget::new(norm_rel, name, is_dir);
        let deciding = target.deciding_rule(&self.rule_layers);
        let is_ignored = deciding.is_some_and(|rule| !rule.negated);
        let is_matched = is_ignored || target.is_matched_by_ignore_rule(&self.rule_layers);
        (is_ignored, deciding, is_matched)
    }

    fn is_explicitly_unignored_by_negation(
        &self,
        norm_rel: &str,
        name: &str,
        is_dir: bool,
    ) -> bool {
        if self.rule_layers.is_empty() {
            return false;
        }
        RuleTarget::new(norm_rel, name, is_dir)
            .deciding_rule(&self.rule_layers)
            .is_some_and(|r| r.negated)
    }
}

/// Returns `true` when `root_dir` points to the Unix/Linux system `/etc` directory (either
/// lexically or after resolving symlinks on Unix). Always returns `false` on non-Unix platforms.
pub fn is_linux_system_etc_root(root_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        if crate::startup::normalize_lexical_path(root_dir) == Path::new("/etc") {
            return true;
        }
        fs::canonicalize(root_dir).ok().as_deref() == Some(Path::new("/etc"))
    }
    #[cfg(not(unix))]
    {
        let _ = root_dir;
        false
    }
}

/// Names that can make a folder an environment or a cache, together with their content.
const FOLDER_MARKER_NAMES: [&str; 17] = [
    "pyvenv.cfg",
    "conda-meta",
    "CACHEDIR.TAG",
    "engine-id",
    "containers",
    "image",
    "buildkit",
    "containerd",
    "overlay2",
    "volumes",
    "oci-tmp",
    "shub",
    "oras",
    "library",
    "blob",
    "net",
    "cache",
];

/// Which of these names a folder contains, from one look at its list of names. Asking for each
/// name separately takes far longer on drives where every question goes through a helper program
/// (NTFS, exFAT, network drives).
struct FolderMarkers<'a> {
    dir: &'a Path,
    present: u32,
    /// Installed Python packages among the first names.
    packages: Vec<OsString>,
    /// The folder has more names than were read: the others have to be asked for.
    has_more: bool,
}

impl<'a> FolderMarkers<'a> {
    const NAMES_TO_READ: usize = 1024;
    const NAMES_TO_SEARCH_FOR_PACKAGES: usize = 256;

    fn of(dir: &'a Path) -> Self {
        let mut markers = Self {
            dir,
            present: 0,
            packages: Vec::new(),
            has_more: false,
        };
        let Ok(entries) = fs::read_dir(crate::platform::to_os_fs_path(dir)) else {
            return markers;
        };
        for (at, entry) in entries.enumerate() {
            if at >= Self::NAMES_TO_READ {
                markers.has_more = true;
                break;
            }
            let Ok(entry) = entry else {
                break;
            };
            markers.observe_name(at, entry.file_name());
        }
        markers
    }

    fn from_dir_entries(dir: &'a Path, entries: &[fs::DirEntry]) -> Self {
        let mut markers = Self {
            dir,
            present: 0,
            packages: Vec::new(),
            has_more: false,
        };
        for (at, entry) in entries.iter().enumerate() {
            markers.observe_name(at, entry.file_name());
        }
        markers
    }

    #[inline]
    fn observe_name(&mut self, at: usize, name: OsString) {
        let Some(text) = name.to_str() else {
            return;
        };
        if let Some(marker) = Self::position(text) {
            self.present |= 1 << marker;
        }
        if at < Self::NAMES_TO_SEARCH_FOR_PACKAGES && text.ends_with(".dist-info") {
            self.packages.push(name);
        }
    }

    #[inline]
    fn position(name: &str) -> Option<usize> {
        let candidates: &[usize] = match name.len() {
            3 => &[15],          // net
            4 => &[11, 12, 14],  // shub, oras, blob
            5 => &[5, 16],       // image, cache
            7 => &[9, 10, 13],   // volumes, oci-tmp, library
            8 => &[6, 8],        // buildkit, overlay2
            9 => &[3],           // engine-id
            10 => &[0, 1, 4, 7], // pyvenv.cfg, conda-meta, containers, containerd
            12 => &[2],          // CACHEDIR.TAG
            _ => return None,
        };
        candidates
            .iter()
            .find(|&&idx| FOLDER_MARKER_NAMES[idx].eq_ignore_ascii_case(name))
            .copied()
    }

    fn metadata(&self, name: &str) -> Option<fs::Metadata> {
        let listed = Self::position(name).is_none_or(|at| self.present & (1 << at) != 0);
        if !listed && !self.has_more {
            return None;
        }
        let path = crate::platform::to_os_fs_path(&self.dir.join(name));
        fs::symlink_metadata(path).ok()
    }

    fn has_file(&self, name: &str) -> bool {
        self.metadata(name).is_some_and(|m| m.is_file())
    }

    fn has_dir(&self, name: &str) -> bool {
        self.metadata(name).is_some_and(|m| m.is_dir())
    }

    fn has_at_least_n_dirs(&self, names: &[&str], min_count: usize) -> bool {
        if min_count == 0 {
            return true;
        }
        if names.len() < min_count {
            return false;
        }
        let mut found = 0usize;
        for (idx, &name) in names.iter().enumerate() {
            if self.has_dir(name) {
                found += 1;
                if found >= min_count {
                    return true;
                }
            }
            if found + (names.len() - idx - 1) < min_count {
                return false;
            }
        }
        false
    }

    /// A Python virtual environment (`python -m venv`, `uv venv`, `virtualenv`, Poetry/Hatch/PDM
    /// via `pyvenv.cfg`) or a Conda/Mamba/Micromamba/Pixi environment (`conda create -p <dir>` via
    /// `conda-meta/` + environment layout markers).
    fn is_python_or_conda_env(&self) -> bool {
        self.has_file("pyvenv.cfg")
            || self.has_dir("conda-meta")
                && ["conda-meta/history", "lib", "Library", "bin", "Scripts"]
                    .iter()
                    .any(|name| self.metadata(name).is_some())
    }

    /// A relocated rootless or rootful Docker Engine `data-root` directory, by its internal
    /// engine layout markers (regular non-symlink `engine-id` file alongside `>= 2` Docker runtime
    /// subdirectories, or classic `overlay2/` + `image/` + `containers/` triple), so custom-path
    /// container image stores on shared lab disks are skipped without matching regular projects.
    fn is_docker_data_root(&self) -> bool {
        let engine_dirs = [
            "containers",
            "image",
            "buildkit",
            "containerd",
            "overlay2",
            "volumes",
        ];
        (self.has_file("engine-id") && self.has_at_least_n_dirs(&engine_dirs, 2))
            || self.has_at_least_n_dirs(&["overlay2", "image", "containers"], 3)
    }

    /// A directory marked as a regenerable cache via a regular non-symlink `CACHEDIR.TAG` file
    /// whose first 43 bytes match the standard Cache Directory Tagging signature.
    fn is_tagged_cache(&self) -> bool {
        use std::io::Read;
        if !self
            .metadata("CACHEDIR.TAG")
            .is_some_and(|m| m.is_file() && m.len() >= 43)
        {
            return false;
        }
        let tag_path = crate::platform::to_os_fs_path(&self.dir.join("CACHEDIR.TAG"));
        let mut header = [0u8; 43];
        fs::File::open(tag_path).is_ok_and(|mut file| file.read_exact(&mut header).is_ok())
            && &header == CACHEDIR_TAG_SIGNATURE
    }

    /// The layout of an Apptainer / Singularity image cache: at least one Singularity/OCI-specific
    /// subdir (`oci-tmp`/`shub`/`oras`) alongside at least one other cache subdir, so generic
    /// project folders never false-positive.
    fn has_singularity_layout(&self) -> bool {
        let mut specific = 0usize;
        for &name in &["oci-tmp", "shub", "oras"] {
            if self.has_dir(name) {
                specific += 1;
                if specific >= 2 {
                    return true;
                }
            }
        }
        specific > 0 && self.has_at_least_n_dirs(&["library", "blob", "net"], 1)
    }

    /// Such a cache, either the cache root directly or a wrapper folder with the layout in
    /// `cache/`.
    fn is_singularity_cache(&self) -> bool {
        self.has_singularity_layout()
            || (self.has_dir("cache")
                && FolderMarkers::of(&self.dir.join("cache")).has_singularity_layout())
    }

    /// A standalone `pip install --target <dir>` / `uv pip install --target <dir>` package
    /// directory (for example `.cluster_pylibs/`) containing `>= 2` installed `*.dist-info`
    /// metadata subdirectories (`METADATA` or `INSTALLER`) while explicitly excluding any source
    /// repository or project root (`.git`, `pyproject.toml`, `setup.py`, `setup.cfg`,
    /// `Cargo.toml`).
    fn is_pip_target(&self) -> bool {
        let is_package = |name: &&OsString| {
            let dir = crate::platform::to_os_fs_path(&self.dir.join(name));
            let is = |path: &Path, wanted: fn(&fs::Metadata) -> bool| {
                fs::symlink_metadata(path).is_ok_and(|m| wanted(&m))
            };
            is(&dir, fs::Metadata::is_dir)
                && (is(&dir.join("METADATA"), fs::Metadata::is_file)
                    || is(&dir.join("INSTALLER"), fs::Metadata::is_file))
        };
        self.packages.len() >= 2
            && ![
                ".git",
                "pyproject.toml",
                "setup.py",
                "setup.cfg",
                "Cargo.toml",
            ]
            .iter()
            .any(|name| self.metadata(name).is_some())
            && self.packages.iter().filter(is_package).nth(1).is_some()
    }

    fn detected_reason(&self) -> Option<&'static str> {
        if self.present == 0 && !self.has_more && self.packages.is_empty() {
            return None;
        }
        if self.is_tagged_cache() {
            Some("CACHEDIR.TAG")
        } else if self.is_python_or_conda_env() {
            Some("Python/Conda environment")
        } else if self.is_docker_data_root() {
            Some("Docker data-root")
        } else if self.is_singularity_cache() {
            Some("Singularity/Apptainer cache")
        } else if self.is_pip_target() {
            Some("pip --target package directory")
        } else {
            None
        }
    }
}

/// Official 43-byte ASCII header from the Cache Directory Tagging Specification
/// (<https://bford.info/cachedir/spec.html>) honored by `tar --exclude-caches`, `borg`, `restic`,
/// `pytest`, `uv`, `fontconfig`, and other standard developer/scientific tools.
pub const CACHEDIR_TAG_SIGNATURE: &[u8; 43] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Returns a short human-readable marker label when `dir_disk_path` is an auto-detected
/// regenerable environment or cache directory covered by `EnvAndSystemCaches`.
pub fn detected_env_or_cache_reason(dir_disk_path: &Path) -> Option<&'static str> {
    FolderMarkers::of(dir_disk_path).detected_reason()
}

/// Returns `true` when `dir_disk_path` matches any auto-detected environment or cache marker
/// honored by `EnvAndSystemCaches`.
pub fn is_detected_env_or_cache_dir(dir_disk_path: &Path) -> bool {
    detected_env_or_cache_reason(dir_disk_path).is_some()
}

/// Validates a user-entered ignore pattern before saving it to SQLite, ensuring valid glob syntax
/// and strictly preventing `!negation` from attempting to disable built-in safety rules.
pub fn validate_user_ignore_pattern(raw: &str) -> Result<String, IgnorePatternError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err(IgnorePatternError::EmptyOrComment);
    }
    if trimmed.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return Err(IgnorePatternError::InvalidCharacters);
    }

    if let Some(neg_rest) = trimmed.strip_prefix('!') {
        let candidate = neg_rest.trim_matches('/');
        if candidate.is_empty() {
            return Err(IgnorePatternError::EmptyOrComment);
        }
        let base = rel_basename(candidate);
        let probe_names = [
            base,
            ".openboxsync-root",
            "..openboxsync-root.tmp.1",
            ".boxsync-root",
            "..boxsync-root.tmp.1",
            ".noindex",
            "part.boxpart",
            "note.boxnote",
            ".obs-case-tmp-1",
            ".obs-adopt-dl-1",
        ];
        if is_critical_internal_safety_name(base)
            || is_builtin_local_ignored_name(base)
            || is_remote_virtual_item("file", base)
        {
            return Err(IgnorePatternError::ProtectedBuiltinCannotBeDisabled(
                base.to_string(),
            ));
        }
        if let Ok(g) = build_literal_sep_glob(candidate) {
            let m = g.compile_matcher();
            for &protected in &probe_names[1..] {
                // Only block broad catch-all negations if they target internal markers specifically;
                // `!keep.tmp` won't match `.openboxsync-root` or `part.boxpart`, whereas `!*.boxpart`
                // or `!.openboxsync*` will match and be rejected cleanly.
                if candidate != "*" && candidate != "**" && m.is_match(protected) {
                    return Err(IgnorePatternError::ProtectedBuiltinCannotBeDisabled(
                        protected.to_string(),
                    ));
                }
            }
        }
    }

    let sig = compile_rule_signature("", trimmed)?;
    build_literal_sep_glob(&sig.final_pattern).map_err(|e| IgnorePatternError::InvalidGlob {
        pattern: trimmed.to_string(),
        reason: e.to_string(),
    })?;
    Ok(trimmed.to_string())
}

/// Classifies whether updating `.boxignore` at `dir_rel_path` from `old_content` to `new_content`
/// leaves rules unchanged, strictly tightens ignores (allowing `O(SQLite)` untracking with `0`
/// disk/cloud folder crawls), or relaxes/reorders rules.
pub fn classify_boxignore_diff(
    dir_rel_path: &str,
    old_content: Option<&str>,
    new_content: Option<&str>,
) -> BoxignoreDiffKind {
    let prefix = normalize_rel_path(dir_rel_path);
    let old_sigs = parse_boxignore_signatures(&prefix, old_content.unwrap_or(""));
    let new_sigs = parse_boxignore_signatures(&prefix, new_content.unwrap_or(""));

    if old_sigs == new_sigs {
        return BoxignoreDiffKind::Unchanged;
    }

    // Check if `old_sigs` is an ordered subsequence of `new_sigs` and every newly inserted rule
    // is non-negated (`!`-free). Under `.gitignore` evaluation order, this guarantees that for
    // every path `P`, `old.ignores(P) ==> new.ignores(P)`.
    let mut old_idx = 0usize;
    for new_rule in &new_sigs {
        if old_idx < old_sigs.len() && *new_rule == old_sigs[old_idx] {
            old_idx += 1;
        } else if new_rule.negated {
            return BoxignoreDiffKind::RelaxedOrReordered;
        }
    }

    if old_idx == old_sigs.len() {
        BoxignoreDiffKind::StrictlyTightened
    } else {
        BoxignoreDiffKind::RelaxedOrReordered
    }
}

/// Extracts a concrete relative folder/path prefix when a pattern is anchored to a literal
/// directory prefix (e.g. `/Dept/Logs/*.txt` -> `Some("Dept/Logs")`, `Archive/Build/` -> `Some("Archive/Build")`,
/// `*.pyc` -> `None`), allowing targeted subtree reconciliation when a specific path rule is removed.
pub fn extract_concrete_pattern_prefix(raw_pattern: &str) -> Option<String> {
    let mut pat = raw_pattern.trim();
    if let Some(rest) = pat.strip_prefix('!') {
        pat = rest;
    }
    let dir_only = pat.ends_with('/');
    pat = pat.trim_matches('/');
    if pat.is_empty() {
        return None;
    }
    let has_slash = pat.contains('/');
    let anchored = raw_pattern.trim_start_matches('!').starts_with('/');
    if !has_slash && !anchored {
        return None;
    }

    let mut clean_segments = Vec::new();
    let segments: Vec<&str> = pat.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() || has_glob_meta(seg) {
            break;
        }
        let is_last = idx + 1 == segments.len();
        if !is_last || dir_only || anchored || has_slash {
            clean_segments.push(*seg);
        }
    }
    if clean_segments.is_empty() {
        None
    } else {
        Some(clean_segments.join("/"))
    }
}

fn has_glob_meta(s: &str) -> bool {
    s.bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}'))
}

/// Critical internal OpenBoxSync / FUSE / transfer marker files that must never be synced or disabled.
pub fn is_critical_internal_safety_name(name: &str) -> bool {
    name == ".openboxsync-root"
        || name.starts_with("..openboxsync-root.tmp.")
        || name == ".boxsync-root"
        || name.starts_with("..boxsync-root.tmp.")
        || name == ".noindex"
        || name.starts_with(".obs-case-tmp-")
        || name.starts_with(".obs-adopt-dl-")
        || name.ends_with(".boxpart")
}

/// Built-in editor temp/lock files, Windows/Office metadata clutter, and internal
/// OpenBoxSync / legacy BoxSync files. `.git` is intentionally NOT ignored unless opted in.
pub fn is_builtin_local_ignored_name(name: &str) -> bool {
    is_critical_internal_safety_name(name)
        || name == ".DS_Store"
        || name.starts_with(".goutputstream-")
        || name.ends_with(".kate-swp")
        || name.ends_with(".swp")
        || name.ends_with('~')
        || name.starts_with(".~lock.")
        || is_windows_os_artifact_name(name)
        || is_msoffice_owner_lock_name(name)
}

/// Built-in ignored files that nobody misses when their folder is deleted. Unlike them, a swap or
/// backup file of an editor can hold the only copy of unsaved work.
pub fn is_worthless_leftover_name(name: &str) -> bool {
    name == ".DS_Store"
        || name.starts_with(".~lock.")
        || name.starts_with(".obs-case-tmp-")
        || name.starts_with(".obs-adopt-dl-")
        || name.ends_with(".boxpart")
        || is_windows_os_artifact_name(name)
        || is_msoffice_owner_lock_name(name)
}

/// Case-insensitive Windows OS metadata files and system directories commonly left behind
/// on NTFS/exFAT drives or migrated Windows `Box Sync` folders.
fn is_windows_os_artifact_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("desktop.ini")
        || name.eq_ignore_ascii_case("thumbs.db")
        || name.eq_ignore_ascii_case("ehthumbs.db")
        || name.eq_ignore_ascii_case("$recycle.bin")
        || name.eq_ignore_ascii_case("system volume information")
}

/// Case-insensitive MS Office owner lock files (`~$*.doc*`, `~$*.xls*`, `~$*.ppt*`, `~$*.vsd*`).
fn is_msoffice_owner_lock_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("~$") else {
        return false;
    };
    let Some((_, ext)) = rest.rsplit_once('.') else {
        return false;
    };
    let ext_bytes = ext.as_bytes();
    ext_bytes.len() >= 3
        && (ext_bytes[..3].eq_ignore_ascii_case(b"doc")
            || ext_bytes[..3].eq_ignore_ascii_case(b"xls")
            || ext_bytes[..3].eq_ignore_ascii_case(b"ppt")
            || ext_bytes[..3].eq_ignore_ascii_case(b"vsd"))
}

/// Box virtual items (`web_link`, `.boxnote`) are skipped by default (zero allocation).
#[inline]
pub fn is_remote_virtual_item(item_type: &str, name: &str) -> bool {
    item_type == "web_link"
        || (name.len() >= 8 && name.as_bytes()[name.len() - 8..].eq_ignore_ascii_case(b".boxnote"))
}

/// Returns true when `folder_name` is a well-known developer build, cache, virtual-env, IDE, or
/// VCS directory that commonly causes high file counts and avoidable cloud sync churn, returning
/// `(reason_label, suggested_pattern)`.
pub fn classify_known_noisy_folder_name(folder_name: &str) -> Option<(&'static str, &'static str)> {
    match folder_name {
        "__pycache__" => Some(("Python bytecode cache", "__pycache__/")),
        ".pytest_cache" => Some(("Pytest cache folder", ".pytest_cache/")),
        ".mypy_cache" => Some(("Mypy type-checker cache", ".mypy_cache/")),
        ".ruff_cache" => Some(("Ruff linter cache", ".ruff_cache/")),
        ".ipynb_checkpoints" => Some(("Jupyter notebook checkpoints", ".ipynb_checkpoints/")),
        ".tox" => Some(("Python tox test environments", ".tox/")),
        ".venv" => Some(("Python virtual environment", ".venv/")),
        "venv" => Some(("Python virtual environment", "venv/")),
        "node_modules" => Some(("Node.js package dependencies", "node_modules/")),
        "target" => Some(("Compiled Rust/Maven build output", "target/")),
        "build" => Some(("Compiled build output folder", "build/")),
        "dist" => Some(("Bundled distribution output", "dist/")),
        ".gradle" => Some(("Gradle build cache", ".gradle/")),
        ".next" => Some(("Next.js build cache", ".next/")),
        ".nuxt" => Some(("Nuxt build cache", ".nuxt/")),
        ".cmake" => Some(("CMake build metadata", ".cmake/")),
        "CMakeFiles" => Some(("CMake build metadata", "CMakeFiles/")),
        ".idea" => Some(("JetBrains IDE workspace metadata", ".idea/")),
        ".vscode" => Some(("VS Code workspace metadata", ".vscode/")),
        ".vs" => Some(("Visual Studio workspace cache", ".vs/")),
        ".git" => Some(("Git repository internals", ".git/")),
        "wandb" => Some(("Weights & Biases run logs", "wandb/")),
        "mlruns" => Some(("MLflow experiment tracking runs", "mlruns/")),
        "lightning_logs" => Some(("PyTorch Lightning run logs", "lightning_logs/")),
        "tensorboard_logs" => Some(("TensorBoard event logs", "tensorboard_logs/")),
        "tb_logs" => Some(("TensorBoard event logs", "tb_logs/")),
        "ray_results" => Some(("Ray Tune experiment results", "ray_results/")),
        ".pixi" => Some(("Pixi package environments", ".pixi/")),
        ".renv" => Some(("R renv package cache", ".renv/")),
        _ => None,
    }
}

/// Conservative classifier for user-defined cache or staging scratch folder names (`*_cache`,
/// `*-cache`, `singularity_tmp`, `_to_delete`, `to_delete`, `build_tmp`, `scratch_tmp`,
/// `render_tmp`). Intentionally excludes generic `*_tmp` suffixes (such as `body_tmp` /
/// `ambient_tmp` scientific sensor folders) and is never paired with a global wildcard pattern;
/// callers must only surface these as per-root review suggestions once size/file thresholds are met.
pub fn classify_custom_cache_folder_name(folder_name: &str) -> Option<&'static str> {
    let lower = folder_name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "singularity_tmp"
            | "_to_delete"
            | "to_delete"
            | "build_tmp"
            | "scratch_tmp"
            | "render_tmp"
            | "tmp_cache"
    ) {
        return Some("Temporary or staging scratch folder");
    }
    if (lower.ends_with("_cache") || lower.ends_with("-cache")) && lower.len() > 6 {
        return Some("Custom cache folder");
    }
    None
}

pub fn normalize_rel_path_cow(rel: &str) -> Cow<'_, str> {
    crate::platform::normalize_rel_path_slashes_cow(rel)
}

pub fn normalize_rel_path(rel: &str) -> String {
    crate::platform::normalize_rel_path_slashes(rel)
}

fn rel_basename(norm_rel: &str) -> &str {
    norm_rel.rsplit('/').next().unwrap_or(norm_rel)
}

fn build_literal_sep_glob(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern).literal_separator(true).build()
}

fn parse_boxignore_signatures(prefix: &str, content: &str) -> Vec<CompiledRuleSig> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(sig) = compile_rule_signature(prefix, trimmed) {
            if build_literal_sep_glob(&sig.final_pattern).is_ok() {
                out.push(sig);
            }
        }
    }
    out
}

fn compile_rule_signature(prefix: &str, raw: &str) -> Result<CompiledRuleSig, IgnorePatternError> {
    let mut pat = raw.to_string();
    let negated = if let Some(rest) = pat.strip_prefix('!') {
        pat = rest.to_string();
        true
    } else {
        false
    };
    if let Some(unescaped) = pat.strip_prefix("\\#") {
        pat = format!("#{unescaped}");
    }
    if let Some(unescaped) = pat.strip_prefix("\\!") {
        pat = format!("!{unescaped}");
    }

    let dir_only = pat.ends_with('/');
    if dir_only {
        pat = pat.trim_end_matches('/').to_string();
    }
    let anchored = pat.starts_with('/');
    let clean = pat.trim_start_matches('/').to_string();
    if clean.is_empty() {
        return Err(IgnorePatternError::EmptyOrComment);
    }

    let has_slash = clean.contains('/');
    // A folder name is not a pattern, even if it holds characters such as `[` or `*`.
    let prefix = globset::escape(prefix);
    let (basename_only, final_pattern) = if prefix.is_empty() {
        if anchored || has_slash {
            (false, clean)
        } else {
            (true, clean)
        }
    } else if anchored || has_slash {
        (false, format!("{prefix}/{clean}"))
    } else {
        (false, format!("{prefix}/**/{clean}"))
    };

    Ok(CompiledRuleSig {
        basename_only,
        dir_only,
        negated,
        final_pattern,
    })
}

fn parse_pattern_rule(
    prefix: &str,
    raw: &str,
    layer: IgnoreRuleLayer,
) -> Option<CompiledPatternRule> {
    let sig = compile_rule_signature(prefix, raw).ok()?;
    let glob = build_literal_sep_glob(&sig.final_pattern).ok()?;
    Some(CompiledPatternRule {
        glob,
        basename_only: sig.basename_only,
        dir_only: sig.dir_only,
        negated: sig.negated,
        layer,
        raw_pattern: raw.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builtin_ignores_and_git_preserved() {
        let filter = IgnoreFilter::empty();
        assert!(filter.should_ignore_local("notes.txt.swp", false));
        assert!(filter.should_ignore_local("draft.md~", false));
        assert!(filter.should_ignore_local(".~lock.budget.xlsx#", false));
        assert!(filter.should_ignore_local(".DS_Store", false));
        assert!(filter.should_ignore_local("sub/.DS_Store", false));
        assert!(filter.should_ignore_local(".big.bin.boxpart", false));
        assert!(filter.should_ignore_local(".openboxsync-root", false));
        assert!(filter.should_ignore_local("..openboxsync-root.tmp.123.abcdef", false));
        assert!(filter.should_ignore_local(".boxsync-root", false));
        assert!(filter.should_ignore_local("..boxsync-root.tmp.123.abcdef", false));
        assert!(filter.should_ignore_local(".noindex", false));
        assert!(filter.should_ignore_local(".goutputstream-9XYZ12", false));
        assert!(filter.should_ignore_local("sub/.goutputstream-ABCDEF", false));
        assert!(filter.should_ignore_local(".notes.txt.kate-swp", false));

        // .git must be synced by default
        assert!(!filter.should_ignore_local(".git", true));
        assert!(!filter.should_ignore_local(".git/HEAD", false));

        // Virtual Box items skipped
        assert!(filter.should_ignore_remote("1", "web_link", "Portal", "Portal"));
        assert!(filter.should_ignore_remote("2", "file", "Meeting.boxnote", "Meeting.boxnote"));
        assert!(!filter.should_ignore_remote("3", "file", "README.md", "README.md"));
    }

    #[test]
    fn test_boxignore_negation_dir_only_descendants_and_git_opt_in() {
        let mut filter = IgnoreFilter::empty();
        filter.add_boxignore_file(
            "",
            "
# Ignore build outputs and .git if user explicitly requests it
*.tmp
!keep.tmp
build/
.git/
",
        );

        assert!(filter.should_ignore_local("scratch.tmp", false));
        assert!(!filter.should_ignore_local("keep.tmp", false));
        assert!(filter.should_ignore_local("build", true));
        assert!(!filter.should_ignore_local("build", false));
        // Descendant files under an ignored `dir_only` folder must also evaluate as ignored!
        assert!(filter.should_ignore_local("build/app.bin", false));
        assert!(filter.should_ignore_remote("55", "file", "build/sub/out.o", "out.o"));
        assert!(filter.should_ignore_local(".git", true));
        assert!(filter.should_ignore_local(".git/HEAD", false));
    }

    #[test]
    fn test_logs_and_temp_preset_skips_crash_dumps_but_never_source_files_named_core() {
        let global = GlobalIgnoreConfig {
            enabled_presets: vec![IgnorePresetId::LogsAndTemp],
            custom_rules: Vec::new(),
        };
        let filter = IgnoreFilter::from_global_and_exclusion_rules(&global, &[]);
        let ignored_both_ways = |rel: &str| {
            let name = rel.rsplit('/').next().unwrap();
            let local = filter.should_ignore_local(rel, false);
            assert_eq!(
                local,
                filter.should_ignore_remote("1", "file", rel, name),
                "local and remote decisions differ for {rel}"
            );
            local
        };

        for dump in [
            "core.1234",
            "src/core.12345",
            "core.4194304",
            "lib/systemd/coredump/core.python3.1000.0f3a.1234.1700000000000000.zst",
        ] {
            assert!(ignored_both_ways(dump), "{dump} is a crash dump");
        }
        for kept in [
            "core.py",
            "pkg/core.py",
            "src/core.c",
            "core.h",
            "core.js",
            "core.min.js",
            "core.2.js",
            "core.2024.csv",
            "core.tar.gz",
            "man/man5/core.5",
            "etc/systemd/coredump.conf",
        ] {
            assert!(!ignored_both_ways(kept), "{kept} must be synced");
        }
    }

    #[test]
    fn test_presets_global_rules_per_root_overrides_and_protected_safety() {
        let global = GlobalIgnoreConfig {
            enabled_presets: vec![IgnorePresetId::PythonMlCaches, IgnorePresetId::LogsAndTemp],
            custom_rules: vec![GlobalIgnoreRule {
                id: 1,
                pattern: "*.secret".to_string(),
                enabled: true,
                created_at: String::new(),
            }],
        };
        let root_rules = vec![
            ExclusionRule {
                id: 10,
                sync_root_id: 1,
                rule_type: ExclusionRuleType::Glob,
                pattern: "!important.log".to_string(),
                created_at: String::new(),
            },
            ExclusionRule {
                id: 11,
                sync_root_id: 1,
                rule_type: ExclusionRuleType::Glob,
                pattern: "bin/Release/".to_string(),
                created_at: String::new(),
            },
        ];

        let mut filter = IgnoreFilter::from_global_and_exclusion_rules(&global, &root_rules);
        // Attempt to negate critical safety files in `.boxignore` — must NEVER succeed!
        filter.add_boxignore_file(
            "",
            "
!.openboxsync-root
!*.boxpart
!.noindex
!override.secret
",
        );

        // Critical safety files stay ignored despite `!` in `.boxignore`.
        assert!(filter.should_ignore_local(".openboxsync-root", false));
        assert!(filter.should_ignore_local("chunk.boxpart", false));
        assert!(filter.should_ignore_local(".noindex", false));
        assert!(matches!(
            validate_user_ignore_pattern("!.openboxsync-root"),
            Err(IgnorePatternError::ProtectedBuiltinCannotBeDisabled(_))
        ));
        assert!(matches!(
            validate_user_ignore_pattern("!*.boxpart"),
            Err(IgnorePatternError::ProtectedBuiltinCannotBeDisabled(_))
        ));

        // Preset + global rules + per-root `!important.log` + `.boxignore` `!override.secret`.
        assert!(filter.should_ignore_local("src/__pycache__/mod.cpython-312.pyc", false));
        assert!(filter.should_ignore_local("debug.log", false));
        assert!(!filter.should_ignore_local("important.log", false));
        assert!(filter.should_ignore_local("api.secret", false));
        assert!(!filter.should_ignore_local("override.secret", false));
        assert!(filter.should_ignore_local("bin/Release", true));
        assert!(filter.should_ignore_local("bin/Release/tool.exe", false));

        // Detailed provenance check for Live Pattern Tester.
        let eval_kept = filter.evaluate_local_detailed("important.log", false);
        assert!(!eval_kept.ignored);
        assert!(eval_kept.kept_by_negation);
        assert_eq!(eval_kept.matched_layer, Some(IgnoreRuleLayer::RootGlobRule));

        let eval_anc = filter.evaluate_local_detailed("src/__pycache__/util.py", false);
        assert!(eval_anc.ignored);
        assert_eq!(
            eval_anc.matched_layer,
            Some(IgnoreRuleLayer::Preset(IgnorePresetId::PythonMlCaches))
        );
        assert_eq!(
            eval_anc.matched_ancestor_dir.as_deref(),
            Some("src/__pycache__")
        );
    }

    #[test]
    fn test_boxignore_diff_classification() {
        assert_eq!(
            classify_boxignore_diff("", Some("*.tmp\n"), Some("# comment\n*.tmp\n\n")),
            BoxignoreDiffKind::Unchanged
        );
        assert_eq!(
            classify_boxignore_diff("", Some("*.tmp\n"), Some("*.tmp\n*.pyc\nbuild/\n")),
            BoxignoreDiffKind::StrictlyTightened
        );
        assert_eq!(
            classify_boxignore_diff("", None, Some("*.pyc\nnode_modules/\n")),
            BoxignoreDiffKind::StrictlyTightened
        );
        assert_eq!(
            classify_boxignore_diff("", Some("*.tmp\n*.pyc\n"), Some("*.tmp\n")),
            BoxignoreDiffKind::RelaxedOrReordered
        );
        assert_eq!(
            classify_boxignore_diff("", Some("*.tmp\n"), Some("*.tmp\n!keep.tmp\n")),
            BoxignoreDiffKind::RelaxedOrReordered
        );
    }

    #[test]
    fn test_sqlite_exclusion_rules_deselect_subtree() {
        let rules = vec![
            ExclusionRule {
                id: 1,
                sync_root_id: 1,
                rule_type: ExclusionRuleType::RelPath,
                pattern: "Datasets/Archive".to_string(),
                created_at: String::new(),
            },
            ExclusionRule {
                id: 2,
                sync_root_id: 1,
                rule_type: ExclusionRuleType::BoxItemId,
                pattern: "9999".to_string(),
                created_at: String::new(),
            },
        ];
        let filter = IgnoreFilter::from_exclusion_rules(&rules);
        assert!(filter.should_ignore_remote("10", "folder", "Datasets/Archive", "Archive"));
        assert!(filter.should_ignore_remote("11", "file", "Datasets/Archive/a.bin", "a.bin"));
        assert!(!filter.should_ignore_remote("12", "file", "Datasets/Active/a.bin", "a.bin"));
        assert!(filter.should_ignore_remote("9999", "file", "Secret.pdf", "Secret.pdf"));
    }

    #[test]
    fn test_windows_os_artifacts_and_msoffice_owner_locks_ignored_case_insensitively() {
        let filter = IgnoreFilter::empty();

        for path in [
            "desktop.ini",
            "Desktop.ini",
            "Sub/DESKTOP.INI",
            "thumbs.db",
            "Photos/Thumbs.db",
            "Photos/THUMBS.DB",
            "ehthumbs.db",
            "Media/EhThumbs.db",
            "Media/EHTHUMBS.DB",
            "$recycle.bin",
            "$RECYCLE.BIN",
            "$Recycle.Bin/S-1-5-21/deleted.docx",
            "system volume information",
            "System Volume Information",
            "SYSTEM VOLUME INFORMATION/WPSettings.dat",
        ] {
            assert!(
                filter.should_ignore_local(path, false),
                "expected `{path}` to be ignored locally"
            );
        }

        for lock_path in [
            "~$Report.doc",
            "~$Report.docx",
            "~$Report.DOCM",
            "Docs/~$Q4.2026.Proposal.Docx",
            "~$.docx",
            "~$Budget.xls",
            "~$Budget.xlsx",
            "Finance/~$Model.XLSB",
            "Finance/~$Macro.xlsm",
            "~$Slides.ppt",
            "~$Slides.pptx",
            "Deck/~$Keynote.PPTM",
            "~$Architecture.vsd",
            "~$Architecture.vsdx",
            "Diagrams/~$Network.VSDM",
        ] {
            assert!(
                filter.should_ignore_local(lock_path, false),
                "expected MS Office lock `{lock_path}` to be ignored"
            );
        }

        assert!(filter.should_ignore_local("Docs/.obs-case-tmp-1234", false));
        assert!(filter.should_ignore_local("Docs/.obs-adopt-dl-1234", false));

        for kept_path in [
            "Report.doc",
            "Report.docx",
            "$Budget.xlsx",
            "~Report.docx",
            "Budget.xlsx",
            "Slides.pptx",
            "Architecture.vsdx",
            "~$notes.txt",
            "~$data.csv",
        ] {
            assert!(
                !filter.should_ignore_local(kept_path, false),
                "expected `{kept_path}` NOT to be ignored"
            );
        }
    }

    #[test]
    fn test_literal_separator_single_star_boxnote_protection_and_cmake_suggestion() {
        let mut filter = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: Vec::new(),
                custom_rules: vec![GlobalIgnoreRule {
                    id: 1,
                    pattern: "docs/*/secret.txt".to_string(),
                    enabled: true,
                    created_at: String::new(),
                }],
            },
            &[ExclusionRule {
                id: 10,
                sync_root_id: 1,
                rule_type: ExclusionRuleType::BoxItemId,
                pattern: "box-excl-99".to_string(),
                created_at: String::new(),
            }],
        );
        filter.add_boxignore_file("", "sub/*.log\n");

        // Single `*` matches within one path segment, never across `/`.
        assert!(filter.should_ignore_local("docs/q1/secret.txt", false));
        assert!(!filter.should_ignore_local("docs/q1/q2/secret.txt", false));
        assert!(filter.should_ignore_local("sub/app.log", false));
        assert!(!filter.should_ignore_local("sub/deep/app.log", false));

        // `BoxItemId` exclusion lookup and `*.boxnote` virtual file protection.
        assert!(filter.is_box_id_excluded("box-excl-99"));
        assert!(!filter.is_box_id_excluded("box-other"));
        assert!(filter.matches_builtin_or_db_exclusion_local("Notes/Meeting.boxnote"));
        assert!(validate_user_ignore_pattern("!*.boxnote").is_err());
        assert!(validate_user_ignore_pattern("!Meeting.boxnote").is_err());

        // Distinct noisy folder suggestions for `.cmake` vs `CMakeFiles`.
        let (_, sug_dot_cmake) = classify_known_noisy_folder_name(".cmake").unwrap();
        let (_, sug_cmake_files) = classify_known_noisy_folder_name("CMakeFiles").unwrap();
        assert_eq!(sug_dot_cmake, ".cmake/");
        assert_eq!(sug_cmake_files, "CMakeFiles/");
    }

    #[test]
    fn test_env_and_system_caches_preset_matches_server_caches_without_blocking_user_work() {
        assert_eq!(
            IgnorePresetId::parse("server"),
            Some(IgnorePresetId::EnvAndSystemCaches)
        );
        assert_eq!(
            IgnorePresetId::parse("conda"),
            Some(IgnorePresetId::EnvAndSystemCaches)
        );
        let filter = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: vec![IgnorePresetId::EnvAndSystemCaches],
                custom_rules: Vec::new(),
            },
            &[],
        );
        for (path, is_dir) in [
            ("alice/miniconda3", true),
            ("alice/miniconda3/lib/python3.11/os.py", false),
            ("bob/.vscode-server/bin/abc/node", false),
            ("bob/.antigravity-server/bin/server", false),
            ("bob/.cache/pip/wheel.whl", false),
            (".pnpm-store/v3/files/00/abc", false),
            (".Trash-1001/deleted.dat", false),
            ("lost+found", true),
            ("aquota.user", false),
            ("aquota.group", false),
            ("alice/snap/firefox/common/cache", false),
            (".claude/file-history/root_snap@v1", false),
            ("alice/.claude/file-history/abc/snap@v2", false),
            ("alice/.claude/cache/model-catalog/item.json", false),
            ("alice/.claude/backups/.claude.json.backup.123", false),
            ("alice/.claude/shell-snapshots/snap.sh", false),
            ("alice/.claude/sessions/123.json", false),
            ("alice/.codex/sessions/run.jsonl", false),
            (".local/share/Trash/files/old.bin", false),
            ("alice/.local/share/Trash/files/old.bin", false),
            ("alice/.nv/ComputeCache/0/shader.bin", false),
            ("alice/.triton/cache/abc123/kernel.cubin", false),
            ("alice/.nimby/pkgs/foo", false),
            ("alice/.cellpose/models/cyto3", false),
            ("alice/.local/share/docker/overlay2/layer", false),
            ("alice/.local/share/containers/storage/blob", false),
            ("alice/.apptainer/cache/oci-tmp/blob", false),
            ("alice/.singularity/cache/library/sha256", false),
            ("alice/.choosenim/toolchains/nim-2.2.4/bin/nim", false),
            ("alice/.rustup/toolchains/stable/bin/rustc", false),
            (
                "alice/.cargo/registry/cache/index.crates.io/foo.crate",
                false,
            ),
            (
                "alice/.cargo/registry/src/index.crates.io/foo/lib.rs",
                false,
            ),
            ("alice/.gradle/caches/modules-2/a.jar", false),
            ("alice/.m2/repository/org/example/a.jar", false),
            ("alice/.var/app/org.mozilla.firefox/cache/tmp.dat", false),
            (
                "alice/.mozilla/firefox/abcd.default/cache2/entries/01",
                false,
            ),
            (".vscode/extensions/ms-python.python/dist/ext.js", false),
            (
                "alice/.vscode/extensions/ms-python.python/dist/ext.js",
                false,
            ),
            ("alice/.cursor/extensions/anysphere.pyright/ext.js", false),
            ("alice/.antigravity/extensions/lang/server.js", false),
            (".config/Code/Cache/Cache_Data/data_0", false),
            ("alice/.config/Code/Cache/Cache_Data/data_0", false),
            (
                "alice/.config/Code/CachedExtensionVSIXs/pylance.vsix",
                false,
            ),
            ("alice/.config/Code/Code Cache/js/index", false),
            (
                "alice/.config/Code/logs/20261213/window1/exthost.log",
                false,
            ),
            ("alice/.config/Cursor/CachedData/abc/bundle.js", false),
            ("alice/.config/cef_user_data/GPUCache/data_1", false),
            ("alice/.config/chromium/Default/Cache/f_0001", false),
            (
                "alice/.config/chromium/Safe Browsing/UrlSoceng.store",
                false,
            ),
            ("alice/.config/chromium/component_crx_cache/item.crx", false),
            (
                "alice/.config/google-chrome/Profile 1/Code Cache/js/0",
                false,
            ),
            ("alice/.config/google-chrome/ShaderCache/data_0", false),
            (
                "alice/.config/google-chrome/Default/Service Worker/CacheStorage/ab/index",
                false,
            ),
            ("Dropbox/.dropbox.cache/old_files/blob", false),
            ("alice/Dropbox/.dropbox.cache/old_files/blob", false),
            (".dropbox-dist/dropbox-lnx.x86_64/dropbox", false),
            (".antigravity-hub-server/bin/server", false),
            ("go/pkg/mod/github.com/example/pkg@v1.0.0/file.go", false),
            ("alice/go/pkg/mod/cache/download/mod.zip", false),
            (".local/share/uv/python/cpython-3.11.14/lib/tk.tcl", false),
            ("alice/.local/share/uv/cache/wheels-v1/pkg.whl", false),
            (
                "alice/.local/lib/python3.10/site-packages/numpy/core.so",
                false,
            ),
            ("alice/.yarn/cache/pkg.zip", false),
            ("alice/.bun/install/cache/pkg.tgz", false),
            ("alice/.nuget/packages/pkg/1.0/lib.dll", false),
            ("alice/.pyenv/versions/3.12.0/bin/python", false),
            ("alice/.nvm/versions/node/v22.0.0/bin/node", false),
            ("alice/.sdkman/candidates/java/21/bin/java", false),
            (
                "alice/.claude/projects/-home-alice-repo/session-1.jsonl",
                false,
            ),
            ("alice/.claude/paste-cache/clip-01.txt", false),
            ("alice/.claude/telemetry/events.json", false),
            ("alice/.claude/ide/9999.lock", false),
            ("alice/.claude/tasks/task-1.json", false),
            ("alice/.claude/plugins/cache/official/foo/index.js", false),
            (
                "alice/.claude/plugins/marketplaces/official/README.md",
                false,
            ),
            ("alice/.codex/tmp/scratch.txt", false),
            ("alice/.codex/shell_snapshots/snap1.sh", false),
            ("alice/.config/Code/DawnCache/index", false),
            ("alice/.config/rstudio/Cache/entry_1", false),
            ("alice/.config/rstudio/DawnCache/entry_2", false),
            ("alice/.config/rstudio/GPUCache/index", false),
            ("alice/.gemini/tmp/run.log", false),
            ("alice/.gemini/bin/agy", false),
            (
                "alice/.gemini/antigravity/scratch/teamwork/run1/tmp/out.txt",
                false,
            ),
            (
                "alice/.gemini/antigravity/brain/conv-1/.system_generated/logs/transcript.jsonl",
                false,
            ),
        ] {
            assert!(
                filter.should_ignore_local(path, is_dir),
                "expected `{path}` to be ignored by EnvAndSystemCaches preset"
            );
        }
        for (path, is_dir) in [
            ("alice/Documents/paper.pdf", false),
            ("bob/project/train.py", false),
            ("bob/environment.yml", false),
            ("data/experiment_01/results.csv", false),
            ("alice/my_project/.vscode/settings.json", false),
            ("alice/my_project/.vscode/launch.json", false),
            (".vscode/tasks.json", false),
            ("alice/.config/Code/User/settings.json", false),
            ("alice/.config/Code/User/keybindings.json", false),
            ("alice/.config/Cursor/User/settings.json", false),
            ("alice/.config/rstudio/rstudio-prefs.json", false),
            ("alice/.config/chromium/Default/Bookmarks", false),
            ("alice/.config/google-chrome/Default/Preferences", false),
            ("alice/.claude/CLAUDE.md", false),
            ("alice/.claude/settings.json", false),
            ("alice/.claude/skills/custom/SKILL.md", false),
            ("alice/.claude/agents/reviewer.md", false),
            ("alice/.claude/plans/architecture.md", false),
            ("alice/.claude/plugins/installed_plugins.json", false),
            ("alice/.codex/config.toml", false),
            ("alice/.gemini/GEMINI.md", false),
            ("alice/.gemini/antigravity/brain/conv-1/plan.md", false),
            ("alice/.gemini/antigravity/conversations/abc.db", false),
            ("alice/.local/share/notes/journal.sqlite", false),
            ("alice/.cargo/config.toml", false),
            ("alice/.mozilla/firefox/abcd.default/places.sqlite", false),
            ("alice/.var/app/org.mozilla.firefox/config/prefs.ini", false),
            ("Dropbox/Notes/paper.md", false),
            ("go/src/mytool/main.go", false),
            ("alice/go/src/mytool/main.go", false),
            ("alice/.local/bin/my-script", false),
        ] {
            assert!(
                !filter.should_ignore_local(path, is_dir),
                "expected `{path}` NOT to be ignored by EnvAndSystemCaches preset"
            );
        }
    }

    #[test]
    fn test_detected_custom_python_and_conda_envs_skip_envs_keep_code_and_honor_negation() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();

        // 1. Custom-named Python venv (`project_alpha/venv0241/pyvenv.cfg`) alongside real code.
        let proj = root.join("project_alpha");
        let py_env = proj.join("venv0241");
        fs::create_dir_all(py_env.join("lib/python3.12/site-packages")).unwrap();
        fs::write(py_env.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        fs::write(proj.join("train.py"), "print('ok')\n").unwrap();

        // 2. Custom-named Conda env (`dhh_e7_env/env/conda-meta/history`) alongside spec file.
        let conda_proj = root.join("dhh_e7_env");
        let conda_env = conda_proj.join("env");
        fs::create_dir_all(conda_env.join("conda-meta")).unwrap();
        fs::create_dir_all(conda_env.join("lib")).unwrap();
        fs::write(conda_env.join("conda-meta/history"), "==> 2026-12-01 <==\n").unwrap();
        fs::write(conda_proj.join("environment.yml"), "name: dhh\n").unwrap();

        // 3. Regular user folder that happens to contain an unrelated empty `conda-meta` subdir
        //    without Conda layout markers (`history`/`lib`/`bin`/`Library`/`Scripts`) -> NOT skipped.
        let benign = root.join("notes_dir");
        fs::create_dir_all(benign.join("conda-meta")).unwrap();

        assert!(FolderMarkers::of(&py_env).is_python_or_conda_env());
        assert!(FolderMarkers::of(&conda_env).is_python_or_conda_env());
        assert!(!FolderMarkers::of(&proj).is_python_or_conda_env());
        assert!(!FolderMarkers::of(&benign).is_python_or_conda_env());

        // Disabled by default when `EnvAndSystemCaches` is off.
        let default_filter = IgnoreFilter::empty();
        assert!(!default_filter.should_ignore_local_dir_on_disk("project_alpha/venv0241", &py_env));
        assert!(!default_filter.should_ignore_local_dir_on_disk("dhh_e7_env/env", &conda_env));

        // Active when `EnvAndSystemCaches` is enabled: skips custom venv & Conda env, keeps sibling project dirs/files.
        let mut server_filter = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: vec![IgnorePresetId::EnvAndSystemCaches],
                custom_rules: Vec::new(),
            },
            &[],
        );
        assert!(server_filter.should_ignore_local_dir_on_disk("project_alpha/venv0241", &py_env));
        assert!(server_filter.should_ignore_local_with_disk_root(
            root,
            "project_alpha/venv0241/lib/python3.12/site-packages",
            true,
        ));
        assert!(server_filter.should_ignore_local_with_disk_root(
            root,
            "project_alpha/venv0241/pyvenv.cfg",
            false,
        ));
        assert!(!server_filter.should_ignore_local_dir_on_disk("project_alpha", &proj));
        assert!(!server_filter.should_ignore_local_with_disk_root(
            root,
            "project_alpha/train.py",
            false,
        ));
        assert!(server_filter.should_ignore_local_dir_on_disk("dhh_e7_env/env", &conda_env));
        assert!(!server_filter.should_ignore_local_dir_on_disk("notes_dir", &benign));

        // Explicit `!negation` in `.boxignore` overrides marker-based skipping.
        server_filter.add_boxignore_file("project_alpha", "!venv0241/\n");
        assert!(!server_filter.should_ignore_local_dir_on_disk("project_alpha/venv0241", &py_env));

        // 4. Relocated rootless Docker data-root (`docker/alice/{engine-id,buildkit,containerd,containers,image}`)
        //    and rootful Docker data-root (`var_docker/{overlay2,image,containers}`) are auto-detected,
        //    while benign folders with only `engine-id` or `image/` stay synced.
        let rootless_docker = root.join("docker/alice");
        fs::create_dir_all(rootless_docker.join("buildkit")).unwrap();
        fs::create_dir_all(rootless_docker.join("containerd")).unwrap();
        fs::create_dir_all(rootless_docker.join("containers")).unwrap();
        fs::create_dir_all(rootless_docker.join("image")).unwrap();
        fs::write(rootless_docker.join("engine-id"), "abcdef123456\n").unwrap();

        let rootful_docker = root.join("var_docker");
        fs::create_dir_all(rootful_docker.join("overlay2")).unwrap();
        fs::create_dir_all(rootful_docker.join("image")).unwrap();
        fs::create_dir_all(rootful_docker.join("containers")).unwrap();

        let benign_img = root.join("microscopy_project");
        fs::create_dir_all(benign_img.join("image")).unwrap();
        fs::write(benign_img.join("engine-id"), "notes\n").unwrap();

        assert!(FolderMarkers::of(&rootless_docker).is_docker_data_root());
        assert!(FolderMarkers::of(&rootful_docker).is_docker_data_root());
        assert!(!FolderMarkers::of(&benign_img).is_docker_data_root());
        assert!(!default_filter.should_ignore_local_dir_on_disk("docker/alice", &rootless_docker));
        assert!(server_filter.should_ignore_local_dir_on_disk("docker/alice", &rootless_docker));
        assert!(server_filter.should_ignore_local_with_disk_root(
            root,
            "docker/alice/buildkit/cache.db",
            false,
        ));
        assert!(server_filter.should_ignore_local_dir_on_disk("var_docker", &rootful_docker));
        assert!(!server_filter.should_ignore_local_dir_on_disk("microscopy_project", &benign_img));
        server_filter.add_boxignore_file("docker", "!alice/\n");
        assert!(!server_filter.should_ignore_local_dir_on_disk("docker/alice", &rootless_docker));

        // 5. Ephemeral Ubuntu/snapd systemd mount units (containing `\x2d` backslashes that Box
        //    always rejects) are ignored by `EnvAndSystemCaches`, while normal systemd services
        //    and user-authored `.mount` units remain backed up.
        assert!(server_filter.should_ignore_local(
            "systemd/system/snap-canonical\\x2dlivepatch-425.mount",
            false,
        ));
        assert!(server_filter.should_ignore_local(
            "etc/systemd/system/snap-gnome\\x2d42\\x2d2204-247.mount",
            false,
        ));
        assert!(server_filter.should_ignore_local(
            "systemd/system/multi-user.target.wants/snap-core24-2307.mount",
            false,
        ));
        assert!(
            !server_filter.should_ignore_local("systemd/system/openboxsync-system.service", false,)
        );
        assert!(!server_filter.should_ignore_local("systemd/system/mnt-data.mount", false));
        assert!(!default_filter.should_ignore_local(
            "systemd/system/snap-canonical\\x2dlivepatch-425.mount",
            false,
        ));

        // 6. Standard `CACHEDIR.TAG` marker (Bryan Ford spec), relocated Singularity/Apptainer
        //    caches, and standalone `pip --target` package directories are auto-detected under
        //    `EnvAndSystemCaches` with zero false positives on source repos or non-standard tags.
        let cachedir = root.join("font_cache");
        fs::create_dir_all(&cachedir).unwrap();
        fs::write(
            cachedir.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n# Created by fontconfig\n",
        )
        .unwrap();
        let fake_cachedir = root.join("fake_cache");
        fs::create_dir_all(&fake_cachedir).unwrap();
        fs::write(
            fake_cachedir.join("CACHEDIR.TAG"),
            "not a valid signature\n",
        )
        .unwrap();

        assert!(FolderMarkers::of(&cachedir).is_tagged_cache());
        assert!(!FolderMarkers::of(&fake_cachedir).is_tagged_cache());
        assert!(!default_filter.should_ignore_local_dir_on_disk("font_cache", &cachedir));
        assert!(server_filter.should_ignore_local_dir_on_disk("font_cache", &cachedir));
        assert!(!server_filter.should_ignore_local_dir_on_disk("fake_cache", &fake_cachedir));

        let sing_cache = root.join("singularity_cache");
        fs::create_dir_all(sing_cache.join("cache/oci-tmp")).unwrap();
        fs::create_dir_all(sing_cache.join("cache/library")).unwrap();
        let sing_defs = root.join("singularity");
        fs::create_dir_all(&sing_defs).unwrap();
        fs::write(sing_defs.join("container.def"), "Bootstrap: docker\n").unwrap();
        assert!(FolderMarkers::of(&sing_cache).is_singularity_cache());
        assert!(!FolderMarkers::of(&sing_defs).is_singularity_cache());
        assert!(server_filter.should_ignore_local_dir_on_disk("singularity_cache", &sing_cache));
        assert!(!server_filter.should_ignore_local_dir_on_disk("singularity", &sing_defs));

        let pylibs = root.join("proj/.cluster_pylibs");
        fs::create_dir_all(pylibs.join("pyarrow-24.0.0.dist-info")).unwrap();
        fs::write(
            pylibs.join("pyarrow-24.0.0.dist-info/METADATA"),
            "Name: pyarrow\n",
        )
        .unwrap();
        fs::create_dir_all(pylibs.join("numpy-2.0.0.dist-info")).unwrap();
        fs::write(
            pylibs.join("numpy-2.0.0.dist-info/METADATA"),
            "Name: numpy\n",
        )
        .unwrap();
        let real_py_repo = root.join("my_py_repo");
        fs::create_dir_all(real_py_repo.join("a-1.0.dist-info")).unwrap();
        fs::write(real_py_repo.join("a-1.0.dist-info/METADATA"), "Name: a\n").unwrap();
        fs::create_dir_all(real_py_repo.join("b-1.0.dist-info")).unwrap();
        fs::write(real_py_repo.join("b-1.0.dist-info/METADATA"), "Name: b\n").unwrap();
        fs::write(real_py_repo.join("pyproject.toml"), "[project]\nname='x'\n").unwrap();

        assert!(FolderMarkers::of(&pylibs).is_pip_target());
        assert!(!FolderMarkers::of(&real_py_repo).is_pip_target());
        assert!(server_filter.should_ignore_local_dir_on_disk("proj/.cluster_pylibs", &pylibs));
        assert!(!server_filter.should_ignore_local_dir_on_disk("my_py_repo", &real_py_repo));

        // Explicit `!negation` overrides marker-based skipping for `CACHEDIR.TAG` too.
        server_filter.add_boxignore_file("", "!font_cache/\n");
        assert!(!server_filter.should_ignore_local_dir_on_disk("font_cache", &cachedir));
    }

    #[test]
    fn test_modular_keep_config_profiles_preserve_claude_memory_and_recipes() {
        // 1. Claude project memory (`projects/*/memory/` and `MEMORY.md`) MUST stay backed up
        //    even while giant session `.jsonl` transcripts and `<uuid>/` subagent dirs are skipped,
        //    under `EnvAndSystemCaches`, `AiCodingAgents`, or both combined.
        for presets in [
            vec![IgnorePresetId::EnvAndSystemCaches],
            vec![IgnorePresetId::AiCodingAgents],
            vec![
                IgnorePresetId::EnvAndSystemCaches,
                IgnorePresetId::AiCodingAgents,
            ],
        ] {
            let filter = IgnoreFilter::from_global_and_exclusion_rules(
                &GlobalIgnoreConfig {
                    enabled_presets: presets,
                    custom_rules: Vec::new(),
                },
                &[],
            );
            // Skipped ephemeral transcripts, session subdirs, and caches:
            for (path, is_dir) in [
                (".claude/projects/-home-alice-repo/abc123.jsonl", false),
                (
                    "alice/.claude/projects/-home-alice-repo/abc123/tool-results/out.txt",
                    false,
                ),
                (
                    "alice/.claude/projects/-home-alice-repo/abc123/subagents/run.jsonl",
                    false,
                ),
                ("alice/.claude/state/session.db", false),
                ("alice/.claude/downloads/plugin-archive.tgz", false),
                ("alice/.claude/mcp-needs-auth-cache.json", false),
                ("alice/.claude/stats-cache.json", false),
                ("alice/.claude/scheduled_tasks.lock", false),
                ("alice/.claude/.last-cleanup", false),
                ("alice/.claude/.last-update-result.json", false),
                ("alice/.claude/.credentials.json.tmp.1234", false),
                ("alice/.claude/plugins/.trash", true),
                (".claude/plugins/.trash/run-1/plugin.json", false),
                (
                    "alice/.claude/plugins/.trash/1796929908642-abc/833bb33c/.claude/skills/audit/SKILL.md",
                    false,
                ),
                ("alice/.gemini/cache/tokens.bin", false),
                ("alice/.gemini/logs/cli.log", false),
                ("alice/.gemini/antigravity/crashes/dump.dmp", false),
                ("alice/.gemini/antigravity/log/daemon.log", false),
                ("alice/.gemini/antigravity/daemon/state.sock", false),
            ] {
                assert!(
                    filter.should_ignore_local(path, is_dir),
                    "expected `{path}` to be ignored"
                );
            }
            // Preserved configs, skills, and persistent project memory:
            for (path, is_dir) in [
                ("alice/.claude/projects", true),
                ("alice/.claude/projects/-home-alice-repo", true),
                ("alice/.claude/projects/-home-alice-repo/memory", true),
                (
                    "alice/.claude/projects/-home-alice-repo/memory/MEMORY.md",
                    false,
                ),
                (
                    "alice/.claude/projects/-home-alice-repo/memory/architecture.md",
                    false,
                ),
                ("alice/.claude/projects/-home-alice-repo/MEMORY.md", false),
                (".claude/projects/-repo/memory/notes.md", false),
                ("alice/.claude/CLAUDE.md", false),
                ("alice/.claude/settings.json", false),
                ("alice/.claude/skills/custom/SKILL.md", false),
                ("alice/.claude/plugins/installed_plugins.json", false),
                ("alice/.claude/plugins/known_marketplaces.json", false),
                ("alice/.codex/config.toml", false),
                ("alice/.gemini/GEMINI.md", false),
                ("alice/.gemini/config/rules/global.md", false),
                ("alice/.gemini/antigravity/brain/conv-1/plan.md", false),
            ] {
                assert!(
                    !filter.should_ignore_local(path, is_dir),
                    "expected `{path}` to be PRESERVED (not ignored)"
                );
            }
        }

        // 2. `ScientificAndDataTools`: skips R/Julia/Pixi/Conda/LaTeX temps, keeps lockfiles,
        //    recipes, manuscripts, and enables marker-based env/CACHEDIR.TAG detection.
        let sci = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: vec![IgnorePresetId::ScientificAndDataTools],
                custom_rules: Vec::new(),
            },
            &[],
        );
        assert!(sci.skips_detected_python_conda_envs());
        for (path, is_dir) in [
            ("proj/.pixi/envs/default/bin/python", false),
            ("proj/renv/library/R-4.4/dplyr/DESCRIPTION", false),
            ("alice/.julia/compiled/v1.11/Pkg/a.ji", false),
            ("alice/.julia/artifacts/abc123/lib.so", false),
            ("paper/main.aux", false),
            ("paper/main.fdb_latexmk", false),
            ("paper/main.synctex.gz", false),
            ("singularity_tmp/build-123/img", false),
        ] {
            assert!(
                sci.should_ignore_local(path, is_dir),
                "expected sci skip `{path}`"
            );
        }
        for (path, is_dir) in [
            ("proj/pixi.toml", false),
            ("proj/pixi.lock", false),
            ("proj/renv.lock", false),
            ("proj/environment.yml", false),
            ("alice/.julia/environments/v1.11/Project.toml", false),
            ("alice/.julia/environments/v1.11/Manifest.toml", false),
            ("paper/main.tex", false),
            ("paper/refs.bib", false),
            ("paper/main.pdf", false),
        ] {
            assert!(
                !sci.should_ignore_local(path, is_dir),
                "expected sci keep `{path}`"
            );
        }

        // 3. `LocalLlmModelCaches`: skips official hub caches, NEVER skips project-local weights.
        let llm = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: vec![IgnorePresetId::LocalLlmModelCaches],
                custom_rules: Vec::new(),
            },
            &[],
        );
        assert!(llm.should_ignore_local("alice/.ollama/models/blobs/sha256-abc", false));
        assert!(llm.should_ignore_local("alice/.cache/huggingface/hub/model.safetensors", false));
        assert!(llm.should_ignore_local("alice/.cache/torch/hub/checkpoints/resnet.pth", false));
        assert!(!llm.should_ignore_local("NetworkWeights/my_model_epoch10.pt", false));
        assert!(!llm.should_ignore_local("project/models/custom_finetune.safetensors", false));

        // 4. `MlExperimentLogs`: opt-in tracker logs only.
        let ml_logs = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: vec![IgnorePresetId::MlExperimentLogs],
                custom_rules: Vec::new(),
            },
            &[],
        );
        assert!(ml_logs.should_ignore_local("exp/wandb/run-123/files/output.log", false));
        assert!(ml_logs.should_ignore_local("exp/mlruns/0/abc/metrics/loss", false));
        assert!(ml_logs
            .should_ignore_local("exp/lightning_logs/version_0/events.out.tfevents.1", false));
        assert!(!ml_logs.should_ignore_local("exp/results/final_metrics.csv", false));

        // 5. All `IgnoreProfileBundle` bundles parse cleanly and NEVER silently skip `.git/` or `.env`.
        for &bundle in IgnoreProfileBundle::ALL {
            assert_eq!(IgnoreProfileBundle::parse(bundle.as_str()), Some(bundle));
            assert!(!bundle.presets().contains(&IgnorePresetId::GitRepositories));
            let bf = IgnoreFilter::from_global_and_exclusion_rules(
                &GlobalIgnoreConfig {
                    enabled_presets: bundle.presets().to_vec(),
                    custom_rules: Vec::new(),
                },
                &[],
            );
            assert!(!bf.should_ignore_local("repo/.git/HEAD", false));
            assert!(!bf.should_ignore_local("repo/.env", false));
            assert!(!bf.should_ignore_local("alice/.claude/projects/-repo/memory/MEMORY.md", false));
        }
    }

    #[test]
    fn test_linux_etc_secret_guard_excludes_secrets_preserves_configs_and_allows_negation() {
        assert_eq!(CURRENT_IGNORE_PRESET_GENERATION, "v14");

        let etc_filter = IgnoreFilter::from_global_and_exclusion_rules_with_etc_secret_guard(
            &GlobalIgnoreConfig::default(),
            &[],
        );

        // Secret files and private key directories in `/etc` are excluded automatically even with
        // zero enabled presets.
        for secret_file in [
            "shadow",
            "shadow-",
            "gshadow",
            "gshadow-",
            "ssh/ssh_host_ed25519_key",
            "ssh/ssh_host_rsa_key",
            "ssh/ssh_host_ecdsa_key",
            "ssl/private/ssl-cert-snakeoil.key",
            "security/opasswd",
            "security/opasswd.old",
        ] {
            assert!(
                etc_filter.should_ignore_local(secret_file, false),
                "expected built-in /etc secret guard to exclude '{secret_file}'"
            );
            let eval = etc_filter.evaluate_local_detailed(secret_file, false);
            assert!(eval.ignored);
            assert_eq!(
                eval.matched_layer,
                Some(IgnoreRuleLayer::BuiltinSystemSecret)
            );
        }
        assert!(etc_filter.should_ignore_local("ssl/private", true));

        // Normal `/etc` config files, public SSH keys, public certs, and nested non-root `shadow`
        // files must remain synced.
        for safe_file in [
            "passwd",
            "group",
            "fstab",
            "hosts",
            "ssh/sshd_config",
            "ssh/ssh_host_ed25519_key.pub",
            "ssl/certs/ca-certificates.crt",
            "security/limits.conf",
            "subdir/shadow",
        ] {
            assert!(
                !etc_filter.should_ignore_local(safe_file, false),
                "expected built-in /etc secret guard to keep '{safe_file}'"
            );
        }

        // Explicit `!negation` overrides the built-in `/etc` secret guard and is permitted by
        // `validate_user_ignore_pattern`.
        assert!(validate_user_ignore_pattern("!/ssh/ssh_host_ed25519_key").is_ok());
        let override_rules = vec![ExclusionRule {
            id: 1,
            sync_root_id: 1,
            rule_type: ExclusionRuleType::Glob,
            pattern: "!/ssh/ssh_host_ed25519_key".to_string(),
            created_at: String::new(),
        }];
        let overridden = IgnoreFilter::from_global_and_exclusion_rules_with_etc_secret_guard(
            &GlobalIgnoreConfig::default(),
            &override_rules,
        );
        assert!(!overridden.should_ignore_local("ssh/ssh_host_ed25519_key", false));
        let eval_kept = overridden.evaluate_local_detailed("ssh/ssh_host_ed25519_key", false);
        assert!(!eval_kept.ignored);
        assert!(eval_kept.kept_by_negation);
        assert!(overridden.should_ignore_local("shadow", false));

        #[cfg(unix)]
        {
            assert!(is_linux_system_etc_root(Path::new("/etc")));
            assert!(is_linux_system_etc_root(Path::new("/etc/")));
            assert!(!is_linux_system_etc_root(Path::new("/home/etc")));
            let auto_etc = IgnoreFilter::from_global_and_exclusion_rules_for_root(
                Some(Path::new("/etc")),
                &GlobalIgnoreConfig::default(),
                &[],
            );
            assert!(auto_etc.should_ignore_local("shadow", false));
        }
        #[cfg(not(unix))]
        {
            assert!(!is_linux_system_etc_root(Path::new("C:\\etc")));
        }
    }

    #[test]
    fn test_claude_remote_run_ignored_while_claude_config_and_memory_preserved() {
        assert_eq!(CURRENT_IGNORE_PRESET_GENERATION, "v14");
        for preset in [
            IgnorePresetId::EnvAndSystemCaches,
            IgnorePresetId::AiCodingAgents,
        ] {
            let filter = IgnoreFilter::from_global_and_exclusion_rules(
                &GlobalIgnoreConfig {
                    enabled_presets: vec![preset],
                    custom_rules: Vec::new(),
                },
                &[],
            );
            for (path, is_dir) in [
                (".claude/remote/run", true),
                (".claude/remote/run/session.sock", false),
                ("alice/.claude/remote/run", true),
                ("alice/.claude/remote/run/worker-42/state.json", false),
            ] {
                assert!(
                    filter.should_ignore_local(path, is_dir),
                    "preset {preset:?} must ignore ephemeral Claude remote runtime path '{path}'"
                );
            }
            for (path, is_dir) in [
                (".claude/settings.json", false),
                ("alice/.claude/settings.json", false),
                ("alice/.claude/CLAUDE.md", false),
                ("alice/.claude/skills/custom/SKILL.md", false),
                ("alice/.claude/agents/reviewer.md", false),
                ("alice/.claude/plans/plan.md", false),
                ("alice/.claude/plugins/installed_plugins.json", false),
                (".claude/projects/foo/memory/MEMORY.md", false),
                ("alice/.claude/projects/foo/memory/MEMORY.md", false),
            ] {
                assert!(
                    !filter.should_ignore_local(path, is_dir),
                    "preset {preset:?} must preserve Claude config/memory path '{path}'"
                );
            }
        }
    }

    /// The rules one by one, in order: what matching them all at once has to agree with.
    fn deciding_rule_one_by_one<'a>(
        rules: &[(&'a CompiledPatternRule, globset::GlobMatcher)],
        rel: &str,
        is_dir: bool,
    ) -> (Option<&'a str>, bool) {
        let mut deciding = None;
        let mut is_matched_by_ignore_rule = false;
        for (rule, matcher) in rules {
            let target = if rule.basename_only {
                rel_basename(rel)
            } else {
                rel
            };
            if (is_dir || !rule.dir_only) && matcher.is_match(target) {
                deciding = Some(rule.raw_pattern.as_str());
                is_matched_by_ignore_rule |= !rule.negated;
            }
        }
        (deciding, is_matched_by_ignore_rule)
    }

    #[test]
    fn test_matching_all_rules_at_once_decides_like_matching_them_in_order() {
        let global = GlobalIgnoreConfig {
            enabled_presets: IgnorePresetId::ALL.to_vec(),
            ..Default::default()
        };
        let mut filter =
            IgnoreFilter::from_global_and_exclusion_rules_with_etc_secret_guard(&global, &[]);
        filter.add_boxignore_file("", "*.log\n!keep.log\n/data/raw/\nout*/\n!src/**/out.d\n");
        filter.add_boxignore_file("src", "*.o\n!keep.o\n/gen/\n!node_modules/\n");
        filter.add_boxignore_file("src/deep", "!*.log\nsecret?.txt\n*.o\n");
        filter.add_custom_pattern("!*.keep", IgnoreRuleLayer::GlobalRule);

        let mut names: Vec<String> = [
            "a.log",
            "keep.log",
            "keep.o",
            "x.o",
            "x.o.keep",
            "out.d",
            "output",
            "gen",
            "raw",
            "secret1.txt",
            "secret12.txt",
            "notes.txt",
            "shadow",
            "src",
            "source",
            "Cache",
        ]
        .map(String::from)
        .to_vec();
        for rule in filter.rule_layers.iter().flat_map(|layer| &layer.rules) {
            let name = rel_basename(rule.raw_pattern.trim_matches(['!', '/']));
            names.push(
                name.replace('*', "any")
                    .replace(['?', '['], "x")
                    .replace(']', ""),
            );
        }
        names.sort();
        names.dedup();
        let one_by_one: Vec<_> = filter
            .rule_layers
            .iter()
            .flat_map(|layer| &layer.rules)
            .map(|rule| (rule, rule.glob.compile_matcher()))
            .collect();
        let mut decided = 0;
        for dir in [
            "",
            "data/",
            "src/",
            "src/deep/",
            "src/deep/er/",
            "srcs/",
            "ssl/",
            ".claude/",
        ] {
            for name in &names {
                for is_dir in [false, true] {
                    let rel = format!("{dir}{name}");
                    let (_, rule, matched) =
                        filter.eval_single_target_detailed(&rel, rel_basename(&rel), is_dir);
                    let all_at_once = (rule.map(|r| r.raw_pattern.as_str()), matched);
                    assert_eq!(
                        all_at_once,
                        deciding_rule_one_by_one(&one_by_one, &rel, is_dir),
                        "{rel} (folder: {is_dir})"
                    );
                    decided += usize::from(rule.is_some());
                }
            }
        }
        assert!(decided > 1_000, "only {decided} paths met a rule");
    }

    #[test]
    fn test_boxignore_works_in_a_folder_whose_name_looks_like_a_pattern() {
        let mut filter = IgnoreFilter::empty();
        filter.add_boxignore_file("Photos [2024]/raw*", "*.tmp\n/cache/\n");
        assert!(filter.should_ignore_local("Photos [2024]/raw*/a.tmp", false));
        assert!(filter.should_ignore_local("Photos [2024]/raw*/sub/a.tmp", false));
        assert!(filter.should_ignore_local("Photos [2024]/raw*/cache", true));
        assert!(!filter.should_ignore_local("Photos 2/raws/a.tmp", false));
    }

    #[test]
    fn test_folder_markers_are_found_in_long_and_short_lists_of_names() {
        let tmp = tempfile::TempDir::new().unwrap();
        for others in [0, FolderMarkers::NAMES_TO_READ + 50] {
            let dir = tmp.path().join(format!("with_{others}"));
            fs::create_dir_all(dir.join("conda-meta")).unwrap();
            for n in 0..others {
                fs::write(dir.join(format!("{n}.txt")), b"").unwrap();
            }
            assert_eq!(detected_env_or_cache_reason(&dir), None);
            fs::create_dir(dir.join("bin")).unwrap();
            let reason = detected_env_or_cache_reason(&dir);
            assert_eq!(reason, Some("Python/Conda environment"), "{others}");
            fs::remove_dir(dir.join("conda-meta")).unwrap();
            assert_eq!(detected_env_or_cache_reason(&dir), None);
            // A file or a link of that name is not the real thing.
            fs::create_dir(dir.join("pyvenv.cfg")).unwrap();
            assert_eq!(detected_env_or_cache_reason(&dir), None);
            fs::remove_dir(dir.join("pyvenv.cfg")).unwrap();
            fs::write(dir.join("pyvenv.cfg"), b"").unwrap();
            assert!(detected_env_or_cache_reason(&dir).is_some(), "{others}");
        }
    }

    #[test]
    fn test_part_and_crdownload_optional_logs_and_temp_preset_only_never_builtin() {
        let builtin_only = IgnoreFilter::empty();
        for path in [
            "archive.tar.part",
            "sub/video.mp4.crdownload",
            "download.part",
            "installer.crdownload",
        ] {
            assert!(
                !builtin_only.should_ignore_local(path, false),
                "built-in rules must NEVER ignore partial download '{path}'"
            );
        }

        let with_preset = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig {
                enabled_presets: vec![IgnorePresetId::LogsAndTemp],
                custom_rules: Vec::new(),
            },
            &[ExclusionRule {
                id: 1,
                sync_root_id: 1,
                rule_type: ExclusionRuleType::Glob,
                pattern: "!keep.part".to_string(),
                created_at: String::new(),
            }],
        );
        assert!(with_preset.should_ignore_local("archive.tar.part", false));
        assert!(with_preset.should_ignore_local("sub/video.mp4.crdownload", false));
        assert!(!with_preset.should_ignore_local("keep.part", false));
        assert!(with_preset.should_ignore_direct_child(
            "sub/video.mp4.crdownload",
            "video.mp4.crdownload",
            false
        ));
        assert!(!with_preset.should_ignore_direct_child("keep.part", "keep.part", false));
    }

    #[test]
    fn test_normalize_rel_path_cow_boxnote_and_folder_markers_edge_cases() {
        // Zero-alloc Cow::Borrowed on already-normalized paths, Owned when normalizing.
        assert!(matches!(
            normalize_rel_path_cow("a/b/c.txt"),
            Cow::Borrowed("a/b/c.txt")
        ));
        assert!(matches!(normalize_rel_path_cow(""), Cow::Borrowed("")));
        assert!(matches!(
            normalize_rel_path_cow(".git/HEAD"),
            Cow::Borrowed(".git/HEAD")
        ));
        assert_eq!(normalize_rel_path_cow("/a//b/./c\\d/").as_ref(), "a/b/c/d");
        assert_eq!(normalize_rel_path_cow(".").as_ref(), "");
        assert_eq!(normalize_rel_path_cow("./file.txt").as_ref(), "file.txt");

        // ASCII case-insensitive .boxnote suffix check.
        assert!(is_remote_virtual_item("file", "notes.BoxNote"));
        assert!(is_remote_virtual_item("file", "קובץ.BOXNOTE"));
        assert!(!is_remote_virtual_item("file", "short"));
        assert!(!is_remote_virtual_item("file", "notes.boxnote.txt"));

        // FolderMarkers: missing/unreadable dir must not set has_more=true; regular file or
        // symlink named `cache` must not trigger Singularity wrapper detection.
        let tmp = tempfile::TempDir::new().unwrap();
        let missing_dir = tmp.path().join("does_not_exist");
        let missing = FolderMarkers::of(&missing_dir);
        assert!(!missing.has_more);
        assert_eq!(missing.detected_reason(), None);

        let fake_cache_file_dir = tmp.path().join("has_cache_file");
        fs::create_dir_all(&fake_cache_file_dir).unwrap();
        fs::write(fake_cache_file_dir.join("cache"), b"not a dir").unwrap();
        assert_eq!(detected_env_or_cache_reason(&fake_cache_file_dir), None);

        #[cfg(unix)]
        {
            let real_sing = tmp.path().join("real_singularity");
            fs::create_dir_all(real_sing.join("oci-tmp")).unwrap();
            fs::create_dir_all(real_sing.join("library")).unwrap();
            assert_eq!(
                detected_env_or_cache_reason(&real_sing),
                Some("Singularity/Apptainer cache")
            );
            let symlink_wrapper = tmp.path().join("symlink_wrapper");
            fs::create_dir_all(&symlink_wrapper).unwrap();
            std::os::unix::fs::symlink(&real_sing, symlink_wrapper.join("cache")).unwrap();
            assert_eq!(
                detected_env_or_cache_reason(&symlink_wrapper),
                None,
                "symlink named `cache` must never be followed as Singularity cache"
            );
        }
    }
}
