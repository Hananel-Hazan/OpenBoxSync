use serde::{Deserialize, Serialize};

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
            // Crash dumps are matched by a 1 to 7 digit process ID (`core.42` inside containers
            // through `core.4194304`), never by `core.*` (which would skip `core.py`/`core.c`),
            // while explicitly keeping man-page section files such as `man/man5/core.5`.
            Self::LogsAndTemp => &[
                "*.tmp",
                "*.temp",
                "*.bak",
                "*.orig",
                "*.log",
                "*.part",
                "*.crdownload",
                "core.[1-9]",
                "!man[1-9]/core.[1-9]",
                "!**/man[1-9]/core.[1-9]",
                "core.[1-9][0-9]",
                "core.[1-9][0-9][0-9]",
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

