//! Ignore engine: protected safety rules, optional preset packs, `.boxignore` layering,
//! environment/cache folder marker detection, and fast glob matching.

pub mod filter;
pub mod markers;
pub mod patterns;
pub mod presets;
#[cfg(test)]
mod tests;

pub use self::filter::{is_linux_system_etc_root, IgnoreFilter};
pub use self::markers::{
    detected_env_or_cache_reason, is_detected_env_or_cache_dir, CACHEDIR_TAG_SIGNATURE,
};
pub use self::patterns::{
    classify_boxignore_diff, classify_custom_cache_folder_name, classify_known_noisy_folder_name,
    extract_concrete_pattern_prefix, is_builtin_local_ignored_name,
    is_critical_internal_safety_name, is_remote_virtual_item, is_worthless_leftover_name,
    normalize_rel_path, normalize_rel_path_cow, validate_user_ignore_pattern,
};
pub use self::presets::{IgnorePresetId, IgnoreProfileBundle};

use serde::{Deserialize, Serialize};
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

