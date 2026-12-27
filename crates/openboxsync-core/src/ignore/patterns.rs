use super::filter::{CompiledPatternRule, CompiledRuleSig};
use super::{BoxignoreDiffKind, IgnorePatternError, IgnoreRuleLayer};
use globset::{Glob, GlobBuilder};
use std::borrow::Cow;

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

/// Normalizes a local filesystem relative path while preserving literal backslash (`\`) characters
/// inside Unix/Linux filenames (splitting strictly on `'/'`), and normalizing Windows `\`
/// separators on Windows.
pub(super) fn normalize_local_rel_path_cow(rel: &str) -> Cow<'_, str> {
    #[cfg(unix)]
    {
        crate::platform::normalize_posix_rel_path_cow(rel)
    }
    #[cfg(not(unix))]
    {
        crate::platform::normalize_rel_path_slashes_cow(rel)
    }
}

pub fn normalize_rel_path(rel: &str) -> String {
    crate::platform::normalize_rel_path_slashes(rel)
}

pub(super) fn rel_basename(norm_rel: &str) -> &str {
    norm_rel.rsplit('/').next().unwrap_or(norm_rel)
}

pub(super) fn build_literal_sep_glob(pattern: &str) -> Result<Glob, globset::Error> {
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

pub(super) fn parse_pattern_rule(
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

