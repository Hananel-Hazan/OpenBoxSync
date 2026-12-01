use crate::db::{ExclusionRule, ExclusionRuleType};
use globset::{Glob, GlobMatcher};
use std::fs;
use std::path::Path;

pub const BOXIGNORE_FILENAME: &str = ".boxignore";

#[derive(Debug, Clone)]
struct BoxIgnoreRule {
    matcher: GlobMatcher,
    basename_only: bool,
    dir_only: bool,
    negated: bool,
}

#[derive(Debug, Clone)]
struct CompiledExclusion {
    rule_type: ExclusionRuleType,
    raw_pattern: String,
    matcher: Option<GlobMatcher>,
}

/// Evaluates built-in safety/editor/virtual ignores, `.boxignore` patterns, and SQLite `exclusion_rules`.
/// Intentionally keeps `.git` synced unless explicitly listed in `.boxignore` or `exclusion_rules`.
#[derive(Debug, Clone, Default)]
pub struct IgnoreFilter {
    boxignore_rules: Vec<BoxIgnoreRule>,
    db_exclusions: Vec<CompiledExclusion>,
}

impl IgnoreFilter {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Loads root `.boxignore` (if present) alongside SQLite `exclusion_rules`.
    pub fn load_from_root(root_dir: &Path, exclusion_rules: &[ExclusionRule]) -> Self {
        let mut filter = Self::from_exclusion_rules(exclusion_rules);
        let boxignore_path = root_dir.join(BOXIGNORE_FILENAME);
        if let Ok(content) = fs::read_to_string(&boxignore_path) {
            filter.add_boxignore_file("", &content);
        }
        filter
    }

    pub fn from_exclusion_rules(exclusion_rules: &[ExclusionRule]) -> Self {
        let db_exclusions = exclusion_rules
            .iter()
            .filter_map(|rule| match rule.rule_type {
                ExclusionRuleType::BoxItemId => Some(CompiledExclusion {
                    rule_type: ExclusionRuleType::BoxItemId,
                    raw_pattern: rule.pattern.clone(),
                    matcher: None,
                }),
                ExclusionRuleType::RelPath => Some(CompiledExclusion {
                    rule_type: ExclusionRuleType::RelPath,
                    raw_pattern: normalize_rel_path(&rule.pattern),
                    matcher: None,
                }),
                ExclusionRuleType::Glob => {
                    compile_glob_matcher(&rule.pattern).map(|matcher| CompiledExclusion {
                        rule_type: ExclusionRuleType::Glob,
                        raw_pattern: rule.pattern.clone(),
                        matcher: Some(matcher),
                    })
                }
            })
            .collect();

        Self {
            boxignore_rules: Vec::new(),
            db_exclusions,
        }
    }

    /// Parses and appends rules from a `.boxignore` file located at `dir_rel_path` (`""` for root).
    pub fn add_boxignore_file(&mut self, dir_rel_path: &str, content: &str) {
        let prefix = normalize_rel_path(dir_rel_path);
        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(rule) = parse_boxignore_line(&prefix, trimmed) {
                self.boxignore_rules.push(rule);
            }
        }
    }

    /// Returns true if a local path is matched by built-in ignored names or SQLite
    /// `exclusion_rules` (`RelPath`/`Glob`), without requiring `is_dir` or issuing any VFS `stat`.
    /// Callers scanning a disk root can invoke this BEFORE `symlink_metadata()` so excluded
    /// nested `fuse.openboxsync` mountpoints are skipped with zero FUSE re-entrancy.
    pub fn matches_builtin_or_db_exclusion_local(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        if norm.split('/').any(is_builtin_local_ignored_name) {
            return true;
        }
        let name = rel_basename(&norm);
        self.matches_db_exclusions(None, &norm, name)
    }

    /// Returns true if a local path should never be synced (built-in temp/lock, `.boxignore`, or SQLite rules).
    pub fn should_ignore_local(&self, rel_path: &str, is_dir: bool) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        if norm.split('/').any(is_builtin_local_ignored_name) {
            return true;
        }
        let name = rel_basename(&norm);
        if self.matches_db_exclusions(None, &norm, name) {
            return true;
        }
        self.matches_boxignore(&norm, name, is_dir)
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
        let norm = normalize_rel_path(rel_path);
        if is_builtin_local_ignored_name(name) || norm.split('/').any(is_builtin_local_ignored_name)
        {
            return true;
        }
        if self.matches_db_exclusions(Some(box_id), &norm, name) {
            return true;
        }
        self.matches_boxignore(&norm, name, item_type == "folder")
    }

    fn matches_db_exclusions(&self, box_id: Option<&str>, norm_rel: &str, name: &str) -> bool {
        for ex in &self.db_exclusions {
            match ex.rule_type {
                ExclusionRuleType::BoxItemId => {
                    if box_id == Some(ex.raw_pattern.as_str()) {
                        return true;
                    }
                }
                ExclusionRuleType::RelPath => {
                    if norm_rel == ex.raw_pattern
                        || norm_rel
                            .strip_prefix(&ex.raw_pattern)
                            .is_some_and(|rest| rest.starts_with('/'))
                    {
                        return true;
                    }
                }
                ExclusionRuleType::Glob => {
                    if let Some(matcher) = &ex.matcher {
                        if matcher.is_match(norm_rel) || matcher.is_match(name) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn matches_boxignore(&self, norm_rel: &str, name: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.boxignore_rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let target = if rule.basename_only { name } else { norm_rel };
            if rule.matcher.is_match(target) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

/// Built-in editor temp/lock files, Windows/Office metadata clutter, and internal
/// OpenBoxSync / legacy BoxSync files. `.git` is intentionally NOT ignored.
pub fn is_builtin_local_ignored_name(name: &str) -> bool {
    name == ".DS_Store"
        || name == ".openboxsync-root"
        || name.starts_with("..openboxsync-root.tmp.")
        || name == ".boxsync-root"
        || name.starts_with("..boxsync-root.tmp.")
        || name == ".noindex"
        || name.starts_with(".obs-case-tmp-")
        || name.starts_with(".obs-adopt-dl-")
        || name.starts_with(".goutputstream-")
        || name.ends_with(".kate-swp")
        || name.ends_with(".swp")
        || name.ends_with('~')
        || name.starts_with(".~lock.")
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

/// Box virtual items (`web_link`, `.boxnote`) are skipped by default.
pub fn is_remote_virtual_item(item_type: &str, name: &str) -> bool {
    item_type == "web_link" || name.to_ascii_lowercase().ends_with(".boxnote")
}

pub fn normalize_rel_path(rel: &str) -> String {
    rel.trim_matches('/').to_string()
}

fn rel_basename(norm_rel: &str) -> &str {
    norm_rel.rsplit('/').next().unwrap_or(norm_rel)
}

fn compile_glob_matcher(pattern: &str) -> Option<GlobMatcher> {
    Glob::new(pattern).ok().map(|g| g.compile_matcher())
}

fn parse_boxignore_line(prefix: &str, raw: &str) -> Option<BoxIgnoreRule> {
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
        return None;
    }

    let has_slash = clean.contains('/');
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

    let matcher = compile_glob_matcher(&final_pattern)?;
    Some(BoxIgnoreRule {
        matcher,
        basename_only,
        dir_only,
        negated,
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
    fn test_boxignore_negation_dir_only_and_git_opt_in() {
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
        assert!(filter.should_ignore_local(".git", true));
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

        // Case-insensitive Windows OS artifacts (files and system folders + nested files)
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

        // Case-insensitive MS Office owner lock files (~$*.doc*, ~$*.xls*, ~$*.ppt*, ~$*.vsd*)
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

        // Internal temporary case-rename / adoption staging files
        assert!(filter.should_ignore_local("Docs/.obs-case-tmp-1234", false));
        assert!(filter.should_ignore_local("Docs/.obs-adopt-dl-1234", false));

        // Real Office documents and unrelated ~$ files must NOT be ignored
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
}
