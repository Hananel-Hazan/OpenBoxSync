use super::markers::{is_detected_env_or_cache_dir, FolderMarkers};
use super::patterns::{
    build_literal_sep_glob, is_builtin_local_ignored_name, is_critical_internal_safety_name,
    is_remote_virtual_item, normalize_local_rel_path_cow, normalize_rel_path,
    normalize_rel_path_cow, parse_pattern_rule, rel_basename,
};
use super::{
    GlobalIgnoreConfig, IgnorePathEvaluation, IgnorePresetId, IgnoreRuleLayer, BOXIGNORE_FILENAME,
    LINUX_ETC_SECRET_PATTERNS,
};
use crate::db::{ExclusionRule, ExclusionRuleType};
use globset::{Candidate, Glob, GlobSet, GlobSetBuilder};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CompiledRuleSig {
    pub(super) basename_only: bool,
    pub(super) dir_only: bool,
    pub(super) negated: bool,
    pub(super) final_pattern: String,
}

#[derive(Debug, Clone)]
pub(super) struct CompiledPatternRule {
    pub(super) glob: Glob,
    pub(super) basename_only: bool,
    pub(super) dir_only: bool,
    pub(super) negated: bool,
    pub(super) layer: IgnoreRuleLayer,
    pub(super) raw_pattern: String,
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
pub(super) struct RuleLayer {
    /// Folder whose `.boxignore` holds these rules. They match nothing outside it.
    dir_rel: String,
    pub(super) rules: Vec<CompiledPatternRule>,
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
    pub(super) rule_layers: Vec<Arc<RuleLayer>>,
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
            let norm = normalize_local_rel_path_cow(norm_rel);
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
        #[cfg(not(unix))]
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
        let norm = normalize_local_rel_path_cow(norm_rel);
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
        let norm = normalize_local_rel_path_cow(rel_path);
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
        let norm = normalize_local_rel_path_cow(rel_path);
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
        let norm = normalize_local_rel_path_cow(rel_path);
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
        let norm = normalize_local_rel_path_cow(rel_path);
        if norm.is_empty() {
            return false;
        }
        for (idx, byte) in norm.bytes().enumerate() {
            if byte == b'/' {
                let anc = &norm[..idx];
                let anc_name = rel_basename(anc);
                if !self.is_explicitly_unignored_by_negation(anc, anc_name, true)
                    && is_detected_env_or_cache_dir(&crate::platform::rel_path_to_local_path(
                        root_dir, anc,
                    ))
                {
                    return true;
                }
            }
        }
        if is_dir {
            let name = rel_basename(&norm);
            if !self.is_explicitly_unignored_by_negation(&norm, name, true)
                && is_detected_env_or_cache_dir(&crate::platform::rel_path_to_local_path(
                    root_dir,
                    norm.as_ref(),
                ))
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
        let norm = normalize_local_rel_path_cow(rel_path);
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
    pub(super) fn eval_single_target_detailed(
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

