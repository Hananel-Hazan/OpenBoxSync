use super::filter::CompiledPatternRule;
use super::markers::FolderMarkers;
use super::patterns::rel_basename;
use super::*;
use crate::db::{ExclusionRule, ExclusionRuleType};
use std::borrow::Cow;
use std::fs;
use std::path::Path;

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

    #[test]
    fn test_container_short_pid_core_dumps_and_literal_linux_backslashes() {
        let global = GlobalIgnoreConfig {
            enabled_presets: vec![IgnorePresetId::LogsAndTemp, IgnorePresetId::BuildOutputs],
            custom_rules: vec![GlobalIgnoreRule {
                id: 1,
                pattern: "snap-*.mount".to_string(),
                enabled: true,
                created_at: String::new(),
            }],
        };
        let filter = IgnoreFilter::from_global_and_exclusion_rules(&global, &[]);

        // 1-3 digit container PID core dumps are ignored, while man pages & `core.0` stay synced.
        for dump in ["core.1", "app/core.42", "worker/core.256", "core.1234"] {
            assert!(filter.should_ignore_local(dump, false), "{dump} should be ignored");
            let name = dump.rsplit('/').next().unwrap();
            assert!(
                filter.should_ignore_remote("1", "file", dump, name),
                "{dump} should be ignored remotely too"
            );
        }
        for kept in ["man/man5/core.5", "usr/share/man/man1/core.1", "core.0", "core.py"] {
            assert!(!filter.should_ignore_local(kept, false), "{kept} must stay synced");
            let name = kept.rsplit('/').next().unwrap();
            assert!(
                !filter.should_ignore_remote("1", "file", kept, name),
                "{kept} must stay synced remotely"
            );
        }

        // On Linux/Unix, literal backslashes inside filenames must NOT be split into phantom dirs.
        #[cfg(unix)]
        {
            assert!(
                !filter.should_ignore_local("build\\notes.txt", false),
                "literal `build\\notes.txt` must not be treated as `build/notes.txt` under `build/`"
            );
            assert!(
                !filter.should_ignore_direct_child("build\\notes.txt", "build\\notes.txt", false),
                "direct-child check must preserve literal Linux backslashes too"
            );
            assert!(
                filter.should_ignore_local(
                    "systemd/system/snap-canonical\\x2dlivepatch-425.mount",
                    false
                ),
                "basename glob `snap-*.mount` must match literal backslash systemd unit directly"
            );
            assert!(
                filter.should_ignore_local("docs/Q1\\2025.tmp", false),
                "literal backslash filename ending in `.tmp` must still match `*.tmp`"
            );
        }
    }
