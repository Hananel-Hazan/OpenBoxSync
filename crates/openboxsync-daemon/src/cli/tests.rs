//! Unit tests for CLI parsing, smart-offline planning, public status formatting,
//! batch delete-policy updates, and the Windows 1 MiB async_main stack ceiling guard.

use super::config::BandwidthSubcommand;
use super::mount_adopt::AdoptionPolicyArg;
use super::roots::{
    run_roots_command, RootsCommandArgs, RootsSetDeletePolicyArgs, RootsSubcommand,
};
use super::service::{
    CircuitBreakerResolutionArg, ConflictsSubcommand, RecoveryActionCliArg, RecoverySubcommand,
    ServiceSubcommand,
};
use super::status::{format_public_active_unit_progress, format_public_root_scan_status};
use super::sync_ops::{
    format_dirty_blocked_message, format_friendly_daemon_error, plan_smart_offline_action,
    summarize_pin_batch_notification, SmartOfflineAction,
};
use super::{
    offline_root_summary, CloudPresetCliArg, ConflictChoiceCliArg, ProviderKindArg, SubjectTypeArg,
    SyncModeCliArg,
};
use crate::{async_main, attach_permission_hint, should_auto_start_daemon_for_ui, Cli, Commands};
use clap::Parser;
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{DaemonPhase, RootStatusSummary};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::service::{SystemBackupPublicStatus, SystemBackupRootSummary};
use openboxsync_daemon::notifications::NotificationUrgency;
use std::path::Path;

#[test]
fn test_cli_cloud_preset_accepts_both_govcloud_and_gov_cloud() {
    use clap::CommandFactory;
    Cli::command().debug_assert();

    for raw in ["govcloud", "gov-cloud"] {
        let parsed =
            Cli::try_parse_from(["openboxsync", "auth-test", "--cloud-preset", raw]).unwrap();
        let Some(Commands::AuthTest(args)) = parsed.command else {
            panic!("expected AuthTest subcommand");
        };
        assert_eq!(args.cloud_preset, Some(CloudPresetCliArg::GovCloud));
    }

    let parsed_code = Cli::try_parse_from([
        "openboxsync",
        "auth-test",
        "--provider",
        "cli",
        "--login",
        "--code",
    ])
    .unwrap();
    let Some(Commands::AuthTest(code_args)) = parsed_code.command else {
        panic!("expected AuthTest subcommand");
    };
    assert!(code_args.login);
    assert!(code_args.manual_code);
}

#[test]
fn test_cli_parses_cache_pin_unpin_query_badges_and_badges_subcommands() {
    let p_cache = Cli::try_parse_from([
        "openboxsync",
        "cache",
        "set",
        "--max-mb",
        "512",
        "--idle-evict-secs",
        "120",
    ])
    .unwrap();
    assert!(matches!(p_cache.command, Some(Commands::Cache(_))));

    let p_empty = Cli::try_parse_from(["openboxsync", "cache", "empty", "--json"]).unwrap();
    assert!(matches!(p_empty.command, Some(Commands::Cache(_))));

    let p_pin = Cli::try_parse_from(["openboxsync", "pin", "/tmp/a", "/tmp/b"]).unwrap();
    let Some(Commands::Pin(pin_args)) = p_pin.command else {
        panic!("expected Pin subcommand");
    };
    assert_eq!(pin_args.paths.len(), 2);

    let p_unpin = Cli::try_parse_from(["openboxsync", "unpin", "/tmp/a"]).unwrap();
    assert!(matches!(p_unpin.command, Some(Commands::Unpin(_))));

    let p_qb = Cli::try_parse_from(["openboxsync", "query-badges", "--json", "/tmp/a"]).unwrap();
    assert!(matches!(p_qb.command, Some(Commands::QueryBadges(_))));

    for sub in ["install", "uninstall", "status"] {
        let parsed = Cli::try_parse_from(["openboxsync", "badges", sub]).unwrap();
        assert!(matches!(parsed.command, Some(Commands::Badges(_))));
    }

    let p_adopt = Cli::try_parse_from([
        "openboxsync",
        "adopt",
        "/tmp/OldBox",
        "--box-folder-id",
        "0",
        "--dry-run",
        "--policy",
        "cloud",
        "--override",
        "notes.txt=use_local",
    ])
    .unwrap();
    let Some(Commands::Adopt(adopt_args)) = p_adopt.command else {
        panic!("expected Adopt subcommand");
    };
    assert!(adopt_args.dry_run);
    assert_eq!(adopt_args.box_folder_id, "0");
    assert_eq!(adopt_args.policy, AdoptionPolicyArg::CloudAuthoritative);
    assert_eq!(adopt_args.overrides, vec!["notes.txt=use_local"]);

    let p_oo =
        Cli::try_parse_from(["openboxsync", "make-online-only", "/tmp/Box/Archive"]).unwrap();
    assert!(matches!(p_oo.command, Some(Commands::MakeOnlineOnly(_))));

    let p_rl = Cli::try_parse_from(["openboxsync", "restore-local", "/tmp/Box/Archive"]).unwrap();
    assert!(matches!(p_rl.command, Some(Commands::RestoreLocal(_))));

    let p_rr = Cli::try_parse_from([
        "openboxsync",
        "rename-root",
        "/tmp/Box/Archive",
        "ColdArchive",
    ])
    .unwrap();
    let Some(Commands::RenameRoot(rr_args)) = p_rr.command else {
        panic!("expected RenameRoot subcommand");
    };
    assert_eq!(rr_args.root_or_path, "/tmp/Box/Archive");
    assert_eq!(rr_args.new_name, "ColdArchive");

    for (sub, expected) in [
        ("status", CircuitBreakerResolutionArg::Status),
        ("approve", CircuitBreakerResolutionArg::Approve),
        ("restore", CircuitBreakerResolutionArg::Restore),
        ("skip", CircuitBreakerResolutionArg::Skip),
    ] {
        let p_cb =
            Cli::try_parse_from(["openboxsync", "circuit-breaker", sub, "--root-id", "3"]).unwrap();
        let Some(Commands::CircuitBreaker(cb_args)) = p_cb.command else {
            panic!("expected CircuitBreaker subcommand");
        };
        assert_eq!(cb_args.action, expected);
        assert_eq!(cb_args.root_id, Some(3));
    }

    let p_upd = Cli::try_parse_from([
        "openboxsync",
        "update",
        "--check",
        "--skip-version",
        "0.5.0",
    ])
    .unwrap();
    let Some(Commands::Update(upd_args)) = p_upd.command else {
        panic!("expected Update subcommand");
    };
    assert!(upd_args.check);
    assert_eq!(upd_args.skip_version.as_deref(), Some("0.5.0"));

    let p_ig_add = Cli::try_parse_from([
        "openboxsync",
        "ignore",
        "add",
        "!important.log",
        "--root-id",
        "3",
    ])
    .unwrap();
    assert!(matches!(p_ig_add.command, Some(Commands::Ignore(_))));

    let p_ig_preset = Cli::try_parse_from([
        "openboxsync",
        "ignore",
        "preset",
        "python",
        "--enable",
        "--json",
    ])
    .unwrap();
    assert!(matches!(p_ig_preset.command, Some(Commands::Ignore(_))));

    let p_ig_test = Cli::try_parse_from([
        "openboxsync",
        "ignore",
        "test",
        "src/__pycache__/a.pyc",
        "--pattern",
        "*.pyc",
    ])
    .unwrap();
    assert!(matches!(p_ig_test.command, Some(Commands::Ignore(_))));

    let p_adv = Cli::try_parse_from([
        "openboxsync",
        "analyze-root",
        "3",
        "--limit",
        "10",
        "--json",
    ])
    .unwrap();
    let Some(Commands::AnalyzeRoot(adv_args)) = p_adv.command else {
        panic!("expected AnalyzeRoot subcommand");
    };
    assert_eq!(adv_args.root.as_deref(), Some("3"));
    assert_eq!(adv_args.limit, 10);
    assert!(adv_args.json);
}

#[test]
fn test_ui_auto_start_policy_and_permission_denied_hint() {
    let normal_ui = Cli::try_parse_from(["openboxsync", "--ui", "--folders"]).unwrap();
    assert!(should_auto_start_daemon_for_ui(&normal_ui));

    let smoke_ui =
        Cli::try_parse_from(["openboxsync", "--ui", "--folders", "--smoke-check"]).unwrap();
    assert!(!should_auto_start_daemon_for_ui(&smoke_ui));

    let auto_close_ui =
        Cli::try_parse_from(["openboxsync", "--ui", "--auto-close-ms", "500"]).unwrap();
    assert!(!should_auto_start_daemon_for_ui(&auto_close_ui));

    let opt_out_ui =
        Cli::try_parse_from(["openboxsync", "--ui", "--no-auto-start-daemon"]).unwrap();
    assert!(!should_auto_start_daemon_for_ui(&opt_out_ui));

    let io_err = anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "permission denied",
    ));
    let hinted = attach_permission_hint(
        io_err,
        std::path::Path::new("/tmp/obs.AppImage.home"),
        false,
    );
    #[cfg(not(windows))]
    assert!(hinted.to_string().contains("chown -R"));
    #[cfg(windows)]
    assert!(hinted.to_string().contains("icacls"));

    let sys_err = anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "operation not permitted",
    ));
    let sys_hinted =
        attach_permission_hint(sys_err, std::path::Path::new("/var/lib/openboxsync"), true);
    let sys_msg = sys_hinted.to_string();
    assert!(sys_msg.contains("Administrator access is required"));
    assert!(sys_msg.contains("sudo"));
    assert!(!sys_msg.contains("chown -R"));

    let other_err =
        anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"));
    let plain = attach_permission_hint(
        other_err,
        std::path::Path::new("/tmp/obs.AppImage.home"),
        false,
    );
    assert!(!plain.to_string().contains("chown -R"));
}

#[test]
fn test_headless_and_server_cli_subcommands_parse() {
    let p_daemon = Cli::try_parse_from([
        "openboxsync",
        "--headless",
        "--system",
        "--log-format",
        "json",
        "--max-upload-kbps",
        "2048",
        "--max-download-kbps",
        "4096",
        "--low-freq-interval-secs",
        "900",
    ])
    .unwrap();
    assert!(p_daemon.headless);
    assert!(p_daemon.system);
    assert_eq!(p_daemon.log_format.as_deref(), Some("json"));
    assert_eq!(p_daemon.max_upload_kbps, Some(2048));
    assert_eq!(p_daemon.max_download_kbps, Some(4096));
    assert_eq!(p_daemon.low_freq_interval_secs, Some(900));

    let p_ccg = Cli::try_parse_from([
        "openboxsync",
        "auth-test",
        "--provider",
        "ccg",
        "--client-id",
        "cid",
        "--client-secret",
        "csec",
        "--subject-type",
        "enterprise",
        "--subject-id",
        "12345",
        "--as-user",
        "999",
        "--json",
    ])
    .unwrap();
    let Some(Commands::AuthTest(auth_args)) = p_ccg.command else {
        panic!("expected AuthTest");
    };
    assert_eq!(auth_args.provider, ProviderKindArg::Ccg);
    assert_eq!(auth_args.subject_type, Some(SubjectTypeArg::Enterprise));
    assert_eq!(auth_args.subject_id.as_deref(), Some("12345"));
    assert_eq!(auth_args.as_user.as_deref(), Some("999"));
    assert!(auth_args.json);

    let p_manual = Cli::try_parse_from([
        "openboxsync",
        "auth-test",
        "--login",
        "--manual-code",
        "--auth-code",
        "http://127.0.0.1:53682/callback?code=abc&state=xyz",
    ])
    .unwrap();
    let Some(Commands::AuthTest(m_args)) = p_manual.command else {
        panic!("expected AuthTest");
    };
    assert!(m_args.login);
    assert!(m_args.manual_code);
    assert!(m_args.auth_code.is_some());

    let p_setup = Cli::try_parse_from([
        "openboxsync",
        "--headless",
        "setup",
        "--default-root",
        "/srv/data/box",
        "--sync-box-folder-id",
        "777",
        "--mode",
        "backup-upload-only",
    ])
    .unwrap();
    let Some(Commands::Setup(setup_args)) = p_setup.command else {
        panic!("expected Setup");
    };
    assert_eq!(setup_args.sync_box_folder_id.as_deref(), Some("777"));
    assert_eq!(setup_args.mode, SyncModeCliArg::BackupUploadOnly);

    let p_ls = Cli::try_parse_from(["openboxsync", "ls", "42", "--all", "--json"]).unwrap();
    let Some(Commands::Ls(ls_args)) = p_ls.command else {
        panic!("expected Ls");
    };
    assert_eq!(ls_args.folder_id, "42");
    assert!(ls_args.all);
    assert!(ls_args.json);

    let p_roots = Cli::try_parse_from([
        "openboxsync",
        "roots",
        "add",
        "--box-folder-id",
        "99",
        "--path",
        "/data/lab",
        "--mode",
        "backup",
        "--json",
    ])
    .unwrap();
    let Some(Commands::Roots(roots_args)) = p_roots.command else {
        panic!("expected Roots");
    };
    assert!(matches!(roots_args.action, RootsSubcommand::Add(_)));

    let p_set_mode =
        Cli::try_parse_from(["openboxsync", "roots", "set-mode", "1", "low-freq-clone"]).unwrap();
    let Some(Commands::Roots(sm_args)) = p_set_mode.command else {
        panic!("expected Roots set-mode");
    };
    assert!(matches!(sm_args.action, RootsSubcommand::SetMode(_)));

    let p_set_dp = Cli::try_parse_from([
        "openboxsync",
        "--system",
        "roots",
        "set-delete-policy",
        "1",
        "limit:200",
    ])
    .unwrap();
    let Some(Commands::Roots(dp_args)) = p_set_dp.command else {
        panic!("expected Roots set-delete-policy");
    };
    assert!(matches!(
        dp_args.action,
        RootsSubcommand::SetDeletePolicy(_)
    ));

    let p_smart_dp = Cli::try_parse_from([
        "openboxsync",
        "--system",
        "roots",
        "set-delete-policy",
        "1",
        "smart:2000:5%",
    ])
    .unwrap();
    let Some(Commands::Roots(smart_dp_args)) = p_smart_dp.command else {
        panic!("expected Roots smart set-delete-policy");
    };
    assert!(matches!(
        smart_dp_args.action,
        RootsSubcommand::SetDeletePolicy(_)
    ));

    let p_alias_dp = Cli::try_parse_from([
        "openboxsync",
        "--system",
        "roots",
        "delete-policy",
        "1",
        "keep-on-box",
    ])
    .unwrap();
    let Some(Commands::Roots(alias_dp_args)) = p_alias_dp.command else {
        panic!("expected Roots delete-policy alias");
    };
    assert!(matches!(
        alias_dp_args.action,
        RootsSubcommand::SetDeletePolicy(_)
    ));

    let p_ov = Cli::try_parse_from([
        "openboxsync",
        "--system",
        "roots",
        "set-oversized-policy",
        "1",
        "split",
        "--part-size",
        "2GiB",
    ])
    .unwrap();
    let Some(Commands::Roots(ov_args)) = p_ov.command else {
        panic!("expected Roots set-oversized-policy");
    };
    let RootsSubcommand::SetOversizedPolicy(ov_inner) = ov_args.action else {
        panic!("expected SetOversizedPolicy");
    };
    assert_eq!(ov_inner.root, "1");
    assert_eq!(ov_inner.policy, "split");
    assert_eq!(ov_inner.part_size.as_deref(), Some("2GiB"));

    let p_ov_all = Cli::try_parse_from([
        "openboxsync",
        "roots",
        "oversized-policy",
        "all",
        "skip",
        "--json",
    ])
    .unwrap();
    let Some(Commands::Roots(ov_all_args)) = p_ov_all.command else {
        panic!("expected Roots oversized-policy all");
    };
    let RootsSubcommand::SetOversizedPolicy(ov_all_inner) = ov_all_args.action else {
        panic!("expected SetOversizedPolicy all");
    };
    assert_eq!(ov_all_inner.root, "all");
    assert_eq!(ov_all_inner.policy, "skip");
    assert!(ov_all_inner.json);

    let p_np = Cli::try_parse_from([
        "openboxsync",
        "--system",
        "roots",
        "set-name-policy",
        "1",
        "safe-map",
    ])
    .unwrap();
    let Some(Commands::Roots(np_args)) = p_np.command else {
        panic!("expected Roots set-name-policy");
    };
    let RootsSubcommand::SetNamePolicy(np_inner) = np_args.action else {
        panic!("expected SetNamePolicy");
    };
    assert_eq!(np_inner.root, "1");
    assert_eq!(np_inner.policy, "safe-map");
    assert!(!np_inner.json);

    let p_np_all = Cli::try_parse_from([
        "openboxsync",
        "roots",
        "name-policy",
        "all",
        "skip",
        "--json",
    ])
    .unwrap();
    let Some(Commands::Roots(np_all_args)) = p_np_all.command else {
        panic!("expected Roots name-policy all");
    };
    let RootsSubcommand::SetNamePolicy(np_all_inner) = np_all_args.action else {
        panic!("expected SetNamePolicy all");
    };
    assert_eq!(np_all_inner.root, "all");
    assert_eq!(np_all_inner.policy, "skip");
    assert!(np_all_inner.json);

    let p_rsplit_local = Cli::try_parse_from([
        "openboxsync",
        "restore-split",
        "/tmp/archive.zip.openboxsync-split",
        "-o",
        "/tmp/archive.zip",
        "--overwrite",
    ])
    .unwrap();
    let Some(Commands::RestoreSplit(rs_local)) = p_rsplit_local.command else {
        panic!("expected RestoreSplit local");
    };
    assert_eq!(rs_local.source, "/tmp/archive.zip.openboxsync-split");
    assert_eq!(
        rs_local.output.as_deref(),
        Some(Path::new("/tmp/archive.zip"))
    );
    assert!(rs_local.overwrite);
    assert!(!rs_local.verify_only);

    let p_rsplit_box = Cli::try_parse_from([
        "openboxsync",
        "restore-split",
        "box:987654321",
        "--verify-only",
        "--json",
    ])
    .unwrap();
    let Some(Commands::RestoreSplit(rs_box)) = p_rsplit_box.command else {
        panic!("expected RestoreSplit box");
    };
    assert_eq!(rs_box.source, "box:987654321");
    assert!(rs_box.verify_only);
    assert!(rs_box.json);

    let p_desel = Cli::try_parse_from([
        "openboxsync",
        "deselect-subtree",
        "Archive/2020",
        "--root-id",
        "1",
        "--dirty-policy",
        "upload",
    ])
    .unwrap();
    assert!(matches!(
        p_desel.command,
        Some(Commands::DeselectSubtree(_))
    ));

    let p_conf = Cli::try_parse_from([
        "openboxsync",
        "conflicts",
        "resolve",
        "f_900",
        "--choice",
        "keep-both",
    ])
    .unwrap();
    let Some(Commands::Conflicts(conf_args)) = p_conf.command else {
        panic!("expected Conflicts");
    };
    let ConflictsSubcommand::Resolve(res_args) = conf_args.action else {
        panic!("expected Conflicts Resolve");
    };
    assert_eq!(res_args.choice, ConflictChoiceCliArg::KeepBoth);

    let p_rec = Cli::try_parse_from([
        "openboxsync",
        "recovery",
        "apply",
        "relink-root",
        "--root-id",
        "2",
        "--new-path",
        "/mnt/nvme/Box",
    ])
    .unwrap();
    let Some(Commands::Recovery(rec_args)) = p_rec.command else {
        panic!("expected Recovery");
    };
    let RecoverySubcommand::Apply(apply_args) = rec_args.action else {
        panic!("expected Recovery Apply");
    };
    assert_eq!(apply_args.action, RecoveryActionCliArg::RelinkRoot);
    assert_eq!(apply_args.root_id, Some(2));

    let p_svc = Cli::try_parse_from([
        "openboxsync",
        "service",
        "install",
        "--print-only",
        "--no-systemctl",
    ])
    .unwrap();
    let Some(Commands::Service(svc_args)) = p_svc.command else {
        panic!("expected Service");
    };
    assert!(matches!(svc_args.action, ServiceSubcommand::Install(_)));

    let p_bw = Cli::try_parse_from([
        "openboxsync",
        "bandwidth",
        "set",
        "--max-upload-kbps",
        "1024",
        "--max-download-kbps",
        "0",
    ])
    .unwrap();
    let Some(Commands::Bandwidth(bw_args)) = p_bw.command else {
        panic!("expected Bandwidth");
    };
    assert!(matches!(bw_args.action, BandwidthSubcommand::Set(_)));

    let p_bw_sched = Cli::try_parse_from([
        "openboxsync",
        "bandwidth",
        "schedule",
        "add",
        "--days",
        "weekdays",
        "--start",
        "09:00",
        "--end",
        "17:00",
        "--upload-kbps",
        "500",
        "--download-kbps",
        "1000",
    ])
    .unwrap();
    let Some(Commands::Bandwidth(bw_sched_args)) = p_bw_sched.command else {
        panic!("expected Bandwidth schedule");
    };
    assert!(matches!(
        bw_sched_args.action,
        BandwidthSubcommand::Schedule(_)
    ));

    let p_chk = Cli::try_parse_from([
        "openboxsync",
        "status",
        "--check",
        "--alert-cmd",
        "logger openboxsync-alert",
        "--json",
    ])
    .unwrap();
    let Some(Commands::Status(st_args)) = p_chk.command else {
        panic!("expected Status");
    };
    assert!(st_args.check);
    assert_eq!(
        st_args.alert_cmd.as_deref(),
        Some("logger openboxsync-alert")
    );
    assert!(st_args.json);
}

#[test]
fn test_cli_parses_notify_flags_for_context_menu_commands() {
    let p_pin = Cli::try_parse_from(["openboxsync", "pin", "--notify", "a", "b"]).unwrap();
    let Some(Commands::Pin(pin_args)) = p_pin.command else {
        panic!("expected Pin");
    };
    assert!(pin_args.notify);
    assert_eq!(pin_args.paths.len(), 2);

    let p_unpin = Cli::try_parse_from(["openboxsync", "unpin", "--notify", "a"]).unwrap();
    let Some(Commands::Unpin(unpin_args)) = p_unpin.command else {
        panic!("expected Unpin");
    };
    assert!(unpin_args.notify);

    let p_oo = Cli::try_parse_from(["openboxsync", "make-online-only", "--notify", "sub"]).unwrap();
    let Some(Commands::MakeOnlineOnly(oo_args)) = p_oo.command else {
        panic!("expected MakeOnlineOnly");
    };
    assert!(oo_args.notify);

    let p_rl = Cli::try_parse_from(["openboxsync", "restore-local", "--notify", "sub"]).unwrap();
    let Some(Commands::RestoreLocal(rl_args)) = p_rl.command else {
        panic!("expected RestoreLocal");
    };
    assert!(rl_args.notify);

    let p_sync = Cli::try_parse_from(["openboxsync", "sync", "--notify"]).unwrap();
    let Some(Commands::Sync(sync_args)) = p_sync.command else {
        panic!("expected Sync");
    };
    assert!(sync_args.notify);
}

#[test]
fn test_plan_smart_offline_action_covers_all_sync_modes_and_edges() {
    let tmp = tempfile::TempDir::new().unwrap();
    let box_root_path = tmp.path().join("Box");
    let carved_oo_path = box_root_path.join("Archive");
    let standalone_oo_path = tmp.path().join("CloudOnly");
    let backup_root_path = tmp.path().join("PhotoBackup");

    let make_summary = |id: i64, name: &str, mode: SyncMode, eff: &Path, excluded: Vec<String>| {
        RootStatusSummary {
            id,
            box_folder_id: id.to_string(),
            name: name.to_string(),
            sync_mode: mode,
            effective_path: eff.display().to_string(),
            enabled: true,
            watched_by_inotify: mode == SyncMode::ActiveTwoWay,
            tracked_items: 10,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: excluded,
            excluded_box_ids: Vec::new(),
        }
    };

    let roots = vec![
        make_summary(
            1,
            "Box",
            SyncMode::ActiveTwoWay,
            &box_root_path,
            vec!["SkippedDir".to_string()],
        ),
        make_summary(2, "Archive", SyncMode::OnlineOnly, &carved_oo_path, vec![]),
        make_summary(
            3,
            "CloudOnly",
            SyncMode::OnlineOnly,
            &standalone_oo_path,
            vec![],
        ),
        make_summary(
            4,
            "PhotoBackup",
            SyncMode::BackupUploadOnly,
            &backup_root_path,
            vec![],
        ),
    ];

    // 1. Subfolder inside ActiveTwoWay + Make Online-Only -> converts subfolder to Online-Only
    assert_eq!(
        plan_smart_offline_action(
            &box_root_path.join("Projects"),
            &roots,
            false,
            true,
            false,
            true
        ),
        SmartOfflineAction::ConvertSubtreeToOnlineOnly
    );

    // 2. Single file inside ActiveTwoWay + Make Online-Only -> rejected with clear guidance
    assert!(matches!(
        plan_smart_offline_action(
            &box_root_path.join("notes.txt"),
            &roots,
            false,
            false,
            false,
            true
        ),
        SmartOfflineAction::Rejected {
            code: "single_file_in_local_root",
            ..
        }
    ));

    // 3. Top-level ActiveTwoWay root itself + Make Online-Only -> rejected (never silently dehydrates entire root)
    assert!(matches!(
        plan_smart_offline_action(&box_root_path, &roots, false, true, false, true),
        SmartOfflineAction::Rejected {
            code: "top_level_root",
            ..
        }
    ));

    // 4. Symlink or missing path inside ActiveTwoWay + Make Online-Only -> rejected
    assert!(matches!(
        plan_smart_offline_action(&box_root_path.join("sym"), &roots, false, false, true, true),
        SmartOfflineAction::Rejected {
            code: "invalid_path",
            ..
        }
    ));
    assert!(matches!(
        plan_smart_offline_action(
            &box_root_path.join("missing"),
            &roots,
            false,
            false,
            false,
            false
        ),
        SmartOfflineAction::Rejected {
            code: "not_found",
            ..
        }
    ));

    // 5. BackupUploadOnly subfolder + Make Online-Only -> rejected
    assert!(matches!(
        plan_smart_offline_action(
            &backup_root_path.join("2026"),
            &roots,
            false,
            true,
            false,
            true
        ),
        SmartOfflineAction::Rejected {
            code: "unsupported_mode",
            ..
        }
    ));

    // 6. Carved-out OnlineOnly subfolder root + Always Keep Offline -> restores to native local sync
    assert_eq!(
        plan_smart_offline_action(&carved_oo_path, &roots, true, true, false, true),
        SmartOfflineAction::RestoreSubtreeToLocal
    );

    // 7. File or subfolder inside carved-out OnlineOnly + Always Keep Offline -> pins just that item
    assert_eq!(
        plan_smart_offline_action(
            &carved_oo_path.join("clip.mp4"),
            &roots,
            true,
            false,
            false,
            true
        ),
        SmartOfflineAction::SetPinned { pinned: true }
    );

    // 8. Carved-out OnlineOnly subfolder root + Make Online-Only -> unpins any pinned items inside
    assert_eq!(
        plan_smart_offline_action(&carved_oo_path, &roots, false, true, false, true),
        SmartOfflineAction::SetPinned { pinned: false }
    );

    // 9. Standalone OnlineOnly root (no enclosing local parent) + Always Keep Offline -> pins offline
    assert_eq!(
        plan_smart_offline_action(&standalone_oo_path, &roots, true, true, false, true),
        SmartOfflineAction::SetPinned { pinned: true }
    );

    // 10. Regular synced subfolder + Always Keep Offline -> informative AlreadyOffline
    assert_eq!(
        plan_smart_offline_action(
            &box_root_path.join("Projects"),
            &roots,
            true,
            true,
            false,
            true
        ),
        SmartOfflineAction::AlreadyOffline {
            root_name: "Box".to_string()
        }
    );

    // 11. Selective-sync excluded subfolder + Always Keep Offline -> clear rejection
    assert!(matches!(
        plan_smart_offline_action(
            &box_root_path.join("SkippedDir/sub"),
            &roots,
            true,
            true,
            false,
            true
        ),
        SmartOfflineAction::Rejected {
            code: "excluded_subtree",
            ..
        }
    ));

    // 12. Path outside all sync roots -> clear rejection
    assert!(matches!(
        plan_smart_offline_action(
            &tmp.path().join("Outside"),
            &roots,
            false,
            true,
            false,
            true
        ),
        SmartOfflineAction::Rejected {
            code: "not_in_sync_root",
            ..
        }
    ));
}

#[test]
fn test_summarize_pin_batch_notification_and_friendly_errors() {
    let (t1, b1, u1) = summarize_pin_batch_notification(
        false,
        &["'Archive' is now Online-Only (0 B).".to_string()],
        &[],
        &[],
    );
    assert_eq!(t1, "Made Online-Only");
    assert!(b1.contains("Archive"));
    assert_eq!(u1, NotificationUrgency::Normal);

    let (t2, b2, u2) = summarize_pin_batch_notification(
        true,
        &[],
        &["'Docs' is already kept offline inside 'Box'.".to_string()],
        &[],
    );
    assert_eq!(t2, "Already Kept Offline");
    assert!(b2.contains("Docs"));
    assert_eq!(u2, NotificationUrgency::Low);

    let (t3, b3, _) = summarize_pin_batch_notification(
        false,
        &["'A' is now Online-Only (0 B).".to_string()],
        &[],
        &["'notes.txt' is a single file".to_string()],
    );
    assert_eq!(t3, "Make Online-Only Partially Completed");
    assert!(b3.contains("Updated 1 item(s), but 1 failed"));

    assert!(
        format_friendly_daemon_error("paused", "raw", "Archive").contains("OpenBoxSync is paused")
    );
    assert!(format_friendly_daemon_error(
        "invalid_path",
        "Cannot convert 'X' to Online-Only because it overlaps existing sync root 'Y'",
        "Parent"
    )
    .contains("already contains an Online-Only subfolder"));
    assert!(
        format_dirty_blocked_message("Archive", &["draft.docx".to_string()], false)
            .contains("1 unsynced local file (draft.docx)")
    );
}

#[test]
fn test_cli_parses_six_item_menu_commands_leading_hyphens_and_ui_targets() {
    let p_unsync = Cli::try_parse_from([
        "openboxsync",
        "unsync",
        "--notify",
        "--",
        "-draft 2026.pdf",
        "file:///tmp/My%20Box/Notes",
    ])
    .unwrap();
    let Some(Commands::Unsync(unsync_args)) = p_unsync.command else {
        panic!("expected Unsync");
    };
    assert!(unsync_args.notify);
    assert!(!unsync_args.yes);
    assert_eq!(
        unsync_args.paths,
        vec!["-draft 2026.pdf", "file:///tmp/My%20Box/Notes"]
    );

    let p_refresh =
        Cli::try_parse_from(["openboxsync", "refresh", "--notify", "--", "-folder"]).unwrap();
    let Some(Commands::Refresh(ref_args)) = p_refresh.command else {
        panic!("expected Refresh");
    };
    assert!(ref_args.notify);
    assert_eq!(ref_args.paths, vec!["-folder"]);

    let p_cloud = Cli::try_parse_from([
        "openboxsync",
        "cloud-here",
        "/tmp/Box",
        "--keep-online-only",
        "Archive 2025",
    ])
    .unwrap();
    let Some(Commands::CloudHere(ch_args)) = p_cloud.command else {
        panic!("expected CloudHere");
    };
    assert_eq!(ch_args.dir.as_deref(), Some("/tmp/Box"));
    assert_eq!(ch_args.keep_online_only.as_deref(), Some("Archive 2025"));

    let p_ui_folders =
        Cli::try_parse_from(["openboxsync", "--ui", "--folders", "--", "-Project #1"]).unwrap();
    assert!(p_ui_folders.has_explicit_ui_flag());
    assert_eq!(p_ui_folders.effective_ui_target_raw(), Some("-Project #1"));

    let p_ui_cloud =
        Cli::try_parse_from(["openboxsync", "--cloud-here", "file:///tmp/Box/Team%20Docs"])
            .unwrap();
    assert!(p_ui_cloud.has_explicit_ui_flag());
    assert!(p_ui_cloud.cloud_here);
    assert_eq!(
        p_ui_cloud.effective_ui_target_raw(),
        Some("file:///tmp/Box/Team%20Docs")
    );
}

#[test]
fn test_async_main_future_fits_comfortably_within_windows_1mib_stack() {
    let cli = Cli::try_parse_from(["openboxsync"]).unwrap();
    let paths = AppPaths::from_root(std::path::PathBuf::from("/tmp/openboxsync-stack-test"));
    let fut = async_main(
        cli,
        paths,
        false,
        false,
        openboxsync_core::logging::LogFormat::Compact,
    );
    let fut_bytes = std::mem::size_of_val(&fut);
    assert!(
        fut_bytes < 32 * 1024,
        "async_main() future grew to {fut_bytes} bytes (>= 32 KiB); keep subcommand futures boxed via Box::pin to prevent Windows 1 MiB stack overflows"
    );
}

#[test]
fn test_format_public_root_scan_status_distinguishes_active_partial_and_queued_roots() {
    let completed = SystemBackupRootSummary {
        name: "etc".to_string(),
        sync_mode: SyncMode::BackupUploadOnly,
        enabled: true,
        tracked_items: 2462,
        last_full_scan_at: Some("2026-12-17T02:31:19Z".to_string()),
        scan_priority: openboxsync_core::db::RootScanPriority::High,
    };
    let active = SystemBackupRootSummary {
        name: "data0".to_string(),
        sync_mode: SyncMode::BackupUploadOnly,
        enabled: true,
        tracked_items: 269_443,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
    };
    let queued_unstarted = SystemBackupRootSummary {
        name: "data1".to_string(),
        sync_mode: SyncMode::BackupUploadOnly,
        enabled: true,
        tracked_items: 0,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Low,
    };
    let yielded_partial = SystemBackupRootSummary {
        name: "archive".to_string(),
        sync_mode: SyncMode::BackupUploadOnly,
        enabled: true,
        tracked_items: 500,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
    };
    let paused_cb = SystemBackupRootSummary {
        name: "home".to_string(),
        sync_mode: SyncMode::BackupUploadOnly,
        enabled: true,
        tracked_items: 1200,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::High,
    };
    let pub_status = SystemBackupPublicStatus {
        version: Some("0.6.6".to_string()),
        pid: 1,
        uptime_secs: 60,
        phase: DaemonPhase::Syncing,
        paused: false,
        roots: vec![
            completed.clone(),
            active.clone(),
            queued_unstarted.clone(),
            yielded_partial.clone(),
            paused_cb.clone(),
        ],
        fast_in_flight: 8,
        heavy_in_flight: 0,
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings_count: 0,
        active_root: Some("data0".to_string()),
        active_stage: Some("uploading_files".to_string()),
        progress_done: Some(10),
        progress_total: Some(100),
        active_unit_completed: Some(3),
        active_unit_total: Some(6),
        active_unit_name: Some("git_repo".to_string()),
        active_unit_uploads: Some(720_600),
        rejected_uploads_by_reason: None,
        warning_categories: None,
        open_alert_incidents_by_kind: None,
        queued_operations_count: 1,
        api_requests_total: None,
        api_rate_limited_total: None,
        api_retries_total: None,
        upload_bytes_total: None,
        upload_bytes_per_sec: None,
        upload_pacing_interval_ms: None,
        upload_pacing_multi_host: None,
        pause_reason: None,
        alert_email_verified: Some(true),
        open_alert_incidents: 0,
        unsnoozed_alert_incidents: Some(0),
        circuit_breaker_root: Some("home".to_string()),
        circuit_breaker_deletes: Some(60),
        circuit_breaker_limit: Some(50),
        circuit_breaker_paused_roots: vec!["home".to_string()],
        waiting_folders: 0,
        disk_health: None,
        max_upload_size_bytes: None,
        backed_up_files_total: None,
        backed_up_bytes_total: None,
        pending_items_by_state: None,
        last_sync_at: None,
        updated_at: "2026-12-17T17:20:00Z".to_string(),
    };

    assert_eq!(
        format_public_root_scan_status(&pub_status, &completed),
        "2026-12-17T02:31:19Z"
    );
    assert_eq!(
        format_public_root_scan_status(&pub_status, &active),
        "in progress"
    );
    assert_eq!(
        format_public_root_scan_status(&pub_status, &queued_unstarted),
        "queued (not started)"
    );
    assert_eq!(
        format_public_root_scan_status(&pub_status, &yielded_partial),
        "partial (queued)"
    );
    assert_eq!(
        format_public_root_scan_status(&pub_status, &paused_cb),
        "paused (safety guard)"
    );
    assert_eq!(
        format_public_active_unit_progress(&pub_status),
        " [3/6 folders · 720.6k in git_repo]"
    );

    // Verify `offline_root_summary` populates configured scan priority, backup delete policy,
    // and active large-folder checkpoint progress.
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root = store
        .insert_sync_root(&openboxsync_core::db::NewSyncRoot {
            box_folder_id: "b-1".to_string(),
            name: "data1".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("data1").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "u-1".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    store
        .set_root_scan_priority(root.id, openboxsync_core::db::RootScanPriority::Low)
        .unwrap();
    store
        .set_root_backup_delete_policy(
            root.id,
            openboxsync_core::db::BackupDeletePolicy::MirrorUnlimited,
        )
        .unwrap();
    store
        .set_meta(
            &openboxsync_core::reconciler::backup_checkpoint_meta_key(root.id),
            r#"{"completed_units":["a"],"started_at":"2026-12-20T00:00:00Z","total_units":9,"active_unit":"CalciumSignaling","active_unit_uploads":1080000}"#,
        )
        .unwrap();
    let summary = offline_root_summary(&store, &root);
    assert_eq!(
        summary.scan_priority,
        openboxsync_core::db::RootScanPriority::Low
    );
    assert_eq!(summary.backup_delete_policy.as_deref(), Some("unlimited"));
    assert_eq!(summary.oversized_file_policy.as_deref(), Some("skip"));
    assert_eq!(summary.incompatible_name_policy.as_deref(), Some("skip"));
    let bp = summary.backup_progress.expect("expected backup_progress");
    assert_eq!(bp.completed_units, 1);
    assert_eq!(bp.total_units, Some(9));
    assert_eq!(bp.active_unit.as_deref(), Some("CalciumSignaling"));
    assert_eq!(bp.active_unit_uploads, 1_080_000);
}

#[tokio::test]
async fn test_roots_set_delete_policy_all_and_unlimited_updates_backup_roots_only() {
    use openboxsync_core::db::{BackupDeletePolicy, NewSyncRoot};
    use openboxsync_core::ipc::{
        load_circuit_breaker_reports, save_circuit_breaker_report, CircuitBreakerFolderSummary,
        CircuitBreakerReport,
    };

    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();

    let b1 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-b1".to_string(),
            name: "home".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("home").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-b1".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let b2 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-b2".to_string(),
            name: "data0".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("data0").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-b2".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let tw = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-tw".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: tmp.path().join("Box").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-tw".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    // Seed an active circuit breaker on `home` (#1).
    save_circuit_breaker_report(
        &store,
        &CircuitBreakerReport {
            sync_root_id: b1.id,
            root_name: "home".to_string(),
            local_root_path: b1.local_path.clone(),
            detected_file_deletes: 2172,
            already_deleted_before_trip: 1629,
            total_bytes: 3_500_000,
            limit: 2000,
            tripped_at: "2026-12-17T20:12:10Z".to_string(),
            topmost_missing_prefixes: vec!["alice/.claude".to_string()],
            folder_summaries: vec![CircuitBreakerFolderSummary {
                folder_path: "alice/.claude".to_string(),
                file_count: 2172,
                total_bytes: 3_500_000,
            }],
            sample_paths: vec!["alice/.claude/plugins/.trash/x".to_string()],
        },
    )
    .unwrap();
    drop(store);

    // `roots set-delete-policy all unlimited` updates every BackupUploadOnly root, leaves
    // ActiveTwoWay untouched, and auto-clears the paused circuit breaker!
    run_roots_command(
        &paths,
        false,
        "https://api.box.com/2.0",
        "https://upload.box.com/api/2.0",
        RootsCommandArgs {
            action: RootsSubcommand::SetDeletePolicy(RootsSetDeletePolicyArgs {
                root: "all".to_string(),
                policy: "unlimited".to_string(),
                json: true,
            }),
        },
    )
    .await
    .unwrap();

    let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();
    assert_eq!(
        store.get_root_backup_delete_policy(b1.id).unwrap(),
        BackupDeletePolicy::MirrorUnlimited
    );
    assert_eq!(
        store.get_root_backup_delete_policy(b2.id).unwrap(),
        BackupDeletePolicy::MirrorUnlimited
    );
    assert_eq!(
        store.get_root_backup_delete_policy(tw.id).unwrap(),
        BackupDeletePolicy::MirrorWithGuard
    );
    assert!(load_circuit_breaker_reports(&store).is_empty());
    drop(store);

    // Restoring `all smart` flips every backup root back cleanly.
    run_roots_command(
        &paths,
        false,
        "https://api.box.com/2.0",
        "https://upload.box.com/api/2.0",
        RootsCommandArgs {
            action: RootsSubcommand::SetDeletePolicy(RootsSetDeletePolicyArgs {
                root: "all".to_string(),
                policy: "smart".to_string(),
                json: false,
            }),
        },
    )
    .await
    .unwrap();

    let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();
    assert_eq!(
        store.get_root_backup_delete_policy(b1.id).unwrap(),
        BackupDeletePolicy::smart_default()
    );
    assert_eq!(
        store.get_root_backup_delete_policy(b2.id).unwrap(),
        BackupDeletePolicy::smart_default()
    );
}
