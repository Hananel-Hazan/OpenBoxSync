//! Integration tests for cross-platform self-update + rollback, versioned non-secret settings
//! export & dry-run import, privacy-scrubbed diagnostic `.zip` bundles, and searchable activity
//! history + targeted failed-item retries.

use async_trait::async_trait;
use chrono::Utc;
use openboxsync_core::alerts::{
    save_alert_email_config, AlertEmailConfig, AlertIncidentKind, AlertIncidentUpdate,
    AlertTransportConfig, SmtpConfig, SmtpProviderPreset, SmtpSecurityMode,
};
use openboxsync_core::archive::{build_tar_gz_bytes, build_zip_bytes, read_zip_entries};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{
    ActivityHistoryFilter, ActivityHistorySource, ActivityLevel, ExclusionRuleType, ItemType,
    NewActivityEntry, NewRejectedUpload, StateStore, SyncMode, TransferRuntimeSettings,
    UploadRejectionReason,
};
use openboxsync_core::ipc::{
    AppConfigSnapshot, ConfigImportIssueSeverity, ConfigImportRootAction, IpcClient, IpcPayload,
    IpcRequest, IpcResponse, NotificationMode,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_core::updater::{
    check_for_updates_for_kind, download_verify_and_swap_binary, sha256_hex,
    sibling_prev_appimage_path, verify_pe_header, verify_post_swap_or_rollback, TargetArch,
    UpdateInstallKind, UpdaterConfig,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearer"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("test-access-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("test-access-token-refreshed".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn build_synthetic_elf64_binary(arch: TargetArch, payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // 64-bit
    buf[5] = 1; // little-endian
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&arch.elf_e_machine().to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn build_synthetic_pe64_binary(arch: TargetArch, payload: &[u8]) -> Vec<u8> {
    let pe_offset: u32 = 0x80;
    let mut buf = vec![0u8; (pe_offset as usize) + 64];
    buf[0..2].copy_from_slice(b"MZ");
    buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());
    let off = pe_offset as usize;
    buf[off..off + 4].copy_from_slice(b"PE\0\0");
    buf[off + 4..off + 6].copy_from_slice(&arch.pe_machine().to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn make_test_daemon_config(
    paths: AppPaths,
    real_home: RealUserHome,
    api_base: &str,
) -> DaemonConfig {
    let env = StartupEnvironment {
        app_paths: paths.clone(),
        real_user_home: real_home,
        machine_id: "test-machine-ops-4b".to_string(),
        mount_table: MountTable::default(),
        current_exec: Some(PathBuf::from("/opt/OpenBoxSync-x86_64.AppImage")),
        now: Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    };
    let mut cfg = DaemonConfig::new(paths, env);
    cfg.api_base_url = api_base.to_string();
    cfg.upload_base_url = api_base.to_string();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.use_live_mount_table = false;
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.spawn_relaunch_after_shutdown = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg
}

/// Box has nothing new to tell: every start asks for the changes it may have missed.
async fn mock_no_box_changes(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "777",
            "entries": []
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn test_headless_tarball_and_windows_zip_self_update_and_automatic_rollback() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();

    let server = MockServer::start().await;
    let base_uri = server.uri();

    // 1. Headless Linux `.tar.gz` update + broken post-swap automatic rollback
    let arch = TargetArch::current().unwrap_or(TargetArch::X86_64);
    let hl_asset = arch.expected_asset_name_for_kind(UpdateInstallKind::LinuxHeadlessTarball);
    let old_hl_bytes = build_synthetic_elf64_binary(arch, b"OLD_HEADLESS_V0_5_24");
    let new_hl_bytes = build_synthetic_elf64_binary(arch, b"NEW_HEADLESS_V0_6_0");
    let tar_gz_bytes = build_tar_gz_bytes(&[(
        &format!(
            "openboxsync-headless-{}/openboxsync",
            match arch {
                TargetArch::X86_64 => "x86_64",
                TargetArch::Aarch64 => "aarch64",
            }
        ),
        new_hl_bytes.as_slice(),
    )])
    .unwrap();
    let hl_sha = sha256_hex(&tar_gz_bytes);

    // 2. Windows portable `.zip` update + PE32+ verification + rollback
    let win_asset =
        TargetArch::X86_64.expected_asset_name_for_kind(UpdateInstallKind::WindowsPortableZip);
    let old_win_bytes = build_synthetic_pe64_binary(TargetArch::X86_64, b"OLD_WIN_V0_5_24");
    let new_win_bytes = build_synthetic_pe64_binary(TargetArch::X86_64, b"NEW_WIN_V0_6_0");
    let win_zip_bytes =
        build_zip_bytes(&[("OpenBoxSync-windows-x86_64/openboxsync.exe", &new_win_bytes)]).unwrap();
    let win_sha = sha256_hex(&win_zip_bytes);

    let release_json = json!({
        "tag_name": "v0.6.0",
        "html_url": "https://example.invalid/releases/v0.6.0",
        "body": "Cross-platform updater test release",
        "draft": false,
        "prerelease": false,
        "assets": [
            {
                "name": hl_asset,
                "browser_download_url": format!("{base_uri}/dl/{hl_asset}"),
                "size": tar_gz_bytes.len(),
                "digest": format!("sha256:{hl_sha}")
            },
            {
                "name": win_asset,
                "browser_download_url": format!("{base_uri}/dl/{win_asset}"),
                "size": win_zip_bytes.len(),
                "digest": format!("sha256:{win_sha}")
            }
        ]
    });

    Mock::given(method("GET"))
        .and(path("/repos/OpenBoxSync/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&release_json))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/dl/{hl_asset}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tar_gz_bytes.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/dl/{win_asset}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(win_zip_bytes.clone()))
        .mount(&server)
        .await;

    let hl_dir = tmp.path().join("headless-bin");
    fs::create_dir_all(&hl_dir).unwrap();
    let hl_target = hl_dir.join("openboxsync");
    fs::write(&hl_target, &old_hl_bytes).unwrap();

    let hl_cfg = UpdaterConfig {
        release_api_url: format!("{base_uri}/repos/OpenBoxSync/releases/latest"),
        check_interval: Duration::from_secs(3600),
        request_timeout: Duration::from_secs(10),
        download_timeout: Duration::from_secs(10),
        arch: Some(arch),
        require_appimage_magic: true,
        run_smoke_check_before_swap: false,
    };

    let hl_status = check_for_updates_for_kind(
        &store,
        &hl_cfg,
        "0.5.24",
        Some(&hl_target),
        UpdateInstallKind::LinuxHeadlessTarball,
        true,
    )
    .await
    .unwrap();
    assert!(hl_status.update_available);
    let hl_release = hl_status.available_release.unwrap();
    assert_eq!(hl_release.asset_name, hl_asset);

    let outcome = download_verify_and_swap_binary(
        &hl_cfg,
        &hl_release,
        "0.5.24",
        &hl_target,
        UpdateInstallKind::LinuxHeadlessTarball,
    )
    .await
    .unwrap();
    assert_eq!(outcome.new_version, "0.6.0");
    assert_eq!(fs::read(&hl_target).unwrap(), new_hl_bytes);
    let hl_prev = sibling_prev_appimage_path(&hl_target);
    assert!(
        hl_prev.is_file(),
        ".prev rollback backup must exist right after swap"
    );

    // Simulate broken post-start health check -> automatic rollback restores previous bytes & cleans up.
    let rb_err = verify_post_swap_or_rollback(&hl_target, |_| {
        Err("simulated crash during post-start IPC health check".to_string())
    })
    .unwrap_err();
    assert!(
        rb_err.to_string().contains("automatically rolled back"),
        "expected rollback message, got: {rb_err}"
    );
    assert_eq!(
        fs::read(&hl_target).unwrap(),
        old_hl_bytes,
        "target binary must be byte-for-byte restored after rollback"
    );
    assert!(
        !hl_prev.exists(),
        ".prev backup should be consumed on rollback"
    );
    let hl_entries: Vec<_> = fs::read_dir(&hl_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(hl_entries, vec!["openboxsync".to_string()]);

    // Now test Windows portable `.zip` swap, PE header verification, and automatic rollback.
    let win_dir = tmp.path().join("win-bin");
    fs::create_dir_all(&win_dir).unwrap();
    let win_target = win_dir.join("openboxsync.exe");
    fs::write(&win_target, &old_win_bytes).unwrap();
    verify_pe_header(&win_target, TargetArch::X86_64).unwrap();

    let win_cfg = UpdaterConfig {
        arch: Some(TargetArch::X86_64),
        ..hl_cfg
    };
    let win_status = check_for_updates_for_kind(
        &store,
        &win_cfg,
        "0.5.24",
        Some(&win_target),
        UpdateInstallKind::WindowsPortableZip,
        true,
    )
    .await
    .unwrap();
    assert!(win_status.update_available);
    let win_release = win_status.available_release.unwrap();
    assert_eq!(win_release.asset_name, win_asset);

    let win_outcome = download_verify_and_swap_binary(
        &win_cfg,
        &win_release,
        "0.5.24",
        &win_target,
        UpdateInstallKind::WindowsPortableZip,
    )
    .await
    .unwrap();
    assert_eq!(win_outcome.new_version, "0.6.0");
    assert_eq!(fs::read(&win_target).unwrap(), new_win_bytes);
    verify_pe_header(&win_target, TargetArch::X86_64).unwrap();

    // Verify rollback restores Windows executable cleanly with zero leftover temps.
    let win_rb_err = verify_post_swap_or_rollback(&win_target, |_| {
        Err("simulated Windows startup failure".to_string())
    })
    .unwrap_err();
    assert!(win_rb_err.to_string().contains("automatically rolled back"));
    assert_eq!(fs::read(&win_target).unwrap(), old_win_bytes);
    let win_entries: Vec<_> = fs::read_dir(&win_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(win_entries, vec!["openboxsync.exe".to_string()]);
}

#[tokio::test]
async fn test_config_export_and_dry_run_import_validation_and_zero_secrets() {
    let tmp = TempDir::new().unwrap();
    let src_paths = AppPaths::from_root(tmp.path().join("src-state"));
    src_paths.ensure_dirs().unwrap();
    let src_store = StateStore::open_in_app_paths(&src_paths).unwrap();

    // Seed auth secrets, alert email secrets, preferences, ignore rules, and two sync roots.
    fs::write(
        src_paths.oauth_tokens_path(),
        r#"{"access_token":"secret_oauth_access_xyz","refresh_token":"secret_oauth_refresh_xyz"}"#,
    )
    .unwrap();
    fs::write(
        src_paths.ccg_config_path(),
        r#"{"client_id":"cid","client_secret":"secret_ccg_client_xyz"}"#,
    )
    .unwrap();
    let alert_cfg = AlertEmailConfig {
        enabled: true,
        recipients: vec!["admin@corp.example".to_string()],
        from_address: "alerts@corp.example".to_string(),
        from_name: Some("OpenBoxSync".to_string()),
        transport: AlertTransportConfig::Smtp(SmtpConfig {
            preset: SmtpProviderPreset::Custom,
            host: "smtp.corp.example".to_string(),
            port: 587,
            security: SmtpSecurityMode::StartTls,
            username: Some("smtp-user@corp.example".to_string()),
            password: Some("SuperSecretSmtpPass_4B!".to_string()),
        }),
        reminder_interval_secs: 86_400,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: Default::default(),
        verified: true,
        verified_at: Some("2026-12-14T00:00:00Z".to_string()),
        verified_transport_fingerprint: Some("fp123".to_string()),
        recipient_verifications: BTreeMap::new(),
        pending_challenges: BTreeMap::new(),
    };
    save_alert_email_config(&src_paths, &alert_cfg).unwrap();

    src_store.set_initialized(true).unwrap();
    src_store.set_machine_id("test-machine-ops-4b").unwrap();
    src_store
        .set_notification_mode_meta(NotificationMode::QuietTrayOnly)
        .unwrap();
    src_store
        .set_transfer_runtime_settings(&TransferRuntimeSettings {
            max_upload_kbps: 2048,
            max_download_kbps: 4096,
            low_freq_scan_interval_secs: 7200,
            pacing: Default::default(),
        })
        .unwrap();
    src_store
        .replace_global_ignore_rules(&["*.export_test_tmp".to_string()])
        .unwrap();

    let src_root_a = tmp.path().join("src-box-a");
    let src_root_b = tmp.path().join("src-box-b");
    fs::create_dir_all(&src_root_a).unwrap();
    fs::create_dir_all(&src_root_b).unwrap();
    let root_a = initialize_sync_root(
        &src_store,
        &MountTable::default(),
        "1001",
        "Projects",
        SyncMode::ActiveTwoWay,
        &src_root_a,
        None,
    )
    .unwrap();
    src_store
        .add_exclusion_rule(root_a.id, ExclusionRuleType::Glob, "*.bak")
        .unwrap();
    let _root_b = initialize_sync_root(
        &src_store,
        &MountTable::default(),
        "1002",
        "Archive",
        SyncMode::LowFreqClone,
        &src_root_b,
        None,
    )
    .unwrap();

    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let api_server = MockServer::start().await;
    let src_daemon = start_daemon(make_test_daemon_config(
        src_paths.clone(),
        real_home.clone(),
        &api_server.uri(),
    ))
    .await
    .unwrap();

    // 1. Export via live IPC and verify ZERO secrets appear in JSON.
    let exported: AppConfigSnapshot =
        match IpcClient::send(&src_daemon.socket_path, &IpcRequest::ExportConfigSnapshot)
            .await
            .unwrap()
        {
            IpcResponse::Ok(IpcPayload::ConfigSnapshot(s)) => *s,
            other => panic!("expected ConfigSnapshot, got {other:?}"),
        };
    let exported_json = serde_json::to_string_pretty(&exported).unwrap();
    for secret in [
        "secret_oauth_access_xyz",
        "secret_oauth_refresh_xyz",
        "secret_ccg_client_xyz",
        "SuperSecretSmtpPass_4B!",
        "admin@corp.example",
        &root_a.root_marker_uuid,
        "test-machine-ops-4b",
    ] {
        assert!(
            !exported_json.contains(secret),
            "exported config profile leaked forbidden secret `{secret}`:\n{exported_json}"
        );
    }
    src_daemon.shutdown();
    src_daemon.wait().await;

    // 2. Import into a fresh destination daemon: test invalid dry-run first!
    let dst_paths = AppPaths::from_root(tmp.path().join("dst-state"));
    dst_paths.ensure_dirs().unwrap();
    let dst_init_store = StateStore::open_in_app_paths(&dst_paths).unwrap();
    dst_init_store.set_initialized(true).unwrap();
    dst_init_store
        .set_machine_id("test-machine-ops-4b")
        .unwrap();
    drop(dst_init_store);
    let dst_daemon = start_daemon(make_test_daemon_config(
        dst_paths.clone(),
        real_home.clone(),
        &api_server.uri(),
    ))
    .await
    .unwrap();

    let mut invalid_snap = exported.clone();
    // Make root 1 overlap root 0 AND make root 0 point under a missing parent directory!
    let missing_parent_root = tmp.path().join("does-not-exist-parent").join("Projects");
    invalid_snap.roots[0].local_path = missing_parent_root.display().to_string();
    invalid_snap.roots[1].local_path = missing_parent_root.join("Nested").display().to_string();

    let bad_report = match IpcClient::send(
        &dst_daemon.socket_path,
        &IpcRequest::ImportConfigSnapshot {
            snapshot: Box::new(invalid_snap),
            dry_run: true,
            include_roots: true,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::ConfigImportReport(r)) => *r,
        other => panic!("expected ConfigImportReport, got {other:?}"),
    };
    assert!(!bad_report.valid);
    assert!(!bad_report.applied);
    assert!(bad_report.issues.iter().any(|i| {
        i.severity == ConfigImportIssueSeverity::Error && i.code == "missing_parent_directory"
    }));
    // Confirm ZERO SQLite mutations occurred.
    let dst_store = StateStore::open_in_app_paths(&dst_paths).unwrap();
    assert!(dst_store.list_sync_roots().unwrap().is_empty());
    assert_eq!(
        dst_store
            .transfer_runtime_settings()
            .unwrap()
            .max_upload_kbps,
        0
    );

    // 3. Valid dry-run: valid == true, applied == false, ZERO SQLite writes.
    let mut valid_snap = exported.clone();
    let dst_root_a = tmp.path().join("dst-box-a");
    let dst_root_b = tmp.path().join("dst-box-b");
    valid_snap.roots[0].local_path = dst_root_a.display().to_string();
    valid_snap.roots[1].local_path = dst_root_b.display().to_string();

    let dry_report = match IpcClient::send(
        &dst_daemon.socket_path,
        &IpcRequest::ImportConfigSnapshot {
            snapshot: Box::new(valid_snap.clone()),
            dry_run: true,
            include_roots: true,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::ConfigImportReport(r)) => *r,
        other => panic!("expected ConfigImportReport, got {other:?}"),
    };
    assert!(dry_report.valid, "issues: {:?}", dry_report.issues);
    assert!(!dry_report.applied);
    assert_eq!(dry_report.root_plans.len(), 2);
    assert_eq!(
        dry_report.root_plans[0].action,
        ConfigImportRootAction::CreateNew
    );
    assert!(dst_store.list_sync_roots().unwrap().is_empty());

    // 4. Live import: applies preferences, ignore patterns, and roots with fresh marker UUIDs.
    let applied_report = match IpcClient::send(
        &dst_daemon.socket_path,
        &IpcRequest::ImportConfigSnapshot {
            snapshot: Box::new(valid_snap),
            dry_run: false,
            include_roots: true,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::ConfigImportReport(r)) => *r,
        other => panic!("expected ConfigImportReport, got {other:?}"),
    };
    assert!(applied_report.valid);
    assert!(applied_report.applied);
    assert_eq!(applied_report.roots_created, 2);

    let imported_roots = dst_store.list_sync_roots().unwrap();
    assert_eq!(imported_roots.len(), 2);
    let imp_a = imported_roots
        .iter()
        .find(|r| r.box_folder_id == "1001")
        .unwrap();
    assert_ne!(
        imp_a.root_marker_uuid, root_a.root_marker_uuid,
        "imported root must generate a fresh local marker UUID"
    );
    let imp_excl = dst_store.list_exclusion_rules(imp_a.id).unwrap();
    assert_eq!(imp_excl.len(), 1);
    assert_eq!(imp_excl[0].pattern, "*.bak");
    assert_eq!(
        dst_store
            .transfer_runtime_settings()
            .unwrap()
            .max_upload_kbps,
        2048
    );
    assert_eq!(
        dst_store.notification_mode().unwrap(),
        NotificationMode::QuietTrayOnly
    );

    dst_daemon.shutdown();
    dst_daemon.wait().await;
}

#[tokio::test]
async fn test_diagnostic_bundle_zip_redacts_all_secrets_emails_urls_and_private_filenames() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("diag-state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("test-machine-ops-4b").unwrap();

    let private_root_dir = tmp.path().join("Taxes_Private_2026");
    fs::create_dir_all(&private_root_dir).unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "2001",
        "Taxes_Private_2026",
        SyncMode::ActiveTwoWay,
        &private_root_dir,
        None,
    )
    .unwrap();

    let alert_cfg = AlertEmailConfig {
        enabled: true,
        recipients: vec!["ceo.private@acme-corp.example".to_string()],
        from_address: "alerts@acme-corp.example".to_string(),
        from_name: None,
        transport: AlertTransportConfig::Smtp(SmtpConfig {
            preset: SmtpProviderPreset::Custom,
            host: "smtp.acme-corp.example".to_string(),
            port: 587,
            security: SmtpSecurityMode::StartTls,
            username: Some("mailer@acme-corp.example".to_string()),
            password: Some("UltraSecretSmtpPass_98765".to_string()),
        }),
        reminder_interval_secs: 86_400,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: Default::default(),
        verified: true,
        verified_at: Some("2026-12-14T00:00:00Z".to_string()),
        verified_transport_fingerprint: None,
        recipient_verifications: BTreeMap::new(),
        pending_challenges: BTreeMap::new(),
    };
    save_alert_email_config(&paths, &alert_cfg).unwrap();

    // Seed rotating log files packed with tokens, passwords, signed URLs, emails, and private filenames.
    let log_payload = format!(
        "2026-12-14T12:00:00Z INFO Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig123\n\
         2026-12-14T12:00:01Z WARN {{\"refresh_token\": \"rt_super_secret_token_999\"}} smtp=UltraSecretSmtpPass_98765\n\
         2026-12-14T12:00:02Z ERROR download failed url=https://dl.boxcloud.com/d/1/signed-secret-path?access_token=tok123&sig=abc\n\
         2026-12-14T12:00:03Z WARN alert email failed for ceo.private@acme-corp.example and bob@internal.example\n\
         2026-12-14T12:00:04Z WARN upload error at {}/2026/W2_Confidential_Payroll.pdf rel_path=\"HR/Executive_Compensation_2026.xlsx\"\n",
        private_root_dir.display()
    );
    fs::write(paths.log_file_path(), &log_payload).unwrap();
    fs::write(
        paths.log_backup_path(),
        "2026-12-13T10:00:00Z INFO rotated log bob@internal.example\n",
    )
    .unwrap();

    // Seed an open alert incident & rejected upload mentioning sensitive strings.
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                AlertIncidentKind::RejectedUploads.root_key(root.id),
                AlertIncidentKind::RejectedUploads,
                Some(root.id),
                format!(
                    "Upload rejected at {}/2026/W2_Confidential_Payroll.pdf",
                    private_root_dir.display()
                ),
                "Email ceo.private@acme-corp.example".to_string(),
            ),
            Utc::now(),
        )
        .unwrap();

    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let api_server = MockServer::start().await;
    let daemon = start_daemon(make_test_daemon_config(
        paths.clone(),
        real_home,
        &api_server.uri(),
    ))
    .await
    .unwrap();

    // 1. Export WITH `--include-perf`
    let zip_with_perf = tmp.path().join("diag-with-perf.zip");
    let report = match IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::ExportDiagnosticBundle {
            output_path: zip_with_perf.display().to_string(),
            include_perf: true,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::DiagnosticBundleExported(r)) => r,
        other => panic!("expected DiagnosticBundleExported, got {other:?}"),
    };
    assert!(report.include_perf);
    assert!(report.bytes_written > 0);

    let zip_bytes = fs::read(&zip_with_perf).unwrap();
    let entries = read_zip_entries(&zip_bytes, 16 * 1024 * 1024).unwrap();
    let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
    for expected_file in [
        "manifest.json",
        "system_info.json",
        "daemon_status.json",
        "sqlite_stats.json",
        "alert_health.json",
        "perf_telemetry.json",
        "logs/openboxsync.log",
        "logs/openboxsync.log.1",
    ] {
        assert!(
            names.contains(&expected_file),
            "missing expected zip entry `{expected_file}`; got {names:?}"
        );
    }

    // Verify sqlite_stats.json reports quick_check_ok == true.
    let sqlite_json: serde_json::Value = serde_json::from_slice(
        &entries
            .iter()
            .find(|(n, _)| n == "sqlite_stats.json")
            .unwrap()
            .1,
    )
    .unwrap();
    assert_eq!(sqlite_json["quick_check_ok"], json!(true));

    // Scan EVERY entry in the bundle for zero secret / PII / private filename leaks!
    let forbidden = [
        "eyJhbGciOiJIUzI1NiJ9",
        "rt_super_secret_token_999",
        "UltraSecretSmtpPass_98765",
        "signed-secret-path",
        "ceo.private@acme-corp.example",
        "alerts@acme-corp.example",
        "bob@internal.example",
        "W2_Confidential_Payroll.pdf",
        "Executive_Compensation_2026.xlsx",
        "Taxes_Private_2026",
    ];
    for (name, bytes) in &entries {
        let text = String::from_utf8_lossy(bytes);
        for needle in forbidden {
            assert!(
                !text.contains(needle),
                "diagnostic bundle entry `{name}` leaked forbidden text `{needle}`:\n{text}"
            );
        }
    }

    // 2. Export WITHOUT `--include-perf` omits `perf_telemetry.json`.
    let zip_no_perf = tmp.path().join("diag-no-perf.zip");
    match IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::ExportDiagnosticBundle {
            output_path: zip_no_perf.display().to_string(),
            include_perf: false,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::DiagnosticBundleExported(r)) => {
            assert!(!r.include_perf);
            assert!(!r.included_files.iter().any(|f| f == "perf_telemetry.json"));
        }
        other => panic!("expected DiagnosticBundleExported, got {other:?}"),
    }

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_activity_history_filters_search_and_targeted_retry_without_full_recrawl() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("act-state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("test-machine-ops-4b").unwrap();
    store.set_event_stream_position("777").unwrap();

    let root_dir = tmp.path().join("WorkBox");
    fs::create_dir_all(&root_dir).unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::default(),
        "3001",
        "WorkBox",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    // Seed upload, download and skipped entries.
    store
        .log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "file_uploaded".to_string(),
            sync_root_id: Some(root.id),
            box_id: Some("f1".to_string()),
            rel_path: Some("docs/report.pdf".to_string()),
            message: "Uploaded docs/report.pdf".to_string(),
            details_json: None,
        })
        .unwrap();
    store
        .log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "file_downloaded".to_string(),
            sync_root_id: Some(root.id),
            box_id: Some("f2".to_string()),
            rel_path: Some("docs/manual.pdf".to_string()),
            message: "Downloaded docs/manual.pdf".to_string(),
            details_json: None,
        })
        .unwrap();
    store
        .log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "upload_skipped_local".to_string(),
            sync_root_id: Some(root.id),
            box_id: None,
            rel_path: Some("build/temp.lock".to_string()),
            message: "Skipped locked local file build/temp.lock".to_string(),
            details_json: None,
        })
        .unwrap();
    // Synced completely before: only then is a start a comparison with the known state.
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();

    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let api_server = MockServer::start().await;
    mock_no_box_changes(&api_server).await;
    let cfg = make_test_daemon_config(paths.clone(), real_home, &api_server.uri());
    let daemon = start_daemon(cfg).await.unwrap();
    // The comparison every start begins with must not merge with the targeted retry below.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !store.list_pending_operations(1).unwrap().is_empty() {
        assert!(std::time::Instant::now() < deadline, "start did not settle");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Recorded only now: the comparison forgets upload problems of files that no longer exist.
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "bad/invoice.pdf".to_string(),
            item_type: ItemType::File,
            size: 1024,
            mtime_ns: 12345,
            reason: UploadRejectionReason::Forbidden,
            message: "Box rejected upload bad/invoice.pdf (403 Forbidden)".to_string(),
        })
        .unwrap();
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "naming/snap\\x2dtest.mount".to_string(),
            item_type: ItemType::File,
            size: 512,
            mtime_ns: 12346,
            reason: UploadRejectionReason::InvalidName,
            message: "Box forbids backslash in filename".to_string(),
        })
        .unwrap();
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "naming/videos".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns: 12347,
            reason: UploadRejectionReason::CaseCollision,
            message: "Sibling Videos differs only in letter case".to_string(),
        })
        .unwrap();
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                AlertIncidentKind::RejectedUploads.root_key(root.id),
                AlertIncidentKind::RejectedUploads,
                Some(root.id),
                "1 upload rejected on WorkBox".to_string(),
                "Check invalid filenames".to_string(),
            ),
            Utc::now(),
        )
        .unwrap();
    // Pause syncing so queued targeted retry ops stay inspectable in SQLite `pending_operations`!
    let _ = IpcClient::send(&daemon.socket_path, &IpcRequest::Pause)
        .await
        .unwrap();

    // 1. Query Uploads filter
    let up_snap = match IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::QueryActivityHistory {
            filter: ActivityHistoryFilter::Uploads,
            search: None,
            limit: 100,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::ActivityHistory(s)) => *s,
        other => panic!("expected ActivityHistory, got {other:?}"),
    };
    assert_eq!(up_snap.counts_uploads, 1);
    assert_eq!(up_snap.counts_downloads, 1);
    assert!(up_snap.counts_errors >= 2);
    assert_eq!(
        up_snap.counts_skipped, 3,
        "Skipped bucket must include upload_skipped_local + permanent InvalidName & CaseCollision skips"
    );
    assert_eq!(up_snap.items.len(), 1);
    assert_eq!(
        up_snap.items[0].rel_path.as_deref(),
        Some("docs/report.pdf")
    );

    // 2. Query Downloads filter
    let dl_snap = match IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::QueryActivityHistory {
            filter: ActivityHistoryFilter::Downloads,
            search: None,
            limit: 100,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::ActivityHistory(s)) => *s,
        other => panic!("expected ActivityHistory, got {other:?}"),
    };
    assert_eq!(dl_snap.items.len(), 1);
    assert_eq!(
        dl_snap.items[0].rel_path.as_deref(),
        Some("docs/manual.pdf")
    );

    // 3. Query Skipped filter
    let sk_snap = match IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::QueryActivityHistory {
            filter: ActivityHistoryFilter::Skipped,
            search: None,
            limit: 100,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::ActivityHistory(s)) => *s,
        other => panic!("expected ActivityHistory, got {other:?}"),
    };
    assert_eq!(sk_snap.items.len(), 3);
    assert!(sk_snap
        .items
        .iter()
        .any(|i| i.rel_path.as_deref() == Some("build/temp.lock")));
    let invalid_item = sk_snap
        .items
        .iter()
        .find(|i| i.rel_path.as_deref() == Some("naming/snap\\x2dtest.mount"))
        .expect("InvalidName must appear under Skipped filter");
    assert!(
        !invalid_item.retryable,
        "InvalidName naming skip must NOT be flagged as retryable"
    );
    let case_item = sk_snap
        .items
        .iter()
        .find(|i| i.rel_path.as_deref() == Some("naming/videos"))
        .expect("CaseCollision must appear under Skipped filter");
    assert!(
        !case_item.retryable,
        "CaseCollision naming skip must NOT be flagged as retryable"
    );

    // 4. Query Errors + search `"invoice"`
    let err_snap = match IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::QueryActivityHistory {
            filter: ActivityHistoryFilter::Errors,
            search: Some("invoice".to_string()),
            limit: 100,
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::ActivityHistory(s)) => *s,
        other => panic!("expected ActivityHistory, got {other:?}"),
    };
    assert!(!err_snap.items.is_empty());
    assert!(err_snap.items.iter().all(|i| {
        i.message.to_ascii_lowercase().contains("invoice")
            || i.rel_path
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains("invoice"))
    }));
    let rej_item = err_snap
        .items
        .iter()
        .find(|i| i.source == ActivityHistorySource::RejectedUpload)
        .expect("expected RejectedUpload item in filtered Errors search");
    assert_eq!(rej_item.rel_path.as_deref(), Some("bad/invoice.pdf"));
    assert!(rej_item.retryable);
    assert!(err_snap.retryable_failed_count >= 1);

    // 5. Trigger 1-click Retry Failed Items -> clears rejected_uploads & queues SCOPED LocalWatchSync only!
    let (retried_items, roots_queued) = match IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::RetryFailedItems {
            root_id: None,
            rel_paths: Vec::new(),
        },
    )
    .await
    .unwrap()
    {
        IpcResponse::Ok(IpcPayload::RetryFailedItemsResult {
            retried_items,
            roots_queued,
            ..
        }) => (retried_items, roots_queued),
        other => panic!("expected RetryFailedItemsResult, got {other:?}"),
    };
    assert_eq!(retried_items, 1);
    assert_eq!(roots_queued, 1);
    // Bulk retry must clear ONLY retryable rejected uploads (`Forbidden`) and leave permanent
    // naming skips (`InvalidName`, `CaseCollision`) untouched instead of pointlessly churning them.
    assert_eq!(store.count_rejected_uploads().unwrap(), 2);

    let pending_ops = store.list_pending_operations(100).unwrap();
    let watch_ops: Vec<_> = pending_ops
        .iter()
        .filter(|op| op.op_kind == "local_watch_sync")
        .collect();
    assert_eq!(
        watch_ops.len(),
        1,
        "expected exactly one targeted local_watch_sync op, got: {pending_ops:?}"
    );
    let payload_val: serde_json::Value = serde_json::from_str(&watch_ops[0].payload_json).unwrap();
    assert!(
        watch_ops[0].payload_json.contains("bad/invoice.pdf"),
        "targeted op must include `bad/invoice.pdf`: {}",
        watch_ops[0].payload_json
    );
    assert_ne!(
        payload_val["full_scan"],
        json!(true),
        "RetryFailedItems must NEVER trigger a full-root recrawl: {payload_val}"
    );
    assert!(
        !pending_ops
            .iter()
            .any(|op| op.op_kind == "full_sync" || op.op_kind == "background_sync"),
        "RetryFailedItems must not enqueue full/background recrawls: {pending_ops:?}"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[test]
fn test_cli_config_diagnostics_and_activity_subcommands() {
    use std::process::Command;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("cli-state");
    let paths = AppPaths::from_root(&state_dir);
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store
        .log_activity(&NewActivityEntry {
            level: ActivityLevel::Error,
            category: "upload_rejected".to_string(),
            sync_root_id: None,
            box_id: None,
            rel_path: Some("bad/file.txt".to_string()),
            message: "CLI test rejected upload".to_string(),
            details_json: None,
        })
        .unwrap();
    drop(store);

    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let profile_path = tmp.path().join("profile.json");
    let diag_zip = tmp.path().join("diag.zip");

    // 1. `openboxsync --home <DIR> config export <FILE> --json`
    let exp = Command::new(bin)
        .args([
            "--home",
            state_dir.to_str().unwrap(),
            "config",
            "export",
            profile_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "config export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    assert!(profile_path.is_file());

    // 2. `openboxsync --home <DIR> config import <FILE> --dry-run --json`
    let imp = Command::new(bin)
        .args([
            "--home",
            state_dir.to_str().unwrap(),
            "config",
            "import",
            profile_path.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "config import --dry-run failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );
    let imp_json: serde_json::Value = serde_json::from_slice(&imp.stdout).unwrap();
    assert_eq!(imp_json["dry_run"], json!(true));
    assert_eq!(imp_json["valid"], json!(true));
    assert_eq!(imp_json["applied"], json!(false));

    // 3. `openboxsync --home <DIR> diagnostics export <ZIP> --include-perf --json`
    let diag = Command::new(bin)
        .args([
            "--home",
            state_dir.to_str().unwrap(),
            "diagnostics",
            "export",
            diag_zip.to_str().unwrap(),
            "--include-perf",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        diag.status.success(),
        "diagnostics export failed: {}",
        String::from_utf8_lossy(&diag.stderr)
    );
    assert!(diag_zip.is_file());
    let zip_entries = read_zip_entries(&fs::read(&diag_zip).unwrap(), 16 * 1024 * 1024).unwrap();
    assert!(zip_entries.iter().any(|(n, _)| n == "manifest.json"));
    assert!(zip_entries.iter().any(|(n, _)| n == "perf_telemetry.json"));

    // 4. `openboxsync --home <DIR> activity --filter errors --search rejected --json`
    let act = Command::new(bin)
        .args([
            "--home",
            state_dir.to_str().unwrap(),
            "activity",
            "--filter",
            "errors",
            "--search",
            "rejected",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        act.status.success(),
        "activity query failed: {}",
        String::from_utf8_lossy(&act.stderr)
    );
    let act_json: serde_json::Value = serde_json::from_slice(&act.stdout).unwrap();
    assert_eq!(act_json["total_matching"], json!(1));
}

/// As in `openboxsync ... | head`, which stops reading once it has enough.
#[test]
fn test_output_that_nobody_reads_any_more_is_no_error() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let ended = std::process::Command::new(env!("CARGO_BIN_EXE_openboxsync"))
        .arg("--smoke-check")
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&ended.stderr), "");
    assert!(ended.status.success());
}
