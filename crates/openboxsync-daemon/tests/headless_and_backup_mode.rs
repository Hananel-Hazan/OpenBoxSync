use async_trait::async_trait;
use chrono::{NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BandwidthLimiter, BoxApiClient, BoxApiConfig, BoxEvent};
use openboxsync_core::db::{format_utc, ItemType, StateStore, SyncMode, SyncState, TrackedItem};
use openboxsync_core::ipc::{DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ReconcilePolicy, RemoteEventsFetch, SyncEngine};
use openboxsync_core::service::SystemBackupPublicStatus;
use openboxsync_core::startup::{
    initialize_sync_root, read_host_machine_id, MountTable, StartupEnvironment,
    DEFAULT_STALE_BOXPART_AGE, ROOT_MARKER_FILENAME,
};
use openboxsync_core::transfers::TransferConfig;
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use serde_json::json;
use sha1::{Digest as _, Sha1};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use tokio::process::Command;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_RSA2048_PBES2_PEM: &str = "\
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFNTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQnCYIQmayMrGLEs2D
6a1qIwICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEKLZ+QwfCoRgyGNB
5S3he6gEggTQ1vF85HLrzlx5B89rJ1mcr/xsGSoPy4i15HaWVgZjMaU6vp0fyNI2
nAE9aRwHQTtOTfgTuYwt71d0s8NN4LuqAqAt/7vlwQL6ZpgW5D/TaUHuwrOpPkot
j876rZNlsBEVjmm7/h4HeOJxwv0ml/LImy6aACILSUmTrb7XkbNW0tmZL0IpXZZJ
UvvDsmfUBJJQA/LUCm3FMoBV1Tcj8hsJTYrx8jAx9uDFR0RlEHOWfpa3JWGq02IQ
o9r2xP4Dnn94OiodmBtL3/8Pi46fS9YYKLReq+a6wq2tIe+aaFLZnWPV6CQs4k1k
F+ODPCHgjYUnLkt/3btbZ/nHBu2mMe85aLUp9T/jFJto/ufXLfj4sJeUHgch5K4F
0uQjYXkNBHxQUmdyD3DYNaKjOEU6/v463OCVOkSA+NJWNKedH6dLEppEB3GKjfYS
cYiFmq0UUqTZdGAnYm7qaDSSUPzhtwngdeuIhuY79ONriT99CtYKLMMJ6leyQjmy
oyhUQEGLtBt5nrn9ml24g6EbvY9ClMofdJSNcjtKeu//hZmnCriVozhxJ/qr7pxa
vEwQh4WsRz3ys/QAVBtOoGJPuPdRD4yezBrFGsK5jXiGADyEj8RQZ6a4CAmlQwQk
JKgesw36eHi9WdeSYCwlJ5oUx2l3zlG2KjCardDS5oeUjNI5okutE37dty4LakLJ
s4JGkTv7tAYOsyr+lVcJJZJAcb+vt3W4qWM46HWbl44zbeee2MaT9DRyFxFJByXz
uExuQNyurt91HITBYdbREv9uZpjSvSiEPYJC6pBCwn2amsLky27GvAz4Sy8hm6Uu
RcSurySgUHSwnG1dHvdQd3a9eC/ZgdCunfJ175k3l8kHcaJxy+rlpyPXeCgsfSLc
K+/+pRuk8Rh02e+DHseyuNhiKKCri8gXto68CBdtjaxjG3oFz/rl2y7211nafIXl
axDEOs98wL+qwZN3kekb7egxKdEL9wzf3OPKmRqB9h25flsRwVS8ibiCGd+sNaJH
PLNPoWMi6NRnM3AZtT4/oItEvZVI6+L2ONZlAyjdo2jDriLFA2rjnjEXISt7V7t9
7JVzXzEOMBWpk6/Lm7Jli4qHwsgbUKSjGsj23NyW9eEOcBfXMR/zgikV9oTgLk3M
SfEXH9vjECN3lNKhMGztuiZ1yuubbo9Fa6Mbg3hZFAPP70WpSjyguDsWWF5pcXdi
zmg+kmumAdaby3Duy2zG3riIf36UHEz+NIQV5H/RN4Juc4jwhdgNxxocDdiQDpYx
GfrpdOk5L38ZQhpSYmJFAl68PMzcVe97ZD1G9U+xQGH57LOy9bGuQco5NEpaArqq
FdhWsGyhRiG+LXnOykx5BMbpU9/gZNpFPyH0BE7BDGaStw9zgL8V4cJh6S3QBYko
8sLhCF24be4ktSBZEHiqTF90TJy4FZusIeftZZHZmY3xAoUlJW4S/JrkdJa5sJpi
mP/tw5faiVejtyjMUUqdQTzGqv2bK58GgcDW0PQ6PX/ihWzKCPzD6qJbdmkVtOvQ
1rW5Br1Mt1UDTUNIRR8M6oOA507Wv/mzBmysP3k0dfJXkRzPaJy/OUwgNsuBIVzH
zqE/HkL3odO9AOAg1sv45E9w9Xq3ITeMuZewfatDHhExycxHj5gyRw8=
-----END ENCRYPTED PRIVATE KEY-----";

const TEST_ECDSA_P256_PBES2_PEM: &str = "\
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDhy/Mk3ed2NmYkq/FC
79yXAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQrKF89qsxn9iMgoDG
IoXdrQSBkD7Ukb7VGqUR7+OV+EseaJfOPZx3c2FmcWQudX5kaBmcsp5jxUsGfxrC
1bIILbl74cMyA408iXeoXi5Bf56FlEipXzjl1k+0ngpsL+DpAOSQft3tef7+hNqk
QImXMCzLO7YPWCEnrLrCGWxtGL6VlwYm2wvwaXL34IHhhTMy7nyEHlRhVRFbbYSS
gBtRXv0ZtQ==
-----END ENCRYPTED PRIVATE KEY-----";

struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearer"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token-refreshed".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

struct DaemonShutdownGuard(tokio::sync::watch::Sender<bool>);

impl Drop for DaemonShutdownGuard {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

#[cfg(unix)]
struct ChmodRestoreGuard {
    paths: Vec<PathBuf>,
}

#[cfg(unix)]
impl Drop for ChmodRestoreGuard {
    fn drop(&mut self) {
        for p in self.paths.iter().rev() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
        }
    }
}

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn make_test_env(paths: AppPaths, real_home: RealUserHome, machine_id: &str) -> StartupEnvironment {
    StartupEnvironment {
        app_paths: paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table: MountTable::from_mount_points(["/"]),
        current_exec: Some(PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"))),
        now: Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

fn make_test_policy() -> ReconcilePolicy {
    ReconcilePolicy {
        large_conflict_threshold_bytes: 500 * 1024 * 1024,
        max_local_deletes_per_batch: 50,
        low_freq_scan_interval: Duration::from_secs(24 * 60 * 60),
        hostname: "testserver".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 12, 4),
    }
}

fn headless_cli_cmd(state_root: &Path, mock_uri: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_openboxsync"));
    cmd.env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .env("DBUS_SESSION_BUS_ADDRESS", "")
        .env("OPENBOXSYNC_HEADLESS", "1")
        .arg("--headless")
        .arg("--home")
        .arg(state_root)
        .arg("--api-base-url")
        .arg(mock_uri)
        .arg("--upload-base-url")
        .arg(mock_uri);
    cmd
}

async fn wait_for_daemon_idle(sock: &Path) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
            IpcClient::send(sock, &IpcRequest::Status).await
        {
            if st.phase == DaemonPhase::Idle
                && st.active_operation.is_none()
                && st.queued_operations_total == 0
            {
                return;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let latest = IpcClient::send(sock, &IpcRequest::Status).await.ok();
            panic!("timed out waiting for headless daemon to reach Idle: latest={latest:?}");
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

#[tokio::test]
async fn test_headless_cli_lifecycle_ccg_as_user_service_and_monitoring_exit_codes() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("headless-state");
    let fake_real_home = tmp.path().join("fake-user-home");
    let sync_dir = tmp.path().join("sync-box");
    let moved_dir = tmp.path().join("moved-box");
    let alert_file = tmp.path().join("alert-output.txt");
    fs::create_dir_all(&fake_real_home).unwrap();

    let server = MockServer::start().await;
    let mock_uri = server.uri();

    // Mock CCG token endpoint + /2.0/users/me verifying As-User impersonation header.
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("box_subject_type=enterprise"))
        .and(body_string_contains("box_subject_id=987654"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ccg-server-token",
            "expires_in": 3600,
            "token_type": "bearer"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/users/me"))
        .and(header("as-user", "4444"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "user",
            "id": "4444",
            "name": "Impersonated Lab User",
            "login": "lab-user@example.org",
            "space_amount": 10737418240_i64,
            "space_used": 1048576_i64,
            "max_upload_size": 5368709120_i64
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "500",
            "entries": []
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "0",
            "name": "All Files",
            "etag": "0",
            "item_collection": {
                "total_count": 2,
                "entries": []
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "folder",
                    "id": "f_sub",
                    "name": "SubDir",
                    "etag": "1"
                },
                {
                    "type": "file",
                    "id": "file_1",
                    "name": "readme.txt",
                    "size": 5,
                    "sha1": sha1_hex(b"hello"),
                    "etag": "1",
                    "content_modified_at": "2026-12-04T12:00:00Z"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/f_sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file_1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"hello".as_slice()))
        .mount(&server)
        .await;

    // 1. Before daemon starts, `status --check` must exit with code 2 and run `--alert-cmd`.
    #[cfg(windows)]
    let alert_cmd_str = format!(
        "(echo %OPENBOXSYNC_ALERT_EXIT%:%OPENBOXSYNC_ALERT_CODE%)>\"{}\"",
        alert_file.display()
    );
    #[cfg(not(windows))]
    let alert_cmd_str = format!(
        "printf '%s:%s' \"$OPENBOXSYNC_ALERT_EXIT\" \"$OPENBOXSYNC_ALERT_CODE\" > '{}'",
        alert_file.display()
    );
    let out_unreach = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["status", "--check", "--alert-cmd", &alert_cmd_str, "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(out_unreach.status.code(), Some(2));
    assert_eq!(
        fs::read_to_string(&alert_file).unwrap().trim(),
        "2:daemon_unreachable"
    );

    // 2. Start headless daemon before setup -> `status --check` must exit with code 3.
    let paths = AppPaths::from_root(state_dir.clone());
    paths.ensure_dirs().unwrap();
    let real_machine_id = read_host_machine_id().unwrap();
    let env = make_test_env(
        paths.clone(),
        RealUserHome::from_path(&fake_real_home),
        &real_machine_id,
    );
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.headless_mode = true;
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.api_base_url = mock_uri.clone();
    cfg.upload_base_url = mock_uri.clone();
    cfg.enable_background_update_checks = false;
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());

    let out_need_setup = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["status", "--check", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(out_need_setup.status.code(), Some(3));

    // 3. Configure unattended CCG auth with `As-User` impersonation via CLI.
    let token_url = format!("{mock_uri}/oauth2/token");
    let out_ccg = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "auth-test",
            "--provider",
            "ccg",
            "--client-id",
            "ccg-cid",
            "--client-secret",
            "ccg-csec",
            "--subject-type",
            "enterprise",
            "--subject-id",
            "987654",
            "--as-user",
            "4444",
            "--token-url",
            &token_url,
            "--api-base-url",
            &mock_uri,
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_ccg.status.success(),
        "ccg auth-test failed: {}",
        String::from_utf8_lossy(&out_ccg.stderr)
    );
    let ccg_json: serde_json::Value = serde_json::from_slice(&out_ccg.stdout).unwrap();
    assert_eq!(ccg_json["user"]["id"], "4444");
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(paths.ccg_config_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(paths.ccg_tokens_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // 4a. Headless first-run `setup` must refuse before alert email is verified.
    let out_setup_refused = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "setup",
            "--default-root",
            &sync_dir.to_string_lossy(),
            "--sync-box-folder-id",
            "0",
            "--mode",
            "active-two-way",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !out_setup_refused.status.success(),
        "headless setup must refuse until alert email is verified"
    );

    // 4b. Persist a verified alert email config in `<state_root>/auth/alert_email.json`,
    //     then complete headless `setup`.
    {
        let now = chrono::Utc::now();
        let mut alert_cfg = openboxsync_core::alerts::AlertEmailConfigureRequest {
            enabled: true,
            recipients: vec!["server-ops@example.com".to_string()],
            from_address: "alerts@example.com".to_string(),
            from_name: Some("OpenBoxSync".to_string()),
            transport: openboxsync_core::alerts::AlertTransportConfig::Sendmail(
                openboxsync_core::alerts::SendmailConfig::default(),
            ),
            reminder_interval_secs: openboxsync_core::alerts::DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
            preferred_digest_hour_local: None,
            send_resolved_emails: true,
            weekly_report: None,
        }
        .into_merged_config(None)
        .unwrap();
        let code = alert_cfg
            .issue_verification_challenge("server-ops@example.com", now)
            .unwrap();
        alert_cfg
            .verify_code(Some("server-ops@example.com"), &code, now)
            .unwrap();
        openboxsync_core::alerts::save_alert_email_config(&paths, &alert_cfg).unwrap();
    }

    let out_setup = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "setup",
            "--default-root",
            &sync_dir.to_string_lossy(),
            "--sync-box-folder-id",
            "0",
            "--mode",
            "active-two-way",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_setup.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&out_setup.stderr)
    );

    wait_for_daemon_idle(&paths.socket_path()).await;

    // Verify `status --check` now returns 0 (healthy) and reports headless_mode = true.
    let out_ok = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["status", "--check", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(out_ok.status.code(), Some(0));

    let st_resp = IpcClient::send(&paths.socket_path(), &IpcRequest::Status)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::Status(st)) = st_resp else {
        panic!("expected Status");
    };
    assert!(st.headless_mode);
    assert!(!st.system_mode);
    assert_eq!(
        fs::read_to_string(sync_dir.join("readme.txt")).unwrap(),
        "hello"
    );

    // 5. `openboxsync ls 0 --all --json`
    let out_ls = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["ls", "0", "--all", "--json"])
        .output()
        .await
        .unwrap();
    assert!(out_ls.status.success());
    let ls_json: serde_json::Value = serde_json::from_slice(&out_ls.stdout).unwrap();
    assert_eq!(ls_json["entries"].as_array().unwrap().len(), 2);

    // 6. `bandwidth set` and `bandwidth status`
    let out_bw = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "bandwidth",
            "set",
            "--max-upload-kbps",
            "2048",
            "--max-download-kbps",
            "4096",
            "--low-freq-interval-secs",
            "1800",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(out_bw.status.success());
    let bw_json: serde_json::Value = serde_json::from_slice(&out_bw.stdout).unwrap();
    assert_eq!(bw_json["max_upload_kbps"], 2048);
    assert_eq!(bw_json["max_download_kbps"], 4096);
    assert_eq!(bw_json["low_freq_scan_interval_secs"], 1800);

    // 7. `roots set-mode`, `deselect-subtree`, `roots move`, `roots remove`
    let out_mode = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["roots", "set-mode", "1", "low-freq-clone", "--json"])
        .output()
        .await
        .unwrap();
    assert!(out_mode.status.success());

    let out_desel = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["deselect-subtree", "SubDir", "--root-id", "1", "--json"])
        .output()
        .await
        .unwrap();
    assert!(out_desel.status.success());

    let out_move = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["roots", "move", "1", &moved_dir.to_string_lossy(), "--json"])
        .output()
        .await
        .unwrap();
    assert!(out_move.status.success());
    assert!(moved_dir.join("readme.txt").is_file());

    let out_rm = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["roots", "remove", "1", "--dirty-policy", "abort", "--json"])
        .output()
        .await
        .unwrap();
    assert!(out_rm.status.success());

    // 8. `service install`, `service status`, and zero-leftover `service uninstall` in isolated RealUserHome.
    let out_svc_inst = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "service",
            "install",
            "--no-systemctl",
            "--real-home-override",
            &fake_real_home.to_string_lossy(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(out_svc_inst.status.success());
    let unit_path = fake_real_home
        .join(".config")
        .join("systemd")
        .join("user")
        .join("openboxsync.service");
    assert!(unit_path.is_file());
    let unit_text = fs::read_to_string(&unit_path).unwrap();
    assert!(unit_text.contains("--headless"));
    assert!(unit_text.contains("LimitNOFILE=65536"));

    let out_svc_uninst = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "service",
            "uninstall",
            "--no-systemctl",
            "--real-home-override",
            &fake_real_home.to_string_lossy(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(out_svc_uninst.status.success());
    assert!(!unit_path.exists());
    assert!(
        fs::read_dir(&fake_real_home).unwrap().next().is_none(),
        "service uninstall must prune empty managed directories in RealUserHome"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_manual_code_oauth_and_encrypted_box_jwt_console_import_cli() {
    let tmp = TempDir::new().unwrap();
    let oauth_home = tmp.path().join("oauth-state");
    let jwt_rsa_home = tmp.path().join("jwt-rsa-state");
    let jwt_ec_home = tmp.path().join("jwt-ec-state");

    let server = MockServer::start().await;
    let mock_uri = server.uri();
    let token_url = format!("{mock_uri}/oauth2/token");

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("code=ssh-pasted-code-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "oauth-ssh-token",
            "refresh_token": "oauth-ssh-refresh",
            "expires_in": 3600,
            "token_type": "bearer"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "jwt-server-token",
            "expires_in": 3600,
            "token_type": "bearer"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "user",
            "id": "u_ssh",
            "name": "SSH Researcher",
            "login": "ssh@example.org",
            "space_amount": 10737418240_i64,
            "space_used": 0_i64,
            "max_upload_size": 5368709120_i64
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "0",
            "name": "All Files",
            "etag": "0",
            "item_collection": {
                "total_count": 0,
                "entries": []
            }
        })))
        .mount(&server)
        .await;

    // 1. Non-interactive SSH manual-code OAuth login (`--manual-code --auth-code`).
    let out_oauth = headless_cli_cmd(&oauth_home, &mock_uri)
        .args([
            "auth-test",
            "--login",
            "--manual-code",
            "--auth-code",
            "ssh-pasted-code-123",
            "--client-id",
            "ssh-cid",
            "--client-secret",
            "ssh-csec",
            "--token-url",
            &token_url,
            "--api-base-url",
            &mock_uri,
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_oauth.status.success(),
        "manual-code oauth failed: {}",
        String::from_utf8_lossy(&out_oauth.stderr)
    );
    let oauth_paths = AppPaths::from_root(oauth_home);
    assert!(oauth_paths.oauth_tokens_path().is_file());
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(oauth_paths.oauth_tokens_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // 2. OpenSSL PBES2-AES-256-CBC encrypted RSA-2048 Box Developer Console JSON import (`RS256`).
    let rsa_json_file = tmp.path().join("box_rsa_config.json");
    fs::write(
        &rsa_json_file,
        serde_json::to_string_pretty(&json!({
            "boxAppSettings": {
                "clientID": "rsa-jwt-cid",
                "clientSecret": "rsa-jwt-csec",
                "appAuth": {
                    "publicKeyID": "rsa-kid-1",
                    "privateKey": TEST_RSA2048_PBES2_PEM,
                    "passphrase": "obs-rsa-passphrase"
                }
            },
            "enterpriseID": "555666"
        }))
        .unwrap(),
    )
    .unwrap();

    let out_rsa = headless_cli_cmd(&jwt_rsa_home, &mock_uri)
        .args([
            "auth-test",
            "--provider",
            "jwt",
            "--jwt-config",
            &rsa_json_file.to_string_lossy(),
            "--token-url",
            &token_url,
            "--api-base-url",
            &mock_uri,
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_rsa.status.success(),
        "RSA PBES2 JWT auth-test failed: {}",
        String::from_utf8_lossy(&out_rsa.stderr)
    );
    let rsa_paths = AppPaths::from_root(jwt_rsa_home);
    assert!(rsa_paths.jwt_config_path().is_file());
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(rsa_paths.jwt_config_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // 3. OpenSSL PBES2-AES-256-CBC encrypted ECDSA P-256 Box Developer Console JSON import (`ES256`).
    let ec_json_file = tmp.path().join("box_ec_config.json");
    fs::write(
        &ec_json_file,
        serde_json::to_string_pretty(&json!({
            "boxAppSettings": {
                "clientID": "ec-jwt-cid",
                "clientSecret": "ec-jwt-csec",
                "appAuth": {
                    "publicKeyID": "ec-kid-1",
                    "privateKey": TEST_ECDSA_P256_PBES2_PEM,
                    "passphrase": "obs-test-passphrase"
                }
            },
            "enterpriseID": "777888"
        }))
        .unwrap(),
    )
    .unwrap();

    let out_ec = headless_cli_cmd(&jwt_ec_home, &mock_uri)
        .args([
            "auth-test",
            "--provider",
            "jwt",
            "--jwt-config",
            &ec_json_file.to_string_lossy(),
            "--token-url",
            &token_url,
            "--api-base-url",
            &mock_uri,
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_ec.status.success(),
        "ES256 PBES2 JWT auth-test failed: {}",
        String::from_utf8_lossy(&out_ec.stderr)
    );
}

#[tokio::test]
async fn test_backup_upload_only_zero_local_writes_on_0555_source_and_system_permissions() {
    let tmp = TempDir::new().unwrap();
    let sys_state_dir = tmp.path().join("var-lib-openboxsync");
    let fake_home = tmp.path().join("real-home");
    let source_dir = tmp.path().join("readonly-lab-instrument");
    let sub_dir = source_dir.join("run_01");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&sub_dir).unwrap();

    let report_path = source_dir.join("report.txt");
    let sample_path = sub_dir.join("raw.dat");
    fs::write(&report_path, b"local-instrument-v2").unwrap();
    fs::write(&sample_path, b"binary-measurement-payload").unwrap();

    // Lock files and directories to read-only (0444 / 0555) on Unix so ANY local write,
    // rename, `.openboxsync-root`, `.boxpart`, or unlink would fail with EACCES!
    #[cfg(unix)]
    let _chmod_guard = {
        fs::set_permissions(&report_path, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&sample_path, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&source_dir, fs::Permissions::from_mode(0o555)).unwrap();
        ChmodRestoreGuard {
            paths: vec![
                source_dir.clone(),
                sub_dir.clone(),
                report_path.clone(),
                sample_path.clone(),
            ],
        }
    };

    // Initialize `--system` mode state root (`0755` root with `0700`/`0600` private children).
    let paths = AppPaths::from_root(sys_state_dir.clone());
    paths.ensure_dirs_for_mode(true).unwrap();
    let store = StateStore::open_in_app_paths_for_mode(&paths, true).unwrap();
    let real_machine_id = read_host_machine_id().unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id(&real_machine_id).unwrap();
    store.set_event_stream_position("900").unwrap();

    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(paths.root()).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(paths.auth_dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(paths.backup_markers_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(paths.db_path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let mounts = MountTable::from_mount_points(["/"]);
    let env = make_test_env(
        paths.clone(),
        RealUserHome::from_path(&fake_home),
        &real_machine_id,
    );
    let root = initialize_sync_root(
        &store,
        &mounts,
        "b_backup_root",
        "Instrument Archive",
        SyncMode::BackupUploadOnly,
        &source_dir,
        None,
    )
    .unwrap();
    drop(store);

    // Source directory must NOT contain `.openboxsync-root`; marker lives in `<state_root>/backup-markers/`.
    assert!(!source_dir.join(ROOT_MARKER_FILENAME).exists());
    let detached = paths
        .backup_markers_dir()
        .join(format!("{}.json", root.root_marker_uuid));
    assert!(detached.is_file());
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&detached).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let server = MockServer::start().await;
    let mock_uri = server.uri();

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "900",
            "entries": []
        })))
        .mount(&server)
        .await;

    // Remote Box folder has a remote-only file (`cloud_extra.pdf`, which MUST NOT download)
    // and an older/different version of `report.txt` (which MUST NOT overwrite or rename local!).
    Mock::given(method("GET"))
        .and(path("/2.0/folders/b_backup_root/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "file",
                    "id": "f_cloud_only",
                    "name": "cloud_extra.pdf",
                    "size": 120,
                    "sha1": sha1_hex(b"cloud-only-bytes"),
                    "etag": "1",
                    "content_modified_at": "2026-12-04T10:00:00Z"
                },
                {
                    "type": "file",
                    "id": "f_report",
                    "name": "report.txt",
                    "size": 9,
                    "sha1": sha1_hex(b"remote-v1"),
                    "etag": "7",
                    "content_modified_at": "2026-12-04T11:00:00Z"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "type": "folder",
            "id": "d_run_01",
            "name": "run_01",
            "etag": "1",
            "parent": { "type": "folder", "id": "b_backup_root" }
        })))
        .expect(1..)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f_report/content"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "f_report",
                "name": "report.txt",
                "size": 19,
                "sha1": sha1_hex(b"local-instrument-v2"),
                "etag": "8",
                "content_modified_at": "2026-12-04T12:00:00Z"
            }]
        })))
        .expect(1..)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "f_raw_dat",
                "name": "raw.dat",
                "size": 26,
                "sha1": sha1_hex(b"binary-measurement-payload"),
                "etag": "1",
                "content_modified_at": "2026-12-04T12:00:00Z"
            }]
        })))
        .expect(1..)
        .mount(&server)
        .await;

    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.headless_mode = true;
    cfg.system_mode = true;
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.api_base_url = mock_uri.clone();
    cfg.upload_base_url = mock_uri.clone();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.enable_background_update_checks = false;
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());
    let _ = IpcClient::send(
        &paths.socket_path(),
        &IpcRequest::Scan {
            root_id: Some(root.id),
        },
    )
    .await
    .unwrap();
    wait_for_daemon_idle(&paths.socket_path()).await;

    // Verify zero local writes/downloads/renames occurred inside the 0555 source folder!
    assert!(!source_dir.join("cloud_extra.pdf").exists());
    assert!(!source_dir.join(ROOT_MARKER_FILENAME).exists());
    assert_eq!(fs::read(&report_path).unwrap(), b"local-instrument-v2");
    assert_eq!(
        fs::read(&sample_path).unwrap(),
        b"binary-measurement-payload"
    );
    let root_entries: Vec<String> = fs::read_dir(&source_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        root_entries.len(),
        2,
        "unexpected files in 0555 backup root: {root_entries:?}"
    );

    // Verify sanitized `public-status.json` (`0644`) was written for read-only desktop monitoring.
    let pub_path = paths.public_status_path();
    assert!(pub_path.is_file());
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let pub_status = SystemBackupPublicStatus::load_from_path(&pub_path).unwrap();
    assert_eq!(pub_status.roots.len(), 1);
    assert_eq!(pub_status.roots[0].name, "Instrument Archive");
    assert_eq!(pub_status.roots[0].sync_mode, SyncMode::BackupUploadOnly);
    let raw_pub = fs::read_to_string(&pub_path).unwrap();
    assert!(
        !raw_pub.contains(&source_dir.to_string_lossy().to_string()),
        "public-status.json must not leak private filesystem paths"
    );

    // Verify `deselect-subtree` and `roots remove --delete-local-files` NEVER unlink files in BackupUploadOnly!
    let out_desel = headless_cli_cmd(&sys_state_dir, &mock_uri)
        .args([
            "--system",
            "deselect-subtree",
            "run_01",
            "--root-id",
            &root.id.to_string(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(out_desel.status.success());
    assert!(sample_path.is_file());

    let out_rm = headless_cli_cmd(&sys_state_dir, &mock_uri)
        .args([
            "--system",
            "roots",
            "remove",
            &root.id.to_string(),
            "--delete-local-files",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(out_rm.status.success());
    assert!(report_path.is_file());
    assert!(sample_path.is_file());

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_status_check_exit_codes_4_and_5_with_cli_recovery_and_conflict_resolution() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("recovery-conflict-state");
    let fake_home = tmp.path().join("fake-home");
    let sync_dir = tmp.path().join("sync-root");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();

    let paths = AppPaths::from_root(state_dir.clone());
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("old-cloned-machine-id").unwrap();
    store.set_event_stream_position("10").unwrap();

    let real_machine_id = read_host_machine_id().unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "b_root",
        "Dataset Root",
        SyncMode::LowFreqClone,
        &sync_dir,
        None,
    )
    .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();

    // Seed a >= 500 MB `ConflictPendingUser` item and local file.
    let big_file = sync_dir.join("genome.bam");
    fs::write(&big_file, b"local-genome-bytes").unwrap();
    let now_s = format_utc(Utc::now());
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "f_big_conflict".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("b_root".to_string()),
            item_type: ItemType::File,
            rel_path: "genome.bam".to_string(),
            name: "genome.bam".to_string(),
            size: 600 * 1024 * 1024,
            sha1: Some(sha1_hex(b"remote-genome")),
            etag: Some("4".to_string()),
            remote_modified_at: Some(now_s.clone()),
            local_mtime_ns: Some(100),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::ConflictPendingUser,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s,
            remote_name: None,
        })
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    let mock_uri = server.uri();

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "10",
            "entries": []
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/b_root/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f_big_conflict"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "f_big_conflict",
            "name": "genome.bam",
            "size": 18,
            "sha1": sha1_hex(b"remote-genome-data"),
            "etag": "5",
            "content_modified_at": "2026-12-04T12:00:00Z",
            "parent": { "type": "folder", "id": "b_root" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f_big_conflict/content"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "f_big_conflict",
                "name": "genome.bam",
                "size": 18,
                "sha1": sha1_hex(b"local-genome-bytes"),
                "etag": "6",
                "content_modified_at": "2026-12-04T12:05:00Z"
            }]
        })))
        .mount(&server)
        .await;

    // Start daemon with `real_machine_id` != `"old-cloned-machine-id"` -> triggers PausedNeedsRecovery (exit 4)!
    let env_new = make_test_env(
        paths.clone(),
        RealUserHome::from_path(&fake_home),
        &real_machine_id,
    );
    let mut cfg = DaemonConfig::new(paths.clone(), env_new);
    cfg.headless_mode = true;
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.api_base_url = mock_uri.clone();
    cfg.upload_base_url = mock_uri.clone();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.enable_background_update_checks = false;
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());

    let out_rec_check = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["status", "--check", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(out_rec_check.status.code(), Some(4));

    // Apply `accept-new-machine-id` via CLI -> clears recovery lock, exposing pending conflict (exit 5)!
    let out_apply = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["recovery", "apply", "accept-new-machine-id", "--json"])
        .output()
        .await
        .unwrap();
    assert!(out_apply.status.success());

    let out_conf_check = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["status", "--check", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(out_conf_check.status.code(), Some(5));

    // Resolve the pending conflict via CLI (`keep-local`) -> `status --check` returns 0!
    let out_conf_list = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["conflicts", "list", "--json"])
        .output()
        .await
        .unwrap();
    assert!(out_conf_list.status.success());
    let conf_arr: serde_json::Value = serde_json::from_slice(&out_conf_list.stdout).unwrap();
    assert_eq!(conf_arr.as_array().unwrap().len(), 1);

    let out_resolve = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "conflicts",
            "resolve",
            "f_big_conflict",
            "--choice",
            "keep-local",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_resolve.status.success(),
        "conflict resolve failed: {}",
        String::from_utf8_lossy(&out_resolve.stderr)
    );

    let out_healthy = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["status", "--check", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(out_healthy.status.code(), Some(0));

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_bandwidth_limiter_paces_upload_and_download_streams() {
    let server = MockServer::start().await;
    let payload = vec![b'x'; 128 * 1024]; // 128 KiB
    let payload_sha1 = sha1_hex(&payload);

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "f_paced",
                "name": "paced.bin",
                "size": payload.len(),
                "sha1": payload_sha1,
                "etag": "1"
            }]
        })))
        .mount(&server)
        .await;

    // 512 KiB/s -> 128 KiB upload must take ~250 ms (2 x 64 KiB slices).
    let limiter = Arc::new(BandwidthLimiter::new(512, 512));
    let api_cfg = BoxApiConfig {
        api_base_url: server.uri(),
        upload_base_url: server.uri(),
        ..BoxApiConfig::default()
    };
    let client = BoxApiClient::new(Arc::new(DummyAuth), api_cfg)
        .unwrap()
        .with_bandwidth_limiter(Arc::clone(&limiter));

    let t0 = Instant::now();
    let uploaded = client
        .upload_new_file("0", "paced.bin", payload.into(), None)
        .await
        .unwrap();
    let up_elapsed = t0.elapsed();
    assert_eq!(uploaded.id, "f_paced");
    assert!(
        up_elapsed >= Duration::from_millis(190),
        "expected 128 KiB upload at 512 KiB/s to take >= 190ms, took {up_elapsed:?}"
    );

    // Removing limit (`0` = unlimited) completes immediately without artificial sleep.
    limiter.set_limits_kbps(0, 0);
    let t1 = Instant::now();
    limiter.acquire_download(10 * 1024 * 1024).await;
    assert!(t1.elapsed() < Duration::from_millis(20));
}

#[tokio::test]
async fn test_backup_upload_only_daemon_never_polls_remote_events_or_tightens_system_ignore_dir() {
    let tmp = TempDir::new().unwrap();
    let sys_state_dir = tmp.path().join("var-lib-openboxsync-backup-loop");
    let fake_home = tmp.path().join("fake-home");
    let source_dir = tmp.path().join("backup-source");
    let sub_dir = source_dir.join("student_a");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&sub_dir).unwrap();
    let file_path = sub_dir.join("notes.txt");
    fs::write(&file_path, b"student-notes-payload").unwrap();

    let paths = AppPaths::from_root(sys_state_dir.clone());
    paths.ensure_dirs_for_mode(true).unwrap();

    let store = StateStore::open_in_app_paths_for_mode(&paths, true).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-backup-no-events").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "box_backup_dir",
        "home",
        SyncMode::BackupUploadOnly,
        &source_dir,
        None,
    )
    .unwrap();
    drop(store);

    let server = MockServer::start().await;
    let mock_uri = server.uri();

    // Offline `openboxsync --system ignore add` must preserve 0755 on the `--system` state root!
    let out_ign = headless_cli_cmd(&sys_state_dir, &mock_uri)
        .args(["--system", "ignore", "add", ".cache/"])
        .output()
        .await
        .unwrap();
    assert!(
        out_ign.status.success(),
        "system ignore add failed: {}",
        String::from_utf8_lossy(&out_ign.stderr)
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&sys_state_dir).unwrap().permissions().mode() & 0o777,
        0o755,
        "--system ignore add must not tighten state root from 0755 to 0700"
    );

    // Strictly ZERO Box realtime long-poll or event-stream calls when only BackupUploadOnly roots exist!
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/box_backup_dir/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_delay(Duration::from_millis(250))
                .set_body_json(json!({
                    "type": "folder",
                    "id": "box_fld_student_a",
                    "name": "student_a",
                    "etag": "1",
                    "parent": { "type": "folder", "id": "box_backup_dir" }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "box_file_notes",
                "name": "notes.txt",
                "size": 21,
                "sha1": sha1_hex(b"student-notes-payload"),
                "etag": "1",
                "content_modified_at": "2026-12-11T12:00:00Z",
                "parent": { "type": "folder", "id": "box_fld_student_a" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Also verify `apply_fetched_remote_events` directly ignores `BackupUploadOnly` roots (0 Box calls).
    {
        let core_store = Arc::new(StateStore::open_in_app_paths_for_mode(&paths, true).unwrap());
        let api_cfg = BoxApiConfig {
            api_base_url: mock_uri.clone(),
            upload_base_url: mock_uri.clone(),
            ..BoxApiConfig::default()
        };
        let client = BoxApiClient::new(Arc::new(DummyAuth), api_cfg).unwrap();
        let executor = TwoLaneExecutor::new(QueueConfig::default());
        let engine = SyncEngine::new(
            client,
            core_store,
            executor,
            TransferConfig::default(),
            make_test_policy(),
        );
        let fetched = RemoteEventsFetch {
            initial_pos: Some("100".to_string()),
            next_cursor: "101".to_string(),
            events: vec![BoxEvent {
                event_id: "ev-1".to_string(),
                event_type: "ITEM_CREATE".to_string(),
                created_at: None,
                source: Some(
                    serde_json::from_value(json!({
                        "id": "box_fld_student_a",
                        "type": "folder",
                        "name": "student_a",
                        "parent": { "id": "box_backup_dir", "type": "folder" }
                    }))
                    .unwrap(),
                ),
            }],
            hit_page_cap: false,
        };
        let outcome = engine
            .apply_fetched_remote_events(std::slice::from_ref(&root), fetched, false)
            .await
            .unwrap();
        assert!(
            outcome.reports.is_empty(),
            "BackupUploadOnly roots must never reconcile remote Box events"
        );
    }

    let env = make_test_env(
        paths.clone(),
        RealUserHome::from_path(&fake_home),
        "machine-backup-no-events",
    );
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.headless_mode = true;
    cfg.system_mode = true;
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.api_base_url = mock_uri.clone();
    cfg.upload_base_url = mock_uri.clone();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.enable_background_update_checks = false;
    cfg.low_freq_check_interval = Duration::from_millis(200);
    cfg.event_poll_fallback_interval = Duration::from_millis(200);
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());

    // Wait for scheduled LowFreqScan to finish uninterrupted on the first pass!
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st = daemon.status().await;
        let done = st
            .roots
            .iter()
            .any(|r| r.id == root.id && r.last_full_scan_at.is_some() && r.tracked_items >= 2);
        if done && st.phase == DaemonPhase::Idle {
            assert_eq!(st.queued_operations_total, 0);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for BackupUploadOnly scheduled scan: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Trigger manual `SyncNow` too and verify zero `/2.0/events` calls are made.
    let sync_resp = IpcClient::send(&paths.socket_path(), &IpcRequest::SyncNow { root_id: None })
        .await
        .unwrap();
    assert!(matches!(sync_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_cli_verified_restore_and_roots_set_priority_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("obs-state");
    let source_dir = tmp.path().join("etc-source");
    let restore_dir = tmp.path().join("restored-etc");
    fs::create_dir_all(&source_dir).unwrap();

    let server = MockServer::start().await;
    let mock_uri = server.uri();
    let payload = b"hostname=backup-srv-01\n";
    let payload_sha1 = sha1_hex(payload);

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ccg-restore-tok",
            "expires_in": 3600,
            "token_type": "bearer"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "101",
            "name": "Backup Admin",
            "login": "admin@example.edu"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "0",
            "name": "All Files",
            "item_collection": { "total_count": 0, "entries": [] }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/backup-etc/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "etc-file-1",
                "name": "hostname",
                "size": payload.len(),
                "sha1": payload_sha1,
                "etag": "e1",
                "content_modified_at": "2026-12-10T10:00:00Z",
                "item_status": "active"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/etc-file-1/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.to_vec()))
        .mount(&server)
        .await;

    // 1. Authenticate headless state root with CCG.
    let auth_out = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "auth-test",
            "--provider",
            "ccg",
            "--client-id",
            "cid-restore",
            "--client-secret",
            "csec-restore",
            "--subject-type",
            "enterprise",
            "--subject-id",
            "ent-restore",
            "--token-url",
            &format!("{mock_uri}/oauth2/token"),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        auth_out.status.success(),
        "auth-test failed: {}",
        String::from_utf8_lossy(&auth_out.stderr)
    );

    // 2. Register a BackupUploadOnly root and set its scan priority to `high`.
    let add_out = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "roots",
            "add",
            "--box-folder-id",
            "backup-etc",
            "--path",
            source_dir.to_str().unwrap(),
            "--name",
            "etc",
            "--mode",
            "backup-upload-only",
            "--priority",
            "low",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        add_out.status.success(),
        "roots add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let prio_out = headless_cli_cmd(&state_dir, &mock_uri)
        .args(["roots", "set-priority", "1", "high", "--json"])
        .output()
        .await
        .unwrap();
    assert!(
        prio_out.status.success(),
        "roots set-priority failed: {}",
        String::from_utf8_lossy(&prio_out.stderr)
    );
    let prio_json: serde_json::Value = serde_json::from_slice(&prio_out.stdout).unwrap();
    assert_eq!(prio_json["priority"], "high");

    // 3. Refuse restoring into the state root itself.
    let bad_restore = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "restore",
            "--box-folder-id",
            "backup-etc",
            "--to",
            state_dir.join("inside-state").to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(!bad_restore.status.success());

    // 4. Dry-run restore via `--root 1` previews exact download without creating files.
    let dry_out = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "restore",
            "--root",
            "1",
            "--to",
            restore_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        dry_out.status.success(),
        "restore --dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["files_to_download"], 1);
    assert_eq!(dry_json["files_downloaded"], 0);
    assert!(!restore_dir.exists());

    // 5. Real restore downloads and SHA-1-verifies the file cleanly.
    let real_out = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "restore",
            "--box-folder-id",
            "backup-etc",
            "--to",
            restore_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        real_out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&real_out.stderr)
    );
    let real_json: serde_json::Value = serde_json::from_slice(&real_out.stdout).unwrap();
    assert_eq!(real_json["files_downloaded"], 1);
    assert_eq!(real_json["files_failed"], 0);
    assert_eq!(fs::read(restore_dir.join("hostname")).unwrap(), payload);

    // 6. Second run skips the verified file cleanly (0 downloads).
    let resume_out = headless_cli_cmd(&state_dir, &mock_uri)
        .args([
            "restore",
            "--box-folder-id",
            "backup-etc",
            "--to",
            restore_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(resume_out.status.success());
    let resume_json: serde_json::Value = serde_json::from_slice(&resume_out.stdout).unwrap();
    assert_eq!(resume_json["files_skipped_verified"], 1);
    assert_eq!(resume_json["files_downloaded"], 0);
}

#[cfg(unix)]
#[tokio::test]
async fn test_system_status_cli_falls_back_to_public_status_on_socket_permission_denied() {
    use openboxsync_core::ipc::DaemonPhase;
    use openboxsync_core::paths::AppPaths;
    use openboxsync_core::service::{SystemBackupPublicStatus, SystemBackupRootSummary};
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("sys-state");
    let paths = AppPaths::from_root(&state_dir);
    paths.ensure_dirs_for_mode(true).unwrap();

    // Simulate a locked `0000` Unix socket owned by the `openboxsync` service user so an
    // unprivileged SSH user receives `PermissionDenied` on `run.sock`, while `public-status.json`
    // is world-readable `0644` with a live PID (our own test runner PID).
    let sock_guard_dir = state_dir.join("locked-sock");
    fs::create_dir_all(&sock_guard_dir).unwrap();
    // Put a dummy `run.sock` inside a `0000` directory? No, `paths.socket_path()` is `<state_dir>/run.sock`:
    // bind a real UnixListener at `paths.socket_path()` and `chmod 0000` it!
    let _listener = std::os::unix::net::UnixListener::bind(paths.socket_path()).unwrap();
    fs::set_permissions(paths.socket_path(), fs::Permissions::from_mode(0o000)).unwrap();

    let mut reasons = BTreeMap::new();
    reasons.insert("invalid_name".to_string(), 14);
    let mut warn_cats = BTreeMap::new();
    warn_cats.insert("alert_email_unverified".to_string(), 1);
    let mut inc_kinds = BTreeMap::new();
    inc_kinds.insert("rejected_uploads".to_string(), 2);
    let pub_snap = SystemBackupPublicStatus {
        version: Some("0.5.18".to_string()),
        pid: std::process::id(),
        uptime_secs: 3600,
        phase: DaemonPhase::Syncing,
        paused: false,
        roots: vec![SystemBackupRootSummary {
            name: "data1".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            enabled: true,
            tracked_items: 28_354,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        }],
        fast_in_flight: 4,
        heavy_in_flight: 4,
        pending_conflicts: 0,
        rejected_uploads_count: 14,
        warnings_count: 1,
        active_root: Some("data1".to_string()),
        active_stage: Some("uploading_files".to_string()),
        progress_done: Some(120),
        progress_total: Some(500),
        active_unit_completed: Some(1),
        active_unit_total: Some(9),
        active_unit_name: None,
        active_unit_uploads: None,
        rejected_uploads_by_reason: Some(reasons),
        queued_operations_count: 2,
        api_requests_total: Some(155_000),
        api_rate_limited_total: Some(2),
        api_retries_total: Some(4),
        upload_bytes_total: Some(1024 * 1024 * 1024),
        upload_bytes_per_sec: Some(25 * 1024 * 1024),
        upload_pacing_interval_ms: None,
        upload_pacing_multi_host: None,
        warning_categories: Some(warn_cats),
        open_alert_incidents_by_kind: Some(inc_kinds),
        circuit_breaker_root: None,
        circuit_breaker_deletes: None,
        circuit_breaker_limit: None,
        circuit_breaker_paused_roots: Vec::new(),
        waiting_folders: 0,
        pause_reason: None,
        alert_email_verified: Some(false),
        open_alert_incidents: 2,
        unsnoozed_alert_incidents: Some(2),
        disk_health: None,
        max_upload_size_bytes: None,
        backed_up_files_total: None,
        backed_up_bytes_total: None,
        pending_items_by_state: None,
        last_sync_at: Some("2026-12-13T07:43:34Z".to_string()),
        updated_at: "2026-12-13T20:00:00Z".to_string(),
    };
    pub_snap.write_to_app_paths(&paths).unwrap();

    // Only run the `PermissionDenied` assertion when the test runner itself is non-root
    // (root bypasses `0000` permissions on Linux).
    let running_as_root = unsafe { libc::geteuid() == 0 };
    if !running_as_root {
        let human_out = headless_cli_cmd(&state_dir, "http://127.0.0.1:9")
            .args(["--system", "status"])
            .output()
            .await
            .unwrap();
        assert!(
            human_out.status.success(),
            "status fallback failed: {}",
            String::from_utf8_lossy(&human_out.stderr)
        );
        let stdout_txt = String::from_utf8_lossy(&human_out.stdout);
        assert!(stdout_txt.contains("OpenBoxSync System Backup Status"));
        assert!(stdout_txt.contains("data1"));
        assert!(stdout_txt.contains("2026-12-13T07:43:34Z"));
        assert!(stdout_txt.contains("Uploaded This Run:"));
        assert!(stdout_txt.contains("1.00 GiB (25.0 MiB/s)"));
        assert!(stdout_txt.contains("alert_email_unverified=1"));
        assert!(stdout_txt.contains("open_incidents=2: rejected_uploads=2"));

        // Non-root admin commands against a restricted `--system` directory must emit a clear
        // sudo/administrator hint instead of a raw OS permission error.
        let restricted_state = tmp.path().join("restricted-system-state");
        fs::create_dir_all(&restricted_state).unwrap();
        fs::write(restricted_state.join("state.sqlite"), b"").unwrap();
        fs::set_permissions(
            restricted_state.join("state.sqlite"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        fs::set_permissions(&restricted_state, fs::Permissions::from_mode(0o555)).unwrap();
        let admin_err_out = headless_cli_cmd(&restricted_state, "http://127.0.0.1:9")
            .args(["--system", "alerts", "status"])
            .output()
            .await
            .unwrap();
        // Restore permissions immediately so tempdir cleanup succeeds cleanly.
        let _ = fs::set_permissions(&restricted_state, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(
            restricted_state.join("state.sqlite"),
            fs::Permissions::from_mode(0o600),
        );
        assert!(!admin_err_out.status.success());
        let admin_stderr = String::from_utf8_lossy(&admin_err_out.stderr);
        assert!(
            admin_stderr.contains("Administrator access is required")
                && admin_stderr.contains("sudo"),
            "expected friendly --system admin hint, got: {admin_stderr}"
        );

        let check_out = headless_cli_cmd(&state_dir, "http://127.0.0.1:9")
            .args(["--system", "status", "--check", "--json"])
            .output()
            .await
            .unwrap();
        assert!(check_out.status.success());
        let check_json: serde_json::Value = serde_json::from_slice(&check_out.stdout).unwrap();
        assert_eq!(check_json["healthy"], true);
        assert_eq!(check_json["exit_code"], 0);

        // 2. Old dead PID (`updated_at` hours ago) fails immediately without waiting 4s.
        let dead_pid = u32::MAX - 1;
        let mut stale_old = pub_snap.clone();
        stale_old.pid = dead_pid;
        stale_old.updated_at = "2026-12-12T00:00:00Z".to_string();
        stale_old.write_to_app_paths(&paths).unwrap();
        let t_old = std::time::Instant::now();
        let old_out = headless_cli_cmd(&state_dir, "http://127.0.0.1:9")
            .args(["--system", "status"])
            .output()
            .await
            .unwrap();
        assert!(!old_out.status.success());
        assert!(
            t_old.elapsed() < Duration::from_secs(2),
            "old stopped public-status.json must fail without restart grace delay"
        );

        // 3. Recent dead PID (`updated_at` = now, during `systemctl restart`) waits gracefully for
        //    the restarted service PID to write its boot snapshot and succeeds cleanly!
        let mut restarting_snap = pub_snap.clone();
        restarting_snap.pid = dead_pid;
        restarting_snap.updated_at =
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        restarting_snap.write_to_app_paths(&paths).unwrap();

        let paths_bg = paths.clone();
        let mut booted_snap = pub_snap.clone();
        booted_snap.version = Some("0.5.19".to_string());
        booted_snap.pid = std::process::id();
        booted_snap.active_stage = Some("starting".to_string());
        let writer_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            booted_snap.updated_at =
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            booted_snap.write_to_app_paths(&paths_bg).unwrap();
        });

        let grace_out = headless_cli_cmd(&state_dir, "http://127.0.0.1:9")
            .args(["--system", "status"])
            .output()
            .await
            .unwrap();
        writer_task.await.unwrap();
        assert!(
            grace_out.status.success(),
            "restart grace status failed: {}",
            String::from_utf8_lossy(&grace_out.stderr)
        );
        let grace_txt = String::from_utf8_lossy(&grace_out.stdout);
        assert!(grace_txt.contains("v0.5.19"));
    }

    let _ = fs::set_permissions(paths.socket_path(), fs::Permissions::from_mode(0o600));
    let _ = fs::remove_dir_all(&sock_guard_dir);
}
