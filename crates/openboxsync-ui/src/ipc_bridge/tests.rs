#[cfg(test)]
use super::*;
use openboxsync_core::auth::oauth2::OAuth2ClientConfig;
#[cfg(unix)]
use openboxsync_core::auth::AuthModeConfig;
use openboxsync_core::auth::{BoxCloudEndpoints, BoxCloudPreset};
use openboxsync_core::db::StateStore;
use openboxsync_core::ipc::{
    apply_offline_ignore_mutation, DaemonStatus, DeselectDirtyPolicyDto, IgnoreRuleMutation,
    IpcPayload, IpcRequest, IpcResponse, NotificationMode,
};
use openboxsync_core::paths::AppPaths;
#[cfg(unix)]
use openboxsync_core::paths::RealUserHome;
use openboxsync_core::sharing::SharedLinkAccess;
use std::io::{Read, Write};
use std::net::TcpListener as StdTcpListener;

#[test]
fn test_ipc_bridge_cancel_auth_login_releases_loopback_port_immediately() {
    let probe_sock = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = probe_sock.local_addr().unwrap().port();
    drop(probe_sock);

    let home_dir = std::env::temp_dir().join(format!(
        "boxsync-ui-cancel-test-{}-{}",
        std::process::id(),
        port
    ));
    let _ = std::fs::remove_dir_all(&home_dir);
    let paths = AppPaths::from_root(&home_dir);
    let bridge = IpcBridge::new(paths, "http://127.0.0.1:1".to_string()).unwrap();

    assert!(!bridge.cancel_auth_login());

    bridge.start_native_oauth_login_with_options(
        "cid-test".to_string(),
        "csec-test".to_string(),
        format!("http://127.0.0.1:{port}/callback"),
        Duration::from_secs(60),
        false,
    );

    let mut got_url = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if let Some(ev) = bridge.try_recv() {
            if matches!(ev, UiEvent::AuthUrlGenerated(_)) {
                got_url = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(got_url, "expected AuthUrlGenerated once listener bound");

    assert!(bridge.cancel_auth_login());

    let mut got_cancelled = false;
    let cancel_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < cancel_deadline {
        if let Some(ev) = bridge.try_recv() {
            if matches!(ev, UiEvent::AuthFlowCancelled) {
                got_cancelled = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        got_cancelled,
        "expected AuthFlowCancelled after cancel_auth_login"
    );

    let rebound = StdTcpListener::bind(("127.0.0.1", port))
        .expect("loopback OAuth port must be released immediately after cancel");
    drop(rebound);
    let _ = std::fs::remove_dir_all(&home_dir);
}

#[test]
fn test_preferred_dialog_backends_orders_by_xdg_current_desktop() {
    assert_eq!(
        preferred_dialog_backends(Some("KDE")),
        [DialogBackend::Kdialog, DialogBackend::Zenity]
    );
    assert_eq!(
        preferred_dialog_backends(Some("plasma")),
        [DialogBackend::Kdialog, DialogBackend::Zenity]
    );
    assert_eq!(
        preferred_dialog_backends(Some("LXQt")),
        [DialogBackend::Kdialog, DialogBackend::Zenity]
    );
    assert_eq!(
        preferred_dialog_backends(Some("ubuntu:GNOME")),
        [DialogBackend::Zenity, DialogBackend::Kdialog]
    );
    assert_eq!(
        preferred_dialog_backends(Some("XFCE")),
        [DialogBackend::Zenity, DialogBackend::Kdialog]
    );
    assert_eq!(
        preferred_dialog_backends(None),
        [DialogBackend::Zenity, DialogBackend::Kdialog]
    );
}

#[cfg(unix)]
#[test]
fn test_run_native_dir_picker_with_sanitizes_home_and_handles_cancel_and_unavailable() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    std::fs::create_dir_all(real_home.path()).unwrap();
    let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
    std::fs::create_dir_all(&state_root).unwrap();

    let missing_bin = tmp.path().join("missing-dialog");
    // 1. Both missing -> Unavailable (triggers pure-egui fallback modal)
    assert_eq!(
        run_native_dir_picker_with(
            real_home.path(),
            &real_home,
            &state_root,
            &[DialogBackend::Zenity, DialogBackend::Kdialog],
            &missing_bin,
            &missing_bin,
        ),
        NativeDirPickOutcome::Unavailable
    );

    // 2. First missing, second succeeds AND observes sanitized real HOME
    let mock_kdialog = tmp.path().join("mock-kdialog.sh");
    let picked_out = real_home.path().join("PickedBox");
    let script_ok = format!(
        "#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"$HOME\" != \"{}\" ]]; then exit 99; fi\necho \"{}\"\n",
        real_home.path().display(),
        picked_out.display()
    );
    std::fs::write(&mock_kdialog, script_ok).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&mock_kdialog, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(
        run_native_dir_picker_with(
            real_home.path(),
            &real_home,
            &state_root,
            &[DialogBackend::Zenity, DialogBackend::Kdialog],
            &mock_kdialog,
            &missing_bin,
        ),
        NativeDirPickOutcome::Selected(picked_out)
    );

    // 3. User cancel (exit 1) returns Cancelled without invoking fallback dialog
    let mock_cancel = tmp.path().join("mock-zenity-cancel.sh");
    std::fs::write(&mock_cancel, "#!/usr/bin/env bash\nexit 1\n").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&mock_cancel, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(
        run_native_dir_picker_with(
            real_home.path(),
            &real_home,
            &state_root,
            &[DialogBackend::Zenity, DialogBackend::Kdialog],
            &mock_kdialog,
            &mock_cancel,
        ),
        NativeDirPickOutcome::Cancelled
    );
}

#[cfg(unix)]
#[test]
fn test_ipc_bridge_streamed_cli_login_emits_live_lines_url_and_cancels_cleanly() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
    let paths = AppPaths::from_root(&state_root);
    let bridge = IpcBridge::new(paths.clone(), "http://127.0.0.1:1".to_string()).unwrap();

    let mock_cli = tmp.path().join("mock-box-gui");
    let script = r#"#!/usr/bin/env bash
if [ "$1" = "--version" ]; then
  echo "@box/cli/4.6.0 linux-x64 node-v22.0.0"
  exit 0
fi
if [ "$1" = "login" ] && [ "$2" = "--help" ]; then
  echo "Usage: box login -d --name <name> --no-color"
  exit 0
fi
if [ "$1" = "users:get" ]; then
  echo '{"id":"1","name":"Gov User","login":"gov@example.com"}'
  exit 0
fi
if [ "$1" = "tokens:get" ]; then
  echo "govclitoken0123456789"
  exit 0
fi
echo "Starting enterprise @box/cli login..."
xdg-open "https://account.box-gov.com/api/oauth2/authorize?response_type=code&client_id=govcli&state=g1"
[ -e "$(dirname "$0")/approved" ] || sleep 60
"#;
    std::fs::write(&mock_cli, script).unwrap();
    // The sign-in that works until now.
    let standard = BoxCloudPreset::Standard;
    std::fs::create_dir_all(paths.auth_mode_path().parent().unwrap()).unwrap();
    AuthModeConfig::native(standard, &standard.endpoints())
        .save(&paths.auth_mode_path())
        .unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&mock_cli, std::fs::Permissions::from_mode(0o700)).unwrap();

    let sign_in = || {
        bridge.start_cli_login_with_options(
            format!("  \"{}\"  ", mock_cli.display()),
            BoxCloudPreset::GovCloud,
            BoxCloudPreset::GovCloud.endpoints(),
            Duration::from_secs(60),
            false,
        );
    };
    sign_in();

    let mut saw_line = false;
    let mut saw_url = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline && !(saw_line && saw_url) {
        if let Some(ev) = bridge.try_recv() {
            match ev {
                UiEvent::CliLoginOutputLine(line)
                    if line.contains("Starting enterprise @box/cli login...") =>
                {
                    saw_line = true;
                }
                UiEvent::AuthUrlGenerated(url)
                    if url.starts_with("https://account.box-gov.com/api/oauth2/authorize") =>
                {
                    saw_url = true;
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_line, "expected live streamed CLI output line");
    assert!(saw_url, "expected live intercepted GovCloud CLI auth URL");

    assert!(bridge.cancel_auth_login());
    let mut saw_cancelled = false;
    let cancel_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < cancel_deadline {
        if let Some(UiEvent::AuthFlowCancelled) = bridge.try_recv() {
            saw_cancelled = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_cancelled,
        "expected AuthFlowCancelled after cancelling CLI login"
    );

    let saved_mode = || {
        AuthModeConfig::load(&paths.auth_mode_path())
            .unwrap()
            .unwrap()
    };
    assert_eq!(
        (saved_mode().mode.as_str(), saved_mode().cloud_preset),
        ("native", standard),
        "a sign-in that was given up must leave the working one as it is"
    );

    // Verify a finished sign-in recorded GovCloud preset and trimmed binary path in auth_mode.json,
    // with zero browser profile directories inside .AppImage.home
    std::fs::write(tmp.path().join("approved"), "").unwrap();
    let _program = running_program_that_answers(&paths, "signed in");
    sign_in();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while saved_mode().mode != "cli" && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let saved_mode = saved_mode();
    assert_eq!(saved_mode.mode, "cli");
    assert_eq!(saved_mode.cloud_preset, BoxCloudPreset::GovCloud);
    assert_eq!(
        saved_mode.api_base_url.as_deref(),
        Some("https://api.box-gov.com")
    );
    assert_eq!(saved_mode.cli_bin, Some(mock_cli));
    assert!(!state_root.join(".mozilla").exists());
    assert!(!state_root.join(".config/google-chrome").exists());
}

/// Stands in for the running program, so that a finished sign-in is not checked at Box itself.
fn running_program_that_answers(paths: &AppPaths, answer: &str) -> tokio::runtime::Runtime {
    use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    paths.ensure_dirs().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt
        .block_on(async { IpcServerListener::bind(&paths.socket_path()).await })
        .unwrap();
    let mut answer = serde_json::to_vec(&IpcResponse::Error {
        code: "test".to_string(),
        message: answer.to_string(),
    })
    .unwrap();
    answer.push(b'\n');
    rt.spawn(async move {
        while let Ok(stream) = listener.accept().await {
            let (r, mut w) = split_ipc_server_stream(stream);
            let mut line = String::new();
            let _ = BufReader::new(r).read_line(&mut line).await;
            let _ = w.write_all(&answer).await;
            let _ = w.flush().await;
        }
    });
    rt
}

/// Reads one request (its form body included) and answers it with `json`.
fn answer_http_once(mut stream: std::net::TcpStream, json: &str) {
    let mut request = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).unwrap();
        request.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
        let complete = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |len| len.trim().parse::<usize>().unwrap());
            body.len() >= length
        });
        if n == 0 || complete {
            break;
        }
    }
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    )
    .unwrap();
}

#[test]
fn test_ipc_bridge_native_oauth_port_in_use_diagnostic_and_govcloud_url() {
    use openboxsync_core::auth::explain_auth_error;
    use tempfile::TempDir;

    let held = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = held.local_addr().unwrap().port();
    let redirect = format!("http://127.0.0.1:{port}/callback");

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    let bridge = IpcBridge::new(paths.clone(), "http://127.0.0.1:1".to_string()).unwrap();

    // 1. Port already held -> fails fast with port-in-use diagnostic
    bridge.start_native_oauth_login_with_endpoints(NativeOAuthLoginRequest {
        client_id: " \"gov-cid\" ".to_string(),
        client_secret: " 'gov-csec' ".to_string(),
        redirect_uri: format!(" \"{redirect}\" "),
        preset: BoxCloudPreset::GovCloud,
        endpoints: BoxCloudPreset::GovCloud.endpoints(),
        timeout: Duration::from_secs(10),
        open_browser: false,
    });

    let mut bind_err_msg = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if let Some(UiEvent::AuthFlowCompleted(Err(msg))) = bridge.try_recv() {
            bind_err_msg = Some(msg);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let msg = bind_err_msg.expect("expected port-in-use error");
    assert!(msg.contains("address already in use"));
    assert!(explain_auth_error(&msg, &redirect).is_some());

    // 2. Port free again -> GovCloud authorize URL generated; the credentials are
    //    saved trimmed as soon as Box has accepted the sign-in, and not before.
    drop(held);
    let _program = running_program_that_answers(&paths, "signed in");
    let token_server = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let token_url = format!("http://{}/token", token_server.local_addr().unwrap());
    let token_answers = std::thread::spawn(move || {
        let (stream, _) = token_server.accept().unwrap();
        answer_http_once(
            stream,
            r#"{"access_token":"a","refresh_token":"r","expires_in":3600}"#,
        );
    });
    bridge.start_native_oauth_login_with_endpoints(NativeOAuthLoginRequest {
        client_id: " \"gov-cid\" ".to_string(),
        client_secret: " 'gov-csec' ".to_string(),
        redirect_uri: redirect,
        preset: BoxCloudPreset::GovCloud,
        endpoints: BoxCloudEndpoints {
            token_url,
            ..BoxCloudPreset::GovCloud.endpoints()
        },
        timeout: Duration::from_secs(30),
        open_browser: false,
    });

    let mut gen_url = None;
    let deadline2 = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline2 {
        if let Some(UiEvent::AuthUrlGenerated(u)) = bridge.try_recv() {
            gen_url = Some(u);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let url = gen_url.expect("expected GovCloud authorize URL");
    assert!(url.starts_with("https://account.box-gov.com/api/oauth2/authorize?"));
    assert!(url.contains("client_id=gov-cid"));
    assert!(
        !paths.oauth_client_path().exists(),
        "nothing may be replaced before the sign-in has worked"
    );

    // Box sends the browser back to the address given in the authorize URL.
    let query = |name: &str| {
        url.split(['?', '&'])
            .find_map(|part| part.strip_prefix(&format!("{name}=")))
            .unwrap()
            .to_string()
    };
    let callback = query("redirect_uri")
        .replace("%3A", ":")
        .replace("%2F", "/");
    let host = callback
        .strip_prefix("http://")
        .and_then(|rest| rest.strip_suffix("/callback"))
        .unwrap();
    let mut browser = std::net::TcpStream::connect(host).unwrap();
    write!(
        browser,
        "GET /callback?code=x&state={} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
        query("state")
    )
    .unwrap();
    let mut outcome = None;
    let deadline3 = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline3 && outcome.is_none() {
        if let Some(UiEvent::AuthFlowCompleted(result)) = bridge.try_recv() {
            outcome = Some(result);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        outcome
            .expect("expected the sign-in to finish")
            .unwrap_err()
            .ends_with("[test] signed in"),
        "the running program must be told about the new sign-in"
    );
    token_answers.join().unwrap();

    let saved_oauth = OAuth2ClientConfig::load(&paths.oauth_client_path()).unwrap();
    assert_eq!(saved_oauth.client_id, "gov-cid");
    assert_eq!(saved_oauth.client_secret, "gov-csec");
    assert_eq!(saved_oauth.cloud_preset, BoxCloudPreset::GovCloud);
    assert_eq!(saved_oauth.api_base_url, "https://api.box-gov.com");
}

#[test]
fn test_ipc_bridge_serializes_status_actions_fifo_retries_sync_busy_and_honors_cancel() {
    use openboxsync_core::ipc::{DaemonPhase, QueueMetricsDto};
    use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener};
    use openboxsync_core::startup::AuthHealth;
    use std::sync::atomic::AtomicUsize;
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let paths = AppPaths::from_root(&state_root);
    let sock_path = paths.socket_path();

    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let seen_prefixes = Arc::new(StdMutex::new(Vec::<String>::new()));

    let in_flight_srv = Arc::clone(&in_flight);
    let max_in_flight_srv = Arc::clone(&max_in_flight);
    let seen_prefixes_srv = Arc::clone(&seen_prefixes);
    let sock_for_srv = sock_path.clone();
    let state_root_str = state_root.display().to_string();

    let srv_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let (ready_tx, ready_rx) = mpsc::channel();
    let srv_handle = srv_rt.spawn(async move {
        let listener = IpcServerListener::bind(&sock_for_srv).await.unwrap();
        let _ = ready_tx.send(());
        let mut item3_attempts = 0usize;

        for _ in 0..3 {
            let Ok(stream) = listener.accept().await else {
                break;
            };
            let active_now = in_flight_srv.fetch_add(1, Ordering::SeqCst) + 1;
            max_in_flight_srv.fetch_max(active_now, Ordering::SeqCst);

            let (r, mut w) = split_ipc_server_stream(stream);
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let req: IpcRequest = serde_json::from_str(&line).unwrap();

            let resp = match req {
                IpcRequest::DeselectSubtree {
                    rel_path_prefix, ..
                } => {
                    seen_prefixes_srv
                        .lock()
                        .unwrap()
                        .push(rel_path_prefix.clone());
                    if rel_path_prefix == "Item1" {
                        // Hold briefly so Item2 cancel is already recorded before Item1 ends.
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    if rel_path_prefix == "Item3" && item3_attempts == 0 {
                        item3_attempts += 1;
                        IpcResponse::Error {
                            code: "sync_busy".to_string(),
                            message: "background sync busy".to_string(),
                        }
                    } else {
                        IpcResponse::Ok(IpcPayload::Ack {
                            message: format!("Skipped '{rel_path_prefix}'"),
                            status: DaemonStatus {
                                pid: 1,
                                version: Some(openboxsync_core::APP_VERSION.to_string()),
                                uptime_secs: 1,
                                state_root: state_root_str.clone(),
                                phase: DaemonPhase::Idle,
                                paused: false,
                                headless_mode: false,
                                system_mode: false,
                                autostart_enabled: false,
                                desktop_shortcut_enabled: false,
                                badges_enabled: false,
                                notification_mode: NotificationMode::default(),
                                default_shared_link_access: SharedLinkAccess::default(),
                                allowed_shared_link_access_levels: Vec::new(),
                                auth_configured: true,
                                auth_health: AuthHealth::Healthy,
                                watched_roots_count: 1,
                                roots: Vec::new(),
                                queue: QueueMetricsDto::default(),
                                active_transfers: Vec::new(),
                                recent_transfers: Vec::new(),
                                active_operation: None,
                                queued_operations: Vec::new(),
                                queued_operations_total: 0,
                                pending_conflicts: 0,
                                rejected_uploads_count: 0,
                                warnings: Vec::new(),
                                recovery_issues: Vec::new(),
                                circuit_breaker: None,
                                waiting_folders: Vec::new(),
                                circuit_breakers: Vec::new(),
                                move_rejections: Vec::new(),
                                update_status: None,
                                transfer_settings: None,
                                api_telemetry: None,
                                alert_email: None,
                                disk_health: None,
                                max_upload_size_bytes: None,
                                last_sync_at: None,
                                last_error: None,
                            },
                        })
                    }
                }
                other => panic!("unexpected mock request: {other:?}"),
            };

            let mut bytes = serde_json::to_vec(&resp).unwrap();
            bytes.push(b'\n');
            w.write_all(&bytes).await.unwrap();
            w.flush().await.unwrap();
            in_flight_srv.fetch_sub(1, Ordering::SeqCst);
        }
    });
    ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();

    let bridge = IpcBridge::new_with_retry_delay(
        paths,
        "http://127.0.0.1:1".to_string(),
        Duration::from_millis(25),
    )
    .unwrap();

    for (id, rel) in [(1, "Item1"), (2, "Item2"), (3, "Item3")] {
        bridge.enqueue_status_action(
            id,
            StatusActionSpec::DeselectSubtree {
                root_id: 1,
                root_name: "Box".to_string(),
                rel_path_prefix: rel.to_string(),
                dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
            },
        );
    }
    // Cancel Item2 before Item1 finishes -> Item2 must never hit the socket!
    bridge.cancel_queued_action(2);

    let mut events_log: Vec<(u64, &'static str)> = Vec::new();
    let mut saw_retry_progress = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline && events_log.len() < 5 {
        if let Some(ev) = bridge.try_recv() {
            match ev {
                UiEvent::ActionJobStarted { id } => events_log.push((id, "started")),
                UiEvent::ActionJobProgress { id, detail } => {
                    if id == 3 && detail.contains("Waiting for background sync") {
                        saw_retry_progress = true;
                    }
                }
                UiEvent::ActionJobFinished { id, outcome } => {
                    let tag = match *outcome {
                        ActionJobOutcome::DeselectDone { .. } => "done",
                        ActionJobOutcome::Cancelled => "cancelled",
                        other => panic!("unexpected outcome for id={id}: {other:?}"),
                    };
                    events_log.push((id, tag));
                }
                _ => {}
            }
        } else {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    srv_rt.block_on(srv_handle).unwrap();
    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        1,
        "queued mutations must execute strictly one at a time (never concurrently)"
    );
    assert!(
        saw_retry_progress,
        "expected cooperative sync_busy retry progress event for Item3"
    );
    assert_eq!(
        events_log,
        vec![
            (1, "started"),
            (1, "done"),
            (2, "cancelled"),
            (3, "started"),
            (3, "done"),
        ]
    );
    assert_eq!(
        *seen_prefixes.lock().unwrap(),
        vec![
            "Item1".to_string(),
            "Item3".to_string(),
            "Item3".to_string(),
        ],
        "Item2 must be skipped without hitting daemon, and Item3 must retry once after sync_busy"
    );
}

#[test]
fn test_ipc_bridge_superseding_auth_login_suppresses_stale_cancelled_event() {
    let p1_sock = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port1 = p1_sock.local_addr().unwrap().port();
    drop(p1_sock);
    let p2_sock = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port2 = p2_sock.local_addr().unwrap().port();
    drop(p2_sock);

    let tmp = tempfile::TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    let bridge = IpcBridge::new(paths, "http://127.0.0.1:1".to_string()).unwrap();

    // Start login #1 on port1 and wait until its loopback listener is active.
    bridge.start_native_oauth_login_with_options(
        "cid-one".to_string(),
        "csec-one".to_string(),
        format!("http://127.0.0.1:{port1}/callback"),
        Duration::from_secs(60),
        false,
    );
    let deadline1 = std::time::Instant::now() + Duration::from_secs(3);
    let mut saw_url1 = false;
    while std::time::Instant::now() < deadline1 {
        if let Some(UiEvent::AuthUrlGenerated(u)) = bridge.try_recv() {
            if u.contains("cid-one") {
                saw_url1 = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_url1, "expected AuthUrlGenerated for login #1");

    // Immediately supersede login #1 with login #2 on port2.
    bridge.start_native_oauth_login_with_options(
        "cid-two".to_string(),
        "csec-two".to_string(),
        format!("http://127.0.0.1:{port2}/callback"),
        Duration::from_secs(60),
        false,
    );

    let deadline2 = std::time::Instant::now() + Duration::from_secs(3);
    let mut saw_url2 = false;
    let mut saw_stale_cancel = false;
    while std::time::Instant::now() < deadline2 {
        if let Some(ev) = bridge.try_recv() {
            match ev {
                UiEvent::AuthUrlGenerated(u) if u.contains("cid-two") => {
                    saw_url2 = true;
                    break;
                }
                UiEvent::AuthFlowCancelled => {
                    saw_stale_cancel = true;
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Drain briefly to make sure no delayed `AuthFlowCancelled` from login #1 arrives.
    std::thread::sleep(Duration::from_millis(60));
    while let Some(ev) = bridge.try_recv() {
        if matches!(ev, UiEvent::AuthFlowCancelled) {
            saw_stale_cancel = true;
        }
    }
    assert!(saw_url2, "expected AuthUrlGenerated for login #2");
    assert!(
        !saw_stale_cancel,
        "superseded login #1 must NEVER emit a stale AuthFlowCancelled that clobbers login #2"
    );

    // Explicit cancel of active login #2 MUST still emit AuthFlowCancelled!
    assert!(bridge.cancel_auth_login());
    let deadline3 = std::time::Instant::now() + Duration::from_secs(3);
    let mut saw_active_cancel = false;
    while std::time::Instant::now() < deadline3 {
        if let Some(UiEvent::AuthFlowCancelled) = bridge.try_recv() {
            saw_active_cancel = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_active_cancel,
        "explicit cancel of active login #2 must still emit AuthFlowCancelled"
    );
}

#[test]
fn test_ipc_bridge_ignore_path_tester_drops_stale_out_of_order_responses() {
    use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let paths = AppPaths::from_root(&state_root);
    let sock_for_srv = paths.socket_path();

    let srv_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let srv_handle = srv_rt.spawn(async move {
        let listener = IpcServerListener::bind(&sock_for_srv).await.unwrap();
        let _ = ready_tx.send(());
        let mut conns = Vec::new();
        for _ in 0..2 {
            let Ok(stream) = listener.accept().await else {
                break;
            };
            conns.push(tokio::spawn(async move {
                let (r, mut w) = split_ipc_server_stream(stream);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: IpcRequest = serde_json::from_str(&line).unwrap();
                if let IpcRequest::TestIgnorePath { sample_path, .. } = req {
                    if sample_path == "slow-stale.log" {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                    let resp = IpcResponse::Ok(IpcPayload::IgnorePathTested(Box::new(
                        IgnorePathTestResultDto {
                            sample_path: sample_path.clone(),
                            is_dir: false,
                            root_id: None,
                            root_name: None,
                            current: openboxsync_core::ignore::IgnorePathEvaluation {
                                ignored: sample_path.ends_with(".log"),
                                matched_layer: None,
                                matched_pattern: None,
                                matched_ancestor_dir: None,
                                kept_by_negation: false,
                            },
                            draft_pattern: None,
                            draft_evaluation: None,
                            draft_tracked_preview: None,
                        },
                    )));
                    let mut bytes = serde_json::to_vec(&resp).unwrap();
                    bytes.push(b'\n');
                    w.write_all(&bytes).await.unwrap();
                    w.flush().await.unwrap();
                }
            }));
        }
        for c in conns {
            let _ = c.await;
        }
    });
    ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();

    let bridge = IpcBridge::new(paths, "http://127.0.0.1:1".to_string()).unwrap();
    bridge.test_ignore_path(None, "slow-stale.log".to_string(), false, None, None);
    bridge.test_ignore_path(None, "fast-fresh.rs".to_string(), false, None, None);

    srv_rt.block_on(srv_handle).unwrap();
    // Allow both spawned bridge tasks to complete and enqueue any events.
    std::thread::sleep(Duration::from_millis(50));

    let mut received = Vec::new();
    while let Some(ev) = bridge.try_recv() {
        if let UiEvent::IgnorePathTested(Ok(res)) = ev {
            received.push(res.sample_path);
        }
    }
    assert_eq!(
        received,
        vec!["fast-fresh.rs".to_string()],
        "delayed stale IgnorePathTested response must be dropped instead of overwriting newer result"
    );
}

#[test]
fn test_ipc_bridge_ignore_rules_offline_fallback_and_restart_retry() {
    use openboxsync_core::ignore::IgnorePresetId;
    use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener};
    use std::time::Instant;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tmp = tempfile::TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("ui-offline-ignore.home"));
    paths.ensure_dirs().unwrap();
    {
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        store.add_global_ignore_rule("*.initial").unwrap();
    }

    // 1. Daemon completely offline: `refresh_ignore_rules` and `update_ignore_rules` fall back
    //    to SQLite cleanly with friendly plain-English feedback.
    let bridge = IpcBridge::new_with_retry_delay(
        paths.clone(),
        "http://127.0.0.1:1".to_string(),
        Duration::from_millis(20),
    )
    .unwrap();
    bridge.refresh_ignore_rules();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut loaded_snap = None;
    while Instant::now() < deadline {
        if let Some(UiEvent::IgnoreRulesLoaded(res)) = bridge.try_recv() {
            loaded_snap = Some(res.expect("offline refresh_ignore_rules must succeed"));
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let snap = loaded_snap.expect("timed out waiting for offline IgnoreRulesLoaded");
    assert!(snap.global_rules.iter().any(|r| r.pattern == "*.initial"));

    bridge.update_ignore_rules(IgnoreRuleMutation::AddGlobalRule {
        pattern: "*.offline-saved".to_string(),
    });
    let mut offline_upd = None;
    while Instant::now() < deadline {
        if let Some(UiEvent::IgnoreRulesUpdated { result, .. }) = bridge.try_recv() {
            offline_upd = Some(result.expect("offline update_ignore_rules must succeed"));
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let upd = offline_upd.expect("timed out waiting for offline IgnoreRulesUpdated");
    assert!(
        upd.message.contains("saved directly") && !upd.message.contains("run.sock"),
        "unexpected offline update message: {}",
        upd.message
    );
    assert!(upd
        .snapshot
        .global_rules
        .iter()
        .any(|r| r.pattern == "*.offline-saved"));

    // 2. Daemon mid-restart: socket is down on attempt 0, then binds 25ms later and answers live.
    let sock_for_srv = paths.socket_path();
    let paths_for_srv = paths.clone();
    let srv_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let srv_handle = srv_rt.spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let listener = IpcServerListener::bind(&sock_for_srv).await.unwrap();
        let stream = listener.accept().await.unwrap();
        let (r, mut w) = split_ipc_server_stream(stream);
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let req: IpcRequest = serde_json::from_str(&line).unwrap();
        if let IpcRequest::UpdateIgnoreRules { mutation } = req {
            let store = StateStore::open_in_app_paths(&paths_for_srv).unwrap();
            let mut res = apply_offline_ignore_mutation(&store, mutation).unwrap();
            res.message = format!("Live daemon applied: {}", res.message);
            let resp = IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(Box::new(res)));
            let mut bytes = serde_json::to_vec(&resp).unwrap();
            bytes.push(b'\n');
            w.write_all(&bytes).await.unwrap();
            w.flush().await.unwrap();
        }
    });

    bridge.update_ignore_rules(IgnoreRuleMutation::SetPreset {
        preset: IgnorePresetId::IdeMetadata,
        enabled: true,
    });
    let deadline2 = Instant::now() + Duration::from_secs(3);
    let mut live_upd = None;
    while Instant::now() < deadline2 {
        if let Some(UiEvent::IgnoreRulesUpdated { result, .. }) = bridge.try_recv() {
            live_upd = Some(result.expect("retried live update_ignore_rules must succeed"));
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = srv_rt.block_on(srv_handle);
    let live_res = live_upd.expect("timed out waiting for retried IgnoreRulesUpdated");
    assert!(
        live_res.message.starts_with("Live daemon applied:"),
        "update_ignore_rules should retry across brief restart gap and hit live daemon, got: {}",
        live_res.message
    );
}

fn minimal_test_daemon_status(state_root: &std::path::Path) -> DaemonStatus {
    use openboxsync_core::ipc::{DaemonPhase, QueueMetricsDto};
    use openboxsync_core::startup::AuthHealth;

    DaemonStatus {
        pid: 1,
        version: Some(openboxsync_core::APP_VERSION.to_string()),
        uptime_secs: 1,
        state_root: state_root.display().to_string(),
        phase: DaemonPhase::Idle,
        paused: false,
        headless_mode: false,
        system_mode: false,
        autostart_enabled: false,
        desktop_shortcut_enabled: false,
        badges_enabled: false,
        notification_mode: NotificationMode::default(),
        default_shared_link_access: SharedLinkAccess::default(),
        allowed_shared_link_access_levels: Vec::new(),
        auth_configured: true,
        auth_health: AuthHealth::Healthy,
        watched_roots_count: 1,
        roots: Vec::new(),
        queue: QueueMetricsDto::default(),
        active_transfers: Vec::new(),
        recent_transfers: Vec::new(),
        active_operation: None,
        queued_operations: Vec::new(),
        queued_operations_total: 0,
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings: Vec::new(),
        recovery_issues: Vec::new(),
        circuit_breaker: None,
        waiting_folders: Vec::new(),
        circuit_breakers: Vec::new(),
        move_rejections: Vec::new(),
        update_status: None,
        transfer_settings: None,
        api_telemetry: None,
        alert_email: None,
        disk_health: None,
        max_upload_size_bytes: None,
        last_sync_at: None,
        last_error: None,
    }
}

#[test]
fn test_include_unsynced_remote_folder_keep_online_only_uses_make_subtree_online_only_atomically() {
    use openboxsync_core::ipc::UnsyncedRemoteFolderEntryDto;
    use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener};
    use std::time::Instant;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let paths = AppPaths::from_root(&state_root);
    let sock_for_srv = paths.socket_path();

    let seen_requests = Arc::new(StdMutex::new(Vec::<IpcRequest>::new()));
    let seen_srv = Arc::clone(&seen_requests);
    let status_template = minimal_test_daemon_status(&state_root);

    let srv_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let srv_handle = srv_rt.spawn(async move {
        let listener = IpcServerListener::bind(&sock_for_srv).await.unwrap();
        let _ = ready_tx.send(());
        let mut make_calls = 0usize;
        for _ in 0..5 {
            let Ok(stream) = listener.accept().await else {
                break;
            };
            let (r, mut w) = split_ipc_server_stream(stream);
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let req: IpcRequest = serde_json::from_str(&line).unwrap();
            seen_srv.lock().unwrap().push(req.clone());

            let resp = match req {
                IpcRequest::MakeSubtreeOnlineOnly { path } => {
                    make_calls += 1;
                    match make_calls {
                        1 => IpcResponse::Ok(IpcPayload::RootUpdated {
                            root: RootStatusSummary {
                                id: 9,
                                box_folder_id: "200".to_string(),
                                name: "Archive".to_string(),
                                sync_mode: SyncMode::OnlineOnly,
                                effective_path: path,
                                enabled: true,
                                watched_by_inotify: false,
                                tracked_items: 0,
                                last_full_scan_at: None,
                                scan_priority: openboxsync_core::db::RootScanPriority::default(),
                                backup_delete_policy: None,
                                oversized_file_policy: None,
                                incompatible_name_policy: None,
                                backup_progress: None,
                                excluded_rel_paths: Vec::new(),
                                excluded_box_ids: Vec::new(),
                            },
                            status: status_template.clone(),
                        }),
                        2 => IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                            rel_path_prefix: "Archive".to_string(),
                            dirty_paths: vec!["Archive/unsynced.txt".to_string()],
                        }),
                        _ => IpcResponse::Error {
                            code: "fuse_unavailable".to_string(),
                            message: "FUSE is unavailable".to_string(),
                        },
                    }
                }
                IpcRequest::IncludeSubtree { .. } => IpcResponse::Ok(IpcPayload::Ack {
                    message: "included".to_string(),
                    status: status_template.clone(),
                }),
                other => panic!("unexpected IPC request sent by UI flow: {other:?}"),
            };

            let mut bytes = serde_json::to_vec(&resp).unwrap();
            bytes.push(b'\n');
            w.write_all(&bytes).await.unwrap();
            w.flush().await.unwrap();
        }
    });
    ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();

    let bridge = IpcBridge::new(paths, "http://127.0.0.1:1".to_string()).unwrap();
    let parent_dir = tmp.path().join("Box");
    let entry = UnsyncedRemoteFolderEntryDto {
        box_id: "200".to_string(),
        name: "Archive".to_string(),
        rel_path_in_root: "Archive".to_string(),
        modified_at: None,
        web_url: "https://app.box.com/folder/200".to_string(),
    };
    let expected_child = parent_dir.join("Archive").display().to_string();

    let recv_included = || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Some(UiEvent::UnsyncedFolderIncluded { result, .. }) = bridge.try_recv() {
                return result;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for UiEvent::UnsyncedFolderIncluded");
    };

    // 1. Keep Online-Only (0 B) inside local disk root -> succeeds via single MakeSubtreeOnlineOnly.
    bridge.include_unsynced_remote_folder(
        parent_dir.display().to_string(),
        1,
        SyncMode::ActiveTwoWay,
        entry.clone(),
        false,
    );
    let (summary, status_opt) = recv_included().expect("Keep Online-Only should succeed");
    assert!(summary.contains("Online-Only (0 B)"));
    assert!(status_opt.is_some());

    // 2. DirtyFilesBlocked from MakeSubtreeOnlineOnly -> surfaced as Err (never falsely Ok!).
    bridge.include_unsynced_remote_folder(
        parent_dir.display().to_string(),
        1,
        SyncMode::ActiveTwoWay,
        entry.clone(),
        false,
    );
    let dirty_err = recv_included().expect_err("DirtyFilesBlocked must fail");
    assert!(
        dirty_err.contains("dirty_local_edits") && dirty_err.contains("Archive/unsynced.txt"),
        "unexpected dirty error: {dirty_err}"
    );

    // 3. Daemon error from MakeSubtreeOnlineOnly -> surfaced cleanly without touching exclusions.
    bridge.include_unsynced_remote_folder(
        parent_dir.display().to_string(),
        1,
        SyncMode::ActiveTwoWay,
        entry.clone(),
        false,
    );
    let fuse_err = recv_included().expect_err("fuse_unavailable must fail");
    assert!(
        fuse_err.contains("[fuse_unavailable]"),
        "unexpected fuse error: {fuse_err}"
    );

    // 4. Keep Offline inside local disk root -> IncludeSubtree { hydrate: true }.
    bridge.include_unsynced_remote_folder(
        parent_dir.display().to_string(),
        1,
        SyncMode::ActiveTwoWay,
        entry.clone(),
        true,
    );
    let (off_summary, _) = recv_included().expect("Keep Offline should succeed");
    assert!(off_summary.contains("Offline"));

    // 5. Keep Online-Only inside OnlineOnly parent -> IncludeSubtree { hydrate: false }.
    bridge.include_unsynced_remote_folder(
        parent_dir.display().to_string(),
        1,
        SyncMode::OnlineOnly,
        entry,
        false,
    );
    let (onl_summary, _) = recv_included().expect("OnlineOnly parent include should succeed");
    assert!(onl_summary.contains("Online-Only (0 B)"));

    srv_rt.block_on(srv_handle).unwrap();
    let recorded = seen_requests.lock().unwrap();
    assert_eq!(recorded.len(), 5);
    assert!(matches!(
        &recorded[0],
        IpcRequest::MakeSubtreeOnlineOnly { path } if path == &expected_child
    ));
    assert!(matches!(
        &recorded[1],
        IpcRequest::MakeSubtreeOnlineOnly { path } if path == &expected_child
    ));
    assert!(matches!(
        &recorded[2],
        IpcRequest::MakeSubtreeOnlineOnly { path } if path == &expected_child
    ));
    assert!(matches!(
        &recorded[3],
        IpcRequest::IncludeSubtree { hydrate: true, .. }
    ));
    assert!(matches!(
        &recorded[4],
        IpcRequest::IncludeSubtree { hydrate: false, .. }
    ));
}

#[test]
fn test_tools_ipc_direct_sqlite_fallback_strictly_gated_on_socket_down_not_timeout() {
    use openboxsync_core::db::{ActivityLevel, NewActivityEntry};
    use openboxsync_core::ipc::ActivityHistoryFilter;
    use openboxsync_core::platform::IpcServerListener;
    use std::time::Instant;

    let tmp = tempfile::TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("ui-tools-fallback.home"));
    paths.ensure_dirs().unwrap();
    {
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        store
            .set_notification_mode_meta(NotificationMode::ImportantOnly)
            .unwrap();
        store
            .log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "test_seed".to_string(),
                sync_root_id: None,
                box_id: None,
                rel_path: None,
                message: "seeded-activity-entry".to_string(),
                details_json: None,
            })
            .unwrap();
    }

    let bridge = IpcBridge::new(paths.clone(), "http://127.0.0.1:1".to_string()).unwrap();
    let offline_profile = tmp.path().join("offline-profile.json");
    let offline_zip = tmp.path().join("offline-diag.zip");

    let wait_event = |predicate: &dyn Fn(&UiEvent) -> bool| -> UiEvent {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(ev) = bridge.try_recv() {
                if predicate(&ev) {
                    return ev;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for expected UiEvent");
    };

    // 1. Daemon socket DOWN: all 6 tools endpoints fall back cleanly to SQLite.
    bridge.refresh_alert_email_status();
    assert!(matches!(
        wait_event(&|e| matches!(e, UiEvent::AlertEmailStatusLoaded(_))),
        UiEvent::AlertEmailStatusLoaded(Ok(_))
    ));

    bridge.export_config_profile(offline_profile.clone());
    assert!(matches!(
        wait_event(&|e| matches!(e, UiEvent::ConfigProfileExported(_))),
        UiEvent::ConfigProfileExported(Ok(_))
    ));
    assert!(offline_profile.is_file());

    bridge.dry_run_import_config_profile(offline_profile.clone(), false);
    let exported_snap = match wait_event(&|e| matches!(e, UiEvent::ConfigProfileDryRunReady { .. }))
    {
        UiEvent::ConfigProfileDryRunReady {
            result: Ok((snap, _rep)),
            ..
        } => *snap,
        other => panic!("expected offline ConfigProfileDryRunReady Ok, got {other:?}"),
    };

    bridge.apply_imported_config_profile(exported_snap.clone(), false);
    assert!(matches!(
        wait_event(&|e| matches!(e, UiEvent::ConfigProfileImported(_))),
        UiEvent::ConfigProfileImported(Ok(_))
    ));

    bridge.export_diagnostic_bundle(offline_zip.clone(), false);
    assert!(matches!(
        wait_event(&|e| matches!(e, UiEvent::DiagnosticBundleExported(_))),
        UiEvent::DiagnosticBundleExported(Ok(_))
    ));
    assert!(offline_zip.is_file());

    bridge.query_activity_history(ActivityHistoryFilter::All, None, 20);
    match wait_event(&|e| matches!(e, UiEvent::ActivityHistoryLoaded(_))) {
        UiEvent::ActivityHistoryLoaded(Ok(hist)) => {
            assert!(hist
                .items
                .iter()
                .any(|e| e.message == "seeded-activity-entry"));
        }
        other => panic!("expected offline ActivityHistoryLoaded Ok, got {other:?}"),
    }

    // 2. Daemon socket ALIVE but stalling without replying (IPC timeout / StillWorking):
    //    NONE of the 6 tools endpoints may fall back to direct SQLite access!
    let sock_for_srv = paths.socket_path();
    let srv_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let srv_handle = srv_rt.spawn(async move {
        let listener = IpcServerListener::bind(&sock_for_srv).await.unwrap();
        let _ = ready_tx.send(());
        let mut held_streams = Vec::new();
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    if let Ok(stream) = accepted {
                        // Hold accepted sockets open without answering so the client hits timeout.
                        held_streams.push(stream);
                    } else {
                        break;
                    }
                }
            }
        }
        drop(held_streams);
    });
    ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();

    let short_timeout = Duration::from_millis(80);
    let timeout_profile = tmp.path().join("timeout-profile.json");
    let timeout_zip = tmp.path().join("timeout-diag.zip");
    let mut mutated_snap = exported_snap;
    mutated_snap.notification_mode = NotificationMode::QuietTrayOnly;

    bridge.refresh_alert_email_status_with_timeout(short_timeout);
    match wait_event(&|e| matches!(e, UiEvent::AlertEmailStatusLoaded(_))) {
        UiEvent::AlertEmailStatusLoaded(Err(msg)) => {
            assert!(
                crate::state::is_daemon_timeout_error(&msg)
                    && !crate::state::is_daemon_socket_down_error(&msg),
                "expected timeout error without SQLite fallback, got: {msg}"
            );
        }
        other => panic!("must NOT fall back to SQLite on alert email timeout, got {other:?}"),
    }

    bridge.export_config_profile_with_timeout(timeout_profile.clone(), short_timeout);
    match wait_event(&|e| matches!(e, UiEvent::ConfigProfileExported(_))) {
        UiEvent::ConfigProfileExported(Err(msg)) => {
            assert!(
                crate::state::is_daemon_timeout_error(&msg),
                "expected timeout error, got: {msg}"
            );
        }
        other => panic!("must NOT fall back to SQLite on config export timeout, got {other:?}"),
    }
    assert!(
        !timeout_profile.exists(),
        "timed-out export_config_profile must not write fallback profile file"
    );

    bridge.dry_run_import_config_profile_with_timeout(
        offline_profile.clone(),
        false,
        short_timeout,
    );
    match wait_event(&|e| matches!(e, UiEvent::ConfigProfileDryRunReady { .. })) {
        UiEvent::ConfigProfileDryRunReady {
            result: Err(msg), ..
        } => {
            assert!(
                crate::state::is_daemon_still_working_error(&msg)
                    && !crate::state::is_daemon_socket_down_error(&msg),
                "expected still-working error without SQLite fallback, got: {msg}"
            );
        }
        other => panic!("must NOT fall back to SQLite on dry-run import timeout, got {other:?}"),
    }

    bridge.apply_imported_config_profile_with_timeout(mutated_snap, false, short_timeout);
    match wait_event(&|e| matches!(e, UiEvent::ConfigProfileImported(_))) {
        UiEvent::ConfigProfileImported(Err(msg)) => {
            assert!(
                crate::state::is_daemon_still_working_error(&msg),
                "expected still-working error without SQLite write fallback, got: {msg}"
            );
        }
        other => panic!("must NOT fall back to SQLite write on import timeout, got {other:?}"),
    }
    {
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        assert_eq!(
            store.notification_mode().unwrap(),
            NotificationMode::ImportantOnly,
            "timed-out apply_imported_config_profile must NEVER mutate SQLite directly"
        );
    }

    bridge.export_diagnostic_bundle_with_timeout(timeout_zip.clone(), false, short_timeout);
    match wait_event(&|e| matches!(e, UiEvent::DiagnosticBundleExported(_))) {
        UiEvent::DiagnosticBundleExported(Err(msg)) => {
            assert!(
                crate::state::is_daemon_still_working_error(&msg),
                "expected still-working error without SQLite fallback, got: {msg}"
            );
        }
        other => panic!("must NOT fall back to SQLite on diagnostic export timeout, got {other:?}"),
    }
    assert!(
        !timeout_zip.exists(),
        "timed-out export_diagnostic_bundle must not write fallback zip"
    );

    bridge.query_activity_history_with_timeout(ActivityHistoryFilter::All, None, 20, short_timeout);
    match wait_event(&|e| matches!(e, UiEvent::ActivityHistoryLoaded(_))) {
        UiEvent::ActivityHistoryLoaded(Err(msg)) => {
            assert!(
                crate::state::is_daemon_timeout_error(&msg),
                "expected timeout error without SQLite fallback, got: {msg}"
            );
        }
        other => panic!("must NOT fall back to SQLite on activity history timeout, got {other:?}"),
    }

    let _ = stop_tx.send(true);
    srv_rt.block_on(srv_handle).unwrap();
}
