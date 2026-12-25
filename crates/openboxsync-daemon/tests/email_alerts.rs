use async_trait::async_trait;
use chrono::{Duration, Utc};
use openboxsync_core::alerts::http::HttpEmailTransport;
use openboxsync_core::alerts::smtp::SmtpTransport;
use openboxsync_core::alerts::{
    dispatch_due_alert_emails, load_alert_email_config, run_watchdog_email_check,
    AlertDeliveryError, AlertDeliveryErrorKind, AlertDispatchOutcome, AlertEmailConfig,
    AlertEmailConfigureRequest, AlertEmailMessage, AlertEmailTransport, AlertIncidentKind,
    AlertIncidentUpdate, AlertTransportConfig, HttpEmailConfig, HttpEmailProvider, SendmailConfig,
    SmtpConfig, SmtpProviderPreset, SmtpSecurityMode, DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
    MAX_ALERT_EMAILS_PER_HOUR,
};
use openboxsync_core::auth::AuthProvider;
use openboxsync_core::db::skipped_paths::SkipProblem;
use openboxsync_core::db::{format_utc, NewSyncRoot, StateStore, SyncMode};
use openboxsync_core::ipc::{IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::service::{
    HealthCheckVerdict, HEALTH_EXIT_DAEMON_UNREACHABLE, HEALTH_EXIT_OK,
};
use openboxsync_core::startup::StartupEnvironment;
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[derive(Clone, Default)]
struct RecordingTransport {
    sent: Arc<StdMutex<Vec<AlertEmailMessage>>>,
    fail_mode: Arc<AtomicBool>,
    fail_count: Arc<AtomicUsize>,
}

impl RecordingTransport {
    fn messages(&self) -> Vec<AlertEmailMessage> {
        self.sent.lock().unwrap().clone()
    }

    fn set_failing(&self, failing: bool) {
        self.fail_mode.store(failing, Ordering::SeqCst);
    }
}

#[async_trait]
impl AlertEmailTransport for RecordingTransport {
    fn kind_label(&self) -> &'static str {
        "mock_recording"
    }

    async fn send_email(&self, message: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
        if self.fail_mode.load(Ordering::SeqCst) {
            self.fail_count.fetch_add(1, Ordering::SeqCst);
            return Err(AlertDeliveryError::new(
                AlertDeliveryErrorKind::SoftBounceOrTransient,
                "simulated SMTP 451 temporary outage",
                None,
            ));
        }
        self.sent.lock().unwrap().push(message.clone());
        Ok(())
    }
}

struct StaticAuthProvider;

#[async_trait]
impl AuthProvider for StaticAuthProvider {
    fn provider_name(&self) -> &'static str {
        "static_test"
    }

    async fn access_token(&self) -> Result<String, openboxsync_core::auth::AuthError> {
        Ok("test-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, openboxsync_core::auth::AuthError> {
        Ok("test-token".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn extract_six_digit_code(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Code:") {
            let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() == 6 {
                return Some(digits);
            }
        }
    }
    None
}

async fn spawn_mock_smtp_server(
    mode: &'static str,
) -> (u16, Arc<StdMutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(StdMutex::new(Vec::<String>::new()));
    let cap_clone = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let mut reader = BufReader::new(socket);
        let _ = reader
            .get_mut()
            .write_all(b"220 mock.smtp.local ESMTP ready\r\n")
            .await;

        let mut in_data = false;
        let mut data_buf = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            let Ok(n) = reader.read_line(&mut line).await else {
                break;
            };
            if n == 0 {
                break;
            }
            if in_data {
                if line == ".\r\n" || line == ".\n" {
                    in_data = false;
                    cap_clone.lock().unwrap().push(data_buf.clone());
                    data_buf.clear();
                    if mode == "soft_bounce_data" {
                        let _ = reader
                            .get_mut()
                            .write_all(b"451 4.3.0 Temporary server overload\r\n")
                            .await;
                    } else {
                        let _ = reader.get_mut().write_all(b"250 2.0.0 Queued\r\n").await;
                    }
                } else {
                    data_buf.push_str(&line);
                }
                continue;
            }

            let trimmed = line.trim();
            let upper = trimmed.to_ascii_uppercase();
            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                let auth_cap = if mode == "login_only" {
                    "250-AUTH LOGIN\r\n"
                } else {
                    "250-AUTH PLAIN LOGIN\r\n"
                };
                let resp = format!("250-mock.smtp.local\r\n{auth_cap}250 OK\r\n");
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
            } else if upper.starts_with("AUTH PLAIN") {
                if mode == "reject_535" {
                    let _ = reader
                        .get_mut()
                        .write_all(b"535 5.7.8 Username and Password not accepted\r\n")
                        .await;
                } else {
                    let _ = reader
                        .get_mut()
                        .write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await;
                }
            } else if upper == "AUTH LOGIN" {
                let _ = reader.get_mut().write_all(b"334 VXNlcm5hbWU6\r\n").await;
                line.clear();
                let _ = reader.read_line(&mut line).await;
                let _ = reader.get_mut().write_all(b"334 UGFzc3dvcmQ6\r\n").await;
                line.clear();
                let _ = reader.read_line(&mut line).await;
                let _ = reader
                    .get_mut()
                    .write_all(b"235 2.7.0 Authentication successful\r\n")
                    .await;
            } else if upper.starts_with("MAIL FROM:") || upper.starts_with("RCPT TO:") {
                let _ = reader.get_mut().write_all(b"250 2.1.0 OK\r\n").await;
            } else if upper == "DATA" {
                in_data = true;
                let _ = reader
                    .get_mut()
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await;
            } else if upper == "QUIT" {
                let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                break;
            } else {
                let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
            }
        }
    });

    (port, captured, handle)
}

#[tokio::test]
async fn test_mock_smtp_auth_plain_login_535_and_soft_bounce() {
    // 1. Successful AUTH PLAIN with RFC 5321 dot-stuffing check.
    let (port, captured, srv) = spawn_mock_smtp_server("ok").await;
    let transport = SmtpTransport::new(SmtpConfig {
        host: "127.0.0.1".to_string(),
        port,
        security: SmtpSecurityMode::Plain,
        preset: SmtpProviderPreset::Custom,
        username: Some("alerts@example.com".to_string()),
        password: Some("super-secret-smtp-pass".to_string()),
    })
    .unwrap();
    let msg = AlertEmailMessage::new(
        "alerts@example.com",
        Some("OpenBoxSync".to_string()),
        vec!["admin@example.com".to_string()],
        "Dot stuffing check",
        "Line 1\n.leading-dot-line\nLine 3",
    );
    transport.send_email(&msg).await.unwrap();
    let _ = srv.await;
    let bodies = captured.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].contains("\r\n..leading-dot-line\r\n"));
    assert!(bodies[0].contains("Subject: Dot stuffing check"));

    // 2. AUTH LOGIN fallback when server advertises LOGIN only.
    let (port_login, cap_login, srv_login) = spawn_mock_smtp_server("login_only").await;
    let t_login = SmtpTransport::new(SmtpConfig {
        host: "127.0.0.1".to_string(),
        port: port_login,
        security: SmtpSecurityMode::Plain,
        preset: SmtpProviderPreset::Custom,
        username: Some("alerts@example.com".to_string()),
        password: Some("pw".to_string()),
    })
    .unwrap();
    t_login.send_email(&msg).await.unwrap();
    let _ = srv_login.await;
    assert_eq!(cap_login.lock().unwrap().len(), 1);

    // 3. SMTP 535 Gmail bad password classification with App Password hint.
    let (port_535, _, srv_535) = spawn_mock_smtp_server("reject_535").await;
    let t_535 = SmtpTransport::new(SmtpConfig {
        host: "127.0.0.1".to_string(),
        port: port_535,
        security: SmtpSecurityMode::Plain,
        preset: SmtpProviderPreset::Gmail,
        username: Some("alerts@gmail.com".to_string()),
        password: Some("wrong-pw".to_string()),
    })
    .unwrap();
    let err_535 = t_535.send_email(&msg).await.unwrap_err();
    let _ = srv_535.await;
    assert_eq!(err_535.kind, AlertDeliveryErrorKind::AuthenticationFailed);
    assert!(err_535.friendly_summary().contains("App Password"));
    assert!(!err_535.friendly_summary().contains("wrong-pw"));

    // 4. SMTP 451 temporary soft bounce -> retryable.
    let (port_451, _, srv_451) = spawn_mock_smtp_server("soft_bounce_data").await;
    let t_451 = SmtpTransport::new(SmtpConfig {
        host: "127.0.0.1".to_string(),
        port: port_451,
        security: SmtpSecurityMode::Plain,
        preset: SmtpProviderPreset::LocalRelay,
        username: None,
        password: None,
    })
    .unwrap();
    let err_451 = t_451.send_email(&msg).await.unwrap_err();
    let _ = srv_451.await;
    assert_eq!(err_451.kind, AlertDeliveryErrorKind::SoftBounceOrTransient);
    assert!(err_451.is_retryable());
}

#[tokio::test]
async fn test_https_email_api_providers_and_error_classification() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/resend"))
        .and(header("authorization", "Bearer re_secret_key_123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": "m1"})))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/webhook"))
        .and(header("x-hook-secret", "wh_sec_999"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/unauth"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Invalid API key"))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/throttled"))
        .respond_with(ResponseTemplate::new(429).set_body_string("Rate limited"))
        .mount(&server)
        .await;

    let msg = AlertEmailMessage::new(
        "alerts@example.com",
        Some("OpenBoxSync".to_string()),
        vec!["admin@example.com".to_string()],
        "Sync Alert",
        "Test body",
    );

    let resend = HttpEmailTransport::new(HttpEmailConfig {
        provider: HttpEmailProvider::Resend,
        endpoint_url: Some(format!("{}/resend", server.uri())),
        api_key: Some("re_secret_key_123".to_string()),
        auth_header_name: None,
        auth_header_value: None,
    })
    .unwrap();
    resend.send_email(&msg).await.unwrap();

    let webhook = HttpEmailTransport::new(HttpEmailConfig {
        provider: HttpEmailProvider::GenericWebhook,
        endpoint_url: Some(format!("{}/webhook", server.uri())),
        api_key: None,
        auth_header_name: Some("X-Hook-Secret".to_string()),
        auth_header_value: Some("wh_sec_999".to_string()),
    })
    .unwrap();
    webhook.send_email(&msg).await.unwrap();

    let unauth = HttpEmailTransport::new(HttpEmailConfig {
        provider: HttpEmailProvider::Postmark,
        endpoint_url: Some(format!("{}/unauth", server.uri())),
        api_key: Some("bad-key-secret".to_string()),
        auth_header_name: None,
        auth_header_value: None,
    })
    .unwrap();
    let e401 = unauth.send_email(&msg).await.unwrap_err();
    assert_eq!(e401.kind, AlertDeliveryErrorKind::AuthenticationFailed);
    assert!(!e401.friendly_summary().contains("bad-key-secret"));

    let throttled = HttpEmailTransport::new(HttpEmailConfig {
        provider: HttpEmailProvider::Brevo,
        endpoint_url: Some(format!("{}/throttled", server.uri())),
        api_key: Some("brevo-key".to_string()),
        auth_header_name: None,
        auth_header_value: None,
    })
    .unwrap();
    let e429 = throttled.send_email(&msg).await.unwrap_err();
    assert_eq!(e429.kind, AlertDeliveryErrorKind::SoftBounceOrTransient);
    assert!(e429.is_retryable());
}

#[cfg(unix)]
#[tokio::test]
async fn test_unix_sendmail_direct_argv_delivery_and_tempfail() {
    use openboxsync_core::alerts::sendmail::SendmailTransport;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let out_args = tmp.path().join("args.txt");
    let out_body = tmp.path().join("body.txt");
    let script_path = tmp.path().join("mock-sendmail.sh");
    std::fs::write(
        &script_path,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\ncat > \"{}\"\n",
            out_args.display(),
            out_body.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let transport = SendmailTransport::new(SendmailConfig {
        binary_path: Some(script_path.to_string_lossy().into_owned()),
    });
    let msg = AlertEmailMessage::new(
        "alerts@example.com",
        Some("OpenBoxSync".to_string()),
        vec![
            "ops@example.com".to_string(),
            "backup@example.com".to_string(),
        ],
        "Sendmail test",
        "Hello via direct argv",
    );
    transport.send_email(&msg).await.unwrap();

    let args_txt = std::fs::read_to_string(&out_args).unwrap();
    let args_lines: Vec<&str> = args_txt.lines().collect();
    assert_eq!(
        args_lines,
        vec![
            "-i",
            "-f",
            "alerts@example.com",
            "--",
            "ops@example.com",
            "backup@example.com"
        ]
    );
    let body_txt = std::fs::read_to_string(&out_body).unwrap();
    assert!(body_txt.contains("Subject: Sendmail test"));
    assert!(body_txt.contains("Hello via direct argv"));

    // EX_TEMPFAIL (75) classifies as retryable SoftBounceOrTransient.
    let fail_script = tmp.path().join("tempfail-sendmail.sh");
    std::fs::write(&fail_script, "#!/bin/sh\necho 'queue busy' >&2\nexit 75\n").unwrap();
    std::fs::set_permissions(&fail_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let t_fail = SendmailTransport::new(SendmailConfig {
        binary_path: Some(fail_script.to_string_lossy().into_owned()),
    });
    let err = t_fail.send_email(&msg).await.unwrap_err();
    assert_eq!(err.kind, AlertDeliveryErrorKind::SoftBounceOrTransient);
    assert!(err.is_retryable());
}

#[tokio::test]
async fn test_daemon_ipc_6_digit_verification_and_credential_reset() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state.home"));
    paths.ensure_dirs().unwrap();
    let mock_transport = RecordingTransport::default();

    let mut env = StartupEnvironment::from_host(paths.clone()).unwrap();
    env.machine_id = "test-machine-alerts".to_string();
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.headless_mode = true;
    cfg.auth_override = Some(Arc::new(StaticAuthProvider));
    cfg.alert_dispatch_interval = std::time::Duration::from_millis(100);
    cfg.alert_transport_override = Some(Arc::new(mock_transport.clone()));

    let handle = start_daemon(cfg).await.unwrap();
    let sock = handle.socket_path.clone();

    // 1. Headless CompleteSetup MUST refuse before alert email is verified.
    let sync_dir = tmp.path().join("Box");
    let refused = IpcClient::send(
        &sock,
        &IpcRequest::CompleteSetup {
            default_root_path: sync_dir.to_string_lossy().into_owned(),
            enable_autostart: false,
            enable_desktop_shortcut: false,
        },
    )
    .await
    .unwrap();
    match refused {
        IpcResponse::Error { code, .. } => assert_eq!(code, "alert_email_required"),
        other => panic!("expected alert_email_required, got {other:?}"),
    }

    // 2. Configure 2 recipients; verify file is 0600 (Unix) and secret never leaks in DTO.
    let conf_resp = IpcClient::send(
        &sock,
        &IpcRequest::ConfigureAlertEmail {
            config: Box::new(AlertEmailConfigureRequest {
                enabled: true,
                recipients: vec![
                    "ops1@example.com".to_string(),
                    "ops2@example.com".to_string(),
                ],
                from_address: "alerts@example.com".to_string(),
                from_name: Some("OpenBoxSync".to_string()),
                transport: AlertTransportConfig::Smtp(SmtpConfig {
                    host: "smtp.gmail.com".to_string(),
                    port: 465,
                    security: SmtpSecurityMode::ImplicitTls,
                    preset: SmtpProviderPreset::Gmail,
                    username: Some("alerts@example.com".to_string()),
                    password: Some("ultra-secret-gmail-app-pw".to_string()),
                }),
                reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
                preferred_digest_hour_local: None,
                send_resolved_emails: true,
                weekly_report: None,
            }),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::AlertEmailStatus(st)) = conf_resp else {
        panic!("expected AlertEmailStatus, got {conf_resp:?}");
    };
    assert!(!st.verified);
    assert_eq!(st.unverified_recipients.len(), 2);
    let dto_json = serde_json::to_string(&st).unwrap();
    assert!(!dto_json.contains("ultra-secret-gmail-app-pw"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(paths.alert_email_config_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Test alert refused while unverified.
    let test_refused = IpcClient::send(&sock, &IpcRequest::SendTestAlertEmail)
        .await
        .unwrap();
    assert!(matches!(test_refused, IpcResponse::Error { .. }));

    // 3. Send 6-digit verification codes to both recipients.
    let send_resp = IpcClient::send(
        &sock,
        &IpcRequest::SendAlertVerificationCode { recipient: None },
    )
    .await
    .unwrap();
    assert!(matches!(
        send_resp,
        IpcResponse::Ok(IpcPayload::AlertVerificationSent { .. })
    ));

    let sent_msgs = mock_transport.messages();
    assert_eq!(sent_msgs.len(), 2);
    let code1 = extract_six_digit_code(&sent_msgs[0].body_text).unwrap();
    let code2 = extract_six_digit_code(&sent_msgs[1].body_text).unwrap();

    // Verify recipient 1 -> still not fully verified.
    let v1 = IpcClient::send(
        &sock,
        &IpcRequest::VerifyAlertEmailCode {
            recipient: Some(sent_msgs[0].to[0].clone()),
            code: code1,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::AlertEmailStatus(st1)) = v1 else {
        panic!("expected AlertEmailStatus, got {v1:?}");
    };
    assert!(!st1.verified);

    // Verify recipient 2 -> now fully verified!
    let v2 = IpcClient::send(
        &sock,
        &IpcRequest::VerifyAlertEmailCode {
            recipient: Some(sent_msgs[1].to[0].clone()),
            code: code2,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::AlertEmailStatus(st2)) = v2 else {
        panic!("expected AlertEmailStatus, got {v2:?}");
    };
    assert!(st2.verified);

    // 4. Now CompleteSetup succeeds in headless mode AND SendTestAlertEmail succeeds!
    let setup_ok = IpcClient::send(
        &sock,
        &IpcRequest::CompleteSetup {
            default_root_path: sync_dir.to_string_lossy().into_owned(),
            enable_autostart: false,
            enable_desktop_shortcut: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(setup_ok, IpcResponse::Ok(IpcPayload::Ack { .. })));

    let test_ok = IpcClient::send(&sock, &IpcRequest::SendTestAlertEmail)
        .await
        .unwrap();
    assert!(matches!(test_ok, IpcResponse::Ok(IpcPayload::Ack { .. })));
    assert_eq!(mock_transport.messages().len(), 3);

    // 5. Editing credentials resets verification immediately.
    let reset_resp = IpcClient::send(
        &sock,
        &IpcRequest::ConfigureAlertEmail {
            config: Box::new(AlertEmailConfigureRequest {
                enabled: true,
                recipients: vec![
                    "ops1@example.com".to_string(),
                    "ops2@example.com".to_string(),
                ],
                from_address: "alerts@example.com".to_string(),
                from_name: Some("OpenBoxSync".to_string()),
                transport: AlertTransportConfig::Smtp(SmtpConfig {
                    host: "smtp.gmail.com".to_string(),
                    port: 465,
                    security: SmtpSecurityMode::ImplicitTls,
                    preset: SmtpProviderPreset::Gmail,
                    username: Some("alerts@example.com".to_string()),
                    password: Some("rotated-password".to_string()),
                }),
                reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
                preferred_digest_hour_local: None,
                send_resolved_emails: true,
                weekly_report: None,
            }),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::AlertEmailStatus(st_reset)) = reset_resp else {
        panic!("expected AlertEmailStatus");
    };
    assert!(!st_reset.verified);

    handle.shutdown();
    handle.wait().await;
}

#[tokio::test]
async fn test_500_error_burst_coalescing_24h_reminders_restarts_outages_snooze_and_resolution() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state.home"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-data-1".to_string(),
            name: "Data".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: tmp.path().join("Data").to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-data-1".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let root_id = root.id;
    let transport = RecordingTransport::default();
    let transport_arc: Arc<dyn AlertEmailTransport> = Arc::new(transport.clone());

    let t0 = Utc::now();
    let mut cfg: AlertEmailConfig = AlertEmailConfigureRequest {
        enabled: true,
        recipients: vec!["admin@example.com".to_string()],
        from_address: "alerts@example.com".to_string(),
        from_name: Some("OpenBoxSync".to_string()),
        transport: AlertTransportConfig::Sendmail(SendmailConfig::default()),
        reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: None,
    }
    .into_merged_config(None)
    .unwrap();
    let code = cfg
        .issue_verification_challenge("admin@example.com", t0)
        .unwrap();
    cfg.verify_code(Some("admin@example.com"), &code, t0)
        .unwrap();

    // 1. Burst of 500 file rejections on one root coalesces into ONE incident & ONE email!
    for i in 0..500 {
        let upd = AlertIncidentUpdate::new(
            AlertIncidentKind::RejectedUploads.root_key(root_id),
            AlertIncidentKind::RejectedUploads,
            Some(root_id),
            format!("{} file(s) rejected by Box in 'Data'", i + 1),
            format!("Latest: file_{i}.dat (Bearer secret_tok_999)"),
        );
        store.upsert_open_alert_incident(&upd, t0).unwrap();
    }
    assert!(store.may_have_pending_alert_work());
    // Still inside 60s batch coalesce window -> 0 emails sent yet.
    let early = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t0 + Duration::seconds(30),
    )
    .await
    .unwrap();
    assert_eq!(early, AlertDispatchOutcome::NothingDue);
    assert_eq!(transport.messages().len(), 0);

    // 2. Simulate transport outage when batch becomes due (+65s) -> fails cleanly, schedules 5m retry,
    //    does NOT advance `initial_notified_at`.
    transport.set_failing(true);
    let outage = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t0 + Duration::seconds(65),
    )
    .await
    .unwrap();
    assert!(matches!(
        outage,
        AlertDispatchOutcome::DeliveryFailed { .. }
    ));
    assert_eq!(transport.messages().len(), 0);

    // 3. Reopen SQLite from disk (simulating daemon restart across outage!) and restore transport.
    drop(store);
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(store.may_have_pending_alert_work());
    transport.set_failing(false);

    // Before 5m retry backoff elapses -> still waiting.
    let too_soon = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t0 + Duration::seconds(120),
    )
    .await
    .unwrap();
    assert_eq!(too_soon, AlertDispatchOutcome::NothingDue);

    // After 5m retry backoff -> ONE coalesced alert email delivered with redacted secret!
    let t_delivered = t0 + Duration::seconds(65 + 5 * 60 + 5);
    let sent1 = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t_delivered,
    )
    .await
    .unwrap();
    assert!(matches!(
        sent1,
        AlertDispatchOutcome::SentOpenDigest {
            is_reminder: false,
            ..
        }
    ));
    let msgs = transport.messages();
    assert_eq!(msgs.len(), 1);
    assert!(msgs[0].body_text.contains("500 file(s) rejected"));
    assert!(!msgs[0].body_text.contains("secret_tok_999"));
    assert!(msgs[0].body_text.contains("Bearer [REDACTED]"));

    // 4. Not due again at +12h, then fires 1 consolidated 24h daily reminder at +24h+1m.
    let mid = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t_delivered + Duration::hours(12),
    )
    .await
    .unwrap();
    assert_eq!(mid, AlertDispatchOutcome::NothingDue);

    let t_day2 = t_delivered + Duration::hours(24) + Duration::seconds(60);
    let rem = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t_day2,
    )
    .await
    .unwrap();
    assert!(matches!(
        rem,
        AlertDispatchOutcome::SentOpenDigest {
            is_reminder: true,
            ..
        }
    ));
    assert_eq!(transport.messages().len(), 2);

    // 5. Snooze/ack for 7 days -> 0 reminders during 7d window, resumes after 7d!
    store
        .snooze_alert_incident(
            &AlertIncidentKind::RejectedUploads.root_key(root_id),
            7 * 86_400,
            t_day2,
        )
        .unwrap();
    let during_snooze = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t_day2 + Duration::days(3),
    )
    .await
    .unwrap();
    assert_eq!(during_snooze, AlertDispatchOutcome::NothingDue);
    assert_eq!(transport.messages().len(), 2);

    let after_snooze = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t_day2 + Duration::days(7) + Duration::seconds(10),
    )
    .await
    .unwrap();
    assert!(matches!(
        after_snooze,
        AlertDispatchOutcome::SentOpenDigest {
            is_reminder: true,
            ..
        }
    ));
    assert_eq!(transport.messages().len(), 3);

    // 6. Resolve incident -> sends 1 "Resolved / All Clear" email, stops reminders, and clears
    //    lock-free `may_have_pending_alert_work()` back to `false` (0.0% idle CPU!).
    let t_res = t_day2 + Duration::days(8);
    assert!(store
        .resolve_alert_incident(&AlertIncidentKind::RejectedUploads.root_key(root_id), t_res)
        .unwrap());
    let all_clear = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t_res,
    )
    .await
    .unwrap();
    assert!(matches!(
        all_clear,
        AlertDispatchOutcome::SentResolvedAllClear { .. }
    ));
    assert_eq!(transport.messages().len(), 4);
    assert!(transport.messages()[3].subject.contains("Resolved"));
    assert!(
        !store.may_have_pending_alert_work(),
        "lock-free hint must clear to false once all incidents resolve and All Clear sends"
    );

    // No further emails even 48h later.
    let quiet = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t_res + Duration::hours(48),
    )
    .await
    .unwrap();
    assert_eq!(quiet, AlertDispatchOutcome::NothingDue);
    assert_eq!(transport.messages().len(), 4);

    // 7. Verify rolling hourly flood cap (`MAX_ALERT_EMAILS_PER_HOUR = 6`) + ring-buffered log cap (<= 100).
    let t_cap = t_res + Duration::days(2);
    for idx in 0..MAX_ALERT_EMAILS_PER_HOUR {
        store
            .record_alert_delivery(
                "alert",
                "mock",
                &cfg.recipients,
                &[format!("k{idx}")],
                true,
                None,
                None,
                t_cap + Duration::seconds(idx as i64),
            )
            .unwrap();
    }
    let mut cap_upd = AlertIncidentUpdate::new(
        AlertIncidentKind::DaemonError.global_key(),
        AlertIncidentKind::DaemonError,
        None,
        "Another error during flood window",
        "details",
    );
    cap_upd.coalesce_secs_override = Some(0);
    store
        .upsert_open_alert_incident(&cap_upd, t_cap + Duration::seconds(30))
        .unwrap();
    let deferred = dispatch_due_alert_emails(
        &store,
        &cfg,
        "backup-srv",
        Some(Arc::clone(&transport_arc)),
        t_cap + Duration::seconds(31),
    )
    .await
    .unwrap();
    assert!(matches!(
        deferred,
        AlertDispatchOutcome::DeferredByHourlyCap { .. }
    ));

    // Verify ring-buffer trigger caps alert_delivery_log at <= 100 rows even after 130 inserts.
    for i in 0..130 {
        store
            .record_alert_delivery(
                "test",
                "mock",
                &cfg.recipients,
                &[],
                true,
                None,
                None,
                t_cap + Duration::seconds(100 + i),
            )
            .unwrap();
    }
    assert!(store.alert_delivery_log_count().unwrap() <= 100);

    // 8. Verify unreadable scan dirs (>= 2 passes) & chronic skipped live files (>= 3 passes).
    let skip = |path: &str, problem: SkipProblem| {
        store
            .note_skipped_path(root_id, path, problem, "reason", t_cap)
            .unwrap()
    };
    let later = format_utc(t_cap + Duration::seconds(1));
    skip("secret_dir", SkipProblem::NotReadable);
    assert!(!store
        .list_open_alert_incidents()
        .unwrap()
        .iter()
        .any(|i| i.kind == AlertIncidentKind::UnreadableScanDirs));
    skip("secret_dir", SkipProblem::NotReadable);
    assert!(store
        .list_open_alert_incidents()
        .unwrap()
        .iter()
        .any(|i| i.kind == AlertIncidentKind::UnreadableScanDirs));
    store
        .forget_solved_skipped_paths(root_id, &[], &later)
        .unwrap();
    assert!(!store
        .list_open_alert_incidents()
        .unwrap()
        .iter()
        .any(|i| i.kind == AlertIncidentKind::UnreadableScanDirs));

    for _ in 0..2 {
        skip("logs/app.log", SkipProblem::Changing);
    }
    assert!(!store
        .list_open_alert_incidents()
        .unwrap()
        .iter()
        .any(|i| i.kind == AlertIncidentKind::ChronicSkippedLiveFiles));
    skip("logs/app.log", SkipProblem::Changing);
    assert!(store
        .list_open_alert_incidents()
        .unwrap()
        .iter()
        .any(|i| i.kind == AlertIncidentKind::ChronicSkippedLiveFiles));
    store
        .forget_solved_skipped_paths(root_id, &["logs".to_string()], &later)
        .unwrap();
    assert!(!store
        .list_open_alert_incidents()
        .unwrap()
        .iter()
        .any(|i| i.kind == AlertIncidentKind::ChronicSkippedLiveFiles));
}

#[tokio::test]
async fn test_headless_cli_setup_refusal_alerts_flow_watchdog_and_systemd_units() {
    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("headless.home");
    let sync_dir = tmp.path().join("BoxSync");
    let fake_real_home = tmp.path().join("fake-real-home");
    std::fs::create_dir_all(&fake_real_home).unwrap();

    let webhook_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook_server)
        .await;
    let hook_url = format!("{}/hook", webhook_server.uri());

    // 1. Headless `setup` refuses before verified alert email exists.
    let refused = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .args([
            "--headless",
            "--home",
            &state_dir.to_string_lossy(),
            "setup",
            "--default-root",
            &sync_dir.to_string_lossy(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !refused.status.success(),
        "headless setup must refuse until alert email is verified"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("verified alert email"),
        "expected clear alert-email guidance, got: {stderr}"
    );

    // 2. Configure & send 6-digit code via `openboxsync alerts setup ... --send-code --json`.
    let setup_alerts = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &state_dir.to_string_lossy(),
            "alerts",
            "setup",
            "--to",
            "admin@example.com",
            "--from",
            "alerts@example.com",
            "--transport",
            "http",
            "--http-provider",
            "webhook",
            "--http-url",
            &hook_url,
            "--send-code",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        setup_alerts.status.success(),
        "alerts setup failed: {}",
        String::from_utf8_lossy(&setup_alerts.stderr)
    );

    let reqs = webhook_server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1);
    let payload: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
    let code = extract_six_digit_code(payload["text"].as_str().unwrap()).unwrap();

    // 3. Verify the 6-digit code via `openboxsync alerts verify <CODE> --json`.
    let verify_out = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &state_dir.to_string_lossy(),
            "alerts",
            "verify",
            &code,
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        verify_out.status.success(),
        "alerts verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let v_json: serde_json::Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(v_json["verified"], true);

    // 4. Now headless `setup` succeeds cleanly!
    let setup_ok = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .args([
            "--headless",
            "--home",
            &state_dir.to_string_lossy(),
            "setup",
            "--default-root",
            &sync_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        setup_ok.status.success(),
        "headless setup should succeed after alert email verification: {}",
        String::from_utf8_lossy(&setup_ok.stderr)
    );

    // 5. Daemon-down watchdog: `status --check --email-on-failure` reads alert_email.json directly
    //    even with no daemon running, exits 2, and delivers 1 daemon_unreachable email.
    let wd_out = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &state_dir.to_string_lossy(),
            "status",
            "--check",
            "--email-on-failure",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(wd_out.status.code(), Some(HEALTH_EXIT_DAEMON_UNREACHABLE));
    let reqs2 = webhook_server.received_requests().await.unwrap();
    assert_eq!(
        reqs2.len(),
        2,
        "watchdog must email when daemon is unreachable"
    );
    let wd_payload: serde_json::Value = serde_json::from_slice(&reqs2[1].body).unwrap();
    assert!(wd_payload["text"]
        .as_str()
        .unwrap()
        .contains("daemon_unreachable"));

    // Repeating watchdog immediately respects 24h cadence (0 duplicate spam!).
    let wd_out2 = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &state_dir.to_string_lossy(),
            "status",
            "--check",
            "--email-on-failure",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(wd_out2.status.code(), Some(HEALTH_EXIT_DAEMON_UNREACHABLE));
    assert_eq!(webhook_server.received_requests().await.unwrap().len(), 2);

    // Direct watchdog recovery verdict resolves daemon_unreachable and sends All Clear.
    let paths = AppPaths::from_root(&state_dir);
    assert!(load_alert_email_config(&paths).unwrap().is_some());
    let ok_verdict = HealthCheckVerdict {
        healthy: true,
        exit_code: HEALTH_EXIT_OK,
        status_code: "ok".to_string(),
        reason: "Healthy (Idle)".to_string(),
    };
    let rec_outcome = run_watchdog_email_check(&paths, false, &ok_verdict, None, Utc::now()).await;
    assert!(matches!(
        rec_outcome,
        Some(AlertDispatchOutcome::SentResolvedAllClear { .. })
    ));
    assert_eq!(webhook_server.received_requests().await.unwrap().len(), 3);

    // 6. systemd watchdog service + timer install/uninstall hygiene check.
    let svc_inst = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &state_dir.to_string_lossy(),
            "service",
            "install",
            "--with-watchdog",
            "--watchdog-interval-secs",
            "300",
            "--no-systemctl",
            "--real-home-override",
            &fake_real_home.to_string_lossy(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        svc_inst.status.success(),
        "service install --with-watchdog failed: {}",
        String::from_utf8_lossy(&svc_inst.stderr)
    );
    let user_dir = fake_real_home.join(".config/systemd/user");
    let main_unit = std::fs::read_to_string(user_dir.join("openboxsync.service")).unwrap();
    let wd_svc = std::fs::read_to_string(user_dir.join("openboxsync-watchdog.service")).unwrap();
    let wd_tmr = std::fs::read_to_string(user_dir.join("openboxsync-watchdog.timer")).unwrap();
    assert!(main_unit.contains("OnFailure=openboxsync-watchdog.service"));
    assert!(wd_svc.contains("status --check --email-on-failure"));
    assert!(wd_tmr.contains("OnUnitActiveSec=300s"));

    let svc_uninst = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &state_dir.to_string_lossy(),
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
    assert!(svc_uninst.status.success());
    assert!(
        std::fs::read_dir(&fake_real_home).unwrap().next().is_none(),
        "service uninstall must cleanly remove main + watchdog units and empty directories"
    );
}

#[tokio::test]
async fn test_weekly_backup_report_live_daemon_ipc_schedule_and_cli() {
    use chrono::{Datelike, FixedOffset};
    use openboxsync_core::alerts::{
        load_weekly_report_baseline, ReportWeekday, WeeklyReportDispatchOutcome,
        WeeklyReportSchedule,
    };
    use openboxsync_core::db::{ItemType, SyncState, TrackedItem};

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state.home"));
    paths.ensure_dirs().unwrap();
    let backup_dir = tmp.path().join("backup-data");
    std::fs::create_dir_all(&backup_dir).unwrap();

    // Seed verified alert email config + one BackupUploadOnly root with tracked files.
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-root-1".to_string(),
            name: "data0".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: backup_dir.to_string_lossy().into_owned(),
            local_override_path: None,
            root_marker_uuid: "uuid-data0".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let now_str = openboxsync_core::db::format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[TrackedItem {
            box_id: "f-rep-1".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("box-root-1".to_string()),
            item_type: ItemType::File,
            rel_path: "dataset.tar".to_string(),
            name: "dataset.tar".to_string(),
            size: 5_000_000,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_str.clone()),
            updated_at: now_str.clone(),
            remote_name: None,
        }])
        .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();

    let mut cfg = AlertEmailConfigureRequest {
        enabled: true,
        recipients: vec!["ops@example.com".to_string()],
        from_address: "alerts@example.com".to_string(),
        from_name: Some("OpenBoxSync Alerts".to_string()),
        transport: AlertTransportConfig::Sendmail(SendmailConfig::default()),
        reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: None,
    }
    .into_merged_config(None)
    .unwrap();
    let code = cfg
        .issue_verification_challenge("ops@example.com", Utc::now())
        .unwrap();
    cfg.verify_code(Some("ops@example.com"), &code, Utc::now())
        .unwrap();
    openboxsync_core::alerts::save_alert_email_config(&paths, &cfg).unwrap();
    drop(store);

    let mock_transport = RecordingTransport::default();
    let mut env = StartupEnvironment::from_host(paths.clone()).unwrap();
    env.machine_id = "machine-report-test".to_string();
    let mut dcfg = DaemonConfig::new(paths.clone(), env);
    dcfg.headless_mode = true;
    dcfg.enable_tray = false;
    dcfg.enable_notifications = false;
    dcfg.use_live_mount_table = false;
    dcfg.alert_dispatch_interval = std::time::Duration::from_secs(3600);
    dcfg.alert_transport_override = Some(Arc::new(mock_transport.clone()));
    dcfg.auth_override = Some(Arc::new(StaticAuthProvider));

    let handle = start_daemon(dcfg).await.unwrap();
    let sock = handle.socket_path.clone();

    // 1. Default weekly schedule is Mon 07:00 (enabled=true).
    let status_resp = IpcClient::send(&sock, &IpcRequest::GetAlertEmailStatus)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::AlertEmailStatus(st)) = status_resp else {
        panic!("expected AlertEmailStatus, got {status_resp:?}");
    };
    assert!(st.verified);
    assert_eq!(st.weekly_report, WeeklyReportSchedule::default());

    // 2. GetBackupReport returns live per-root table data.
    let rep_resp = IpcClient::send(&sock, &IpcRequest::GetBackupReport)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::BackupReport(rep)) = rep_resp else {
        panic!("expected BackupReport, got {rep_resp:?}");
    };
    assert_eq!(rep.totals.backed_up_files, 1);
    assert_eq!(rep.totals.backed_up_bytes, 5_000_000);
    assert_eq!(rep.rows.len(), 1);
    assert!(rep.rows[0].source_label.contains("data0"));

    // 3. Seed baseline at current wall clock so live daemon background ticks never drift into
    //    a past scheduled slot regardless of the calendar date this test runs on.
    let est = FixedOffset::west_opt(5 * 3600).unwrap();
    let seed_now = Utc::now().with_timezone(&est);
    let tick_seed = handle.controller.run_weekly_report_tick_at(&seed_now).await;
    assert!(matches!(
        tick_seed,
        Some(WeeklyReportDispatchOutcome::BaselineSeeded)
            | Some(WeeklyReportDispatchOutcome::NotDue { .. })
    ));
    let baseline_before_manual = {
        let s = StateStore::open_in_app_paths(&paths).unwrap();
        load_weekly_report_baseline(&s).expect("baseline must be seeded")
    };

    // 4. On-demand SendBackupReport delivers HTML + plain-text email WITHOUT changing weekly baseline.
    let send_resp = IpcClient::send(&sock, &IpcRequest::SendBackupReport)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::BackupReportSent { recipients, .. }) = send_resp else {
        panic!("expected BackupReportSent, got {send_resp:?}");
    };
    assert_eq!(recipients, vec!["ops@example.com".to_string()]);
    let sent_after_manual = mock_transport.messages();
    assert_eq!(sent_after_manual.len(), 1);
    assert!(sent_after_manual[0].body_html.is_some());
    assert!(sent_after_manual[0].body_text.contains("data0 (Backup)"));
    let baseline_after_manual = {
        let s = StateStore::open_in_app_paths(&paths).unwrap();
        load_weekly_report_baseline(&s).unwrap()
    };
    assert_eq!(
        baseline_before_manual.captured_at,
        baseline_after_manual.captured_at
    );

    // 5. Updating weekly schedule via IPC keeps recipients verified (no re-verification needed).
    //    Pick a weekday 3 days ahead of `seed_now` so live background ticks stay NotDue until step 6.
    let target_weekday = match (seed_now + chrono::Duration::days(3)).weekday() {
        chrono::Weekday::Mon => ReportWeekday::Monday,
        chrono::Weekday::Tue => ReportWeekday::Tuesday,
        chrono::Weekday::Wed => ReportWeekday::Wednesday,
        chrono::Weekday::Thu => ReportWeekday::Thursday,
        chrono::Weekday::Fri => ReportWeekday::Friday,
        chrono::Weekday::Sat => ReportWeekday::Saturday,
        chrono::Weekday::Sun => ReportWeekday::Sunday,
    };
    let custom_sched = WeeklyReportSchedule {
        enabled: true,
        weekday: target_weekday,
        hour: 8,
        minute: 30,
    };
    let upd_resp = IpcClient::send(
        &sock,
        &IpcRequest::UpdateWeeklyReportSchedule {
            schedule: custom_sched.clone(),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::AlertEmailStatus(st_after)) = upd_resp else {
        panic!("expected AlertEmailStatus, got {upd_resp:?}");
    };
    assert!(st_after.verified);
    assert_eq!(st_after.weekly_report, custom_sched);

    // 6. When the next scheduled slot arrives, report sends automatically and does not resend.
    let (_, next_slot_utc) =
        openboxsync_core::alerts::scheduled_slots_around(&seed_now, &custom_sched);
    let slot_after = (next_slot_utc + chrono::Duration::minutes(5)).with_timezone(&est);
    let tick_next = handle
        .controller
        .run_weekly_report_tick_at(&slot_after)
        .await;
    assert!(matches!(
        tick_next,
        Some(WeeklyReportDispatchOutcome::Sent { .. })
    ));
    assert_eq!(mock_transport.messages().len(), 2);

    let tick_next2 = handle
        .controller
        .run_weekly_report_tick_at(&slot_after)
        .await;
    assert!(matches!(
        tick_next2,
        Some(WeeklyReportDispatchOutcome::NotDue { .. })
    ));
    assert_eq!(mock_transport.messages().len(), 2);

    // 7. CLI `report show --json` and `report schedule --day mon --time 07:00 --json` work over IPC.
    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let cli_show = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &paths.root().to_string_lossy(),
            "report",
            "show",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        cli_show.status.success(),
        "cli report show failed: {}",
        String::from_utf8_lossy(&cli_show.stderr)
    );
    let show_json: serde_json::Value = serde_json::from_slice(&cli_show.stdout).unwrap();
    assert_eq!(show_json["totals"]["backed_up_files"], 1);

    let cli_sched = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &paths.root().to_string_lossy(),
            "report",
            "schedule",
            "--day",
            "mon",
            "--time",
            "07:00",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        cli_sched.status.success(),
        "cli report schedule failed: {}",
        String::from_utf8_lossy(&cli_sched.stderr)
    );
    let sched_json: serde_json::Value = serde_json::from_slice(&cli_sched.stdout).unwrap();
    assert_eq!(sched_json["weekly_report"]["weekday"], "monday");
    assert_eq!(sched_json["weekly_report"]["hour"], 7);
    assert_eq!(sched_json["weekly_report"]["minute"], 0);
    assert_eq!(sched_json["verified"], true);

    handle.shutdown();
    handle.wait().await;
}
