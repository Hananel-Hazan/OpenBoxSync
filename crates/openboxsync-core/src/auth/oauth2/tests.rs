    use super::*;
    use tokio::sync::watch;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    fn test_config(server: &MockServer) -> OAuth2ClientConfig {
        OAuth2ClientConfig {
            client_id: "test-client-id".to_string(),
            client_secret: "super-secret-value".to_string(),
            redirect_uri: "http://127.0.0.1:0/callback".to_string(),
            authorize_url: format!("{}/authorize", server.uri()),
            token_url: format!("{}/oauth2/token", server.uri()),
            cloud_preset: BoxCloudPreset::Custom,
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
        }
    }

    #[test]
    fn test_oauth2_debug_redacts_secrets() {
        let cfg = OAuth2ClientConfig::new("cid-123", "my-client-secret", None);
        let cfg_dbg = format!("{cfg:?}");
        assert!(cfg_dbg.contains("cid-123"));
        assert!(!cfg_dbg.contains("my-client-secret"));

        let toks = StoredOAuth2Tokens {
            access_token: "secret-access-tok".to_string(),
            refresh_token: "secret-refresh-tok".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp(),
            token_type: "bearer".to_string(),
        };
        let toks_dbg = format!("{toks:?}");
        assert!(!toks_dbg.contains("secret-access-tok"));
        assert!(!toks_dbg.contains("secret-refresh-tok"));
    }

    #[tokio::test]
    async fn test_oauth2_auto_refresh_and_rotation() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=old-refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "new-access-1",
                "refresh_token": "new-refresh-1",
                "expires_in": 3600,
                "token_type": "bearer"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        let expired = StoredOAuth2Tokens {
            access_token: "stale-access".to_string(),
            refresh_token: "old-refresh".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 4000,
            token_type: "bearer".to_string(),
        };
        expired.save(&tokens_path).unwrap();

        let provider =
            NativeOAuth2Provider::new(test_config(&server), tokens_path.clone()).unwrap();
        let tok1 = provider.access_token().await.unwrap();
        assert_eq!(tok1, "new-access-1");

        // Second call should reuse cached token without hitting the mock server again.
        let tok2 = provider.access_token().await.unwrap();
        assert_eq!(tok2, "new-access-1");

        let persisted = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(persisted.refresh_token, "new-refresh-1");

        #[cfg(unix)]
        {
            let mode = fs::metadata(&tokens_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    struct CountingResponder(Arc<AtomicUsize>);

    impl Respond for CountingResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": format!("rotated-access-{n}"),
                "refresh_token": format!("rotated-refresh-{n}"),
                "expires_in": 3600,
                "token_type": "bearer"
            }))
        }
    }

    #[tokio::test]
    async fn test_oauth2_concurrent_refresh_single_flight() {
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(CountingResponder(hits.clone()))
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        StoredOAuth2Tokens {
            access_token: "expired".to_string(),
            refresh_token: "single-use-refresh".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 5000,
            token_type: "bearer".to_string(),
        }
        .save(&tokens_path)
        .unwrap();

        let provider =
            Arc::new(NativeOAuth2Provider::new(test_config(&server), tokens_path).unwrap());

        let mut handles = Vec::new();
        for _ in 0..5 {
            let p = provider.clone();
            handles.push(tokio::spawn(async move { p.access_token().await.unwrap() }));
        }

        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.unwrap());
        }

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(results.iter().all(|t| t == "rotated-access-1"));
    }

    #[tokio::test]
    async fn test_oauth2_loopback_callback_flow_and_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .and(body_string_contains("grant_type=authorization_code"))
            .and(body_string_contains("code=auth-code-42"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "initial-access",
                "refresh_token": "initial-refresh",
                "expires_in": 3600,
                "token_type": "bearer"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        let provider =
            Arc::new(NativeOAuth2Provider::new(test_config(&server), tokens_path.clone()).unwrap());

        // 1. Happy path
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p_clone = provider.clone();
        let srv_task = tokio::spawn(async move {
            p_clone
                .login_with_listener(
                    listener,
                    "expected-state",
                    "/callback",
                    Duration::from_secs(5),
                    None,
                )
                .await
        });

        // A spare connection the browser opened first and never uses.
        let _silent = tokio::net::TcpStream::connect(addr).await.unwrap();
        let client = reqwest::Client::new();
        let cb_url = format!("http://{addr}/callback?code=auth-code-42&state=expected-state");
        let resp = client.get(&cb_url).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let tokens = srv_task.await.unwrap().unwrap();
        assert_eq!(tokens.access_token, "initial-access");
        assert!(tokens_path.exists());

        // 2. State mismatch
        let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let p_clone2 = provider.clone();
        let srv_task2 = tokio::spawn(async move {
            p_clone2
                .login_with_listener(
                    listener2,
                    "expected-state",
                    "/callback",
                    Duration::from_secs(5),
                    None,
                )
                .await
        });
        let resp2 = client
            .get(format!("http://{addr2}/callback?code=x&state=wrong"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), 400);
        assert!(matches!(
            srv_task2.await.unwrap(),
            Err(AuthError::InvalidState)
        ));

        // 3. OAuth error callback
        let listener3 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let p_clone3 = provider.clone();
        let srv_task3 = tokio::spawn(async move {
            p_clone3
                .login_with_listener(
                    listener3,
                    "expected-state",
                    "/callback",
                    Duration::from_secs(5),
                    None,
                )
                .await
        });
        let resp3 = client
            .get(format!(
                "http://{addr3}/callback?error=access_denied&error_description=user%20cancelled"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp3.status(), 400);
        assert!(matches!(
            srv_task3.await.unwrap(),
            Err(AuthError::CallbackError { ref error, .. }) if error == "access_denied"
        ));
    }

    #[tokio::test]
    async fn test_oauth2_loopback_cancel_and_timeout_release_port_immediately() {
        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        let provider =
            Arc::new(NativeOAuth2Provider::new(test_config(&server), tokens_path).unwrap());

        async fn bind_non_ephemeral_test_loopback() -> TcpListener {
            // Bind below Linux's default ephemeral outbound client range (32768..60999) so
            // parallel `reqwest`/`wiremock` unit tests never steal the port right after release.
            for port in 21400u16..22400u16 {
                if let Ok(l) = TcpListener::bind(("127.0.0.1", port)).await {
                    return l;
                }
            }
            TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
        }

        // Helper tolerating brief (<150ms) sibling-test `fork() -> execve()` `CLOEXEC` FD windows
        // when parallel `box_cli` unit tests spawn child processes while still proving immediate
        // release (vs the 180s `DEFAULT_OAUTH_LOGIN_TIMEOUT`).
        async fn assert_port_released_promptly(addr: std::net::SocketAddr, context: &str) {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            loop {
                match TcpListener::bind(addr).await {
                    Ok(rebound) => {
                        drop(rebound);
                        return;
                    }
                    Err(err)
                        if err.kind() == std::io::ErrorKind::AddrInUse
                            && tokio::time::Instant::now() < deadline =>
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(err) => panic!("port must be released promptly after {context}: {err}"),
                }
            }
        }

        // 1. Cancel via watch signal releases the TCP port immediately.
        let listener = bind_non_ephemeral_test_loopback().await;
        let addr = listener.local_addr().unwrap();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let p_clone = provider.clone();
        let task = tokio::spawn(async move {
            p_clone
                .login_with_listener(
                    listener,
                    "state-1",
                    "/callback",
                    DEFAULT_OAUTH_LOGIN_TIMEOUT,
                    Some(cancel_rx),
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        cancel_tx.send(true).unwrap();

        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("cancel must return immediately")
            .unwrap();
        assert!(matches!(res, Err(AuthError::LoginCancelled)));

        // Re-binding the exact same loopback port must succeed promptly.
        assert_port_released_promptly(addr, "cancel").await;

        // 2. Timeout aborts cleanly and releases the TCP port.
        let listener2 = bind_non_ephemeral_test_loopback().await;
        let addr2 = listener2.local_addr().unwrap();
        let res2 = provider
            .login_with_listener(
                listener2,
                "state-2",
                "/callback",
                Duration::from_millis(80),
                None,
            )
            .await;
        assert!(matches!(res2, Err(AuthError::LoginTimedOut(_))));

        assert_port_released_promptly(addr2, "timeout").await;
    }

    #[test]
    fn test_sanitize_oauth_input_and_compile_time_default_hooks() {
        assert_eq!(sanitize_oauth_input("  \"abc-123\" \n"), "abc-123");
        assert_eq!(sanitize_oauth_input(" '  sec-xyz  ' "), "sec-xyz");
        assert_eq!(
            sanitize_oauth_input("`http://127.0.0.1:53682/callback`"),
            "http://127.0.0.1:53682/callback"
        );
        assert_eq!(sanitize_oauth_input("   \"\"   "), "");

        // Default open-source build ships zero embedded client credentials unless explicitly set at compile time
        if COMPILE_TIME_DEFAULT_CLIENT_ID.is_none() && COMPILE_TIME_DEFAULT_CLIENT_SECRET.is_none()
        {
            assert!(resolve_compile_time_default_credentials().is_none());
        } else if COMPILE_TIME_DEFAULT_CLIENT_ID.is_some()
            && COMPILE_TIME_DEFAULT_CLIENT_SECRET.is_some()
        {
            assert!(resolve_compile_time_default_credentials().is_some());
        }
        assert!(resolve_default_credentials_from_raw(None, Some("sec")).is_none());
        assert!(resolve_default_credentials_from_raw(Some("id"), None).is_none());
        assert!(resolve_default_credentials_from_raw(Some("   "), Some("sec")).is_none());
        assert_eq!(
            resolve_default_credentials_from_raw(Some(" \"my-id\" "), Some(" 'my-sec'\n")),
            Some(("my-id".to_string(), "my-sec".to_string()))
        );

        let tmp = TempDir::new().unwrap();
        let missing_cfg = tmp.path().join("oauth_client.json");
        assert!(matches!(
            OAuth2ClientConfig::load_or_default_from_raw(&missing_cfg, None, None),
            Err(AuthError::ConfigMissing(_))
        ));

        let fallback_cfg = OAuth2ClientConfig::load_or_default_from_raw(
            &missing_cfg,
            Some(" \"built-in-id\" "),
            Some(" \"built-in-secret\" "),
        )
        .unwrap();
        assert_eq!(fallback_cfg.client_id, "built-in-id");
        assert_eq!(fallback_cfg.client_secret, "built-in-secret");
        assert_eq!(fallback_cfg.cloud_preset, BoxCloudPreset::Standard);

        // Saved oauth_client.json on disk overrides compile-time defaults
        let disk_cfg = OAuth2ClientConfig::with_preset(
            " \"disk-id\" ",
            " 'disk-secret' ",
            Some(" \"http://127.0.0.1:54321/callback\" ".to_string()),
            BoxCloudPreset::GovCloud,
        );
        disk_cfg.save(&missing_cfg).unwrap();
        let loaded = OAuth2ClientConfig::load_or_default_from_raw(
            &missing_cfg,
            Some("built-in-id"),
            Some("built-in-secret"),
        )
        .unwrap();
        assert_eq!(loaded.client_id, "disk-id");
        assert_eq!(loaded.client_secret, "disk-secret");
        assert_eq!(loaded.redirect_uri, "http://127.0.0.1:54321/callback");
        assert_eq!(loaded.cloud_preset, BoxCloudPreset::GovCloud);
        assert_eq!(
            loaded.authorize_url,
            "https://account.box-gov.com/api/oauth2/authorize"
        );
        assert_eq!(loaded.token_url, "https://api.box-gov.com/oauth2/token");
        assert_eq!(loaded.api_base_url, "https://api.box-gov.com");
        assert_eq!(loaded.upload_base_url, "https://upload.box-gov.com");
    }

    #[tokio::test]
    async fn test_govcloud_authorize_url_and_token_error_envelope_hints() {
        let gov_cfg =
            OAuth2ClientConfig::with_preset("gov-cid", "gov-csec", None, BoxCloudPreset::GovCloud);
        let tmp = TempDir::new().unwrap();
        let gov_provider =
            NativeOAuth2Provider::new(gov_cfg, tmp.path().join("tokens.json")).unwrap();
        let auth_url = gov_provider.build_authorize_url("csrf-123").unwrap();
        assert_eq!(auth_url.host_str(), Some("account.box-gov.com"));
        assert_eq!(auth_url.path(), "/api/oauth2/authorize");

        // Verify structured OAuth error JSON from /oauth2/token produces clean error + hint
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "The client credentials are invalid"
            })))
            .mount(&server)
            .await;

        let tok_path = tmp.path().join("expired.json");
        StoredOAuth2Tokens {
            access_token: "stale".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 7200,
            token_type: "bearer".to_string(),
        }
        .save(&tok_path)
        .unwrap();

        let provider = NativeOAuth2Provider::new(test_config(&server), tok_path).unwrap();
        let err = provider.access_token().await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid_client: The client credentials are invalid"));
        let hint = err
            .user_hint(DEFAULT_REDIRECT_URI)
            .expect("expected invalid_client hint");
        assert!(hint.title.contains("Invalid Client ID"));
        assert!(!err.is_transient());
    }

    #[tokio::test]
    async fn test_oauth2_transient_429_retries_still_valid_fallback_and_deduplicates_401_refresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tmp = TempDir::new().unwrap();

        // 1. Expired token + two transient HTTP 429 responses followed by 200 OK succeeds seamlessly!
        let server = MockServer::start().await;
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 2 {
                    ResponseTemplate::new(429).set_body_json(serde_json::json!({
                        "error": "temporarily_unavailable",
                        "error_description": "The server is currently unable to handle the request"
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "access_token": format!("recovered-access-{n}"),
                        "refresh_token": format!("recovered-refresh-{n}"),
                        "expires_in": 3600,
                        "token_type": "bearer"
                    }))
                }
            })
            .mount(&server)
            .await;

        let tok_path = tmp.path().join("retry_tokens.json");
        StoredOAuth2Tokens {
            access_token: "expired-tok".to_string(),
            refresh_token: "ref-retry".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 7200,
            token_type: "bearer".to_string(),
        }
        .save(&tok_path)
        .unwrap();

        let provider = NativeOAuth2Provider::new(test_config(&server), tok_path)
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(5));
        let tok = provider.access_token().await.unwrap();
        assert_eq!(tok, "recovered-access-3");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // 2. Concurrent `force_refresh_if_matches` after 401 with the same stale token calls
        //    `/oauth2/token` strictly ONCE across 4 concurrent workers!
        let before_401 = attempts.load(Ordering::SeqCst);
        let p_arc = Arc::new(provider);
        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&p_arc);
            handles.push(tokio::spawn(async move {
                p.force_refresh_if_matches("recovered-access-3")
                    .await
                    .unwrap()
            }));
        }
        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.unwrap());
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst) - before_401,
            1,
            "4 concurrent 401 force refreshes for the same failed token must deduplicate to 1 POST"
        );
        assert!(results.iter().all(|t| t == "recovered-access-4"));

        // 3. Proactive pre-expiry refresh (60s left, within 120s margin) hitting persistent HTTP 429
        //    falls back to the still-valid token and enters cooldown instead of hammering Box!
        let server_429 = MockServer::start().await;
        let hits_429 = Arc::new(AtomicUsize::new(0));
        let hits_429_srv = Arc::clone(&hits_429);
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(move |_req: &wiremock::Request| {
                hits_429_srv.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(429).set_body_json(serde_json::json!({
                    "error": "temporarily_unavailable",
                    "error_description": "overloaded"
                }))
            })
            .mount(&server_429)
            .await;

        let tok_path_2 = tmp.path().join("proactive_tokens.json");
        StoredOAuth2Tokens {
            access_token: "still-valid-60s".to_string(),
            refresh_token: "ref-proactive".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 3540, // 60s remaining (> 15s fallback min)
            token_type: "bearer".to_string(),
        }
        .save(&tok_path_2)
        .unwrap();

        let p_proactive = NativeOAuth2Provider::new(test_config(&server_429), tok_path_2)
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(5));
        let t1 = p_proactive.access_token().await.unwrap();
        assert_eq!(t1, "still-valid-60s");
        let after_first_hits = hits_429.load(Ordering::SeqCst);
        // Immediate subsequent calls during cooldown reuse still-valid token with ZERO extra HTTP hits!
        let t2 = p_proactive.access_token().await.unwrap();
        let t3 = p_proactive.access_token().await.unwrap();
        assert_eq!(t2, "still-valid-60s");
        assert_eq!(t3, "still-valid-60s");
        assert_eq!(
            hits_429.load(Ordering::SeqCst),
            after_first_hits,
            "cooldown must prevent thundering-herd retries while current token is still valid"
        );

        // 4. Verify AuthError::is_transient distinguishes 429/503 from permanent 400/401.
        assert!(AuthError::TokenRefreshFailed {
            status: 429,
            message: "temporarily_unavailable".to_string()
        }
        .is_transient());
        assert!(AuthError::TokenRefreshFailed {
            status: 503,
            message: "service unavailable".to_string()
        }
        .is_transient());
        assert!(!AuthError::TokenRefreshFailed {
            status: 400,
            message: "invalid_grant".to_string()
        }
        .is_transient());
    }

    #[tokio::test]
    async fn test_oauth2_cross_process_file_lock_adopts_rotated_token_without_respend() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let refresh_hits = Arc::new(AtomicUsize::new(0));
        let refresh_hits_srv = Arc::clone(&refresh_hits);

        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = refresh_hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(60))
                    .set_body_json(serde_json::json!({
                        "access_token": format!("rotated-access-{n}"),
                        "refresh_token": format!("rotated-refresh-{n}"),
                        "expires_in": 3600,
                        "token_type": "bearer"
                    }))
            })
            .mount(&server)
            .await;

        let tok_path = tmp.path().join("shared_tokens.json");
        StoredOAuth2Tokens {
            access_token: "expired-access".to_string(),
            refresh_token: "single-use-refresh-1".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 7200,
            token_type: "bearer".to_string(),
        }
        .save(&tok_path)
        .unwrap();

        // Two distinct `NativeOAuth2Provider` instances sharing `tok_path` simulate two OS
        // processes racing to refresh Box's single-use rotating refresh token concurrently.
        let proc_a = Arc::new(
            NativeOAuth2Provider::new(test_config(&server), tok_path.clone())
                .unwrap()
                .with_retry_base_delay(Duration::from_millis(5)),
        );
        let proc_b = Arc::new(
            NativeOAuth2Provider::new(test_config(&server), tok_path.clone())
                .unwrap()
                .with_retry_base_delay(Duration::from_millis(5)),
        );

        let (res_a, res_b) = tokio::join!(proc_a.access_token(), proc_b.access_token());
        assert_eq!(res_a.unwrap(), "rotated-access-1");
        assert_eq!(res_b.unwrap(), "rotated-access-1");
        assert_eq!(
            refresh_hits.load(Ordering::SeqCst),
            1,
            "cross-process advisory lock must serialize refresh and adopt rotated disk token"
        );

        // Concurrent 401 `force_refresh_if_matches` across both processes also hits Box once.
        let (r401_a, r401_b) = tokio::join!(
            proc_a.force_refresh_if_matches("rotated-access-1"),
            proc_b.force_refresh_if_matches("rotated-access-1"),
        );
        assert_eq!(r401_a.unwrap(), "rotated-access-2");
        assert_eq!(r401_b.unwrap(), "rotated-access-2");
        assert_eq!(
            refresh_hits.load(Ordering::SeqCst),
            2,
            "second peer process must adopt rotated token on disk after 401 without re-spending refresh token"
        );
    }

    /// Box invalidates the old refresh token when it answers. If the new one is not saved because
    /// whoever asked for it gave up waiting, the user has to sign in again.
    #[tokio::test]
    async fn test_oauth2_renewal_is_saved_even_when_its_caller_gives_up() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(400))
                    .set_body_json(serde_json::json!({
                        "access_token": "new-access",
                        "refresh_token": "new-refresh",
                        "expires_in": 3600,
                        "token_type": "bearer"
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("oauth2_tokens.json");
        assert!(
            wait_for_token_renewal(&tokens_path, Duration::from_millis(10)).await,
            "nothing to wait for"
        );
        StoredOAuth2Tokens {
            access_token: "stale".to_string(),
            refresh_token: "single-use".to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 5000,
            token_type: "bearer".to_string(),
        }
        .save(&tokens_path)
        .unwrap();
        let provider =
            NativeOAuth2Provider::new(test_config(&server), tokens_path.clone()).unwrap();

        let gave_up =
            tokio::time::timeout(Duration::from_millis(150), provider.access_token()).await;
        assert!(gave_up.is_err());
        assert!(!wait_for_token_renewal(&tokens_path, Duration::from_millis(20)).await);
        assert!(wait_for_token_renewal(&tokens_path, Duration::from_secs(10)).await);
        let saved = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(saved.refresh_token, "new-refresh");
        assert_eq!(provider.access_token().await.unwrap(), "new-access");
    }

    fn expired_tokens(refresh_token: &str) -> StoredOAuth2Tokens {
        StoredOAuth2Tokens {
            access_token: "stale".to_string(),
            refresh_token: refresh_token.to_string(),
            expires_in: 3600,
            obtained_at: Utc::now().timestamp() - 7200,
            token_type: "bearer".to_string(),
        }
    }

    /// Box accepts each refresh token once, so losing the answer means signing in again.
    #[tokio::test]
    async fn test_a_renewed_sign_in_that_cannot_be_saved_is_kept_and_saved_later() {
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("tokens.json");
        expired_tokens("refresh-0").save(&tokens_path).unwrap();
        let server = MockServer::start().await;
        let (blocked, renewals) = (tokens_path.clone(), std::sync::atomic::AtomicUsize::new(0));
        Mock::given(method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let n = renewals.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = String::from_utf8_lossy(&request.body);
                assert!(
                    body.contains(&format!("refresh_token=refresh-{n}")),
                    "{body}"
                );
                if n == 0 {
                    // No file can be put here now.
                    std::fs::remove_file(&blocked).unwrap();
                    std::fs::create_dir(&blocked).unwrap();
                }
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": format!("access-{}", n + 1),
                    "refresh_token": format!("refresh-{}", n + 1),
                    "expires_in": 3600,
                }))
            })
            .mount(&server)
            .await;
        let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path.clone())
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(5));
        assert_eq!(provider.access_token().await.unwrap(), "access-1");
        assert_eq!(provider.access_token().await.unwrap(), "access-1");
        assert_eq!(provider.force_refresh().await.unwrap(), "access-2");

        std::fs::remove_dir(&tokens_path).unwrap();
        assert_eq!(provider.force_refresh().await.unwrap(), "access-3");
        let saved = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(saved.refresh_token, "refresh-3");
        assert!(provider.unsaved_tokens(false).is_none());
    }

    /// The disk was full at a renewal, and meanwhile the user signed in with another account.
    #[tokio::test]
    async fn test_an_unsaved_renewal_does_not_replace_a_newer_sign_in() {
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("tokens.json");
        expired_tokens("refresh-0").save(&tokens_path).unwrap();
        let server = MockServer::start().await;
        let blocked = tokens_path.clone();
        Mock::given(method("POST"))
            .respond_with(move |_: &wiremock::Request| {
                std::fs::remove_file(&blocked).unwrap();
                std::fs::create_dir(&blocked).unwrap();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "access-1",
                    "refresh_token": "refresh-1",
                    "expires_in": 3600,
                }))
            })
            .expect(1)
            .mount(&server)
            .await;
        let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path.clone())
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(5));
        assert_eq!(provider.access_token().await.unwrap(), "access-1");

        std::fs::remove_dir(&tokens_path).unwrap();
        let newer = StoredOAuth2Tokens {
            access_token: "newer".to_string(),
            obtained_at: Utc::now().timestamp(),
            ..expired_tokens("newer-refresh")
        };
        newer.save(&tokens_path).unwrap();
        provider.unsaved.lock().unwrap().as_mut().unwrap().next_try = tokio::time::Instant::now();
        assert_eq!(provider.access_token().await.unwrap(), "newer");
        let saved = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(saved.refresh_token, "newer-refresh");
        assert_eq!(provider.access_token().await.unwrap(), "newer");
    }

    #[test]
    fn test_writing_over_a_secret_file_leaves_nothing_of_the_old_content() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("tokens.json");
        assert!(overwrite_secret_file(&path, b"no such file").is_err());
        write_secret_file_atomic(&path, b"a long old secret").unwrap();
        for text in ["short", "a much longer secret than before"] {
            overwrite_secret_file(&path, text.as_bytes()).unwrap();
            assert_eq!(read_secret_file(&path).unwrap(), text.as_bytes());
        }
    }

    /// The page of a hotel network or a company gateway is not a refusal by Box.
    #[tokio::test]
    async fn test_only_box_can_refuse_the_sign_in() {
        let page = "<html>Please accept the terms of use</html>";
        let refusal = r#"{"error":"access_denied","error_description":"no longer allowed"}"#;
        for (status, body, refused) in [
            (200, page, false),
            (403, page, false),
            (407, page, false),
            (511, page, false),
            (403, refusal, true),
            (400, r#"{"error":"invalid_grant"}"#, true),
        ] {
            let tmp = TempDir::new().unwrap();
            let tokens_path = tmp.path().join("tokens.json");
            expired_tokens("refresh").save(&tokens_path).unwrap();
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status).set_body_string(body))
                .mount(&server)
                .await;
            let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path)
                .unwrap()
                .with_retry_base_delay(Duration::from_millis(1));
            let err = provider.access_token().await.unwrap_err();
            assert_eq!(!err.is_transient(), refused, "{status}: {err}");
        }
    }

    #[tokio::test]
    async fn test_corrupt_token_file_tolerated_and_400_non_box_html_is_transient() {
        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        std::fs::create_dir_all(tokens_path.parent().unwrap()).unwrap();
        // Truncated/corrupt JSON must not prevent constructing `NativeOAuth2Provider` for re-login.
        std::fs::write(&tokens_path, b"{truncated-json").unwrap();
        let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path.clone())
            .expect("corrupt token file must not block NativeOAuth2Provider::new");
        assert!(!provider.is_authenticated().await);

        // Non-Box HTML 400 (e.g. corporate proxy) must be transient (not sign-out refusal).
        expired_tokens("refresh-400").save(&tokens_path).unwrap();
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(400).set_body_string("<html>Bad Request from proxy</html>"),
            )
            .mount(&server)
            .await;
        let p2 = NativeOAuth2Provider::new(test_config(&server), tokens_path)
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(1));
        let err = p2.access_token().await.unwrap_err();
        assert!(
            err.is_transient(),
            "non-Box HTML 400 must be transient: {err}"
        );
    }

    #[tokio::test]
    async fn test_force_refresh_consults_unsaved_tokens_and_flush_persists_on_shutdown() {
        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let tokens_path = tmp.path().join("auth").join("oauth2_tokens.json");
        expired_tokens("refresh-0").save(&tokens_path).unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let blocked = tokens_path.clone();
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(move |_req: &Request| {
                let n = hits_clone.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    let _ = std::fs::remove_file(&blocked);
                    let _ = std::fs::create_dir(&blocked);
                }
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": format!("rotated-access-{n}"),
                    "refresh_token": format!("rotated-refresh-{n}"),
                    "expires_in": 3600,
                    "token_type": "bearer"
                }))
            })
            .mount(&server)
            .await;

        let provider = NativeOAuth2Provider::new(test_config(&server), tokens_path.clone())
            .unwrap()
            .with_retry_base_delay(Duration::from_millis(1));

        let tok1 = provider.access_token().await.unwrap();
        assert_eq!(tok1, "rotated-access-1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let adopted = provider
            .force_refresh_if_matches("stale-tok")
            .await
            .unwrap();
        assert_eq!(adopted, "rotated-access-1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        std::fs::remove_dir(&tokens_path).unwrap();
        provider.flush_unsaved_tokens().await;
        let persisted = StoredOAuth2Tokens::load(&tokens_path).unwrap().unwrap();
        assert_eq!(persisted.access_token, "rotated-access-1");
        assert_eq!(persisted.refresh_token, "rotated-refresh-1");
    }

#[tokio::test]
async fn test_loopback_concurrent_silent_preconnect_never_blocks_real_callback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "fast-access",
            "refresh_token": "fast-refresh",
            "expires_in": 3600,
            "token_type": "bearer"
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(&server);
    let provider = NativeOAuth2Provider::new(cfg, tmp.path().join("oauth2_tokens.json")).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Open two completely silent browser preconnect sockets BEFORE sending the real callback.
    let _silent1 = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _silent2 = tokio::net::TcpStream::connect(addr).await.unwrap();

    let started = std::time::Instant::now();
    let login_task = tokio::spawn(async move {
        provider
            .login_with_listener(
                listener,
                "state-concurrent",
                "/callback",
                Duration::from_secs(5),
                None,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    let mut real_cb = tokio::net::TcpStream::connect(addr).await.unwrap();
    real_cb
        .write_all(b"GET /callback?code=ok123&state=state-concurrent HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    let _ = real_cb.read_to_end(&mut resp).await;

    let tokens = login_task.await.unwrap().unwrap();
    assert_eq!(tokens.access_token, "fast-access");
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "silent browser preconnects must not stall real OAuth callback (took {:?})",
        started.elapsed()
    );
}
