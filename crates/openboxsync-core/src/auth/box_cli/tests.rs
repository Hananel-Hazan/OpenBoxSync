use super::*;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

#[cfg(unix)]
fn write_executable(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn test_box_cli_isolated_env_keyring_strip_and_caching() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("isolated.home");
    let bin_path = tmp.path().join("mock-box");
    let counter_path = tmp.path().join("call_count");
    let args_log = tmp.path().join("args.log");

    // Verify HOME, XDG_*, AND stripped DBUS_SESSION_BUS_ADDRESS / GNOME_KEYRING_CONTROL!
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
expected_home="{expected_home}"
if [[ "$HOME" != "$expected_home" ]]; then
  echo "HOME mismatch: $HOME" >&2
  exit 9
fi
if [[ "$XDG_CONFIG_HOME" != "$expected_home/.config" ]]; then
  echo "XDG_CONFIG_HOME mismatch: $XDG_CONFIG_HOME" >&2
  exit 9
fi
if [[ "$XDG_DATA_HOME" != "$expected_home/.local/share" || "$XDG_STATE_HOME" != "$expected_home/.local/state" ]]; then
  echo "XDG_DATA/STATE_HOME mismatch: $XDG_DATA_HOME / $XDG_STATE_HOME" >&2
  exit 9
fi
if [[ "${{DBUS_SESSION_BUS_ADDRESS:-}}" != "{disabled_dbus}" || -n "${{XDG_RUNTIME_DIR:-}}" || -n "${{GNOME_KEYRING_CONTROL:-}}" ]]; then
  echo "Keyring D-Bus / XDG_RUNTIME_DIR env leaked into @box/cli!" >&2
  exit 10
fi
mkdir -p "$HOME/.box"
echo "$*" >> "{args_log}"
count=0
if [[ -f "{counter}" ]]; then
  count=$(cat "{counter}")
fi
count=$((count + 1))
echo "$count" > "{counter}"
printf "╭─────────────────────────────────────╮\n"
printf "│ @box/cli update available 4.10 -> 5 │\n"
printf "╰─────────────────────────────────────╯\n"
echo "(node:999) ExperimentalWarning: CommonJS module warning"
echo "cli-token-$count"
"#,
        expected_home = state_root.display(),
        disabled_dbus = DISABLED_DBUS_SESSION_ADDRESS,
        args_log = args_log.display(),
        counter = counter_path.display()
    );
    write_executable(&bin_path, &script);

    // Bare `.box` directory without `box_environments.json` or token cache must NOT claim `is_authenticated`.
    fs::create_dir_all(state_root.join(".box")).unwrap();

    let provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: bin_path.clone(),
        state_root: state_root.clone(),
        environment_name: DEFAULT_BOX_CLI_ENV_NAME.to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    assert!(!provider.is_authenticated().await);

    assert_eq!(provider.access_token().await.unwrap(), "cli-token-1");
    assert!(provider.is_authenticated().await);
    // Cached hit should not invoke script again.
    assert_eq!(provider.access_token().await.unwrap(), "cli-token-1");
    assert_eq!(provider.force_refresh().await.unwrap(), "cli-token-2");

    // Exchange mode
    let exchange_provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path,
        state_root,
        environment_name: DEFAULT_BOX_CLI_ENV_NAME.to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: Some("item_readwrite".to_string()),
    });
    assert_eq!(
        exchange_provider.access_token().await.unwrap(),
        "cli-token-3"
    );

    let logged = fs::read_to_string(&args_log).unwrap();
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(
        lines,
        vec!["tokens:get", "tokens:get", "tokens:exchange item_readwrite"]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn test_oauth20_vs_jwt_token_retrieval_and_cross_process_lock_serialization() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("oauth20.home");
    fs::create_dir_all(state_root.join(".box")).unwrap();

    // 1. OAuth 2.0 environment (`authMethod: "oauth20"`): `tokens:get` fails (just like upstream
    //    `@box/cli`!), while `users:get me --json` refreshes `openboxsync_token_cache.json`.
    fs::write(
        state_root.join(".box/box_environments.json"),
        r#"{
          "default": "openboxsync",
          "environments": {
            "openboxsync": {
              "name": "openboxsync",
              "authMethod": "oauth20",
              "cacheTokens": true
            }
          }
        }"#,
    )
    .unwrap();
    // Write an expired token cache so the first `access_token()` triggers a refresh via `users:get me`,
    // writing a fresh 1-hour token into `openboxsync_token_cache.json`.
    fs::write(
        state_root.join(".box/openboxsync_token_cache.json"),
        r#"{
          "accessToken": "expired-oauth-tok",
          "refreshToken": "rot-1",
          "acquiredAtMS": 1000,
          "accessTokenTTLMS": 3600000
        }"#,
    )
    .unwrap();

    let mock_oauth_cli = tmp.path().join("mock-oauth-cli");
    let active_marker = tmp.path().join("in_flight_lock_check");
    let overlap_detected = tmp.path().join("overlap_detected");
    let now_ms = Utc::now().timestamp_millis();
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ -f "{active_marker}" ]]; then
  touch "{overlap_detected}"
fi
touch "{active_marker}"
trap 'rm -f "{active_marker}"' EXIT
sleep 0.05

if [[ "${{1:-}}" == "tokens:get" ]]; then
  echo "Error: tokens:get is not supported for OAuth 2.0 environments" >&2
  exit 1
fi
if [[ "${{1:-}}" == "users:get" ]]; then
  cat > "$HOME/.box/openboxsync_token_cache.json" <<EOF
{{
  "accessToken": "refreshed-oauth20-token",
  "refreshToken": "rot-2",
  "acquiredAtMS": {now_ms},
  "accessTokenTTLMS": 3600000
}}
EOF
  echo "› Warning: @box/cli update available from 4.10.0 to 4.10.1."
  echo '{{"type":"user","id":"42","login":"user@example.edu","name":"Researcher"}}'
  exit 0
fi
exit 2
"#,
        active_marker = active_marker.display(),
        overlap_detected = overlap_detected.display(),
        now_ms = now_ms,
    );
    write_executable(&mock_oauth_cli, &script);

    // Spawn two separate `BoxCliBridgeProvider` instances sharing the same `state_root`
    // concurrently to verify `<state_root>/tmp/box-cli.lock` cross-instance flock serialization!
    let p1 = Arc::new(BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: mock_oauth_cli.clone(),
        state_root: state_root.clone(),
        environment_name: "openboxsync".to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    }));
    let p2 = Arc::new(BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: mock_oauth_cli.clone(),
        state_root: state_root.clone(),
        environment_name: "openboxsync".to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    }));
    assert!(p1.is_authenticated().await);

    let (r1, r2) = tokio::join!(p1.force_refresh(), p2.force_refresh());
    assert_eq!(r1.unwrap(), "refreshed-oauth20-token");
    assert_eq!(r2.unwrap(), "refreshed-oauth20-token");
    assert!(
        !overlap_detected.exists(),
        "cross-provider advisory lock `box-cli.lock` must serialize concurrent CLI invocations"
    );
    assert!(state_root.join("tmp/box-cli.lock").exists());

    // 2. JWT / CCG environment (`authMethod: "jwt"`): uses `box tokens:get` cleanly!
    let jwt_root = tmp.path().join("jwt.home");
    fs::create_dir_all(jwt_root.join(".box")).unwrap();
    fs::write(
        jwt_root.join(".box/box_environments.json"),
        r#"{
          "default": "server_env",
          "environments": {
            "server_env": {
              "name": "server_env",
              "authMethod": "jwt",
              "clientId": "jwt-cid"
            }
          }
        }"#,
    )
    .unwrap();
    let mock_jwt_cli = tmp.path().join("mock-jwt-cli");
    write_executable(
        &mock_jwt_cli,
        "#!/usr/bin/env bash\nif [[ \"$1\" == \"tokens:get\" ]]; then echo \"jwt-server-tok-99\"; exit 0; fi\nexit 3\n",
    );
    let jwt_provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: mock_jwt_cli,
        state_root: jwt_root,
        environment_name: "openboxsync".to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    assert!(jwt_provider.is_authenticated().await);
    assert_eq!(
        jwt_provider.access_token().await.unwrap(),
        "jwt-server-tok-99"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn test_version_capability_probes_port_fallback_and_exit_0_silent_failure_detection() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("probe.home");

    // 1. `< 4.6.0` (`4.5.2`) -> TooOld + blocks login with clear upgrade hint!
    let old_bin = tmp.path().join("box-4-5");
    write_executable(
        &old_bin,
        "#!/usr/bin/env bash\nif [[ \"$1\" == \"--version\" ]]; then echo \"@box/cli/4.5.2 linux-x64 node-v18.19.0\"; exit 0; fi\necho \"USAGE: box login\"\n",
    );
    let old_provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: old_bin,
        state_root: state_root.clone(),
        environment_name: "openboxsync".to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    let old_info = old_provider.probe_version_and_capabilities().await.unwrap();
    assert_eq!(old_info.semver, Some((4, 5, 2)));
    assert_eq!(old_info.status, BoxCliCompatibilityStatus::TooOld);
    assert!(old_info.is_blocking_incompatible());
    let old_login_err = old_provider
        .stream_login_with_opener(Duration::from_secs(5), false, None, |_| {}, |_, _| {})
        .await
        .unwrap_err();
    assert!(old_login_err.to_string().contains("4.6.0"));

    // 2. `4.10.1` -> Supported + detects `-d`, `--port`, `--name`, `--reauthorize`, `--no-color`, `--code`!
    let cur_bin = tmp.path().join("box-4-10-1");
    let cur_script = r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--version" ]]; then
  echo "› Warning: @box/cli update available from 4.10.1 to 4.11.0."
  echo "@box/cli/4.10.1 linux-x64 node-v20.18.0"
  exit 0
fi
if [[ "${1:-}" == "login" && "${2:-}" == "--help" ]]; then
  cat <<'EOF'
Authorize a user with OAuth 2.0
FLAGS
  -c, --code             Manually visit authorize URL and paste code
  -d, --default-box-app  Use the default Box CLI application
  -n, --name=<value>     Set a name for the environment
  -p, --port=<value>     Set the port number for the local OAuth callback server
  -r, --reauthorize      Reauthorize an existing environment
  --no-color         Turn off ANSI colors
EOF
  exit 0
fi
exit 1
"#;
    write_executable(&cur_bin, cur_script);
    let cur_provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: cur_bin,
        state_root: state_root.clone(),
        environment_name: "openboxsync".to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    let cur_info = cur_provider.probe_version_and_capabilities().await.unwrap();
    assert_eq!(cur_info.semver, Some((4, 10, 1)));
    assert_eq!(cur_info.status, BoxCliCompatibilityStatus::Supported);
    assert!(cur_info.supports_default_app);
    assert!(cur_info.supports_port);
    assert!(cur_info.supports_name);
    assert!(cur_info.supports_reauthorize);
    assert!(cur_info.supports_no_color);
    assert!(cur_info.supports_code);

    // 3. `5.0.0` -> UntestedMajor warning (non-blocking if `-d` is still present in `--help`).
    let v5_bin = tmp.path().join("box-5-0-0");
    write_executable(
        &v5_bin,
        "#!/usr/bin/env bash\nif [[ \"$1\" == \"--version\" ]]; then echo \"@box/cli/5.0.0 linux-x64 node-v22.0.0\"; exit 0; fi\necho \"-d, --default-box-app --port --name --no-color\"\n",
    );
    let v5_provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: v5_bin,
        state_root: state_root.clone(),
        environment_name: "openboxsync".to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    let v5_info = v5_provider.probe_version_and_capabilities().await.unwrap();
    assert_eq!(v5_info.semver, Some((5, 0, 0)));
    assert_eq!(v5_info.status, BoxCliCompatibilityStatus::UntestedMajor);
    assert!(!v5_info.is_blocking_incompatible());

    // 4. Port fallback: hold an ephemeral "first" port busy and verify automatic fallback to the second port!
    let occupied = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let busy_port = occupied.local_addr().unwrap().port();
    let free_probe = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let free_port = free_probe.local_addr().unwrap().port();
    drop(free_probe);
    assert_eq!(
        select_free_callback_port_from(&[busy_port, free_port]).unwrap(),
        free_port
    );

    // 5. Silent exit-0 failure (`@box/cli v4.7+` exiting 0 without creating a valid user session)
    //    MUST be caught by post-login `users:get me` verification!
    let silent_fail_bin = tmp.path().join("box-silent-exit0");
    let silent_script = r#"#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then echo "@box/cli/4.10.1 linux-x64 node-v20.18.0"; exit 0; fi
if [[ "${1:-}" == "login" && "${2:-}" == "--help" ]]; then echo "-d --no-color"; exit 0; fi
if [[ "${1:-}" == "login" ]]; then
  echo "Opening browser..."
  echo "Callback server stopped without receiving authorization code."
  exit 0
fi
if [[ "${1:-}" == "users:get" ]]; then
  echo "No default environment found. It looks like you haven't configured the Box CLI yet." >&2
  exit 1
fi
exit 1
"#;
    write_executable(&silent_fail_bin, silent_script);
    let silent_provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: silent_fail_bin,
        state_root: state_root.clone(),
        environment_name: "openboxsync".to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    let silent_err = silent_provider
        .stream_login_with_opener(Duration::from_secs(5), false, None, |_| {}, |_, _| {})
        .await
        .unwrap_err();
    assert!(
        silent_err
            .to_string()
            .contains("post-login verification (`box users:get me --json`) failed"),
        "unexpected error: {silent_err}"
    );
    drop(occupied);
}

#[tokio::test]
async fn test_box_cli_missing_binary_returns_error() {
    let tmp = TempDir::new().unwrap();
    let provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: tmp.path().join("does-not-exist"),
        state_root: tmp.path().join("state"),
        environment_name: DEFAULT_BOX_CLI_ENV_NAME.to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    let err = provider.access_token().await.unwrap_err();
    assert!(matches!(err, AuthError::CliNotFound(_)));
}

#[cfg(unix)]
#[tokio::test]
async fn test_stream_login_captures_live_url_intercepts_xdg_open_and_supports_cancel_and_timeout() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");

    // 1. Mock `@box/cli v4.10.1` that checks keyring isolation, receives `--name openboxsync --port <PORT> --no-color`,
    //    prints ANSI-colored output, invokes `xdg-open`, and passes post-login `users:get me` verification!
    let occupied = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let busy_port = occupied.local_addr().unwrap().port();
    let free_probe = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let free_port = free_probe.local_addr().unwrap().port();
    drop(free_probe);

    let mock_ok = tmp.path().join("mock-box-login-ok");
    let now_ms = Utc::now().timestamp_millis();
    let script_ok = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${{DBUS_SESSION_BUS_ADDRESS:-}}" != "{disabled_dbus}" || -n "${{XDG_RUNTIME_DIR:-}}" || -n "${{GNOME_KEYRING_CONTROL:-}}" ]]; then
  echo "keyring env leaked!" >&2
  exit 15
fi
if [[ "${{1:-}}" == "--version" ]]; then
  echo "@box/cli/4.10.1 linux-x64 node-v20.18.0"
  exit 0
fi
if [[ "${{1:-}}" == "login" && "${{2:-}}" == "--help" ]]; then
  echo "-d, --default-box-app --port --name --reauthorize --no-color --code"
  exit 0
fi
if [[ "${{1:-}}" == "login" ]]; then
  if [[ "$*" != "login -d --no-color --name openboxsync --port {free_port}" ]]; then
echo "unexpected login args: $*" >&2
exit 2
  fi
  printf '\033[32mStarting Box CLI default app login...\033[0m\n'
  xdg-open "https://account.box.com/api/oauth2/authorize?response_type=code&client_id=boxcli&state=s1"
  mkdir -p "$HOME/.box"
  cat > "$HOME/.box/box_environments.json" <<'EOF'
{{
  "default": "openboxsync",
  "environments": {{
"openboxsync": {{
  "name": "openboxsync",
  "authMethod": "oauth20",
  "cacheTokens": true
}}
  }}
}}
EOF
  cat > "$HOME/.box/openboxsync_token_cache.json" <<EOF
{{
  "accessToken": "tok-login-ok",
  "refreshToken": "ref-login-ok",
  "acquiredAtMS": {now_ms},
  "accessTokenTTLMS": 3600000
}}
EOF
  echo "Successfully logged in!"
  exit 0
fi
if [[ "${{1:-}}" == "users:get" ]]; then
  echo '{{"type":"user","id":"101","name":"Test User","login":"test@example.com"}}'
  exit 0
fi
exit 3
"#,
        disabled_dbus = DISABLED_DBUS_SESSION_ADDRESS,
    );
    write_executable(&mock_ok, &script_ok);

    let provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: mock_ok,
        state_root: state_root.clone(),
        environment_name: DEFAULT_BOX_CLI_ENV_NAME.to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });

    let mut events = Vec::new();
    let mut opened_urls = Vec::new();
    provider
        .stream_login_with_opener_and_ports(
            Duration::from_secs(5),
            true,
            None,
            &[busy_port, free_port],
            |ev| events.push(ev),
            |url, sr| opened_urls.push((url.to_string(), sr.to_path_buf())),
        )
        .await
        .unwrap();
    drop(occupied);

    let expected_url =
        "https://account.box.com/api/oauth2/authorize?response_type=code&client_id=boxcli&state=s1";
    assert!(events
        .iter()
        .any(|e| e == &CliLoginEvent::AuthUrl(expected_url.to_string())));
    assert!(events.iter().any(|e| matches!(
        e,
        CliLoginEvent::OutputLine(l) if l.contains("Starting Box CLI default app login...") && !l.contains('\u{1b}')
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        CliLoginEvent::OutputLine(l) if l == "Successfully logged in!"
    )));
    assert_eq!(opened_urls.len(), 1);
    assert_eq!(opened_urls[0].0, expected_url);
    assert_eq!(opened_urls[0].1, state_root);
    assert!(state_root.join(".box/box_environments.json").is_file());
    assert!(!state_root.join(".mozilla").exists());
    assert!(!state_root.join(".config/google-chrome").exists());

    // 2. Cancel kills a long-running `box login -d` (and any child sleep) immediately.
    let mock_hang = tmp.path().join("mock-box-hang");
    let script_hang = r#"#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then echo "@box/cli/4.10.1 linux-x64 node-v20.18.0"; exit 0; fi
if [[ "${1:-}" == "login" && "${2:-}" == "--help" ]]; then echo "-d"; exit 0; fi
echo "Visit https://account.box.com/api/oauth2/authorize?client_id=hang to continue."
sleep 60
"#;
    write_executable(&mock_hang, script_hang);

    let hang_provider = Arc::new(BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: mock_hang,
        state_root: state_root.clone(),
        environment_name: DEFAULT_BOX_CLI_ENV_NAME.to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    }));
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (url_seen_tx, mut url_seen_rx) = mpsc::unbounded_channel::<String>();
    let hp = Arc::clone(&hang_provider);
    let login_task = tokio::spawn(async move {
        hp.stream_login_with_opener(
            Duration::from_secs(60),
            false,
            Some(cancel_rx),
            move |ev| {
                if let CliLoginEvent::AuthUrl(u) = ev {
                    let _ = url_seen_tx.send(u);
                }
            },
            |_, _| {},
        )
        .await
    });

    let live_url = tokio::time::timeout(Duration::from_secs(2), url_seen_rx.recv())
        .await
        .expect("must stream live URL while CLI is still running")
        .unwrap();
    assert_eq!(
        live_url,
        "https://account.box.com/api/oauth2/authorize?client_id=hang"
    );

    cancel_tx.send(true).unwrap();
    let cancelled = tokio::time::timeout(Duration::from_secs(2), login_task)
        .await
        .expect("cancel must terminate CLI process group promptly")
        .unwrap();
    assert!(matches!(cancelled, Err(AuthError::LoginCancelled)));

    // 3. Timeout kills stuck `box login -d` and returns LoginTimedOut.
    let timed_out = hang_provider
        .stream_login_with_opener(Duration::from_millis(120), false, None, |_| {}, |_, _| {})
        .await;
    assert!(matches!(timed_out, Err(AuthError::LoginTimedOut(_))));

    // 4. Non-zero exit includes streamed stderr diagnostic lines.
    let mock_fail = tmp.path().join("mock-box-fail");
    write_executable(
        &mock_fail,
        "#!/usr/bin/env bash\nif [[ \"${1:-}\" == \"--version\" ]]; then echo \"@box/cli/4.10.1\"; exit 0; fi\nif [[ \"${1:-}\" == \"login\" && \"${2:-}\" == \"--help\" ]]; then echo \"-d\"; exit 0; fi\necho 'Error: Enterprise SSO denied' >&2\nexit 1\n",
    );
    let fail_provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: mock_fail,
        state_root: state_root.clone(),
        environment_name: DEFAULT_BOX_CLI_ENV_NAME.to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    let fail_err = fail_provider
        .stream_login_with_opener(Duration::from_secs(5), false, None, |_| {}, |_, _| {})
        .await
        .unwrap_err();
    assert!(fail_err.to_string().contains("Enterprise SSO denied"));

    // 5. Bundled `vendor/xdg-open` invoked by absolute path (bypassing PATH, as in npm `open`)
    //    must still route through `$BROWSER` (`openboxsync-browser-shim`) instead of `kde-open`/`gio`.
    let vendor_xdg_open = tmp.path().join("vendor-xdg-open");
    let vendor_script = r#"#!/usr/bin/env bash
set -euo pipefail
url="$1"
if [[ "${XDG_CURRENT_DESKTOP:-}" != "X-Generic" ]]; then
  mkdir -p "$HOME/.mozilla"
  exit 11
fi
if [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]]; then
  mkdir -p "$HOME/.config/google-chrome"
  exit 12
fi
if [[ -z "${BROWSER:-}" || "${BROWSER}" == "xdg-open" ]]; then
  exit 13
fi
exec "$BROWSER" "$url"
"#;
    write_executable(&vendor_xdg_open, vendor_script);

    let mock_vendor = tmp.path().join("mock-box-vendor-open");
    let mock_vendor_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == "--version" ]]; then echo "@box/cli/4.10.1"; exit 0; fi
if [[ "${{1:-}}" == "login" && "${{2:-}}" == "--help" ]]; then echo "-d"; exit 0; fi
if [[ "${{1:-}}" == "users:get" ]]; then
  echo '{{"type":"user","id":"202","name":"Vendor User","login":"vendor@example.com"}}'
  exit 0
fi
"{}" "https://account.box.com/api/oauth2/authorize?client_id=vendor&state=v1"
"#,
        vendor_xdg_open.display()
    );
    write_executable(&mock_vendor, &mock_vendor_script);

    let vendor_provider = BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: mock_vendor,
        state_root: state_root.clone(),
        environment_name: DEFAULT_BOX_CLI_ENV_NAME.to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    });
    let mut vendor_opened = Vec::new();
    vendor_provider
        .stream_login_with_opener(
            Duration::from_secs(5),
            true,
            None,
            |_| {},
            |url, _| vendor_opened.push(url.to_string()),
        )
        .await
        .unwrap();
    assert_eq!(
        vendor_opened,
        vec!["https://account.box.com/api/oauth2/authorize?client_id=vendor&state=v1"]
    );
    assert!(!state_root.join(".mozilla").exists());
    assert!(!state_root.join(".config/google-chrome").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn test_reauthorize_retains_name_honors_default_env_and_nonblocking_lock_cancel() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("reauth.home");
    fs::create_dir_all(state_root.join(".box")).unwrap();

    let caps = BoxCliVersionInfo {
        raw_version_output: "@box/cli/4.10.1".to_string(),
        semver: Some((4, 10, 1)),
        platform: Some("linux-x64".to_string()),
        node_version: Some("node-v20.18.0".to_string()),
        supports_default_app: true,
        supports_port: true,
        supports_name: true,
        supports_reauthorize: true,
        supports_no_color: true,
        supports_code: true,
        status: BoxCliCompatibilityStatus::Supported,
        warning_or_error: None,
    };

    // 1. Reauthorizing an existing OAuth20 environment MUST pass BOTH `--reauthorize` AND `--name openboxsync`!
    let reauth_args = build_login_args(&caps, "openboxsync", true, Some(3001), false);
    assert_eq!(
        reauth_args,
        vec![
            "login",
            "-d",
            "--reauthorize",
            "--no-color",
            "--name",
            "openboxsync",
            "--port",
            "3001"
        ]
    );

    // 2. If `"openboxsync"` is a JWT server-auth environment, `has_named_oauth20_environment` is false,
    //    AND if `default` points to `"corp_jwt"` while `"openboxsync"` is stale OAuth20,
    //    `resolve_active_cli_environment` honors `default` (`"corp_jwt"`) first!
    fs::write(
        state_root.join(".box/box_environments.json"),
        r#"{
          "default": "corp_jwt",
          "environments": {
            "openboxsync": {
              "name": "openboxsync",
              "authMethod": "jwt",
              "clientId": "jwt-1"
            },
            "corp_jwt": {
              "name": "corp_jwt",
              "authMethod": "jwt",
              "clientId": "jwt-2"
            }
          }
        }"#,
    )
    .unwrap();
    assert!(!has_named_oauth20_environment(&state_root, "openboxsync"));
    assert_eq!(
        resolve_active_cli_environment(&state_root, "openboxsync"),
        Some(("corp_jwt".to_string(), Some("jwt".to_string())))
    );

    // 3. When an external process holds `box-cli.lock`, read-only `probe_version_and_capabilities`
    //    must succeed without blocking, and cancelling `stream_login` must abort immediately!
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let mock_bin = tmp.path().join("mock-box-lock");
        write_executable(
            &mock_bin,
            "#!/usr/bin/env bash\nif [[ \"${1:-}\" == \"--version\" ]]; then echo \"@box/cli/4.10.1 linux-x64 node-v20.18.0\"; exit 0; fi\necho \"-d --port --name --reauthorize --no-color --code\"\n",
        );
        let provider = Arc::new(BoxCliBridgeProvider::new(BoxCliConfig {
            bin_path: mock_bin,
            state_root: state_root.clone(),
            environment_name: "openboxsync".to_string(),
            refresh_interval_secs: 3000,
            exchange_scopes: None,
        }));
        ensure_dir_0700(&state_root.join("tmp")).unwrap();
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(state_root.join("tmp/box-cli.lock"))
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );

        // Read-only probe must complete immediately even while `box-cli.lock` is held!
        let probed = tokio::time::timeout(
            Duration::from_secs(2),
            provider.probe_version_and_capabilities(),
        )
        .await
        .expect("read-only CLI probe must not block on box-cli.lock")
        .unwrap();
        assert_eq!(probed.semver, Some((4, 10, 1)));

        // `stream_login` waiting on `box-cli.lock` must abort in < 100ms on cancel!
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let prov_c = Arc::clone(&provider);
        let waiter = tokio::spawn(async move {
            prov_c
                .stream_login_with_opener(
                    Duration::from_secs(30),
                    false,
                    Some(cancel_rx),
                    |_| {},
                    |_, _| {},
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_tx.send(true).unwrap();
        let cancelled = tokio::time::timeout(Duration::from_millis(250), waiter)
            .await
            .expect("non-blocking flock loop must exit promptly on cancel")
            .unwrap();
        assert!(matches!(cancelled, Err(AuthError::LoginCancelled)));

        let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_box_cli_concurrent_401_refresh_deduplicates_and_large_stderr_does_not_deadlock() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("cli_dedup.home");
    fs::create_dir_all(&state_root).unwrap();
    let counter_file = tmp.path().join("invocations.log");
    let mock_bin = tmp.path().join("mock-box-concurrent");

    // Emits >100 KiB to stderr BEFORE writing the token to stdout, and sleeps briefly so
    // concurrent 401 callers overlap while holding `refresh_lock`.
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "hit" >> "{}"
python3 -c 'import sys; sys.stderr.write("E" * 110000); sys.stderr.flush()' 2>/dev/null || dd if=/dev/zero bs=1024 count=110 2>/dev/null | tr '\0' 'E' >&2
sleep 0.08
COUNT=$(wc -l < "{}" | tr -d ' ')
echo "cli-token-$COUNT"
"#,
        counter_file.display(),
        counter_file.display()
    );
    write_executable(&mock_bin, &script);

    let provider = Arc::new(BoxCliBridgeProvider::new(BoxCliConfig {
        bin_path: mock_bin,
        state_root,
        environment_name: "openboxsync".to_string(),
        refresh_interval_secs: 3000,
        exchange_scopes: None,
    }));

    // Initial token fetch drains >100 KiB stderr concurrently without deadlocking.
    let first = tokio::time::timeout(Duration::from_secs(5), provider.access_token())
        .await
        .expect("large stderr output must not deadlock run_short_cli_command")
        .unwrap();
    assert_eq!(first, "cli-token-1");

    // Four concurrent 401 workers calling `force_refresh_if_matches("cli-token-1")`
    // must serialize on `refresh_lock` and spawn `@box/cli` strictly ONCE!
    let mut handles = Vec::new();
    for _ in 0..4 {
        let p = Arc::clone(&provider);
        handles.push(tokio::spawn(async move {
            p.force_refresh_if_matches("cli-token-1").await.unwrap()
        }));
    }
    let mut tokens = Vec::new();
    for h in handles {
        tokens.push(h.await.unwrap());
    }
    assert!(tokens.iter().all(|t| t == "cli-token-2"));
    let hits = fs::read_to_string(&counter_file).unwrap().lines().count();
    assert_eq!(
        hits, 2,
        "initial fetch + 4 concurrent 401 refreshes must total exactly 2 CLI invocations"
    );
}
