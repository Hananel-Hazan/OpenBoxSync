use crate::auth::oauth2::DEFAULT_OAUTH_LOGIN_TIMEOUT;
use crate::auth::{AuthError, AuthProvider};
use crate::paths::{ensure_dir_0700, open_url_on_host, write_file_atomic_preserve_dir};
use async_trait::async_trait;
use chrono::Utc;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{mpsc, watch, Mutex};
use url::Url;

const DEFAULT_CLI_REFRESH_INTERVAL_SECS: i64 = 50 * 60;
const SHIM_URL_PREFIX: &str = "OPENBOXSYNC_AUTH_URL:";
const MAX_LINE_BYTES: usize = 2048;
const RECENT_TAIL_CAP: usize = 12;

/// Live events emitted while streaming `@box/cli` (`box login -d`) output in GUI mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliLoginEvent {
    OutputLine(String),
    AuthUrl(String),
}

/// Configuration for bridging `@box/cli` (`box login -d` / `box tokens:get` / `box tokens:exchange`)
/// strictly inside the isolated `state_root` directory.
#[derive(Debug, Clone)]
pub struct BoxCliConfig {
    pub bin_path: PathBuf,
    pub state_root: PathBuf,
    pub refresh_interval_secs: i64,
    pub exchange_scopes: Option<String>,
}

impl BoxCliConfig {
    pub fn new(state_root: impl Into<PathBuf>) -> Self {
        Self {
            bin_path: PathBuf::from("box"),
            state_root: state_root.into(),
            refresh_interval_secs: DEFAULT_CLI_REFRESH_INTERVAL_SECS,
            exchange_scopes: None,
        }
    }
}

struct CachedCliToken {
    token: String,
    obtained_at: i64,
}

/// AuthProvider backed by `@box/cli` executing with `HOME`, `XDG_CONFIG_HOME`, and
/// `XDG_CACHE_HOME` pinned inside `state_root`.
pub struct BoxCliBridgeProvider {
    config: BoxCliConfig,
    cached: Arc<Mutex<Option<CachedCliToken>>>,
}

impl BoxCliBridgeProvider {
    pub fn new(config: BoxCliConfig) -> Self {
        Self {
            config,
            cached: Arc::new(Mutex::new(None)),
        }
    }

    fn build_command(&self) -> Result<Command, AuthError> {
        ensure_dir_0700(&self.config.state_root)?;
        let xdg_cfg = self.config.state_root.join(".config");
        let xdg_cache = self.config.state_root.join(".cache");
        ensure_dir_0700(&xdg_cfg)?;
        ensure_dir_0700(&xdg_cache)?;

        let mut cmd = Command::new(&self.config.bin_path);
        cmd.env("HOME", &self.config.state_root)
            .env("XDG_CONFIG_HOME", xdg_cfg)
            .env("XDG_CACHE_HOME", xdg_cache)
            .env("NO_COLOR", "1")
            .env("FORCE_COLOR", "0");
        Ok(cmd)
    }

    /// Runs `box login -d` for interactive terminal CLI sessions while still intercepting browser
    /// launches so host browsers open under `RealUserHome` rather than polluting `state_root`.
    pub async fn interactive_login(&self) -> Result<(), AuthError> {
        self.stream_login(DEFAULT_OAUTH_LOGIN_TIMEOUT, true, None, |ev| {
            if let CliLoginEvent::OutputLine(line) = ev {
                eprintln!("{line}");
            }
        })
        .await
    }

    /// Runs `box login -d` asynchronously with piped `stdout`/`stderr` (never `Stdio::inherit()`),
    /// intercepting `@box/cli` browser launches so `.AppImage.home` is never polluted with browser
    /// profiles, streaming live output lines and authorization URLs via `on_event`, and supporting
    /// immediate cancellation and timeout cleanup.
    pub async fn stream_login<F>(
        &self,
        timeout: Duration,
        open_browser: bool,
        cancel_rx: Option<watch::Receiver<bool>>,
        on_event: F,
    ) -> Result<(), AuthError>
    where
        F: FnMut(CliLoginEvent) + Send,
    {
        self.stream_login_with_opener(
            timeout,
            open_browser,
            cancel_rx,
            on_event,
            |url, state_root| {
                let _ = open_url_on_host(url, Some(state_root));
            },
        )
        .await
    }

    /// Testable variant of [`Self::stream_login`] with an injectable host-browser opener callback.
    pub async fn stream_login_with_opener<F, O>(
        &self,
        timeout: Duration,
        open_browser: bool,
        mut cancel_rx: Option<watch::Receiver<bool>>,
        mut on_event: F,
        mut host_opener: O,
    ) -> Result<(), AuthError>
    where
        F: FnMut(CliLoginEvent) + Send,
        O: FnMut(&str, &Path) + Send,
    {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(AuthError::LoginCancelled);
        }

        let mut cmd = self.build_command()?;
        let (shim_dir, shim_bin) = install_cli_browser_shim(&self.config.state_root)?;
        let inherited_path = std::env::var_os("PATH").unwrap_or_default();
        let mut combined_path = shim_dir.into_os_string();
        if !inherited_path.is_empty() {
            combined_path.push(":");
            combined_path.push(inherited_path);
        }

        cmd.args(["login", "-d"])
            .env("BROWSER", &shim_bin)
            .env("PATH", combined_path)
            // Force any bundled `vendor/xdg-open` inside `@box/cli` (npm `open`) into generic
            // `$BROWSER` dispatch instead of `kde-open`/`gio open` or MIME x-scheme-handler,
            // while `host_opener` still launches the user's real browser with the parent's env.
            .env("XDG_CURRENT_DESKTOP", "X-Generic")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(AuthError::CliNotFound(self.config.bin_path.clone()));
            }
            Err(e) => return Err(AuthError::Io(e)),
        };

        let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();
        let stdout_task = child
            .stdout
            .take()
            .map(|out| tokio::spawn(pump_pipe_lines(out, line_tx.clone())));
        let stderr_task = child
            .stderr
            .take()
            .map(|err| tokio::spawn(pump_pipe_lines(err, line_tx.clone())));
        drop(line_tx);

        let deadline = tokio::time::Instant::now() + timeout;
        let timeout_secs = timeout.as_secs().max(1);
        let mut recent_tail: VecDeque<String> = VecDeque::with_capacity(RECENT_TAIL_CAP);
        let mut seen_auth_url: Option<String> = None;
        let mut opened_browser_once = false;
        let mut pipes_closed = false;

        let mut handle_raw_line = |raw: String| {
            let clean = strip_ansi_escapes(&raw);
            let trimmed = clean.trim();
            if trimmed.is_empty() {
                return;
            }

            if let Some(rest) = trimmed.strip_prefix(SHIM_URL_PREFIX) {
                let candidate = rest.trim();
                if let Some(url) = extract_auth_url_from_text(candidate) {
                    if seen_auth_url.as_deref() != Some(url.as_str()) {
                        seen_auth_url = Some(url.clone());
                        on_event(CliLoginEvent::OutputLine(format!(
                            "Authorization URL: {url}"
                        )));
                        on_event(CliLoginEvent::AuthUrl(url.clone()));
                    }
                    if open_browser && !opened_browser_once {
                        opened_browser_once = true;
                        host_opener(&url, &self.config.state_root);
                    }
                }
                return;
            }

            if recent_tail.len() >= RECENT_TAIL_CAP {
                recent_tail.pop_front();
            }
            recent_tail.push_back(trimmed.to_string());
            on_event(CliLoginEvent::OutputLine(trimmed.to_string()));

            if let Some(url) = extract_auth_url_from_text(trimmed) {
                if seen_auth_url.as_deref() != Some(url.as_str()) {
                    seen_auth_url = Some(url.clone());
                    on_event(CliLoginEvent::AuthUrl(url.clone()));
                }
                if open_browser && !opened_browser_once {
                    opened_browser_once = true;
                    host_opener(&url, &self.config.state_root);
                }
            }
        };

        let exit_status = loop {
            tokio::select! {
                biased;
                _ = wait_for_cancel(&mut cancel_rx) => {
                    kill_cli_child(&mut child).await;
                    if let Some(t) = stdout_task { t.abort(); }
                    if let Some(t) = stderr_task { t.abort(); }
                    return Err(AuthError::LoginCancelled);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    kill_cli_child(&mut child).await;
                    if let Some(t) = stdout_task { t.abort(); }
                    if let Some(t) = stderr_task { t.abort(); }
                    return Err(AuthError::LoginTimedOut(timeout_secs));
                }
                maybe_line = line_rx.recv(), if !pipes_closed => {
                    match maybe_line {
                        Some(line) => handle_raw_line(line),
                        None => pipes_closed = true,
                    }
                }
                wait_res = child.wait() => {
                    let status = wait_res?;
                    if let Some(t) = stdout_task {
                        let _ = tokio::time::timeout(Duration::from_millis(200), t).await;
                    }
                    if let Some(t) = stderr_task {
                        let _ = tokio::time::timeout(Duration::from_millis(200), t).await;
                    }
                    while let Ok(line) = line_rx.try_recv() {
                        handle_raw_line(line);
                    }
                    break status;
                }
            }
        };

        if !exit_status.success() {
            let detail = if recent_tail.is_empty() {
                format!("`box login -d` exited with status {exit_status}")
            } else {
                let joined: Vec<&str> = recent_tail.iter().map(String::as_str).collect();
                crate::truncate_utf8(
                    &format!(
                        "`box login -d` exited with status {exit_status}: {}",
                        joined.join(" | ")
                    ),
                    360,
                )
            };
            return Err(AuthError::CliFailed(detail));
        }

        let mut guard = self.cached.lock().await;
        *guard = None;
        Ok(())
    }

    async fn fetch_token(&self) -> Result<String, AuthError> {
        let mut cmd = self.build_command()?;
        if let Some(ref scopes) = self.config.exchange_scopes {
            cmd.args(["tokens:exchange", scopes.as_str()]);
        } else {
            cmd.arg("tokens:get");
        }

        let out = match cmd.output().await {
            Ok(o) => o,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(AuthError::CliNotFound(self.config.bin_path.clone()));
            }
            Err(e) => return Err(AuthError::Io(e)),
        };

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(AuthError::CliFailed(format!(
                "exit {}: {}",
                out.status,
                stderr.trim()
            )));
        }

        let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if token.is_empty() {
            return Err(AuthError::CliFailed(
                "Box CLI returned an empty token".to_string(),
            ));
        }
        Ok(token)
    }
}

#[async_trait]
impl AuthProvider for BoxCliBridgeProvider {
    fn provider_name(&self) -> &'static str {
        "box-cli-bridge"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        let mut guard = self.cached.lock().await;
        let now = Utc::now().timestamp();
        if let Some(ref entry) = *guard {
            if now
                < entry
                    .obtained_at
                    .saturating_add(self.config.refresh_interval_secs)
            {
                return Ok(entry.token.clone());
            }
        }

        let token = self.fetch_token().await?;
        *guard = Some(CachedCliToken {
            token: token.clone(),
            obtained_at: now,
        });
        Ok(token)
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        let mut guard = self.cached.lock().await;
        let token = self.fetch_token().await?;
        *guard = Some(CachedCliToken {
            token: token.clone(),
            obtained_at: Utc::now().timestamp(),
        });
        Ok(token)
    }

    async fn is_authenticated(&self) -> bool {
        let guard = self.cached.lock().await;
        if guard.is_some() {
            return true;
        }
        self.config.state_root.join(".box").exists()
    }
}

/// Installs `0700` `openboxsync-browser-shim` and `xdg-open` shims inside `<state_root>/tmp/cli-browser-shim/`
/// so that when `@box/cli` (`box login -d`) attempts to launch a browser via `$BROWSER`, `PATH` `xdg-open`,
/// or a bundled `vendor/xdg-open` script, no host browser ever inherits `HOME=<state_root>`
/// (preventing `.AppImage.home` profile bloat) and the authorization URL is emitted back to `stream_login`.
fn install_cli_browser_shim(state_root: &Path) -> Result<(PathBuf, PathBuf), AuthError> {
    let shim_dir = state_root.join("tmp").join("cli-browser-shim");
    ensure_dir_0700(&shim_dir)?;
    let script = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    https://*|http://*)\n      printf '{SHIM_URL_PREFIX} %s\\n' \"$arg\" >&2\n      ;;\n  esac\ndone\nexit 0\n"
    );
    let browser_shim = shim_dir.join("openboxsync-browser-shim");
    let xdg_shim = shim_dir.join("xdg-open");
    write_file_atomic_preserve_dir(&browser_shim, script.as_bytes(), 0o700)?;
    write_file_atomic_preserve_dir(&xdg_shim, script.as_bytes(), 0o700)?;
    Ok((shim_dir, browser_shim))
}

async fn pump_pipe_lines<R>(mut reader: R, tx: mpsc::UnboundedSender<String>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut chunk = [0u8; 512];
    let mut pending: Vec<u8> = Vec::with_capacity(256);

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                for &b in &chunk[..n] {
                    if b == b'\n' || b == b'\r' {
                        if !pending.is_empty() {
                            let line = String::from_utf8_lossy(&pending).into_owned();
                            pending.clear();
                            if tx.send(line).is_err() {
                                return;
                            }
                        }
                    } else if pending.len() < MAX_LINE_BYTES {
                        pending.push(b);
                    }
                }
            }
            Err(_) => break,
        }
    }

    if !pending.is_empty() {
        let _ = tx.send(String::from_utf8_lossy(&pending).into_owned());
    }
}

pub fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for seq_c in chars.by_ref() {
                    if ('@'..='~').contains(&seq_c) {
                        break;
                    }
                }
            }
            continue;
        }
        if !c.is_control() || c == '\t' {
            out.push(c);
        }
    }
    out
}

pub fn extract_auth_url_from_text(line: &str) -> Option<String> {
    for raw_tok in line.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>')) {
        let tok = raw_tok
            .trim_start_matches(['(', '['])
            .trim_end_matches(['.', ',', ';', ')', ']']);
        let is_candidate = if tok.starts_with("https://") {
            true
        } else if tok.starts_with("http://") {
            let low = tok.to_ascii_lowercase();
            low.contains("authorize") || low.contains("oauth2")
        } else {
            false
        };
        if is_candidate && Url::parse(tok).is_ok() {
            return Some(tok.to_string());
        }
    }
    None
}

async fn kill_cli_child(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        if pid > 0 {
            unsafe {
                let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

async fn wait_for_cancel(cancel_rx: &mut Option<watch::Receiver<bool>>) {
    match cancel_rx {
        Some(rx) => loop {
            if *rx.borrow() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        },
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_box_cli_isolated_env_and_caching() {
        let tmp = TempDir::new().unwrap();
        let state_root = tmp.path().join("isolated.home");
        let bin_path = tmp.path().join("mock-box");
        let counter_path = tmp.path().join("call_count");
        let args_log = tmp.path().join("args.log");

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
mkdir -p "$HOME/.box"
touch "$HOME/.box/marker"
echo "$*" >> "{args_log}"
count=0
if [[ -f "{counter}" ]]; then
  count=$(cat "{counter}")
fi
count=$((count + 1))
echo "$count" > "{counter}"
echo "cli-token-$count"
"#,
            expected_home = state_root.display(),
            args_log = args_log.display(),
            counter = counter_path.display()
        );

        fs::write(&bin_path, script).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700)).unwrap();

        let provider = BoxCliBridgeProvider::new(BoxCliConfig {
            bin_path: bin_path.clone(),
            state_root: state_root.clone(),
            refresh_interval_secs: 3000,
            exchange_scopes: None,
        });

        assert_eq!(provider.access_token().await.unwrap(), "cli-token-1");
        // Cached hit should not invoke script again.
        assert_eq!(provider.access_token().await.unwrap(), "cli-token-1");
        assert_eq!(provider.force_refresh().await.unwrap(), "cli-token-2");
        assert!(state_root.join(".box/marker").exists());

        // Exchange mode
        let exchange_provider = BoxCliBridgeProvider::new(BoxCliConfig {
            bin_path,
            state_root,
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

    #[tokio::test]
    async fn test_box_cli_missing_binary_returns_error() {
        let tmp = TempDir::new().unwrap();
        let provider = BoxCliBridgeProvider::new(BoxCliConfig {
            bin_path: tmp.path().join("does-not-exist"),
            state_root: tmp.path().join("state"),
            refresh_interval_secs: 3000,
            exchange_scopes: None,
        });
        let err = provider.access_token().await.unwrap_err();
        assert!(matches!(err, AuthError::CliNotFound(_)));
    }

    #[tokio::test]
    async fn test_stream_login_captures_live_url_intercepts_xdg_open_and_supports_cancel_and_timeout(
    ) {
        let tmp = TempDir::new().unwrap();
        let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");

        // 1. Mock @box/cli that prints ANSI-colored output AND invokes `xdg-open` + `$BROWSER`
        //    to prove `.AppImage.home` is NEVER polluted by an un-sanitized browser launch.
        let mock_ok = tmp.path().join("mock-box-login-ok");
        let script_ok = r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" != "login -d" ]]; then
  echo "unexpected args: $*" >&2
  exit 2
fi
printf '\033[32mStarting Box CLI default app login...\033[0m\n'
xdg-open "https://account.box.com/api/oauth2/authorize?response_type=code&client_id=boxcli&state=s1"
mkdir -p "$HOME/.box"
echo '{"ok":true}' > "$HOME/.box/config.json"
echo "Successfully logged in!"
"#;
        fs::write(&mock_ok, script_ok).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_ok, fs::Permissions::from_mode(0o700)).unwrap();

        let provider = BoxCliBridgeProvider::new(BoxCliConfig {
            bin_path: mock_ok,
            state_root: state_root.clone(),
            refresh_interval_secs: 3000,
            exchange_scopes: None,
        });

        let mut events = Vec::new();
        let mut opened_urls = Vec::new();
        provider
            .stream_login_with_opener(
                Duration::from_secs(5),
                true,
                None,
                |ev| events.push(ev),
                |url, sr| opened_urls.push((url.to_string(), sr.to_path_buf())),
            )
            .await
            .unwrap();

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
        assert!(state_root.join(".box/config.json").is_file());
        assert!(!state_root.join(".mozilla").exists());
        assert!(!state_root.join(".config/google-chrome").exists());

        // 2. Cancel kills a long-running `box login -d` (and any child sleep) immediately.
        let mock_hang = tmp.path().join("mock-box-hang");
        let script_hang = r#"#!/usr/bin/env bash
echo "Visit https://account.box.com/api/oauth2/authorize?client_id=hang to continue."
sleep 60
"#;
        fs::write(&mock_hang, script_hang).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_hang, fs::Permissions::from_mode(0o700)).unwrap();

        let hang_provider = Arc::new(BoxCliBridgeProvider::new(BoxCliConfig {
            bin_path: mock_hang,
            state_root: state_root.clone(),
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
            .stream_login_with_opener(Duration::from_millis(80), false, None, |_| {}, |_, _| {})
            .await;
        assert!(matches!(timed_out, Err(AuthError::LoginTimedOut(_))));

        // 4. Non-zero exit includes streamed stderr diagnostic lines.
        let mock_fail = tmp.path().join("mock-box-fail");
        fs::write(
            &mock_fail,
            "#!/usr/bin/env bash\necho 'Error: Enterprise SSO denied' >&2\nexit 1\n",
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_fail, fs::Permissions::from_mode(0o700)).unwrap();
        let fail_provider = BoxCliBridgeProvider::new(BoxCliConfig {
            bin_path: mock_fail,
            state_root: state_root.clone(),
            refresh_interval_secs: 3000,
            exchange_scopes: None,
        });
        let fail_err = fail_provider
            .stream_login_with_opener(Duration::from_secs(5), false, None, |_| {}, |_, _| {})
            .await
            .unwrap_err();
        assert!(fail_err.to_string().contains("Enterprise SSO denied"));

        // 5. Bundled `vendor/xdg-open` invoked by absolute path (bypassing PATH, as in npm `open`)
        //    must still route through `$BROWSER` (`openboxsync-browser-shim`) instead of `kde-open`/`gio`
        //    or MIME scheme handlers because `XDG_CURRENT_DESKTOP=X-Generic` and `DISPLAY`/`WAYLAND_DISPLAY`
        //    are cleared on the CLI child.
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
        fs::write(&vendor_xdg_open, vendor_script).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&vendor_xdg_open, fs::Permissions::from_mode(0o700)).unwrap();

        let mock_vendor = tmp.path().join("mock-box-vendor-open");
        let mock_vendor_script = format!(
            "#!/usr/bin/env bash\nset -euo pipefail\n\"{}\" \"https://account.box.com/api/oauth2/authorize?client_id=vendor&state=v1\"\n",
            vendor_xdg_open.display()
        );
        fs::write(&mock_vendor, mock_vendor_script).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_vendor, fs::Permissions::from_mode(0o700)).unwrap();

        let vendor_provider = BoxCliBridgeProvider::new(BoxCliConfig {
            bin_path: mock_vendor,
            state_root: state_root.clone(),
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
}
