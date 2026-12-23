use crate::auth::oauth2::DEFAULT_OAUTH_LOGIN_TIMEOUT;
use crate::auth::{AuthError, AuthProvider};
use crate::paths::{ensure_dir_0700, open_url_on_host, write_file_atomic_preserve_dir};
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{mpsc, watch, Mutex};
use url::Url;

const DEFAULT_CLI_REFRESH_INTERVAL_SECS: i64 = 50 * 60;
const TOKEN_CACHE_EXPIRY_SAFETY_MARGIN_MS: i64 = 5 * 60 * 1000;
const SHIM_URL_PREFIX: &str = "OPENBOXSYNC_AUTH_URL:";
const MAX_LINE_BYTES: usize = 2048;
const RECENT_TAIL_CAP: usize = 12;
const FAST_PRELOGIN_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_EXPLICIT_PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const DEFAULT_CLI_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Explicit non-existent D-Bus address passed to `@box/cli` subprocesses so GLib `GDBus` and
/// `libdbus` (`libsecret-1` in `@github/keytar`) fail fast with `ENOTDIR` instead of falling back
/// to `unix:path=$XDG_RUNTIME_DIR/bus` (`/run/user/<uid>/bus`) or X11 `dbus-launch --autolaunch`.
pub const DISABLED_DBUS_SESSION_ADDRESS: &str = "unix:path=/dev/null/openboxsync-no-dbus";

/// Default isolated `@box/cli` environment profile name inside `<state_root>/.box/`.
pub const DEFAULT_BOX_CLI_ENV_NAME: &str = "openboxsync";

/// Minimum upstream `@box/cli` version supporting `box login -d` (`--default-box-app`).
pub const MIN_SUPPORTED_BOX_CLI: (u32, u32, u32) = (4, 6, 0);

/// Latest upstream `@box/cli` release verified against OpenBoxSync's adapter contract.
pub const TESTED_BOX_CLI_VERSION: &str = "4.10.1";

/// Loopback ports registered on `@box/cli`'s built-in first-party Box OAuth 2.0 application.
pub const SUPPORTED_DEFAULT_APP_PORTS: [u16; 5] = [3000, 3001, 4000, 5000, 8080];

/// Compatibility classification for an installed `@box/cli` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoxCliCompatibilityStatus {
    Supported,
    TooOld,
    UntestedMajor,
    MissingRequiredFlags,
    UnknownVersion,
}

/// Runtime version and `--help` capability snapshot for an external `@box/cli` binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxCliVersionInfo {
    pub raw_version_output: String,
    pub semver: Option<(u32, u32, u32)>,
    pub platform: Option<String>,
    pub node_version: Option<String>,
    pub supports_default_app: bool,
    pub supports_port: bool,
    pub supports_name: bool,
    pub supports_reauthorize: bool,
    pub supports_no_color: bool,
    pub supports_code: bool,
    pub status: BoxCliCompatibilityStatus,
    pub warning_or_error: Option<String>,
}

impl BoxCliVersionInfo {
    pub fn semver_display(&self) -> String {
        match self.semver {
            Some((maj, min, pat)) => format!("{maj}.{min}.{pat}"),
            None => "unknown".to_string(),
        }
    }

    pub fn is_blocking_incompatible(&self) -> bool {
        matches!(
            self.status,
            BoxCliCompatibilityStatus::TooOld | BoxCliCompatibilityStatus::MissingRequiredFlags
        )
    }

    pub fn summary_line(&self) -> String {
        let ver = self.semver_display();
        let node_part = self
            .node_version
            .as_deref()
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        match self.status {
            BoxCliCompatibilityStatus::Supported => {
                format!(
                    "@box/cli v{ver}{node_part} — supported (tested up to v{TESTED_BOX_CLI_VERSION})"
                )
            }
            BoxCliCompatibilityStatus::TooOld => format!(
                "@box/cli v{ver}{node_part} — too old (requires >= {}.{}.{}; upgrade via `npm install --global @box/cli@latest` or `box update`)",
                MIN_SUPPORTED_BOX_CLI.0, MIN_SUPPORTED_BOX_CLI.1, MIN_SUPPORTED_BOX_CLI.2
            ),
            BoxCliCompatibilityStatus::UntestedMajor => format!(
                "@box/cli v{ver}{node_part} — newer major release than tested v{TESTED_BOX_CLI_VERSION}; proceeding with capability-detected flags"
            ),
            BoxCliCompatibilityStatus::MissingRequiredFlags => format!(
                "@box/cli v{ver}{node_part} — missing required `box login -d` (`--default-box-app`) support"
            ),
            BoxCliCompatibilityStatus::UnknownVersion => {
                format!("@box/cli ({}) — custom/unrecognized version banner", self.raw_version_output)
            }
        }
    }
}

/// Verified Box user identity returned by post-login `box users:get me --json --fields id,name,login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxCliVerifiedUser {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub login: String,
}

/// Live events emitted while streaming `@box/cli` (`box login -d`) output in GUI mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliLoginEvent {
    OutputLine(String),
    AuthUrl(String),
}

/// Configuration for bridging `@box/cli` (`box login -d` / `box users:get` / `box tokens:get` / `box tokens:exchange`)
/// strictly inside the isolated `state_root` directory.
#[derive(Debug, Clone)]
pub struct BoxCliConfig {
    pub bin_path: PathBuf,
    pub state_root: PathBuf,
    pub environment_name: String,
    pub refresh_interval_secs: i64,
    pub exchange_scopes: Option<String>,
}

impl BoxCliConfig {
    pub fn new(state_root: impl Into<PathBuf>) -> Self {
        Self {
            bin_path: PathBuf::from("box"),
            state_root: state_root.into(),
            environment_name: DEFAULT_BOX_CLI_ENV_NAME.to_string(),
            refresh_interval_secs: DEFAULT_CLI_REFRESH_INTERVAL_SECS,
            exchange_scopes: None,
        }
    }
}

struct CachedCliToken {
    token: String,
    obtained_at: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoxEnvironmentsFile {
    #[serde(default)]
    default: Option<String>,
    #[serde(default)]
    environments: BTreeMap<String, BoxEnvironmentRecord>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoxEnvironmentRecord {
    #[serde(default)]
    auth_method: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    box_sub_type: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoxCliTokenCacheFile {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default, rename = "acquiredAtMS")]
    acquired_at_ms: Option<i64>,
    #[serde(default, rename = "accessTokenTTLMS")]
    access_token_ttl_ms: Option<i64>,
}

/// AuthProvider backed by `@box/cli` executing with `HOME`, `XDG_CONFIG_HOME`, and
/// `XDG_CACHE_HOME` pinned inside `state_root` and OS keyring env vars stripped so
/// `@github/keytar` (`@box/cli >= v4.9.0`) stays 100% isolated inside `<state_root>/.box/`.
pub struct BoxCliBridgeProvider {
    config: BoxCliConfig,
    cached: Arc<Mutex<Option<CachedCliToken>>>,
    refresh_lock: Arc<Mutex<()>>,
    cli_proc_mutex: Arc<Mutex<()>>,
}

impl BoxCliBridgeProvider {
    pub fn new(config: BoxCliConfig) -> Self {
        Self {
            config,
            cached: Arc::new(Mutex::new(None)),
            refresh_lock: Arc::new(Mutex::new(())),
            cli_proc_mutex: Arc::new(Mutex::new(())),
        }
    }

    fn build_command(&self) -> Result<Command, AuthError> {
        ensure_dir_0700(&self.config.state_root)?;
        let xdg_cfg = self.config.state_root.join(".config");
        let xdg_cache = self.config.state_root.join(".cache");
        let xdg_data = self.config.state_root.join(".local").join("share");
        let xdg_state = self.config.state_root.join(".local").join("state");
        ensure_dir_0700(&xdg_cfg)?;
        ensure_dir_0700(&xdg_cache)?;
        ensure_dir_0700(&xdg_data)?;
        ensure_dir_0700(&xdg_state)?;

        let mut cmd = Command::new(&self.config.bin_path);
        cmd.env("HOME", &self.config.state_root)
            .env("XDG_CONFIG_HOME", xdg_cfg)
            .env("XDG_CACHE_HOME", xdg_cache)
            .env("XDG_DATA_HOME", xdg_data)
            .env("XDG_STATE_HOME", xdg_state)
            .env("NO_COLOR", "1")
            .env("FORCE_COLOR", "0")
            .env("BOX_CLI_DISABLE_AUTOUPDATE", "1")
            .env("OCLIF_DISABLE_UPDATE_MESSAGE", "1")
            // Explicitly poison `DBUS_SESSION_BUS_ADDRESS` and strip `XDG_RUNTIME_DIR` + keyring
            // sockets so `@box/cli >= v4.9.0` (`@github/keytar` + `libsecret`) cannot fall back to
            // `$XDG_RUNTIME_DIR/bus` (`/run/user/<uid>/bus`) or X11 autolaunch and always writes
            // tokens strictly inside `<state_root>/.box/`.
            .env("DBUS_SESSION_BUS_ADDRESS", DISABLED_DBUS_SESSION_ADDRESS)
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("GNOME_KEYRING_CONTROL")
            .env_remove("KEYRING_SOCKET")
            .env_remove("APPDIR")
            .env_remove("APPIMAGE")
            .env_remove("OWD")
            .env_remove("ARGV0")
            .env_remove("LD_LIBRARY_PATH");
        Ok(cmd)
    }

    /// Probes `box --version` and `box login --help` inside the isolated `state_root` environment.
    /// Does not acquire `box-cli.lock` because `--version` and `--help` are strictly read-only.
    pub async fn probe_version_and_capabilities(&self) -> Result<BoxCliVersionInfo, AuthError> {
        self.probe_version_and_capabilities_unlocked(DEFAULT_EXPLICIT_PROBE_TIMEOUT)
            .await
    }

    async fn probe_version_and_capabilities_unlocked(
        &self,
        per_cmd_timeout: Duration,
    ) -> Result<BoxCliVersionInfo, AuthError> {
        let ver_out = self
            .run_short_cli_command(&["--version"], per_cmd_timeout)
            .await?;
        let ver_text = clean_cli_stdout_text(&ver_out.stdout, &ver_out.stderr);
        let (semver, platform, node_version) = parse_box_cli_version_output(&ver_text);

        let help_out = self
            .run_short_cli_command(&["login", "--help"], per_cmd_timeout)
            .await?;
        let help_combined = format!(
            "{}\n{}",
            strip_ansi_escapes(&String::from_utf8_lossy(&help_out.stdout)),
            strip_ansi_escapes(&String::from_utf8_lossy(&help_out.stderr))
        );
        let help_succeeded = help_out.status.success() && !help_combined.trim().is_empty();

        let (
            supports_default_app,
            supports_port,
            supports_name,
            supports_reauthorize,
            supports_no_color,
            supports_code,
        ) = if help_succeeded {
            (
                help_mentions_flag(&help_combined, "-d")
                    || help_mentions_flag(&help_combined, "--default-box-app"),
                help_mentions_flag(&help_combined, "--port"),
                help_mentions_flag(&help_combined, "--name")
                    || help_mentions_flag(&help_combined, "-n"),
                help_mentions_flag(&help_combined, "--reauthorize")
                    || help_mentions_flag(&help_combined, "-r"),
                help_mentions_flag(&help_combined, "--no-color"),
                help_mentions_flag(&help_combined, "--code")
                    || help_mentions_flag(&help_combined, "-c"),
            )
        } else {
            // Custom/minimal CLI wrapper that does not implement `login --help`: assume baseline `-d`.
            (true, false, false, false, false, false)
        };

        let (status, warning_or_error) = match semver {
            Some(v) if v < MIN_SUPPORTED_BOX_CLI => (
                BoxCliCompatibilityStatus::TooOld,
                Some(format!(
                    "Installed `@box/cli` v{}.{}.{} is older than the minimum supported v{}.{}.{} (which introduced `box login -d`). Upgrade with `npm install --global @box/cli@latest` or `box update`.",
                    v.0, v.1, v.2, MIN_SUPPORTED_BOX_CLI.0, MIN_SUPPORTED_BOX_CLI.1, MIN_SUPPORTED_BOX_CLI.2
                )),
            ),
            _ if help_succeeded && !supports_default_app => (
                BoxCliCompatibilityStatus::MissingRequiredFlags,
                Some(
                    "Installed `@box/cli` does not advertise `-d` / `--default-box-app` in `box login --help`. Upgrade `@box/cli` (`npm install --global @box/cli@latest`) or use Native OAuth 2.0."
                        .to_string(),
                ),
            ),
            Some((maj, min, pat)) if maj > MIN_SUPPORTED_BOX_CLI.0 => (
                BoxCliCompatibilityStatus::UntestedMajor,
                Some(format!(
                    "Installed `@box/cli` v{maj}.{min}.{pat} is a newer major version than tested v{TESTED_BOX_CLI_VERSION}. OpenBoxSync will adapt flags via `--help`, or you can use Native OAuth 2.0 if CLI behavior changed."
                )),
            ),
            Some(_) => (BoxCliCompatibilityStatus::Supported, None),
            None => (BoxCliCompatibilityStatus::UnknownVersion, None),
        };

        Ok(BoxCliVersionInfo {
            raw_version_output: ver_text,
            semver,
            platform,
            node_version,
            supports_default_app,
            supports_port,
            supports_name,
            supports_reauthorize,
            supports_no_color,
            supports_code,
            status,
            warning_or_error,
        })
    }

    async fn spawn_command_with_etxtbsy_retry(
        &self,
        cmd: &mut tokio::process::Command,
    ) -> Result<tokio::process::Child, AuthError> {
        #[cfg(unix)]
        fn is_etxtbsy(err: &std::io::Error) -> bool {
            err.raw_os_error() == Some(libc::ETXTBSY)
        }
        #[cfg(not(unix))]
        fn is_etxtbsy(_err: &std::io::Error) -> bool {
            false
        }

        let mut attempts = 0usize;
        loop {
            match cmd.spawn() {
                Ok(c) => return Ok(c),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(AuthError::CliNotFound(self.config.bin_path.clone()));
                }
                Err(e) if is_etxtbsy(&e) && attempts < 12 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => return Err(AuthError::Io(e)),
            }
        }
    }

    async fn run_short_cli_command(
        &self,
        args: &[&str],
        timeout: Duration,
    ) -> Result<std::process::Output, AuthError> {
        let mut cmd = self.build_command()?;
        // Isolate short CLI probes (`--version`, `login --help`, `users:get me`) with the same
        // headless browser shim used by `stream_login` so a custom wrapper script can never
        // accidentally invoke a host desktop URL opener (`xdg-open`/`kde-open`).
        if let Ok((shim_dir, shim_bin)) = install_cli_browser_shim(&self.config.state_root) {
            let combined_path = prepend_dir_to_path(shim_dir);
            cmd.env("BROWSER", &shim_bin)
                .env("PATH", combined_path)
                .env("XDG_CURRENT_DESKTOP", "X-Generic")
                .env_remove("DISPLAY")
                .env_remove("WAYLAND_DISPLAY");
        }
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = self.spawn_command_with_etxtbsy_retry(&mut cmd).await?;

        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let read_fut = async {
            let read_stdout = async {
                let mut buf = Vec::new();
                if let Some(ref mut out) = stdout_pipe {
                    let _ = out.read_to_end(&mut buf).await;
                }
                buf
            };
            let read_stderr = async {
                let mut buf = Vec::new();
                if let Some(ref mut err) = stderr_pipe {
                    let _ = err.read_to_end(&mut buf).await;
                }
                buf
            };
            let (out_buf, err_buf) = tokio::join!(read_stdout, read_stderr);
            let status = child.wait().await?;
            Ok::<std::process::Output, std::io::Error>(std::process::Output {
                status,
                stdout: out_buf,
                stderr: err_buf,
            })
        };

        match tokio::time::timeout(timeout, read_fut).await {
            Ok(res) => res.map_err(AuthError::Io),
            Err(_) => {
                kill_cli_child(&mut child).await;
                Err(AuthError::LoginTimedOut(timeout.as_secs().max(1)))
            }
        }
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

    /// Runs `box login -d --code` for terminal/SSH sessions where the user opens the printed
    /// authorization URL on another device and pastes the resulting authorization code on stdin,
    /// followed by post-login `users:get me` verification.
    pub async fn interactive_code_login(&self) -> Result<BoxCliVerifiedUser, AuthError> {
        let _lock = acquire_box_cli_lock(&self.config.state_root, &self.cli_proc_mutex).await?;
        let caps = self
            .probe_version_and_capabilities_unlocked(DEFAULT_EXPLICIT_PROBE_TIMEOUT)
            .await?;
        if caps.is_blocking_incompatible() {
            return Err(AuthError::CliFailed(
                caps.warning_or_error
                    .clone()
                    .unwrap_or_else(|| caps.summary_line()),
            ));
        }
        if !caps.supports_code && caps.semver.is_some() {
            return Err(AuthError::CliFailed(format!(
                "`@box/cli` v{} does not advertise `--code` on `box login`. Upgrade `@box/cli` (`npm install --global @box/cli@latest`) or run without `--code`.",
                caps.semver_display()
            )));
        }

        let selected_port = if caps.supports_port {
            Some(select_free_box_cli_callback_port()?)
        } else {
            None
        };
        let oauth_env_already_exists =
            has_named_oauth20_environment(&self.config.state_root, &self.config.environment_name);
        let login_args = build_login_args(
            &caps,
            &self.config.environment_name,
            oauth_env_already_exists,
            selected_port,
            true,
        );

        let (shim_dir, shim_bin) = install_cli_browser_shim(&self.config.state_root)?;
        let combined_path = prepend_dir_to_path(shim_dir);
        let mut cmd = self.build_command()?;
        cmd.args(&login_args)
            .env("BROWSER", &shim_bin)
            .env("PATH", combined_path)
            .env("XDG_CURRENT_DESKTOP", "X-Generic")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let status = match cmd.status().await {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(AuthError::CliNotFound(self.config.bin_path.clone()));
            }
            Err(e) => return Err(AuthError::Io(e)),
        };
        if !status.success() {
            return Err(AuthError::CliFailed(format!(
                "`box {}` exited with status {status}",
                login_args.join(" ")
            )));
        }

        let verified = self.verify_post_login_unlocked(&caps, &[]).await?;
        let mut guard = self.cached.lock().await;
        *guard = None;
        Ok(verified)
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
        cancel_rx: Option<watch::Receiver<bool>>,
        on_event: F,
        host_opener: O,
    ) -> Result<(), AuthError>
    where
        F: FnMut(CliLoginEvent) + Send,
        O: FnMut(&str, &Path) + Send,
    {
        self.stream_login_with_opener_and_ports(
            timeout,
            open_browser,
            cancel_rx,
            &SUPPORTED_DEFAULT_APP_PORTS,
            on_event,
            host_opener,
        )
        .await
    }

    /// Internal/testable variant allowing custom candidate callback ports.
    pub async fn stream_login_with_opener_and_ports<F, O>(
        &self,
        timeout: Duration,
        open_browser: bool,
        mut cancel_rx: Option<watch::Receiver<bool>>,
        candidate_ports: &[u16],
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

        let overall_deadline = tokio::time::Instant::now() + timeout;
        let timeout_secs = timeout.as_secs().max(1);

        let _lock = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel_rx) => return Err(AuthError::LoginCancelled),
            _ = tokio::time::sleep_until(overall_deadline) => return Err(AuthError::LoginTimedOut(timeout_secs)),
            res = acquire_box_cli_lock(&self.config.state_root, &self.cli_proc_mutex) => res?,
        };

        // Fast pre-login version & capability check: catches missing binary, `< 4.6.0`, or
        // newer flags (`--port`, `--name`, `--reauthorize`, `--no-color`) while falling back
        // gracefully if a custom wrapper script does not respond to `--version`/`--help` within 500ms.
        let probe_budget = timeout.min(FAST_PRELOGIN_PROBE_TIMEOUT);
        let probed_caps = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel_rx) => return Err(AuthError::LoginCancelled),
            res = self.probe_version_and_capabilities_unlocked(probe_budget) => {
                match res {
                    Ok(info) => {
                        if info.is_blocking_incompatible() {
                            return Err(AuthError::CliFailed(
                                info.warning_or_error
                                    .clone()
                                    .unwrap_or_else(|| info.summary_line()),
                            ));
                        }
                        if let Some(ref warn) = info.warning_or_error {
                            on_event(CliLoginEvent::OutputLine(format!("Note: {warn}")));
                        }
                        Some(info)
                    }
                    Err(AuthError::CliNotFound(p)) => return Err(AuthError::CliNotFound(p)),
                    Err(_) => None,
                }
            }
        };

        if tokio::time::Instant::now() >= overall_deadline {
            return Err(AuthError::LoginTimedOut(timeout_secs));
        }

        let selected_port = if probed_caps.as_ref().is_some_and(|c| c.supports_port) {
            Some(select_free_callback_port_from(candidate_ports)?)
        } else {
            None
        };
        let oauth_env_already_exists =
            has_named_oauth20_environment(&self.config.state_root, &self.config.environment_name);
        let login_args = match probed_caps.as_ref() {
            Some(caps) => build_login_args(
                caps,
                &self.config.environment_name,
                oauth_env_already_exists,
                selected_port,
                false,
            ),
            None => vec!["login".to_string(), "-d".to_string()],
        };

        let mut cmd = self.build_command()?;
        let (shim_dir, shim_bin) = install_cli_browser_shim(&self.config.state_root)?;
        let combined_path = prepend_dir_to_path(shim_dir);

        cmd.args(&login_args)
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

        let mut child = self.spawn_command_with_etxtbsy_retry(&mut cmd).await?;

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

        let mut recent_tail: VecDeque<String> = VecDeque::with_capacity(RECENT_TAIL_CAP);
        let mut seen_auth_url: Option<String> = None;
        let mut opened_browser_once = false;
        let mut pipes_closed = false;

        let mut handle_raw_line = |raw: String| {
            let clean = strip_ansi_escapes(&raw);
            let trimmed = clean.trim();
            if trimmed.is_empty() || is_noisy_cli_banner_line(trimmed) {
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
                _ = tokio::time::sleep_until(overall_deadline) => {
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

        let tail_vec: Vec<String> = recent_tail.into_iter().collect();
        if !exit_status.success() {
            let detail = if tail_vec.is_empty() {
                format!(
                    "`box {}` exited with status {exit_status}",
                    login_args.join(" ")
                )
            } else {
                crate::truncate_utf8(
                    &format!(
                        "`box {}` exited with status {exit_status}: {}",
                        login_args.join(" "),
                        tail_vec.join(" | ")
                    ),
                    360,
                )
            };
            return Err(AuthError::CliFailed(detail));
        }

        // Never trust exit status `0` alone (`@box/cli >= v4.7` exits 0 on internal callback
        // timeout, unsupported port, or callback error): verify via `users:get me` + token read!
        let verify_caps = probed_caps.unwrap_or(BoxCliVersionInfo {
            raw_version_output: String::new(),
            semver: None,
            platform: None,
            node_version: None,
            supports_default_app: true,
            supports_port: false,
            supports_name: false,
            supports_reauthorize: false,
            supports_no_color: false,
            supports_code: false,
            status: BoxCliCompatibilityStatus::UnknownVersion,
            warning_or_error: None,
        });
        let verified_user = self
            .verify_post_login_unlocked(&verify_caps, &tail_vec)
            .await?;
        if !verified_user.login.is_empty() {
            on_event(CliLoginEvent::OutputLine(format!(
                "Verified Box CLI session for {} <{}>",
                verified_user.name, verified_user.login
            )));
        }

        let mut guard = self.cached.lock().await;
        *guard = None;
        Ok(())
    }

    async fn verify_post_login_unlocked(
        &self,
        caps: &BoxCliVersionInfo,
        login_output_tail: &[String],
    ) -> Result<BoxCliVerifiedUser, AuthError> {
        // First catch obvious fatal error lines printed by `@box/cli` before exiting 0.
        let tail_joined = login_output_tail.join(" | ");
        let tail_lower = tail_joined.to_ascii_lowercase();
        if tail_lower.contains("eaddrinuse")
            || tail_lower.contains("address already in use")
            || tail_lower.contains("invalid redirect_uri")
            || tail_lower.contains("timed out")
            || tail_lower.contains("could not complete authorization")
        {
            return Err(AuthError::CliFailed(crate::truncate_utf8(
                &format!(
                    "`box login` reported an authorization error despite exit 0: {tail_joined}"
                ),
                360,
            )));
        }

        let mut args = vec!["users:get", "me", "--json", "--fields", "id,name,login"];
        if caps.supports_no_color {
            args.push("--no-color");
        }
        let out = self
            .run_short_cli_command(&args, DEFAULT_EXPLICIT_PROBE_TIMEOUT)
            .await?;
        if !out.status.success() {
            let err_detail = clean_cli_stdout_text(&out.stderr, &out.stdout);
            let combined = if tail_joined.is_empty() {
                err_detail
            } else {
                format!("{err_detail} (login output: {tail_joined})")
            };
            return Err(AuthError::CliFailed(crate::truncate_utf8(
                &format!(
                    "post-login verification (`box users:get me --json`) failed after `box login` exited 0: {combined}"
                ),
                380,
            )));
        }

        let stdout_clean = strip_ansi_escapes(&String::from_utf8_lossy(&out.stdout));
        let user: BoxCliVerifiedUser = extract_json_object_from_stdout(&stdout_clean)
            .and_then(|json_slice| serde_json::from_str::<BoxCliVerifiedUser>(json_slice).ok())
            .filter(|u| !u.id.trim().is_empty())
            .ok_or_else(|| {
                AuthError::CliFailed(crate::truncate_utf8(
                    &format!(
                        "post-login verification (`box users:get me --json`) returned no valid Box user after `box login` exited 0 (login output: {tail_joined})"
                    ),
                    380,
                ))
            })?;

        // Confirm we can also extract a usable Bearer token for Rust's native REST v2.0 engine.
        let token = self.fetch_token_unlocked(false).await?;
        if token.trim().is_empty() {
            return Err(AuthError::CliFailed(
                "post-login verification succeeded for `users:get me`, but no access token was available in `<state_root>/.box/`"
                    .to_string(),
            ));
        }

        Ok(user)
    }

    async fn fetch_token(&self, force_refresh: bool) -> Result<String, AuthError> {
        let _lock = acquire_box_cli_lock(&self.config.state_root, &self.cli_proc_mutex).await?;
        self.fetch_token_unlocked(force_refresh).await
    }

    async fn fetch_token_unlocked(&self, force_refresh: bool) -> Result<String, AuthError> {
        // 1. Explicit token exchange downscope override (`box tokens:exchange <scopes>`).
        if let Some(ref scopes) = self.config.exchange_scopes {
            return self
                .run_token_stdout_command(&["tokens:exchange", scopes.as_str()])
                .await;
        }

        // 2. Inspect `<state_root>/.box/box_environments.json` to distinguish OAuth 2.0 (`box login -d`,
        //    where upstream `box tokens:get` fails because `tokens:get` is enterprise-server-auth only!)
        //    from JWT / CCG server-auth environments.
        if let Some((env_name, auth_method)) =
            resolve_active_cli_environment(&self.config.state_root, &self.config.environment_name)
        {
            let is_oauth20 = auth_method
                .as_deref()
                .map(|m| m.eq_ignore_ascii_case("oauth20"))
                .unwrap_or_else(|| token_cache_path(&self.config.state_root, &env_name).is_file());

            if is_oauth20 {
                let now_ms = Utc::now().timestamp_millis();
                if !force_refresh {
                    if let Some(fresh_tok) = read_fresh_oauth_token_from_cache(
                        &self.config.state_root,
                        &env_name,
                        now_ms,
                    ) {
                        return Ok(fresh_tok);
                    }
                }

                // Trigger `@box/cli`'s built-in OAuth2 refresh by invoking `box users:get me --json`,
                // which rotates & persists `<env>_token_cache.json` inside `<state_root>/.box/`
                // without downscoping `/2.0/events` permissions!
                let refresh_out = self
                    .run_short_cli_command(
                        &["users:get", "me", "--json", "--fields", "id,login"],
                        DEFAULT_EXPLICIT_PROBE_TIMEOUT,
                    )
                    .await?;
                if !refresh_out.status.success() {
                    let detail = clean_cli_stdout_text(&refresh_out.stderr, &refresh_out.stdout);
                    return Err(AuthError::CliFailed(format!(
                        "failed to refresh `@box/cli` OAuth 2.0 session via `users:get me`: {detail}"
                    )));
                }

                if let Some(tok) =
                    read_any_non_empty_token_from_cache(&self.config.state_root, &env_name)
                {
                    return Ok(tok);
                }

                return Err(AuthError::CliFailed(format!(
                    "`@box/cli` OAuth 2.0 environment '{env_name}' has no readable access token in `<state_root>/.box/{env_name}_token_cache.json` (ensure `DBUS_SESSION_BUS_ADDRESS` is not overriding file storage or re-run `box login -d`)"
                )));
            }
        } else if let Some(tok) = read_any_non_empty_token_from_cache(
            &self.config.state_root,
            &self.config.environment_name,
        ) {
            if !force_refresh {
                return Ok(tok);
            }
        }

        // 3. JWT / CCG server-auth environment (or custom CLI wrapper without `box_environments.json`):
        //    use `box tokens:get` and strip any oclif update banners / Node warnings from stdout.
        self.run_token_stdout_command(&["tokens:get"]).await
    }

    async fn run_token_stdout_command(&self, args: &[&str]) -> Result<String, AuthError> {
        let out = self
            .run_short_cli_command(args, DEFAULT_EXPLICIT_PROBE_TIMEOUT)
            .await?;

        if !out.status.success() {
            let detail = clean_cli_stdout_text(&out.stderr, &out.stdout);
            return Err(AuthError::CliFailed(format!(
                "exit {}: {detail}",
                out.status
            )));
        }

        let stdout_str = String::from_utf8_lossy(&out.stdout);
        extract_clean_token_from_stdout(&stdout_str).ok_or_else(|| {
            AuthError::CliFailed("Box CLI returned an empty or malformed access token".to_string())
        })
    }
}

#[async_trait]
impl AuthProvider for BoxCliBridgeProvider {
    fn provider_name(&self) -> &'static str {
        "box-cli-bridge"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        {
            let guard = self.cached.lock().await;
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
        }

        let _refresh_guard = self.refresh_lock.lock().await;
        {
            let guard = self.cached.lock().await;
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
        }

        let token = self.fetch_token(false).await?;
        let mut guard = self.cached.lock().await;
        *guard = Some(CachedCliToken {
            token: token.clone(),
            obtained_at: Utc::now().timestamp(),
        });
        Ok(token)
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        let _refresh_guard = self.refresh_lock.lock().await;
        let token = self.fetch_token(true).await?;
        let mut guard = self.cached.lock().await;
        *guard = Some(CachedCliToken {
            token: token.clone(),
            obtained_at: Utc::now().timestamp(),
        });
        Ok(token)
    }

    async fn force_refresh_if_matches(&self, failed_token: &str) -> Result<String, AuthError> {
        {
            let guard = self.cached.lock().await;
            let now = Utc::now().timestamp();
            if let Some(ref entry) = *guard {
                if entry.token != failed_token
                    && now
                        < entry
                            .obtained_at
                            .saturating_add(self.config.refresh_interval_secs)
                {
                    return Ok(entry.token.clone());
                }
            }
        }

        let _refresh_guard = self.refresh_lock.lock().await;
        {
            let guard = self.cached.lock().await;
            let now = Utc::now().timestamp();
            if let Some(ref entry) = *guard {
                if entry.token != failed_token
                    && now
                        < entry
                            .obtained_at
                            .saturating_add(self.config.refresh_interval_secs)
                {
                    return Ok(entry.token.clone());
                }
            }
        }

        let token = self.fetch_token(true).await?;
        let mut guard = self.cached.lock().await;
        *guard = Some(CachedCliToken {
            token: token.clone(),
            obtained_at: Utc::now().timestamp(),
        });
        Ok(token)
    }

    async fn is_authenticated(&self) -> bool {
        {
            let guard = self.cached.lock().await;
            if guard.is_some() {
                return true;
            }
        }
        has_configured_cli_credentials(&self.config.state_root, &self.config.environment_name)
    }
}

struct BoxCliLockGuard {
    _proc_guard: tokio::sync::OwnedMutexGuard<()>,
    _file_lock: crate::platform::AdvisoryFileLock,
}

async fn acquire_box_cli_lock(
    state_root: &Path,
    in_proc_mutex: &Arc<Mutex<()>>,
) -> Result<BoxCliLockGuard, AuthError> {
    let deadline = tokio::time::Instant::now() + DEFAULT_CLI_LOCK_TIMEOUT;
    let timeout_secs = DEFAULT_CLI_LOCK_TIMEOUT.as_secs().max(1);
    let proc_guard = tokio::time::timeout_at(deadline, Arc::clone(in_proc_mutex).lock_owned())
        .await
        .map_err(|_| AuthError::LoginTimedOut(timeout_secs))?;

    let tmp_dir = state_root.join("tmp");
    ensure_dir_0700(&tmp_dir)?;
    let lock_path = tmp_dir.join("box-cli.lock");

    let file_lock = tokio::time::timeout_at(
        deadline,
        crate::platform::AdvisoryFileLock::acquire_exclusive(&lock_path, None),
    )
    .await
    .map_err(|_| AuthError::LoginTimedOut(timeout_secs))?
    .map_err(AuthError::Io)?;

    Ok(BoxCliLockGuard {
        _proc_guard: proc_guard,
        _file_lock: file_lock,
    })
}

/// Selects the first available loopback TCP port from [`SUPPORTED_DEFAULT_APP_PORTS`]
/// (`3000, 3001, 4000, 5000, 8080`) for `box login -d --port <PORT>`.
pub fn select_free_box_cli_callback_port() -> Result<u16, AuthError> {
    select_free_callback_port_from(&SUPPORTED_DEFAULT_APP_PORTS)
}

/// Testable helper selecting the first bindable `127.0.0.1` port from `candidates`.
pub fn select_free_callback_port_from(candidates: &[u16]) -> Result<u16, AuthError> {
    for &port in candidates {
        if let Ok(listener) = StdTcpListener::bind(("127.0.0.1", port)) {
            drop(listener);
            return Ok(port);
        }
    }
    let list_str: Vec<String> = candidates.iter().map(u16::to_string).collect();
    Err(AuthError::CliFailed(format!(
        "all supported `@box/cli` OAuth callback ports ({}) are currently in use on 127.0.0.1; stop the local server occupying one of those ports or use Native OAuth 2.0 (port 53682)",
        list_str.join(", ")
    )))
}

fn build_login_args(
    caps: &BoxCliVersionInfo,
    env_name: &str,
    oauth_env_already_exists: bool,
    selected_port: Option<u16>,
    use_code_flow: bool,
) -> Vec<String> {
    let mut args = vec!["login".to_string(), "-d".to_string()];
    if oauth_env_already_exists && caps.supports_reauthorize {
        args.push("--reauthorize".to_string());
    }
    if caps.supports_no_color {
        args.push("--no-color".to_string());
    }
    // Upstream `@box/cli` (`src/commands/login.js`) requires `--name <ENV>` EVEN when
    // `--reauthorize` is passed whenever the environment is not named `"default"`/`"oauth"`.
    if caps.supports_name && !env_name.trim().is_empty() {
        args.push("--name".to_string());
        args.push(env_name.trim().to_string());
    }
    if let Some(port) = selected_port {
        if caps.supports_port {
            args.push("--port".to_string());
            args.push(port.to_string());
        }
    }
    if use_code_flow && caps.supports_code {
        args.push("--code".to_string());
    }
    args
}

fn box_environments_path(state_root: &Path) -> PathBuf {
    state_root.join(".box").join("box_environments.json")
}

fn token_cache_path(state_root: &Path, env_name: &str) -> PathBuf {
    state_root
        .join(".box")
        .join(format!("{env_name}_token_cache.json"))
}

fn load_environments_file(state_root: &Path) -> Option<BoxEnvironmentsFile> {
    let raw = fs::read(box_environments_path(state_root)).ok()?;
    serde_json::from_slice::<BoxEnvironmentsFile>(&raw).ok()
}

fn has_named_oauth20_environment(state_root: &Path, env_name: &str) -> bool {
    let Some(parsed) = load_environments_file(state_root) else {
        return false;
    };
    let Some(rec) = parsed.environments.get(env_name) else {
        return false;
    };
    match rec.auth_method.as_deref() {
        Some(m) => m.eq_ignore_ascii_case("oauth20"),
        None => token_cache_path(state_root, env_name).is_file(),
    }
}

fn resolve_active_cli_environment(
    state_root: &Path,
    preferred_env: &str,
) -> Option<(String, Option<String>)> {
    let parsed = load_environments_file(state_root)?;
    // `@box/cli` subcommands (`users:get me`, `tokens:get`, `tokens:exchange`) always act on
    // `parsed.default`, so honor `parsed.default` first when valid, falling back to `preferred_env`.
    if let Some(ref def_name) = parsed.default {
        if let Some(rec) = parsed.environments.get(def_name) {
            return Some((def_name.clone(), rec.auth_method.clone()));
        }
    }
    if let Some(rec) = parsed.environments.get(preferred_env) {
        return Some((preferred_env.to_string(), rec.auth_method.clone()));
    }
    if parsed.environments.len() == 1 {
        let (name, rec) = parsed.environments.into_iter().next()?;
        return Some((name, rec.auth_method));
    }
    None
}

fn has_configured_cli_credentials(state_root: &Path, preferred_env: &str) -> bool {
    if let Some((env_name, auth_method)) = resolve_active_cli_environment(state_root, preferred_env)
    {
        let is_oauth = auth_method
            .as_deref()
            .map(|m| m.eq_ignore_ascii_case("oauth20"))
            .unwrap_or(false);
        if is_oauth {
            return has_non_empty_token_cache_material(state_root, &env_name);
        }
        // JWT / CCG / server-auth environment configured in `box_environments.json`
        if auth_method.is_some() {
            return true;
        }
        if let Some(parsed) = load_environments_file(state_root) {
            if let Some(rec) = parsed.environments.get(&env_name) {
                if rec
                    .client_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || rec.box_sub_type.is_some()
                {
                    return true;
                }
            }
        }
    }

    has_non_empty_token_cache_material(state_root, preferred_env)
        || has_non_empty_token_cache_material(state_root, "default")
}

fn load_token_cache_file(state_root: &Path, env_name: &str) -> Option<BoxCliTokenCacheFile> {
    for candidate in [
        token_cache_path(state_root, env_name),
        token_cache_path(state_root, "default"),
    ] {
        if let Ok(raw) = fs::read(&candidate) {
            if let Ok(parsed) = serde_json::from_slice::<BoxCliTokenCacheFile>(&raw) {
                return Some(parsed);
            }
        }
    }
    None
}

fn has_non_empty_token_cache_material(state_root: &Path, env_name: &str) -> bool {
    load_token_cache_file(state_root, env_name).is_some_and(|c| {
        c.access_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
            || c.refresh_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty())
    })
}

fn read_fresh_oauth_token_from_cache(
    state_root: &Path,
    env_name: &str,
    now_ms: i64,
) -> Option<String> {
    let cache = load_token_cache_file(state_root, env_name)?;
    let token = cache.access_token?.trim().to_string();
    if token.is_empty() {
        return None;
    }
    match (cache.acquired_at_ms, cache.access_token_ttl_ms) {
        (Some(acq), Some(ttl)) if ttl > 0 => {
            let expires_at = acq.saturating_add(ttl);
            if now_ms.saturating_add(TOKEN_CACHE_EXPIRY_SAFETY_MARGIN_MS) < expires_at {
                Some(token)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn read_any_non_empty_token_from_cache(state_root: &Path, env_name: &str) -> Option<String> {
    let cache = load_token_cache_file(state_root, env_name)?;
    let token = cache.access_token?.trim().to_string();
    (!token.is_empty()).then_some(token)
}

/// Parsed `(semver, platform, node_version)` tuple extracted from `box --version`.
pub type ParsedBoxCliVersion = (Option<(u32, u32, u32)>, Option<String>, Option<String>);

/// Parses `@box/cli/<major>.<minor>.<patch> <platform> <node>` version strings (tolerating
/// leading/trailing oclif update banners or Node runtime warnings).
pub fn parse_box_cli_version_output(raw: &str) -> ParsedBoxCliVersion {
    let clean = strip_ansi_escapes(raw);
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_noisy_cli_banner_line(trimmed) {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for (idx, tok) in tokens.iter().enumerate() {
            let ver_part = tok
                .strip_prefix("@box/cli/")
                .or_else(|| tok.strip_prefix("boxcli/"))
                .or_else(|| {
                    (idx == 0
                        && tok
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_digit() || c == 'v'))
                    .then_some(tok.trim_start_matches('v'))
                });
            if let Some(v_raw) = ver_part {
                if let Some(semver) = parse_semver_triplet(v_raw) {
                    let platform = tokens.get(idx + 1).map(|s| (*s).to_string());
                    let node_ver = tokens.get(idx + 2).map(|s| (*s).to_string());
                    return (Some(semver), platform, node_ver);
                }
            }
        }
    }
    (None, None, None)
}

fn parse_semver_triplet(raw: &str) -> Option<(u32, u32, u32)> {
    let core = raw.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn help_mentions_flag(help_text: &str, flag: &str) -> bool {
    for tok in help_text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '=' | '[' | ']' | '(' | ')'))
    {
        if tok == flag {
            return true;
        }
    }
    false
}

/// Filters noisy oclif auto-updater banners, box-drawing frames, and Node runtime warnings
/// emitted on stdout/stderr by `@box/cli` so token and JSON parsers never choke on them.
pub fn is_noisy_cli_banner_line(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("update available from")
        || lower.contains("run \"npm install --global @box/cli")
        || lower.contains("run `box update`")
        || lower.starts_with("npm notice")
        || lower.contains("experimentalwarning:")
        || lower.contains("deprecationwarning:")
        || lower.contains("use `node --trace-")
        || lower.starts_with("(node:")
    {
        return true;
    }
    // Box-drawing border lines around oclif / update-notifier banners (`╭───╮`, `│ ... │`, `╰───╯`).
    trimmed.starts_with(['╭', '╰', '┌', '└', '│']) && trimmed.ends_with(['╮', '╯', '┐', '┘', '│'])
}

/// Extracts a clean single-token string from `@box/cli` stdout (`tokens:get` / `tokens:exchange`),
/// stripping ANSI escapes and skipping oclif update banners and Node warnings.
pub fn extract_clean_token_from_stdout(raw_stdout: &str) -> Option<String> {
    let clean = strip_ansi_escapes(raw_stdout);
    let mut candidate: Option<String> = None;
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_noisy_cli_banner_line(trimmed) {
            continue;
        }
        let trimmed = trimmed
            .strip_prefix("Access Token:")
            .map(str::trim)
            .unwrap_or(trimmed);
        if !trimmed.is_empty()
            && !trimmed.chars().any(char::is_whitespace)
            && !trimmed.starts_with(['{', '[', '›', '»'])
        {
            candidate = Some(trimmed.to_string());
        }
    }
    candidate
}

/// Extracts the outermost `{ ... }` JSON object from `@box/cli --json` stdout even when preceded
/// or followed by oclif update banners or Node deprecation lines.
pub fn extract_json_object_from_stdout(clean_stdout: &str) -> Option<&str> {
    let bytes = clean_stdout.as_bytes();
    let mut start_idx = None;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if start_idx.is_none() {
            if b == b'{' {
                start_idx = Some(i);
                depth = 1;
            }
            continue;
        }
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    let s = start_idx?;
                    return Some(&clean_stdout[s..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn clean_cli_stdout_text(primary: &[u8], fallback: &[u8]) -> String {
    let p_clean = strip_ansi_escapes(&String::from_utf8_lossy(primary));
    let p_lines: Vec<&str> = p_clean
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !is_noisy_cli_banner_line(l))
        .collect();
    if !p_lines.is_empty() {
        return p_lines.join(" | ");
    }
    let f_clean = strip_ansi_escapes(&String::from_utf8_lossy(fallback));
    let f_lines: Vec<&str> = f_clean
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !is_noisy_cli_banner_line(l))
        .collect();
    f_lines.join(" | ")
}

fn prepend_dir_to_path(dir: PathBuf) -> std::ffi::OsString {
    let inherited_path = std::env::var_os("PATH").unwrap_or_default();
    let mut combined = dir.into_os_string();
    if !inherited_path.is_empty() {
        combined.push(if cfg!(windows) { ";" } else { ":" });
        combined.push(inherited_path);
    }
    combined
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
            match chars.peek() {
                Some(&'[') => {
                    let _ = chars.next();
                    for seq_c in chars.by_ref() {
                        if ('@'..='~').contains(&seq_c) {
                            break;
                        }
                    }
                }
                Some(&']') => {
                    let _ = chars.next();
                    while let Some(osc_c) = chars.next() {
                        if osc_c == '\x07' {
                            break;
                        }
                        if osc_c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if !c.is_control() || c == '\t' || c == '\n' {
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
    if let Some(pid) = child.id() {
        crate::platform::terminate_child_process_tree(pid);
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
    async fn test_stream_login_captures_live_url_intercepts_xdg_open_and_supports_cancel_and_timeout(
    ) {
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
}
