use crate::auth::{AuthError, AuthProvider};
use crate::paths::ensure_dir_0700;
use async_trait::async_trait;
use chrono::Utc;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tokio::process::Command;
use tokio::sync::Mutex;

const DEFAULT_CLI_REFRESH_INTERVAL_SECS: i64 = 50 * 60;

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
            .env("XDG_CACHE_HOME", xdg_cache);
        Ok(cmd)
    }

    /// Runs `box login -d` inside the isolated `state_root`.
    pub async fn interactive_login(&self) -> Result<(), AuthError> {
        let mut cmd = self.build_command()?;
        cmd.args(["login", "-d"])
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
                "`box login -d` exited with status {status}"
            )));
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
            if now < entry.obtained_at.saturating_add(self.config.refresh_interval_secs) {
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
        assert_eq!(exchange_provider.access_token().await.unwrap(), "cli-token-3");

        let logged = fs::read_to_string(&args_log).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines, vec!["tokens:get", "tokens:get", "tokens:exchange item_readwrite"]);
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
}
