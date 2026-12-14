use super::config::SendmailConfig;
use super::transport::{
    AlertDeliveryError, AlertDeliveryErrorKind, AlertEmailMessage, AlertEmailTransport,
};
use async_trait::async_trait;

#[cfg(unix)]
use crate::paths::{sanitize_host_command_env, RealUserHome};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use tokio::io::AsyncWriteExt;

#[cfg(unix)]
const SENDMAIL_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(unix)]
const DEFAULT_SENDMAIL_CANDIDATES: &[&str] = &[
    "/usr/sbin/sendmail",
    "/usr/bin/sendmail",
    "/usr/bin/msmtp",
    "/usr/local/bin/msmtp",
];

/// Local Unix system mailer (`sendmail` / `msmtp`) invoked strictly via direct argv
/// (`sendmail -i -f <from> -- <to...>`, zero `/bin/sh`) with host environment sanitization
/// and a hard `30s` timeout.
pub struct SendmailTransport {
    config: SendmailConfig,
}

impl SendmailTransport {
    pub fn new(config: SendmailConfig) -> Self {
        Self { config }
    }

    /// Detects an installed local Unix mailer binary (`sendmail` or `msmtp`), or returns the
    /// user-configured path when present.
    #[cfg(unix)]
    pub fn resolve_binary_path(&self) -> Option<PathBuf> {
        if let Some(ref custom) = self.config.binary_path {
            let p = Path::new(custom.trim());
            if !p.as_os_str().is_empty() && p.is_file() {
                return Some(p.to_path_buf());
            }
            return None;
        }
        detect_system_mailer_binary()
    }
}

/// Auto-detects an available local system mailer (`sendmail` or `msmtp`) on Unix hosts.
#[cfg(unix)]
pub fn detect_system_mailer_binary() -> Option<PathBuf> {
    DEFAULT_SENDMAIL_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

#[cfg(not(unix))]
pub fn detect_system_mailer_binary() -> Option<std::path::PathBuf> {
    None
}

#[async_trait]
impl AlertEmailTransport for SendmailTransport {
    fn kind_label(&self) -> &'static str {
        "sendmail"
    }

    #[cfg(not(unix))]
    async fn send_email(&self, _message: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
        let _ = &self.config;
        Err(AlertDeliveryError::new(
            AlertDeliveryErrorKind::MailerUnavailable,
            "Local sendmail/msmtp transport is only supported on Linux/Unix.",
            Some("Use SMTP or HTTPS Email API on Windows.".to_string()),
        ))
    }

    #[cfg(unix)]
    async fn send_email(&self, message: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
        let bin = self.resolve_binary_path().ok_or_else(|| {
            let searched = self
                .config
                .binary_path
                .clone()
                .unwrap_or_else(|| DEFAULT_SENDMAIL_CANDIDATES.join(", "));
            AlertDeliveryError::new(
                AlertDeliveryErrorKind::MailerUnavailable,
                format!("No local sendmail/msmtp binary found (checked: {searched})"),
                Some(
                    "Install `msmtp`/`sendmail`, or switch to SMTP or HTTPS Email API.".to_string(),
                ),
            )
        })?;

        let rfc5322 = message.render_rfc5322()?;

        // Build std::process::Command first so we reuse the shared host-env sanitizer,
        // then convert directly into tokio::process::Command (zero `/bin/sh`).
        let mut std_cmd = std::process::Command::new(&bin);
        if let Ok(real_home) = RealUserHome::resolve() {
            sanitize_host_command_env(&mut std_cmd, &real_home, None);
        }
        std_cmd
            .arg("-i")
            .arg("-f")
            .arg(message.from_address.trim())
            .arg("--");
        for recip in &message.to {
            std_cmd.arg(recip.trim());
        }
        std_cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut cmd = tokio::process::Command::from(std_cmd);
        cmd.kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            AlertDeliveryError::new(
                AlertDeliveryErrorKind::MailerUnavailable,
                format!("failed to spawn local mailer `{}`: {err}", bin.display()),
                Some(
                    "Verify executable permissions or switch to SMTP / HTTPS Email API."
                        .to_string(),
                ),
            )
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            let write_res = tokio::time::timeout(SENDMAIL_TIMEOUT, async {
                stdin.write_all(rfc5322.as_bytes()).await?;
                stdin.shutdown().await
            })
            .await;
            match write_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    let _ = child.kill().await;
                    return Err(AlertDeliveryError::new(
                        AlertDeliveryErrorKind::SoftBounceOrTransient,
                        format!("failed writing email to `{}` stdin: {err}", bin.display()),
                        None,
                    ));
                }
                Err(_) => {
                    let _ = child.kill().await;
                    return Err(AlertDeliveryError::new(
                        AlertDeliveryErrorKind::SoftBounceOrTransient,
                        format!(
                            "local mailer `{}` timed out after {}s",
                            bin.display(),
                            SENDMAIL_TIMEOUT.as_secs()
                        ),
                        None,
                    ));
                }
            }
        }

        let output = tokio::time::timeout(SENDMAIL_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::SoftBounceOrTransient,
                    format!(
                        "local mailer `{}` timed out after {}s",
                        bin.display(),
                        SENDMAIL_TIMEOUT.as_secs()
                    ),
                    None,
                )
            })?
            .map_err(|err| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::SoftBounceOrTransient,
                    format!("failed waiting for `{}`: {err}", bin.display()),
                    None,
                )
            })?;

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        let code = output.status.code().unwrap_or(1);
        // EX_TEMPFAIL (75) is standard sendmail temporary failure; otherwise classify cleanly.
        let kind = if code == 75 {
            AlertDeliveryErrorKind::SoftBounceOrTransient
        } else {
            AlertDeliveryErrorKind::MailerUnavailable
        };
        Err(AlertDeliveryError::new(
            kind,
            format!(
                "local mailer `{}` exited with status {code}: {}",
                bin.display(),
                crate::truncate_utf8(&detail, 300)
            ),
            Some(
                "Verify local mail configuration or switch to SMTP / HTTPS Email API.".to_string(),
            ),
        ))
    }
}
