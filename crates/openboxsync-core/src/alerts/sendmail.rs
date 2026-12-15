use super::config::SendmailConfig;
use super::transport::{
    AlertDeliveryError, AlertDeliveryErrorKind, AlertEmailMessage, AlertEmailTransport,
};
use async_trait::async_trait;

#[cfg(unix)]
use crate::paths::{sanitize_host_command_env, RealUserHome};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(unix)]
const SENDMAIL_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum bytes captured from local mailer stdout/stderr before truncating diagnostics.
#[cfg(unix)]
const MAX_MAILER_OUTPUT_BYTES: u64 = 64 * 1024;

#[cfg(unix)]
const DEFAULT_SENDMAIL_CANDIDATES: &[&str] = &[
    "/usr/sbin/sendmail",
    "/usr/bin/sendmail",
    "/usr/bin/msmtp",
    "/usr/local/bin/msmtp",
];

#[cfg(unix)]
const SANDBOX_SENDMAIL_HINT: &str = "If running under `openboxsync --system` (`ProtectSystem=strict`), local sendmail/Postfix `postdrop` cannot write to `/var/spool/postfix/maildrop`. Use `--transport http --http-provider resend` (or `brevo`), `--transport smtp --preset gmail` (with a 16-char Google App Password), or `--transport smtp --preset local-relay` (`127.0.0.1:25`) instead.";

/// RAII guard ensuring that a local mailer spawned in its own Unix process group
/// (`CommandExt::process_group(0)`) has its **entire** process tree (`-pgid`, including helper
/// grandchildren like Postfix's `postdrop -r`) terminated with `SIGKILL` on timeout, error, or
/// task cancellation so no looping orphans survive.
#[cfg(unix)]
struct ProcessGroupKillGuard {
    pgid: Option<libc::pid_t>,
}

#[cfg(unix)]
impl ProcessGroupKillGuard {
    fn new(child_pid: Option<u32>) -> Self {
        let pgid = child_pid.and_then(|pid| {
            if pid > 0 && pid <= libc::pid_t::MAX as u32 {
                Some(pid as libc::pid_t)
            } else {
                None
            }
        });
        Self { pgid }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }

    fn kill_now(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            // SAFETY: `pgid > 0`, so `-pgid` signals only the dedicated process group created for
            // this local mailer invocation via `process_group(0)`.
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(unix)]
impl Drop for ProcessGroupKillGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

/// Local Unix system mailer (`sendmail` / `msmtp`) invoked strictly via direct argv
/// (`sendmail -i -f <from> -- <to...>`, zero `/bin/sh`) in an isolated Unix process group with
/// host environment sanitization and a hard `30s` timeout.
pub struct SendmailTransport {
    config: SendmailConfig,
    #[cfg(unix)]
    timeout: Duration,
}

impl SendmailTransport {
    pub fn new(config: SendmailConfig) -> Self {
        Self {
            config,
            #[cfg(unix)]
            timeout: SENDMAIL_TIMEOUT,
        }
    }

    #[cfg(all(test, unix))]
    fn with_timeout(config: SendmailConfig, timeout: Duration) -> Self {
        Self { config, timeout }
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
            .stderr(Stdio::piped())
            // Run the local mailer in its own Unix process group (`pgid == child_pid`) so any
            // timeout or cancellation kills the entire child tree (including helper grandchildren
            // such as Postfix `postdrop -r`) rather than leaving looping orphans behind.
            .process_group(0);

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
        let mut pgid_guard = ProcessGroupKillGuard::new(child.id());
        let timeout = self.timeout;
        let timeout_secs = timeout.as_secs().max(1);

        if let Some(mut stdin) = child.stdin.take() {
            let write_res = tokio::time::timeout(timeout, async {
                stdin.write_all(rfc5322.as_bytes()).await?;
                stdin.shutdown().await
            })
            .await;
            match write_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    pgid_guard.kill_now();
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(AlertDeliveryError::new(
                        AlertDeliveryErrorKind::SoftBounceOrTransient,
                        format!("failed writing email to `{}` stdin: {err}", bin.display()),
                        Some(SANDBOX_SENDMAIL_HINT.to_string()),
                    ));
                }
                Err(_) => {
                    pgid_guard.kill_now();
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(AlertDeliveryError::new(
                        AlertDeliveryErrorKind::SoftBounceOrTransient,
                        format!(
                            "local mailer `{}` timed out after {}s",
                            bin.display(),
                            timeout_secs
                        ),
                        Some(SANDBOX_SENDMAIL_HINT.to_string()),
                    ));
                }
            }
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let wait_and_collect = async {
            let stdout_fut = async {
                let mut buf = Vec::new();
                if let Some(out) = stdout_pipe {
                    let _ = out
                        .take(MAX_MAILER_OUTPUT_BYTES)
                        .read_to_end(&mut buf)
                        .await;
                }
                buf
            };
            let stderr_fut = async {
                let mut buf = Vec::new();
                if let Some(err) = stderr_pipe {
                    let _ = err
                        .take(MAX_MAILER_OUTPUT_BYTES)
                        .read_to_end(&mut buf)
                        .await;
                }
                buf
            };
            let (status_res, stdout, stderr) = tokio::join!(child.wait(), stdout_fut, stderr_fut);
            status_res.map(|status| (status, stdout, stderr))
        };

        let (status, stdout_bytes, stderr_bytes) =
            match tokio::time::timeout(timeout, wait_and_collect).await {
                Ok(Ok(res)) => res,
                Ok(Err(err)) => {
                    pgid_guard.kill_now();
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(AlertDeliveryError::new(
                        AlertDeliveryErrorKind::SoftBounceOrTransient,
                        format!("failed waiting for `{}`: {err}", bin.display()),
                        Some(SANDBOX_SENDMAIL_HINT.to_string()),
                    ));
                }
                Err(_) => {
                    // Kill the entire mailer process group first (reaping grandchildren like
                    // Postfix `postdrop -r`) while `child` is still unreaped so `pgid` cannot be
                    // recycled, then reap the direct child synchronously.
                    pgid_guard.kill_now();
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(AlertDeliveryError::new(
                        AlertDeliveryErrorKind::SoftBounceOrTransient,
                        format!(
                            "local mailer `{}` timed out after {}s",
                            bin.display(),
                            timeout_secs
                        ),
                        Some(SANDBOX_SENDMAIL_HINT.to_string()),
                    ));
                }
            };

        if status.success() {
            pgid_guard.disarm();
            return Ok(());
        }

        // Mailer exited with an error — ensure no stray helper remains in its process group.
        pgid_guard.kill_now();

        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let stdout = String::from_utf8_lossy(&stdout_bytes);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        let code = status.code().unwrap_or(1);
        // EX_TEMPFAIL (75) is standard sendmail temporary failure; otherwise classify cleanly.
        let kind = if code == 75 {
            AlertDeliveryErrorKind::SoftBounceOrTransient
        } else {
            AlertDeliveryErrorKind::MailerUnavailable
        };
        let detail_lower = detail.to_ascii_lowercase();
        let hint = if detail_lower.contains("read-only")
            || detail_lower.contains("maildrop")
            || detail_lower.contains("postdrop")
        {
            SANDBOX_SENDMAIL_HINT.to_string()
        } else {
            "Verify local mail configuration or switch to SMTP / HTTPS Email API.".to_string()
        };
        Err(AlertDeliveryError::new(
            kind,
            format!(
                "local mailer `{}` exited with status {code}: {}",
                bin.display(),
                crate::truncate_utf8(&detail, 300)
            ),
            Some(hint),
        ))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn test_sendmail_timeout_kills_entire_process_group_including_grandchildren() {
        let tmp = tempfile::TempDir::new().unwrap();
        let grandchild_pid_file = tmp.path().join("grandchild.pid");
        let script_path = tmp.path().join("hanging-mailer.sh");

        // Mimic Postfix `sendmail` spawning a `postdrop -r` grandchild that loops/sleeps while
        // keeping stdout/stderr open under `ProtectSystem=strict`.
        let script = format!(
            "#!/bin/sh\ncat >/dev/null\nsleep 30 &\necho \"$!\" > \"{}\"\nwait\n",
            grandchild_pid_file.display()
        );
        std::fs::write(&script_path, script).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let transport = SendmailTransport::with_timeout(
            SendmailConfig {
                binary_path: Some(script_path.to_string_lossy().into_owned()),
            },
            Duration::from_millis(350),
        );
        let msg = AlertEmailMessage::new(
            "alerts@example.com",
            Some("OpenBoxSync".to_string()),
            vec!["ops@example.com".to_string()],
            "Timeout process group test",
            "Body",
        );

        let err = transport
            .send_email(&msg)
            .await
            .expect_err("hanging mock mailer should time out");
        assert_eq!(err.kind, AlertDeliveryErrorKind::SoftBounceOrTransient);
        assert!(
            err.message.contains("timed out"),
            "unexpected timeout message: {}",
            err.message
        );
        assert!(
            err.hint.as_deref().unwrap_or("").contains("local-relay"),
            "timeout hint should mention sandbox-safe alternatives: {:?}",
            err.hint
        );

        let pid_str = std::fs::read_to_string(&grandchild_pid_file)
            .expect("mock mailer should have recorded grandchild PID before timeout");
        let grandchild_pid: libc::pid_t = pid_str
            .trim()
            .parse()
            .expect("grandchild PID should be a valid integer");
        assert!(grandchild_pid > 0);

        // Confirm the grandchild was terminated with SIGKILL via `-pgid` (allow a brief kernel
        // reap window under heavy parallel test load).
        let mut reaped = false;
        for _ in 0..50 {
            let alive = unsafe { libc::kill(grandchild_pid, 0) };
            if alive == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                reaped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if !reaped {
            // Ensure test cleanup even on failure so no sleeper survives.
            unsafe {
                let _ = libc::kill(grandchild_pid, libc::SIGKILL);
            }
        }
        assert!(
            reaped,
            "grandchild process {grandchild_pid} survived sendmail timeout — process group cleanup failed"
        );
    }
}
