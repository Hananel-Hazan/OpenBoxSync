use super::config::{SmtpConfig, SmtpProviderPreset, SmtpSecurityMode};
use super::local_hostname_label;
use super::transport::{
    AlertDeliveryError, AlertDeliveryErrorKind, AlertEmailMessage, AlertEmailTransport,
};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const SMTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SMTP_IO_TIMEOUT: Duration = Duration::from_secs(20);
const SMTP_MAX_REPLY_LINES: usize = 64;

/// Pure-Rust async SMTP client over `tokio-rustls` + `webpki-roots` (zero OpenSSL C links).
/// Supports `SMTPS` (port 465), `STARTTLS` (port 587), unauthenticated local/campus relay (port 25),
/// `AUTH PLAIN`, and `AUTH LOGIN`.
pub struct SmtpTransport {
    config: SmtpConfig,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl SmtpTransport {
    pub fn new(config: SmtpConfig) -> Result<Self, AlertDeliveryError> {
        let tls_config = build_default_smtp_tls_config()?;
        Ok(Self {
            config,
            tls_config,
            connect_timeout: SMTP_CONNECT_TIMEOUT,
            io_timeout: SMTP_IO_TIMEOUT,
        })
    }

    /// Creates an [`SmtpTransport`] using an explicit `rustls::ClientConfig` (useful in tests with
    /// local ephemeral self-signed TLS certificates without weakening production verification).
    pub fn with_tls_config(config: SmtpConfig, tls_config: Arc<ClientConfig>) -> Self {
        Self {
            config,
            tls_config,
            connect_timeout: SMTP_CONNECT_TIMEOUT,
            io_timeout: SMTP_IO_TIMEOUT,
        }
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, io_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.io_timeout = io_timeout;
        self
    }

    async fn connect_tcp(&self) -> Result<TcpStream, AlertDeliveryError> {
        let host = normalize_smtp_host(&self.config.host);
        let port = self.config.port;
        let res =
            tokio::time::timeout(self.connect_timeout, TcpStream::connect((host, port))).await;
        match res {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            Ok(Err(err)) => Err(classify_connect_error(host, port, &err.to_string())),
            Err(_) => Err(classify_connect_error(
                host,
                port,
                &format!(
                    "connection timed out after {}s",
                    self.connect_timeout.as_secs()
                ),
            )),
        }
    }

    async fn upgrade_tls(
        &self,
        stream: TcpStream,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, AlertDeliveryError> {
        let host = normalize_smtp_host(&self.config.host).to_string();
        let addr_display = format_host_port(&host, self.config.port);
        let server_name = ServerName::try_from(host.clone()).map_err(|_| {
            AlertDeliveryError::new(
                AlertDeliveryErrorKind::ConfigurationInvalid,
                format!("invalid SMTP TLS hostname `{host}`"),
                None,
            )
        })?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        tokio::time::timeout(self.io_timeout, connector.connect(server_name, stream))
            .await
            .map_err(|_| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::TlsError,
                    format!("TLS handshake with {addr_display} timed out"),
                    Some("Check the SMTP port and security mode (465 for SMTPS, 587 for STARTTLS).".to_string()),
                )
            })?
            .map_err(|err| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::TlsError,
                    format!("TLS handshake with {addr_display} failed: {err}"),
                    Some("Verify the server hostname, certificate, and security mode (465 = SMTPS, 587 = STARTTLS).".to_string()),
                )
            })
    }

    async fn drive_session_after_greeting<S>(
        &self,
        stream: &mut BufReader<S>,
        ehlo_lines: &[String],
        message: &AlertEmailMessage,
        rfc5322_body: &str,
    ) -> Result<(), AlertDeliveryError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if let Some(username) = self
            .config
            .username
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
        {
            let password = self.config.password.as_deref().unwrap_or("");
            let caps_upper = ehlo_lines.join(" ").to_ascii_uppercase();
            let supports_plain = caps_upper.contains("PLAIN");
            let supports_login = caps_upper.contains("LOGIN");

            if supports_plain || !supports_login {
                let mut raw = Vec::with_capacity(username.len() + password.len() + 2);
                raw.push(0);
                raw.extend_from_slice(username.as_bytes());
                raw.push(0);
                raw.extend_from_slice(password.as_bytes());
                let encoded = BASE64_STANDARD.encode(raw);
                let resp = send_cmd(
                    stream,
                    &format!("AUTH PLAIN {encoded}"),
                    self.io_timeout,
                    "AUTH PLAIN",
                )
                .await?;
                if resp.code != 235 {
                    if supports_login && resp.code == 504 {
                        self.authenticate_login(stream, username, password).await?;
                    } else {
                        return Err(classify_smtp_reply(
                            "AUTH",
                            &resp,
                            self.config.preset,
                            &self.config.host,
                        ));
                    }
                }
            } else {
                self.authenticate_login(stream, username, password).await?;
            }
        }

        let mail_from = send_cmd(
            stream,
            &format!("MAIL FROM:<{}>", message.from_address.trim()),
            self.io_timeout,
            "MAIL FROM",
        )
        .await?;
        if mail_from.code != 250 {
            return Err(classify_smtp_reply(
                "MAIL FROM",
                &mail_from,
                self.config.preset,
                &self.config.host,
            ));
        }

        for recip in &message.to {
            let rcpt = send_cmd(
                stream,
                &format!("RCPT TO:<{}>", recip.trim()),
                self.io_timeout,
                "RCPT TO",
            )
            .await?;
            if rcpt.code != 250 && rcpt.code != 251 {
                return Err(classify_smtp_reply(
                    "RCPT TO",
                    &rcpt,
                    self.config.preset,
                    &self.config.host,
                ));
            }
        }

        let data_cmd = send_cmd(stream, "DATA", self.io_timeout, "DATA").await?;
        if data_cmd.code != 354 {
            return Err(classify_smtp_reply(
                "DATA",
                &data_cmd,
                self.config.preset,
                &self.config.host,
            ));
        }

        let stuffed = dot_stuff_rfc5321(rfc5322_body);
        tokio::time::timeout(self.io_timeout, async {
            stream.get_mut().write_all(stuffed.as_bytes()).await?;
            stream.get_mut().flush().await
        })
        .await
        .map_err(|_| {
            AlertDeliveryError::new(
                AlertDeliveryErrorKind::SoftBounceOrTransient,
                "timed out writing SMTP message payload",
                None,
            )
        })?
        .map_err(|err| {
            AlertDeliveryError::new(
                AlertDeliveryErrorKind::SoftBounceOrTransient,
                format!("I/O error writing SMTP message payload: {err}"),
                None,
            )
        })?;

        let data_done = read_smtp_reply(stream, self.io_timeout, "DATA commit").await?;
        if data_done.code != 250 {
            return Err(classify_smtp_reply(
                "DATA commit",
                &data_done,
                self.config.preset,
                &self.config.host,
            ));
        }

        let _ = send_cmd(stream, "QUIT", Duration::from_secs(5), "QUIT").await;
        Ok(())
    }

    async fn authenticate_login<S>(
        &self,
        stream: &mut BufReader<S>,
        username: &str,
        password: &str,
    ) -> Result<(), AlertDeliveryError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let r1 = send_cmd(stream, "AUTH LOGIN", self.io_timeout, "AUTH LOGIN").await?;
        if r1.code != 334 {
            return Err(classify_smtp_reply(
                "AUTH LOGIN",
                &r1,
                self.config.preset,
                &self.config.host,
            ));
        }
        let u_b64 = BASE64_STANDARD.encode(username.as_bytes());
        let r2 = send_cmd(stream, &u_b64, self.io_timeout, "AUTH LOGIN user").await?;
        if r2.code != 334 {
            return Err(classify_smtp_reply(
                "AUTH LOGIN",
                &r2,
                self.config.preset,
                &self.config.host,
            ));
        }
        let p_b64 = BASE64_STANDARD.encode(password.as_bytes());
        let r3 = send_cmd(stream, &p_b64, self.io_timeout, "AUTH LOGIN pass").await?;
        if r3.code != 235 {
            return Err(classify_smtp_reply(
                "AUTH LOGIN",
                &r3,
                self.config.preset,
                &self.config.host,
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl AlertEmailTransport for SmtpTransport {
    fn kind_label(&self) -> &'static str {
        "smtp"
    }

    async fn send_email(&self, message: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
        let rfc5322 = message.render_rfc5322()?;
        let ehlo_domain = sanitize_ehlo_domain(&local_hostname_label());
        let tcp = self.connect_tcp().await?;

        match self.config.security {
            SmtpSecurityMode::ImplicitTls => {
                let tls = self.upgrade_tls(tcp).await?;
                let mut reader = BufReader::new(tls);
                let greet = read_smtp_reply(&mut reader, self.io_timeout, "greeting").await?;
                if greet.code != 220 {
                    return Err(classify_smtp_reply(
                        "greeting",
                        &greet,
                        self.config.preset,
                        &self.config.host,
                    ));
                }
                let ehlo = send_cmd(
                    &mut reader,
                    &format!("EHLO {ehlo_domain}"),
                    self.io_timeout,
                    "EHLO",
                )
                .await?;
                if ehlo.code != 250 {
                    return Err(classify_smtp_reply(
                        "EHLO",
                        &ehlo,
                        self.config.preset,
                        &self.config.host,
                    ));
                }
                self.drive_session_after_greeting(&mut reader, &ehlo.lines, message, &rfc5322)
                    .await
            }
            SmtpSecurityMode::StartTls => {
                let mut plain_reader = BufReader::new(tcp);
                let greet = read_smtp_reply(&mut plain_reader, self.io_timeout, "greeting").await?;
                if greet.code != 220 {
                    return Err(classify_smtp_reply(
                        "greeting",
                        &greet,
                        self.config.preset,
                        &self.config.host,
                    ));
                }
                let ehlo1 = send_cmd(
                    &mut plain_reader,
                    &format!("EHLO {ehlo_domain}"),
                    self.io_timeout,
                    "EHLO",
                )
                .await?;
                if ehlo1.code != 250 {
                    return Err(classify_smtp_reply(
                        "EHLO",
                        &ehlo1,
                        self.config.preset,
                        &self.config.host,
                    ));
                }
                let starttls =
                    send_cmd(&mut plain_reader, "STARTTLS", self.io_timeout, "STARTTLS").await?;
                if starttls.code != 220 {
                    return Err(AlertDeliveryError::new(
                        AlertDeliveryErrorKind::TlsError,
                        format!(
                            "SMTP server rejected STARTTLS (code {}): {}",
                            starttls.code,
                            starttls.joined_text()
                        ),
                        Some(
                            "Try SMTPS on port 465, or Plain mode if using a local unencrypted relay."
                                .to_string(),
                        ),
                    ));
                }
                let raw_tcp = plain_reader.into_inner();
                let tls = self.upgrade_tls(raw_tcp).await?;
                let mut tls_reader = BufReader::new(tls);
                let ehlo2 = send_cmd(
                    &mut tls_reader,
                    &format!("EHLO {ehlo_domain}"),
                    self.io_timeout,
                    "EHLO (post-STARTTLS)",
                )
                .await?;
                if ehlo2.code != 250 {
                    return Err(classify_smtp_reply(
                        "EHLO",
                        &ehlo2,
                        self.config.preset,
                        &self.config.host,
                    ));
                }
                self.drive_session_after_greeting(&mut tls_reader, &ehlo2.lines, message, &rfc5322)
                    .await
            }
            SmtpSecurityMode::Plain => {
                let mut reader = BufReader::new(tcp);
                let greet = read_smtp_reply(&mut reader, self.io_timeout, "greeting").await?;
                if greet.code != 220 {
                    return Err(classify_smtp_reply(
                        "greeting",
                        &greet,
                        self.config.preset,
                        &self.config.host,
                    ));
                }
                let ehlo = send_cmd(
                    &mut reader,
                    &format!("EHLO {ehlo_domain}"),
                    self.io_timeout,
                    "EHLO",
                )
                .await?;
                let caps = if ehlo.code == 250 {
                    ehlo.lines
                } else {
                    let helo = send_cmd(
                        &mut reader,
                        &format!("HELO {ehlo_domain}"),
                        self.io_timeout,
                        "HELO",
                    )
                    .await?;
                    if helo.code != 250 {
                        return Err(classify_smtp_reply(
                            "HELO",
                            &helo,
                            self.config.preset,
                            &self.config.host,
                        ));
                    }
                    helo.lines
                };
                self.drive_session_after_greeting(&mut reader, &caps, message, &rfc5322)
                    .await
            }
        }
    }
}

struct SmtpReply {
    code: u16,
    lines: Vec<String>,
}

impl SmtpReply {
    fn joined_text(&self) -> String {
        self.lines.join(" | ")
    }
}

async fn send_cmd<S>(
    stream: &mut BufReader<S>,
    cmd: &str,
    timeout: Duration,
    stage: &str,
) -> Result<SmtpReply, AlertDeliveryError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire = String::with_capacity(cmd.len() + 2);
    wire.push_str(cmd);
    wire.push_str("\r\n");
    tokio::time::timeout(timeout, async {
        stream.get_mut().write_all(wire.as_bytes()).await?;
        stream.get_mut().flush().await
    })
    .await
    .map_err(|_| {
        AlertDeliveryError::new(
            AlertDeliveryErrorKind::SoftBounceOrTransient,
            format!("SMTP timed out sending {stage}"),
            None,
        )
    })?
    .map_err(|err| {
        AlertDeliveryError::new(
            AlertDeliveryErrorKind::SoftBounceOrTransient,
            format!("SMTP I/O error during {stage}: {err}"),
            None,
        )
    })?;

    read_smtp_reply(stream, timeout, stage).await
}

async fn read_smtp_reply<S>(
    stream: &mut BufReader<S>,
    timeout: Duration,
    stage: &str,
) -> Result<SmtpReply, AlertDeliveryError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut lines = Vec::new();
    let mut last_code: Option<u16> = None;

    for _ in 0..SMTP_MAX_REPLY_LINES {
        let mut line = String::new();
        let n = tokio::time::timeout(timeout, stream.read_line(&mut line))
            .await
            .map_err(|_| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::SoftBounceOrTransient,
                    format!("SMTP timed out waiting for {stage} reply"),
                    None,
                )
            })?
            .map_err(|err| map_smtp_read_io_err(stage, err))?;
        if n == 0 {
            return Err(AlertDeliveryError::new(
                AlertDeliveryErrorKind::SoftBounceOrTransient,
                format!("SMTP server closed connection unexpectedly during {stage}"),
                None,
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some(code_str) = trimmed.get(..3) else {
            return Err(AlertDeliveryError::new(
                AlertDeliveryErrorKind::SoftBounceOrTransient,
                format!("malformed short SMTP reply during {stage}: `{trimmed}`"),
                None,
            ));
        };
        let code: u16 = code_str.parse().map_err(|_| {
            AlertDeliveryError::new(
                AlertDeliveryErrorKind::SoftBounceOrTransient,
                format!("non-numeric SMTP status code during {stage}: `{trimmed}`"),
                None,
            )
        })?;
        let sep = trimmed.as_bytes().get(3).copied();
        let text = match sep {
            None => String::new(),
            Some(b' ' | b'-') => trimmed.get(4..).unwrap_or("").to_string(),
            Some(_) => {
                return Err(AlertDeliveryError::new(
                    AlertDeliveryErrorKind::SoftBounceOrTransient,
                    format!("malformed SMTP reply separator during {stage}: `{trimmed}`"),
                    None,
                ));
            }
        };
        lines.push(text);
        last_code = Some(code);
        if sep != Some(b'-') {
            return Ok(SmtpReply { code, lines });
        }
    }

    Err(AlertDeliveryError::new(
        AlertDeliveryErrorKind::SoftBounceOrTransient,
        format!(
            "SMTP reply exceeded {SMTP_MAX_REPLY_LINES} lines during {stage} (last code {:?})",
            last_code
        ),
        None,
    ))
}

fn map_smtp_read_io_err(stage: &str, err: io::Error) -> AlertDeliveryError {
    AlertDeliveryError::new(
        AlertDeliveryErrorKind::SoftBounceOrTransient,
        format!("SMTP I/O error reading {stage} reply: {err}"),
        None,
    )
}

fn normalize_smtp_host(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    let clean = normalize_smtp_host(host);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

fn classify_connect_error(host: &str, port: u16, detail: &str) -> AlertDeliveryError {
    let addr_display = format_host_port(host, port);
    let smtp_port_hint = if matches!(port, 25 | 465 | 587) {
        Some(format!(
            "Outbound SMTP port {port} appears blocked or unreachable from this network/server. Many cloud VMs, HPC clusters, and campus networks block ports 25/465/587 — switch to an HTTPS Email API (Resend, Mailgun, Postmark, SendGrid, Brevo, or webhook over port 443) instead."
        ))
    } else {
        Some(format!(
            "Verify that {addr_display} is reachable from this machine, or switch to an HTTPS Email API over port 443."
        ))
    };
    AlertDeliveryError::new(
        AlertDeliveryErrorKind::PortBlockedOrUnreachable,
        format!("Failed to connect to SMTP server {addr_display}: {detail}"),
        smtp_port_hint,
    )
}

fn classify_smtp_reply(
    stage: &str,
    reply: &SmtpReply,
    preset: SmtpProviderPreset,
    host: &str,
) -> AlertDeliveryError {
    let text = reply.joined_text();
    let lower = text.to_ascii_lowercase();
    let host_lower = host.to_ascii_lowercase();

    if matches!(reply.code, 530 | 534 | 535 | 538)
        || lower.contains("authentication")
        || lower.contains("badcredentials")
        || lower.contains("application-specific password")
    {
        let hint = if preset == SmtpProviderPreset::Gmail || host_lower.contains("gmail") {
            "Google rejected the SMTP password (535). Gmail requires 2-Step Verification plus a 16-character App Password (not your regular Google password)."
        } else if preset == SmtpProviderPreset::Microsoft365
            || host_lower.contains("office365")
            || host_lower.contains("outlook")
        {
            "Microsoft 365 / Outlook rejected SMTP authentication. Your organization may have SMTP AUTH disabled or require MFA — switch to an HTTPS Email API (port 443) or a Gmail App Password."
        } else {
            "Check your SMTP username and password/App Password (and confirm your provider allows SMTP AUTH)."
        };
        return AlertDeliveryError::new(
            AlertDeliveryErrorKind::AuthenticationFailed,
            format!(
                "SMTP authentication failed during {stage} (code {}): {text}",
                reply.code
            ),
            Some(hint.to_string()),
        );
    }

    if (400..500).contains(&reply.code) {
        return AlertDeliveryError::new(
            AlertDeliveryErrorKind::SoftBounceOrTransient,
            format!(
                "SMTP temporary error during {stage} (code {}): {text}",
                reply.code
            ),
            Some("Temporary mail server error; OpenBoxSync will retry automatically.".to_string()),
        );
    }

    AlertDeliveryError::new(
        AlertDeliveryErrorKind::HardRejection,
        format!("SMTP server rejected {stage} (code {}): {text}", reply.code),
        Some(
            "Verify the sender (`From`) address, recipient address(es), and relay policy."
                .to_string(),
        ),
    )
}

/// Applies RFC 5321 Section 4.5.2 dot-stuffing (`\r\n.` -> `\r\n..`) and appends `\r\n.\r\n`.
pub(crate) fn dot_stuff_rfc5321(rfc5322: &str) -> String {
    let mut out = String::with_capacity(rfc5322.len() + 32);
    for line in rfc5322.split("\r\n") {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    // Ensure a clean CRLF before the terminating `.` line.
    if !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    out.push_str(".\r\n");
    out
}

fn sanitize_ehlo_domain(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .take(63)
        .collect();
    if cleaned.is_empty() || cleaned.starts_with('-') || cleaned.starts_with('.') {
        "openboxsync.local".to_string()
    } else {
        cleaned
    }
}

fn build_default_smtp_tls_config() -> Result<Arc<ClientConfig>, AlertDeliveryError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                AlertDeliveryError::new(
                    AlertDeliveryErrorKind::TlsError,
                    format!("failed to initialize rustls protocol versions: {e}"),
                    None,
                )
            })?
            .with_root_certificates(root_store)
            .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dot_stuff_rfc5321_escapes_leading_dots() {
        let raw = "Header: 1\r\n\r\nHello\r\n.hidden\r\n..two\r\nDone\r\n";
        let stuffed = dot_stuff_rfc5321(raw);
        assert!(stuffed.contains("\r\n..hidden\r\n"));
        assert!(stuffed.contains("\r\n...two\r\n"));
        assert!(stuffed.ends_with("\r\n.\r\n"));
    }

    #[test]
    fn test_classify_smtp_535_gmail_hint() {
        let reply = SmtpReply {
            code: 535,
            lines: vec!["5.7.8 Username and Password not accepted".to_string()],
        };
        let err = classify_smtp_reply("AUTH", &reply, SmtpProviderPreset::Gmail, "smtp.gmail.com");
        assert_eq!(err.kind, AlertDeliveryErrorKind::AuthenticationFailed);
        assert!(err
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("App Password")));
    }

    #[test]
    fn test_classify_connect_blocked_smtp_port_guides_to_https() {
        let err = classify_connect_error("smtp.gmail.com", 587, "connection timed out");
        assert_eq!(err.kind, AlertDeliveryErrorKind::PortBlockedOrUnreachable);
        assert!(err.hint.as_deref().is_some_and(|h| h.contains("port 443")));
    }

    #[tokio::test]
    async fn test_read_smtp_reply_handles_multibyte_utf8_without_panicking() {
        for bad_line in ["😀\r\n", "250é\r\n", "250—ok\r\n", "ab\r\n"] {
            let (mut server, client) = tokio::io::duplex(256);
            server.write_all(bad_line.as_bytes()).await.unwrap();
            drop(server);
            let mut reader = BufReader::new(client);
            let res = read_smtp_reply(&mut reader, Duration::from_secs(2), "TEST").await;
            assert!(
                res.is_err(),
                "malformed UTF-8 SMTP reply `{bad_line:?}` must return Err without panicking"
            );
        }

        // Valid multi-line & UTF-8 text after ASCII space/hyphen separator succeeds.
        let (mut server, client) = tokio::io::duplex(256);
        server
            .write_all("250-hello 😀\r\n250 OK\r\n".as_bytes())
            .await
            .unwrap();
        drop(server);
        let mut reader = BufReader::new(client);
        let reply = read_smtp_reply(&mut reader, Duration::from_secs(2), "EHLO")
            .await
            .unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines, vec!["hello 😀", "OK"]);

        // Bare 3-digit reply code with no separator succeeds cleanly.
        let (mut server2, client2) = tokio::io::duplex(64);
        server2.write_all(b"250\r\n").await.unwrap();
        drop(server2);
        let mut reader2 = BufReader::new(client2);
        let bare = read_smtp_reply(&mut reader2, Duration::from_secs(2), "NOOP")
            .await
            .unwrap();
        assert_eq!(bare.code, 250);
        assert_eq!(bare.lines, vec![""]);
    }

    #[test]
    fn test_smtp_ipv6_host_formatting_and_normalization() {
        assert_eq!(normalize_smtp_host("::1"), "::1");
        assert_eq!(normalize_smtp_host("[::1]"), "::1");
        assert_eq!(normalize_smtp_host(" [2001:db8::5] "), "2001:db8::5");
        assert_eq!(format_host_port("::1", 587), "[::1]:587");
        assert_eq!(format_host_port("[::1]", 587), "[::1]:587");
        assert_eq!(
            format_host_port("smtp.example.com", 465),
            "smtp.example.com:465"
        );

        let err = classify_connect_error("::1", 587, "connection refused");
        assert!(
            err.message.contains("[::1]:587"),
            "expected bracketed IPv6 host:port in error message, got: {}",
            err.message
        );
    }
}
