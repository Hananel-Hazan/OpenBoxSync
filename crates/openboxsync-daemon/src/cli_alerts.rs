//! CLI subcommand `openboxsync alerts setup|verify|status|test|incidents|ack [--json]`
//! supporting both live daemon IPC and offline `<state_root>/auth/alert_email.json` + SQLite
//! administration (required for first-run headless/SSH server setup before starting the daemon).

use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Args, Subcommand, ValueEnum};
use openboxsync_core::alerts::{
    build_alert_email_status_dto, configure_alert_email_in_paths, format_duration_brief,
    is_snooze_until_changed_token, list_alert_incidents_dto, parse_recipient_list,
    parse_snooze_duration_secs, sanitize_single_line_display,
    send_alert_verification_codes_in_paths, send_test_alert_email_in_paths,
    verify_alert_email_code_in_paths, AlertEmailConfigureRequest, AlertEmailStatusDto,
    AlertIncidentDto, AlertTransportConfig, HttpEmailConfig, HttpEmailProvider, SendmailConfig,
    SmtpConfig, SmtpProviderPreset, SmtpSecurityMode, ALERT_SNOOZE_UNTIL_CHANGED,
    DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
};
use openboxsync_core::auth::probe::probe_box_api_with_as_user;
use openboxsync_core::auth::resolve_configured_api_urls;
use openboxsync_core::db::StateStore;
use openboxsync_core::ipc::{is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::UNOFFICIAL_NOTICE;
use openboxsync_daemon::daemon::resolve_auth_provider;
use std::io::{self, IsTerminal, Read, Write};
use std::time::Duration;

const ALERTS_IPC_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertTransportCliArg {
    Smtp,
    #[value(alias = "https", alias = "http-api", alias = "http_api", alias = "api")]
    Http,
    #[value(alias = "msmtp", alias = "local-mailer")]
    Sendmail,
}

#[derive(Args, Debug)]
pub struct AlertsCommandArgs {
    #[command(subcommand)]
    pub action: AlertsSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum AlertsSubcommand {
    /// Configure Box-independent alert email recipients & transport (SMTP, HTTPS Email API, or sendmail)
    Setup(Box<AlertsSetupArgs>),
    /// Confirm inbox delivery with the 6-digit verification code sent by `alerts setup --send-code`
    Verify(AlertsVerifyArgs),
    /// Show redacted alert email configuration, verification state, and open incident count
    Status(AlertsJsonArgs),
    /// Send a test alert email to verified recipients
    Test(AlertsJsonArgs),
    /// List open (and optionally resolved) persistent error incidents
    Incidents(AlertsIncidentsArgs),
    /// Acknowledge / snooze an open alert incident for a duration (e.g. `24h`, `7d`)
    Ack(AlertsAckArgs),
}

#[derive(Args, Debug)]
pub struct AlertsJsonArgs {
    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct AlertsSetupArgs {
    /// Comma-separated recipient email address(es) (prompted interactively if omitted on a TTY)
    #[arg(long, visible_alias = "recipients")]
    pub to: Option<String>,

    /// Sender (`From`) email address (defaults to `--smtp-user` or first `--to` address)
    #[arg(long)]
    pub from: Option<String>,

    /// Optional sender display name (defaults to `OpenBoxSync Alerts`)
    #[arg(long)]
    pub from_name: Option<String>,

    /// Transport type (`smtp`, `http`, or `sendmail`)
    #[arg(long, value_enum)]
    pub transport: Option<AlertTransportCliArg>,

    /// Guided SMTP preset (`gmail`, `microsoft365`, `icloud`, `fastmail`, `local-relay`, `custom`)
    #[arg(long)]
    pub preset: Option<String>,

    /// SMTP hostname (e.g. `smtp.gmail.com`)
    #[arg(long)]
    pub smtp_host: Option<String>,

    /// SMTP port (`465` SMTPS, `587` STARTTLS, `25` local relay)
    #[arg(long)]
    pub smtp_port: Option<u16>,

    /// SMTP security mode (`smtps`, `starttls`, or `plain`)
    #[arg(long)]
    pub smtp_security: Option<String>,

    /// SMTP username (omit for unauthenticated local/campus relay)
    #[arg(long)]
    pub smtp_user: Option<String>,

    /// SMTP password or App Password (prefer `--smtp-pass-env` or `--smtp-pass-stdin` in scripts)
    #[arg(long)]
    pub smtp_pass: Option<String>,

    /// Environment variable containing the SMTP password / App Password
    #[arg(long)]
    pub smtp_pass_env: Option<String>,

    /// Read SMTP password / App Password from stdin (single line)
    #[arg(long)]
    pub smtp_pass_stdin: bool,

    /// HTTPS Email API provider (`resend`, `mailgun`, `postmark`, `sendgrid`, `brevo`, `webhook`)
    #[arg(long)]
    pub http_provider: Option<String>,

    /// HTTPS Email API endpoint URL (required for `mailgun` and `webhook`; optional override otherwise)
    #[arg(long)]
    pub http_url: Option<String>,

    /// HTTPS Email API key / Bearer token (prefer `--http-api-key-env` or `--http-api-key-stdin`)
    #[arg(long)]
    pub http_api_key: Option<String>,

    /// Environment variable containing the HTTPS Email API key
    #[arg(long)]
    pub http_api_key_env: Option<String>,

    /// Read HTTPS Email API key from stdin (single line)
    #[arg(long)]
    pub http_api_key_stdin: bool,

    /// Optional custom auth header name for `--http-provider webhook`
    #[arg(long)]
    pub http_auth_header_name: Option<String>,

    /// Optional custom auth header value for `--http-provider webhook`
    #[arg(long)]
    pub http_auth_header_value: Option<String>,

    /// Explicit path to local `sendmail` or `msmtp` binary (auto-detected if omitted)
    #[arg(long)]
    pub sendmail_bin: Option<String>,

    /// Consolidated reminder interval in hours (default `24`)
    #[arg(long)]
    pub reminder_hours: Option<u64>,

    /// Consolidated reminder interval in seconds (overrides `--reminder-hours`)
    #[arg(long)]
    pub reminder_secs: Option<u64>,

    /// Optional preferred local clock hour (`0`..=`23`, e.g. `8` for `08:00`) for daily reminders
    #[arg(long)]
    pub digest_hour: Option<u8>,

    /// Disable sending a brief "Resolved / All Clear" email when issues clear
    #[arg(long)]
    pub no_resolved_emails: bool,

    /// Save configuration disabled (pauses alert delivery)
    #[arg(long)]
    pub disable: bool,

    /// Immediately send the 6-digit verification code after saving configuration
    #[arg(long)]
    pub send_code: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct AlertsVerifyArgs {
    /// 6-digit verification code from your inbox (or pass `--resend` to send a fresh code)
    pub code: Option<String>,

    /// Specific recipient email address (optional when only one recipient is pending)
    #[arg(long)]
    pub recipient: Option<String>,

    /// Send (or resend) a fresh 6-digit verification code instead of submitting a code
    #[arg(long)]
    pub resend: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct AlertsIncidentsArgs {
    /// Include recently resolved incidents alongside open ones
    #[arg(long)]
    pub all: bool,

    /// Maximum incidents to return
    #[arg(long, default_value_t = 50)]
    pub limit: usize,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct AlertsAckArgs {
    /// Exact incident key from `openboxsync alerts incidents` (e.g. `rejected_uploads:root:1`)
    pub incident_key: String,

    /// Snooze duration (`2h`, `24h`, `7d`, `30d`, or `until-changed`; default `24h`)
    #[arg(long = "for", default_value = "24h")]
    pub duration: String,

    /// Acknowledge this incident until its summary or affected items change (stops daily repeat emails unless new items appear)
    #[arg(long)]
    pub until_changed: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

fn read_secret_from_stdin() -> Result<String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .context("failed to read secret from stdin")?;
    Ok(buf.trim_end_matches(['\r', '\n']).to_string())
}

fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String> {
    let mut stderr = io::stderr();
    match default {
        Some(d) if !d.is_empty() => write!(stderr, "{prompt} [{d}]: ")?,
        _ => write!(stderr, "{prompt}: ")?,
    }
    stderr.flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed)
    }
}

/// Best-effort lookup of the signed-in Box user's login email (`users/me`) to pre-suggest during
/// alert setup without ever blocking or failing setup if offline/unauthenticated.
pub async fn probe_suggested_box_email(paths: &AppPaths, api_base_url: &str) -> Option<String> {
    let provider = resolve_auth_provider(paths)?;
    let token = provider.access_token().await.ok()?;
    let (eff_api, _) = resolve_configured_api_urls(paths, api_base_url, api_base_url);
    let rep = probe_box_api_with_as_user(&eff_api, &token, provider.as_user_id().as_deref())
        .await
        .ok()?;
    let login = rep.user.login.trim().to_string();
    (!login.is_empty()).then_some(login)
}

pub async fn run_alerts_command(
    paths: &AppPaths,
    system_mode: bool,
    headless_mode: bool,
    api_base_url: &str,
    args: AlertsCommandArgs,
) -> Result<()> {
    paths.ensure_dirs_for_mode(system_mode)?;
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;
    let headless_required = headless_mode || system_mode;

    match args.action {
        AlertsSubcommand::Status(opts) => {
            let dto = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::GetAlertEmailStatus,
                    ALERTS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto)) => *dto,
                    IpcResponse::Error { code, message } => {
                        bail!("failed to read alert status [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                let suggested = probe_suggested_box_email(paths, api_base_url).await;
                build_alert_email_status_dto(
                    paths,
                    &store,
                    headless_required,
                    suggested,
                    Utc::now(),
                )
            };
            if opts.json {
                println!("{}", serde_json::to_string_pretty(&dto)?);
            } else {
                print_alert_status(&dto);
            }
            Ok(())
        }
        AlertsSubcommand::Setup(setup) => {
            let interactive = io::stdin().is_terminal() && !setup.json;
            let suggested_email = if setup.to.is_none() && interactive {
                probe_suggested_box_email(paths, api_base_url).await
            } else {
                None
            };

            let to_raw = match setup.to.clone() {
                Some(v) => v,
                None if interactive => prompt_line(
                    "Alert recipient email(s) (comma-separated)",
                    suggested_email.as_deref(),
                )?,
                None => {
                    let hint = suggested_email
                        .map(|e| format!(" (suggested from Box account: {e})"))
                        .unwrap_or_default();
                    bail!("missing required `--to <EMAIL>` recipient address{hint}");
                }
            };
            let recipients = parse_recipient_list(&to_raw)?;

            let transport_kind = match setup.transport {
                Some(t) => t,
                None if setup.http_provider.is_some() || setup.http_url.is_some() => {
                    AlertTransportCliArg::Http
                }
                None if setup.sendmail_bin.is_some() => AlertTransportCliArg::Sendmail,
                None if setup.smtp_host.is_some() || setup.preset.is_some() => {
                    AlertTransportCliArg::Smtp
                }
                None if interactive => {
                    let choice = prompt_line(
                        "Email transport (`smtp`, `http` for port-443 APIs/webhooks, or `sendmail`)",
                        Some("smtp"),
                    )?;
                    match choice.to_ascii_lowercase().as_str() {
                        "http" | "https" | "api" => AlertTransportCliArg::Http,
                        "sendmail" | "msmtp" => AlertTransportCliArg::Sendmail,
                        _ => AlertTransportCliArg::Smtp,
                    }
                }
                None => {
                    bail!(
                        "specify `--transport smtp`, `--transport http`, or `--transport sendmail`"
                    );
                }
            };

            let transport = match transport_kind {
                AlertTransportCliArg::Smtp => {
                    let preset = match setup.preset.as_deref() {
                        Some(raw) => SmtpProviderPreset::parse_cli(raw).ok_or_else(|| {
                            anyhow::anyhow!(
                                "unknown SMTP preset `{raw}` (use gmail, microsoft365, icloud, fastmail, local-relay, or custom)"
                            )
                        })?,
                        None if interactive => {
                            let p = prompt_line(
                                "SMTP preset (`gmail`, `microsoft365`, `icloud`, `fastmail`, `local-relay`, `custom`)",
                                Some("gmail"),
                            )?;
                            SmtpProviderPreset::parse_cli(&p).unwrap_or(SmtpProviderPreset::Custom)
                        }
                        None => SmtpProviderPreset::Custom,
                    };
                    let (def_host, def_port, def_sec) = preset.default_host_port_security();
                    let host = match setup.smtp_host.clone() {
                        Some(h) => h,
                        None if !def_host.is_empty() => def_host.to_string(),
                        None if interactive => prompt_line("SMTP server hostname", None)?,
                        None => bail!("missing required `--smtp-host <HOST>`"),
                    };
                    let port = setup.smtp_port.unwrap_or(def_port);
                    let security = match setup.smtp_security.as_deref() {
                        Some(raw) => SmtpSecurityMode::parse_cli(raw).ok_or_else(|| {
                            anyhow::anyhow!(
                                "unknown `--smtp-security {raw}` (use smtps, starttls, or plain)"
                            )
                        })?,
                        None => def_sec,
                    };
                    let username = match setup.smtp_user.clone() {
                        Some(u) if !u.trim().is_empty() => Some(u),
                        Some(_) => None,
                        None if preset == SmtpProviderPreset::LocalRelay => None,
                        None if interactive => {
                            let u = prompt_line(
                                "SMTP username (leave blank for unauthenticated local relay)",
                                Some(&recipients[0]),
                            )?;
                            (!u.trim().is_empty()).then_some(u)
                        }
                        None => None,
                    };
                    let password = if setup.smtp_pass_stdin {
                        Some(read_secret_from_stdin()?)
                    } else if let Some(ref env_var) = setup.smtp_pass_env {
                        Some(std::env::var(env_var).with_context(|| {
                            format!("environment variable `{env_var}` is not set")
                        })?)
                    } else if let Some(ref pw) = setup.smtp_pass {
                        Some(pw.clone())
                    } else if interactive && username.is_some() {
                        eprintln!("Hint: {}", preset.setup_hint());
                        let pw = prompt_line("SMTP password / App Password", None)?;
                        (!pw.is_empty()).then_some(pw)
                    } else {
                        None
                    };
                    AlertTransportConfig::Smtp(SmtpConfig {
                        host,
                        port,
                        security,
                        preset,
                        username,
                        password,
                    })
                }
                AlertTransportCliArg::Http => {
                    let provider = match setup.http_provider.as_deref() {
                        Some(raw) => HttpEmailProvider::parse_cli(raw).ok_or_else(|| {
                            anyhow::anyhow!(
                                "unknown `--http-provider {raw}` (use resend, mailgun, postmark, sendgrid, brevo, or webhook)"
                            )
                        })?,
                        None if interactive => {
                            let p = prompt_line(
                                "HTTPS Email API provider (`resend`, `mailgun`, `postmark`, `sendgrid`, `brevo`, `webhook`)",
                                Some("resend"),
                            )?;
                            HttpEmailProvider::parse_cli(&p)
                                .unwrap_or(HttpEmailProvider::Resend)
                        }
                        None => HttpEmailProvider::Resend,
                    };
                    let endpoint_url = match setup.http_url.clone() {
                        Some(u) => Some(u),
                        None if provider.default_endpoint_url().is_some() => None,
                        None if interactive => {
                            let u = prompt_line("HTTPS endpoint URL", None)?;
                            (!u.trim().is_empty()).then_some(u)
                        }
                        None => {
                            bail!("`--http-url <URL>` is required for `{}`", provider.as_str())
                        }
                    };
                    let api_key = if setup.http_api_key_stdin {
                        Some(read_secret_from_stdin()?)
                    } else if let Some(ref env_var) = setup.http_api_key_env {
                        Some(std::env::var(env_var).with_context(|| {
                            format!("environment variable `{env_var}` is not set")
                        })?)
                    } else if let Some(ref k) = setup.http_api_key {
                        Some(k.clone())
                    } else if interactive && provider != HttpEmailProvider::GenericWebhook {
                        let k = prompt_line("API key", None)?;
                        (!k.is_empty()).then_some(k)
                    } else {
                        None
                    };
                    AlertTransportConfig::HttpApi(HttpEmailConfig {
                        provider,
                        endpoint_url,
                        api_key,
                        auth_header_name: setup.http_auth_header_name.clone(),
                        auth_header_value: setup.http_auth_header_value.clone(),
                    })
                }
                AlertTransportCliArg::Sendmail => {
                    if system_mode && !setup.json {
                        eprintln!(
                            "Warning: `openboxsync-system.service` runs with `ProtectSystem=strict` and `NoNewPrivileges=yes`, which blocks local sendmail/Postfix `postdrop` from writing to `/var/spool/postfix/maildrop`."
                        );
                        eprintln!(
                            "Hint: On `--system` servers, prefer `--transport http --http-provider resend` (or `brevo`), `--transport smtp --preset gmail` (with a 16-char Google App Password), or `--transport smtp --preset local-relay` (localhost:25)."
                        );
                    }
                    AlertTransportConfig::Sendmail(SendmailConfig {
                        binary_path: setup.sendmail_bin.clone(),
                    })
                }
            };

            let default_from = match &transport {
                AlertTransportConfig::Smtp(s) => s
                    .username
                    .as_deref()
                    .filter(|u| u.contains('@'))
                    .unwrap_or(&recipients[0])
                    .to_string(),
                _ => recipients[0].clone(),
            };
            let from_address = setup.from.clone().unwrap_or(default_from);
            let reminder_interval_secs = setup
                .reminder_secs
                .or_else(|| setup.reminder_hours.map(|h| h.saturating_mul(3600)))
                .unwrap_or(DEFAULT_ALERT_REMINDER_INTERVAL_SECS);

            let req = AlertEmailConfigureRequest {
                enabled: !setup.disable,
                recipients,
                from_address,
                from_name: setup
                    .from_name
                    .clone()
                    .or_else(|| Some("OpenBoxSync Alerts".to_string())),
                transport,
                reminder_interval_secs,
                preferred_digest_hour_local: setup.digest_hour,
                send_resolved_emails: !setup.no_resolved_emails,
                weekly_report: None,
            };

            let mut status_dto = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::ConfigureAlertEmail {
                        config: Box::new(req),
                    },
                    ALERTS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto)) => *dto,
                    IpcResponse::Error { code, message } => {
                        bail!("failed to save alert email config [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                configure_alert_email_in_paths(
                    paths,
                    &store,
                    req,
                    headless_required,
                    None,
                    Utc::now(),
                )?
            };

            let should_send_code = setup.send_code || (interactive && !status_dto.verified);
            let mut sent_info: Option<(Vec<String>, u64, String)> = None;
            if should_send_code && status_dto.enabled {
                let sent = if daemon_live {
                    match IpcClient::send_with_timeout(
                        &sock,
                        &IpcRequest::SendAlertVerificationCode { recipient: None },
                        ALERTS_IPC_TIMEOUT,
                    )
                    .await?
                    {
                        IpcResponse::Ok(IpcPayload::AlertVerificationSent {
                            recipients,
                            expires_in_secs,
                            message,
                        }) => (recipients, expires_in_secs, message),
                        IpcResponse::Error { code, message } => {
                            bail!("saved alert config, but failed to send verification code [{code}]: {message}");
                        }
                        other => bail!("unexpected IPC response: {other:?}"),
                    }
                } else {
                    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                    send_alert_verification_codes_in_paths(paths, &store, None, None, Utc::now())
                        .await
                        .map_err(|e| {
                            anyhow::anyhow!(
                                "saved alert config, but failed to send verification code: {}",
                                e.friendly_message()
                            )
                        })?
                };
                sent_info = Some(sent);

                // Refresh status after sending so `Last Delivery` reflects this send and any prior
                // failed attempt's `Last Error` is cleared cleanly from the printed summary.
                if daemon_live {
                    if let Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(fresh))) =
                        IpcClient::send_with_timeout(
                            &sock,
                            &IpcRequest::GetAlertEmailStatus,
                            ALERTS_IPC_TIMEOUT,
                        )
                        .await
                    {
                        status_dto = *fresh;
                    }
                } else if let Ok(store) = StateStore::open_in_app_paths_for_mode(paths, system_mode)
                {
                    status_dto = build_alert_email_status_dto(
                        paths,
                        &store,
                        headless_required,
                        None,
                        Utc::now(),
                    );
                }
            }

            if setup.json {
                let out = serde_json::json!({
                    "status": status_dto,
                    "verification_sent": sent_info.as_ref().map(|(r, exp, msg)| serde_json::json!({
                        "recipients": r,
                        "expires_in_secs": exp,
                        "message": msg,
                    })),
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                let verify_cmd = if system_mode {
                    "sudo openboxsync --system alerts verify"
                } else {
                    "openboxsync alerts verify"
                };
                print_alert_status(&status_dto);
                if let Some((_, _, ref msg)) = sent_info {
                    println!("\n{msg}");
                    println!("Next step: check your inbox and run `{verify_cmd} <6-DIGIT-CODE>`.");
                } else if !status_dto.verified {
                    println!(
                        "\nNext step: run `{verify_cmd} --resend` to send a 6-digit code, then `{verify_cmd} <CODE>`."
                    );
                }
            }
            Ok(())
        }
        AlertsSubcommand::Verify(ver) => {
            if ver.resend {
                let (recipients, expires_in_secs, message) = if daemon_live {
                    match IpcClient::send_with_timeout(
                        &sock,
                        &IpcRequest::SendAlertVerificationCode {
                            recipient: ver.recipient.clone(),
                        },
                        ALERTS_IPC_TIMEOUT,
                    )
                    .await?
                    {
                        IpcResponse::Ok(IpcPayload::AlertVerificationSent {
                            recipients,
                            expires_in_secs,
                            message,
                        }) => (recipients, expires_in_secs, message),
                        IpcResponse::Error { code, message } => {
                            bail!("failed to send verification code [{code}]: {message}");
                        }
                        other => bail!("unexpected IPC response: {other:?}"),
                    }
                } else {
                    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                    send_alert_verification_codes_in_paths(
                        paths,
                        &store,
                        ver.recipient.as_deref(),
                        None,
                        Utc::now(),
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!("{}", e.friendly_message()))?
                };
                if ver.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "recipients": recipients,
                            "expires_in_secs": expires_in_secs,
                            "message": message,
                        }))?
                    );
                } else {
                    println!("{message}");
                }
                return Ok(());
            }

            let code = match ver.code {
                Some(c) => c,
                None if io::stdin().is_terminal() && !ver.json => {
                    prompt_line("Enter 6-digit verification code from your email", None)?
                }
                None => bail!("provide the 6-digit code (`openboxsync alerts verify <CODE>`) or pass `--resend`"),
            };

            let dto = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::VerifyAlertEmailCode {
                        recipient: ver.recipient.clone(),
                        code,
                    },
                    ALERTS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto)) => *dto,
                    IpcResponse::Error { code, message } => {
                        bail!("verification failed [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                let (_recip, dto) = verify_alert_email_code_in_paths(
                    paths,
                    &store,
                    ver.recipient.as_deref(),
                    &code,
                    headless_required,
                    None,
                    Utc::now(),
                )
                .map_err(|e| anyhow::anyhow!("{}", e.friendly_message()))?;
                dto
            };

            if ver.json {
                println!("{}", serde_json::to_string_pretty(&dto)?);
            } else if dto.verified {
                println!("Alert email verified and active!");
                print_alert_status(&dto);
            } else {
                println!(
                    "Recipient verified. Remaining unverified recipient(s): {}",
                    dto.unverified_recipients.join(", ")
                );
            }
            Ok(())
        }
        AlertsSubcommand::Test(opts) => {
            let message = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::SendTestAlertEmail,
                    ALERTS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::Ack { message, .. }) => message,
                    IpcResponse::Error { code, message } => {
                        bail!("test alert failed [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                send_test_alert_email_in_paths(paths, &store, None, Utc::now())
                    .await
                    .map_err(|e| anyhow::anyhow!("{}", e.friendly_message()))?
            };
            if opts.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "sent": true,
                        "message": message,
                    }))?
                );
            } else {
                println!("{message}");
            }
            Ok(())
        }
        AlertsSubcommand::Incidents(inc_args) => {
            let incidents = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::ListAlertIncidents {
                        include_resolved: inc_args.all,
                        limit: inc_args.limit,
                    },
                    ALERTS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::AlertIncidents(list)) => list,
                    IpcResponse::Error { code, message } => {
                        bail!("failed to list alert incidents [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                list_alert_incidents_dto(&store, inc_args.all, inc_args.limit, Utc::now())?
            };
            if inc_args.json {
                println!("{}", serde_json::to_string_pretty(&incidents)?);
            } else {
                print_alert_incidents(&incidents);
            }
            Ok(())
        }
        AlertsSubcommand::Ack(ack) => {
            let until_changed = ack.until_changed || is_snooze_until_changed_token(&ack.duration);
            let snooze_secs = if until_changed {
                None
            } else {
                Some(
                    parse_snooze_duration_secs(&ack.duration)
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                )
            };
            let (incident, message) = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::AckAlertIncident {
                        incident_key: ack.incident_key.clone(),
                        snooze_secs,
                        until_changed,
                    },
                    ALERTS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::AlertIncidentUpdated { incident, message }) => {
                        (incident, message)
                    }
                    IpcResponse::Error { code, message } => {
                        bail!("failed to snooze alert incident [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                let now = Utc::now();
                let updated = if until_changed {
                    store.acknowledge_alert_incident_until_changed(&ack.incident_key, now)?
                } else {
                    store.snooze_alert_incident(
                        &ack.incident_key,
                        snooze_secs.unwrap_or(DEFAULT_ALERT_REMINDER_INTERVAL_SECS),
                        now,
                    )?
                };
                let dto = AlertIncidentDto::from_incident(updated, now);
                let msg = if until_changed {
                    format!(
                        "Acknowledged alert incident '{}' until its details change.",
                        dto.incident_key
                    )
                } else {
                    format!(
                        "Snoozed alert incident '{}' until {}.",
                        dto.incident_key,
                        dto.snoozed_until.as_deref().unwrap_or("later")
                    )
                };
                (dto, msg)
            };
            if ack.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "message": message,
                        "incident": incident,
                    }))?
                );
            } else {
                println!("{message}");
            }
            Ok(())
        }
    }
}

fn print_alert_status(dto: &AlertEmailStatusDto) {
    println!("OpenBoxSync Alert Email Status ({UNOFFICIAL_NOTICE})");
    println!("  Configured:       {}", dto.configured);
    println!("  Enabled:          {}", dto.enabled);
    println!("  Verified:         {}", dto.verified);
    if let Some(ref ts) = dto.verified_at {
        println!("  Verified At:      {ts}");
    }
    if !dto.recipients.is_empty() {
        println!("  Recipients:       {}", dto.recipients.join(", "));
    }
    if !dto.unverified_recipients.is_empty() {
        println!(
            "  Unverified:       {}",
            dto.unverified_recipients.join(", ")
        );
    }
    if let Some(ref from) = dto.from_address {
        println!("  From:             {from}");
    }
    if let Some(ref summary) = dto.transport_summary {
        println!("  Transport:        {summary}");
    }
    println!(
        "  Reminder Cadence: every {}{}",
        format_duration_brief(dto.reminder_interval_secs as i64),
        dto.preferred_digest_hour_local
            .map(|h| format!(" (preferred local hour {:02}:00)", h))
            .unwrap_or_default()
    );
    println!("  Resolved Emails:  {}", dto.send_resolved_emails);
    println!("  Weekly Report:    {}", dto.weekly_report.format_summary());
    if let Some(ref last_rep) = dto.last_weekly_report_sent_at {
        println!("  Last Report Sent: {last_rep}");
    }
    if let Some(ref next_rep) = dto.next_weekly_report_at {
        println!("  Next Report At:   {next_rep}");
    }
    println!(
        "  Open Incidents:   {} ({} active / unsnoozed)",
        dto.open_incidents_count, dto.active_unsnoozed_incidents_count
    );
    if let Some(ref last) = dto.last_delivery_at {
        println!("  Last Delivery:    {last}");
    }
    if let Some(ref err) = dto.last_delivery_error {
        println!("  Last Error:       {err}");
    }
    if dto.headless_verification_required && !(dto.enabled && dto.verified) {
        println!("  Notice:           Verified alert email is required in headless/server mode.");
    }
}

fn print_alert_incidents(incidents: &[AlertIncidentDto]) {
    if incidents.is_empty() {
        println!("No alert incidents found.");
        return;
    }
    println!("OpenBoxSync Alert Incidents ({}):", incidents.len());
    for inc in incidents {
        let snooze_tag = if inc.snoozed {
            match inc.snoozed_until.as_deref() {
                Some(ALERT_SNOOZE_UNTIL_CHANGED) => " [ACKNOWLEDGED until changed]".to_string(),
                Some(ts) => format!(" [SNOOZED until {ts}]"),
                None => " [SNOOZED]".to_string(),
            }
        } else {
            String::new()
        };
        println!(
            "  - [{}][{}] {} ({}){}",
            inc.status.as_str().to_uppercase(),
            inc.severity.badge(),
            inc.incident_key,
            inc.title,
            snooze_tag
        );
        println!(
            "      Summary: {} (seen {}x, opened {})",
            sanitize_single_line_display(&inc.summary),
            inc.occurrence_count,
            inc.first_opened_at
        );
        let clean_details = sanitize_single_line_display(&inc.details);
        if !clean_details.is_empty() {
            println!("      Details: {clean_details}");
        }
        if let Some(ref err) = inc.last_delivery_error {
            println!(
                "      Last delivery error: {}",
                sanitize_single_line_display(err)
            );
        }
    }
}
