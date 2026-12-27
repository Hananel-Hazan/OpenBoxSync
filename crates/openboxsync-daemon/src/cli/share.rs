//! CLI subcommands for Box sharing and web actions:
//! - `openboxsync share-link [--access open|company|collaborators] [--no-clipboard] [--notify] [--json] -- <PATH>...`
//! - `openboxsync open-web [--no-browser] [--notify] [--json] -- <PATH>...`
//! - `openboxsync share default-access [open|company|collaborators] [--json]`

use anyhow::{bail, Result};
use clap::{Args, Subcommand};
use openboxsync_core::db::StateStore;
use openboxsync_core::desktop_args::decode_cli_path_or_file_uri;
use openboxsync_core::ipc::{
    is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse, ShareSettingsDto,
};
use openboxsync_core::paths::{open_url_on_host, AppPaths, RealUserHome};
use openboxsync_core::sharing::{
    copy_text_to_clipboard, format_copied_links_notification, SharedLinkAccess,
    SHARE_ACTION_NOTIFY_SLOT,
};
use openboxsync_daemon::notifications::{
    DesktopNotifier, NoopNotifier, NotificationSpec, NotificationUrgency, Notifier,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const SHARE_IPC_TIMEOUT: Duration = Duration::from_secs(600);
const SHARE_SETTINGS_IPC_TIMEOUT: Duration = Duration::from_secs(30);
const SHARE_PROGRESS_DELAY: Duration = Duration::from_millis(1500);

#[derive(Args, Debug)]
pub struct ShareLinkArgs {
    /// One or more local file or folder paths (or `file://` URIs) inside a configured sync root
    #[arg(required = true, allow_hyphen_values = true)]
    pub paths: Vec<String>,

    /// Explicit shared-link access level override (`open`, `company`, or `collaborators`).
    /// When omitted, existing links are preserved unchanged and new links use your configured default.
    #[arg(long, value_name = "ACCESS")]
    pub access: Option<String>,

    /// Print the link(s) to stdout without touching the system clipboard
    #[arg(long)]
    pub no_clipboard: bool,

    /// Show a desktop notification summarizing the copied link or any error (used by file-manager menus)
    #[arg(long)]
    pub notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct OpenWebArgs {
    /// One or more local file or folder paths (or `file://` URIs) inside a configured sync root
    #[arg(required = true, allow_hyphen_values = true)]
    pub paths: Vec<String>,

    /// Print the resolved Box website URL(s) without opening a browser
    #[arg(long)]
    pub no_browser: bool,

    /// Show desktop notifications for errors, uploads, or tab-limit notices (used by file-manager menus)
    #[arg(long)]
    pub notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ShareCommandArgs {
    #[command(subcommand)]
    pub action: ShareSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum ShareSubcommand {
    /// View or change the default privacy level used when creating new Box shared links
    DefaultAccess(ShareDefaultAccessArgs),
}

#[derive(Args, Debug)]
pub struct ShareDefaultAccessArgs {
    /// New default link access level (`open`, `company`, or `collaborators`); omit to show current setting
    pub access: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

fn build_share_notifier(
    notify: bool,
    no_notifications: bool,
    headless_mode: bool,
) -> (Arc<dyn Notifier>, bool) {
    if notify && !no_notifications && !headless_mode {
        (Arc::new(DesktopNotifier::new_cli_direct()), true)
    } else {
        (Arc::new(NoopNotifier), false)
    }
}

fn resolve_cli_paths(
    raw_paths: &[String],
    real_home: Option<&RealUserHome>,
) -> Result<Vec<String>> {
    let cwd = std::env::current_dir()?;
    let mut resolved = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let decoded =
            decode_cli_path_or_file_uri(raw, real_home).map_err(|e| anyhow::anyhow!(e))?;
        let abs = if decoded.is_absolute() {
            decoded
        } else {
            cwd.join(decoded)
        };
        resolved.push(abs.display().to_string());
    }
    Ok(resolved)
}

fn display_target_label(paths: &[String]) -> String {
    if paths.len() == 1 {
        Path::new(&paths[0])
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| paths[0].clone())
    } else {
        format!("{} items", paths.len())
    }
}

async fn send_share_ipc_with_delayed_notice(
    sock: &Path,
    req: &IpcRequest,
    notifier: &Arc<dyn Notifier>,
    notify_enabled: bool,
    progress_title: &str,
    progress_body: &str,
) -> Result<IpcResponse> {
    if !notify_enabled {
        return Ok(IpcClient::send_with_timeout(sock, req, SHARE_IPC_TIMEOUT).await?);
    }
    let send_fut = IpcClient::send_with_timeout(sock, req, SHARE_IPC_TIMEOUT);
    tokio::pin!(send_fut);
    let delay = tokio::time::sleep(SHARE_PROGRESS_DELAY);
    tokio::pin!(delay);

    tokio::select! {
        res = &mut send_fut => Ok(res?),
        _ = &mut delay => {
            notifier
                .notify_spec_await(
                    NotificationSpec::replaceable(
                        SHARE_ACTION_NOTIFY_SLOT,
                        progress_title,
                        progress_body,
                        NotificationUrgency::Low,
                        true,
                        Some(5000),
                    )
                    .with_explicit_user_action(true),
                )
                .await;
            Ok(send_fut.await?)
        }
    }
}

/// Pure-Rust D-Bus fallback for KDE Plasma Klipper clipboard writes when neither `wl-copy`,
/// `qdbus6`/`qdbus`, nor `xclip`/`xsel` is installed.
#[cfg(unix)]
async fn try_klipper_zbus_clipboard(text: &str) -> bool {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none_or(|v| v.is_empty()) {
        return false;
    }
    let payload = text.to_string();
    let work = async move {
        let conn = zbus::Connection::session().await.ok()?;
        conn.call_method(
            Some("org.kde.klipper"),
            "/klipper",
            Some("org.kde.klipper.klipper"),
            "setClipboardContents",
            &(payload,),
        )
        .await
        .ok()?;
        Some(())
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(2), work).await,
        Ok(Some(()))
    )
}

async fn copy_to_host_clipboard(
    text: &str,
    real_home: &RealUserHome,
    state_root: &Path,
) -> (bool, Option<&'static str>, Option<String>) {
    let text_owned = text.to_string();
    let rh = real_home.clone();
    let sr = state_root.to_path_buf();
    let res =
        tokio::task::spawn_blocking(move || copy_text_to_clipboard(&text_owned, &rh, Some(&sr)))
            .await
            .unwrap_or_else(|e| {
                Err(openboxsync_core::sharing::ClipboardError::Unavailable(
                    e.to_string(),
                ))
            });

    match res {
        Ok(ok) => (true, Some(ok.backend), None),
        Err(err) => {
            #[cfg(unix)]
            if try_klipper_zbus_clipboard(text).await {
                return (true, Some("zbus-klipper"), None);
            }
            (false, None, Some(err.to_string()))
        }
    }
}

pub async fn run_share_link_command(
    paths: &AppPaths,
    args: ShareLinkArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let access_override = match args.access.as_deref() {
        Some(raw) => Some(SharedLinkAccess::parse_strict(raw).map_err(|e| anyhow::anyhow!(e))?),
        None => None,
    };

    let (notifier, notify_enabled) =
        build_share_notifier(args.notify, no_notifications, headless_mode);
    let real_home =
        RealUserHome::resolve().unwrap_or_else(|_| RealUserHome::from_path(PathBuf::from(".")));
    let resolved = resolve_cli_paths(&args.paths, Some(&real_home))?;
    let label = display_target_label(&resolved);

    let sock = paths.socket_path();
    let req = IpcRequest::CopyBoxLinks {
        paths: resolved,
        access_override,
    };
    let resp = match send_share_ipc_with_delayed_notice(
        &sock,
        &req,
        &notifier,
        notify_enabled,
        "Creating Box Link...",
        &format!("Preparing Box shared link for '{label}'..."),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            if notify_enabled {
                notifier
                    .notify(
                        "Could Not Copy Box Link",
                        "OpenBoxSync is not running. Start OpenBoxSync first, then try again.",
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            return Err(err);
        }
    };

    match resp {
        IpcResponse::Ok(IpcPayload::BoxLinksResolved(result)) => {
            let urls: Vec<&str> = result.items.iter().map(|i| i.url.as_str()).collect();
            let joined_urls = urls.join("\n");

            let (copied, clipboard_backend, clipboard_error) = if args.no_clipboard {
                (false, None, None)
            } else {
                copy_to_host_clipboard(&joined_urls, &real_home, paths.root()).await
            };

            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "copied": copied,
                        "clipboard_backend": clipboard_backend,
                        "clipboard_error": clipboard_error,
                        "urls": urls,
                        "items": result.items,
                        "truncated_from": result.truncated_from,
                    }))?
                );
            } else {
                for url in &urls {
                    println!("{url}");
                }
                if !args.no_clipboard && !copied {
                    if let Some(ref clip_err) = clipboard_error {
                        eprintln!("Note: link printed above, but could not copy to clipboard ({clip_err}).");
                    }
                }
            }

            if notify_enabled {
                let (title, body) =
                    format_copied_links_notification(&result.items, copied, result.truncated_from);
                notifier
                    .notify_spec_await(
                        NotificationSpec::replaceable(
                            SHARE_ACTION_NOTIFY_SLOT,
                            title,
                            body,
                            if copied {
                                NotificationUrgency::Low
                            } else {
                                NotificationUrgency::Normal
                            },
                            copied,
                            Some(if copied { 4000 } else { 8000 }),
                        )
                        .with_explicit_user_action(true),
                    )
                    .await;
            }

            Ok(())
        }
        IpcResponse::Error { code, message } => {
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&IpcResponse::Error {
                        code: code.clone(),
                        message: message.clone(),
                    })?
                );
            }
            if notify_enabled {
                notifier
                    .notify(
                        "Could Not Copy Box Link",
                        &message,
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        other => bail!("unexpected IPC response: {other:?}"),
    }
}

pub async fn run_open_web_command(
    paths: &AppPaths,
    args: OpenWebArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_share_notifier(args.notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let resolved = resolve_cli_paths(&args.paths, real_home.as_ref())?;
    let label = display_target_label(&resolved);

    let sock = paths.socket_path();
    let req = IpcRequest::ResolveBoxWebUrls { paths: resolved };
    let resp = match send_share_ipc_with_delayed_notice(
        &sock,
        &req,
        &notifier,
        notify_enabled,
        "Opening on Box Website...",
        &format!("Preparing Box website link for '{label}'..."),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            if notify_enabled {
                notifier
                    .notify(
                        "Could Not Open on Box Website",
                        "OpenBoxSync is not running. Start OpenBoxSync first, then try again.",
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            return Err(err);
        }
    };

    match resp {
        IpcResponse::Ok(IpcPayload::BoxWebUrlsResolved(result)) => {
            let mut browser_errors: Vec<String> = Vec::new();
            let should_open_browser = !args.no_browser && !headless_mode;
            if should_open_browser {
                for item in &result.items {
                    if let Err(err) = open_url_on_host(&item.web_url, Some(paths.root())) {
                        browser_errors.push(format!("{}: {err}", item.web_url));
                    }
                }
            }

            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "opened": should_open_browser && browser_errors.is_empty(),
                        "browser_errors": browser_errors,
                        "items": result.items,
                        "truncated_from": result.truncated_from,
                    }))?
                );
            } else {
                for item in &result.items {
                    println!("{}", item.web_url);
                }
                if let Some(orig) = result.truncated_from {
                    eprintln!(
                        "Opened the first {} of {} selected items on Box Website (capped to avoid opening too many browser tabs).",
                        result.items.len(),
                        orig
                    );
                }
                for err in &browser_errors {
                    eprintln!("Warning: could not launch browser ({err})");
                }
            }

            if notify_enabled {
                if !browser_errors.is_empty() {
                    notifier
                        .notify(
                            "Could Not Open Browser",
                            &format!(
                                "OpenBoxSync could not launch your web browser ({}).",
                                browser_errors[0]
                            ),
                            NotificationUrgency::Normal,
                        )
                        .await;
                } else if let Some(orig) = result.truncated_from {
                    notifier
                        .notify(
                            "Opened on Box Website",
                            &format!(
                                "Opened the first {} of {} selected items to avoid opening too many browser tabs.",
                                result.items.len(),
                                orig
                            ),
                            NotificationUrgency::Low,
                        )
                        .await;
                } else if result.items.iter().any(|i| i.uploaded_before_share) {
                    notifier
                        .notify(
                            "Opened on Box Website",
                            &format!(
                                "Uploaded latest changes and opened '{}' on Box Website.",
                                label
                            ),
                            NotificationUrgency::Low,
                        )
                        .await;
                }
            }

            if !browser_errors.is_empty() {
                bail!("failed to open browser: {}", browser_errors.join("; "));
            }
            Ok(())
        }
        IpcResponse::Error { code, message } => {
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&IpcResponse::Error {
                        code: code.clone(),
                        message: message.clone(),
                    })?
                );
            }
            if notify_enabled {
                notifier
                    .notify(
                        "Could Not Open on Box Website",
                        &message,
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        other => bail!("unexpected IPC response: {other:?}"),
    }
}

pub async fn run_share_command(
    paths: &AppPaths,
    system_mode: bool,
    args: ShareCommandArgs,
) -> Result<()> {
    match args.action {
        ShareSubcommand::DefaultAccess(opts) => {
            let sock = paths.socket_path();
            let daemon_live = is_socket_alive(&sock).await;

            let dto: ShareSettingsDto = if let Some(raw_level) = opts.access.as_deref() {
                let access =
                    SharedLinkAccess::parse_strict(raw_level).map_err(|e| anyhow::anyhow!(e))?;
                if daemon_live {
                    match IpcClient::send_with_timeout(
                        &sock,
                        &IpcRequest::SetDefaultSharedLinkAccess { access },
                        SHARE_SETTINGS_IPC_TIMEOUT,
                    )
                    .await?
                    {
                        IpcResponse::Ok(IpcPayload::ShareSettings(dto)) => dto,
                        IpcResponse::Error { code, message } => {
                            bail!("daemon error [{code}]: {message}");
                        }
                        other => bail!("unexpected IPC response: {other:?}"),
                    }
                } else {
                    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                    store.set_default_shared_link_access_meta(access)?;
                    ShareSettingsDto {
                        default_shared_link_access: access,
                        cached_allowed_access_levels: Vec::new(),
                        probed_roots: 0,
                    }
                }
            } else if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::GetShareSettings,
                    SHARE_SETTINGS_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::ShareSettings(dto)) => dto,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                ShareSettingsDto {
                    default_shared_link_access: store.default_shared_link_access()?,
                    cached_allowed_access_levels: Vec::new(),
                    probed_roots: 0,
                }
            };

            if opts.json {
                println!("{}", serde_json::to_string_pretty(&dto)?);
            } else {
                println!(
                    "Default shared-link access: {} ({})",
                    dto.default_shared_link_access.as_box_api_str(),
                    dto.default_shared_link_access.label()
                );
                if !dto.cached_allowed_access_levels.is_empty() {
                    let allowed_str: Vec<&str> = dto
                        .cached_allowed_access_levels
                        .iter()
                        .map(|a| a.as_box_api_str())
                        .collect();
                    println!(
                        "Box policy allowed levels (cached across {} root(s)): {}",
                        dto.probed_roots,
                        allowed_str.join(", ")
                    );
                }
            }
            Ok(())
        }
    }
}
