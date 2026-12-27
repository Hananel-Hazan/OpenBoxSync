//! Authentication testing (`auth-test`) and non-interactive setup (`setup`) CLI subcommands.

use super::{
    fetch_box_folder_name_or_fallback, resolve_current_executable, CloudPresetCliArg,
    ProviderKindArg, SubjectTypeArg, SyncModeCliArg,
};
use anyhow::{bail, Context, Result};
use clap::Args;
use openboxsync_core::alerts::is_alert_email_verified_in_paths;
use openboxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig};
use openboxsync_core::auth::oauth2::{NativeOAuth2Provider, OAuth2ClientConfig};
use openboxsync_core::auth::probe::probe_box_api_with_as_user;
use openboxsync_core::auth::server_auth::{
    BoxSubjectType, CcgAuthProvider, CcgConfig, JwtAuthProvider, JwtServerConfig,
};
use openboxsync_core::auth::{
    resolve_configured_api_urls, AuthError, AuthModeConfig, AuthProvider, BoxCloudPreset,
};
use openboxsync_core::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::logging::LogFormat;
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::service::{
    install_systemd_user_service, ServiceStatusDto, SystemdServiceSpec,
    DEFAULT_WATCHDOG_INTERVAL_SECS,
};
use openboxsync_core::startup::{
    initialize_sync_root, probe_fuse_available, set_autostart_enabled, StartupEnvironment,
};
use std::path::{Path, PathBuf};

// ============================================================================
// 1. `openboxsync auth-test` (Native OAuth2, Manual Code, Box CLI, CCG, JWT)
// ============================================================================

#[derive(Args, Debug, Clone)]
pub struct AuthTestCommandArgs {
    /// Authentication provider (`native`, `cli`, `ccg`, or `jwt`)
    #[arg(long, value_enum, default_value_t = ProviderKindArg::Native)]
    pub provider: ProviderKindArg,

    /// Box cloud environment preset (`standard` or `govcloud` / `gov-cloud`)
    #[arg(long, value_enum)]
    pub cloud_preset: Option<CloudPresetCliArg>,

    /// Run login flow before probing the Box API
    #[arg(long)]
    pub login: bool,

    /// Headless copy-paste OAuth 2.0 login (prints authorize URL and reads pasted redirect URL or authorization code)
    #[arg(long, visible_alias = "code")]
    pub manual_code: bool,

    /// Non-interactive authorization code or full redirected `?code=...&state=...` URL (for scripts/SSH automation)
    #[arg(long)]
    pub auth_code: Option<String>,

    /// Force an immediate token refresh before probing the Box API
    #[arg(long)]
    pub refresh: bool,

    /// Box Client ID (OAuth2 or CCG)
    #[arg(long)]
    pub client_id: Option<String>,

    /// Box Client Secret (OAuth2 or CCG)
    #[arg(long)]
    pub client_secret: Option<String>,

    /// OAuth2 Redirect URI override
    #[arg(long)]
    pub redirect_uri: Option<String>,

    /// Unattended server auth subject type (`enterprise` or `user` for `--provider ccg` / `jwt`)
    #[arg(long, value_enum)]
    pub subject_type: Option<SubjectTypeArg>,

    /// Unattended server auth subject ID (Box Enterprise ID or User ID for `--provider ccg` / `jwt`)
    #[arg(long)]
    pub subject_id: Option<String>,

    /// Path to Box Developer Console `*_config.json` (`boxAppSettings`) file to import for `--provider jwt`
    #[arg(long)]
    pub jwt_config: Option<PathBuf>,

    /// Optional Box `As-User` ID header for enterprise service-account impersonation (`ccg` / `jwt`)
    #[arg(long)]
    pub as_user: Option<String>,

    /// Optional OAuth2/CCG/JWT token URL override (for GovCloud or local test servers)
    #[arg(long)]
    pub token_url: Option<String>,

    /// Path to `@box/cli` binary when using `--provider cli`
    #[arg(long, default_value = "box")]
    pub box_bin: PathBuf,

    /// Box API base URL override
    #[arg(long, default_value = DEFAULT_BOX_API_BASE_URL)]
    pub api_base_url: String,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

async fn build_native_provider(
    paths: &AppPaths,
    headless_mode: bool,
    explicit_preset: Option<BoxCloudPreset>,
    args: &AuthTestCommandArgs,
) -> Result<Box<dyn AuthProvider>> {
    let client_path = paths.oauth_client_path();
    // Kept only after a successful sign-in, so that giving up leaves the working one as it is.
    let mut new_settings = None;
    let mut config = match (args.client_id.clone(), args.client_secret.clone()) {
        (Some(id), Some(secret)) => {
            let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
            let mut cfg =
                OAuth2ClientConfig::with_preset(id, secret, args.redirect_uri.clone(), preset);
            if let Some(ref tu) = args.token_url {
                cfg.token_url = tu.clone();
            }
            if args.api_base_url != DEFAULT_BOX_API_BASE_URL {
                cfg.api_base_url = args.api_base_url.clone();
            }
            new_settings = Some((cfg.clone(), preset));
            cfg
        }
        (None, None) => {
            let mut cfg = OAuth2ClientConfig::load_or_compile_time_default(&client_path)
                .with_context(|| {
                    format!(
                        "missing OAuth2 client config at {}; pass --client-id and --client-secret",
                        client_path.display()
                    )
                })?;
            if let Some(preset) = explicit_preset {
                cfg = OAuth2ClientConfig::with_preset(
                    cfg.client_id,
                    cfg.client_secret,
                    args.redirect_uri.clone().or(Some(cfg.redirect_uri)),
                    preset,
                );
            }
            if let Some(ref tu) = args.token_url {
                cfg.token_url = tu.clone();
            }
            if args.api_base_url != DEFAULT_BOX_API_BASE_URL {
                cfg.api_base_url = args.api_base_url.clone();
            }
            if let Some(ref redir) = args.redirect_uri {
                cfg.redirect_uri = redir.clone();
            }
            if explicit_preset.is_some()
                || args.token_url.is_some()
                || args.redirect_uri.is_some()
                || args.api_base_url != DEFAULT_BOX_API_BASE_URL
            {
                new_settings = Some((cfg.clone(), cfg.cloud_preset));
            }
            cfg
        }
        _ => bail!("both --client-id and --client-secret must be provided together"),
    };
    if let Some(ref redir) = args.redirect_uri {
        config.redirect_uri = redir.clone();
        if let Some((ref mut settings, _)) = new_settings {
            settings.redirect_uri = redir.clone();
        }
    }

    let native = NativeOAuth2Provider::new(config, paths.oauth_tokens_path())?;
    if let Some(ref pasted) = args.auth_code {
        native.manual_code_login_with_input(pasted, None).await?;
    } else if args.login {
        if args.manual_code {
            native.interactive_manual_code_login().await?;
        } else {
            let has_display = openboxsync_core::paths::has_graphical_display(headless_mode);
            native.interactive_login(has_display).await?;
        }
    }
    if let Some((settings, preset)) = new_settings {
        openboxsync_core::auth::oauth2::save_oauth_config_under_lock(
            &paths.oauth_tokens_path(),
            &client_path,
            &paths.auth_mode_path(),
            &settings,
            preset,
        )
        .await?;
    }
    Ok(Box::new(native))
}

async fn build_cli_provider(
    paths: &AppPaths,
    headless_mode: bool,
    explicit_preset: Option<BoxCloudPreset>,
    args: &AuthTestCommandArgs,
) -> Result<Box<dyn AuthProvider>> {
    let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
    let mut cfg = BoxCliConfig::new(paths.root());
    cfg.bin_path = args.box_bin.clone();
    let cli_provider = BoxCliBridgeProvider::new(cfg);
    match cli_provider.probe_version_and_capabilities().await {
        Ok(ver_info) => {
            if !args.json {
                println!("Box CLI:        {}", ver_info.summary_line());
            }
            if ver_info.is_blocking_incompatible() {
                let msg = ver_info
                    .warning_or_error
                    .clone()
                    .unwrap_or_else(|| ver_info.summary_line());
                bail!("{msg}");
            }
            if let Some(ref warn) = ver_info.warning_or_error {
                eprintln!("Warning: {warn}");
            }
        }
        Err(AuthError::CliNotFound(bin)) => {
            bail!(
                "Box CLI binary not found at {} - install `@box/cli` v4.6.0+ (`npm install --global @box/cli@latest`) or pass `--box-bin <PATH>`",
                bin.display()
            );
        }
        Err(err) => {
            eprintln!("Note: could not pre-probe `@box/cli` version ({err})");
        }
    }
    if args.login {
        if args.manual_code || headless_mode {
            let _ = cli_provider.interactive_code_login().await?;
        } else {
            cli_provider.interactive_login().await?;
        }
    }
    if explicit_preset.is_some() || args.login {
        AuthModeConfig::cli(args.box_bin.clone(), preset, &preset.endpoints())
            .save(&paths.auth_mode_path())?;
    }
    Ok(Box::new(cli_provider))
}

fn build_ccg_provider(
    paths: &AppPaths,
    explicit_preset: Option<BoxCloudPreset>,
    args: &AuthTestCommandArgs,
) -> Result<Box<dyn AuthProvider>> {
    let ccg_path = paths.ccg_config_path();
    let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
    let mut endpoints = preset.endpoints();
    if let Some(ref tu) = args.token_url {
        endpoints.token_url = tu.clone();
    }
    if args.api_base_url != DEFAULT_BOX_API_BASE_URL {
        endpoints.api_base_url = args.api_base_url.clone();
    }

    let cfg = match (
        args.client_id.clone(),
        args.client_secret.clone(),
        args.subject_id.clone(),
    ) {
        (Some(cid), Some(csec), Some(sid)) => {
            let st = args
                .subject_type
                .map(BoxSubjectType::from)
                .unwrap_or(BoxSubjectType::Enterprise);
            let built = CcgConfig::with_endpoints(
                cid,
                csec,
                st,
                sid,
                args.as_user.clone(),
                preset,
                endpoints,
            );
            built.save(&ccg_path)?;
            AuthModeConfig::ccg(preset, &built.endpoints()).save(&paths.auth_mode_path())?;
            built
        }
        (None, None, None) => {
            let mut loaded = CcgConfig::load(&ccg_path).with_context(|| {
                format!(
                    "missing CCG config at {}; pass --client-id, --client-secret, and --subject-id",
                    ccg_path.display()
                )
            })?;
            if let Some(ref au) = args.as_user {
                loaded.as_user_id = Some(au.clone());
                loaded.save(&ccg_path)?;
            }
            loaded
        }
        _ => bail!(
            "for `--provider ccg`, pass --client-id, --client-secret, and --subject-id together (or omit all three to test saved credentials)"
        ),
    };
    Ok(Box::new(CcgAuthProvider::new(
        cfg,
        paths.ccg_tokens_path(),
    )?))
}

fn build_jwt_provider(
    paths: &AppPaths,
    explicit_preset: Option<BoxCloudPreset>,
    args: &AuthTestCommandArgs,
) -> Result<Box<dyn AuthProvider>> {
    let jwt_path = paths.jwt_config_path();
    let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
    let mut endpoints = preset.endpoints();
    if let Some(ref tu) = args.token_url {
        endpoints.token_url = tu.clone();
    }
    if args.api_base_url != DEFAULT_BOX_API_BASE_URL {
        endpoints.api_base_url = args.api_base_url.clone();
    }

    let cfg = if let Some(ref import_file) = args.jwt_config {
        let raw = std::fs::read_to_string(import_file).with_context(|| {
            format!(
                "failed to read Box JWT config JSON from {}",
                import_file.display()
            )
        })?;
        let built = JwtServerConfig::from_box_app_settings_json(
            &raw,
            args.subject_type.map(BoxSubjectType::from),
            args.subject_id.clone(),
            args.as_user.clone(),
            preset,
            endpoints,
        )?;
        built.save(&jwt_path)?;
        AuthModeConfig::jwt(preset, &built.endpoints()).save(&paths.auth_mode_path())?;
        built
    } else {
        let mut loaded = JwtServerConfig::load(&jwt_path).with_context(|| {
            format!(
                "missing JWT server config at {}; pass --jwt-config <box_config.json>",
                jwt_path.display()
            )
        })?;
        if let Some(ref au) = args.as_user {
            loaded.as_user_id = Some(au.clone());
            loaded.save(&jwt_path)?;
        }
        loaded
    };
    Ok(Box::new(JwtAuthProvider::new(
        cfg,
        paths.jwt_tokens_path(),
    )?))
}

pub async fn run_auth_test_command(
    paths: &AppPaths,
    system_mode: bool,
    headless_mode: bool,
    args: AuthTestCommandArgs,
) -> Result<()> {
    paths.ensure_dirs_for_mode(system_mode)?;
    let explicit_preset = args.cloud_preset.map(BoxCloudPreset::from);

    let provider: Box<dyn AuthProvider> = match args.provider {
        ProviderKindArg::Native => {
            build_native_provider(paths, headless_mode, explicit_preset, &args).await?
        }
        ProviderKindArg::Cli => {
            build_cli_provider(paths, headless_mode, explicit_preset, &args).await?
        }
        ProviderKindArg::Ccg => build_ccg_provider(paths, explicit_preset, &args)?,
        ProviderKindArg::Jwt => build_jwt_provider(paths, explicit_preset, &args)?,
    };

    let token = if args.refresh {
        provider.force_refresh().await?
    } else {
        provider.access_token().await?
    };

    let (effective_api_url, _) =
        resolve_configured_api_urls(paths, &args.api_base_url, DEFAULT_BOX_UPLOAD_BASE_URL);
    let report =
        probe_box_api_with_as_user(&effective_api_url, &token, provider.as_user_id().as_deref())
            .await?;

    // If the background daemon is running, notify it to reload credentials immediately.
    let sock = paths.socket_path();
    if is_socket_alive(&sock).await {
        let _ = IpcClient::send(&sock, &IpcRequest::ReloadAuth).await;
    }

    let enterprise = report
        .user
        .enterprise
        .as_ref()
        .map(|e| e.name.as_str())
        .unwrap_or("Personal / None");

    if args.json {
        let out = serde_json::json!({
            "provider": provider.provider_name(),
            "state_root": paths.root().display().to_string(),
            "as_user_id": provider.as_user_id(),
            "refreshed": args.refresh,
            "user": {
                "id": report.user.id,
                "name": report.user.name,
                "login": report.user.login,
                "enterprise": report.user.enterprise.as_ref().map(|e| &e.name),
            },
            "root_folder": {
                "id": report.root_folder.id,
                "name": report.root_folder.name,
                "total_count": report.root_folder.total_count,
            }
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!("Provider:       {}", provider.provider_name());
    if let Some(as_uid) = provider.as_user_id() {
        println!("As-User ID:     {as_uid}");
    }
    println!("State Root:     {}", paths.root().display());
    println!(
        "Token Refresh:  {}",
        if args.refresh {
            "ok (rotated)"
        } else {
            "cached/valid"
        }
    );
    println!(
        "User:           {} <{}> (id: {})",
        report.user.name, report.user.login, report.user.id
    );
    println!("Enterprise:     {enterprise}");
    println!(
        "Root Folder:    {} (id: {}, total_count: {})",
        report.root_folder.name, report.root_folder.id, report.root_folder.total_count
    );

    if !report.root_folder.entries.is_empty() {
        println!("Sample Entries:");
        for item in report.root_folder.entries.iter().take(5) {
            println!("  - [{}] {} (id: {})", item.item_type, item.name, item.id);
        }
    }

    Ok(())
}

// ============================================================================
// 2. `openboxsync setup [--headless] ...`
// ============================================================================

#[derive(Args, Debug)]
pub struct SetupCommandArgs {
    /// Default local Box sync folder path (defaults to `~/Box` in user mode)
    #[arg(long)]
    pub default_root: Option<PathBuf>,

    /// Optional Box folder ID (e.g. `"0"` for All Files) to register immediately as a sync root
    #[arg(long)]
    pub sync_box_folder_id: Option<String>,

    /// Optional local directory path for `--sync-box-folder-id` (defaults to `--default-root`)
    #[arg(long)]
    pub sync_local_path: Option<PathBuf>,

    /// Optional display name for `--sync-box-folder-id`
    #[arg(long)]
    pub sync_name: Option<String>,

    /// Sync mode when registering `--sync-box-folder-id` (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
    #[arg(long, value_enum, default_value_t = SyncModeCliArg::ActiveTwoWay)]
    pub mode: SyncModeCliArg,

    /// Optional authentication provider to configure during setup (`native`, `cli`, `ccg`, `jwt`)
    #[arg(long, value_enum)]
    pub provider: Option<ProviderKindArg>,

    #[arg(long)]
    pub client_id: Option<String>,

    #[arg(long)]
    pub client_secret: Option<String>,

    #[arg(long, value_enum)]
    pub subject_type: Option<SubjectTypeArg>,

    #[arg(long)]
    pub subject_id: Option<String>,

    #[arg(long)]
    pub jwt_config: Option<PathBuf>,

    #[arg(long)]
    pub as_user: Option<String>,

    #[arg(long)]
    pub auth_code: Option<String>,

    #[arg(long)]
    pub manual_code: bool,

    #[arg(long)]
    pub login: bool,

    #[arg(long)]
    pub token_url: Option<String>,

    #[arg(long, value_enum)]
    pub cloud_preset: Option<CloudPresetCliArg>,

    /// Enable desktop XDG autostart entry (`~/.config/autostart/openboxsync.desktop`)
    #[arg(long)]
    pub enable_autostart: bool,

    /// Also install `~/.config/systemd/user/openboxsync.service`
    #[arg(long)]
    pub install_service: bool,

    /// Skip invoking `systemctl --user` when `--install-service` is passed
    #[arg(long)]
    pub no_systemctl: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

/// Global CLI runtime parameters passed into [`run_setup_command`].
pub struct SetupRuntimeContext<'a> {
    pub paths: &'a AppPaths,
    pub system_mode: bool,
    pub headless_mode: bool,
    pub api_base_url: &'a str,
    pub upload_base_url: &'a str,
    pub max_upload_kbps: Option<u64>,
    pub max_download_kbps: Option<u64>,
    pub low_freq_interval_secs: Option<u64>,
}

async fn run_setup_online(
    ctx: &SetupRuntimeContext<'_>,
    sock: &Path,
    default_root: &Path,
    default_root_str: &str,
    args: &SetupCommandArgs,
) -> Result<Option<i64>> {
    let mut created_root_id: Option<i64> = None;
    let _ = IpcClient::send(sock, &IpcRequest::ReloadAuth).await;
    let resp = IpcClient::send(
        sock,
        &IpcRequest::CompleteSetup {
            default_root_path: default_root_str.to_string(),
            enable_autostart: args.enable_autostart && !ctx.headless_mode && !ctx.system_mode,
            enable_desktop_shortcut: false,
        },
    )
    .await?;
    if let IpcResponse::Error { code, message } = resp {
        bail!("setup failed [{code}]: {message}");
    }
    if ctx.max_upload_kbps.is_some()
        || ctx.max_download_kbps.is_some()
        || ctx.low_freq_interval_secs.is_some()
    {
        let _ = IpcClient::send(
            sock,
            &IpcRequest::UpdateTransferSettings {
                max_upload_kbps: ctx.max_upload_kbps,
                max_download_kbps: ctx.max_download_kbps,
                low_freq_scan_interval_secs: ctx.low_freq_interval_secs,
                pacing: None,
            },
        )
        .await;
    }
    if let Some(ref box_fid) = args.sync_box_folder_id {
        let target_local = args
            .sync_local_path
            .clone()
            .unwrap_or_else(|| default_root.to_path_buf());
        let mode: SyncMode = args.mode.into();
        let folder_name = args.sync_name.clone().unwrap_or_else(|| {
            if box_fid == "0" {
                "Box".to_string()
            } else {
                target_local
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Box")
                    .to_string()
            }
        });
        match IpcClient::send(
            sock,
            &IpcRequest::UpsertSyncRoot {
                box_folder_id: box_fid.clone(),
                name: folder_name,
                sync_mode: mode,
                local_path: target_local.to_string_lossy().into_owned(),
                local_override_path: None,
            },
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
                created_root_id = Some(root.id);
                if mode == SyncMode::BackupUploadOnly {
                    let _ = IpcClient::send(
                        sock,
                        &IpcRequest::Scan {
                            root_id: Some(root.id),
                        },
                    )
                    .await;
                } else if mode != SyncMode::OnlineOnly {
                    let _ = IpcClient::send(
                        sock,
                        &IpcRequest::SyncNow {
                            root_id: Some(root.id),
                        },
                    )
                    .await;
                }
            }
            IpcResponse::Error { code, message } => {
                bail!("failed to register sync folder [{code}]: {message}");
            }
            _ => {}
        }
    }
    Ok(created_root_id)
}

async fn run_setup_offline(
    ctx: &SetupRuntimeContext<'_>,
    real_home: &RealUserHome,
    default_root: &Path,
    default_root_str: &str,
    args: &SetupCommandArgs,
) -> Result<Option<i64>> {
    let store = StateStore::open_in_app_paths_for_mode(ctx.paths, ctx.system_mode)?;
    let env = StartupEnvironment::from_host(ctx.paths.clone())?;
    store.set_machine_id(&env.machine_id)?;
    store.set_meta("default_sync_root_path", default_root_str)?;
    store.set_initialized(true)?;
    if ctx.max_upload_kbps.is_some()
        || ctx.max_download_kbps.is_some()
        || ctx.low_freq_interval_secs.is_some()
    {
        let mut cur = store.transfer_runtime_settings()?;
        if let Some(up) = ctx.max_upload_kbps {
            cur.max_upload_kbps = up;
        }
        if let Some(down) = ctx.max_download_kbps {
            cur.max_download_kbps = down;
        }
        if let Some(secs) = ctx.low_freq_interval_secs {
            cur.low_freq_scan_interval_secs = secs;
        }
        store.set_transfer_runtime_settings(&cur)?;
    }
    if args.enable_autostart && !ctx.headless_mode && !ctx.system_mode {
        if let Some(ref exec_path) = env.current_exec {
            let _ = set_autostart_enabled(&store, real_home, exec_path, true);
        }
    }
    let mut created_root_id = None;
    if let Some(ref box_fid) = args.sync_box_folder_id {
        let target_local = args
            .sync_local_path
            .clone()
            .unwrap_or_else(|| default_root.to_path_buf());
        let mode: SyncMode = args.mode.into();
        if mode == SyncMode::OnlineOnly && !probe_fuse_available() {
            bail!(
                "{}",
                openboxsync_core::startup::online_only_unavailable_message()
            );
        }
        let folder_name = match args.sync_name.clone() {
            Some(n) => n,
            None => {
                fetch_box_folder_name_or_fallback(
                    ctx.paths,
                    ctx.api_base_url,
                    ctx.upload_base_url,
                    box_fid,
                    &target_local,
                )
                .await
            }
        };
        let root = initialize_sync_root(
            &store,
            &env.mount_table,
            box_fid,
            &folder_name,
            mode,
            &target_local,
            None,
        )?;
        created_root_id = Some(root.id);
    }
    Ok(created_root_id)
}

pub async fn run_setup_command(ctx: SetupRuntimeContext<'_>, args: SetupCommandArgs) -> Result<()> {
    ctx.paths.ensure_dirs_for_mode(ctx.system_mode)?;

    if let Some(prov) = args.provider {
        run_auth_test_command(
            ctx.paths,
            ctx.system_mode,
            ctx.headless_mode,
            AuthTestCommandArgs {
                provider: prov,
                cloud_preset: args.cloud_preset,
                login: args.login,
                manual_code: args.manual_code,
                auth_code: args.auth_code.clone(),
                refresh: false,
                client_id: args.client_id.clone(),
                client_secret: args.client_secret.clone(),
                redirect_uri: None,
                subject_type: args.subject_type,
                subject_id: args.subject_id.clone(),
                jwt_config: args.jwt_config.clone(),
                as_user: args.as_user.clone(),
                token_url: args.token_url.clone(),
                box_bin: PathBuf::from("box"),
                api_base_url: ctx.api_base_url.to_string(),
                json: false,
            },
        )
        .await?;
    }

    let real_home = RealUserHome::resolve()?;
    if (ctx.headless_mode || ctx.system_mode) && !is_alert_email_verified_in_paths(ctx.paths) {
        let suggested =
            crate::cli_alerts::probe_suggested_box_email(ctx.paths, ctx.api_base_url).await;
        let suggest_note = suggested
            .as_deref()
            .map(|e| format!(" Suggested recipient from your Box account: {e}."))
            .unwrap_or_default();
        bail!(
            "Headless/server setup requires a verified alert email before completing initialization so unattended sync failures never go unnoticed.{suggest_note} Configure and verify an alert email first:\n  1. openboxsync alerts setup --to <EMAIL> --transport <smtp|http|sendmail> ... --send-code\n  2. openboxsync alerts verify <6-DIGIT-CODE>"
        );
    }
    let default_root = args
        .default_root
        .clone()
        .unwrap_or_else(|| real_home.default_sync_root());
    let default_root_str = default_root.to_string_lossy().into_owned();

    let sock = ctx.paths.socket_path();
    let created_root_id = if is_socket_alive(&sock).await {
        run_setup_online(&ctx, &sock, &default_root, &default_root_str, &args).await?
    } else {
        run_setup_offline(&ctx, &real_home, &default_root, &default_root_str, &args).await?
    };

    let mut service_status: Option<ServiceStatusDto> = None;
    if args.install_service {
        let store = StateStore::open_in_app_paths_for_mode(ctx.paths, ctx.system_mode)?;
        let exec_path = resolve_current_executable()?;
        let rt = store.transfer_runtime_settings()?;
        let spec = SystemdServiceSpec {
            exec_path,
            state_root: ctx.paths.root().to_path_buf(),
            log_format: LogFormat::Compact,
            max_upload_kbps: (rt.max_upload_kbps > 0).then_some(rt.max_upload_kbps),
            max_download_kbps: (rt.max_download_kbps > 0).then_some(rt.max_download_kbps),
            enable_watchdog: false,
            watchdog_interval_secs: DEFAULT_WATCHDOG_INTERVAL_SECS,
            prometheus_metrics_path: None,
        };
        service_status = Some(install_systemd_user_service(
            &store,
            &real_home,
            &spec,
            !args.no_systemctl,
            false,
        )?);
    }

    if args.json {
        let out = serde_json::json!({
            "initialized": true,
            "state_root": ctx.paths.root().display().to_string(),
            "default_root": default_root_str,
            "headless_mode": ctx.headless_mode,
            "system_mode": ctx.system_mode,
            "created_root_id": created_root_id,
            "service": service_status,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("OpenBoxSync setup completed.");
        println!("  State Root:   {}", ctx.paths.root().display());
        println!("  Default Root: {default_root_str}");
        if let Some(rid) = created_root_id {
            println!("  Synced Root:  #{rid}");
        }
        if let Some(ref svc) = service_status {
            println!("  Service Unit: {}", svc.unit_path);
            println!("  Linger Hint:  {}", svc.linger_hint);
        }
    }
    Ok(())
}
