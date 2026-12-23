//! Settings, setup wizard, hydration, ignore rules, alert email, ops tools, pacing, and activity forms.

use super::folders_cache::AuthMethodTab;
use openboxsync_core::alerts::{
    parse_report_time_hm, AlertEmailConfigureRequest, AlertEmailStatusDto, AlertIncidentDto,
    AlertTransportConfig, HttpEmailConfig, HttpEmailProvider, ReportWeekday, SendmailConfig,
    SmtpConfig, SmtpProviderPreset, SmtpSecurityMode, WeeklyReportSchedule,
    DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
};
use openboxsync_core::auth::box_cli::BoxCliVersionInfo;
use openboxsync_core::auth::oauth2::{
    resolve_compile_time_default_credentials, sanitize_oauth_input, OAuth2ClientConfig,
    DEFAULT_REDIRECT_URI,
};
use openboxsync_core::auth::{
    explain_auth_error, AuthModeConfig, BoxCloudEndpoints, BoxCloudPreset, OAuthErrorHint,
};
use openboxsync_core::db::{DEFAULT_HYDRATION_IDLE_EVICT_SECS, DEFAULT_HYDRATION_MAX_CACHE_BYTES};
use openboxsync_core::ipc::{
    ActivityHistoryFilter, ActivityHistorySnapshotDto, AppConfigSnapshot, ConfigImportDryRunReport,
    HydrationStatusDto, IgnorePathTestResultDto, IgnoreRulesSnapshotDto, NoisyFolderAdvisorDto,
    TransferSettingsDto,
};
use openboxsync_core::pacing::{
    parse_hhmm_minute, AdaptivePacingPolicy, BandwidthScheduleRule, ScheduleDays,
    DEFAULT_LOW_BATTERY_DOWNLOAD_KBPS, DEFAULT_LOW_BATTERY_THRESHOLD_PCT,
    DEFAULT_LOW_BATTERY_UPLOAD_KBPS, DEFAULT_METERED_DOWNLOAD_KBPS, DEFAULT_METERED_UPLOAD_KBPS,
    DEFAULT_ON_BATTERY_DOWNLOAD_KBPS, DEFAULT_ON_BATTERY_UPLOAD_KBPS, MAX_BANDWIDTH_SCHEDULE_RULES,
    MAX_LOW_BATTERY_THRESHOLD_PCT, MIN_LOW_BATTERY_THRESHOLD_PCT,
};
use openboxsync_core::paths::AppPaths;
use std::path::{Path, PathBuf};
use url::Url;

pub(super) const MAX_CLI_OUTPUT_LINES: usize = 200;

#[derive(Debug, Clone)]
pub struct SetupWizardState {
    pub step: usize,
    pub cloud_preset: BoxCloudPreset,
    pub custom_authorize_url: String,
    pub custom_token_url: String,
    pub custom_api_base_url: String,
    pub custom_upload_base_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub using_compile_time_defaults: bool,
    pub redirect_uri: String,
    pub redirect_copied: bool,
    pub port_check_status: Option<(bool, String)>,
    pub cli_bin: String,
    pub cli_probe_busy: bool,
    pub cli_version_probe: Option<Result<BoxCliVersionInfo, String>>,
    pub cli_output_lines: Vec<String>,
    pub auth_tab: AuthMethodTab,
    pub auth_busy: bool,
    pub login_in_flight: bool,
    pub auth_url_preview: Option<String>,
    pub last_auth_error: Option<String>,
    pub last_auth_hint: Option<OAuthErrorHint>,
    pub verified_user: Option<String>,
    pub verified_enterprise: Option<String>,
    pub default_root_path: String,
    pub default_root_initialized_from_sys: bool,
    pub enable_autostart: bool,
    pub enable_desktop_shortcut: bool,
    pub finishing: bool,
}

impl Default for SetupWizardState {
    fn default() -> Self {
        let std_eps = BoxCloudEndpoints::standard();
        let (client_id, client_secret, using_compile_time_defaults) =
            match resolve_compile_time_default_credentials() {
                Some((id, secret)) => (id, secret, true),
                None => (String::new(), String::new(), false),
            };
        Self {
            step: 0,
            cloud_preset: BoxCloudPreset::Standard,
            custom_authorize_url: std_eps.authorize_url,
            custom_token_url: std_eps.token_url,
            custom_api_base_url: std_eps.api_base_url,
            custom_upload_base_url: std_eps.upload_base_url,
            client_id,
            client_secret,
            using_compile_time_defaults,
            redirect_uri: DEFAULT_REDIRECT_URI.to_string(),
            redirect_copied: false,
            port_check_status: None,
            cli_bin: "box".to_string(),
            cli_probe_busy: false,
            cli_version_probe: None,
            cli_output_lines: Vec::new(),
            auth_tab: AuthMethodTab::NativeOAuth2,
            auth_busy: false,
            login_in_flight: false,
            auth_url_preview: None,
            last_auth_error: None,
            last_auth_hint: None,
            verified_user: None,
            verified_enterprise: None,
            default_root_path: String::new(),
            default_root_initialized_from_sys: false,
            enable_autostart: false,
            enable_desktop_shortcut: false,
            finishing: false,
        }
    }
}

impl SetupWizardState {
    pub fn from_paths(paths: &AppPaths) -> Self {
        let mut st = Self::default();

        if let Ok(cfg) = OAuth2ClientConfig::load(&paths.oauth_client_path()) {
            st.client_id = cfg.client_id.clone();
            st.client_secret = cfg.client_secret.clone();
            st.using_compile_time_defaults = false;
            st.redirect_uri = cfg.redirect_uri.clone();
            let eps = cfg.endpoints();
            st.cloud_preset = if cfg.cloud_preset == BoxCloudPreset::Standard {
                BoxCloudPreset::detect(&eps)
            } else {
                cfg.cloud_preset
            };
            st.custom_authorize_url = eps.authorize_url;
            st.custom_token_url = eps.token_url;
            st.custom_api_base_url = eps.api_base_url;
            st.custom_upload_base_url = eps.upload_base_url;
        }

        if let Ok(Some(mode_cfg)) = AuthModeConfig::load(&paths.auth_mode_path()) {
            if mode_cfg.mode.eq_ignore_ascii_case("cli") {
                st.auth_tab = AuthMethodTab::BoxCliBridge;
            }
            if let Some(bin) = mode_cfg.cli_bin {
                let s = bin.display().to_string();
                if !s.trim().is_empty() {
                    st.cli_bin = s;
                }
            }
            if mode_cfg.cloud_preset != BoxCloudPreset::Standard {
                st.cloud_preset = mode_cfg.cloud_preset;
            }
            if let Some(api) = mode_cfg.api_base_url.filter(|s| !s.trim().is_empty()) {
                st.custom_api_base_url = api;
            }
            if let Some(up) = mode_cfg.upload_base_url.filter(|s| !s.trim().is_empty()) {
                st.custom_upload_base_url = up;
            }
        }

        st
    }

    pub fn apply_preset_selection(&mut self, next: BoxCloudPreset) {
        if self.cloud_preset == next {
            return;
        }
        if next == BoxCloudPreset::Custom && self.cloud_preset != BoxCloudPreset::Custom {
            let seed = self.cloud_preset.endpoints();
            self.custom_authorize_url = seed.authorize_url;
            self.custom_token_url = seed.token_url;
            self.custom_api_base_url = seed.api_base_url;
            self.custom_upload_base_url = seed.upload_base_url;
        }
        self.cloud_preset = next;
    }

    pub fn effective_endpoints(&self) -> BoxCloudEndpoints {
        match self.cloud_preset {
            BoxCloudPreset::Standard | BoxCloudPreset::GovCloud => self.cloud_preset.endpoints(),
            BoxCloudPreset::Custom => BoxCloudEndpoints {
                authorize_url: self.custom_authorize_url.clone(),
                token_url: self.custom_token_url.clone(),
                api_base_url: self.custom_api_base_url.clone(),
                upload_base_url: self.custom_upload_base_url.clone(),
            }
            .normalized(),
        }
    }

    pub fn validate_custom_endpoints(&self) -> Result<(), String> {
        if self.cloud_preset != BoxCloudPreset::Custom {
            return Ok(());
        }
        let eps = self.effective_endpoints();
        let mut checks = vec![
            ("API Base URL", eps.api_base_url.as_str()),
            ("Upload Base URL", eps.upload_base_url.as_str()),
        ];
        if self.auth_tab == AuthMethodTab::NativeOAuth2 {
            checks.push(("Authorize URL", eps.authorize_url.as_str()));
            checks.push(("Token URL", eps.token_url.as_str()));
        }
        for (label, raw) in checks {
            let parsed = Url::parse(raw).map_err(|e| format!("Invalid {label} `{raw}`: {e}"))?;
            if parsed.scheme() != "https" && parsed.scheme() != "http" {
                return Err(format!(
                    "{label} `{raw}` must start with `https://` (or `http://` for local test servers)."
                ));
            }
        }
        Ok(())
    }

    pub fn sanitized_redirect_uri(&self) -> String {
        let s = sanitize_oauth_input(&self.redirect_uri);
        if s.is_empty() {
            DEFAULT_REDIRECT_URI.to_string()
        } else {
            s
        }
    }

    pub fn trim_inputs_in_place(&mut self) {
        self.client_id = sanitize_oauth_input(&self.client_id);
        self.client_secret = sanitize_oauth_input(&self.client_secret);
        self.redirect_uri = self.sanitized_redirect_uri();
        let cleaned_cli = sanitize_oauth_input(&self.cli_bin);
        self.cli_bin = if cleaned_cli.is_empty() {
            "box".to_string()
        } else {
            cleaned_cli
        };
        if self.cloud_preset == BoxCloudPreset::Custom {
            let eps = self.effective_endpoints();
            self.custom_authorize_url = eps.authorize_url;
            self.custom_token_url = eps.token_url;
            self.custom_api_base_url = eps.api_base_url;
            self.custom_upload_base_url = eps.upload_base_url;
        }
    }

    pub fn push_cli_output_line(&mut self, line: String) {
        if self.cli_output_lines.len() >= MAX_CLI_OUTPUT_LINES {
            self.cli_output_lines.remove(0);
        }
        self.cli_output_lines.push(line);
    }

    pub fn clear_auth_feedback(&mut self) {
        self.last_auth_error = None;
        self.last_auth_hint = None;
    }

    pub fn record_auth_error(&mut self, err: String) {
        self.last_auth_hint = explain_auth_error(&err, &self.redirect_uri);
        self.last_auth_error = Some(err);
    }
}

#[derive(Debug, Clone)]
pub struct HydrationUiForm {
    pub max_cache_mb_input: String,
    pub idle_evict_secs_input: String,
    pub cache_dir_input: String,
    pub limits_dirty: bool,
    pub cache_dir_dirty: bool,
}

impl HydrationUiForm {
    pub fn from_paths(paths: &AppPaths) -> Self {
        Self {
            max_cache_mb_input: (DEFAULT_HYDRATION_MAX_CACHE_BYTES / (1024 * 1024)).to_string(),
            idle_evict_secs_input: DEFAULT_HYDRATION_IDLE_EVICT_SECS.to_string(),
            cache_dir_input: paths.default_hydration_cache_dir().display().to_string(),
            limits_dirty: false,
            cache_dir_dirty: false,
        }
    }

    pub fn sync_from_dto(&mut self, dto: &HydrationStatusDto, force: bool) {
        if force || !self.limits_dirty {
            let mb = (dto.max_cache_bytes / (1024 * 1024)).max(1);
            self.max_cache_mb_input = mb.to_string();
            self.idle_evict_secs_input = dto.idle_evict_secs.to_string();
            self.limits_dirty = false;
        }
        if force || !self.cache_dir_dirty {
            self.cache_dir_input = dto.cache_dir.clone();
            self.cache_dir_dirty = false;
        }
    }

    pub fn parse_limits(&self) -> Result<(u64, u64), String> {
        let mb: u64 =
            self.max_cache_mb_input.trim().parse().map_err(|_| {
                "Max Cache Size must be a positive whole number of MiB.".to_string()
            })?;
        if mb < 16 {
            return Err("Max Cache Size must be at least 16 MiB.".to_string());
        }
        let max_bytes = mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| "Max Cache Size is too large.".to_string())?;
        let idle_secs: u64 =
            self.idle_evict_secs_input.trim().parse().map_err(|_| {
                "Idle Clean-Up Timeout must be a whole number of seconds.".to_string()
            })?;
        Ok((max_bytes, idle_secs))
    }

    pub fn set_preset_max_mb(&mut self, mb: u64) {
        self.max_cache_mb_input = mb.to_string();
        self.limits_dirty = true;
    }

    pub fn set_preset_idle_secs(&mut self, secs: u64) {
        self.idle_evict_secs_input = secs.to_string();
        self.limits_dirty = true;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IgnorePatternBuilderKind {
    #[default]
    Extension,
    FolderName,
    FileName,
    CustomGlob,
    KeepNegation,
}

impl IgnorePatternBuilderKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Extension => "File Extension",
            Self::FolderName => "Folder Name",
            Self::FileName => "Exact Filename",
            Self::CustomGlob => "Custom Wildcard",
            Self::KeepNegation => "Keep Exception (!)",
        }
    }

    pub fn hint_placeholder(self) -> &'static str {
        match self {
            Self::Extension => "e.g. pyc, tmp, or log",
            Self::FolderName => "e.g. __pycache__ or bin/Release",
            Self::FileName => "e.g. .env.local or Makefile.user",
            Self::CustomGlob => "e.g. *.ckpt or /Outputs/**/*.bin",
            Self::KeepNegation => "e.g. important.log or keep.tmp",
        }
    }
}

/// Formats a user's structured builder input into a canonical `.gitignore`-style pattern.
pub fn format_ignore_builder_pattern(
    kind: IgnorePatternBuilderKind,
    raw_input: &str,
) -> Option<String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    match kind {
        IgnorePatternBuilderKind::Extension => {
            let ext = trimmed.trim_start_matches("*.").trim_start_matches('.');
            if ext.is_empty() || ext.contains('/') {
                None
            } else {
                Some(format!("*.{ext}"))
            }
        }
        IgnorePatternBuilderKind::FolderName => {
            let folder = trimmed.trim_end_matches('/');
            if folder.is_empty() {
                None
            } else {
                Some(format!("{folder}/"))
            }
        }
        IgnorePatternBuilderKind::FileName | IgnorePatternBuilderKind::CustomGlob => {
            Some(trimmed.to_string())
        }
        IgnorePatternBuilderKind::KeepNegation => {
            let body = trimmed.trim_start_matches('!');
            if body.is_empty() {
                None
            } else {
                Some(format!("!{body}"))
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct IgnoreRulesUiState {
    pub snapshot: Option<IgnoreRulesSnapshotDto>,
    pub busy: bool,
    pub load_error: Option<String>,
    pub builder_kind: IgnorePatternBuilderKind,
    pub scope_root_id: Option<i64>,
    pub pattern_input: String,
    pub last_previewed_draft: Option<(Option<i64>, String)>,
    pub draft_preview_result: Option<IgnorePathTestResultDto>,
    pub draft_preview_in_flight: bool,
    pub draft_preview_error: Option<String>,
    pub test_sample_path: String,
    pub test_is_dir: bool,
    pub test_root_id: Option<i64>,
    pub last_tested_draft: Option<(Option<i64>, Option<String>)>,
    pub last_test_result: Option<IgnorePathTestResultDto>,
    pub test_in_flight: bool,
    pub test_error: Option<String>,
    pub advisor: Option<NoisyFolderAdvisorDto>,
    pub advisor_in_flight: bool,
    pub advisor_root_id: Option<i64>,
    pub advisor_expanded: bool,
    pub scroll_to_advisor: bool,
    pub boxignore_editor_root_id: Option<i64>,
    pub boxignore_editor_text: String,
    pub boxignore_editor_dirty: bool,
}

impl IgnoreRulesUiState {
    pub fn apply_snapshot(&mut self, snap: IgnoreRulesSnapshotDto) {
        self.load_error = None;
        let has_root = |rid: i64| snap.per_root_rules.iter().any(|r| r.root_id == rid);
        if self.scope_root_id.is_some_and(|rid| !has_root(rid)) {
            self.scope_root_id = None;
        }
        if self.test_root_id.is_some_and(|rid| !has_root(rid)) {
            self.test_root_id = None;
        }
        if self.advisor_root_id.is_some_and(|rid| !has_root(rid)) {
            self.advisor_root_id = None;
        }
        if self
            .boxignore_editor_root_id
            .is_some_and(|rid| !has_root(rid))
        {
            self.boxignore_editor_root_id = None;
            self.boxignore_editor_text.clear();
            self.boxignore_editor_dirty = false;
        }
        if let Some(ed_rid) = self.boxignore_editor_root_id {
            if let Some(root_dto) = snap.per_root_rules.iter().find(|r| r.root_id == ed_rid) {
                let remote_text = root_dto.root_boxignore_content.clone().unwrap_or_default();
                if !self.boxignore_editor_dirty {
                    self.boxignore_editor_text = remote_text;
                } else if self.boxignore_editor_text == remote_text {
                    self.boxignore_editor_dirty = false;
                }
            }
        }
        self.snapshot = Some(snap);
    }

    pub fn clear_draft(&mut self) {
        self.pattern_input.clear();
        self.last_previewed_draft = None;
        self.draft_preview_result = None;
        self.draft_preview_error = None;
        self.draft_preview_in_flight = false;
    }

    pub fn formatted_draft_pattern(&self) -> Option<String> {
        format_ignore_builder_pattern(self.builder_kind, &self.pattern_input)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertTransportUiTab {
    #[default]
    Smtp,
    HttpApi,
    Sendmail,
}

#[derive(Debug, Clone)]
pub struct AlertEmailUiState {
    pub status: Option<AlertEmailStatusDto>,
    pub incidents: Vec<AlertIncidentDto>,
    pub loading: bool,
    pub loaded_once: bool,
    pub busy: bool,
    pub expanded_in_setup: bool,
    pub form_initialized: bool,
    pub enabled: bool,
    pub recipients_input: String,
    pub from_address_input: String,
    pub from_name_input: String,
    pub transport_tab: AlertTransportUiTab,
    pub smtp_preset: SmtpProviderPreset,
    pub smtp_host: String,
    pub smtp_port: String,
    pub smtp_security: SmtpSecurityMode,
    pub smtp_username: String,
    pub smtp_password: String,
    pub http_provider: HttpEmailProvider,
    pub http_endpoint_url: String,
    pub http_api_key: String,
    pub http_auth_header_name: String,
    pub http_auth_header_value: String,
    pub sendmail_binary_path: String,
    pub reminder_hours_input: String,
    pub digest_hour_input: String,
    pub send_resolved_emails: bool,
    pub weekly_report_enabled: bool,
    pub weekly_report_weekday: ReportWeekday,
    pub weekly_report_time_input: String,
    pub verify_code_input: String,
    pub feedback: Option<(bool, String)>,
}

impl Default for AlertEmailUiState {
    fn default() -> Self {
        let (def_host, def_port, def_sec) = SmtpProviderPreset::Gmail.default_host_port_security();
        Self {
            status: None,
            incidents: Vec::new(),
            loading: false,
            loaded_once: false,
            busy: false,
            expanded_in_setup: false,
            form_initialized: false,
            enabled: true,
            recipients_input: String::new(),
            from_address_input: String::new(),
            from_name_input: "OpenBoxSync Alerts".to_string(),
            transport_tab: AlertTransportUiTab::Smtp,
            smtp_preset: SmtpProviderPreset::Gmail,
            smtp_host: def_host.to_string(),
            smtp_port: def_port.to_string(),
            smtp_security: def_sec,
            smtp_username: String::new(),
            smtp_password: String::new(),
            http_provider: HttpEmailProvider::Resend,
            http_endpoint_url: String::new(),
            http_api_key: String::new(),
            http_auth_header_name: String::new(),
            http_auth_header_value: String::new(),
            sendmail_binary_path: String::new(),
            reminder_hours_input: "24".to_string(),
            digest_hour_input: String::new(),
            send_resolved_emails: true,
            weekly_report_enabled: true,
            weekly_report_weekday: ReportWeekday::Monday,
            weekly_report_time_input: "07:00".to_string(),
            verify_code_input: String::new(),
            feedback: None,
        }
    }
}

impl AlertEmailUiState {
    pub fn apply_loaded_status(&mut self, dto: AlertEmailStatusDto, force_sync_form: bool) {
        let should_fill = force_sync_form || !self.form_initialized;
        if should_fill {
            self.form_initialized = true;
            if dto.configured {
                self.enabled = dto.enabled;
                self.recipients_input = dto.recipients.join(", ");
                self.from_address_input = dto.from_address.clone().unwrap_or_default();
                self.from_name_input = dto
                    .from_name
                    .clone()
                    .unwrap_or_else(|| "OpenBoxSync Alerts".to_string());
                match dto.transport_kind.as_deref() {
                    Some("http_api") => {
                        self.transport_tab = AlertTransportUiTab::HttpApi;
                        if let Some(p) = dto.http_provider {
                            self.http_provider = p;
                        }
                        self.http_endpoint_url = dto.http_endpoint_url.clone().unwrap_or_default();
                        self.http_auth_header_name =
                            dto.http_auth_header_name.clone().unwrap_or_default();
                    }
                    Some("sendmail") => {
                        self.transport_tab = AlertTransportUiTab::Sendmail;
                        self.sendmail_binary_path =
                            dto.sendmail_binary_path.clone().unwrap_or_default();
                    }
                    _ => {
                        self.transport_tab = AlertTransportUiTab::Smtp;
                        if let Some(p) = dto.smtp_preset {
                            self.smtp_preset = p;
                        }
                        if let Some(ref h) = dto.smtp_host {
                            self.smtp_host = h.clone();
                        }
                        if let Some(port) = dto.smtp_port {
                            self.smtp_port = port.to_string();
                        }
                        if let Some(sec) = dto.smtp_security {
                            self.smtp_security = sec;
                        }
                        self.smtp_username = dto.smtp_username.clone().unwrap_or_default();
                    }
                }
                let hours = (dto.reminder_interval_secs / 3600).max(1);
                self.reminder_hours_input = hours.to_string();
                self.digest_hour_input = dto
                    .preferred_digest_hour_local
                    .map(|h| h.to_string())
                    .unwrap_or_default();
                self.send_resolved_emails = dto.send_resolved_emails;
                self.weekly_report_enabled = dto.weekly_report.enabled;
                self.weekly_report_weekday = dto.weekly_report.weekday;
                self.weekly_report_time_input = dto.weekly_report.format_time_hm();
            } else if self.recipients_input.trim().is_empty() {
                if let Some(ref suggested) = dto.suggested_recipient_email {
                    self.recipients_input = suggested.clone();
                    if self.from_address_input.trim().is_empty() {
                        self.from_address_input = suggested.clone();
                    }
                    if self.smtp_username.trim().is_empty() {
                        self.smtp_username = suggested.clone();
                    }
                }
            }
        }
        self.status = Some(dto);
    }

    pub fn apply_smtp_preset(&mut self, preset: SmtpProviderPreset) {
        self.smtp_preset = preset;
        let (host, port, sec) = preset.default_host_port_security();
        if !host.is_empty() {
            self.smtp_host = host.to_string();
        }
        self.smtp_port = port.to_string();
        self.smtp_security = sec;
        if preset == SmtpProviderPreset::LocalRelay {
            self.smtp_username.clear();
            self.smtp_password.clear();
        }
    }

    pub fn build_weekly_report_schedule(&self) -> Result<WeeklyReportSchedule, String> {
        let (hour, minute) =
            parse_report_time_hm(&self.weekly_report_time_input).map_err(|e| e.to_string())?;
        Ok(WeeklyReportSchedule {
            enabled: self.weekly_report_enabled,
            weekday: self.weekly_report_weekday,
            hour,
            minute,
        })
    }

    pub fn build_configure_request(&self) -> Result<AlertEmailConfigureRequest, String> {
        let recipients: Vec<String> = self
            .recipients_input
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if recipients.is_empty() {
            return Err("Enter at least one recipient email address.".to_string());
        }
        let from_address = if self.from_address_input.trim().is_empty() {
            if !self.smtp_username.trim().is_empty() && self.smtp_username.contains('@') {
                self.smtp_username.trim().to_string()
            } else {
                recipients[0].clone()
            }
        } else {
            self.from_address_input.trim().to_string()
        };
        let reminder_hours = self
            .reminder_hours_input
            .trim()
            .parse::<u64>()
            .unwrap_or(24)
            .clamp(1, 168);
        let reminder_interval_secs = reminder_hours
            .checked_mul(3600)
            .unwrap_or(DEFAULT_ALERT_REMINDER_INTERVAL_SECS);
        let preferred_digest_hour_local = if self.digest_hour_input.trim().is_empty() {
            None
        } else {
            let h =
                self.digest_hour_input.trim().parse::<u8>().map_err(|_| {
                    "Preferred local digest hour must be a number 0..23.".to_string()
                })?;
            if h > 23 {
                return Err("Preferred local digest hour must be between 0 and 23.".to_string());
            }
            Some(h)
        };

        let transport = match self.transport_tab {
            AlertTransportUiTab::Smtp => {
                let port = self.smtp_port.trim().parse::<u16>().map_err(|_| {
                    "Enter a valid SMTP port (for example 465, 587, or 25).".to_string()
                })?;
                AlertTransportConfig::Smtp(SmtpConfig {
                    host: self.smtp_host.trim().to_string(),
                    port,
                    security: self.smtp_security,
                    preset: self.smtp_preset,
                    username: (!self.smtp_username.trim().is_empty())
                        .then(|| self.smtp_username.trim().to_string()),
                    password: (!self.smtp_password.is_empty()).then(|| self.smtp_password.clone()),
                })
            }
            AlertTransportUiTab::HttpApi => AlertTransportConfig::HttpApi(HttpEmailConfig {
                provider: self.http_provider,
                endpoint_url: (!self.http_endpoint_url.trim().is_empty())
                    .then(|| self.http_endpoint_url.trim().to_string()),
                api_key: (!self.http_api_key.trim().is_empty())
                    .then(|| self.http_api_key.trim().to_string()),
                auth_header_name: (!self.http_auth_header_name.trim().is_empty())
                    .then(|| self.http_auth_header_name.trim().to_string()),
                auth_header_value: (!self.http_auth_header_value.is_empty())
                    .then(|| self.http_auth_header_value.clone()),
            }),
            AlertTransportUiTab::Sendmail => AlertTransportConfig::Sendmail(SendmailConfig {
                binary_path: (!self.sendmail_binary_path.trim().is_empty())
                    .then(|| self.sendmail_binary_path.trim().to_string()),
            }),
        };

        let weekly_report = self.build_weekly_report_schedule()?;

        Ok(AlertEmailConfigureRequest {
            enabled: self.enabled,
            recipients,
            from_address,
            from_name: (!self.from_name_input.trim().is_empty())
                .then(|| self.from_name_input.trim().to_string()),
            transport,
            reminder_interval_secs,
            preferred_digest_hour_local,
            send_resolved_emails: self.send_resolved_emails,
            weekly_report: Some(weekly_report),
        })
    }
}

/// UI state for Settings → Export / Import Profile & Export Diagnostic Report cards.
#[derive(Debug, Clone)]
pub struct OpsToolsUiState {
    pub profile_export_path: String,
    pub profile_import_path: String,
    pub profile_import_include_roots: bool,
    pub profile_busy: bool,
    pub profile_dry_run_preview: Option<(String, AppConfigSnapshot, ConfigImportDryRunReport)>,
    pub profile_feedback: Option<(bool, String)>,
    pub diag_export_path: String,
    pub diag_include_perf: bool,
    pub diag_busy: bool,
    pub diag_feedback: Option<(bool, String)>,
}

impl OpsToolsUiState {
    pub fn with_default_dir(base_dir: Option<&Path>) -> Self {
        let dir = base_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let default_profile = dir.join("openboxsync-profile.json").display().to_string();
        let default_diag = dir
            .join("openboxsync-diagnostics.zip")
            .display()
            .to_string();
        Self {
            profile_export_path: default_profile.clone(),
            profile_import_path: default_profile,
            profile_import_include_roots: true,
            profile_busy: false,
            profile_dry_run_preview: None,
            profile_feedback: None,
            diag_export_path: default_diag,
            diag_include_perf: false,
            diag_busy: false,
            diag_feedback: None,
        }
    }
}

/// UI state for the Speed, Schedules & Power settings card.
#[derive(Debug, Clone)]
pub struct TransferPacingUiState {
    pub initialized: bool,
    pub dirty: bool,
    pub busy: bool,
    pub base_upload_kbps_input: String,
    pub base_download_kbps_input: String,
    pub policy: AdaptivePacingPolicy,
    pub metered_up_input: String,
    pub metered_down_input: String,
    pub on_battery_up_input: String,
    pub on_battery_down_input: String,
    pub low_battery_pct_input: String,
    pub low_battery_up_input: String,
    pub low_battery_down_input: String,
    pub new_rule_label: String,
    pub new_rule_days: ScheduleDays,
    pub new_rule_start: String,
    pub new_rule_end: String,
    pub new_rule_up_kbps: String,
    pub new_rule_down_kbps: String,
    pub new_rule_pause: bool,
    pub feedback: Option<(bool, String)>,
}

impl Default for TransferPacingUiState {
    fn default() -> Self {
        Self {
            initialized: false,
            dirty: false,
            busy: false,
            base_upload_kbps_input: "0".to_string(),
            base_download_kbps_input: "0".to_string(),
            policy: AdaptivePacingPolicy::default(),
            metered_up_input: DEFAULT_METERED_UPLOAD_KBPS.to_string(),
            metered_down_input: DEFAULT_METERED_DOWNLOAD_KBPS.to_string(),
            on_battery_up_input: DEFAULT_ON_BATTERY_UPLOAD_KBPS.to_string(),
            on_battery_down_input: DEFAULT_ON_BATTERY_DOWNLOAD_KBPS.to_string(),
            low_battery_pct_input: DEFAULT_LOW_BATTERY_THRESHOLD_PCT.to_string(),
            low_battery_up_input: DEFAULT_LOW_BATTERY_UPLOAD_KBPS.to_string(),
            low_battery_down_input: DEFAULT_LOW_BATTERY_DOWNLOAD_KBPS.to_string(),
            new_rule_label: String::new(),
            new_rule_days: ScheduleDays::Weekdays,
            new_rule_start: "08:00".to_string(),
            new_rule_end: "18:00".to_string(),
            new_rule_up_kbps: "500".to_string(),
            new_rule_down_kbps: "1000".to_string(),
            new_rule_pause: false,
            feedback: None,
        }
    }
}

impl TransferPacingUiState {
    /// Syncs form inputs from a live [`TransferSettingsDto`] without clobbering unsaved user
    /// edits unless `force` is `true` (e.g. Discard Changes or post-save confirmation).
    pub fn sync_from_dto(&mut self, dto: &TransferSettingsDto, force: bool) {
        if self.initialized && !force && (self.dirty || self.busy) {
            return;
        }
        self.initialized = true;
        self.dirty = false;
        self.base_upload_kbps_input = dto.max_upload_kbps.to_string();
        self.base_download_kbps_input = dto.max_download_kbps.to_string();
        self.policy = dto.pacing.clone();
        self.metered_up_input = dto.pacing.metered_upload_kbps.to_string();
        self.metered_down_input = dto.pacing.metered_download_kbps.to_string();
        self.on_battery_up_input = dto.pacing.on_battery_upload_kbps.to_string();
        self.on_battery_down_input = dto.pacing.on_battery_download_kbps.to_string();
        self.low_battery_pct_input = dto.pacing.low_battery_threshold_pct.to_string();
        self.low_battery_up_input = dto.pacing.low_battery_upload_kbps.to_string();
        self.low_battery_down_input = dto.pacing.low_battery_download_kbps.to_string();
    }

    pub fn add_work_hours_preset(&mut self) {
        if self.policy.schedule_rules.len() >= MAX_BANDWIDTH_SCHEDULE_RULES {
            self.feedback = Some((
                false,
                format!("You can add up to {MAX_BANDWIDTH_SCHEDULE_RULES} schedule windows."),
            ));
            return;
        }
        self.policy
            .schedule_rules
            .push(BandwidthScheduleRule::preset_work_hours(500, 1000));
        self.policy.schedule_enabled = true;
        self.dirty = true;
        self.feedback = None;
    }

    pub fn add_overnight_unlimited_preset(&mut self) {
        if self.policy.schedule_rules.len() >= MAX_BANDWIDTH_SCHEDULE_RULES {
            self.feedback = Some((
                false,
                format!("You can add up to {MAX_BANDWIDTH_SCHEDULE_RULES} schedule windows."),
            ));
            return;
        }
        self.policy
            .schedule_rules
            .push(BandwidthScheduleRule::preset_overnight_unlimited());
        self.policy.schedule_enabled = true;
        self.dirty = true;
        self.feedback = None;
    }

    pub fn remove_schedule_rule(&mut self, idx: usize) {
        if idx < self.policy.schedule_rules.len() {
            self.policy.schedule_rules.remove(idx);
            self.dirty = true;
        }
    }

    pub fn add_draft_schedule_rule(&mut self) -> Result<(), String> {
        if self.policy.schedule_rules.len() >= MAX_BANDWIDTH_SCHEDULE_RULES {
            return Err(format!(
                "You can add at most {MAX_BANDWIDTH_SCHEDULE_RULES} schedule windows."
            ));
        }
        let start_minute = parse_hhmm_minute(&self.new_rule_start, false)?;
        let end_minute = parse_hhmm_minute(&self.new_rule_end, true)?;
        let (max_upload_kbps, max_download_kbps) = if self.new_rule_pause {
            (0, 0)
        } else {
            let up = parse_u64_kbps(&self.new_rule_up_kbps, "Schedule upload limit")?;
            let down = parse_u64_kbps(&self.new_rule_down_kbps, "Schedule download limit")?;
            (up, down)
        };
        let rule = BandwidthScheduleRule {
            label: self.new_rule_label.trim().to_string(),
            enabled: true,
            days: self.new_rule_days,
            start_minute,
            end_minute,
            max_upload_kbps,
            max_download_kbps,
            pause_sync: self.new_rule_pause,
        };
        rule.validate()?;
        self.policy.schedule_rules.push(rule);
        self.policy.schedule_enabled = true;
        self.new_rule_label.clear();
        self.dirty = true;
        Ok(())
    }

    pub fn build_update_payload(&self) -> Result<(u64, u64, AdaptivePacingPolicy), String> {
        let base_up = parse_u64_kbps(&self.base_upload_kbps_input, "Default upload limit")?;
        let base_down = parse_u64_kbps(&self.base_download_kbps_input, "Default download limit")?;
        let metered_up = parse_u64_kbps(&self.metered_up_input, "Metered upload limit")?;
        let metered_down = parse_u64_kbps(&self.metered_down_input, "Metered download limit")?;
        let on_bat_up = parse_u64_kbps(&self.on_battery_up_input, "On-battery upload limit")?;
        let on_bat_down = parse_u64_kbps(&self.on_battery_down_input, "On-battery download limit")?;
        let low_bat_up = parse_u64_kbps(&self.low_battery_up_input, "Low-battery upload limit")?;
        let low_bat_down =
            parse_u64_kbps(&self.low_battery_down_input, "Low-battery download limit")?;

        let bat_pct_trimmed = self.low_battery_pct_input.trim();
        let bat_pct: u8 = bat_pct_trimmed.parse().map_err(|_| {
            format!(
                "Battery threshold must be a whole number between {MIN_LOW_BATTERY_THRESHOLD_PCT} and {MAX_LOW_BATTERY_THRESHOLD_PCT}."
            )
        })?;
        if !(MIN_LOW_BATTERY_THRESHOLD_PCT..=MAX_LOW_BATTERY_THRESHOLD_PCT).contains(&bat_pct) {
            return Err(format!(
                "Battery threshold must be between {MIN_LOW_BATTERY_THRESHOLD_PCT}% and {MAX_LOW_BATTERY_THRESHOLD_PCT}%."
            ));
        }

        let mut pol = self.policy.clone();
        pol.metered_upload_kbps = metered_up;
        pol.metered_download_kbps = metered_down;
        pol.on_battery_upload_kbps = on_bat_up;
        pol.on_battery_download_kbps = on_bat_down;
        pol.low_battery_threshold_pct = bat_pct;
        pol.low_battery_upload_kbps = low_bat_up;
        pol.low_battery_download_kbps = low_bat_down;
        let normalized = pol.normalized()?;
        Ok((base_up, base_down, normalized))
    }
}

fn parse_u64_kbps(raw: &str, field_name: &str) -> Result<u64, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(0);
    }
    t.parse::<u64>()
        .map_err(|_| format!("{field_name} must be a whole number in KiB/s (0 for unlimited)."))
}

/// UI state for the upgraded searchable Activity & Errors dashboard.
#[derive(Debug, Clone, Default)]
pub struct ActivityDashboardUiState {
    pub filter: ActivityHistoryFilter,
    pub search: String,
    pub snapshot: Option<ActivityHistorySnapshotDto>,
    pub loading: bool,
    pub loaded_once: bool,
    pub retrying: bool,
    pub feedback: Option<(bool, String)>,
    pub last_queried_filter: ActivityHistoryFilter,
    pub last_queried_search: String,
}
