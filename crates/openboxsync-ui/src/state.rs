use crate::ipc_bridge::DirPickTarget;
use crate::views::dir_picker::DirPickerModalState;
use openboxsync_core::auth::oauth2::{
    resolve_compile_time_default_credentials, sanitize_oauth_input, OAuth2ClientConfig,
    DEFAULT_REDIRECT_URI,
};
use openboxsync_core::auth::{
    explain_auth_error, AuthModeConfig, BoxCloudEndpoints, BoxCloudPreset, OAuthErrorHint,
};
use openboxsync_core::db::{ActivityEntry, SyncMode};
use openboxsync_core::ipc::{
    BoxFolderItemDto, BoxFolderListing, ConflictSummary, DaemonStatus, RootStatusSummary,
    SystemCheckInfo,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{is_path_inside, RecoveryIssue};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Setup,
    Folders,
    Conflicts,
    Recovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethodTab {
    NativeOAuth2,
    BoxCliBridge,
}

#[derive(Debug, Clone)]
pub enum FolderChildrenState {
    NotLoaded,
    Loading,
    Loaded {
        entries: Vec<BoxFolderItemDto>,
        next_marker: Option<String>,
        total_count: Option<u64>,
    },
    Error(String),
}

#[derive(Debug, Default, Clone)]
pub struct FolderNodeCache {
    nodes: HashMap<String, FolderChildrenState>,
}

impl FolderNodeCache {
    pub fn state_for(&self, folder_id: &str) -> &FolderChildrenState {
        self.nodes
            .get(folder_id)
            .unwrap_or(&FolderChildrenState::NotLoaded)
    }

    pub fn set_loading(&mut self, folder_id: &str) {
        if !matches!(
            self.nodes.get(folder_id),
            Some(FolderChildrenState::Loaded { .. })
        ) {
            self.nodes
                .insert(folder_id.to_string(), FolderChildrenState::Loading);
        }
    }

    pub fn apply_listing(&mut self, listing: BoxFolderListing, append: bool) {
        let folder_id = listing.folder_id.clone();
        if append {
            if let Some(FolderChildrenState::Loaded {
                entries,
                next_marker,
                total_count,
            }) = self.nodes.get_mut(&folder_id)
            {
                let mut seen: HashSet<String> = entries.iter().map(|e| e.id.clone()).collect();
                for item in listing.entries {
                    if seen.insert(item.id.clone()) {
                        entries.push(item);
                    }
                }
                *next_marker = listing.next_marker;
                if listing.total_count.is_some() {
                    *total_count = listing.total_count;
                }
                return;
            }
        }
        self.nodes.insert(
            folder_id,
            FolderChildrenState::Loaded {
                entries: listing.entries,
                next_marker: listing.next_marker,
                total_count: listing.total_count,
            },
        );
    }

    pub fn set_error(&mut self, folder_id: &str, err: String) {
        self.nodes
            .insert(folder_id.to_string(), FolderChildrenState::Error(err));
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
    }

    pub fn sync_root_assignments(&mut self, roots: &[RootStatusSummary]) {
        for state in self.nodes.values_mut() {
            if let FolderChildrenState::Loaded { entries, .. } = state {
                for entry in entries.iter_mut() {
                    if let Some(matched) = roots.iter().find(|r| r.box_folder_id == entry.id) {
                        entry.selected_root_id = Some(matched.id);
                        entry.sync_mode = Some(matched.sync_mode);
                    } else {
                        entry.selected_root_id = None;
                        entry.sync_mode = None;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct DirtyDeselectModal {
    pub root_id: i64,
    pub root_name: String,
    pub rel_path_prefix: Option<String>,
    pub dirty_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MoveRootModal {
    pub root_id: i64,
    pub root_name: String,
    pub current_path: String,
    pub new_path: String,
    pub as_override: bool,
    pub move_existing_files: bool,
}

#[derive(Debug, Clone)]
pub struct CustomSelectModal {
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub local_path: String,
    pub override_path: String,
    pub use_override: bool,
}

const MAX_CLI_OUTPUT_LINES: usize = 200;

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

pub struct UiAppState {
    pub paths: AppPaths,
    pub active_tab: ActiveTab,
    pub daemon_status: Option<DaemonStatus>,
    pub system_info: Option<SystemCheckInfo>,
    pub conflicts: Vec<ConflictSummary>,
    pub activity: Vec<ActivityEntry>,
    pub folder_cache: FolderNodeCache,
    pub expanded_folders: HashSet<String>,
    pub relink_inputs: HashMap<i64, String>,
    pub dirty_modal: Option<DirtyDeselectModal>,
    pub move_modal: Option<MoveRootModal>,
    pub custom_select_modal: Option<CustomSelectModal>,
    pub dir_picker_modal: Option<DirPickerModalState>,
    pub banner: Option<(bool, String)>,
    pub last_ipc_error: Option<String>,
    pub setup: SetupWizardState,
}

impl UiAppState {
    pub fn new(paths: AppPaths, initial_tab: ActiveTab) -> Self {
        let mut expanded = HashSet::new();
        expanded.insert("0".to_string());
        let setup = SetupWizardState::from_paths(&paths);
        Self {
            paths,
            active_tab: initial_tab,
            daemon_status: None,
            system_info: None,
            conflicts: Vec::new(),
            activity: Vec::new(),
            folder_cache: FolderNodeCache::default(),
            expanded_folders: expanded,
            relink_inputs: HashMap::new(),
            dirty_modal: None,
            move_modal: None,
            custom_select_modal: None,
            dir_picker_modal: None,
            banner: None,
            last_ipc_error: None,
            setup,
        }
    }

    pub fn apply_picked_directory(&mut self, target: DirPickTarget, picked: PathBuf) {
        let s = picked.display().to_string();
        match target {
            DirPickTarget::SetupDefaultRoot => {
                self.setup.default_root_path = s;
            }
            DirPickTarget::MoveRootNewPath => {
                if let Some(ref mut modal) = self.move_modal {
                    modal.new_path = s;
                }
            }
            DirPickTarget::CustomSelectOverride => {
                if let Some(ref mut modal) = self.custom_select_modal {
                    modal.override_path = s;
                }
            }
            DirPickTarget::RecoveryRelink(root_id) => {
                self.relink_inputs.insert(root_id, s);
            }
        }
    }

    pub fn open_fallback_dir_picker(&mut self, target: DirPickTarget, initial_dir: &Path) {
        let fallback_home = self
            .system_info
            .as_ref()
            .map(|s| PathBuf::from(&s.real_user_home));
        self.dir_picker_modal = Some(DirPickerModalState::open(
            target,
            initial_dir,
            fallback_home.as_deref(),
        ));
    }

    pub fn effective_default_sync_root(&self) -> String {
        if !self.setup.default_root_path.trim().is_empty() {
            return self.setup.default_root_path.trim().to_string();
        }
        if let Some(ref sys) = self.system_info {
            return sys.default_sync_root.clone();
        }
        "~/Box".to_string()
    }
}

pub fn format_bytes(bytes: i64) -> String {
    if bytes < 0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub fn validate_sync_path_not_in_state_root(
    candidate: &str,
    state_root: &Path,
) -> Result<(), String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return Err("Folder path cannot be empty.".to_string());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err("Please provide an absolute Linux path (e.g. /home/user/Box).".to_string());
    }
    if is_path_inside(path, state_root) {
        return Err(format!(
            "Sync data must NOT be placed inside the portable state directory ({}).",
            state_root.display()
        ));
    }
    Ok(())
}

pub fn describe_recovery_issue(issue: &RecoveryIssue) -> (&'static str, String) {
    match issue {
        RecoveryIssue::DbIntegrityFailed(lines) => (
            "SQLite Integrity Check Failed",
            format!("Database quick_check reported errors: {}", lines.join("; ")),
        ),
        RecoveryIssue::MachineIdChanged { stored, current } => (
            "New Machine Detected",
            format!(
                "Portable .AppImage.home moved from machine `{stored}` to `{current}`. \
                 Syncing is paused until you confirm this machine."
            ),
        ),
        RecoveryIssue::SyncRootMissing { root_id, path } => (
            "Sync Folder Missing",
            format!(
                "Sync root #{root_id} directory `{}` no longer exists on disk.",
                path.display()
            ),
        ),
        RecoveryIssue::SyncRootUnmounted {
            root_id,
            path,
            expected_mount_point,
        } => (
            "Drive / Mount Missing",
            format!(
                "Sync root #{root_id} at `{}` is not on expected mount `{}`. \
                 Reconnect the drive or relink the folder.",
                path.display(),
                expected_mount_point
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<unknown>".to_string())
            ),
        ),
        RecoveryIssue::RootMarkerMissing { root_id, path, .. } => (
            "Root Marker (.openboxsync-root) Missing",
            format!(
                "Sync root #{root_id} at `{}` is missing its `.openboxsync-root` (or legacy `.boxsync-root`) safety marker.",
                path.display()
            ),
        ),
        RecoveryIssue::RootMarkerCorrupted {
            root_id,
            path,
            detail,
        } => (
            "Root Marker Corrupted",
            format!(
                "Sync root #{root_id} at `{}` has an unreadable root marker: {detail}",
                path.display()
            ),
        ),
        RecoveryIssue::RootMarkerMismatch {
            root_id,
            path,
            expected_uuid,
            found_uuid,
        } => (
            "Root Marker UUID Mismatch",
            format!(
                "Sync root #{root_id} at `{}` marker UUID `{found_uuid}` does not match expected `{expected_uuid}`.",
                path.display()
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_validate_sync_path_rejects_state_root_and_relative_paths() {
        let state_root = Path::new("/opt/BoxSync-x86_64.AppImage.home");
        assert!(validate_sync_path_not_in_state_root("/home/alice/Box", state_root).is_ok());
        assert!(validate_sync_path_not_in_state_root(
            "/opt/BoxSync-x86_64.AppImage.home/Box",
            state_root
        )
        .is_err());
        assert!(validate_sync_path_not_in_state_root(
            "/opt/BoxSync-x86_64.AppImage.home",
            state_root
        )
        .is_err());
        assert!(validate_sync_path_not_in_state_root("Box", state_root).is_err());
        assert!(validate_sync_path_not_in_state_root("", state_root).is_err());
    }

    #[test]
    fn test_folder_node_cache_pagination_and_assignment_sync() {
        let mut cache = FolderNodeCache::default();
        assert!(matches!(
            cache.state_for("0"),
            FolderChildrenState::NotLoaded
        ));

        cache.set_loading("0");
        assert!(matches!(cache.state_for("0"), FolderChildrenState::Loading));

        cache.apply_listing(
            BoxFolderListing {
                folder_id: "0".to_string(),
                entries: vec![BoxFolderItemDto {
                    id: "10".to_string(),
                    name: "Docs".to_string(),
                    item_type: "folder".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: None,
                    sync_mode: None,
                }],
                next_marker: Some("m2".to_string()),
                total_count: Some(2),
            },
            false,
        );

        cache.apply_listing(
            BoxFolderListing {
                folder_id: "0".to_string(),
                entries: vec![
                    BoxFolderItemDto {
                        id: "10".to_string(),
                        name: "Docs".to_string(),
                        item_type: "folder".to_string(),
                        size: None,
                        modified_at: None,
                        selected_root_id: None,
                        sync_mode: None,
                    },
                    BoxFolderItemDto {
                        id: "20".to_string(),
                        name: "Datasets".to_string(),
                        item_type: "folder".to_string(),
                        size: None,
                        modified_at: None,
                        selected_root_id: None,
                        sync_mode: None,
                    },
                ],
                next_marker: None,
                total_count: Some(2),
            },
            true,
        );

        cache.sync_root_assignments(&[RootStatusSummary {
            id: 7,
            box_folder_id: "20".to_string(),
            name: "Datasets".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            effective_path: "/mnt/data/Datasets".to_string(),
            enabled: true,
            watched_by_inotify: false,
            tracked_items: 0,
            last_full_scan_at: None,
        }]);

        let FolderChildrenState::Loaded {
            entries,
            next_marker,
            ..
        } = cache.state_for("0")
        else {
            panic!("expected loaded state");
        };
        assert_eq!(entries.len(), 2);
        assert!(next_marker.is_none());
        assert_eq!(entries[1].selected_root_id, Some(7));
        assert_eq!(entries[1].sync_mode, Some(SyncMode::LowFreqClone));
    }

    #[test]
    fn test_format_bytes_and_describe_recovery_issue() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
        assert_eq!(format_bytes(8 * 1024 * 1024 * 1024), "8.00 GB");

        let (title, detail) = describe_recovery_issue(&RecoveryIssue::SyncRootMissing {
            root_id: 3,
            path: PathBuf::from("/mnt/usb/Box"),
        });
        assert!(title.contains("Missing"));
        assert!(detail.contains("/mnt/usb/Box"));
    }

    #[test]
    fn test_ui_app_state_defaults_and_folder_cache_errors() {
        let paths = AppPaths::from_root("/tmp/ui-test.home");
        let mut app = UiAppState::new(paths, ActiveTab::Setup);
        assert_eq!(app.effective_default_sync_root(), "~/Box");

        app.system_info = Some(SystemCheckInfo {
            state_root: "/tmp/ui-test.home".to_string(),
            real_user_home: "/home/alice".to_string(),
            default_sync_root: "/home/alice/Box".to_string(),
            machine_id: "m1".to_string(),
            inotify_max_user_watches: Some(500_000),
            is_portable_appimage: true,
            appimage_path: None,
            tray_watcher_available: true,
            fuse_available: true,
        });
        assert_eq!(app.effective_default_sync_root(), "/home/alice/Box");

        app.setup.default_root_path = "  /mnt/fast/Box  ".to_string();
        assert_eq!(app.effective_default_sync_root(), "/mnt/fast/Box");

        app.folder_cache.set_error("42", "rate limited".to_string());
        assert!(matches!(
            app.folder_cache.state_for("42"),
            FolderChildrenState::Error(ref msg) if msg == "rate limited"
        ));
        app.folder_cache.clear();
        assert!(matches!(
            app.folder_cache.state_for("42"),
            FolderChildrenState::NotLoaded
        ));

        let modal = DirtyDeselectModal {
            root_id: 1,
            root_name: "Box".to_string(),
            rel_path_prefix: Some("Archive".to_string()),
            dirty_paths: vec!["Archive/draft.txt".to_string()],
        };
        assert_eq!(modal.rel_path_prefix.as_deref(), Some("Archive"));

        assert!(!app.setup.enable_autostart);
        assert!(!app.setup.enable_desktop_shortcut);

        // Verify fallback picker & apply_picked_directory across all 4 targets
        app.move_modal = Some(MoveRootModal {
            root_id: 2,
            root_name: "Data".to_string(),
            current_path: "/old".to_string(),
            new_path: "/old".to_string(),
            as_override: true,
            move_existing_files: true,
        });
        app.custom_select_modal = Some(CustomSelectModal {
            box_folder_id: "55".to_string(),
            name: "Shared".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: "/home/alice/Box/Shared".to_string(),
            override_path: "/home/alice/Box/Shared".to_string(),
            use_override: true,
        });

        app.apply_picked_directory(
            DirPickTarget::SetupDefaultRoot,
            PathBuf::from("/home/alice/BoxNew"),
        );
        app.apply_picked_directory(
            DirPickTarget::MoveRootNewPath,
            PathBuf::from("/mnt/nvme/Data"),
        );
        app.apply_picked_directory(
            DirPickTarget::CustomSelectOverride,
            PathBuf::from("/mnt/ssd/Shared"),
        );
        app.apply_picked_directory(
            DirPickTarget::RecoveryRelink(9),
            PathBuf::from("/mnt/usb/Recovered"),
        );

        assert_eq!(app.setup.default_root_path, "/home/alice/BoxNew");
        assert_eq!(app.move_modal.as_ref().unwrap().new_path, "/mnt/nvme/Data");
        assert_eq!(
            app.custom_select_modal.as_ref().unwrap().override_path,
            "/mnt/ssd/Shared"
        );
        assert_eq!(
            app.relink_inputs.get(&9).map(String::as_str),
            Some("/mnt/usb/Recovered")
        );

        app.open_fallback_dir_picker(DirPickTarget::SetupDefaultRoot, Path::new("/nonexistent"));
        assert!(app.dir_picker_modal.is_some());
    }

    #[test]
    fn test_setup_wizard_state_presets_trimming_error_hints_and_disk_reload() {
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();

        let mut setup = SetupWizardState::from_paths(&paths);
        assert_eq!(setup.cloud_preset, BoxCloudPreset::Standard);
        assert!(setup.validate_custom_endpoints().is_ok());

        // Switch Standard -> GovCloud -> Custom (seeds GovCloud URLs)
        setup.apply_preset_selection(BoxCloudPreset::GovCloud);
        assert_eq!(
            setup.effective_endpoints().api_base_url,
            "https://api.box-gov.com"
        );
        setup.apply_preset_selection(BoxCloudPreset::Custom);
        assert_eq!(setup.custom_api_base_url, "https://api.box-gov.com");

        setup.custom_api_base_url = "ftp://bad.example.com".to_string();
        assert!(setup.validate_custom_endpoints().is_err());
        setup.custom_api_base_url = " \"https://api.ent.box.com/\" ".to_string();
        assert!(setup.validate_custom_endpoints().is_ok());

        setup.client_id = "  \"cid-trimmed\" \n".to_string();
        setup.client_secret = " 'sec-trimmed' ".to_string();
        setup.redirect_uri = " `http://127.0.0.1:53682/callback` ".to_string();
        setup.cli_bin = "   ".to_string();
        setup.trim_inputs_in_place();
        assert_eq!(setup.client_id, "cid-trimmed");
        assert_eq!(setup.client_secret, "sec-trimmed");
        assert_eq!(setup.redirect_uri, "http://127.0.0.1:53682/callback");
        assert_eq!(setup.cli_bin, "box");
        assert_eq!(setup.custom_api_base_url, "https://api.ent.box.com");

        // Error hints populate cleanly across all major Box OAuth failure modes
        setup.record_auth_error(
            "OAuth callback error `redirect_uri_mismatch`: Mismatched redirect URI".to_string(),
        );
        assert!(setup
            .last_auth_hint
            .as_ref()
            .is_some_and(|h| h.title.contains("Redirect URI Mismatch")));

        setup.record_auth_error(
            "token refresh failed (HTTP 400): invalid_client: Invalid credentials".to_string(),
        );
        assert!(setup
            .last_auth_hint
            .as_ref()
            .is_some_and(|h| h.title.contains("Invalid Client ID")));

        setup.record_auth_error(
            "OAuth callback error `unauthorized_client`: Disabled by your enterprise administrator"
                .to_string(),
        );
        assert!(setup
            .last_auth_hint
            .as_ref()
            .is_some_and(|h| h.title.contains("Enterprise Administrator")));

        setup.clear_auth_feedback();
        assert!(setup.last_auth_error.is_none());
        assert!(setup.last_auth_hint.is_none());

        // CLI output ring buffer caps at MAX_CLI_OUTPUT_LINES (200)
        for i in 0..210 {
            setup.push_cli_output_line(format!("line-{i}"));
        }
        assert_eq!(setup.cli_output_lines.len(), 200);
        assert_eq!(setup.cli_output_lines[0], "line-10");

        // Reload persisted GovCloud CLI configuration from disk
        OAuth2ClientConfig::with_preset("saved-cid", "saved-sec", None, BoxCloudPreset::GovCloud)
            .save(&paths.oauth_client_path())
            .unwrap();
        AuthModeConfig::cli(
            PathBuf::from("/opt/box/bin/box"),
            BoxCloudPreset::GovCloud,
            &BoxCloudPreset::GovCloud.endpoints(),
        )
        .save(&paths.auth_mode_path())
        .unwrap();

        let reloaded = SetupWizardState::from_paths(&paths);
        assert_eq!(reloaded.auth_tab, AuthMethodTab::BoxCliBridge);
        assert_eq!(reloaded.cloud_preset, BoxCloudPreset::GovCloud);
        assert_eq!(reloaded.client_id, "saved-cid");
        assert_eq!(reloaded.cli_bin, "/opt/box/bin/box");
    }
}
