use crate::ipc_bridge::DirPickTarget;
use crate::views::dir_picker::DirPickerModalState;
use openboxsync_core::db::{ActivityEntry, SyncMode};
use openboxsync_core::ipc::{
    BoxFolderItemDto, BoxFolderListing, ConflictSummary, DaemonStatus, RootStatusSummary,
    SystemCheckInfo,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{is_path_inside, RecoveryIssue};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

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

#[derive(Debug, Clone)]
pub struct SetupWizardState {
    pub step: usize,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub cli_bin: String,
    pub auth_tab: AuthMethodTab,
    pub auth_busy: bool,
    pub oauth_login_in_flight: bool,
    pub auth_url_preview: Option<String>,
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
        Self {
            step: 0,
            client_id: String::new(),
            client_secret: String::new(),
            redirect_uri: "http://127.0.0.1:53682/callback".to_string(),
            cli_bin: "box".to_string(),
            auth_tab: AuthMethodTab::NativeOAuth2,
            auth_busy: false,
            oauth_login_in_flight: false,
            auth_url_preview: None,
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
            setup: SetupWizardState::default(),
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
        assert!(matches!(cache.state_for("0"), FolderChildrenState::NotLoaded));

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
}
