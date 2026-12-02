use crate::fonts::bidi_display;
use crate::ipc_bridge::DirPickTarget;
use crate::state::{
    validate_hydration_cache_ui_path, validate_sync_path_not_in_state_root, UiAppState,
};
use openboxsync_core::ipc::RootStatusSummary;
use openboxsync_core::paths::AppPaths;
use std::fs;
use std::path::{Path, PathBuf};

/// Pure-Rust, zero-dependency fallback directory picker state used when neither
/// `kdialog` nor `zenity` is available on the host desktop.
#[derive(Debug, Clone)]
pub struct DirPickerModalState {
    pub target: DirPickTarget,
    pub current_dir: PathBuf,
    pub path_input: String,
    pub entries: Vec<PathBuf>,
    pub show_hidden: bool,
    pub new_folder_name: String,
    pub last_error: Option<String>,
}

impl DirPickerModalState {
    pub fn open(target: DirPickTarget, initial_dir: &Path, fallback_home: Option<&Path>) -> Self {
        let start = resolve_existing_directory(initial_dir, fallback_home);
        let mut state = Self {
            target,
            path_input: start.display().to_string(),
            current_dir: start,
            entries: Vec::new(),
            show_hidden: false,
            new_folder_name: String::new(),
            last_error: None,
        };
        state.refresh_entries();
        state
    }

    pub fn refresh_entries(&mut self) {
        match fs::read_dir(&self.current_dir) {
            Ok(rd) => {
                let mut dirs = Vec::new();
                for entry in rd.flatten() {
                    let path = entry.path();
                    let Some(name_str) = entry.file_name().to_str().map(str::to_string) else {
                        continue;
                    };
                    if !self.show_hidden && name_str.starts_with('.') {
                        continue;
                    }
                    if fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
                        dirs.push(path);
                    }
                }
                dirs.sort_by(|a, b| {
                    let an = a
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let bn = b
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    an.cmp(&bn).then_with(|| a.cmp(b))
                });
                self.entries = dirs;
                self.last_error = None;
            }
            Err(err) => {
                self.entries.clear();
                self.last_error = Some(format!(
                    "Cannot list `{}`: {err}",
                    self.current_dir.display()
                ));
            }
        }
    }

    pub fn navigate_to(&mut self, dir: &Path) -> Result<(), String> {
        let trimmed = dir.as_os_str();
        if trimmed.is_empty() {
            let err = "Directory path cannot be empty.".to_string();
            self.last_error = Some(err.clone());
            return Err(err);
        }
        if !dir.is_dir() {
            let err = format!("`{}` is not an existing directory.", dir.display());
            self.last_error = Some(err.clone());
            return Err(err);
        }
        self.current_dir = dir.to_path_buf();
        self.path_input = self.current_dir.display().to_string();
        self.refresh_entries();
        Ok(())
    }

    pub fn navigate_up(&mut self) {
        if let Some(parent) = self.current_dir.parent().map(Path::to_path_buf) {
            let _ = self.navigate_to(&parent);
        }
    }

    pub fn set_show_hidden(&mut self, show_hidden: bool) {
        if self.show_hidden != show_hidden {
            self.show_hidden = show_hidden;
            self.refresh_entries();
        }
    }

    pub fn create_subfolder(&mut self, state_root: &Path) -> Result<PathBuf, String> {
        let name = self.new_folder_name.trim();
        if name.is_empty() {
            let err = "New folder name cannot be empty.".to_string();
            self.last_error = Some(err.clone());
            return Err(err);
        }
        if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
            let err =
                "Folder name must be a single directory name without path separators.".to_string();
            self.last_error = Some(err.clone());
            return Err(err);
        }

        let target = self.current_dir.join(name);
        if let Err(err) =
            self.validate_candidate_for_target(&target.display().to_string(), state_root, &[])
        {
            self.last_error = Some(err.clone());
            return Err(err);
        }

        fs::create_dir_all(&target).map_err(|e| {
            let msg = format!("Failed to create `{}`: {e}", target.display());
            self.last_error = Some(msg.clone());
            msg
        })?;

        self.new_folder_name.clear();
        let _ = self.navigate_to(&target);
        Ok(target)
    }

    #[cfg(test)]
    pub fn selected_path(&self, state_root: &Path) -> Result<PathBuf, String> {
        self.selected_path_with_roots(state_root, &[])
    }

    pub fn selected_path_with_roots(
        &self,
        state_root: &Path,
        roots: &[RootStatusSummary],
    ) -> Result<PathBuf, String> {
        let raw = self.path_input.trim();
        let candidate = if raw.is_empty() {
            self.current_dir.display().to_string()
        } else {
            raw.to_string()
        };
        self.validate_candidate_for_target(&candidate, state_root, roots)?;
        Ok(PathBuf::from(candidate))
    }

    fn validate_candidate_for_target(
        &self,
        candidate: &str,
        state_root: &Path,
        roots: &[RootStatusSummary],
    ) -> Result<(), String> {
        if self.target == DirPickTarget::HydrationCacheDir {
            let paths = AppPaths::from_root(state_root);
            validate_hydration_cache_ui_path(candidate, &paths, roots)
        } else {
            validate_sync_path_not_in_state_root(candidate, state_root)
        }
    }
}

fn resolve_existing_directory(initial: &Path, fallback_home: Option<&Path>) -> PathBuf {
    if initial == Path::new("/") {
        return PathBuf::from("/");
    }
    let mut cur = Some(initial);
    while let Some(p) = cur {
        if p == Path::new("/") || p.as_os_str().is_empty() {
            break;
        }
        if p.is_dir() {
            return p.to_path_buf();
        }
        cur = p.parent();
    }
    if let Some(home) = fallback_home.filter(|h| h.is_dir()) {
        return home.to_path_buf();
    }
    PathBuf::from("/")
}

pub fn render(ctx: &egui::Context, state: &mut UiAppState) {
    let Some(mut modal) = state.dir_picker_modal.clone() else {
        return;
    };

    let palette = state.palette();
    let real_home_opt = state
        .system_info
        .as_ref()
        .map(|s| PathBuf::from(&s.real_user_home));
    let state_root = state.paths.root().to_path_buf();

    let mut keep_open = true;
    let mut chosen: Option<(DirPickTarget, PathBuf)> = None;
    let mut cancelled = false;

    egui::Window::new("Choose Folder")
        .collapsible(false)
        .resizable(true)
        .default_width(540.0)
        .open(&mut keep_open)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                let can_up = modal.current_dir.parent().is_some();
                if ui.add_enabled(can_up, egui::Button::new("⬆ Up")).clicked() {
                    modal.navigate_up();
                }
                if let Some(ref home) = real_home_opt {
                    if ui.button("🏠 Home").clicked() {
                        let _ = modal.navigate_to(home);
                    }
                }
                if ui.button("/").clicked() {
                    let _ = modal.navigate_to(Path::new("/"));
                }
                if ui.button("↻ Refresh").clicked() {
                    modal.refresh_entries();
                }
                let mut show_hidden = modal.show_hidden;
                if ui.checkbox(&mut show_hidden, "Show hidden").changed() {
                    modal.set_show_hidden(show_hidden);
                }
            });

            ui.horizontal(|ui| {
                ui.label("Folder:");
                let resp =
                    ui.add(egui::TextEdit::singleline(&mut modal.path_input).desired_width(390.0));
                let enter_pressed =
                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.button("Go").clicked() || enter_pressed {
                    let target_dir = PathBuf::from(modal.path_input.trim());
                    let _ = modal.navigate_to(&target_dir);
                }
            });

            ui.separator();

            egui::ScrollArea::vertical()
                .max_height(220.0)
                .show(ui, |ui| {
                    if modal.entries.is_empty() {
                        ui.label(egui::RichText::new("(no subfolders)").color(palette.text_muted));
                    } else {
                        let snapshot = modal.entries.clone();
                        for sub in snapshot {
                            let label =
                                sub.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                            if ui
                                .selectable_label(false, format!("📁 {}", bidi_display(label)))
                                .clicked()
                            {
                                let _ = modal.navigate_to(&sub);
                            }
                        }
                    }
                });

            ui.separator();
            ui.horizontal(|ui| {
                ui.label("New subfolder:");
                ui.add(egui::TextEdit::singleline(&mut modal.new_folder_name).desired_width(240.0));
                if ui.button("Create Folder").clicked() {
                    let _ = modal.create_subfolder(&state_root);
                }
            });

            let roots_snapshot: Vec<RootStatusSummary> = state
                .daemon_status
                .as_ref()
                .map(|s| s.roots.clone())
                .unwrap_or_default();
            let selection_check = modal.selected_path_with_roots(&state_root, &roots_snapshot);
            if let Some(ref err) = modal.last_error {
                ui.colored_label(palette.danger, err);
            } else if let Err(ref err) = selection_check {
                ui.colored_label(palette.danger, err);
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        selection_check.is_ok(),
                        crate::theme::primary_button(palette, "Select This Folder"),
                    )
                    .clicked()
                {
                    if let Ok(picked) = selection_check {
                        chosen = Some((modal.target, picked));
                    }
                }
                if ui.button("Cancel").clicked() {
                    cancelled = true;
                }
            });
        });

    if let Some((target, picked)) = chosen {
        state.dir_picker_modal = None;
        state.apply_picked_directory(target, picked);
    } else if cancelled || !keep_open {
        state.dir_picker_modal = None;
    } else {
        state.dir_picker_modal = Some(modal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_dir_picker_fallback_resolves_missing_initial_path_and_filters_hidden() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("real-home");
        fs::create_dir_all(home.join("Documents")).unwrap();
        fs::create_dir_all(home.join("Projects")).unwrap();
        fs::create_dir_all(home.join(".secret")).unwrap();
        fs::write(home.join("plain_file.txt"), b"ignore files").unwrap();

        // Missing child (`home/Box`) resolves cleanly to existing parent `home`.
        let mut picker = DirPickerModalState::open(
            DirPickTarget::SetupDefaultRoot,
            &home.join("Box/NotCreatedYet"),
            Some(&home),
        );
        assert_eq!(picker.current_dir, home);
        assert_eq!(
            picker.entries,
            vec![home.join("Documents"), home.join("Projects")]
        );

        // Toggle hidden directories on
        picker.set_show_hidden(true);
        assert_eq!(
            picker.entries,
            vec![
                home.join(".secret"),
                home.join("Documents"),
                home.join("Projects")
            ]
        );
    }

    #[test]
    fn test_dir_picker_navigation_subfolder_creation_and_state_root_guard() {
        let tmp = TempDir::new().unwrap();
        let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
        fs::create_dir_all(&state_root).unwrap();
        let home = tmp.path().join("real-home");
        fs::create_dir_all(&home).unwrap();

        let mut picker = DirPickerModalState::open(
            DirPickTarget::MoveRootNewPath,
            Path::new("/nonexistent/deep/path"),
            Some(&home),
        );

        // Create a valid subfolder and verify navigation enters it
        picker.new_folder_name = "BoxArchive".to_string();
        let created = picker.create_subfolder(&state_root).unwrap();
        assert_eq!(created, home.join("BoxArchive"));
        assert!(created.is_dir());
        assert_eq!(picker.current_dir, created);
        assert_eq!(picker.selected_path(&state_root).unwrap(), created);

        // Navigate up returns to `home`
        picker.navigate_up();
        assert_eq!(picker.current_dir, home);

        // Reject path traversal names in `create_subfolder`
        picker.new_folder_name = "../escape".to_string();
        assert!(picker.create_subfolder(&state_root).is_err());

        // Reject selecting or creating folders inside `.AppImage.home` state_root
        picker.navigate_to(&state_root).unwrap();
        assert!(picker.selected_path(&state_root).is_err());
        picker.new_folder_name = "NestedBad".to_string();
        assert!(picker.create_subfolder(&state_root).is_err());
    }

    #[test]
    fn test_dir_picker_hydration_cache_target_allows_portable_default_and_blocks_sync_roots() {
        use openboxsync_core::db::SyncMode;

        let tmp = TempDir::new().unwrap();
        let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
        let default_cache = state_root.join("hydration-cache");
        fs::create_dir_all(&default_cache).unwrap();
        fs::create_dir_all(state_root.join("auth")).unwrap();
        let synced_box = tmp.path().join("real-home/Box");
        fs::create_dir_all(&synced_box).unwrap();

        let roots = vec![RootStatusSummary {
            id: 1,
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            effective_path: synced_box.display().to_string(),
            enabled: true,
            watched_by_inotify: false,
            tracked_items: 0,
            last_full_scan_at: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        }];

        let mut picker =
            DirPickerModalState::open(DirPickTarget::HydrationCacheDir, &default_cache, None);
        assert_eq!(
            picker
                .selected_path_with_roots(&state_root, &roots)
                .unwrap(),
            default_cache
        );

        // Reject `<state_root>` itself and `<state_root>/auth`
        picker.navigate_to(&state_root).unwrap();
        assert!(picker
            .selected_path_with_roots(&state_root, &roots)
            .is_err());
        picker.navigate_to(&state_root.join("auth")).unwrap();
        assert!(picker
            .selected_path_with_roots(&state_root, &roots)
            .is_err());

        // Reject synced Box root
        picker.navigate_to(&synced_box).unwrap();
        assert!(picker
            .selected_path_with_roots(&state_root, &roots)
            .is_err());
    }
}
