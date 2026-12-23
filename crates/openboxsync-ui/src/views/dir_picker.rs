use crate::fonts::bidi_cached;
use crate::ipc_bridge::DirPickTarget;
use crate::state::{
    expand_tilde_ui_path_default, validate_hydration_cache_ui_path,
    validate_sync_path_not_in_state_root, UiAppState,
};
use crate::theme::throttled_activity_indicator;
use openboxsync_core::ipc::RootStatusSummary;
use openboxsync_core::paths::AppPaths;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

type AsyncDirListSlot = Arc<StdMutex<Option<(u64, PathBuf, Result<Vec<PathBuf>, String>, bool)>>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirPickerValidationKey {
    current_dir: PathBuf,
    path_input: String,
    roots_fingerprint: u64,
    state_root: PathBuf,
}

#[cfg(any(windows, test))]
fn windows_drive_root_from_env(system_drive: Option<&str>) -> PathBuf {
    let drive = system_drive
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("C:");
    let trimmed = drive.trim_end_matches(['\\', '/']);
    if trimmed.ends_with(':') {
        PathBuf::from(format!(r"{trimmed}\"))
    } else if trimmed.len() == 1 && trimmed.as_bytes()[0].is_ascii_alphabetic() {
        PathBuf::from(format!(r"{trimmed}:\"))
    } else {
        PathBuf::from(r"C:\")
    }
}

#[cfg(windows)]
fn windows_default_drive_root() -> PathBuf {
    let env_drive = std::env::var("SystemDrive").ok();
    windows_drive_root_from_env(env_drive.as_deref())
}

fn platform_default_root_dir() -> PathBuf {
    #[cfg(windows)]
    {
        windows_default_drive_root()
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/")
    }
}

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
    pub loading: bool,
    load_gen: u64,
    async_result: AsyncDirListSlot,
    validation_cache: Option<(DirPickerValidationKey, Result<PathBuf, String>)>,
    #[cfg(test)]
    validation_compute_count: usize,
}

fn read_directory_entries_sync(dir: &Path, show_hidden: bool) -> Result<Vec<PathBuf>, String> {
    let rd = fs::read_dir(dir).map_err(|err| format!("Cannot list `{}`: {err}", dir.display()))?;
    let mut dirs = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(name_str) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !show_hidden && name_str.starts_with('.') {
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
    Ok(dirs)
}

impl DirPickerModalState {
    #[cfg(test)]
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
            loading: false,
            load_gen: 0,
            async_result: Arc::new(StdMutex::new(None)),
            validation_cache: None,
            #[cfg(test)]
            validation_compute_count: 0,
        };
        state.refresh_entries();
        state
    }

    /// Opens the fallback picker and dispatches `fs::read_dir` on a background thread so the
    /// 60 FPS GUI frame never blocks on slow or remote filesystems.
    pub fn open_async(
        target: DirPickTarget,
        initial_dir: &Path,
        fallback_home: Option<&Path>,
        ctx: Option<egui::Context>,
    ) -> Self {
        let fallback_owned = fallback_home.map(Path::to_path_buf);
        let start = if initial_dir.as_os_str().is_empty() {
            fallback_owned.unwrap_or_else(platform_default_root_dir)
        } else {
            PathBuf::from(expand_tilde_ui_path_default(
                &initial_dir.display().to_string(),
            ))
        };
        let mut state = Self {
            target,
            path_input: start.display().to_string(),
            current_dir: start.clone(),
            entries: Vec::new(),
            show_hidden: false,
            new_folder_name: String::new(),
            last_error: None,
            loading: false,
            load_gen: 0,
            async_result: Arc::new(StdMutex::new(None)),
            validation_cache: None,
            #[cfg(test)]
            validation_compute_count: 0,
        };
        state.spawn_resolve_and_refresh_async(start, fallback_home.map(Path::to_path_buf), ctx);
        state
    }

    #[cfg(test)]
    pub fn refresh_entries(&mut self) {
        self.loading = false;
        match read_directory_entries_sync(&self.current_dir, self.show_hidden) {
            Ok(dirs) => {
                self.entries = dirs;
                self.last_error = None;
            }
            Err(err) => {
                self.entries.clear();
                self.last_error = Some(err);
            }
        }
    }

    pub fn refresh_entries_async(&mut self, ctx: Option<egui::Context>) {
        self.load_gen = self.load_gen.wrapping_add(1);
        let req_gen = self.load_gen;
        let dir = self.current_dir.clone();
        let show_hidden = self.show_hidden;
        let slot = Arc::clone(&self.async_result);
        self.loading = true;
        std::thread::spawn(move || {
            let res = read_directory_entries_sync(&dir, show_hidden);
            if let Ok(mut guard) = slot.lock() {
                *guard = Some((req_gen, dir, res, false));
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    fn spawn_resolve_and_refresh_async(
        &mut self,
        initial: PathBuf,
        fallback_home: Option<PathBuf>,
        ctx: Option<egui::Context>,
    ) {
        self.load_gen = self.load_gen.wrapping_add(1);
        let req_gen = self.load_gen;
        let show_hidden = self.show_hidden;
        let slot = Arc::clone(&self.async_result);
        self.loading = true;
        std::thread::spawn(move || {
            let resolved = resolve_existing_directory(&initial, fallback_home.as_deref());
            let res = read_directory_entries_sync(&resolved, show_hidden);
            if let Ok(mut guard) = slot.lock() {
                *guard = Some((req_gen, resolved, res, false));
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    pub fn poll_async_entries(&mut self) {
        let ready = self
            .async_result
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some((gen, resolved_dir, res, keep_entries_on_err)) = ready {
            if gen == self.load_gen {
                self.loading = false;
                match res {
                    Ok(dirs) => {
                        if self.current_dir != resolved_dir {
                            self.current_dir = resolved_dir;
                            self.path_input = self.current_dir.display().to_string();
                        }
                        self.entries = dirs;
                        self.last_error = None;
                    }
                    Err(err) => {
                        if !keep_entries_on_err {
                            if self.current_dir != resolved_dir {
                                self.current_dir = resolved_dir;
                                self.path_input = self.current_dir.display().to_string();
                            }
                            self.entries.clear();
                        }
                        self.last_error = Some(err);
                    }
                }
            }
        }
    }

    #[cfg(test)]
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

    pub fn navigate_to_async(&mut self, dir: &Path, ctx: egui::Context) {
        let expanded = expand_tilde_ui_path_default(&dir.display().to_string());
        if expanded.trim().is_empty() {
            self.last_error = Some("Directory path cannot be empty.".to_string());
            return;
        }
        let target = PathBuf::from(expanded);
        self.load_gen = self.load_gen.wrapping_add(1);
        let req_gen = self.load_gen;
        let show_hidden = self.show_hidden;
        let slot = Arc::clone(&self.async_result);
        self.loading = true;
        std::thread::spawn(move || {
            let res = if !target.is_dir() {
                Err(format!(
                    "`{}` is not an existing directory.",
                    target.display()
                ))
            } else {
                read_directory_entries_sync(&target, show_hidden)
            };
            if let Ok(mut guard) = slot.lock() {
                *guard = Some((req_gen, target, res, false));
            }
            ctx.request_repaint();
        });
    }

    #[cfg(test)]
    pub fn navigate_up(&mut self) {
        if let Some(parent) = self.current_dir.parent().map(Path::to_path_buf) {
            let _ = self.navigate_to(&parent);
        }
    }

    pub fn navigate_up_async(&mut self, ctx: egui::Context) {
        if let Some(parent) = self.current_dir.parent().map(Path::to_path_buf) {
            self.navigate_to_async(&parent, ctx);
        }
    }

    #[cfg(test)]
    pub fn set_show_hidden(&mut self, show_hidden: bool) {
        if self.show_hidden != show_hidden {
            self.show_hidden = show_hidden;
            self.refresh_entries();
        }
    }

    pub fn set_show_hidden_async(&mut self, show_hidden: bool, ctx: egui::Context) {
        if self.show_hidden != show_hidden {
            self.show_hidden = show_hidden;
            self.refresh_entries_async(Some(ctx));
        }
    }

    #[cfg(test)]
    pub fn create_subfolder(&mut self, state_root: &Path) -> Result<PathBuf, String> {
        self.create_subfolder_with_roots(state_root, &[])
    }

    #[cfg(test)]
    pub fn create_subfolder_with_roots(
        &mut self,
        state_root: &Path,
        roots: &[RootStatusSummary],
    ) -> Result<PathBuf, String> {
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
            self.validate_candidate_for_target(&target.display().to_string(), state_root, roots)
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

    /// Creates a new subfolder on a background thread and navigates into it without blocking the
    /// UI render thread on slow/network filesystems.
    pub fn create_subfolder_with_roots_async(
        &mut self,
        state_root: &Path,
        roots: &[RootStatusSummary],
        ctx: egui::Context,
    ) {
        let name = self.new_folder_name.trim();
        if name.is_empty() {
            self.last_error = Some("New folder name cannot be empty.".to_string());
            return;
        }
        if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
            self.last_error = Some(
                "Folder name must be a single directory name without path separators.".to_string(),
            );
            return;
        }

        let target = self.current_dir.join(name);
        if let Err(err) =
            self.validate_candidate_for_target(&target.display().to_string(), state_root, roots)
        {
            self.last_error = Some(err);
            return;
        }

        self.new_folder_name.clear();
        self.last_error = None;
        self.load_gen = self.load_gen.wrapping_add(1);
        let req_gen = self.load_gen;
        let show_hidden = self.show_hidden;
        let orig_dir = self.current_dir.clone();
        let slot = Arc::clone(&self.async_result);
        self.loading = true;
        std::thread::spawn(move || {
            let outcome = match fs::create_dir_all(&target) {
                Ok(()) => (
                    target.clone(),
                    read_directory_entries_sync(&target, show_hidden),
                    false,
                ),
                Err(e) => (
                    orig_dir,
                    Err(format!("Failed to create `{}`: {e}", target.display())),
                    true,
                ),
            };
            if let Ok(mut guard) = slot.lock() {
                *guard = Some((req_gen, outcome.0, outcome.1, outcome.2));
            }
            ctx.request_repaint();
        });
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
            expand_tilde_ui_path_default(raw)
        };
        self.validate_candidate_for_target(&candidate, state_root, roots)?;
        Ok(PathBuf::from(candidate))
    }

    pub fn selected_path_with_roots_cached(
        &mut self,
        state_root: &Path,
        roots: &[RootStatusSummary],
    ) -> Result<PathBuf, String> {
        let key = DirPickerValidationKey {
            current_dir: self.current_dir.clone(),
            path_input: self.path_input.clone(),
            roots_fingerprint: crate::state::compute_roots_validation_fingerprint(roots),
            state_root: state_root.to_path_buf(),
        };
        if let Some((ref cached_key, ref cached_res)) = self.validation_cache {
            if *cached_key == key {
                return cached_res.clone();
            }
        }
        #[cfg(test)]
        {
            self.validation_compute_count += 1;
        }
        let computed = self.selected_path_with_roots(state_root, roots);
        self.validation_cache = Some((key, computed.clone()));
        computed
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
    let default_root = platform_default_root_dir();
    if initial == default_root {
        return default_root;
    }
    if initial.parent().is_none() && !initial.as_os_str().is_empty() && initial.is_dir() {
        return initial.to_path_buf();
    }
    let mut cur = Some(initial);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() || p.parent().is_none() {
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
    default_root
}

pub fn render(ctx: &egui::Context, state: &mut UiAppState) {
    let Some(mut modal) = state.dir_picker_modal.clone() else {
        return;
    };
    modal.poll_async_entries();

    let palette = state.palette();
    let real_home_opt = state.real_user_home_path();
    let state_root = state.paths.root().to_path_buf();
    let roots_snapshot: Vec<RootStatusSummary> = state
        .daemon_status
        .as_ref()
        .map(|s| s.roots.clone())
        .unwrap_or_default();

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
                let can_up = modal.current_dir.parent().is_some() && !modal.loading;
                if ui.add_enabled(can_up, egui::Button::new("⬆ Up")).clicked() {
                    modal.navigate_up_async(ctx.clone());
                }
                if let Some(ref home) = real_home_opt {
                    if ui
                        .add_enabled(!modal.loading, egui::Button::new("🏠 Home"))
                        .clicked()
                    {
                        modal.navigate_to_async(home, ctx.clone());
                    }
                }
                let root_dir = platform_default_root_dir();
                let root_label = root_dir.display().to_string();
                if ui
                    .add_enabled(!modal.loading, egui::Button::new(root_label))
                    .clicked()
                {
                    modal.navigate_to_async(&root_dir, ctx.clone());
                }
                if ui
                    .add_enabled(!modal.loading, egui::Button::new("↻ Refresh"))
                    .clicked()
                {
                    modal.refresh_entries_async(Some(ctx.clone()));
                }
                let mut show_hidden = modal.show_hidden;
                if ui.checkbox(&mut show_hidden, "Show hidden").changed() {
                    modal.set_show_hidden_async(show_hidden, ctx.clone());
                }
            });

            ui.horizontal(|ui| {
                ui.label("Folder:");
                let resp =
                    ui.add(egui::TextEdit::singleline(&mut modal.path_input).desired_width(390.0));
                let enter_pressed =
                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui
                    .add_enabled(!modal.loading, egui::Button::new("Go"))
                    .clicked()
                    || (!modal.loading && enter_pressed)
                {
                    let target_dir = PathBuf::from(modal.path_input.trim());
                    modal.navigate_to_async(&target_dir, ctx.clone());
                }
            });

            ui.separator();

            if modal.loading {
                ui.horizontal(|ui| {
                    throttled_activity_indicator(ui, palette);
                    ui.label(egui::RichText::new("Listing folders...").color(palette.text_muted));
                });
            } else if modal.entries.is_empty() {
                ui.label(egui::RichText::new("(no subfolders)").color(palette.text_muted));
            } else {
                let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
                let total_entries = modal.entries.len();
                let mut navigate_target: Option<PathBuf> = None;
                egui::ScrollArea::vertical()
                    .id_salt("dir_picker_entries_scroll")
                    .max_height(220.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, row_h, total_entries, |ui, row_range| {
                        for sub in &modal.entries[row_range] {
                            let label =
                                sub.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                            if ui
                                .selectable_label(false, format!("📁 {}", bidi_cached(label)))
                                .clicked()
                            {
                                navigate_target = Some(sub.clone());
                            }
                        }
                    });
                if let Some(sub) = navigate_target {
                    modal.navigate_to_async(&sub, ctx.clone());
                }
            }

            ui.separator();
            ui.horizontal(|ui| {
                ui.label("New subfolder:");
                ui.add(egui::TextEdit::singleline(&mut modal.new_folder_name).desired_width(240.0));
                if ui
                    .add_enabled(!modal.loading, egui::Button::new("Create Folder"))
                    .clicked()
                {
                    modal.create_subfolder_with_roots_async(
                        &state_root,
                        &roots_snapshot,
                        ctx.clone(),
                    );
                }
            });

            let selection_check =
                modal.selected_path_with_roots_cached(&state_root, &roots_snapshot);
            if let Some(ref err) = modal.last_error {
                ui.colored_label(palette.danger, err);
            } else if let Err(ref err) = selection_check {
                ui.colored_label(palette.danger, err);
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !modal.loading && selection_check.is_ok(),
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
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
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

    #[test]
    fn test_dir_picker_validation_cache_reuses_result_and_invalidates_on_change() {
        let tmp = TempDir::new().unwrap();
        let state_root = tmp.path().join("state");
        let dir_a = tmp.path().join("dir_a");
        let dir_b = tmp.path().join("dir_b");
        fs::create_dir_all(&state_root).unwrap();
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        let mut picker =
            DirPickerModalState::open(DirPickTarget::SetupDefaultRoot, &dir_a, Some(&dir_a));
        assert_eq!(
            picker
                .selected_path_with_roots_cached(&state_root, &[])
                .unwrap(),
            dir_a
        );
        assert_eq!(picker.validation_compute_count, 1);

        // Same key: zero recomputation.
        assert_eq!(
            picker
                .selected_path_with_roots_cached(&state_root, &[])
                .unwrap(),
            dir_a
        );
        assert_eq!(picker.validation_compute_count, 1);

        // Changing path_input invalidates cache.
        picker.path_input = dir_b.display().to_string();
        assert_eq!(
            picker
                .selected_path_with_roots_cached(&state_root, &[])
                .unwrap(),
            dir_b
        );
        assert_eq!(picker.validation_compute_count, 2);

        // Changing state_root invalidates cache.
        let other_state = tmp.path().join("other_state");
        fs::create_dir_all(&other_state).unwrap();
        let _ = picker.selected_path_with_roots_cached(&other_state, &[]);
        assert_eq!(picker.validation_compute_count, 3);
    }

    #[test]
    fn test_windows_drive_root_from_env_formats_valid_absolute_drive_roots() {
        assert_eq!(
            windows_drive_root_from_env(Some("C:")),
            PathBuf::from(r"C:\")
        );
        assert_eq!(
            windows_drive_root_from_env(Some("D:\\")),
            PathBuf::from(r"D:\")
        );
        assert_eq!(
            windows_drive_root_from_env(Some("E")),
            PathBuf::from(r"E:\")
        );
        assert_eq!(windows_drive_root_from_env(None), PathBuf::from(r"C:\"));
        assert_eq!(windows_drive_root_from_env(Some("")), PathBuf::from(r"C:\"));
    }
}
