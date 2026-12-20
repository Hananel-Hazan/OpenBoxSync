//! Opt-in per-user Windows File Explorer cascading right-click menu (`HKCU\Software\Classes`)
//! mirroring OpenBoxSync's unified 6-item desktop context menu without admin privileges or
//! third-party Shell DLL injection.
//!
//! Native Windows File Explorer cloud status badges (cloud outline, green checkmark, solid green
//! pinned checkmark, sync arrows) are provided natively by the Windows Cloud Files API (`CfApi`)
//! placeholder/pin/in-sync states; this module manages the optional cascading right-click menu
//! and clean zero-leftover registry uninstallation.

use crate::paths::{AppPaths, RealUserHome};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Production per-user registry prefix (`HKCU\Software\Classes`) requiring zero admin elevation.
pub const DEFAULT_WINDOWS_EXPLORER_CLASSES_ROOT: &str = r"Software\Classes";

/// Explorer shell target scopes receiving the `OpenBoxSync` cascading menu.
pub const WINDOWS_EXPLORER_SCOPES: &[(&str, bool)] = &[
    ("*", false),
    ("Directory", false),
    (r"Directory\Background", true),
];

/// Win32 `ECF_SEPARATORBEFORE` (`0x20`) flag rendering a divider line before a submenu item.
pub const WINDOWS_CMD_FLAG_SEPARATOR_BEFORE: u32 = 0x20;

/// Single item inside the cascading `OpenBoxSync` Explorer right-click submenu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsExplorerMenuItem {
    pub key_name: String,
    pub label: String,
    pub command: String,
    pub separator_before: bool,
}

/// Complete serializable representation of all Windows Explorer context-menu registrations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsExplorerMenuManifest {
    pub version: u32,
    pub app_version: String,
    pub exec_path: String,
    pub state_root: String,
    pub classes_root: String,
    pub scopes: Vec<WindowsExplorerScopeSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsExplorerScopeSpec {
    pub scope: String,
    pub registry_key: String,
    pub items: Vec<WindowsExplorerMenuItem>,
}

fn quote_windows_reg_arg(raw: &str) -> String {
    let escaped = raw.replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn needs_explicit_home_arg(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> bool {
    let state_root = app_paths.root();
    if state_root == real_home.default_non_portable_state_root() {
        return false;
    }
    let mut portable_home_os = exec_path.as_os_str().to_os_string();
    portable_home_os.push(".home");
    Path::new(&portable_home_os) != state_root
}

fn build_windows_cli_prefix(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> String {
    let exe_q = quote_windows_reg_arg(&exec_path.to_string_lossy());
    if needs_explicit_home_arg(exec_path, app_paths, real_home) {
        let home_q = quote_windows_reg_arg(&app_paths.root().to_string_lossy());
        format!("{exe_q} --home {home_q}")
    } else {
        exe_q
    }
}

/// Builds the unified 8-item `OpenBoxSync` submenu entries for Windows Explorer files/folders
/// (`for_background = false` -> `"%1"`) or empty folder background (`for_background = true` -> `"%V"`).
pub fn build_windows_explorer_menu_items(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    for_background: bool,
) -> Vec<WindowsExplorerMenuItem> {
    let cli = build_windows_cli_prefix(exec_path, app_paths, real_home);
    let target = if for_background { "\"%V\"" } else { "\"%1\"" };

    vec![
        WindowsExplorerMenuItem {
            key_name: "01_CopyBoxLink".to_string(),
            label: "Copy Box Link".to_string(),
            command: format!("{cli} share-link --notify -- {target}"),
            separator_before: false,
        },
        WindowsExplorerMenuItem {
            key_name: "02_OpenOnBoxWeb".to_string(),
            label: "Open on Box Website".to_string(),
            command: format!("{cli} open-web --notify -- {target}"),
            separator_before: false,
        },
        WindowsExplorerMenuItem {
            key_name: "03_KeepOffline".to_string(),
            label: "Keep on This PC (Offline)".to_string(),
            command: format!("{cli} pin --notify -- {target}"),
            separator_before: true,
        },
        WindowsExplorerMenuItem {
            key_name: "04_MakeOnlineOnly".to_string(),
            label: "Keep Online-Only (0 B Here)".to_string(),
            command: format!("{cli} unpin --notify -- {target}"),
            separator_before: false,
        },
        WindowsExplorerMenuItem {
            key_name: "05_UnsyncFromPc".to_string(),
            label: "Unsync from This PC (Keep on Box)".to_string(),
            command: format!("{cli} unsync --notify -- {target}"),
            separator_before: false,
        },
        WindowsExplorerMenuItem {
            key_name: "06_ShowUnsyncedHere".to_string(),
            label: "Show Unsynced Box Folders Here...".to_string(),
            command: format!("{cli} --ui --cloud-here -- {target}"),
            separator_before: false,
        },
        WindowsExplorerMenuItem {
            key_name: "07_RefreshFromBox".to_string(),
            label: "Refresh from Box".to_string(),
            command: format!("{cli} refresh --notify -- {target}"),
            separator_before: true,
        },
        WindowsExplorerMenuItem {
            key_name: "08_OpenFoldersUi".to_string(),
            label: "Open OpenBoxSync Folders & Cache...".to_string(),
            command: format!("{cli} --ui --folders -- {target}"),
            separator_before: false,
        },
    ]
}

/// Builds the complete manifest describing all 3 HKCU Explorer scopes and 8 unified submenu items.
pub fn build_windows_explorer_menu_manifest(
    classes_root: &str,
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> WindowsExplorerMenuManifest {
    let clean_root = classes_root.trim_end_matches('\\');
    let scopes = WINDOWS_EXPLORER_SCOPES
        .iter()
        .map(|&(scope, for_bg)| WindowsExplorerScopeSpec {
            scope: scope.to_string(),
            registry_key: format!(r"HKCU\{clean_root}\{scope}\shell\OpenBoxSync"),
            items: build_windows_explorer_menu_items(exec_path, app_paths, real_home, for_bg),
        })
        .collect();

    WindowsExplorerMenuManifest {
        version: 2,
        app_version: crate::APP_VERSION.to_string(),
        exec_path: exec_path.to_string_lossy().into_owned(),
        state_root: app_paths.root().to_string_lossy().into_owned(),
        classes_root: clean_root.to_string(),
        scopes,
    }
}

#[cfg(windows)]
mod win_reg {
    use super::*;
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, REG_DWORD, REG_SZ,
    };
    use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};

    const WIN32_ERROR_PATH_NOT_FOUND: u32 = 3;

    fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    struct OwnedRegKey(HKEY);

    impl Drop for OwnedRegKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn create_hkcu_key(subkey: &str) -> io::Result<OwnedRegKey> {
        let wide = to_wide_null(subkey);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_WRITE | KEY_WOW64_64KEY,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if rc != 0 || hkey.is_null() {
            Err(io::Error::from_raw_os_error(rc as i32))
        } else {
            Ok(OwnedRegKey(hkey))
        }
    }

    fn set_reg_sz(hkey: HKEY, name: Option<&str>, value: &str) -> io::Result<()> {
        let name_w = name.map(to_wide_null);
        let val_w = to_wide_null(value);
        let byte_len = (val_w.len() * std::mem::size_of::<u16>()) as u32;
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                0,
                REG_SZ,
                val_w.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if rc != 0 {
            Err(io::Error::from_raw_os_error(rc as i32))
        } else {
            Ok(())
        }
    }

    fn set_reg_dword(hkey: HKEY, name: &str, value: u32) -> io::Result<()> {
        let name_w = to_wide_null(name);
        let bytes = value.to_le_bytes();
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if rc != 0 {
            Err(io::Error::from_raw_os_error(rc as i32))
        } else {
            Ok(())
        }
    }

    fn delete_hkcu_tree(subkey: &str) -> io::Result<bool> {
        let wide = to_wide_null(subkey);
        let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr()) };
        if rc == 0 {
            Ok(true)
        } else if rc == ERROR_FILE_NOT_FOUND || rc == WIN32_ERROR_PATH_NOT_FOUND {
            Ok(false)
        } else {
            Err(io::Error::from_raw_os_error(rc as i32))
        }
    }

    fn hkcu_key_exists(subkey: &str) -> bool {
        let wide = to_wide_null(subkey);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if rc == 0 && !hkey.is_null() {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            true
        } else {
            false
        }
    }

    /// Installs the cascading 6-item `OpenBoxSync` right-click submenu under `HKCU\{classes_root}`.
    pub fn install_windows_explorer_menu_at_root(
        classes_root: &str,
        exec_path: &Path,
        app_paths: &AppPaths,
        real_home: &RealUserHome,
        notify_shell: bool,
    ) -> io::Result<Vec<String>> {
        let manifest =
            build_windows_explorer_menu_manifest(classes_root, exec_path, app_paths, real_home);
        let icon_val = format!("{},0", exec_path.to_string_lossy());
        let clean_root = classes_root.trim_end_matches('\\');
        let mut written = Vec::new();

        for scope_spec in &manifest.scopes {
            let parent_subkey = format!(r"{clean_root}\{}\shell\OpenBoxSync", scope_spec.scope);
            // Replace cleanly so stale child verbs from older versions are never left behind.
            let _ = delete_hkcu_tree(&parent_subkey);

            let parent_key = create_hkcu_key(&parent_subkey)?;
            set_reg_sz(parent_key.0, Some("MUIVerb"), "OpenBoxSync")?;
            set_reg_sz(parent_key.0, Some("SubCommands"), "")?;
            set_reg_sz(parent_key.0, Some("Icon"), &icon_val)?;

            for item in &scope_spec.items {
                let item_subkey = format!(r"{parent_subkey}\shell\{}", item.key_name);
                let item_key = create_hkcu_key(&item_subkey)?;
                set_reg_sz(item_key.0, Some("MUIVerb"), &item.label)?;
                if item.separator_before {
                    set_reg_dword(
                        item_key.0,
                        "CommandFlags",
                        WINDOWS_CMD_FLAG_SEPARATOR_BEFORE,
                    )?;
                }
                let cmd_subkey = format!(r"{item_subkey}\command");
                let cmd_key = create_hkcu_key(&cmd_subkey)?;
                set_reg_sz(cmd_key.0, None, &item.command)?;
            }

            written.push(scope_spec.registry_key.clone());
        }

        if notify_shell {
            unsafe {
                SHChangeNotify(
                    SHCNE_ASSOCCHANGED as i32,
                    SHCNF_IDLIST,
                    ptr::null(),
                    ptr::null(),
                );
            }
        }
        Ok(written)
    }

    /// Cleanly removes all 3 `OpenBoxSync` Explorer menu registry trees under `HKCU\{classes_root}`.
    pub fn uninstall_windows_explorer_menu_at_root(
        classes_root: &str,
        notify_shell: bool,
    ) -> io::Result<Vec<String>> {
        let clean_root = classes_root.trim_end_matches('\\');
        let mut removed = Vec::new();
        for &(scope, _) in WINDOWS_EXPLORER_SCOPES {
            let parent_subkey = format!(r"{clean_root}\{scope}\shell\OpenBoxSync");
            if delete_hkcu_tree(&parent_subkey)? {
                removed.push(format!(r"HKCU\{parent_subkey}"));
            }
        }
        if notify_shell {
            unsafe {
                SHChangeNotify(
                    SHCNE_ASSOCCHANGED as i32,
                    SHCNF_IDLIST,
                    ptr::null(),
                    ptr::null(),
                );
            }
        }
        Ok(removed)
    }

    /// Queries whether all 3 `OpenBoxSync` Explorer menu registry trees exist under `HKCU\{classes_root}`.
    pub fn query_windows_explorer_menu_installed_at_root(
        classes_root: &str,
    ) -> (bool, Vec<String>) {
        let clean_root = classes_root.trim_end_matches('\\');
        let mut paths = Vec::new();
        let mut installed_count = 0usize;
        for &(scope, _) in WINDOWS_EXPLORER_SCOPES {
            let subkey = format!(r"{clean_root}\{scope}\shell\OpenBoxSync");
            if hkcu_key_exists(&subkey) {
                installed_count += 1;
            }
            paths.push(format!(r"HKCU\{subkey}"));
        }
        (installed_count == WINDOWS_EXPLORER_SCOPES.len(), paths)
    }

    /// Removes an entire custom HKCU test root cleanly (used by isolated Windows CI tests).
    pub fn delete_hkcu_test_root(root_subkey: &str) -> io::Result<()> {
        let _ = delete_hkcu_tree(root_subkey.trim_end_matches('\\'))?;
        Ok(())
    }
}

#[cfg(windows)]
pub use win_reg::{
    delete_hkcu_test_root, install_windows_explorer_menu_at_root,
    query_windows_explorer_menu_installed_at_root, uninstall_windows_explorer_menu_at_root,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_explorer_menu_manifest_has_unified_six_items_and_safe_quoting() {
        let real_home = RealUserHome::from_path(r"C:\Users\Jane Doe");
        let app_paths = AppPaths::from_root(r"C:\Portable Apps\OpenBoxSync\openboxsync.exe.home");
        let exec_path = Path::new(r"C:\Portable Apps\OpenBoxSync\openboxsync.exe");

        let manifest = build_windows_explorer_menu_manifest(
            DEFAULT_WINDOWS_EXPLORER_CLASSES_ROOT,
            exec_path,
            &app_paths,
            &real_home,
        );
        assert_eq!(manifest.scopes.len(), 3);
        assert_eq!(
            manifest.scopes[0].registry_key,
            r"HKCU\Software\Classes\*\shell\OpenBoxSync"
        );
        assert_eq!(
            manifest.scopes[1].registry_key,
            r"HKCU\Software\Classes\Directory\shell\OpenBoxSync"
        );
        assert_eq!(
            manifest.scopes[2].registry_key,
            r"HKCU\Software\Classes\Directory\Background\shell\OpenBoxSync"
        );

        let file_items = &manifest.scopes[0].items;
        assert_eq!(manifest.version, 2);
        assert_eq!(file_items.len(), 8);
        assert_eq!(file_items[0].label, "Copy Box Link");
        assert!(file_items[0]
            .command
            .ends_with(r#"share-link --notify -- "%1""#));
        assert!(
            !file_items[0].command.contains("--home"),
            "portable exe.home should omit redundant --home flag"
        );
        assert_eq!(file_items[1].label, "Open on Box Website");
        assert!(file_items[1]
            .command
            .ends_with(r#"open-web --notify -- "%1""#));
        assert_eq!(file_items[2].label, "Keep on This PC (Offline)");
        assert!(file_items[2].separator_before);
        assert!(file_items[2].command.ends_with(r#"pin --notify -- "%1""#));
        assert_eq!(file_items[3].label, "Keep Online-Only (0 B Here)");
        assert!(file_items[3].command.ends_with(r#"unpin --notify -- "%1""#));
        assert_eq!(file_items[4].label, "Unsync from This PC (Keep on Box)");
        assert!(file_items[4]
            .command
            .ends_with(r#"unsync --notify -- "%1""#));
        assert_eq!(file_items[5].label, "Show Unsynced Box Folders Here...");
        assert!(file_items[5]
            .command
            .ends_with(r#"--ui --cloud-here -- "%1""#));
        assert_eq!(file_items[6].label, "Refresh from Box");
        assert!(file_items[6].separator_before);
        assert!(file_items[6]
            .command
            .ends_with(r#"refresh --notify -- "%1""#));
        assert_eq!(file_items[7].label, "Open OpenBoxSync Folders & Cache...");
        assert!(file_items[7].command.ends_with(r#"--ui --folders -- "%1""#));

        // Background scope uses `%V`
        let bg_items = &manifest.scopes[2].items;
        assert_eq!(bg_items.len(), 8);
        assert!(bg_items[0]
            .command
            .ends_with(r#"share-link --notify -- "%V""#));
        assert!(bg_items[1]
            .command
            .ends_with(r#"open-web --notify -- "%V""#));
        assert!(bg_items[2].command.ends_with(r#"pin --notify -- "%V""#));
        assert!(bg_items[5]
            .command
            .ends_with(r#"--ui --cloud-here -- "%V""#));

        // Non-portable custom state root includes `--home "<state>"`
        let custom_paths = AppPaths::from_root(r"D:\Custom State\obs");
        let custom_items =
            build_windows_explorer_menu_items(exec_path, &custom_paths, &real_home, false);
        assert!(custom_items[0]
            .command
            .contains(r#"--home "D:\Custom State\obs""#));
    }
}
