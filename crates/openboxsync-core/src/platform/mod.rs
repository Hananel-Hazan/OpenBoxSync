pub mod fs_safety;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

pub use fs_safety::{
    apply_windows_extended_prefix_str, detect_portable_exe_home_dir, is_transient_lock_error,
    is_windows_sharing_or_lock_code, normalize_posix_rel_path, normalize_rel_path_slashes,
    rel_path_to_local_path, remove_dir_all_with_lock_retry, remove_file_with_lock_retry,
    rename_with_lock_retry, retry_on_lock_io, retry_on_lock_io_with, strip_windows_extended_prefix,
    strip_windows_extended_prefix_path, to_os_fs_path, validate_box_item_name,
    validate_windows_component_name, validate_windows_rel_path, windows_pipe_name_for_path,
    FileIdentity, WindowsNameViolation, ACTIVITY_CATEGORY_WINDOWS_NAME_INCOMPATIBLE,
    WINDOWS_EXTENDED_PATH_THRESHOLD,
};

/// Platform-appropriate binary name for the headless daemon (`openboxsync` / `openboxsync.exe`).
pub const fn daemon_binary_name() -> &'static str {
    #[cfg(windows)]
    {
        "openboxsync.exe"
    }
    #[cfg(not(windows))]
    {
        "openboxsync"
    }
}

/// Platform-appropriate binary name for the GUI helper (`openboxsync-ui` / `openboxsync-ui.exe`).
pub const fn ui_binary_name() -> &'static str {
    #[cfg(windows)]
    {
        "openboxsync-ui.exe"
    }
    #[cfg(not(windows))]
    {
        "openboxsync-ui"
    }
}
