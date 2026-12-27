//! Startup invariants, root marker management, mount-table parsing, desktop/autostart
//! launchers, sync-root filesystem operations, and fail-closed startup validation.

pub mod desktop;
pub mod markers;
pub mod mounts;
pub mod root_ops;
pub mod validator;

#[cfg(test)]
mod tests;

pub use self::desktop::*;
pub use self::markers::*;
pub use self::mounts::*;
pub use self::root_ops::*;
pub use self::validator::*;

use crate::db::DbError;
use std::io;
use std::time::Duration;
use thiserror::Error;

pub const ROOT_MARKER_FILENAME: &str = ".openboxsync-root";
pub const LEGACY_ROOT_MARKER_FILENAME: &str = ".boxsync-root";
pub const FUSE_OPENBOXSYNC_FSTYPE: &str = "fuse.openboxsync";
pub const DEFAULT_STALE_BOXPART_AGE: Duration = Duration::from_secs(24 * 60 * 60);
pub const EMBEDDED_APP_ICON_SVG: &str = include_str!("../../../../assets/openboxsync.svg");
pub const STATE_ICON_FILENAME: &str = "openboxsync.svg";

#[derive(Debug, Error)]
pub enum StartupError {
    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Error)]
pub enum MarkerError {
    #[error("root marker `.openboxsync-root` (or legacy `.boxsync-root`) is missing")]
    Missing,

    #[error("root marker is invalid: {0}")]
    Invalid(String),

    #[error("I/O error reading root marker: {0}")]
    Io(#[from] io::Error),
}
