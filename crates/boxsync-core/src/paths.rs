use rand::RngCore;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Resolved state paths strictly isolated inside the configured state root
/// (e.g., `.AppImage.home`, `--home`, `BOXSYNC_HOME`, or `$HOME/.local/share/boxsync`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    root: PathBuf,
}

impl AppPaths {
    /// Resolves the isolated state root using the following priority:
    /// 1. Explicit `home_override` (e.g., `--home <PATH>`)
    /// 2. `BOXSYNC_HOME` environment variable
    /// 3. `$HOME` directly when running inside an AppImage (`APPIMAGE` env is set)
    /// 4. `$HOME/.local/share/boxsync` in normal dev invocations
    pub fn resolve(home_override: Option<PathBuf>) -> io::Result<Self> {
        let root = if let Some(dir) = home_override {
            dir
        } else if let Some(val) = env::var_os("BOXSYNC_HOME").filter(|v| !v.is_empty()) {
            PathBuf::from(val)
        } else {
            let home = env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;

            if env::var_os("APPIMAGE").is_some() {
                home
            } else {
                home.join(".local").join("share").join("boxsync")
            }
        };

        Ok(Self { root })
    }

    /// Creates an `AppPaths` rooted directly at `root`.
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn auth_dir(&self) -> PathBuf {
        self.root.join("auth")
    }

    pub fn oauth_client_path(&self) -> PathBuf {
        self.auth_dir().join("oauth_client.json")
    }

    pub fn oauth_tokens_path(&self) -> PathBuf {
        self.auth_dir().join("oauth2_tokens.json")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// Ensures the state root, `auth`, and `logs` directories exist with `0700` permissions on Unix.
    pub fn ensure_dirs(&self) -> io::Result<()> {
        ensure_dir_0700(&self.root)?;
        ensure_dir_0700(&self.auth_dir())?;
        ensure_dir_0700(&self.logs_dir())?;
        Ok(())
    }
}

/// Creates `dir` (and parents if needed) and enforces `0700` mode on `dir` on Unix.
pub fn ensure_dir_0700(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Atomically writes `bytes` to `path` via a sibling temporary file with `0600` permissions on Unix.
pub fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;
    ensure_dir_0700(parent)?;

    let mut suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut suffix);
    let tmp_name = format!(
        ".{}.tmp.{}.{:016x}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        std::process::id(),
        u64::from_le_bytes(suffix)
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn test_app_paths_ensure_dirs_and_atomic_write_permissions() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();

        let target = paths.oauth_tokens_path();
        write_file_atomic_0600(&target, br#"{"ok":true}"#).unwrap();
        assert_eq!(fs::read(&target).unwrap(), br#"{"ok":true}"#);

        #[cfg(unix)]
        {
            let auth_mode = fs::metadata(paths.auth_dir()).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(auth_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }
}
