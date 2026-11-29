use crate::paths::{ensure_dir_0700, AppPaths};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Maximum size of a single log file (5 MiB).
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum number of rotating log files retained (`openboxsync.log` and `openboxsync.log.1`).
pub const MAX_LOG_FILES: usize = 2;

#[derive(Debug)]
struct RotatingFileState {
    logs_dir: PathBuf,
    file_name: String,
    max_file_bytes: u64,
    file: File,
    current_size: u64,
}

impl RotatingFileState {
    fn active_path(&self) -> PathBuf {
        self.logs_dir.join(&self.file_name)
    }

    fn backup_path(&self) -> PathBuf {
        self.logs_dir.join(format!("{}.1", self.file_name))
    }

    fn open_active_file(path: &Path) -> io::Result<(File, u64)> {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let file = opts.open(path)?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let size = file.metadata()?.len();
        Ok((file, size))
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        let active = self.active_path();
        let backup = self.backup_path();

        // Open a temporary dummy handle only after renaming? We replace `self.file` right below,
        // so first flush and rename, then open the fresh active file.
        if active.exists() {
            fs::rename(&active, &backup)?;
            #[cfg(unix)]
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o600))?;
        }

        let (new_file, size) = Self::open_active_file(&active)?;
        self.file = new_file;
        self.current_size = size;
        Ok(())
    }

    fn write_capped(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let cap = self.max_file_bytes as usize;
        let to_write = if buf.len() > cap {
            &buf[buf.len() - cap..]
        } else {
            buf
        };

        if self.current_size > 0 && self.current_size + to_write.len() as u64 > self.max_file_bytes
        {
            self.rotate()?;
        }

        self.file.write_all(to_write)?;
        self.current_size += to_write.len() as u64;
        Ok(buf.len())
    }
}

/// Thread-safe `2 × max_file_bytes` size-capped rotating log writer (`openboxsync.log` + `openboxsync.log.1`).
#[derive(Debug, Clone)]
pub struct RotatingFileWriter {
    state: Arc<Mutex<RotatingFileState>>,
}

impl RotatingFileWriter {
    /// Creates or opens a rotating log writer in `logs_dir` with `0700` dir and `0600` file modes.
    pub fn new(
        logs_dir: impl Into<PathBuf>,
        file_name: impl Into<String>,
        max_file_bytes: u64,
    ) -> io::Result<Self> {
        if max_file_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_file_bytes must be greater than zero",
            ));
        }

        let logs_dir = logs_dir.into();
        let file_name = file_name.into();
        ensure_dir_0700(&logs_dir)?;

        let active_path = logs_dir.join(&file_name);
        let (file, current_size) = RotatingFileState::open_active_file(&active_path)?;

        let mut state = RotatingFileState {
            logs_dir,
            file_name,
            max_file_bytes,
            file,
            current_size,
        };

        // If a pre-existing file somehow exceeds the cap on open, rotate immediately.
        if state.current_size > state.max_file_bytes {
            state.rotate()?;
        }

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
        })
    }

    /// Creates the default `2 × 5 MB` rotating writer inside `paths.logs_dir()`.
    pub fn for_app_paths(paths: &AppPaths) -> io::Result<Self> {
        Self::new(paths.logs_dir(), "openboxsync.log", MAX_LOG_FILE_BYTES)
    }

    pub fn active_path(&self) -> PathBuf {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_path()
    }

    pub fn backup_path(&self) -> PathBuf {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.backup_path()
    }
}

impl Write for RotatingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.write_capped(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.file.flush()
    }
}

impl<'a> MakeWriter<'a> for RotatingFileWriter {
    type Writer = RotatingFileWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Optional writer that writes to the rotating file and optionally mirrors to stderr.
#[derive(Clone)]
pub struct DaemonLogMakeWriter {
    file: RotatingFileWriter,
    mirror_stderr: bool,
}

impl DaemonLogMakeWriter {
    pub fn new(file: RotatingFileWriter, mirror_stderr: bool) -> Self {
        Self {
            file,
            mirror_stderr,
        }
    }
}

pub struct DaemonLogWriter {
    file: RotatingFileWriter,
    mirror_stderr: bool,
}

impl Write for DaemonLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        if self.mirror_stderr {
            let _ = io::stderr().write_all(buf);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()?;
        if self.mirror_stderr {
            let _ = io::stderr().flush();
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for DaemonLogMakeWriter {
    type Writer = DaemonLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DaemonLogWriter {
            file: self.file.clone(),
            mirror_stderr: self.mirror_stderr,
        }
    }
}

/// Initializes global `tracing` subscriber writing capped `2 × 5 MB` logs inside `paths.logs_dir()`.
/// No-op if a global subscriber was already installed in the current process.
pub fn init_daemon_logging(paths: &AppPaths, mirror_stderr: bool) -> io::Result<()> {
    let file_writer = RotatingFileWriter::for_app_paths(paths)?;
    let make_writer = DaemonLogMakeWriter::new(file_writer, mirror_stderr);
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(make_writer)
        .try_init();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn test_default_log_caps() {
        assert_eq!(MAX_LOG_FILE_BYTES, 5 * 1024 * 1024);
        assert_eq!(MAX_LOG_FILES, 2);
    }

    #[test]
    fn test_rotating_writer_enforces_two_file_cap_and_permissions() {
        let tmp = TempDir::new().unwrap();
        let logs_dir = tmp.path().join("logs");
        let cap = 1024u64;
        let mut writer = RotatingFileWriter::new(&logs_dir, "boxsync.log", cap).unwrap();

        // Write 4.5x cap in 200-byte chunks to trigger multiple rotations.
        for i in 0..23u8 {
            let chunk = vec![b'a' + (i % 26); 200];
            writer.write_all(&chunk).unwrap();
        }
        writer.flush().unwrap();

        let entries: Vec<PathBuf> = fs::read_dir(&logs_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(entries.len(), MAX_LOG_FILES);

        let active_meta = fs::metadata(writer.active_path()).unwrap();
        let backup_meta = fs::metadata(writer.backup_path()).unwrap();
        assert!(active_meta.len() <= cap);
        assert!(backup_meta.len() <= cap);
        assert!(active_meta.len() + backup_meta.len() <= cap * MAX_LOG_FILES as u64);

        // Newest chunk ('w') must be at the tail of the active log.
        let active_contents = fs::read(writer.active_path()).unwrap();
        assert!(active_contents.ends_with(&[b'w'; 200]));

        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&logs_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(active_meta.permissions().mode() & 0o777, 0o600);
            assert_eq!(backup_meta.permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn test_rotating_writer_preserves_size_across_reopen_and_caps_oversized_write() {
        let tmp = TempDir::new().unwrap();
        let logs_dir = tmp.path().join("logs");
        let cap = 256u64;

        {
            let mut w = RotatingFileWriter::new(&logs_dir, "boxsync.log", cap).unwrap();
            w.write_all(&[b'x'; 200]).unwrap();
            w.flush().unwrap();
        }

        {
            let mut w = RotatingFileWriter::new(&logs_dir, "boxsync.log", cap).unwrap();
            // 200 + 100 > 256 -> rotates first, then writes 100 bytes.
            w.write_all(&[b'y'; 100]).unwrap();
            assert_eq!(fs::metadata(w.backup_path()).unwrap().len(), 200);
            assert_eq!(fs::metadata(w.active_path()).unwrap().len(), 100);

            // Oversized single write (512 > 256) rotates and keeps trailing 256 bytes.
            let mut big = vec![b'z'; 300];
            big.extend_from_slice(&[b'q'; 212]);
            w.write_all(&big).unwrap();
            w.flush().unwrap();

            let active = fs::read(w.active_path()).unwrap();
            assert_eq!(active.len(), 256);
            assert!(active.ends_with(&[b'q'; 212]));
            assert_eq!(fs::metadata(w.backup_path()).unwrap().len(), 100);
        }
    }
}
