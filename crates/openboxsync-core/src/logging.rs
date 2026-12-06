use crate::paths::{ensure_dir_0700, AppPaths};
use crate::platform::{apply_owner_only_file_acl, rename_with_lock_retry};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::fmt as stdfmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::Writer as FmtWriter;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::EnvFilter;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// Maximum size of a single log file (5 MiB).
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum number of rotating log files retained (`openboxsync.log` and `openboxsync.log.1`).
pub const MAX_LOG_FILES: usize = 2;
/// Environment variable overriding daemon log format (`compact` or `json`).
pub const LOG_FORMAT_ENV_VAR: &str = "OPENBOXSYNC_LOG_FORMAT";

#[derive(Debug)]
struct RotatingFileState {
    logs_dir: PathBuf,
    file_name: String,
    max_file_bytes: u64,
    file: Option<File>,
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
        apply_owner_only_file_acl(path, cfg!(unix))?;
        let size = file.metadata()?.len();
        Ok((file, size))
    }

    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            f.flush()?;
            // Drop `f` before renaming so Windows does not reject rename with ERROR_SHARING_VIOLATION.
            drop(f);
        }
        let active = self.active_path();
        let backup = self.backup_path();

        if active.exists() {
            rename_with_lock_retry(&active, &backup)?;
            apply_owner_only_file_acl(&backup, cfg!(unix))?;
        }

        let (new_file, size) = Self::open_active_file(&active)?;
        self.file = Some(new_file);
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

        if self.file.is_none() {
            let (new_file, size) = Self::open_active_file(&self.active_path())?;
            self.file = Some(new_file);
            self.current_size = size;
        }

        if let Some(ref mut f) = self.file {
            f.write_all(to_write)?;
        }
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
            file: Some(file),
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
        if let Some(ref mut f) = guard.file {
            f.flush()?;
        }
        Ok(())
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

/// Supported output formats for daemon logs (`compact` human lines or `json` structured lines).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Compact,
    Json,
}

impl LogFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, io::Error> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "compact" | "text" | "plain" => Ok(Self::Compact),
            "json" => Ok(Self::Json),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid log format `{other}` (expected `compact` or `json`)"),
            )),
        }
    }

    pub fn resolve(cli_value: Option<&str>) -> Result<Self, io::Error> {
        if let Some(raw) = cli_value {
            return Self::parse(raw);
        }
        if let Ok(env_raw) = std::env::var(LOG_FORMAT_ENV_VAR) {
            if !env_raw.trim().is_empty() {
                return Self::parse(&env_raw);
            }
        }
        Ok(Self::Compact)
    }
}

#[derive(Default)]
struct JsonFieldVisitor {
    message: Option<String>,
    fields: serde_json::Map<String, serde_json::Value>,
}

impl Visit for JsonFieldVisitor {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields
                .insert(field.name().to_string(), serde_json::Value::from(value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn stdfmt::Debug) {
        let formatted = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(formatted);
        } else {
            self.fields
                .insert(field.name().to_string(), serde_json::Value::from(formatted));
        }
    }
}

/// Zero-dependency newline-delimited JSON event formatter for `journald` / server log ingestion.
pub struct JsonLineEventFormatter;

impl<S, N> FormatEvent<S, N> for JsonLineEventFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: FmtWriter<'_>,
        event: &Event<'_>,
    ) -> stdfmt::Result {
        let meta = event.metadata();
        let mut visitor = JsonFieldVisitor::default();
        event.record(&mut visitor);

        let mut obj = serde_json::Map::new();
        obj.insert(
            "timestamp".to_string(),
            serde_json::Value::String(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
        );
        obj.insert(
            "level".to_string(),
            serde_json::Value::String(meta.level().as_str().to_string()),
        );
        obj.insert(
            "target".to_string(),
            serde_json::Value::String(meta.target().to_string()),
        );
        if let Some(msg) = visitor.message {
            obj.insert("message".to_string(), serde_json::Value::String(msg));
        }
        if !visitor.fields.is_empty() {
            obj.insert(
                "fields".to_string(),
                serde_json::Value::Object(visitor.fields),
            );
        }
        let line = serde_json::Value::Object(obj).to_string();
        writeln!(writer, "{line}")
    }
}

/// Formats a single JSON log line directly for deterministic unit testing.
pub fn format_json_log_record(
    level: &str,
    target: &str,
    message: &str,
    fields: serde_json::Map<String, serde_json::Value>,
) -> String {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "timestamp".to_string(),
        serde_json::Value::String(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
    );
    obj.insert(
        "level".to_string(),
        serde_json::Value::String(level.to_string()),
    );
    obj.insert(
        "target".to_string(),
        serde_json::Value::String(target.to_string()),
    );
    obj.insert(
        "message".to_string(),
        serde_json::Value::String(message.to_string()),
    );
    if !fields.is_empty() {
        obj.insert("fields".to_string(), serde_json::Value::Object(fields));
    }
    serde_json::Value::Object(obj).to_string()
}

/// Initializes global `tracing` subscriber writing capped `2 × 5 MB` logs inside `paths.logs_dir()`.
/// No-op if a global subscriber was already installed in the current process.
pub fn init_daemon_logging(paths: &AppPaths, mirror_stderr: bool) -> io::Result<()> {
    init_daemon_logging_with_format(paths, mirror_stderr, LogFormat::Compact)
}

/// Initializes global `tracing` subscriber with the requested [`LogFormat`] (`Compact` or `Json`).
pub fn init_daemon_logging_with_format(
    paths: &AppPaths,
    mirror_stderr: bool,
    format: LogFormat,
) -> io::Result<()> {
    let file_writer = RotatingFileWriter::for_app_paths(paths)?;
    let make_writer = DaemonLogMakeWriter::new(file_writer, mirror_stderr);
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    match format {
        LogFormat::Compact => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(make_writer)
                .try_init();
        }
        LogFormat::Json => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .event_format(JsonLineEventFormatter)
                .with_writer(make_writer)
                .try_init();
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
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
