//! Alarms while the program's own records cannot be written (failed, full or read-only disk).
//! Backups stop then, and what was mailed cannot be noted there either, so it is noted elsewhere.

use super::config::AlertEmailConfig;
use super::incidents::{
    dispatch_due_alert_emails_with_mode, AlertDispatchOutcome, AlertIncidentKind,
    AlertIncidentUpdate,
};
use super::transport::{AlertDeliveryError, AlertEmailTransport};
use crate::db::{DbError, StateStore};
use chrono::{DateTime, Duration, Utc};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const CHECK_EVERY: Duration = Duration::hours(1);
const CHECK_AGAIN_AFTER: Duration = Duration::minutes(5);

/// Kept by the running program: tells the user when its records cannot be written any more.
#[derive(Default)]
pub struct OwnRecordsWatch {
    /// The mail settings may be on the same disk.
    config: Option<AlertEmailConfig>,
    standby: Option<StateStore>,
    next_check: Option<DateTime<Utc>>,
}

impl OwnRecordsWatch {
    pub fn is_due(&self, now: DateTime<Utc>) -> bool {
        self.next_check
            .is_none_or(|at| at <= now || at > now + CHECK_EVERY)
    }

    /// `config`: `Ok(Some(cfg))` when loaded, `Ok(None)` when absent/disabled (dropping any cached
    /// credentials), or `Err(())` when reading failed with an I/O error (retaining cached settings
    /// so alerts still send while the state disk is failing).
    pub async fn check(
        &mut self,
        store: &StateStore,
        config: Result<Option<AlertEmailConfig>, ()>,
        host: &str,
        system_mode: bool,
        transport: Option<Arc<dyn AlertEmailTransport>>,
        now: DateTime<Utc>,
    ) -> Result<AlertDispatchOutcome, AlertDeliveryError> {
        self.next_check = Some(now + CHECK_EVERY);
        match config {
            Ok(Some(cfg)) => self.config = Some(cfg),
            Ok(None) => self.config = None,
            Err(()) => {}
        }
        let Some(config) = self.config.as_ref().filter(|c| c.is_verified_and_active()) else {
            return Ok(AlertDispatchOutcome::NothingDue);
        };
        let key = AlertIncidentKind::DaemonError.global_key();
        let failure = store.prove_writable().err();
        if self.standby.is_none() && failure.is_some() {
            self.standby = StateStore::open_in_memory().ok();
        }
        let Some(standby) = &self.standby else {
            return Ok(AlertDispatchOutcome::NothingDue);
        };
        let _ = match &failure {
            Some(err) => standby
                .upsert_open_alert_incident(&records_alarm(key, err), now)
                .map(|_| ()),
            None => standby.resolve_alert_incident(&key, now).map(|_| ()),
        };
        let outcome =
            dispatch_due_alert_emails_with_mode(standby, config, host, system_mode, transport, now)
                .await;
        if failure.is_some() {
            self.next_check = Some(now + CHECK_AGAIN_AFTER);
        } else if outcome.is_ok() {
            // Only drop the in-memory standby DB once the All-Clear email has actually been sent
            // (or nothing remained due); if SMTP failed transiently, retain it and retry soon.
            self.standby = None;
        } else {
            self.next_check = Some(now + CHECK_AGAIN_AFTER);
        }
        outcome
    }
}

fn records_alarm(key: String, err: &DbError) -> AlertIncidentUpdate {
    let mut update = AlertIncidentUpdate::new(
        key,
        AlertIncidentKind::DaemonError,
        None,
        format!("OpenBoxSync cannot write its own records, so nothing is backed up: {err}"),
        "Check the disk with the OpenBoxSync folder: it may be full, failing or read-only. \
         Backups go on by themselves once it can be written again.",
    );
    update.coalesce_secs_override = Some(0);
    update
}

/// Where the health check, which starts anew each time, notes its mails while the usual place
/// cannot be written: in memory, kept until the next reboot. Scoped by a SHA-256 hash of
/// `state_root` so multiple profiles/homes never collide on one `/dev/shm` database.
pub(super) fn standby_records_path(state_root: &Path) -> Option<PathBuf> {
    let norm = crate::startup::normalize_lexical_path(state_root);
    let digest = ring::digest::digest(&ring::digest::SHA256, norm.to_string_lossy().as_bytes());
    let suffix = hex::encode(&digest.as_ref()[..8]);
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        Some(PathBuf::from(format!(
            "/dev/shm/openboxsync-{uid}/watchdog-{suffix}.db"
        )))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(std::env::temp_dir().join(format!("openboxsync-watchdog/watchdog-{suffix}.db")))
    }
}

pub(super) fn open_standby_records(path: &Path) -> Option<StateStore> {
    let dir = path.parent()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let _ = std::fs::DirBuilder::new().mode(0o700).create(dir);
        // Anyone may create a folder there: use it only if it is ours alone.
        let meta = std::fs::symlink_metadata(dir).ok()?;
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let ours = meta.is_dir() && meta.uid() == unsafe { libc::geteuid() };
        if !ours || meta.mode() & 0o077 != 0 {
            return None;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).ok()?;
    StateStore::open(path).ok()
}
