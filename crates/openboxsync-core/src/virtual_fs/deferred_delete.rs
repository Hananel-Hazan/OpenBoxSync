//! Cross-platform displaced-file / deferred-delete tracker shared by Linux `/dev/fuse` and
//! Windows Cloud Files API (`CfApi`).
//!
//! Many editors (Vim, Emacs, GTK/GIO, Microsoft Office, Notepad++) save a file by moving or
//! deleting the target and creating or renaming a replacement into its place. Tracking displaced
//! cloud file identities in one shared queue preserves Box file IDs, version history, shared
//! links, and comments across atomic saves both online and offline.

use super::cfapi_protocol::{is_windows_atomic_temp_filename, PreservedCloudIdentity};
use super::meta_cache::{normalize_rel, split_parent_and_name};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default grace window for Linux FUSE editor replace/backup sequences.
pub const DEFAULT_FUSE_REPLACE_TTL: Duration = Duration::from_secs(10);

/// State of the displaced cloud file on Box at the moment it left its synced path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplacedRemoteState {
    /// Cloud delete is deferred pending grace expiry (0 delete/restore round-trips if reclaimed).
    Deferred,
    /// Box could not be reached when displaced; the remote item is still intact on Box.
    StillOnBox,
    /// The remote file was already moved to Box Trash and needs `restore_file` if reclaimed.
    InTrash,
    /// The displaced file was local-only and never existed on Box.
    LocalOnly,
}

/// Snapshot of a cloud file recently removed or moved to an ignored backup name.
#[derive(Debug, Clone)]
pub struct DisplacedCloudFile {
    pub sync_root_id: i64,
    pub box_file_id: Option<String>,
    pub parent_box_id: String,
    pub rel_path: String,
    pub size: u64,
    pub base_etag: Option<String>,
    pub base_sha1: Option<String>,
    pub content_modified_at: Option<String>,
    pub remote_state: DisplacedRemoteState,
    /// Local scratch backup copy created when a synced file was renamed to an ignored name.
    pub scratch_copy: Option<PathBuf>,
    pub recorded_at: Instant,
}

impl DisplacedCloudFile {
    pub fn into_preserved_identity(self) -> Option<PreservedCloudIdentity> {
        Some(PreservedCloudIdentity {
            box_file_id: self.box_file_id?,
            parent_box_id: self.parent_box_id,
            base_etag: self.base_etag,
            base_sha1: self.base_sha1,
            recorded_at: self.recorded_at,
        })
    }
}

/// Unified cross-platform TTL queue of recently displaced cloud file identities.
pub struct DeferredDeleteQueue {
    ttl: Duration,
    case_insensitive: bool,
    by_key: Mutex<HashMap<String, DisplacedCloudFile>>,
}

impl DeferredDeleteQueue {
    pub fn new(ttl: Duration, case_insensitive: bool) -> Self {
        Self {
            ttl,
            case_insensitive,
            by_key: Mutex::new(HashMap::new()),
        }
    }

    /// Creates a case-sensitive queue tuned for Linux `/dev/fuse` editor replace windows.
    pub fn for_fuse() -> Self {
        Self::new(DEFAULT_FUSE_REPLACE_TTL, false)
    }

    /// Creates a case-insensitive queue tuned for Windows `CfApi` Office/Notepad++ atomic saves.
    pub fn for_cfapi(ttl: Duration) -> Self {
        Self::new(ttl, true)
    }

    fn key(&self, rel_path: &str) -> String {
        let norm = normalize_rel(rel_path);
        if self.case_insensitive {
            norm.to_ascii_lowercase()
        } else {
            norm
        }
    }

    fn prune_locked(map: &mut HashMap<String, DisplacedCloudFile>, ttl: Duration) {
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.recorded_at) <= ttl);
    }

    /// Records a displaced cloud file under `rel_path`.
    pub fn record(&self, rel_path: &str, mut entry: DisplacedCloudFile) {
        let k = self.key(rel_path);
        if k.is_empty() {
            return;
        }
        entry.recorded_at = Instant::now();
        let mut guard = self.by_key.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_locked(&mut guard, self.ttl);
        guard.insert(k, entry);
    }

    /// Consumes a non-expired displaced file at `rel_path`, optionally requiring it to belong to
    /// `expected_parent_box_id` so a recreated directory never inherits a previous folder's file.
    pub fn take(
        &self,
        rel_path: &str,
        expected_parent_box_id: Option<&str>,
    ) -> Option<DisplacedCloudFile> {
        let k = self.key(rel_path);
        let mut guard = self.by_key.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_locked(&mut guard, self.ttl);
        let entry = guard.remove(&k)?;
        if let Some(expected_parent) = expected_parent_box_id {
            if entry.parent_box_id != expected_parent {
                return None;
            }
        }
        Some(entry)
    }

    /// Returns whether `rel_path` still has a non-expired displaced cloud identity pending.
    pub fn has_pending(&self, rel_path: &str) -> bool {
        let k = self.key(rel_path);
        let mut guard = self.by_key.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_locked(&mut guard, self.ttl);
        guard.contains_key(&k)
    }

    /// Records a displaced target with `Deferred` cloud delete state (Windows `CfApi` helper).
    pub fn record_displaced_target(
        &self,
        source_rel: &str,
        box_file_id: impl Into<String>,
        parent_box_id: impl Into<String>,
        base_etag: Option<String>,
        base_sha1: Option<String>,
    ) {
        let norm = normalize_rel(source_rel);
        self.record(
            &norm,
            DisplacedCloudFile {
                sync_root_id: 0,
                box_file_id: Some(box_file_id.into()),
                parent_box_id: parent_box_id.into(),
                rel_path: norm.clone(),
                size: 0,
                base_etag,
                base_sha1,
                content_modified_at: None,
                remote_state: DisplacedRemoteState::Deferred,
                scratch_copy: None,
                recorded_at: Instant::now(),
            },
        );
    }

    /// Consumes a preserved cloud identity when an atomic temp file (`source_rel`) is renamed onto
    /// `target_rel`.
    pub fn take_preserved_identity_for_swap(
        &self,
        source_rel: &str,
        target_rel: &str,
    ) -> Option<PreservedCloudIdentity> {
        let norm_src = normalize_rel(source_rel);
        let (_, src_name) = split_parent_and_name(&norm_src);
        if !is_windows_atomic_temp_filename(src_name) {
            return None;
        }
        self.take_preserved_identity_for_target(target_rel)
    }

    /// Consumes a preserved cloud identity for `target_rel`.
    pub fn take_preserved_identity_for_target(
        &self,
        target_rel: &str,
    ) -> Option<PreservedCloudIdentity> {
        self.take(target_rel, None)
            .and_then(DisplacedCloudFile::into_preserved_identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deferred_delete_queue_parent_isolation_and_case_sensitivity() {
        let fuse_q = DeferredDeleteQueue::for_fuse();
        fuse_q.record(
            "d/a.txt",
            DisplacedCloudFile {
                sync_root_id: 1,
                box_file_id: Some("f1".to_string()),
                parent_box_id: "dir_old".to_string(),
                rel_path: "d/a.txt".to_string(),
                size: 5,
                base_etag: Some("1".to_string()),
                base_sha1: None,
                content_modified_at: None,
                remote_state: DisplacedRemoteState::InTrash,
                scratch_copy: None,
                recorded_at: Instant::now(),
            },
        );
        // Different parent folder must NOT inherit the displaced identity.
        assert!(fuse_q.take("d/a.txt", Some("dir_new")).is_none());

        // Case-insensitive CfApi mode matches mixed-case paths.
        let cf_q = DeferredDeleteQueue::for_cfapi(Duration::from_secs(30));
        cf_q.record_displaced_target("Docs/Report.docx", "f99", "p1", Some("e1".into()), None);
        assert!(cf_q.has_pending("docs/report.docx"));
        let taken = cf_q
            .take_preserved_identity_for_swap("Docs/~WRL0001.tmp", "docs/report.docx")
            .unwrap();
        assert_eq!(taken.box_file_id, "f99");
        assert!(!cf_q.has_pending("Docs/Report.docx"));
    }
}
