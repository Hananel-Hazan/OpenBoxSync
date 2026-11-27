use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry};
use crate::db::{
    format_utc, ActivityLevel, DbError, DeselectReport, ExclusionRuleType, ItemType,
    NewActivityEntry, StateStore, SyncMode, SyncRoot, SyncState, TrackedItem,
};
use crate::ignore::{normalize_rel_path, IgnoreFilter, BOXIGNORE_FILENAME};
use crate::queue::{TransferLane, TwoLaneExecutor};
use crate::startup::{effective_sync_root_path, read_root_marker, MarkerError};
use crate::transfers::{
    download_file_resumable, metadata_mtime_ns, upload_file_smart, DownloadRequest,
    TransferConfig, TransferError, UploadRequest, DEFAULT_HASH_BUFFER_BYTES,
};
use chrono::{DateTime, NaiveDate, Utc};
use sha1::{Digest as _, Sha1};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

pub const DEFAULT_LARGE_CONFLICT_BYTES: u64 = 500 * 1024 * 1024;
pub const DEFAULT_MAX_LOCAL_DELETES_PER_BATCH: usize = 50;
pub const DEFAULT_LOW_FREQ_SCAN_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Error)]
pub enum ReconcileError {
    #[error("Box API error: {0}")]
    Api(#[from] BoxApiError),

    #[error("transfer error: {0}")]
    Transfer(#[from] TransferError),

    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("sync root safety lock failed at {path}: {detail}")]
    RootSafetyFailed { path: PathBuf, detail: String },

    #[error("cannot deselect `{}` with unsynced local edits: {}", rel_path_prefix, dirty_paths.join(", "))]
    DirtyLocalEdits {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },

    #[error("parent Box folder missing for `{0}`")]
    MissingParentFolder(String),

    #[error("tracked item `{0}` not found")]
    TrackedItemNotFound(String),
}

#[derive(Debug, Clone)]
pub struct ReconcilePolicy {
    pub large_conflict_threshold_bytes: u64,
    pub max_local_deletes_per_batch: usize,
    pub low_freq_scan_interval: Duration,
    pub hostname: String,
    pub today: Option<NaiveDate>,
}

impl Default for ReconcilePolicy {
    fn default() -> Self {
        Self {
            large_conflict_threshold_bytes: DEFAULT_LARGE_CONFLICT_BYTES,
            max_local_deletes_per_batch: DEFAULT_MAX_LOCAL_DELETES_PER_BATCH,
            low_freq_scan_interval: DEFAULT_LOW_FREQ_SCAN_INTERVAL,
            hostname: detect_hostname(),
            today: None,
        }
    }
}

impl ReconcilePolicy {
    pub fn effective_date(&self) -> NaiveDate {
        self.today.unwrap_or_else(|| Utc::now().date_naive())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSnapshotEntry {
    pub rel_path: String,
    pub name: String,
    pub item_type: ItemType,
    pub size: u64,
    pub mtime_ns: i64,
    pub dev: Option<i64>,
    pub ino: Option<i64>,
    pub sha1: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSnapshotEntry {
    pub box_id: String,
    pub parent_box_id: Option<String>,
    pub rel_path: String,
    pub name: String,
    pub item_type: ItemType,
    pub size: u64,
    pub sha1: Option<String>,
    pub etag: Option<String>,
    pub modified_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncAction {
    UntrackItem {
        box_id: String,
    },
    CreateLocalFolder {
        remote: RemoteSnapshotEntry,
    },
    CreateRemoteFolder {
        rel_path: String,
        name: String,
        local: LocalSnapshotEntry,
    },
    LocalMoveRename {
        box_id: String,
        from_rel_path: String,
        to_rel_path: String,
        item_type: ItemType,
        remote: RemoteSnapshotEntry,
        also_download: bool,
    },
    RemoteMoveRename {
        box_id: String,
        from_rel_path: String,
        to_rel_path: String,
        new_name: String,
        item_type: ItemType,
        etag: Option<String>,
    },
    UploadNewFile {
        rel_path: String,
        name: String,
        local: LocalSnapshotEntry,
    },
    UploadFileVersion {
        box_id: String,
        rel_path: String,
        etag: Option<String>,
        local: LocalSnapshotEntry,
    },
    DownloadFile {
        remote: RemoteSnapshotEntry,
    },
    DeleteLocal {
        box_id: String,
        rel_path: String,
        item_type: ItemType,
    },
    DeleteRemote {
        box_id: String,
        rel_path: String,
        item_type: ItemType,
        etag: Option<String>,
    },
    ResolveSmallConflict {
        box_id: String,
        rel_path: String,
        conflict_rel_path: String,
        remote: RemoteSnapshotEntry,
    },
    FlagLargeConflict {
        box_id: String,
        rel_path: String,
        remote: RemoteSnapshotEntry,
        local_size: u64,
    },
    AdoptExisting {
        remote: RemoteSnapshotEntry,
        local: LocalSnapshotEntry,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Planned {
        actions: Vec<SyncAction>,
    },
    CircuitBreakerTripped {
        sync_root_id: i64,
        detected_file_deletes: usize,
        limit: usize,
        sample_paths: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolutionChoice {
    KeepLocal,
    KeepBox,
    KeepBoth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeselectDirtyPolicy {
    AbortIfDirty,
    UploadDirtyThenRemove,
    DiscardLocalEdits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRunReport {
    Completed {
        actions_executed: usize,
        uploads: usize,
        downloads: usize,
        remote_moves: usize,
        local_moves: usize,
        remote_deletes: usize,
        local_deletes: usize,
        small_conflicts_resolved: usize,
        large_conflicts_flagged: usize,
    },
    CircuitBreakerTripped {
        sync_root_id: i64,
        detected_file_deletes: usize,
        limit: usize,
        sample_paths: Vec<String>,
    },
}

/// Formats `<stem> (conflicted copy YYYY-MM-DD <host>).<ext>` for automatic `< 500 MB` conflict resolution.
pub fn format_conflict_filename(name: &str, date: NaiveDate, host: &str) -> String {
    let clean_host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let host_label = if clean_host.is_empty() {
        "linux"
    } else {
        clean_host.as_str()
    };
    let tag = format!(" (conflicted copy {} {})", date.format("%Y-%m-%d"), host_label);

    if let Some((stem, ext)) = name.rsplit_once('.') {
        if !stem.is_empty() && !ext.is_empty() {
            return format!("{stem}{tag}.{ext}");
        }
    }
    format!("{name}{tag}")
}

/// Formats a conflict relative path inside the same parent directory.
pub fn format_conflict_rel_path(rel_path: &str, date: NaiveDate, host: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    match norm.rsplit_once('/') {
        Some((parent, name)) => format!("{parent}/{}", format_conflict_filename(name, date, host)),
        None => format_conflict_filename(&norm, date, host),
    }
}

/// Returns true when a `LowFreqClone` sync root is due for its periodic local disk scan.
pub fn is_low_freq_scan_due(root: &SyncRoot, now: DateTime<Utc>, policy: &ReconcilePolicy) -> bool {
    if root.sync_mode == SyncMode::ActiveTwoWay {
        return true;
    }
    let Some(raw) = root.last_full_scan_at.as_deref() else {
        return true;
    };
    let Ok(last) = DateTime::parse_from_rfc3339(raw) else {
        return true;
    };
    let elapsed = now.signed_duration_since(last.with_timezone(&Utc));
    elapsed.to_std().unwrap_or(Duration::ZERO) >= policy.low_freq_scan_interval
}

/// Scans a local sync root directory without hashing unchanged files and without following symlinks.
pub fn scan_local_tree(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
) -> Result<Vec<LocalSnapshotEntry>, ReconcileError> {
    let mut entries = Vec::new();
    let mut stack: Vec<(PathBuf, String, IgnoreFilter)> =
        vec![(root_dir.to_path_buf(), String::new(), base_ignore.clone())];

    while let Some((dir_path, dir_rel, mut dir_ignore)) = stack.pop() {
        let local_boxignore = dir_path.join(BOXIGNORE_FILENAME);
        if !dir_rel.is_empty() {
            if let Ok(content) = fs::read_to_string(&local_boxignore) {
                dir_ignore.add_boxignore_file(&dir_rel, &content);
            }
        }

        let mut children: Vec<_> = fs::read_dir(&dir_path)?
            .collect::<Result<Vec<_>, _>>()?;
        children.sort_by_key(|e| e.file_name());

        for child in children {
            let file_name_os = child.file_name();
            let Some(name) = file_name_os.to_str().map(str::to_string) else {
                continue;
            };
            let full_path = child.path();
            let meta = fs::symlink_metadata(&full_path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_dir = meta.is_dir();
            if !is_dir && !meta.is_file() {
                continue;
            }

            let rel_path = if dir_rel.is_empty() {
                name.clone()
            } else {
                format!("{dir_rel}/{name}")
            };

            if dir_ignore.should_ignore_local(&rel_path, is_dir) {
                continue;
            }

            let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
            #[cfg(unix)]
            let (dev, ino) = (Some(meta.dev() as i64), Some(meta.ino() as i64));
            #[cfg(not(unix))]
            let (dev, ino) = (None, None);

            entries.push(LocalSnapshotEntry {
                rel_path: rel_path.clone(),
                name,
                item_type: if is_dir {
                    ItemType::Folder
                } else {
                    ItemType::File
                },
                size: if is_dir { 0 } else { meta.len() },
                mtime_ns,
                dev,
                ino,
                sha1: None,
            });

            if is_dir {
                stack.push((full_path, rel_path, dir_ignore.clone()));
            }
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(entries)
}

/// Lazily fetches the active remote Box subtree starting at `root_box_folder_id`.
/// Excluded folders and virtual items (`web_link`, `.boxnote`) are never traversed or returned.
pub async fn fetch_remote_tree(
    client: &BoxApiClient,
    root_box_folder_id: &str,
    ignore: &IgnoreFilter,
) -> Result<Vec<RemoteSnapshotEntry>, ReconcileError> {
    let mut out = Vec::new();
    let mut queue: VecDeque<(String, String)> = VecDeque::new();
    queue.push_back((root_box_folder_id.to_string(), String::new()));

    while let Some((folder_id, prefix)) = queue.pop_front() {
        let items = client.list_all_folder_items(&folder_id).await?;
        for entry in items {
            if entry
                .item_status
                .as_deref()
                .is_some_and(|s| s != "active")
            {
                continue;
            }
            let rel_path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };

            if ignore.should_ignore_remote(&entry.id, &entry.item_type, &rel_path, &entry.name) {
                continue;
            }

            let item_type = match entry.item_type.as_str() {
                "folder" => ItemType::Folder,
                "file" => ItemType::File,
                _ => continue,
            };

            let box_id = entry.id.clone();
            out.push(RemoteSnapshotEntry {
                box_id: entry.id,
                parent_box_id: entry
                    .parent
                    .as_ref()
                    .map(|p| p.id.clone())
                    .or_else(|| Some(folder_id.clone())),
                rel_path: rel_path.clone(),
                name: entry.name,
                item_type,
                size: entry.size.unwrap_or(0),
                sha1: entry.sha1,
                etag: entry.etag,
                modified_at: entry.content_modified_at.or(entry.modified_at),
            });

            if item_type == ItemType::Folder {
                queue.push_back((box_id, rel_path));
            }
        }
    }

    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

/// Computes a pure 3-way reconciliation plan between SQLite `baseline`, optional `local` disk snapshot,
/// and `remote` Box snapshot. Enforces move detection, `<500 MB` vs `>=500 MB` conflict handling,
/// and the `>50` local delete circuit breaker.
pub fn reconcile_three_way<F>(
    sync_root_id: i64,
    baseline: &[TrackedItem],
    local: Option<&[LocalSnapshotEntry]>,
    remote: &[RemoteSnapshotEntry],
    policy: &ReconcilePolicy,
    mut local_sha1_lookup: F,
) -> ReconcileOutcome
where
    F: FnMut(&str) -> Option<String>,
{
    let base_by_box_id: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();
    let base_by_rel: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();
    let remote_by_box_id: HashMap<&str, &RemoteSnapshotEntry> =
        remote.iter().map(|r| (r.box_id.as_str(), r)).collect();
    let remote_by_rel: HashMap<&str, &RemoteSnapshotEntry> =
        remote.iter().map(|r| (r.rel_path.as_str(), r)).collect();

    let mut actions = Vec::new();
    let today = policy.effective_date();

    // Remote-only pass (used by LowFreqClone outside its 24h local scan).
    let Some(local_entries) = local else {
        for b in baseline {
            if b.sync_state == SyncState::ConflictPendingUser {
                continue;
            }
            match remote_by_box_id.get(b.box_id.as_str()) {
                None => {
                    actions.push(SyncAction::DeleteLocal {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                    });
                }
                Some(r) => {
                    if r.rel_path != b.rel_path {
                        let also_download = r.item_type == ItemType::File && remote_changed(b, r);
                        actions.push(SyncAction::LocalMoveRename {
                            box_id: b.box_id.clone(),
                            from_rel_path: b.rel_path.clone(),
                            to_rel_path: r.rel_path.clone(),
                            item_type: r.item_type,
                            remote: (*r).clone(),
                            also_download,
                        });
                    } else if r.item_type == ItemType::File && remote_changed(b, r) {
                        actions.push(SyncAction::DownloadFile {
                            remote: (*r).clone(),
                        });
                    }
                }
            }
        }
        for r in remote {
            if !base_by_box_id.contains_key(r.box_id.as_str()) {
                match r.item_type {
                    ItemType::Folder => actions.push(SyncAction::CreateLocalFolder {
                        remote: r.clone(),
                    }),
                    ItemType::File => actions.push(SyncAction::DownloadFile { remote: r.clone() }),
                }
            }
        }
        return ReconcileOutcome::Planned { actions };
    };

    let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
        .iter()
        .map(|l| (l.rel_path.as_str(), l))
        .collect();

    let mut sha1_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut get_local_sha1 = |l: &LocalSnapshotEntry| -> Option<String> {
        if let Some(ref s) = l.sha1 {
            return Some(s.clone());
        }
        sha1_cache
            .entry(l.rel_path.clone())
            .or_insert_with(|| local_sha1_lookup(&l.rel_path))
            .clone()
    };

    let mut handled_box_ids: HashSet<String> = HashSet::new();
    let mut handled_local_rels: HashSet<String> = HashSet::new();
    let mut handled_remote_rels: HashSet<String> = HashSet::new();

    // 1. Detect Remote Move/Rename (same box_id, remote rel_path changed).
    for b in baseline {
        if b.sync_state == SyncState::ConflictPendingUser {
            handled_box_ids.insert(b.box_id.clone());
            handled_local_rels.insert(b.rel_path.clone());
            continue;
        }
        let Some(r) = remote_by_box_id.get(b.box_id.as_str()) else {
            continue;
        };
        if r.rel_path == b.rel_path {
            continue;
        }

        // Only treat as simple local move if old rel_path exists locally and new rel_path does not.
        if let Some(l_old) = local_by_rel.get(b.rel_path.as_str()) {
            if !local_by_rel.contains_key(r.rel_path.as_str()) {
                let l_dirty = is_local_dirty(b, l_old, &mut get_local_sha1);
                let r_dirty = remote_changed(b, r);
                if l_dirty && b.item_type == ItemType::File {
                    let size_max = l_old.size.max(r.size);
                    if size_max >= policy.large_conflict_threshold_bytes {
                        actions.push(SyncAction::FlagLargeConflict {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            remote: (*r).clone(),
                            local_size: l_old.size,
                        });
                    } else {
                        actions.push(SyncAction::ResolveSmallConflict {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            conflict_rel_path: format_conflict_rel_path(
                                &b.rel_path,
                                today,
                                &policy.hostname,
                            ),
                            remote: (*r).clone(),
                        });
                    }
                } else {
                    actions.push(SyncAction::LocalMoveRename {
                        box_id: b.box_id.clone(),
                        from_rel_path: b.rel_path.clone(),
                        to_rel_path: r.rel_path.clone(),
                        item_type: r.item_type,
                        remote: (*r).clone(),
                        also_download: r.item_type == ItemType::File && r_dirty,
                    });
                }
                handled_box_ids.insert(b.box_id.clone());
                handled_local_rels.insert(b.rel_path.clone());
                handled_remote_rels.insert(r.rel_path.clone());
            }
        }
    }

    // 2. Detect Local Move/Rename via (dev, ino) first, then fallback (size, sha1).
    let missing_baseline: Vec<&TrackedItem> = baseline
        .iter()
        .filter(|b| {
            !handled_box_ids.contains(&b.box_id)
                && !local_by_rel.contains_key(b.rel_path.as_str())
                && remote_by_box_id
                    .get(b.box_id.as_str())
                    .is_some_and(|r| r.rel_path == b.rel_path)
        })
        .collect();

    let new_local_candidates: Vec<&LocalSnapshotEntry> = local_entries
        .iter()
        .filter(|l| {
            !handled_local_rels.contains(&l.rel_path)
                && !base_by_rel.contains_key(l.rel_path.as_str())
                && !remote_by_rel.contains_key(l.rel_path.as_str())
        })
        .collect();

    let mut used_new_local: HashSet<String> = HashSet::new();

    // Pass 2a: Exact (local_dev, local_ino) match
    for b in &missing_baseline {
        let (Some(b_dev), Some(b_ino)) = (b.local_dev, b.local_ino) else {
            continue;
        };
        if let Some(l) = new_local_candidates.iter().find(|cand| {
            !used_new_local.contains(&cand.rel_path)
                && cand.item_type == b.item_type
                && cand.dev == Some(b_dev)
                && cand.ino == Some(b_ino)
        }) {
            emit_local_move_actions(
                b,
                l,
                remote_by_box_id[b.box_id.as_str()],
                policy,
                today,
                &mut get_local_sha1,
                &mut actions,
            );
            handled_box_ids.insert(b.box_id.clone());
            handled_local_rels.insert(l.rel_path.clone());
            handled_remote_rels.insert(b.rel_path.clone());
            used_new_local.insert(l.rel_path.clone());
        }
    }

    // Pass 2b: Fallback (size, sha1) match for files whose inode changed
    for b in &missing_baseline {
        if handled_box_ids.contains(&b.box_id) || b.item_type != ItemType::File {
            continue;
        }
        let Some(ref b_sha1) = b.sha1 else {
            continue;
        };
        if let Some(l) = new_local_candidates.iter().find(|cand| {
            !used_new_local.contains(&cand.rel_path)
                && cand.item_type == ItemType::File
                && cand.size as i64 == b.size
                && get_local_sha1(cand)
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(b_sha1))
        }) {
            emit_local_move_actions(
                b,
                l,
                remote_by_box_id[b.box_id.as_str()],
                policy,
                today,
                &mut get_local_sha1,
                &mut actions,
            );
            handled_box_ids.insert(b.box_id.clone());
            handled_local_rels.insert(l.rel_path.clone());
            handled_remote_rels.insert(b.rel_path.clone());
            used_new_local.insert(l.rel_path.clone());
        }
    }

    // 3. Reconcile remaining baseline entries.
    for b in baseline {
        if handled_box_ids.contains(&b.box_id) {
            continue;
        }
        let r_opt = remote_by_box_id.get(b.box_id.as_str()).copied();
        let l_opt = if handled_local_rels.contains(&b.rel_path) {
            None
        } else {
            local_by_rel.get(b.rel_path.as_str()).copied()
        };

        match (l_opt, r_opt) {
            (None, None) => {
                actions.push(SyncAction::UntrackItem {
                    box_id: b.box_id.clone(),
                });
            }
            (Some(l), None) => {
                handled_local_rels.insert(l.rel_path.clone());
                if b.item_type == ItemType::File && is_local_dirty(b, l, &mut get_local_sha1) {
                    actions.push(SyncAction::UploadNewFile {
                        rel_path: l.rel_path.clone(),
                        name: l.name.clone(),
                        local: l.clone(),
                    });
                } else {
                    actions.push(SyncAction::DeleteLocal {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                    });
                }
            }
            (None, Some(r)) => {
                handled_remote_rels.insert(r.rel_path.clone());
                if r.item_type == ItemType::File && remote_changed(b, r) {
                    actions.push(SyncAction::DownloadFile { remote: r.clone() });
                } else {
                    actions.push(SyncAction::DeleteRemote {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                        etag: r.etag.clone(),
                    });
                }
            }
            (Some(l), Some(r)) => {
                handled_local_rels.insert(l.rel_path.clone());
                handled_remote_rels.insert(r.rel_path.clone());

                if b.item_type == ItemType::Folder {
                    continue;
                }

                let l_dirty = is_local_dirty(b, l, &mut get_local_sha1);
                let r_dirty = remote_changed(b, r);
                match (l_dirty, r_dirty) {
                    (false, false) => {}
                    (true, false) => {
                        actions.push(SyncAction::UploadFileVersion {
                            box_id: b.box_id.clone(),
                            rel_path: l.rel_path.clone(),
                            etag: r.etag.clone(),
                            local: l.clone(),
                        });
                    }
                    (false, true) => {
                        actions.push(SyncAction::DownloadFile { remote: r.clone() });
                    }
                    (true, true) => {
                        let size_max = l.size.max(r.size);
                        if size_max >= policy.large_conflict_threshold_bytes {
                            actions.push(SyncAction::FlagLargeConflict {
                                box_id: b.box_id.clone(),
                                rel_path: l.rel_path.clone(),
                                remote: r.clone(),
                                local_size: l.size,
                            });
                        } else {
                            actions.push(SyncAction::ResolveSmallConflict {
                                box_id: b.box_id.clone(),
                                rel_path: l.rel_path.clone(),
                                conflict_rel_path: format_conflict_rel_path(
                                    &l.rel_path,
                                    today,
                                    &policy.hostname,
                                ),
                                remote: r.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    // 4. Reconcile newly created items (present locally and/or remotely, absent from baseline).
    for r in remote {
        if handled_box_ids.contains(&r.box_id)
            || handled_remote_rels.contains(&r.rel_path)
            || base_by_box_id.contains_key(r.box_id.as_str())
        {
            continue;
        }
        if let Some(l) = local_by_rel.get(r.rel_path.as_str()) {
            if handled_local_rels.contains(&l.rel_path) {
                continue;
            }
            handled_local_rels.insert(l.rel_path.clone());
            handled_remote_rels.insert(r.rel_path.clone());

            if r.item_type == ItemType::Folder && l.item_type == ItemType::Folder {
                actions.push(SyncAction::AdoptExisting {
                    remote: r.clone(),
                    local: (*l).clone(),
                });
            } else if r.item_type == ItemType::File && l.item_type == ItemType::File {
                let same_content = r.size == l.size
                    && r.sha1.as_deref().is_some_and(|rs| {
                        get_local_sha1(l)
                            .as_deref()
                            .is_some_and(|ls| ls.eq_ignore_ascii_case(rs))
                    });
                if same_content {
                    actions.push(SyncAction::AdoptExisting {
                        remote: r.clone(),
                        local: (*l).clone(),
                    });
                } else if l.size.max(r.size) >= policy.large_conflict_threshold_bytes {
                    actions.push(SyncAction::FlagLargeConflict {
                        box_id: r.box_id.clone(),
                        rel_path: l.rel_path.clone(),
                        remote: r.clone(),
                        local_size: l.size,
                    });
                } else {
                    actions.push(SyncAction::ResolveSmallConflict {
                        box_id: r.box_id.clone(),
                        rel_path: l.rel_path.clone(),
                        conflict_rel_path: format_conflict_rel_path(
                            &l.rel_path,
                            today,
                            &policy.hostname,
                        ),
                        remote: r.clone(),
                    });
                }
            } else {
                actions.push(SyncAction::FlagLargeConflict {
                    box_id: r.box_id.clone(),
                    rel_path: l.rel_path.clone(),
                    remote: r.clone(),
                    local_size: l.size,
                });
            }
        } else {
            handled_remote_rels.insert(r.rel_path.clone());
            match r.item_type {
                ItemType::Folder => actions.push(SyncAction::CreateLocalFolder {
                    remote: r.clone(),
                }),
                ItemType::File => actions.push(SyncAction::DownloadFile { remote: r.clone() }),
            }
        }
    }

    for l in local_entries {
        if handled_local_rels.contains(&l.rel_path)
            || base_by_rel.contains_key(l.rel_path.as_str())
        {
            continue;
        }
        match l.item_type {
            ItemType::Folder => actions.push(SyncAction::CreateRemoteFolder {
                rel_path: l.rel_path.clone(),
                name: l.name.clone(),
                local: l.clone(),
            }),
            ItemType::File => actions.push(SyncAction::UploadNewFile {
                rel_path: l.rel_path.clone(),
                name: l.name.clone(),
                local: l.clone(),
            }),
        }
    }

    // 5. Mass-delete circuit breaker (`> 50` local file deletions in one batch).
    let deleted_file_paths: Vec<String> = actions
        .iter()
        .filter_map(|a| match a {
            SyncAction::DeleteRemote {
                rel_path,
                item_type: ItemType::File,
                ..
            } => Some(rel_path.clone()),
            _ => None,
        })
        .collect();

    if deleted_file_paths.len() > policy.max_local_deletes_per_batch {
        let sample_paths = deleted_file_paths.iter().take(10).cloned().collect();
        return ReconcileOutcome::CircuitBreakerTripped {
            sync_root_id,
            detected_file_deletes: deleted_file_paths.len(),
            limit: policy.max_local_deletes_per_batch,
            sample_paths,
        };
    }

    ReconcileOutcome::Planned { actions }
}

fn emit_local_move_actions<F>(
    b: &TrackedItem,
    l: &LocalSnapshotEntry,
    r: &RemoteSnapshotEntry,
    policy: &ReconcilePolicy,
    today: NaiveDate,
    get_local_sha1: &mut F,
    actions: &mut Vec<SyncAction>,
) where
    F: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    let l_dirty = is_local_dirty(b, l, get_local_sha1);
    let r_dirty = remote_changed(b, r);
    if l_dirty && r_dirty && b.item_type == ItemType::File {
        if l.size.max(r.size) >= policy.large_conflict_threshold_bytes {
            actions.push(SyncAction::FlagLargeConflict {
                box_id: b.box_id.clone(),
                rel_path: l.rel_path.clone(),
                remote: r.clone(),
                local_size: l.size,
            });
        } else {
            actions.push(SyncAction::ResolveSmallConflict {
                box_id: b.box_id.clone(),
                rel_path: l.rel_path.clone(),
                conflict_rel_path: format_conflict_rel_path(&l.rel_path, today, &policy.hostname),
                remote: r.clone(),
            });
        }
        return;
    }

    actions.push(SyncAction::RemoteMoveRename {
        box_id: b.box_id.clone(),
        from_rel_path: b.rel_path.clone(),
        to_rel_path: l.rel_path.clone(),
        new_name: l.name.clone(),
        item_type: b.item_type,
        etag: r.etag.clone(),
    });

    if l_dirty && b.item_type == ItemType::File {
        actions.push(SyncAction::UploadFileVersion {
            box_id: b.box_id.clone(),
            rel_path: l.rel_path.clone(),
            etag: r.etag.clone(),
            local: l.clone(),
        });
    }
}

fn is_local_dirty<F>(
    b: &TrackedItem,
    l: &LocalSnapshotEntry,
    get_local_sha1: &mut F,
) -> bool
where
    F: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    if b.item_type == ItemType::Folder {
        return false;
    }
    if b.size != l.size as i64 {
        return true;
    }
    if b.local_mtime_ns == Some(l.mtime_ns) {
        return false;
    }
    if let (Some(base_sha1), Some(local_sha1)) = (b.sha1.as_deref(), get_local_sha1(l)) {
        return !base_sha1.eq_ignore_ascii_case(&local_sha1);
    }
    true
}

fn remote_changed(b: &TrackedItem, r: &RemoteSnapshotEntry) -> bool {
    if b.item_type == ItemType::Folder {
        return b.rel_path != r.rel_path;
    }
    if b.size != r.size as i64 {
        return true;
    }
    if let (Some(be), Some(re)) = (b.etag.as_deref(), r.etag.as_deref()) {
        if be != re {
            return true;
        }
    }
    if let (Some(bs), Some(rs)) = (b.sha1.as_deref(), r.sha1.as_deref()) {
        if !bs.eq_ignore_ascii_case(rs) {
            return true;
        }
    }
    false
}

/// Orchestrates 3-way reconciliation, two-lane transfer execution, event-stream updates,
/// conflict resolution, and strict Dropbox-style deselect cleanup.
pub struct SyncEngine {
    pub client: BoxApiClient,
    pub store: Arc<StateStore>,
    pub executor: TwoLaneExecutor,
    pub transfer_config: TransferConfig,
    pub policy: ReconcilePolicy,
}

impl SyncEngine {
    pub fn new(
        client: BoxApiClient,
        store: Arc<StateStore>,
        executor: TwoLaneExecutor,
        transfer_config: TransferConfig,
        policy: ReconcilePolicy,
    ) -> Self {
        Self {
            client,
            store,
            executor,
            transfer_config,
            policy,
        }
    }

    /// Runs a reconcile + execute pass for `root`.
    /// When `scan_local` is `false` (e.g., `LowFreqClone` outside its 24h local scan),
    /// remote updates are still applied live without scanning local disk.
    pub async fn reconcile_and_sync_root(
        &self,
        root: &SyncRoot,
        scan_local: bool,
    ) -> Result<SyncRunReport, ReconcileError> {
        let root_dir = effective_sync_root_path(root).to_path_buf();
        verify_root_marker(&root_dir, &root.root_marker_uuid)?;

        let exclusions = self.store.list_exclusion_rules(root.id)?;
        let ignore = IgnoreFilter::load_from_root(&root_dir, &exclusions);

        let remote = fetch_remote_tree(&self.client, &root.box_folder_id, &ignore).await?;
        let local = if scan_local {
            Some(scan_local_tree(&root_dir, &ignore)?)
        } else {
            None
        };
        let baseline = self.store.list_tracked_items_for_root(root.id)?;

        let outcome = reconcile_three_way(
            root.id,
            &baseline,
            local.as_deref(),
            &remote,
            &self.policy,
            |rel_path| {
                let path = root_dir.join(rel_path);
                compute_sha1_hex_sync(&path).ok()
            },
        );

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id,
                detected_file_deletes,
                limit,
                sample_paths,
            } => {
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Error,
                    category: "circuit_breaker".to_string(),
                    sync_root_id: Some(sync_root_id),
                    box_id: None,
                    rel_path: sample_paths.first().cloned(),
                    message: format!(
                        "Mass local deletion circuit breaker tripped: {detected_file_deletes} file deletes > limit {limit}"
                    ),
                    details_json: serde_json::to_string(&sample_paths).ok(),
                });
                Ok(SyncRunReport::CircuitBreakerTripped {
                    sync_root_id,
                    detected_file_deletes,
                    limit,
                    sample_paths,
                })
            }
            ReconcileOutcome::Planned { actions } => {
                let report = self.execute_plan(root, &root_dir, actions).await?;
                if scan_local {
                    self.store
                        .update_sync_root_last_full_scan(root.id, Utc::now())?;
                }
                Ok(report)
            }
        }
    }

    /// Consumes Box User Event Stream updates since the persisted cursor and applies changes live
    /// for both `ActiveTwoWay` and `LowFreqClone` roots.
    pub async fn apply_remote_events(&self, root: &SyncRoot) -> Result<SyncRunReport, ReconcileError> {
        let reports = self
            .apply_remote_events_for_roots(std::slice::from_ref(root))
            .await?;
        Ok(reports
            .into_iter()
            .next()
            .map(|(_, rep)| rep)
            .unwrap_or(SyncRunReport::Completed {
                actions_executed: 0,
                uploads: 0,
                downloads: 0,
                remote_moves: 0,
                local_moves: 0,
                remote_deletes: 0,
                local_deletes: 0,
                small_conflicts_resolved: 0,
                large_conflicts_flagged: 0,
            }))
    }

    /// Consumes Box User Event Stream updates once for all enabled `roots`, advancing the persisted
    /// cursor only after every root succeeds without tripping the circuit breaker.
    pub async fn apply_remote_events_for_roots(
        &self,
        roots: &[SyncRoot],
    ) -> Result<Vec<(i64, SyncRunReport)>, ReconcileError> {
        if roots.is_empty() {
            return Ok(Vec::new());
        }

        let Some(initial_pos) = self.store.event_stream_position()? else {
            let now_pos = self.client.get_current_stream_position().await?;
            let mut reports = Vec::with_capacity(roots.len());
            for root in roots {
                let scan_local = root.sync_mode == SyncMode::ActiveTwoWay;
                let report = self.reconcile_and_sync_root(root, scan_local).await?;
                reports.push((root.id, report));
            }
            if !reports
                .iter()
                .any(|(_, rep)| matches!(rep, SyncRunReport::CircuitBreakerTripped { .. }))
            {
                self.store.set_event_stream_position(&now_pos)?;
            }
            return Ok(reports);
        };

        const MAX_EVENT_PAGES: usize = 20;
        let mut cursor = initial_pos;
        let mut saw_events = false;
        for _ in 0..MAX_EVENT_PAGES {
            let events = self.client.get_events(&cursor, 500).await?;
            let has_entries = !events.entries.is_empty();
            if has_entries {
                saw_events = true;
            }
            let next_pos = events.next_stream_position;
            let unchanged = next_pos == cursor;
            cursor = next_pos;
            if !has_entries || unchanged {
                break;
            }
        }

        let mut reports = Vec::with_capacity(roots.len());
        if saw_events {
            for root in roots {
                let scan_local = root.sync_mode == SyncMode::ActiveTwoWay;
                let report = self.reconcile_and_sync_root(root, scan_local).await?;
                reports.push((root.id, report));
            }
        }

        if !reports
            .iter()
            .any(|(_, rep)| matches!(rep, SyncRunReport::CircuitBreakerTripped { .. }))
        {
            self.store.set_event_stream_position(&cursor)?;
        }
        Ok(reports)
    }

    async fn execute_plan(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        actions: Vec<SyncAction>,
    ) -> Result<SyncRunReport, ReconcileError> {
        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        for item in self.store.list_tracked_items_for_root(root.id)? {
            if item.item_type == ItemType::Folder {
                folder_id_map.insert(item.rel_path, item.box_id);
            }
        }

        let mut untracks = Vec::new();
        let mut create_local_folders = Vec::new();
        let mut local_moves = Vec::new();
        let mut create_remote_folders = Vec::new();
        let mut remote_moves = Vec::new();
        let mut adopts = Vec::new();
        let mut large_conflicts = Vec::new();
        let mut transfers = Vec::new();
        let mut delete_locals = Vec::new();
        let mut delete_remotes = Vec::new();

        for action in actions {
            match action {
                SyncAction::UntrackItem { box_id } => untracks.push(box_id),
                SyncAction::CreateLocalFolder { remote } => create_local_folders.push(remote),
                a @ SyncAction::LocalMoveRename { .. } => local_moves.push(a),
                a @ SyncAction::CreateRemoteFolder { .. } => create_remote_folders.push(a),
                a @ SyncAction::RemoteMoveRename { .. } => remote_moves.push(a),
                a @ SyncAction::AdoptExisting { .. } => adopts.push(a),
                a @ SyncAction::FlagLargeConflict { .. } => large_conflicts.push(a),
                a @ (SyncAction::UploadNewFile { .. }
                | SyncAction::UploadFileVersion { .. }
                | SyncAction::DownloadFile { .. }
                | SyncAction::ResolveSmallConflict { .. }) => transfers.push(a),
                a @ SyncAction::DeleteLocal { .. } => delete_locals.push(a),
                a @ SyncAction::DeleteRemote { .. } => delete_remotes.push(a),
            }
        }

        let mut actions_executed = 0usize;
        let mut uploads = 0usize;
        let mut downloads = 0usize;
        let mut remote_move_count = 0usize;
        let mut local_move_count = 0usize;
        let mut remote_delete_count = 0usize;
        let mut local_delete_count = 0usize;
        let mut small_conflicts_resolved = 0usize;
        let mut large_conflicts_flagged = 0usize;

        for box_id in untracks {
            if self.store.delete_tracked_item(&box_id)? {
                actions_executed += 1;
            }
        }

        create_local_folders.sort_by_key(|r| path_depth(&r.rel_path));
        for remote in create_local_folders {
            let local_path = root_dir.join(&remote.rel_path);
            fs::create_dir_all(&local_path)?;
            folder_id_map.insert(remote.rel_path.clone(), remote.box_id.clone());
            self.store
                .upsert_tracked_item(&tracked_from_remote_and_path(&remote, root.id, &local_path)?)?;
            actions_executed += 1;
        }

        local_moves.sort_by_key(|a| match a {
            SyncAction::LocalMoveRename { from_rel_path, .. } => path_depth(from_rel_path),
            _ => 0,
        });
        for mv in local_moves {
            if let SyncAction::LocalMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                item_type,
                remote,
                also_download,
            } = mv
            {
                let src = root_dir.join(&from_rel_path);
                let dst = root_dir.join(&to_rel_path);
                let mut effective_also_download = also_download;
                if src.exists() {
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::rename(&src, &dst)?;
                    local_move_count += 1;
                } else if !dst.exists() {
                    if item_type == ItemType::Folder {
                        fs::create_dir_all(&dst)?;
                    } else {
                        effective_also_download = true;
                    }
                }
                if item_type == ItemType::Folder {
                    folder_id_map.remove(&from_rel_path);
                    folder_id_map.insert(to_rel_path.clone(), box_id.clone());
                }
                if effective_also_download && item_type == ItemType::File {
                    let dl = download_file_resumable(
                        &self.client,
                        &self.store,
                        &DownloadRequest {
                            sync_root_id: root.id,
                            box_file_id: &remote.box_id,
                            rel_path: &to_rel_path,
                            target_path: &dst,
                            expected_etag: remote.etag.as_deref(),
                            expected_sha1: remote.sha1.as_deref(),
                            expected_size: Some(remote.size),
                        },
                    )
                    .await?;
                    self.store.upsert_tracked_item(&tracked_from_download(
                        root.id,
                        &remote,
                        &dl,
                    ))?;
                    downloads += 1;
                } else {
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_path(&remote, root.id, &dst)?)?;
                }
                actions_executed += 1;
            }
        }

        create_remote_folders.sort_by_key(|a| match a {
            SyncAction::CreateRemoteFolder { rel_path, .. } => path_depth(rel_path),
            _ => 0,
        });
        for action in create_remote_folders {
            if let SyncAction::CreateRemoteFolder {
                rel_path,
                name,
                local,
            } = action
            {
                let parent_id = resolve_parent_box_id(&rel_path, &root.box_folder_id, &folder_id_map)?;
                let entry = self.client.create_folder(&parent_id, &name).await?;
                folder_id_map.insert(rel_path.clone(), entry.id.clone());
                self.store.upsert_tracked_item(&tracked_from_box_entry(
                    root.id,
                    &entry,
                    &rel_path,
                    Some(&local),
                    None,
                ))?;
                actions_executed += 1;
            }
        }

        remote_moves.sort_by_key(|a| match a {
            SyncAction::RemoteMoveRename { to_rel_path, .. } => path_depth(to_rel_path),
            _ => 0,
        });
        let mut moved_folder_prefixes: Vec<(String, String)> = Vec::new();
        for action in remote_moves {
            if let SyncAction::RemoteMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                new_name,
                item_type,
                etag,
            } = action
            {
                let moved_with_ancestor = moved_folder_prefixes.iter().any(|(from_pfx, to_pfx)| {
                    from_rel_path
                        .strip_prefix(from_pfx)
                        .and_then(|s| s.strip_prefix('/'))
                        .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
                });

                let dst = root_dir.join(&to_rel_path);
                let local_snap = snapshot_single_local(&dst, &to_rel_path).ok();

                if moved_with_ancestor {
                    if item_type == ItemType::Folder {
                        folder_id_map.remove(&from_rel_path);
                        folder_id_map.insert(to_rel_path.clone(), box_id.clone());
                        moved_folder_prefixes.push((from_rel_path, to_rel_path.clone()));
                    }
                    if let Some(mut existing) = self.store.get_tracked_item_by_box_id(&box_id)? {
                        let now = format_utc(Utc::now());
                        existing.rel_path = to_rel_path;
                        existing.name = new_name;
                        if let Some(ref snap) = local_snap {
                            existing.local_mtime_ns = Some(snap.mtime_ns);
                            existing.local_dev = snap.dev;
                            existing.local_ino = snap.ino;
                        }
                        existing.sync_state = SyncState::Synced;
                        existing.last_synced_at = Some(now.clone());
                        existing.updated_at = now;
                        self.store.upsert_tracked_item(&existing)?;
                    }
                    actions_executed += 1;
                    continue;
                }

                let new_parent_id =
                    resolve_parent_box_id(&to_rel_path, &root.box_folder_id, &folder_id_map)?;
                let entry = match item_type {
                    ItemType::File => {
                        self.client
                            .move_or_rename_file(
                                &box_id,
                                Some(&new_parent_id),
                                Some(&new_name),
                                etag.as_deref(),
                            )
                            .await?
                    }
                    ItemType::Folder => {
                        let e = self
                            .client
                            .move_or_rename_folder(
                                &box_id,
                                Some(&new_parent_id),
                                Some(&new_name),
                                etag.as_deref(),
                            )
                            .await?;
                        folder_id_map.remove(&from_rel_path);
                        folder_id_map.insert(to_rel_path.clone(), box_id.clone());
                        moved_folder_prefixes.push((from_rel_path, to_rel_path.clone()));
                        e
                    }
                };
                self.store.upsert_tracked_item(&tracked_from_box_entry(
                    root.id,
                    &entry,
                    &to_rel_path,
                    local_snap.as_ref(),
                    None,
                ))?;
                remote_move_count += 1;
                actions_executed += 1;
            }
        }

        for action in adopts {
            if let SyncAction::AdoptExisting { remote, local } = action {
                if remote.item_type == ItemType::Folder {
                    folder_id_map.insert(remote.rel_path.clone(), remote.box_id.clone());
                }
                self.store.upsert_tracked_item(&tracked_from_remote_and_local(
                    root.id, &remote, &local,
                ))?;
                actions_executed += 1;
            }
        }

        for action in large_conflicts {
            if let SyncAction::FlagLargeConflict {
                box_id,
                rel_path,
                remote,
                local_size,
            } = action
            {
                let existing = self.store.get_tracked_item_by_box_id(&box_id)?;
                let mut item = existing.unwrap_or_else(|| TrackedItem {
                    box_id: box_id.clone(),
                    sync_root_id: root.id,
                    parent_box_id: remote.parent_box_id.clone(),
                    item_type: remote.item_type,
                    rel_path: rel_path.clone(),
                    name: remote.name.clone(),
                    size: remote.size as i64,
                    sha1: remote.sha1.clone(),
                    etag: remote.etag.clone(),
                    remote_modified_at: remote.modified_at.clone(),
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::ConflictPendingUser,
                    last_synced_at: None,
                    updated_at: format_utc(Utc::now()),
                });
                item.sync_state = SyncState::ConflictPendingUser;
                item.etag = remote.etag.clone().or(item.etag);
                item.sha1 = remote.sha1.clone().or(item.sha1);
                item.updated_at = format_utc(Utc::now());
                self.store.upsert_tracked_item(&item)?;
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "conflict_pending_user".to_string(),
                    sync_root_id: Some(root.id),
                    box_id: Some(box_id),
                    rel_path: Some(rel_path),
                    message: format!(
                        "Paused large file conflict (local={local_size} B, remote={} B) for user choice",
                        remote.size
                    ),
                    details_json: None,
                });
                large_conflicts_flagged += 1;
                actions_executed += 1;
            }
        }

        // Execute file transfers via Two-Lane Executor!
        let mut transfer_tasks = Vec::with_capacity(transfers.len());
        for action in transfers {
            let lane = match &action {
                SyncAction::UploadNewFile { local, .. }
                | SyncAction::UploadFileVersion { local, .. } => {
                    self.executor.lane_for_size(local.size)
                }
                SyncAction::DownloadFile { remote } => self.executor.lane_for_size(remote.size),
                SyncAction::ResolveSmallConflict { remote, .. } => {
                    self.executor.lane_for_size(remote.size)
                }
                _ => TransferLane::Fast,
            };

            let client = self.client.clone();
            let store = Arc::clone(&self.store);
            let transfer_cfg = self.transfer_config.clone();
            let policy = self.policy.clone();
            let root_id = root.id;
            let root_box_folder_id = root.box_folder_id.clone();
            let root_dir = root_dir.to_path_buf();
            let folder_map_snapshot = folder_id_map.clone();

            transfer_tasks.push((
                lane,
                async move {
                    execute_single_transfer_action(
                        &client,
                        &store,
                        &transfer_cfg,
                        &policy,
                        root_id,
                        &root_box_folder_id,
                        &root_dir,
                        &folder_map_snapshot,
                        action,
                    )
                    .await
                },
            ));
        }

        let transfer_results = self.executor.execute_all(transfer_tasks).await;
        for res in transfer_results {
            match res? {
                TransferOutcomeKind::Uploaded => {
                    uploads += 1;
                    actions_executed += 1;
                }
                TransferOutcomeKind::Downloaded => {
                    downloads += 1;
                    actions_executed += 1;
                }
                TransferOutcomeKind::SmallConflictResolved => {
                    small_conflicts_resolved += 1;
                    downloads += 1;
                    uploads += 1;
                    actions_executed += 1;
                }
                TransferOutcomeKind::LargeConflictFlagged => {
                    large_conflicts_flagged += 1;
                    actions_executed += 1;
                }
            }
        }

        // Deletions: deepest paths first so child deletions precede parent folder deletions.
        delete_locals.sort_by(|a, b| match (a, b) {
            (
                SyncAction::DeleteLocal { rel_path: pa, .. },
                SyncAction::DeleteLocal { rel_path: pb, .. },
            ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
            _ => std::cmp::Ordering::Equal,
        });
        for action in delete_locals {
            if let SyncAction::DeleteLocal {
                box_id,
                rel_path,
                ..
            } = action
            {
                let target = root_dir.join(&rel_path);
                unlink_local_path(&target)?;
                self.store.delete_tracked_item(&box_id)?;
                local_delete_count += 1;
                actions_executed += 1;
            }
        }

        if !delete_remotes.is_empty() {
            // Re-verify .boxsync-root UUID marker immediately before propagating any deletions to Box.
            verify_root_marker(root_dir, &root.root_marker_uuid)?;
            delete_remotes.sort_by(|a, b| match (a, b) {
                (
                    SyncAction::DeleteRemote { rel_path: pa, .. },
                    SyncAction::DeleteRemote { rel_path: pb, .. },
                ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
                _ => std::cmp::Ordering::Equal,
            });
            for action in delete_remotes {
                if let SyncAction::DeleteRemote {
                    box_id,
                    item_type,
                    etag,
                    ..
                } = action
                {
                    let res = match item_type {
                        ItemType::File => self.client.delete_file(&box_id, etag.as_deref()).await,
                        ItemType::Folder => {
                            self.client
                                .delete_folder(&box_id, true, etag.as_deref())
                                .await
                        }
                    };
                    match res {
                        Ok(()) | Err(BoxApiError::NotFound(_)) => {
                            self.store.delete_tracked_item(&box_id)?;
                            remote_delete_count += 1;
                            actions_executed += 1;
                        }
                        Err(e) => return Err(ReconcileError::Api(e)),
                    }
                }
            }
        }

        Ok(SyncRunReport::Completed {
            actions_executed,
            uploads,
            downloads,
            remote_moves: remote_move_count,
            local_moves: local_move_count,
            remote_deletes: remote_delete_count,
            local_deletes: local_delete_count,
            small_conflicts_resolved,
            large_conflicts_flagged,
        })
    }

    /// Resolves a `ConflictPendingUser` (`>= 500 MB`) item according to the user's decision.
    pub async fn resolve_large_conflict(
        &self,
        root: &SyncRoot,
        box_id: &str,
        choice: ConflictResolutionChoice,
    ) -> Result<TrackedItem, ReconcileError> {
        let root_dir = effective_sync_root_path(root).to_path_buf();
        verify_root_marker(&root_dir, &root.root_marker_uuid)?;

        let item = self
            .store
            .get_tracked_item_by_box_id(box_id)?
            .ok_or_else(|| ReconcileError::TrackedItemNotFound(box_id.to_string()))?;

        let local_path = root_dir.join(&item.rel_path);
        let remote_entry = self.client.get_file_info(box_id).await?;
        let parent_id = remote_entry
            .parent
            .as_ref()
            .map(|p| p.id.clone())
            .or_else(|| item.parent_box_id.clone())
            .unwrap_or_else(|| root.box_folder_id.clone());

        let updated = match choice {
            ConflictResolutionChoice::KeepLocal => {
                let up = upload_file_smart(
                    &self.client,
                    &self.store,
                    &UploadRequest {
                        sync_root_id: root.id,
                        rel_path: &item.rel_path,
                        parent_folder_id: &parent_id,
                        existing_file_id: Some(box_id),
                        if_match_etag: remote_entry.etag.as_deref(),
                        local_path: &local_path,
                        content_modified_at: None,
                    },
                    &self.transfer_config,
                )
                .await?;
                let local_snap = snapshot_single_local(&local_path, &item.rel_path).ok();
                tracked_from_box_entry(
                    root.id,
                    &up.entry,
                    &item.rel_path,
                    local_snap.as_ref(),
                    Some(up.file_sha1_hex),
                )
            }
            ConflictResolutionChoice::KeepBox => {
                let dl = download_file_resumable(
                    &self.client,
                    &self.store,
                    &DownloadRequest {
                        sync_root_id: root.id,
                        box_file_id: box_id,
                        rel_path: &item.rel_path,
                        target_path: &local_path,
                        expected_etag: remote_entry.etag.as_deref(),
                        expected_sha1: remote_entry.sha1.as_deref(),
                        expected_size: remote_entry.size,
                    },
                )
                .await?;
                let remote_snap = remote_snapshot_from_entry(
                    &remote_entry,
                    &item.rel_path,
                    dl.size,
                    Some(dl.sha1_hex.clone()),
                );
                tracked_from_download(root.id, &remote_snap, &dl)
            }
            ConflictResolutionChoice::KeepBoth => {
                let conflict_rel = format_conflict_rel_path(
                    &item.rel_path,
                    self.policy.effective_date(),
                    &self.policy.hostname,
                );
                let conflict_path = root_dir.join(&conflict_rel);
                if local_path.exists() {
                    fs::rename(&local_path, &conflict_path)?;
                }

                let dl = download_file_resumable(
                    &self.client,
                    &self.store,
                    &DownloadRequest {
                        sync_root_id: root.id,
                        box_file_id: box_id,
                        rel_path: &item.rel_path,
                        target_path: &local_path,
                        expected_etag: remote_entry.etag.as_deref(),
                        expected_sha1: remote_entry.sha1.as_deref(),
                        expected_size: remote_entry.size,
                    },
                )
                .await?;

                if conflict_path.exists() {
                    let up = upload_file_smart(
                        &self.client,
                        &self.store,
                        &UploadRequest {
                            sync_root_id: root.id,
                            rel_path: &conflict_rel,
                            parent_folder_id: &parent_id,
                            existing_file_id: None,
                            if_match_etag: None,
                            local_path: &conflict_path,
                            content_modified_at: None,
                        },
                        &self.transfer_config,
                    )
                    .await?;
                    let c_snap = snapshot_single_local(&conflict_path, &conflict_rel).ok();
                    self.store.upsert_tracked_item(&tracked_from_box_entry(
                        root.id,
                        &up.entry,
                        &conflict_rel,
                        c_snap.as_ref(),
                        Some(up.file_sha1_hex),
                    ))?;
                }

                let remote_snap = remote_snapshot_from_entry(
                    &remote_entry,
                    &item.rel_path,
                    dl.size,
                    Some(dl.sha1_hex.clone()),
                );
                tracked_from_download(root.id, &remote_snap, &dl)
            }
        };

        self.store.upsert_tracked_item(&updated)?;
        Ok(updated)
    }

    /// Strict Dropbox-style folder/file deselect:
    /// checks for unsynced local edits first (`AbortIfDirty` / `UploadDirtyThenRemove` / `DiscardLocalEdits`),
    /// deletes clean local copies directly from Linux disk (never Trash and never touching Box),
    /// records an exclusion rule, removes SQLite rows, and reclaims DB pages via `incremental_vacuum`.
    pub async fn deselect_subtree_strict(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
        dirty_policy: DeselectDirtyPolicy,
    ) -> Result<DeselectReport, ReconcileError> {
        let trimmed = normalize_rel_path(rel_path_prefix);
        if trimmed.is_empty() {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot deselect empty subtree prefix; use deselect_root_strict",
            )));
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        verify_root_marker(&root_dir, &root.root_marker_uuid)?;

        let tracked = self
            .store
            .list_tracked_items_under_prefix(root.id, &trimmed)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();

        let target_path = root_dir.join(&trimmed);
        let mut dirty_files: Vec<(String, Option<&TrackedItem>)> = Vec::new();

        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.is_file() {
                if is_path_dirty_for_deselect(&target_path, &meta, tracked_by_rel.get(trimmed.as_str()).copied()) {
                    dirty_files.push((trimmed.clone(), tracked_by_rel.get(trimmed.as_str()).copied()));
                }
            } else if meta.is_dir() {
                let exclusions = self.store.list_exclusion_rules(root.id)?;
                let ignore = IgnoreFilter::load_from_root(&root_dir, &exclusions);
                let local_items = scan_local_tree(&target_path, &ignore)?;
                for l in local_items {
                    if l.item_type != ItemType::File {
                        continue;
                    }
                    let full_rel = format!("{trimmed}/{}", l.rel_path);
                    let full_path = root_dir.join(&full_rel);
                    let fmeta = fs::symlink_metadata(&full_path)?;
                    let base_opt = tracked_by_rel.get(full_rel.as_str()).copied();
                    if is_path_dirty_for_deselect(&full_path, &fmeta, base_opt) {
                        dirty_files.push((full_rel, base_opt));
                    }
                }
            }
        }

        if !dirty_files.is_empty() {
            match dirty_policy {
                DeselectDirtyPolicy::AbortIfDirty => {
                    return Err(ReconcileError::DirtyLocalEdits {
                        rel_path_prefix: trimmed,
                        dirty_paths: dirty_files.into_iter().map(|(p, _)| p).collect(),
                    });
                }
                DeselectDirtyPolicy::UploadDirtyThenRemove => {
                    let all_tracked = self.store.list_tracked_items_for_root(root.id)?;
                    self.upload_dirty_files_before_deselect(
                        root,
                        &root_dir,
                        &all_tracked,
                        dirty_files,
                    )
                    .await?;
                }
                DeselectDirtyPolicy::DiscardLocalEdits => {}
            }
        }

        // Unlink clean local copies directly (never Trash, never Box DELETE).
        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if !meta.file_type().is_symlink() {
                if meta.is_dir() {
                    fs::remove_dir_all(&target_path)?;
                } else if meta.is_file() {
                    fs::remove_file(&target_path)?;
                }
            }
        }

        self.store
            .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, &trimmed)?;
        let report = self.store.deselect_subtree(root.id, &trimmed)?;
        Ok(report)
    }

    /// Strict Dropbox-style full sync root deselect:
    /// checks for unsynced local edits first (`AbortIfDirty` / `UploadDirtyThenRemove` / `DiscardLocalEdits`),
    /// optionally deletes clean local files directly from Linux disk (never Trash, never touching Box),
    /// removes the `sync_roots` row (cascading `tracked_items`), and runs `PRAGMA incremental_vacuum`.
    pub async fn deselect_root_strict(
        &self,
        root: &SyncRoot,
        dirty_policy: DeselectDirtyPolicy,
        delete_local_files: bool,
    ) -> Result<DeselectReport, ReconcileError> {
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if delete_local_files && root_dir.is_dir() {
            verify_root_marker(&root_dir, &root.root_marker_uuid)?;

            let tracked = self.store.list_tracked_items_for_root(root.id)?;
            let tracked_by_rel: HashMap<&str, &TrackedItem> =
                tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();

            let exclusions = self.store.list_exclusion_rules(root.id)?;
            let ignore = IgnoreFilter::load_from_root(&root_dir, &exclusions);
            let local_items = scan_local_tree(&root_dir, &ignore)?;
            let mut dirty_files: Vec<(String, Option<&TrackedItem>)> = Vec::new();
            for l in local_items {
                if l.item_type != ItemType::File {
                    continue;
                }
                let full_path = root_dir.join(&l.rel_path);
                let meta = fs::symlink_metadata(&full_path)?;
                let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                if is_path_dirty_for_deselect(&full_path, &meta, base_opt) {
                    dirty_files.push((l.rel_path, base_opt));
                }
            }

            if !dirty_files.is_empty() {
                match dirty_policy {
                    DeselectDirtyPolicy::AbortIfDirty => {
                        return Err(ReconcileError::DirtyLocalEdits {
                            rel_path_prefix: root.name.clone(),
                            dirty_paths: dirty_files.into_iter().map(|(p, _)| p).collect(),
                        });
                    }
                    DeselectDirtyPolicy::UploadDirtyThenRemove => {
                        self.upload_dirty_files_before_deselect(
                            root,
                            &root_dir,
                            &tracked,
                            dirty_files,
                        )
                        .await?;
                    }
                    DeselectDirtyPolicy::DiscardLocalEdits => {}
                }
            }

            if let Ok(meta) = fs::symlink_metadata(&root_dir) {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    fs::remove_dir_all(&root_dir)?;
                }
            }
        }

        Ok(self.store.deselect_sync_root(root.id)?)
    }

    async fn upload_dirty_files_before_deselect(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        tracked: &[TrackedItem],
        dirty_files: Vec<(String, Option<&TrackedItem>)>,
    ) -> Result<(), ReconcileError> {
        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        for item in tracked {
            if item.item_type == ItemType::Folder {
                folder_id_map.insert(item.rel_path.clone(), item.box_id.clone());
            }
        }
        for (rel, base_opt) in dirty_files {
            let parent_id = ensure_remote_parents_exist(
                &self.client,
                &self.store,
                root.id,
                &root.box_folder_id,
                root_dir,
                &rel,
                &mut folder_id_map,
            )
            .await?;
            let full_path = root_dir.join(&rel);
            upload_file_smart(
                &self.client,
                &self.store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: &rel,
                    parent_folder_id: &parent_id,
                    existing_file_id: base_opt.map(|b| b.box_id.as_str()),
                    if_match_etag: base_opt.and_then(|b| b.etag.as_deref()),
                    local_path: &full_path,
                    content_modified_at: None,
                },
                &self.transfer_config,
            )
            .await?;
        }
        Ok(())
    }
}

enum TransferOutcomeKind {
    Uploaded,
    Downloaded,
    SmallConflictResolved,
    LargeConflictFlagged,
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_transfer_action(
    client: &BoxApiClient,
    store: &StateStore,
    transfer_cfg: &TransferConfig,
    policy: &ReconcilePolicy,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    folder_id_map: &HashMap<String, String>,
    action: SyncAction,
) -> Result<TransferOutcomeKind, ReconcileError> {
    match action {
        SyncAction::UploadNewFile {
            rel_path, local, ..
        } => {
            let parent_id = resolve_parent_box_id(&rel_path, root_box_folder_id, folder_id_map)?;
            let local_path = root_dir.join(&rel_path);
            let up = upload_file_smart(
                client,
                store,
                &UploadRequest {
                    sync_root_id: root_id,
                    rel_path: &rel_path,
                    parent_folder_id: &parent_id,
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &local_path,
                    content_modified_at: None,
                },
                transfer_cfg,
            )
            .await?;
            let fresh_local = snapshot_single_local(&local_path, &rel_path).unwrap_or(local);
            store.upsert_tracked_item(&tracked_from_box_entry(
                root_id,
                &up.entry,
                &rel_path,
                Some(&fresh_local),
                Some(up.file_sha1_hex),
            ))?;
            Ok(TransferOutcomeKind::Uploaded)
        }
        SyncAction::UploadFileVersion {
            box_id,
            rel_path,
            etag,
            local,
        } => {
            let parent_id = resolve_parent_box_id(&rel_path, root_box_folder_id, folder_id_map)?;
            let local_path = root_dir.join(&rel_path);
            let res = upload_file_smart(
                client,
                store,
                &UploadRequest {
                    sync_root_id: root_id,
                    rel_path: &rel_path,
                    parent_folder_id: &parent_id,
                    existing_file_id: Some(&box_id),
                    if_match_etag: etag.as_deref(),
                    local_path: &local_path,
                    content_modified_at: None,
                },
                transfer_cfg,
            )
            .await;

            match res {
                Ok(up) => {
                    let fresh_local =
                        snapshot_single_local(&local_path, &rel_path).unwrap_or(local);
                    store.upsert_tracked_item(&tracked_from_box_entry(
                        root_id,
                        &up.entry,
                        &rel_path,
                        Some(&fresh_local),
                        Some(up.file_sha1_hex),
                    ))?;
                    Ok(TransferOutcomeKind::Uploaded)
                }
                Err(TransferError::Api(BoxApiError::PreconditionFailed { .. })) => {
                    // Remote etag raced with our upload: split by 500 MB conflict policy.
                    let remote_entry = client.get_file_info(&box_id).await?;
                    let remote_size = remote_entry.size.unwrap_or(0);
                    let max_size = local.size.max(remote_size);
                    if max_size >= policy.large_conflict_threshold_bytes {
                        let item = TrackedItem {
                            box_id: box_id.clone(),
                            sync_root_id: root_id,
                            parent_box_id: remote_entry.parent.as_ref().map(|p| p.id.clone()),
                            item_type: ItemType::File,
                            rel_path: rel_path.clone(),
                            name: remote_entry.name.clone(),
                            size: remote_size as i64,
                            sha1: remote_entry.sha1.clone(),
                            etag: remote_entry.etag.clone(),
                            remote_modified_at: remote_entry
                                .content_modified_at
                                .or(remote_entry.modified_at),
                            local_mtime_ns: Some(local.mtime_ns),
                            local_dev: local.dev,
                            local_ino: local.ino,
                            sync_state: SyncState::ConflictPendingUser,
                            last_synced_at: None,
                            updated_at: format_utc(Utc::now()),
                        };
                        store.upsert_tracked_item(&item)?;
                        Ok(TransferOutcomeKind::LargeConflictFlagged)
                    } else {
                        let conflict_rel = format_conflict_rel_path(
                            &rel_path,
                            policy.effective_date(),
                            &policy.hostname,
                        );
                        let remote_snap = remote_snapshot_from_entry(
                            &remote_entry,
                            &rel_path,
                            remote_size,
                            remote_entry.sha1.clone(),
                        );
                        resolve_small_conflict_transfer(
                            client,
                            store,
                            transfer_cfg,
                            root_id,
                            root_box_folder_id,
                            root_dir,
                            folder_id_map,
                            &rel_path,
                            &conflict_rel,
                            &remote_snap,
                        )
                        .await?;
                        Ok(TransferOutcomeKind::SmallConflictResolved)
                    }
                }
                Err(err) => Err(ReconcileError::Transfer(err)),
            }
        }
        SyncAction::DownloadFile { remote } => {
            let target_path = root_dir.join(&remote.rel_path);
            let dl = download_file_resumable(
                client,
                store,
                &DownloadRequest {
                    sync_root_id: root_id,
                    box_file_id: &remote.box_id,
                    rel_path: &remote.rel_path,
                    target_path: &target_path,
                    expected_etag: remote.etag.as_deref(),
                    expected_sha1: remote.sha1.as_deref(),
                    expected_size: Some(remote.size),
                },
            )
            .await?;
            store.upsert_tracked_item(&tracked_from_download(root_id, &remote, &dl))?;
            Ok(TransferOutcomeKind::Downloaded)
        }
        SyncAction::ResolveSmallConflict {
            rel_path,
            conflict_rel_path,
            remote,
            ..
        } => {
            resolve_small_conflict_transfer(
                client,
                store,
                transfer_cfg,
                root_id,
                root_box_folder_id,
                root_dir,
                folder_id_map,
                &rel_path,
                &conflict_rel_path,
                &remote,
            )
            .await?;
            Ok(TransferOutcomeKind::SmallConflictResolved)
        }
        _ => unreachable!("non-transfer action dispatched to transfer lane"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_small_conflict_transfer(
    client: &BoxApiClient,
    store: &StateStore,
    transfer_cfg: &TransferConfig,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    folder_id_map: &HashMap<String, String>,
    rel_path: &str,
    conflict_rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<(), ReconcileError> {
    let local_path = root_dir.join(rel_path);
    let conflict_path = root_dir.join(conflict_rel_path);
    if let Some(parent) = conflict_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&local_path, &conflict_path)?;

    let dl = download_file_resumable(
        client,
        store,
        &DownloadRequest {
            sync_root_id: root_id,
            box_file_id: &remote.box_id,
            rel_path,
            target_path: &local_path,
            expected_etag: remote.etag.as_deref(),
            expected_sha1: remote.sha1.as_deref(),
            expected_size: Some(remote.size),
        },
    )
    .await?;
    store.upsert_tracked_item(&tracked_from_download(root_id, remote, &dl))?;

    let parent_id = remote
        .parent_box_id
        .clone()
        .unwrap_or_else(|| {
            resolve_parent_box_id(conflict_rel_path, root_box_folder_id, folder_id_map)
                .unwrap_or_else(|_| root_box_folder_id.to_string())
        });
    let up = upload_file_smart(
        client,
        store,
        &UploadRequest {
            sync_root_id: root_id,
            rel_path: conflict_rel_path,
            parent_folder_id: &parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path: &conflict_path,
            content_modified_at: None,
        },
        transfer_cfg,
    )
    .await?;
    let conflict_snap = snapshot_single_local(&conflict_path, conflict_rel_path).ok();
    store.upsert_tracked_item(&tracked_from_box_entry(
        root_id,
        &up.entry,
        conflict_rel_path,
        conflict_snap.as_ref(),
        Some(up.file_sha1_hex),
    ))?;

    let _ = store.log_activity(&NewActivityEntry {
        level: ActivityLevel::Info,
        category: "conflict_auto_copy".to_string(),
        sync_root_id: Some(root_id),
        box_id: Some(remote.box_id.clone()),
        rel_path: Some(rel_path.to_string()),
        message: format!("Created conflicted copy `{conflict_rel_path}`"),
        details_json: None,
    });
    Ok(())
}

async fn ensure_remote_parents_exist(
    client: &BoxApiClient,
    store: &StateStore,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    rel_path: &str,
    folder_id_map: &mut HashMap<String, String>,
) -> Result<String, ReconcileError> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return Ok(root_box_folder_id.to_string());
    }
    let mut current_parent = root_box_folder_id.to_string();
    let mut accum = String::new();
    for segment in &parts[..parts.len() - 1] {
        accum = if accum.is_empty() {
            (*segment).to_string()
        } else {
            format!("{accum}/{segment}")
        };
        if let Some(existing_id) = folder_id_map.get(&accum) {
            current_parent = existing_id.clone();
            continue;
        }
        let created = client.create_folder(&current_parent, segment).await?;
        let local_snap = snapshot_single_local(&root_dir.join(&accum), &accum).ok();
        store.upsert_tracked_item(&tracked_from_box_entry(
            root_id,
            &created,
            &accum,
            local_snap.as_ref(),
            None,
        ))?;
        folder_id_map.insert(accum.clone(), created.id.clone());
        current_parent = created.id;
    }
    Ok(current_parent)
}

fn verify_root_marker(root_dir: &Path, expected_uuid: &str) -> Result<(), ReconcileError> {
    if !root_dir.is_dir() {
        return Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "sync root directory does not exist".to_string(),
        });
    }
    match read_root_marker(root_dir) {
        Ok(marker) if marker.uuid == expected_uuid => Ok(()),
        Ok(marker) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!(
                ".boxsync-root UUID mismatch (expected {expected_uuid}, found {})",
                marker.uuid
            ),
        }),
        Err(MarkerError::Missing) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: ".boxsync-root marker is missing".to_string(),
        }),
        Err(MarkerError::Invalid(d)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!(".boxsync-root marker invalid: {d}"),
        }),
        Err(MarkerError::Io(e)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: e.to_string(),
        }),
    }
}

fn resolve_parent_box_id(
    rel_path: &str,
    root_box_folder_id: &str,
    folder_id_map: &HashMap<String, String>,
) -> Result<String, ReconcileError> {
    let norm = normalize_rel_path(rel_path);
    match norm.rsplit_once('/') {
        None => Ok(root_box_folder_id.to_string()),
        Some((parent_rel, _)) => folder_id_map
            .get(parent_rel)
            .cloned()
            .ok_or_else(|| ReconcileError::MissingParentFolder(parent_rel.to_string())),
    }
}

fn path_depth(rel_path: &str) -> usize {
    rel_path.split('/').filter(|s| !s.is_empty()).count()
}

/// Directly unlinks a file or folder from Linux disk (NEVER moves to `$HOME/.local/share/Trash`).
fn unlink_local_path(target: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(target)
    } else {
        fs::remove_file(target)
    }
}

fn remote_snapshot_from_entry(
    entry: &BoxEntry,
    rel_path: &str,
    fallback_size: u64,
    fallback_sha1: Option<String>,
) -> RemoteSnapshotEntry {
    RemoteSnapshotEntry {
        box_id: entry.id.clone(),
        parent_box_id: entry.parent.as_ref().map(|p| p.id.clone()),
        rel_path: rel_path.to_string(),
        name: entry.name.clone(),
        item_type: ItemType::File,
        size: entry.size.unwrap_or(fallback_size),
        sha1: entry.sha1.clone().or(fallback_sha1),
        etag: entry.etag.clone(),
        modified_at: entry.content_modified_at.clone().or_else(|| entry.modified_at.clone()),
    }
}

fn is_path_dirty_for_deselect(
    full_path: &Path,
    meta: &fs::Metadata,
    baseline: Option<&TrackedItem>,
) -> bool {
    let Some(b) = baseline else {
        return true;
    };
    if b.sync_state != SyncState::Synced {
        return true;
    }
    if meta.len() as i64 != b.size {
        return true;
    }
    let mtime_ns = metadata_mtime_ns(meta);
    if b.local_mtime_ns == mtime_ns {
        return false;
    }
    if let (Some(b_sha1), Ok(actual_sha1)) =
        (b.sha1.as_deref(), compute_sha1_hex_sync(full_path))
    {
        return !b_sha1.eq_ignore_ascii_case(&actual_sha1);
    }
    true
}

fn snapshot_single_local(path: &Path, rel_path: &str) -> io::Result<LocalSnapshotEntry> {
    let meta = fs::symlink_metadata(path)?;
    let name = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_path)
        .to_string();
    let is_dir = meta.is_dir();
    #[cfg(unix)]
    let (dev, ino) = (Some(meta.dev() as i64), Some(meta.ino() as i64));
    #[cfg(not(unix))]
    let (dev, ino) = (None, None);
    Ok(LocalSnapshotEntry {
        rel_path: rel_path.to_string(),
        name,
        item_type: if is_dir {
            ItemType::Folder
        } else {
            ItemType::File
        },
        size: if is_dir { 0 } else { meta.len() },
        mtime_ns: metadata_mtime_ns(&meta).unwrap_or(0),
        dev,
        ino,
        sha1: None,
    })
}

fn tracked_from_remote_and_path(
    remote: &RemoteSnapshotEntry,
    sync_root_id: i64,
    local_path: &Path,
) -> io::Result<TrackedItem> {
    let snap = snapshot_single_local(local_path, &remote.rel_path).ok();
    Ok(TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: remote.item_type,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone(),
        etag: remote.etag.clone(),
        remote_modified_at: remote.modified_at.clone(),
        local_mtime_ns: snap.as_ref().map(|s| s.mtime_ns),
        local_dev: snap.as_ref().and_then(|s| s.dev),
        local_ino: snap.as_ref().and_then(|s| s.ino),
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
    })
}

fn tracked_from_remote_and_local(
    sync_root_id: i64,
    remote: &RemoteSnapshotEntry,
    local: &LocalSnapshotEntry,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: remote.item_type,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone().or_else(|| local.sha1.clone()),
        etag: remote.etag.clone(),
        remote_modified_at: remote.modified_at.clone(),
        local_mtime_ns: Some(local.mtime_ns),
        local_dev: local.dev,
        local_ino: local.ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
}

fn tracked_from_download(
    sync_root_id: i64,
    remote: &RemoteSnapshotEntry,
    dl: &crate::transfers::DownloadOutcome,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: ItemType::File,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: dl.size as i64,
        sha1: Some(dl.sha1_hex.clone()),
        etag: remote.etag.clone(),
        remote_modified_at: remote.modified_at.clone(),
        local_mtime_ns: dl.local_mtime_ns,
        local_dev: dl.local_dev,
        local_ino: dl.local_ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
}

fn tracked_from_box_entry(
    sync_root_id: i64,
    entry: &BoxEntry,
    rel_path: &str,
    local: Option<&LocalSnapshotEntry>,
    computed_sha1: Option<String>,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    let item_type = if entry.item_type == "folder" {
        ItemType::Folder
    } else {
        ItemType::File
    };
    TrackedItem {
        box_id: entry.id.clone(),
        sync_root_id,
        parent_box_id: entry.parent.as_ref().map(|p| p.id.clone()),
        item_type,
        rel_path: rel_path.to_string(),
        name: entry.name.clone(),
        size: entry
            .size
            .or_else(|| local.map(|l| l.size))
            .unwrap_or(0) as i64,
        sha1: entry
            .sha1
            .clone()
            .or(computed_sha1)
            .or_else(|| local.and_then(|l| l.sha1.clone())),
        etag: entry.etag.clone(),
        remote_modified_at: entry.content_modified_at.clone().or_else(|| entry.modified_at.clone()),
        local_mtime_ns: local.map(|l| l.mtime_ns),
        local_dev: local.and_then(|l| l.dev),
        local_ino: local.and_then(|l| l.ino),
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
}

fn compute_sha1_hex_sync(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha1::new();
    let mut buf = vec![0u8; DEFAULT_HASH_BUFFER_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn detect_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "linux".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> ReconcilePolicy {
        ReconcilePolicy {
            large_conflict_threshold_bytes: DEFAULT_LARGE_CONFLICT_BYTES,
            max_local_deletes_per_batch: 50,
            low_freq_scan_interval: DEFAULT_LOW_FREQ_SCAN_INTERVAL,
            hostname: "thinkpad".to_string(),
            today: NaiveDate::from_ymd_opt(2026, 11, 26),
        }
    }

    fn base_item(id: &str, rel: &str, size: i64, dev: i64, ino: i64) -> TrackedItem {
        TrackedItem {
            box_id: id.to_string(),
            sync_root_id: 1,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: rel.to_string(),
            name: Path::new(rel)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string(),
            size,
            sha1: Some(format!("{id:0>40}")),
            etag: Some("e1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_000),
            local_dev: Some(dev),
            local_ino: Some(ino),
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: String::new(),
        }
    }

    #[test]
    fn test_format_conflict_filename_with_and_without_extension() {
        let d = NaiveDate::from_ymd_opt(2026, 11, 26).unwrap();
        assert_eq!(
            format_conflict_filename("report.pdf", d, "work-box"),
            "report (conflicted copy 2026-11-26 work-box).pdf"
        );
        assert_eq!(
            format_conflict_filename("Makefile", d, "work box"),
            "Makefile (conflicted copy 2026-11-26 work-box)"
        );
        assert_eq!(
            format_conflict_rel_path("sub/data.tar.gz", d, "host1"),
            "sub/data.tar (conflicted copy 2026-11-26 host1).gz"
        );
    }

    #[test]
    fn test_conflict_threshold_500mb_split() {
        let policy = sample_policy();
        let small_base = base_item("f1", "small.bin", 100, 1, 10);
        let small_local = LocalSnapshotEntry {
            rel_path: "small.bin".to_string(),
            name: "small.bin".to_string(),
            item_type: ItemType::File,
            size: 120,
            mtime_ns: 2_000,
            dev: Some(1),
            ino: Some(10),
            sha1: None,
        };
        let small_remote = RemoteSnapshotEntry {
            box_id: "f1".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "small.bin".to_string(),
            name: "small.bin".to_string(),
            item_type: ItemType::File,
            size: 130,
            sha1: Some("b".repeat(40)),
            etag: Some("e2".to_string()),
            modified_at: None,
        };

        let out_small = reconcile_three_way(
            1,
            &[small_base],
            Some(&[small_local]),
            &[small_remote],
            &policy,
            |_| None,
        );
        assert!(matches!(
            out_small,
            ReconcileOutcome::Planned { ref actions }
            if matches!(actions.as_slice(), [SyncAction::ResolveSmallConflict { conflict_rel_path, .. }] if conflict_rel_path == "small (conflicted copy 2026-11-26 thinkpad).bin")
        ));

        let large_base = base_item("f2", "huge.tar", 500 * 1024 * 1024, 1, 20);
        let large_local = LocalSnapshotEntry {
            rel_path: "huge.tar".to_string(),
            name: "huge.tar".to_string(),
            item_type: ItemType::File,
            size: 500 * 1024 * 1024 + 1,
            mtime_ns: 2_000,
            dev: Some(1),
            ino: Some(20),
            sha1: None,
        };
        let large_remote = RemoteSnapshotEntry {
            box_id: "f2".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "huge.tar".to_string(),
            name: "huge.tar".to_string(),
            item_type: ItemType::File,
            size: 500 * 1024 * 1024 + 2,
            sha1: Some("c".repeat(40)),
            etag: Some("e2".to_string()),
            modified_at: None,
        };

        let out_large = reconcile_three_way(
            1,
            &[large_base],
            Some(&[large_local]),
            &[large_remote],
            &policy,
            |_| None,
        );
        assert!(matches!(
            out_large,
            ReconcileOutcome::Planned { ref actions }
            if matches!(actions.as_slice(), [SyncAction::FlagLargeConflict { box_id, .. }] if box_id == "f2")
        ));
    }

    #[test]
    fn test_mass_delete_circuit_breaker_at_50_vs_51() {
        let policy = sample_policy();
        let make_pair = |n: usize| {
            let base: Vec<_> = (0..n)
                .map(|i| base_item(&format!("f{i}"), &format!("doc_{i}.txt"), 10, 1, i as i64 + 1))
                .collect();
            let remote: Vec<_> = (0..n)
                .map(|i| RemoteSnapshotEntry {
                    box_id: format!("f{i}"),
                    parent_box_id: Some("0".to_string()),
                    rel_path: format!("doc_{i}.txt"),
                    name: format!("doc_{i}.txt"),
                    item_type: ItemType::File,
                    size: 10,
                    sha1: base[i].sha1.clone(),
                    etag: Some("e1".to_string()),
                    modified_at: None,
                })
                .collect();
            (base, remote)
        };

        let (base50, remote50) = make_pair(50);
        let ok50 = reconcile_three_way(1, &base50, Some(&[]), &remote50, &policy, |_| None);
        assert!(matches!(ok50, ReconcileOutcome::Planned { ref actions } if actions.len() == 50));

        let (base51, remote51) = make_pair(51);
        let tripped = reconcile_three_way(1, &base51, Some(&[]), &remote51, &policy, |_| None);
        assert!(matches!(
            tripped,
            ReconcileOutcome::CircuitBreakerTripped {
                detected_file_deletes: 51,
                limit: 50,
                ..
            }
        ));
    }
}
