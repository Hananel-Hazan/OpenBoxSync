//! Files saved into an online-only folder while nothing was mounted on it.
//!
//! Until the program runs (after a reboot, after a crash, while it starts) the folder is an ordinary
//! empty directory, and applications can save into it. The mount then covers those files: they look
//! lost and never reach Box. This module saves them into the mounted folder the way an application
//! would, and removes the covered copy only after the save is on disk.
//!
//! It calls the operations of [`OnlineOnlyFs`] directly and never goes through the mount path. A
//! process that waits for its own mount cannot be killed: the kernel holds the waiting thread until
//! the request is answered, and nobody is left to answer it.

use super::super::VIRTUAL_NOINDEX_FILENAME;
use super::OnlineOnlyFs;
use chrono::{DateTime, Utc};
use openboxsync_core::db::{ActivityLevel, NewActivityEntry};
use openboxsync_core::ignore::{IgnoreFilter, BOXIGNORE_FILENAME};
use openboxsync_core::reconciler::{compute_sha1_hex_cancellable, conflict_filename_candidates};
use openboxsync_core::startup::{LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use openboxsync_core::virtual_fs::{join_rel, NodeBacking};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const FIRST_RETRY_DELAY: Duration = Duration::from_secs(5);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(3600);
/// Without a connection every file fails, so a pass gives up early and is repeated later.
const MAX_CONSECUTIVE_FAILURES: usize = 3;
/// From `<fcntl.h>`; the `libc` crate does not export it.
const F_SETSIG: libc::c_int = 10;

/// The directory under a mount, opened before the mount covers it.
pub(in crate::fuse_mount) struct CoveredFolder {
    dir: File,
}

struct CoveredItem {
    path: PathBuf,
    rel: String,
    meta: Metadata,
}

#[derive(Default)]
struct PassReport {
    rescued: Vec<String>,
    left: usize,
    consecutive_failures: usize,
}

fn is_outage_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(
            libc::EIO
                | libc::ETIMEDOUT
                | libc::ENETUNREACH
                | libc::EHOSTUNREACH
                | libc::ECONNREFUSED
                | libc::ECONNRESET
        )
    )
}

impl PassReport {
    fn failed(&mut self, rel: &str, err: &io::Error) {
        tracing::warn!(
            rel_path = rel,
            error = %err,
            "could not save a file from before the online-only folder was mounted; will retry"
        );
        self.left += 1;
        if is_outage_error(err) {
            self.consecutive_failures += 1;
        } else {
            self.consecutive_failures = 0;
        }
    }
}

impl CoveredFolder {
    pub(in crate::fuse_mount) fn open(mountpoint: &Path) -> io::Result<Self> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(mountpoint)?;
        Ok(Self { dir })
    }

    /// Looks for covered files in the background and repeats until none are left.
    pub(in crate::fuse_mount) fn spawn_rescue(self, fs: &Arc<OnlineOnlyFs>) {
        let rescue = Rescue {
            fs: Arc::clone(fs),
            covered_root: PathBuf::from(format!("/proc/self/fd/{}", self.dir.as_raw_fd())),
            _covered_dir: self.dir,
        };
        let mut stop = fs.shutdown_rx.clone();
        fs.register_background_flush(tokio::spawn(async move {
            let mut delay = FIRST_RETRY_DELAY;
            loop {
                let report = tokio::select! {
                    _ = stop.wait_for(|stopping| *stopping) => return,
                    report = rescue.run_pass() => report,
                };
                rescue.announce(&report.rescued);
                if report.left == 0 {
                    return;
                }
                tokio::select! {
                    _ = stop.wait_for(|stopping| *stopping) => return,
                    () = tokio::time::sleep(delay) => {}
                }
                delay = (delay * 2).min(MAX_RETRY_DELAY);
            }
        }));
    }
}

struct Rescue {
    fs: Arc<OnlineOnlyFs>,
    covered_root: PathBuf,
    /// Keeps the descriptor behind `covered_root` open.
    _covered_dir: File,
}

impl Rescue {
    async fn run_pass(&self) -> PassReport {
        let mut report = PassReport::default();
        let items = match self.list_covered_items().await {
            Ok(items) => items,
            Err(err) => {
                report.failed("", &err);
                return report;
            }
        };
        for (done, item) in items.iter().enumerate() {
            if report.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                report.left += items.len() - done;
                break;
            }
            let saved = if item.meta.is_dir() {
                self.ensure_folder(&item.rel).await.map(|()| None)
            } else {
                self.rescue_file(item).await
            };
            match saved {
                Ok(saved_as) => {
                    report.consecutive_failures = 0;
                    report.rescued.extend(saved_as);
                }
                Err(err) => report.failed(&item.rel, &err),
            }
        }
        let _ = tokio::task::spawn_blocking(move || {
            // Children come after their folder. A folder that still holds something stays.
            for item in items.iter().rev().filter(|item| item.meta.is_dir()) {
                let _ = fs::remove_dir(&item.path);
            }
        })
        .await;
        report
    }

    async fn list_covered_items(&self) -> io::Result<Vec<CoveredItem>> {
        // Files older than the folder's registration were there before it became online-only. They
        // are not saves meant for Box and stay where they are.
        let managed_since_ns = DateTime::parse_from_rfc3339(&self.fs.root.created_at)
            .ok()
            .and_then(|created| created.timestamp_nanos_opt())
            .unwrap_or(0);
        let covered_root = self.covered_root.clone();
        let ignore = self.fs.current_ignore_filter();
        blocking(move || list_covered_items(&covered_root, &ignore, managed_since_ns)).await
    }

    async fn ensure_folder(&self, rel: &str) -> io::Result<()> {
        let (parent_rel, name) = split_rel(rel);
        let (parent_ino, _pin) = self.fs.resolve_ino_for_rel_path(parent_rel).await.os()?;
        match self.fs.op_mkdir(parent_ino, name).await {
            Ok(entry) => {
                self.forget_node(entry.nodeid).await;
                self.show_to_kernel(parent_ino, name);
                Ok(())
            }
            Err(libc::EEXIST) => Ok(()),
            Err(errno) => Err(io::Error::from_raw_os_error(errno)),
        }
    }

    /// Returns the name the file was saved under, or `None` when the folder already has it.
    ///
    /// Copies the covered file directly into `<cache_dir>/scratch/` in one off-Tokio pass and
    /// adopts it into SQLite dirty staging via [`HydrationCacheManager`] instead of bouncing
    /// chunk-by-chunk through synthetic FUSE `create`/`write`/`setattr`/`release`/`rename` calls.
    async fn rescue_file(&self, item: &CoveredItem) -> io::Result<Option<String>> {
        let path = item.path.clone();
        let source = blocking(move || {
            let source = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?;
            if is_open_elsewhere(&source) {
                return Err(busy("an application still has the file open"));
            }
            Ok(Arc::new(source))
        })
        .await?;

        let (parent_rel, name) = split_rel(&item.rel);
        let (parent_ino, _pin) = self.fs.resolve_ino_for_rel_path(parent_rel).await.os()?;
        self.fs.ensure_folder_loaded(parent_ino).await.os()?;
        let parent_box_id = {
            let meta = self.fs.meta.lock().await;
            match meta.get(parent_ino).map(|n| &n.backing) {
                Some(NodeBacking::RemoteFolder { box_id, .. }) => box_id.clone(),
                _ => return Err(io::Error::from_raw_os_error(libc::ENOENT)),
            }
        };

        let mtime = item.meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let (scr_path, copied_len) = self
            .fs
            .hydration
            .copy_open_file_to_scratch(self.fs.root.id, Arc::clone(&source), mtime)
            .await
            .map_err(io::Error::other)?;
        let verify_path = item.path.clone();
        let now = match blocking(move || fs::symlink_metadata(verify_path)).await {
            Ok(m) => m,
            Err(err) => {
                self.fs.hydration.remove_scratch_file(&scr_path).await;
                return Err(err);
            }
        };
        if copied_len != item.meta.len() || !same_version(&item.meta, &now) {
            self.fs.hydration.remove_scratch_file(&scr_path).await;
            return Err(busy("the file changed while it was copied"));
        }

        let saved_as = match self
            .adopt_into_folder(parent_ino, &parent_box_id, &scr_path, name, item)
            .await
        {
            Ok(saved_as) => saved_as,
            Err(err) => {
                self.fs.hydration.remove_scratch_file(&scr_path).await;
                return Err(err);
            }
        };
        if saved_as.is_none() {
            self.fs.hydration.remove_scratch_file(&scr_path).await;
        }

        self.remove_covered_file(item, parent_ino, saved_as.as_deref())
            .await?;
        if let Some(ref saved_name) = saved_as {
            let rescued_rel = join_rel(parent_rel, saved_name);
            self.fs
                .schedule_coalesced_new_file_flush(rescued_rel.clone());
            return Ok(Some(rescued_rel));
        }
        Ok(None)
    }

    /// Removes the covered file, which is now saved as `saved_as`. An application that opened the
    /// folder before the mount may have renamed or replaced the file since it was copied. Then the
    /// copy goes instead, and the next pass saves what is there now.
    async fn remove_covered_file(
        &self,
        item: &CoveredItem,
        parent_ino: u64,
        saved_as: Option<&str>,
    ) -> io::Result<()> {
        let (path, copied) = (item.path.clone(), item.meta.clone());
        let is_removed = blocking(move || match fs::symlink_metadata(&path) {
            Ok(now) if same_version(&copied, &now) => fs::remove_file(path).map(|()| true),
            Ok(_) => Ok(false),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        })
        .await?;
        if is_removed {
            return Ok(());
        }
        if let Some(copy) = saved_as {
            let _ = self.fs.op_unlink(parent_ino, copy).await;
            self.show_to_kernel(parent_ino, copy);
        }
        Err(busy(
            "an application renamed or replaced the file while it was copied",
        ))
    }

    /// Adopts the staged scratch copy into `parent_ino` under `name`, or under the first unused
    /// conflict candidate if another file already holds that name with different content.
    async fn adopt_into_folder(
        &self,
        parent_ino: u64,
        parent_box_id: &str,
        scr_path: &Path,
        name: &str,
        item: &CoveredItem,
    ) -> io::Result<Option<String>> {
        let hostname = self.fs.hydration.config().hostname.clone();
        let names = std::iter::once(name.to_string()).chain(conflict_filename_candidates(
            name,
            Utc::now().date_naive(),
            &hostname,
        ));
        let parent_rel = split_rel(&item.rel).0;
        for candidate in names {
            let candidate_rel = join_rel(parent_rel, &candidate);
            let exists = {
                let meta = self.fs.meta.lock().await;
                meta.by_rel_path.contains_key(&candidate_rel)
                    || self.fs.overlay.get_dirty_by_rel(&candidate_rel).is_some()
            };
            if exists {
                if self.has_content_of(&candidate_rel, item).await? {
                    return Ok(None);
                }
                continue;
            }
            self.fs
                .hydration
                .adopt_scratch_into_dirty_staging(
                    self.fs.root.id,
                    parent_box_id,
                    &candidate_rel,
                    scr_path,
                    None,
                )
                .await
                .map_err(io::Error::other)?;
            self.fs.refresh_overlay_at_async(&candidate_rel).await;
            {
                let mut meta = self.fs.meta.lock().await;
                meta.upsert_node(
                    parent_ino,
                    candidate.clone(),
                    candidate_rel,
                    NodeBacking::LocalDirtyOnlyFile {
                        parent_box_id: parent_box_id.to_string(),
                    },
                );
            }
            self.show_to_kernel(parent_ino, &candidate);
            return Ok(Some(candidate));
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }

    /// Whether the mounted file `rel` has the content of the covered file, without downloading it.
    async fn has_content_of(&self, rel: &str, item: &CoveredItem) -> io::Result<bool> {
        let staged = self
            .fs
            .store
            .get_dirty_staging_by_rel_path(self.fs.root.id, rel)
            .map_err(io::Error::other)?;
        let (size, sha1) = if let Some(staged) = staged {
            let path = PathBuf::from(staged.staging_path);
            let size = staged.size.max(0) as u64;
            (
                size,
                (size == item.meta.len()).then_some(ContentId::File(path)),
            )
        } else {
            let (ino, _pin) = match self.fs.resolve_ino_for_rel_path(rel).await {
                Ok(resolved) => resolved,
                Err(libc::ENOENT) => return Ok(false),
                Err(errno) => return Err(io::Error::from_raw_os_error(errno)),
            };
            let meta = self.fs.meta.lock().await;
            match meta.get(ino).map(|node| &node.backing) {
                Some(NodeBacking::RemoteFile { size, sha1, .. }) => {
                    (*size, sha1.clone().map(ContentId::Sha1))
                }
                _ => return Ok(false),
            }
        };
        let Some(existing) = sha1.filter(|_| size == item.meta.len()) else {
            return Ok(false);
        };
        let covered = item.path.clone();
        let stop = self.fs.shutdown_rx.clone();
        blocking(move || {
            let sha1_of = |path: &Path| {
                compute_sha1_hex_cancellable(path, || *stop.borrow(), |_| {})?
                    .ok_or_else(|| io::Error::from(io::ErrorKind::Interrupted))
            };
            let existing = match existing {
                ContentId::Sha1(sha1) => sha1,
                ContentId::File(path) => sha1_of(&path)?,
            };
            Ok(sha1_of(&covered)?.eq_ignore_ascii_case(&existing))
        })
        .await
    }

    /// Gives back the reference that `op_create` and `op_mkdir` count for the kernel.
    async fn forget_node(&self, ino: u64) {
        let evicted = self.fs.meta.lock().await.forget(ino, 1);
        self.fs.push_kernel_entry_invalidations(evicted);
    }

    /// The kernel did not see the change, so what it remembers about the name is out of date.
    fn show_to_kernel(&self, parent_ino: u64, name: &str) {
        self.fs
            .push_kernel_entry_invalidations(vec![(parent_ino, name.to_string())]);
        self.fs.push_kernel_inode_full_invalidation(parent_ino);
    }

    fn announce(&self, rescued: &[String]) {
        for rel in rescued {
            let _ = self.fs.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "recovered_save".to_string(),
                sync_root_id: Some(self.fs.root.id),
                box_id: None,
                rel_path: Some(rel.clone()),
                message: format!("Recovered '{rel}', saved while the folder was not connected"),
                details_json: None,
            });
        }
        if !rescued.is_empty() {
            tracing::info!(
                root_id = self.fs.root.id,
                count = rescued.len(),
                "saved files from before the online-only folder was mounted"
            );
        }
    }
}

enum ContentId {
    Sha1(String),
    File(PathBuf),
}

/// Lists covered folders and files that belong on Box, every folder before its content.
///
/// Pre-existing subdirectories (with `ctime < managed_since_ns`) are still traversed so newer files
/// saved inside them while unmounted are rescued; those parent directories are emitted ahead of
/// their rescued children only when they actually contain something to rescue.
fn list_covered_items(
    covered_root: &Path,
    ignore: &IgnoreFilter,
    managed_since_ns: i64,
) -> io::Result<Vec<CoveredItem>> {
    let mut items = Vec::new();
    collect_covered_dir(covered_root, "", ignore, managed_since_ns, &mut items)?;
    Ok(items)
}

fn collect_covered_dir(
    dir: &Path,
    dir_rel: &str,
    ignore: &IgnoreFilter,
    managed_since_ns: i64,
    out: &mut Vec<CoveredItem>,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if dir_rel.is_empty() && is_own_file(name) {
            continue;
        }
        let rel = join_rel(dir_rel, name);
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if !(meta.is_dir() || meta.is_file()) || ignore.should_ignore_local(&rel, meta.is_dir()) {
            continue;
        }
        let path = entry.path();
        if meta.is_dir() {
            let mut sub_items = Vec::new();
            collect_covered_dir(&path, &rel, ignore, managed_since_ns, &mut sub_items)?;
            if changed_ns(&meta) >= managed_since_ns || !sub_items.is_empty() {
                out.push(CoveredItem { path, rel, meta });
                out.extend(sub_items);
            }
        } else if changed_ns(&meta) >= managed_since_ns {
            out.push(CoveredItem { path, rel, meta });
        }
    }
    Ok(())
}

trait ErrnoResult<T> {
    fn os(self) -> io::Result<T>;
}

impl<T> ErrnoResult<T> for Result<T, i32> {
    fn os(self) -> io::Result<T> {
        self.map_err(io::Error::from_raw_os_error)
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)?
}

fn split_rel(rel: &str) -> (&str, &str) {
    rel.rsplit_once('/').unwrap_or(("", rel))
}

fn busy(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::ResourceBusy, reason)
}

fn is_own_file(name: &str) -> bool {
    matches!(
        name,
        ROOT_MARKER_FILENAME
            | LEGACY_ROOT_MARKER_FILENAME
            | BOXIGNORE_FILENAME
            | VIRTUAL_NOINDEX_FILENAME
    )
}

fn changed_ns(meta: &Metadata) -> i64 {
    meta.ctime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.ctime_nsec())
}

fn same_version(a: &Metadata, b: &Metadata) -> bool {
    a.ino() == b.ino()
        && a.len() == b.len()
        && (a.mtime(), a.mtime_nsec()) == (b.mtime(), b.mtime_nsec())
}

/// Whether another descriptor for `file` exists: the kernel grants a write lease only to a sole
/// user. File systems without leases answer `false`.
fn is_open_elsewhere(file: &File) -> bool {
    let fd = file.as_raw_fd();
    // SAFETY: plain `fcntl` calls on a descriptor that `file` keeps open. `SIGURG` is ignored by
    // default, unlike the `SIGIO` a broken lease would otherwise send.
    unsafe {
        libc::fcntl(fd, F_SETSIG, libc::SIGURG);
        if libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) == 0 {
            libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK);
            return false;
        }
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN)
}

#[cfg(test)]
mod tests {
    use super::super::super::protocol::FUSE_ROOT_ID;
    use super::super::super::test_support::{mock_box, unmounted_folder, OnlineFolderParts};
    use super::*;

    /// An application may have opened the folder before the mount, and goes on in there.
    #[tokio::test]
    async fn test_a_covered_file_renamed_or_replaced_while_it_is_saved_is_saved_as_it_is_then() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let bare = tmp.path().join("Online");
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let hydration = Arc::clone(&parts.hydration);
        let (folder, _running) = unmounted_folder(parts);
        let covered = CoveredFolder::open(&bare).unwrap();
        let rescue = Rescue {
            fs: folder,
            covered_root: bare.clone(),
            _covered_dir: covered.dir,
        };
        // File times are coarse, and files older than the folder's registration are left alone.
        tokio::time::sleep(Duration::from_millis(50)).await;
        for name in ["as it was", "replaced", "renamed"] {
            fs::write(bare.join(name), "first").unwrap();
        }
        for item in rescue.list_covered_items().await.unwrap() {
            let placed = rescue.fs.op_create(FUSE_ROOT_ID, &item.rel, 0).await;
            rescue.fs.op_release(placed.unwrap().open.fh).await.unwrap();
            match item.rel.as_str() {
                "replaced" => {
                    fs::write(bare.join("temp"), "newest").unwrap();
                    fs::rename(bare.join("temp"), bare.join("replaced")).unwrap();
                }
                "renamed" => fs::rename(&item.path, bare.join("renamed 2")).unwrap(),
                _ => {}
            }
            let removed = rescue
                .remove_covered_file(&item, FUSE_ROOT_ID, Some(&item.rel))
                .await;
            assert_eq!(removed.is_ok(), item.rel == "as it was", "{}", item.rel);
        }

        assert_eq!(rescue.run_pass().await.left, 0);
        for (_, uploaded) in hydration.flush_all_dirty_files().await.unwrap() {
            uploaded.unwrap();
        }
        let on_box = on_box.lock().unwrap();
        let mut on_box: Vec<_> = on_box
            .files
            .values()
            .map(|file| (file.name.as_str(), file.bytes.as_slice()))
            .collect();
        on_box.sort_unstable();
        let expected: [(&str, &[u8]); 3] = [
            ("as it was", b""),
            ("renamed 2", b"first"),
            ("replaced", b"newest"),
        ];
        assert_eq!(on_box, expected);
    }

    #[test]
    fn test_list_covered_items_descends_preexisting_subdirs_and_outage_classifier() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("Online");
        let old_dir = root.join("PreExisting");
        fs::create_dir_all(&old_dir).unwrap();
        fs::write(old_dir.join("ancient.txt"), b"old").unwrap();

        // Capture timestamp AFTER `PreExisting/` and `ancient.txt` were created.
        std::thread::sleep(Duration::from_millis(50));
        let managed_since_ns = chrono::Utc::now().timestamp_nanos_opt().unwrap();
        std::thread::sleep(Duration::from_millis(50));

        // Create a brand new file inside the pre-existing `PreExisting/` directory.
        fs::write(old_dir.join("fresh.txt"), b"new").unwrap();
        let ignore = IgnoreFilter::default();
        let items = list_covered_items(&root, &ignore, managed_since_ns).unwrap();
        let rels: Vec<&str> = items.iter().map(|i| i.rel.as_str()).collect();
        assert_eq!(
            rels,
            vec!["PreExisting", "PreExisting/fresh.txt"],
            "must descend pre-existing dir and emit parent ahead of fresh child without old files"
        );

        // Busy/permission errors are NOT outage errors; EIO/ETIMEDOUT are.
        assert!(!is_outage_error(&busy("open elsewhere")));
        assert!(!is_outage_error(&io::Error::from_raw_os_error(
            libc::EACCES
        )));
        assert!(is_outage_error(&io::Error::from_raw_os_error(libc::EIO)));
        assert!(is_outage_error(&io::Error::from_raw_os_error(
            libc::ETIMEDOUT
        )));
    }
}
