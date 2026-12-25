//! Many editors save a file by putting the old one away under a backup name and writing a new one.
//! On Box that has to stay one file, with its history, shared link and comments.

use super::OnlineOnlyFs;
use openboxsync_core::box_api::BoxApiError;
use openboxsync_core::hydration::RemoteFileSpec;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

/// A file that comes back under its old name within this time is taken for a new version of it.
const REPLACED_WITHIN: Duration = Duration::from_secs(10);

/// A file that was just deleted, or renamed to a name that is never synced.
#[derive(Clone)]
pub(super) struct GoneFile {
    pub(super) parent_box_id: String,
    pub(super) on_box: OldFileOnBox,
    /// Where its content is now, if this computer still has it.
    pub(super) scratch_copy: Option<PathBuf>,
}

#[derive(Clone)]
pub(super) enum OldFileOnBox {
    Never,
    InTrash(RemoteFileSpec),
    /// Box could not be reached.
    StillThere(RemoteFileSpec),
}

/// What just disappeared from this mount: when, by path.
#[derive(Default)]
pub(crate) struct JustGone(StdMutex<HashMap<String, (Instant, GoneFile)>>);

impl JustGone {
    pub(super) fn note(&self, rel_path: &str, file: GoneFile) {
        let mut files = self.0.lock().unwrap_or_else(|e| e.into_inner());
        files.retain(|_, (gone, _)| gone.elapsed() < REPLACED_WITHIN);
        files.insert(rel_path.to_string(), (Instant::now(), file));
    }

    /// Hands out the file only if its folder is still the same one.
    fn take(&self, rel_path: &str, parent_box_id: &str) -> Option<GoneFile> {
        let mut files = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (gone, file) = files.remove(rel_path)?;
        (gone.elapsed() < REPLACED_WITHIN && file.parent_box_id == parent_box_id).then_some(file)
    }
}

impl OnlineOnlyFs {
    /// Call this before a new file appears at `rel_path`. If a file disappeared there a moment ago,
    /// it is there again on Box afterwards, and the new content has to become its next version.
    pub(super) async fn take_back_replaced(
        &self,
        rel_path: &str,
        parent_box_id: &str,
    ) -> Option<RemoteFileSpec> {
        let gone = self.just_gone.take(rel_path, parent_box_id)?;
        if let Some(copy) = gone.scratch_copy {
            // An ordinary backup file from now on.
            self.hydration.forget_scratch_origin(&copy).await;
        }
        let old = match gone.on_box {
            OldFileOnBox::Never => return None,
            OldFileOnBox::StillThere(spec) => return Some(spec),
            OldFileOnBox::InTrash(spec) => spec,
        };
        let restored = match self.client.restore_file(&old.box_file_id).await {
            // Possibly only the answer was lost.
            Err(err) if !matches!(err, BoxApiError::NotFound(_)) => {
                self.client.get_file_info(&old.box_file_id).await
            }
            answer => answer,
        };
        // If Box refuses, for example because the trash is off, it just becomes a new file.
        let entry = restored.ok()?;
        self.tell_listings_in_flight(&entry.id, Some(&entry));
        Some(RemoteFileSpec {
            size: entry.size.unwrap_or(0),
            content_modified_at: entry.effective_modified_at().map(str::to_string),
            sha1: entry.sha1,
            etag: entry.etag,
            ..old
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::protocol::FUSE_ROOT_ID;
    use super::super::super::test_support::{
        mock_box, read_all, save_new, sha1_hex, unmounted_folder, LiveMockBoxState,
        OnlineFolderParts,
    };
    use openboxsync_core::hydration::{HydrationCacheManager, HydrationConfig};
    use std::sync::{Arc, Mutex};

    /// The ways of Vim and Emacs (backup name first), of GTK editors (temporary file, backup name,
    /// then the temporary file in its place), and of programs that delete the old file.
    #[tokio::test]
    async fn test_a_file_that_an_editor_replaces_stays_the_same_file_on_box() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        for (way, is_open) in [
            ("backup", true),
            ("temp and backup", false),
            ("delete", true),
        ] {
            let name = format!("{way}.txt");
            let backup = format!("{way}.txt~");
            save_new(&folder, &name, b"first").await;
            assert!(folder.flush_and_sync_inode_metadata(&name).await);
            let id_of = |name: &str| {
                let on_box = on_box.lock().unwrap();
                let mut found = on_box.files.values().filter(|f| f.name == name);
                let file = found.next().unwrap_or_else(|| panic!("{way}: not on Box"));
                assert!(found.next().is_none());
                (file.id.clone(), file.bytes.to_vec())
            };
            let (before, _) = id_of(&name);
            let ino = folder.meta.lock().await.by_rel_path[&name];
            let reader = match is_open {
                true => Some(folder.op_open(ino, libc::O_RDONLY as u32, 0).await.unwrap()),
                false => None,
            };

            if way == "delete" {
                folder.op_unlink(FUSE_ROOT_ID, &name).await.unwrap();
                save_new(&folder, &name, b"second").await;
            } else {
                if way == "temp and backup" {
                    save_new(&folder, ".goutputstream-A1B2C3", b"second").await;
                }
                let to_backup = folder.op_rename(FUSE_ROOT_ID, &name, FUSE_ROOT_ID, &backup, 0);
                assert_eq!(to_backup.await, Ok(()), "{way}");
                assert_eq!(read_all(&folder, &backup).await, b"first", "{way}");
                if way == "temp and backup" {
                    let temp = ".goutputstream-A1B2C3";
                    let in_place = folder.op_rename(FUSE_ROOT_ID, temp, FUSE_ROOT_ID, &name, 0);
                    assert_eq!(in_place.await, Ok(()), "{way}");
                } else {
                    save_new(&folder, &name, b"second").await;
                }
            }
            if let Some(reader) = reader {
                folder.op_release(reader.fh).await.unwrap();
            }
            folder.flush_and_sync_inode_metadata(&name).await;

            assert_eq!(id_of(&name), (before, b"second".to_vec()), "{way}");
            assert_eq!(read_all(&folder, &name).await, b"second", "{way}");
            let on_box = on_box.lock().unwrap();
            assert!(on_box.files.values().all(|f| f.name != backup), "{way}");
        }
    }

    fn files_on_box(on_box: &Mutex<LiveMockBoxState>) -> Vec<(String, String, Vec<u8>)> {
        let on_box = on_box.lock().unwrap();
        let mut files: Vec<_> = on_box
            .files
            .values()
            .map(|f| (f.name.clone(), f.id.clone(), f.bytes.to_vec()))
            .collect();
        files.sort();
        files
    }

    #[tokio::test]
    async fn test_a_file_replaced_while_box_is_out_of_reach_is_sent_as_its_next_version() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        save_new(&folder, "a.txt", b"first").await;
        assert!(folder.flush_and_sync_inode_metadata("a.txt").await);
        let id = files_on_box(&on_box)[0].1.clone();
        assert_eq!(read_all(&folder, "a.txt").await, b"first");

        on_box.lock().unwrap().offline = true;
        let to_backup = folder.op_rename(FUSE_ROOT_ID, "a.txt", FUSE_ROOT_ID, "a.txt~", 0);
        assert_eq!(to_backup.await, Ok(()));
        save_new(&folder, "a.txt", b"second").await;
        assert_eq!(read_all(&folder, "a.txt").await, b"second");
        assert_eq!(read_all(&folder, "a.txt~").await, b"first");
        on_box.lock().unwrap().offline = false;
        let is_sent = || files_on_box(&on_box)[0].2 == b"second";
        for _ in 0..200 {
            // The attempts made when the file was closed may still go on.
            if is_sent() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            folder.flush_and_sync_inode_metadata("a.txt").await;
        }
        let expected = ("a.txt".to_string(), id, b"second".to_vec());
        assert_eq!(files_on_box(&on_box), [expected]);
    }

    #[tokio::test]
    async fn test_a_file_that_may_not_be_deleted_on_box_keeps_its_name() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (store, root_id) = (parts.store.clone(), parts.root.id);
        let (folder, _running) = unmounted_folder(parts);
        save_new(&folder, "a.txt", b"first").await;
        assert!(folder.flush_and_sync_inode_metadata("a.txt").await);
        let before = files_on_box(&on_box);
        let delete = ("DELETE".to_string(), format!("/2.0/files/{}", before[0].1));
        on_box.lock().unwrap().refused.insert(delete, 403);
        let to_backup = folder.op_rename(FUSE_ROOT_ID, "a.txt", FUSE_ROOT_ID, "a.txt~", 0);
        assert_eq!(to_backup.await, Err(libc::EACCES));
        assert_eq!(read_all(&folder, "a.txt").await, b"first");
        let unsent = store.get_dirty_staging_by_rel_path(root_id, "a.txt");
        assert!(unsent.unwrap().is_none());
        assert_eq!(files_on_box(&on_box), before);
    }

    /// The program is killed, or updated, while a file has a name that is not synced.
    #[tokio::test]
    async fn test_the_only_copy_of_a_file_survives_the_end_of_the_program() {
        for is_saved_again in [false, true] {
            let (server, on_box) = mock_box().await;
            let tmp = tempfile::TempDir::new().unwrap();
            let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
            let (paths, store, client) = (
                parts.paths.clone(),
                parts.store.clone(),
                parts.client.clone(),
            );
            let (folder, running) = unmounted_folder(parts);
            save_new(&folder, "thesis.tex", b"years of work").await;
            assert!(folder.flush_and_sync_inode_metadata("thesis.tex").await);
            save_new(&folder, "thesis.tex", b"years of work and a day").await;
            let to_backup =
                folder.op_rename(FUSE_ROOT_ID, "thesis.tex", FUSE_ROOT_ID, "thesis.tex~", 0);
            assert_eq!(to_backup.await, Ok(()));
            assert!(files_on_box(&on_box).is_empty());
            if is_saved_again {
                save_new(&folder, "thesis.tex", b"done").await;
            }
            drop((folder, running));

            let _next = HydrationCacheManager::open(
                paths.clone(),
                store,
                client,
                HydrationConfig::default(),
            )
            .unwrap();
            let kept: Vec<_> = std::fs::read_dir(paths.recovered_edits_dir())
                .map(|dir| dir.map(|entry| entry.unwrap().path()).collect())
                .unwrap_or_default();
            if is_saved_again {
                assert!(kept.is_empty(), "{kept:?}");
            } else {
                assert_eq!(kept.len(), 1, "{kept:?}");
                assert!(kept[0].to_string_lossy().ends_with(" thesis.tex"));
                assert_eq!(std::fs::read(&kept[0]).unwrap(), b"years of work and a day");
            }
        }
    }

    #[tokio::test]
    async fn test_a_file_in_a_new_folder_does_not_replace_one_in_the_folder_before() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        let save_in = async |dir: u64, content: &[u8]| {
            let flags = (libc::O_CREAT | libc::O_WRONLY) as u32;
            let fh = folder.op_create(dir, "a.txt", flags).await.unwrap().open.fh;
            folder.op_write(fh, 0, content).await.unwrap();
            folder.op_release(fh).await.unwrap();
            assert!(folder.flush_and_sync_inode_metadata("d/a.txt").await);
        };
        let first = folder.op_mkdir(FUSE_ROOT_ID, "d").await.unwrap().nodeid;
        save_in(first, b"first").await;
        folder.op_unlink(first, "a.txt").await.unwrap();
        let away = folder.op_rename(FUSE_ROOT_ID, "d", FUSE_ROOT_ID, "d-old", 0);
        away.await.unwrap();
        let second = folder.op_mkdir(FUSE_ROOT_ID, "d").await.unwrap().nodeid;
        save_in(second, b"second").await;

        let on_box = on_box.lock().unwrap();
        let files = on_box.collect_rel_files("1");
        assert_eq!(files.keys().collect::<Vec<_>>(), ["d/a.txt"]);
        assert_eq!(files["d/a.txt"].1, b"second");
    }

    /// The pages of a file that a program reads bit by bit must all be from the same version.
    #[tokio::test]
    async fn test_an_open_file_never_shows_half_of_the_old_and_half_of_a_new_version() {
        let (server, on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        save_new(&folder, "a.txt", b"first").await;
        assert!(folder.flush_and_sync_inode_metadata("a.txt").await);
        let ino = folder
            .op_lookup(FUSE_ROOT_ID, "a.txt")
            .await
            .unwrap()
            .nodeid;
        let open = async || folder.op_open(ino, libc::O_RDONLY as u32, 0).await.unwrap();
        let read = async |fh: u64| {
            let (_keep, cancel) = tokio::sync::watch::channel(false);
            folder.op_read(fh, 0, 5, 0, cancel).await
        };
        let before = open().await.fh;
        assert_eq!(read(before).await.unwrap(), b"first");

        {
            let mut on_box = on_box.lock().unwrap();
            let file = on_box.files.values_mut().next().unwrap();
            file.bytes = Arc::new(b"other".to_vec());
            file.sha1 = sha1_hex(b"other");
            file.etag += 1;
        }
        folder.apply_box_events(&[], true).await;
        assert_eq!(read_all(&folder, "a.txt").await, b"other");
        assert_eq!(read(before).await, Err(libc::EIO));
        folder.op_release(before).await.unwrap();

        let fh = open().await.fh;
        assert_eq!(read(fh).await.unwrap(), b"other");
        folder.op_release(fh).await.unwrap();
    }

    /// Editors compare the time of a file with the one that it had after their last save.
    #[tokio::test]
    async fn test_the_time_of_a_saved_file_does_not_change_when_it_is_uploaded() {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (folder, _running) =
            unmounted_folder(OnlineFolderParts::new(tmp.path(), &server.uri()));
        let time_of = async |name: &str| {
            let found = folder.op_lookup(FUSE_ROOT_ID, name).await.unwrap();
            (found.attr.mtime, found.attr.mtimensec)
        };
        for saved_as in ["notes.txt", ".goutputstream-A1B2C3"] {
            save_new(&folder, saved_as, b"text").await;
            let after_save = time_of(saved_as).await;
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            if saved_as != "notes.txt" {
                let in_place =
                    folder.op_rename(FUSE_ROOT_ID, saved_as, FUSE_ROOT_ID, "notes.txt", 0);
                in_place.await.unwrap();
                assert_eq!(
                    time_of("notes.txt").await,
                    after_save,
                    "{saved_as}: renamed"
                );
            }
            folder.flush_and_sync_inode_metadata("notes.txt").await;
            assert_eq!(
                time_of("notes.txt").await,
                after_save,
                "{saved_as}: uploaded"
            );
            folder.apply_box_events(&[], true).await;
            assert_eq!(time_of("notes.txt").await, after_save, "{saved_as}: listed");
        }
    }
}
