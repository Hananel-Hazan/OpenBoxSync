//! The program can be killed at any moment (crash, forced shutdown, power loss) without anyone
//! quitting it first. These tests kill the real program, start it again, and require that it
//! recovers alone: nothing lost, nothing doubled, nothing undone.

use openboxsync_core::auth::oauth2::{OAuth2ClientConfig, StoredOAuth2Tokens};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{
    DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse, RecoveryAction,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::platform::AdvisoryFileLock;
use openboxsync_core::startup::{
    fuse_connections_at, initialize_sync_root, read_host_machine_id,
    require_or_probe_fuse_for_tests, MountTable, ROOT_MARKER_FILENAME,
};
use openboxsync_test_support::live_mock_box::{self, LiveMockBoxResponder, LiveMockBoxState};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer};

type Tree = BTreeMap<String, Vec<u8>>;

const TWO_WAY: &str = "1000";
const BACKUP: &str = "2000";
const ONLINE: &str = "3000";

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = 1 + self.below(max_len);
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn pick(&mut self, tree: &Tree) -> Option<String> {
        (!tree.is_empty()).then(|| tree.keys().nth(self.below(tree.len())).unwrap().clone())
    }
}

struct Bench {
    tmp: TempDir,
    paths: AppPaths,
    server: MockServer,
    state: Arc<Mutex<LiveMockBoxState>>,
    has_backup: bool,
}

impl Bench {
    async fn new(roots: &[(&str, &str, SyncMode)]) -> Self {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();

        let server = MockServer::builder()
            .disable_request_recording()
            .start()
            .await;
        let mut state = LiveMockBoxState::new(server.uri(), roots[0].0, 1024 * 1024);
        for (id, name, _) in roots {
            let mut folder = state.folders[roots[0].0].clone();
            folder.id = id.to_string();
            folder.name = name.to_string();
            folder.parent_id = Some("0".to_string());
            state.folders.insert(id.to_string(), folder);
        }
        state.full_service = true;
        let state = Arc::new(Mutex::new(state));
        Mock::given(any())
            .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        OAuth2ClientConfig::new("client", "secret", None)
            .save(&paths.oauth_client_path())
            .unwrap();
        StoredOAuth2Tokens {
            access_token: "access".to_string(),
            refresh_token: "refresh".to_string(),
            expires_in: 86_400,
            obtained_at: chrono::Utc::now().timestamp(),
            token_type: "bearer".to_string(),
        }
        .save(&paths.oauth_tokens_path())
        .unwrap();

        let store = StateStore::open_in_app_paths(&paths).unwrap();
        store.set_initialized(true).unwrap();
        store
            .set_machine_id(&read_host_machine_id().unwrap())
            .unwrap();
        let mounts = MountTable::from_proc_mountinfo().unwrap();
        for (id, name, mode) in roots {
            let dir = tmp.path().join(name);
            fs::create_dir_all(&dir).unwrap();
            initialize_sync_root(&store, &mounts, id, name, *mode, &dir, None).unwrap();
        }
        let has_backup = roots
            .iter()
            .any(|(_, _, mode)| *mode == SyncMode::BackupUploadOnly);
        Self {
            tmp,
            paths,
            server,
            state,
            has_backup,
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    fn start(&self) -> Program {
        self.start_from(Path::new(env!("CARGO_BIN_EXE_openboxsync")), &[])
    }

    fn start_from(&self, bin: &Path, env: &[(&str, &Path)]) -> Program {
        self.launch(bin, env, &["--headless"])
    }

    /// As on a desktop, with these options.
    fn start_with(&self, options: &[&str]) -> Program {
        let bin = Path::new(env!("CARGO_BIN_EXE_openboxsync"));
        self.launch(bin, &[("DISPLAY", Path::new(":99"))], options)
    }

    fn launch(&self, bin: &Path, env: &[(&str, &Path)], options: &[&str]) -> Program {
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.tmp.path().join("output.log"))
            .unwrap();
        let mut cmd = Command::new(bin);
        for key in ["APPIMAGE", "APPDIR", "OPENBOXSYNC_HOME", "BOXSYNC_HOME"] {
            cmd.env_remove(key);
        }
        cmd.env("DISPLAY", "")
            .env("WAYLAND_DISPLAY", "")
            .env("DBUS_SESSION_BUS_ADDRESS", "");
        for (key, value) in env {
            cmd.env(key, value);
        }
        let low_freq_secs = if self.has_backup { "3" } else { "3600" };
        cmd.args(options)
            .arg("--home")
            .arg(self.paths.root())
            .args(["--api-base-url", &self.server.uri()])
            .args(["--upload-base-url", &self.server.uri()])
            .args([
                "--debounce-ms",
                "100",
                "--low-freq-interval-secs",
                low_freq_secs,
            ])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        loop {
            match cmd.spawn() {
                Ok(child) => return Program(child),
                // Another test just started a program while `bin` was still being copied, and holds
                // the copy open for a moment.
                Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("{err}"),
            }
        }
    }

    /// Whether it is `program` that answers, and not one that was just killed.
    async fn answers(&self, program: &Program) -> bool {
        let socket = self.paths.socket_path();
        let answer = IpcClient::send(&socket, &IpcRequest::Status);
        match tokio::time::timeout(Duration::from_secs(1), answer).await {
            Ok(Ok(IpcResponse::Ok(IpcPayload::Status(status)))) => status.pid == program.0.id(),
            _ => false,
        }
    }

    async fn wait_ready(&self, program: &mut Program) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.answers(program).await {
            if let Some(status) = program.0.try_wait().unwrap() {
                panic!(
                    "the program stopped while starting: {status}\n{}",
                    self.log()
                );
            }
            assert!(Instant::now() < deadline, "not ready\n{}", self.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn wait_mounted(&self, name: &str) {
        let dir = self.dir(name);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !MountTable::from_proc_mountinfo()
            .unwrap()
            .has_openboxsync_fuse_mount_at(&dir)
        {
            assert!(Instant::now() < deadline, "not mounted\n{}", self.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn damage_records(&self, how: usize) {
        let path = self.paths.db_path();
        let mut bytes = fs::read(&path).unwrap();
        match how {
            0 => bytes.clear(),
            1 => bytes.truncate(bytes.len() / 2),
            _ => {
                for page in bytes.chunks_mut(4096).skip(1).step_by(3) {
                    page.fill(0xA5);
                }
            }
        }
        eprintln!("damage {how}, {} bytes", bytes.len());
        for e in fs::read_dir(path.parent().unwrap()).unwrap().flatten() {
            eprintln!(
                "  {:?} {}",
                e.file_name(),
                e.metadata().map_or(0, |m| m.len())
            );
        }
        fs::write(&path, bytes).unwrap();
        let _ = fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = fs::remove_file(path.with_extension("sqlite-shm"));
    }

    fn log(&self) -> String {
        let log = fs::read_to_string(self.paths.log_file_path()).unwrap_or_default();
        let out = fs::read_to_string(self.tmp.path().join("output.log")).unwrap_or_default();
        let tail = |s: &str, n: usize| {
            let lines: Vec<&str> = s.lines().collect();
            lines[lines.len().saturating_sub(n)..].join("\n")
        };
        format!("{}\n--- output ---\n{}", tail(&log, 80), tail(&out, 20))
    }

    /// Everything known about the files named in `problems`: what the test did, what reached Box,
    /// and what the program recorded.
    fn history(&self, problems: &str, journal: &[String]) -> String {
        let names: std::collections::BTreeSet<&str> = problems
            .split_whitespace()
            .filter_map(|word| word.trim_end_matches(',').rsplit('/').next())
            .filter(|name| name.contains('.'))
            .take(6)
            .collect();
        let store = StateStore::open_in_app_paths(&self.paths).unwrap();
        let activity = store.recent_activity(100_000).unwrap();
        let staged = store.list_all_dirty_staging_files().unwrap();
        let log = fs::read_to_string(self.paths.log_file_path()).unwrap_or_default();
        let mut out = String::new();
        for name in names {
            out.push_str(&format!("\n--- {name} ---\n"));
            let mut lines: Vec<String> = journal
                .iter()
                .filter(|line| line.contains(name))
                .map(|line| format!("test     {line}"))
                .collect();
            lines.extend(
                activity
                    .iter()
                    .rev()
                    .filter(|a| a.message.contains(name))
                    .map(|a| format!("recorded {} {}", a.created_at, a.message)),
            );
            lines.extend(
                log.lines()
                    .filter(|line| line.contains(name))
                    .take(40)
                    .map(|line| format!("log      {line}")),
            );
            for event in &self.state.lock().unwrap().change_feed {
                let item = &event["source"];
                if item["name"] == name {
                    lines.push(format!(
                        "on Box   {} id={} etag={} size={}",
                        event["event_type"], item["id"], item["etag"], item["size"]
                    ));
                }
            }
            lines.extend(
                staged
                    .iter()
                    .filter(|row| row.rel_path.contains(name))
                    .map(|row| format!("staged   {row:?}")),
            );
            out.push_str(&lines.join("\n"));
        }
        out
    }

    /// Files that were saved into the folder itself while no mount covered it.
    fn hidden_under_mount(&self, name: &str) -> String {
        drop(Unmount(self.dir(name)));
        let hidden: Vec<String> = self.on_disk(name).into_keys().collect();
        format!("--- under the mount ---\n{}", hidden.join("\n"))
    }

    fn on_box(&self, root_id: &str) -> Tree {
        let files = self.state.lock().unwrap().collect_rel_files(root_id);
        files.into_iter().map(|(rel, (_, b))| (rel, b)).collect()
    }

    fn on_disk(&self, name: &str) -> Tree {
        fn walk(dir: &Path, prefix: &str, out: &mut Tree) {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                // The part file of a cut-off download waits to be resumed. When the file is gone
                // from Box by then, a start on a later day removes it.
                if name == ROOT_MARKER_FILENAME || name.ends_with(".boxpart") {
                    continue;
                }
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                if entry.path().is_dir() {
                    walk(&entry.path(), &rel, out);
                } else if let Ok(bytes) = fs::read(entry.path()) {
                    out.insert(rel, bytes);
                }
            }
        }
        let mut out = Tree::new();
        walk(&self.dir(name), "", &mut out);
        out
    }
}

struct Program(Child);

impl Program {
    fn signal(&self, signal: libc::c_int) {
        // SAFETY: plain syscall on a child this test started and has not reaped yet.
        unsafe { libc::kill(self.0.id() as libc::pid_t, signal) };
    }

    /// Whether one of its threads waits for something in the kernel for longer than a moment.
    fn is_stuck_in_the_kernel(&self) -> bool {
        let stuck = || -> std::collections::BTreeSet<std::ffi::OsString> {
            fs::read_dir(format!("/proc/{}/task", self.0.id()))
                .into_iter()
                .flatten()
                .flatten()
                .filter(|thread| {
                    fs::read_to_string(thread.path().join("stat"))
                        .is_ok_and(|stat| stat.contains(") D "))
                })
                .map(|thread| thread.file_name())
                .collect()
        };
        let before = stuck();
        !before.is_empty() && {
            std::thread::sleep(Duration::from_millis(500));
            stuck().intersection(&before).next().is_some()
        }
    }

    fn last_messages(&self) -> String {
        let output = fs::read_to_string(format!("/proc/{}/fd/1", self.0.id())).unwrap_or_default();
        let lines: Vec<&str> = output.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }

    async fn wait_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "the program did not stop: {}",
                self.last_messages()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let deadline = Instant::now() + Duration::from_secs(10);
            while matches!(self.0.try_wait(), Ok(None)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

struct Unmount(PathBuf);

impl Drop for Unmount {
    fn drop(&mut self) {
        // A failed test must not leave anything hanging in the folder.
        for connection in fuse_connections_at(&self.0) {
            let _ = connection.abort();
        }
        let _ = Command::new("fusermount3")
            .args(["-u", "-z"])
            .arg(&self.0)
            .stderr(Stdio::null())
            .status();
    }
}

/// Describes how two trees differ by name, without dumping file contents.
fn difference(label: &str, expected: &Tree, actual: &Tree) -> Option<String> {
    let mut out = Vec::new();
    for (rel, bytes) in expected {
        match actual.get(rel) {
            None => out.push(format!("missing {rel}")),
            Some(got) if got != bytes => out.push(format!(
                "wrong contents {rel} ({} bytes, expected {})",
                got.len(),
                bytes.len()
            )),
            Some(_) => {}
        }
    }
    for rel in actual.keys().filter(|rel| !expected.contains_key(*rel)) {
        out.push(format!("unexpected {rel}"));
    }
    (!out.is_empty()).then(|| format!("{label}: {}", out.join(", ")))
}

/// Changes in ordinary folders on this computer, which keep working while the program is dead.
/// Each side of the two-way folder edits only its own subfolder, so no conflict copy is expected.
fn change_local_files(rng: &mut Rng, two_way_dir: &Path, backup_dir: &Path, model: &mut Model) {
    let n = rng.next() % 100_000;
    let bytes = rng.bytes(60_000);
    let two_way = |rel: &str| two_way_dir.join(rel);
    match rng.below(8) {
        0 | 1 => {
            let rel = format!("mine/d{}/new-{n}.bin", rng.below(4));
            fs::create_dir_all(two_way(&rel).parent().unwrap()).unwrap();
            fs::write(two_way(&rel), &bytes).unwrap();
            model.note(&rel, "added", &bytes);
            model.mine.insert(rel, bytes);
        }
        2 | 3 => {
            if let Some(rel) = rng.pick(&model.mine) {
                let partial = two_way(&rel).with_extension("part~");
                fs::write(&partial, &bytes).unwrap();
                fs::rename(&partial, two_way(&rel)).unwrap();
                model.note(&rel, "saved", &bytes);
                model.mine.insert(rel, bytes);
            }
        }
        4 => {
            if let Some(rel) = rng.pick(&model.mine) {
                fs::remove_file(two_way(&rel)).unwrap();
                model.note(&rel, "deleted", &[]);
                model.mine.remove(&rel);
            }
        }
        5 => {
            if let Some(rel) = rng.pick(&model.mine) {
                let to = format!("mine/d{}/moved-{n}.bin", rng.below(4));
                fs::create_dir_all(two_way(&to).parent().unwrap()).unwrap();
                fs::rename(two_way(&rel), two_way(&to)).unwrap();
                model.note(&rel, &format!("renamed to {to}"), &[]);
                let bytes = model.mine.remove(&rel).unwrap();
                model.mine.insert(to, bytes);
            }
        }
        _ => {
            let rel = match rng.pick(&model.backup) {
                Some(rel) if rng.below(2) == 0 => rel,
                _ => format!("run{}/result-{n}.dat", rng.below(3)),
            };
            fs::create_dir_all(backup_dir.join(&rel).parent().unwrap()).unwrap();
            fs::write(backup_dir.join(&rel), &bytes).unwrap();
            model.note(&rel, "written", &bytes);
            model.backup.insert(rel, bytes);
        }
    }
}

/// Changes made on Box by someone else.
fn change_box_files(rng: &mut Rng, state: &Mutex<LiveMockBoxState>, model: &mut Model) {
    let n = rng.next() % 100_000;
    let bytes = rng.bytes(60_000);
    let mut st = state.lock().unwrap();
    let find = |st: &LiveMockBoxState, rel: &str| {
        let name = rel.rsplit('/').next().unwrap();
        st.find_child_file_ci(&model.theirs_id, name)
            .map(|f| f.id.clone())
            .unwrap()
    };
    match rng.below(5) {
        0 | 1 => {
            // Box never holds two files of one name in a folder.
            let name = format!("shared-{n}-{}.bin", model.journal.len());
            let parent = model.theirs_id.clone();
            st.seed_file(&parent, &name, bytes.clone());
            model.note(&format!("theirs/{name}"), "added on Box", &bytes);
            model.theirs.insert(format!("theirs/{name}"), bytes);
        }
        2 | 3 => {
            if let Some(rel) = rng.pick(&model.theirs) {
                let id = find(&st, &rel);
                let file = st.files.get_mut(&id).unwrap();
                file.sha1 = live_mock_box::sha1_hex(&bytes);
                file.bytes = Arc::new(bytes.clone());
                file.etag += 1;
                model.note(&rel, "changed on Box", &bytes);
                model.theirs.insert(rel, bytes);
            }
        }
        _ => {
            if let Some(rel) = rng.pick(&model.theirs) {
                let id = find(&st, &rel);
                st.files.remove(&id);
                model.note(&rel, "deleted on Box", &[]);
                model.theirs.remove(&rel);
            }
        }
    }
}

/// A save that must reach Box under its own name, or as a conflicted copy when the folder already
/// had a file of that name.
struct UnmountedSave {
    rel: String,
    bytes: Vec<u8>,
    /// A later save of the same name may have replaced it before the program saw it.
    replaced: bool,
}

impl UnmountedSave {
    fn is_at(&self, name: &str, bytes: &[u8]) -> bool {
        let (stem, ext) = self.rel.rsplit_once('.').unwrap();
        let is_copy = name.starts_with(&format!("{stem} (conflicted copy"))
            && name.ends_with(&format!(").{ext}"));
        (name == self.rel || is_copy) && bytes == self.bytes
    }
}

/// What must be true once everything has settled.
#[derive(Default)]
struct Model {
    theirs_id: String,
    mine: Tree,
    theirs: Tree,
    backup: Tree,
    /// Online-only files whose save was confirmed to the application that wrote them.
    saved: Tree,
    /// Online-only saves cut off by a kill: the application got an error, so the old version, the
    /// new one, or (for a plain overwrite) its beginning may be there. Name -> new contents.
    unconfirmed: Vec<(String, Vec<u8>)>,
    /// Saves made while nothing was mounted on the online-only folder.
    saved_unmounted: Vec<UnmountedSave>,
    /// What the test did, for the failure report.
    journal: Vec<String>,
}

impl Model {
    fn note(&mut self, rel: &str, what: &str, bytes: &[u8]) {
        let now = chrono::Utc::now().format("%H:%M:%S%.3f");
        let size = bytes.len();
        self.journal
            .push(format!("{now} {rel} {what} ({size} bytes)"));
    }

    fn two_way(&self) -> Tree {
        let mut all = self.mine.clone();
        all.extend(self.theirs.clone());
        all
    }

    fn online_problems(&self, on_box: &Tree) -> Option<String> {
        let mut out = Vec::new();
        let cut_off = |rel: &str, got: &[u8]| {
            self.unconfirmed
                .iter()
                .any(|(name, new)| name == rel && new.starts_with(got))
        };
        for (rel, bytes) in &self.saved {
            match on_box.get(rel) {
                Some(got) if got == bytes || cut_off(rel, got) => {}
                Some(got) => out.push(format!(
                    "wrong contents {rel} ({} bytes, expected {})",
                    got.len(),
                    bytes.len()
                )),
                None => out.push(format!("missing {rel}")),
            }
        }
        for (rel, got) in on_box {
            let known = self.saved.contains_key(rel)
                || cut_off(rel, got)
                || self.saved_unmounted.iter().any(|s| s.is_at(rel, got));
            if !known {
                out.push(format!("unexpected {rel}"));
            }
        }
        for save in self.saved_unmounted.iter().filter(|s| !s.replaced) {
            if !on_box.iter().any(|(rel, got)| save.is_at(rel, got)) {
                out.push(format!("lost while not mounted {}", save.rel));
            }
        }
        (!out.is_empty()).then(|| format!("online-only: {}", out.join(", ")))
    }
}

/// Writes and closes a file, reporting the errors that dropping a `File` would hide. Returns the
/// device it landed on, which tells a mounted folder from the bare one under it.
fn write_file(path: &Path, bytes: &[u8], sync: bool) -> io::Result<u64> {
    let mut f = File::create(path)?;
    let device = f.metadata()?.dev();
    for chunk in bytes.chunks(16 * 1024) {
        f.write_all(chunk)?;
    }
    if sync {
        f.sync_all()?;
    }
    // SAFETY: `into_raw_fd` hands over the only owner of this descriptor.
    if unsafe { libc::close(f.into_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(device)
}

/// Saves a file in the online-only folder the way applications do.
fn save_online_file(rng: &mut Rng, dir: &Path, model: &mut Model) {
    let n = rng.next() % 100_000;
    let bytes = rng.bytes(120_000);
    let existing = rng.pick(&model.saved);
    let (rel, temp) = match (rng.below(4), existing) {
        (0, Some(rel)) => (rel, None),
        (1, Some(rel)) => (rel, Some(format!("save-{n}.new"))),
        (2, Some(rel)) => (rel, Some(format!(".goutputstream-{n}"))),
        _ => (format!("note-{n}-{}.txt", model.journal.len()), None),
    };
    let sync = rng.below(2) == 0;
    let result = match &temp {
        None => write_file(&dir.join(&rel), &bytes, sync),
        Some(temp) => write_file(&dir.join(temp), &bytes, sync)
            .and_then(|device| fs::rename(dir.join(temp), dir.join(&rel)).map(|()| device)),
    };
    let bare_device = fs::metadata(dir.parent().unwrap()).unwrap().dev();
    let result = result.map(|device| device == bare_device);
    let how = temp.as_deref().unwrap_or("in place");
    model.note(
        &rel,
        &format!("saved, {how}, not mounted: {result:?}"),
        &bytes,
    );
    match result {
        Ok(true) => {
            for earlier in model.saved_unmounted.iter_mut().filter(|s| s.rel == rel) {
                earlier.replaced = true;
            }
            model.saved_unmounted.push(UnmountedSave {
                rel,
                bytes,
                replaced: false,
            });
        }
        Ok(false) => {
            model.unconfirmed.retain(|(name, _)| *name != rel);
            model.saved.insert(rel, bytes);
        }
        Err(_) => {
            if let Some(temp) = temp {
                model.unconfirmed.push((temp, bytes.clone()));
            }
            model.unconfirmed.push((rel, bytes));
        }
    }
}

/// Files of `expected` whose contents are gone. All contents are random, so they are found under any
/// name: a conflicted copy keeps the name that the file had at the time.
fn lost(place: &str, expected: &Tree, found: &Tree) -> Option<String> {
    let kept: std::collections::HashSet<&Vec<u8>> = found.values().collect();
    let mut lost: Vec<&str> = Vec::new();
    for (rel, bytes) in expected {
        if !kept.contains(bytes) {
            lost.push(rel);
        }
    }
    (!lost.is_empty()).then(|| format!("{place}: lost {}", lost.join(", ")))
}

fn env_number(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_killed_at_random_moments_recovers_alone_without_losing_doubling_or_undoing() {
    kill_at_random_moments(false).await;
}

/// A power cut or a failing disk can also damage the program's own records. It goes on with an
/// older copy of them. That copy cannot tell which side of a later change is the newer one, so both
/// may be kept, but nothing may be lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_damaged_records_lose_no_file() {
    kill_at_random_moments(true).await;
}

async fn kill_at_random_moments(damages_records: bool) {
    // Edits of online-only files that only the lost records knew have a test of their own.
    let with_mount = !damages_records && require_or_probe_fuse_for_tests();
    let mut roots = vec![
        (TWO_WAY, "TwoWay", SyncMode::ActiveTwoWay),
        (BACKUP, "Backup", SyncMode::BackupUploadOnly),
    ];
    if with_mount {
        roots.push((ONLINE, "Online", SyncMode::OnlineOnly));
    }
    let bench = Bench::new(&roots).await;
    let _unmount = Unmount(bench.dir("Online"));

    let seed = match std::env::var("OPENBOXSYNC_SUDDEN_STOP_SEED")
        .ok()
        .map(|s| s.trim().to_string())
        .as_deref()
    {
        Some(raw) if raw.eq_ignore_ascii_case("random") => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            now.unwrap().as_nanos() as u64 | 1
        }
        Some(raw) if !raw.is_empty() => raw
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("invalid OPENBOXSYNC_SUDDEN_STOP_SEED={raw:?}")),
        _ => {
            if damages_records {
                0x5EED_0002_u64
            } else {
                0x5EED_0001_u64
            }
        }
    };
    let rounds = env_number("OPENBOXSYNC_SUDDEN_STOP_ROUNDS").unwrap_or(12);
    eprintln!("OPENBOXSYNC_SUDDEN_STOP_SEED={seed}");
    let mut rng = Rng(seed);

    let mut model = Model::default();
    {
        let mut st = bench.state.lock().unwrap();
        model.theirs_id = st.seed_folder(TWO_WAY, "theirs").id;
        for i in 0..20 {
            let bytes = rng.bytes(30_000);
            st.seed_file(&model.theirs_id, &format!("s{i}.bin"), bytes.clone());
            model.theirs.insert(format!("theirs/s{i}.bin"), bytes);
        }
    }
    fs::create_dir_all(bench.dir("TwoWay/mine")).unwrap();
    for i in 0..20 {
        let bytes = rng.bytes(30_000);
        fs::write(bench.dir(&format!("TwoWay/mine/m{i}.bin")), &bytes).unwrap();
        model.mine.insert(format!("mine/m{i}.bin"), bytes);
    }

    for round in 0..rounds {
        let mut program = bench.start();
        // Every fourth kill lands while the program is still starting.
        if round % 4 != 3 {
            bench.wait_ready(&mut program).await;
        }
        let kill_after = Duration::from_millis(30 + rng.below(1800) as u64);
        let killed = Arc::new(AtomicBool::new(false));
        let killer = {
            let killed = Arc::clone(&killed);
            tokio::spawn(async move {
                tokio::time::sleep(kill_after).await;
                program.signal(libc::SIGKILL);
                killed.store(true, Ordering::SeqCst);
                program.wait_exit().await
            })
        };
        let (two_way, backup, online) = (
            bench.dir("TwoWay"),
            bench.dir("Backup"),
            bench.dir("Online"),
        );
        let state = Arc::clone(&bench.state);
        let writer = tokio::task::spawn_blocking(move || {
            while !killed.load(Ordering::SeqCst) {
                change_local_files(&mut rng, &two_way, &backup, &mut model);
                change_box_files(&mut rng, &state, &mut model);
                if with_mount {
                    save_online_file(&mut rng, &online, &mut model);
                }
                std::thread::sleep(Duration::from_millis(rng.below(60) as u64));
            }
            // Work goes on while the program is dead.
            for _ in 0..3 {
                change_local_files(&mut rng, &two_way, &backup, &mut model);
                change_box_files(&mut rng, &state, &mut model);
            }
            model.journal.push(format!("--- kill {} ---", round + 1));
            (rng, model)
        });
        let mut both = std::pin::pin!(async { tokio::join!(writer, killer) });
        let (written, _) = match tokio::time::timeout(Duration::from_secs(5), &mut both).await {
            Ok(ended) => ended,
            // The kernel can keep the dead program and the one that was saving waiting for each
            // other. Starting the program again has to free both.
            Err(_) => {
                eprintln!("kill {}: stuck until the next start", round + 1);
                let mut next = bench.start();
                bench.wait_ready(&mut next).await;
                let ended = tokio::time::timeout(Duration::from_secs(20), both)
                    .await
                    .unwrap_or_else(|_| panic!("seed {seed}: still stuck\n{}", bench.log()));
                next.signal(libc::SIGKILL);
                next.wait_exit().await;
                ended
            }
        };
        (rng, model) = written.unwrap();
        if damages_records {
            match round % 4 {
                0 => {
                    // It fails if the program was killed before it could repair the records.
                    match StateStore::open_in_app_paths(&bench.paths) {
                        Ok(store) => {
                            assert!(store.make_safe_copy().unwrap(), "{}", bench.log());
                            eprintln!("copied");
                        }
                        Err(err) => eprintln!("no copy: {err}"),
                    }
                }
                2 => bench.damage_records(rng.below(3)),
                _ => {}
            }
        }
        // A reboot leaves a bare folder where the mount was; a crash leaves a dead mount.
        if with_mount && rng.below(2) == 0 {
            drop(Unmount(bench.dir("Online")));
            for _ in 0..3 {
                save_online_file(&mut rng, &bench.dir("Online"), &mut model);
            }
        }
    }

    // The computer comes back before the network does.
    bench.state.lock().unwrap().offline = true;
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    if damages_records {
        let store = StateStore::open_in_app_paths(&bench.paths).unwrap();
        assert!(
            store.is_initialized().unwrap(),
            "settings lost\n{}",
            bench.log()
        );
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    bench.state.lock().unwrap().offline = false;

    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let two_way = model.two_way();
        let on_box = bench.on_box(TWO_WAY);
        let problems = if damages_records {
            [
                lost("two-way on Box", &two_way, &on_box),
                difference("two-way on disk", &on_box, &bench.on_disk("TwoWay")),
                lost("backup on Box", &model.backup, &bench.on_box(BACKUP)),
                difference("backup on disk", &model.backup, &bench.on_disk("Backup")),
                None,
            ]
        } else {
            [
                difference("two-way on Box", &two_way, &on_box),
                difference("two-way on disk", &two_way, &bench.on_disk("TwoWay")),
                difference("backup on Box", &model.backup, &bench.on_box(BACKUP)),
                difference("backup on disk", &model.backup, &bench.on_disk("Backup")),
                model.online_problems(&bench.on_box(ONLINE)),
            ]
        };
        let problems: Vec<String> = problems.into_iter().flatten().collect();
        if problems.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "seed {seed}: did not recover after {rounds} kills:\n{}\n{}\n{}\n--- log ---\n{}",
            problems.join("\n"),
            bench.history(&problems.join(" "), &model.journal),
            bench.hidden_under_mount("Online"),
            bench.log()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    program.signal(libc::SIGTERM);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());
}

impl Bench {
    async fn ask(&self, request: IpcRequest) {
        let answer = IpcClient::send(&self.paths.socket_path(), &request)
            .await
            .unwrap();
        assert!(!matches!(answer, IpcResponse::Error { .. }), "{answer:?}");
    }

    /// Waits until `folder` holds exactly `expected` on Box and on disk. The limit is below the
    /// first scheduled check of the program, so nothing here passes thanks to that check.
    async fn wait_same(&self, root_id: &str, folder: &str, expected: &Tree) {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let problems: Vec<String> = [
                difference("on Box", expected, &self.on_box(root_id)),
                difference("on disk", expected, &self.on_disk(folder)),
            ]
            .into_iter()
            .flatten()
            .collect();
            if problems.is_empty() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{folder} did not settle:\n{}\n--- log ---\n{}",
                problems.join("\n"),
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Nothing on Box and nothing on disk changes after the start, so the program has to look by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_changes_made_while_the_program_was_off_are_synced_after_the_start() {
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGKILL] {
        let bench = Bench::new(&[(TWO_WAY, "TwoWay", SyncMode::ActiveTwoWay)]).await;
        let dir = bench.dir("TwoWay/quiet/deeper");
        fs::create_dir_all(&dir).unwrap();
        let mut expected = Tree::new();
        let mut rng = Rng(7);
        for name in ["edited.bin", "deleted.bin", "kept.bin"] {
            let bytes = rng.bytes(20_000);
            fs::write(dir.join(name), &bytes).unwrap();
            expected.insert(format!("quiet/deeper/{name}"), bytes);
        }
        let mut program = bench.start();
        bench.wait_same(TWO_WAY, "TwoWay", &expected).await;
        // Long enough for the program to have dealt with the echo of its own uploads.
        tokio::time::sleep(Duration::from_secs(2)).await;
        program.signal(signal);
        let status = program.wait_exit().await;
        assert_eq!(status.success(), signal != libc::SIGKILL, "{status}");

        for name in ["edited.bin", "added.bin"] {
            let bytes = rng.bytes(20_000);
            fs::write(dir.join(name), &bytes).unwrap();
            expected.insert(format!("quiet/deeper/{name}"), bytes);
        }
        fs::remove_file(dir.join("deleted.bin")).unwrap();
        expected.remove("quiet/deeper/deleted.bin");
        {
            let mut st = bench.state.lock().unwrap();
            let elsewhere = st.seed_folder(TWO_WAY, "elsewhere").id;
            let bytes = rng.bytes(20_000);
            st.seed_file(&elsewhere, "from box.bin", bytes.clone());
            expected.insert("elsewhere/from box.bin".to_string(), bytes);
            st.nothing_new = true;
        }

        let _program = bench.start();
        bench.wait_same(TWO_WAY, "TwoWay", &expected).await;
    }
}

/// The program hears about its own downloads too. A person's change among them must not get lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_changes_made_right_after_a_download_are_synced() {
    let bench = Bench::new(&[(TWO_WAY, "TwoWay", SyncMode::ActiveTwoWay)]).await;
    let mut expected = Tree::new();
    fs::create_dir_all(bench.dir("TwoWay/work")).unwrap();
    for i in 0..5 {
        let bytes = format!("contents {i}").into_bytes();
        fs::write(bench.dir(&format!("TwoWay/work/f{i}.txt")), &bytes).unwrap();
        expected.insert(format!("work/f{i}.txt"), bytes);
    }
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_same(TWO_WAY, "TwoWay", &expected).await;

    for i in 0..5 {
        let name = format!("from box {i}.txt");
        {
            let mut st = bench.state.lock().unwrap();
            let work = st.folders.values().find(|f| f.name == "work").unwrap();
            let work = work.id.clone();
            st.seed_file(&work, &name, b"from box".to_vec());
        }
        expected.insert(format!("work/{name}"), b"from box".to_vec());
        bench.wait_same(TWO_WAY, "TwoWay", &expected).await;
        fs::remove_file(bench.dir(&format!("TwoWay/work/f{i}.txt"))).unwrap();
        expected.remove(&format!("work/f{i}.txt"));
        fs::write(bench.dir(&format!("TwoWay/work/{name}")), "edited").unwrap();
        expected.insert(format!("work/{name}"), b"edited".to_vec());
        bench.wait_same(TWO_WAY, "TwoWay", &expected).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_changes_made_while_paused_are_sent_after_resuming_even_after_a_kill() {
    for kill_while_paused in [false, true] {
        let bench = Bench::new(&[(TWO_WAY, "TwoWay", SyncMode::ActiveTwoWay)]).await;
        let dir = bench.dir("TwoWay/quiet");
        fs::create_dir_all(&dir).unwrap();
        let mut rng = Rng(8);
        let mut expected = Tree::new();
        let bytes = rng.bytes(20_000);
        fs::write(dir.join("first.bin"), &bytes).unwrap();
        expected.insert("quiet/first.bin".to_string(), bytes);
        let mut program = bench.start();
        bench.wait_same(TWO_WAY, "TwoWay", &expected).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        bench.state.lock().unwrap().nothing_new = true;

        bench.ask(IpcRequest::Pause).await;
        let before = bench.on_box(TWO_WAY);
        let bytes = rng.bytes(20_000);
        fs::write(dir.join("second.bin"), &bytes).unwrap();
        expected.insert("quiet/second.bin".to_string(), bytes);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(bench.on_box(TWO_WAY) == before, "sent while paused");
        if kill_while_paused {
            program.signal(libc::SIGKILL);
            program.wait_exit().await;
            program = bench.start();
            bench.wait_ready(&mut program).await;
        }
        bench.ask(IpcRequest::Resume).await;
        bench.wait_same(TWO_WAY, "TwoWay", &expected).await;
    }
}

/// Files may be missing at the start because the user deleted them, or because something is wrong
/// with the disk. The guard against mass deletion has to decide, as it does while running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_many_files_missing_at_the_start_stop_syncing_and_leave_box_untouched() {
    let bench = Bench::new(&[(TWO_WAY, "TwoWay", SyncMode::ActiveTwoWay)]).await;
    let dir = bench.dir("TwoWay/photos");
    fs::create_dir_all(&dir).unwrap();
    let mut rng = Rng(9);
    let mut expected = Tree::new();
    for i in 0..60 {
        let bytes = rng.bytes(500);
        fs::write(dir.join(format!("{i}.jpg")), &bytes).unwrap();
        expected.insert(format!("photos/{i}.jpg"), bytes);
    }
    let mut program = bench.start();
    bench.wait_same(TWO_WAY, "TwoWay", &expected).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    program.signal(libc::SIGKILL);
    program.wait_exit().await;
    for i in 0..60 {
        fs::remove_file(dir.join(format!("{i}.jpg"))).unwrap();
    }

    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let answer = IpcClient::send(&bench.paths.socket_path(), &IpcRequest::Status)
            .await
            .unwrap();
        let IpcResponse::Ok(IpcPayload::Status(status)) = answer else {
            panic!("{answer:?}");
        };
        if status.paused && status.phase == DaemonPhase::Error {
            break;
        }
        assert!(Instant::now() < deadline, "not stopped\n{}", bench.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A request made now is answered at once instead of waiting for a queue that stands still.
    let asked = Instant::now();
    let answer = IpcClient::send(
        &bench.paths.socket_path(),
        &IpcRequest::SyncNow { root_id: None },
    )
    .await
    .unwrap();
    assert!(matches!(answer, IpcResponse::Error { .. }), "{answer:?}");
    assert!(asked.elapsed() < Duration::from_secs(5));
    assert!(bench.on_box(TWO_WAY) == expected, "deleted on Box");
}

/// A folder that lost its files because the drive was replaced, or because it now points to an
/// empty place, is a folder to fill again. It must never look like the user deleted everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_an_empty_folder_in_place_of_the_synced_one_is_filled_again_and_deletes_nothing() {
    async fn check(what: &str) {
        let bench = Bench::new(&[(TWO_WAY, "TwoWay", SyncMode::ActiveTwoWay)]).await;
        let mut files = Tree::new();
        for i in 0..5 {
            let rel = format!("work/f{i}.txt");
            let bytes = format!("contents {i}").into_bytes();
            fs::create_dir_all(bench.dir("TwoWay/work")).unwrap();
            fs::write(bench.dir("TwoWay").join(&rel), &bytes).unwrap();
            files.insert(rel, bytes);
        }
        let mut program = bench.start();
        bench.wait_ready(&mut program).await;
        bench.wait_same(TWO_WAY, "TwoWay", &files).await;

        let new_path = bench.dir("NewPlace").display().to_string();
        let folder = match what {
            "moved without its files" => {
                bench
                    .ask(IpcRequest::MoveSyncRoot {
                        root_id: 1,
                        new_path,
                        as_override: false,
                        move_existing_files: false,
                    })
                    .await;
                "NewPlace"
            }
            _ => {
                program.signal(libc::SIGKILL);
                program.wait_exit().await;
                fs::rename(bench.dir("TwoWay"), bench.dir("DeadDrive")).unwrap();
                fs::create_dir_all(bench.dir("TwoWay/work")).unwrap();
                // One file came back from some other copy.
                fs::write(bench.dir("TwoWay/work/f0.txt"), &files["work/f0.txt"]).unwrap();
                program = bench.start();
                bench.wait_ready(&mut program).await;
                let (action, folder) = if what == "drive replaced" {
                    (RecoveryAction::RecreateRootMarker { root_id: 1 }, "TwoWay")
                } else {
                    let action = RecoveryAction::RelinkRoot {
                        root_id: 1,
                        new_path,
                    };
                    (action, "NewPlace")
                };
                bench.ask(IpcRequest::ApplyRecovery { action }).await;
                folder
            }
        };
        eprintln!("checking: {what}");
        bench.wait_same(TWO_WAY, folder, &files).await;
        assert_eq!(bench.on_box(TWO_WAY).len(), files.len(), "{what}");

        // From here on it is an ordinary synced folder again.
        fs::remove_file(bench.dir(folder).join("work/f1.txt")).unwrap();
        files.remove("work/f1.txt");
        bench.wait_same(TWO_WAY, folder, &files).await;
    }
    tokio::join!(
        check("moved without its files"),
        check("drive replaced"),
        check("pointed to a new place"),
    );
}

/// A backup source carries no marker, so the program cannot tell a replaced drive from a user who
/// deleted files. When asked to go on with the new place, it must keep the copies on Box.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_backup_copies_survive_when_the_backed_up_drive_is_replaced() {
    async fn check(what: &str) {
        let bench = Bench::new(&[(BACKUP, "Backup", SyncMode::BackupUploadOnly)]).await;
        let mut copies = Tree::new();
        for name in ["kept.dat", "lost-1.dat", "lost-2.dat"] {
            fs::create_dir_all(bench.dir("Backup/run")).unwrap();
            fs::write(bench.dir("Backup/run").join(name), name).unwrap();
            copies.insert(format!("run/{name}"), name.as_bytes().to_vec());
        }
        let mut program = bench.start();
        bench.wait_ready(&mut program).await;
        bench.ask(IpcRequest::Scan { root_id: Some(1) }).await;
        assert!(bench.on_box(BACKUP) == copies, "not backed up");
        program.signal(libc::SIGKILL);
        program.wait_exit().await;

        // The new drive holds one old file and one new one.
        let new_drive = bench.dir("NewDrive");
        fs::create_dir_all(new_drive.join("run")).unwrap();
        fs::copy(
            bench.dir("Backup/run/kept.dat"),
            new_drive.join("run/kept.dat"),
        )
        .unwrap();
        fs::write(new_drive.join("run/new.dat"), "new").unwrap();
        let mut program = bench.start();
        bench.wait_ready(&mut program).await;
        let new_path = new_drive.display().to_string();
        let request = if what == "moved" {
            IpcRequest::MoveSyncRoot {
                root_id: 1,
                new_path,
                as_override: false,
                move_existing_files: false,
            }
        } else {
            let action = RecoveryAction::RelinkRoot {
                root_id: 1,
                new_path,
            };
            IpcRequest::ApplyRecovery { action }
        };
        bench.ask(request).await;
        bench.ask(IpcRequest::Scan { root_id: Some(1) }).await;
        copies.insert("run/new.dat".to_string(), b"new".to_vec());
        let problems = difference("on Box", &copies, &bench.on_box(BACKUP));
        assert_eq!(problems, None, "{what}\n{}", bench.log());

        // A file deleted on the new drive itself is still deleted on Box.
        fs::remove_file(new_drive.join("run/new.dat")).unwrap();
        bench.ask(IpcRequest::Scan { root_id: Some(1) }).await;
        copies.remove("run/new.dat");
        let problems = difference("on Box", &copies, &bench.on_box(BACKUP));
        assert_eq!(problems, None, "{what}\n{}", bench.log());
    }
    tokio::join!(check("moved"), check("pointed to a new place"));
}

/// After a reboot the online-only folder is a bare directory until the program runs, and
/// applications save into it. The program then starts before the network is up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_files_saved_in_a_bare_online_folder_reach_box_after_the_start() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
    let _unmount = Unmount(bench.dir("Online"));
    {
        let mut st = bench.state.lock().unwrap();
        st.seed_file(ONLINE, "taken.txt", b"from box".to_vec());
        st.seed_file(ONLINE, "same.txt", b"same".to_vec());
        st.offline = true;
    }
    // File times are coarse, and files older than the folder's registration are left alone.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let bare = bench.dir("Online");
    fs::create_dir_all(bare.join("new/deeper")).unwrap();
    fs::write(bare.join("free.txt"), "free").unwrap();
    fs::write(bare.join("taken.txt"), "mine").unwrap();
    fs::write(bare.join("same.txt"), "same").unwrap();
    fs::write(bare.join("new/deeper/note.txt"), "note").unwrap();
    // Never sent to Box, so it has to stay where the user can still find it.
    fs::write(bare.join("new/~$report.docx"), "lock").unwrap();

    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    bench.state.lock().unwrap().offline = false;

    let deadline = Instant::now() + Duration::from_secs(40);
    let on_box = loop {
        let on_box = bench.on_box(ONLINE);
        if on_box.len() >= 5 {
            break on_box;
        }
        assert!(
            Instant::now() < deadline,
            "on Box: {:?}\n{}",
            on_box.keys(),
            bench.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let copy = on_box
        .keys()
        .find(|rel| rel.starts_with("taken (conflicted copy"))
        .unwrap_or_else(|| panic!("no conflicted copy: {:?}", on_box.keys()));
    let expected: Tree = [
        ("free.txt", "free"),
        ("taken.txt", "from box"),
        (copy, "mine"),
        ("same.txt", "same"),
        ("new/deeper/note.txt", "note"),
    ]
    .into_iter()
    .map(|(rel, text)| (rel.to_string(), text.as_bytes().to_vec()))
    .collect();
    assert_eq!(difference("on Box", &expected, &on_box), None);
    // The user sees them in the folder as well.
    let online = bench.dir("Online");
    let seen = tokio::task::spawn_blocking(move || fs::read(online.join("new/deeper/note.txt")));
    assert_eq!(seen.await.unwrap().unwrap(), b"note");
    // Box has a file a moment before its copy under the mount is removed.
    let rescued = || -> usize {
        let log = bench.log();
        let passes = log
            .split("saved files from before the online-only folder")
            .skip(1);
        let counts = passes.filter_map(|rest| rest.split("count=").nth(1));
        counts
            .filter_map(|n| n.split_whitespace().next()?.parse::<usize>().ok())
            .sum()
    };
    while rescued() < 3 {
        assert!(Instant::now() < deadline, "{}", bench.log());
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    program.signal(libc::SIGTERM);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());
    let left: Vec<String> = bench.on_disk("Online").into_keys().collect();
    assert_eq!(left, ["new/~$report.docx"]);
    assert_eq!(bench.on_box(ONLINE).len(), expected.len(), "saved twice");
}

/// File managers offer "Eject" for the folder, and a clean-up script may unmount it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_an_ejected_online_folder_comes_back() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
    let online = bench.dir("Online");
    let _unmount = Unmount(online.clone());
    bench
        .state
        .lock()
        .unwrap()
        .seed_file(ONLINE, "a.txt", b"from box".to_vec());
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    for _ in 0..2 {
        bench.wait_mounted("Online").await;
        let file = online.join("a.txt");
        let read = tokio::task::spawn_blocking(move || fs::read(file));
        assert_eq!(read.await.unwrap().unwrap(), b"from box");
        let ejected = Command::new("fusermount3").arg("-u").arg(&online).status();
        assert!(ejected.unwrap().success());
    }
    bench.wait_mounted("Online").await;
    program.signal(libc::SIGTERM);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());
}

/// A program saves by writing a temporary file and renaming it. The user signs in again in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_signing_in_again_does_not_disturb_a_save_in_an_online_folder() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
    let online = bench.dir("Online");
    let _unmount = Unmount(online.clone());
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;

    let part = online.join(".goutputstream-ABC123");
    let write = {
        let part = part.clone();
        tokio::task::spawn_blocking(move || fs::write(part, b"a day of work"))
    };
    write.await.unwrap().unwrap();
    let _ = IpcClient::send(&bench.paths.socket_path(), &IpcRequest::ReloadAuth).await;
    let whole = online.join("report.txt");
    let read = tokio::task::spawn_blocking(move || {
        fs::rename(part, &whole)?;
        fs::read(whole)
    });
    assert_eq!(read.await.unwrap().unwrap(), b"a day of work");
    let deadline = Instant::now() + Duration::from_secs(20);
    while bench.on_box(ONLINE).get("report.txt").map(Vec::as_slice) != Some(b"a day of work") {
        assert!(Instant::now() < deadline, "not on Box\n{}", bench.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    program.signal(libc::SIGTERM);
    program.wait_exit().await;
}

/// An edit that did not reach Box yet and is only known to records that are lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_an_unsent_edit_survives_the_loss_of_the_records() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
    let online = bench.dir("Online");
    let _unmount = Unmount(online.clone());
    let store = StateStore::open_in_app_paths(&bench.paths).unwrap();
    assert!(store.make_safe_copy().unwrap());
    drop(store);
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;
    let dir = online.clone();
    let opened = tokio::task::spawn_blocking(move || fs::read_dir(dir).unwrap().count());
    opened.await.unwrap();
    bench.state.lock().unwrap().offline = true;
    let file = online.join("report.txt");
    let saved = tokio::task::spawn_blocking(move || fs::write(file, b"a day of work"));
    saved.await.unwrap().unwrap();
    program.signal(libc::SIGKILL);
    program.wait_exit().await;
    bench.damage_records(1);

    bench.state.lock().unwrap().offline = false;
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;
    let kept = fs::read_dir(bench.paths.recovered_edits_dir()).unwrap();
    let kept: Vec<_> = kept.map(|e| fs::read(e.unwrap().path()).unwrap()).collect();
    assert_eq!(kept, [b"a day of work"]);
    program.signal(libc::SIGTERM);
    program.wait_exit().await;
}

/// On a desktop nobody starts the program again, and nobody sees why it could not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_a_desktop_program_that_cannot_start_goes_on_trying() {
    let bench = Bench::new(&[(TWO_WAY, "TwoWay", SyncMode::ActiveTwoWay)]).await;
    let db = bench.paths.db_path();
    let elsewhere = bench.tmp.path().join("elsewhere.sqlite");
    fs::rename(&db, &elsewhere).unwrap();
    fs::create_dir(&db).unwrap();
    let mut program = bench.start_with(&["--no-tray", "--no-notifications", "--no-ui-on-startup"]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(program.0.try_wait().unwrap().is_none(), "{}", bench.log());
    assert!(!bench.answers(&program).await);
    fs::remove_dir(&db).unwrap();
    fs::rename(&elsewhere, &db).unwrap();
    bench.wait_ready(&mut program).await;
    program.signal(libc::SIGTERM);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());

    // Being asked to stop while it waits is not a reason to stay.
    fs::rename(&db, &elsewhere).unwrap();
    fs::create_dir(&db).unwrap();
    let mut program = bench.start_with(&["--no-tray", "--no-notifications", "--no-ui-on-startup"]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    program.signal(libc::SIGTERM);
    program.wait_exit().await;
}

/// The cache of the online-only folders can be on another drive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_a_missing_cache_drive_stops_only_the_online_folders() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[
        (TWO_WAY, "Both", SyncMode::ActiveTwoWay),
        (ONLINE, "Online", SyncMode::OnlineOnly),
    ])
    .await;
    let _unmount = Unmount(bench.dir("Online"));
    {
        let mut on_box = bench.state.lock().unwrap();
        on_box.seed_file(TWO_WAY, "a.txt", b"both".to_vec());
        on_box.seed_file(ONLINE, "b.txt", b"online".to_vec());
    }
    let drive = bench.tmp.path().join("drive");
    fs::write(&drive, b"").unwrap();
    let store = StateStore::open_in_app_paths(&bench.paths).unwrap();
    let mut settings = store.load_hydration_settings(&bench.paths).unwrap();
    settings.cache_dir = drive.join("cache");
    store
        .save_hydration_settings(&bench.paths, &settings)
        .unwrap();
    drop(store);

    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !bench.on_disk("Both").contains_key("a.txt") {
        assert!(Instant::now() < deadline, "not synced\n{}", bench.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    fs::remove_file(&drive).unwrap();
    fs::create_dir(&drive).unwrap();
    bench.wait_mounted("Online").await;
    let file = bench.dir("Online").join("b.txt");
    let read = tokio::task::spawn_blocking(move || fs::read(file));
    assert_eq!(read.await.unwrap().unwrap(), b"online");
    program.signal(libc::SIGTERM);
    program.wait_exit().await;
}

/// "Keep offline" is a promise for the whole folder, also for what happens in it later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_a_folder_kept_offline_follows_the_changes_on_box() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
    let online = bench.dir("Online");
    let _unmount = Unmount(online.clone());
    let kept_id = {
        let mut on_box = bench.state.lock().unwrap();
        let kept_id = on_box.seed_folder(ONLINE, "kept").id;
        on_box.seed_file(ONLINE, "other.txt", b"other".to_vec());
        on_box.seed_file(&kept_id, "changed.txt", b"old".to_vec());
        on_box.seed_file(&kept_id, "deleted.txt", b"gone".to_vec());
        kept_id
    };
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;
    let pin = |rel: &str| IpcRequest::SetPathPinned {
        path: online.join(rel).to_string_lossy().into_owned(),
        pinned: true,
    };
    bench.ask(pin("kept")).await;
    let copies = bench.paths.default_hydration_cache_dir().join("pinned");
    let wait_for = async |expected: &[&str]| {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let files = fs::read_dir(&copies).unwrap().flatten();
            let mut found: Vec<String> = files
                .filter_map(|file| fs::read_to_string(file.path()).ok())
                .collect();
            found.sort();
            if found == expected {
                break;
            }
            assert!(Instant::now() < deadline, "{found:?}\n{}", bench.log());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    wait_for(&["gone", "old"]).await;

    {
        let mut on_box = bench.state.lock().unwrap();
        let id_of = |on_box: &LiveMockBoxState, name: &str| {
            on_box
                .find_child_file_ci(&kept_id, name)
                .unwrap()
                .id
                .clone()
        };
        let id = id_of(&on_box, "changed.txt");
        let changed = on_box.files.get_mut(&id).unwrap();
        changed.bytes = Arc::new(b"changed".to_vec());
        changed.sha1 = live_mock_box::sha1_hex(b"changed");
        changed.etag += 1;
        let id = id_of(&on_box, "deleted.txt");
        on_box.files.remove(&id);
        on_box.seed_file(&kept_id, "new.txt", b"new".to_vec());
        let deeper = on_box.seed_folder(&kept_id, "deeper").id;
        on_box.seed_file(&deeper, "note.txt", b"note".to_vec());
    }
    wait_for(&["changed", "new", "note"]).await;

    // Without a connection, and never opened since the start.
    tokio::time::sleep(Duration::from_millis(500)).await;
    program.signal(libc::SIGTERM);
    program.wait_exit().await;
    bench.state.lock().unwrap().offline = true;
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;
    let shown = {
        let online = online.clone();
        tokio::task::spawn_blocking(move || {
            let entries = fs::read_dir(online).unwrap().flatten();
            let mut names: Vec<_> = entries.map(|e| e.file_name()).collect();
            names.retain(|name| !name.to_string_lossy().starts_with('.'));
            names.sort();
            names
        })
    };
    assert_eq!(shown.await.unwrap(), ["kept", "other.txt"]);
    let read = tokio::task::spawn_blocking(move || {
        ["changed.txt", "new.txt", "deeper/note.txt"]
            .map(|name| fs::read_to_string(online.join("kept").join(name)))
    });
    let read = read.await.unwrap().map(|text| text.unwrap());
    assert_eq!(read, ["changed", "new", "note"]);
    program.signal(libc::SIGTERM);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());
}

/// Renaming files (including cyclic swaps), the kept folder itself, or an unpinned ancestor
/// on Box must rebind `pinned_items.rel_path` in place and refresh stale ancestor listings so
/// the renamed hierarchy stays reachable completely offline after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_kept_offline_rebinds_renamed_items_and_refreshes_stale_ancestors() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
    let online = bench.dir("Online");
    let _unmount = Unmount(online.clone());
    let (parent_id, kept_id, alpha_id, beta_id) = {
        let mut on_box = bench.state.lock().unwrap();
        let parent_id = on_box.seed_folder(ONLINE, "parent").id;
        let kept_id = on_box.seed_folder(&parent_id, "kept").id;
        let alpha_id = on_box
            .seed_file(&kept_id, "alpha.txt", b"ALPHA".to_vec())
            .id;
        let beta_id = on_box.seed_file(&kept_id, "beta.txt", b"BETA".to_vec()).id;
        (parent_id, kept_id, alpha_id, beta_id)
    };
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;
    bench
        .ask(IpcRequest::SetPathPinned {
            path: online.join("parent/kept").to_string_lossy().into_owned(),
            pinned: true,
        })
        .await;

    let copies = bench.paths.default_hydration_cache_dir().join("pinned");
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let mut found: Vec<String> = fs::read_dir(&copies)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|file| fs::read_to_string(file.path()).ok())
            .collect();
        found.sort();
        if found == ["ALPHA", "BETA"] {
            break;
        }
        assert!(Instant::now() < deadline, "{found:?}\n{}", bench.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Rename unpinned ancestor `parent` -> `parent_v2`, kept folder `kept` -> `kept_v2`,
    // and cyclically swap `alpha.txt` <-> `beta.txt` on Box.
    {
        let mut on_box = bench.state.lock().unwrap();
        let parent = on_box.folders.get_mut(&parent_id).unwrap();
        parent.name = "parent_v2".to_string();
        parent.etag += 1;
        let kept = on_box.folders.get_mut(&kept_id).unwrap();
        kept.name = "kept_v2".to_string();
        kept.etag += 1;
        let alpha = on_box.files.get_mut(&alpha_id).unwrap();
        alpha.name = "beta.txt".to_string();
        alpha.etag += 1;
        let beta = on_box.files.get_mut(&beta_id).unwrap();
        beta.name = "alpha.txt".to_string();
        beta.etag += 1;
    }

    // Wait until SQLite reflects the rebound rel_paths AND refreshed root ancestor listing.
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let store = StateStore::open_in_app_paths(&bench.paths).unwrap();
        let root_id = store.list_sync_roots().unwrap()[0].id;
        let a_pin = store.get_pinned_item_by_box_id(root_id, &alpha_id).unwrap();
        let b_pin = store.get_pinned_item_by_box_id(root_id, &beta_id).unwrap();
        let root_listing = store.load_folder_listing(root_id, ONLINE).unwrap();
        let root_has_v2 = root_listing
            .as_ref()
            .is_some_and(|items| items.iter().any(|e| e.name == "parent_v2"));
        if a_pin.as_ref().map(|p| p.rel_path.as_str()) == Some("parent_v2/kept_v2/beta.txt")
            && b_pin.as_ref().map(|p| p.rel_path.as_str()) == Some("parent_v2/kept_v2/alpha.txt")
            && root_has_v2
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a={a_pin:?} b={b_pin:?} root_has_v2={root_has_v2}\n{}",
            bench.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Restart completely offline and confirm the renamed paths read the swapped payloads cleanly.
    tokio::time::sleep(Duration::from_millis(300)).await;
    program.signal(libc::SIGTERM);
    program.wait_exit().await;
    bench.state.lock().unwrap().offline = true;
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;
    let read = {
        let online = online.clone();
        tokio::task::spawn_blocking(move || {
            [
                fs::read_to_string(online.join("parent_v2/kept_v2/alpha.txt")),
                fs::read_to_string(online.join("parent_v2/kept_v2/beta.txt")),
            ]
        })
        .await
        .unwrap()
    };
    assert_eq!(read.map(|r| r.unwrap()), ["BETA", "ALPHA"]);
    program.signal(libc::SIGTERM);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());
}

/// Moving a pinned folder or a standalone pinned file into a completely different branch on Box
/// (where the Box `ITEM_MOVE` event only carries the destination parent, not the old parent) must
/// rebind `pinned_items.rel_path`, cache the destination ancestor listing, and stay readable
/// completely offline; moving a pinned item outside the sync root must prune its stale pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_kept_offline_follows_cross_branch_moves_and_prunes_out_of_root_pins() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
    let online = bench.dir("Online");
    let _unmount = Unmount(online.clone());
    let (src_id, dest_id, kept_dir_id, inside_id, solo_id, evicted_id, outside_id) = {
        let mut on_box = bench.state.lock().unwrap();
        let src_id = on_box.seed_folder(ONLINE, "src_branch").id;
        let dest_id = on_box.seed_folder(ONLINE, "dest_branch").id;
        let outside_id = on_box.seed_folder("0", "outside_root").id;
        let kept_dir_id = on_box.seed_folder(&src_id, "kept_dir").id;
        let inside_id = on_box
            .seed_file(&kept_dir_id, "inside.txt", b"INSIDE".to_vec())
            .id;
        let solo_id = on_box.seed_file(&src_id, "solo.txt", b"SOLO".to_vec()).id;
        let evicted_id = on_box
            .seed_file(&src_id, "evicted.txt", b"EVICTED".to_vec())
            .id;
        (
            src_id,
            dest_id,
            kept_dir_id,
            inside_id,
            solo_id,
            evicted_id,
            outside_id,
        )
    };

    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;
    for rel in [
        "src_branch/kept_dir",
        "src_branch/solo.txt",
        "src_branch/evicted.txt",
    ] {
        bench
            .ask(IpcRequest::SetPathPinned {
                path: online.join(rel).to_string_lossy().into_owned(),
                pinned: true,
            })
            .await;
    }

    let copies = bench.paths.default_hydration_cache_dir().join("pinned");
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let mut found: Vec<String> = fs::read_dir(&copies)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|file| fs::read_to_string(file.path()).ok())
            .collect();
        found.sort();
        let store = StateStore::open_in_app_paths(&bench.paths).unwrap();
        let root_id = store.list_sync_roots().unwrap()[0].id;
        let src_cached = store
            .load_folder_listing(root_id, &src_id)
            .unwrap()
            .is_some();
        if found == ["EVICTED", "INSIDE", "SOLO"] && src_cached {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{found:?} src_cached={src_cached}\n{}",
            bench.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Let the initial Box events stream establish its cursor so the moves below arrive as
    // normal incremental `ITEM_MOVE` events (not an initial full-resync `everything=true`).
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Move `src_branch/kept_dir` -> `dest_branch/kept_dir`, move standalone pinned file
    // `src_branch/solo.txt` -> `dest_branch/solo.txt`, and move `src_branch/evicted.txt` outside
    // the OnlineOnly root entirely. Notice `src_branch` itself does NOT change!
    {
        let mut on_box = bench.state.lock().unwrap();
        let kept = on_box.folders.get_mut(&kept_dir_id).unwrap();
        kept.parent_id = Some(dest_id.clone());
        kept.etag += 1;
        let solo = on_box.files.get_mut(&solo_id).unwrap();
        solo.parent_id = dest_id.clone();
        solo.etag += 1;
        let evicted = on_box.files.get_mut(&evicted_id).unwrap();
        evicted.parent_id = outside_id.clone();
        evicted.etag += 1;
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let store = StateStore::open_in_app_paths(&bench.paths).unwrap();
        let root_id = store.list_sync_roots().unwrap()[0].id;
        let inside_pin = store
            .get_pinned_item_by_box_id(root_id, &inside_id)
            .unwrap();
        let solo_pin = store.get_pinned_item_by_box_id(root_id, &solo_id).unwrap();
        let evicted_pin = store
            .get_pinned_item_by_box_id(root_id, &evicted_id)
            .unwrap();
        let dest_listing = store.load_folder_listing(root_id, &dest_id).unwrap();
        let dest_cached = dest_listing
            .as_ref()
            .is_some_and(|items| items.iter().any(|e| e.name == "solo.txt"));
        if inside_pin.as_ref().map(|p| p.rel_path.as_str())
            == Some("dest_branch/kept_dir/inside.txt")
            && solo_pin.as_ref().map(|p| p.rel_path.as_str()) == Some("dest_branch/solo.txt")
            && evicted_pin.is_none()
            && dest_cached
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "inside={inside_pin:?} solo={solo_pin:?} evicted={evicted_pin:?} dest_cached={dest_cached}\n{}",
            bench.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Restart completely offline and verify both moved pins read cleanly at their new branch.
    tokio::time::sleep(Duration::from_millis(300)).await;
    program.signal(libc::SIGTERM);
    program.wait_exit().await;
    bench.state.lock().unwrap().offline = true;
    let mut program = bench.start();
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;
    let read = {
        let online = online.clone();
        tokio::task::spawn_blocking(move || {
            [
                fs::read_to_string(online.join("dest_branch/kept_dir/inside.txt")),
                fs::read_to_string(online.join("dest_branch/solo.txt")),
            ]
        })
        .await
        .unwrap()
    };
    assert_eq!(read.map(|r| r.unwrap()), ["INSIDE", "SOLO"]);
    program.signal(libc::SIGTERM);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());
}

/// While Box is asked to create a folder, the kernel keeps the parent folder locked for the program
/// that asked. News from Box about that parent makes OpenBoxSync wait for the same lock. If it stops
/// right then, the kernel lets neither of the two go on, not even after a kill.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stopping_while_a_program_waits_in_an_online_folder_blocks_nothing() {
    async fn check(signal: libc::c_int) {
        let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
        let online = bench.dir("Online");
        let mut program = bench.start();
        let _unmount = Unmount(online.clone());
        bench.wait_ready(&mut program).await;
        bench.wait_mounted("Online").await;

        bench.state.lock().unwrap().create_folder_delay = Duration::from_secs(600);
        let waiting = std::thread::spawn(move || fs::create_dir(online.join("new")));
        let deadline = Instant::now() + Duration::from_secs(20);
        for file in 0.. {
            if program.is_stuck_in_the_kernel() {
                break;
            }
            assert!(Instant::now() < deadline, "never stuck\n{}", bench.log());
            bench.state.lock().unwrap().seed_file(
                ONLINE,
                &format!("news{file}.txt"),
                b"news".to_vec(),
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        program.signal(signal);
        if signal == libc::SIGTERM {
            let status = program.wait_exit().await;
            assert!(status.success(), "{status}\n{}", bench.log());
        }
        let mut next = bench.start();
        bench.wait_ready(&mut next).await;
        program.wait_exit().await;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !waiting.is_finished() {
            assert!(Instant::now() < deadline, "still waits\n{}", bench.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        bench.wait_mounted("Online").await;
        next.signal(libc::SIGTERM);
        let status = next.wait_exit().await;
        assert!(status.success(), "{status}\n{}", bench.log());
    }
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    tokio::join!(check(libc::SIGKILL), check(libc::SIGTERM));
}

/// Quitting and starting again at once, as after an update or an impatient click: the new run must
/// not take the folder away from the one that is still sending the last edits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_a_start_waits_until_the_previous_run_has_done_its_last_step() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let bench = Bench::new(&[(ONLINE, "Online", SyncMode::OnlineOnly)]).await;
    let online = bench.dir("Online");
    let mut program = bench.start();
    let _unmount = Unmount(online.clone());
    bench.wait_ready(&mut program).await;
    bench.wait_mounted("Online").await;

    let run_lock = || AdvisoryFileLock::try_acquire_exclusive(&bench.paths.run_lock_path());
    assert!(run_lock().unwrap().is_none());
    program.signal(libc::SIGTERM);
    let lock = loop {
        if let Some(lock) = run_lock().unwrap() {
            break lock;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    // Nothing is left to do for the one that gave it up.
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    assert!(!mounts.has_openboxsync_fuse_mount_at(&online));
    assert!(!bench.paths.socket_path().exists());
    let store = StateStore::open_in_app_paths(&bench.paths).unwrap();
    let run = store.inspect_previous_daemon_run().unwrap();
    assert!(!run.unclean_shutdown);
    drop(store);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());

    // The test stands in for a run that has closed its socket and is still busy.
    let mut next = bench.start();
    let still_busy = Instant::now() + Duration::from_secs(6);
    while Instant::now() < still_busy {
        assert!(!bench.paths.socket_path().exists(), "{}", bench.log());
        assert!(next.0.try_wait().unwrap().is_none(), "{}", bench.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(lock);
    bench.wait_ready(&mut next).await;
    bench.wait_mounted("Online").await;
    fs::write(online.join("after.txt"), b"after").unwrap();
    let status = bench.start().wait_exit().await;
    assert!(!status.success(), "a third run\n{}", bench.log());
    assert!(bench.answers(&next).await, "{}", bench.log());
    next.signal(libc::SIGTERM);
    let status = next.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());
}

/// At shutdown the mount of the AppImage may be stopped before the program that runs from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_program_stops_cleanly_after_its_package_is_gone() {
    let bench = Bench::new(&[(TWO_WAY, "TwoWay", SyncMode::ActiveTwoWay)]).await;
    let package = bench.dir("package");
    let packaged = package.join("usr/bin/openboxsync");
    fs::create_dir_all(packaged.parent().unwrap()).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_openboxsync"), &packaged).unwrap();

    let mut program = bench.start_from(&packaged, &[("APPDIR", &package)]);
    bench.wait_ready(&mut program).await;
    let running = fs::read_link(format!("/proc/{}/exe", program.0.id())).unwrap();
    assert_eq!(running, bench.paths.root().join("runtime/openboxsync"));
    // Truncating is refused while anything still runs from the file.
    File::create(&packaged).unwrap();
    fs::remove_dir_all(&package).unwrap();

    let files = Tree::from([("late.txt".to_string(), b"late".to_vec())]);
    fs::write(bench.dir("TwoWay/late.txt"), "late").unwrap();
    bench.wait_same(TWO_WAY, "TwoWay", &files).await;
    program.signal(libc::SIGTERM);
    let status = program.wait_exit().await;
    assert!(status.success(), "{status}\n{}", bench.log());
}
