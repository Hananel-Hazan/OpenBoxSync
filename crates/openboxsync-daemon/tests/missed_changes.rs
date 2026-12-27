//! Box reports every change only once, and so does the disk. Whatever keeps the program from acting
//! on a change (a folder on hold or switched off, a pause, an error, an outage) must not make it
//! forget the change.

use async_trait::async_trait;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{StateStore, SyncMode, SyncRoot};
use openboxsync_core::ipc::{
    DaemonPhase, IgnoreRuleMutation, IpcClient, IpcPayload, IpcRequest, IpcResponse, RecoveryAction,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::service::evaluate_daemon_health_check;
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig, DaemonHandle};
use openboxsync_test_support::live_mock_box::{LiveMockBoxResponder, LiveMockBoxState};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use wiremock::matchers::{any, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const DOCS: &str = "1000";
const PHOTOS: &str = "2000";

/// A sign-in that works unless `trouble` says what is wrong.
#[derive(Default)]
struct TestSignIn {
    trouble: Mutex<Option<fn() -> AuthError>>,
}

impl TestSignIn {
    fn token(&self) -> Result<String, AuthError> {
        match *self.trouble.lock().unwrap() {
            Some(error) => Err(error()),
            None => Ok("token".to_string()),
        }
    }
}

#[async_trait]
impl AuthProvider for TestSignIn {
    fn provider_name(&self) -> &'static str {
        "MissedChangesTestAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        self.token()
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        self.token()
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

/// A running program with the synced folders "Docs" and "Photos".
struct Desk {
    tmp: TempDir,
    paths: AppPaths,
    server: MockServer,
    state: Arc<Mutex<LiveMockBoxState>>,
    sign_in: Arc<TestSignIn>,
    docs: SyncRoot,
    photos: SyncRoot,
    /// The disks that are connected when the program starts.
    drives: Mutex<MountTable>,
}

impl Desk {
    async fn new(docs_mode: SyncMode) -> Self {
        Self::with_drives(docs_mode, &[]).await
    }

    /// Each of these folders is on a drive of its own.
    async fn with_drives(docs_mode: SyncMode, on_drives: &[&str]) -> Self {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();
        let server = MockServer::start().await;
        let mut state = LiveMockBoxState::new(server.uri(), DOCS, 1024 * 1024);
        let mut photos_on_box = state.folders[DOCS].clone();
        photos_on_box.id = PHOTOS.to_string();
        photos_on_box.name = "Photos".to_string();
        state.folders.insert(PHOTOS.to_string(), photos_on_box);
        state.full_service = true;
        let state = Arc::new(Mutex::new(state));
        Mock::given(any())
            .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)))
            .mount(&server)
            .await;

        let drives = MountTable::from_mount_points(on_drives.iter().map(|d| tmp.path().join(d)));
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        store.set_initialized(true).unwrap();
        store.set_machine_id("test-machine").unwrap();
        let folder = |id: &str, name: &str, mode: SyncMode| {
            let dir = tmp.path().join(name);
            fs::create_dir_all(&dir).unwrap();
            initialize_sync_root(&store, &drives, id, name, mode, &dir, None).unwrap()
        };
        let docs = folder(DOCS, "Docs", docs_mode);
        let photos = folder(PHOTOS, "Photos", SyncMode::ActiveTwoWay);
        Self {
            tmp,
            paths,
            server,
            state,
            sign_in: Arc::default(),
            docs,
            photos,
            drives: Mutex::new(drives),
        }
    }

    async fn start(&self) -> DaemonHandle {
        let env = StartupEnvironment {
            app_paths: self.paths.clone(),
            real_user_home: RealUserHome::from_path(self.tmp.path().join("home")),
            machine_id: "test-machine".to_string(),
            mount_table: self.drives.lock().unwrap().clone(),
            current_exec: None,
            now: chrono::Utc::now(),
            now_system: SystemTime::now(),
            stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
        };
        let mut cfg = DaemonConfig::new(self.paths.clone(), env);
        cfg.api_base_url = self.server.uri();
        cfg.upload_base_url = self.server.uri();
        cfg.auth_override = Some(Arc::clone(&self.sign_in) as Arc<dyn AuthProvider>);
        cfg.sign_in_check_interval = Duration::from_millis(200);
        cfg.enable_tray = false;
        cfg.enable_notifications = false;
        cfg.spawn_relaunch_after_shutdown = false;
        cfg.settle_debounce = Duration::from_millis(100);
        cfg.hydration_sweep_interval = Duration::from_millis(100);
        cfg.low_freq_check_interval = Duration::from_millis(500);
        cfg.event_poll_fallback_interval = Duration::from_secs(1);
        cfg.alert_dispatch_interval = Duration::from_millis(250);
        start_daemon(cfg).await.unwrap()
    }

    fn store(&self) -> StateStore {
        StateStore::open_in_app_paths(&self.paths).unwrap()
    }

    fn file(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    fn save(&self, rel: &str, text: &str) {
        let path = self.file(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn save_on_box(&self, folder: &str, name: &str, text: &str) {
        let mut state = self.state.lock().unwrap();
        state.seed_file(folder, name, text.as_bytes().to_vec());
    }

    fn is_on_box(&self, folder: &str, rel: &str, text: &str) -> bool {
        let files = self.state.lock().unwrap().collect_rel_files(folder);
        files.get(rel).is_some_and(|(_, b)| b == text.as_bytes())
    }

    fn is_here(&self, rel: &str, text: &str) -> bool {
        fs::read(self.file(rel)).is_ok_and(|bytes| bytes == text.as_bytes())
    }

    /// Its place looks like an empty folder then.
    fn unplug(&self, drive: &str) {
        let dir = self.file(drive);
        fs::rename(&dir, dir.with_extension("unplugged")).unwrap();
        fs::create_dir(&dir).unwrap();
        self.drives
            .lock()
            .unwrap()
            .clone_from(&MountTable::default());
    }

    fn plug_in(&self, drive: &str) {
        let dir = self.file(drive);
        fs::remove_dir(&dir).unwrap();
        fs::rename(dir.with_extension("unplugged"), &dir).unwrap();
        *self.drives.lock().unwrap() = MountTable::from_mount_points([dir]);
    }

    fn tell_about_drives(&self, program: &DaemonHandle) {
        program.notify_mount_table_changed(self.drives.lock().unwrap().clone());
    }

    async fn wait_until_waiting(&self, program: &DaemonHandle, folders: usize) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while program.status().await.waiting_folders.len() != folders {
            assert!(
                Instant::now() < deadline,
                "not {folders} waiting folder(s): {:?}",
                program.status().await
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn phase(&self) -> DaemonPhase {
        match self.ask(IpcRequest::Status).await {
            IpcPayload::Status(status) => status.phase,
            other => panic!("{other:?}"),
        }
    }

    async fn wait_for_phase(&self, wanted: DaemonPhase) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.phase().await != wanted {
            assert!(Instant::now() < deadline, "waited in vain for {wanted:?}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn ask(&self, request: IpcRequest) -> IpcPayload {
        match IpcClient::send(&self.paths.socket_path(), &request).await {
            Ok(IpcResponse::Ok(answer)) => answer,
            other => panic!("{request:?}: {other:?}"),
        }
    }

    /// All changes made on Box so far were handled, for the folders that can be synced.
    async fn news_was_read(&self) {
        let latest = |desk: &Self| {
            let store = desk.store();
            let position = store.event_stream_position().unwrap();
            position.and_then(|p| p.parse::<usize>().ok()) >= Some(desk.changes_on_box())
        };
        self.wait_for("the news from Box", || latest(self)).await;
    }

    fn changes_on_box(&self) -> usize {
        self.state.lock().unwrap().change_feed.len()
    }

    #[track_caller]
    fn wait_for<'a>(
        &'a self,
        what: &'a str,
        done: impl Fn() -> bool + 'a,
    ) -> impl std::future::Future<Output = ()> + 'a {
        let caller = std::panic::Location::caller();
        async move {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                assert!(
                    Instant::now() < deadline,
                    "{caller}: waited in vain for {what}; queued: {:?}",
                    self.store().list_pending_operations(10)
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }

    /// Both folders are synced, with one file each.
    async fn started(&self) -> DaemonHandle {
        self.save("Docs/letter.txt", "v1");
        self.save("Photos/sea.txt", "v1");
        let program = self.start().await;
        self.wait_for("the first sync", || {
            self.is_on_box(DOCS, "letter.txt", "v1")
                && self.is_on_box(PHOTOS, "sea.txt", "v1")
                && self
                    .store()
                    .list_sync_roots()
                    .unwrap()
                    .iter()
                    .all(|r| r.last_full_scan_at.is_some())
        })
        .await;
        program
    }
}

/// More deletions than the safety limit put "Docs" on hold while "Photos" goes on.
async fn docs_on_hold(desk: &Desk) -> DaemonHandle {
    for i in 0..60 {
        desk.save(&format!("Docs/old/{i}.txt"), &format!("old {i}"));
    }
    let program = desk.started().await;
    desk.wait_for("60 uploads", || {
        desk.is_on_box(DOCS, "old/59.txt", "old 59")
    })
    .await;
    // A scan that is under way would see the deletion in two parts, each below the limit.
    let is_quiet = || desk.store().list_pending_operations(1).unwrap().is_empty();
    desk.wait_for("the first syncs to end", is_quiet).await;
    fs::remove_dir_all(desk.file("Docs/old")).unwrap();
    let mut held = program.status().await.circuit_breakers.len();
    let deadline = Instant::now() + Duration::from_secs(20);
    while held == 0 {
        assert!(Instant::now() < deadline, "not on hold");
        tokio::time::sleep(Duration::from_millis(25)).await;
        held = program.status().await.circuit_breakers.len();
    }

    // Meanwhile both sides go on.
    desk.save_on_box(DOCS, "from-box.txt", "new on Box");
    desk.save("Docs/from-here.txt", "new here");
    desk.save_on_box(PHOTOS, "beach.txt", "photo");
    desk.wait_for("the other folder", || {
        desk.is_here("Photos/beach.txt", "photo")
    })
    .await;
    desk.news_was_read().await;
    program
}

async fn both_changes_arrive(desk: &Desk) {
    desk.wait_for("the change made on Box during the hold", || {
        desk.is_here("Docs/from-box.txt", "new on Box")
    })
    .await;
    desk.wait_for("the change made here during the hold", || {
        desk.is_on_box(DOCS, "from-here.txt", "new here")
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_changes_during_a_hold_arrive_after_restoring_the_files() {
    let desk = Desk::new(SyncMode::ActiveTwoWay).await;
    let program = docs_on_hold(&desk).await;
    desk.ask(IpcRequest::ApplyRecovery {
        action: RecoveryAction::RestoreCircuitBreakerFiles {
            sync_root_id: desk.docs.id,
        },
    })
    .await;
    both_changes_arrive(&desk).await;
    desk.wait_for("the restored files", || {
        (0..60).all(|i| desk.is_here(&format!("Docs/old/{i}.txt"), &format!("old {i}")))
    })
    .await;
    assert!(desk.is_on_box(DOCS, "old/59.txt", "old 59"));
    program.shutdown();
    program.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_changes_during_a_hold_arrive_after_approving_the_deletion() {
    let desk = Desk::new(SyncMode::ActiveTwoWay).await;
    let program = docs_on_hold(&desk).await;
    desk.ask(IpcRequest::ApplyRecovery {
        action: RecoveryAction::ApproveCircuitBreakerDeletes {
            sync_root_id: desk.docs.id,
        },
    })
    .await;
    both_changes_arrive(&desk).await;
    assert!(!desk.is_on_box(DOCS, "old/59.txt", "old 59"));
    assert!(!desk.file("Docs/old").exists());
    program.shutdown();
    program.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_changes_while_a_folder_was_switched_off_arrive_when_it_is_on_again() {
    for mode in [SyncMode::ActiveTwoWay, SyncMode::LowFreqClone] {
        let desk = Desk::new(mode).await;
        let program = desk.started().await;
        let root_id = desk.docs.id;
        desk.ask(IpcRequest::ApplyRecovery {
            action: RecoveryAction::DisableRoot { root_id },
        })
        .await;
        desk.save_on_box(DOCS, "from-box.txt", "new on Box");
        desk.save("Docs/from-here.txt", "new here");
        desk.save_on_box(PHOTOS, "beach.txt", "photo");
        desk.wait_for("the other folder", || {
            desk.is_here("Photos/beach.txt", "photo")
        })
        .await;
        desk.news_was_read().await;
        assert!(!desk.file("Docs/from-box.txt").exists());

        desk.ask(IpcRequest::UpsertSyncRoot {
            box_folder_id: DOCS.to_string(),
            name: "Docs".to_string(),
            sync_mode: mode,
            local_path: desk.docs.local_path.clone(),
            local_override_path: None,
        })
        .await;
        both_changes_arrive(&desk).await;
        program.shutdown();
        program.wait().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_one_folder_that_fails_does_not_keep_changes_from_the_others() {
    let desk = Desk::new(SyncMode::ActiveTwoWay).await;
    let program = desk.started().await;
    let list_docs = ("GET".to_string(), format!("/2.0/folders/{DOCS}/items"));
    desk.state
        .lock()
        .unwrap()
        .refused
        .insert(list_docs.clone(), 403);
    desk.save_on_box(DOCS, "from-box.txt", "new on Box");
    desk.save_on_box(PHOTOS, "beach.txt", "photo");
    desk.wait_for("the healthy folder", || {
        desk.is_here("Photos/beach.txt", "photo")
    })
    .await;
    desk.news_was_read().await;

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut status = program.status().await;
    while status.last_error.is_none() {
        assert!(Instant::now() < deadline, "the failure is not shown");
        tokio::time::sleep(Duration::from_millis(25)).await;
        status = program.status().await;
    }
    assert_ne!(status.phase, DaemonPhase::Error, "nothing needs a decision");

    desk.state.lock().unwrap().refused.remove(&list_docs);
    desk.wait_for("the folder that failed", || {
        desk.is_here("Docs/from-box.txt", "new on Box")
    })
    .await;
    program.shutdown();
    program.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sync_now_goes_on_with_the_next_folder_when_one_fails() {
    let desk = Desk::new(SyncMode::ActiveTwoWay).await;
    let program = desk.started().await;
    program.shutdown();
    program.wait().await;

    // The folder's identity file is gone, as after a disk was replaced.
    let marker = desk
        .file("Docs")
        .join(openboxsync_core::startup::ROOT_MARKER_FILENAME);
    let program = desk.start().await;
    desk.wait_for("the start to settle", || {
        desk.store().count_queued_pending_operations().unwrap() == 0
    })
    .await;
    desk.ask(IpcRequest::Pause).await;
    let kept = fs::read(&marker).unwrap();
    fs::remove_file(&marker).unwrap();
    desk.save("Photos/new.txt", "new");
    desk.ask(IpcRequest::Resume).await;
    let _ = IpcClient::send(
        &desk.paths.socket_path(),
        &IpcRequest::SyncNow { root_id: None },
    )
    .await;
    desk.wait_for("the healthy folder", || {
        desk.is_on_box(PHOTOS, "new.txt", "new")
    })
    .await;
    fs::write(&marker, kept).unwrap();
    program.shutdown();
    program.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_rule_removed_during_a_pause_still_brings_the_files_afterwards() {
    let desk = Desk::new(SyncMode::ActiveTwoWay).await;
    let root_id = desk.docs.id;
    let program = desk.started().await;
    desk.ask(IpcRequest::UpdateIgnoreRules {
        mutation: IgnoreRuleMutation::AddRootRule {
            root_id,
            pattern: "*.draft".to_string(),
        },
    })
    .await;
    desk.save("Docs/idea.draft", "here");
    desk.save_on_box(DOCS, "plan.draft", "there");
    desk.save_on_box(PHOTOS, "beach.txt", "photo");
    desk.wait_for("the other folder", || {
        desk.is_here("Photos/beach.txt", "photo")
    })
    .await;
    desk.news_was_read().await;

    desk.ask(IpcRequest::Pause).await;
    desk.ask(IpcRequest::UpdateIgnoreRules {
        mutation: IgnoreRuleMutation::RemoveRootRule {
            root_id,
            id_or_pattern: "*.draft".to_string(),
        },
    })
    .await;
    desk.ask(IpcRequest::Resume).await;
    desk.wait_for("the file from Box", || {
        desk.is_here("Docs/plan.draft", "there")
    })
    .await;
    desk.wait_for("the file from here", || {
        desk.is_on_box(DOCS, "idea.draft", "here")
    })
    .await;
    program.shutdown();
    program.wait().await;
}

/// A change that failed for a whole night of outage is still sent, and at once when Box is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_change_survives_a_long_outage_and_is_sent_as_soon_as_box_is_back() {
    let desk = Desk::new(SyncMode::ActiveTwoWay).await;
    let program = desk.started().await;
    desk.wait_for("the first syncs to end", || {
        desk.store().count_queued_pending_operations().unwrap() == 0
    })
    .await;
    desk.state.lock().unwrap().offline = true;
    desk.save("Docs/night.txt", "written offline");
    let store = desk.store();
    let waiting = |tries: i64| {
        let queued = store.list_pending_operations(10).unwrap();
        queued.into_iter().find(|op| {
            op.sync_root_id == Some(desk.docs.id) && op.attempts >= tries && op.not_before.is_some()
        })
    };
    desk.wait_for("the first failure", || waiting(1).is_some())
        .await;
    let status = program.status().await;
    assert_ne!(
        status.phase,
        DaemonPhase::Error,
        "an outage is no safety pause"
    );
    assert!(
        status
            .last_error
            .is_some_and(|e| e.contains("Box cannot be reached")),
        "the window tells why nothing is synced"
    );

    // As after hours of tries: the next one would be almost an hour away.
    let op = waiting(1).unwrap();
    let much_later = chrono::Utc::now() + chrono::Duration::minutes(55);
    store
        .requeue_pending_operation_with_backoff(op.id, "Box is down", much_later)
        .unwrap();
    desk.state.lock().unwrap().offline = false;
    desk.wait_for("the change written offline", || {
        desk.is_on_box(DOCS, "night.txt", "written offline")
    })
    .await;
    assert!(desk.photos.enabled);
    program.shutdown();
    program.wait().await;
}

/// No event tells the program that a file can be read again.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_a_file_that_could_not_be_read_is_sent_once_it_can_be() {
    use std::os::unix::fs::PermissionsExt;
    let allow = |path: &PathBuf, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    for mode in [SyncMode::ActiveTwoWay, SyncMode::BackupUploadOnly] {
        let desk = Desk::new(mode).await;
        desk.save("Docs/locked.txt", "secret");
        desk.save("Docs/open.txt", "open");
        let locked = desk.file("Docs/locked.txt");
        allow(&locked, 0o000);
        if fs::read(&locked).is_ok() {
            return; // The administrator may read everything.
        }
        let daemon = desk.start().await;
        desk.wait_for("the other file", || {
            desk.is_on_box(DOCS, "open.txt", "open")
        })
        .await;
        let store = desk.store();
        let skipped = || store.list_skipped_paths(desk.docs.id).unwrap();
        desk.wait_for("the note", || skipped().len() == 1).await;
        assert_eq!(skipped()[0].0, "locked.txt");

        allow(&locked, 0o644);
        // Seen from days ago, the wait of an hour has lasted long enough by now.
        let days_ago = chrono::Utc::now() - chrono::Duration::days(3);
        assert_eq!(
            store.take_skipped_paths_to_retry(days_ago).unwrap().len(),
            1
        );
        desk.wait_for("the locked file", || {
            desk.is_on_box(DOCS, "locked.txt", "secret")
        })
        .await;
        desk.wait_for("the end of the note", || skipped().is_empty())
            .await;
        daemon.shutdown();
        daemon.wait().await;
    }
}

/// Nobody edits a file again only because there is room for it on Box now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_files_refused_by_a_full_account_are_sent_once_there_is_room() {
    for mode in [SyncMode::ActiveTwoWay, SyncMode::BackupUploadOnly] {
        let desk = Desk::new(mode).await;
        let upload = ("POST".to_string(), "/api/2.0/files/content".to_string());
        let set_space = |refusal: Option<u16>, used: u64| {
            let mut on_box = desk.state.lock().unwrap();
            on_box.space_used = used;
            match refusal {
                Some(status) => on_box.refused.insert(upload.clone(), status),
                None => on_box.refused.remove(&upload),
            };
        };
        set_space(Some(507), 1 << 40);
        desk.save("Docs/report.txt", "text");
        let daemon = desk.start().await;
        let store = desk.store();
        let refused = || store.list_all_rejected_uploads().unwrap().len();
        desk.wait_for("the refusal", || refused() == 1).await;
        daemon.shutdown();
        daemon.wait().await;

        // The hourly check comes right after the start.
        set_space(None, 0);
        let daemon = desk.start().await;
        desk.wait_for("the refused file", || {
            desk.is_on_box(DOCS, "report.txt", "text")
        })
        .await;
        desk.wait_for("the end of the refusal", || refused() == 0)
            .await;
        daemon.shutdown();
        daemon.wait().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_syncing_stops_when_box_refuses_the_sign_in_and_goes_on_by_itself() {
    let refused = || AuthError::TokenRefreshFailed {
        status: 400,
        message: "invalid_grant: Refresh token has expired".to_string(),
    };
    let desk = Desk::new(SyncMode::ActiveTwoWay).await;
    let program = desk.started().await;
    *desk.sign_in.trouble.lock().unwrap() = Some(refused);
    desk.save("Docs/letter.txt", "v2, written while signed out");
    desk.wait_for_phase(DaemonPhase::AuthRequired).await;
    desk.save_on_box(PHOTOS, "beach.txt", "from the phone");

    *desk.sign_in.trouble.lock().unwrap() = None;
    desk.wait_for_phase(DaemonPhase::Idle).await;
    desk.wait_for("both changes", || {
        desk.is_on_box(DOCS, "letter.txt", "v2, written while signed out")
            && desk.is_here("Photos/beach.txt", "from the phone")
    })
    .await;
    program.shutdown();
    program.wait().await;
}

/// Reading the sign-in again asks Box who the user is. One bad answer to that must not last.
#[tokio::test]
async fn test_one_refusal_while_the_sign_in_is_read_again_stops_nothing_for_good() {
    let desk = Desk::new(SyncMode::ActiveTwoWay).await;
    let program = desk.started().await;
    Mock::given(path("/2.0/users/me"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "type": "error", "status": 403, "code": "forbidden",
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&desk.server)
        .await;
    let answer = IpcClient::send(&desk.paths.socket_path(), &IpcRequest::ReloadAuth).await;
    assert!(
        matches!(answer, Ok(IpcResponse::Error { .. })),
        "{answer:?}"
    );
    desk.wait_for_phase(DaemonPhase::Idle).await;
    desk.save("Docs/after.txt", "after");
    desk.wait_for("the file", || desk.is_on_box(DOCS, "after.txt", "after"))
        .await;
    program.shutdown();
    program.wait().await;
}

/// A laptop is often started before the network is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_a_start_without_network_does_not_ask_for_a_new_sign_in() {
    let troubles: [fn() -> AuthError; 4] = [
        || AuthError::Http("connection refused".to_string()),
        || AuthError::LoginTimedOut(30),
        || AuthError::CliFailed("getaddrinfo EAI_AGAIN api.box.com".to_string()),
        || std::io::Error::from(std::io::ErrorKind::StorageFull).into(),
    ];
    for trouble in troubles {
        let desk = Desk::new(SyncMode::ActiveTwoWay).await;
        desk.save("Docs/letter.txt", "written on the train");
        *desk.sign_in.trouble.lock().unwrap() = Some(trouble);
        let program = desk.start().await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_ne!(
            desk.phase().await,
            DaemonPhase::AuthRequired,
            "{}",
            trouble()
        );

        *desk.sign_in.trouble.lock().unwrap() = None;
        desk.ask(IpcRequest::SyncNow { root_id: None }).await;
        desk.wait_for("the letter", || {
            desk.is_on_box(DOCS, "letter.txt", "written on the train")
        })
        .await;
        program.shutdown();
        program.wait().await;
    }
}

/// Box keeps the list of changes for some weeks only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_changes_made_while_the_computer_was_off_for_weeks_arrive() {
    for refuses_old_positions in [true, false] {
        let desk = Desk::new(SyncMode::ActiveTwoWay).await;
        let program = desk.started().await;
        desk.news_was_read().await;
        program.shutdown();
        program.wait().await;

        desk.save_on_box(DOCS, "report.txt", "written elsewhere");
        {
            let mut state = desk.state.lock().unwrap();
            state.report_changes();
            state.dropped_changes = state.change_feed.len();
            state.refuses_old_positions = refuses_old_positions;
        }
        if !refuses_old_positions {
            let weeks_ago = chrono::Utc::now() - chrono::Duration::weeks(5);
            let read_at = openboxsync_core::db::format_utc(weeks_ago);
            let store = desk.store();
            assert!(store.get_meta("event_stream_read_at").unwrap().is_some());
            store.set_meta("event_stream_read_at", &read_at).unwrap();
        }
        let program = desk.start().await;
        desk.wait_for("the report", || {
            desk.is_here("Docs/report.txt", "written elsewhere")
        })
        .await;
        program.shutdown();
        program.wait().await;
    }
}

/// A drive that fails or is unplugged is no reason to leave everything else without a backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_only_the_folder_on_a_missing_drive_waits_for_it() {
    for mode in [
        SyncMode::ActiveTwoWay,
        SyncMode::LowFreqClone,
        SyncMode::BackupUploadOnly,
    ] {
        for restarted_without_drive in [false, true] {
            let what = format!("{mode:?}, restarted: {restarted_without_drive}");
            let desk = Desk::with_drives(mode, &["Docs"]).await;
            let mut program = desk.started().await;
            if restarted_without_drive {
                program.shutdown();
                program.wait().await;
                desk.unplug("Docs");
                program = desk.start().await;
            } else {
                desk.unplug("Docs");
                desk.tell_about_drives(&program);
            }
            desk.wait_until_waiting(&program, 1).await;
            let status = program.status().await;
            assert!(!status.paused, "{what}");
            assert!(status.recovery_issues.is_empty(), "{what}");
            assert!(!evaluate_daemon_health_check(&status).healthy, "{what}");
            assert!(
                status.warnings.iter().any(|w| w.contains("Docs")),
                "{what}: {:?}",
                status.warnings
            );
            assert!(
                !program.watched_root_ids().contains(&desk.docs.id),
                "{what}"
            );

            desk.save("Photos/new.txt", "new");
            desk.save_on_box(PHOTOS, "beach.txt", "photo");
            desk.save_on_box(DOCS, "from-box.txt", "new on Box");
            desk.wait_for("the other folder", || {
                desk.is_on_box(PHOTOS, "new.txt", "new")
                    && desk.is_here("Photos/beach.txt", "photo")
            })
            .await;
            desk.ask(IpcRequest::SyncNow { root_id: None }).await;
            desk.ask(IpcRequest::Scan { root_id: None }).await;
            let docs_only = IpcRequest::SyncNow {
                root_id: Some(desk.docs.id),
            };
            match IpcClient::send(&desk.paths.socket_path(), &docs_only).await {
                Ok(IpcResponse::Error { code, .. }) => assert_eq!(code, "waiting_for_drive"),
                other => panic!("{what}: {other:?}"),
            }
            desk.news_was_read().await;
            assert!(desk.is_on_box(DOCS, "letter.txt", "v1"), "{what}");
            let in_its_place = fs::read_dir(desk.file("Docs")).unwrap().count();
            assert_eq!(in_its_place, 0, "{what}");

            desk.plug_in("Docs");
            desk.save("Docs/from-here.txt", "new here");
            desk.tell_about_drives(&program);
            desk.wait_until_waiting(&program, 0).await;
            if mode == SyncMode::BackupUploadOnly {
                desk.ask(IpcRequest::Scan { root_id: None }).await;
                desk.wait_for("the change made on the drive", || {
                    desk.is_on_box(DOCS, "from-here.txt", "new here")
                })
                .await;
            } else {
                both_changes_arrive(&desk).await;
            }
            assert!(desk.is_on_box(DOCS, "letter.txt", "v1"), "{what}");
            assert!(desk.is_here("Docs/letter.txt", "v1"), "{what}");
            program.shutdown();
            program.wait().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_pause_outlasts_a_drive_that_comes_and_goes() {
    let desk = Desk::with_drives(SyncMode::ActiveTwoWay, &["Docs"]).await;
    let program = desk.started().await;
    desk.ask(IpcRequest::Pause).await;
    desk.unplug("Docs");
    desk.tell_about_drives(&program);
    desk.wait_until_waiting(&program, 1).await;
    assert_eq!(desk.phase().await, DaemonPhase::Paused);
    desk.plug_in("Docs");
    desk.tell_about_drives(&program);
    desk.wait_until_waiting(&program, 0).await;
    assert_eq!(desk.phase().await, DaemonPhase::Paused);
    program.shutdown();
    program.wait().await;
}

/// The user gave up the drive and keeps the folder somewhere else from now on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_folder_put_somewhere_else_no_longer_waits_for_its_drive() {
    let desk = Desk::with_drives(SyncMode::ActiveTwoWay, &["Docs"]).await;
    let program = desk.started().await;
    desk.unplug("Docs");
    desk.tell_about_drives(&program);
    desk.wait_until_waiting(&program, 1).await;
    let new_path = desk.file("Docs at home").display().to_string();
    desk.ask(IpcRequest::ApplyRecovery {
        action: RecoveryAction::RelinkRoot {
            root_id: desk.docs.id,
            new_path,
        },
    })
    .await;
    desk.wait_until_waiting(&program, 0).await;
    desk.wait_for("the files in the new place", || {
        desk.is_here("Docs at home/letter.txt", "v1")
    })
    .await;
    assert!(desk.is_on_box(DOCS, "letter.txt", "v1"));
    program.shutdown();
    program.wait().await;
}

/// The folder was deleted or renamed by mistake while the program was off. Putting it back is all it
/// takes, and a new empty folder of that name is not the one that was synced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_only_a_folder_that_is_missing_waits_until_it_is_put_back() {
    // An empty folder in the place of a backup looks like a backup whose files were deleted.
    for (mode, empty_one_in_its_place, while_running) in [
        (SyncMode::ActiveTwoWay, false, false),
        (SyncMode::ActiveTwoWay, true, false),
        (SyncMode::ActiveTwoWay, false, true),
        (SyncMode::ActiveTwoWay, true, true),
        (SyncMode::BackupUploadOnly, false, false),
        (SyncMode::BackupUploadOnly, false, true),
    ] {
        let desk = Desk::new(mode).await;
        let running = desk.started().await;
        let put_away = || {
            fs::rename(desk.file("Docs"), desk.file("Docs-old")).unwrap();
            if empty_one_in_its_place {
                fs::create_dir(desk.file("Docs")).unwrap();
            }
        };
        let program = if while_running {
            put_away();
            running
        } else {
            running.shutdown();
            running.wait().await;
            put_away();
            desk.start().await
        };
        desk.wait_until_waiting(&program, 1).await;
        assert!(!program.status().await.paused);
        desk.save("Photos/new.txt", "new");
        desk.wait_for("the other folder", || {
            desk.is_on_box(PHOTOS, "new.txt", "new")
        })
        .await;
        assert!(desk.is_on_box(DOCS, "letter.txt", "v1"));

        if empty_one_in_its_place {
            fs::remove_dir(desk.file("Docs")).unwrap();
        }
        desk.save_on_box(DOCS, "from-box.txt", "new on Box");
        desk.save("Docs-old/from-here.txt", "new here");
        fs::rename(desk.file("Docs-old"), desk.file("Docs")).unwrap();
        if mode == SyncMode::BackupUploadOnly {
            desk.wait_until_waiting(&program, 0).await;
            desk.ask(IpcRequest::Scan { root_id: None }).await;
            desk.wait_for("the change made here meanwhile", || {
                desk.is_on_box(DOCS, "from-here.txt", "new here")
            })
            .await;
        } else {
            both_changes_arrive(&desk).await;
        }
        desk.wait_until_waiting(&program, 0).await;
        assert!(desk.is_on_box(DOCS, "letter.txt", "v1"));
        program.shutdown();
        program.wait().await;
    }
}

/// Nothing is written into the folder of a backup, but the other modes need their marker there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_backup_can_become_a_folder_that_receives_changes() {
    for mode in [SyncMode::ActiveTwoWay, SyncMode::LowFreqClone] {
        let desk = Desk::new(SyncMode::BackupUploadOnly).await;
        let program = desk.started().await;
        let change_mode = IpcRequest::SetSyncRootMode {
            root_id: desk.docs.id,
            sync_mode: mode,
        };

        fs::rename(desk.file("Docs"), desk.file("Docs-old")).unwrap();
        match IpcClient::send(&desk.paths.socket_path(), &change_mode).await {
            Ok(IpcResponse::Error { message, .. }) => {
                assert!(message.contains("Bring it back"), "{message}")
            }
            other => panic!("{mode:?}: {other:?}"),
        }
        assert!(!desk.file("Docs").exists());
        let docs = desk.store().get_sync_root(desk.docs.id).unwrap().unwrap();
        assert_eq!(docs.sync_mode, SyncMode::BackupUploadOnly);
        fs::rename(desk.file("Docs-old"), desk.file("Docs")).unwrap();

        desk.ask(change_mode).await;
        desk.save_on_box(DOCS, "from-box.txt", "new on Box");
        desk.save("Docs/from-here.txt", "new here");
        desk.ask(IpcRequest::Scan { root_id: None }).await;
        both_changes_arrive(&desk).await;
        desk.wait_until_waiting(&program, 0).await;
        assert!(desk.is_on_box(DOCS, "letter.txt", "v1"));
        assert!(desk.is_here("Docs/letter.txt", "v1"));
        program.shutdown();
        program.wait().await;
    }
}

/// One folder is lost and the drive of the only other one is unplugged, so nothing can be synced.
/// Each goes on by itself as soon as it is there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_folders_that_all_wait_for_different_reasons_go_on_one_by_one() {
    let desk = Desk::with_drives(SyncMode::ActiveTwoWay, &["Docs"]).await;
    let program = desk.started().await;
    fs::rename(desk.file("Photos"), desk.file("Photos-old")).unwrap();
    desk.wait_until_waiting(&program, 1).await;
    desk.unplug("Docs");
    desk.tell_about_drives(&program);
    desk.wait_for_phase(DaemonPhase::PausedNeedsRecovery).await;

    desk.plug_in("Docs");
    desk.tell_about_drives(&program);
    desk.save_on_box(DOCS, "from-box.txt", "new on Box");
    desk.save("Docs/from-here.txt", "new here");
    both_changes_arrive(&desk).await;
    desk.wait_until_waiting(&program, 1).await;

    fs::rename(desk.file("Photos-old"), desk.file("Photos")).unwrap();
    desk.save("Photos/new.txt", "new");
    desk.wait_for("the folder that was put back", || {
        desk.is_on_box(PHOTOS, "new.txt", "new")
    })
    .await;
    desk.wait_until_waiting(&program, 0).await;

    for name in ["Docs", "Photos"] {
        fs::rename(desk.file(name), desk.file(&format!("{name}-old"))).unwrap();
    }
    desk.wait_for_phase(DaemonPhase::PausedNeedsRecovery).await;
    for name in ["Docs", "Photos"] {
        fs::rename(desk.file(&format!("{name}-old")), desk.file(name)).unwrap();
    }
    desk.save("Photos/last.txt", "last");
    desk.wait_for("the first change after everything waited", || {
        desk.is_on_box(PHOTOS, "last.txt", "last")
    })
    .await;
    assert!(desk.is_on_box(DOCS, "letter.txt", "v1"));
    assert!(desk.is_on_box(PHOTOS, "sea.txt", "v1"));
    program.shutdown();
    program.wait().await;
}

/// The same when everything was gone already at the start, for example because the home folder was
/// restored without the synced folders and they follow later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_start_without_any_folder_goes_on_when_they_are_back() {
    for (paused, resumed_while_waiting) in [(false, false), (true, false), (true, true)] {
        let desk = Desk::new(SyncMode::ActiveTwoWay).await;
        let program = desk.started().await;
        program.shutdown();
        program.wait().await;
        let names = ["Docs", "Photos"];
        for name in names {
            fs::rename(desk.file(name), desk.file(&format!("{name}-old"))).unwrap();
        }
        let program = desk.start().await;
        desk.wait_for_phase(DaemonPhase::PausedNeedsRecovery).await;
        if paused {
            desk.ask(IpcRequest::Pause).await;
        }
        if resumed_while_waiting {
            match IpcClient::send(&desk.paths.socket_path(), &IpcRequest::Resume).await {
                Ok(IpcResponse::Error { code, .. }) => assert_eq!(code, "recovery_required"),
                other => panic!("{other:?}"),
            }
        }
        desk.save_on_box(DOCS, "from-box.txt", "new on Box");
        desk.save("Docs-old/from-here.txt", "new here");
        for name in names {
            fs::rename(desk.file(&format!("{name}-old")), desk.file(name)).unwrap();
        }
        if paused && !resumed_while_waiting {
            desk.wait_for_phase(DaemonPhase::Paused).await;
            assert!(!desk.is_here("Docs/from-box.txt", "new on Box"));
            desk.ask(IpcRequest::Resume).await;
        }
        both_changes_arrive(&desk).await;
        assert!(desk.is_on_box(DOCS, "letter.txt", "v1"));
        assert!(desk.is_on_box(PHOTOS, "sea.txt", "v1"));
        program.shutdown();
        program.wait().await;
    }
}
