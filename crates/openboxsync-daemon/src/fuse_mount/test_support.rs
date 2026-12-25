//! What the unit tests of the online-only mount share.

use super::ops::{OnlineOnlyFs, OnlineOnlyFsInit};
use super::protocol::FUSE_ROOT_ID;
use super::OnlineOnlyMountConfig;
use crate::notifications::NoopNotifier;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{StateStore, SyncMode, SyncRoot};
use openboxsync_core::hydration::{HydrationCacheManager, HydrationConfig};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wiremock::{Mock, MockServer};

#[path = "../../../openboxsync-core/tests/support/live_mock_box.rs"]
mod live_mock_box;
use live_mock_box::LiveMockBoxResponder;
pub(super) use live_mock_box::{sha1_hex, LiveMockBoxState};

struct SignedIn;

#[async_trait::async_trait]
impl AuthProvider for SignedIn {
    fn provider_name(&self) -> &'static str {
        "Test"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        self.access_token().await
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

/// A mock Box whose folder 1 is the online-only folder of [`OnlineFolderParts`].
pub(super) async fn mock_box() -> (MockServer, Arc<Mutex<LiveMockBoxState>>) {
    let server = MockServer::start().await;
    let mut state = LiveMockBoxState::new(server.uri(), "1", 1024 * 1024);
    state.full_service = true;
    let state = Arc::new(Mutex::new(state));
    Mock::given(wiremock::matchers::any())
        .respond_with(LiveMockBoxResponder::new(Arc::clone(&state)))
        .mount(&server)
        .await;
    (server, state)
}

/// Everything an online-only folder needs to be mounted at `<tmp>/Online`.
pub(super) struct OnlineFolderParts {
    pub(super) root: SyncRoot,
    pub(super) paths: AppPaths,
    pub(super) store: Arc<StateStore>,
    pub(super) client: Arc<BoxApiClient>,
    pub(super) hydration: Arc<HydrationCacheManager>,
}

pub(super) fn box_client(box_url: &str) -> BoxApiClient {
    let api = BoxApiConfig {
        api_base_url: box_url.to_string(),
        upload_base_url: box_url.to_string(),
        ..BoxApiConfig::default()
    };
    BoxApiClient::new(Arc::new(SignedIn), api).unwrap()
}

impl OnlineFolderParts {
    pub(super) fn new(tmp: &Path, box_url: &str) -> Self {
        let paths = AppPaths::from_root(tmp.join("state"));
        let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
        let mounts = MountTable::from_proc_mountinfo().unwrap();
        let (mode, dir) = (SyncMode::OnlineOnly, tmp.join("Online"));
        let root = initialize_sync_root(&store, &mounts, "1", "Online", mode, &dir, None).unwrap();
        let client = Arc::new(box_client(box_url));
        let hydration = HydrationCacheManager::open(
            paths.clone(),
            Arc::clone(&store),
            Arc::clone(&client),
            HydrationConfig::default(),
        )
        .unwrap();
        Self {
            root,
            paths,
            store,
            client,
            hydration,
        }
    }
}

/// The online folder as a mount would serve it, but without the kernel in between.
pub(super) fn unmounted_folder(parts: OnlineFolderParts) -> (Arc<OnlineOnlyFs>, impl Drop) {
    let (keep_running, shutdown_rx) = tokio::sync::watch::channel(false);
    let folder = OnlineOnlyFs::new(OnlineOnlyFsInit {
        root: parts.root,
        store: parts.store,
        client: parts.client,
        hydration: parts.hydration,
        notifier: Arc::new(NoopNotifier),
        config: OnlineOnlyMountConfig {
            new_file_flush_coalesce: Duration::from_secs(600),
            ..OnlineOnlyMountConfig::default()
        },
        root_marker_bytes: Vec::new(),
        initial_root_boxignore: None,
        shared_global_ignore: None,
        shutdown_rx,
    });
    (folder, keep_running)
}

/// Saves a new file at the top of the folder.
pub(super) async fn save_new(folder: &Arc<OnlineOnlyFs>, name: &str, content: &[u8]) {
    let flags = (libc::O_CREAT | libc::O_WRONLY) as u32;
    let created = folder.op_create(FUSE_ROOT_ID, name, flags).await;
    let fh = created.unwrap().open.fh;
    folder.op_write(fh, 0, content).await.unwrap();
    folder.op_release(fh).await.unwrap();
}

/// The content of a file at the top of the folder.
pub(super) async fn read_all(folder: &Arc<OnlineOnlyFs>, name: &str) -> Vec<u8> {
    let ino = folder.op_lookup(FUSE_ROOT_ID, name).await.unwrap().nodeid;
    let opened = folder.op_open(ino, libc::O_RDONLY as u32, 0).await;
    let fh = opened.unwrap().fh;
    let (_keep, cancel) = tokio::sync::watch::channel(false);
    let content = folder.op_read(fh, 0, 1 << 20, 0, cancel).await.unwrap();
    folder.op_release(fh).await.unwrap();
    content
}
