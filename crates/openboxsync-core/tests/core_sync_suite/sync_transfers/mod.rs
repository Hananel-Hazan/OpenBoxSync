use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::skipped_paths::SkipProblem;
use openboxsync_core::db::{
    format_utc, ExclusionRuleType, ItemType, StateStore, SyncMode, SyncRoot, SyncState,
    TrackedItem, TransferDirection, TransferSession,
};
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    fetch_remote_tree, scan_local_tree, ConflictResolutionChoice, DeselectDirtyPolicy,
    ReconcileError, ReconcilePolicy, SyncEngine, SyncRunReport,
};
use openboxsync_core::startup::{initialize_sync_root, MountTable, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::{
    boxpart_path_for, download_file_resumable, upload_file_smart, DownloadRequest, ReplacePolicy,
    TransferConfig, TransferError, UploadRequest,
};
use openboxsync_test_support::DummyAuth;
use ring::digest as ring_digest;
use sha1::{Digest as _, Sha1};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

mod chunked_uploads;
mod conflicts_and_moves;
mod deletes_and_resilience;
mod scoped_and_events;

pub(super) fn dev_ino_for_path(path: &Path) -> (Option<i64>, Option<i64>) {
    openboxsync_core::platform::file_identity_for_path(path, None)
        .map(|id| (Some(id.dev), Some(id.ino)))
        .unwrap_or((None, None))
}

pub(super) fn make_client(server: &MockServer) -> BoxApiClient {
    BoxApiClient::new(
        Arc::new(DummyAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 2,
            base_retry_delay: Duration::from_millis(5),
            request_timeout: Duration::from_secs(10),
        },
    )
    .unwrap()
}

pub(super) fn setup_root(
    tmp: &TempDir,
    mode: SyncMode,
) -> (Arc<StateStore>, SyncRoot, std::path::PathBuf) {
    let home = tmp.path().join(".AppImage.home");
    let store = Arc::new(StateStore::open(&home.join("state.sqlite")).unwrap());
    let sync_dir = tmp.path().join("BoxRoot");
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(&store, &mounts, "0", "Box", mode, &sync_dir, None).unwrap();
    (store, root, sync_dir)
}

pub(super) fn test_policy() -> ReconcilePolicy {
    ReconcilePolicy {
        large_conflict_threshold_bytes: 500 * 1024 * 1024,
        max_local_deletes_per_batch: 50,
        low_freq_scan_interval: Duration::from_secs(24 * 60 * 60),
        hostname: "testbox".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 11, 26),
    }
}

pub(super) fn make_engine(
    server: &MockServer,
    store: Arc<StateStore>,
    policy: ReconcilePolicy,
) -> SyncEngine {
    SyncEngine::new(
        make_client(server),
        store,
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        policy,
    )
}

pub(super) fn tracked_from_local_file(
    root: &SyncRoot,
    box_id: &str,
    rel_path: &str,
    full_path: &Path,
    bytes: &[u8],
    etag: &str,
) -> TrackedItem {
    let meta = fs::metadata(full_path).unwrap();
    let sha1 = hex::encode(Sha1::digest(bytes));
    let (dev, ino) = dev_ino_for_path(full_path);
    let mtime_ns = meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::File,
        rel_path: rel_path.to_string(),
        name: Path::new(rel_path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string(),
        size: bytes.len() as i64,
        sha1: Some(sha1),
        etag: Some(etag.to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(mtime_ns),
        local_dev: dev,
        local_ino: ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
        remote_name: None,
    }
}
