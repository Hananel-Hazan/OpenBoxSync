use async_trait::async_trait;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ignore::normalize_rel_path;
use openboxsync_core::ipc::{is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{read_secret_file, write_secret_file_atomic, AppPaths, RealUserHome};
use openboxsync_core::platform::{
    apply_windows_extended_prefix_str, detect_portable_exe_home_dir, file_identity_for_path,
    is_windows_sharing_or_lock_code, retry_on_lock_io_with, split_ipc_server_stream,
    strip_windows_extended_prefix, validate_windows_rel_path, windows_pipe_name_for_path,
    AdvisoryFileLock, IpcServerListener, WindowsNameViolation,
    ACTIVITY_CATEGORY_WINDOWS_NAME_INCOMPATIBLE,
};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ReconcilePolicy, SyncEngine, SyncRunReport};
use openboxsync_core::startup::{initialize_sync_root, read_host_machine_id, MountTable};
use openboxsync_core::transfers::TransferConfig;
use serde_json::json;
use sha1::{Digest, Sha1};
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearer"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

#[tokio::test]
async fn test_cross_platform_ipc_roundtrip_and_alive_probe() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let sock = paths.socket_path();

    assert!(!is_socket_alive(&sock).await);

    let listener = IpcServerListener::bind(&sock).await.unwrap();
    assert!(is_socket_alive(&sock).await);

    let server_task = tokio::spawn(async move {
        // First connection may come from `is_socket_alive`, so loop until we handle a real Ping.
        for _ in 0..4 {
            let stream = listener.accept().await.unwrap();
            let (reader, mut writer) = split_ipc_server_stream(stream);
            let mut buf_reader = BufReader::new(reader);
            let mut line = String::new();
            let n = buf_reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                continue;
            }
            let req: IpcRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(req, IpcRequest::Ping);
            let resp = IpcResponse::Ok(IpcPayload::Pong {
                pid: std::process::id(),
            });
            let mut out = serde_json::to_vec(&resp).unwrap();
            out.push(b'\n');
            writer.write_all(&out).await.unwrap();
            writer.flush().await.unwrap();
            break;
        }
    });

    let resp = IpcClient::send(&sock, &IpcRequest::Ping).await.unwrap();
    assert!(matches!(
        resp,
        IpcResponse::Ok(IpcPayload::Pong { pid }) if pid == std::process::id()
    ));

    server_task.await.unwrap();
    IpcServerListener::cleanup_endpoint_file(&sock);
}

#[tokio::test]
async fn test_windows_incompatible_remote_names_skipped_safely_while_valid_files_sync() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(&sync_dir).unwrap();

    let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
    let mounts = MountTable::from_host().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    let valid_bytes = b"cross-platform safe payload";
    let valid_sha1 = sha1_hex(valid_bytes);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {
                    "type": "file",
                    "id": "f_valid",
                    "name": "report.txt",
                    "etag": "1",
                    "sha1": valid_sha1,
                    "size": valid_bytes.len(),
                    "modified_at": "2026-12-05T10:00:00Z",
                    "content_modified_at": "2026-12-05T10:00:00Z",
                    "parent": { "id": "0" }
                },
                {
                    "type": "file",
                    "id": "f_con",
                    "name": "CON.txt",
                    "etag": "1",
                    "sha1": valid_sha1,
                    "size": valid_bytes.len(),
                    "modified_at": "2026-12-05T10:00:00Z",
                    "parent": { "id": "0" }
                },
                {
                    "type": "file",
                    "id": "f_colon",
                    "name": "meeting:10am.md",
                    "etag": "1",
                    "sha1": valid_sha1,
                    "size": valid_bytes.len(),
                    "modified_at": "2026-12-05T10:00:00Z",
                    "parent": { "id": "0" }
                },
                {
                    "type": "folder",
                    "id": "d_trailing",
                    "name": "bad_dir.",
                    "etag": "1",
                    "parent": { "id": "0" }
                }
            ],
            "next_marker": null
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/d_trailing/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "next_marker": null
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f_valid/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(valid_bytes.to_vec()))
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(DummyAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        },
    )
    .unwrap();
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    )
    .with_mount_table(mounts)
    .with_windows_filename_rules(true);

    let report = engine.reconcile_and_sync_root(&root, true).await.unwrap();
    assert!(matches!(
        report,
        SyncRunReport::Completed { downloads: 1, .. }
    ));
    assert_eq!(fs::read(sync_dir.join("report.txt")).unwrap(), valid_bytes);
    assert!(!sync_dir.join("CON.txt").exists());
    assert!(!sync_dir.join("meeting:10am.md").exists());
    assert!(!sync_dir.join("bad_dir.").exists());

    // Activity log must clearly surface all 3 skipped Windows-incompatible items without failing sync.
    let warnings = store
        .recent_activity_by_categories(&[ACTIVITY_CATEGORY_WINDOWS_NAME_INCOMPATIBLE], 10)
        .unwrap();
    assert_eq!(
        warnings.len(),
        3,
        "expected 3 Windows name warnings: {warnings:?}"
    );
    assert!(warnings
        .iter()
        .any(|w| w.rel_path.as_deref() == Some("CON.txt")));
    assert!(warnings
        .iter()
        .any(|w| w.rel_path.as_deref() == Some("meeting:10am.md")));
    assert!(warnings
        .iter()
        .any(|w| w.rel_path.as_deref() == Some("bad_dir.")));
}

#[tokio::test]
async fn test_advisory_file_lock_mutual_exclusion_and_cancel() {
    let tmp = TempDir::new().unwrap();
    let lock_path = tmp.path().join("tmp").join("test.lock");

    let guard1 = AdvisoryFileLock::acquire_exclusive(&lock_path, None)
        .await
        .unwrap();

    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    let lock_path_clone = lock_path.clone();
    let waiter = tokio::spawn(async move {
        AdvisoryFileLock::acquire_exclusive(&lock_path_clone, Some(&mut cancel_rx)).await
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !waiter.is_finished(),
        "second exclusive lock must block while first is held"
    );

    let _ = cancel_tx.send(true);
    let cancelled = waiter.await.unwrap();
    assert!(cancelled.is_err());

    drop(guard1);

    // After releasing guard1, acquiring the lock immediately succeeds.
    let _guard2 = AdvisoryFileLock::acquire_exclusive(&lock_path, None)
        .await
        .unwrap();
}

#[test]
fn test_platform_primitives_paths_secrets_identity_and_windows_rules() {
    // 1. Real user home, host machine ID, and host mount table resolve cleanly on current OS.
    let home = RealUserHome::resolve().unwrap();
    assert!(home.path().is_absolute());
    let machine_id = read_host_machine_id().unwrap();
    assert!(!machine_id.trim().is_empty());
    let mounts = MountTable::from_host().unwrap();
    assert!(mounts.mount_point_for(home.path()).is_some());

    // 2. Secret file atomic write + read roundtrip (0600 on Unix; DPAPI + NTFS owner ACL on Windows).
    let tmp = TempDir::new().unwrap();
    let secret_path = tmp.path().join("auth").join("oauth2_tokens.json");
    let secret_payload = br#"{"access_token":"tok_abc","refresh_token":"ref_xyz"}"#;
    write_secret_file_atomic(&secret_path, secret_payload).unwrap();
    let restored = read_secret_file(&secret_path).unwrap();
    assert_eq!(restored, secret_payload);

    // 3. Cross-platform file identity persists across in-place renames on native local filesystem.
    let f1 = tmp.path().join("original.bin");
    let f2 = tmp.path().join("renamed.bin");
    fs::write(&f1, b"move-tracking-data").unwrap();
    let id_before = file_identity_for_path(&f1, None).expect("local file identity");
    fs::rename(&f1, &f2).unwrap();
    let id_after = file_identity_for_path(&f2, None).expect("renamed file identity");
    assert_eq!(id_before, id_after);

    // 4. Relative path normalization strictly enforces `/` across all platforms.
    assert_eq!(
        normalize_rel_path(r"Projects\2026\Report.pdf"),
        "Projects/2026/Report.pdf"
    );
    assert_eq!(normalize_rel_path("/a//b/c/"), "a/b/c");

    // 5. Windows extended-length paths, pipe names, portable .exe.home, and lock retries.
    let deep = format!(
        r"C:\Users\Researcher\{}data.csv",
        "nested_folder\\".repeat(25)
    );
    let extended = apply_windows_extended_prefix_str(&deep, 240);
    assert!(extended.starts_with(r"\\?\C:\Users\Researcher\"));
    assert_eq!(strip_windows_extended_prefix(&extended), deep);

    let pipe_a = windows_pipe_name_for_path(Path::new(r"C:\OpenBoxSync\run.sock"));
    let pipe_b = windows_pipe_name_for_path(Path::new("c:/openboxsync/run.sock"));
    assert_eq!(pipe_a, pipe_b);

    let fake_exe = tmp.path().join("OpenBoxSync.exe");
    let portable_dir = tmp.path().join("OpenBoxSync.exe.home");
    fs::create_dir_all(&portable_dir).unwrap();
    assert_eq!(detect_portable_exe_home_dir(&fake_exe), Some(portable_dir));

    assert!(matches!(
        validate_windows_rel_path("dir/LPT1.pdf"),
        Err(WindowsNameViolation::ReservedDeviceName { .. })
    ));

    let mut tries = 0usize;
    let val = retry_on_lock_io_with(
        || {
            tries += 1;
            if tries < 2 {
                Err(io::Error::from_raw_os_error(32))
            } else {
                Ok(42)
            }
        },
        |e| {
            e.raw_os_error()
                .is_some_and(is_windows_sharing_or_lock_code)
        },
        &[0, 0],
    )
    .unwrap();
    assert_eq!(val, 42);
    assert_eq!(tries, 2);
}
