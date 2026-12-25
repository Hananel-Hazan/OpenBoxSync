use async_trait::async_trait;
use chrono::{Duration, Utc};
use openboxsync_core::alerts::{
    compose_alert_email_message_with_mode, compute_alert_fingerprint, dispatch_due_alert_emails,
    save_alert_email_config, AlertDeliveryError, AlertEmailConfig, AlertEmailConfigureRequest,
    AlertEmailMessage, AlertEmailTransport, AlertIncidentKind, AlertIncidentUpdate,
    AlertTransportConfig, SendmailConfig, ALERT_SNOOZE_UNTIL_CHANGED,
    DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{load_cached_user_account_limits, BOX_EDGE_WAF_BLOCKED_MESSAGE};
use openboxsync_core::db::{
    ItemType, NewPendingOperation, NewRejectedUpload, StateStore, SyncMode, UploadRejectionReason,
    OP_PRIORITY_HEAVY_BACKGROUND_LOW,
};
use openboxsync_core::ipc::{IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::service::SystemBackupPublicStatus;
use openboxsync_core::startup::{
    initialize_sync_root, write_root_marker, MountTable, RootMarker, StartupEnvironment,
    ROOT_MARKER_FILENAME,
};
use openboxsync_core::transfers::metadata_mtime_ns;
use openboxsync_daemon::daemon::alerts::{
    sweep_stale_rejected_uploads_sync, STALE_REJECTED_UPLOAD_SWEEP_MAX_STATS_PER_TICK,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::ops::DurableOpPayload;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration as StdDuration, Instant};
use tempfile::TempDir;
use tokio::process::Command;
use wiremock::matchers::{any, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

#[derive(Clone, Default)]
struct RecordingTransport {
    sent: Arc<StdMutex<Vec<AlertEmailMessage>>>,
}

impl RecordingTransport {
    fn messages(&self) -> Vec<AlertEmailMessage> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl AlertEmailTransport for RecordingTransport {
    fn kind_label(&self) -> &'static str {
        "mock_recording"
    }

    async fn send_email(&self, message: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
        self.sent.lock().unwrap().push(message.clone());
        Ok(())
    }
}

struct StaticTestAuth;

#[async_trait]
impl AuthProvider for StaticTestAuth {
    fn provider_name(&self) -> &'static str {
        "AlertReliabilityTestAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("alert-test-bearer-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("alert-test-bearer-token".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn make_verified_alert_cfg(
    now: chrono::DateTime<Utc>,
    send_resolved_emails: bool,
) -> AlertEmailConfig {
    let mut cfg = AlertEmailConfigureRequest {
        enabled: true,
        recipients: vec!["ops@example.com".to_string()],
        from_address: "alerts@example.com".to_string(),
        from_name: Some("OpenBoxSync".to_string()),
        transport: AlertTransportConfig::Sendmail(SendmailConfig::default()),
        reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
        preferred_digest_hour_local: None,
        send_resolved_emails,
        weekly_report: None,
    }
    .into_merged_config(None)
    .unwrap();
    let code = cfg
        .issue_verification_challenge("ops@example.com", now)
        .unwrap();
    cfg.verify_code(Some("ops@example.com"), &code, now)
        .unwrap();
    cfg
}

fn make_isolated_daemon_cfg(
    paths: AppPaths,
    machine_id: &str,
    mock_uri: &str,
    transport: Option<Arc<dyn AlertEmailTransport>>,
) -> DaemonConfig {
    let mut env = StartupEnvironment::from_host(paths.clone()).unwrap();
    env.machine_id = machine_id.to_string();
    env.mount_table = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let mut cfg = DaemonConfig::new(paths, env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.headless_mode = true;
    cfg.use_live_mount_table = false;
    cfg.api_base_url = mock_uri.to_string();
    cfg.upload_base_url = mock_uri.to_string();
    cfg.auth_override = Some(Arc::new(StaticTestAuth));
    cfg.low_freq_check_interval = StdDuration::from_secs(3600);
    cfg.event_poll_fallback_interval = StdDuration::from_secs(3600);
    cfg.hydration_sweep_interval = StdDuration::from_secs(3600);
    cfg.alert_dispatch_interval = StdDuration::from_secs(3600);
    cfg.alert_transport_override = transport;
    cfg
}

/// Runs a parameterized SQLite statement against a closed SQLite database file using the host
/// Python stdlib `sqlite3` module (cross-platform on Linux and Windows).
fn execute_sqlite_sql_for_legacy_fixture(db_path: &Path, sql: &str) {
    #[cfg(windows)]
    let candidates = ["python", "python3"];
    #[cfg(not(windows))]
    let candidates = ["python3", "python"];

    let script = "import sqlite3, sys\n\
conn = sqlite3.connect(sys.argv[1])\n\
conn.executescript(sys.argv[2])\n\
conn.commit()\n\
conn.close()\n";

    let mut last_err = String::new();
    for prog in candidates {
        match std::process::Command::new(prog)
            .args(["-c", script])
            .arg(db_path)
            .arg(sql)
            .output()
        {
            Ok(out) if out.status.success() => return,
            Ok(out) => {
                last_err = format!(
                    "{prog} exited {:?}: {}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            Err(e) => {
                last_err = format!("{prog}: {e}");
            }
        }
    }
    panic!("failed to seed legacy SQLite fixture via python sqlite3 ({last_err})");
}

/// 1. Always-Daily Unacknowledged Error Alerts, Explicit `--until-changed` Ack & Legacy Migration.
#[tokio::test]
async fn test_always_daily_unacknowledged_error_alerts_explicit_ack_and_legacy_migration() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("alerts.home"));
    paths.ensure_dirs().unwrap();
    let root1_dir = tmp.path().join("BackupA");
    let root2_dir = tmp.path().join("BackupB");
    fs::create_dir_all(&root1_dir).unwrap();
    fs::create_dir_all(&root2_dir).unwrap();

    let t0 = Utc::now();
    let alert_cfg = make_verified_alert_cfg(t0, true);
    save_alert_email_config(&paths, &alert_cfg).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-daily-alerts").unwrap();
    let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let root1 = initialize_sync_root(
        &store,
        &mounts,
        "box-r1",
        "BackupA",
        SyncMode::BackupUploadOnly,
        &root1_dir,
        None,
    )
    .unwrap();
    let root2 = initialize_sync_root(
        &store,
        &mounts,
        "box-r2",
        "BackupB",
        SyncMode::BackupUploadOnly,
        &root2_dir,
        None,
    )
    .unwrap();

    // Seed all three permanent-skip classes on root1 (`InvalidName`, `CaseCollision`, WAF `403`).
    for entry in [
        NewRejectedUpload {
            sync_root_id: root1.id,
            rel_path: "bad\\slash_name.txt".to_string(),
            item_type: ItemType::File,
            size: 16,
            mtime_ns: 1,
            reason: UploadRejectionReason::InvalidName,
            message: "Box rejects backslashes".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: root1.id,
            rel_path: "docs/Report.pdf".to_string(),
            item_type: ItemType::File,
            size: 32,
            mtime_ns: 2,
            reason: UploadRejectionReason::CaseCollision,
            message: "Case-insensitive sibling collision".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: root1.id,
            rel_path: "vendor/rule_trigger.go".to_string(),
            item_type: ItemType::File,
            size: 64,
            mtime_ns: 3,
            reason: UploadRejectionReason::Forbidden,
            message: BOX_EDGE_WAF_BLOCKED_MESSAGE.to_string(),
        },
    ] {
        store.upsert_rejected_upload(&entry).unwrap();
    }
    drop(store);

    // Boot daemon briefly so `reconcile_alert_incidents` creates the canonical `rejected_uploads`
    // incident with semantic fingerprint (no auto-quiet).
    let server = MockServer::start().await;
    let transport = RecordingTransport::default();
    let dcfg = make_isolated_daemon_cfg(
        paths.clone(),
        "machine-daily-alerts",
        &server.uri(),
        Some(Arc::new(transport.clone())),
    );
    let handle = start_daemon(dcfg).await.unwrap();
    let rej_key = AlertIncidentKind::RejectedUploads.root_key(root1.id);

    // Verify incident was opened without auto-quiet.
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let open = store.list_open_alert_incidents().unwrap();
    let inc = open
        .iter()
        .find(|i| i.incident_key == rej_key)
        .expect("reconcile_alert_incidents must open rejected_uploads incident");
    assert!(!inc.auto_quiet_after_initial);
    assert_eq!(inc.snoozed_until, None);
    let initial_fp = inc
        .fingerprint
        .clone()
        .expect("semantic fingerprint required");
    drop(store);

    handle.shutdown();
    handle.wait().await;

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let transport_arc: Arc<dyn AlertEmailTransport> = Arc::new(transport.clone());

    // 1) Initial email fires after 60s coalesce window.
    let t_init = Utc::now() + Duration::seconds(90);
    let out1 = dispatch_due_alert_emails(
        &store,
        &alert_cfg,
        "lab-host",
        Some(Arc::clone(&transport_arc)),
        t_init,
    )
    .await
    .unwrap();
    assert!(matches!(
        out1,
        openboxsync_core::alerts::AlertDispatchOutcome::SentOpenDigest {
            is_reminder: false,
            ..
        }
    ));
    assert_eq!(transport.messages().len(), 1);
    let after_init = store
        .list_open_alert_incidents()
        .unwrap()
        .into_iter()
        .find(|i| i.incident_key == rej_key)
        .unwrap();
    assert_eq!(
        after_init.snoozed_until, None,
        "permanent skips must NEVER silently auto-quiet after initial email"
    );

    // 2) Advance clock +24h -> second daily reminder DOES fire!
    let t_day2 = t_init + Duration::hours(24) + Duration::seconds(60);
    let out2 = dispatch_due_alert_emails(
        &store,
        &alert_cfg,
        "lab-host",
        Some(Arc::clone(&transport_arc)),
        t_day2,
    )
    .await
    .unwrap();
    assert!(matches!(
        out2,
        openboxsync_core::alerts::AlertDispatchOutcome::SentOpenDigest {
            is_reminder: true,
            ..
        }
    ));
    assert_eq!(transport.messages().len(), 2);
    drop(store);

    // 3) Explicit CLI `alerts ack <KEY> --until-changed` silences reminders at +48h.
    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let ack_out = Command::new(bin)
        .env("OPENBOXSYNC_HEADLESS", "1")
        .args([
            "--headless",
            "--home",
            &paths.root().to_string_lossy(),
            "alerts",
            "ack",
            &rej_key,
            "--until-changed",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        ack_out.status.success(),
        "alerts ack --until-changed failed: {}",
        String::from_utf8_lossy(&ack_out.stderr)
    );

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let t_day3 = t_init + Duration::hours(48) + Duration::seconds(60);
    let silenced = dispatch_due_alert_emails(
        &store,
        &alert_cfg,
        "lab-host",
        Some(Arc::clone(&transport_arc)),
        t_day3,
    )
    .await
    .unwrap();
    assert_eq!(
        silenced,
        openboxsync_core::alerts::AlertDispatchOutcome::NothingDue
    );
    assert_eq!(transport.messages().len(), 2);

    // 4) Adding a new rejected item changes semantic fingerprint and wakes reminders again!
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root1.id,
            rel_path: "docs/AnotherCollision.pdf".to_string(),
            item_type: ItemType::File,
            size: 99,
            mtime_ns: 4,
            reason: UploadRejectionReason::CaseCollision,
            message: "new case collision".to_string(),
        })
        .unwrap();
    drop(store);

    let handle2 = start_daemon(make_isolated_daemon_cfg(
        paths.clone(),
        "machine-daily-alerts",
        &server.uri(),
        Some(Arc::new(transport.clone())),
    ))
    .await
    .unwrap();
    handle2.shutdown();
    handle2.wait().await;

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let woke = store
        .list_open_alert_incidents()
        .unwrap()
        .into_iter()
        .find(|i| i.incident_key == rej_key)
        .unwrap();
    assert_eq!(
        woke.snoozed_until, None,
        "changing the rejected upload set must wake --until-changed ack"
    );
    assert_ne!(woke.fingerprint.as_deref(), Some(initial_fp.as_str()));
    let wake_out = dispatch_due_alert_emails(
        &store,
        &alert_cfg,
        "lab-host",
        Some(Arc::clone(&transport_arc)),
        Utc::now() + Duration::seconds(90),
    )
    .await
    .unwrap();
    assert!(matches!(
        wake_out,
        openboxsync_core::alerts::AlertDispatchOutcome::SentOpenDigest { .. }
    ));
    assert_eq!(transport.messages().len(), 3);

    // 5) Legacy migration `clear_legacy_auto_quiet_incidents`: un-quiets pre-existing
    //    `auto_quiet_after_initial = 1` rows while preserving manual `--until-changed` acks
    //    (`auto_quiet_after_initial = 0`).
    let manual_key = AlertIncidentKind::RejectedUploads.root_key(root2.id);
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                manual_key.clone(),
                AlertIncidentKind::RejectedUploads,
                Some(root2.id),
                "1 file rejected in 'BackupB'",
                "Examples: [Case Collision] manual.txt",
            )
            .with_fingerprint("fp-manual-ack".to_string()),
            t0,
        )
        .unwrap();
    store
        .acknowledge_alert_incident_until_changed(&manual_key, t0 + Duration::minutes(1))
        .unwrap();
    // Acknowledge `rej_key` too, then flip ONLY `rej_key` to legacy `auto_quiet_after_initial = 1`.
    store
        .acknowledge_alert_incident_until_changed(&rej_key, t0 + Duration::minutes(1))
        .unwrap();
    drop(store);

    execute_sqlite_sql_for_legacy_fixture(
        &paths.db_path(),
        &format!(
            "UPDATE alert_incidents SET auto_quiet_after_initial = 1, snoozed_until = '{ALERT_SNOOZE_UNTIL_CHANGED}' WHERE incident_key = '{rej_key}';"
        ),
    );

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let t_mig = t0 + Duration::hours(2);
    let migrated = store.clear_legacy_auto_quiet_incidents(t_mig).unwrap();
    assert_eq!(
        migrated, 1,
        "only legacy auto_quiet_after_initial=1 row must migrate"
    );
    assert_eq!(
        store.clear_legacy_auto_quiet_incidents(t_mig).unwrap(),
        0,
        "migration must be idempotent"
    );

    let open_post_mig = store.list_open_alert_incidents().unwrap();
    let legacy_row = open_post_mig
        .iter()
        .find(|i| i.incident_key == rej_key)
        .unwrap();
    assert!(!legacy_row.auto_quiet_after_initial);
    assert_eq!(
        legacy_row.snoozed_until, None,
        "legacy auto-quiet row must be un-quieted so daily reminders resume"
    );
    let manual_row = open_post_mig
        .iter()
        .find(|i| i.incident_key == manual_key)
        .unwrap();
    assert!(!manual_row.auto_quiet_after_initial);
    assert_eq!(
        manual_row.snoozed_until.as_deref(),
        Some(ALERT_SNOOZE_UNTIL_CHANGED),
        "explicit manual --until-changed ack must be strictly preserved"
    );
}

/// 2. Anti-Flapping `daemon_error` + Sibling-Root Sync Isolation (`1` Email Instead of `18`).
#[tokio::test]
async fn test_anti_flapping_daemon_error_and_sibling_root_sync_isolation() {
    // Part A: Live 2-root deployment where `root1` fails repeatedly while `root2` starts `Syncing`
    // and completes in between -> `sync_failure_persistent:root:1` stays open while `root2` syncs,
    // never flips global `daemon_error`, and resolves ONLY when `root1` succeeds.
    {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("two_roots.home"));
        paths.ensure_dirs().unwrap();
        let dir1 = tmp.path().join("RootOne");
        let dir2 = tmp.path().join("RootTwo");
        fs::create_dir_all(&dir1).unwrap();
        fs::create_dir_all(&dir2).unwrap();
        fs::write(dir1.join("r1_file.txt"), b"root-one-payload").unwrap();
        fs::write(dir2.join("r2_file.txt"), b"root-two-payload").unwrap();

        let store = StateStore::open_in_app_paths(&paths).unwrap();
        store.set_initialized(true).unwrap();
        store.set_machine_id("machine-two-roots").unwrap();
        let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
        let root1 = initialize_sync_root(
            &store,
            &mounts,
            "box-r1",
            "RootOne",
            SyncMode::BackupUploadOnly,
            &dir1,
            None,
        )
        .unwrap();
        let root2 = initialize_sync_root(
            &store,
            &mounts,
            "box-r2",
            "RootTwo",
            SyncMode::BackupUploadOnly,
            &dir2,
            None,
        )
        .unwrap();

        // Pre-queue 3 failing scans of `root1` interleaved with a healthy scan of `root2`.
        for idx in 0..3usize {
            let p1 = DurableOpPayload::LowFreqScan { root_id: root1.id };
            store
                .enqueue_pending_operation(&NewPendingOperation {
                    priority: OP_PRIORITY_HEAVY_BACKGROUND_LOW,
                    op_kind: p1.op_kind().to_string(),
                    dedup_key: format!("test_r1_fail_{idx}"),
                    sync_root_id: Some(root1.id),
                    label: "Scheduled local scan of 'RootOne'".to_string(),
                    payload_json: p1.to_json(),
                })
                .unwrap();
        }
        let p2 = DurableOpPayload::LowFreqScan { root_id: root2.id };
        store
            .enqueue_pending_operation(&NewPendingOperation {
                priority: OP_PRIORITY_HEAVY_BACKGROUND_LOW,
                op_kind: p2.op_kind().to_string(),
                dedup_key: "test_r2_ok_1".to_string(),
                sync_root_id: Some(root2.id),
                label: "Scheduled local scan of 'RootTwo'".to_string(),
                payload_json: p2.to_json(),
            })
            .unwrap();
        drop(store);

        let fail_r1 = Arc::new(AtomicBool::new(true));
        let r1_hits = Arc::new(AtomicUsize::new(0));
        let r2_uploads = Arc::new(AtomicUsize::new(0));
        let fail_r1_c = Arc::clone(&fail_r1);
        let r1_hits_c = Arc::clone(&r1_hits);
        let r2_uploads_c = Arc::clone(&r2_uploads);

        struct TwoRootResponder {
            fail_r1: Arc<AtomicBool>,
            r1_hits: Arc<AtomicUsize>,
            r2_uploads: Arc<AtomicUsize>,
        }
        impl Respond for TwoRootResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let m = req.method.as_str();
                let p = req.url.path();
                if m == "GET" && p == "/2.0/users/me" {
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "id": "u-2r",
                        "name": "Tester",
                        "login": "tester@example.org",
                        "max_upload_size": 50_000_000_u64,
                        "space_amount": -1_i64,
                        "space_used": 0_u64
                    }));
                }
                if m == "POST" && p == "/api/2.0/files/content" {
                    let body_s = String::from_utf8_lossy(&req.body);
                    if body_s.contains("\"box-r1\"") {
                        let hit = self.r1_hits.fetch_add(1, Ordering::SeqCst);
                        if self.fail_r1.load(Ordering::SeqCst) {
                            // Non-retryable-by-client 422 triggers immediate BackgroundTransientError
                            // without waiting on HTTP retry sleeps.
                            return ResponseTemplate::new(422).set_body_json(json!({
                                "type": "error",
                                "status": 422,
                                "code": "unprocessable_entity",
                                "message": "Simulated persistent root1 failure"
                            }));
                        }
                        return ResponseTemplate::new(201).set_body_json(json!({
                            "entries": [{
                                "id": format!("file-r1-{hit}"),
                                "type": "file",
                                "name": "r1_file.txt",
                                "size": 16,
                                "etag": "1",
                                "parent": { "id": "box-r1", "type": "folder" }
                            }]
                        }));
                    }
                    let n = self.r2_uploads.fetch_add(1, Ordering::SeqCst);
                    let name = if body_s.contains("r2_file_2.txt") {
                        "r2_file_2.txt"
                    } else {
                        "r2_file.txt"
                    };
                    return ResponseTemplate::new(201).set_body_json(json!({
                        "entries": [{
                            "id": format!("file-r2-{n}"),
                            "type": "file",
                            "name": name,
                            "size": 16,
                            "etag": "1",
                            "parent": { "id": "box-r2", "type": "folder" }
                        }]
                    }));
                }
                ResponseTemplate::new(200).set_body_json(json!({ "entries": [] }))
            }
        }

        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(TwoRootResponder {
                fail_r1: fail_r1_c,
                r1_hits: r1_hits_c,
                r2_uploads: r2_uploads_c,
            })
            .mount(&server)
            .await;

        let handle = start_daemon(make_isolated_daemon_cfg(
            paths.clone(),
            "machine-two-roots",
            &server.uri(),
            None,
        ))
        .await
        .unwrap();
        let sock = handle.socket_path.clone();
        let r1_persist_key = AlertIncidentKind::SyncFailurePersistent.root_key(root1.id);

        let deadline = Instant::now() + StdDuration::from_secs(10);
        loop {
            let check = StateStore::open_in_app_paths(&paths).unwrap();
            let open = check.list_open_alert_incidents().unwrap();
            if open.iter().any(|i| i.incident_key == r1_persist_key)
                && r2_uploads.load(Ordering::SeqCst) >= 1
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for root1 persistent failure incident + root2 sync; r1_hits={}, r2_uploads={}, open={open:?}",
                r1_hits.load(Ordering::SeqCst),
                r2_uploads.load(Ordering::SeqCst),
            );
            tokio::time::sleep(StdDuration::from_millis(40)).await;
        }

        // Verify `root1` failure opened `sync_failure_persistent:root:<id>` WITHOUT opening global
        // `daemon_error`!
        let check = StateStore::open_in_app_paths(&paths).unwrap();
        let open_mid = check.list_open_alert_incidents().unwrap();
        assert!(open_mid.iter().any(|i| i.incident_key == r1_persist_key));
        assert!(
            !open_mid
                .iter()
                .any(|i| i.kind == AlertIncidentKind::DaemonError),
            "per-root failure must NOT flap global daemon_error: {open_mid:?}"
        );

        // Trigger another sync on healthy sibling `root2` -> `sync_failure_persistent:root:1` MUST stay open!
        fs::write(dir2.join("r2_file_2.txt"), b"second-r2-upload").unwrap();
        let p2_again = DurableOpPayload::LowFreqScan { root_id: root2.id };
        check
            .enqueue_pending_operation(&NewPendingOperation {
                priority: OP_PRIORITY_HEAVY_BACKGROUND_LOW,
                op_kind: p2_again.op_kind().to_string(),
                dedup_key: "test_r2_ok_2".to_string(),
                sync_root_id: Some(root2.id),
                label: "Scheduled local scan of 'RootTwo'".to_string(),
                payload_json: p2_again.to_json(),
            })
            .unwrap();
        drop(check);
        // Trigger IPC Scan on root2 so coordinator wakes immediately.
        let r2_scan = IpcClient::send(
            &sock,
            &IpcRequest::Scan {
                root_id: Some(root2.id),
            },
        )
        .await
        .unwrap();
        assert!(matches!(r2_scan, IpcResponse::Ok(IpcPayload::Ack { .. })));
        let deadline_r2 = Instant::now() + StdDuration::from_secs(6);
        while r2_uploads.load(Ordering::SeqCst) < 2 && Instant::now() < deadline_r2 {
            tokio::time::sleep(StdDuration::from_millis(30)).await;
        }
        assert!(r2_uploads.load(Ordering::SeqCst) >= 2);
        {
            let check = StateStore::open_in_app_paths(&paths).unwrap();
            let open_after_r2 = check.list_open_alert_incidents().unwrap();
            assert!(
                open_after_r2
                    .iter()
                    .any(|i| i.incident_key == r1_persist_key),
                "sibling root2 completing must NOT prematurely resolve root1's sync_failure_persistent"
            );
        }

        // Now let `root1` recover and complete a background scan -> `sync_failure_persistent:root:1` resolves!
        fail_r1.store(false, Ordering::SeqCst);
        {
            let check = StateStore::open_in_app_paths(&paths).unwrap();
            let p1_ok = DurableOpPayload::LowFreqScan { root_id: root1.id };
            check
                .enqueue_pending_operation(&NewPendingOperation {
                    priority: OP_PRIORITY_HEAVY_BACKGROUND_LOW,
                    op_kind: p1_ok.op_kind().to_string(),
                    dedup_key: "test_r1_recover".to_string(),
                    sync_root_id: Some(root1.id),
                    label: "Scheduled local scan of 'RootOne'".to_string(),
                    payload_json: p1_ok.to_json(),
                })
                .unwrap();
        }
        // Wake coordinator cleanly via a quick Status/Scan cycle on root1.
        let _ = IpcClient::send(
            &sock,
            &IpcRequest::Scan {
                root_id: Some(root1.id),
            },
        )
        .await
        .unwrap();

        let deadline_res = Instant::now() + StdDuration::from_secs(8);
        loop {
            let check = StateStore::open_in_app_paths(&paths).unwrap();
            if !check
                .list_open_alert_incidents()
                .unwrap()
                .iter()
                .any(|i| i.incident_key == r1_persist_key)
            {
                break;
            }
            assert!(
                Instant::now() < deadline_res,
                "root1 recovery must resolve sync_failure_persistent:root:1"
            );
            tokio::time::sleep(StdDuration::from_millis(40)).await;
        }

        handle.shutdown();
        handle.wait().await;
    }

    // Part B: 18 rapid open/resolve/reopen flapping cycles every 45 minutes over 14 hours ->
    // `upsert_open_alert_incident` reopen cooldown dispatches EXACTLY 1 email (NOT 18!),
    // then after +24h without resolution the scheduled daily reminder (#2) fires cleanly!
    {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("flapping.sqlite")).unwrap();
        let t0 = Utc::now();
        let cfg = make_verified_alert_cfg(t0, true);
        let transport = RecordingTransport::default();
        let transport_arc: Arc<dyn AlertEmailTransport> = Arc::new(transport.clone());

        let err_key = AlertIncidentKind::DaemonError.global_key();
        let fp = compute_alert_fingerprint(&[
            "daemon_error".to_string(),
            "parent Box folder missing for 'archive/sub'".to_string(),
        ]);
        let upd = AlertIncidentUpdate::new(
            err_key.clone(),
            AlertIncidentKind::DaemonError,
            None,
            "OpenBoxSync encountered an error state",
            "parent Box folder missing for 'archive/sub'",
        )
        .with_fingerprint(fp);

        // Cycle 0: opens at t0, dispatches initial alert email (#1) at t0 + 65s.
        store.upsert_open_alert_incident(&upd, t0).unwrap();
        let t_first_sent = t0 + Duration::seconds(65);
        let first_out = dispatch_due_alert_emails(
            &store,
            &cfg,
            "backup-srv",
            Some(Arc::clone(&transport_arc)),
            t_first_sent,
        )
        .await
        .unwrap();
        assert!(matches!(
            first_out,
            openboxsync_core::alerts::AlertDispatchOutcome::SentOpenDigest {
                is_reminder: false,
                ..
            }
        ));
        assert_eq!(transport.messages().len(), 1);

        // Cycles 1..18 (17 reopens every 45m -> 18 total cycles across ~13.5h < 14h):
        // resolve -> reopen -> attempt dispatch after coalesce window -> MUST emit 0 extra error
        // emails AND 0 spurious `[Resolved] All Clear` emails after the first resolve!
        let mut all_clear_sent_once = false;
        for cycle in 1..18i64 {
            let t_cycle = t0 + Duration::minutes(45 * cycle);
            assert!(store
                .resolve_alert_incident(&err_key, t_cycle - Duration::minutes(2))
                .unwrap());
            let res_out = dispatch_due_alert_emails(
                &store,
                &cfg,
                "backup-srv",
                Some(Arc::clone(&transport_arc)),
                t_cycle - Duration::minutes(1),
            )
            .await
            .unwrap();
            if !all_clear_sent_once {
                assert!(matches!(
                    res_out,
                    openboxsync_core::alerts::AlertDispatchOutcome::SentResolvedAllClear { .. }
                ));
                all_clear_sent_once = true;
            } else {
                assert_eq!(
                    res_out,
                    openboxsync_core::alerts::AlertDispatchOutcome::NothingDue,
                    "suppressed flapping cycle {cycle} must NOT emit spurious [ALL CLEAR] emails"
                );
            }
            let reopened = store.upsert_open_alert_incident(&upd, t_cycle).unwrap();
            assert_eq!(reopened.occurrence_count, cycle + 1);
            let out = dispatch_due_alert_emails(
                &store,
                &cfg,
                "backup-srv",
                Some(Arc::clone(&transport_arc)),
                t_cycle + Duration::seconds(90),
            )
            .await
            .unwrap();
            assert_eq!(
                out,
                openboxsync_core::alerts::AlertDispatchOutcome::NothingDue,
                "flapping reopen cycle {cycle} inside 24h cooldown must NOT send duplicate email"
            );
        }
        assert_eq!(
            transport.messages().len(),
            2,
            "18 flapping cycles in 14 hours must send at most 1 initial alert + 1 initial all-clear (0 spam)"
        );

        // After +24h passes without resolution, daily reminder (#2) fires cleanly!
        let t_day2 = t_first_sent + Duration::hours(24) + Duration::seconds(60);
        let rem_out = dispatch_due_alert_emails(
            &store,
            &cfg,
            "backup-srv",
            Some(Arc::clone(&transport_arc)),
            t_day2,
        )
        .await
        .unwrap();
        assert!(matches!(
            rem_out,
            openboxsync_core::alerts::AlertDispatchOutcome::SentOpenDigest {
                is_reminder: true,
                ..
            }
        ));
        assert_eq!(transport.messages().len(), 3);
        // After a real reminder email was delivered, a subsequent real resolution DOES send All Clear!
        assert!(store
            .resolve_alert_incident(&err_key, t_day2 + Duration::minutes(5))
            .unwrap());
        let final_clear = dispatch_due_alert_emails(
            &store,
            &cfg,
            "backup-srv",
            Some(Arc::clone(&transport_arc)),
            t_day2 + Duration::minutes(6),
        )
        .await
        .unwrap();
        assert!(matches!(
            final_clear,
            openboxsync_core::alerts::AlertDispatchOutcome::SentResolvedAllClear { .. }
        ));
        assert_eq!(transport.messages().len(), 4);
    }
}

/// 3. Mount-Marker-Safe Stale-Rejection Sweeper + `max_stats` Bound + Auto-Resolve.
#[tokio::test]
async fn test_mount_marker_safe_stale_rejection_sweeper_and_auto_resolve() {
    assert_eq!(STALE_REJECTED_UPLOAD_SWEEP_MAX_STATS_PER_TICK, 200);

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("sweeper.home"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-sweeper").unwrap();

    // Empty table fast-path returns 0 immediately.
    assert_eq!(
        sweep_stale_rejected_uploads_sync(&store, paths.root(), 200),
        0
    );

    let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let dir_valid = tmp.path().join("ValidRoot");
    let dir_missing_marker = tmp.path().join("UnmountedRoot");
    let dir_mismatched_marker = tmp.path().join("WrongDriveRoot");
    let dir_auto_resolve = tmp.path().join("AutoResolveRoot");
    let dir_cap = tmp.path().join("CapRoot");
    for d in [
        &dir_valid,
        &dir_missing_marker,
        &dir_mismatched_marker,
        &dir_auto_resolve,
        &dir_cap,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let r_valid = initialize_sync_root(
        &store,
        &mounts,
        "b-valid",
        "ValidRoot",
        SyncMode::ActiveTwoWay,
        &dir_valid,
        None,
    )
    .unwrap();
    let r_missing = initialize_sync_root(
        &store,
        &mounts,
        "b-missing",
        "UnmountedRoot",
        SyncMode::ActiveTwoWay,
        &dir_missing_marker,
        None,
    )
    .unwrap();
    let r_mismatch = initialize_sync_root(
        &store,
        &mounts,
        "b-mismatch",
        "WrongDriveRoot",
        SyncMode::ActiveTwoWay,
        &dir_mismatched_marker,
        None,
    )
    .unwrap();
    let r_autores = initialize_sync_root(
        &store,
        &mounts,
        "b-autores",
        "AutoResolveRoot",
        SyncMode::ActiveTwoWay,
        &dir_auto_resolve,
        None,
    )
    .unwrap();

    // Break markers on unmounted / wrong-drive roots.
    fs::remove_file(dir_missing_marker.join(ROOT_MARKER_FILENAME)).unwrap();
    write_root_marker(
        &dir_mismatched_marker,
        &RootMarker {
            version: 1,
            uuid: "00000000-0000-0000-0000-wrongdrive99".to_string(),
            box_folder_id: "b-mismatch".to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
        },
    )
    .unwrap();

    // Populate ValidRoot:
    // - deleted.txt (NotFound -> cleared)
    // - mod_size.txt (size changed -> cleared)
    // - mod_mtime.txt (same size, mtime changed -> cleared)
    // - unchanged.txt (exact same size & mtime -> retained)
    let p_mod_size = dir_valid.join("mod_size.txt");
    let p_mod_mtime = dir_valid.join("mod_mtime.txt");
    let p_unchanged = dir_valid.join("unchanged.txt");
    fs::write(&p_mod_size, b"now-much-longer-file").unwrap();
    fs::write(&p_mod_mtime, b"same-len").unwrap();
    fs::write(&p_unchanged, b"keep-exact").unwrap();
    let unch_meta = fs::symlink_metadata(&p_unchanged).unwrap();
    let unch_mtime = metadata_mtime_ns(&unch_meta).unwrap_or(0);
    let mod_mtime_meta = fs::symlink_metadata(&p_mod_mtime).unwrap();
    let old_mtime = metadata_mtime_ns(&mod_mtime_meta)
        .unwrap_or(10_000)
        .saturating_sub(5_000_000_000);

    for row in [
        NewRejectedUpload {
            sync_root_id: r_valid.id,
            rel_path: "deleted.txt".to_string(),
            item_type: ItemType::File,
            size: 12,
            mtime_ns: 1,
            reason: UploadRejectionReason::InvalidName,
            message: "invalid".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: r_valid.id,
            rel_path: "mod_size.txt".to_string(),
            item_type: ItemType::File,
            size: 4,
            mtime_ns: 1,
            reason: UploadRejectionReason::FileSizeLimitExceeded,
            message: "too large".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: r_valid.id,
            rel_path: "mod_mtime.txt".to_string(),
            item_type: ItemType::File,
            size: 8,
            mtime_ns: old_mtime,
            reason: UploadRejectionReason::CaseCollision,
            message: "mtime changed".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: r_valid.id,
            rel_path: "unchanged.txt".to_string(),
            item_type: ItemType::File,
            size: unch_meta.len(),
            mtime_ns: unch_mtime,
            reason: UploadRejectionReason::CaseCollision,
            message: "still unchanged".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: r_missing.id,
            rel_path: "missing_drive_file.txt".to_string(),
            item_type: ItemType::File,
            size: 40,
            mtime_ns: 1,
            reason: UploadRejectionReason::CaseCollision,
            message: "must survive missing marker".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: r_mismatch.id,
            rel_path: "wrong_drive_file.txt".to_string(),
            item_type: ItemType::File,
            size: 40,
            mtime_ns: 1,
            reason: UploadRejectionReason::CaseCollision,
            message: "must survive mismatched marker".to_string(),
        },
    ] {
        store.upsert_rejected_upload(&row).unwrap();
    }

    let cleared = sweep_stale_rejected_uploads_sync(&store, paths.root(), 200);
    assert_eq!(cleared, 3);
    let valid_left = store.list_rejected_uploads_for_root(r_valid.id).unwrap();
    assert_eq!(valid_left.len(), 1);
    assert_eq!(valid_left[0].rel_path, "unchanged.txt");
    assert_eq!(
        store
            .list_rejected_uploads_for_root(r_missing.id)
            .unwrap()
            .len(),
        1,
        "missing marker must preserve 100% of rejected_uploads rows"
    );
    assert_eq!(
        store
            .list_rejected_uploads_for_root(r_mismatch.id)
            .unwrap()
            .len(),
        1,
        "mismatched marker UUID must preserve 100% of rejected_uploads rows"
    );

    // Verify `max_stats` cap strictly bounds filesystem `stat()` probes per tick.
    let r_cap = initialize_sync_root(
        &store,
        &mounts,
        "b-cap",
        "CapRoot",
        SyncMode::ActiveTwoWay,
        &dir_cap,
        None,
    )
    .unwrap();
    // Clear previous roots' rows first so `r_cap` gets all `max_stats` probes cleanly.
    store.clear_rejected_uploads_for_root(r_valid.id).unwrap();
    store.clear_rejected_uploads_for_root(r_missing.id).unwrap();
    store
        .clear_rejected_uploads_for_root(r_mismatch.id)
        .unwrap();
    for idx in 0..12usize {
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: r_cap.id,
                rel_path: format!("stale_{idx:02}.txt"),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: 1,
                reason: UploadRejectionReason::InvalidName,
                message: "stale".to_string(),
            })
            .unwrap();
    }
    assert_eq!(
        sweep_stale_rejected_uploads_sync(&store, paths.root(), 5),
        5
    );
    assert_eq!(
        sweep_stale_rejected_uploads_sync(&store, paths.root(), 5),
        5
    );
    assert_eq!(
        sweep_stale_rejected_uploads_sync(&store, paths.root(), 5),
        2
    );
    assert_eq!(
        sweep_stale_rejected_uploads_sync(&store, paths.root(), 5),
        0
    );

    // Multi-root round-robin starvation check + 2s exFAT/FAT32 mtime tolerance check:
    // Root `r_valid` has 5 unchanged existing files (including one with 1s sub-tolerance mtime
    // drift); Root `r_cap` has 1 deleted stale file. With `max_stats = 3`, tick 1 inspects 3 rows
    // on `r_valid` (0 cleared) and tick 2 advances via the round-robin cursor to inspect the
    // remaining rows and clear `r_cap`'s deleted file without starvation!
    let rr_cursor = AtomicUsize::new(0);
    for idx in 0..5usize {
        let p = dir_valid.join(format!("kept_{idx}.txt"));
        fs::write(&p, b"kept-data").unwrap();
        let meta = fs::symlink_metadata(&p).unwrap();
        let raw_mtime = metadata_mtime_ns(&meta).unwrap_or(0);
        // Simulate 1s exFAT/FAT32 timestamp rounding on idx == 0 (within 2s tolerance -> must keep).
        let recorded_mtime = if idx == 0 {
            raw_mtime.saturating_sub(1_000_000_000)
        } else {
            raw_mtime
        };
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: r_valid.id,
                rel_path: format!("kept_{idx}.txt"),
                item_type: ItemType::File,
                size: meta.len(),
                mtime_ns: recorded_mtime,
                reason: UploadRejectionReason::CaseCollision,
                message: "kept".to_string(),
            })
            .unwrap();
    }
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: r_cap.id,
            rel_path: "second_root_deleted.txt".to_string(),
            item_type: ItemType::File,
            size: 10,
            mtime_ns: 1,
            reason: UploadRejectionReason::FileSizeLimitExceeded,
            message: "deleted on second root".to_string(),
        })
        .unwrap();
    assert_eq!(
        openboxsync_daemon::daemon::alerts::sweep_stale_rejected_uploads_sync_with_cursor(
            &store,
            paths.root(),
            3,
            &rr_cursor,
        ),
        0,
        "tick 1 inspects first 3 kept files on r_valid"
    );
    assert_eq!(
        openboxsync_daemon::daemon::alerts::sweep_stale_rejected_uploads_sync_with_cursor(
            &store,
            paths.root(),
            3,
            &rr_cursor,
        ),
        1,
        "tick 2 must advance round-robin cursor to r_cap and clear its deleted file"
    );
    assert_eq!(
        store
            .list_rejected_uploads_for_root(r_valid.id)
            .unwrap()
            .len(),
        5,
        "all 5 kept files (including 1s exFAT mtime drift) must be retained"
    );
    assert!(store
        .list_rejected_uploads_for_root(r_cap.id)
        .unwrap()
        .is_empty());
    store.clear_rejected_uploads_for_root(r_valid.id).unwrap();

    // End-to-end auto-resolve: seed a stale rejected file + open alert incident on `AutoResolveRoot`,
    // start the live daemon with a fast alert tick -> sweeper removes stale row AND auto-resolves
    // the `rejected_uploads:root:<id>` alert incident!
    let autores_key = AlertIncidentKind::RejectedUploads.root_key(r_autores.id);
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: r_autores.id,
            rel_path: "already_deleted_by_user.txt".to_string(),
            item_type: ItemType::File,
            size: 10,
            mtime_ns: 1,
            reason: UploadRejectionReason::CaseCollision,
            message: "stale collision".to_string(),
        })
        .unwrap();
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                autores_key.clone(),
                AlertIncidentKind::RejectedUploads,
                Some(r_autores.id),
                "1 file rejected in 'AutoResolveRoot'",
                "Examples: [Case Collision] already_deleted_by_user.txt",
            ),
            Utc::now(),
        )
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    let mut dcfg = make_isolated_daemon_cfg(paths.clone(), "machine-sweeper", &server.uri(), None);
    dcfg.alert_dispatch_interval = StdDuration::from_millis(80);
    let handle = start_daemon(dcfg).await.unwrap();

    let deadline = Instant::now() + StdDuration::from_secs(6);
    loop {
        let check = StateStore::open_in_app_paths(&paths).unwrap();
        let rejs_empty = check
            .list_rejected_uploads_for_root(r_autores.id)
            .unwrap()
            .is_empty();
        let inc_closed = !check
            .list_open_alert_incidents()
            .unwrap()
            .iter()
            .any(|i| i.incident_key == autores_key);
        if rejs_empty && inc_closed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "live daemon stale-rejection sweeper did not clear row and auto-resolve alert incident"
        );
        tokio::time::sleep(StdDuration::from_millis(40)).await;
    }

    handle.shutdown();
    handle.wait().await;
}

/// 4. Newline & Control-Char Sanitization End-to-End (Alert Incidents, Email Body & Daemon Warnings).
#[tokio::test]
async fn test_newline_and_control_char_sanitization_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("sanitize.home"));
    paths.ensure_dirs().unwrap();
    let sync_dir = tmp.path().join("LabDocs");
    fs::create_dir_all(&sync_dir).unwrap();

    // On Unix, also verify real filesystem scanner catches a literal newline in a filename cleanly.
    #[cfg(not(windows))]
    {
        let nl_file = sync_dir.join("paper\nsecond_line.pdf");
        fs::write(&nl_file, b"newline-filename").unwrap();
        let filter = openboxsync_core::ignore::IgnoreFilter::default();
        let scanned =
            openboxsync_core::reconciler::scan_local_tree_checked(&sync_dir, &filter, None, true)
                .unwrap();
        assert!(
            scanned
                .invalid_names
                .iter()
                .any(|w| w.skipped_rel_path.contains('\n')),
            "scanner on Unix must classify embedded newline filename as InvalidName"
        );
    }

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-sanitize").unwrap();
    let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let root = initialize_sync_root(
        &store,
        &mounts,
        "box-san",
        "LabDocs",
        SyncMode::BackupUploadOnly,
        &sync_dir,
        None,
    )
    .unwrap();

    // Seed cross-platform NewRejectedUpload containing embedded `\n`, `\r\n`, `\t`, and `\x07`.
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "papers/paper\nsecond_line\r\n\tpart\x07.pdf".to_string(),
            item_type: ItemType::File,
            size: 128,
            mtime_ns: 1,
            reason: UploadRejectionReason::InvalidName,
            message: "Invalid Box name\ncontains newline\tand\rCR".to_string(),
        })
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    let handle = start_daemon(make_isolated_daemon_cfg(
        paths.clone(),
        "machine-sanitize",
        &server.uri(),
        None,
    ))
    .await
    .unwrap();

    // 1) Inspect DaemonStatus.warnings: zero embedded newlines/CR/tabs/control chars.
    let status = handle.status().await;
    assert!(
        !status.warnings.is_empty(),
        "rejected upload must surface in DaemonStatus.warnings"
    );
    for w in &status.warnings {
        assert!(
            !w.chars()
                .any(|c| c == '\n' || c == '\r' || c == '\t' || c.is_control()),
            "DaemonStatus.warnings must stay strictly single-line: {w:?}"
        );
    }
    assert!(status
        .warnings
        .iter()
        .any(|w| w.contains("papers/paper second_line part .pdf")));

    // 2) Inspect persisted AlertIncident summary & details.
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let open = store.list_open_alert_incidents().unwrap();
    assert_eq!(open.len(), 1);
    for text in [&open[0].summary, &open[0].details] {
        assert!(
            !text
                .chars()
                .any(|c| c == '\n' || c == '\r' || c == '\t' || c.is_control()),
            "alert incident text must contain zero stray line breaks/control chars: {text:?}"
        );
    }
    assert!(open[0]
        .details
        .contains("papers/paper second_line part .pdf"));

    // 3) Compose alert email message and assert filename is never split across lines!
    let now = Utc::now();
    let cfg = make_verified_alert_cfg(now, true);
    let email =
        compose_alert_email_message_with_mode(&cfg, "lab-host", &open, false, None, true, now);
    let details_line = email
        .body_text
        .lines()
        .find(|line| line.starts_with("Details:"))
        .expect("email body must contain a Details: line");
    assert!(
        details_line.contains("papers/paper second_line part .pdf"),
        "sanitized filename must appear intact on one single Details line, got: {details_line:?}"
    );
    assert!(
        !email.body_text.contains("\nsecond_line"),
        "embedded newline in filename must NEVER start a new line in email body"
    );

    handle.shutdown();
    handle.wait().await;
}

/// 5. Offline `--retry-failed` Parity & Path-Free `max_upload_size_bytes` in Live Daemon Status & `public-status.json`.
#[tokio::test]
async fn test_offline_retry_failed_parity_and_path_free_max_upload_size_status() {
    // Part A: Offline `openboxsync activity --retry-failed` preserves WAF 403 + InvalidName +
    // CaseCollision permanent skips while clearing retryable Forbidden (read-only) & StorageQuotaExceeded.
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("offline_retry.home");
        let paths = AppPaths::from_root(&state_dir);
        paths.ensure_dirs().unwrap();
        let sync_dir = tmp.path().join("BoxSync");
        fs::create_dir_all(&sync_dir).unwrap();

        let store = StateStore::open_in_app_paths(&paths).unwrap();
        let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
        let root = initialize_sync_root(
            &store,
            &mounts,
            "0",
            "BoxSync",
            SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();

        for row in [
            NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "perm_invalid\\name.txt".to_string(),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: 1,
                reason: UploadRejectionReason::InvalidName,
                message: "invalid name".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "perm_case/README.md".to_string(),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: 1,
                reason: UploadRejectionReason::CaseCollision,
                message: "case collision".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "perm_waf/script.sh".to_string(),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: 1,
                reason: UploadRejectionReason::Forbidden,
                message: BOX_EDGE_WAF_BLOCKED_MESSAGE.to_string(),
            },
            NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "retry_ro/shared.txt".to_string(),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: 1,
                reason: UploadRejectionReason::Forbidden,
                message: "403 access_denied_insufficient_permissions".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "retry_quota/big.bin".to_string(),
                item_type: ItemType::File,
                size: 1000,
                mtime_ns: 1,
                reason: UploadRejectionReason::StorageQuotaExceeded,
                message: "507 storage_limit_exceeded".to_string(),
            },
        ] {
            store.upsert_rejected_upload(&row).unwrap();
        }
        drop(store);

        let bin = env!("CARGO_BIN_EXE_openboxsync");
        let out = Command::new(bin)
            .env("OPENBOXSYNC_HEADLESS", "1")
            .args([
                "--headless",
                "--home",
                &state_dir.to_string_lossy(),
                "activity",
                "--retry-failed",
                "--json",
            ])
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "offline activity --retry-failed failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["daemon_running"], false);
        assert_eq!(parsed["cleared_items"], 2);

        let store = StateStore::open_in_app_paths(&paths).unwrap();
        let remaining = store.list_rejected_uploads_for_root(root.id).unwrap();
        let remaining_paths: Vec<String> = remaining.iter().map(|r| r.rel_path.clone()).collect();
        assert_eq!(
            remaining.len(),
            3,
            "exact 3 permanent skips must remain: {remaining_paths:?}"
        );
        assert!(remaining
            .iter()
            .all(|r| r.is_non_retryable_permanent_skip()));
        assert!(remaining_paths.contains(&"perm_invalid\\name.txt".to_string()));
        assert!(remaining_paths.contains(&"perm_case/README.md".to_string()));
        assert!(remaining_paths.contains(&"perm_waf/script.sh".to_string()));
    }

    // Part B: Live daemon in `--system` mode fetches & caches `/2.0/users/me` `max_upload_size`
    // and exposes it path-free in both `DaemonStatus` and `SystemBackupPublicStatus` (`public-status.json`).
    {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("sys_limits.home"));
        paths.ensure_dirs_for_mode(true).unwrap();
        let secret_dir = tmp.path().join("private_patient_folder_xyz");
        fs::create_dir_all(&secret_dir).unwrap();

        let store = StateStore::open_in_app_paths_for_mode(&paths, true).unwrap();
        store.set_initialized(true).unwrap();
        store.set_machine_id("machine-sys-limits").unwrap();
        let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
        initialize_sync_root(
            &store,
            &mounts,
            "box-sys-1",
            "ResearchBackup",
            SyncMode::BackupUploadOnly,
            &secret_dir,
            None,
        )
        .unwrap();
        drop(store);

        let cap_15_gib: u64 = 16_106_127_360;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/users/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "u-sys-99",
                "name": "Lab Service",
                "login": "secret.researcher@example.edu",
                "max_upload_size": cap_15_gib,
                "space_amount": -1_i64,
                "space_used": 4_194_304_u64
            })))
            .mount(&server)
            .await;

        let mut dcfg =
            make_isolated_daemon_cfg(paths.clone(), "machine-sys-limits", &server.uri(), None);
        dcfg.system_mode = true;
        let handle = start_daemon(dcfg).await.unwrap();
        let sock = handle.socket_path.clone();

        let deadline = Instant::now() + StdDuration::from_secs(6);
        let mut observed_cap = None;
        while Instant::now() < deadline {
            let resp = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
            if let IpcResponse::Ok(IpcPayload::Status(st)) = resp {
                if st.max_upload_size_bytes == Some(cap_15_gib) {
                    observed_cap = st.max_upload_size_bytes;
                    break;
                }
            }
            tokio::time::sleep(StdDuration::from_millis(40)).await;
        }
        assert_eq!(
            observed_cap,
            Some(cap_15_gib),
            "live daemon DaemonStatus must expose fetched /2.0/users/me max_upload_size_bytes"
        );

        // Verify SQLite meta cached the discovered limits.
        let store = StateStore::open_in_app_paths_for_mode(&paths, true).unwrap();
        let cached = load_cached_user_account_limits(&store).expect("limits cached in SQLite");
        assert_eq!(cached.max_upload_size_bytes, Some(cap_15_gib));
        drop(store);

        // Verify `public-status.json` exposes `max_upload_size_bytes` strictly path-free & PII-free!
        let pub_path = paths.public_status_path();
        let pub_status = SystemBackupPublicStatus::load_from_path(&pub_path)
            .expect("public-status.json must be written by --system daemon");
        assert_eq!(pub_status.max_upload_size_bytes, Some(cap_15_gib));
        let raw_pub = fs::read_to_string(&pub_path).unwrap();
        assert!(
            !raw_pub.contains("private_patient_folder_xyz"),
            "public-status.json must remain strictly path-free: {raw_pub}"
        );
        assert!(
            !raw_pub.contains("secret.researcher@example.edu"),
            "public-status.json must not leak user login/email: {raw_pub}"
        );

        handle.shutdown();
        handle.wait().await;
    }
}

#[tokio::test]
async fn test_rejected_uploads_alert_includes_all_reasons_and_manual_sync_clears_persistent_failure(
) {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("rej_reasons.home"));
    paths.ensure_dirs().unwrap();
    let root_dir = tmp.path().join("MixedRejectsRoot");
    fs::create_dir_all(&root_dir).unwrap();

    let t0 = Utc::now();
    let alert_cfg = make_verified_alert_cfg(t0, true);
    save_alert_email_config(&paths, &alert_cfg).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-rej-reasons").unwrap();
    let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let root = initialize_sync_root(
        &store,
        &mounts,
        "box-mixed-1",
        "MixedRejectsRoot",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    // Create 7 real files on disk across 3 different rejection reasons so the stale-rejection
    // sweeper keeps all 7 rows active and the 5-item `Examples:` cap would otherwise hide
    // reasons #2 and #3 without the per-reason breakdown line.
    for i in 1..=5 {
        let rel = format!("big_{i}.bin");
        fs::write(root_dir.join(&rel), b"oversized").unwrap();
        let meta = fs::symlink_metadata(root_dir.join(&rel)).unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: rel,
                item_type: ItemType::File,
                size: meta.len(),
                mtime_ns: metadata_mtime_ns(&meta).unwrap_or(1),
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                message: "exceeds Box max_upload_size".to_string(),
            })
            .unwrap();
    }
    for (rel, reason, msg) in [
        (
            "blocked.exe",
            UploadRejectionReason::Forbidden,
            "Box upload security filter blocked this file",
        ),
        (
            "quota_full.bin",
            UploadRejectionReason::StorageQuotaExceeded,
            "Box storage quota exceeded",
        ),
    ] {
        fs::write(root_dir.join(rel), b"x").unwrap();
        let meta = fs::symlink_metadata(root_dir.join(rel)).unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: rel.to_string(),
                item_type: ItemType::File,
                size: meta.len(),
                mtime_ns: metadata_mtime_ns(&meta).unwrap_or(1),
                reason,
                message: msg.to_string(),
            })
            .unwrap();
    }

    // Also seed a stale open `SyncFailurePersistent` alert incident for `root.id` to verify that
    // a clean manual `SyncNow` resolves it promptly.
    let persistent_key = AlertIncidentKind::SyncFailurePersistent.root_key(root.id);
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                persistent_key.clone(),
                AlertIncidentKind::SyncFailurePersistent,
                Some(root.id),
                "Sync operation failed 3 consecutive time(s)",
                "transient Box 503",
            ),
            t0,
        )
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/box-mixed-1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "entries": [] })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "100",
            "entries": []
        })))
        .mount(&server)
        .await;

    let transport = Arc::new(RecordingTransport::default());
    let dcfg = make_isolated_daemon_cfg(
        paths.clone(),
        "machine-rej-reasons",
        &server.uri(),
        Some(transport),
    );
    let handle = start_daemon(dcfg).await.unwrap();
    let sock = handle.socket_path.clone();

    // Run manual `SyncNow` targeting `root.id`.
    let sync_resp = IpcClient::send(
        &sock,
        &IpcRequest::SyncNow {
            root_id: Some(root.id),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(sync_resp, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "expected manual SyncNow Ack, got {sync_resp:?}"
    );

    let inc_resp = IpcClient::send(
        &sock,
        &IpcRequest::ListAlertIncidents {
            include_resolved: false,
            limit: 50,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::AlertIncidents(incidents)) = inc_resp else {
        panic!("expected AlertIncidents, got {inc_resp:?}");
    };

    assert!(
        !incidents.iter().any(|i| i.incident_key == persistent_key),
        "manual SyncNow must clear stale SyncFailurePersistent incident for the synced root"
    );

    let rej_key = AlertIncidentKind::RejectedUploads.root_key(root.id);
    let rej_inc = incidents
        .iter()
        .find(|i| i.incident_key == rej_key)
        .expect("expected RejectedUploads open incident");
    let reasons_idx = rej_inc
        .details
        .find("Reasons: ")
        .expect("RejectedUploads details must begin with Reasons breakdown");
    let examples_idx = rej_inc
        .details
        .find("Examples: ")
        .expect("RejectedUploads details must include Examples list");
    assert!(
        reasons_idx < examples_idx,
        "Reasons breakdown must precede Examples list: {}",
        rej_inc.details
    );
    let reasons_section = &rej_inc.details[reasons_idx..examples_idx];
    assert!(
        reasons_section.contains("413 File Size Limit (5)"),
        "expected File Size Limit count in {reasons_section}"
    );
    assert!(
        reasons_section.contains("403 Security Filter (1)"),
        "expected Security Filter count in {reasons_section}"
    );
    assert!(
        reasons_section.contains("507 Quota Full (1)"),
        "expected Quota Full count in {reasons_section}"
    );

    handle.shutdown();
    handle.wait().await;
}

/// A failed or full disk stops every backup, and the alarm must not depend on that disk.
#[tokio::test]
async fn test_records_that_cannot_be_written_are_reported_by_mail_once() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state.home"));
    paths.ensure_dirs().unwrap();
    let db = paths.db_path();
    drop(StateStore::open(&db).unwrap());
    let mail_cfg = make_verified_alert_cfg(Utc::now(), true);
    save_alert_email_config(&paths, &mail_cfg).unwrap();
    execute_sqlite_sql_for_legacy_fixture(
        &db,
        "CREATE TRIGGER refuse_insert BEFORE INSERT ON meta WHEN NEW.key = 'last_write_check'
         BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END;",
    );
    let mails = RecordingTransport::default();
    let transport = Some(Arc::new(mails.clone()) as Arc<dyn AlertEmailTransport>);
    let mut cfg = make_isolated_daemon_cfg(paths, "unwritable", "http://127.0.0.1:9", transport);
    cfg.alert_dispatch_interval = StdDuration::from_millis(50);
    let handle = start_daemon(cfg).await.unwrap();
    for _ in 0..100 {
        if !mails.messages().is_empty() {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    tokio::time::sleep(StdDuration::from_millis(300)).await;
    let sent = mails.messages();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].body_text.contains("cannot write its own records"));
    handle.shutdown();
    handle.wait().await;
}
