//! Real-process merge-gate suite measuring memory-leak slope, file-descriptor leaks, SQLite WAL
//! growth, and post-sync idle CPU utilization against the actual compiled `openboxsync` binary.

use openboxsync_core::auth::oauth2::{OAuth2ClientConfig, StoredOAuth2Tokens};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{initialize_sync_root, read_host_machine_id, MountTable};
use openboxsync_test_support::live_mock_box::{LiveMockBoxResponder, LiveMockBoxState};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer};

const MIB: u64 = 1024 * 1024;

struct ManagedDaemon(Child);

impl Drop for ManagedDaemon {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn read_proc_memory_kib(pid: u32) -> (u64, u64) {
    let status =
        fs::read_to_string(format!("/proc/{pid}/status")).expect("read /proc/<pid>/status");
    let mut vm_rss = 0u64;
    let mut rss_anon = 0u64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("RssAnon:") {
            rss_anon = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    assert!(vm_rss > 0, "VmRSS must be > 0 for live daemon pid {pid}");
    (vm_rss, rss_anon)
}

fn read_proc_fd_count(pid: u32) -> usize {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("read /proc/<pid>/fd")
        .count()
}

fn read_proc_cpu_ticks(pid: u32) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("read /proc/<pid>/stat");
    let after_comm = &stat[stat.rfind(')').expect("comm paren") + 2..];
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime: u64 = fields[11].parse().expect("utime");
    let stime: u64 = fields[12].parse().expect("stime");
    utime + stime
}

fn sqlite_bundle_bytes(paths: &AppPaths) -> u64 {
    let db = paths.db_path();
    let mut total = 0u64;
    for suffix in ["", "-wal", "-shm"] {
        let p = if suffix.is_empty() {
            db.clone()
        } else {
            Path::new(&format!("{}{suffix}", db.display())).to_path_buf()
        };
        if let Ok(meta) = fs::metadata(&p) {
            total += meta.len();
        }
    }
    total
}

async fn wait_daemon_phase(
    socket: &Path,
    child: &mut ManagedDaemon,
    want_idle: bool,
    timeout: Duration,
) -> openboxsync_core::ipc::DaemonStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!("daemon exited unexpectedly while waiting: {status}");
        }
        if let Ok(Ok(IpcResponse::Ok(IpcPayload::Status(st)))) = tokio::time::timeout(
            Duration::from_secs(2),
            IpcClient::send(socket, &IpcRequest::Status),
        )
        .await
        {
            if st.pid == child.0.id() && (!want_idle || st.phase == DaemonPhase::Idle) {
                return st;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for daemon status (want_idle={want_idle})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[derive(Debug, Clone, Copy)]
struct CycleSample {
    vm_rss_kib: u64,
    rss_anon_kib: u64,
    fd_count: usize,
    sqlite_bytes: u64,
}

#[tokio::test]
async fn test_real_daemon_multi_cycle_sync_and_ipc_has_no_memory_fd_or_sqlite_leak() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();

    let server = MockServer::builder()
        .disable_request_recording()
        .start()
        .await;
    let mut mock_state = LiveMockBoxState::new(server.uri(), "1000", 1024 * 1024);
    for (id, name) in [("1000", "TwoWay"), ("2000", "Backup")] {
        let mut folder = mock_state.folders["1000"].clone();
        folder.id = id.to_string();
        folder.name = name.to_string();
        folder.parent_id = Some("0".to_string());
        mock_state.folders.insert(id.to_string(), folder);
    }
    mock_state.full_service = true;
    let mock_state = Arc::new(Mutex::new(mock_state));
    Mock::given(any())
        .respond_with(LiveMockBoxResponder::new(Arc::clone(&mock_state)))
        .mount(&server)
        .await;

    OAuth2ClientConfig::new("client", "secret", None)
        .save(&paths.oauth_client_path())
        .unwrap();
    StoredOAuth2Tokens {
        access_token: "access-token".to_string(),
        refresh_token: "refresh-token".to_string(),
        expires_in: 86_400,
        obtained_at: chrono::Utc::now().timestamp(),
        token_type: "bearer".to_string(),
    }
    .save(&paths.oauth_tokens_path())
    .unwrap();

    let two_way_dir = tmp.path().join("TwoWay");
    let backup_dir = tmp.path().join("Backup");
    fs::create_dir_all(&two_way_dir).unwrap();
    fs::create_dir_all(&backup_dir).unwrap();

    {
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        store.set_initialized(true).unwrap();
        store
            .set_machine_id(&read_host_machine_id().unwrap())
            .unwrap();
        let mounts = MountTable::from_proc_mountinfo().unwrap();
        initialize_sync_root(
            &store,
            &mounts,
            "1000",
            "TwoWay",
            SyncMode::ActiveTwoWay,
            &two_way_dir,
            None,
        )
        .unwrap();
        initialize_sync_root(
            &store,
            &mounts,
            "2000",
            "Backup",
            SyncMode::BackupUploadOnly,
            &backup_dir,
            None,
        )
        .unwrap();
    }

    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(tmp.path().join("daemon.log"))
        .unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_openboxsync"));
    for key in ["APPIMAGE", "APPDIR", "OPENBOXSYNC_HOME", "BOXSYNC_HOME"] {
        cmd.env_remove(key);
    }
    cmd.env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .env("DBUS_SESSION_BUS_ADDRESS", "")
        .args(["--headless", "--home"])
        .arg(paths.root())
        .args(["--api-base-url", &server.uri()])
        .args(["--upload-base-url", &server.uri()])
        .args(["--debounce-ms", "100", "--low-freq-interval-secs", "3600"])
        .stdin(Stdio::null())
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file);

    let mut daemon = ManagedDaemon(cmd.spawn().expect("spawn real openboxsync daemon"));
    let pid = daemon.0.id();
    let sock = paths.socket_path();

    wait_daemon_phase(&sock, &mut daemon, true, Duration::from_secs(30)).await;

    let mut samples = Vec::with_capacity(6);
    for cycle in 0..6u32 {
        // 1. Mutate local files across both sync roots.
        let sub = two_way_dir.join(format!("batch_{}", cycle % 3));
        fs::create_dir_all(&sub).unwrap();
        for i in 0..10u32 {
            let p = sub.join(format!("doc_{i}.txt"));
            fs::write(
                &p,
                format!("cycle={cycle} idx={i} payload={}", "x".repeat(512)),
            )
            .unwrap();
        }
        if cycle > 0 {
            let prev_sub = two_way_dir.join(format!("batch_{}", (cycle - 1) % 3));
            for i in 0..4u32 {
                let _ = fs::remove_file(prev_sub.join(format!("doc_{i}.txt")));
            }
        }
        let bfile = backup_dir.join(format!("snap_{}.dat", cycle % 4));
        fs::write(&bfile, vec![(cycle as u8).wrapping_add(1); 4096]).unwrap();

        // 2. Trigger real SyncNow over IPC and wait for Idle convergence.
        let resp = IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .expect("IPC SyncNow");
        assert!(
            matches!(resp, IpcResponse::Ok(_)),
            "SyncNow failed on cycle {cycle}: {resp:?}"
        );
        // Give the coordinator a moment to pick up SyncNow, then wait for Idle.
        tokio::time::sleep(Duration::from_millis(250)).await;
        wait_daemon_phase(&sock, &mut daemon, true, Duration::from_secs(30)).await;

        // 3. Burst real IPC queries (Status, ListSyncRoots, GetDiskHealth, QueryPathBadges, ListAlertIncidents).
        let badge_paths = vec![
            two_way_dir.to_string_lossy().into_owned(),
            sub.join("doc_5.txt").to_string_lossy().into_owned(),
            backup_dir.to_string_lossy().into_owned(),
        ];
        for _ in 0..6 {
            let _ = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
            let _ = IpcClient::send(&sock, &IpcRequest::GetHydrationStatus)
                .await
                .unwrap();
            let _ = IpcClient::send(&sock, &IpcRequest::GetDiskHealth { refresh: false })
                .await
                .unwrap();
            let _ = IpcClient::send(
                &sock,
                &IpcRequest::QueryPathBadges {
                    paths: badge_paths.clone(),
                },
            )
            .await
            .unwrap();
            let _ = IpcClient::send(
                &sock,
                &IpcRequest::ListAlertIncidents {
                    include_resolved: false,
                    limit: 50,
                },
            )
            .await
            .unwrap();
        }

        tokio::time::sleep(Duration::from_millis(150)).await;
        let (vm_rss_kib, rss_anon_kib) = read_proc_memory_kib(pid);
        let fd_count = read_proc_fd_count(pid);
        let sqlite_bytes = sqlite_bundle_bytes(&paths);
        samples.push(CycleSample {
            vm_rss_kib,
            rss_anon_kib,
            fd_count,
            sqlite_bytes,
        });
    }

    // Check leak invariants after cycle-1 warmup (`samples[1]` -> `samples[5]`).
    let warm = samples[1];
    let last = samples[5];

    assert!(
        last.fd_count <= warm.fd_count + 4,
        "FD leak detected across 6 live sync/IPC cycles: samples={samples:?}"
    );

    let max_allowed_anon_kib = (warm.rss_anon_kib * 135 / 100) + (8 * 1024);
    assert!(
        last.rss_anon_kib <= max_allowed_anon_kib,
        "Private heap RSS grew excessively across 6 live sync/IPC cycles (warm={} KiB, last={} KiB, limit={} KiB): samples={samples:?}",
        warm.rss_anon_kib,
        last.rss_anon_kib,
        max_allowed_anon_kib
    );

    let strictly_climbing = (1..5).all(|i| samples[i].rss_anon_kib < samples[i + 1].rss_anon_kib);
    let net_growth_kib = last.rss_anon_kib.saturating_sub(warm.rss_anon_kib);
    assert!(
        !(strictly_climbing && net_growth_kib > 6 * 1024),
        "Monotonic private RSS leak slope across every cycle (+{net_growth_kib} KiB): samples={samples:?}"
    );

    // Absolute ceiling (tighter in release builds, generous headroom for debug test binary).
    let abs_rss_ceiling_kib: u64 = if cfg!(debug_assertions) {
        128 * 1024
    } else {
        48 * 1024
    };
    assert!(
        last.vm_rss_kib <= abs_rss_ceiling_kib,
        "Daemon VmRSS {} KiB exceeded absolute ceiling {} KiB",
        last.vm_rss_kib,
        abs_rss_ceiling_kib
    );

    assert!(
        last.sqlite_bytes <= 4 * MIB,
        "SQLite DB+WAL bloated to {} bytes after 6 small cycles",
        last.sqlite_bytes
    );

    // Verify activity_log ring-buffer invariant directly.
    {
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        let activity_count = store.recent_activity(2000).unwrap().len();
        assert!(
            activity_count <= 1000,
            "activity_log ring buffer cap breached: {activity_count} rows"
        );
    }

    // Verify post-sync idle CPU stays near zero over a 2.0-second quiet window.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let cpu0 = read_proc_cpu_ticks(pid);
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let wall = t0.elapsed().as_secs_f64().max(0.1);
    let cpu1 = read_proc_cpu_ticks(pid);
    let cpu_pct = (cpu1.saturating_sub(cpu0) as f64 / clk_tck) / wall * 100.0;
    assert!(
        cpu_pct < 3.0,
        "Post-sync idle daemon burned {cpu_pct:.2}% CPU over {wall:.2}s (expected < 3.0%)"
    );

    // Clean SIGTERM shutdown check.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = daemon.0.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not exit cleanly within 10s of SIGTERM"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        status.success(),
        "daemon SIGTERM shutdown returned non-zero status: {status}"
    );
}
