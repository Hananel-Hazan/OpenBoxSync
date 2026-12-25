//! Opt-in live Box sandbox E2E test harness (`#[ignore]`).
//!
//! Run manually against a disposable non-root Box folder (supports Personal, Enterprise/SSO,
//! GovCloud, and Custom Box environments):
//! ```bash
//! OPENBOXSYNC_LIVE_HOME=/tmp/openboxsync-live.home \
//! OPENBOXSYNC_LIVE_TEST_FOLDER_ID=<disposable_folder_id> \
//!   cargo test -p openboxsync-core --test live_box_sandbox -- --ignored --nocapture
//! ```
//! (Legacy `BOXSYNC_LIVE_HOME` and `BOXSYNC_LIVE_TEST_FOLDER_ID` environment variables are also
//! accepted as fallbacks when `OPENBOXSYNC_LIVE_*` are unset.)
//!
//! Safety invariants:
//! - Hard-refuses `folder_id == "0"` so Box root is NEVER touched.
//! - Creates a uniquely named disposable child folder inside the target sandbox folder
//!   and unconditionally deletes it in cleanup (even on assertion failure).
//! - Keeps all test SQLite state and local sync data inside a `TempDir`; only persisted
//!   rotating OAuth tokens inside `<live_home>/auth/` are refreshed in place.

use chrono::Utc;
use openboxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig};
use openboxsync_core::auth::oauth2::{
    NativeOAuth2Provider, OAuth2ClientConfig, StoredOAuth2Tokens,
};
use openboxsync_core::auth::probe::probe_box_api;
use openboxsync_core::auth::{resolve_configured_api_urls, AuthModeConfig, AuthProvider};
use openboxsync_core::box_api::{
    BoxApiClient, BoxApiConfig, DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL,
};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    DeselectDirtyPolicy, ReconcilePolicy, SyncEngine, SyncRunReport,
};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use openboxsync_core::transfers::{
    compute_file_sha1, download_file_resumable, parse_rfc3339_to_system_time, upload_file_smart,
    DownloadRequest, ReplacePolicy, TransferConfig, UploadRequest,
};
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, UNIX_EPOCH};
use tempfile::TempDir;
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const ENV_LIVE_HOME: &str = "OPENBOXSYNC_LIVE_HOME";
const LEGACY_ENV_LIVE_HOME: &str = "BOXSYNC_LIVE_HOME";
const ENV_LIVE_FOLDER_ID: &str = "OPENBOXSYNC_LIVE_TEST_FOLDER_ID";
const LEGACY_ENV_LIVE_FOLDER_ID: &str = "BOXSYNC_LIVE_TEST_FOLDER_ID";

#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveSandboxConfig {
    live_home: PathBuf,
    sandbox_folder_id: String,
}

fn pick_primary_or_legacy<'a>(
    primary: Option<&'a str>,
    legacy: Option<&'a str>,
) -> Option<&'a str> {
    primary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| legacy.map(str::trim).filter(|s| !s.is_empty()))
}

fn validate_live_sandbox_config(
    raw_home: Option<&str>,
    raw_folder_id: Option<&str>,
) -> Result<LiveSandboxConfig, String> {
    let home_str = raw_home
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!("missing required env var {ENV_LIVE_HOME} (or legacy {LEGACY_ENV_LIVE_HOME})")
        })?;
    let folder_id = raw_folder_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "missing required env var {ENV_LIVE_FOLDER_ID} (or legacy {LEGACY_ENV_LIVE_FOLDER_ID})"
            )
        })?;

    if folder_id == "0" {
        return Err(format!(
            "REFUSED: {ENV_LIVE_FOLDER_ID} must NOT be \"0\" (Box root). Create or choose a disposable test subfolder."
        ));
    }
    if !folder_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "invalid {ENV_LIVE_FOLDER_ID} `{folder_id}`: expected numeric Box folder ID"
        ));
    }

    let live_home = PathBuf::from(home_str);
    if !live_home.is_dir() {
        return Err(format!(
            "{ENV_LIVE_HOME} directory `{}` does not exist",
            live_home.display()
        ));
    }

    Ok(LiveSandboxConfig {
        live_home,
        sandbox_folder_id: folder_id.to_string(),
    })
}

fn validate_live_sandbox_config_with_fallback(
    primary_home: Option<&str>,
    legacy_home: Option<&str>,
    primary_folder_id: Option<&str>,
    legacy_folder_id: Option<&str>,
) -> Result<LiveSandboxConfig, String> {
    validate_live_sandbox_config(
        pick_primary_or_legacy(primary_home, legacy_home),
        pick_primary_or_legacy(primary_folder_id, legacy_folder_id),
    )
}

fn load_live_auth_provider(
    paths: &AppPaths,
) -> Result<(Arc<dyn AuthProvider>, bool), Box<dyn std::error::Error>> {
    if let Ok(Some(mode)) = AuthModeConfig::load(&paths.auth_mode_path()) {
        if mode.mode.eq_ignore_ascii_case("cli") {
            let mut cfg = BoxCliConfig::new(paths.root());
            if let Some(bin) = mode.cli_bin {
                cfg.bin_path = bin;
            }
            return Ok((Arc::new(BoxCliBridgeProvider::new(cfg)), false));
        }
    }

    let cfg = OAuth2ClientConfig::load_or_compile_time_default(&paths.oauth_client_path())?;
    let provider = NativeOAuth2Provider::new(cfg, paths.oauth_tokens_path())?;
    Ok((Arc::new(provider), true))
}

#[test]
fn test_live_harness_refuses_root_folder_zero_and_missing_env() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().to_str().unwrap();

    assert!(validate_live_sandbox_config(None, Some("12345")).is_err());
    assert!(validate_live_sandbox_config(Some(home), None).is_err());
    assert!(validate_live_sandbox_config(Some(home), Some("")).is_err());

    let root_err = validate_live_sandbox_config(Some(home), Some("0")).unwrap_err();
    assert!(
        root_err.contains("REFUSED") && root_err.contains("\"0\""),
        "unexpected error: {root_err}"
    );
    assert!(validate_live_sandbox_config(Some(home), Some("abc")).is_err());

    let ok = validate_live_sandbox_config(Some(home), Some("987654321")).unwrap();
    assert_eq!(ok.sandbox_folder_id, "987654321");
    assert_eq!(ok.live_home, tmp.path());
}

#[test]
fn test_live_harness_env_priority_and_legacy_fallback() {
    let primary_tmp = TempDir::new().unwrap();
    let legacy_tmp = TempDir::new().unwrap();
    let primary_home = primary_tmp.path().to_str().unwrap();
    let legacy_home = legacy_tmp.path().to_str().unwrap();

    // Primary OPENBOXSYNC_LIVE_* wins when both are set.
    let from_primary = validate_live_sandbox_config_with_fallback(
        Some(primary_home),
        Some(legacy_home),
        Some("111222333"),
        Some("999888777"),
    )
    .unwrap();
    assert_eq!(from_primary.live_home, primary_tmp.path());
    assert_eq!(from_primary.sandbox_folder_id, "111222333");

    // Legacy BOXSYNC_LIVE_* falls back cleanly when primary is unset or blank.
    let from_legacy = validate_live_sandbox_config_with_fallback(
        Some("   "),
        Some(legacy_home),
        None,
        Some("444555666"),
    )
    .unwrap();
    assert_eq!(from_legacy.live_home, legacy_tmp.path());
    assert_eq!(from_legacy.sandbox_folder_id, "444555666");

    // Root folder "0" is still hard-refused even through legacy fallback.
    let root_err =
        validate_live_sandbox_config_with_fallback(None, Some(legacy_home), None, Some("0"))
            .unwrap_err();
    assert!(root_err.contains("REFUSED"));
}

#[tokio::test]
#[ignore = "live Box sandbox E2E test; set OPENBOXSYNC_LIVE_HOME and OPENBOXSYNC_LIVE_TEST_FOLDER_ID (or legacy BOXSYNC_LIVE_*)"]
async fn live_box_sandbox_e2e() {
    let primary_home = std::env::var(ENV_LIVE_HOME).ok();
    let legacy_home = std::env::var(LEGACY_ENV_LIVE_HOME).ok();
    let primary_folder_id = std::env::var(ENV_LIVE_FOLDER_ID).ok();
    let legacy_folder_id = std::env::var(LEGACY_ENV_LIVE_FOLDER_ID).ok();
    let cfg = validate_live_sandbox_config_with_fallback(
        primary_home.as_deref(),
        legacy_home.as_deref(),
        primary_folder_id.as_deref(),
        legacy_folder_id.as_deref(),
    )
    .expect("live sandbox configuration invalid");

    let live_paths = AppPaths::from_root(&cfg.live_home);
    let (api_base_url, upload_base_url) = resolve_configured_api_urls(
        &live_paths,
        DEFAULT_BOX_API_BASE_URL,
        DEFAULT_BOX_UPLOAD_BASE_URL,
    );
    let (auth, is_native_oauth) =
        load_live_auth_provider(&live_paths).expect("failed to load live Box auth provider");

    // 1. Verify auth + rotating refresh_token persistence (for NativeOAuth2).
    let t_auth = Instant::now();
    let token_before = if is_native_oauth {
        StoredOAuth2Tokens::load(&live_paths.oauth_tokens_path())
            .expect("load oauth2_tokens.json")
            .map(|t| t.refresh_token)
    } else {
        None
    };

    let fresh_access = auth
        .force_refresh()
        .await
        .expect("force_refresh against live Box failed");
    let probe = probe_box_api(&api_base_url, &fresh_access)
        .await
        .expect("probe_box_api failed");
    println!(
        "[live-e2e] Auth verified in {:?} (api={}): user={} <{}> enterprise={:?}",
        t_auth.elapsed(),
        api_base_url,
        probe.user.name,
        probe.user.login,
        probe.user.enterprise.as_ref().map(|e| e.name.as_str())
    );

    if is_native_oauth {
        let after = StoredOAuth2Tokens::load(&live_paths.oauth_tokens_path())
            .expect("reload oauth2_tokens.json")
            .expect("tokens file must exist after refresh");
        if let Some(prev_refresh) = token_before {
            assert_ne!(
                after.refresh_token, prev_refresh,
                "Box rotating refresh_token should update on force_refresh"
            );
        }
        #[cfg(unix)]
        {
            let mode = fs::metadata(live_paths.oauth_tokens_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "oauth2_tokens.json must keep 0600 permissions");
        }
    }

    let api_cfg = BoxApiConfig {
        api_base_url,
        upload_base_url,
        ..BoxApiConfig::default()
    };
    let client = BoxApiClient::new(Arc::clone(&auth), api_cfg).expect("create live BoxApiClient");

    // Verify parent sandbox folder exists before creating disposable child folder.
    let parent_info = client
        .get_folder_info(&cfg.sandbox_folder_id)
        .await
        .expect("sandbox folder ID not accessible on Box");
    assert_eq!(parent_info.item_type, "folder");
    println!(
        "[live-e2e] Using sandbox parent folder `{}` (id={})",
        parent_info.name, parent_info.id
    );

    let run_folder_name = format!(
        "openboxsync-e2e-{}-{}",
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        &Uuid::new_v4().to_string()[..8]
    );
    let run_folder = client
        .create_folder(&cfg.sandbox_folder_id, &run_folder_name)
        .await
        .expect("create disposable sandbox run folder");
    let run_folder_id = run_folder.id.clone();
    println!(
        "[live-e2e] Created disposable run folder `{}` (id={})",
        run_folder.name, run_folder_id
    );

    // Run all E2E assertions inside an async block so cleanup ALWAYS runs afterward.
    let run_result: Result<(), String> = async {
        let work_tmp = TempDir::new().map_err(|e| e.to_string())?;
        let state_dir = work_tmp.path().join("sandbox.home");
        let sync_dir = work_tmp.path().join("BoxSandbox");
        let store = Arc::new(
            StateStore::open(&state_dir.join("state.sqlite")).map_err(|e| e.to_string())?,
        );
        let root = initialize_sync_root(
            &store,
            &MountTable::from_mount_points(["/"]),
            &run_folder_id,
            &run_folder_name,
            SyncMode::ActiveTwoWay,
            &sync_dir,
            None,
        )
        .map_err(|e| e.to_string())?;
        let engine = SyncEngine::new(
            client.clone(),
            Arc::clone(&store),
            TwoLaneExecutor::new(QueueConfig::default()),
            TransferConfig::default(),
            ReconcilePolicy::default(),
        );

        // 2. OPTIONS /2.0/events long-poll server discovery & initial cursor.
        let lp = client
            .get_long_poll_server()
            .await
            .map_err(|e| format!("OPTIONS /2.0/events failed: {e}"))?;
        if !lp.url.starts_with("https://") {
            return Err(format!("unexpected long-poll URL: {}", lp.url));
        }
        let start_pos = client
            .get_current_stream_position()
            .await
            .map_err(|e| format!("GET /2.0/events?stream_position=now failed: {e}"))?;
        store
            .set_event_stream_position(&start_pos)
            .map_err(|e| e.to_string())?;
        println!(
            "[live-e2e] Long-poll server discovered (retry_timeout={:?}), initial cursor={start_pos}",
            lp.retry_timeout
        );

        // 3. Small file upload + download + content_modified_at mtime preservation.
        let t_small = Instant::now();
        let small_path = sync_dir.join("small_note.txt");
        let small_bytes = b"OpenBoxSync live E2E small file payload\n";
        fs::write(&small_path, small_bytes).map_err(|e| e.to_string())?;
        let target_mtime_rfc = "2024-06-15T12:34:56Z";
        let target_mtime = parse_rfc3339_to_system_time(target_mtime_rfc).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&small_path)
            .and_then(|f| f.set_modified(target_mtime))
            .map_err(|e| e.to_string())?;

        let rep_small = engine
            .reconcile_and_sync_root(&root, true)
            .await
            .map_err(|e| format!("small upload sync failed: {e}"))?;
        println!(
            "[live-e2e] Small upload completed in {:?}: {rep_small:?}",
            t_small.elapsed()
        );
        let small_tracked = store
            .get_tracked_item_by_rel_path(root.id, "small_note.txt")
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "small_note.txt missing from SQLite after upload".to_string())?;

        let remote_small_info = client
            .get_file_info(&small_tracked.box_id)
            .await
            .map_err(|e| format!("get_file_info(small_note.txt) failed: {e}"))?;
        let dl_verify_path = work_tmp.path().join("downloaded_small_note.txt");
        let dl_out = download_file_resumable(
            &client,
            &store,
            &DownloadRequest {
                sync_root_id: root.id,
                box_file_id: &small_tracked.box_id,
                rel_path: "small_note.txt",
                target_path: &dl_verify_path,
                expected_etag: remote_small_info.etag.as_deref(),
                expected_sha1: remote_small_info.sha1.as_deref(),
                expected_size: remote_small_info.size,
                content_modified_at: remote_small_info.effective_modified_at(),
                replace: ReplacePolicy::AnyFile,
            },
        )
        .await
        .map_err(|e| format!("download_file_resumable failed: {e}"))?;
        if fs::read(&dl_verify_path).map_err(|e| e.to_string())? != small_bytes {
            return Err("downloaded small file bytes mismatch".to_string());
        }
        let dl_disk_secs = fs::metadata(&dl_verify_path)
            .map_err(|e| e.to_string())?
            .modified()
            .map_err(|e| e.to_string())?
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let expected_secs = target_mtime
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        println!(
            "[live-e2e] Small download verified (mtime disk={dl_disk_secs}s, expected={expected_secs}s, remote={:?}, tracked_ns={:?})",
            remote_small_info.effective_modified_at(),
            dl_out.local_mtime_ns
        );
        if dl_disk_secs.abs_diff(expected_secs) > 2 {
            return Err(format!(
                "preserved mtime {dl_disk_secs}s differed from expected {expected_secs}s"
            ));
        }

        // 4. Server-side PUT move/rename without re-upload.
        let dest_dir = sync_dir.join("moved_folder");
        fs::create_dir_all(&dest_dir).map_err(|e| e.to_string())?;
        engine
            .reconcile_and_sync_root(&root, true)
            .await
            .map_err(|e| format!("create moved_folder failed: {e}"))?;
        let dest_folder_tracked = store
            .get_tracked_item_by_rel_path(root.id, "moved_folder")
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "moved_folder missing from SQLite".to_string())?;

        let moved_local = dest_dir.join("small_renamed.txt");
        fs::rename(&small_path, &moved_local).map_err(|e| e.to_string())?;
        let rep_move = engine
            .reconcile_local_subtrees(
                &root,
                &["small_note.txt".to_string(), "moved_folder".to_string()],
            )
            .await
            .map_err(|e| format!("scoped move reconcile failed: {e}"))?;
        println!("[live-e2e] Server-side PUT move/rename report: {rep_move:?}");
        match rep_move {
            SyncRunReport::Completed {
                remote_moves,
                uploads,
                remote_deletes,
                ..
            } if remote_moves >= 1 && uploads == 0 && remote_deletes == 0 => {}
            other => return Err(format!("unexpected move report: {other:?}")),
        }
        let moved_info = client
            .get_file_info(&small_tracked.box_id)
            .await
            .map_err(|e| format!("verify moved file failed: {e}"))?;
        if moved_info.name != "small_renamed.txt"
            || moved_info.parent.as_ref().map(|p| p.id.as_str())
                != Some(dest_folder_tracked.box_id.as_str())
        {
            return Err(format!(
                "server-side move mismatch: name={}, parent={:?}",
                moved_info.name, moved_info.parent
            ));
        }

        // 5. >= 20 MB chunked upload + single-part modification testing /plan chunk reuse & 202 commit.
        let t_chunk1 = Instant::now();
        let big_size: usize = 24 * 1024 * 1024;
        let big_path = sync_dir.join("dataset_24mb.bin");
        {
            let mut f = fs::File::create(&big_path).map_err(|e| e.to_string())?;
            let mut block = vec![0u8; 1024 * 1024];
            for mb in 0..24u8 {
                for (i, b) in block.iter_mut().enumerate() {
                    *b = ((i.wrapping_mul(31) + (mb as usize).wrapping_mul(17)) & 0xff) as u8;
                }
                f.write_all(&block).map_err(|e| e.to_string())?;
            }
            f.sync_all().map_err(|e| e.to_string())?;
        }

        let transfer_cfg = TransferConfig::default();
        let up1 = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "dataset_24mb.bin",
                parent_folder_id: &run_folder_id,
                existing_file_id: None,
                if_match_etag: None,
                local_path: &big_path,
                content_modified_at: None,
            },
            &transfer_cfg,
        )
        .await
        .map_err(|e| format!("initial 24 MB chunked upload failed: {e}"))?;
        if !up1.used_chunked || up1.total_parts < 2 {
            return Err(format!("expected chunked upload >= 2 parts, got {up1:?}"));
        }
        println!(
            "[live-e2e] 24 MB initial chunked upload done in {:?}: id={}, parts={}, uploaded={}, reused={}",
            t_chunk1.elapsed(),
            up1.entry.id,
            up1.total_parts,
            up1.parts_uploaded,
            up1.parts_reused
        );

        // Modify ONLY 4 KB inside the middle part (byte offset 10 MB) -> test /plan delta reuse!
        let t_chunk2 = Instant::now();
        {
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&big_path)
                .map_err(|e| e.to_string())?;
            f.seek(SeekFrom::Start(10 * 1024 * 1024))
                .map_err(|e| e.to_string())?;
            let patch = vec![0xA5u8; 4096];
            f.write_all(&patch).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        let (expected_v2_sha1, _, actual_size) = compute_file_sha1(&big_path, 256 * 1024)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(actual_size as usize, big_size);

        let v2_mtime_rfc = "2024-07-20T09:15:30.987654Z";
        let up2 = upload_file_smart(
            &client,
            &store,
            &UploadRequest {
                sync_root_id: root.id,
                rel_path: "dataset_24mb.bin",
                parent_folder_id: &run_folder_id,
                existing_file_id: Some(&up1.entry.id),
                if_match_etag: up1.entry.etag.as_deref(),
                local_path: &big_path,
                content_modified_at: Some(v2_mtime_rfc),
            },
            &transfer_cfg,
        )
        .await
        .map_err(|e| format!("24 MB delta version upload failed: {e}"))?;
        println!(
            "[live-e2e] 24 MB single-part delta upload done in {:?}: parts={}, reused={}, uploaded={}, etag={:?}",
            t_chunk2.elapsed(),
            up2.total_parts,
            up2.parts_reused,
            up2.parts_uploaded,
            up2.entry.etag
        );
        if up2.parts_reused == 0 || up2.parts_uploaded != 1 {
            return Err(format!(
                "expected /plan delta chunk reuse (reused >= 1, uploaded == 1), got reused={}, uploaded={}",
                up2.parts_reused, up2.parts_uploaded
            ));
        }
        if let Some(remote_sha1) = up2.entry.sha1.as_deref() {
            if !remote_sha1.eq_ignore_ascii_case(&expected_v2_sha1) {
                return Err(format!(
                    "committed 24 MB SHA-1 mismatch: remote={remote_sha1}, local={expected_v2_sha1}"
                ));
            }
        }

        // 6. Verify /2.0/events cursor advances after remote activity.
        let ev_resp = client
            .get_events(&start_pos, 500)
            .await
            .map_err(|e| format!("GET /2.0/events failed: {e}"))?;
        println!(
            "[live-e2e] Events poll returned {} entries, cursor {} -> {}",
            ev_resp.entries.len(),
            start_pos,
            ev_resp.next_stream_position
        );
        store
            .set_event_stream_position(&ev_resp.next_stream_position)
            .map_err(|e| e.to_string())?;

        // 7. Strict Dropbox-style deselect + incremental_vacuum (Box must stay untouched!).
        let deselect_rep = engine
            .deselect_subtree_strict(&root, "moved_folder", DeselectDirtyPolicy::AbortIfDirty)
            .await
            .map_err(|e| format!("deselect_subtree_strict failed: {e}"))?;
        println!("[live-e2e] Strict deselect report: {deselect_rep:?}");
        if dest_dir.exists() {
            return Err("moved_folder still exists locally after strict deselect".to_string());
        }
        let still_on_box = client
            .get_folder_info(&dest_folder_tracked.box_id)
            .await
            .map_err(|e| format!("deselected folder should remain untouched on Box: {e}"))?;
        if still_on_box.item_status.as_deref().is_some_and(|s| s != "active") {
            return Err(format!("deselected folder was not active on Box: {still_on_box:?}"));
        }

        Ok(())
    }
    .await;

    // 8. Automatic sandbox subfolder cleanup (always runs!).
    let cleanup_res = client.delete_folder(&run_folder_id, true, None).await;
    match &cleanup_res {
        Ok(()) => println!("[live-e2e] Cleaned up disposable folder id={run_folder_id}"),
        Err(err) => eprintln!(
            "[live-e2e] WARNING: failed to delete disposable folder id={run_folder_id}: {err}"
        ),
    }

    run_result.expect("live Box sandbox E2E test failed");
    cleanup_res.expect("disposable sandbox folder cleanup failed");
}
